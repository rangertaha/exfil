//! Photo metadata: what a picture says about who took it and where.
//!
//! A phone photo carries EXIF fields the person sharing it rarely means to
//! share: GPS coordinates precise enough to find a house, the camera owner's
//! name, and serial numbers that tie every photo from one camera together.
//! The text scanners never see any of it, because an image is binary, so this
//! scanner reads the EXIF block itself (JPEG, TIFF, HEIF/HEIC, PNG, WebP).
//!
//! Values are always masked, like the other PII findings: a location shows
//! only to about 11 km (one decimal place), names and serials only their
//! ends. The finding says the data is there; the file is where it is.

use std::path::Path;

use anyhow::Result;
use exfil_core::{Match, Severity, Snippet};

use crate::Scanner;

/// GPS coordinates in a photo.
pub const RULE_GPS: &str = "exif-gps-location";
/// A camera or lens serial number.
pub const RULE_SERIAL: &str = "exif-device-serial";
/// The camera owner's or photographer's name.
pub const RULE_OWNER: &str = "exif-camera-owner";

/// File extensions whose formats carry EXIF.
const EXTENSIONS: [&str; 9] = [
    "jpg", "jpeg", "tif", "tiff", "heic", "heif", "png", "webp", "dng",
];

/// Reports location, owner and serial-number metadata in photos.
#[derive(Debug, Default, Clone, Copy)]
pub struct ExifScanner;

impl Scanner for ExifScanner {
    fn name(&self) -> &str {
        "exif"
    }

    fn applies(&self, path: &Path) -> bool {
        // A virtual path (`photos.zip!a.jpg`) ends in the entry's name.
        let name = path.to_string_lossy();
        let name = name.rsplit(['/', '\\', '!']).next().unwrap_or_default();
        name.rsplit_once('.')
            .is_some_and(|(_, ext)| EXTENSIONS.iter().any(|e| ext.eq_ignore_ascii_case(e)))
    }

    fn binary_safe(&self) -> bool {
        true
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        // A file with no EXIF block, or one that is not the image it is named
        // as, has nothing to report: that is not a scan failure.
        let Ok(meta) = exif::Reader::new().read_from_container(&mut std::io::Cursor::new(content))
        else {
            return Ok(Vec::new());
        };
        let path = path.to_string_lossy().into_owned();
        let finding = |rule: &str, severity: Severity, cwe: &str, snippet: Snippet| Match {
            rule: rule.into(),
            path: path.clone(),
            line: 1,
            col: 1,
            snippet,
            severity: Some(severity),
            cwe: Some(cwe.into()),
            cve: None,
            known_exploited: None,
            epss: None,
        };
        let mut out = Vec::new();
        if let Some((lat, lon)) = location(&meta) {
            out.push(finding(
                RULE_GPS,
                Severity::Medium,
                "CWE-359",
                Snippet::describe(format!("photo GPS location ≈ {lat:.1}, {lon:.1}")),
            ));
        }
        for (tag, label) in [
            (exif::Tag::BodySerialNumber, "camera serial"),
            (exif::Tag::LensSerialNumber, "lens serial"),
        ] {
            if let Some(v) = text(&meta, tag) {
                out.push(finding(
                    RULE_SERIAL,
                    Severity::Low,
                    "CWE-200",
                    Snippet::mask_value(label, &v),
                ));
            }
        }
        for (tag, label) in [
            (exif::Tag::CameraOwnerName, "camera owner"),
            (exif::Tag::Artist, "photographer"),
        ] {
            if let Some(v) = text(&meta, tag) {
                out.push(finding(
                    RULE_OWNER,
                    Severity::Low,
                    "CWE-359",
                    Snippet::mask_value(label, &v),
                ));
            }
        }
        Ok(out)
    }
}

/// A non-empty text field from the primary image.
fn text(meta: &exif::Exif, tag: exif::Tag) -> Option<String> {
    let field = meta.get_field(tag, exif::In::PRIMARY)?;
    let exif::Value::Ascii(parts) = &field.value else {
        return None;
    };
    let s: String = parts
        .iter()
        .map(|p| {
            String::from_utf8_lossy(p)
                .trim_matches(char::from(0))
                .trim()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join(" ");
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// The photo's coordinates in signed decimal degrees, when it has a usable
/// latitude and longitude.
fn location(meta: &exif::Exif) -> Option<(f64, f64)> {
    let lat = degrees(meta, exif::Tag::GPSLatitude, exif::Tag::GPSLatitudeRef, 'S')?;
    let lon = degrees(
        meta,
        exif::Tag::GPSLongitude,
        exif::Tag::GPSLongitudeRef,
        'W',
    )?;
    // 0,0 is what a camera with no fix often writes: not a place.
    let real = lat.abs() <= 90.0 && lon.abs() <= 180.0 && (lat != 0.0 || lon != 0.0);
    real.then_some((lat, lon))
}

/// One coordinate from its degrees/minutes/seconds field, negated when its
/// reference is `negative` (`S` or `W`).
fn degrees(
    meta: &exif::Exif,
    value: exif::Tag,
    reference: exif::Tag,
    negative: char,
) -> Option<f64> {
    let exif::Value::Rational(dms) = &meta.get_field(value, exif::In::PRIMARY)?.value else {
        return None;
    };
    let part = |i: usize| {
        dms.get(i)
            .filter(|r| r.denom != 0)
            .map_or(0.0, |r| r.to_f64())
    };
    if dms.first().is_none_or(|r| r.denom == 0) {
        return None;
    }
    let d = part(0) + part(1) / 60.0 + part(2) / 3600.0;
    let negate = text(meta, reference).is_some_and(|r| {
        r.trim().starts_with(negative) || r.trim().starts_with(negative.to_ascii_lowercase())
    });
    d.is_finite().then_some(if negate { -d } else { d })
}

#[cfg(test)]
mod tests {
    use super::*;
    use exif::experimental::Writer;
    use exif::{Field, In, Rational, Tag, Value};

    fn rational(n: u32, d: u32) -> Rational {
        Rational { num: n, denom: d }
    }

    fn ascii(tag: Tag, s: &str) -> Field {
        Field {
            tag,
            ifd_num: In::PRIMARY,
            value: Value::Ascii(vec![s.as_bytes().to_vec()]),
        }
    }

    /// A JPEG whose APP1 segment holds `fields` as EXIF.
    fn jpeg(fields: &[Field]) -> Vec<u8> {
        let mut w = Writer::new();
        for f in fields {
            w.push_field(f);
        }
        let mut tiff = std::io::Cursor::new(Vec::new());
        w.write(&mut tiff, false).unwrap();
        let tiff = tiff.into_inner();
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
        out.extend_from_slice(&((tiff.len() + 8) as u16).to_be_bytes());
        out.extend_from_slice(b"Exif\0\0");
        out.extend_from_slice(&tiff);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    fn located() -> Vec<Field> {
        // 37°46'29.7" N, 122°25'9.9" W.
        vec![
            ascii(Tag::Make, "ExampleCam"),
            ascii(Tag::GPSLatitudeRef, "N"),
            Field {
                tag: Tag::GPSLatitude,
                ifd_num: In::PRIMARY,
                value: Value::Rational(vec![rational(37, 1), rational(46, 1), rational(297, 10)]),
            },
            ascii(Tag::GPSLongitudeRef, "W"),
            Field {
                tag: Tag::GPSLongitude,
                ifd_num: In::PRIMARY,
                value: Value::Rational(vec![rational(122, 1), rational(25, 1), rational(99, 10)]),
            },
            ascii(Tag::BodySerialNumber, "SN0042424242"),
            ascii(Tag::CameraOwnerName, "Jordan Example"),
        ]
    }

    fn rules(ms: &[Match]) -> Vec<&str> {
        let mut r: Vec<&str> = ms.iter().map(|m| m.rule.as_str()).collect();
        r.sort_unstable();
        r
    }

    #[test]
    fn a_photo_with_location_owner_and_serial_is_reported_masked() {
        let found = ExifScanner
            .scan(Path::new("IMG_0001.jpg"), &jpeg(&located()))
            .unwrap();
        assert_eq!(rules(&found), [RULE_OWNER, RULE_SERIAL, RULE_GPS]);
        let gps = found.iter().find(|m| m.rule == RULE_GPS).unwrap();
        assert!(
            gps.snippet.contains("37.8") && gps.snippet.contains("-122.4"),
            "{}",
            gps.snippet
        );
        assert!(
            !gps.snippet.contains("37.77"),
            "location is coarsened: {}",
            gps.snippet
        );
        assert_eq!(gps.cwe.as_deref(), Some("CWE-359"));
        for m in &found {
            assert!(!m.snippet.contains("SN0042424242"), "{}", m.snippet);
            assert!(!m.snippet.contains("Jordan Example"), "{}", m.snippet);
        }
    }

    #[test]
    fn a_photo_without_personal_metadata_is_clean() {
        let plain = jpeg(&[ascii(Tag::Make, "ExampleCam"), ascii(Tag::Model, "X1")]);
        assert!(ExifScanner
            .scan(Path::new("a.jpg"), &plain)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_file_that_is_not_an_image_is_clean_not_an_error() {
        let out = ExifScanner
            .scan(Path::new("a.jpg"), b"not a jpeg at all")
            .unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn applies_to_photo_formats_including_archive_entries() {
        for p in [
            "a.JPG",
            "b.jpeg",
            "c.heic",
            "d.png",
            "e.webp",
            "f.tiff",
            "z.zip!dcim/x.jpg",
        ] {
            assert!(ExifScanner.applies(Path::new(p)), "{p}");
        }
        for p in ["a.txt", "jpg", "a.jpg.txt", "photos.zip"] {
            assert!(!ExifScanner.applies(Path::new(p)), "{p}");
        }
    }

    /// Photos are binary, so only binary-safe tasks see them: the default
    /// pipeline must still report a located photo.
    #[test]
    fn the_default_pipeline_reports_a_located_photo() {
        let out = crate::default_pipeline()
            .unwrap()
            .run_file_binary_only(Path::new("IMG_0002.jpg"), jpeg(&located()))
            .unwrap();
        assert!(
            out.matches.iter().any(|m| m.rule == RULE_GPS),
            "{:?}",
            out.matches
        );
    }
}
