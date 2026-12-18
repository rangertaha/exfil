//! Photo metadata: what a picture says about who took it and where.
//!
//! Reports GPS coordinates, owner names and camera/lens serials from EXIF in
//! JPEG, TIFF, HEIF/HEIC, PNG and WebP, and the same from the XMP packet
//! that editing software writes into images and PDFs, plus the software
//! used and the document IDs that tie an edited copy to its original.
//!
//! Values are masked like other PII: locations to one decimal place (about
//! 11 km), names and serials to their ends.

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

/// The software a file was made or edited with.
pub const RULE_SOFTWARE: &str = "xmp-editing-software";
/// The XMP document IDs that link an edited copy to its original.
pub const RULE_DOCUMENT_ID: &str = "xmp-document-id";

/// File extensions whose formats carry EXIF or XMP.
const EXTENSIONS: [&str; 13] = [
    "jpg", "jpeg", "tif", "tiff", "heic", "heif", "png", "webp", "dng", "gif", "psd", "svg", "pdf",
];

/// XMP packets bigger than this are skipped; real ones are a few KB.
const MAX_XMP: usize = 1024 * 1024;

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
            key: None,
        };
        let mut found = Found::default();
        // No EXIF, or not really an image: nothing to report, not an error.
        if let Ok(meta) =
            exif::Reader::new().read_from_container(&mut std::io::Cursor::new(content))
        {
            found.location = location(&meta);
            for (tag, label) in [
                (exif::Tag::BodySerialNumber, "camera serial"),
                (exif::Tag::LensSerialNumber, "lens serial"),
            ] {
                if let Some(v) = text(&meta, tag) {
                    found.serials.push((label, v));
                }
            }
            for (tag, label) in [
                (exif::Tag::CameraOwnerName, "camera owner"),
                (exif::Tag::Artist, "photographer"),
            ] {
                if let Some(v) = text(&meta, tag) {
                    found.owners.push((label, v));
                }
            }
        }
        if let Some(packet) = xmp_packet(content) {
            xmp(packet, &mut found);
        }

        let mut out = Vec::new();
        if let Some((lat, lon)) = found.location {
            out.push(finding(
                RULE_GPS,
                Severity::Medium,
                "CWE-359",
                Snippet::describe(format!("photo GPS location ≈ {lat:.1}, {lon:.1}")),
            ));
        }
        // EXIF and XMP often repeat the same value; report it once.
        let mut seen = std::collections::HashSet::new();
        for (label, v) in found.serials {
            if seen.insert(v.clone()) {
                out.push(finding(
                    RULE_SERIAL,
                    Severity::Low,
                    "CWE-200",
                    Snippet::mask_value(label, &v),
                ));
            }
        }
        for (label, v) in found.owners {
            if seen.insert(v.clone()) {
                out.push(finding(
                    RULE_OWNER,
                    Severity::Low,
                    "CWE-359",
                    Snippet::mask_value(label, &v),
                ));
            }
        }
        if let Some(tool) = found.software {
            out.push(finding(
                RULE_SOFTWARE,
                Severity::Info,
                "CWE-200",
                Snippet::describe(format!("made with {tool}")),
            ));
        }
        if let Some(id) = found.document_id {
            out.push(finding(
                RULE_DOCUMENT_ID,
                Severity::Info,
                "CWE-200",
                Snippet::mask_value("XMP document ID", &id),
            ));
        }
        Ok(out)
    }
}

/// What a file's EXIF and XMP say, before it becomes findings.
#[derive(Default)]
struct Found {
    location: Option<(f64, f64)>,
    serials: Vec<(&'static str, String)>,
    owners: Vec<(&'static str, String)>,
    software: Option<String>,
    document_id: Option<String>,
}

/// The XMP packet in `content`, if there is one.
fn xmp_packet(content: &[u8]) -> Option<&str> {
    const OPEN: &[u8] = b"<x:xmpmeta";
    const CLOSE: &[u8] = b"</x:xmpmeta>";
    let start = content.windows(OPEN.len()).position(|w| w == OPEN)?;
    let len = content[start..]
        .windows(CLOSE.len())
        .take(MAX_XMP)
        .position(|w| w == CLOSE)?;
    std::str::from_utf8(&content[start..start + len + CLOSE.len()]).ok()
}

/// Read the fields exfil reports from an XMP packet into `found`. Anything
/// EXIF already gave is kept.
fn xmp(packet: &str, found: &mut Found) {
    if found.location.is_none() {
        let lat = xmp_field(packet, "exif:GPSLatitude").and_then(|v| xmp_degrees(&v));
        let lon = xmp_field(packet, "exif:GPSLongitude").and_then(|v| xmp_degrees(&v));
        if let (Some(lat), Some(lon)) = (lat, lon) {
            if lat.abs() <= 90.0 && lon.abs() <= 180.0 && (lat != 0.0 || lon != 0.0) {
                found.location = Some((lat, lon));
            }
        }
    }
    for (name, label) in [
        ("aux:SerialNumber", "camera serial"),
        ("exifEX:BodySerialNumber", "camera serial"),
        ("aux:LensSerialNumber", "lens serial"),
        ("exifEX:LensSerialNumber", "lens serial"),
    ] {
        if let Some(v) = xmp_field(packet, name) {
            found.serials.push((label, v));
        }
    }
    for v in xmp_list(packet, "dc:creator") {
        found.owners.push(("author", v));
    }
    for name in ["aux:OwnerName", "exifEX:CameraOwnerName"] {
        if let Some(v) = xmp_field(packet, name) {
            found.owners.push(("camera owner", v));
        }
    }
    found.software = xmp_field(packet, "xmp:CreatorTool");
    found.document_id = ["xmpMM:OriginalDocumentID", "xmpMM:DocumentID"]
        .iter()
        .find_map(|n| xmp_field(packet, n));
}

/// A simple XMP property, written either as an attribute (`name="v"`) or as
/// an element (`<name>v</name>`).
fn xmp_field(packet: &str, name: &str) -> Option<String> {
    let attr = format!("{name}=\"");
    let value = if let Some(i) = packet.find(&attr) {
        let rest = &packet[i + attr.len()..];
        &rest[..rest.find('"')?]
    } else {
        let open = format!("<{name}>");
        let i = packet.find(&open)? + open.len();
        let rest = &packet[i..];
        &rest[..rest.find('<')?]
    };
    let value = unescape(value.trim());
    (!value.is_empty()).then_some(value)
}

/// The `<rdf:li>` items of an XMP list property such as `dc:creator`.
fn xmp_list(packet: &str, name: &str) -> Vec<String> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let Some(i) = packet.find(&open) else {
        return Vec::new();
    };
    let body = &packet[i + open.len()..];
    let body = &body[..body.find(&close).unwrap_or(body.len())];
    body.split("<rdf:li")
        .skip(1)
        .filter_map(|item| {
            let text = &item[item.find('>')? + 1..];
            let text = unescape(text[..text.find('<')?].trim());
            (!text.is_empty()).then_some(text)
        })
        .collect()
}

/// XMP's GPS form, `DDD,MM.mmk` or `DDD,MM,SSk` with `k` one of N, S, E, W.
fn xmp_degrees(v: &str) -> Option<f64> {
    let v = v.trim();
    let hemisphere = v.chars().last()?;
    let negative = match hemisphere.to_ascii_uppercase() {
        'N' | 'E' => false,
        'S' | 'W' => true,
        _ => return None,
    };
    let parts: Vec<f64> = v[..v.len() - 1]
        .split(',')
        .map(|p| p.trim().parse::<f64>())
        .collect::<std::result::Result<_, _>>()
        .ok()?;
    let d = match parts[..] {
        [d, m] => d + m / 60.0,
        [d, m, s] => d + m / 60.0 + s / 3600.0,
        _ => return None,
    };
    d.is_finite().then_some(if negative { -d } else { d })
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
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

/// The photo's coordinates in signed decimal degrees, if usable.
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

    const XMP: &str = r#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmp:CreatorTool="Adobe Photoshop 25.0 (Macintosh)"
    xmpMM:DocumentID="xmp.did:0a1b2c3d4e5f"
    exif:GPSLatitude="37,46.495N"
    exif:GPSLongitude="122,25.165W"
    aux:SerialNumber="SN0042424242">
   <dc:creator><rdf:Seq><rdf:li>Jordan Example</rdf:li><rdf:li>R &amp; D</rdf:li></rdf:Seq></dc:creator>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"#;

    #[test]
    fn xmp_in_any_file_is_read_and_masked() {
        // A PNG-ish blob and a PDF-ish one: XMP is found wherever it sits.
        for (name, body) in [
            (
                "a.png",
                [b"\x89PNG\r\n\x1a\n".as_slice(), XMP.as_bytes()].concat(),
            ),
            ("b.pdf", [b"%PDF-1.7\n".as_slice(), XMP.as_bytes()].concat()),
        ] {
            let found = ExifScanner.scan(Path::new(name), &body).unwrap();
            assert_eq!(
                rules(&found),
                [
                    RULE_OWNER,
                    RULE_OWNER,
                    RULE_SERIAL,
                    RULE_GPS,
                    RULE_DOCUMENT_ID,
                    RULE_SOFTWARE
                ],
                "{name}"
            );
            let gps = found.iter().find(|m| m.rule == RULE_GPS).unwrap();
            assert!(gps.snippet.contains("37.8") && gps.snippet.contains("-122.4"));
            let tool = found.iter().find(|m| m.rule == RULE_SOFTWARE).unwrap();
            assert!(tool.snippet.contains("Adobe Photoshop"));
            for m in &found {
                assert!(!m.snippet.contains("Jordan Example"), "{}", m.snippet);
                assert!(!m.snippet.contains("0a1b2c3d4e5f"), "{}", m.snippet);
            }
        }
    }

    #[test]
    fn exif_and_xmp_saying_the_same_thing_is_one_finding() {
        let mut body = jpeg(&located());
        body.extend_from_slice(XMP.as_bytes());
        let found = ExifScanner.scan(Path::new("a.jpg"), &body).unwrap();
        let serials = found.iter().filter(|m| m.rule == RULE_SERIAL).count();
        assert_eq!(serials, 1);
        assert_eq!(found.iter().filter(|m| m.rule == RULE_GPS).count(), 1);
    }

    #[test]
    fn xmp_gps_forms() {
        assert_eq!(xmp_degrees("10,30N"), Some(10.5));
        assert_eq!(xmp_degrees("10,30,36W"), Some(-10.51));
        assert_eq!(xmp_degrees("10.5"), None);
        assert_eq!(xmp_degrees("a,bN"), None);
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

    /// Photos are binary; the default pipeline must still report one.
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
