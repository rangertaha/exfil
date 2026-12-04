//! OSV.dev vulnerability data: download once, index for offline matching.
//!
//! OSV publishes every advisory for an ecosystem as one zip of OSV-schema
//! JSON documents. [`update`] downloads that zip and writes a compact index
//! (see `exfil_scan::vuln`) that scans read without any network access.
//! Parsing ([`parse_advisory`], [`index_from_zip`]) is pure over bytes so it
//! is testable offline; [`update`] is the thin download layer.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use exfil_core::Severity;
use exfil_scan::vuln::{
    write_index, Advisory, Ecosystem, Event, Index, IndexMeta, Range, RangeKind,
};
use serde::Deserialize;

/// Where OSV publishes per-ecosystem exports: `<BASE_URL>/<Ecosystem>/all.zip`.
pub const BASE_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com";

#[derive(Deserialize)]
struct OsvDoc {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    database_specific: Option<DbSpecific>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
}

#[derive(Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

#[derive(Deserialize, Default)]
struct DbSpecific {
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    cwe_ids: Vec<String>,
}

#[derive(Deserialize)]
struct OsvAffected {
    package: Option<OsvPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct OsvPackage {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<HashMap<String, String>>,
}

/// One `(normalized package name, advisory)` per `affected` entry of the
/// OSV document `json` that belongs to `eco`. Withdrawn advisories yield
/// nothing.
pub fn parse_advisory(json: &[u8], eco: Ecosystem) -> Result<Vec<(String, Advisory)>> {
    let doc: OsvDoc = serde_json::from_slice(json).context("not an OSV document")?;
    if doc.withdrawn.is_some() {
        return Ok(Vec::new());
    }
    let db = doc.database_specific.unwrap_or_default();
    let severity = db.severity.as_deref().and_then(|s| match s {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        _ => None,
    });
    let cvss = ["CVSS_V3", "CVSS_V4"].iter().find_map(|kind| {
        doc.severity
            .iter()
            .find(|s| s.kind == *kind)
            .map(|s| s.score.clone())
    });

    let mut out = Vec::new();
    for affected in doc.affected {
        let Some(pkg) = affected.package else {
            continue;
        };
        if pkg.ecosystem != eco.osv_name() {
            continue;
        }
        let ranges = affected
            .ranges
            .into_iter()
            .filter_map(|r| {
                let kind = match r.kind.as_str() {
                    "SEMVER" => RangeKind::Semver,
                    "ECOSYSTEM" => RangeKind::Ecosystem,
                    _ => return None, // GIT: commits, not versions
                };
                let events = r
                    .events
                    .into_iter()
                    .flat_map(|e| {
                        e.into_iter().filter_map(|(k, v)| match k.as_str() {
                            "introduced" => Some(Event::Introduced(v)),
                            "fixed" => Some(Event::Fixed(v)),
                            "last_affected" => Some(Event::LastAffected(v)),
                            "limit" => Some(Event::Limit(v)),
                            _ => None,
                        })
                    })
                    .collect();
                Some(Range { kind, events })
            })
            .collect();
        out.push((
            eco.normalize(&pkg.name),
            Advisory {
                id: doc.id.clone(),
                aliases: doc.aliases.clone(),
                summary: doc.summary.clone(),
                severity,
                cvss: cvss.clone(),
                cwe: db.cwe_ids.clone(),
                ranges,
                versions: affected.versions,
            },
        ));
    }
    Ok(out)
}

/// Build the index for `eco` from OSV's `all.zip` for that ecosystem.
/// Returns the index and how many advisories went into it. One malformed
/// document is skipped rather than failing the whole export; a download that
/// is not a zip at all is an error.
pub fn index_from_zip(bytes: &[u8], eco: Ecosystem) -> Result<(Index, usize)> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .context("OSV download is not a zip archive")?;
    let mut by_package: HashMap<String, Vec<Advisory>> = HashMap::new();
    let mut advisories = 0;
    let mut buf = Vec::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).context("read OSV archive entry")?;
        if !file.name().ends_with(".json") {
            continue;
        }
        buf.clear();
        file.read_to_end(&mut buf).context("read OSV document")?;
        let Ok(entries) = parse_advisory(&buf, eco) else {
            continue;
        };
        if !entries.is_empty() {
            advisories += 1;
        }
        for (name, adv) in entries {
            by_package.entry(name).or_default().push(adv);
        }
    }
    Ok((
        Index {
            ecosystem: eco,
            by_package,
        },
        advisories,
    ))
}

/// Download `eco`'s advisories and write its index under `dir`.
pub async fn update(eco: Ecosystem, dir: &Path) -> Result<IndexMeta> {
    let url = format!("{BASE_URL}/{}/all.zip", eco.osv_name());
    let bytes = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("fetch {url}"))?
        .bytes()
        .await
        .context("read OSV download")?;
    let (index, advisories) = index_from_zip(&bytes, eco)?;
    let meta = IndexMeta {
        ecosystem: eco.osv_name().to_string(),
        downloaded_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        advisories,
    };
    write_index(dir, &index, &meta)?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const GHSA: &str = r#"{
      "id": "GHSA-p6mc-m468-83gw",
      "aliases": ["CVE-2020-8203"],
      "summary": "Prototype Pollution in lodash",
      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H"}],
      "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-1321"]},
      "affected": [
        {
          "package": {"ecosystem": "npm", "name": "lodash"},
          "ranges": [
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.19"}]},
            {"type": "GIT", "repo": "https://github.com/lodash/lodash", "events": [{"introduced": "0"}]}
          ]
        },
        {
          "package": {"ecosystem": "npm", "name": "lodash.merge"},
          "versions": ["4.6.1"]
        },
        {
          "package": {"ecosystem": "PyPI", "name": "Py_Lodash"},
          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
        }
      ]
    }"#;

    #[test]
    fn keeps_only_the_requested_ecosystem() {
        let got = parse_advisory(GHSA.as_bytes(), Ecosystem::Npm).unwrap();
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["lodash", "lodash.merge"]);
        let (_, adv) = &got[0];
        assert_eq!(adv.id, "GHSA-p6mc-m468-83gw");
        assert_eq!(adv.aliases, vec!["CVE-2020-8203"]);
        assert_eq!(adv.severity, Some(Severity::High));
        assert_eq!(adv.cwe, vec!["CWE-1321"]);
        assert_eq!(
            adv.cvss.as_deref(),
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H")
        );
        // GIT ranges are dropped: commits cannot be compared with versions.
        assert_eq!(
            adv.ranges,
            vec![Range {
                kind: RangeKind::Semver,
                events: vec![
                    Event::Introduced("0".into()),
                    Event::Fixed("4.17.19".into())
                ],
            }]
        );
        assert_eq!(got[1].1.versions, vec!["4.6.1"]);

        let py = parse_advisory(GHSA.as_bytes(), Ecosystem::PyPI).unwrap();
        assert_eq!(py[0].0, "py-lodash", "names are normalized per ecosystem");
    }

    #[test]
    fn moderate_maps_to_medium() {
        let doc = GHSA.replace("\"HIGH\"", "\"MODERATE\"");
        let got = parse_advisory(doc.as_bytes(), Ecosystem::Npm).unwrap();
        assert_eq!(got[0].1.severity, Some(Severity::Medium));
    }

    #[test]
    fn withdrawn_advisories_are_dropped() {
        let doc = GHSA.replace(
            "\"summary\"",
            "\"withdrawn\": \"2021-01-01T00:00:00Z\", \"summary\"",
        );
        assert!(parse_advisory(doc.as_bytes(), Ecosystem::Npm)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn builds_an_index_from_the_export_zip() {
        let mal = r#"{"id": "MAL-2024-1", "summary": "Malicious code in evil",
            "affected": [{"package": {"ecosystem": "npm", "name": "evil"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}"#;
        let other = r#"{"id": "GHSA-xxxx", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.1"}]}]}]}"#;
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            for (name, body) in [
                ("GHSA-p6mc.json", GHSA),
                ("MAL-2024-1.json", mal),
                ("GHSA-xxxx.json", other),
            ] {
                w.start_file(name, opts).unwrap();
                w.write_all(body.as_bytes()).unwrap();
            }
            w.finish().unwrap();
        }
        let (index, advisories) = index_from_zip(&zip_bytes, Ecosystem::Npm).unwrap();
        assert_eq!(advisories, 3);
        assert_eq!(index.ecosystem, Ecosystem::Npm);
        assert_eq!(index.by_package["lodash"].len(), 2);
        assert_eq!(index.by_package["lodash.merge"].len(), 1);
        assert_eq!(index.by_package["evil"][0].id, "MAL-2024-1");
    }

    #[test]
    fn a_broken_document_does_not_sink_the_whole_export() {
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("bad.json", opts).unwrap();
            w.write_all(b"{ not json").unwrap();
            w.start_file("good.json", opts).unwrap();
            w.write_all(GHSA.as_bytes()).unwrap();
            w.finish().unwrap();
        }
        let (index, advisories) = index_from_zip(&zip_bytes, Ecosystem::Npm).unwrap();
        assert_eq!(advisories, 1);
        assert!(index.by_package.contains_key("lodash"));
    }

    #[test]
    fn a_non_zip_download_is_an_error() {
        assert!(index_from_zip(b"<html>error</html>", Ecosystem::Npm).is_err());
    }
}
