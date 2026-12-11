//! OSV.dev vulnerability data: download once, index for offline matching.
//!
//! OSV publishes every advisory for an ecosystem as one zip of OSV-schema
//! JSON documents. [`update`] downloads that zip and writes a compact index
//! (see `exfil_scan::vuln`) that scans read without any network access.
//! Parsing ([`parse_advisory`], [`index_from_zip`]) is pure over bytes so it
//! is testable offline; [`update`] is the thin download layer.

use std::collections::HashMap;
use std::io::{Read, Seek, Write};
use std::path::Path;

use anyhow::{Context, Result};
use exfil_core::Severity;
use exfil_scan::vuln::{
    os_key, write_index, Advisory, Ecosystem, Event, Index, IndexMeta, Range, RangeKind,
};
use serde::Deserialize;

/// Where OSV publishes per-ecosystem exports: `<BASE_URL>/<Ecosystem>/all.zip`.
pub const BASE_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com";

#[derive(Deserialize)]
struct OsvDoc {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    /// Distro records name the CVE they track here rather than in `aliases`.
    #[serde(default)]
    upstream: Vec<String>,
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
    #[serde(default)]
    ecosystem_specific: Option<serde_json::Value>,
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

/// The release qualifier of an OSV ecosystem string for OS ecosystem `eco`,
/// or `None` when the string is not one exfil matches against:
/// `Debian:12` → `12`, `Ubuntu:22.04:LTS` → `22.04:LTS` (Ubuntu Pro/FIPS
/// streams are dropped), `Alpine:v3.20` → `v3.20`, `Rocky Linux:9` → `9`,
/// `Red Hat:enterprise_linux:9::appstream` → `9` (EUS/AUS/E4S/SAP streams are
/// dropped: their fixes are not available to a plain RHEL/UBI image).
pub fn release_of(eco: Ecosystem, osv_ecosystem: &str) -> Option<String> {
    let rest = osv_ecosystem
        .strip_prefix(eco.osv_name())?
        .strip_prefix(':')?;
    if rest.is_empty() {
        return None;
    }
    match eco {
        Ecosystem::Ubuntu if rest.starts_with("Pro:") => None,
        Ecosystem::RedHat => {
            let rest = rest.strip_prefix("enterprise_linux:")?;
            let major = rest.split(':').next()?;
            (!major.is_empty() && major.chars().all(|c| c.is_ascii_digit()))
                .then(|| major.to_string())
        }
        _ => Some(rest.to_string()),
    }
}

/// A distribution's own rating of an advisory, when it has one: Debian's
/// per-release `urgency`, or Ubuntu's priority (a `severity` entry of type
/// `Ubuntu`). "Not yet assigned" and the like are no rating at all.
fn vendor_rating(label: &str) -> Option<Severity> {
    match label.trim().to_ascii_lowercase().as_str() {
        "unimportant" | "negligible" | "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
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
    let ubuntu_rating = doc
        .severity
        .iter()
        .find(|s| s.kind == "Ubuntu")
        .and_then(|s| vendor_rating(&s.score));
    let mut aliases = doc.aliases.clone();
    for id in &doc.upstream {
        if !aliases.contains(id) {
            aliases.push(id.clone());
        }
    }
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
        let key = if eco.is_os() {
            match release_of(eco, &pkg.ecosystem) {
                Some(release) => os_key(&release, &pkg.name),
                None => continue,
            }
        } else if pkg.ecosystem == eco.osv_name() {
            eco.normalize(&pkg.name)
        } else {
            continue;
        };
        let urgency = affected
            .ecosystem_specific
            .as_ref()
            .and_then(|v| v.get("urgency"))
            .and_then(|v| v.as_str())
            .and_then(vendor_rating);
        let severity = urgency.or(ubuntu_rating).or(severity);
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
            key,
            Advisory {
                id: doc.id.clone(),
                aliases: aliases.clone(),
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
/// is not a zip at all, or holds no advisory, is an error.
pub fn index_from_zip<R: Read + Seek>(reader: R, eco: Ecosystem) -> Result<(Index, usize)> {
    let mut archive = zip::ZipArchive::new(reader).context("OSV download is not a zip archive")?;
    let mut by_package: HashMap<String, Vec<Advisory>> = HashMap::new();
    let mut advisories = 0;
    let mut buf = Vec::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).context("read OSV archive entry")?;
        if !file.name().map(|n| n.ends_with(".json")).unwrap_or(false) {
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
    // Every OSV ecosystem has advisories. An export without one is a broken
    // download, and writing it would replace a working index with one that
    // says nothing is vulnerable.
    if advisories == 0 {
        anyhow::bail!(
            "OSV export for {} has no advisories; keeping the existing data",
            eco.osv_name()
        );
    }
    Ok((
        Index {
            ecosystem: eco,
            by_package,
        },
        advisories,
    ))
}

/// The ecosystems an `osv://<which>` reference downloads: `all` is every
/// ecosystem except Ubuntu (its ~920 MB export is its own opt-in,
/// `osv://ubuntu`); otherwise one ecosystem by OSV name or file stem.
pub fn ecosystems_for(which: &str) -> Result<Vec<Ecosystem>> {
    if which == "all" {
        return Ok(Ecosystem::DEFAULT_UPDATE.to_vec());
    }
    match Ecosystem::from_ref(which) {
        Some(eco) => Ok(vec![eco]),
        None => {
            let known: Vec<&str> = Ecosystem::ALL.iter().map(|e| e.file_stem()).collect();
            anyhow::bail!(
                "unknown OSV ecosystem {which:?} (known: all, {})",
                known.join(", ")
            )
        }
    }
}

/// Download `eco`'s advisories and write its index under `dir`.
pub async fn update(eco: Ecosystem, dir: &Path) -> Result<IndexMeta> {
    update_from(BASE_URL, eco, dir).await
}

/// [`update`] from an OSV export mirror at `base` instead of OSV.dev's.
pub async fn update_from(base: &str, eco: Ecosystem, dir: &Path) -> Result<IndexMeta> {
    let base = base.trim_end_matches('/');
    let url = format!("{base}/{}/all.zip", eco.osv_name().replace(' ', "%20"));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30 * 60))
        .build()
        .context("build HTTP client")?;
    let mut response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("fetch {url}"))?;
    // Streamed to disk: Ubuntu's export is ~920 MB, too much to hold.
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let mut file = tempfile::tempfile_in(dir).context("create download file")?;
    while let Some(chunk) = response.chunk().await.context("read OSV download")? {
        file.write_all(&chunk).context("write OSV download")?;
    }
    file.rewind().context("rewind OSV download")?;
    let (index, advisories) = index_from_zip(std::io::BufReader::new(file), eco)?;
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
        let (index, advisories) =
            index_from_zip(std::io::Cursor::new(&zip_bytes), Ecosystem::Npm).unwrap();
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
        let (index, advisories) =
            index_from_zip(std::io::Cursor::new(&zip_bytes), Ecosystem::Npm).unwrap();
        assert_eq!(advisories, 1);
        assert!(index.by_package.contains_key("lodash"));
    }

    /// An export with nothing usable in it (a mirror's error archive, a
    /// filtered proxy) is an error, so it cannot replace a working index with
    /// an empty one that reads as "no known vulnerabilities".
    #[test]
    fn an_export_with_no_advisories_is_an_error() {
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("bad.json", opts).unwrap();
            w.write_all(b"{ not json").unwrap();
            w.finish().unwrap();
        }
        let err = index_from_zip(std::io::Cursor::new(&zip_bytes), Ecosystem::Npm).unwrap_err();
        assert!(format!("{err:#}").contains("no advisories"), "{err:#}");
    }

    #[test]
    fn a_non_zip_download_is_an_error() {
        assert!(
            index_from_zip(std::io::Cursor::new(b"<html>error</html>"), Ecosystem::Npm).is_err()
        );
    }

    #[test]
    fn debian_records_key_by_release_and_take_upstream_cves_and_urgency() {
        let doc = r#"{"id":"DEBIAN-CVE-2023-5678","upstream":["CVE-2023-5678"],
          "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}],
          "affected":[
            {"package":{"name":"openssl","ecosystem":"Debian:12"},
             "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.13-1~deb12u1"}]}],
             "ecosystem_specific":{"urgency":"high"}},
            {"package":{"name":"openssl","ecosystem":"Debian:13"},
             "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.12-2"}]}],
             "ecosystem_specific":{"urgency":"not yet assigned"}}]}"#;
        let got = parse_advisory(doc.as_bytes(), Ecosystem::Debian).unwrap();
        assert_eq!(
            got.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            ["12|openssl", "13|openssl"]
        );
        assert_eq!(got[0].1.aliases, ["CVE-2023-5678"]);
        assert_eq!(got[0].1.severity, Some(Severity::High));
        assert_eq!(got[1].1.severity, None);
    }

    #[test]
    fn ubuntu_pro_and_red_hat_side_streams_are_dropped() {
        assert_eq!(
            release_of(Ecosystem::Ubuntu, "Ubuntu:22.04:LTS").as_deref(),
            Some("22.04:LTS")
        );
        assert_eq!(release_of(Ecosystem::Ubuntu, "Ubuntu:Pro:16.04:LTS"), None);
        assert_eq!(
            release_of(Ecosystem::RedHat, "Red Hat:enterprise_linux:9::appstream").as_deref(),
            Some("9")
        );
        assert_eq!(
            release_of(Ecosystem::RedHat, "Red Hat:rhel_eus:9.2::baseos"),
            None
        );
        assert_eq!(
            release_of(Ecosystem::Alpine, "Alpine:v3.20").as_deref(),
            Some("v3.20")
        );
        assert_eq!(release_of(Ecosystem::Debian, "Alpine:v3.20"), None);
        assert_eq!(
            release_of(Ecosystem::RockyLinux, "Rocky Linux:9").as_deref(),
            Some("9")
        );
    }

    #[test]
    fn ubuntu_priority_is_the_vendor_rating() {
        let doc = r#"{"id":"UBUNTU-CVE-2023-5678","upstream":["CVE-2023-5678"],
          "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                      {"type":"Ubuntu","score":"negligible"}],
          "affected":[{"package":{"name":"openssl","ecosystem":"Ubuntu:22.04:LTS"},
             "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
             {"package":{"name":"openssl","ecosystem":"Ubuntu:Pro:16.04:LTS"},
             "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}"#;
        let got = parse_advisory(doc.as_bytes(), Ecosystem::Ubuntu).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "22.04:LTS|openssl");
        assert_eq!(got[0].1.severity, Some(Severity::Low));
    }

    #[test]
    fn index_from_zip_reads_a_file() {
        let mut f = tempfile::tempfile().unwrap();
        {
            let mut w = zip::ZipWriter::new(&mut f);
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("GHSA.json", opts).unwrap();
            w.write_all(GHSA.as_bytes()).unwrap();
            w.finish().unwrap();
        }
        let (index, advisories) = index_from_zip(f, Ecosystem::Npm).unwrap();
        assert_eq!(advisories, 1);
        assert!(index.by_package.contains_key("lodash"));
    }
}
