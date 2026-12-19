//! Red Hat's CSAF VEX files, for the CVEs OSV can't carry: those still open
//! on RHEL ("affected", "fix deferred", "will not fix"). OSV only has Red Hat
//! advisories with a released fix.
//!
//! The archive is one `tar.zst` of every VEX file (about 470 MB). Only the
//! `known_affected` entries of RHEL rpms are kept, as advisories with no fix,
//! as tracker data under `tracker/`.
//!
//! <https://security.access.redhat.com/data/csaf/v2/vex/>

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, Write};
use std::path::Path;

use anyhow::{Context, Result};
use exfil_core::Severity;
use exfil_scan::vuln::tracker::{write_tracker, State, TrackerEntry, TrackerIndex, TrackerIssue};
use exfil_scan::vuln::{os_key, Ecosystem, IndexMeta};
use serde::Deserialize;

/// Red Hat's VEX directory.
pub const VEX_BASE: &str = "https://security.access.redhat.com/data/csaf/v2/vex";

#[derive(Deserialize)]
struct Doc {
    #[serde(default)]
    document: Document,
    #[serde(default)]
    product_tree: Tree,
    #[serde(default)]
    vulnerabilities: Vec<Vuln>,
}

#[derive(Deserialize, Default)]
struct Document {
    #[serde(default)]
    aggregate_severity: Option<Text>,
}

#[derive(Deserialize, Default)]
struct Text {
    #[serde(default)]
    text: String,
}

#[derive(Deserialize, Default)]
struct Tree {
    #[serde(default)]
    branches: Vec<Branch>,
    #[serde(default)]
    relationships: Vec<Relationship>,
}

#[derive(Deserialize)]
struct Branch {
    #[serde(default)]
    branches: Vec<Branch>,
    #[serde(default)]
    product: Option<Product>,
}

#[derive(Deserialize)]
struct Product {
    product_id: String,
    #[serde(default)]
    product_identification_helper: Option<Helper>,
}

#[derive(Deserialize)]
struct Helper {
    #[serde(default)]
    cpe: Option<String>,
    #[serde(default)]
    purl: Option<String>,
}

#[derive(Deserialize)]
struct Relationship {
    full_product_name: FullName,
    product_reference: String,
    relates_to_product_reference: String,
}

#[derive(Deserialize)]
struct FullName {
    product_id: String,
}

#[derive(Deserialize)]
struct Vuln {
    #[serde(default)]
    cve: Option<String>,
    #[serde(default)]
    title: String,
    #[serde(default)]
    cwe: Option<Cwe>,
    #[serde(default)]
    product_status: Status,
    #[serde(default)]
    remediations: Vec<Remediation>,
    #[serde(default)]
    threats: Vec<Threat>,
    #[serde(default)]
    scores: Vec<Score>,
}

#[derive(Deserialize)]
struct Cwe {
    id: String,
}

#[derive(Deserialize, Default)]
struct Status {
    #[serde(default)]
    known_affected: Vec<String>,
}

#[derive(Deserialize)]
struct Remediation {
    category: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    product_ids: Vec<String>,
}

#[derive(Deserialize)]
struct Threat {
    category: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    product_ids: Vec<String>,
}

#[derive(Deserialize)]
struct Score {
    #[serde(default)]
    cvss_v3: Option<Cvss>,
}

#[derive(Deserialize)]
struct Cvss {
    #[serde(rename = "vectorString")]
    vector: String,
}

/// Red Hat's impact rating.
fn impact(label: &str) -> Option<Severity> {
    match label.trim().to_ascii_lowercase().as_str() {
        "low" => Some(Severity::Low),
        "moderate" => Some(Severity::Medium),
        "important" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

/// The RHEL major release a platform CPE names: `cpe:/o:redhat:enterprise_linux:9`
/// and `cpe:/a:redhat:enterprise_linux:9::appstream` are `9`. EUS, AUS, ELS
/// and the other streams aren't, since what they ship isn't what a plain RHEL
/// or UBI image gets.
fn rhel_major(cpe: &str) -> Option<String> {
    let mut parts = cpe.strip_prefix("cpe:/")?.split(':');
    let _part = parts.next()?;
    if parts.next()? != "redhat" || parts.next()? != "enterprise_linux" {
        return None;
    }
    let major = parts.next()?;
    (!major.is_empty() && major.bytes().all(|b| b.is_ascii_digit())).then(|| major.to_string())
}

/// The rpm name a component purl names: `pkg:rpm/redhat/openssl?arch=src` is
/// `openssl`. Module stream packages (`rpmmod=`) are left out: without the
/// stream an image has enabled they'd match the wrong one.
fn rpm_name(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:rpm/redhat/")?;
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, q),
        None => (rest, ""),
    };
    if query.split('&').any(|q| q.starts_with("rpmmod=")) {
        return None;
    }
    let name = path.split('@').next()?;
    (!name.is_empty()).then(|| name.to_string())
}

fn walk<'a>(branches: &'a [Branch], out: &mut HashMap<&'a str, &'a Helper>) {
    for b in branches {
        if let Some(p) = &b.product {
            if let Some(h) = &p.product_identification_helper {
                out.insert(p.product_id.as_str(), h);
            }
        }
        walk(&b.branches, out);
    }
}

/// Add the RHEL rpms a VEX file lists as affected with no fix to `index`,
/// and return how many entries that was. Fixed and not-affected products are
/// OSV's business, or nobody's.
pub fn parse_vex(json: &[u8], index: &mut TrackerIndex) -> Result<usize> {
    let doc: Doc = serde_json::from_slice(json).context("not a CSAF VEX document")?;
    let mut helpers = HashMap::new();
    walk(&doc.product_tree.branches, &mut helpers);
    let mut links = HashMap::new();
    for r in &doc.product_tree.relationships {
        links.insert(
            r.full_product_name.product_id.as_str(),
            (
                r.relates_to_product_reference.as_str(),
                r.product_reference.as_str(),
            ),
        );
    }
    let overall = doc
        .document
        .aggregate_severity
        .as_ref()
        .and_then(|t| impact(&t.text));

    let mut added = 0;
    for v in &doc.vulnerabilities {
        let Some(cve) = v.cve.as_deref().filter(|c| c.starts_with("CVE-")) else {
            continue;
        };
        let state_of = |id: &str| {
            v.remediations
                .iter()
                .filter(|r| matches!(r.category.as_str(), "no_fix_planned" | "none_available"))
                .find(|r| r.product_ids.iter().any(|p| p == id))
                .map_or(State::Affected, |r| State::from_label(&r.details))
        };
        let severity_of = |id: &str| {
            v.threats
                .iter()
                .filter(|t| t.category == "impact")
                .find(|t| t.product_ids.iter().any(|p| p == id))
                .and_then(|t| impact(&t.details))
        };
        let mut seen = HashSet::new();
        for id in &v.product_status.known_affected {
            let Some((platform, component)) = links.get(id.as_str()) else {
                continue;
            };
            let Some(major) = helpers
                .get(platform)
                .and_then(|h| h.cpe.as_deref())
                .and_then(rhel_major)
            else {
                continue;
            };
            let Some(name) = helpers
                .get(component)
                .and_then(|h| h.purl.as_deref())
                .and_then(rpm_name)
            else {
                continue;
            };
            let key = os_key(&major, &Ecosystem::RedHat.normalize(&name));
            if !seen.insert(key.clone()) {
                continue;
            }
            index
                .issues
                .entry(cve.to_string())
                .or_insert_with(|| TrackerIssue {
                    title: v.title.trim().to_string(),
                    severity: overall,
                    cvss: v
                        .scores
                        .iter()
                        .find_map(|s| s.cvss_v3.as_ref())
                        .map(|c| c.vector.clone()),
                    cwe: v.cwe.iter().map(|c| c.id.clone()).collect(),
                });
            index.by_package.entry(key).or_default().push(TrackerEntry {
                id: cve.to_string(),
                fixed: None,
                state: state_of(id),
                severity: severity_of(id).filter(|s| Some(*s) != overall),
            });
            added += 1;
        }
    }
    Ok(added)
}

/// Build the index from a VEX `tar.zst` archive.
pub fn index_from_archive<R: Read>(reader: R) -> Result<TrackerIndex> {
    let zstd = ruzstd::decoding::StreamingDecoder::new(reader)
        .map_err(|e| anyhow::anyhow!("Red Hat VEX archive is not zstd: {e}"))?;
    let mut archive = tar::Archive::new(zstd);
    let mut index = TrackerIndex::new(Ecosystem::RedHat);
    let mut documents = 0;
    let mut buf = Vec::new();
    for entry in archive.entries().context("read Red Hat VEX archive")? {
        let mut entry = entry.context("read Red Hat VEX archive entry")?;
        let is_json = entry
            .path()
            .ok()
            .is_some_and(|p| p.extension().is_some_and(|e| e == "json"));
        if !is_json {
            continue;
        }
        // The kernel's files run to tens of MB; nothing legitimate is near this.
        const MAX_DOCUMENT: u64 = 256 << 20;
        buf.clear();
        (&mut entry)
            .take(MAX_DOCUMENT + 1)
            .read_to_end(&mut buf)
            .context("read Red Hat VEX document")?;
        if buf.len() as u64 > MAX_DOCUMENT {
            continue;
        }
        documents += 1;
        // One unreadable file shouldn't cost every other CVE.
        let _ = parse_vex(&buf, &mut index);
    }
    // Red Hat always has open CVEs. An archive with none is broken and would
    // replace working data with data that says nothing is open.
    if documents == 0 || index.by_package.is_empty() {
        anyhow::bail!("Red Hat VEX archive has no open CVEs; keeping the existing data");
    }
    for list in index.by_package.values_mut() {
        list.sort_by(|a, b| a.id.cmp(&b.id));
    }
    Ok(index)
}

/// A VEX archive name as `archive_latest.txt` gives it:
/// `csaf_vex_YYYY-MM-DD.tar.zst`, nothing that could leave the directory.
fn archive_name(latest: &str) -> Result<String> {
    let name = latest.trim();
    let ok = name
        .strip_prefix("csaf_vex_")
        .and_then(|r| r.strip_suffix(".tar.zst"))
        .is_some_and(|d| d.len() == 10 && d.bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    anyhow::ensure!(ok, "unexpected Red Hat VEX archive name {name:?}");
    Ok(name.to_string())
}

/// Download the latest VEX archive from `base` and write the open-CVE index
/// into `dir` (the catalog's `tracker/`).
pub async fn update_from(base: &str, dir: &Path) -> Result<IndexMeta> {
    let base = base.trim_end_matches('/');
    let client = crate::http::client_with_deadline(std::time::Duration::from_secs(60 * 60))?;
    let latest = crate::http::get(&client, &format!("{base}/archive_latest.txt")).await?;
    let latest = crate::http::read_capped(latest, 4096, "Red Hat VEX archive name").await?;
    let name = archive_name(&String::from_utf8_lossy(&latest))?;
    let response = crate::http::get(&client, &format!("{base}/{name}")).await?;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let mut file = tempfile::tempfile_in(dir).context("create download file")?;
    crate::http::stream_capped(
        response,
        crate::http::MAX_OSV,
        "Red Hat VEX download",
        |chunk| file.write_all(chunk).context("write Red Hat VEX download"),
    )
    .await?;
    file.rewind().context("rewind Red Hat VEX download")?;
    let index =
        tokio::task::spawn_blocking(move || index_from_archive(std::io::BufReader::new(file)))
            .await
            .context("index Red Hat VEX")??;
    let meta = IndexMeta {
        ecosystem: Ecosystem::RedHat.osv_name().to_string(),
        downloaded_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        advisories: index.entries(),
    };
    write_tracker(dir, &index, &meta)?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VEX: &str = r#"{
      "document": {"aggregate_severity": {"text": "Low"}},
      "product_tree": {
        "branches": [{"branches": [
          {"product": {"product_id": "red_hat_enterprise_linux_9",
            "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9"}}},
          {"product": {"product_id": "red_hat_enterprise_linux_7",
            "product_identification_helper": {"cpe": "cpe:/o:redhat:rhel_els:7"}}},
          {"product": {"product_id": "BaseOS-9.5.0.GA",
            "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9::baseos"}}},
          {"product": {"product_id": "libtiff",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/libtiff"}}},
          {"product": {"product_id": "libtiff.src",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/libtiff?arch=src"}}},
          {"product": {"product_id": "nodejs::nodejs:20",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/nodejs?rpmmod=nodejs:20"}}},
          {"product": {"product_id": "openssl-1:3.2.2-6.el9_5.x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/openssl@3.2.2-6.el9_5?arch=x86_64&epoch=1"}}}
        ]}],
        "relationships": [
          {"full_product_name": {"product_id": "red_hat_enterprise_linux_9:libtiff"},
           "product_reference": "libtiff", "relates_to_product_reference": "red_hat_enterprise_linux_9"},
          {"full_product_name": {"product_id": "red_hat_enterprise_linux_9:libtiff.src"},
           "product_reference": "libtiff.src", "relates_to_product_reference": "red_hat_enterprise_linux_9"},
          {"full_product_name": {"product_id": "red_hat_enterprise_linux_7:libtiff"},
           "product_reference": "libtiff", "relates_to_product_reference": "red_hat_enterprise_linux_7"},
          {"full_product_name": {"product_id": "red_hat_enterprise_linux_9:nodejs::nodejs:20"},
           "product_reference": "nodejs::nodejs:20", "relates_to_product_reference": "red_hat_enterprise_linux_9"},
          {"full_product_name": {"product_id": "BaseOS-9.5.0.GA:openssl-1:3.2.2-6.el9_5.x86_64"},
           "product_reference": "openssl-1:3.2.2-6.el9_5.x86_64", "relates_to_product_reference": "BaseOS-9.5.0.GA"}
        ]
      },
      "vulnerabilities": [{
        "cve": "CVE-2024-0001",
        "title": "libtiff: heap overflow",
        "cwe": {"id": "CWE-122"},
        "product_status": {
          "known_affected": ["red_hat_enterprise_linux_9:libtiff", "red_hat_enterprise_linux_9:libtiff.src",
                             "red_hat_enterprise_linux_7:libtiff", "red_hat_enterprise_linux_9:nodejs::nodejs:20"],
          "fixed": ["BaseOS-9.5.0.GA:openssl-1:3.2.2-6.el9_5.x86_64"]
        },
        "remediations": [
          {"category": "no_fix_planned", "details": "Will not fix", "product_ids": ["red_hat_enterprise_linux_9:libtiff"]},
          {"category": "vendor_fix", "details": "update", "product_ids": ["BaseOS-9.5.0.GA:openssl-1:3.2.2-6.el9_5.x86_64"]}
        ],
        "threats": [{"category": "impact", "details": "Important", "product_ids": ["red_hat_enterprise_linux_9:libtiff"]}],
        "scores": [{"cvss_v3": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]
      }]
    }"#;

    #[test]
    fn open_rhel_rpms_become_advisories_with_no_fix() {
        let mut index = TrackerIndex::new(Ecosystem::RedHat);
        assert_eq!(parse_vex(VEX.as_bytes(), &mut index).unwrap(), 1);
        let keys: Vec<&String> = index.by_package.keys().collect();
        // RHEL 7 ELS, the module stream package and the fixed openssl are out;
        // the binary and the source rpm share a name, so it's listed once.
        assert_eq!(keys, vec!["9|libtiff"]);
        let adv = &index.advisories("9|libtiff")[0];
        assert_eq!(adv.id, "CVE-2024-0001");
        assert_eq!(
            adv.summary,
            "libtiff: heap overflow (Red Hat: Will not fix)"
        );
        assert_eq!(adv.severity, Some(Severity::High));
        assert_eq!(adv.cwe, vec!["CWE-122".to_string()]);
        assert!(adv.cvss.is_some());
        assert_eq!(
            adv.ranges[0].events,
            vec![exfil_scan::vuln::Event::Introduced("0".into())]
        );
    }

    #[test]
    fn cpes_and_purls_are_read_strictly() {
        assert_eq!(
            rhel_major("cpe:/a:redhat:enterprise_linux:8::appstream").as_deref(),
            Some("8")
        );
        assert_eq!(rhel_major("cpe:/o:redhat:rhel_eus:9.4"), None);
        assert_eq!(rhel_major("cpe:/o:redhat:enterprise_linux:9.4"), None);
        assert_eq!(
            rpm_name("pkg:rpm/redhat/bash@5.1-1?arch=x86_64").as_deref(),
            Some("bash")
        );
        assert_eq!(rpm_name("pkg:oci/ubi9"), None);
        assert!(archive_name("csaf_vex_2026-12-13.tar.zst\n").is_ok());
        assert!(archive_name("../x.tar.zst").is_err());
    }

    #[test]
    fn an_archive_is_indexed_and_an_empty_one_is_refused() {
        let mut tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(VEX.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, "2024/cve-2024-0001.json", VEX.as_bytes())
            .unwrap();
        let bytes = tar.into_inner().unwrap();
        let zst = ruzstd::encoding::compress_to_vec(
            &bytes[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let index = index_from_archive(&zst[..]).unwrap();
        assert_eq!(index.entries(), 1);
        assert_eq!(index.by_package["9|libtiff"][0].id, "CVE-2024-0001");

        let empty = tar::Builder::new(Vec::new()).into_inner().unwrap();
        let zst = ruzstd::encoding::compress_to_vec(
            &empty[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        assert!(index_from_archive(&zst[..]).is_err());
    }
}
