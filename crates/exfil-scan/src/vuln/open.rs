//! CVEs a distribution lists as open: affected, with no fix released. Red Hat
//! has thousands per release, each across dozens of packages, so a CVE's text
//! is kept once and a package only names it.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use exfil_core::Severity;
use serde::{Deserialize, Serialize};

use super::{index_path, meta_path, Advisory, Ecosystem, Event, IndexMeta, Range, RangeKind};

/// What a distribution says about an open CVE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    /// Affected, not yet triaged for a fix.
    Affected,
    /// A fix is planned, later.
    FixDeferred,
    /// No fix is planned.
    WillNotFix,
    /// The release is past the support that would fix it.
    OutOfSupport,
}

impl State {
    /// The words the distribution uses.
    pub fn label(self) -> &'static str {
        match self {
            State::Affected => "Affected",
            State::FixDeferred => "Fix deferred",
            State::WillNotFix => "Will not fix",
            State::OutOfSupport => "Out of support scope",
        }
    }

    /// Read Red Hat's remediation details; anything else counts as affected.
    pub fn from_label(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "fix deferred" => State::FixDeferred,
            "will not fix" => State::WillNotFix,
            "out of support scope" => State::OutOfSupport,
            _ => State::Affected,
        }
    }
}

/// One CVE's text, shared by every package it affects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCve {
    /// One-line title.
    #[serde(default)]
    pub title: String,
    /// The CVE's overall rating, for packages without their own.
    #[serde(default)]
    pub severity: Option<Severity>,
    /// A CVSS vector.
    #[serde(default)]
    pub cvss: Option<String>,
    /// CWE ids.
    #[serde(default)]
    pub cwe: Vec<String>,
}

/// One package's open CVE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEntry {
    /// The CVE id, a key of [`OpenIndex::cves`].
    pub cve: String,
    /// Where it stands.
    pub state: State,
    /// The rating for this package, when it differs from the CVE's.
    #[serde(default)]
    pub severity: Option<Severity>,
}

/// Every open CVE for one distribution, keyed like an OSV index
/// (`release|package`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenIndex {
    /// The distribution.
    pub ecosystem: Ecosystem,
    /// CVE id to its text.
    pub cves: HashMap<String, OpenCve>,
    /// Package key to its open CVEs.
    pub by_package: HashMap<String, Vec<OpenEntry>>,
}

impl OpenIndex {
    /// An empty index for `ecosystem`.
    pub fn new(ecosystem: Ecosystem) -> Self {
        Self {
            ecosystem,
            cves: HashMap::new(),
            by_package: HashMap::new(),
        }
    }

    /// Number of package entries.
    pub fn entries(&self) -> usize {
        self.by_package.values().map(Vec::len).sum()
    }

    /// The open CVEs of package `key` as advisories with no fix, so they
    /// match and group like any other.
    pub fn advisories(&self, key: &str) -> Vec<Advisory> {
        let Some(list) = self.by_package.get(key) else {
            return Vec::new();
        };
        list.iter()
            .map(|e| {
                let cve = self.cves.get(&e.cve).cloned().unwrap_or_default();
                let summary = if cve.title.is_empty() {
                    format!("{}: {}", self.ecosystem.osv_name(), e.state.label())
                } else {
                    format!(
                        "{} ({}: {})",
                        cve.title,
                        self.ecosystem.osv_name(),
                        e.state.label()
                    )
                };
                Advisory {
                    id: e.cve.clone(),
                    aliases: vec![e.cve.clone()],
                    summary,
                    severity: e.severity.or(cve.severity),
                    cvss: cve.cvss,
                    cwe: cve.cwe,
                    ranges: vec![Range {
                        kind: RangeKind::Ecosystem,
                        events: vec![Event::Introduced("0".into())],
                    }],
                    versions: Vec::new(),
                }
            })
            .collect()
    }
}

/// Write `index` and `meta` into `dir`, at the paths an OSV index of the same
/// ecosystem would use, each replaced whole.
pub fn write_open(dir: &Path, index: &OpenIndex, meta: &IndexMeta) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    serde_json::to_writer(&mut gz, index)?;
    gz.flush()?;
    let data = gz.finish()?;
    for (path, bytes) in [
        (index_path(dir, index.ecosystem), data),
        (
            meta_path(dir, index.ecosystem),
            serde_json::to_vec_pretty(meta)?,
        ),
    ] {
        let mut tmp = tempfile::NamedTempFile::new_in(dir).context("create a temp file")?;
        tmp.write_all(&bytes)?;
        tmp.persist(&path)
            .with_context(|| format!("write {}", path.display()))?;
    }
    Ok(())
}

/// Read the open-CVE index for `eco` from `dir`, or `None` when there isn't one.
pub fn read_open(dir: &Path, eco: Ecosystem) -> Result<Option<OpenIndex>> {
    let path = index_path(dir, eco);
    if !path.exists() {
        return Ok(None);
    }
    let file = std::fs::File::open(&path).with_context(|| format!("open {}", path.display()))?;
    let reader = std::io::BufReader::new(flate2::read::GzDecoder::new(file));
    let index: OpenIndex =
        serde_json::from_reader(reader).with_context(|| format!("parse {}", path.display()))?;
    anyhow::ensure!(
        index.ecosystem == eco,
        "{} holds {} data, not {}",
        path.display(),
        index.ecosystem.osv_name(),
        eco.osv_name()
    );
    Ok(Some(index))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_come_back_as_advisories_with_no_fix() {
        let dir = tempfile::tempdir().unwrap();
        let mut index = OpenIndex::new(Ecosystem::RedHat);
        index.cves.insert(
            "CVE-2024-0001".into(),
            OpenCve {
                title: "libtiff: overflow".into(),
                severity: Some(Severity::Low),
                ..Default::default()
            },
        );
        index.by_package.insert(
            "9|libtiff".into(),
            vec![OpenEntry {
                cve: "CVE-2024-0001".into(),
                state: State::WillNotFix,
                severity: Some(Severity::High),
            }],
        );
        let meta = IndexMeta {
            ecosystem: "Red Hat".into(),
            downloaded_unix: 1,
            advisories: 1,
        };
        write_open(dir.path(), &index, &meta).unwrap();
        let back = read_open(dir.path(), Ecosystem::RedHat).unwrap().unwrap();
        assert_eq!(back, index);
        assert!(read_open(dir.path(), Ecosystem::Debian).unwrap().is_none());

        let adv = back.advisories("9|libtiff");
        assert_eq!(adv.len(), 1);
        assert_eq!(adv[0].summary, "libtiff: overflow (Red Hat: Will not fix)");
        assert_eq!(adv[0].severity, Some(Severity::High));
        assert!(super::super::range::fixed_in(Ecosystem::RedHat, &adv[0], "1.0-1.el9").is_none());
        assert!(super::super::range::affects(
            Ecosystem::RedHat,
            &adv[0],
            "1.0-1.el9"
        ));
    }
}
