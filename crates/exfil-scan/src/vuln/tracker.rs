//! What a distribution's own tracker knows that OSV doesn't: CVEs still open
//! (Red Hat's VEX, Debian's tracker) and issues with no CVE yet (Debian's
//! `TEMP-` entries). Red Hat has thousands of open CVEs per release, each
//! across dozens of packages, so an issue's text is kept once and a package
//! only names it.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use exfil_core::Severity;
use serde::{Deserialize, Serialize};

use super::{index_path, meta_path, Advisory, Ecosystem, Event, IndexMeta, Range, RangeKind};

/// The distributions exfil has tracker data for.
pub const SOURCES: [Ecosystem; 2] = [Ecosystem::RedHat, Ecosystem::Debian];

/// The dataset reference that builds a distribution's tracker data.
pub fn reference(source: Ecosystem) -> Option<&'static str> {
    match source {
        Ecosystem::RedHat => Some("redhat://vex"),
        Ecosystem::Debian => Some("debian://tracker"),
        _ => None,
    }
}

/// Where tracker data lives under the catalog, beside OSV's `osv/`.
pub fn tracker_dir(catalog: &Path) -> PathBuf {
    catalog.join("tracker")
}

/// The distribution whose tracker covers `eco`: Rocky and Alma rebuild RHEL's
/// sources, so what Red Hat hasn't fixed they haven't either, unless their own
/// OSV data says otherwise.
pub fn source_for(eco: Ecosystem) -> Option<Ecosystem> {
    match eco {
        Ecosystem::RedHat | Ecosystem::RockyLinux | Ecosystem::AlmaLinux => Some(Ecosystem::RedHat),
        Ecosystem::Debian => Some(Ecosystem::Debian),
        _ => None,
    }
}

/// The tracker's page for issue `id` of distribution family `eco`.
pub fn link(eco: Ecosystem, id: &str) -> Option<String> {
    match source_for(eco)? {
        Ecosystem::RedHat => Some(format!("https://access.redhat.com/security/cve/{id}")),
        Ecosystem::Debian => Some(format!("https://security-tracker.debian.org/tracker/{id}")),
        _ => None,
    }
}

/// Whether `id` is a tracker's own id rather than OSV's: a bare CVE, or a
/// Debian `TEMP-` issue.
pub fn is_tracker_id(id: &str) -> bool {
    id.starts_with("CVE-") || id.starts_with("TEMP-")
}

/// What a distribution says about an issue in a package.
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
    /// Fixed, in the entry's `fixed` version.
    Fixed,
}

impl State {
    /// The words the distribution uses.
    pub fn label(self) -> &'static str {
        match self {
            State::Affected => "Affected",
            State::FixDeferred => "Fix deferred",
            State::WillNotFix => "Will not fix",
            State::OutOfSupport => "Out of support scope",
            State::Fixed => "Fixed",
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

/// One issue's text, shared by every package it affects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerIssue {
    /// One-line title.
    #[serde(default)]
    pub title: String,
    /// The issue's overall rating, for packages without their own.
    #[serde(default)]
    pub severity: Option<Severity>,
    /// A CVSS vector.
    #[serde(default)]
    pub cvss: Option<String>,
    /// CWE ids.
    #[serde(default)]
    pub cwe: Vec<String>,
}

/// One package's issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerEntry {
    /// `CVE-…` or `TEMP-…`, a key of [`TrackerIndex::issues`].
    pub id: String,
    /// Where it stands.
    pub state: State,
    /// The version that fixed it, when there is one.
    #[serde(default)]
    pub fixed: Option<String>,
    /// The rating for this package, when it differs from the issue's.
    #[serde(default)]
    pub severity: Option<Severity>,
}

/// One distribution's tracker data, keyed like an OSV index
/// (`release|package`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerIndex {
    /// The distribution.
    pub ecosystem: Ecosystem,
    /// Issue id to its text.
    pub issues: HashMap<String, TrackerIssue>,
    /// Package key to its issues.
    pub by_package: HashMap<String, Vec<TrackerEntry>>,
}

impl TrackerIndex {
    /// An empty index for `ecosystem`.
    pub fn new(ecosystem: Ecosystem) -> Self {
        Self {
            ecosystem,
            issues: HashMap::new(),
            by_package: HashMap::new(),
        }
    }

    /// Number of package entries.
    pub fn entries(&self) -> usize {
        self.by_package.values().map(Vec::len).sum()
    }

    /// The issues of package `key` as advisories, so they match and group like
    /// any other.
    pub fn advisories(&self, key: &str) -> Vec<Advisory> {
        let Some(list) = self.by_package.get(key) else {
            return Vec::new();
        };
        let who = self.ecosystem.osv_name();
        list.iter()
            .map(|e| {
                let issue = self.issues.get(&e.id).cloned().unwrap_or_default();
                let mut status = match e.state {
                    State::Fixed => String::new(),
                    s => format!("{who}: {}", s.label()),
                };
                if !e.id.starts_with("CVE-") {
                    if !status.is_empty() {
                        status.push_str(", ");
                    }
                    status.push_str("no CVE assigned yet");
                }
                let summary = match (issue.title.is_empty(), status.is_empty()) {
                    (true, _) => status,
                    (false, true) => issue.title.clone(),
                    (false, false) => format!("{} ({status})", issue.title),
                };
                let mut events = vec![Event::Introduced("0".into())];
                if let Some(f) = &e.fixed {
                    events.push(Event::Fixed(f.clone()));
                }
                Advisory {
                    id: e.id.clone(),
                    aliases: if e.id.starts_with("CVE-") {
                        vec![e.id.clone()]
                    } else {
                        Vec::new()
                    },
                    summary,
                    severity: e.severity.or(issue.severity),
                    cvss: issue.cvss,
                    cwe: issue.cwe,
                    ranges: vec![Range {
                        kind: RangeKind::Ecosystem,
                        events,
                    }],
                    versions: Vec::new(),
                }
            })
            .collect()
    }
}

/// Write `index` and `meta` into `dir`, at the paths an OSV index of the same
/// ecosystem would use, each replaced whole.
pub fn write_tracker(dir: &Path, index: &TrackerIndex, meta: &IndexMeta) -> Result<()> {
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

/// Read `eco`'s tracker index from `dir`, or `None` when there isn't one.
pub fn read_tracker(dir: &Path, eco: Ecosystem) -> Result<Option<TrackerIndex>> {
    let path = index_path(dir, eco);
    if !path.exists() {
        return Ok(None);
    }
    let file = std::fs::File::open(&path).with_context(|| format!("open {}", path.display()))?;
    let reader = std::io::BufReader::new(flate2::read::GzDecoder::new(file));
    let index: TrackerIndex =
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
    use super::super::range::{affects, fixed_in};
    use super::*;

    fn meta() -> IndexMeta {
        IndexMeta {
            ecosystem: "x".into(),
            downloaded_unix: 1,
            advisories: 1,
        }
    }

    #[test]
    fn entries_come_back_as_advisories() {
        let dir = tempfile::tempdir().unwrap();
        let mut index = TrackerIndex::new(Ecosystem::RedHat);
        index.issues.insert(
            "CVE-2024-0001".into(),
            TrackerIssue {
                title: "libtiff: overflow".into(),
                severity: Some(Severity::Low),
                ..Default::default()
            },
        );
        index.by_package.insert(
            "9|libtiff".into(),
            vec![TrackerEntry {
                id: "CVE-2024-0001".into(),
                state: State::WillNotFix,
                fixed: None,
                severity: Some(Severity::High),
            }],
        );
        write_tracker(dir.path(), &index, &meta()).unwrap();
        let back = read_tracker(dir.path(), Ecosystem::RedHat)
            .unwrap()
            .unwrap();
        assert_eq!(back, index);
        assert!(read_tracker(dir.path(), Ecosystem::Debian)
            .unwrap()
            .is_none());

        let adv = back.advisories("9|libtiff");
        assert_eq!(adv[0].summary, "libtiff: overflow (Red Hat: Will not fix)");
        assert_eq!(adv[0].aliases, vec!["CVE-2024-0001".to_string()]);
        assert_eq!(adv[0].severity, Some(Severity::High));
        assert!(fixed_in(Ecosystem::RedHat, &adv[0], "1.0-1.el9").is_none());
        assert!(affects(Ecosystem::RedHat, &adv[0], "1.0-1.el9"));
    }

    #[test]
    fn a_temp_issue_says_it_has_no_cve_and_can_have_a_fix() {
        let mut index = TrackerIndex::new(Ecosystem::Debian);
        index.issues.insert(
            "TEMP-0000000-1E0E6D".into(),
            TrackerIssue {
                title: "aide: race".into(),
                ..Default::default()
            },
        );
        index.by_package.insert(
            "12|aide".into(),
            vec![TrackerEntry {
                id: "TEMP-0000000-1E0E6D".into(),
                state: State::Fixed,
                fixed: Some("0.18.3-1+deb12u5".into()),
                severity: None,
            }],
        );
        let adv = &index.advisories("12|aide")[0];
        assert_eq!(adv.summary, "aide: race (no CVE assigned yet)");
        assert!(adv.aliases.is_empty());
        assert!(affects(Ecosystem::Debian, adv, "0.18.3-1+deb12u4"));
        assert!(!affects(Ecosystem::Debian, adv, "0.18.3-1+deb12u5"));
        assert_eq!(
            fixed_in(Ecosystem::Debian, adv, "0.18.3-1+deb12u4").as_deref(),
            Some("0.18.3-1+deb12u5")
        );
        assert_eq!(
            link(Ecosystem::Debian, "TEMP-0000000-1E0E6D").as_deref(),
            Some("https://security-tracker.debian.org/tracker/TEMP-0000000-1E0E6D")
        );
        assert_eq!(link(Ecosystem::Ubuntu, "CVE-1"), None);
    }
}
