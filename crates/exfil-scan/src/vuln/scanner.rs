//! The scanner: lockfiles in, known-vulnerability findings out.
//!
//! Each ecosystem's index is loaded the first time a lockfile of that
//! ecosystem is seen, once per scan, and shared across the scan's threads. A
//! scan of a tree without lockfiles never touches an index.
//!
//! When an index is missing or unreadable, the lockfile gets one Info finding
//! saying so. It is an ordinary stored finding so it survives incremental
//! rescans, shows in every report, and lets `--fail-on` refuse to call
//! unchecked dependencies clean.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::Result;
use exfil_core::{AdvisoryRef, EpssScore, KnownExploited, Match, Severity, Snippet};

use super::os::{self, DbKind, OsPackage, OsRelease};
use super::threat::{threat_dir, ThreatIntel};
use super::tracker::{self, TrackerIndex};
use super::{lockfile, os_key, range, read_index, Advisory, Ecosystem, Index, Package};
use crate::{purl, Scanner};

/// Rule for a dependency version an advisory affects.
pub const RULE_VULNERABLE: &str = "vulnerable-dependency";
/// Rule for a known-malicious package (OSV `MAL-` advisories).
pub const RULE_MALWARE: &str = "supply-chain-known-malware";
/// Rule for a lockfile that could not be checked: no data for its ecosystem.
pub const RULE_DATA_MISSING: &str = "vulnerability-data-missing";

/// Rule for a lockfile that was not, or not fully, checked: it would not
/// parse, or some versions were not recognised.
pub const RULE_INCOMPLETE: &str = "dependency-check-incomplete";
/// Rule for an image whose OS packages could not be checked at all
/// (unrecognised distribution, unsupported package database).
pub const RULE_OS_UNCHECKED: &str = "os-packages-not-checked";

/// Longest advisory summary carried into a snippet.
const SUMMARY_CHARS: usize = 80;

/// One ecosystem's index as loaded: present, never downloaded, or broken.
type Loaded = std::result::Result<Option<Arc<Index>>, String>;

/// Matches lockfiles against the local OSV index.
pub struct VulnScanner {
    dir: PathBuf,
    // One cache slot per ecosystem, indexed by its position in `ALL`, so the
    // array must stay the same length as `ALL` (a new ecosystem grows both).
    loaded: [OnceLock<Loaded>; Ecosystem::ALL.len()],
    /// CVE → severity, per ecosystem, for advisories that rate themselves:
    /// lets an unrated advisory (a DSA, an RLSA) borrow its CVE's rating.
    rated: [OnceLock<HashMap<String, Severity>>; Ecosystem::ALL.len()],
    ignore_unfixed: bool,
    /// Where KEV and EPSS live (`threat/` beside the OSV index).
    threat_dir: PathBuf,
    /// KEV and EPSS, loaded on the first finding that needs them.
    threat: OnceLock<ThreatIntel>,
    /// Versions registries list, for requirements a lockfile doesn't pin.
    versions: Arc<crate::versions::Cache>,
    /// Where distribution tracker data lives (`tracker/` beside the OSV index).
    tracker_dir: PathBuf,
    /// Each distribution's tracker data, loaded on its first image, one slot
    /// per ecosystem like `loaded`.
    trackers: [OnceLock<Option<Arc<TrackerIndex>>>; Ecosystem::ALL.len()],
}

impl VulnScanner {
    /// A scanner reading indexes from `index_dir` (the catalog's `osv/`).
    pub fn new(index_dir: PathBuf) -> Self {
        let threat_dir = match index_dir.parent() {
            Some(catalog) => threat_dir(catalog),
            None => index_dir.join("threat"),
        };
        let versions = index_dir
            .parent()
            .map(crate::versions::Cache::load)
            .unwrap_or_default();
        let tracker_dir = match index_dir.parent() {
            Some(catalog) => super::tracker::tracker_dir(catalog),
            None => index_dir.join("tracker"),
        };
        Self {
            tracker_dir,
            trackers: Default::default(),
            versions: Arc::new(versions),
            dir: index_dir,
            loaded: Default::default(),
            rated: Default::default(),
            ignore_unfixed: false,
            threat_dir,
            threat: OnceLock::new(),
        }
    }

    /// The versions cache this scanner resolves NuGet requirements with.
    pub fn versions(&self) -> Arc<crate::versions::Cache> {
        self.versions.clone()
    }

    /// Read KEV and EPSS from `dir` instead of `threat/` beside the index.
    pub fn with_threat_dir(mut self, dir: PathBuf) -> Self {
        self.threat_dir = dir;
        self
    }

    /// KEV and EPSS. Unreadable files count as absent: they only annotate
    /// findings, so they must never stop a scan from reporting them.
    fn threat(&self) -> &ThreatIntel {
        self.threat
            .get_or_init(|| ThreatIntel::load(&self.threat_dir).unwrap_or_default())
    }

    /// What KEV and EPSS know about the CVEs a group names: KEV's entry, and
    /// the highest EPSS score.
    fn exploit(&self, g: &Group<'_>) -> (Option<KnownExploited>, Option<EpssScore>) {
        let intel = self.threat();
        if intel.is_empty() {
            return (None, None);
        }
        let cves = exploit_cves(g);
        let kev = cves
            .iter()
            .find_map(|c| intel.kev(c))
            .map(|k| KnownExploited {
                since: k.date_added.clone(),
                ransomware: k.ransomware,
            });
        let epss = cves
            .iter()
            .filter_map(|c| intel.epss(c))
            .max_by(|a, b| a.score.total_cmp(&b.score))
            .map(|e| EpssScore {
                score: e.score,
                percentile: e.percentile,
            });
        (kev, epss)
    }

    /// Snippet suffix for what [`exploit`](Self::exploit) found (KEV listing,
    /// EPSS score), or empty when KEV and EPSS know none of the group's CVEs.
    fn exploit_note(kev: Option<&KnownExploited>, epss: Option<&EpssScore>) -> String {
        let mut note = String::new();
        if let Some(kev) = kev {
            let ransomware = if kev.ransomware { ", ransomware" } else { "" };
            note.push_str(&format!(
                " — known exploited (CISA KEV since {}{ransomware})",
                kev.since
            ));
        }
        if let Some(e) = epss {
            note.push_str(" — ");
            note.push_str(&epss_text(e.score, e.percentile));
        }
        note
    }

    /// Leave out vulnerabilities with no fixed version yet (`--ignore-unfixed`).
    pub fn with_ignore_unfixed(mut self, on: bool) -> Self {
        self.ignore_unfixed = on;
        self
    }
}

/// The CVEs whose KEV and EPSS entries describe a group's finding.
///
/// A finding is about its own CVE: an advisory naming several (an RHSA) is one
/// finding per CVE, and KEV listing one of them says nothing about the others.
/// Only a group with no CVE alias (a distribution tracker's `CVE-…` advisory
/// id) looks further.
fn exploit_cves<'g>(g: &'g Group<'_>) -> Vec<&'g str> {
    let mut cves: Vec<&str> = g.cve.as_deref().into_iter().collect();
    if cves.is_empty() {
        for adv in &g.advisories {
            for id in std::iter::once(&adv.id).chain(&adv.aliases) {
                if id.starts_with("CVE-") && !cves.contains(&id.as_str()) {
                    cves.push(id);
                }
            }
        }
    }
    cves
}

/// `EPSS 3.1% (91st percentile)`. Most scores are well under 1%, so the
/// precision grows as the score shrinks rather than rounding them to zero.
fn epss_text(score: f32, percentile: f32) -> String {
    let pct = score * 100.0;
    let score = if pct >= 10.0 {
        format!("{pct:.0}%")
    } else if pct >= 1.0 {
        format!("{pct:.1}%")
    } else {
        format!("{pct:.2}%")
    };
    let n = (percentile * 100.0).round() as u32;
    let suffix = match (n % 10, n % 100) {
        (_, 11..=13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("EPSS {score} ({n}{suffix} percentile)")
}

/// Advisories affecting one package that describe the same vulnerability:
/// they share a CVE id (a GHSA and a RUSTSEC, a DSA and a DEBIAN-CVE), so
/// they are one finding. An advisory with no CVE is its own group.
struct Group<'a> {
    cve: Option<String>,
    advisories: Vec<&'a Advisory>,
    /// The highest fixed version among the members: the one that clears all.
    fix: Option<String>,
}

/// The first CVE id an advisory names.
fn cve_of(adv: &Advisory) -> Option<String> {
    adv.aliases.iter().find(|a| a.starts_with("CVE-")).cloned()
}

/// Group `hits` (affecting advisories with their fixed version) by CVE, in
/// first-seen order. An advisory naming several CVEs (an RHSA, a DSA) joins
/// the group of each; one naming none is a group of its own.
fn group_by_cve<'a>(eco: Ecosystem, hits: Vec<(&'a Advisory, Option<String>)>) -> Vec<Group<'a>> {
    let mut groups: Vec<Group<'a>> = Vec::new();
    for (adv, fix) in hits {
        let mut cves: Vec<Option<String>> = Vec::new();
        for a in adv.aliases.iter().filter(|a| a.starts_with("CVE-")) {
            if !cves.iter().any(|c| c.as_deref() == Some(a.as_str())) {
                cves.push(Some(a.clone()));
            }
        }
        if cves.is_empty() {
            cves.push(None);
        }
        for cve in cves {
            let slot = cve
                .as_ref()
                .and_then(|c| groups.iter().position(|g| g.cve.as_ref() == Some(c)));
            let g = match slot {
                Some(k) => &mut groups[k],
                None => {
                    groups.push(Group {
                        cve,
                        advisories: Vec::new(),
                        fix: None,
                    });
                    groups.last_mut().expect("just pushed")
                }
            };
            g.advisories.push(adv);
            if let Some(f) = &fix {
                let higher = match &g.fix {
                    None => true,
                    Some(cur) => {
                        crate::vuln::version::compare(eco, f, cur)
                            == Some(std::cmp::Ordering::Greater)
                    }
                };
                if higher {
                    g.fix = Some(f.clone());
                }
            }
        }
    }
    groups
}

/// A group's severity: the first member's own label, else the first CVSS
/// score among members, else Medium.
fn group_severity(g: &Group<'_>) -> Severity {
    group_rating(g).unwrap_or(Severity::Medium)
}

/// A group's own rating, if any member has one (label, then CVSS).
fn group_rating(g: &Group<'_>) -> Option<Severity> {
    g.advisories.iter().find_map(|a| a.severity).or_else(|| {
        g.advisories
            .iter()
            .find_map(|a| a.cvss.as_deref().and_then(cvss_score))
            .map(score_severity)
    })
}

/// The command that upgrades OS package `name` on `eco`'s distributions.
fn os_fix_command(eco: Ecosystem, name: &str, version: &str) -> String {
    match eco {
        Ecosystem::Debian | Ecosystem::Ubuntu => format!("apt-get install --only-upgrade {name}"),
        Ecosystem::Alpine => format!("apk upgrade {name}"),
        // RHEL and CentOS 7 and older have yum, not dnf.
        _ if [".el5", ".el6", ".el7"]
            .iter()
            .any(|el| version.contains(el)) =>
        {
            format!("yum update {name}")
        }
        _ => format!("dnf upgrade {name}"),
    }
}

/// Severity for an advisory: its own label, else its CVSS score, else Medium.
pub fn severity_of(adv: &Advisory) -> Severity {
    if let Some(s) = adv.severity {
        return s;
    }
    adv.cvss
        .as_deref()
        .and_then(cvss_score)
        .map_or(Severity::Medium, score_severity)
}

/// The severity band of a CVSS base score.
fn score_severity(score: f64) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        s if s > 0.0 => Severity::Low,
        _ => Severity::Info,
    }
}

/// Base score of a CVSS v3.x or v4.0 vector.
fn cvss_score(vector: &str) -> Option<f64> {
    if vector.starts_with("CVSS:4") {
        let v: cvss::v4::Vector = vector.parse().ok()?;
        Some(v.score().value())
    } else {
        let v: cvss::v3::Vector = vector.parse().ok()?;
        Some(v.base_score().value())
    }
}

impl VulnScanner {
    /// The index for `eco`, loading it on first use.
    fn index(&self, eco: Ecosystem) -> &Loaded {
        let slot = Ecosystem::ALL.iter().position(|e| *e == eco).unwrap_or(0);
        self.loaded[slot].get_or_init(|| match read_index(&self.dir, eco) {
            Ok(found) => Ok(found.map(|(index, _meta)| Arc::new(index))),
            Err(e) => Err(format!("{e:#}")),
        })
    }

    /// The tracker data that covers `eco`'s packages, if any is installed.
    /// Missing or unreadable data just means fewer findings: it only adds
    /// what OSV can't carry.
    fn tracker_for(&self, eco: Ecosystem) -> Option<Arc<TrackerIndex>> {
        let source = tracker::source_for(eco)?;
        let slot = Ecosystem::ALL.iter().position(|e| *e == source)?;
        self.trackers[slot]
            .get_or_init(|| {
                tracker::read_tracker(&self.tracker_dir, source)
                    .ok()
                    .flatten()
                    .map(Arc::new)
            })
            .clone()
    }

    /// The Info finding for a lockfile that could not be checked.
    fn missing(path: &Path, eco: Ecosystem, why: String) -> Match {
        Match {
            rule: RULE_DATA_MISSING.into(),
            path: path.to_string_lossy().into_owned(),
            line: 1,
            col: 1,
            snippet: Snippet::describe(format!(
                "{why} — run: exfil dataset update {}",
                eco.update_ref()
            )),
            severity: Some(Severity::Info),
            ..Default::default()
        }
    }

    /// The Info finding for a lockfile that was not fully checked.
    fn incomplete(path: &Path, text: String) -> Match {
        Match {
            rule: RULE_INCOMPLETE.into(),
            path: path.to_string_lossy().into_owned(),
            line: 1,
            col: 1,
            snippet: Snippet::describe(text),
            severity: Some(Severity::Info),
            ..Default::default()
        }
    }

    /// The finding for a known-malicious package.
    fn malware(path: &Path, eco: Ecosystem, pkg: &Package, adv: &Advisory) -> Match {
        let link = format!("https://osv.dev/vulnerability/{}", adv.id);
        Match {
            rule: RULE_MALWARE.into(),
            path: path.to_string_lossy().into_owned(),
            line: pkg.line,
            col: 1,
            snippet: Snippet::describe(format!(
                "{}@{} — {}: known malicious package — remove it — {link}",
                pkg.name, pkg.version, adv.id
            )),
            severity: Some(Severity::Critical),
            cwe: Some("CWE-506".into()),
            cve: Some(adv.id.clone()),
            package: Some(purl::package(eco, &pkg.name, &pkg.version)),
            advisory: Some(AdvisoryRef {
                id: adv.id.clone(),
                fixed: None,
            }),
            ..Default::default()
        }
    }

    /// `<ids> (<CVE>)[: <summary>]` for a group: every advisory id, the CVE,
    /// and the first member's summary that has one, cut to a line.
    fn describe_group(g: &Group<'_>) -> String {
        let ids = g
            .advisories
            .iter()
            .map(|a| a.id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let ids = match &g.cve {
            Some(c) if !g.advisories.iter().any(|a| &a.id == c) => format!("{ids} ({c})"),
            _ => ids,
        };
        let full = g
            .advisories
            .iter()
            .map(|a| a.summary.as_str())
            .find(|s| !s.is_empty())
            .unwrap_or("");
        let mut summary: String = full.chars().take(SUMMARY_CHARS).collect();
        if full.chars().count() > SUMMARY_CHARS {
            summary.push('…');
        }
        if summary.is_empty() {
            ids
        } else {
            format!("{ids}: {summary}")
        }
    }

    /// The advisory a group is reported under, and its fix.
    fn advisory(g: &Group<'_>) -> AdvisoryRef {
        AdvisoryRef {
            id: g.advisories[0].id.clone(),
            fixed: g.fix.clone(),
        }
    }

    /// The finding for one vulnerability (a group of advisories sharing a
    /// CVE) affecting one lockfile package.
    fn finding(&self, path: &Path, eco: Ecosystem, pkg: &Package, g: &Group<'_>) -> Match {
        let link = format!("https://osv.dev/vulnerability/{}", g.advisories[0].id);
        let remedy = match &g.fix {
            Some(v) => format!(
                "fix: upgrade to {v} ({})",
                lockfile::kind_for(path).map_or_else(
                    || format!("pip install {}=={v}", pkg.name),
                    |k| (k.fix)(&pkg.name, v),
                )
            ),
            None => "no fix available".to_string(),
        };
        let (kev, epss) = self.exploit(g);
        let text = format!(
            "{}@{} — {}{} — {remedy} — {link}",
            pkg.name,
            pkg.version,
            Self::describe_group(g),
            Self::exploit_note(kev.as_ref(), epss.as_ref())
        );
        Match {
            rule: RULE_VULNERABLE.into(),
            path: path.to_string_lossy().into_owned(),
            line: pkg.line,
            col: 1,
            snippet: Snippet::describe(text),
            severity: Some(group_severity(g)),
            cwe: g.advisories.iter().find_map(|a| a.cwe.first().cloned()),
            cve: Some(g.cve.clone().unwrap_or_else(|| g.advisories[0].id.clone())),
            known_exploited: kev,
            epss,
            package: Some(purl::package(eco, &pkg.name, &pkg.version)),
            advisory: Some(Self::advisory(g)),
            ..Default::default()
        }
    }
}

impl VulnScanner {
    /// CVE → rating across `eco`'s whole index, built on first use.
    fn ratings(&self, eco: Ecosystem) -> &HashMap<String, Severity> {
        let slot = Ecosystem::ALL.iter().position(|e| *e == eco).unwrap_or(0);
        self.rated[slot].get_or_init(|| {
            let mut out = HashMap::new();
            if let Ok(Some(index)) = self.index(eco) {
                for adv in index.by_package.values().flatten() {
                    let rating = adv
                        .severity
                        .or_else(|| adv.cvss.as_deref().and_then(cvss_score).map(score_severity));
                    if let (Some(cve), Some(r)) = (cve_of(adv), rating) {
                        out.entry(cve).or_insert(r);
                    }
                }
            }
            out
        })
    }

    /// Check an image's OS package database at `db_path` (a finding path).
    /// `release` is the image's distribution, or why it could not be told.
    pub fn scan_os(
        &self,
        db_path: &str,
        kind: DbKind,
        release: std::result::Result<&OsRelease, &str>,
        content: &[u8],
    ) -> Vec<Match> {
        let path = Path::new(db_path);
        let release = match release {
            Ok(r) => r,
            Err(why) => {
                return vec![Self::os_unchecked(path, why)];
            }
        };
        let packages = match os::parse(kind, content) {
            Ok(p) => p,
            Err(e) => return vec![Self::os_unchecked(path, &format!("{e:#}"))],
        };
        self.match_os(db_path, release, &packages)
    }

    /// The Info finding for an image whose OS packages were not checked.
    fn os_unchecked(path: &Path, why: &str) -> Match {
        Match {
            rule: RULE_OS_UNCHECKED.into(),
            path: path.to_string_lossy().into_owned(),
            line: 1,
            col: 1,
            snippet: Snippet::describe(format!(
                "OS packages not checked for vulnerabilities: {why}"
            )),
            severity: Some(Severity::Info),
            ..Default::default()
        }
    }

    /// Match already-parsed OS `packages` of `release` against its index.
    pub fn match_os(
        &self,
        db_path: &str,
        release: &OsRelease,
        packages: &[OsPackage],
    ) -> Vec<Match> {
        let path = Path::new(db_path);
        let eco = release.eco;
        let index = match self.index(eco) {
            Ok(Some(index)) => index,
            Ok(None) => {
                let why = format!("no {} vulnerability data", eco.osv_name());
                return vec![Self::missing(path, eco, why)];
            }
            Err(e) => {
                let why = format!("{} vulnerability data unreadable ({e})", eco.osv_name());
                return vec![Self::missing(path, eco, why)];
            }
        };
        // Debian, Ubuntu and Alpine publish per source package. The rpm
        // distributions mix: Red Hat lists binary packages, Rocky and Alma
        // mostly the source package, some the binary, some both. An rpm
        // package is looked up under both names, each advisory once; its
        // source and binary share one version.
        let by_source = matches!(
            eco,
            Ecosystem::Debian | Ecosystem::Ubuntu | Ecosystem::Alpine
        );
        let tracked = self.tracker_for(eco);
        let mut out = Vec::new();
        for pkg in packages {
            let (names, version) = if by_source {
                (vec![&pkg.source], &pkg.source_version)
            } else if pkg.source.is_empty() || pkg.source == pkg.name {
                (vec![&pkg.name], &pkg.version)
            } else {
                (vec![&pkg.name, &pkg.source], &pkg.version)
            };
            let extra: Vec<Advisory> = match &tracked {
                Some(t) => names
                    .iter()
                    .flat_map(|n| t.advisories(&os_key(&release.release, n)))
                    .collect(),
                None => Vec::new(),
            };
            let mut seen = std::collections::HashSet::new();
            let mut advisories: Vec<&Advisory> = names
                .iter()
                .filter_map(|n| index.by_package.get(&os_key(&release.release, n)))
                .flatten()
                .filter(|a| seen.insert(a.id.as_str()))
                .collect();
            if !extra.is_empty() {
                // OSV's data for this package wins over the tracker's: an issue
                // it has is fixed there, so a "no fix" entry is out of date.
                let known: std::collections::HashSet<&str> = advisories
                    .iter()
                    .flat_map(|a| std::iter::once(&a.id).chain(&a.aliases))
                    .map(String::as_str)
                    .collect();
                let added: Vec<&Advisory> = extra
                    .iter()
                    .filter(|a| !known.contains(a.id.as_str()))
                    .filter(|a| seen.insert(a.id.as_str()))
                    .collect();
                advisories.extend(added);
            }
            if advisories.is_empty() {
                continue;
            }
            let hits = advisories
                .into_iter()
                .filter(|a| range::affects(eco, a, version))
                .map(|a| (a, range::fixed_in(eco, a, version)))
                .collect();
            for g in group_by_cve(eco, hits) {
                if self.ignore_unfixed && g.fix.is_none() {
                    continue;
                }
                out.push(self.os_finding(path, eco, pkg, &g));
            }
        }
        out
    }

    /// The severity of an OS group: its own rating, else one borrowed from
    /// another advisory for the same CVE (the same distribution; Rocky and
    /// Alma also from Red Hat, which they rebuild), else Medium.
    fn os_severity(&self, eco: Ecosystem, g: &Group<'_>) -> Severity {
        if let Some(r) = group_rating(g) {
            return r;
        }
        let Some(cve) = &g.cve else {
            return Severity::Medium;
        };
        let mut sources = vec![eco];
        if matches!(eco, Ecosystem::RockyLinux | Ecosystem::AlmaLinux) {
            sources.push(Ecosystem::RedHat);
        }
        sources
            .into_iter()
            .find_map(|e| self.ratings(e).get(cve).copied())
            .unwrap_or(Severity::Medium)
    }

    fn os_finding(&self, path: &Path, eco: Ecosystem, pkg: &OsPackage, g: &Group<'_>) -> Match {
        // Tracker issues are filed under a bare CVE or TEMP id; OSV's never are.
        let id = &g.advisories[0].id;
        let link = tracker::is_tracker_id(id)
            .then(|| tracker::link(eco, id))
            .flatten()
            .unwrap_or_else(|| format!("https://osv.dev/vulnerability/{id}"));
        let remedy = match &g.fix {
            Some(v) => format!(
                "fix: upgrade to {v} ({})",
                os_fix_command(eco, &pkg.name, &pkg.version)
            ),
            None => "no fix released yet".to_string(),
        };
        let source = if pkg.source != pkg.name {
            format!(" (source {})", pkg.source)
        } else {
            String::new()
        };
        let (kev, epss) = self.exploit(g);
        let text = format!(
            "{} {}{source} — {}{} — {remedy} — {link}",
            pkg.name,
            pkg.version,
            Self::describe_group(g),
            Self::exploit_note(kev.as_ref(), epss.as_ref())
        );
        Match {
            rule: RULE_VULNERABLE.into(),
            path: path.to_string_lossy().into_owned(),
            line: pkg.line.max(1),
            col: 1,
            snippet: Snippet::describe(text),
            severity: Some(self.os_severity(eco, g)),
            cwe: g.advisories.iter().find_map(|a| a.cwe.first().cloned()),
            cve: Some(g.cve.clone().unwrap_or_else(|| g.advisories[0].id.clone())),
            known_exploited: kev,
            epss,
            package: Some(purl::package(eco, &pkg.name, &pkg.version)),
            advisory: Some(Self::advisory(g)),
            ..Default::default()
        }
    }
}

impl Scanner for VulnScanner {
    fn name(&self) -> &str {
        "vuln"
    }

    fn applies(&self, path: &Path) -> bool {
        lockfile::detect(path).is_some()
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        let Some(eco) = lockfile::detect(path) else {
            return Ok(Vec::new());
        };
        let index = match self.index(eco) {
            Ok(Some(index)) => index,
            Ok(None) => {
                let why = format!("no {} vulnerability data", eco.osv_name());
                return Ok(vec![Self::missing(path, eco, why)]);
            }
            Err(e) => {
                let why = format!("{} vulnerability data unreadable ({e})", eco.osv_name());
                return Ok(vec![Self::missing(path, eco, why)]);
            }
        };
        let text = String::from_utf8_lossy(content);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        // A lockfile that will not parse is reported, not raised: an error
        // here would abort the file's whole pipeline run and discard what the
        // other scanners (secrets in a `resolved` URL, say) found in it.
        let parsed = match lockfile::parse_resolved(eco, path, text, &self.versions) {
            Ok(p) => p,
            Err(e) => {
                return Ok(vec![Self::incomplete(
                    path,
                    format!("lockfile not checked for vulnerabilities: {e:#}"),
                )])
            }
        };
        let mut out = Vec::new();
        if !parsed.unparsed.is_empty() {
            let n = parsed.unparsed.len();
            let mut shown = parsed
                .unparsed
                .iter()
                .take(5)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            if n > 5 {
                shown.push_str(&format!(", \u{2026} and {} more", n - 5));
            }
            out.push(Self::incomplete(
                path,
                format!(
                    "{n} {} not checked for vulnerabilities (version not recognised): {shown}",
                    if n == 1 { "dependency" } else { "dependencies" }
                ),
            ));
        }
        for pkg in &parsed.packages {
            let Some(advisories) = index.by_package.get(&eco.normalize(&pkg.name)) else {
                continue;
            };
            let mut hits = Vec::new();
            for adv in advisories {
                if !range::affects(eco, adv, &pkg.version) {
                    continue;
                }
                if adv.id.starts_with("MAL-") {
                    out.push(Self::malware(path, eco, pkg, adv));
                } else {
                    hits.push((adv, range::fixed_in(eco, adv, &pkg.version)));
                }
            }
            for g in group_by_cve(eco, hits) {
                if self.ignore_unfixed && g.fix.is_none() {
                    continue;
                }
                out.push(self.finding(path, eco, pkg, &g));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vuln::os::{DbKind, OsPackage, OsRelease};
    use crate::vuln::{write_index, Event, IndexMeta, Range, RangeKind};
    use std::collections::HashMap;

    const LOCK_AT: &str = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "app" },
    "node_modules/lodash": {
      "version": "VERSION"
    }
  }
}"#;

    fn lock(version: &str) -> String {
        LOCK_AT.replace("VERSION", version)
    }

    fn lodash_advisory(fixed: Option<&str>) -> Advisory {
        let mut events = vec![Event::Introduced("0".into())];
        if let Some(f) = fixed {
            events.push(Event::Fixed(f.into()));
        }
        Advisory {
            id: "GHSA-p6mc-m468-83gw".into(),
            aliases: vec!["CVE-2020-8203".into()],
            summary: "Prototype Pollution in lodash".into(),
            severity: Some(Severity::High),
            cvss: None,
            cwe: vec!["CWE-1321".into()],
            ranges: vec![Range {
                kind: RangeKind::Semver,
                events,
            }],
            versions: vec![],
        }
    }

    fn scanner_with(advs: Vec<Advisory>) -> (tempfile::TempDir, VulnScanner) {
        let dir = tempfile::tempdir().unwrap();
        let index = Index {
            ecosystem: Ecosystem::Npm,
            by_package: HashMap::from([("lodash".to_string(), advs)]),
        };
        let meta = IndexMeta {
            ecosystem: "npm".into(),
            downloaded_unix: 1,
            advisories: 1,
        };
        // `osv/` inside the temp dir, so the `threat/` beside it is ours too.
        write_index(&dir.path().join("osv"), &index, &meta).unwrap();
        let s = VulnScanner::new(dir.path().join("osv"));
        (dir, s)
    }

    fn threat_meta() -> crate::vuln::threat::ThreatMeta {
        crate::vuln::threat::ThreatMeta {
            source: "test".into(),
            version: "v".into(),
            downloaded_unix: 1,
            records: 1,
        }
    }

    fn with_kev(dir: &Path, cve: &str) {
        let entry = crate::vuln::threat::KevEntry {
            cve: cve.into(),
            date_added: "2021-12-10".into(),
            due_date: "2021-12-24".into(),
            ransomware: true,
            name: "x".into(),
        };
        crate::vuln::threat::write_kev(&dir.join("threat"), &[entry], &threat_meta()).unwrap();
    }

    fn with_epss(dir: &Path, cve: &str) {
        let scores = HashMap::from([(
            cve.to_string(),
            crate::vuln::threat::Epss {
                score: 0.94,
                percentile: 0.971,
            },
        )]);
        crate::vuln::threat::write_epss(&dir.join("threat"), &scores, &threat_meta()).unwrap();
    }

    #[test]
    fn a_known_exploited_cve_is_marked() {
        let (d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        with_kev(d.path(), "CVE-2020-8203");
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert_eq!(
            m[0].snippet.as_str(),
            "lodash@4.17.15 — GHSA-p6mc-m468-83gw (CVE-2020-8203): Prototype Pollution in lodash \
             — known exploited (CISA KEV since 2021-12-10, ransomware) \
             — fix: upgrade to 4.17.19 (npm install lodash@4.17.19) \
             — https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw"
        );
        // Shown beside the rating, never changing it.
        assert_eq!(m[0].severity, Some(Severity::High));
    }

    #[test]
    fn kev_and_epss_are_fields_on_the_finding() {
        let (d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        with_kev(d.path(), "CVE-2020-8203");
        with_epss(d.path(), "CVE-2020-8203");
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert_eq!(
            m[0].known_exploited,
            Some(exfil_core::KnownExploited {
                since: "2021-12-10".into(),
                ransomware: true
            })
        );
        assert_eq!(
            m[0].epss,
            Some(exfil_core::EpssScore {
                score: 0.94,
                percentile: 0.971
            })
        );

        // KEV listing another CVE says nothing about this one.
        let (d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        with_kev(d.path(), "CVE-1999-0001");
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert!(m[0].known_exploited.is_none());
        assert!(m[0].epss.is_none());
    }

    #[test]
    fn epss_is_shown() {
        let (d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        with_epss(d.path(), "CVE-2020-8203");
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert!(
            m[0].snippet
                .as_str()
                .contains("Prototype Pollution in lodash — EPSS 94% (97th percentile) — fix:"),
            "{}",
            m[0].snippet.as_str()
        );
    }

    #[test]
    fn a_small_epss_score_is_not_rounded_to_zero() {
        assert_eq!(epss_text(0.00043, 0.121), "EPSS 0.04% (12th percentile)");
        assert_eq!(epss_text(0.0312, 0.912), "EPSS 3.1% (91st percentile)");
        assert_eq!(epss_text(0.5, 0.022), "EPSS 50% (2nd percentile)");
        assert_eq!(epss_text(0.2, 0.033), "EPSS 20% (3rd percentile)");
        assert_eq!(epss_text(0.2, 0.113), "EPSS 20% (11th percentile)");
        assert_eq!(epss_text(0.2, 0.0), "EPSS 20% (0th percentile)");
    }

    #[test]
    fn kev_is_found_through_an_alias() {
        // The advisory is a GHSA; its CVE is only an alias.
        let (d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        with_kev(d.path(), "CVE-2020-8203");
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert!(m[0].snippet.as_str().contains("known exploited"));
    }

    #[test]
    fn kev_is_found_through_an_advisory_id() {
        // Distribution trackers name advisories by their CVE, with no alias.
        let mut adv = lodash_advisory(Some("4.17.19"));
        adv.id = "CVE-2020-8203".into();
        adv.aliases.clear();
        let (d, s) = scanner_with(vec![adv]);
        with_kev(d.path(), "CVE-2020-8203");
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert!(
            m[0].snippet.as_str().contains("known exploited"),
            "{}",
            m[0].snippet.as_str()
        );
    }

    #[test]
    fn kev_marks_only_the_finding_for_its_own_cve() {
        // One advisory (an RHSA, say) naming two CVEs is two findings; KEV
        // listing one of them says nothing about the other.
        let mut adv = lodash_advisory(Some("4.17.19"));
        adv.aliases = vec!["CVE-2020-8203".into(), "CVE-2099-0001".into()];
        let (d, s) = scanner_with(vec![adv]);
        with_kev(d.path(), "CVE-2020-8203");
        with_epss(d.path(), "CVE-2020-8203");
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        let other = m
            .iter()
            .find(|f| f.cve.as_deref() == Some("CVE-2099-0001"))
            .expect("a finding for the second CVE");
        assert!(
            !other.snippet.as_str().contains("known exploited"),
            "{}",
            other.snippet.as_str()
        );
        assert!(
            !other.snippet.as_str().contains("EPSS"),
            "{}",
            other.snippet.as_str()
        );
        let own = m
            .iter()
            .find(|f| f.cve.as_deref() == Some("CVE-2020-8203"))
            .expect("a finding for the first CVE");
        assert!(own.snippet.as_str().contains("known exploited"));
    }

    #[test]
    fn without_threat_data_findings_are_unchanged() {
        let (_d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert!(!m[0].snippet.as_str().contains("known exploited"));
        assert!(!m[0].snippet.as_str().contains("EPSS"));
    }

    fn scan(s: &VulnScanner, path: &str, content: &str) -> Vec<Match> {
        s.scan(Path::new(path), content.as_bytes()).unwrap()
    }

    #[test]
    fn a_vulnerable_version_is_reported_with_how_to_fix_it() {
        let (_d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        let m = scan(&s, "app/package-lock.json", &lock("4.17.15"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, RULE_VULNERABLE);
        assert_eq!(m[0].severity, Some(Severity::High));
        assert_eq!(m[0].cve.as_deref(), Some("CVE-2020-8203"));
        assert_eq!(m[0].cwe.as_deref(), Some("CWE-1321"));
        assert_eq!(m[0].line, 5);
        assert_eq!(
            m[0].snippet.as_str(),
            "lodash@4.17.15 — GHSA-p6mc-m468-83gw (CVE-2020-8203): Prototype Pollution in lodash \
             — fix: upgrade to 4.17.19 (npm install lodash@4.17.19) \
             — https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw"
        );
        let pkg = m[0].package.as_ref().unwrap();
        assert_eq!(
            (pkg.name.as_str(), pkg.version.as_str(), pkg.purl.as_str()),
            ("lodash", "4.17.15", "pkg:npm/lodash@4.17.15")
        );
        let adv = m[0].advisory.as_ref().unwrap();
        assert_eq!(adv.id, "GHSA-p6mc-m468-83gw");
        assert_eq!(adv.fixed.as_deref(), Some("4.17.19"));
    }

    #[test]
    fn a_fixed_version_is_silent() {
        let (_d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        assert!(scan(&s, "package-lock.json", &lock("4.17.21")).is_empty());
    }

    #[test]
    fn no_fix_says_so() {
        let (_d, s) = scanner_with(vec![lodash_advisory(None)]);
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert!(
            m[0].snippet.as_str().ends_with(
                "— no fix available — https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw"
            ),
            "{}",
            m[0].snippet.as_str()
        );
    }

    #[test]
    fn the_fix_command_follows_the_lockfile_tool() {
        let (_d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        let yarn = "lodash@^4.17.0:\n  version \"4.17.15\"\n";
        let m = scan(&s, "yarn.lock", yarn);
        assert!(m[0].snippet.as_str().contains("(yarn add lodash@4.17.19)"));
    }

    #[test]
    fn malicious_packages_use_the_malware_rule() {
        let mut adv = lodash_advisory(None);
        adv.id = "MAL-2024-1".into();
        adv.aliases.clear();
        adv.severity = None;
        let (_d, s) = scanner_with(vec![adv]);
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert_eq!(m[0].rule, RULE_MALWARE);
        assert_eq!(m[0].severity, Some(Severity::Critical));
        assert_eq!(m[0].cwe.as_deref(), Some("CWE-506"));
        assert_eq!(m[0].cve.as_deref(), Some("MAL-2024-1"));
    }

    #[test]
    fn missing_data_is_a_finding_not_silence() {
        let dir = tempfile::tempdir().unwrap();
        let s = VulnScanner::new(dir.path().join("osv"));
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, RULE_DATA_MISSING);
        assert_eq!(m[0].severity, Some(Severity::Info));
        assert_eq!(m[0].line, 1);
        assert_eq!(
            m[0].snippet.as_str(),
            "no npm vulnerability data — run: exfil dataset update osv://npm"
        );
    }

    #[test]
    fn unreadable_data_is_a_finding_too() {
        let (d, s) = scanner_with(vec![]);
        std::fs::write(
            crate::vuln::index_path(&d.path().join("osv"), Ecosystem::Npm),
            b"junk",
        )
        .unwrap();
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, RULE_DATA_MISSING);
        assert!(
            m[0].snippet.as_str().contains("unreadable"),
            "{}",
            m[0].snippet.as_str()
        );
    }

    #[test]
    fn severity_falls_back_through_label_cvss_medium() {
        let mut adv = lodash_advisory(None);
        adv.severity = Some(Severity::Medium);
        assert_eq!(severity_of(&adv), Severity::Medium);
        adv.severity = None;
        adv.cvss = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into());
        assert_eq!(severity_of(&adv), Severity::Critical);
        adv.cvss = Some("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N".into());
        assert_eq!(severity_of(&adv), Severity::Low);
        adv.cvss = Some("not a vector".into());
        assert_eq!(severity_of(&adv), Severity::Medium);
        adv.cvss = None;
        assert_eq!(severity_of(&adv), Severity::Medium);
    }

    #[test]
    fn applies_to_lockfiles_including_inside_archives() {
        let s = VulnScanner::new(PathBuf::from("/nonexistent"));
        assert!(s.applies(Path::new("dist.tar.gz!app/package-lock.json")));
        assert!(s.applies(Path::new("Cargo.lock")));
        assert!(!s.applies(Path::new("package.json")));
    }

    #[test]
    fn a_malformed_lockfile_is_reported_not_an_error() {
        let (_d, s) = scanner_with(vec![lodash_advisory(None)]);
        let broken = "<<<<<<< HEAD\n{\"lockfileVersion\": 3}\n=======\n>>>>>>> x\n";
        let m = s
            .scan(Path::new("package-lock.json"), broken.as_bytes())
            .unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, RULE_INCOMPLETE);
        assert_eq!(m[0].severity, Some(Severity::Info));
        assert!(
            m[0].snippet
                .as_str()
                .starts_with("lockfile not checked for vulnerabilities: "),
            "{}",
            m[0].snippet.as_str()
        );
    }

    #[test]
    fn unparsed_versions_are_reported() {
        let (_d, s) = scanner_with(vec![lodash_advisory(None)]);
        let m = scan(&s, "package-lock.json", &lock("not-a-version"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, RULE_INCOMPLETE);
        assert_eq!(
            m[0].snippet.as_str(),
            "1 dependency not checked for vulnerabilities (version not recognised): lodash@not-a-version"
        );
    }

    #[test]
    fn a_byte_order_mark_is_ignored() {
        let (_d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19"))]);
        let with_bom = format!("\u{feff}{}", lock("4.17.15"));
        let m = scan(&s, "package-lock.json", &with_bom);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, RULE_VULNERABLE);
    }

    #[test]
    fn a_tree_without_lockfiles_never_loads_an_index() {
        let (_d, s) = scanner_with(vec![lodash_advisory(None)]);
        assert!(!s.applies(Path::new("src/main.rs")));
        assert!(s.loaded.iter().all(|l| l.get().is_none()));
    }

    #[test]
    fn advisories_sharing_a_cve_are_one_finding() {
        let mut rustsec = lodash_advisory(Some("4.17.19"));
        rustsec.id = "RUSTSEC-2020-0001".into();
        rustsec.severity = None;
        let (_d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19")), rustsec]);
        let m = scan(&s, "package-lock.json", &lock("4.17.15"));
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(
            m[0].snippet
                .contains("GHSA-p6mc-m468-83gw, RUSTSEC-2020-0001 (CVE-2020-8203)"),
            "{}",
            m[0].snippet
        );
        assert_eq!(m[0].severity, Some(Severity::High));
    }

    #[test]
    fn ignore_unfixed_drops_findings_without_a_fix() {
        let (_d, s) = scanner_with(vec![lodash_advisory(None)]);
        let s = s.with_ignore_unfixed(true);
        assert!(scan(&s, "package-lock.json", &lock("4.17.15")).is_empty());
    }

    fn os_adv(
        id: &str,
        cve: &str,
        fixed: Option<&str>,
        severity: Option<Severity>,
        cvss: Option<&str>,
    ) -> Advisory {
        let mut events = vec![Event::Introduced("0".into())];
        if let Some(f) = fixed {
            events.push(Event::Fixed(f.into()));
        }
        Advisory {
            id: id.into(),
            aliases: vec![cve.into()],
            summary: String::new(),
            severity,
            cvss: cvss.map(Into::into),
            cwe: vec![],
            ranges: vec![Range {
                kind: RangeKind::Ecosystem,
                events,
            }],
            versions: vec![],
        }
    }

    fn os_index(dir: &Path, eco: Ecosystem, entries: Vec<(&str, Vec<Advisory>)>) {
        let index = Index {
            ecosystem: eco,
            by_package: entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        };
        let meta = IndexMeta {
            ecosystem: eco.osv_name().into(),
            downloaded_unix: 1,
            advisories: 1,
        };
        write_index(dir, &index, &meta).unwrap();
    }

    const STATUS: &str = "Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.11-1~deb12u1)\nVersion: 3.0.11-1~deb12u1\n";
    const DB: &str = "img@sha256:1!/var/lib/dpkg/status";

    fn debian12() -> OsRelease {
        OsRelease {
            eco: Ecosystem::Debian,
            release: "12".into(),
            pretty: "Debian 12".into(),
        }
    }

    fn debian_scanner() -> (tempfile::TempDir, VulnScanner) {
        let dir = tempfile::tempdir().unwrap();
        os_index(
            dir.path(),
            Ecosystem::Debian,
            vec![(
                "12|openssl",
                vec![
                    os_adv(
                        "DSA-5532-1",
                        "CVE-2023-5363",
                        Some("3.0.11-1~deb12u2"),
                        None,
                        None,
                    ),
                    os_adv(
                        "DEBIAN-CVE-2023-5363",
                        "CVE-2023-5363",
                        Some("3.0.11-1~deb12u2"),
                        None,
                        Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                    ),
                ],
            )],
        );
        let s = VulnScanner::new(dir.path().to_path_buf());
        (dir, s)
    }

    #[test]
    fn os_packages_match_by_source_and_merge_advisories() {
        let (_d, s) = debian_scanner();
        let m = s.scan_os(DB, DbKind::Dpkg, Ok(&debian12()), STATUS.as_bytes());
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0].severity, Some(Severity::High));
        assert_eq!(m[0].path, DB);
        assert_eq!(
            m[0].package.as_ref().unwrap().purl,
            "pkg:deb/debian/libssl3@3.0.11-1~deb12u1"
        );
        assert_eq!(
            m[0].advisory.as_ref().unwrap().fixed.as_deref(),
            Some("3.0.11-1~deb12u2")
        );
        assert!(m[0].snippet.contains(
            "libssl3 3.0.11-1~deb12u1 (source openssl) — DSA-5532-1, DEBIAN-CVE-2023-5363 (CVE-2023-5363)"
        ), "{}", m[0].snippet);
        assert!(
            m[0].snippet.contains(
                "fix: upgrade to 3.0.11-1~deb12u2 (apt-get install --only-upgrade libssl3)"
            ),
            "{}",
            m[0].snippet
        );
        let fixed = STATUS.replace("deb12u1", "deb12u2");
        assert!(s
            .scan_os(DB, DbKind::Dpkg, Ok(&debian12()), fixed.as_bytes())
            .is_empty());
    }

    #[test]
    fn os_package_findings_are_marked_too() {
        let (_d, s) = debian_scanner();
        let threat = tempfile::tempdir().unwrap();
        with_kev(threat.path(), "CVE-2023-5363");
        let s = s.with_threat_dir(threat.path().join("threat"));
        let m = s.scan_os(DB, DbKind::Dpkg, Ok(&debian12()), STATUS.as_bytes());
        assert!(
            m[0].snippet.contains(
                "(CVE-2023-5363) — known exploited (CISA KEV since 2021-12-10, ransomware) — fix:"
            ),
            "{}",
            m[0].snippet
        );
    }

    #[test]
    fn os_unrecognised_distro_is_reported_not_checked() {
        let (_d, s) = debian_scanner();
        let m = s.scan_os(
            DB,
            DbKind::Dpkg,
            Err("unrecognised distribution: Fedora Linux 40"),
            STATUS.as_bytes(),
        );
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, RULE_OS_UNCHECKED);
        assert!(m[0].snippet.contains("Fedora Linux 40"));
        let m = s.scan_os(
            "x!/var/lib/rpm/Packages",
            DbKind::RpmBdb,
            Ok(&debian12()),
            b"",
        );
        assert_eq!(m[0].rule, RULE_OS_UNCHECKED);
        // An unreadable database is reported, not passed over.
        assert!(m[0].snippet.contains("BerkeleyDB"), "{}", m[0].snippet);
    }

    #[test]
    fn os_missing_ubuntu_data_names_its_own_update() {
        let dir = tempfile::tempdir().unwrap();
        let s = VulnScanner::new(dir.path().to_path_buf());
        let rel = OsRelease {
            eco: Ecosystem::Ubuntu,
            release: "22.04:LTS".into(),
            pretty: String::new(),
        };
        let m = s.scan_os(DB, DbKind::Dpkg, Ok(&rel), STATUS.as_bytes());
        assert_eq!(m[0].rule, RULE_DATA_MISSING);
        assert!(
            m[0].snippet.ends_with("exfil dataset update osv://ubuntu"),
            "{}",
            m[0].snippet
        );
    }

    #[test]
    fn debian_tracker_issues_match_by_source_package() {
        use super::super::tracker::{write_tracker, State, TrackerEntry, TrackerIndex};
        let catalog = tempfile::tempdir().unwrap();
        let osv = catalog.path().join("osv");
        std::fs::create_dir_all(&osv).unwrap();
        let mut t = TrackerIndex::new(Ecosystem::Debian);
        t.by_package.insert(
            "12|openssl".into(),
            vec![
                TrackerEntry {
                    id: "CVE-2025-0001".into(),
                    state: State::FixDeferred,
                    fixed: None,
                    severity: Some(Severity::Low),
                },
                TrackerEntry {
                    id: "TEMP-0000000-ABCDEF".into(),
                    state: State::Fixed,
                    fixed: Some("3.0.11-1~deb12u2".into()),
                    severity: None,
                },
            ],
        );
        let meta = IndexMeta {
            ecosystem: "Debian".into(),
            downloaded_unix: 1,
            advisories: 2,
        };
        write_tracker(
            &super::super::tracker::tracker_dir(catalog.path()),
            &t,
            &meta,
        )
        .unwrap();
        os_index(&osv, Ecosystem::Debian, vec![]);
        let s = VulnScanner::new(osv);
        let pkgs = os::dpkg::parse(STATUS);
        let m = s.match_os(DB, &debian12(), &pkgs);
        let mut ids: Vec<&str> = m.iter().filter_map(|f| f.cve.as_deref()).collect();
        ids.sort();
        assert_eq!(ids, vec!["CVE-2025-0001", "TEMP-0000000-ABCDEF"]);
        let temp = m
            .iter()
            .find(|f| f.cve.as_deref() == Some("TEMP-0000000-ABCDEF"))
            .unwrap();
        let text = temp.snippet.to_string();
        assert!(text.contains("no CVE assigned yet"), "{text}");
        assert!(text.contains("upgrade to 3.0.11-1~deb12u2"), "{text}");
        assert!(
            text.contains("https://security-tracker.debian.org/tracker/TEMP-0000000-ABCDEF"),
            "{text}"
        );
    }

    #[test]
    fn red_hat_open_cves_are_reported_unless_osv_has_a_fix() {
        let catalog = tempfile::tempdir().unwrap();
        let osv = catalog.path().join("osv");
        // Alma's own data fixed CVE-2024-0002 for openssl; Red Hat's VEX
        // still says no fix for it and for CVE-2024-0001.
        os_index(
            &osv,
            Ecosystem::AlmaLinux,
            vec![(
                "9|openssl",
                vec![os_adv(
                    "ALSA-2024:1",
                    "CVE-2024-0002",
                    Some("1:3.0.7-30.el9"),
                    None,
                    None,
                )],
            )],
        );
        use super::super::tracker::{
            write_tracker, State, TrackerEntry, TrackerIndex, TrackerIssue,
        };
        let mut open = TrackerIndex::new(Ecosystem::RedHat);
        for cve in ["CVE-2024-0001", "CVE-2024-0002"] {
            open.issues.insert(
                cve.into(),
                TrackerIssue {
                    title: "openssl: flaw".into(),
                    severity: Some(Severity::High),
                    ..Default::default()
                },
            );
            open.by_package
                .entry("9|openssl".into())
                .or_default()
                .push(TrackerEntry {
                    id: cve.into(),
                    state: State::WillNotFix,
                    fixed: None,
                    severity: None,
                });
        }
        let meta = IndexMeta {
            ecosystem: "Red Hat".into(),
            downloaded_unix: 1,
            advisories: 2,
        };
        write_tracker(
            &super::super::tracker::tracker_dir(catalog.path()),
            &open,
            &meta,
        )
        .unwrap();
        let rel = OsRelease {
            eco: Ecosystem::AlmaLinux,
            release: "9".into(),
            pretty: String::new(),
        };
        let pkgs = vec![OsPackage {
            name: "openssl-libs".into(),
            version: "1:3.0.7-31.el9".into(),
            source: "openssl".into(),
            source_version: "1:3.0.7-31.el9".into(),
            line: 0,
            license: None,
        }];
        let s = VulnScanner::new(osv.clone());
        let m = s.match_os(DB, &rel, &pkgs);
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0].cve.as_deref(), Some("CVE-2024-0001"));
        assert_eq!(m[0].severity, Some(Severity::High));
        let text = m[0].snippet.to_string();
        assert!(text.contains("Will not fix"), "{text}");
        assert!(text.contains("no fix released yet"), "{text}");
        assert!(
            text.contains("https://access.redhat.com/security/cve/CVE-2024-0001"),
            "{text}"
        );

        let s = VulnScanner::new(osv).with_ignore_unfixed(true);
        assert!(s.match_os(DB, &rel, &pkgs).is_empty());

        // Ubuntu has no tracker data: its OSV data already has open CVEs.
        let s = VulnScanner::new(catalog.path().join("osv"));
        assert!(s.tracker_for(Ecosystem::Ubuntu).is_none());
    }

    #[test]
    fn os_rocky_borrows_severity_from_red_hat() {
        let dir = tempfile::tempdir().unwrap();
        os_index(
            dir.path(),
            Ecosystem::RockyLinux,
            vec![(
                "9|openssl-libs",
                vec![os_adv(
                    "RLSA-2024:0310",
                    "CVE-2023-5363",
                    Some("1:3.0.7-25.el9_3"),
                    None,
                    None,
                )],
            )],
        );
        os_index(
            dir.path(),
            Ecosystem::RedHat,
            vec![(
                "9|openssl",
                vec![os_adv(
                    "RHSA-2024:0310",
                    "CVE-2023-5363",
                    Some("1:3.0.7-25.el9_3"),
                    Some(Severity::High),
                    None,
                )],
            )],
        );
        let s = VulnScanner::new(dir.path().to_path_buf());
        let rel = OsRelease {
            eco: Ecosystem::RockyLinux,
            release: "9".into(),
            pretty: String::new(),
        };
        let pkgs = vec![OsPackage {
            name: "openssl-libs".into(),
            version: "1:3.0.7-24.el9".into(),
            source: "openssl".into(),
            source_version: "1:3.0.7-24.el9".into(),
            line: 0,
            license: None,
        }];
        let m = s.match_os(DB, &rel, &pkgs);
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0].severity, Some(Severity::High));
        assert!(
            m[0].snippet.contains("dnf upgrade openssl-libs"),
            "{}",
            m[0].snippet
        );
        assert_eq!(m[0].line, 1);
    }

    /// Rocky (and Alma) publish most advisories under the source package
    /// (`bzip2`), some under the binary (`curl-minimal`), and some under both;
    /// a binary package must be checked under both names, once per advisory.
    #[test]
    fn os_rpm_packages_match_advisories_under_their_source_name_too() {
        let dir = tempfile::tempdir().unwrap();
        let rlsa = || {
            os_adv(
                "RLSA-2025:0925",
                "CVE-2019-12900",
                Some("0:1.0.8-10.el9_5"),
                Some(Severity::High),
                None,
            )
        };
        os_index(
            dir.path(),
            Ecosystem::RockyLinux,
            vec![
                (
                    "9|bzip2",
                    vec![
                        rlsa(),
                        os_adv(
                            "RLSA-2026:1",
                            "CVE-2026-1",
                            Some("0:1.0.8-11.el9"),
                            None,
                            None,
                        ),
                    ],
                ),
                ("9|bzip2-libs", vec![rlsa(), rlsa()]),
            ],
        );
        let s = VulnScanner::new(dir.path().to_path_buf());
        let rel = OsRelease {
            eco: Ecosystem::RockyLinux,
            release: "9".into(),
            pretty: String::new(),
        };
        let pkgs = vec![OsPackage {
            name: "bzip2-libs".into(),
            version: "1.0.8-8.el9".into(),
            source: "bzip2".into(),
            source_version: "1.0.8-8.el9".into(),
            line: 0,
            license: None,
        }];
        let mut m = s.match_os(DB, &rel, &pkgs);
        m.sort_by(|a, b| a.cve.cmp(&b.cve));
        assert_eq!(m.len(), 2, "{m:?}");
        assert_eq!(m[0].cve.as_deref(), Some("CVE-2019-12900"));
        assert!(
            m[0].snippet.contains("— RLSA-2025:0925 (CVE-2019-12900)"),
            "{}",
            m[0].snippet
        );
        assert_eq!(m[1].cve.as_deref(), Some("CVE-2026-1"));
    }

    /// An RHSA/RLSA (or a DSA) fixes several CVEs at once: each is its own
    /// finding, as one finding per package per CVE says.
    #[test]
    fn os_an_advisory_fixing_several_cves_gives_a_finding_per_cve() {
        let dir = tempfile::tempdir().unwrap();
        let mut adv = os_adv(
            "RLSA-2026:100686",
            "CVE-2026-1965",
            Some("0:7.76.1-44.el9_9.1"),
            Some(Severity::Medium),
            None,
        );
        adv.aliases
            .extend(["CVE-2026-3783".to_string(), "CVE-2026-3784".to_string()]);
        os_index(
            dir.path(),
            Ecosystem::RockyLinux,
            vec![("9|curl-minimal", vec![adv])],
        );
        let s = VulnScanner::new(dir.path().to_path_buf());
        let rel = OsRelease {
            eco: Ecosystem::RockyLinux,
            release: "9".into(),
            pretty: String::new(),
        };
        let pkgs = vec![OsPackage {
            name: "curl-minimal".into(),
            version: "7.76.1-26.el9_3.2.0.1".into(),
            source: "curl".into(),
            source_version: "7.76.1-26.el9_3.2.0.1".into(),
            line: 0,
            license: None,
        }];
        let mut cves: Vec<String> = s
            .match_os(DB, &rel, &pkgs)
            .into_iter()
            .filter_map(|m| m.cve)
            .collect();
        cves.sort();
        assert_eq!(cves, ["CVE-2026-1965", "CVE-2026-3783", "CVE-2026-3784"]);
    }

    #[test]
    fn os_no_fix_says_no_fix_released_yet_unless_ignored() {
        let dir = tempfile::tempdir().unwrap();
        os_index(
            dir.path(),
            Ecosystem::Debian,
            vec![(
                "12|openssl",
                vec![os_adv(
                    "DEBIAN-CVE-2024-1",
                    "CVE-2024-1",
                    None,
                    Some(Severity::Low),
                    None,
                )],
            )],
        );
        let s = VulnScanner::new(dir.path().to_path_buf());
        let m = s.scan_os(DB, DbKind::Dpkg, Ok(&debian12()), STATUS.as_bytes());
        assert!(
            m[0].snippet.contains("no fix released yet"),
            "{}",
            m[0].snippet
        );
        let s = s.with_ignore_unfixed(true);
        assert!(s
            .scan_os(DB, DbKind::Dpkg, Ok(&debian12()), STATUS.as_bytes())
            .is_empty());
    }

    #[test]
    fn fix_commands_fit_the_release() {
        assert_eq!(
            os_fix_command(Ecosystem::RedHat, "bash", "4.2.46-34.el7"),
            "yum update bash"
        );
        assert_eq!(
            os_fix_command(Ecosystem::RockyLinux, "bash", "5.1.8-6.el9"),
            "dnf upgrade bash"
        );
        assert_eq!(
            os_fix_command(Ecosystem::Debian, "curl", "7.88.1-10"),
            "apt-get install --only-upgrade curl"
        );
    }
}
