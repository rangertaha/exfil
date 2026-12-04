//! The scanner: lockfiles in, known-vulnerability findings out.
//!
//! Each ecosystem's index is loaded the first time a lockfile of that
//! ecosystem is seen, once per scan, and shared across the scan's threads. A
//! scan of a tree without lockfiles never touches an index.
//!
//! When an index is missing or unreadable, the lockfile gets one Info finding
//! saying so instead of silence. It is an ordinary stored finding on purpose:
//! it survives incremental rescans of an unchanged lockfile, shows in every
//! report, and lets the `--fail-on` gate refuse to call unchecked
//! dependencies clean.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::Result;
use exfil_core::{Match, Severity, Snippet};

use super::{lockfile, range, read_index, Advisory, Ecosystem, Index, Package};
use crate::Scanner;

/// Rule for a dependency version an advisory affects.
pub const RULE_VULNERABLE: &str = "vulnerable-dependency";
/// Rule for a known-malicious package (OSV `MAL-` advisories).
pub const RULE_MALWARE: &str = "supply-chain-known-malware";
/// Rule for a lockfile that could not be checked: no data for its ecosystem.
pub const RULE_DATA_MISSING: &str = "vulnerability-data-missing";

/// Rule for a lockfile that was not, or not fully, checked: it would not
/// parse, or some versions were not recognised.
pub const RULE_INCOMPLETE: &str = "dependency-check-incomplete";

/// Longest advisory summary carried into a snippet.
const SUMMARY_CHARS: usize = 80;

/// One ecosystem's index as loaded: present, never downloaded, or broken.
type Loaded = std::result::Result<Option<Arc<Index>>, String>;

/// Matches lockfiles against the local OSV index.
pub struct VulnScanner {
    dir: PathBuf,
    loaded: [OnceLock<Loaded>; 12],
}

impl VulnScanner {
    /// A scanner reading indexes from `index_dir` (the catalog's `osv/`).
    pub fn new(index_dir: PathBuf) -> Self {
        Self {
            dir: index_dir,
            loaded: Default::default(),
        }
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
        .map_or(Severity::Medium, |score| match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            s if s > 0.0 => Severity::Low,
            _ => Severity::Info,
        })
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

/// The command that upgrades `name` to `version` with the tool that owns the
/// lockfile `file`.
fn fix_command(file: &str, name: &str, version: &str) -> String {
    match file {
        "yarn.lock" => format!("yarn add {name}@{version}"),
        "pnpm-lock.yaml" => format!("pnpm add {name}@{version}"),
        "package-lock.json" | "npm-shrinkwrap.json" => format!("npm install {name}@{version}"),
        "poetry.lock" => format!("poetry add {name}@{version}"),
        "uv.lock" => format!("uv add {name}=={version}"),
        "Pipfile.lock" => format!("pipenv install {name}=={version}"),
        "Cargo.lock" => format!("cargo update -p {name} --precise {version}"),
        "go.mod" => format!("go get {name}@{version}"),
        "Gemfile.lock" => format!("bundle update {name}"),
        "composer.lock" => format!("composer require {name}:{version}"),
        _ => format!("pip install {name}=={version}"), // requirements*.txt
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

    /// The Info finding for a lockfile that could not be checked.
    fn missing(path: &Path, eco: Ecosystem, why: String) -> Match {
        Match {
            rule: RULE_DATA_MISSING.into(),
            path: path.to_string_lossy().into_owned(),
            line: 1,
            col: 1,
            snippet: Snippet::describe(format!(
                "{why} — run: exfil dataset update osv://{}",
                eco.osv_name()
            )),
            severity: Some(Severity::Info),
            cwe: None,
            cve: None,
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
            cwe: None,
            cve: None,
        }
    }

    /// The finding for one advisory affecting one package version.
    fn finding(path: &Path, pkg: &Package, adv: &Advisory, fix: Option<String>) -> Match {
        let link = format!("https://osv.dev/vulnerability/{}", adv.id);
        let path_str = path.to_string_lossy().into_owned();
        if adv.id.starts_with("MAL-") {
            return Match {
                rule: RULE_MALWARE.into(),
                path: path_str,
                line: pkg.line,
                col: 1,
                snippet: Snippet::describe(format!(
                    "{}@{} — {}: known malicious package — remove it — {link}",
                    pkg.name, pkg.version, adv.id
                )),
                severity: Some(Severity::Critical),
                cwe: Some("CWE-506".into()),
                cve: Some(adv.id.clone()),
            };
        }
        let cve = adv.aliases.iter().find(|a| a.starts_with("CVE-")).cloned();
        let ids = match &cve {
            Some(c) => format!("{} ({c})", adv.id),
            None => adv.id.clone(),
        };
        let mut summary: String = adv.summary.chars().take(SUMMARY_CHARS).collect();
        if adv.summary.chars().count() > SUMMARY_CHARS {
            summary.push('…');
        }
        let remedy = match fix {
            Some(v) => format!(
                "fix: upgrade to {v} ({})",
                fix_command(lockfile::file_name(path), &pkg.name, &v)
            ),
            None => "no fix available".to_string(),
        };
        let head = format!("{}@{} — {ids}", pkg.name, pkg.version);
        let text = if summary.is_empty() {
            format!("{head} — {remedy} — {link}")
        } else {
            format!("{head}: {summary} — {remedy} — {link}")
        };
        Match {
            rule: RULE_VULNERABLE.into(),
            path: path_str,
            line: pkg.line,
            col: 1,
            snippet: Snippet::describe(text),
            severity: Some(severity_of(adv)),
            cwe: adv.cwe.first().cloned(),
            cve: Some(cve.unwrap_or_else(|| adv.id.clone())),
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
        let parsed = match lockfile::parse(eco, path, text) {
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
                .cloned()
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
            for adv in advisories {
                if range::affects(eco, adv, &pkg.version) {
                    let fix = range::fixed_in(eco, adv, &pkg.version);
                    out.push(Self::finding(path, pkg, adv, fix));
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        write_index(dir.path(), &index, &meta).unwrap();
        let s = VulnScanner::new(dir.path().to_path_buf());
        (dir, s)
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
        std::fs::write(crate::vuln::index_path(d.path(), Ecosystem::Npm), b"junk").unwrap();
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
}
