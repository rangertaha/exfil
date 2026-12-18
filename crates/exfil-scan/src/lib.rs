//! Scanners: pluggable analyzers that turn file content into [`Match`]es.
//!
//! A [`Scanner`] decides which files it [`applies`](Scanner::applies) to and
//! produces matches for the ones it handles. Each scanner is wrapped in a
//! [`ScanTask`] (its `Bytes -> Matches` edge) and placed in the task
//! [`Pipeline`](exfil_task::Pipeline), which the engine drives per file.
//! Scanners must be `Send + Sync` because files are scanned in parallel.
//!
//! # Writing a scanner
//!
//! Implement [`Scanner`] or [`FileTask`](exfil_task::FileTask), and use the
//! shared helpers for the rest instead of copying another scanner:
//!
//! | Need | Use |
//! |---|---|
//! | Find a pattern in text, with line and column | [`text::hits`] |
//! | Build a finding's snippet | [`Snippet`](exfil_core::Snippet) |
//! | Emit files from inside a container, within bounds | [`container::Emitter`] |
//! | Decide if a name imitates a protected one | [`nearmiss::impersonates`] |
//!
//! Copies of these used to drift apart (first hit vs every hit per line,
//! entries inspected vs files emitted, masked vs clear values) and lost
//! detections. If a helper you need is missing, add it here.

pub mod ast;
pub mod builtin;
pub mod cim;
pub mod clamav;
pub mod container;
pub mod dns;
pub mod domain;
pub mod exif;
pub mod expand;
pub mod indicator;
pub mod inventory;
pub mod ioc;
pub mod iso;
pub mod leak;
pub mod license;
pub mod log;
pub mod mask;
pub mod nearmiss;
pub mod netioc;
pub mod pii;
pub mod purl;
pub mod rego;
pub mod sqlite;
pub mod supply;
pub mod taint;
pub mod text;
pub mod typosquat;
pub mod versions;
pub mod vuln;
pub mod whois;
pub mod yara;
pub use ast::{AstExtractor, DangerousCallScanner};
pub use builtin::builtin_rules;
pub use clamav::ClamavScanner;
pub use exif::ExifScanner;
pub use expand::ArchiveExpander;
pub use indicator::IndicatorExtractor;
pub use ioc::HashIocScanner;
pub use iso::IsoExpander;
pub use leak::LeakScanner;
pub use log::LogScanner;
pub use netioc::NetworkIocScanner;
pub use pii::PiiScanner;
pub use sqlite::SqliteExpander;
pub use supply::SupplyChainScanner;
pub use taint::TaintScanner;
pub use typosquat::DomainTyposquatScanner;
pub use vuln::scanner::VulnScanner;
pub use yara::YaraScanner;

use std::path::Path;

use anyhow::{Context, Result};
use exfil_core::{Match, Rule};
use exfil_task::{Artifact, ArtifactKind, FileTask, Pipeline};
use regex::Regex;

/// A pluggable analyzer over a single file's bytes.
pub trait Scanner: Send + Sync {
    /// Stable identifier used in config and reports.
    fn name(&self) -> &str;

    /// Whether this scanner wants `path`, by name/extension. Only files are
    /// offered, so this is content-type gating only.
    fn applies(&self, path: &Path) -> bool;

    /// Whether this scanner matches binary content. Defaults to false;
    /// [`YaraScanner`] and [`ClamavScanner`] return true.
    fn binary_safe(&self) -> bool {
        false
    }

    /// Analyze `content` (the bytes of `path`) and return any matches.
    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>>;
}

/// Adapts a [`Scanner`] into a [`FileTask`]: the `Bytes -> Matches` edge.
pub struct ScanTask<S: Scanner>(pub S);

impl<S: Scanner> FileTask for ScanTask<S> {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn needs(&self) -> ArtifactKind {
        ArtifactKind::Bytes
    }

    fn provides(&self) -> ArtifactKind {
        ArtifactKind::Matches
    }

    fn applies(&self, path: &Path) -> bool {
        self.0.applies(path)
    }

    fn binary_safe(&self) -> bool {
        self.0.binary_safe()
    }

    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact> {
        let Artifact::Bytes(bytes) = input else {
            anyhow::bail!("{}: expected Bytes input", self.0.name());
        };
        Ok(Artifact::Matches(self.0.scan(path, bytes)?))
    }
}

/// The standard pipeline: archive and SQLite expanders, regex over the
/// built-in ruleset, supply-chain checks, and the rest. The scheduler orders
/// tasks by their declared dependencies.
pub fn default_pipeline() -> Result<Pipeline> {
    Pipeline::new(vec![
        Box::new(ArchiveExpander::default()),
        Box::new(SqliteExpander::default()),
        Box::new(IsoExpander::default()),
        Box::new(ScanTask(RegexScanner::new(builtin_rules())?)),
        Box::new(ScanTask(SupplyChainScanner)),
        Box::new(ScanTask(PiiScanner::new())),
        Box::new(ScanTask(ExifScanner)),
        Box::new(ScanTask(rego::RegoScanner::new(&[])?)),
        Box::new(ScanTask(LogScanner::new())),
        // Extract observables (emails, domains, IPs, URLs, hashes) for the graph
        // and for the checker plugins that consume them.
        Box::new(IndicatorExtractor),
        // List each lockfile's and package database's packages for the store.
        Box::new(inventory::InventoryTask::default()),
        Box::new(DomainTyposquatScanner::default()),
        // The scheduler puts the extractor (Bytes -> Ast) before both
        // Ast -> Matches consumers.
        Box::new(AstExtractor),
        Box::new(DangerousCallScanner),
        Box::new(TaintScanner),
    ])
}

/// Standard pipeline with a given regex ruleset (compiled leniently), ClamAV
/// signatures (may be empty), Rego policies, and an optional OSV index.
/// Also returns the names of regex patterns and Rego modules that failed to
/// compile or parse.
pub fn pipeline_with_rules(
    rules: Vec<Rule>,
    clamav_signatures: &str,
    yara_rules: &str,
    rego_policies: &[rego::Policy],
    policy: exfil_core::SnippetPolicy,
    vuln: Option<VulnScanner>,
) -> Result<(Pipeline, Vec<String>)> {
    let ioc = HashIocScanner::new(&rules);
    let netioc = NetworkIocScanner::new(&rules);
    let leak = LeakScanner::new(&rules);
    let (clamav, _clamav_skipped) = ClamavScanner::from_signatures(clamav_signatures);
    let yara = YaraScanner::from_sources(yara_rules)?;
    let yara_skipped = yara.skipped().to_vec();
    let (rego, rego_skipped) = rego::RegoScanner::new_lenient(rego_policies)?;
    let (mut regex, mut skipped) = RegexScanner::new_lenient(rules);
    skipped.extend(rego_skipped);
    skipped.extend(yara_skipped);
    if policy == exfil_core::SnippetPolicy::ShowSecrets {
        regex = regex.showing_secrets();
    }
    let mut tasks: Vec<Box<dyn exfil_task::FileTask>> = vec![
        Box::new(ArchiveExpander::default()),
        Box::new(SqliteExpander::default()),
        Box::new(IsoExpander::default()),
        Box::new(ScanTask(regex)),
        Box::new(ScanTask(ioc)),
        Box::new(ScanTask(clamav)),
        Box::new(ScanTask(yara)),
        Box::new(ScanTask(SupplyChainScanner)),
        Box::new(ScanTask(PiiScanner::new())),
        Box::new(ScanTask(ExifScanner)),
        Box::new(ScanTask(rego)),
        Box::new(ScanTask(LogScanner::new())),
        Box::new(IndicatorExtractor),
        Box::new(inventory::InventoryTask::new(
            vuln.as_ref().map(|v| v.versions()).unwrap_or_default(),
        )),
        Box::new(DomainTyposquatScanner::default()),
        Box::new(netioc),
        Box::new(leak),
        Box::new(AstExtractor),
        Box::new(DangerousCallScanner),
        Box::new(TaintScanner),
    ];
    if let Some(v) = vuln {
        tasks.push(Box::new(ScanTask(v)));
    }
    let pipeline = Pipeline::new(tasks)?.with_policy(policy);
    Ok((pipeline, skipped))
}

/// A compiled rule: its pattern plus the metadata carried onto every match.
struct Compiled {
    rule: Rule,
    re: Regex,
}

/// Scans text files by matching a set of regex [`Rule`]s line by line.
pub struct RegexScanner {
    rules: Vec<Compiled>,
    /// Every rule's pattern in one set, so each line is searched once to
    /// learn which rules can match it, and only those run. `None` when the
    /// set cannot be built (too large), in which case every rule runs.
    set: Option<regex::RegexSet>,
    /// Whether matched values appear unmasked in findings.
    policy: exfil_core::SnippetPolicy,
}

impl RegexScanner {
    /// Compile the given rules. Invalid patterns fail fast with the rule name.
    /// Hash-IOC rules (`algo:hex`) are skipped: the IOC hash scanner owns them.
    pub fn new(rules: Vec<Rule>) -> Result<Self> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            if ioc::is_hash_ioc(&rule.pattern).is_some()
                || ioc::is_fuzzy_ioc(&rule.pattern).is_some()
                || netioc::is_network_ioc(&rule.pattern).is_some()
                || leak::is_breach_ioc(&rule.pattern).is_some()
                || yara::is_yara_source(&rule.pattern).is_some()
            {
                continue;
            }
            let re = Regex::new(&rule.pattern)
                .with_context(|| format!("compile rule {:?} pattern", rule.name))?;
            compiled.push(Compiled { rule, re });
        }
        Ok(Self::from_compiled(compiled))
    }

    fn from_compiled(rules: Vec<Compiled>) -> Self {
        // A set is pointless for one rule. If it's too large to build, every
        // rule runs.
        let set = (rules.len() > 1)
            .then(|| regex::RegexSet::new(rules.iter().map(|c| c.re.as_str())).ok())
            .flatten();
        Self {
            rules,
            set,
            policy: Default::default(),
        }
    }

    /// Compile rules, skipping (and returning the names of) patterns that
    /// don't compile. External datasets use features like lookahead that the
    /// regex crate lacks.
    pub fn new_lenient(rules: Vec<Rule>) -> (Self, Vec<String>) {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut skipped = Vec::new();
        for rule in rules {
            // Hash and network IOCs are handled by the IOC scanners, not as
            // content regexes.
            if ioc::is_hash_ioc(&rule.pattern).is_some()
                || ioc::is_fuzzy_ioc(&rule.pattern).is_some()
                || netioc::is_network_ioc(&rule.pattern).is_some()
                || leak::is_breach_ioc(&rule.pattern).is_some()
                || yara::is_yara_source(&rule.pattern).is_some()
            {
                continue;
            }
            match Regex::new(&rule.pattern) {
                Ok(re) => compiled.push(Compiled { rule, re }),
                Err(_) => skipped.push(rule.name),
            }
        }
        (Self::from_compiled(compiled), skipped)
    }

    /// Show matched values unmasked, e.g. to rotate a leaked credential.
    pub fn showing_secrets(mut self) -> Self {
        self.policy = exfil_core::SnippetPolicy::ShowSecrets;
        self
    }

    /// Number of compiled rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

/// The text that tells a match apart from others of its rule. A PEM header
/// is the same for every key, so for one it's the block, up to its END line.
fn identity<'t>(text: &'t str, hit: &crate::text::Hit<'t>) -> &'t str {
    if !hit.text.starts_with("-----BEGIN") {
        return hit.text;
    }
    // Hits are slices of `text`, so the offset is the pointers' difference.
    let Some(start) = (hit.text.as_ptr() as usize).checked_sub(text.as_ptr() as usize) else {
        return hit.text;
    };
    let Some(rest) = text.get(start..) else {
        return hit.text;
    };
    match rest.find("-----END") {
        Some(end) if end < 64 << 10 => {
            let line_end = rest[end..].find('\n').map_or(rest.len(), |n| end + n);
            &rest[..line_end]
        }
        _ => hit.text,
    }
}

impl Scanner for RegexScanner {
    fn name(&self) -> &str {
        "regex"
    }

    fn applies(&self, _path: &Path) -> bool {
        // Any text file. The engine filters out binaries.
        true
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        // Lossy, but only allocates when the input isn't valid UTF-8.
        let text = String::from_utf8_lossy(content);
        let path_str = path.to_string_lossy().into_owned();
        let mut matches = Vec::new();

        // Every hit first, so each finding's snippet can mask the others on
        // its line.
        let mut hits: Vec<(&Compiled, crate::text::Hit<'_>)> = Vec::new();
        match &self.set {
            // One set search per line picks the rules that can match.
            Some(set) => {
                for (idx, line_text) in text.lines().enumerate() {
                    for i in set.matches(line_text).iter() {
                        let c = &self.rules[i];
                        hits.extend(crate::text::line_hits(idx, line_text, &c.re).map(|h| (c, h)));
                    }
                }
            }
            None => {
                for c in &self.rules {
                    // Every hit, not just the first per line: minified files
                    // are one long line.
                    hits.extend(crate::text::hits(&text, &c.re).map(|h| (c, h)));
                }
            }
        }
        let mut on_line: std::collections::HashMap<u32, Vec<&str>> =
            std::collections::HashMap::new();
        for (_, hit) in &hits {
            on_line.entry(hit.line).or_default().push(hit.text);
        }
        for (c, hit) in &hits {
            if is_documented_example(hit.text) {
                continue;
            }
            let others: Vec<&str> = on_line[&hit.line]
                .iter()
                .copied()
                .filter(|o| !std::ptr::eq(*o, hit.text))
                .collect();
            matches.push(Match {
                rule: c.rule.name.clone(),
                path: path_str.clone(),
                line: hit.line,
                col: hit.col,
                snippet: exfil_core::Snippet::around_among(
                    hit.line_text,
                    hit.col,
                    hit.text,
                    &others,
                    self.policy,
                ),
                severity: c.rule.severity,
                cwe: c.rule.cwe.clone(),
                cve: c.rule.cve.clone(),
                key: Some(exfil_core::Snippet::key(identity(&text, hit))),
                ..Default::default()
            });
        }
        // Back to file order. Stable, so rules hitting the same spot keep
        // registration order.
        matches.sort_by_key(|m| (m.line, m.col));
        Ok(matches)
    }
}

/// Whether a matched value is a placeholder vendors print in their docs:
/// AWS's keys all end in `EXAMPLE` (`AKIAIOSFODNN7EXAMPLE`,
/// `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`). Nobody issues those.
fn is_documented_example(value: &str) -> bool {
    let v = value.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    v.ends_with("EXAMPLE") || v.ends_with("EXAMPLEKEY")
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_finding_doesn_t_show_the_next_key_on_its_line() {
        let s = super::RegexScanner::new(super::builtin_rules()).unwrap();
        let line = "k1=AKIA0123456789ABCDEF k2=AKIAZZZZZZZZZZZZZZZZ\n";
        let found =
            super::Scanner::scan(&s, std::path::Path::new("x.env"), line.as_bytes()).unwrap();
        assert_eq!(found.len(), 2);
        for m in &found {
            assert!(!m.snippet.contains("AKIA0123456789ABCDEF"), "{}", m.snippet);
            assert!(!m.snippet.contains("AKIAZZZZZZZZZZZZZZZZ"), "{}", m.snippet);
        }
    }

    #[test]
    fn two_keys_with_the_same_header_have_different_identities() {
        let s = super::RegexScanner::new(super::builtin_rules()).unwrap();
        let pem = |body: &str| {
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"
            )
        };
        let text = format!(
            "{}{}",
            pem("b3BlbnNzaC1rZXktdjEAAAAAone"),
            pem("b3BlbnNzaC1rZXktdjEAAAAAtwo")
        );
        let found =
            super::Scanner::scan(&s, std::path::Path::new("keys.pem"), text.as_bytes()).unwrap();
        let keys: Vec<_> = found
            .iter()
            .filter(|m| m.rule == "private-key-block")
            .map(|m| m.key.clone().unwrap())
            .collect();
        assert_eq!(keys.len(), 2);
        assert_ne!(
            keys[0], keys[1],
            "a baseline of one key mustn't hide the other"
        );
    }

    #[test]
    fn documented_example_keys_are_not_findings() {
        let s = super::RegexScanner::new(super::builtin_rules()).unwrap();
        let found = super::Scanner::scan(
            &s,
            std::path::Path::new("docs/aws.md"),
            b"key AKIAIOSFODNN7EXAMPLE\nreal AKIA0123456789ABCDEF\n",
        )
        .unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].line, 2);
    }

    /// The prefilter gives the same findings, in the same order, as running
    /// every rule on every line.
    #[test]
    fn the_rule_set_prefilter_changes_nothing_found() {
        let mut rules = builtin_rules();
        let proto = rules[0].clone();
        for (n, pat) in [r"^start\w+", r"end$", r"(?i)passw(or)?d\s*=\s*\S+", r"a.c"]
            .iter()
            .enumerate()
        {
            let mut r = proto.clone();
            r.name = format!("extra-{n}");
            r.pattern = pat.to_string();
            rules.push(r);
        }
        let with_set = RegexScanner::new(rules.clone()).unwrap();
        assert!(with_set.set.is_some());
        let mut without = RegexScanner::new(rules).unwrap();
        without.set = None;
        let text = "startHere and end\r\nAWS=AKIA0123456789ABCDEF AKIA0123456789ABCDE1\n\
                    PASSWORD = hunter2 abc a\u{e9}c\nnothing\n\nghp_abcdefghijklmnopqrstuvwxyz0123456789 end";
        let a = with_set.scan(Path::new("x"), text.as_bytes()).unwrap();
        let b = without.scan(Path::new("x"), text.as_bytes()).unwrap();
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
        assert!(a.len() >= 6, "{a:?}");
    }

    use super::*;

    #[test]
    fn pipeline_records_its_snippet_policy() {
        use exfil_core::SnippetPolicy;
        for policy in [SnippetPolicy::ShowSecrets, SnippetPolicy::Redact] {
            let (p, _) = pipeline_with_rules(vec![], "", "", &[], policy, None).unwrap();
            assert_eq!(p.policy(), policy);
        }
    }
    use exfil_core::Severity;

    fn rule(name: &str, pattern: &str) -> Rule {
        Rule {
            name: name.into(),
            pattern: pattern.into(),
            description: String::new(),
            severity: Some(Severity::High),
            cwe: Some("CWE-798".into()),
            cve: None,
        }
    }

    #[test]
    fn matches_report_line_col_and_metadata() {
        let scanner = RegexScanner::new(vec![rule("aws-key", r"AKIA[0-9A-Z]{16}")]).unwrap();
        let content = b"first line\nkey = AKIA0123456789ABCDEF\nlast";
        let matches = scanner.scan(Path::new("secrets.txt"), content).unwrap();

        assert_eq!(matches.len(), 1);
        let m = &matches[0];
        assert_eq!(m.rule, "aws-key");
        assert_eq!(m.line, 2);
        assert_eq!(m.col, 7); // "key = " is 6 chars, match starts at col 7
                              // The line survives; the credential in it does not.
        assert_eq!(m.snippet.as_str(), "key = AKIA••••••••••••CDEF");
        assert_eq!(m.severity, Some(Severity::High));
        assert_eq!(m.cwe.as_deref(), Some("CWE-798"));
    }

    /// Regression: only the first hit per rule per line was reported, so a
    /// minified bundle gave one finding however many keys it held.
    #[test]
    fn every_secret_on_a_line_is_reported() {
        let scanner = RegexScanner::new(vec![rule("aws-key", r"AKIA[0-9A-Z]{16}")]).unwrap();

        let side_by_side = scanner
            .scan(
                Path::new("two.env"),
                b"k1=AKIA0123456789ABCDEF k2=AKIAZZZZZZZZZZZZZZZZ\n",
            )
            .unwrap();
        assert_eq!(side_by_side.len(), 2, "{side_by_side:?}");
        assert_eq!(side_by_side[0].col, 4);
        assert_eq!(side_by_side[1].col, 28);

        // A file with no newline at all is a single line.
        let keys: Vec<String> = (0..5).map(|i| format!("AKIA{:016}", i)).collect();
        let minified = format!("var c={{{}}};", keys.join(" "));
        let found = scanner
            .scan(Path::new("bundle.min.js"), minified.as_bytes())
            .unwrap();
        assert_eq!(found.len(), 5, "one finding per key, not per line");
    }

    #[test]
    fn findings_are_ordered_by_position_not_by_rule() {
        // `zzz` is registered second but matches first in the file.
        let scanner = RegexScanner::new(vec![rule("aaa", "late"), rule("zzz", "early")]).unwrap();
        let found = scanner.scan(Path::new("f"), b"early\nlate\n").unwrap();
        let rules: Vec<&str> = found.iter().map(|m| m.rule.as_str()).collect();
        assert_eq!(rules, vec!["zzz", "aaa"], "file order wins");
    }

    #[test]
    fn invalid_pattern_fails_fast() {
        let err = match RegexScanner::new(vec![rule("bad", r"(unclosed")]) {
            Ok(_) => panic!("expected compile error"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("bad"),
            "error names the rule: {err}"
        );
    }

    #[test]
    fn no_rules_no_matches() {
        let scanner = RegexScanner::new(vec![]).unwrap();
        let matches = scanner.scan(Path::new("f"), b"anything at all").unwrap();
        assert!(matches.is_empty());
    }

    /// A scanner that always errors, for exercising pipeline error handling.
    struct FailingScanner;

    impl Scanner for FailingScanner {
        fn name(&self) -> &str {
            "failing"
        }
        fn applies(&self, _p: &Path) -> bool {
            true
        }
        fn scan(&self, _p: &Path, _c: &[u8]) -> Result<Vec<Match>> {
            anyhow::bail!("boom")
        }
    }

    /// A scanner that never applies; its scan must never run.
    struct NeverApplies;

    impl Scanner for NeverApplies {
        fn name(&self) -> &str {
            "never"
        }
        fn applies(&self, _p: &Path) -> bool {
            false
        }
        fn scan(&self, _p: &Path, _c: &[u8]) -> Result<Vec<Match>> {
            panic!("scan called on a scanner that does not apply")
        }
    }

    #[test]
    fn pipeline_runs_applicable_scanners_and_skips_others() {
        let pipeline = Pipeline::new(vec![
            Box::new(ScanTask(
                RegexScanner::new(vec![rule("aws-key", r"AKIA[0-9A-Z]{16}")]).unwrap(),
            )),
            Box::new(ScanTask(NeverApplies)),
        ])
        .unwrap();
        let out = pipeline
            .run_file(Path::new("f"), b"key = AKIA0123456789ABCDEF\n".to_vec())
            .unwrap();
        assert_eq!(out.matches.len(), 1);
        assert_eq!(out.matches[0].rule, "aws-key");
    }

    /// One task failing must not throw away what the others found.
    #[test]
    fn a_failing_task_keeps_the_other_tasks_matches() {
        let pipeline = Pipeline::new(vec![
            Box::new(ScanTask(FailingScanner)),
            Box::new(ScanTask(
                RegexScanner::new(vec![rule("aws-key", r"AKIA[0-9A-Z]{16}")]).unwrap(),
            )),
        ])
        .unwrap();
        let out = pipeline
            .run_file(Path::new("f"), b"key = AKIA0123456789ABCDEF\n".to_vec())
            .unwrap();
        assert_eq!(out.matches.len(), 1, "{:?}", out.matches);
        assert_eq!(out.errors.len(), 1);
    }

    #[test]
    fn pipeline_error_names_the_scanner_and_file() {
        let pipeline = Pipeline::new(vec![Box::new(ScanTask(FailingScanner))]).unwrap();
        let out = pipeline
            .run_file(Path::new("victim.txt"), b"x".to_vec())
            .unwrap();
        assert_eq!(out.errors.len(), 1);
        let msg = format!("{:#}", out.errors[0]);
        assert!(msg.contains("failing") && msg.contains("boom"), "{msg}");
        assert!(msg.contains("victim.txt"), "{msg}");
    }

    #[test]
    fn default_pipeline_builds_and_names_are_stable() {
        let pipeline = default_pipeline().unwrap();
        let names: Vec<&str> = pipeline.tasks().iter().map(|t| t.name()).collect();
        // Expander must precede the scanners so archive contents get scanned.
        assert_eq!(names.first(), Some(&"archive-expand"));
        assert!(names.contains(&"regex") && names.contains(&"supply-chain"));
        // The AST chain is present and ordered extractor-before-consumer.
        let ast = names.iter().position(|n| *n == "ast").unwrap();
        let danger = names.iter().position(|n| *n == "ast-danger").unwrap();
        assert!(ast < danger, "{names:?}");
    }

    #[test]
    fn scan_task_metadata_and_wrong_input() {
        let task = ScanTask(RegexScanner::new(vec![rule("r", "x")]).unwrap());
        assert_eq!(FileTask::name(&task), "regex");
        assert_eq!(task.needs(), ArtifactKind::Bytes);
        assert_eq!(task.provides(), ArtifactKind::Matches);
        assert!(FileTask::applies(&task, Path::new("any.txt")));
        // An Ast input where Bytes is expected is a hard error.
        let err = task
            .run(Path::new("f"), &Artifact::Matches(vec![]))
            .unwrap_err();
        assert!(err.to_string().contains("expected Bytes"), "{err}");
    }

    #[test]
    fn regex_scanner_skips_iocs_and_bad_patterns() {
        // IOC rules belong to other scanners and don't count here.
        let sha = format!("sha256:{}", "a".repeat(64));
        let rules = vec![
            rule("secret", "AKIA[0-9A-Z]{16}"),
            rule("hash-ioc", &sha),
            rule("breach", "breach-email:a@b.co"),
        ];
        let scanner = RegexScanner::new(rules).unwrap();
        assert_eq!(scanner.rule_count(), 1, "only the real regex compiles in");

        // An invalid regex fails new().
        assert!(RegexScanner::new(vec![rule("bad", "(")]).is_err());

        // new_lenient skips the bad pattern (reporting its name) and the IOC.
        let (lenient, skipped) = RegexScanner::new_lenient(vec![
            rule("ok", "foo"),
            rule("bad", "("),
            rule("hash-ioc", &sha),
        ]);
        assert_eq!(lenient.rule_count(), 1);
        assert_eq!(skipped, vec!["bad".to_string()]);
    }
}
