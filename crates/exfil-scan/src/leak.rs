//! Breach / leak checking: flag emails that appear in a breach corpus.
//!
//! An offline `Indicators -> Matches` checker: looks up extracted emails in a
//! local breach list. Feed entries are [`Rule`]s with pattern
//! `breach-email:<value>`, where `<value>` is the lowercased address or its
//! SHA-1 hex. Each email is checked both ways, so plaintext and hashed feeds
//! both match.

use std::collections::HashSet;
use std::path::Path;

use anyhow::Result;
use exfil_core::{Match, Rule, Severity, Snippet};
use exfil_task::{Artifact, ArtifactKind, FileTask, Indicators};
use sha1::{Digest, Sha1};

/// Parse a `breach-email:<email|sha1>` pattern, lowercased. The regex scanner
/// uses it to skip these.
pub fn is_breach_ioc(pattern: &str) -> Option<String> {
    let (scheme, value) = pattern.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("breach-email") {
        return None;
    }
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_ascii_lowercase())
}

/// SHA-1 hex of a value, as hashed breach corpora key entries.
fn sha1_hex(value: &str) -> String {
    let mut h = Sha1::new();
    h.update(value.as_bytes());
    hex::encode(h.finalize())
}

/// Flags emails present in a loaded breach corpus.
pub struct LeakScanner {
    /// Plaintext emails and/or SHA-1 hex digests of breached addresses.
    entries: HashSet<String>,
}

impl LeakScanner {
    /// Build from a rule set, keeping only `breach-email:` entries.
    pub fn new(rules: &[Rule]) -> Self {
        let entries = rules
            .iter()
            .filter_map(|r| is_breach_ioc(&r.pattern))
            .collect();
        Self { entries }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn analyze(&self, ind: &Indicators, path: &str) -> Vec<Match> {
        let mut matches = Vec::new();
        for email in &ind.emails {
            let lower = email.to_ascii_lowercase();
            // Match a plaintext feed or a hashed feed with one lookup each.
            if self.entries.contains(&lower) || self.entries.contains(&sha1_hex(&lower)) {
                matches.push(Match {
                    rule: "breach-email".into(),
                    path: path.to_string(),
                    line: 0,
                    col: 1,
                    // Masked like every other email finding: a report must
                    // not carry the address it warns about.
                    snippet: Snippet::mask_value("email in breach corpus", email),
                    severity: Some(Severity::High),
                    cwe: Some("CWE-359".into()),
                    cve: None,
                    known_exploited: None,
                    epss: None,
                    key: None,
                });
            }
        }
        matches
    }
}

impl FileTask for LeakScanner {
    fn name(&self) -> &str {
        "leak"
    }

    fn needs(&self) -> ArtifactKind {
        ArtifactKind::Indicators
    }

    fn provides(&self) -> ArtifactKind {
        ArtifactKind::Matches
    }

    fn applies(&self, _path: &Path) -> bool {
        !self.is_empty()
    }

    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact> {
        let Artifact::Indicators(ind) = input else {
            anyhow::bail!("leak: expected Indicators input");
        };
        Ok(Artifact::Matches(
            self.analyze(ind, &path.to_string_lossy()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(pattern: &str) -> Rule {
        Rule {
            name: "breach".into(),
            pattern: pattern.into(),
            description: String::new(),
            severity: None,
            cwe: None,
            cve: None,
        }
    }

    fn ind(emails: &[&str]) -> Indicators {
        Indicators {
            emails: emails.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn parses_and_rejects_patterns() {
        assert_eq!(
            is_breach_ioc("breach-email:Bob@X.com"),
            Some("bob@x.com".into())
        );
        assert!(is_breach_ioc("domain:evil.com").is_none());
        assert!(is_breach_ioc("AKIA[0-9]+").is_none());
    }

    #[test]
    fn matches_plaintext_feed() {
        let s = LeakScanner::new(&[rule("breach-email:alice@corp.com")]);
        let m = s.analyze(&ind(&["Alice@Corp.com"]), "f");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "breach-email");
        assert!(m[0].snippet.contains("email in breach corpus"));
        assert!(
            !m[0].snippet.contains("Alice@Corp.com"),
            "{:?}",
            m[0].snippet
        );
    }

    #[test]
    fn matches_hashed_feed() {
        // A hashed feed still matches a plaintext email.
        let hash = sha1_hex("victim@example.org");
        let s = LeakScanner::new(&[rule(&format!("breach-email:{hash}"))]);
        let m = s.analyze(&ind(&["victim@example.org"]), "f");
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn clean_email_no_match() {
        let s = LeakScanner::new(&[rule("breach-email:alice@corp.com")]);
        assert!(s.analyze(&ind(&["safe@corp.com"]), "f").is_empty());
    }

    #[test]
    fn inert_without_feed() {
        let s = LeakScanner::new(&[rule("AKIA[0-9]+")]);
        assert!(s.is_empty());
        assert!(!s.applies(Path::new("f")));
    }

    #[test]
    fn wrong_input_errors() {
        let s = LeakScanner::new(&[rule("breach-email:a@b.co")]);
        let err = s.run(Path::new("f"), &Artifact::Bytes(vec![])).unwrap_err();
        assert!(err.to_string().contains("expected Indicators"), "{err}");
    }

    #[test]
    fn file_task_surface() {
        let active = LeakScanner::new(&[rule("breach-email:alice@corp.com")]);
        assert_eq!(active.name(), "leak");
        assert_eq!(active.needs(), ArtifactKind::Indicators);
        assert_eq!(active.provides(), ArtifactKind::Matches);
        // Applies only when it has a feed to check against.
        assert!(active.applies(Path::new("f")));
        assert!(!LeakScanner::new(&[rule("AKIA[0-9]+")]).applies(Path::new("f")));

        // run() over a valid Indicators artifact yields Matches.
        let out = active
            .run(
                Path::new("f"),
                &Artifact::Indicators(ind(&["alice@corp.com"])),
            )
            .unwrap();
        match out {
            Artifact::Matches(m) => {
                assert_eq!(m.len(), 1);
                assert_eq!(m[0].rule, "breach-email");
            }
            other => panic!("expected Matches, got {other:?}"),
        }
    }
}
