//! Indicator-of-compromise (IOC) matching.
//!
//! IOC feeds are ordinary datasets of [`Rule`](exfil_core::Rule)s:
//!
//! - Content indicators (domains, IPs, URLs, filenames, strings) are regex
//!   rules, found by the [`RegexScanner`](crate::RegexScanner).
//! - File-hash indicators have pattern `"<algo>:<hex>"` and are matched by
//!   [`HashIocScanner`] against each file's digest. The regex scanner skips
//!   them via [`is_hash_ioc`].
//! - Fuzzy-hash indicators have pattern `"tlsh:T1…"`. The same scanner
//!   computes each file's TLSH and reports files within
//!   [`FUZZY_MAX_DISTANCE`] of one, so a rebuilt or lightly patched sample
//!   still matches when its exact hash doesn't.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::Result;
use exfil_core::{Match, Rule, Severity, Snippet};

use crate::Scanner;

/// A file-hash algorithm used by IOC feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algo {
    /// MD5 (32 hex chars).
    Md5,
    /// SHA-1 (40 hex chars).
    Sha1,
    /// SHA-256 (64 hex chars).
    Sha256,
}

/// Parse a hash-IOC rule pattern `"<algo>:<hex>"`. `None` for anything else.
pub fn is_hash_ioc(pattern: &str) -> Option<(Algo, String)> {
    let (algo, hash) = pattern.split_once(':')?;
    let algo = match algo.to_ascii_lowercase().as_str() {
        "md5" => Algo::Md5,
        "sha1" => Algo::Sha1,
        "sha256" => Algo::Sha256,
        _ => return None,
    };
    let hash = hash.trim().to_ascii_lowercase();
    let expected = match algo {
        Algo::Md5 => 32,
        Algo::Sha1 => 40,
        Algo::Sha256 => 64,
    };
    if hash.len() == expected && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some((algo, hash))
    } else {
        None
    }
}

/// The largest TLSH distance reported as a match. Trend Micro's evaluation
/// puts the false-positive rate near zero at 30 and below.
pub const FUZZY_MAX_DISTANCE: i32 = 30;

/// TLSH needs this many bytes to say anything.
const TLSH_MIN_BYTES: usize = 50;

/// Parse a fuzzy-hash IOC pattern `"tlsh:T1<hex>"`. `None` for anything else.
pub fn is_fuzzy_ioc(pattern: &str) -> Option<tlsh2::TlshDefault> {
    let (algo, hash) = pattern.split_once(':')?;
    if !algo.eq_ignore_ascii_case("tlsh") {
        return None;
    }
    hash.trim().to_ascii_uppercase().parse().ok()
}

/// Classification carried onto a hash-IOC match.
struct IocMeta {
    name: String,
    severity: Option<Severity>,
    cwe: Option<String>,
}

/// Matches file digests against a set of known-bad hashes from IOC feeds.
pub struct HashIocScanner {
    /// Digests any loaded IOC uses; only these are computed.
    algos: HashSet<Algo>,
    /// (algo, lowercase hex) -> the IOC's metadata.
    sigs: HashMap<(Algo, String), IocMeta>,
    /// TLSH indicators, compared one by one.
    fuzzy: Vec<(tlsh2::TlshDefault, IocMeta)>,
}

impl HashIocScanner {
    /// Build from a rule set, keeping only the `algo:hash` (hash-IOC) rules.
    pub fn new(rules: &[Rule]) -> Self {
        let mut algos = HashSet::new();
        let mut sigs = HashMap::new();
        let mut fuzzy = Vec::new();
        for rule in rules {
            if let Some(tlsh) = is_fuzzy_ioc(&rule.pattern) {
                fuzzy.push((
                    tlsh,
                    IocMeta {
                        name: rule.name.clone(),
                        severity: rule.severity,
                        cwe: rule.cwe.clone(),
                    },
                ));
                continue;
            }
            if let Some((algo, hash)) = is_hash_ioc(&rule.pattern) {
                algos.insert(algo);
                sigs.insert(
                    (algo, hash),
                    IocMeta {
                        name: rule.name.clone(),
                        severity: rule.severity,
                        cwe: rule.cwe.clone(),
                    },
                );
            }
        }
        Self { algos, sigs, fuzzy }
    }

    /// Number of hash IOCs loaded, exact and fuzzy.
    pub fn len(&self) -> usize {
        self.sigs.len() + self.fuzzy.len()
    }

    /// Whether any hash IOCs are loaded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Hex digest of `content` under `algo`.
    fn digest(algo: Algo, content: &[u8]) -> String {
        use md5::{Digest as _, Md5};
        use sha1::Sha1;
        use sha2::{Digest, Sha256};
        match algo {
            Algo::Md5 => hex::encode(Md5::digest(content)),
            Algo::Sha1 => hex::encode(Sha1::digest(content)),
            Algo::Sha256 => hex::encode(Sha256::digest(content)),
        }
    }
}

impl Scanner for HashIocScanner {
    fn name(&self) -> &str {
        "ioc-hash"
    }

    /// Hash IOCs mostly name binaries.
    fn binary_safe(&self) -> bool {
        true
    }

    fn applies(&self, _path: &Path) -> bool {
        // Skip hashing entirely when no hash IOCs are loaded.
        !self.algos.is_empty() || !self.fuzzy.is_empty()
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        let mut matches = Vec::new();
        for &algo in &self.algos {
            let digest = Self::digest(algo, content);
            if let Some(meta) = self.sigs.get(&(algo, digest.clone())) {
                matches.push(Match {
                    rule: meta.name.clone(),
                    path: path.to_string_lossy().into_owned(),
                    line: 1,
                    col: 1,
                    snippet: Snippet::describe(format!(
                        "file {algo:?} digest matches IOC {:?}",
                        meta.name
                    )),
                    severity: meta.severity.or(Some(Severity::Critical)),
                    cwe: meta.cwe.clone().or_else(|| Some("CWE-506".into())),
                    cve: None,
                    known_exploited: None,
                    epss: None,
                    key: None,
                });
            }
        }
        if !self.fuzzy.is_empty() && content.len() >= TLSH_MIN_BYTES {
            if let Some(tlsh) = tlsh2::TlshDefaultBuilder::build_from(content) {
                for (known, meta) in &self.fuzzy {
                    let distance = tlsh.diff(known, true);
                    if distance > FUZZY_MAX_DISTANCE {
                        continue;
                    }
                    matches.push(Match {
                        rule: meta.name.clone(),
                        path: path.to_string_lossy().into_owned(),
                        line: 1,
                        col: 1,
                        snippet: Snippet::describe(format!(
                            "file is similar to IOC {:?} (TLSH distance {distance})",
                            meta.name
                        )),
                        // Similar isn't identical: a notch below an exact hit.
                        severity: meta.severity.or(Some(Severity::High)),
                        cwe: meta.cwe.clone().or_else(|| Some("CWE-506".into())),
                        cve: None,
                        known_exploited: None,
                        epss: None,
                        key: None,
                    });
                }
            }
        }
        Ok(matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_rule(name: &str, algo_hash: &str) -> Rule {
        Rule {
            name: name.into(),
            pattern: algo_hash.into(),
            description: String::new(),
            severity: Some(Severity::Critical),
            cwe: Some("CWE-506".into()),
            cve: None,
        }
    }

    /// A hash IOC must match a binary file.
    #[test]
    fn hash_iocs_match_binary_files() {
        use sha2::{Digest, Sha256};
        let bin = b"\x7fELF\x00\x01\x02 payload".to_vec();
        let hash = hex::encode(Sha256::digest(&bin));
        let rules = vec![hash_rule("evil-bin", &format!("sha256:{hash}"))];
        let (pipeline, _) =
            crate::pipeline_with_rules(rules, "", "", &[], exfil_core::SnippetPolicy::Redact, None)
                .unwrap();
        let out = pipeline
            .run_file_binary_only(std::path::Path::new("evil.bin"), bin)
            .unwrap();
        assert!(
            out.matches.iter().any(|m| m.rule == "evil-bin"),
            "{:?}",
            out.matches
        );
    }

    /// Some text with enough variety for TLSH, then a few changed bytes.
    fn sample(tweak: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        v[100..100 + tweak.len()].copy_from_slice(tweak);
        v
    }

    #[test]
    fn a_near_copy_matches_a_fuzzy_ioc_and_a_stranger_does_not() {
        let known = tlsh2::TlshDefaultBuilder::build_from(&sample(b"")).unwrap();
        let hash = String::from_utf8(known.hash().to_vec()).unwrap();
        let rules = vec![hash_rule("loader-family", &format!("tlsh:{hash}"))];
        let s = HashIocScanner::new(&rules);
        assert_eq!(s.len(), 1);
        assert!(s.applies(Path::new("x")));

        let near = s.scan(Path::new("a.bin"), &sample(b"patched!")).unwrap();
        assert_eq!(near.len(), 1, "{near:?}");
        assert!(near[0].snippet.contains("TLSH distance"));

        let other: Vec<u8> = (0..4096u32).map(|i| (i % 7) as u8 * 31).collect();
        assert!(s.scan(Path::new("b.bin"), &other).unwrap().is_empty());
        // Too small to hash is not a match.
        assert!(s.scan(Path::new("c.bin"), b"tiny").unwrap().is_empty());
    }

    #[test]
    fn fuzzy_patterns_are_recognized_and_kept_from_the_regex_scanner() {
        let known = tlsh2::TlshDefaultBuilder::build_from(&sample(b"")).unwrap();
        let hash = String::from_utf8(known.hash().to_vec()).unwrap();
        assert!(is_fuzzy_ioc(&format!("tlsh:{hash}")).is_some());
        assert!(is_fuzzy_ioc(&format!("TLSH:{}", hash.to_lowercase())).is_some());
        assert!(is_fuzzy_ioc("tlsh:T1nothex").is_none());
        assert!(is_fuzzy_ioc(&format!("sha256:{hash}")).is_none());
        // A pattern the regex engine would reject must not reach it.
        crate::RegexScanner::new(vec![hash_rule("f", &format!("tlsh:{hash}"))]).unwrap();
    }

    #[test]
    fn is_hash_ioc_recognizes_algos_and_rejects_others() {
        assert_eq!(
            is_hash_ioc("md5:d41d8cd98f00b204e9800998ecf8427e"),
            Some((Algo::Md5, "d41d8cd98f00b204e9800998ecf8427e".into()))
        );
        assert!(is_hash_ioc("sha256:abc").is_none(), "wrong length");
        assert!(is_hash_ioc("evil\\.com").is_none(), "content regex");
        assert!(is_hash_ioc("sha999:deadbeef").is_none(), "unknown algo");
        // uppercase hex normalizes to lower.
        assert_eq!(
            is_hash_ioc("SHA1:DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")
                .unwrap()
                .1,
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    #[test]
    fn matches_known_bad_sha256() {
        let content = b"malware payload";
        let sha = super::HashIocScanner::digest(Algo::Sha256, content);
        let scanner = HashIocScanner::new(&[hash_rule("evil-bin", &format!("sha256:{sha}"))]);
        assert_eq!(scanner.len(), 1);
        assert!(scanner.applies(Path::new("x")));

        let m = scanner.scan(Path::new("mal.bin"), content).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "evil-bin");
        assert_eq!(m[0].severity, Some(Severity::Critical));

        // A different file does not match.
        assert!(scanner.scan(Path::new("ok"), b"benign").unwrap().is_empty());
    }

    #[test]
    fn empty_scanner_does_not_apply() {
        let scanner = HashIocScanner::new(&[Rule {
            name: "content".into(),
            pattern: "evil".into(), // not a hash IOC
            description: String::new(),
            severity: None,
            cwe: None,
            cve: None,
        }]);
        assert!(scanner.is_empty());
        assert!(!scanner.applies(Path::new("x")));
        assert!(scanner.scan(Path::new("x"), b"evil").unwrap().is_empty());
    }

    #[test]
    fn multiple_algos_are_each_checked() {
        let content = b"bad";
        let md5 = super::HashIocScanner::digest(Algo::Md5, content);
        let sha256 = super::HashIocScanner::digest(Algo::Sha256, content);
        let scanner = HashIocScanner::new(&[
            hash_rule("by-md5", &format!("md5:{md5}")),
            hash_rule("by-sha256", &format!("sha256:{sha256}")),
        ]);
        let m = scanner.scan(Path::new("f"), content).unwrap();
        // Both algorithms match the same file: two findings.
        assert_eq!(m.len(), 2);
    }
}
