//! Domain typosquatting / brand-impersonation detection.
//!
//! An offline `Indicators -> Matches` task over domains from the
//! [`IndicatorExtractor`](crate::indicator) and the [`Indicators`] it
//! produces. Flags, against a list of protected brands:
//!
//! 1. Lookalike registrable domains (`paypa1.com`, `g00gle.com`,
//!    `micrsoft.com`): homoglyph or single-edit variants of a brand.
//! 2. A brand as a subdomain of someone else's domain
//!    (`paypal.secure-login.com`).
//!
//! Exact brand domains and their real subdomains never fire.

use std::path::Path;

use anyhow::Result;
use exfil_core::{Match, Severity, Snippet};
use exfil_task::{Artifact, ArtifactKind, FileTask, Indicators};

/// Registrable labels of high-value brands frequently impersonated. Compared
/// against the second-level label of each observed domain.
const BRANDS: &[&str] = &[
    "google",
    "paypal",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "netflix",
    "github",
    "gitlab",
    "linkedin",
    "twitter",
    "dropbox",
    "adobe",
    "oracle",
    "cisco",
    "coinbase",
    "binance",
    "wellsfargo",
    "bankofamerica",
    "chase",
    "citibank",
    "outlook",
    "office365",
    "docusign",
];

/// Flags domains that impersonate a protected brand.
pub struct DomainTyposquatScanner {
    brands: Vec<String>,
}

impl Default for DomainTyposquatScanner {
    fn default() -> Self {
        Self {
            brands: BRANDS.iter().map(|b| b.to_string()).collect(),
        }
    }
}

impl DomainTyposquatScanner {
    /// Use a custom brand list (registrable labels, e.g. `"acme"`).
    pub fn with_brands(brands: Vec<String>) -> Self {
        Self { brands }
    }

    /// Classify one domain against the brand list, if it looks like an
    /// impersonation. Returns `(rule, description)`.
    fn classify(&self, domain: &str) -> Option<(&'static str, String)> {
        // By the public suffix list, so `www.google.co.uk` is Google's.
        let registrable = crate::domain::registrable(domain)?;
        let reg_label = registrable.split('.').next()?;
        let lower = domain.trim_end_matches('.').to_ascii_lowercase();
        let subdomain = lower
            .strip_suffix(registrable.as_str())
            .unwrap_or("")
            .trim_end_matches('.');
        let sub_labels: Vec<&str> = subdomain.split('.').filter(|l| !l.is_empty()).collect();

        for brand in &self.brands {
            // Exact registrable brand (or a legitimate subdomain of it) is fine.
            if reg_label == brand {
                return None;
            }
            // Lookalike registrable label.
            if is_lookalike(reg_label, brand) {
                return Some((
                    "typosquat-domain",
                    format!("domain {domain:?} mimics brand {brand:?}"),
                ));
            }
            // Brand used as a subdomain of a different registrable domain.
            if sub_labels.contains(&brand.as_str()) {
                return Some((
                    "brand-subdomain",
                    format!("brand {brand:?} used as a subdomain in {domain:?}"),
                ));
            }
        }
        None
    }

    /// Run over an [`Indicators`] set, one finding per suspicious domain.
    fn analyze(&self, indicators: &Indicators, path: &str) -> Vec<Match> {
        let mut matches = Vec::new();
        for domain in &indicators.domains {
            if let Some((rule, what)) = self.classify(domain) {
                matches.push(Match {
                    rule: rule.into(),
                    path: path.to_string(),
                    line: 0,
                    col: 1,
                    snippet: Snippet::describe(what),
                    severity: Some(Severity::High),
                    cwe: Some("CWE-1007".into()),
                    ..Default::default()
                });
            }
        }
        matches
    }
}

impl FileTask for DomainTyposquatScanner {
    fn name(&self) -> &str {
        "typosquat"
    }

    fn needs(&self) -> ArtifactKind {
        ArtifactKind::Indicators
    }

    fn provides(&self) -> ArtifactKind {
        ArtifactKind::Matches
    }

    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact> {
        let Artifact::Indicators(ind) = input else {
            anyhow::bail!("typosquat: expected Indicators input");
        };
        Ok(Artifact::Matches(
            self.analyze(ind, &path.to_string_lossy()),
        ))
    }
}

/// Whether `label` impersonates `brand`, via the shared near-miss test.
fn is_lookalike(label: &str, brand: &str) -> bool {
    crate::nearmiss::impersonates(label, brand)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ind(domains: &[&str]) -> Indicators {
        Indicators {
            domains: domains.iter().map(|d| d.to_string()).collect(),
            ..Default::default()
        }
    }

    fn run(domains: &[&str]) -> Vec<Match> {
        DomainTyposquatScanner::default().analyze(&ind(domains), "f")
    }

    #[test]
    fn flags_single_edit_typosquat() {
        let m = run(&["paypa1.com"]); // 1 vs l → edit distance 1
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "typosquat-domain");
        assert!(m[0].snippet.contains("paypal"), "{}", m[0].snippet);
    }

    #[test]
    fn flags_homoglyph_digit_swap() {
        let m = run(&["g00gle.com"]); // 00 → oo, edit distance 2 but homoglyph 0
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "typosquat-domain");
    }

    #[test]
    fn a_brand_under_a_two_part_suffix_is_the_brand() {
        assert!(run(&["www.google.co.uk", "amazon.co.uk", "apple.com.cn"]).is_empty());
        assert_eq!(run(&["g00gle.co.uk"]).len(), 1);
    }

    #[test]
    fn flags_brand_as_subdomain() {
        let m = run(&["paypal.secure-login.com"]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "brand-subdomain");
    }

    #[test]
    fn legitimate_brand_and_subdomain_not_flagged() {
        let m = run(&["paypal.com", "login.paypal.com", "www.google.com"]);
        assert!(m.is_empty(), "{m:?}");
    }

    #[test]
    fn unrelated_domain_not_flagged() {
        let m = run(&["example.com", "rust-lang.org"]);
        assert!(m.is_empty(), "{m:?}");
    }

    #[test]
    fn task_metadata_and_wrong_input() {
        let s = DomainTyposquatScanner::default();
        assert_eq!(s.name(), "typosquat");
        assert_eq!(s.needs(), ArtifactKind::Indicators);
        assert_eq!(s.provides(), ArtifactKind::Matches);
        let err = s
            .run(Path::new("f"), &Artifact::Matches(vec![]))
            .unwrap_err();
        assert!(err.to_string().contains("expected Indicators"), "{err}");
    }

    #[test]
    fn osa_distance_basics() {
        assert_eq!(crate::nearmiss::distance("paypal", "paypa1"), 1);
        assert_eq!(crate::nearmiss::distance("ab", "ba"), 1); // transposition
        assert_eq!(crate::nearmiss::distance("abc", "abc"), 0);
        // Empty-operand fast paths.
        assert_eq!(crate::nearmiss::distance("", "abc"), 3);
        assert_eq!(crate::nearmiss::distance("abc", ""), 3);
    }

    #[test]
    fn custom_brands_and_multi_digit_homoglyphs() {
        let s = DomainTyposquatScanner::with_brands(vec!["greats".into()]);
        // "9r3475" folds (9->g, 3->e, 4->a, 7->t, 5->s) to the brand "greats".
        let m = s.analyze(&ind(&["9r3475.com"]), "f");
        assert_eq!(m.len(), 1, "{m:?}");
        // The exact brand isn't a typosquat, and a single-label host is ignored.
        assert!(s
            .analyze(&ind(&["greats.com", "localhost"]), "f")
            .is_empty());
    }
}
