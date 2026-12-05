//! PII detection: find personally identifiable information in file content.
//!
//! A [`PiiScanner`] flags emails, US Social Security numbers, credit-card
//! numbers, phone numbers, and IBANs. It is fully **offline** — plain pattern
//! matching plus structural validation, no network, no feeds. It plugs into the
//! same [`Scanner`](crate::Scanner) trait as the regex and IOC scanners
//! (`Bytes → Matches`).
//!
//! Two design choices keep it useful rather than noisy:
//!
//! - **Validation, not just patterns.** Credit-card candidates must pass the
//!   Luhn checksum; SSNs must satisfy the SSA's structural rules (no `000`/`666`
//!   area, etc.). A bare regex for "16 digits" would flag every order number;
//!   the checksum cuts almost all of that.
//! - **Masked snippets.** The finding's snippet shows a *masked* form of the
//!   match (`j••••@••••.com`, `••••••••••••1234`), never the raw PII — so the
//!   findings store and reports don't themselves become a PII leak.

use std::path::Path;

use anyhow::Result;
use exfil_core::{Match, Severity, Snippet};
use regex::Regex;

use crate::Scanner;

/// Narrows a match that failed validation to the part that passes, as
/// a byte range of the match.
type Window = fn(&str) -> Option<(usize, usize)>;

/// One kind of PII, with how to detect and classify it.
struct Pattern {
    /// Rule id carried onto the finding, e.g. `pii-email`.
    rule: &'static str,
    /// What it detects (for the finding snippet prefix).
    label: &'static str,
    /// The compiled detector.
    re: Regex,
    /// Extra structural check on the raw match (Luhn, SSA rules). `None` = the
    /// pattern alone is sufficient.
    validate: Option<fn(&str) -> bool>,
    severity: Severity,
    cwe: &'static str,
    /// For a match `validate` rejects, the byte range of a part of it that
    /// passes, if any: a card number with other digits run up against it.
    window: Option<Window>,
}

/// Flags personally identifiable information (PII) in text content.
pub struct PiiScanner {
    patterns: Vec<Pattern>,
}

impl Default for PiiScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl PiiScanner {
    /// Build the scanner with its built-in PII patterns.
    pub fn new() -> Self {
        // These patterns are deliberately simple; the false-positive control is
        // the `validate` checksum/structure pass, not regex cleverness.
        let patterns = vec![
            Pattern {
                rule: "pii-email",
                label: "email address",
                re: Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap(),
                validate: None,
                window: None,
                severity: Severity::Medium,
                cwe: "CWE-359",
            },
            Pattern {
                rule: "pii-ssn",
                label: "US SSN",
                re: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap(),
                validate: Some(ssn_valid),
                window: None,
                severity: Severity::High,
                cwe: "CWE-359",
            },
            Pattern {
                rule: "pii-credit-card",
                label: "credit card number",
                // 13–19 digits, optionally single-space/dash separated.
                re: Regex::new(r"\b\d(?:[ \-]?\d){12,18}\b").unwrap(),
                validate: Some(luhn_valid),
                window: Some(card_window),
                severity: Severity::High,
                cwe: "CWE-359",
            },
            Pattern {
                rule: "pii-phone",
                // Require separators/parens so bare digit runs (IDs) don't match.
                label: "phone number",
                re: Regex::new(r"\b(?:\+?1[ .\-])?\(?\d{3}\)?[ .\-]\d{3}[ .\-]\d{4}\b").unwrap(),
                validate: None,
                window: None,
                severity: Severity::Low,
                cwe: "CWE-359",
            },
            Pattern {
                rule: "pii-iban",
                label: "IBAN",
                re: Regex::new(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b").unwrap(),
                validate: Some(iban_valid),
                window: None,
                severity: Severity::Medium,
                cwe: "CWE-359",
            },
        ];
        Self { patterns }
    }
}

impl Scanner for PiiScanner {
    fn name(&self) -> &str {
        "pii"
    }

    fn applies(&self, _path: &Path) -> bool {
        true
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        let text = String::from_utf8_lossy(content);
        let path_str = path.to_string_lossy().into_owned();
        let mut matches = Vec::new();

        for p in &self.patterns {
            for mut hit in crate::text::hits(&text, &p.re) {
                if let Some(check) = p.validate {
                    if !check(hit.text) {
                        let Some((from, to)) = p.window.and_then(|w| w(hit.text)) else {
                            continue;
                        };
                        hit.col += hit.text[..from].chars().count() as u32;
                        hit.text = &hit.text[from..to];
                    }
                }
                matches.push(Match {
                    rule: p.rule.into(),
                    path: path_str.clone(),
                    line: hit.line,
                    col: hit.col,
                    // Masked so the finding never stores the raw PII. Card
                    // numbers keep their own PCI-shaped rule; everything else
                    // goes through the shared mask, so PII and credential
                    // findings are redacted the same way.
                    snippet: match mask_card(hit.text) {
                        Some(masked) => Snippet::verbatim(format!("{}: {masked}", p.label)),
                        None => Snippet::mask_value(p.label, hit.text),
                    },
                    severity: Some(p.severity),
                    cwe: Some(p.cwe.into()),
                    cve: None,
                    known_exploited: None,
                    epss: None,
                });
            }
        }
        matches.sort_by_key(|m| (m.line, m.col));
        Ok(matches)
    }
}

/// Mask a card-like value PCI-style — last four digits only — or `None` when
/// `raw` is not a bare run of digits and separators.
///
/// This is the one masking rule PII keeps for itself: "last four" is a payments
/// convention about card numbers, not a general property of secrets. Everything
/// else uses [`Snippet::mask_value`], so a leaked password and a leaked email
/// are redacted the same way.
fn mask_card(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 13
        || !raw
            .chars()
            .all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
    {
        return None;
    }
    Some(format!("{}{}", "•".repeat(12), &digits[digits.len() - 4..]))
}

/// Luhn checksum over the digits of `raw` (ignoring spaces/dashes). Valid card
/// numbers are 13–19 digits and satisfy Luhn.
/// The longest run of whole digit groups inside `raw` that is a Luhn-valid
/// card number, as a byte range: the regex is greedy, so a CVV or expiry after
/// the card, or a reference number before it, joins the match and fails Luhn
/// as a whole. Earliest wins among runs of equal length.
fn card_window(raw: &str) -> Option<(usize, usize)> {
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut start = None;
    for (i, c) in raw.char_indices() {
        match (c.is_ascii_digit(), start) {
            (true, None) => start = Some(i),
            (false, Some(st)) => {
                groups.push((st, i));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(st) = start {
        groups.push((st, raw.len()));
    }
    let mut best: Option<(usize, usize, usize)> = None;
    for i in 0..groups.len() {
        for j in i..groups.len() {
            let (from, to) = (groups[i].0, groups[j].1);
            let digits = raw[from..to].chars().filter(char::is_ascii_digit).count();
            if digits > 19 {
                break;
            }
            if (i, j) != (0, groups.len() - 1)
                && luhn_valid(&raw[from..to])
                && best.is_none_or(|(n, _, _)| digits > n)
            {
                best = Some((digits, from, to));
            }
        }
    }
    best.map(|(_, from, to)| (from, to))
}

fn luhn_valid(raw: &str) -> bool {
    let ds: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if ds.len() < 13 || ds.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in ds.iter().rev() {
        let mut x = d;
        if double {
            x *= 2;
            if x > 9 {
                x -= 9;
            }
        }
        sum += x;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// US SSA structural rules: area is not `000`/`666`/`900–999`, group is not
/// `00`, serial is not `0000`. Cuts obvious placeholders like `123-45-6789`'s
/// invalid cousins and sequential test data.
fn ssn_valid(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split('-').collect();
    if parts.len() != 3 {
        return false;
    }
    let (Ok(area), Ok(group), Ok(serial)) = (
        parts[0].parse::<u32>(),
        parts[1].parse::<u32>(),
        parts[2].parse::<u32>(),
    ) else {
        return false;
    };
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// IBAN mod-97 validation (ISO 7064): move the first four chars to the end,
/// convert letters to numbers (A=10…Z=35), and check the big number ≡ 1 mod 97.
fn iban_valid(raw: &str) -> bool {
    // The pattern's `\d` admits any Unicode digit; an IBAN is ASCII, and only
    // ASCII can be split at a fixed byte.
    if !raw.is_ascii() || raw.len() < 15 || raw.len() > 34 {
        return false;
    }
    let rearranged: String = raw[4..].chars().chain(raw[..4].chars()).collect();
    let mut remainder = 0u32;
    for c in rearranged.chars() {
        let value = if c.is_ascii_digit() {
            c as u32 - '0' as u32
        } else if c.is_ascii_uppercase() {
            c as u32 - 'A' as u32 + 10
        } else {
            return false;
        };
        // Fold digit by digit to avoid overflow on long IBANs.
        if value >= 10 {
            remainder = (remainder * 100 + value) % 97;
        } else {
            remainder = (remainder * 10 + value) % 97;
        }
    }
    remainder == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(src: &str) -> Vec<Match> {
        PiiScanner::new()
            .scan(Path::new("f.txt"), src.as_bytes())
            .unwrap()
    }

    fn rules(m: &[Match]) -> Vec<&str> {
        m.iter().map(|x| x.rule.as_str()).collect()
    }

    /// A card number is found when other digits sit next to it: a CVV or an
    /// expiry after it, a reference number before it. Its column is the
    /// card's own.
    #[test]
    fn a_card_next_to_other_digits_is_found() {
        for (src, col) in [
            ("4111 1111 1111 1111 123", 1),
            ("4111-1111-1111-1111 12 25", 1),
            ("ref 99 4111 1111 1111 1111", 8),
        ] {
            let m: Vec<_> = scan(src)
                .into_iter()
                .filter(|m| m.rule == "pii-credit-card")
                .collect();
            assert_eq!(m.len(), 1, "{src}: {m:?}");
            assert_eq!(m[0].col, col, "{src}");
            assert!(m[0].snippet.ends_with("1111"), "{src}: {}", m[0].snippet);
        }
    }

    /// `\d` matches any Unicode digit; a 3-byte one across the IBAN's fourth
    /// byte used to panic the slice that rearranges it.
    #[test]
    fn a_unicode_digit_in_an_iban_does_not_panic() {
        let m = scan("x GB\u{0966}1WEST12345698765432 y\n");
        assert!(!rules(&m).contains(&"pii-iban"), "{:?}", rules(&m));
    }

    #[test]
    fn flags_email_with_masked_snippet() {
        let m = scan("contact: alice@example.com please\n");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "pii-email");
        // The raw address must NOT appear; a masked form must.
        assert!(
            !m[0].snippet.contains("alice@example.com"),
            "{}",
            m[0].snippet
        );
        assert!(m[0].snippet.contains('•'), "{}", m[0].snippet);
        assert_eq!(m[0].line, 1);
    }

    #[test]
    fn valid_ssn_flagged_invalid_rejected() {
        // 001-01-0001 is structurally valid; 000-12-3456 (area 000) is not.
        let m = scan("ssn 001-01-0001 here\nbad 000-12-3456\n666-01-0001\n");
        let r = rules(&m);
        assert_eq!(r.iter().filter(|x| **x == "pii-ssn").count(), 1, "{m:?}");
    }

    #[test]
    fn credit_card_requires_luhn() {
        // 4111 1111 1111 1111 is a Luhn-valid Visa test number; the +1 variant is not.
        let ok = scan("card 4111 1111 1111 1111 end\n");
        assert!(rules(&ok).contains(&"pii-credit-card"), "{ok:?}");
        let bad = scan("num 4111 1111 1111 1112 end\n");
        assert!(!rules(&bad).contains(&"pii-credit-card"), "{bad:?}");
    }

    #[test]
    fn credit_card_snippet_keeps_last_four_only() {
        let m = scan("4111 1111 1111 1111\n");
        let cc = m.iter().find(|x| x.rule == "pii-credit-card").unwrap();
        assert!(cc.snippet.ends_with("1111"), "{}", cc.snippet);
        assert!(!cc.snippet.contains("4111"), "{}", cc.snippet);
    }

    #[test]
    fn phone_needs_separators() {
        let m = scan("call +1 415-555-0132 now\n");
        assert!(rules(&m).contains(&"pii-phone"), "{m:?}");
        // A bare 10-digit id must not match as a phone.
        let id = scan("order 4155550132 shipped\n");
        assert!(!rules(&id).contains(&"pii-phone"), "{id:?}");
    }

    #[test]
    fn iban_mod97_validates() {
        // A canonical valid IBAN vs a corrupted one.
        let ok = scan("iban GB82WEST12345698765432 ok\n");
        assert!(rules(&ok).contains(&"pii-iban"), "{ok:?}");
        let bad = scan("iban GB82WEST12345698765431 no\n");
        assert!(!rules(&bad).contains(&"pii-iban"), "{bad:?}");
    }

    #[test]
    fn clean_text_produces_nothing() {
        let m = scan("just some ordinary prose with no secrets\n");
        assert!(m.is_empty(), "{m:?}");
    }

    #[test]
    fn scanner_metadata() {
        let s = PiiScanner::new();
        assert_eq!(s.name(), "pii");
        assert!(s.applies(Path::new("anything")));
    }

    #[test]
    fn validator_edge_cases() {
        // mask_card: only a bare run of digits and separators is card-shaped,
        // and it keeps the last four PCI-style. Everything else returns None
        // and falls through to the shared redaction.
        assert_eq!(
            mask_card("4111 1111 1111 1111").as_deref(),
            Some("••••••••••••1111")
        );
        assert_eq!(mask_card("123-45-6789"), None, "too few digits for a card");
        assert_eq!(mask_card("GB82WEST12345698765432"), None, "letters present");

        // luhn: out-of-range lengths reject; a valid Visa exercises the
        // doubling-over-nine subtraction; a bad checksum fails.
        assert!(!luhn_valid("1234")); // too short
        assert!(luhn_valid("4111111111111111")); // valid Visa test number
        assert!(!luhn_valid("4111111111111112")); // fails checksum

        // ssn: wrong part count and non-numeric parts are rejected.
        assert!(!ssn_valid("12-3456")); // two parts
        assert!(!ssn_valid("abc-de-fghi")); // parse fails
        assert!(ssn_valid("123-45-6789")); // structurally valid

        // iban: out-of-range length and a non-alphanumeric char are rejected.
        assert!(!iban_valid("GB82")); // too short
        assert!(!iban_valid("GB00abcdefghijklmno")); // lowercase char
    }
}
