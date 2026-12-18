//! PII detection: find personally identifiable information in file content.
//!
//! [`PiiScanner`] flags emails, US SSNs, card numbers, phone numbers, and
//! IBANs, offline.
//!
//! - Candidates are validated: cards by Luhn, SSNs by SSA structure rules,
//!   IBANs by mod-97. Otherwise every 16-digit order number would match.
//! - Snippets are masked (`j••••@••••.com`, `••••••••••••1234`) so the
//!   findings store doesn't leak PII itself.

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
    /// Extra check on the raw match (Luhn, SSA rules). `None` if the pattern
    /// is enough.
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
        // Simple patterns; `validate` does the false-positive filtering.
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
                // 13-19 digits, optionally single-space/dash separated.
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
                // Unbroken, or in the printed form with a space every four
                // characters (`GB82 WEST 1234 …`).
                re: Regex::new(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
                    .unwrap(),
                validate: Some(iban_valid),
                window: Some(iban_window),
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
                if p.rule == "pii-email" && in_url_credentials(&hit) {
                    continue;
                }
                matches.push(Match {
                    rule: p.rule.into(),
                    path: path_str.clone(),
                    line: hit.line,
                    col: hit.col,
                    // Never store raw PII. Cards keep PCI last-four; the rest
                    // use the shared mask.
                    snippet: match mask_card(hit.text) {
                        Some(masked) => Snippet::verbatim(format!("{}: {masked}", p.label)),
                        None => Snippet::mask_value(p.label, hit.text),
                    },
                    severity: Some(p.severity),
                    cwe: Some(p.cwe.into()),
                    ..Default::default()
                });
            }
        }
        matches.sort_by_key(|m| (m.line, m.col));
        Ok(matches)
    }
}

/// Whether an email-shaped hit is really the `password@host` end of a URL
/// with credentials (`postgres://admin:hunter2@db`). The credentials rule
/// reports those.
fn in_url_credentials(hit: &crate::text::Hit) -> bool {
    let start = hit.text.as_ptr() as usize - hit.line_text.as_ptr() as usize;
    let before = &hit.line_text[..start];
    // Past the whole separator: a no-break space is two bytes.
    let token = before
        .char_indices()
        .rfind(|&(_, c)| c.is_whitespace() || "\"'`<>(".contains(c))
        .map_or(before, |(i, c)| &before[i + c.len_utf8()..]);
    // Only userinfo, straight after `://`: an address in a path or query
    // (`?email=alice@corp.com`) is still an address.
    token
        .rsplit_once("://")
        .is_some_and(|(_, rest)| !rest.contains(['/', '?', '#']))
}

/// Mask a card-like value PCI-style (last four digits), or `None` when `raw`
/// isn't just digits and separators. Everything else uses
/// [`Snippet::mask_value`].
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

/// Byte range of the longest run of whole digit groups in `raw` that is a
/// Luhn-valid card number. The regex is greedy, so a CVV, expiry or reference
/// number next to the card ends up in the match. Earliest wins on ties.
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
    // No card number starts with 0, and all-zero is a placeholder that
    // passes the checksum.
    if ds.len() < 13 || ds.len() > 19 || ds[0] == 0 {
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

/// US SSA structural rules: area not `000`/`666`/`900-999`, group not `00`,
/// serial not `0000`.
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

/// The longest valid IBAN at the start of `raw`, cut at a space. The regex is
/// greedy, so `ES91 2100 0418 4502 0005 1332 EUR` takes the word after it.
fn iban_window(raw: &str) -> Option<(usize, usize)> {
    raw.char_indices()
        .filter(|&(_, c)| c == ' ')
        .map(|(i, _)| i)
        .rev()
        .find(|&end| iban_valid(&raw[..end]))
        .map(|end| (0, end))
}

/// IBAN mod-97 check (ISO 7064): move the first four chars to the end, map
/// A=10..Z=35, and check the number mod 97 == 1.
fn iban_valid(raw: &str) -> bool {
    let raw: String = raw.chars().filter(|c| *c != ' ').collect();
    // `\d` admits any Unicode digit; non-ASCII can't be split at a fixed byte.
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

    /// A card is found with a CVV, expiry or reference number next to it, at
    /// the card's own column.
    #[test]
    fn an_address_in_a_url_s_query_is_still_an_address_and_zeros_aren_t_a_card() {
        let m = scan("https://x.com/unsub?email=alice@corp.com\n");
        assert!(m.iter().any(|m| m.rule == "pii-email"), "{m:?}");
        let m = scan("postgres://admin:hunter2@db.internal/app\n");
        assert!(!m.iter().any(|m| m.rule == "pii-email"), "{m:?}");
        assert!(!luhn_valid("0000 0000 0000 0000"));
        assert!(luhn_valid("4111 1111 1111 1111"));
    }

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

    /// A 3-byte Unicode digit across the IBAN's fourth byte used to panic.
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
    fn a_printed_iban_with_spaces_is_found() {
        let m = scan("IBAN GB82 WEST 1234 5698 7654 32\n");
        assert!(rules(&m).contains(&"pii-iban"), "{:?}", rules(&m));
        assert!(!rules(&scan("IBAN GB82 WEST 1234 5698 7654 33\n")).contains(&"pii-iban"));
    }

    #[test]
    fn a_password_in_a_url_is_not_an_email() {
        let m = scan("url: postgres://admin:hunter2@db.internal:5432/app\n");
        assert!(!rules(&m).contains(&"pii-email"), "{:?}", rules(&m));
        let m = scan("contact: admin@example.com\n");
        assert!(rules(&m).contains(&"pii-email"), "{:?}", rules(&m));
    }

    #[test]
    fn a_valid_iban_is_found_before_a_trailing_word() {
        for line in [
            "IBAN ES91 2100 0418 4502 0005 1332 EUR\n",
            "BE68539007547034 2024\n",
        ] {
            let found = scan(line);
            assert!(
                found.iter().any(|m| m.rule == "pii-iban"),
                "{line}: {found:?}"
            );
        }
    }

    #[test]
    fn a_no_break_space_before_an_email_does_not_panic() {
        let found = scan("x\u{a0}alice@example.com\n");
        assert!(found.iter().any(|m| m.rule == "pii-email"), "{found:?}");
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
        // mask_card: only digits and separators, keeps the last four.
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
