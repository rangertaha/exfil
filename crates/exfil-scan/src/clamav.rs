//! ClamAV-style malware signature matching, pure Rust.
//!
//! Supports a subset of ClamAV's formats, without libclamav:
//!
//! - Hash signatures (`.hdb` MD5, `.hsb` SHA): `hash:size:name`. Matches when
//!   the digest equals `hash` and the size equals `size` (or `size` is `*`).
//! - Body signatures (`.ndb`): `name:target:offset:hexsig`. Literal hex only,
//!   matched as raw bytes with Aho-Corasick. Signatures with ClamAV wildcards
//!   (`*`, `?`, `{n}`, `(a|b)`) are skipped and counted.
//!
//! Signatures are loaded from files listed under `[plugins.clamav]` in config.

use std::collections::HashMap;
use std::path::Path;

use aho_corasick::AhoCorasick;
use anyhow::Result;
use exfil_core::{Match, Severity, Snippet};

/// A parsed hash signature: expected size (None = any) and malware name.
struct HashSig {
    size: Option<u64>,
    name: String,
}

/// Which digest a hash signature uses, inferred from its hex length.
#[derive(PartialEq, Eq, Hash, Clone, Copy)]
enum HashKind {
    Md5,
    Sha1,
    Sha256,
}

/// Matches files against ClamAV hash and literal-body signatures.
pub struct ClamavScanner {
    /// (kind, lowercase hex) -> signature.
    hashes: HashMap<(HashKind, String), HashSig>,
    /// Which hash kinds are present (compute only those digests).
    kinds: Vec<HashKind>,
    /// Sizes named by hash signatures, or `None` if one matches any size.
    /// Files of other sizes are not hashed.
    sizes: Option<std::collections::HashSet<u64>>,
    /// Aho-Corasick automaton over literal body signatures, if any.
    body: Option<AhoCorasick>,
    /// Malware names parallel to the body automaton's patterns.
    body_names: Vec<String>,
    /// Where each body signature may match, by its index.
    body_rules: Vec<Placement>,
}

/// Where an `.ndb` body signature applies: its file type and offset.
#[derive(Clone, Copy)]
struct Placement {
    target: Target,
    /// An absolute offset the pattern must start at; anywhere when None.
    at: Option<usize>,
}

/// The `.ndb` file types exfil can tell apart from the first bytes.
#[derive(Clone, Copy)]
enum Target {
    Any,
    Pe,
    Elf,
    MachO,
    Pdf,
}

impl Target {
    /// From an `.ndb` target number. None for types exfil can't recognise,
    /// whose signatures would otherwise match any file.
    fn parse(n: &str) -> Option<Target> {
        Some(match n {
            "0" => Target::Any,
            "1" => Target::Pe,
            "6" => Target::Elf,
            "9" => Target::MachO,
            "10" => Target::Pdf,
            _ => return None,
        })
    }

    fn matches(self, content: &[u8]) -> bool {
        match self {
            Target::Any => true,
            Target::Pe => content.starts_with(b"MZ"),
            Target::Elf => content.starts_with(b"\x7fELF"),
            Target::MachO => [
                [0xfe, 0xed, 0xfa, 0xce],
                [0xfe, 0xed, 0xfa, 0xcf],
                [0xce, 0xfa, 0xed, 0xfe],
                [0xcf, 0xfa, 0xed, 0xfe],
                [0xca, 0xfe, 0xba, 0xbe],
            ]
            .iter()
            .any(|m| content.starts_with(m)),
            Target::Pdf => content.starts_with(b"%PDF"),
        }
    }
}

impl ClamavScanner {
    /// Parse ClamAV-format signature text (hash and `.ndb` lines mixed).
    /// Returns the scanner and the number of signatures skipped (wildcarded
    /// body sigs or malformed lines).
    pub fn from_signatures(text: &str) -> (Self, usize) {
        let mut hashes = HashMap::new();
        let mut body_patterns: Vec<Vec<u8>> = Vec::new();
        let mut body_names = Vec::new();
        let mut body_rules = Vec::new();
        let mut skipped = 0;

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(':').collect();
            match parse_line(&fields) {
                Some(Parsed::Hash { kind, hex, sig }) => {
                    hashes.insert((kind, hex), sig);
                }
                Some(Parsed::Body { name, bytes, place }) => {
                    body_patterns.push(bytes);
                    body_names.push(name);
                    body_rules.push(place);
                }
                None => skipped += 1,
            }
        }

        let mut kinds = Vec::new();
        if hashes.keys().any(|(k, _)| *k == HashKind::Md5) {
            kinds.push(HashKind::Md5);
        }
        if hashes.keys().any(|(k, _)| *k == HashKind::Sha1) {
            kinds.push(HashKind::Sha1);
        }
        if hashes.keys().any(|(k, _)| *k == HashKind::Sha256) {
            kinds.push(HashKind::Sha256);
        }
        let sizes = hashes.values().map(|s: &HashSig| s.size).collect();
        let body = if body_patterns.is_empty() {
            None
        } else {
            AhoCorasick::new(&body_patterns).ok()
        };

        (
            Self {
                hashes,
                kinds,
                sizes,
                body,
                body_names,
                body_rules,
            },
            skipped,
        )
    }

    /// Total signatures loaded (hash + body).
    pub fn len(&self) -> usize {
        self.hashes.len() + self.body_names.len()
    }

    /// Whether no signatures are loaded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether a file of `len` bytes could match a hash signature.
    fn needs_digest(&self, len: u64) -> bool {
        !self.kinds.is_empty() && self.sizes.as_ref().is_none_or(|s| s.contains(&len))
    }

    fn digest(kind: HashKind, content: &[u8]) -> String {
        use md5::Md5;
        use sha2::{Digest, Sha256};
        match kind {
            HashKind::Md5 => hex::encode(Md5::digest(content)),
            HashKind::Sha1 => hex::encode(sha1::Sha1::digest(content)),
            HashKind::Sha256 => hex::encode(Sha256::digest(content)),
        }
    }
}

impl crate::Scanner for ClamavScanner {
    fn name(&self) -> &str {
        "clamav"
    }

    fn applies(&self, _path: &Path) -> bool {
        !self.is_empty()
    }

    fn binary_safe(&self) -> bool {
        true
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        let path_str = path.to_string_lossy();
        let mut matches = Vec::new();
        let finding = |name: &str, what: &str| Match {
            rule: format!("clamav:{name}"),
            path: path_str.to_string(),
            line: 1,
            col: 1,
            snippet: Snippet::describe(format!("ClamAV signature {name:?} matched ({what})")),
            severity: Some(Severity::Critical),
            cwe: Some("CWE-506".into()),
            ..Default::default()
        };

        // Hash signatures (size-gated).
        let kinds = if self.needs_digest(content.len() as u64) {
            &self.kinds[..]
        } else {
            &[]
        };
        for &kind in kinds {
            let digest = Self::digest(kind, content);
            if let Some(sig) = self.hashes.get(&(kind, digest)) {
                if sig.size.is_none_or(|s| s == content.len() as u64) {
                    matches.push(finding(&sig.name, "hash"));
                }
            }
        }

        // Literal body signatures.
        if let Some(ac) = &self.body {
            let mut seen = std::collections::HashSet::new();
            // Overlapping, so a short sig (`MZ`) can't hide a longer one
            // (a specific PE stub).
            for m in ac.find_overlapping_iter(content) {
                let i = m.pattern().as_usize();
                let place = self.body_rules[i];
                let placed = place.at.is_none_or(|at| m.start() == at);
                if placed && place.target.matches(content) && seen.insert(i) {
                    matches.push(finding(&self.body_names[i], "body"));
                }
            }
        }
        Ok(matches)
    }
}

/// A recognized signature line.
enum Parsed {
    Hash {
        kind: HashKind,
        hex: String,
        sig: HashSig,
    },
    Body {
        name: String,
        bytes: Vec<u8>,
        place: Placement,
    },
}

/// Parse one signature line's colon-split fields.
fn parse_line(fields: &[&str]) -> Option<Parsed> {
    // Hash: `hash:size:name[:flevel]`, field0 is hex. A body signature's
    // field0 is a name, so the hex test tells them apart.
    if matches!(fields[0].len(), 32 | 40 | 64) && is_hex(fields[0]) {
        // Hash-shaped is a hash line, never a body signature: read as one,
        // `sha1:size:name:73` would become the one-byte pattern `s`.
        if fields.len() < 3 {
            return None;
        }
        let hex = fields[0].to_ascii_lowercase();
        let kind = match hex.len() {
            32 => HashKind::Md5,
            40 => HashKind::Sha1,
            _ => HashKind::Sha256,
        };
        let size = match fields[1] {
            "*" => None,
            n => Some(n.parse().ok()?),
        };
        return Some(Parsed::Hash {
            kind,
            hex,
            sig: HashSig {
                size,
                name: fields[2].to_string(),
            },
        });
    }
    parse_body(fields)
}

/// Parse an `.ndb` body signature `name:target:offset:hexsig[:min:max]`.
fn parse_body(fields: &[&str]) -> Option<Parsed> {
    if fields.len() < 4 {
        return None;
    }
    let name = fields[0].to_string();
    // A type exfil can't recognise or an offset it can't place (`EP+n`,
    // `EOF-n`) is skipped: matched anywhere, it would fire on files it
    // isn't about.
    let target = Target::parse(fields[1])?;
    let at = match fields[2] {
        "*" => None,
        n => Some(n.parse().ok()?),
    };
    let hexsig = fields[3];
    // Wildcarded signatures use ClamAV's pattern language: skip them.
    if hexsig.contains(['*', '?', '{', '}', '(', ')', '[', ']', '!']) {
        return None;
    }
    let bytes = decode_hex(hexsig)?;
    if bytes.is_empty() {
        return None;
    }
    Some(Parsed::Body {
        name,
        bytes,
        place: Placement { target, at },
    })
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Decode an even-length hex string to bytes, or `None` if malformed.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !is_hex(s) {
        return None;
    }
    hex::decode(s).ok()
}

#[cfg(test)]
mod tests {
    /// Files of a size no signature names are not hashed, unless some
    /// signature has size `*`.
    #[test]
    fn only_files_of_a_signature_size_are_hashed() {
        let md5 = "44d88612fea8a8f36de82e1278abb02f";
        let (sc, _) = ClamavScanner::from_signatures(&format!("{md5}:68:Eicar\n"));
        assert!(sc.needs_digest(68));
        assert!(!sc.needs_digest(69));
        let (any, _) = ClamavScanner::from_signatures(&format!("{md5}:*:Eicar\n"));
        assert!(any.needs_digest(69));
        let (none, _) = ClamavScanner::from_signatures("Body:0:*:4d5a\n");
        assert!(!none.needs_digest(68));
    }

    use super::*;

    /// A short signature must not hide a longer one that overlaps it.
    #[test]
    fn overlapping_body_signatures_all_match() {
        let (s, _) = ClamavScanner::from_signatures("Short:0:*:4d5a\nLong:0:*:4d5a90000300\n");
        let m = s
            .scan(
                std::path::Path::new("a.exe"),
                b"\x4d\x5a\x90\x00\x03\x00 rest",
            )
            .unwrap();
        let names: Vec<&str> = m.iter().map(|m| m.rule.as_str()).collect();
        assert!(names.iter().any(|n| n.contains("Long")), "{names:?}");
        assert!(names.iter().any(|n| n.contains("Short")), "{names:?}");
    }
    use crate::Scanner;

    /// `hash:*:name:73` (with a functionality level) is a hash signature, not
    /// a body signature whose hex `73` matches every `s`.
    #[test]
    fn a_hash_line_with_a_functionality_level_is_a_hash() {
        let content = b"totally malicious";
        let sha = ClamavScanner::digest(HashKind::Sha256, content);
        let (scanner, skipped) = ClamavScanner::from_signatures(&format!("{sha}:*:Evil:73"));
        assert_eq!(skipped, 0);
        assert!(scanner
            .scan(Path::new("f"), b"this is fine")
            .unwrap()
            .is_empty());
        assert_eq!(scanner.scan(Path::new("f"), content).unwrap().len(), 1);
    }

    #[test]
    fn a_sha1_line_is_a_hash_too() {
        let content = b"totally malicious";
        let sha1 = ClamavScanner::digest(HashKind::Sha1, content);
        let (scanner, skipped) = ClamavScanner::from_signatures(&format!("{sha1}:*:Evil:73"));
        assert_eq!(skipped, 0);
        assert!(scanner.scan(Path::new("f"), b"says so").unwrap().is_empty());
        assert_eq!(scanner.scan(Path::new("f"), content).unwrap().len(), 1);
    }

    #[test]
    fn a_body_signature_keeps_to_its_offset_and_file_type() {
        // MZ at offset 0 of a PE file only.
        let (s, skipped) = ClamavScanner::from_signatures("Stub:1:0:4d5a\nOdd:3:*:4d5a\n");
        assert_eq!(skipped, 1, "an HTML-only signature can't be checked");
        let hit = |b: &[u8]| !s.scan(Path::new("f"), b).unwrap().is_empty();
        assert!(hit(b"MZ\x90\x00"));
        assert!(!hit(b"not MZ here"), "MZ not at offset 0, not a PE");
        assert!(!hit(b"xMZ"));
    }

    #[test]
    fn parses_and_matches_hash_signature() {
        let content = b"totally malicious";
        let md5 = ClamavScanner::digest(HashKind::Md5, content);
        let sigs = format!("{md5}:{}:Win.Test.Malware", content.len());
        let (scanner, skipped) = ClamavScanner::from_signatures(&sigs);
        assert_eq!(skipped, 0);
        assert_eq!(scanner.len(), 1);

        let m = scanner.scan(Path::new("mal.exe"), content).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "clamav:Win.Test.Malware");
        assert_eq!(m[0].severity, Some(Severity::Critical));
    }

    #[test]
    fn hash_signature_respects_size_gate() {
        let content = b"payload";
        let md5 = ClamavScanner::digest(HashKind::Md5, content);
        // Wrong size: no match even though the hash matches.
        let (scanner, _) = ClamavScanner::from_signatures(&format!("{md5}:999:Bad"));
        assert!(scanner.scan(Path::new("f"), content).unwrap().is_empty());
        // Size `*` matches any size.
        let (any, _) = ClamavScanner::from_signatures(&format!("{md5}:*:Bad"));
        assert_eq!(any.scan(Path::new("f"), content).unwrap().len(), 1);
    }

    #[test]
    fn matches_literal_body_signature_in_binary() {
        // Body sig for the bytes "EVIL" (45 56 49 4c) anywhere in the file.
        let (scanner, skipped) = ClamavScanner::from_signatures("Test.Body:0:*:4556494c");
        assert_eq!(skipped, 0);
        let content = b"\x00\x01 here is EVIL inside \xff";
        let m = scanner.scan(Path::new("blob.bin"), content).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "clamav:Test.Body");
        // A clean file does not match.
        assert!(scanner.scan(Path::new("ok"), b"nice").unwrap().is_empty());
    }

    #[test]
    fn wildcarded_body_signatures_are_skipped() {
        let (scanner, skipped) =
            ClamavScanner::from_signatures("Test.Wild:0:*:4556{4}494c\nBad.Line:only-two:fields");
        assert!(scanner.is_empty());
        assert_eq!(skipped, 2);
        assert!(!scanner.applies(Path::new("x")));
    }

    #[test]
    fn comments_and_blanks_are_ignored() {
        let (scanner, skipped) = ClamavScanner::from_signatures("# a comment\n\n   \n");
        assert!(scanner.is_empty());
        assert_eq!(skipped, 0);
    }

    #[test]
    fn sha256_hash_signature() {
        let content = b"sha sample";
        let sha = ClamavScanner::digest(HashKind::Sha256, content);
        let (scanner, _) = ClamavScanner::from_signatures(&format!("{sha}:*:Sha.Malware"));
        let m = scanner.scan(Path::new("f"), content).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "clamav:Sha.Malware");
    }
}
