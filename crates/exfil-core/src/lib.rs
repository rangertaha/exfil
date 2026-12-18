//! Core types shared across the exfil crates: rules, datasets, matches,
//! findings and file metadata. No I/O, no plugins.

use serde::{Deserialize, Serialize};

pub mod platform;

/// Severity of a rule or finding. Serialized lowercase (`"high"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational; not a problem by itself.
    Info,
    /// Worth knowing about, unlikely to be exploitable.
    Low,
    /// Should be reviewed.
    Medium,
    /// Likely a real problem.
    High,
    /// Confirmed dangerous pattern (e.g. leaked live credentials).
    Critical,
}

impl Severity {
    /// Weight used when computing an aggregate risk score.
    pub fn weight(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 5,
            Severity::Critical => 10,
        }
    }

    /// Short uppercase tag for compact displays: `CRIT`/`HIGH`/`MED`/`LOW`/`INFO`.
    pub fn tag(self) -> &'static str {
        match self {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Medium => "MED",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

/// A single named pattern. Security rules also carry a classification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// Unique rule identifier, e.g. `aws-access-key-id`.
    pub name: String,
    /// The regex (or scanner-specific pattern) to match.
    pub pattern: String,
    /// Human-readable summary of what the rule detects.
    #[serde(default)]
    pub description: String,
    /// How serious a match is, when the rule has an opinion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Common Weakness Enumeration id, e.g. `CWE-798`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// Specific vulnerability id, e.g. `CVE-2024-12345`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
}

/// A named collection of rules, the unit a source fetches.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dataset {
    /// Dataset identifier, e.g. `security` or `gitleaks`.
    pub name: String,
    /// The rules the dataset provides.
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// One MITRE CWE weakness, used to enrich findings that carry a `cwe`.
///
/// Reference data, not a detection rule: it never enters the scan pipeline.
/// It lets exfil annotate a bare `CWE-798` with its name and description offline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CweEntry {
    /// Full identifier, e.g. `CWE-798`.
    pub id: String,
    /// Weakness name, e.g. `Use of Hard-coded Credentials`.
    pub name: String,
    /// Abstraction level: `Pillar`/`Class`/`Base`/`Variant`/`Compound`.
    #[serde(default)]
    pub abstraction: String,
    /// Maturity: `Stable`/`Draft`/`Incomplete`/`Deprecated`.
    #[serde(default)]
    pub status: String,
    /// The weakness description (whitespace-normalized).
    #[serde(default)]
    pub description: String,
}

/// One hit: a rule matching at a location in a file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Match {
    /// Name of the [`Rule`] that matched.
    pub rule: String,
    /// Path of the file the match was found in.
    #[serde(default)]
    pub path: String,
    /// 1-based line number of the match.
    pub line: u32,
    /// 1-based column (character offset) within the line.
    pub col: u32,
    /// What was found, rendered under the snippet policy.
    pub snippet: Snippet,
    /// Severity inherited from the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// CWE inherited from the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// CVE inherited from the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    /// CISA KEV's entry for this finding's CVE, when it is known to be
    /// exploited. Recorded at scan time by the vulnerability scanner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_exploited: Option<KnownExploited>,
    /// FIRST EPSS's score for this finding's CVE, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<EpssScore>,
    /// A hash of the matched value, from [`Snippet::key`]. Baselines remember
    /// a finding by this, so `--show-secrets` or an edit elsewhere on the line
    /// doesn't change it. Unset when the whole snippet is what tells findings
    /// apart. Reports leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The package the finding is about: a vulnerable, malicious or
    /// unlicensed dependency or OS package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageRef>,
    /// The advisory a vulnerable or malicious package matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<AdvisoryRef>,
}

/// A package, as a finding names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRef {
    /// Its name in its ecosystem (`lodash`, `org.yaml:snakeyaml`, `libssl3`).
    pub name: String,
    /// The version installed or locked; empty when the source doesn't say.
    pub version: String,
    /// Its package URL (`pkg:npm/lodash@4.17.15`), the same one the SBOM uses.
    pub purl: String,
}

/// A dependency a file asks for without pinning a version (NuGet's `1.0.*`),
/// kept so a lookup of what the registry lists can settle it later.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Requirement {
    /// The ecosystem, by its OSV name (`NuGet`).
    pub ecosystem: String,
    /// The package name.
    pub name: String,
    /// What the file asks for (`1.0.*`, `(1.0,2.0)`).
    pub spec: String,
}

/// What a lockfile or package database lists: the packages it pins and the
/// requirements it leaves to the registry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    /// Packages at a known version.
    pub packages: Vec<PackageRef>,
    /// Requirements without one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<Requirement>,
}

impl Inventory {
    /// Whether it lists nothing.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty() && self.unresolved.is_empty()
    }
}

/// An advisory, as a finding names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryRef {
    /// The OSV id (`GHSA-…`, `DSA-…`, `MAL-…`). [`Match::cve`] has the CVE.
    pub id: String,
    /// The first version that fixes it, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
}

/// A CVE's entry in CISA's Known Exploited Vulnerabilities catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownExploited {
    /// When CISA added it (`YYYY-MM-DD`).
    pub since: String,
    /// Whether it is known to be used in ransomware campaigns.
    pub ransomware: bool,
}

/// A CVE's EPSS score: the probability of exploitation in the next 30 days,
/// and where it ranks among all scored CVEs.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EpssScore {
    /// Probability, 0 to 1.
    pub score: f32,
    /// Percentile, 0 to 1.
    pub percentile: f32,
}

/// Whether a snippet may carry the matched value in the clear.
///
/// Redaction is the default because a finding outlives the scan: it goes to
/// the store, JSON and SARIF reports, code scanning, and tickets. Output that
/// copies the secret just moves the credential around.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SnippetPolicy {
    /// Mask the matched value, keeping enough to recognise it.
    #[default]
    Redact,
    /// Render the matched value verbatim, for rotating a leaked credential.
    ShowSecrets,
}

/// Longest snippet any finding may carry, in characters.
///
/// Unbounded, a minified bundle (one line) gave a 1 MB snippet per finding,
/// repeated in every JSON and SARIF report.
pub const MAX_SNIPPET_CHARS: usize = 200;

/// Characters of surrounding line kept on each side of a match.
const CONTEXT_CHARS: usize = 80;

/// Where `inner` starts in `outer`, when it is a non-empty slice of it.
fn offset_in(outer: &str, inner: &str) -> Option<usize> {
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    (!inner.is_empty() && i >= o && i + inner.len() <= o + outer.len()).then(|| i - o)
}

/// What a finding shows about what was found.
///
/// A newtype rather than a `String` so the snippet policy lives in one place:
/// every way of building one is a named constructor here, and each scanner has
/// to pick which kind it is building.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Snippet(String);

/// `line[from..to]` onto `out`, with the parts inside `mask` (sorted byte
/// ranges, at character boundaries) redacted: what's cut at the window's
/// edge is masked too.
fn push_masked(out: &mut String, line: &str, from: usize, to: usize, mask: &[(usize, usize)]) {
    let mut at = from;
    for &(start, end) in mask {
        let (start, end) = (start.max(at), end.min(to));
        if start >= end {
            continue;
        }
        out.push_str(&line[at..start]);
        out.push_str(&redact(&line[start..end]));
        at = end;
    }
    out.push_str(&line[at..to]);
}

impl Snippet {
    /// Prose the scanner wrote about what it found, e.g. `call to eval (code
    /// injection)`. Carries no unreviewed file content, so it passes through.
    pub fn describe(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// A located match shown in the context of its line: the matched value
    /// masked per `policy`, and the line windowed around it.
    ///
    /// `col` is the 1-based character column the match starts at, as
    /// [`Match::col`] records it.
    pub fn around(line: &str, col: u32, matched: &str, policy: SnippetPolicy) -> Self {
        Self::around_among(line, col, matched, &[], policy)
    }

    /// [`around`](Self::around) for a match that shares its line with
    /// `others` (slices of `line`, other rules' matches). Those are masked
    /// too where the window shows them, so a finding for one key doesn't
    /// print the next key on the line in full.
    pub fn around_among(
        line: &str,
        col: u32,
        matched: &str,
        others: &[&str],
        policy: SnippetPolicy,
    ) -> Self {
        let (shown, mask) = match policy {
            SnippetPolicy::ShowSecrets => (matched.to_string(), Vec::new()),
            SnippetPolicy::Redact => {
                let mut mask: Vec<(usize, usize)> = others
                    .iter()
                    .filter_map(|o| offset_in(line, o).map(|at| (at, at + o.len())))
                    .collect();
                mask.sort_unstable();
                (redact(matched), mask)
            }
        };
        Self::render(line, col, matched, shown, &mask)
    }

    /// A located match whose matched text is a keyword, not a value (e.g. a log
    /// scanner matching `authentication failure`).
    ///
    /// Windowed like [`around`](Self::around) but never masked: there is nothing
    /// secret in it, and masking it would hide what was found.
    pub fn in_line(line: &str, col: u32, matched: &str) -> Self {
        Self::render(line, col, matched, matched.to_string(), &[])
    }

    /// [`in_line`](Self::in_line), with `mask` (slices of `line`, such as a
    /// password on the same log line) redacted where the window shows them.
    pub fn in_line_among(line: &str, col: u32, matched: &str, mask: &[&str]) -> Self {
        let mut spans: Vec<(usize, usize)> = mask
            .iter()
            .filter_map(|m| offset_in(line, m).map(|at| (at, at + m.len())))
            .collect();
        spans.sort_unstable();
        Self::render(line, col, matched, matched.to_string(), &spans)
    }

    /// Text from the scanned file that isn't a located match, such as an
    /// install hook's script, held to [`MAX_SNIPPET_CHARS`]. Mask any
    /// secrets in it first.
    pub fn quote(text: impl Into<String>) -> Self {
        let text = text.into();
        if text.chars().count() <= MAX_SNIPPET_CHARS {
            return Self(text);
        }
        let kept: String = text.chars().take(MAX_SNIPPET_CHARS).collect();
        Self(format!("{kept}…"))
    }

    /// Rebuild `line` with `shown` in place of the match, windowed around it.
    ///
    /// Works in byte offsets and walks only the window around the match, so
    /// a match a megabyte into a minified line costs its context, not the
    /// line. When `matched` is a slice of `line` (as scanners pass it) its
    /// place is read off the slice; otherwise it is found by `col`.
    fn render(line: &str, col: u32, matched: &str, shown: String, mask: &[(usize, usize)]) -> Self {
        let shown_len = shown.chars().count();
        let (start, end) = match offset_in(line, matched) {
            Some(at) => (at, at + matched.len()),
            None => {
                let start = line
                    .char_indices()
                    .nth(col.saturating_sub(1) as usize)
                    .map_or(line.len(), |(i, _)| i);
                let end = line[start..]
                    .char_indices()
                    .nth(matched.chars().count())
                    .map_or(line.len(), |(i, _)| start + i);
                (start, end)
            }
        };

        // Window around the match, not the start of the line: on a minified file
        // the match can be a megabyte in.
        let from = if CONTEXT_CHARS == 0 {
            start
        } else {
            line[..start]
                .char_indices()
                .rev()
                .nth(CONTEXT_CHARS - 1)
                .map_or(0, |(i, _)| i)
        };
        let to = line[end..]
            .char_indices()
            .nth(CONTEXT_CHARS)
            .map_or(line.len(), |(i, _)| end + i);
        let mut out = String::new();
        if from > 0 {
            out.push('…');
        }
        push_masked(&mut out, line, from, start, mask);
        out.push_str(&shown);
        push_masked(&mut out, line, end, to, mask);
        if to < line.len() {
            out.push('…');
        }

        // A single enormous match (a long base64 blob) can still overrun the
        // window it sits inside, so clamp what the line assembled.
        let out = out.trim().to_string();
        if out.chars().count() > MAX_SNIPPET_CHARS.max(shown_len) {
            let kept: String = out.chars().take(MAX_SNIPPET_CHARS).collect();
            return Self(format!("{kept}…"));
        }
        Self(out)
    }

    /// What [`Match::key`] holds for a matched value: a hash of it, whatever
    /// the snippet policy. Masked values collide (every short secret, and
    /// every PEM header, masks the same), a hash doesn't.
    pub fn key(matched: &str) -> String {
        blake3::hash(matched.as_bytes()).to_hex()[..32].to_string()
    }

    /// A bare value shown masked under a label, e.g. `email address:
    /// a•••@•••.com`, for scanners that report a value rather than a place in a line.
    pub fn mask_value(label: &str, value: &str) -> Self {
        Self(format!("{label}: {}", redact(value)))
    }

    /// Text used exactly as given, bypassing the policy.
    ///
    /// Verbose on purpose so it's easy to grep for. Fine for content already
    /// masked by a domain rule (card number cut to its last four) and test
    /// fixtures; wrong for anything read out of a scanned file.
    pub fn verbatim(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// Whether there is nothing to show.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The rendered text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for Snippet {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Snippet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Mask a value, keeping a recognisable head and tail.
///
/// Enough to tell findings apart and match a credential you are rotating, not
/// enough to use it. 16+ chars keep four at each end, shorter ones keep one,
/// and 8 or fewer become all bullets.
pub fn redact(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "•".repeat(chars.len().max(1));
    }
    let keep = if chars.len() < 16 { 1 } else { 4 };
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[chars.len() - keep..].iter().collect();
    // Capped so a long value cannot inflate the snippet with bullets alone.
    let hidden = (chars.len() - 2 * keep).min(12);
    format!("{head}{}{tail}", "•".repeat(hidden))
}

/// A file produced by an expander task rather than read from disk, e.g. an
/// entry unpacked from an archive. Carries its own bytes and a display path
/// (`archive.zip!inner/file.txt`) so downstream tasks treat it like any file.
#[derive(Debug, Clone)]
pub struct VirtualFile {
    /// Display path, usually `<container>!<inner path>`.
    pub path: String,
    /// The entry's decompressed content.
    pub content: Vec<u8>,
}

/// The final component of a path, treating the container marker `!` as a
/// separator alongside `/` and `\`.
///
/// `Path::file_name` doesn't know about `!`, so for `archive.zip!package.json`
/// it returns the whole string and a `name == "package.json"` gate misses it.
/// Filename gates should use this instead.
pub fn leaf_name(path: &std::path::Path) -> Option<&str> {
    let s = path.to_str()?;
    Some(s.rsplit(['/', '\\', '!']).next().unwrap_or(s))
}

/// One element of a file's AST: a declaration, import, or call site.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    /// Kind of symbol: `function`, `import`, `call`, ….
    pub kind: String,
    /// The symbol's name as written in source.
    pub name: String,
    /// 1-based line where the symbol appears.
    pub line: u32,
}

/// Virtual-filesystem metadata for a file: OS-level details and a content
/// hash, never the contents themselves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMeta {
    /// Path as encountered during the walk (may be relative).
    pub path: String,
    /// Absolute, canonicalized path.
    pub abs: String,
    /// Hostname of the machine the file was scanned on.
    pub host: String,
    /// Unix permission/mode bits (0 where the platform has none).
    pub mode: u32,
    /// Owning user id (0 where the platform has none).
    pub uid: u32,
    /// Owning group id (0 where the platform has none).
    pub gid: u32,
    /// Resolved user name, when available.
    #[serde(default)]
    pub user: String,
    /// Resolved group name, when available.
    #[serde(default)]
    pub group: String,
    /// File size in bytes.
    pub size: u64,
    /// Modification time since the Unix epoch, as [`mtime_stamp`] renders it
    /// (stringly, for portability across stores).
    pub mtime: String,
    /// The file's record id (hex): blake3 of its path and contents, so the
    /// same bytes at two paths are two records.
    pub hash: String,
}

/// The modification stamp recorded for a file. The only producer of the
/// `mtime` written to [`FileMeta`] and compared by the incremental fast path.
///
/// Nanosecond precision because the stamp is evidence that a file didn't
/// change. Whole seconds missed same-size edits within the same second as the
/// previous scan (e.g. a credential written over a placeholder).
///
/// `None` when the platform has no usable time (no `mtime`, or pre-epoch). A
/// file with no stamp must read as changed, see [`FileStat::still_matches`].
///
/// [`FileStat::still_matches`]: ../exfil_store/struct.FileStat.html#method.still_matches
pub fn mtime_stamp(md: &std::fs::Metadata) -> Option<String> {
    let d = md
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(format!("{}.{:09}", d.as_secs(), d.subsec_nanos()))
}

#[cfg(test)]
mod snippet_tests {
    use super::*;

    const KEY: &str = "AKIA0123456789ABCDEF";

    #[test]
    fn a_match_is_masked_but_still_recognisable() {
        let line = format!("export AWS_ACCESS_KEY_ID={KEY}");
        let s = Snippet::around(&line, 26, KEY, SnippetPolicy::Redact);
        assert_eq!(s.as_str(), "export AWS_ACCESS_KEY_ID=AKIA••••••••••••CDEF");
        assert!(!s.contains(KEY), "the credential must not survive: {s}");
    }

    #[test]
    fn show_secrets_renders_the_value_verbatim() {
        let line = format!("export AWS_ACCESS_KEY_ID={KEY}");
        let s = Snippet::around(&line, 26, KEY, SnippetPolicy::ShowSecrets);
        assert!(s.contains(KEY), "{s}");
    }

    /// Regression: the snippet was the whole matched line, so a minified file
    /// produced a snippet as large as the file.
    #[test]
    fn a_very_long_line_is_windowed_around_the_match() {
        let line = format!("{}{KEY}{}", "x".repeat(500_000), "y".repeat(500_000));
        let s = Snippet::around(&line, 500_001, KEY, SnippetPolicy::Redact);
        assert!(
            s.chars().count() <= MAX_SNIPPET_CHARS + 1,
            "{} chars",
            s.chars().count()
        );
        // The window is around the match, not the start of the line.
        assert!(s.contains("AKIA••••••••••••CDEF"), "{s}");
        assert!(s.starts_with('…'), "{s}");
    }

    #[test]
    fn a_short_line_keeps_its_whole_context_without_ellipses() {
        let s = Snippet::around(
            "key = secretvalue1",
            7,
            "secretvalue1",
            SnippetPolicy::Redact,
        );
        assert_eq!(s.as_str(), "key = s••••••••••1");
        assert!(!s.contains('…'), "{s}");
    }

    #[test]
    fn short_values_become_all_bullets() {
        // Keeping four of six characters would not be masking.
        let s = Snippet::around("pw = hunter", 6, "hunter", SnippetPolicy::Redact);
        assert_eq!(s.as_str(), "pw = ••••••");
    }

    #[test]
    fn a_keyword_match_is_windowed_but_not_masked() {
        let line = format!("{} authentication failure for root", "log ".repeat(60));
        let col = line.find("authentication").unwrap() as u32 + 1;
        let s = Snippet::in_line(&line, col, "authentication failure");
        assert!(s.contains("authentication failure"), "{s}");
        assert!(s.chars().count() <= MAX_SNIPPET_CHARS + 1);
    }

    #[test]
    fn described_and_masked_snippets_render_as_written() {
        assert_eq!(
            Snippet::describe("call to eval (code injection)").as_str(),
            "call to eval (code injection)"
        );
        let m = Snippet::mask_value("email address", "alice@example.com");
        assert!(m.starts_with("email address: "), "{m}");
        assert!(!m.contains("alice@example.com"), "{m}");
    }

    #[test]
    fn a_snippet_serializes_as_a_plain_string() {
        let s = Snippet::describe("hello");
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"hello\"");
        let back: Snippet = serde_json::from_str("\"hello\"").unwrap();
        assert_eq!(back, s);
        assert!(Snippet::default().is_empty());
    }
}

#[cfg(test)]
mod tests {
    /// The original windowing (whole line as chars), kept as the reference the
    /// faster [`Snippet::render`] must agree with.
    fn render_reference(line: &str, col: u32, matched: &str, shown: String) -> Snippet {
        let chars: Vec<char> = line.chars().collect();
        let start = (col.saturating_sub(1) as usize).min(chars.len());
        let end = (start + matched.chars().count()).min(chars.len());
        let shown_len = shown.chars().count();
        let from = start.saturating_sub(CONTEXT_CHARS);
        let to = (end + CONTEXT_CHARS).min(chars.len());
        let mut out = String::new();
        if from > 0 {
            out.push('…');
        }
        out.extend(&chars[from..start]);
        out.push_str(&shown);
        out.extend(&chars[end..to]);
        if to < chars.len() {
            out.push('…');
        }
        let out = out.trim().to_string();
        if out.chars().count() > MAX_SNIPPET_CHARS.max(shown_len) {
            let kept: String = out.chars().take(MAX_SNIPPET_CHARS).collect();
            return Snippet(format!("{kept}…"));
        }
        Snippet(out)
    }

    #[test]
    fn render_agrees_with_the_reference() {
        let lines = [
            "key = AKIA0123456789ABCDEF".to_string(),
            format!("{}secret{}", "é".repeat(120), "ü".repeat(130)),
            format!("{}TOKEN", "x".repeat(79)),
            format!("{}TOKEN", "x".repeat(81)),
            format!("TOKEN{}", "y".repeat(200)),
            format!("  {}  ", "z".repeat(300)),
        ];
        for line in &lines {
            for (start, _) in line.char_indices().step_by(7) {
                for len in [0usize, 1, 5, 40, 400] {
                    let end = line[start..]
                        .char_indices()
                        .nth(len)
                        .map_or(line.len(), |(i, _)| start + i);
                    let matched = &line[start..end];
                    let col = line[..start].chars().count() as u32 + 1;
                    let shown = "#".repeat(matched.chars().count().min(9));
                    assert_eq!(
                        Snippet::render(line, col, matched, shown.clone(), &[]).0,
                        render_reference(line, col, matched, shown.clone()).0,
                        "slice at {start}+{len}"
                    );
                    // A match that is not a slice of the line goes by `col`.
                    let owned = matched.to_string();
                    assert_eq!(
                        Snippet::render(line, col, &owned, shown.clone(), &[]).0,
                        render_reference(line, col, &owned, shown).0,
                    );
                }
            }
        }
    }

    /// Thousands of matches on one multi-megabyte line (a minified bundle)
    /// render without copying the line for each.
    #[test]
    fn render_on_a_long_line_is_not_quadratic() {
        let line = "a".repeat(4 << 20) + "AKIA0123456789ABCDEF";
        let at = line.len() - 20;
        let matched = &line[at..];
        let col = at as u32 + 1;
        let t = std::time::Instant::now();
        for _ in 0..2000 {
            let s = Snippet::around(&line, col, matched, SnippetPolicy::Redact);
            assert!(s.0.starts_with('…'));
        }
        assert!(t.elapsed().as_secs() < 3, "took {:?}", t.elapsed());
    }

    use super::*;

    /// A value under 16 characters keeps at most a quarter of them: 4 + 4 of a
    /// 9-character password, or 7 of an SSN's 9 digits, is not masking.
    #[test]
    fn short_values_keep_at_most_a_quarter() {
        for v in [
            "hunter2!x",
            "123-45-6789",
            "415-555-0132",
            "abcdefghijklmno",
        ] {
            let r = redact(v);
            let kept = r.chars().filter(|c| *c != '•').count();
            assert!(kept * 4 <= v.chars().count(), "{v} -> {r}");
        }
        // A long key still shows its head and tail.
        assert_eq!(redact("AKIAIOSFODNN7EXAMPLE"), "AKIA••••••••••••MPLE");
    }

    #[test]
    fn old_match_json_without_the_fields_still_reads() {
        let m: Match = serde_json::from_value(serde_json::json!({
            "rule": "r", "path": "p", "line": 1, "col": 1, "snippet": "s"
        }))
        .unwrap();
        assert!(m.known_exploited.is_none() && m.epss.is_none());
        let back = serde_json::to_value(&m).unwrap();
        assert!(back.get("known_exploited").is_none() && back.get("epss").is_none());
    }

    #[test]
    fn severity_weights_are_ordered() {
        let ordered = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        let weights: Vec<u32> = ordered.iter().map(|s| s.weight()).collect();
        assert_eq!(weights, [0, 1, 2, 5, 10]);
        assert!(weights.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn severity_serializes_lowercase() {
        assert_eq!(serde_json::to_string(&Severity::High).unwrap(), "\"high\"");
        let s: Severity = serde_json::from_str("\"critical\"").unwrap();
        assert_eq!(s, Severity::Critical);
    }

    #[test]
    fn rule_optional_fields_roundtrip() {
        let r: Rule = serde_json::from_str(r#"{"name":"n","pattern":"p"}"#).unwrap();
        assert_eq!(r.description, "");
        assert!(r.severity.is_none() && r.cwe.is_none() && r.cve.is_none());
        // None fields are omitted on the way back out.
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("cwe") && !json.contains("severity"));
    }
    #[test]
    fn leaf_name_treats_the_container_marker_as_a_separator() {
        use std::path::Path;
        let leaf = |p: &str| leaf_name(Path::new(p)).unwrap().to_string();
        // A manifest at a container's root.
        assert_eq!(leaf("archive.zip!package.json"), "package.json");
        assert_eq!(leaf("disc.iso!Cargo.toml"), "Cargo.toml");
        // Nested one level, which already worked.
        assert_eq!(leaf("archive.zip!inner/package.json"), "package.json");
        // Ordinary paths behave exactly as before.
        assert_eq!(leaf("/home/u/proj/package.json"), "package.json");
        assert_eq!(leaf("package.json"), "package.json");
        assert_eq!(leaf(r"C:\\proj\\package.json"), "package.json");
        // Nested containers resolve to the innermost entry.
        assert_eq!(leaf("a.zip!b.iso!requirements.txt"), "requirements.txt");
    }
}
