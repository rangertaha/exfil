//! Suppressions: findings a user has triaged and doesn't want to see again.
//!
//! Three sources, checked in this order:
//!
//! - an `exfil:ignore` comment on the finding's line, or alone on the line
//!   above it, optionally limited to some rules (`exfil:ignore[rule-a,rule-b]`), with
//!   the rest of the comment as the reason
//! - the nearest `.exfilignore` above the file: gitignore patterns, or a rule
//!   name, a space, then a pattern; comment lines right above a pattern are
//!   its reason
//! - the nearest `.exfil-baseline.json` above the file, written by
//!   `exfil baseline`, which lists findings by fingerprint
//!
//! Suppression is applied when findings are read back for a report or the
//! `--fail-on` gate. The store keeps every finding, so taking a suppression
//! away brings its findings back without a rescan.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use exfil_core::Match;
use exfil_report::{Suppressed, Suppression};
use ignore::gitignore::{Gitignore, GitignoreBuilder};

/// File name of the per-tree ignore file.
pub const IGNORE_FILE: &str = ".exfilignore";
/// File name of the baseline `exfil baseline` writes.
pub const BASELINE_FILE: &str = ".exfil-baseline.json";
/// The marker an inline suppression comment carries.
pub const INLINE_MARKER: &str = "exfil:ignore";

/// Files bigger than this aren't read for inline markers.
const MAX_INLINE_READ: u64 = 32 * 1024 * 1024;

/// Split `findings` into the ones to report and the ones a suppression hides,
/// finding each file where the store says it was scanned.
pub async fn apply_in(
    store: &exfil_store::Store,
    findings: Vec<Match>,
) -> (Vec<Match>, Vec<Suppressed>) {
    split(Suppressor::for_store(store).await, findings)
}

/// [`apply_in`] without a store: relative paths are taken from the current
/// directory.
pub fn apply(findings: Vec<Match>) -> (Vec<Match>, Vec<Suppressed>) {
    split(Suppressor::default(), findings)
}

fn split(mut s: Suppressor, findings: Vec<Match>) -> (Vec<Match>, Vec<Suppressed>) {
    let mut kept = Vec::new();
    let mut hidden = Vec::new();
    for m in findings {
        match s.check(&m) {
            Some(suppression) => hidden.push(Suppressed {
                finding: m,
                suppression,
            }),
            None => kept.push(m),
        }
    }
    (kept, hidden)
}

/// Write a baseline of `findings` to `<dir>/.exfil-baseline.json`, so later
/// reports hide them. Findings outside `dir` are left out. Returns how many
/// were written.
/// `places` says where each finding's file is; see [`Suppressor::for_store`].
pub fn write_baseline(dir: &Path, findings: &[Match], places: &Suppressor) -> Result<usize> {
    // The store keeps paths the way the scan was given them (`src/a`,
    // `./src/a`, `/abs/src/a`), so compare absolute forms of both.
    let dirs = [folded(dir), std::fs::canonicalize(dir).ok()];
    let mut entries: Vec<serde_json::Value> = Vec::new();
    let mut seen = HashSet::new();
    for m in findings {
        let real = m.path.split('!').next().unwrap_or(&m.path);
        let paths = places.locate(&m.path);
        let Some(rel) = dirs
            .iter()
            .flatten()
            .find_map(|d| paths.iter().find_map(|p| relative(p, d)))
            .map(|r| format!("{r}{}", &m.path[real.len()..]))
        else {
            continue;
        };
        let fp = fingerprint(&m.rule, &rel, identity(m));
        if seen.insert(fp.clone()) {
            entries.push(serde_json::json!({
                "rule": m.rule,
                "path": rel,
                "fingerprint": fp,
            }));
        }
    }
    entries.sort_by(|a, b| {
        (a["path"].as_str(), a["rule"].as_str()).cmp(&(b["path"].as_str(), b["rule"].as_str()))
    });
    let n = entries.len();
    if n == 0 && !findings.is_empty() {
        // Don't replace a triaged baseline with an empty one.
        bail!(
            "none of the {} finding(s) are inside {}",
            findings.len(),
            dir.display()
        );
    }
    let doc = serde_json::json!({ "version": 1, "findings": entries });
    let path = dir.join(BASELINE_FILE);
    std::fs::write(&path, serde_json::to_string_pretty(&doc)? + "\n")
        .with_context(|| format!("write {}", path.display()))?;
    Ok(n)
}

/// Checks findings one at a time. It caches the ignore files, baselines and
/// file lines it reads, since one report checks many findings in the same few
/// files.
#[derive(Default)]
pub struct Suppressor {
    ignores: HashMap<PathBuf, Option<IgnoreFile>>,
    baselines: HashMap<PathBuf, Option<Baseline>>,
    lines: HashMap<PathBuf, Option<Vec<String>>>,
    /// Where each stored path really is, from the store. Paths are stored
    /// as the scan was given them, often relative to where it ran.
    places: HashMap<String, Vec<Place>>,
    /// Where this machine's scans started. Suppression files above them
    /// aren't read.
    roots: Vec<PathBuf>,
}

/// Where a stored path was scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    /// On this machine, at this absolute path.
    Local(PathBuf),
    /// On another host: local suppression files don't apply.
    Remote,
}

impl Suppressor {
    /// A suppressor that finds files where the scans that stored them
    /// found them, not relative to the current directory.
    pub async fn for_store(store: &exfil_store::Store) -> Self {
        let here = gethostname::gethostname().to_string_lossy().into_owned();
        let mut places: HashMap<String, Vec<Place>> = HashMap::new();
        for (path, abs, host) in store.file_places().await.unwrap_or_default() {
            // Expanded entries are found through their container.
            if path.contains('!') {
                continue;
            }
            let place = if host == here && !abs.is_empty() {
                Place::Local(PathBuf::from(abs))
            } else {
                Place::Remote
            };
            let known = places.entry(path).or_default();
            if !known.contains(&place) {
                known.push(place);
            }
        }
        let roots = store
            .list_runs()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.host == here)
            .map(|r| PathBuf::from(r.root))
            .filter(|r| r.is_absolute())
            .collect();
        Self {
            places,
            roots,
            ..Self::default()
        }
    }

    /// The highest directory whose suppression files apply to `file`: the
    /// root of the scan that found it, else its repository's root, else its
    /// own directory. Files further up, such as a `/tmp/.exfilignore` someone
    /// else wrote, don't count.
    fn boundary(&self, file: &Path) -> PathBuf {
        let scanned = self
            .roots
            .iter()
            .filter(|r| file.starts_with(r))
            .max_by_key(|r| r.components().count());
        if let Some(root) = scanned {
            // A scan of one file started at the file.
            return if root.as_path() == file {
                file.parent().unwrap_or(file).to_path_buf()
            } else {
                root.clone()
            };
        }
        let parent = file.parent().unwrap_or(file);
        parent
            .ancestors()
            .find(|d| d.join(".git").exists())
            .unwrap_or(parent)
            .to_path_buf()
    }

    /// Where the file a finding path names is on this disk: one place per
    /// scan root it was seen under, or none when it isn't local.
    fn locate(&self, path: &str) -> Vec<PathBuf> {
        let real = path.split('!').next().unwrap_or(path);
        // A URL or image path isn't on this disk; the ignore files and
        // baselines around the current directory say nothing about it.
        if is_remote(real) {
            return Vec::new();
        }
        if let Some(places) = self.places.get(real) {
            return places
                .iter()
                .filter_map(|p| match p {
                    Place::Local(abs) => Some(abs.clone()),
                    Place::Remote => None,
                })
                .collect();
        }
        let mut found: Vec<PathBuf> = folded(Path::new(real)).into_iter().collect();
        if let Ok(c) = std::fs::canonicalize(real) {
            if !found.contains(&c) {
                found.push(c);
            }
        }
        found
    }

    /// What hides `m`, or `None` when nothing does.
    pub fn check(&mut self, m: &Match) -> Option<Suppression> {
        // A virtual path (`dist.zip!app/.env`) is looked up by the file it
        // was expanded from.
        let real = m.path.split('!').next().unwrap_or(&m.path);
        let virtual_tail = &m.path[real.len()..];
        for at in self.locate(&m.path) {
            if let Some(s) = self.check_at(&at, virtual_tail, m) {
                return Some(s);
            }
        }
        None
    }

    fn check_at(&mut self, real: &Path, virtual_tail: &str, m: &Match) -> Option<Suppression> {
        if virtual_tail.is_empty() {
            if let Some(s) = self.inline(real, m) {
                return Some(s);
            }
        }
        let top = self.boundary(real);
        let within = |dir: &&Path| dir.starts_with(&top);
        for dir in real.ancestors().skip(1).take_while(within) {
            match self.ignore_in(dir, real, m) {
                Verdict::Ignored(s) => return Some(s),
                // A `!pattern` in a nearer file wins over the ones above it.
                Verdict::Kept => break,
                Verdict::Unmatched => {}
            }
        }
        for dir in real.ancestors().skip(1).take_while(within) {
            if let Some(s) = self.baseline_in(dir, real, virtual_tail, m) {
                return Some(s);
            }
        }
        None
    }

    fn inline(&mut self, file: &Path, m: &Match) -> Option<Suppression> {
        if m.line == 0 {
            return None;
        }
        let lines = self
            .lines
            .entry(file.to_path_buf())
            .or_insert_with(|| read_lines(file))
            .as_ref()?;
        let at = m.line as usize - 1;
        // A marker after code on the line above belongs to that line.
        let same = lines.get(at).map(|l| (l, false));
        let above = at
            .checked_sub(1)
            .and_then(|i| lines.get(i))
            .map(|l| (l, true));
        for (line, alone) in [same, above].into_iter().flatten() {
            if alone && !comment_only(line) {
                continue;
            }
            if let Some((rules, reason)) = parse_inline(line) {
                if rules.is_empty() || rules.iter().any(|r| r == &m.rule) {
                    return Some(Suppression {
                        kind: "inline".into(),
                        source: format!("{}:{}", m.path, m.line),
                        justification: reason,
                    });
                }
            }
        }
        None
    }

    fn ignore_in(&mut self, dir: &Path, real: &Path, m: &Match) -> Verdict {
        let Some(file) = self
            .ignores
            .entry(dir.to_path_buf())
            .or_insert_with(|| IgnoreFile::load(dir))
            .as_ref()
        else {
            return Verdict::Unmatched;
        };
        let Some(rel) = relative(real, dir) else {
            return Verdict::Unmatched;
        };
        // The rule's own patterns first, so `rule !path` can keep a file a
        // plain pattern hides.
        let tables = [
            file.by_rule.get(&m.rule).map(|g| (m.rule.as_str(), g)),
            Some(("", &file.all)),
        ];
        for (rule, g) in tables.into_iter().flatten() {
            let found = g.matched_path_or_any_parents(&rel, false);
            if found.is_whitelist() {
                return Verdict::Kept;
            }
            if found.is_ignore() {
                let pattern = found
                    .inner()
                    .map(|g| g.original().to_string())
                    .unwrap_or_default();
                let reason = file
                    .reasons
                    .get(&(rule.to_string(), pattern.clone()))
                    .cloned()
                    .unwrap_or_default();
                let shown = if rule.is_empty() {
                    pattern
                } else {
                    format!("{rule} {pattern}")
                };
                return Verdict::Ignored(Suppression {
                    kind: "ignore-file".into(),
                    source: format!("{}: {shown}", dir.join(IGNORE_FILE).display()),
                    justification: reason,
                });
            }
        }
        Verdict::Unmatched
    }

    fn baseline_in(
        &mut self,
        dir: &Path,
        real: &Path,
        tail: &str,
        m: &Match,
    ) -> Option<Suppression> {
        let baseline = self
            .baselines
            .entry(dir.to_path_buf())
            .or_insert_with(|| Baseline::load(dir))
            .as_ref()?;
        let rel = format!("{}{tail}", relative(real, dir)?);
        // Baselines written before findings had a key hold the snippet's
        // fingerprint, so accept either.
        let known = |what: &str| {
            baseline
                .fingerprints
                .contains(&fingerprint(&m.rule, &rel, what))
        };
        (known(identity(m)) || known(m.snippet.as_str())).then(|| Suppression {
            kind: "baseline".into(),
            source: dir.join(BASELINE_FILE).display().to_string(),
            justification: String::new(),
        })
    }
}

/// What one `.exfilignore` says about a finding.
enum Verdict {
    Ignored(Suppression),
    /// A `!pattern` keeps it, whatever files further up say.
    Kept,
    Unmatched,
}

/// A parsed `.exfilignore`.
struct IgnoreFile {
    /// Patterns that hide every rule.
    all: Gitignore,
    /// Patterns that hide one rule.
    by_rule: HashMap<String, Gitignore>,
    /// Reason per rule (empty for every rule) and pattern, from the comments
    /// right above it.
    reasons: HashMap<(String, String), String>,
}

impl IgnoreFile {
    fn load(dir: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(dir.join(IGNORE_FILE)).ok()?;
        let mut all = GitignoreBuilder::new(dir);
        let mut by_rule: HashMap<String, GitignoreBuilder> = HashMap::new();
        let mut reasons = HashMap::new();
        let mut comment: Vec<&str> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                comment.clear();
                continue;
            }
            if let Some(c) = line.strip_prefix('#') {
                comment.push(c.trim());
                continue;
            }
            // `rule pattern`: a rule id is lowercase letters, digits and
            // dashes, so `old notes.txt` stays one pattern with a space.
            let (rule, builder, pattern) = match line.split_once(char::is_whitespace) {
                Some((rule, pattern)) if is_rule_id(rule) => (
                    rule,
                    by_rule
                        .entry(rule.to_string())
                        .or_insert_with(|| GitignoreBuilder::new(dir)),
                    pattern.trim(),
                ),
                _ => ("", &mut all, line),
            };
            // A bad pattern is skipped, like git does.
            if builder.add_line(None, pattern).is_ok() && !comment.is_empty() {
                reasons.insert((rule.to_string(), pattern.to_string()), comment.join(" "));
            }
            comment.clear();
        }
        Some(Self {
            all: all.build().ok()?,
            by_rule: by_rule
                .into_iter()
                .filter_map(|(rule, b)| Some((rule, b.build().ok()?)))
                .collect(),
            reasons,
        })
    }
}

/// The fingerprints in a `.exfil-baseline.json`.
struct Baseline {
    fingerprints: HashSet<String>,
}

impl Baseline {
    fn load(dir: &Path) -> Option<Self> {
        let path = dir.join(BASELINE_FILE);
        let text = std::fs::read_to_string(&path).ok()?;
        let doc: serde_json::Value = match serde_json::from_str(&text) {
            Ok(doc) => doc,
            Err(e) => {
                eprintln!("warning: ignoring {}: {e}", path.display());
                return None;
            }
        };
        let fingerprints = doc["findings"]
            .as_array()?
            .iter()
            .filter_map(|f| f["fingerprint"].as_str().map(String::from))
            .collect();
        Some(Self { fingerprints })
    }
}

/// The rules and reason in an `exfil:ignore` comment on `line`, or `None`
/// when it has none. No rules means every rule.
fn parse_inline(line: &str) -> Option<(Vec<String>, String)> {
    let at = marker_at(line)?;
    let rest = &line[at + INLINE_MARKER.len()..];
    let (rules, rest) = match rest.trim_start().strip_prefix('[') {
        Some(r) => {
            let end = r.find(']')?;
            let rules = r[..end]
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            (rules, &r[end + 1..])
        }
        None => (Vec::new(), rest),
    };
    let reason = rest
        .trim()
        .trim_end_matches("*/")
        .trim_end_matches("-->")
        .trim()
        .trim_start_matches([':', '-'])
        .trim();
    Some((rules, reason.to_string()))
}

/// Where the marker starts on `line`, as a whole word: `exfil:ignored`
/// isn't one.
fn marker_at(line: &str) -> Option<usize> {
    line.match_indices(INLINE_MARKER)
        .map(|(i, _)| i)
        .find(|&i| {
            !line[i + INLINE_MARKER.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
        })
}

/// Whether nothing but comment leaders comes before the marker on `line`.
fn comment_only(line: &str) -> bool {
    marker_at(line).is_some_and(|i| {
        line[..i]
            .trim_matches(|c: char| c.is_whitespace() || "#/*-<!;%'".contains(c))
            .is_empty()
    })
}

fn read_lines(path: &Path) -> Option<Vec<String>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_INLINE_READ {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(
        String::from_utf8_lossy(&bytes)
            .lines()
            .map(String::from)
            .collect(),
    )
}

/// Whether `path` names something that isn't a local file: a URL or an
/// `image://` reference.
fn is_remote(path: &str) -> bool {
    path.split_once("://").is_some_and(|(scheme, _)| {
        scheme.len() > 1
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
    })
}

/// A rule id as exfil writes them (`aws-access-key-id`, `yara:Name`): letters,
/// digits and `-_:.`, with at least one `-`, `_` or `:`.
fn is_rule_id(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_:.".contains(c))
        && s.contains(['-', '_', ':'])
}

/// `path` made absolute against the current directory, with `.` and `..`
/// folded away but links left alone.
fn folded(path: &Path) -> Option<PathBuf> {
    let abs = std::path::absolute(path).ok()?;
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    Some(out)
}

/// `path` relative to `dir` with `/` separators, or `None` if it isn't
/// inside it.
fn relative(path: &Path, dir: &Path) -> Option<String> {
    let rel = if dir.as_os_str().is_empty() {
        path
    } else {
        path.strip_prefix(dir).ok()?
    };
    let rel = rel.strip_prefix(".").unwrap_or(rel);
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// What tells a finding apart from others of its rule in the same file.
fn identity(m: &Match) -> &str {
    m.key.as_deref().unwrap_or(m.snippet.as_str())
}

/// What a baseline remembers a finding by: its rule, its path and what it
/// matched. The line is left out, so edits above a finding don't bring it
/// back.
fn fingerprint(rule: &str, rel: &str, snippet: &str) -> String {
    let mut h = blake3::Hasher::new();
    for part in [rule, rel, snippet] {
        h.update(part.as_bytes());
        h.update(&[0]);
    }
    h.finalize().to_hex()[..32].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use exfil_core::{Severity, Snippet};

    fn hit(path: &Path, rule: &str, line: u32, snippet: &str) -> Match {
        Match {
            rule: rule.into(),
            path: path.display().to_string(),
            line,
            col: 1,
            snippet: Snippet::verbatim(snippet),
            severity: Some(Severity::High),
            ..Default::default()
        }
    }

    /// A project: a git repository, so its suppression files apply to the
    /// files under it.
    fn tree() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join(".git")).unwrap();
        t
    }

    #[test]
    fn suppression_files_above_the_project_are_not_read() {
        // Someone else's /tmp/.exfilignore mustn't hide your findings.
        let outer = tempfile::tempdir().unwrap();
        std::fs::write(outer.path().join(IGNORE_FILE), "*\n").unwrap();
        let project = outer.path().join("build");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        let f = project.join("app.env");
        std::fs::write(&f, "AWS=1\n").unwrap();
        let (kept, hidden) = apply(vec![hit(&f, "aws-key", 1, "x")]);
        assert_eq!((kept.len(), hidden.len()), (1, 0));
    }

    #[test]
    fn an_inline_comment_hides_its_line_and_the_next() {
        let t = tree();
        let f = t.path().join("app.py");
        std::fs::write(
            &f,
            "a = 1  # exfil:ignore test key, never deployed\n\
             # exfil:ignore[aws-key]\n\
             b = 2\n\
             c = 3\n\
             d = 4  // exfil:ignore\n\
             e = 5\n",
        )
        .unwrap();
        let (kept, hidden) = apply(vec![
            hit(&f, "gh-token", 1, "a"),
            hit(&f, "aws-key", 3, "b"),
            hit(&f, "gh-token", 3, "b"),
            hit(&f, "gh-token", 4, "c"),
            hit(&f, "gh-token", 5, "d"),
            hit(&f, "gh-token", 6, "e"),
        ]);
        let kept: Vec<_> = kept.iter().map(|m| (m.rule.as_str(), m.line)).collect();
        // Line 6 is kept: the marker on line 5 follows code, so it is line 5's.
        assert_eq!(kept, [("gh-token", 3), ("gh-token", 4), ("gh-token", 6)]);
        assert_eq!(hidden[0].suppression.kind, "inline");
        assert_eq!(
            hidden[0].suppression.justification,
            "test key, never deployed"
        );
    }

    #[test]
    fn an_ignore_file_hides_paths_and_rules_with_their_reason() {
        let t = tree();
        std::fs::create_dir_all(t.path().join("tests/fixtures")).unwrap();
        std::fs::create_dir_all(t.path().join("src")).unwrap();
        std::fs::write(
            t.path().join(IGNORE_FILE),
            "# fake keys for the parser tests\ntests/fixtures/\n\nhttp-url *.md\n",
        )
        .unwrap();
        let (kept, hidden) = apply(vec![
            hit(&t.path().join("tests/fixtures/k.env"), "aws-key", 1, "x"),
            hit(&t.path().join("README.md"), "http-url", 1, "x"),
            hit(&t.path().join("README.md"), "aws-key", 1, "x"),
            hit(&t.path().join("src/main.rs"), "aws-key", 1, "x"),
        ]);
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().all(|m| m.rule == "aws-key"));
        assert_eq!(hidden.len(), 2);
        assert_eq!(
            hidden[0].suppression.justification,
            "fake keys for the parser tests"
        );
        assert_eq!(hidden[1].suppression.kind, "ignore-file");
    }

    #[test]
    fn a_baseline_hides_known_findings_but_not_new_ones() {
        let t = tree();
        let f = t.path().join("config.env");
        let old = hit(&f, "aws-key", 3, "AKIA…");
        assert_eq!(
            write_baseline(t.path(), std::slice::from_ref(&old), &Suppressor::default()).unwrap(),
            1
        );

        // The same finding on another line is still the same finding.
        let moved = Match { line: 9, ..old };
        let new = hit(&f, "aws-key", 4, "AKIB…");
        let (kept, hidden) = apply(vec![moved, new]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].snippet.as_str(), "AKIB…");
        assert_eq!(hidden[0].suppression.kind, "baseline");
    }

    #[test]
    fn a_baseline_survives_show_secrets_and_edits_on_the_line() {
        let t = tree();
        let f = t.path().join("config.env");
        let key = "AKIAIOSFODNN7REALKEY";
        let mut old = hit(&f, "aws-key", 3, "aws_key = AKIA••••••••••••LKEY");
        old.key = Some(Snippet::key(key));
        write_baseline(t.path(), std::slice::from_ref(&old), &Suppressor::default()).unwrap();

        let shown = Match {
            snippet: Snippet::verbatim(format!("export AWS_KEY={key} # prod")),
            ..old.clone()
        };
        let mut other = old.clone();
        other.key = Some(Snippet::key("AKIAIOSFODNN7OTHERKY"));
        let (kept, hidden) = apply(vec![shown, other]);
        assert_eq!((kept.len(), hidden.len()), (1, 1));
        assert_eq!(
            kept[0].key.as_deref(),
            Some(Snippet::key("AKIAIOSFODNN7OTHERKY").as_str())
        );
    }

    #[test]
    fn a_baseline_from_before_keys_still_matches() {
        let t = tree();
        let f = t.path().join("config.env");
        let old = hit(&f, "aws-key", 3, "aws_key = AKIA…");
        write_baseline(t.path(), std::slice::from_ref(&old), &Suppressor::default()).unwrap();

        let mut now = old;
        now.key = Some("AKIA…".into());
        let (kept, hidden) = apply(vec![now]);
        assert_eq!((kept.len(), hidden.len()), (0, 1));
    }

    #[test]
    fn nothing_is_hidden_without_suppressions() {
        let t = tree();
        let f = t.path().join("x.env");
        std::fs::write(&f, "k=v\n").unwrap();
        let (kept, hidden) = apply(vec![hit(&f, "r", 1, "k=v")]);
        assert_eq!((kept.len(), hidden.len()), (1, 0));
    }

    #[test]
    fn parse_inline_reads_rules_and_reason() {
        assert_eq!(
            parse_inline("x // exfil:ignore[a, b] -- rotated */"),
            Some((vec!["a".into(), "b".into()], "rotated".into()))
        );
        assert_eq!(
            parse_inline("<!-- exfil:ignore -->"),
            Some((vec![], String::new()))
        );
        assert_eq!(parse_inline("nothing here"), None);
        assert_eq!(
            parse_inline("# exfil:ignore [aws-key] fixture"),
            Some((vec!["aws-key".into()], "fixture".into()))
        );
        // Not the marker, so not a suppression of every rule.
        assert_eq!(parse_inline("# exfil:ignored"), None);
        assert_eq!(parse_inline("# exfil:ignore_list"), None);
    }

    #[test]
    fn a_nearer_negation_wins() {
        let t = tree();
        std::fs::create_dir_all(t.path().join("sub")).unwrap();
        std::fs::write(t.path().join(IGNORE_FILE), "*.env\n").unwrap();
        std::fs::write(t.path().join("sub").join(IGNORE_FILE), "!real.env\n").unwrap();
        let (kept, hidden) = apply(vec![
            hit(&t.path().join("sub/real.env"), "aws-key", 1, "x"),
            hit(&t.path().join("sub/other.env"), "aws-key", 1, "x"),
        ]);
        assert_eq!(kept.len(), 1);
        assert!(kept[0].path.ends_with("real.env"));
        assert_eq!(hidden.len(), 1);
    }

    #[test]
    fn a_rule_negation_keeps_what_a_plain_pattern_hides() {
        let t = tree();
        std::fs::write(t.path().join(IGNORE_FILE), "*.env\naws-key !prod.env\n").unwrap();
        let (kept, _) = apply(vec![
            hit(&t.path().join("prod.env"), "aws-key", 1, "x"),
            hit(&t.path().join("prod.env"), "gh-token", 1, "x"),
        ]);
        let kept: Vec<_> = kept.iter().map(|m| m.rule.as_str()).collect();
        assert_eq!(kept, ["aws-key"]);
    }

    #[test]
    fn patterns_keep_spaces_and_their_own_reasons() {
        let t = tree();
        std::fs::write(
            t.path().join(IGNORE_FILE),
            "# old drafts\nold notes.txt\nlater.txt\n\n# docs only\nhttp-url *.md\n# vendored\n*.md\n",
        )
        .unwrap();
        let (kept, hidden) = apply(vec![
            hit(&t.path().join("old notes.txt"), "aws-key", 1, "x"),
            hit(&t.path().join("later.txt"), "aws-key", 1, "x"),
            hit(&t.path().join("a.md"), "http-url", 1, "x"),
            hit(&t.path().join("a.md"), "aws-key", 1, "x"),
        ]);
        assert!(kept.is_empty(), "{kept:?}");
        let reasons: Vec<_> = hidden
            .iter()
            .map(|h| h.suppression.justification.as_str())
            .collect();
        // `later.txt` has no comment of its own.
        assert_eq!(reasons, ["old drafts", "", "docs only", "vendored"]);
    }

    #[test]
    fn a_baseline_matches_however_the_path_was_spelled() {
        let t = tree();
        std::fs::create_dir_all(t.path().join("src")).unwrap();
        let f = t.path().join("src/../src/./a.env");
        let found = hit(&f, "aws-key", 1, "AKIA…");
        assert_eq!(
            write_baseline(
                t.path(),
                std::slice::from_ref(&found),
                &Suppressor::default()
            )
            .unwrap(),
            1
        );
        let plain = hit(&t.path().join("src/a.env"), "aws-key", 1, "AKIA…");
        let (kept, _) = apply(vec![plain]);
        assert!(kept.is_empty());
    }

    #[test]
    fn a_baseline_with_nothing_inside_is_not_written() {
        let t = tree();
        let other = tree();
        std::fs::write(t.path().join(BASELINE_FILE), "kept\n").unwrap();
        let outside = hit(&other.path().join("a.env"), "aws-key", 1, "x");
        assert!(write_baseline(t.path(), &[outside], &Suppressor::default()).is_err());
        assert_eq!(
            std::fs::read_to_string(t.path().join(BASELINE_FILE)).unwrap(),
            "kept\n"
        );
    }

    fn meta(path: &str, abs: &Path, host: &str, hash: &str) -> exfil_core::FileMeta {
        exfil_core::FileMeta {
            path: path.into(),
            abs: abs.display().to_string(),
            host: host.into(),
            mode: 0,
            uid: 0,
            gid: 0,
            user: String::new(),
            group: String::new(),
            size: 1,
            mtime: String::new(),
            hash: hash.into(),
        }
    }

    /// A relative path the scan stored is found where the scan ran, not
    /// under the current directory.
    #[tokio::test]
    async fn stored_paths_are_found_where_they_were_scanned() {
        let t = tree();
        std::fs::create_dir_all(t.path().join("deep/src")).unwrap();
        std::fs::write(t.path().join("deep").join(IGNORE_FILE), "*.env\n").unwrap();
        let store = exfil_store::Store::connect(
            &exfil_store::DbConfig {
                endpoint: "mem://".into(),
            },
            exfil_store::DB_FINDINGS,
        )
        .await
        .unwrap();
        let here = gethostname::gethostname().to_string_lossy().into_owned();
        // A path no test run sits next to, stored relative.
        let rel = "exfil-suppress-test-src/a.env";
        store
            .upsert_file(&meta(rel, &t.path().join("deep/src/a.env"), &here, "h1"))
            .await
            .unwrap();
        store
            .upsert_file(&meta(
                "/etc/other.env",
                Path::new("/etc/other.env"),
                "elsewhere",
                "h2",
            ))
            .await
            .unwrap();
        let (kept, hidden) = apply_in(
            &store,
            vec![
                hit(Path::new(rel), "aws-key", 1, "x"),
                hit(Path::new("/etc/other.env"), "aws-key", 1, "x"),
            ],
        )
        .await;
        assert_eq!(hidden.len(), 1, "{kept:?}");
        assert_eq!(hidden[0].finding.path, rel);
        // Scanned on another host: the local disk says nothing about it.
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].path, "/etc/other.env");
    }

    #[test]
    fn remote_findings_skip_local_suppressions() {
        assert!(is_remote("https://example.com/app.js"));
        assert!(is_remote("image://alpine:3.19!etc/passwd"));
        assert!(!is_remote("src/app.js"));
        assert!(!is_remote("C:\\src\\app.js"));
        let mut s = Suppressor::default();
        assert!(s
            .check(&hit(
                Path::new("https://example.com/app.js"),
                "aws-key",
                1,
                "x"
            ))
            .is_none());
    }
}
