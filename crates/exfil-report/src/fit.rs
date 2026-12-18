//! Fitting finding lines to a window.
//!
//! A finding with an absolute path and a long snippet can run to hundreds of
//! columns. These helpers fit one into a fixed width: the location loses its
//! head and the snippet its tail, so file name, line, severity and rule stay.
//!
//! Display only. JSON/JUnit/SARIF and piped text are always written in full,
//! since a truncated path would corrupt whatever consumes it.
//!
//! Lives here, not in the CLI, so the live scan feed and the text report share
//! one layout.

use exfil_core::{Match, Severity};

/// The widest line display output should produce.
pub const MAX_WIDTH: usize = 80;

/// Below this there is no useful layout left, so stop shrinking and let the
/// terminal wrap.
pub const MIN_WIDTH: usize = 40;

/// A finding line always keeps at least this much snippet; below it the line
/// shows a location and nothing about what was actually found.
const MIN_SNIPPET: usize = 16;

/// A rule name longer than this is elided. Built-in rules are well under it,
/// but feed-derived ones (YARA, gitleaks) can have very long generated names.
const MAX_RULE: usize = 28;

/// Character count. Widths here are terminal cells; byte length would
/// over-truncate non-ASCII (PII masks use `•`, snippets can be anything).
pub fn width_of(s: &str) -> usize {
    s.chars().count()
}

/// Take the last `max` characters of `s`, marking the cut with a leading `…`.
/// For paths, where the tail (the file name) carries the information.
pub fn elide_left(s: &str, max: usize) -> String {
    if width_of(s) <= max {
        return s.to_string();
    }
    let keep = max.saturating_sub(1);
    let tail: String = s.chars().skip(width_of(s) - keep).collect();
    format!("…{tail}")
}

/// Take the first `max` characters of `s`, marking the cut with a trailing `…`.
/// For snippets and rule names, which read left-to-right.
pub fn elide_right(s: &str, max: usize) -> String {
    if width_of(s) <= max {
        return s.to_string();
    }
    let keep = max.saturating_sub(1);
    let head: String = s.chars().take(keep).collect();
    format!("{head}…")
}

/// `s` with every control character written as its escape (`\u{1b}`, `\r`),
/// so a path or snippet carrying terminal escape sequences reads as text
/// instead of acting on the terminal that shows it.
pub fn printable(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return s.into();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out.into()
}

/// Short severity tag for a finding line, or `None` when the rule carries no
/// severity so those lines keep their original shape.
pub fn severity_tag(sev: Option<Severity>) -> Option<&'static str> {
    Some(sev?.tag())
}

/// One finding as `path:line:col SEV [rule] snippet`, at full length. The
/// location stays at the front so editors and `grep` can parse it.
pub fn match_line(m: &Match) -> String {
    let (path, rule, snippet) = (
        printable(&m.path),
        printable(&m.rule),
        printable(&m.snippet),
    );
    match severity_tag(m.severity) {
        Some(tag) => format!("{path}:{}:{} {tag} [{rule}] {snippet}", m.line, m.col),
        None => format!("{path}:{}:{} [{rule}] {snippet}", m.line, m.col),
    }
}

/// The pieces of a finding line, each already fitted to `width`:
/// `(location, tag, rule, snippet)`. Split out so a colored renderer can wrap
/// the tag in escapes without re-deciding the layout.
pub fn fit_parts(m: &Match, width: usize) -> (String, Option<&'static str>, String, String) {
    let tag = severity_tag(m.severity);
    let rule = elide_right(&printable(&m.rule), MAX_RULE);
    let loc = format!("{}:{}:{}", printable(&m.path), m.line, m.col);

    // Everything that is not the location or the snippet: the severity tag and
    // the bracketed rule, each with its separating space.
    let fixed = tag.map(|t| width_of(t) + 1).unwrap_or(0) + width_of(&rule) + 3;
    let budget = width.saturating_sub(fixed);

    // The location gives up room first, down to a floor (but never more than
    // the budget, or a narrow window would push the line over the width).
    let max_loc = budget
        .saturating_sub(MIN_SNIPPET + 1)
        .max(MIN_SNIPPET)
        .min(budget);
    // `elide_left` spends a column on the `…`, so a cap of 0 still yields one
    // character and overruns the width. Under two columns, show nothing.
    let loc = if max_loc < 2 {
        String::new()
    } else {
        elide_left(&loc, max_loc)
    };

    // Whatever the location left, minus its separating space. Under two columns
    // there's no room for a character plus `…`, so drop the snippet.
    let room = budget.saturating_sub(width_of(&loc) + 1);
    let snippet = if m.snippet.is_empty() || room < 2 {
        String::new()
    } else {
        elide_right(&printable(&m.snippet), room)
    };
    (loc, tag, rule, snippet)
}

/// Like [`match_line`], but fitted to `width` columns.
pub fn fitted_line(m: &Match, width: usize) -> String {
    let (loc, tag, rule, snippet) = fit_parts(m, width);
    let mut out = loc;
    if let Some(tag) = tag {
        out.push(' ');
        out.push_str(tag);
    }
    out.push_str(&format!(" [{rule}]"));
    if !snippet.is_empty() {
        out.push(' ');
        out.push_str(&snippet);
    }
    out
}

/// One finding line: fitted when a width is given, full length otherwise.
pub fn line(m: &Match, width: Option<usize>) -> String {
    match width {
        Some(width) => fitted_line(m, width),
        None => match_line(m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exfil_core::Snippet;

    fn hit() -> Match {
        Match {
            rule: "aws-access-key-id".into(),
            path: "/a/very/deeply/nested/directory/tree/that/goes/on/config.yaml".into(),
            line: 2,
            col: 5,
            snippet: Snippet::verbatim(
                "password = \"https://user:hunter2@example.com/some/long/path\"",
            ),
            severity: Some(Severity::Critical),
            cwe: None,
            cve: None,
            known_exploited: None,
            epss: None,
            key: None,
        }
    }

    #[test]
    fn fitted_line_never_exceeds_the_window() {
        for width in [MIN_WIDTH, 60, MAX_WIDTH, 200] {
            let line = fitted_line(&hit(), width);
            assert!(
                width_of(&line) <= width,
                "width {width}: {} cols — {line}",
                width_of(&line)
            );
        }
    }

    #[test]
    fn fitted_line_keeps_the_file_name_line_and_rule() {
        let line = fitted_line(&hit(), MAX_WIDTH);
        assert!(line.starts_with('…'), "{line}");
        assert!(line.contains("config.yaml:2:5"), "{line}");
        assert!(line.contains("CRIT"), "{line}");
        assert!(line.contains("[aws-access-key-id]"), "{line}");
    }

    #[test]
    fn fitted_line_is_untouched_when_it_already_fits() {
        let mut m = hit();
        m.path = "a.env".into();
        m.rule = "aws".into();
        m.snippet = Snippet::verbatim("hit");
        assert_eq!(fitted_line(&m, MAX_WIDTH), match_line(&m));
    }

    #[test]
    fn fitted_line_elides_a_runaway_rule_name() {
        let mut m = hit();
        m.path = "a.env".into();
        m.rule = "y".repeat(120);
        let line = fitted_line(&m, MAX_WIDTH);
        assert!(width_of(&line) <= MAX_WIDTH, "{line}");
        assert!(line.contains('…'), "{line}");
    }

    #[test]
    fn fitting_counts_characters_not_bytes() {
        // PII snippets carry `•` masks (3 bytes each); a byte-length cap would cut
        // them to a third of their room.
        let mut m = hit();
        m.path = "a.env".into();
        m.snippet = Snippet::verbatim("•".repeat(200));
        let line = fitted_line(&m, MAX_WIDTH);
        assert!(width_of(&line) <= MAX_WIDTH, "{}", width_of(&line));
        assert!(
            width_of(&line) > MAX_WIDTH / 2,
            "snippet was over-truncated"
        );
    }

    #[test]
    fn line_without_a_width_is_the_full_match_line() {
        assert_eq!(line(&hit(), None), match_line(&hit()));
    }

    #[test]
    fn elide_helpers_mark_the_cut_and_respect_the_cap() {
        assert_eq!(elide_left("abcdef", 4), "…def");
        assert_eq!(elide_left("abc", 4), "abc");
        assert_eq!(elide_right("abcdef", 4), "abc…");
        assert_eq!(elide_right("abc", 4), "abc");
    }

    #[test]
    fn match_line_shape_matches_the_documented_format() {
        let mut m = hit();
        m.path = "a.env".into();
        m.rule = "aws".into();
        m.snippet = Snippet::verbatim("x");
        assert_eq!(match_line(&m), "a.env:2:5 CRIT [aws] x");
        m.severity = None;
        assert_eq!(match_line(&m), "a.env:2:5 [aws] x");
    }

    /// Terminal escapes in a file name or snippet are shown as text, not
    /// interpreted by the terminal.
    #[test]
    fn control_characters_are_shown_not_sent() {
        let mut m = hit();
        m.path = "evil\x1b]0;owned\x07.txt".into();
        m.rule = "r\x1b[8m".into();
        m.snippet = Snippet::verbatim("key\x1b[2J\r\u{9b}31m");
        for line in [match_line(&m), fitted_line(&m, 200)] {
            assert!(
                !line.chars().any(|c| c.is_control()),
                "control character in {line:?}"
            );
            assert!(line.contains("evil"), "{line:?}");
        }
    }
}
