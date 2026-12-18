//! YARA rule matching via [`yara-x`](https://docs.rs/yara-x) (no libyara).
//!
//! [`YaraScanner`] compiles rules from `[plugins.yara]` and emits one finding
//! per matching rule. Severity and CWE come from the rule's `meta` block
//! (`severity = "high"`, `cwe = "CWE-506"`) when present.
//!
//! A `yara_x::Scanner` is created per file; only the compiled rules are
//! shared across threads.

use std::path::Path;

use anyhow::{Context, Result};
use exfil_core::{Match, Severity, Snippet};

use crate::Scanner;

/// The YARA source in a `yara:<rule block>` pattern (how feeds store YARA
/// rules), or `None`. The regex scanner skips these.
pub fn is_yara_source(pattern: &str) -> Option<&str> {
    pattern.strip_prefix("yara:")
}

/// Separates pieces of YARA source that compile on their own (each feed
/// rule, the config's rule files), so one that doesn't compile is skipped
/// instead of failing the rest.
pub const SOURCE_SEPARATOR: &str = "\n//\u{1}exfil-yara-source\n";

/// The external variables LOKI and THOR rules use (Neo23x0's
/// signature-base among them), set for each file scanned.
const EXTERNALS: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];

/// Matches file contents against a compiled set of YARA rules.
pub struct YaraScanner {
    rules: Option<yara_x::Rules>,
    skipped: Vec<String>,
}

impl YaraScanner {
    /// Compile YARA rules from concatenated source. Errors carry the
    /// compiler's diagnostics. Empty source gives an inert scanner.
    ///
    /// Pieces split by [`SOURCE_SEPARATOR`] compile on their own: one that
    /// fails is listed in [`skipped`](Self::skipped) and the rest still load.
    /// It's an error only when nothing compiles.
    pub fn from_sources(source: &str) -> Result<Self> {
        let pieces: Vec<&str> = source
            .split(SOURCE_SEPARATOR)
            .filter(|p| !p.trim().is_empty())
            .collect();
        if pieces.is_empty() {
            return Ok(Self {
                rules: None,
                skipped: Vec::new(),
            });
        }
        let mut compiler = yara_x::Compiler::new();
        // Rules written for libyara use regexes yara-x is stricter about.
        compiler.relaxed_re_syntax(true);
        for name in EXTERNALS {
            compiler
                .define_global(name, "")
                .context("define YARA externals")?;
        }
        let mut skipped = Vec::new();
        let mut first_error = None;
        let mut compiled = 0;
        for piece in &pieces {
            match compiler.add_source(*piece) {
                Ok(_) => compiled += 1,
                Err(e) => {
                    let name = piece
                        .split_whitespace()
                        .skip_while(|w| *w != "rule")
                        .nth(1)
                        .unwrap_or("?")
                        .trim_end_matches('{')
                        .to_string();
                    skipped.push(format!("yara:{name}: {}", first_line(&e.to_string())));
                    first_error.get_or_insert(e);
                }
            }
        }
        if compiled == 0 {
            if let Some(e) = first_error {
                return Err(anyhow::Error::new(e)).context("compile YARA rules");
            }
        }
        Ok(Self {
            rules: Some(compiler.build()),
            skipped,
        })
    }

    /// Pieces of source that didn't compile, one line each.
    pub fn skipped(&self) -> &[String] {
        &self.skipped
    }

    /// Whether any rules are loaded.
    pub fn is_empty(&self) -> bool {
        self.rules.is_none()
    }

    /// Parse a `severity = "..."` meta value into a [`Severity`].
    fn severity_of(value: &str) -> Option<Severity> {
        match value.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl Scanner for YaraScanner {
    fn name(&self) -> &str {
        "yara"
    }

    fn applies(&self, _path: &Path) -> bool {
        self.rules.is_some()
    }

    fn binary_safe(&self) -> bool {
        true
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        let Some(rules) = &self.rules else {
            return Ok(Vec::new());
        };
        let mut scanner = yara_x::Scanner::new(rules);
        let full = path.to_string_lossy();
        let real = full.rsplit('!').next().unwrap_or(&full);
        let name = real.rsplit(['/', '\\']).next().unwrap_or(real);
        let extension = name
            .rsplit_once('.')
            .map(|(_, e)| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        let dir = real.strip_suffix(name).unwrap_or("");
        for (key, value) in [
            ("filename", name),
            ("filepath", dir.trim_end_matches(['/', '\\'])),
            ("extension", extension.as_str()),
        ] {
            scanner
                .set_global(key, value)
                .context("set YARA externals")?;
        }
        let results = scanner.scan(content).context("YARA scan")?;

        let path_str = path.to_string_lossy().into_owned();
        let mut matches = Vec::new();
        for rule in results.matching_rules() {
            // Pull severity/cwe from the rule's meta block when present.
            let mut severity = Some(Severity::High);
            let mut cwe = None;
            for (key, value) in rule.metadata() {
                if let yara_x::MetaValue::String(s) = value {
                    match key {
                        "severity" => severity = Self::severity_of(s).or(severity),
                        "cwe" => cwe = Some(s.to_string()),
                        _ => {}
                    }
                }
            }
            matches.push(Match {
                rule: format!("yara:{}", rule.identifier()),
                path: path_str.clone(),
                line: 1,
                col: 1,
                snippet: Snippet::describe(format!("YARA rule {:?} matched", rule.identifier())),
                severity,
                cwe,
                cve: None,
                known_exploited: None,
                epss: None,
                key: None,
            });
        }
        Ok(matches)
    }
}

fn first_line(s: &str) -> &str {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"
rule Detect_Evil {
    meta:
        severity = "critical"
        cwe = "CWE-506"
    strings:
        $a = "EVILMARKER"
    condition:
        $a
}

rule Detect_Two_Strings {
    strings:
        $x = "foo"
        $y = "bar"
    condition:
        $x and $y
}
"#;

    fn scan(source: &str, path: &str, content: &[u8]) -> Vec<Match> {
        let scanner = YaraScanner::from_sources(source).unwrap();
        scanner.scan(Path::new(path), content).unwrap()
    }

    #[test]
    fn matches_rule_and_reads_meta() {
        let m = scan(RULES, "f.bin", b"junk EVILMARKER junk");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "yara:Detect_Evil");
        assert_eq!(m[0].severity, Some(Severity::Critical));
        assert_eq!(m[0].cwe.as_deref(), Some("CWE-506"));
    }

    #[test]
    fn condition_with_multiple_strings() {
        assert!(scan(RULES, "f", b"has foo only").is_empty());
        let m = scan(RULES, "f", b"has foo and bar");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "yara:Detect_Two_Strings");
        // No meta: default High severity, no CWE.
        assert_eq!(m[0].severity, Some(Severity::High));
        assert!(m[0].cwe.is_none());
    }

    #[test]
    fn clean_content_produces_nothing() {
        assert!(scan(RULES, "f", b"perfectly benign content").is_empty());
    }

    #[test]
    fn empty_source_is_inert() {
        let scanner = YaraScanner::from_sources("   \n").unwrap();
        assert!(scanner.is_empty());
        assert!(!scanner.applies(Path::new("x")));
        assert!(scanner
            .scan(Path::new("x"), b"EVILMARKER")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn invalid_rules_error() {
        let err = match YaraScanner::from_sources("rule broken { condition }") {
            Ok(_) => panic!("expected a compile error"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("compile YARA rules"), "{err}");
    }

    #[test]
    fn severity_parsing() {
        assert_eq!(
            YaraScanner::severity_of("critical"),
            Some(Severity::Critical)
        );
        assert_eq!(YaraScanner::severity_of("LOW"), Some(Severity::Low));
        assert_eq!(YaraScanner::severity_of("bogus"), None);
    }

    #[test]
    fn name_and_unknown_meta_keys_are_ignored() {
        assert_eq!(YaraScanner::from_sources("").unwrap().name(), "yara");
        // author/description meta hit the ignored `_ => {}` arm; severity is read.
        let rules = r#"
rule R {
    meta:
        author = "me"
        description = "x"
        severity = "low"
    strings:
        $a = "MARK"
    condition:
        $a
}
"#;
        let m = scan(rules, "f", b"MARK here");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].severity, Some(Severity::Low));
    }

    #[test]
    fn a_piece_that_does_not_compile_is_skipped() {
        let source = format!(
            "{RULES}{SOURCE_SEPARATOR}rule Broken {{ condition: nosuch }}{SOURCE_SEPARATOR}\
             rule Loki_Style {{ strings: $a = \"x\" condition: $a and extension == \".exe\" }}"
        );
        let s = YaraScanner::from_sources(&source).unwrap();
        assert_eq!(s.skipped().len(), 1, "{:?}", s.skipped());
        assert!(
            s.skipped()[0].starts_with("yara:Broken:"),
            "{:?}",
            s.skipped()
        );
        let hit = |path: &str| {
            s.scan(Path::new(path), b"x EVILMARKER")
                .unwrap()
                .into_iter()
                .map(|m| m.rule)
                .collect::<Vec<_>>()
        };
        assert_eq!(hit("bin/tool.exe"), ["yara:Detect_Evil", "yara:Loki_Style"]);
        assert_eq!(
            hit("a.zip!inner/tool.EXE"),
            ["yara:Detect_Evil", "yara:Loki_Style"]
        );
        assert_eq!(hit("notes.txt"), ["yara:Detect_Evil"]);
    }
}
