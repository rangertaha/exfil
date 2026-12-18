//! Reporters: renderers that turn an [`Analysis`] of the findings graph into
//! output. Each [`Reporter`] handles one format; [`reporter_for`] picks one by
//! name.

pub mod fit;
pub mod pdf;

use std::collections::BTreeMap;
use std::io::Write;

use anyhow::Result;
use exfil_core::{Match, Severity};

/// A snapshot of the findings graph to render: the findings plus a few
/// whole-store counts the engine gathered.
#[derive(Debug, Clone, Default)]
pub struct Analysis {
    /// Findings to report (already filtered/queried by the caller).
    pub findings: Vec<Match>,
    /// Total files recorded in the store.
    pub files: u64,
    /// Total scan runs recorded.
    pub scans: u64,
    /// Findings a suppression hid, kept so reports can show what was hidden
    /// and why.
    pub suppressed: Vec<Suppressed>,
    /// What produced these findings, so a result can be reproduced.
    pub provenance: Provenance,
}

/// The exfil version, ruleset and datasets behind a report.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Provenance {
    /// The exfil version that rendered the report.
    pub exfil: String,
    /// Fingerprint of the ruleset the last scan applied. It covers the rules
    /// and the download time of every vulnerability dataset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<String>,
    /// Each downloaded dataset, by name.
    pub datasets: Vec<DatasetVersion>,
}

/// One downloaded dataset as it was when the report was rendered.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DatasetVersion {
    /// `osv:npm`, `kev`, `epss`, …
    pub name: String,
    /// The source's own version when it has one (KEV's catalog version,
    /// EPSS's score date), otherwise the download time.
    pub version: String,
    /// When it was downloaded, RFC 3339 UTC.
    pub downloaded: String,
    /// Advisories or CVEs it holds.
    pub records: usize,
}

/// A finding hidden by a suppression.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Suppressed {
    /// The finding as stored.
    #[serde(flatten)]
    pub finding: Match,
    /// What hid it.
    pub suppression: Suppression,
}

/// Where a suppression came from and the reason given for it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Suppression {
    /// `inline`, `ignore-file` or `baseline`.
    pub kind: String,
    /// The comment, `.exfilignore` pattern or baseline file that matched.
    pub source: String,
    /// The reason written next to it; empty when none was given.
    pub justification: String,
}

impl Analysis {
    /// Count findings per severity, worst-first, skipping empty buckets.
    pub fn severity_counts(&self) -> Vec<(Severity, usize)> {
        let order = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ];
        let mut tally: BTreeMap<u32, usize> = BTreeMap::new();
        for f in &self.findings {
            if let Some(s) = f.severity {
                *tally.entry(s.weight()).or_default() += 1;
            }
        }
        order
            .into_iter()
            .filter_map(|s| {
                let n = self
                    .findings
                    .iter()
                    .filter(|f| f.severity == Some(s))
                    .count();
                (n > 0).then_some((s, n))
            })
            .collect()
    }

    /// Aggregate risk score: the sum of every finding's severity weight.
    pub fn risk_score(&self) -> u32 {
        self.findings
            .iter()
            .filter_map(|f| f.severity.map(|s| s.weight()))
            .sum()
    }

    /// Directories holding the most findings, worst-first, with each one's share
    /// of the total.
    ///
    /// Grouped by each finding's parent directory, derived from the path at report
    /// time. Ties break on the directory name so output is deterministic.
    pub fn hotspots(&self, limit: usize) -> Vec<Hotspot> {
        let total = self.findings.len();
        if total == 0 {
            return Vec::new();
        }
        let mut by_dir: BTreeMap<&str, (usize, u32)> = BTreeMap::new();
        for f in &self.findings {
            // Split on both separators so a Windows path groups correctly.
            let dir = match f.path.rfind(['/', '\\']) {
                Some(i) if i > 0 => &f.path[..i],
                Some(_) => "/",
                None => ".",
            };
            let entry = by_dir.entry(dir).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += f.severity.map(|s| s.weight()).unwrap_or(0);
        }
        let mut rows: Vec<Hotspot> = by_dir
            .into_iter()
            .map(|(dir, (findings, risk))| Hotspot {
                directory: dir.to_string(),
                findings,
                risk,
                share: findings as f64 / total as f64,
            })
            .collect();
        rows.sort_by(|a, b| {
            b.findings
                .cmp(&a.findings)
                .then_with(|| b.risk.cmp(&a.risk))
                .then_with(|| a.directory.cmp(&b.directory))
        });
        rows.truncate(limit);
        rows
    }
}

/// One directory's share of a scan's findings.
#[derive(Debug, Clone, PartialEq)]
pub struct Hotspot {
    /// The parent directory the findings sit in.
    pub directory: String,
    /// How many findings are in it.
    pub findings: usize,
    /// Summed severity weight, used to break ties between equal counts.
    pub risk: u32,
    /// Fraction of all findings in this report, in `0.0..=1.0`.
    pub share: f64,
}

/// How many directories a report lists before stopping.
pub const HOTSPOT_LIMIT: usize = 10;

/// Render a hotspot table, or nothing when there's only one directory (a
/// "100% in one place" table is noise).
/// `fit` is the window width to lay the table out in, or `None` for the
/// unconstrained default.
fn write_hotspots(w: &mut dyn Write, a: &Analysis, fit: Option<usize>) -> Result<()> {
    let rows = a.hotspots(HOTSPOT_LIMIT);
    if rows.len() < 2 {
        return Ok(());
    }
    let (root, names) = strip_common_prefix(&rows);
    let root = root.map(|r| fit::printable(&r).into_owned());
    let names: Vec<String> = names
        .iter()
        .map(|n| fit::printable(n).into_owned())
        .collect();
    writeln!(w)?;
    match &root {
        Some(root) => {
            // The stripped root is an absolute path and can be wider than the window,
            // so elide it like any other path.
            const HEADER: usize = "findings by directory (under ):".len();
            let root = match fit {
                Some(width) => fit::elide_left(root, width.saturating_sub(HEADER)),
                None => root.clone(),
            };
            writeln!(w, "findings by directory (under {root}):")?
        }
        None => writeln!(w, "findings by directory:")?,
    }

    // A row is `··name···NNNNN··PPP%··bar`: two leading spaces, the name, the
    // count and percentage columns, then the bar. Everything but the name and
    // the bar is fixed, so those two share whatever the window leaves.
    const FIXED: usize = 2 + 1 + 5 + 1 + 5 + 1 + 2;
    let (name_cap, bar_cap) = match fit {
        Some(width) => {
            let room = width.saturating_sub(FIXED);
            // A quarter of the room for the bar, the rest for the name.
            let bar = (room / 4).clamp(4, 20);
            (room.saturating_sub(bar).max(8), bar)
        }
        None => (48, 20),
    };
    let width = names
        .iter()
        .map(|n| n.chars().count())
        .max()
        .unwrap_or(0)
        .min(name_cap);
    for (r, name) in rows.iter().zip(&names) {
        let bar = "█".repeat(((r.share * bar_cap as f64).round() as usize).max(1));
        writeln!(
            w,
            "  {:<width$} {:>5} {:>5.0}%  {}",
            fit::elide_left(name, width),
            r.findings,
            r.share * 100.0,
            bar,
            width = width
        )?;
    }
    Ok(())
}

/// Drop the directory prefix every hotspot shares, returning it once alongside
/// the shortened names.
///
/// Otherwise every row starts with the same long absolute path. Compared by
/// component, so `src/authz` and `src/auth` share `src`, not `src/auth`.
fn strip_common_prefix(rows: &[Hotspot]) -> (Option<String>, Vec<String>) {
    let split = |s: &str| -> Vec<String> {
        s.split(['/', '\\'])
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect()
    };
    let first = split(&rows[0].directory);
    let mut shared = first.len();
    for r in &rows[1..] {
        let parts = split(&r.directory);
        shared = shared.min(parts.iter().zip(&first).take_while(|(a, b)| a == b).count());
    }
    // Strip every shared component; keeping one back would repeat it on every row.
    let keep_from = shared;
    if keep_from == 0 {
        let names = rows.iter().map(|r| r.directory.clone()).collect();
        return (None, names);
    }
    let root = first[..keep_from].join("/");
    let names = rows
        .iter()
        .map(|r| {
            let parts = split(&r.directory);
            if parts.len() > keep_from {
                parts[keep_from..].join("/")
            } else {
                // This row is the shared root itself: findings directly in it, alongside
                // others deeper down.
                ".".to_string()
            }
        })
        .collect();
    let root = if rows[0].directory.starts_with(['/', '\\']) {
        format!("/{root}")
    } else {
        root
    };
    (Some(root), names)
}

/// A pluggable output renderer for one format.
pub trait Reporter {
    /// Format name, e.g. `text`, `json`, `markdown`.
    fn name(&self) -> &str;

    /// Render `analysis` into `w`.
    fn report(&self, w: &mut dyn Write, analysis: &Analysis) -> Result<()>;
}

/// The rules reference in the docs.
pub const RULES_DOC: &str = "https://rangertaha.github.io/exfil/guide/rules.html";

/// Rule ids with their own section in the rules reference, and their
/// category.
const DOCUMENTED: &[(&str, &str)] = &[
    ("aws-access-key-id", "secret"),
    ("github-token", "secret"),
    ("slack-token", "secret"),
    ("private-key-block", "secret"),
    ("generic-api-key", "secret"),
    ("password-in-url", "secret"),
    ("vulnerable-dependency", "vulnerability"),
    ("vulnerability-data-missing", "coverage"),
    ("dependency-check-incomplete", "coverage"),
    ("os-packages-not-checked", "coverage"),
    ("supply-chain-known-malware", "supply-chain"),
    ("supply-chain-typosquat", "supply-chain"),
    ("supply-chain-install-hook", "supply-chain"),
    ("supply-chain-insecure-source", "supply-chain"),
    ("license-denied", "license"),
    ("license-not-allowed", "license"),
    ("breach-email", "pii"),
    ("exif-gps-location", "metadata"),
    ("exif-camera-owner", "metadata"),
    ("exif-device-serial", "metadata"),
    ("xmp-editing-software", "metadata"),
    ("xmp-document-id", "metadata"),
    ("typosquat-domain", "network"),
    ("brand-subdomain", "network"),
    ("dns-private-resolution", "network"),
    ("whois-newly-registered", "network"),
];

/// Rule id prefixes documented together: the prefix, its section, and its
/// category.
const FAMILIES: &[(&str, &str, &str)] = &[
    ("ast-", "ast", "code"),
    ("taint-", "taint", "code"),
    ("pii-", "pii", "pii"),
    ("log-", "logs", "log"),
    ("misconfig:", "misconfig", "misconfig"),
    ("yara:", "yara", "malware"),
    ("clamav:", "clamav", "malware"),
];

/// The link to `rule`'s entry in the rules reference, when it has one.
/// Rules from datasets you add are documented by their source instead.
pub fn rule_doc(rule: &str) -> Option<String> {
    let anchor = if let Some((id, _)) = DOCUMENTED.iter().find(|(id, _)| *id == rule) {
        id
    } else if let Some((_, section, _)) = FAMILIES.iter().find(|(p, _, _)| rule.starts_with(p)) {
        section
    } else if rule.ends_with("-ioc") {
        "ioc"
    } else {
        return None;
    };
    Some(format!("{RULES_DOC}#{anchor}"))
}

/// What kind of finding `m` is: `secret`, `vulnerability`, `supply-chain`,
/// `license`, `misconfig`, `code`, `malware`, `ioc`, `pii`, `metadata`,
/// `log`, `network`, `coverage` (something exfil couldn't check), or `other`.
pub fn category(m: &Match) -> &'static str {
    if let Some((_, c)) = DOCUMENTED.iter().find(|(id, _)| *id == m.rule) {
        return c;
    }
    if let Some((_, _, c)) = FAMILIES.iter().find(|(p, _, _)| m.rule.starts_with(p)) {
        return c;
    }
    if m.rule.ends_with("-ioc") {
        return "ioc";
    }
    // Rules from datasets, like the gitleaks set, say what they find by CWE.
    match m.cwe.as_deref() {
        Some("CWE-798" | "CWE-259" | "CWE-321" | "CWE-522") => "secret",
        _ => "other",
    }
}

/// A finding as the JSON report writes it: its fields plus its category.
fn finding_json(m: &Match) -> serde_json::Value {
    let mut v = serde_json::to_value(m).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.insert("category".into(), category(m).into());
        // An identity for baselines, not something to read.
        o.remove("key");
    }
    v
}

/// The JSON report's shape. Adding a field doesn't change it; renaming or
/// removing one, or changing what one means, does.
pub const JSON_REPORT_VERSION: u32 = 1;

/// One report format: its names, what it produces, and how to build it.
pub struct Format {
    /// The canonical name.
    pub name: &'static str,
    /// Other names it answers to.
    pub aliases: &'static [&'static str],
    /// The media type of what it writes.
    pub media: &'static str,
    /// Whether the output is binary rather than text.
    pub binary: bool,
    /// Whether the output is a JSON document.
    pub json: bool,
    make: fn() -> Box<dyn Reporter>,
}

impl Format {
    /// A fresh reporter for this format.
    pub fn reporter(&self) -> Box<dyn Reporter> {
        (self.make)()
    }
}

/// Every report format. [`FORMATS`], [`TEXT_FORMATS`] and [`reporter_for`]
/// all come from this table.
pub const REPORT_FORMATS: &[Format] = &[
    Format {
        name: "text",
        aliases: &["txt"],
        media: "text/plain",
        binary: false,
        json: false,
        make: || Box::new(TextReporter::default()),
    },
    Format {
        name: "json",
        aliases: &[],
        media: "application/json",
        binary: false,
        json: true,
        make: || Box::new(JsonReporter),
    },
    Format {
        name: "markdown",
        aliases: &["md"],
        media: "text/markdown",
        binary: false,
        json: false,
        make: || Box::new(MarkdownReporter),
    },
    Format {
        name: "junit",
        aliases: &["junit-xml"],
        media: "application/xml",
        binary: false,
        json: false,
        make: || Box::new(JunitReporter),
    },
    Format {
        name: "sarif",
        aliases: &[],
        media: "application/sarif+json",
        binary: false,
        json: true,
        make: || Box::new(SarifReporter),
    },
    Format {
        name: "pdf",
        aliases: &[],
        media: "application/pdf",
        binary: true,
        json: false,
        make: || Box::new(PdfReporter),
    },
];

/// The format called `name`, by its canonical name or an alias.
pub fn format(name: &str) -> Option<&'static Format> {
    REPORT_FORMATS
        .iter()
        .find(|f| f.name == name || f.aliases.contains(&name))
}

/// Pick a reporter by format name or alias.
pub fn reporter_for(name: &str) -> Option<Box<dyn Reporter>> {
    format(name).map(Format::reporter)
}

const fn count_formats(text_only: bool) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < REPORT_FORMATS.len() {
        if !(text_only && REPORT_FORMATS[i].binary) {
            n += 1;
        }
        i += 1;
    }
    n
}

const fn format_names<const N: usize>(text_only: bool) -> [&'static str; N] {
    let mut out = [""; N];
    let (mut i, mut n) = (0, 0);
    while i < REPORT_FORMATS.len() {
        if !(text_only && REPORT_FORMATS[i].binary) {
            out[n] = REPORT_FORMATS[i].name;
            n += 1;
        }
        i += 1;
    }
    out
}

/// The canonical name of every format.
pub const FORMATS: [&str; count_formats(false)] = format_names(false);

/// The formats whose output is text, for callers that can't carry bytes.
pub const TEXT_FORMATS: [&str; count_formats(true)] = format_names(true);

/// PDF report, for handing a scan's result to someone who will read it.
pub struct PdfReporter;

impl Reporter for PdfReporter {
    fn name(&self) -> &str {
        "pdf"
    }

    fn report(&self, w: &mut dyn Write, a: &Analysis) -> Result<()> {
        w.write_all(&pdf::render(a))?;
        Ok(())
    }
}

/// Human-readable plain-text report.
///
/// `width` is the window to fit lines to, or `None` for full-length output.
/// [`reporter_for`] builds the `None` form since redirected or piped output is
/// a machine interface. Only the CLI, writing to a terminal, asks for a width.
#[derive(Debug, Clone, Copy, Default)]
pub struct TextReporter {
    /// Columns to fit each finding line into, or `None` to never truncate.
    pub width: Option<usize>,
}

impl TextReporter {
    /// A text reporter that fits its output to `width` columns.
    pub fn fitted(width: usize) -> Self {
        Self { width: Some(width) }
    }
}

impl Reporter for TextReporter {
    fn name(&self) -> &str {
        "text"
    }

    fn report(&self, w: &mut dyn Write, a: &Analysis) -> Result<()> {
        for m in &a.findings {
            writeln!(w, "{}", fit::line(m, self.width))?;
        }
        writeln!(w)?;
        write_summary(w, a, self.width)
    }
}

/// The tail of a text report: counts, per-severity tally and directory
/// hotspots. Shared with [`SummaryReporter`] so the two can't disagree.
fn write_summary(w: &mut dyn Write, a: &Analysis, width: Option<usize>) -> Result<()> {
    writeln!(
        w,
        "{} finding(s) across {} file(s), {} scan(s); risk score {}",
        a.findings.len(),
        a.files,
        a.scans,
        a.risk_score()
    )?;
    for (sev, n) in a.severity_counts() {
        writeln!(w, "  {:<8} {}", format!("{sev:?}").to_lowercase(), n)?;
    }
    if !a.suppressed.is_empty() {
        writeln!(
            w,
            "{} suppressed (the json and sarif reports list them)",
            a.suppressed.len()
        )?;
    }
    if let Some(line) = data_line(&a.provenance) {
        writeln!(w, "{line}")?;
    }
    write_hotspots(w, a, width)
}

/// `data: osv:npm 2026-12-01, kev 2026.12.01` or `None` with no datasets.
fn data_line(p: &Provenance) -> Option<String> {
    if p.datasets.is_empty() {
        return None;
    }
    let parts: Vec<String> = p
        .datasets
        .iter()
        .map(|d| format!("{} {}", d.name, d.version))
        .collect();
    Some(format!("data: {}", parts.join(", ")))
}

/// Counts, severities and hotspots, with no finding list. What `exfil analyze`
/// prints; `search` and `report` list findings.
#[derive(Debug, Clone, Copy, Default)]
pub struct SummaryReporter {
    /// Columns to fit to, or `None` to never truncate.
    pub width: Option<usize>,
}

impl Reporter for SummaryReporter {
    fn name(&self) -> &str {
        "summary"
    }

    fn report(&self, w: &mut dyn Write, a: &Analysis) -> Result<()> {
        write_summary(w, a, self.width)
    }
}

/// Machine-readable JSON report (findings plus summary counts).
pub struct JsonReporter;

impl Reporter for JsonReporter {
    fn name(&self) -> &str {
        "json"
    }

    fn report(&self, w: &mut dyn Write, a: &Analysis) -> Result<()> {
        let severity: serde_json::Map<String, serde_json::Value> = a
            .severity_counts()
            .into_iter()
            .map(|(s, n)| (format!("{s:?}").to_lowercase(), serde_json::json!(n)))
            .collect();
        let doc = serde_json::json!({
            "report_version": JSON_REPORT_VERSION,
            "summary": {
                "findings": a.findings.len(),
                "files": a.files,
                "scans": a.scans,
                "risk_score": a.risk_score(),
                "severity": severity,
                "suppressed": a.suppressed.len(),
            },
            "provenance": a.provenance,
            "findings": a.findings.iter().map(finding_json).collect::<Vec<_>>(),
            "suppressed": a.suppressed.iter().map(|x| {
                let mut v = serde_json::to_value(x).unwrap_or_default();
                if let Some(o) = v.as_object_mut() {
                    o.insert("finding".into(), finding_json(&x.finding));
                }
                v
            }).collect::<Vec<_>>(),
            "hotspots": a.hotspots(HOTSPOT_LIMIT)
                .into_iter()
                .map(|h| serde_json::json!({
                    "directory": h.directory,
                    "findings": h.findings,
                    "risk": h.risk,
                    "share": h.share,
                }))
                .collect::<Vec<_>>(),
        });
        writeln!(w, "{}", serde_json::to_string_pretty(&doc)?)?;
        Ok(())
    }
}

/// Markdown report suitable for pasting into a PR or issue.
pub struct MarkdownReporter;

impl Reporter for MarkdownReporter {
    fn name(&self) -> &str {
        "markdown"
    }

    fn report(&self, w: &mut dyn Write, a: &Analysis) -> Result<()> {
        writeln!(w, "# exfil findings\n")?;
        writeln!(
            w,
            "**{}** finding(s) across **{}** file(s) in **{}** scan(s). Risk score **{}**.\n",
            a.findings.len(),
            a.files,
            a.scans,
            a.risk_score()
        )?;
        if !a.suppressed.is_empty() {
            writeln!(w, "{} finding(s) suppressed.\n", a.suppressed.len())?;
        }
        if let Some(line) = data_line(&a.provenance) {
            writeln!(w, "{line}\n")?;
        }
        let counts = a.severity_counts();
        if !counts.is_empty() {
            writeln!(w, "| Severity | Count |")?;
            writeln!(w, "|---|---|")?;
            for (sev, n) in counts {
                writeln!(w, "| {} | {} |", format!("{sev:?}").to_lowercase(), n)?;
            }
            writeln!(w)?;
        }
        let hotspots = a.hotspots(HOTSPOT_LIMIT);
        if hotspots.len() > 1 {
            writeln!(w, "### Findings by directory")?;
            writeln!(w)?;
            writeln!(w, "| Directory | Findings | Share |")?;
            writeln!(w, "|---|---:|---:|")?;
            for h in &hotspots {
                writeln!(
                    w,
                    "| {} | {} | {:.0}% |",
                    md_code(&h.directory),
                    h.findings,
                    h.share * 100.0
                )?;
            }
            writeln!(w)?;
        }
        if !a.findings.is_empty() {
            writeln!(w, "| Rule | Severity | Location | Snippet |")?;
            writeln!(w, "|---|---|---|---|")?;
            for m in &a.findings {
                let sev = m
                    .severity
                    .map(|s| format!("{s:?}").to_lowercase())
                    .unwrap_or_else(|| "-".into());
                writeln!(
                    w,
                    "| {} | {} | {}:{} | {} |",
                    md_cell(&m.rule),
                    sev,
                    md_cell(&m.path),
                    m.line,
                    md_code(&m.snippet)
                )?;
            }
        }
        Ok(())
    }
}

/// JUnit XML report: each finding is a failing `<testcase>`, so CI that reads
/// JUnit can gate a build on findings. No findings means a passing suite.
pub struct JunitReporter;

/// Escape a rule name, path or snippet for XML text and attribute values.
///
/// Snippets are arbitrary file bytes (ANSI-coloured logs, NULs past the 8 KiB
/// binary sniff), and C0 control characters are illegal in XML 1.0 however
/// they're escaped. One of those makes the whole document unparseable. Tab,
/// newline and carriage return are the only C0 characters XML allows.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            // Illegal in XML 1.0 and unrepresentable by a character reference.
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => out.push(' '),
            // Noncharacters XML 1.0 also forbids.
            '\u{fffe}' | '\u{ffff}' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// Escape a value for one cell of a Markdown table.
///
/// Every field is untrusted: a `|` in a path (legal on Linux) adds a column,
/// a backtick closes a code span early, and a newline ends the row.
fn md_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            // A row is one line; a literal newline would split it in two.
            '\n' | '\r' => out.push(' '),
            c if (c as u32) < 0x20 => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// `path` as a URI reference for SARIF: every byte outside RFC 3986's
/// unreserved set and the path separators is percent-encoded, so a space or
/// `#` in a file name does not turn into a fragment or an invalid URI.
///
/// A URL (`https://…`) stays absolute, and a Windows drive path becomes a
/// `file:///C:/…` URI; percent-encoding either one would make it relative.
fn uri_path(path: &str) -> String {
    if let Some((scheme, rest)) = path.split_once("://") {
        if scheme.len() > 1
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
        {
            // What's after `!` is a raw name inside the source (a bucket key, a
            // file in a commit), not part of its URL, so a `%` or `?` in it is
            // encoded like any other character.
            let (url, inner) = match rest.split_once('!') {
                Some((url, inner)) => (url, Some(inner)),
                None => (rest, None),
            };
            let mut out = format!("{scheme}://{}", encode(url, "/:@?=&%!$'()*+,;[]"));
            if let Some(inner) = inner {
                out.push('!');
                out.push_str(&encode(inner, "/!"));
            }
            return out;
        }
    }
    let b = path.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
        return format!("file:///{}:{}", &path[..1], encode(&path[2..], ""));
    }
    encode(path, "")
}

/// `s` percent-encoded, keeping RFC 3986's unreserved bytes, `/`, and any
/// byte in `keep`. A backslash becomes `/`.
fn encode(s: &str, keep: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char)
            }
            b'\\' => out.push('/'),
            _ if b.is_ascii() && keep.as_bytes().contains(&b) => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `s` as a Markdown table cell's code span. Backslash escapes are literal
/// inside a code span, so a backtick in `s` is kept by fencing with one more
/// backtick than its longest run (padded with spaces, which the fence strips),
/// not by `\``. Pipes and line breaks are escaped as in [`md_cell`]; a GFM
/// table honours `\|` even inside a code span.
fn md_code(s: &str) -> String {
    let mut body = String::with_capacity(s.len());
    let (mut run, mut longest) = (0usize, 0usize);
    for c in s.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
        match c {
            '|' => body.push_str("\\|"),
            '\n' | '\r' => body.push(' '),
            c if (c as u32) < 0x20 => body.push(' '),
            _ => body.push(c),
        }
    }
    if longest == 0 {
        return format!("`{body}`");
    }
    let fence = "`".repeat(longest + 1);
    format!("{fence} {body} {fence}")
}

impl Reporter for JunitReporter {
    fn name(&self) -> &str {
        "junit"
    }

    fn report(&self, w: &mut dyn Write, a: &Analysis) -> Result<()> {
        let total = a.findings.len();
        writeln!(w, r#"<?xml version="1.0" encoding="UTF-8"?>"#)?;
        writeln!(
            w,
            r#"<testsuites name="exfil" tests="{total}" failures="{total}">"#
        )?;
        writeln!(
            w,
            r#"  <testsuite name="exfil" tests="{total}" failures="{total}">"#
        )?;
        for m in &a.findings {
            let sev = m
                .severity
                .map(|s| format!("{s:?}").to_lowercase())
                .unwrap_or_else(|| "info".into());
            // Testcase name identifies the finding; classname carries its file
            // so CI groups findings by file.
            let name = xml_escape(&format!("{} at {}:{}:{}", m.rule, m.path, m.line, m.col));
            let classname = xml_escape(&m.path);
            let message = xml_escape(&format!(
                "[{}] {}{}",
                m.rule,
                sev,
                m.cwe
                    .as_deref()
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default()
            ));
            writeln!(w, r#"    <testcase name="{name}" classname="{classname}">"#)?;
            writeln!(
                w,
                r#"      <failure message="{message}" type="{sev}">{}</failure>"#,
                xml_escape(&m.snippet)
            )?;
            writeln!(w, "    </testcase>")?;
        }
        writeln!(w, "  </testsuite>")?;
        writeln!(w, "</testsuites>")?;
        Ok(())
    }
}

/// SARIF 2.1.0 report. GitHub code scanning uses it to annotate PRs. Each
/// finding becomes a `result`; the distinct rules that fired are emitted once
/// in the tool driver.
pub struct SarifReporter;

/// Map a severity to a SARIF result level (`error`/`warning`/`note`). Findings
/// without a severity default to `warning`.
fn sarif_level(sev: Option<Severity>) -> &'static str {
    match sev {
        Some(Severity::Critical | Severity::High) => "error",
        Some(Severity::Medium) => "warning",
        Some(Severity::Low | Severity::Info) => "note",
        None => "warning",
    }
}

impl Reporter for SarifReporter {
    fn name(&self) -> &str {
        "sarif"
    }

    fn report(&self, w: &mut dyn Write, a: &Analysis) -> Result<()> {
        // Distinct rules that fired, in first-seen order, emitted once each.
        let mut rule_index: BTreeMap<&str, usize> = BTreeMap::new();
        let mut rules = Vec::new();
        let all = a
            .findings
            .iter()
            .chain(a.suppressed.iter().map(|s| &s.finding));
        for m in all {
            if !rule_index.contains_key(m.rule.as_str()) {
                rule_index.insert(m.rule.as_str(), rules.len());
                let mut rule = serde_json::json!({
                    "id": m.rule,
                    "name": m.rule,
                    "shortDescription": { "text": m.rule },
                });
                if let Some(url) = rule_doc(&m.rule) {
                    rule["helpUri"] = serde_json::json!(url);
                }
                if let Some(cwe) = &m.cwe {
                    rule["properties"] = serde_json::json!({ "cwe": cwe, "tags": [cwe] });
                }
                rules.push(rule);
            }
        }

        // Suppressed findings go in too, marked, so code scanning shows them
        // as dismissed with their reason instead of losing them.
        let results: Vec<serde_json::Value> = a
            .findings
            .iter()
            .map(|m| (m, None))
            .chain(a.suppressed.iter().map(|s| (&s.finding, Some(&s.suppression))))
            .map(|(m, sup)| {
                // SARIF regions are 1-based; a 0 line means "no specific line",
                // so attach a region only when we have a real position.
                let mut physical = serde_json::json!({
                    "artifactLocation": { "uri": uri_path(&m.path) },
                });
                if m.line >= 1 {
                    let mut region = serde_json::json!({ "startLine": m.line });
                    if m.col >= 1 {
                        region["startColumn"] = serde_json::json!(m.col);
                    }
                    if !m.snippet.is_empty() {
                        region["snippet"] = serde_json::json!({ "text": m.snippet });
                    }
                    physical["region"] = region;
                }
                let mut result = serde_json::json!({
                    "ruleId": m.rule,
                    "ruleIndex": rule_index[m.rule.as_str()],
                    "level": sarif_level(m.severity),
                    "message": { "text": if m.snippet.is_empty() { m.rule.clone() } else { m.snippet.to_string() } },
                    "locations": [ { "physicalLocation": physical } ],
                });
                if let Some(sup) = sup {
                    let kind = if sup.kind == "inline" { "inSource" } else { "external" };
                    let mut entry = serde_json::json!({ "kind": kind, "status": "accepted" });
                    if !sup.justification.is_empty() {
                        entry["justification"] = serde_json::json!(sup.justification);
                    }
                    result["suppressions"] = serde_json::json!([entry]);
                }
                result
            })
            .collect();

        let doc = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [ {
                "tool": {
                    "driver": {
                        "name": "exfil",
                        "informationUri": "https://github.com/rangertaha/exfil",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules,
                    },
                    // Datasets are tool extensions in SARIF terms.
                    "extensions": a.provenance.datasets.iter().map(|d| serde_json::json!({
                        "name": d.name,
                        "version": d.version,
                        "properties": { "downloaded": d.downloaded, "records": d.records },
                    })).collect::<Vec<_>>(),
                },
                "properties": { "ruleset": a.provenance.ruleset },
                // Columns count characters, not SARIF's default UTF-16
                // code units.
                "columnKind": "unicodeCodePoints",
                "results": results,
            } ],
        });
        writeln!(w, "{}", serde_json::to_string_pretty(&doc)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exfil_core::Snippet;

    fn finding(rule: &str, sev: Severity) -> Match {
        Match {
            rule: rule.into(),
            path: "a.env".into(),
            line: 1,
            col: 1,
            snippet: Snippet::verbatim("k = v | x"),
            severity: Some(sev),
            ..Default::default()
        }
    }

    fn with_suppressed() -> Analysis {
        Analysis {
            findings: vec![finding("aws-key", Severity::Critical)],
            files: 1,
            scans: 1,
            suppressed: vec![Suppressed {
                finding: finding("gh-token", Severity::High),
                suppression: Suppression {
                    kind: "inline".into(),
                    source: "a.env:1".into(),
                    justification: "test fixture".into(),
                },
            }],
            ..Default::default()
        }
    }

    #[test]
    fn reports_carry_the_datasets_behind_them() {
        let a = Analysis {
            findings: vec![finding("aws-key", Severity::Critical)],
            provenance: Provenance {
                exfil: "0.0.1".into(),
                ruleset: Some("abc".into()),
                datasets: vec![DatasetVersion {
                    name: "osv:npm".into(),
                    version: "2026-12-05".into(),
                    downloaded: "2026-12-05T03:00:00Z".into(),
                    records: 10,
                }],
            },
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&render(&JsonReporter, &a)).unwrap();
        assert_eq!(v["provenance"]["ruleset"], "abc");
        assert_eq!(v["provenance"]["datasets"][0]["name"], "osv:npm");
        let v: serde_json::Value = serde_json::from_str(&render(&SarifReporter, &a)).unwrap();
        let ext = &v["runs"][0]["tool"]["extensions"][0];
        assert_eq!(
            (ext["name"].as_str(), ext["version"].as_str()),
            (Some("osv:npm"), Some("2026-12-05"))
        );
        assert_eq!(v["runs"][0]["properties"]["ruleset"], "abc");
        assert!(render(&TextReporter::default(), &a).contains("data: osv:npm 2026-12-05"));
    }

    #[test]
    fn sarif_marks_suppressed_results_with_their_reason() {
        let v: serde_json::Value =
            serde_json::from_str(&render(&SarifReporter, &with_suppressed())).unwrap();
        let results = v["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert!(results[0].get("suppressions").is_none());
        assert_eq!(results[1]["suppressions"][0]["kind"], "inSource");
        assert_eq!(
            results[1]["suppressions"][0]["justification"],
            "test fixture"
        );
        assert_eq!(
            v["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn json_and_text_count_suppressed_findings_apart() {
        let a = with_suppressed();
        let v: serde_json::Value = serde_json::from_str(&render(&JsonReporter, &a)).unwrap();
        assert_eq!(v["summary"]["findings"], 1);
        assert_eq!(v["summary"]["suppressed"], 1);
        assert_eq!(v["suppressed"][0]["rule"], "gh-token");
        assert_eq!(v["suppressed"][0]["suppression"]["kind"], "inline");
        assert!(render(&TextReporter::default(), &a).contains("1 suppressed"));
    }

    fn sample() -> Analysis {
        Analysis {
            findings: vec![
                finding("aws-key", Severity::Critical),
                finding("http-url", Severity::Low),
                finding("gh-token", Severity::Critical),
            ],
            files: 10,
            scans: 2,
            ..Default::default()
        }
    }

    fn render(r: &dyn Reporter, a: &Analysis) -> String {
        let mut buf = Vec::new();
        r.report(&mut buf, a).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn severity_counts_and_risk_score() {
        let a = sample();
        assert_eq!(
            a.severity_counts(),
            vec![(Severity::Critical, 2), (Severity::Low, 1)]
        );
        assert_eq!(a.risk_score(), 10 + 10 + 1);
    }

    /// The JSON report's field names are a contract with whatever reads it.
    /// If this fails, the change needs a new [`JSON_REPORT_VERSION`] and a
    /// changelog entry, or the field should be added instead of renamed.
    #[test]
    fn the_json_report_shape_is_pinned() {
        let a = Analysis {
            findings: vec![finding("aws-key", Severity::Critical)],
            files: 1,
            scans: 1,
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&render(&JsonReporter, &a)).unwrap();
        let keys = |v: &serde_json::Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(v["report_version"], 1);
        assert_eq!(
            keys(&v),
            [
                "findings",
                "hotspots",
                "provenance",
                "report_version",
                "summary",
                "suppressed"
            ]
        );
        assert_eq!(
            keys(&v["summary"]),
            [
                "files",
                "findings",
                "risk_score",
                "scans",
                "severity",
                "suppressed"
            ]
        );
        assert_eq!(
            keys(&v["findings"][0]),
            ["category", "col", "line", "path", "rule", "severity", "snippet"]
        );
        assert_eq!(keys(&v["provenance"]), ["datasets", "exfil"]);
    }

    #[test]
    fn every_finding_has_a_category() {
        let of = |rule: &str, cwe: Option<&str>| {
            category(&Match {
                rule: rule.into(),
                cwe: cwe.map(Into::into),
                ..Default::default()
            })
        };
        assert_eq!(of("vulnerable-dependency", None), "vulnerability");
        assert_eq!(of("misconfig:KSV-0017", None), "misconfig");
        assert_eq!(of("taint-command-injection", None), "code");
        assert_eq!(of("yara:Mimikatz", None), "malware");
        assert_eq!(of("bad-domain-ioc", None), "ioc");
        // A dataset rule, from the gitleaks set.
        assert_eq!(of("1password-secret-key", Some("CWE-798")), "secret");
        assert_eq!(of("my-own-rule", None), "other");
    }

    #[test]
    fn rule_links_point_at_sections_that_exist() {
        let page = include_str!("../../../docs/src/guide/rules.md").replace("\r\n", "\n");
        let has = |anchor: &str| {
            page.contains(&format!("### {anchor}\n")) || page.contains(&format!("{{#{anchor}}}"))
        };
        for (id, _) in DOCUMENTED {
            assert!(has(id), "no section for {id}");
        }
        for (_, section, _) in FAMILIES {
            assert!(has(section), "no section for {section}");
        }
        assert!(has("ioc"));
        assert_eq!(
            rule_doc("ast-eval").as_deref(),
            Some("https://rangertaha.github.io/exfil/guide/rules.html#ast")
        );
        assert!(rule_doc("urlhaus-ioc").unwrap().ends_with("#ioc"));
        assert_eq!(rule_doc("some-dataset-rule"), None);

        let a = Analysis {
            findings: vec![finding("aws-access-key-id", Severity::Critical)],
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&render(&SarifReporter, &a)).unwrap();
        let rule = &v["runs"][0]["tool"]["driver"]["rules"][0];
        assert!(rule["helpUri"]
            .as_str()
            .unwrap()
            .ends_with("#aws-access-key-id"));
    }

    #[test]
    fn the_format_table_feeds_every_list() {
        assert_eq!(
            FORMATS,
            ["text", "json", "markdown", "junit", "sarif", "pdf"]
        );
        assert_eq!(TEXT_FORMATS, ["text", "json", "markdown", "junit", "sarif"]);
        for f in REPORT_FORMATS {
            assert_eq!(f.reporter().name(), f.name);
        }
        assert_eq!(format("md").map(|f| f.media), Some("text/markdown"));
    }

    #[test]
    fn reporter_for_names_and_aliases() {
        assert_eq!(reporter_for("text").unwrap().name(), "text");
        assert_eq!(reporter_for("txt").unwrap().name(), "text");
        assert_eq!(reporter_for("md").unwrap().name(), "markdown");
        assert_eq!(reporter_for("json").unwrap().name(), "json");
        assert!(reporter_for("xml").is_none());
    }

    #[test]
    fn text_report_has_findings_and_summary() {
        let out = render(&TextReporter::default(), &sample());
        assert!(out.contains("[aws-key]"));
        assert!(out.contains("3 finding(s) across 10 file(s), 2 scan(s); risk score 21"));
        assert!(out.contains("critical 2"));
    }

    #[test]
    fn json_report_is_valid_and_structured() {
        let out = render(&JsonReporter, &sample());
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["summary"]["findings"], 3);
        assert_eq!(v["summary"]["risk_score"], 21);
        assert_eq!(v["summary"]["severity"]["critical"], 2);
        assert_eq!(v["findings"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn markdown_escapes_pipes_in_snippets() {
        let out = render(&MarkdownReporter, &sample());
        assert!(out.contains("# exfil findings"));
        assert!(out.contains("| Rule | Severity | Location | Snippet |"));
        // The literal pipe in the snippet must be escaped, not left raw.
        assert!(out.contains("k = v \\| x"));
    }

    /// A backslash is literal inside a code span, so a backtick in a snippet
    /// needs a longer fence, not `\``. Directory cells are untrusted too.
    #[test]
    fn markdown_code_spans_survive_backticks_and_pipes() {
        let mut a = sample();
        a.findings[0].path = "a|b/x.env".into();
        a.findings[1].path = "c/y.env".into();
        a.findings[0].snippet = Snippet::verbatim("run `id`");
        let out = render(&MarkdownReporter, &a);
        assert!(out.contains("| `` run `id` `` |"), "{out}");
        assert!(out.contains("| `a\\|b` |"), "{out}");
    }

    #[test]
    fn empty_analysis_still_renders() {
        let empty = Analysis::default();
        assert!(render(&TextReporter::default(), &empty).contains("0 finding(s)"));
        let v: serde_json::Value = serde_json::from_str(&render(&JsonReporter, &empty)).unwrap();
        assert_eq!(v["findings"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn empty_markdown_omits_tables() {
        let out = render(&MarkdownReporter, &Analysis::default());
        assert!(out.contains("# exfil findings"));
        assert!(!out.contains("| Severity | Count |"));
        assert!(!out.contains("| Rule |"));
    }

    #[test]
    fn reporter_names_and_formats_are_stable() {
        assert_eq!(TextReporter::default().name(), "text");
        assert_eq!(TextReporter::fitted(80).name(), "text");
        assert_eq!(JsonReporter.name(), "json");
        assert_eq!(MarkdownReporter.name(), "markdown");
        assert_eq!(JunitReporter.name(), "junit");
        assert_eq!(SarifReporter.name(), "sarif");
        assert_eq!(
            FORMATS,
            ["text", "json", "markdown", "junit", "sarif", "pdf"]
        );
    }

    #[test]
    fn sarif_is_valid_2_1_0_and_maps_findings() {
        let out = render(&SarifReporter, &sample());
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "exfil");
        // Three findings, three distinct rules -> three results and three rules.
        assert_eq!(run["results"].as_array().unwrap().len(), 3);
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 3);
        let r0 = &run["results"][0];
        assert_eq!(r0["ruleId"], "aws-key");
        assert_eq!(r0["level"], "error"); // critical → error
        assert_eq!(r0["ruleIndex"], 0);
        assert_eq!(
            r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "a.env"
        );
        assert_eq!(
            r0["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
        // Low severity maps to note.
        assert_eq!(run["results"][1]["level"], "note");

        // Two findings sharing a rule collapse to one driver rule, both results
        // pointing at its index.
        let dup = Analysis {
            findings: vec![
                finding("aws-key", Severity::Critical),
                finding("aws-key", Severity::Critical),
            ],
            files: 1,
            scans: 1,
            ..Default::default()
        };
        let v2: serde_json::Value = serde_json::from_str(&render(&SarifReporter, &dup)).unwrap();
        assert_eq!(
            v2["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(v2["runs"][0]["results"][1]["ruleIndex"], 0);
    }

    /// A SARIF `uri` is a URI reference: a space, `#` or `%` in a path is
    /// percent-encoded, or a consumer reads `#` as a fragment.
    #[test]
    fn sarif_uris_are_percent_encoded() {
        let mut m = finding("aws-key", Severity::High);
        m.path = "my dir/a#1%.env".into();
        let a = Analysis {
            findings: vec![m],
            files: 1,
            scans: 1,
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&render(&SarifReporter, &a)).unwrap();
        let loc = &v["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "my%20dir/a%231%25.env");
        assert_eq!(v["runs"][0]["columnKind"], "unicodeCodePoints");
    }

    #[test]
    fn sarif_uris_keep_urls_and_drive_paths_absolute() {
        assert_eq!(
            uri_path("https://example.com/app.js?v=1"),
            "https://example.com/app.js?v=1"
        );
        assert_eq!(
            uri_path("https://example.com/a b.js"),
            "https://example.com/a%20b.js"
        );
        assert_eq!(uri_path(r"C:\src\a.env"), "file:///C:/src/a.env");
        assert_eq!(uri_path("/srv/a.env"), "/srv/a.env");
        // A raw name after `!` is encoded whole: it isn't part of the URL.
        assert_eq!(uri_path("s3://b!100%.env"), "s3://b!100%25.env");
        assert_eq!(
            uri_path("git+https://h/r@abc!a?b.txt"),
            "git+https://h/r@abc!a%3Fb.txt"
        );
        // Noncharacters XML 1.0 forbids don't reach a JUnit report.
        assert_eq!(xml_escape("a\u{ffff}b\u{fffe}"), "a b ");
    }

    #[test]
    fn sarif_omits_region_for_unpositioned_findings() {
        let mut m = finding("threats-ioc", Severity::High);
        m.line = 0; // an IOC hit with no specific line
        m.cwe = Some("CWE-506".into());
        let a = Analysis {
            findings: vec![m],
            files: 1,
            scans: 1,
            ..Default::default()
        };
        let out = render(&SarifReporter, &a);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let loc = &v["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert!(loc.get("region").is_none(), "no region when line is 0");
        assert_eq!(loc["artifactLocation"]["uri"], "a.env");
        // The CWE rides along as a rule property/tag.
        assert_eq!(
            v["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["cwe"],
            "CWE-506"
        );
    }

    #[test]
    fn junit_is_selectable_by_name_and_alias() {
        assert_eq!(reporter_for("junit").unwrap().name(), "junit");
        assert_eq!(reporter_for("junit-xml").unwrap().name(), "junit");
    }

    #[test]
    fn junit_report_has_one_failing_testcase_per_finding() {
        let out = render(&JunitReporter, &sample());
        assert!(out.starts_with("<?xml version=\"1.0\""));
        assert!(out.contains(r#"<testsuites name="exfil" tests="3" failures="3">"#));
        // One testcase per finding, each carrying a failure.
        assert_eq!(out.matches("<testcase ").count(), 3);
        assert_eq!(out.matches("<failure ").count(), 3);
        assert!(out.contains(r#"type="critical""#));
        // The pipe in the snippet is fine in XML but must be inside the element.
        assert!(out.contains("k = v | x</failure>"));
    }

    #[test]
    fn junit_escapes_xml_metacharacters() {
        let mut m = finding("rule<&>\"'", Severity::High);
        m.snippet = Snippet::verbatim("a < b && c > d \"q\"");
        m.path = "x&y.env".into();
        let a = Analysis {
            findings: vec![m],
            files: 1,
            scans: 1,
            ..Default::default()
        };
        let out = render(&JunitReporter, &a);
        // No raw metacharacter survives inside values/text.
        assert!(out.contains("a &lt; b &amp;&amp; c &gt; d &quot;q&quot;"));
        assert!(out.contains("x&amp;y.env"));
        assert!(!out.contains("rule<&>"));
    }

    #[test]
    fn junit_clean_scan_is_a_passing_suite() {
        let out = render(&JunitReporter, &Analysis::default());
        assert!(out.contains(r#"tests="0" failures="0""#));
        assert!(!out.contains("<testcase"));
    }
    /// Findings spread across directories, so hotspots have something to say.
    fn spread() -> Analysis {
        let at = |path: &str, sev: Severity| Match {
            rule: "r".into(),
            path: path.into(),
            line: 1,
            col: 1,
            snippet: Snippet::verbatim("x"),
            severity: Some(sev),
            ..Default::default()
        };
        Analysis {
            findings: vec![
                at("src/auth/token.rs", Severity::Critical),
                at("src/auth/login.rs", Severity::Critical),
                at("src/auth/session.rs", Severity::High),
                at("config/prod.toml", Severity::High),
                at("config/dev.toml", Severity::Low),
                at("README.md", Severity::Info),
            ],
            files: 20,
            scans: 1,
            ..Default::default()
        }
    }

    #[test]
    fn hotspots_rank_directories_by_share() {
        let rows = spread().hotspots(HOTSPOT_LIMIT);
        assert_eq!(rows[0].directory, "src/auth");
        assert_eq!(rows[0].findings, 3);
        assert!((rows[0].share - 0.5).abs() < 1e-9, "{:?}", rows[0]);
        assert_eq!(rows[1].directory, "config");
        // A file at the root groups under ".", not the empty string.
        assert!(rows.iter().any(|r| r.directory == "."), "{rows:?}");
        // Shares total 1.0: every finding lands in exactly one bucket.
        let total: f64 = rows.iter().map(|r| r.share).sum();
        assert!((total - 1.0).abs() < 1e-9, "shares sum to {total}");
    }

    #[test]
    fn hotspots_break_ties_by_risk_then_name() {
        let at = |path: &str, sev: Severity| Match {
            rule: "r".into(),
            path: path.into(),
            line: 1,
            col: 1,
            snippet: Snippet::verbatim("x"),
            severity: Some(sev),
            ..Default::default()
        };
        // Equal counts: the more severe directory must come first.
        let a = Analysis {
            findings: vec![
                at("zzz/a.rs", Severity::Critical),
                at("aaa/b.rs", Severity::Info),
            ],
            ..Default::default()
        };
        let rows = a.hotspots(HOTSPOT_LIMIT);
        assert_eq!(rows[0].directory, "zzz", "severity should break the tie");

        // Equal counts and equal risk fall back to the name.
        let b = Analysis {
            findings: vec![at("zzz/a.rs", Severity::Low), at("aaa/b.rs", Severity::Low)],
            ..Default::default()
        };
        assert_eq!(b.hotspots(HOTSPOT_LIMIT)[0].directory, "aaa");
    }

    #[test]
    fn hotspots_are_omitted_when_there_is_nothing_to_compare() {
        // Every finding in one directory: no table.
        let text = render(&TextReporter::default(), &sample());
        assert!(!text.contains("findings by directory"), "{text}");
        // An empty report has no hotspots at all.
        assert!(Analysis::default().hotspots(HOTSPOT_LIMIT).is_empty());
    }

    #[test]
    fn hotspots_reach_every_human_facing_format() {
        let a = spread();
        let text = render(&TextReporter::default(), &a);
        assert!(text.contains("findings by directory"), "{text}");
        assert!(text.contains("src/auth"), "{text}");
        assert!(text.contains("50%"), "{text}");

        let md = render(&MarkdownReporter, &a);
        assert!(md.contains("### Findings by directory"), "{md}");
        assert!(md.contains("| `src/auth` | 3 | 50% |"), "{md}");

        let json = render(&JsonReporter, &a);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["hotspots"][0]["directory"], "src/auth");
        assert_eq!(v["hotspots"][0]["findings"], 3);
    }

    /// Directory names come from scanned paths: their escapes print as text.
    #[test]
    fn hotspot_names_carry_no_control_characters() {
        let mut a = spread();
        for m in a
            .findings
            .iter_mut()
            .filter(|m| m.path.starts_with("src/auth"))
        {
            m.path = m.path.replace("src/auth", "src/\x1b[2Jauth");
        }
        let text = render(&TextReporter::default(), &a);
        assert!(text.contains("auth"), "{text}");
        assert!(!text.contains('\x1b'), "{text:?}");
    }

    #[test]
    fn a_fitted_text_report_stays_inside_the_window() {
        // Long paths, long snippets and a hotspot table, all in 80 columns.
        let mut a = sample();
        for (i, m) in a.findings.iter_mut().enumerate() {
            m.path = format!("/a/deeply/nested/tree/of/directories/number{i}/config.yaml");
            m.snippet =
                Snippet::verbatim("password = \"https://user:hunter2@example.com/long/path\"");
        }
        let fitted = render(&TextReporter::fitted(fit::MAX_WIDTH), &a);
        for line in fitted.lines() {
            assert!(
                fit::width_of(line) <= fit::MAX_WIDTH,
                "{} cols — {line}",
                fit::width_of(line)
            );
        }

        // The default reporter is the machine interface and is never shortened.
        let full = render(&TextReporter::default(), &a);
        assert!(
            full.lines().any(|l| fit::width_of(l) > fit::MAX_WIDTH),
            "unfitted output should keep its long lines"
        );
    }

    #[test]
    fn a_long_directory_is_shortened_from_the_left() {
        // The tail identifies a path; the prefix is usually shared boilerplate.
        assert_eq!(fit::elide_left("short", 10), "short");
        let long = fit::elide_left("/a/very/deeply/nested/path/to/somewhere", 12);
        assert_eq!(long.chars().count(), 12);
        assert!(
            long.starts_with('…') && long.ends_with("somewhere"),
            "{long}"
        );
    }
    #[test]
    fn a_shared_root_is_stated_once_instead_of_on_every_row() {
        let at = |path: &str| Match {
            rule: "r".into(),
            path: path.into(),
            line: 1,
            col: 1,
            snippet: Snippet::verbatim("x"),
            severity: Some(Severity::High),
            ..Default::default()
        };
        let a = Analysis {
            findings: vec![
                at("/home/u/proj/src/auth/a.rs"),
                at("/home/u/proj/src/auth/b.rs"),
                at("/home/u/proj/config/c.toml"),
                at("/home/u/proj/vendor/v.js"),
            ],
            ..Default::default()
        };
        let text = render(&TextReporter::default(), &a);
        // Scope the checks to the hotspot table: the finding list above it
        // legitimately prints full paths.
        let table = text
            .split_once("findings by directory")
            .expect("hotspot table")
            .1;
        assert!(table.starts_with(" (under /home/u/proj):"), "{table}");
        assert!(table.contains("src/auth"), "{table}");
        assert!(table.contains("vendor"), "{table}");
        // The shared prefix is stated once, never repeated on the rows.
        assert!(!table.contains("/home/u/proj/"), "{table}");
    }

    #[test]
    fn the_prefix_is_compared_by_component_not_by_character() {
        let rows = vec![
            Hotspot {
                directory: "src/auth".into(),
                findings: 2,
                risk: 10,
                share: 0.5,
            },
            Hotspot {
                directory: "src/authz".into(),
                findings: 2,
                risk: 10,
                share: 0.5,
            },
        ];
        let (root, names) = strip_common_prefix(&rows);
        assert_eq!(root.as_deref(), Some("src"));
        // A character-wise prefix would wrongly share "src/auth".
        assert_eq!(names, vec!["auth", "authz"]);
    }

    #[test]
    fn unrelated_directories_keep_their_full_names() {
        let rows = vec![
            Hotspot {
                directory: "etc".into(),
                findings: 1,
                risk: 1,
                share: 0.5,
            },
            Hotspot {
                directory: "var/log".into(),
                findings: 1,
                risk: 1,
                share: 0.5,
            },
        ];
        let (root, names) = strip_common_prefix(&rows);
        assert_eq!(root, None);
        assert_eq!(names, vec!["etc", "var/log"]);
    }

    #[test]
    fn a_row_that_is_the_shared_root_is_named_dot() {
        let rows = vec![
            Hotspot {
                directory: "src/auth".into(),
                findings: 2,
                risk: 10,
                share: 0.66,
            },
            Hotspot {
                directory: "src".into(),
                findings: 1,
                risk: 5,
                share: 0.34,
            },
        ];
        let (root, names) = strip_common_prefix(&rows);
        assert_eq!(root.as_deref(), Some("src"));
        assert_eq!(names, vec!["auth", "."]);
    }

    /// Every reporter, walked with one hostile finding.
    ///
    /// Escaping is per-format and has been incomplete per-format before (C0
    /// controls in JUnit, unescaped rule and path pipes in Markdown, the elision
    /// `…` dropped in PDF). This walks `FORMATS` so a new reporter that forgets
    /// fails here.
    #[test]
    fn every_format_survives_hostile_finding_text() {
        let hostile = Match {
            // Untrusted in all three fields, not just the snippet.
            rule: "rule|with<pipe>&amp".into(),
            path: "/tmp/a|b/<script>/c.env".into(),
            line: 1,
            col: 1,
            snippet: Snippet::verbatim("tok=\u{1b}[0m\u{0}\u{7} `code` | \"q\" <x> & \u{2026}"),
            severity: Some(Severity::Critical),
            cwe: Some("CWE-798".into()),
            ..Default::default()
        };
        let a = Analysis {
            findings: vec![hostile],
            files: 1,
            scans: 1,
            ..Default::default()
        };

        for format in FORMATS {
            let reporter = reporter_for(format).expect("every listed format resolves");
            let mut buf = Vec::new();
            reporter
                .report(&mut buf, &a)
                .unwrap_or_else(|e| panic!("{format} failed to render: {e}"));
            assert!(!buf.is_empty(), "{format} produced nothing");

            match format {
                "json" | "sarif" => {
                    serde_json::from_slice::<serde_json::Value>(&buf)
                        .unwrap_or_else(|e| panic!("{format} emitted invalid JSON: {e}"));
                }
                "junit" => {
                    let text = String::from_utf8(buf).expect("junit is utf-8");
                    // C0 controls are illegal in XML 1.0 however they are
                    // escaped, so their absence is the assertion.
                    let illegal: Vec<u32> = text
                        .chars()
                        .map(|c| c as u32)
                        .filter(|c| (*c < 0x20 && ![0x09, 0x0a, 0x0d].contains(c)) || *c == 0x7f)
                        .collect();
                    assert!(
                        illegal.is_empty(),
                        "junit emitted illegal XML chars {illegal:x?}"
                    );
                    // And the markup must not have been broken open.
                    assert!(!text.contains("<script>"), "junit leaked raw markup");
                }
                "markdown" => {
                    let text = String::from_utf8(buf).expect("markdown is utf-8");
                    for row in text
                        .lines()
                        .filter(|l| l.starts_with("| `") || l.starts_with("| rule"))
                    {
                        // A row must keep its column count: 4 cells, 5 pipes.
                        let bars =
                            row.chars().filter(|c| *c == '|').count() - row.matches("\\|").count();
                        assert_eq!(bars, 5, "markdown row broke its columns: {row}");
                    }
                }
                "pdf" => {
                    assert!(buf.starts_with(b"%PDF-"), "pdf lacks its header");
                }
                _ => {}
            }
        }
    }
}
