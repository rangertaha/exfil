//! Typed tool results: what each converted tool returns as
//! `structuredContent`, the schema it publishes as `outputSchema`, and the rule
//! that keeps a secret stored by a `--show-secrets` scan out of every result.

use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{json, Value};

use crate::error::ToolError;
use exfil_store::StoredFinding;

/// What a snippet stored unredacted (by a CLI `--show-secrets` scan) is
/// replaced with in every MCP result.
pub const WITHHELD: &str = "[withheld: stored unredacted by --show-secrets]";

/// Replace `snippet` in every finding-shaped object (one with `rule` and
/// `snippet`) whose `redacted` is not `true`, however deeply nested: a record,
/// a neighbor's data, an export's tables.
pub fn withhold_value(v: &mut Value) {
    match v {
        Value::Object(map) => {
            let finding = map.contains_key("rule") && map.contains_key("snippet");
            if finding && map.get("redacted").and_then(Value::as_bool) != Some(true) {
                map.insert("snippet".into(), json!(WITHHELD));
            }
            // An indicator record: its URLs are kept as found, so credentials
            // and query values in them are masked.
            if let Some(Value::Array(urls)) = map.get_mut("urls") {
                for url in urls.iter_mut() {
                    if let Value::String(u) = url {
                        *u = mask_url(u);
                    }
                }
            }
            for child in map.values_mut() {
                withhold_value(child);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(withhold_value),
        _ => {}
    }
}

/// `url` with its userinfo (`user:pass@`) and every query value masked, so a
/// credential or token carried in a URL never reaches a result.
pub(crate) fn mask_url(url: &str) -> String {
    const M: &str = "[masked]";
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let (rest, fragment) = match rest.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (rest, None),
    };
    let (before_query, query) = match rest.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (rest, None),
    };
    let (authority, path) = match before_query.find('/') {
        Some(i) => before_query.split_at(i),
        None => (before_query, ""),
    };
    let authority = match authority.rsplit_once('@') {
        Some((_, host)) => format!("{M}@{host}"),
        None => authority.to_string(),
    };
    // `k=v` pairs, in a query or a fragment (an implicit-flow token).
    let mask_pairs = |s: &str| -> String {
        s.split('&')
            .map(|pair| match pair.split_once('=') {
                Some((k, _)) => format!("{k}={M}"),
                None => pair.to_string(),
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    let mut out = format!("{scheme}://{authority}{path}");
    if let Some(q) = query {
        out.push('?');
        out.push_str(&mask_pairs(q));
    }
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(&mask_pairs(f));
    }
    out
}

/// The `structuredContent` of an `isError` result, as every `outputSchema`
/// allows it.
fn error_schema() -> Value {
    json!({
        "type": "object",
        "required": ["error"],
        "additionalProperties": false,
        "properties": {
            "error": {
                "type": "object",
                "required": ["kind", "message"],
                "additionalProperties": false,
                "properties": {
                    "kind": {"enum": ["invalid_argument", "not_found", "not_ready", "network", "failed"]},
                    "message": {"type": "string"},
                    "field": {"type": "string"},
                    "hint": {"type": "string"},
                },
            },
        },
    })
}

/// A tool's `outputSchema`: its result type's schema with every subschema
/// inlined, or the error shape. The 2026-07-28 spec asks `structuredContent`
/// to conform even on an `isError` result, so both are allowed.
pub fn schema_for<T: JsonSchema>() -> Value {
    let generator = schemars::generate::SchemaSettings::draft2020_12()
        .with(|s| s.inline_subschemas = true)
        .into_generator();
    let mut success =
        serde_json::to_value(generator.into_root_schema_for::<T>()).expect("a schema serializes");
    if let Some(map) = success.as_object_mut() {
        map.remove("$schema");
        map.remove("title");
        map.remove("$defs");
    }
    json!({ "type": "object", "oneOf": [success, error_schema()] })
}

/// `get`: one record by id.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetResult {
    /// The record id asked for.
    pub id: String,
    /// The record's fields. A finding stored unredacted has its snippet
    /// withheld.
    pub record: Value,
}

/// A finding's KEV entry.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KnownExploitedOut {
    /// When CISA added it (`YYYY-MM-DD`).
    pub since: String,
    /// Whether it is known to be used in ransomware campaigns.
    pub ransomware: bool,
}

/// A finding's EPSS score.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EpssOut {
    /// Probability of exploitation in the next 30 days, 0 to 1.
    pub score: f32,
    /// Where that ranks among all scored CVEs, 0 to 1.
    pub percentile: f32,
}

/// One stored finding.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// The record id, for `get` and `neighbors`.
    pub id: String,
    /// The rule that matched.
    pub rule: String,
    /// `critical`, `high`, `medium`, `low` or `info`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// The weakness, e.g. `CWE-798`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// The vulnerability, e.g. `CVE-2021-44228`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    /// CISA KEV's entry, when the CVE is known to be exploited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_exploited: Option<KnownExploitedOut>,
    /// FIRST EPSS's score for the CVE.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<EpssOut>,
    /// The file it was found in.
    pub path: String,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub col: u32,
    /// What was found, redacted; or a note that it is withheld.
    pub snippet: String,
}

/// A severity as the lowercase word the store and reports use.
pub fn severity_word(s: exfil_core::Severity) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

impl From<&StoredFinding> for Finding {
    fn from(f: &StoredFinding) -> Self {
        let m = &f.m;
        Finding {
            id: f.id.clone(),
            rule: m.rule.clone(),
            severity: m.severity.map(severity_word),
            cwe: m.cwe.clone(),
            cve: m.cve.clone(),
            known_exploited: m.known_exploited.as_ref().map(|k| KnownExploitedOut {
                since: k.since.clone(),
                ransomware: k.ransomware,
            }),
            epss: m.epss.map(|e| EpssOut {
                score: e.score,
                percentile: e.percentile,
            }),
            path: m.path.clone(),
            line: m.line,
            col: m.col,
            snippet: withheld_snippet(f),
        }
    }
}

/// A stored finding's snippet, or [`WITHHELD`] when it was stored unredacted.
pub fn withheld_snippet(f: &StoredFinding) -> String {
    if f.redacted {
        f.m.snippet.to_string()
    } else {
        WITHHELD.to_string()
    }
}

/// `search`: one page of findings, worst first.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchResult {
    /// This page's findings.
    pub findings: Vec<Finding>,
    /// Findings matching the query, across every page.
    pub total: u64,
    /// Findings on this page.
    pub returned: u64,
    /// Findings the query matched that a suppression hides; `analyze` with
    /// the json format lists them and why.
    pub suppressed: u64,
    /// Pass back as `cursor`, with the same query, for the next page. Absent
    /// on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// An opaque cursor: the lowercase hex of `"<offset>\n<query>"`.
pub fn encode_cursor(offset: usize, query: &str) -> String {
    format!("{offset}\n{query}")
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The offset a cursor names, if it was issued for `query`.
pub fn decode_cursor(cursor: &str, query: &str) -> Result<usize, ToolError> {
    let bad = || ToolError::invalid("cursor", "not a cursor from a previous page of this query");
    if !cursor.len().is_multiple_of(2) || !cursor.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let bytes: Vec<u8> = (0..cursor.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cursor[i..i + 2], 16))
        .collect::<Result<_, _>>()
        .map_err(|_| bad())?;
    let text = String::from_utf8(bytes).map_err(|_| bad())?;
    let (offset, q) = text.split_once('\n').ok_or_else(bad)?;
    if q != query {
        return Err(bad());
    }
    offset.parse().map_err(|_| bad())
}

/// Findings counted by severity.
#[derive(Debug, Default, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BySeverity {
    /// Critical findings.
    pub critical: u64,
    /// High findings.
    pub high: u64,
    /// Medium findings.
    pub medium: u64,
    /// Low findings.
    pub low: u64,
    /// Informational findings.
    pub info: u64,
    /// Findings with no severity.
    pub unrated: u64,
}

impl BySeverity {
    /// Count these severities.
    pub fn count(severities: impl IntoIterator<Item = Option<exfil_core::Severity>>) -> Self {
        use exfil_core::Severity::*;
        let mut by = Self::default();
        for s in severities {
            match s {
                Some(Critical) => by.critical += 1,
                Some(High) => by.high += 1,
                Some(Medium) => by.medium += 1,
                Some(Low) => by.low += 1,
                Some(Info) => by.info += 1,
                None => by.unrated += 1,
            }
        }
        by
    }
}

/// `stats`: what the store holds.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StatsResult {
    /// File records.
    pub files: u64,
    /// Scan runs.
    pub scans: u64,
    /// Findings, not counting suppressed ones.
    pub findings: u64,
    /// Findings by severity.
    pub by_severity: BySeverity,
    /// Findings a suppression hides.
    pub suppressed: u64,
    /// Normalized CIM events by category.
    pub events: std::collections::BTreeMap<String, u64>,
}

/// `analyze`: a report over the stored findings.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalyzeResult {
    /// The report format.
    pub format: String,
    /// The report: a JSON object for `json` and `sarif`, text otherwise.
    pub report: Value,
}

/// One rule a scan would apply.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleOut {
    /// The rule's name, as findings name it.
    pub name: String,
    /// The dataset it comes from: `builtin`, or a catalog dataset.
    pub dataset: String,
    /// Its severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Its weakness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// What it finds.
    pub description: String,
}

/// `rules`: the rules a scan would apply, filtered.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RulesResult {
    /// The rules shown, up to `limit`.
    pub rules: Vec<RuleOut>,
    /// Rules matching the filter.
    pub total: u64,
    /// Rules shown.
    pub returned: u64,
}

/// `cwe`: one weakness from the MITRE catalog.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CweResult {
    /// e.g. `CWE-798`.
    pub id: String,
    /// The weakness's name.
    pub name: String,
    /// `Pillar`, `Class`, `Base`, `Variant` or `Compound`.
    pub abstraction: String,
    /// `Stable`, `Draft`, `Incomplete` or `Deprecated`.
    pub status: String,
    /// What the weakness is.
    pub description: String,
}

/// One catalog dataset.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DatasetOut {
    /// The dataset's name.
    pub name: String,
    /// How many rules it holds.
    pub rules: u64,
}

/// `datasets`: the catalog's datasets.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DatasetsResult {
    /// Every dataset, by name.
    pub datasets: Vec<DatasetOut>,
}

/// One node of the findings graph.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GraphNodeOut {
    /// Node id within this graph (`finding:<n>`, `file:<path>`, `rule:<name>`).
    pub id: String,
    /// Node kind: `finding`, `file` or `rule`.
    pub kind: String,
    /// Display label.
    pub label: String,
}

/// One directed edge of the findings graph.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GraphEdgeOut {
    /// Source node id.
    pub from: String,
    /// Target node id.
    pub to: String,
    /// Relation: `in_file` or `flagged_by`.
    pub rel: String,
}

/// `graph`: findings, their files and rules, and the edges between them.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GraphResult {
    /// Every node.
    pub nodes: Vec<GraphNodeOut>,
    /// Every edge.
    pub edges: Vec<GraphEdgeOut>,
}

impl From<exfil_store::Graph> for GraphResult {
    fn from(g: exfil_store::Graph) -> Self {
        Self {
            nodes: g
                .nodes
                .into_iter()
                .map(|n| GraphNodeOut {
                    id: n.id,
                    kind: n.kind,
                    label: n.label,
                })
                .collect(),
            edges: g
                .edges
                .into_iter()
                .map(|e| GraphEdgeOut {
                    from: e.from,
                    to: e.to,
                    rel: e.rel,
                })
                .collect(),
        }
    }
}

/// A record one edge away from another.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NeighborOut {
    /// The edge relation (`in_file`, `flagged_by`, …).
    pub rel: String,
    /// True when the edge points from the asked-for record to this one.
    pub outgoing: bool,
    /// This record's id (`table:key`), usable with `get` and `neighbors`.
    pub id: String,
    /// This record's kind (its table).
    pub kind: String,
    /// Short display label.
    pub label: String,
    /// The record's fields; an unredacted finding snippet is withheld.
    pub data: Value,
}

/// `neighbors`: everything one edge away from a record.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NeighborsResult {
    /// The record id asked for.
    pub id: String,
    /// Its neighbors.
    pub neighbors: Vec<NeighborOut>,
}

/// `export`: the whole findings graph as a portable snapshot.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportResult {
    /// The snapshot (`tables` by name); unredacted finding snippets are
    /// withheld.
    pub snapshot: Value,
}

/// One configured URL feed.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FeedOut {
    /// The feed's name.
    pub name: String,
    /// Where it is fetched from.
    pub url: String,
}

/// `feeds`: the configured URL feeds.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FeedsResult {
    /// Every feed, by name.
    pub feeds: Vec<FeedOut>,
}

/// One dataset source plugin.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceOut {
    /// The plugin's name.
    pub name: String,
    /// The references it handles, as `pull` takes them.
    pub schemes: String,
}

/// `sources`: the dataset source plugins.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourcesResult {
    /// Every source plugin.
    pub sources: Vec<SourceOut>,
}

/// `config`: the resolved config file.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigResult {
    /// The config file's path.
    pub path: String,
    /// Its contents, with every password, token and secret value masked.
    pub contents: String,
}

/// One stored plugin setting.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SettingOut {
    /// The setting's key.
    pub key: String,
    /// Its stored value.
    pub value: String,
}

/// `plugin_settings`: a plugin's stored overrides.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PluginSettingsResult {
    /// The plugin asked for.
    pub plugin: String,
    /// Its stored overrides; empty when it runs on defaults.
    pub settings: Vec<SettingOut>,
}

/// What a masked config value reads as.
const MASK: &str = "\"••••\"";

/// Whether a TOML key names a secret: its last dotted segment, unquoted and
/// lowercased, has a `_`/`-` part that is `password`, `passwd`, `token`,
/// `secret` or `key` (`api-token`, `database.password`, `API_KEY`).
fn secret_key(key: &str) -> bool {
    let last = key.trim().rsplit('.').next().unwrap_or("");
    let last = last
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    last.split(['_', '-'])
        .any(|p| matches!(p, "password" | "passwd" | "token" | "secret" | "key"))
}

/// `text` with every double-quoted string holding a URL run through
/// [`mask_url`].
fn mask_quoted_urls(text: &str) -> String {
    text.split('"')
        .enumerate()
        .map(|(i, part)| {
            if i % 2 == 1 && part.contains("://") {
                mask_url(part)
            } else {
                part.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\"")
}

/// One `key = value` pair, masked if the key names a secret and with any URL
/// in its value masked otherwise.
fn mask_pair(key: &str, value: &str) -> String {
    if secret_key(key) {
        format!("{} = {MASK}", key.trim())
    } else {
        format!("{} = {}", key.trim(), mask_quoted_urls(value.trim()))
    }
}

/// `toml` with secrets masked, line by line:
/// - the value of every key `secret_key` matches, including the continuation
///   lines of a multi-line string and pairs inside an inline table;
/// - credentials and query values in every URL a quoted value holds.
///
/// Every other line is kept as written.
pub fn mask_secrets(toml: &str) -> String {
    let mut out = String::with_capacity(toml.len());
    // The closing delimiter of a masked multi-line string still open.
    let mut skipping: Option<&str> = None;
    for line in toml.split_inclusive('\n') {
        let (body, end) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        if let Some(delim) = skipping {
            if body.contains(delim) {
                skipping = None;
            }
            continue;
        }
        let trimmed = body.trim_start();
        let indent = &body[..body.len() - trimmed.len()];
        let Some((key, value)) = trimmed.split_once('=') else {
            out.push_str(line);
            continue;
        };
        if trimmed.starts_with('#') || trimmed.starts_with('[') {
            out.push_str(line);
            continue;
        }
        let value = value.trim();
        let masked = if secret_key(key) {
            for delim in ["\"\"\"", "\'\'\'"] {
                if value.starts_with(delim) && value.matches(delim).count() == 1 {
                    skipping = Some(delim);
                }
            }
            format!("{} = {MASK}", key.trim())
        } else if let Some(inner) = value
            .strip_prefix('{')
            .and_then(|v| v.trim_end().strip_suffix('}'))
        {
            let pairs: Vec<String> = inner
                .split(',')
                .map(|pair| match pair.split_once('=') {
                    Some((k, v)) => mask_pair(k, v),
                    None => pair.trim().to_string(),
                })
                .collect();
            format!("{} = {{ {} }}", key.trim(), pairs.join(", "))
        } else {
            let masked = mask_quoted_urls(value);
            if masked == value {
                out.push_str(line);
                continue;
            }
            format!("{} = {masked}", key.trim())
        };
        out.push_str(&format!("{indent}{masked}{end}"));
    }
    out
}

/// One recorded scan run.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunOut {
    /// The run's name; `search` takes `run=<name>`.
    pub name: String,
    /// What was scanned.
    pub root: String,
    /// The host it ran on.
    pub host: String,
    /// When it started, in Unix seconds.
    pub started_at: u64,
    /// Files it recorded.
    pub files: u64,
    /// Findings it recorded.
    pub matches: u64,
    /// The ruleset fingerprint it applied.
    pub ruleset: String,
}

impl From<exfil_store::ScanRecord> for RunOut {
    fn from(r: exfil_store::ScanRecord) -> Self {
        Self {
            name: r.name,
            root: r.root,
            host: r.host,
            started_at: r.started_at,
            files: r.files,
            matches: r.matches,
            ruleset: r.ruleset,
        }
    }
}

/// `run_list`: the recorded runs, newest first.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunsResult {
    /// Every run.
    pub runs: Vec<RunOut>,
}

/// What a removal did. Removing something already gone is a success with
/// `changed: false`.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveResult {
    /// Whether anything was removed.
    pub changed: bool,
    /// How many records were removed.
    pub removed: u64,
    /// What happened, in a sentence.
    pub message: String,
}

/// `train`: the path model just fitted.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrainResult {
    /// Always true: a model was stored.
    pub changed: bool,
    /// Paths trained on.
    pub samples: u64,
    /// How many of them carried a finding.
    pub positives: u64,
    /// `positives / samples`.
    pub base_rate: f64,
    /// Hidden states per chain.
    pub states: u64,
    /// Path tokens in the vocabulary.
    pub tokens: u64,
    /// What happened, in a sentence.
    pub message: String,
}

/// One path component's evidence.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ComponentOut {
    /// The path component.
    pub token: String,
    /// Its contribution, in log-odds of a finding.
    pub log_odds: f64,
    /// True when training never saw it.
    pub unseen: bool,
}

/// `model_score`: one path's probability of holding a finding.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScoreResult {
    /// The path scored.
    pub path: String,
    /// The model that scored it.
    pub model: String,
    /// P(finding), 0–1.
    pub score: f64,
    /// The model's base rate, for comparison.
    pub base_rate: f64,
    /// Per-component evidence, in path order.
    pub components: Vec<ComponentOut>,
}

/// One budget point of an evaluation: recall when scanning that share of files.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvalPointOut {
    /// Share of files scanned, 0–1.
    pub budget: f64,
    /// Recall ranking by the model.
    pub model: f64,
    /// Recall ranking by directory frequency.
    pub baseline: f64,
    /// Recall picking blindly.
    pub random: f64,
    /// `model / random`.
    pub lift: f64,
}

/// `model_eval`: the model measured on held-out paths.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvalResult {
    /// Paths trained on.
    pub train: u64,
    /// Paths held out.
    pub test: u64,
    /// Held-out paths with findings.
    pub test_positives: u64,
    /// Recall at each budget.
    pub points: Vec<EvalPointOut>,
    /// Mean lift over blind selection.
    pub mean_lift: f64,
    /// Brier score (lower is better).
    pub brier: f64,
    /// Expected calibration error.
    pub ece: f64,
    /// Whether scores can be read as probabilities, not just a ranking.
    pub calibrated: bool,
    /// `not_beating_random`, `baseline_as_good` or `beats_both`.
    pub verdict: String,
    /// The verdict in a sentence.
    pub message: String,
}

/// `model_get`: the trained path model.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModelResult {
    /// The model kind.
    pub kind: String,
    /// Paths it was trained on.
    pub observations: u64,
    /// Its base rate.
    pub base_rate: f64,
    /// The ruleset fingerprint it was trained under; empty if unrecorded.
    pub ruleset: String,
    /// True when the store now applies another ruleset: retrain.
    pub stale: bool,
    /// The ruleset the store applies now, when stale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_ruleset: Option<String>,
    /// Hidden states per chain (sequence model).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub states: Option<u64>,
    /// Vocabulary size (sequence model).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vocabulary: Option<u64>,
    /// Whether calibration was fitted (sequence model).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calibrated: Option<bool>,
    /// Directories observed (directory prior).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directories: Option<u64>,
}

/// `model_list`: the trained models' names.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModelsResult {
    /// Every model, by name.
    pub models: Vec<String>,
}

/// One dataset `pull` tried.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PulledOut {
    /// The reference (or dataset) pulled.
    pub reference: String,
    /// Whether it was pulled.
    pub ok: bool,
    /// What happened, or why it failed.
    pub message: String,
}

/// `pull`: one entry per dataset tried. One failing does not fail the others.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PullResult {
    /// Every dataset tried, in order.
    pub datasets: Vec<PulledOut>,
}

/// What a change did.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeResult {
    /// Whether anything was stored.
    pub changed: bool,
    /// What happened, in a sentence.
    pub message: String,
}

/// What a pass over the stored findings did.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CountResult {
    /// Whether any record was written.
    pub changed: bool,
    /// How many findings it wrote to.
    pub count: u64,
    /// What happened, in a sentence.
    pub message: String,
}

/// `check_dns` and `check_whois`: the domains flagged, each now a finding.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlaggedResult {
    /// The flagged domains.
    pub flagged: Vec<String>,
    /// What happened, in a sentence.
    pub message: String,
}

/// `gc`: what garbage collection removed.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GcResult {
    /// Whether anything was removed.
    pub changed: bool,
    /// Old scans removed.
    pub scans: u64,
    /// Stale files removed.
    pub files: u64,
    /// Findings removed.
    pub findings: u64,
}

/// How much of the target a scan examined.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    /// Whether the scan searched everything it set out to. `false` means the
    /// absence of findings is not evidence the target is clean.
    pub complete: bool,
    /// Files examined.
    pub examined: u64,
    /// Files the walk found.
    pub candidates: u64,
    /// `examined` as a percentage of `candidates`.
    pub percent: f64,
    /// How files were ordered: `probability` (a trained path model ranked
    /// them) or `walk-order`.
    pub ranking: String,
}

/// Something about a scan's result the agent must not miss.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Warning {
    /// `partial_coverage`, `vulnerability_data_missing`, `stale_data`,
    /// `budget_ignored`, `skipped_rules` or `note`.
    pub kind: String,
    /// What happened.
    pub message: String,
    /// The call that fixes it, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remedy: Option<String>,
}

/// `scan`: what one scan did.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanResult {
    /// The run's name: `search` with query `run=<run>` lists its findings.
    pub run: Option<String>,
    /// The target as given.
    pub target: String,
    /// What `files` counts: files, ports, pages….
    pub unit: String,
    /// `active` or `passive`.
    pub mode: String,
    /// Units recorded.
    pub files: u64,
    /// Units unchanged since the last scan, whose stored findings were kept.
    pub unchanged: u64,
    /// Matches found in what was (re)examined.
    pub matches: u64,
    /// Units that could not be read.
    pub unreadable: u64,
    /// This run's findings by severity.
    pub by_severity: BySeverity,
    /// How much was examined.
    pub coverage: Coverage,
    /// What the agent must not miss.
    pub warnings: Vec<Warning>,
    /// The call that lists this run's findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Validate `value` against the success branch of `T`'s published schema.
    fn conforms<T: JsonSchema + Serialize>(value: &T) {
        let schema = schema_for::<T>();
        let v = serde_json::to_value(value).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let errors: Vec<String> = validator.iter_errors(&v).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{errors:?}\n{v}");
    }

    /// The model results a test cannot produce without writing a model into
    /// the user's own catalog.
    #[test]
    fn model_results_conform() {
        conforms(&TrainResult {
            changed: true,
            samples: 10,
            positives: 3,
            base_rate: 0.3,
            states: 8,
            tokens: 40,
            message: "m".into(),
        });
        conforms(&ScoreResult {
            path: "a/b".into(),
            model: "path-hmm".into(),
            score: 0.5,
            base_rate: 0.3,
            components: vec![ComponentOut {
                token: "a".into(),
                log_odds: -0.2,
                unseen: true,
            }],
        });
        conforms(&EvalResult {
            train: 7,
            test: 3,
            test_positives: 1,
            points: vec![EvalPointOut {
                budget: 0.1,
                model: 0.5,
                baseline: 0.3,
                random: 0.1,
                lift: 5.0,
            }],
            mean_lift: 5.0,
            brier: 0.1,
            ece: 0.05,
            calibrated: true,
            verdict: "beats_both".into(),
            message: "m".into(),
        });
        for stale in [false, true] {
            conforms(&ModelResult {
                kind: "path-hmm".into(),
                observations: 10,
                base_rate: 0.3,
                ruleset: "abc".into(),
                stale,
                current_ruleset: stale.then(|| "def".into()),
                states: Some(8),
                vocabulary: Some(40),
                calibrated: Some(false),
                directories: None,
            });
        }
    }

    #[test]
    fn mask_secrets_covers_common_toml_forms() {
        let toml = "api-token = \"v01\"\n\
database.password = \"v02\"\n\
database = { endpoint = \"ws://db:8000\", password = \"v03\" }\n\
'password' = \"v04\"\n\
password = \"\"\"\nv05\n\"\"\"\n\
next = 1\n\
API_TOKEN = \"v06\"\n\
api_key = \"v07\"\n\
secret_access_key = \"v08\"\n\
endpoint = \"wss://root:v09@db:8000\"\n\
url = \"https://h.example/x?token=v10\"\n\
max-pages = 5\n";
        let out = mask_secrets(toml);
        for v in [
            "v01", "v02", "v03", "v04", "v05", "v06", "v07", "v08", "v09", "v10",
        ] {
            assert!(!out.contains(v), "{v} leaked:\n{out}");
        }
        for kept in [
            "next = 1",
            "max-pages = 5",
            "ws://db:8000",
            "db:8000\"",
            "h.example/x?token=",
        ] {
            assert!(out.contains(kept), "{kept} lost:\n{out}");
        }
        assert!(
            !out.contains("\"\"\""),
            "dangling multi-line delimiter:\n{out}"
        );
    }

    #[test]
    fn mask_url_masks_fragment_values() {
        assert_eq!(
            mask_url("https://h.example/cb#access_token=abc&x=1"),
            "https://h.example/cb#access_token=[masked]&x=[masked]"
        );
        assert_eq!(
            mask_url("https://h.example/doc#section-2"),
            "https://h.example/doc#section-2"
        );
    }

    #[test]
    fn mask_secrets_keeps_other_lines() {
        let out = mask_secrets(
            "endpoint = \"x\"\n  password=\"y\"\nsecret = 'z'\ndb_token = \"t\"\ntokens = 3\n",
        );
        assert_eq!(
            out,
            "endpoint = \"x\"\n  password = \"••••\"\nsecret = \"••••\"\ndb_token = \"••••\"\ntokens = 3\n"
        );
    }

    #[test]
    fn withhold_value_masks_indicator_url_credentials() {
        let mut v = json!({"emails": [], "hashes": [], "urls": [
            "https://u:pw@h.example/p?token=abc&x=1",
            "http://h.example/plain",
            "ftp://anon@h.example/f",
        ]});
        withhold_value(&mut v);
        assert_eq!(
            v["urls"],
            json!([
                "https://[masked]@h.example/p?token=[masked]&x=[masked]",
                "http://h.example/plain",
                "ftp://[masked]@h.example/f",
            ])
        );
    }

    #[test]
    fn withhold_value_replaces_only_unredacted_findings() {
        let mut kept = json!({"rule": "r", "snippet": "s", "redacted": true});
        withhold_value(&mut kept);
        assert_eq!(kept["snippet"], "s");

        for mut v in [
            json!({"rule": "r", "snippet": "s"}),
            json!({"rule": "r", "snippet": "s", "redacted": false}),
        ] {
            withhold_value(&mut v);
            assert_eq!(v["snippet"], WITHHELD, "{v}");
        }

        // Nested: an export's tables and a neighbor's data.
        let mut nested = json!({
            "tables": {"finding": [{"rule": "r", "snippet": "s"}]},
            "neighbors": [{"id": "finding:1", "data": {"rule": "r", "snippet": "s"}}],
        });
        withhold_value(&mut nested);
        assert_eq!(nested["tables"]["finding"][0]["snippet"], WITHHELD);
        assert_eq!(nested["neighbors"][0]["data"]["snippet"], WITHHELD);

        // Not finding-shaped: untouched.
        let mut other = json!({"snippet": "s"});
        withhold_value(&mut other);
        assert_eq!(other["snippet"], "s");
    }

    #[test]
    fn schema_for_has_an_object_root_and_no_refs() {
        let schema = schema_for::<GetResult>();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["oneOf"].as_array().unwrap().len(), 2);
        assert!(!schema.to_string().contains("$ref"), "{schema}");
    }
}
