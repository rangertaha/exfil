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
fn mask_url(url: &str) -> String {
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
    let mut out = format!("{scheme}://{authority}{path}");
    if let Some(q) = query {
        let masked: Vec<String> = q
            .split('&')
            .map(|pair| match pair.split_once('=') {
                Some((k, _)) => format!("{k}={M}"),
                None => pair.to_string(),
            })
            .collect();
        out.push('?');
        out.push_str(&masked.join("&"));
    }
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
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
    /// Findings.
    pub findings: u64,
    /// Findings by severity.
    pub by_severity: BySeverity,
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

/// `toml` with the value of every `password`, `token` or `secret` key (or one
/// ending in `_password`, `_token` or `_secret`) replaced by [`MASK`]. Every
/// other line is kept as written.
pub fn mask_secrets(toml: &str) -> String {
    let secret = |key: &str| {
        ["password", "token", "secret"]
            .iter()
            .any(|w| key == *w || key.ends_with(&format!("_{w}")))
    };
    let mut out = String::with_capacity(toml.len());
    for line in toml.split_inclusive('\n') {
        let (body, end) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        match body.split_once('=') {
            Some((key, _)) if secret(key.trim().trim_matches('"')) => {
                let indent = &body[..body.len() - body.trim_start().len()];
                out.push_str(&format!("{indent}{} = {MASK}{end}", key.trim()));
            }
            _ => out.push_str(line),
        }
    }
    out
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
