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
            for child in map.values_mut() {
                withhold_value(child);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(withhold_value),
        _ => {}
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
