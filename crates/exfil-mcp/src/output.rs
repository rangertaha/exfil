//! Typed tool results: what each converted tool returns as
//! `structuredContent`, the schema it publishes as `outputSchema`, and the rule
//! that keeps a secret stored by a `--show-secrets` scan out of every result.

use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{json, Value};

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
