//! MCP resources and prompts: reference material an agent can read without a
//! tool call, and the two workflows exfil is most often driven through.
//!
//! Resources:
//! - `exfil://docs/query-syntax` is the filter grammar `search`, `graph` and
//!   `analyze` take.
//! - `exfil://rules` is every rule a scan applies.
//! - `exfil://finding/{id}` is one finding, withheld like `get`.
//! - `exfil://run/{name}` is one run, as `run_get` gives it.
//!
//! Prompts: `triage` and `explain_finding`.

use serde_json::{json, Value};

use crate::ops::{self, Ctx};
use crate::{RpcError, INVALID_PARAMS, LIST_TTL_MS};

/// `s` with `%XX` escapes decoded, as a client's template expansion encodes
/// reserved characters (`finding%3Aabc` for `finding:abc`). A malformed
/// escape is kept as written.
fn percent_decode(s: &str) -> String {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The query grammar, as markdown.
pub const QUERY_SYNTAX: &str = "# exfil query syntax

`search`, `graph` and `analyze` take one filter in `query`:

| Filter | Matches |
|---|---|
| *(empty)* | every finding |
| `rule=<name>` | findings of exactly that rule |
| `cwe=<id>` | findings with that CWE, e.g. `cwe=CWE-798` |
| `severity=<level>` | `critical`, `high`, `medium`, `low` or `info` |
| `path=<path>` | findings in exactly that file |
| `run=<name>` | findings on files that run included (`scan` returns its `run`) |
| any other text | findings whose rule name contains it, e.g. `aws` |

Spaces around `=` are ignored. Only one filter applies per query: there is no
`AND`. Any other `field=` is an error naming the fields above.

Results come worst first. `search` pages: pass `next_cursor` back as `cursor`
with the same `query`.

Examples: `run=nightly-2026-12-04`, `severity=critical`, `cwe=CWE-89`, `aws`.
";

/// The fixed resources.
pub fn list() -> Value {
    json!({
        "resources": [
            {
                "uri": "exfil://docs/query-syntax",
                "name": "query-syntax",
                "title": "Query syntax",
                "description": "The filter grammar search, graph and analyze take in `query`.",
                "mimeType": "text/markdown",
            },
            {
                "uri": "exfil://rules",
                "name": "rules",
                "title": "Rules",
                "description": "Every rule a scan applies: built-ins and catalog datasets, as the rules tool returns them.",
                "mimeType": "application/json",
            },
        ],
        "ttlMs": LIST_TTL_MS,
        "cacheScope": "public",
    })
}

/// The resource templates.
pub fn templates() -> Value {
    json!({
        "resourceTemplates": [
            {
                "uriTemplate": "exfil://finding/{id}",
                "name": "finding",
                "title": "Finding",
                "description": "One stored finding by the id search returns, as get returns it.",
                "mimeType": "application/json",
            },
            {
                "uriTemplate": "exfil://run/{name}",
                "name": "run",
                "title": "Run",
                "description": "One recorded scan run by name, as run_get returns it.",
                "mimeType": "application/json",
            },
        ],
        "ttlMs": LIST_TTL_MS,
        "cacheScope": "public",
    })
}

/// The reply to `resources/read` of `uri`. An unknown URI, or one naming a
/// record that does not exist, is invalid params.
pub(crate) async fn read(ctx: &Ctx, uri: &str) -> Result<Value, RpcError> {
    let unknown = || RpcError::new(INVALID_PARAMS, format!("unknown resource {uri}"));
    let contents =
        |mime: &str, text: String| json!([{ "uri": uri, "mimeType": mime, "text": text }]);
    let to_text = |v: Value| v.to_string();

    // Reference material is the same for everyone and changes only with the
    // catalog; a record is the user's own and changes with every scan.
    let (contents, shared) = match uri {
        "exfil://docs/query-syntax" => (contents("text/markdown", QUERY_SYNTAX.to_string()), true),
        "exfil://rules" => {
            let rules = ops::rules(ctx, "", usize::MAX)
                .await
                .map_err(|_| unknown())?;
            (contents("application/json", to_text(json!(rules))), true)
        }
        _ => {
            if let Some(id) = uri
                .strip_prefix("exfil://finding/")
                .filter(|s| !s.is_empty())
            {
                let id = percent_decode(id);
                let id = if id.contains(':') {
                    id
                } else {
                    format!("finding:{id}")
                };
                let record = ops::get(ctx, &id).await.map_err(|_| unknown())?;
                (contents("application/json", to_text(json!(record))), false)
            } else if let Some(name) = uri.strip_prefix("exfil://run/").filter(|s| !s.is_empty()) {
                let run = ops::run_get(ctx, &percent_decode(name))
                    .await
                    .map_err(|_| unknown())?;
                (contents("application/json", to_text(json!(run))), false)
            } else {
                return Err(unknown());
            }
        }
    };
    Ok(if shared {
        json!({ "contents": contents, "ttlMs": LIST_TTL_MS, "cacheScope": "public" })
    } else {
        json!({ "contents": contents, "ttlMs": 0, "cacheScope": "private" })
    })
}

/// The prompts.
pub fn prompts() -> Value {
    json!({
        "prompts": [
            {
                "name": "triage",
                "title": "Triage a target",
                "description": "Scan a target and work through its findings, worst and most exploited first.",
                "arguments": [{
                    "name": "target",
                    "description": "What to scan: a path, host:port, CIDR, URL or image.",
                    "required": true,
                }],
            },
            {
                "name": "explain_finding",
                "title": "Explain a finding",
                "description": "Explain one finding's risk, its CWE and the fix.",
                "arguments": [{
                    "name": "id",
                    "description": "The finding id, as search returns it.",
                    "required": true,
                }],
            },
        ],
        "ttlMs": LIST_TTL_MS,
        "cacheScope": "public",
    })
}

/// The reply to `prompts/get`: the named prompt filled with its argument.
pub(crate) fn get_prompt(name: &str, args: &Value) -> Result<Value, RpcError> {
    let arg = |key: &str| {
        args.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                RpcError::new(INVALID_PARAMS, format!("missing required argument {key:?}"))
            })
    };
    let (description, text) = match name {
        "triage" => {
            let target = arg("target")?;
            (
                format!("Triage {target}"),
                format!(
                    "Triage {target} with exfil.\n\
                     1. Call `scan` with target {target:?}.\n\
                     2. Read its `coverage` and every entry in `warnings`; for each `remedy`, \
                     make the call it names, then scan again.\n\
                     3. Page `search` with query \"run=<run>\" (the `run` the scan returned), \
                     worst first, following `next_cursor` until it is absent.\n\
                     4. Call out findings with `known_exploited` first, then those with the \
                     highest `epss`, then by severity.\n\
                     5. For each, propose a concrete fix, in that order.\n\
                     6. If `coverage.complete` is false or data was missing or stale, say \
                     plainly that the result is not evidence the target is clean."
                ),
            )
        }
        "explain_finding" => {
            let id = arg("id")?;
            (
                format!("Explain {id}"),
                format!(
                    "Explain exfil finding {id}.\n\
                     1. Call `get` with id {id:?}, and `neighbors` with the same id to see its \
                     file and rule.\n\
                     2. Explain the risk in plain terms: what an attacker could do with it.\n\
                     3. If it has a CWE, call `cwe` with it and explain the weakness.\n\
                     4. If it has `known_exploited` or `epss`, say what they mean for urgency.\n\
                     5. Give the concrete fix for this file."
                ),
            )
        }
        other => {
            return Err(RpcError::new(
                INVALID_PARAMS,
                format!("unknown prompt {other:?}"),
            ))
        }
    };
    Ok(json!({
        "description": description,
        "messages": [{ "role": "user", "content": { "type": "text", "text": text } }],
    }))
}
