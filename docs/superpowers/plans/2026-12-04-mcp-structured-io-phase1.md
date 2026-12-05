# MCP structured I/O — Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every exfil MCP tool advertises a title, safety annotations and a strict input schema; bad arguments come back as typed `invalid_argument` errors; and the server speaks both the legacy (`initialize`) and the modern (`2026-07-28`) protocol eras.

**Architecture:** Everything stays in the hand-written `crates/exfil-mcp`.
- A new `error.rs` holds `ToolError`, the typed shape of every `isError` result.
- `tools.rs` replaces the `(name, type, description)` tuples with a `Param` struct. It derives `inputSchema`, `annotations` and a validator from that struct, and runs the validator before `dispatch`.
- `lib.rs` gains protocol negotiation, `server/discover`, `ping`, the spec's error codes, `resultType`, list caching fields and server `instructions`.
- Tool output is still text in Phase 1. Typed output is Phase 2.

**Tech Stack:** Rust, serde_json, tokio. No new dependencies in Phase 1: `schemars` and `jsonschema` arrive with output schemas in Phase 2.

**Spec:** `docs/superpowers/specs/2026-12-04-mcp-structured-io-design.md` (Phase 1 rows: sections 1, 2, 4 and 5).

## Global Constraints

- Hand-written JSON-RPC stays. Do not use the `rmcp` SDK.
- Do not rename tools or arguments. Every existing tool name and argument keeps its meaning.
- Do not change CLI output.
- Legacy versions: `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`. The fallback is `2025-11-25`.
- `supportedVersions: ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]`.
- Error codes:
  - `-32601` unknown method;
  - `-32602` unknown tool, malformed `tools/call` params, or a `2026-07-28` request without client capabilities;
  - `-32022` unsupported version, with `data: { supported, requested }`.
- Every result carries `resultType: "complete"`, in both eras.
- List results carry `ttlMs: 3600000` and `cacheScope: "public"`. The value comes from the 2026-07-28 schema: `"public" | "private"`. Every connection gets the same list.
- `_meta` keys: `io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities` and `io.modelcontextprotocol/serverInfo`.
- Error kinds: `invalid_argument`, `not_found`, `not_ready`, `network`, `failed`. Plain `anyhow` errors map to `failed`.
- Scans over MCP stay redacted (`SnippetPolicy::Redact`). Leave that untouched.
- Local builds: run `export CARGO_PROFILE_DEV_DEBUG=0` first. The disk is nearly full.
- Commits:
  - use the repo's local git identity, and never pass `--author`;
  - no `Co-Authored-By` trailer;
  - no `noreply@anthropic.com`.

## Rulings made while planning (spec vs. this plan)

1. **`search` `limit`/`cursor` and `rules` `limit` move to Phase 2.**
   - Phase 1 advertises only today's arguments.
   - A cursor needs the ids and totals that arrive with typed `search` output; adding it now would page text that has no ids.
   - Cost if wrong: an agent waits one phase longer for paging.
2. **An optional string argument given as `""` counts as absent.** The choices check is skipped too.
   - Today's clients and tests send `"query": ""` and `"format": ""`, and `dispatch` already reads `""` as "not given".
   - Required arguments still reject `""`.
3. **The validator returns normalized arguments.** A whole-number float such as `5.0` becomes the integer `5`, so `dispatch`'s `as_u64` reads it.
4. **The server does not record which era a client chose.** The spec says each request is answered on its own merits, so recording the era would have no observable effect.
5. **`ToolError` lives in a new `error.rs`, not in `ops.rs`.** `ops.rs` is already about 870 lines. Its ops keep returning `anyhow::Result` and convert via `From`.
6. **Error results and `outputSchema`.** The 2026-07-28 schema says `structuredContent` "SHOULD conform" to `outputSchema`, and gives no exemption for `isError`.
   - Phase 1 publishes no output schemas, so the error shape below stands as is.
   - Phase 2 must make each `outputSchema` `oneOf` the success object and `{ error }`, as the spec's section 4 says.
7. **`ping` is answered in both eras.** I could not confirm it in the 2026-07-28 schema. Answering it is harmless, and legacy clients use it.
8. **The instructions do not mention `cursor` or the `coverage`/`warnings` field names yet.** Those arrive in Phase 2, which updates the instructions.
9. **`model_eval.states` gets the same 1–64 range as `train.states`.** The spec gives `train`'s range and no range for this argument; they configure the same model.

## Review Focus

1. **Odd `arguments` values.**
   - `arguments` absent or `null` is treated as `{}`.
   - An array or string is an `invalid_argument` error, never a panic or `-32603`.
   - Test: `arguments_that_are_not_an_object_are_invalid` (Task 3).
2. **Clients that send `""` for optional arguments.**
   - `analyze {"format": ""}` must still render text.
   - `search {"query": ""}` must still list everything.
   - Test: `empty_optional_strings_mean_absent` (Task 3).
3. **Numbers at the type edges.**
   - `5.0` for an integer is accepted and reaches `dispatch` as `5`.
   - `5.5` and `"5"` are rejected.
   - `0` for `max_pages` is rejected by its minimum.
   - Test: `integer_edges` (Task 3).
4. **A `_meta` protocol version that is not a string**, for example `20260728`, gets `-32022` with `requested` set to its JSON text. Test: `non_string_meta_version_is_unsupported` (Task 4).
5. **Malformed `tools/call` params.** Missing `params`, a missing or non-string `name`, or an unknown tool each get `-32602`, never `-32601` or `-32603`. Test: `malformed_tools_call_is_invalid_params` (Task 4).

---

### Task 1: Typed tool errors

**Files:**
- Create: `crates/exfil-mcp/src/error.rs`
- Modify: `crates/exfil-mcp/src/lib.rs` (`pub mod error;`, `call_tool`, tests)
- Modify: `crates/exfil-mcp/src/tools.rs` (`dispatch` return type)
- Modify: `crates/exfil-cli/tests/e2e.rs`, only if a test breaks. The existing `contains(...)` checks should still match inside the JSON text.

**Interfaces:**
- Produces:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
  #[serde(rename_all = "snake_case")]
  pub enum ErrorKind { InvalidArgument, NotFound, NotReady, Network, Failed }

  #[derive(Debug, Clone, PartialEq, Serialize)]
  pub struct ToolError {
      pub kind: ErrorKind,
      pub message: String,
      #[serde(skip_serializing_if = "Option::is_none")] pub field: Option<String>,
      #[serde(skip_serializing_if = "Option::is_none")] pub hint: Option<String>,
  }
  impl ToolError {
      pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self;
      pub fn invalid(field: &str, message: impl Into<String>) -> Self; // kind InvalidArgument, field Some
      pub fn with_hint(self, hint: impl Into<String>) -> Self;
      /// The MCP `tools/call` result for this error (without resultType; lib adds it).
      pub fn to_result(&self) -> serde_json::Value;
  }
  impl From<anyhow::Error> for ToolError // kind Failed, message format!("{e:#}")
  ```
- `tools::dispatch(ctx, name, args) -> Result<String, ToolError>`.
- `to_result()` is `{"isError": true, "content": [{"type": "text", "text": <JSON of {"error": self}>}], "structuredContent": {"error": self}}`.
- `ToolError` must **not** implement `std::error::Error`. If it did, its `From<anyhow::Error>` impl would conflict with anyhow's blanket impl.

- [ ] **Step 1: Write the failing tests** (in `lib.rs` tests; replace `tool_failure_reports_is_error`)

```rust
#[tokio::test]
async fn tool_failure_is_a_typed_error() {
    let (ctx, base) = ctx_with_finding().await;
    let resp = call(&ctx, "search", json!({"query": "bogus=1"})).await;
    let r = &resp["result"];
    assert_eq!(r["isError"], json!(true), "{resp}");
    assert_eq!(r["structuredContent"]["error"]["kind"], "failed");
    assert!(r["structuredContent"]["error"]["message"].as_str().unwrap().contains("bogus"));
    // The text block is the same JSON.
    let text: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, r["structuredContent"]);
    let _ = std::fs::remove_dir_all(&base);
}
```
In `error.rs`, add a unit test `anyhow_maps_to_failed_and_optional_fields_are_omitted`:
- `ToolError::from(anyhow!("x"))` serializes to exactly `{"kind":"failed","message":"x"}`;
- `ToolError::invalid("target", "required").with_hint("h")` serializes with `kind: "invalid_argument"`, `field: "target"` and `hint: "h"`.

- [ ] **Step 2: Run the tests and watch them fail**

Run: `cargo test -p exfil-mcp tool_failure_is_a_typed_error`
Expected: FAIL. `structuredContent` is null, and `error.rs` does not exist yet, so it is a compile error.

- [ ] **Step 3: Implement `error.rs`, change `dispatch` to return `Result<String, ToolError>` and make `call_tool` use `e.to_result()`**

Today, `scan`'s budget parse error goes through `anyhow!`. It becomes `ToolError::invalid("budget", e.to_string())`.

- [ ] **Step 4: Run the crate's tests**

Run: `cargo test -p exfil-mcp`
Expected: PASS.

- [ ] **Step 5: Run the MCP CLI tests**

Run: `cargo test -p exfil-cli --test e2e mcp_ && cargo test -p exfil-cli --test cli mcp_`
Expected: PASS. The `contains` checks on error text still hold, because serde_json does not escape `/` or `-`.

- [ ] **Step 6: Commit**

```bash
git add crates/exfil-mcp
git commit -m "feat(mcp): typed isError results with an error kind, field and hint"
```

---

### Task 2: `Param`, strict input schemas, titles and annotations

**Files:**
- Modify: `crates/exfil-mcp/src/tools.rs` (`Tool`, `TOOLS`, `definitions`, tests)
- Modify: `crates/exfil-mcp/src/tools.rs` `dispatch`: `analyze` passes `"text"` when `format` is absent (it already does, via `ops::analyze`).

**Interfaces:**
- Produces, in `tools.rs`:
  ```rust
  #[derive(Clone, Copy)] pub enum Kind { String, Integer, Number, Boolean }
  #[derive(Clone, Copy)] pub enum DefaultValue { Str(&'static str), Int(i64), Num(f64), Bool(bool) }
  pub struct Param {
      pub name: &'static str, pub kind: Kind, pub description: &'static str,
      pub required: bool, pub choices: &'static [&'static str],
      pub default: Option<DefaultValue>, pub min: Option<f64>, pub max: Option<f64>,
      pub examples: &'static [&'static str],
  }
  impl Param {   // const builders so TOOLS stays a const table
      pub const fn string(name, description) -> Self; pub const fn integer(..) -> Self;
      pub const fn number(..) -> Self; pub const fn boolean(..) -> Self;
      pub const fn required(self) -> Self; pub const fn choices(self, c: &'static [&'static str]) -> Self;
      pub const fn default(self, d: DefaultValue) -> Self; pub const fn range(self, min: Option<f64>, max: Option<f64>) -> Self;
      pub const fn examples(self, e: &'static [&'static str]) -> Self;
  }
  struct Tool { name, title: &'static str, access: Access, description, params: &'static [Param] }
  const REMOVES: &[&str] = &["feed_rm", "dataset_rm", "plugin_remove", "run_remove", "model_remove", "gc"];
  const IDEMPOTENT_WRITES: &[&str] = &["feed_add", "plugin_set", "plugin_remove", "normalize", "annotate_cwe",
                                       "feed_rm", "dataset_rm", "run_remove", "model_remove", "gc"];
  fn annotations(t: &Tool) -> serde_json::Value;
  pub(crate) fn find(name: &str) -> Option<&'static Tool>; // Task 3 uses it
  ```
- Each entry in `definitions()` carries:
  - `name`, `title`, and `description` (still prefixed with the access tag);
  - `annotations`: `{title, readOnlyHint, destructiveHint, idempotentHint, openWorldHint}`;
  - `inputSchema`: `{"type": "object", "properties": {...}, "required": [...], "additionalProperties": false}`.
- Omit `required` when it would be empty. Each property is:
  - `{"type", "description"}`;
  - plus `enum`, `default`, `minimum`/`maximum` and `examples`, each when set.
- Annotation table, from the spec:

  | Access | readOnly | destructive | idempotent | openWorld |
  |---|---|---|---|---|
  | Read | true | false | true | false |
  | Write | false | `name ∈ REMOVES` | `name ∈ IDEMPOTENT_WRITES` | false |
  | Network | false | false | false | true |
  | Destructive | false | true | false | false |
- **Arguments.** These are the spec's values, and Ruling 1 applies. Every other argument keeps its name and description, optional and with no default.
  - **Required:**
    - `neighbors.id`, `get.id`, `cwe.id`
    - `plugin_settings.plugin`
    - `scan.target`
    - `feed_add.name` and `feed_add.url`
    - `feed_rm.name`, `dataset_rm.name`
    - `plugin_set.plugin`, `plugin_set.key` and `plugin_set.value`
    - `plugin_remove.plugin`
    - `model_score.path`
    - `run_get.name`, `run_remove.name`, `model_remove.name`
  - **`analyze.format`:** choices `text`, `json`, `markdown`, `junit` and `sarif`; default `"text"`. There is no `pdf`.
  - **`scan`:** `max_pages` and `max_depth` have a minimum of 1. `static` and `ignore_unfixed` default to `false`.
  - **`pull.from_source`:** default `false`.
  - **`check_whois.recent_days`:** default 30, minimum 1.
  - **`train`:** `states` default 8, range 1–64; `iterations` default 30, range 1–1000.
  - **`model_eval`:** `holdout` default 0.3, range 0.05–0.95; `states` default 8, range 1–64 (Ruling 9).
- **Titles.** Sentence case, verb first, unique, and not equal to the name. Examples: "Search findings", "Scan a target", "Delete the findings store".

- [ ] **Step 1: Write the failing tests** (in `tools.rs` tests)

```rust
#[test]
fn every_tool_has_a_title_and_a_strict_schema() {
    for t in definitions().as_array().unwrap() {
        let name = t["name"].as_str().unwrap();
        let title = t["title"].as_str().unwrap_or_default();
        assert!(!title.is_empty() && title != name, "{name}: title {title:?}");
        let s = &t["inputSchema"];
        assert_eq!(s["type"], "object");
        assert_eq!(s["additionalProperties"], json!(false), "{name}");
        for r in s["required"].as_array().into_iter().flatten() {
            assert!(s["properties"][r.as_str().unwrap()].is_object(), "{name}: {r}");
        }
    }
}

#[test]
fn annotations_follow_access_and_overrides() {
    let a = |n: &str| definitions().as_array().unwrap().iter()
        .find(|t| t["name"] == n).unwrap()["annotations"].clone();
    assert_eq!(a("search"), json!({"title": "Search findings", "readOnlyHint": true,
        "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}));
    assert_eq!(a("clean")["destructiveHint"], json!(true));
    assert_eq!(a("clean")["idempotentHint"], json!(false));
    for n in REMOVES { assert_eq!(a(n)["destructiveHint"], json!(true), "{n}"); }
    assert_eq!(a("feed_add")["idempotentHint"], json!(true));
    assert_eq!(a("train")["idempotentHint"], json!(false));
    assert_eq!(a("scan")["openWorldHint"], json!(true));
    assert_eq!(a("scan")["readOnlyHint"], json!(false));
}

#[test]
fn the_spec_pins_these_arguments() {
    let schema = |n: &str| definitions().as_array().unwrap().iter()
        .find(|t| t["name"] == n).unwrap()["inputSchema"].clone();
    assert_eq!(schema("scan")["required"], json!(["target"]));
    assert_eq!(schema("plugin_set")["required"], json!(["plugin", "key", "value"]));
    assert_eq!(schema("analyze")["properties"]["format"]["enum"],
               json!(["text", "json", "markdown", "junit", "sarif"]));
    assert_eq!(schema("analyze")["properties"]["format"]["default"], "text");
    assert_eq!(schema("train")["properties"]["states"]["maximum"], json!(64.0));
    assert_eq!(schema("check_whois")["properties"]["recent_days"]["default"], json!(30));
    assert_eq!(schema("model_eval")["properties"]["holdout"]["minimum"], json!(0.05));
    assert!(schema("stats").get("required").is_none());
    assert_eq!(schema("stats")["additionalProperties"], json!(false));
}
```
The `"Search findings"` title is pinned here. Choose the other titles freely within the rules above.

- [ ] **Step 2: Run the tests and watch them fail**

Run: `cargo test -p exfil-mcp tools::tests`
Expected: FAIL. There is no `title` yet, and `REMOVES` is undefined.

- [ ] **Step 3: Implement `Param`, its builders, the new `TOOLS` table, `annotations()` and `definitions()`**

Keep the existing tests in `tools.rs`, such as `every_tool_is_dispatchable_and_tagged`, passing.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/exfil-mcp/src/tools.rs
git commit -m "feat(mcp): titles, annotations and strict input schemas for every tool"
```

---

### Task 3: Check arguments before a tool runs

**Files:**
- Modify: `crates/exfil-mcp/src/tools.rs` (a `validate` function and its tests)
- Modify: `crates/exfil-mcp/src/lib.rs` `call_tool`: validate, then dispatch on the normalized arguments.

**Interfaces:**
- Consumes: `find`, `Param`, `Kind` (Task 2); `ToolError::invalid` (Task 1).
- Produces: `pub fn validate(tool: &str, args: &Value) -> Result<Value, ToolError>`. It returns the normalized argument object, and is called only for tools that exist.
- **Rules, in this order. The first failure wins.**
  1. **`args`:** `null` counts as `{}`; any other non-object fails with field `"arguments"` and the message `arguments must be an object`.
  2. **Unknown key:** `unknown argument "<k>"; <tool> takes: <comma-separated param names in table order>`, or `<tool> takes no arguments`.
  3. **Wrong type:**
     - `Integer` accepts a JSON integer, or a float with no fractional part (normalized to an integer).
     - `Number` accepts any JSON number.
     - Message: `expected <integer|number|string|boolean>, got <json type>`.
  4. **Empty optional string:** dropped from the normalized output (Ruling 2), so later rules skip it.
  5. **Missing required argument, or a required one given as `""`:** `missing required argument "<name>"`.
  6. **Not in `choices`:** `must be one of: <choices joined by ", ">`.
  7. **Out of `min`/`max`:** `must be >= <min>` / `must be <= <max>`.
- Every failure sets `field` to the argument's name.

- [ ] **Step 1: Write the failing tests** (in `tools.rs` tests)

```rust
fn kind_field_msg(r: Result<Value, ToolError>) -> (ErrorKind, Option<String>, String) {
    let e = r.unwrap_err(); (e.kind, e.field, e.message)
}

#[test]
fn unknown_argument_lists_the_real_ones() {
    let (k, f, m) = kind_field_msg(validate("scan", &json!({"path": "/x"})));
    assert_eq!(k, ErrorKind::InvalidArgument);
    assert_eq!(f.as_deref(), Some("path"));
    assert!(m.starts_with("unknown argument \"path\"; scan takes: target, ports"), "{m}");
    let (_, _, m) = kind_field_msg(validate("stats", &json!({"x": 1})));
    assert!(m.ends_with("stats takes no arguments"), "{m}");
}

#[test]
fn missing_required_wrong_type_choices_and_range() {
    assert_eq!(kind_field_msg(validate("scan", &json!({}))).1.as_deref(), Some("target"));
    assert_eq!(kind_field_msg(validate("scan", &json!({"target": ""}))).1.as_deref(), Some("target"));
    let (_, f, m) = kind_field_msg(validate("scan", &json!({"target": 5})));
    assert_eq!((f.as_deref(), m.as_str()), (Some("target"), "expected string, got number"));
    let (_, _, m) = kind_field_msg(validate("analyze", &json!({"format": "pdf"})));
    assert_eq!(m, "must be one of: text, json, markdown, junit, sarif");
    let (_, _, m) = kind_field_msg(validate("train", &json!({"states": 65})));
    assert_eq!(m, "must be <= 64");
}

#[test]
fn integer_edges() {
    assert_eq!(validate("train", &json!({"states": 5.0})).unwrap()["states"], json!(5));
    assert!(validate("train", &json!({"states": 5.5})).is_err());
    assert!(validate("train", &json!({"states": "5"})).is_err());
    assert_eq!(kind_field_msg(validate("scan", &json!({"target": "/t", "max_pages": 0}))).2,
               "must be >= 1");
}

#[test]
fn empty_optional_strings_mean_absent() {
    assert_eq!(validate("analyze", &json!({"format": ""})).unwrap(), json!({}));
    assert_eq!(validate("search", &json!({"query": ""})).unwrap(), json!({}));
}

#[test]
fn arguments_that_are_not_an_object_are_invalid() {
    assert_eq!(validate("search", &Value::Null).unwrap(), json!({}));
    let (_, f, _) = kind_field_msg(validate("search", &json!(["q"])));
    assert_eq!(f.as_deref(), Some("arguments"));
}
```
Also add one `lib.rs` test, `bad_argument_comes_back_as_invalid_argument`:
- `call(&ctx, "scan", json!({"path": "/x"}))` returns `result.isError == true`;
- `structuredContent.error.kind == "invalid_argument"` and `field == "path"`.

- [ ] **Step 2: Run the tests and watch them fail**

Run: `cargo test -p exfil-mcp tools::tests`
Expected: FAIL. `validate` does not exist yet, so it is a compile error.

- [ ] **Step 3: Implement `validate`. In `call_tool`, run `let args = tools::validate(name, &args)?` (the error becomes the `isError` result), then `dispatch(ctx, name, &args)`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp`
Expected: PASS, including the old `tools_call_analyze_renders_report`, which sends no format.

- [ ] **Step 5: Run the CLI tests, which send real arguments**

Run: `cargo test -p exfil-cli --test e2e mcp_ && cargo test -p exfil-cli --test cli mcp_`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/exfil-mcp
git commit -m "feat(mcp): check tool arguments before running, naming the field at fault"
```

---

### Task 4: Both protocol eras, error codes and instructions

**Files:**
- Modify: `crates/exfil-mcp/src/lib.rs` (`handle`, constants, a new `instructions()` function, tests). Update the module doc, which still says "`initialize`, `tools/list`, and `tools/call`".

**Interfaces:**
- Produces in `lib.rs`:
  ```rust
  const LEGACY_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
  const MODERN_VERSION: &str = "2026-07-28";
  const SUPPORTED_VERSIONS: &[&str] = &["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
  const LIST_TTL_MS: u64 = 3_600_000;
  pub fn instructions() -> &'static str;
  struct RpcError { code: i64, message: String, data: Option<Value> }
  ```
- **The flow of `handle`:**
  1. A request with no `id` gets no reply (unchanged).
  2. If `params._meta["io.modelcontextprotocol/protocolVersion"]` is present:
     - If it is not a string in `SUPPORTED_VERSIONS`, reply `-32022` with the message `unsupported protocol version` and `data: {supported: SUPPORTED_VERSIONS, requested}`. `requested` is the string, or the value's JSON text when it is not a string.
     - If it is `2026-07-28` and `params._meta["io.modelcontextprotocol/clientCapabilities"]` is not an object, reply `-32602`.
  3. Dispatch on the method:
     - **`initialize`:** `{protocolVersion, capabilities: {tools: {}}, serverInfo: {name: "exfil", title: "exfil", version}, instructions}`. `protocolVersion` is the requested one if it is in `LEGACY_VERSIONS`, otherwise `2025-11-25`.
     - **`ping`:** `{}`.
     - **`server/discover`:** `{supportedVersions, capabilities: {tools: {}}, instructions, ttlMs: LIST_TTL_MS, cacheScope: "public", _meta: {"io.modelcontextprotocol/serverInfo": {name, title, version}}}`.
     - **`tools/list`:** `{tools, ttlMs, cacheScope: "public"}`.
     - **`tools/call`:** as today. Missing params, or a missing or non-string `name`, gets `-32602`; so does an unknown tool.
     - **Anything else:** `-32601` with `unknown method "<m>"`.
  4. Insert `resultType: "complete"` into every result object, `isError` results included.
- **`instructions()`.** At most 20 lines. Do not repeat the tool descriptions. It must cover, and the test checks for the quoted words:
  - what exfil is: "offline", "secrets", "vulnerable dependencies", "local store";
  - the flow: `scan`, then `search` (worst first), then `get` or `neighbors` on a finding, then `analyze`;
  - the query syntax in one line: `field=value` with rule, cwe, severity, path or run; other text matches rule names; empty means all;
  - "not evidence" that a target is clean when a scan is budgeted or partial, so read its warnings;
  - missing or stale vulnerability data: call `pull` with the reference the warning names;
  - the network tools (scan of a remote target, `pull`, `check_dns`, `check_whois`), and "authorized" testing only;
  - snippets are always "redacted".

- [ ] **Step 1: Write the failing tests** (in `lib.rs` tests)

The tests use a helper:
```rust
async fn rpc(ctx: &Ctx, method: &str, params: Value) -> Value {
    handle(ctx, &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).await.unwrap()
}
fn modern_meta() -> Value {
    json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
           "io.modelcontextprotocol/clientCapabilities": {}})
}
```
Tests, with their assertions:
- **`initialize_negotiates_legacy_versions`:**
  - for each of the four legacy versions, `rpc("initialize", {"protocolVersion": v})` echoes `v`;
  - `"1999-01-01"`, and no params at all, both give `"2025-11-25"`;
  - `result.instructions == instructions()`;
  - `result.serverInfo.title == "exfil"`;
  - `result.resultType == "complete"`.
- **`discover_describes_the_server`:**
  - `supportedVersions` equals the constant list;
  - `cacheScope == "public"`, `ttlMs == 3600000`;
  - `_meta["io.modelcontextprotocol/serverInfo"].name == "exfil"`;
  - `instructions` is non-empty;
  - `resultType == "complete"`.
- **`modern_requests_need_a_known_version_and_capabilities`:**
  - `rpc("tools/list", {"_meta": {"…protocolVersion": "2030-01-01", …capabilities {}}})` gives `error.code == -32022`, `error.data.requested == "2030-01-01"`, and `error.data.supported` equal to the constant list;
  - the same request with `2026-07-28` and no capabilities key gives `-32602`;
  - with `modern_meta()`, `tools/call search {"query": ""}` succeeds with `resultType == "complete"`.
- **`non_string_meta_version_is_unsupported`:** a version of `20260728` gives `-32022` and `data.requested == "20260728"`.
- **`unknown_method_is_method_not_found`:** `rpc("nope", {})` gives `error.code == -32601`. Replace the method half of the old `unknown_method_and_tool_errors` test.
- **`malformed_tools_call_is_invalid_params`:** a `tools/call` with no params, with `{"name": 7}`, or with `{"name": "frobnicate"}` each gives `-32602`.
- **`ping_and_every_result_carry_result_type`:**
  - `ping` gives `result == {"resultType": "complete"}`;
  - `tools/list` has `cacheScope == "public"`, `ttlMs == 3600000` and `resultType == "complete"`;
  - an `isError` tool result also has `resultType == "complete"`.
- **`instructions_cover_the_usual_flow`:** `instructions()` contains each quoted word above, and the tool names `scan`, `search`, `get`, `analyze`, `pull`, `check_dns` and `check_whois`. It has at most 20 lines.

Update `initialize_and_tools_list`, which asserted `PROTOCOL_VERSION` (now removed), to expect `"2025-11-25"`.

- [ ] **Step 2: Run the tests and watch them fail**

Run: `cargo test -p exfil-mcp`
Expected: FAIL. `server/discover` and `ping` are unknown methods, the codes are still `-32603`, and `instructions` is missing, so it is a compile error.

- [ ] **Step 3: Implement the flow above in `handle`, plus `instructions()`, `RpcError` and the constants**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/exfil-mcp/src/lib.rs
git commit -m "feat(mcp): legacy and 2026-07-28 protocol eras, spec error codes, server instructions"
```

---

### Task 5: End-to-end sessions in both eras

**Files:**
- Modify: `crates/exfil-cli/tests/cli.rs`. Add `mcp_legacy_and_modern_sessions`, next to `mcp_server_answers_over_stdio`, reusing its `Sandbox` and spawn pattern.

**Interfaces:**
- Consumes: the protocol from Task 4, and the schemas and errors from Tasks 1–3, through the real `exfil mcp` binary.

- [ ] **Step 1: Write the test**

The test runs one spawned `exfil mcp` process per session, against a store that `exfil scan` has already filled (as in `mcp_server_answers_over_stdio`).
- **Legacy session:**
  1. `initialize` with `{"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}` echoes `2025-06-18` and includes `instructions`.
  2. The `notifications/initialized` notification gets no reply line.
  3. `tools/list` returns 36 tools; each has `annotations` and `inputSchema.additionalProperties == false`.
  4. `tools/call scan {"target": <tree>}` is not an `isError`.
  5. `tools/call search {"query": "aws"}` has text containing `aws-access-key-id`.
  6. `tools/call scan {"path": "x"}` is an `isError` with `structuredContent.error.field == "path"`.
- **Modern session:**
  1. `server/discover` lists `2026-07-28` in `supportedVersions`.
  2. `tools/call search {"query": ""}`, with `params._meta` carrying the version and `clientCapabilities: {}`, returns `resultType == "complete"` and text containing `aws-access-key-id`.
  3. The same call with version `"2030-01-01"` gets `error.code == -32022`.
- Match replies by line order. Notifications produce no line, so expect exactly 5 lines from the legacy session and 3 from the modern one.

- [ ] **Step 2: Run the test**

Run: `cargo test -p exfil-cli --test cli mcp_legacy_and_modern_sessions`
Expected: PASS. Tasks 1–4 built the behaviour, so this test pins it end to end; if it fails, the failure points at a real gap. Before trusting a pass, break it once: temporarily expect 37 tools and watch it fail, then set the count back.

- [ ] **Step 3: Run the full suite, clippy and fmt**

Run: `export CARGO_PROFILE_DEV_DEBUG=0; cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace 2>&1 | tail -5`
Expected: fmt and clippy are clean, and every test passes. The last suite had 684 passed; this one should have that plus the new tests, with 0 failed.

- [ ] **Step 4: Commit**

```bash
git add crates/exfil-cli/tests/cli.rs
git commit -m "test(mcp): legacy and modern sessions end to end over stdio"
```
