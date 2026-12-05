# MCP structured I/O — Phase 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the eight tools agents use most typed results, and make sure no MCP output carries a snippet stored unredacted.
- The eight tools: `search` (with ids and paging), `get`, `stats`, `analyze`, `scan`, `rules`, `cwe` and `datasets`.
- Each returns `structuredContent` that conforms to its published `outputSchema`.
- The unredacted snippets come from a CLI `--show-secrets` scan.

**Architecture:**
- **Store.** Each stored finding records whether its snippet was redacted. The engine takes this from the pipeline's snippet policy.
- **Findings.** `exfil_core::Match` gains KEV and EPSS fields, which the vulnerability scanner fills at scan time.
- **exfil-mcp results.**
  - A new `output.rs` holds the result structs (`Serialize + JsonSchema`) and the withholding helper.
  - `tools.rs` gains `ToolOutput`, a per-tool output schema and the `structuredContent` result.
  - Tools not converted yet keep returning text, with no `outputSchema`.
- **Scan.** `exfil-engine` hands back stale data and the run's name as data, so MCP never parses English. The CLI keeps its text.

**Tech Stack:** Rust; `schemars` 1.x as a new runtime dependency of exfil-mcp; `jsonschema` (with `default-features = false`) as a dev-dependency of exfil-mcp.

**Spec:** `docs/superpowers/specs/2026-12-04-mcp-structured-io-design.md`. Phase 2 covers: the anti-goal on secrets, section 3 for the Phase 2 tools, section 4's kinds and its outputSchema rule, and section 5's instructions.

**Builds on:** Phase 1 (`docs/superpowers/plans/2026-12-04-mcp-structured-io-phase1.md`), which is done on this branch. It provides:
- `ToolError` and `ErrorKind` (`crates/exfil-mcp/src/error.rs`);
- `Param`, `validate` and `definitions` (`tools.rs`);
- `handle`, which inserts `resultType` into every result (`lib.rs`).

## Global Constraints

- **Withheld snippets** are replaced by the exact text `"[withheld: stored unredacted by --show-secrets]"`. Rule, path, line and id are still returned.
- **Text mirrors data.** The text block of a typed result is exactly `serde_json::to_string(&structuredContent)`.
- **The result shape** is `{"content": [{"type": "text", "text": …}], "structuredContent": …}`, and `handle` adds `resultType`.
- **`outputSchema`:**
  - root `"type": "object"`;
  - no `$ref`: subschemas are inlined;
  - `oneOf` the success object and `{error}`. The 2026-07-28 schema says `structuredContent` "SHOULD conform" to `outputSchema`, with no exemption for `isError`.
- **New dependencies:** `schemars` (runtime) and `jsonschema` (dev, `default-features = false`). No other new dependencies.
- **CLI output stays the same.** CLI tests that match text must pass unchanged.
- **Error kinds:**
  - `not_found` for a missing record or CWE;
  - `not_ready` when data is missing, with `hint` naming the call that fixes it;
  - `invalid_argument` for a bad `cursor`.
- **Paging:** `search` `limit` defaults to 50, range 1–500; `rules` `limit` defaults to 100, range 1–1000.
- **Local builds:** run `export CARGO_PROFILE_DEV_DEBUG=0`. The disk is nearly full (about 7 GB free); do not build in release mode.
- **Commits:**
  - use the repo's local git identity, and never pass `--author`;
  - no `Co-Authored-By` trailer;
  - no `noreply@anthropic.com`.

## Rulings made while planning

1. **There is no migration.**
   - The spec says to mark old rows "from scans whose policy was Redact where that is recorded". It is recorded nowhere: `ScanRecord` has no policy.
   - A missing `redacted` field reads as `false`, so every finding stored before this change is withheld until its target is rescanned. That is the spec's safe default.
   - Cost if wrong: old snippets stay hidden over MCP until a rescan.
2. **A scan's whole pipeline decides `redacted`.**
   - When the pipeline's policy is `ShowSecrets`, every finding that scan writes is marked `redacted: false`. That includes findings whose scanner masks anyway, such as PII.
   - Only `RegexScanner` honours the policy, but marking per scanner would put a storage concern into 15 scanners.
   - Cost if wrong: some already-masked snippets are withheld after a `--show-secrets` scan.
3. **Only `write_file` records the flag.**
   - `add_finding` and `add_findings`, used by `check_dns`/`check_whois` and by tests, write no `redacted` field. Those findings are therefore withheld.
   - Their snippets are scanner prose about a domain, so little is lost.
   - Cost if wrong: DNS and WHOIS snippets show as withheld over MCP. A follow-up can pass `true` there.
4. **The MCP result structs are local to exfil-mcp, with plain types.** Severity is a lowercase string. This means exfil-core does not need a `schemars` dependency.
5. **`rules[].dataset`** is `"builtin"` for built-in rules. Catalog rules are labelled by walking `list_datasets()` and `get_dataset(name)`, not through `all_rules()`, which drops the dataset.
6. **Scan notes become `{kind: "note", message}`.** The engine's `notes` are already free-form lines for the person running the scan, and the spec lists `note` as a kind. They are passed through, not parsed.
7. **Withholding also applies to `analyze`, `neighbors` and `export`.**
   - The spec's list names search, get, graph, neighbors, export and resources. `analyze` renders snippets too, and the anti-goal ("a secret leaves the machine in a result") covers every output.
   - `graph` carries no snippets, so it needs no change.
8. **The cursor is the lowercase hex of `"<offset>\n<query>"`.**
   - It is opaque, and needs no new dependency.
   - A cursor whose query differs from the call's query, or that does not decode, is `invalid_argument` with field `cursor`.
9. **The instructions get the absolute redaction promise back** in Task 7, once withholding has landed. The Phase 1 fix had softened it.

## Review Focus

1. **Findings stored before this change**, which have no `redacted` field.
   - `search`, `get`, `neighbors`, `export` and `analyze` must withhold their snippets.
   - Nothing may panic or fail to deserialize them.
   - Test: `old_rows_without_the_flag_are_withheld` (Task 1).
2. **Paging past the end and at its edges.**
   - With `limit = total`, `next_cursor` is absent.
   - A cursor at an offset beyond the end gives `findings: []`, `returned: 0` and the right `total`, with no panic.
   - Test: `paging_edges` (Task 4).
3. **A cursor reused with another query, or that does not decode** (for example `"zz"` or `"abc"`): `invalid_argument` with field `cursor`, never a panic on a hex or UTF-8 slice. Test: `bad_cursor_is_invalid_argument` (Task 4).
4. **`analyze` in `json` or `sarif` over findings that include a withheld one.**
   - `report` is a JSON object.
   - It contains the withheld text and never the stored value.
   - Test: in `no_mcp_output_carries_an_unredacted_snippet` (Task 7).
5. **A scan with no run record.** A remote scan does record its run (`generated_run_name`); a target that records none is still possible. Then `run` is `null`, `next` is absent, and the schema still validates. Test: `scan_result_without_a_run_validates` (Task 6).

---

### Task 1: Each stored finding records whether its snippet was redacted

**Files:**
- Modify: `crates/exfil-task/src/lib.rs`. `Pipeline` gains a `policy` field, the builder `with_policy` and the accessor `policy()`.
- Modify: `crates/exfil-scan/src/lib.rs` (`pipeline_with_rules`). It sets the pipeline's policy.
- Modify: `crates/exfil-store/src/lib.rs`:
  - `FileWrite` gains `redacted: bool`;
  - `write_file` stores it on each finding;
  - add `StoredFinding` and `search_stored`.
- Modify: `crates/exfil-engine/src/lib.rs`. Pass `pipeline.policy() == SnippetPolicy::Redact` into every `FileWrite`, through `persist_outcome`, `persist_file_result` and `persist_file_result_inner`.

**Interfaces:**
- Produces:
  ```rust
  // exfil-task
  impl Pipeline { pub fn with_policy(self, p: exfil_core::SnippetPolicy) -> Self; pub fn policy(&self) -> exfil_core::SnippetPolicy; }
  // exfil-store
  pub struct FileWrite<'a> { /* existing fields */ pub redacted: bool }
  #[derive(Debug, Clone, Deserialize)]
  pub struct StoredFinding {
      pub id: String,                       // "finding:…", as get/neighbors accept
      #[serde(default)] pub redacted: bool, // absent on rows written before this change
      #[serde(flatten)] pub m: Match,
  }
  impl Store { pub async fn search_stored(&self, filter: &str) -> Result<Vec<StoredFinding>>; }
  ```
- **`search_stored`:**
  - uses the same `FilterPlan` as `search_findings`, selecting `type::string(id) AS id, * OMIT id FROM finding`;
  - sorts worst first, as `search_findings` does: stable, with unrated findings last.
- **`write_file`:** bind each match with a `redacted` field added. Use a `#[derive(Serialize)] struct Row<'a> { #[serde(flatten)] m: &'a Match, redacted: bool }`.

- [ ] **Step 1: Write the failing tests** (in `exfil-store`'s tests module)

```rust
#[tokio::test]
async fn write_file_records_whether_snippets_were_redacted() {
    // write_file once with redacted: true (file a) and once with false (file b)
    let rows = store.search_stored("").await.unwrap();
    let by_path = |p: &str| rows.iter().find(|r| r.m.path == p).unwrap();
    assert!(by_path("a.env").redacted);
    assert!(!by_path("b.env").redacted);
    assert!(by_path("a.env").id.starts_with("finding:"));
    // The id is one get_record accepts.
    assert!(store.get_record(&by_path("a.env").id).await.unwrap().is_some());
}

#[tokio::test]
async fn old_rows_without_the_flag_are_withheld() {
    // add_finding writes no `redacted` field, like every row before this change.
    store.add_finding(&m, "aaa").await.unwrap();
    let rows = store.search_stored("").await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].redacted);
}

#[tokio::test]
async fn search_stored_is_worst_first() {
    // a low finding stored before a critical one; search_stored lists the critical one first
}
```
In `exfil-scan`, add `pipeline_records_its_snippet_policy`:
- `pipeline_with_rules(vec![], "", "", ShowSecrets, None)` gives `.policy() == ShowSecrets`;
- `Redact` gives `Redact`.

- [ ] **Step 2: Run the tests and watch them fail**

Run: `cargo test -p exfil-store stored ; cargo test -p exfil-scan pipeline_records`
Expected: compile errors. `search_stored`, `FileWrite::redacted` and `policy()` do not exist yet.

- [ ] **Step 3: Implement the interfaces, and pass the flag through the engine**

Every existing `FileWrite { .. }` literal gains `redacted`: the engine's literal and the store's own tests.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-store && cargo test -p exfil-scan && cargo test -p exfil-engine`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(store): record whether each finding's snippet was redacted`

---

### Task 2: Findings carry KEV and EPSS as fields

**Files:**
- Modify: `crates/exfil-core/src/lib.rs`. Add the two structs below, and two fields on `Match`.
- Modify: `crates/exfil-scan/src/vuln/scanner.rs`. Fill the fields where `exploit_note` reads KEV and EPSS today.
- Modify: every other `Match { … }` literal in the workspace (about 52; the compiler lists them). Each gains `known_exploited: None, epss: None`.

**Interfaces:**
- Produces in exfil-core:
  ```rust
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct KnownExploited { pub since: String, pub ransomware: bool } // since = KEV date_added, YYYY-MM-DD
  #[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
  pub struct EpssScore { pub score: f32, pub percentile: f32 }          // both 0..=1
  // on Match, both `#[serde(default, skip_serializing_if = "Option::is_none")]`:
  pub known_exploited: Option<KnownExploited>,
  pub epss: Option<EpssScore>,
  ```
- In `scanner.rs`, factor the CVE choice out of `exploit_note` into `fn exploit_cves<'g>(g: &'g Group<'_>) -> Vec<&'g str>`, and add `fn exploit(&self, g: &Group<'_>) -> (Option<KnownExploited>, Option<EpssScore>)`.
  - It uses the same rule `exploit_note` uses: the group's own CVE, and other ids only when it has none.
  - EPSS takes the highest score.
  - `exploit_note` keeps rendering the note from these values, so snippet text is unchanged.

- [ ] **Step 1: Write the failing tests** (in `scanner.rs` tests, beside `kev_marks_only_the_finding_for_its_own_cve`)

```rust
#[test]
fn kev_and_epss_are_fields_on_the_finding() {
    // same fixture as kev_marks_only_the_finding_for_its_own_cve (with_kev on CVE-2020-8203)
    // plus an EPSS entry for CVE-2020-8203 with score 0.94, percentile 0.97
    let hit = /* the CVE-2020-8203 finding */;
    assert_eq!(hit.known_exploited.as_ref().map(|k| k.since.as_str()), Some(/* fixture date_added */));
    assert_eq!(hit.epss, Some(EpssScore { score: 0.94, percentile: 0.97 }));
    let other = /* a finding for a CVE KEV does not list */;
    assert!(other.known_exploited.is_none());
}
```
In exfil-core, add `old_match_json_without_the_fields_still_reads`:
- a `Match` deserialized from JSON with no `known_exploited` and no `epss` has both set to `None`;
- serializing it back writes neither key.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-core old_match ; cargo test -p exfil-scan kev_and_epss`
Expected: compile errors. The fields do not exist yet.

- [ ] **Step 3: Add the fields, fill them in `vuln/scanner.rs`, and add `known_exploited: None, epss: None` to every other literal**

To find the literals, run `cargo build --workspace --all-targets 2>&1 | grep "missing fields"`.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-core && cargo test -p exfil-scan`
Expected: PASS. Snippet texts are unchanged, so the existing EPSS and KEV tests still pass.

- [ ] **Step 5: Commit** `feat(vuln): record KEV and EPSS on each finding, not only in its snippet`

---

### Task 3: Typed results, output schemas, `get`, and withholding

**Files:**
- Modify: `crates/exfil-mcp/Cargo.toml`. Add `schemars = "1"` (runtime) and `jsonschema = { version = "*latest*", default-features = false }` (dev); pick the latest version that resolves.
- Create: `crates/exfil-mcp/src/output.rs`, holding:
  - the result structs;
  - `WITHHELD`;
  - `withhold_value(&mut Value)`;
  - `fn withheld_snippet(s: &StoredFinding) -> String`;
  - `pub fn schema_for<T: JsonSchema>() -> Value`, which inlines subschemas and wraps the result in `oneOf` with the error.
- Modify: `crates/exfil-mcp/src/tools.rs`:
  - add `ToolOutput`;
  - `dispatch` returns `Result<ToolOutput, ToolError>`;
  - `definitions()` adds `outputSchema` for typed tools;
  - add `fn output_schema(tool: &str) -> Option<Value>`.
- Modify: `crates/exfil-mcp/src/lib.rs` (`call_tool`). A typed output becomes `{content: [text = JSON], structuredContent}`.
- Modify: `crates/exfil-mcp/src/ops.rs`:
  - `get` returns `GetResult`;
  - `neighbors` and `export` run `withhold_value` on their JSON before serializing it.
  - These two stay text for now.

**Interfaces:**
- Produces:
  ```rust
  // tools.rs
  pub enum ToolOutput { Text(String), Data(serde_json::Value) }
  // output.rs
  pub const WITHHELD: &str = "[withheld: stored unredacted by --show-secrets]";
  /// Replace `snippet` in every finding-shaped object (has "rule" and "snippet") whose "redacted" is not true.
  pub fn withhold_value(v: &mut Value);
  pub fn schema_for<T: JsonSchema>() -> Value;
  #[derive(Serialize, JsonSchema)] pub struct GetResult { pub id: String, pub record: Value }
  ```
- **`schema_for::<T>()`:**
  - generate with `schemars::generate::SchemaSettings::draft2020_12().with(|s| s.inline_subschemas = true)`;
  - strip `$schema`, `title` and `$defs` from the root;
  - return `{"type": "object", "oneOf": [<T's schema>, ERROR_SCHEMA]}`.
  - `ERROR_SCHEMA` is `{"type": "object", "required": ["error"], "properties": {"error": {"type": "object", "required": ["kind", "message"], "properties": {"kind": {"enum": ["invalid_argument", "not_found", "not_ready", "network", "failed"]}, "message": {"type": "string"}, "field": {"type": "string"}, "hint": {"type": "string"}}}}}`.
  - Give each success struct `#[schemars(deny_unknown_fields)]`, or set `additionalProperties: false`, so that `{error}` cannot also match the success branch.
- **`get`:**
  - a missing record is `ToolError::new(ErrorKind::NotFound, "no record <id>")`;
  - otherwise `GetResult { id, record }`, with `withhold_value` applied to `record`.
- **Test helper**, in `lib.rs` tests: `fn assert_conforms(tool: &str, structured: &Value)`. It compiles the tool's `outputSchema` from `definitions()` with `jsonschema` and asserts that the value is valid.

- [ ] **Step 1: Write the failing tests** (in `lib.rs` tests)

```rust
#[tokio::test]
async fn get_is_typed_and_conforms() {
    let (ctx, base) = ctx_with_finding().await;
    let id = /* first id from Store::search_stored("") on ctx.store_dir, then drop the store */;
    let r = call(&ctx, "get", json!({"id": id})).await;
    let sc = &r["result"]["structuredContent"];
    assert_eq!(sc["id"], json!(id));
    assert_eq!(sc["record"]["rule"], "aws-key");
    // The seeded finding came through add_finding, so it is withheld (Ruling 3).
    assert_eq!(sc["record"]["snippet"], WITHHELD);
    let text: Value = serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(&text, sc);
    assert_conforms("get", sc);
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn missing_record_is_not_found_and_conforms() {
    let (ctx, base) = ctx_with_finding().await;
    let r = call(&ctx, "get", json!({"id": "finding:nope"})).await;
    assert_eq!(r["result"]["structuredContent"]["error"]["kind"], "not_found");
    assert_conforms("get", &r["result"]["structuredContent"]);
    let _ = std::fs::remove_dir_all(&base);
}
```
In `output.rs` tests, add:
- `withhold_value_replaces_only_unredacted_findings`, which checks that:
  - `{"rule": "r", "snippet": "s", "redacted": true}` is unchanged;
  - `{"rule": "r", "snippet": "s"}` and `{"rule": "r", "snippet": "s", "redacted": false}` get `WITHHELD`;
  - nested arrays and objects (an export's `tables.finding[]`, a neighbor's `data`) are reached;
  - an object without `rule` is untouched;
- `schema_for_has_an_object_root_and_no_refs`, which checks that `schema_for::<GetResult>()` has `type == "object"`, a `oneOf` of length 2, and no `"$ref"` anywhere in its text.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-mcp`
Expected: compile errors. `output.rs`, `WITHHELD` and `assert_conforms` do not exist yet.

- [ ] **Step 3: Implement the interfaces**

`definitions()` adds `"outputSchema": output_schema(name)` only for tools that have one. In this task that is only `get`; later tasks add theirs to `output_schema`.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp && cargo test -p exfil-cli --test e2e mcp_ && cargo test -p exfil-cli --test cli mcp_`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(mcp): typed results with output schemas; get returns {id, record}; withhold unredacted snippets`

---

### Task 4: `search` with ids, paging and withholding

**Files:**
- Modify: `crates/exfil-mcp/src/output.rs`. Add `SearchResult` and `Finding`.
- Modify: `crates/exfil-mcp/src/ops.rs` (`search`).
- Modify: `crates/exfil-mcp/src/tools.rs`. Add `search` `limit` and `cursor` params, and register `search` in `output_schema`.
- Modify: tests that read `search` text:
  - `lib.rs`: `tools_call_search_and_graph` and `scan_tool_walks_a_tree_into_the_store`;
  - `exfil-cli/tests`: the `aws-access-key-id` checks.
  - Those still pass on the JSON text if the rule name is in it, so change only what fails.

**Interfaces:**
- Consumes: `Store::search_stored` (Task 1), `Match.known_exploited/epss` (Task 2), and `ToolOutput::Data`/`schema_for`/`WITHHELD` (Task 3).
- Produces:
  ```rust
  #[derive(Serialize, JsonSchema)] pub struct KnownExploitedOut { pub since: String, pub ransomware: bool }
  #[derive(Serialize, JsonSchema)] pub struct EpssOut { pub score: f32, pub percentile: f32 }
  #[derive(Serialize, JsonSchema)] pub struct Finding {
      pub id: String, pub rule: String,
      #[serde(skip_serializing_if = "Option::is_none")] pub severity: Option<String>, // lowercase word
      #[serde(skip_serializing_if = "Option::is_none")] pub cwe: Option<String>,
      #[serde(skip_serializing_if = "Option::is_none")] pub cve: Option<String>,
      #[serde(skip_serializing_if = "Option::is_none")] pub known_exploited: Option<KnownExploitedOut>,
      #[serde(skip_serializing_if = "Option::is_none")] pub epss: Option<EpssOut>,
      pub path: String, pub line: u32, pub col: u32, pub snippet: String,
  }
  #[derive(Serialize, JsonSchema)] pub struct SearchResult {
      pub findings: Vec<Finding>, pub total: u64, pub returned: u64,
      #[serde(skip_serializing_if = "Option::is_none")] pub next_cursor: Option<String>,
  }
  impl From<&StoredFinding> for Finding // snippet = WITHHELD unless redacted
  pub fn encode_cursor(offset: usize, query: &str) -> String;
  pub fn decode_cursor(cursor: &str, query: &str) -> Result<usize, ToolError>; // invalid_argument, field "cursor"
  pub async fn search(ctx: &Ctx, query: &str, limit: usize, cursor: Option<&str>) -> Result<SearchResult, ToolError>;
  ```
- **The params:**
  - `Param::integer("limit", "findings per page").default(DefaultValue::Int(50)).range(Some(1.0), Some(500.0))`;
  - `Param::string("cursor", "next_cursor from the previous page of the same query")`.
- **`next_cursor`** is `Some(encode_cursor(offset + returned, query))` only when `offset + returned < total`.

- [ ] **Step 1: Write the failing tests** (in `lib.rs` tests, seeding several findings in a helper `ctx_with_findings(n)`)

```rust
#[tokio::test]
async fn search_is_typed_paged_and_round_trips_to_get() {
    // 3 findings, limit 2
    let p1 = call(&ctx, "search", json!({"query": "", "limit": 2})).await;
    let sc = &p1["result"]["structuredContent"];
    assert_eq!((sc["total"].clone(), sc["returned"].clone()), (json!(3), json!(2)));
    assert_conforms("search", sc);
    let cursor = sc["next_cursor"].as_str().unwrap();
    let p2 = call(&ctx, "search", json!({"query": "", "limit": 2, "cursor": cursor})).await;
    let sc2 = &p2["result"]["structuredContent"];
    assert_eq!(sc2["returned"], json!(1));
    assert!(sc2.get("next_cursor").is_none());
    let id = sc["findings"][0]["id"].as_str().unwrap();
    let got = call(&ctx, "get", json!({"id": id})).await;
    assert_eq!(got["result"]["structuredContent"]["id"], json!(id));
}

#[tokio::test]
async fn paging_edges() {
    // limit == total → no next_cursor; encode_cursor(10, "") with 3 findings → findings [], returned 0, total 3
}

#[tokio::test]
async fn bad_cursor_is_invalid_argument() {
    for c in ["zz", "abc", &encode_cursor(0, "rule=aws")] {
        let r = call(&ctx, "search", json!({"query": "", "cursor": c})).await;
        assert_eq!(r["result"]["structuredContent"]["error"]["field"], "cursor", "{c}");
    }
}
```
Also add `search_withholds_unredacted_and_shows_redacted`. It writes one finding through `write_file` with `redacted: true` and one with `false`. The first keeps its snippet; the second shows `WITHHELD`.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-mcp search`
Expected: FAIL. `structuredContent` is null, and `limit` is rejected as an unknown argument.

- [ ] **Step 3: Implement it, and update any text assertions on `search` that break**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp && cargo test -p exfil-cli --test e2e mcp_ && cargo test -p exfil-cli --test cli mcp_`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(mcp): search returns typed findings with ids, KEV/EPSS fields and paging`

---

### Task 5: `stats`, `analyze`, `rules`, `cwe` and `datasets`, typed

**Files:**
- Modify: `crates/exfil-mcp/src/output.rs` (the structs below), `ops.rs` (the five ops) and `tools.rs`:
  - register each in `output_schema`;
  - add the `rules` `limit` param: default 100, range 1–1000.
- Modify: the existing `lib.rs` tests that read these tools' text (`read_only_tools_over_the_wider_surface`, `tools_call_analyze_renders_report`). Update them to read `structuredContent`.

**Interfaces:**
- Consumes: Tasks 1 and 3.
- Produces:
  ```rust
  #[derive(Serialize, JsonSchema, Default)] pub struct BySeverity { pub critical: u64, pub high: u64, pub medium: u64, pub low: u64, pub info: u64, pub unrated: u64 }
  #[derive(Serialize, JsonSchema)] pub struct StatsResult { pub files: u64, pub scans: u64, pub findings: u64, pub by_severity: BySeverity, pub events: BTreeMap<String, u64> }
  #[derive(Serialize, JsonSchema)] pub struct AnalyzeResult { pub format: String, pub report: Value } // object for json/sarif, string otherwise
  #[derive(Serialize, JsonSchema)] pub struct RuleOut { pub name: String, pub dataset: String,
      #[serde(skip_serializing_if = "Option::is_none")] pub severity: Option<String>,
      #[serde(skip_serializing_if = "Option::is_none")] pub cwe: Option<String>, pub description: String }
  #[derive(Serialize, JsonSchema)] pub struct RulesResult { pub rules: Vec<RuleOut>, pub total: u64, pub returned: u64 }
  #[derive(Serialize, JsonSchema)] pub struct CweResult { pub id: String, pub name: String, pub abstraction: String, pub status: String, pub description: String }
  #[derive(Serialize, JsonSchema)] pub struct DatasetOut { pub name: String, pub rules: u64 }
  #[derive(Serialize, JsonSchema)] pub struct DatasetsResult { pub datasets: Vec<DatasetOut> }
  impl BySeverity { pub fn count<'a>(severities: impl IntoIterator<Item = Option<Severity>>) -> Self; } // Task 6 reuses it
  ```
- **`analyze`:**
  - Build the `Analysis` from `search_stored`, with each unredacted snippet replaced by `WITHHELD` before rendering.
  - `report` is `serde_json::from_slice` of the output for `json` and `sarif`, and a string for the other formats.
  - The schema gives `report` no type constraint.
- **`rules`:**
  - Use the existing filter test.
  - `total` counts the matches; `returned` is at most `limit`.
  - `dataset` follows Ruling 5.
- **`cwe`:**
  - A missing id is `ErrorKind::NotFound`, with message `no <id> in the local CWE catalog` and `hint` `call pull with reference "mitre://cwe"`.
  - When the catalog itself holds no CWE entries at all (`cwe_catalog()` is empty), the kind is `not_ready`, with the same hint.
- **`datasets`:** an empty list is `{datasets: []}`, not an error.

- [ ] **Step 1: Write the failing tests** (in `lib.rs` tests)

| Test | Asserts |
|---|---|
| `stats_is_typed` | `findings == 1`, `by_severity.high == 1`, `files == 1`; conforms. |
| `analyze_report_is_an_object_for_json_and_sarif` | For `json` and `sarif`, `report.is_object()`. For `text`, `report.is_string()` and contains `"risk score"`. All three conform. |
| `rules_are_typed_and_limited` | `{"filter": "aws"}` lists a rule named `aws-access-key-id` with `dataset == "builtin"`. `{"limit": 1}` has `returned == 1` and `total > 1`. Both conform. |
| `cwe_missing_is_not_ready_with_a_hint` | The test catalog is empty, so `{"id": "798"}` gives `kind == "not_ready"`, and the hint contains `mitre://cwe`. It conforms. |
| `datasets_empty_is_an_empty_list` | `{datasets: []}`; conforms. |

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-mcp`
Expected: FAIL. `structuredContent` is null for these tools.

- [ ] **Step 3: Implement the five ops and their schemas, and update the old text tests**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp && cargo test -p exfil-cli --test e2e mcp_ && cargo test -p exfil-cli --test cli mcp_`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(mcp): typed stats, analyze, rules, cwe and datasets`

---

### Task 6: Scan results as data

**Files:**
- Modify: `crates/exfil-engine/src/lib.rs`:
  - `Summary` gains `pub run: Option<String>`;
  - set it at each of the three `commit_scan` sites to the name recorded.
- Modify: `crates/exfil-engine/src/setup.rs`:
  - add `pub struct StaleData`, `pub fn stale_vuln_data(config) -> Vec<StaleData>` and `pub fn stale_threat_data(threat, max, now) -> Vec<StaleData>`;
  - `stale_vuln_warnings` and `stale_threat_warnings` become `.iter().map(StaleData::line)` over them, so their text stays byte-for-byte the same.
- Modify: `crates/exfil-mcp/src/output.rs` (the structs below) and `ops.rs` (`scan`). Register `scan` in `output_schema`.
- Modify: `lib.rs` `scan_tool_walks_a_tree_into_the_store` and `crates/exfil-cli/tests/e2e.rs` `mcp_scans_render_by_default_and_take_static`. Both read scan text; switch them to fields. `page(s)` is in a note's message, so `replies[1]` still contains it.

**Interfaces:**
- Produces:
  ```rust
  // exfil-engine setup.rs
  pub struct StaleData { pub dataset: String /* OSV ecosystem name, "KEV" or "EPSS" */, pub reference: String /* osv://all | cisa://kev | first://epss */, pub days: u64 }
  impl StaleData { pub fn line(&self) -> String; } // the exact warning text produced today
  // exfil-mcp output.rs
  #[derive(Serialize, JsonSchema)] pub struct Coverage { pub complete: bool, pub examined: u64, pub candidates: u64, pub percent: f64, pub ranking: String /* "probability" | "walk-order" */ }
  #[derive(Serialize, JsonSchema)] pub struct Warning { pub kind: String, pub message: String,
      #[serde(skip_serializing_if = "Option::is_none")] pub remedy: Option<String> }
  #[derive(Serialize, JsonSchema)] pub struct ScanResult {
      pub run: Option<String>, pub target: String, pub unit: String, pub mode: String,
      pub files: u64, pub unchanged: u64, pub matches: u64, pub unreadable: u64,
      pub by_severity: BySeverity, pub coverage: Coverage, pub warnings: Vec<Warning>,
      #[serde(skip_serializing_if = "Option::is_none")] pub next: Option<String>,
  }
  ```
- **Fields:**
  - **`coverage`:** `complete = summary.is_complete()`, `examined = candidates - skipped`, `percent = coverage() * 100`, and `ranking = "probability"` when a model ranked the walk.
  - **`target`:** the spec as given.
  - **`by_severity`:** counts this run's findings, from `search_stored("run=<run>")` when `run` is `Some`. With no run, every count is zero.
  - **`next`:** `search with query "run=<run>"` when `run` is `Some`.
- **Warning kinds, in this order:**

  | Kind | When | Message | `remedy` |
  |---|---|---|---|
  | `partial_coverage` | `summary.is_partial()` | Today's COVERAGE sentence | none |
  | `note` | One per `outcome.notes` line | The line | none |
  | `budget_ignored` | A budget was given and the target does not honor the plan | Today's sentence | none |
  | `vulnerability_data_missing` | `unchecked.lockfiles` is non-empty | `N lockfile(s) or package list(s) not checked (<ecosystems>)` | `call pull with reference "<updates[0]>"` when `updates` is non-empty, otherwise `unchecked.remedy()` |
  | `stale_data` | One per `StaleData` | `<dataset> vulnerability data is <days> days old` | `call pull with reference "<reference>"` |
  | `skipped_rules` | `built.skipped` is non-empty | `skipped N rule(s) with unsupported patterns` | none |

- [ ] **Step 1: Write the failing tests**

In `exfil-engine`'s `setup.rs` tests, add `stale_data_renders_the_same_warning_text`. It checks:
- `StaleData { dataset: "npm".into(), reference: "osv://all".into(), days: 9 }.line()` equals the exact string `stale_vuln_warnings` produced before;
- `stale_threat_data` for KEV yields `reference == "cisa://kev"`.

In the engine's tests, add `summary_names_its_run`: a local scan with `plan.name = "r1"` gives `summary.run == Some("r1")`.

In `lib.rs`, add `scan_is_typed_with_coverage_warnings_and_run`:
- scan a tree with `{"name": "t1"}`;
- assert `run == "t1"`, `coverage.complete == true`, `next == "search with query \"run=t1\""` and `by_severity.critical + by_severity.high >= 1`;
- assert it conforms.

Also add these two:
- `budgeted_scan_is_not_complete`: with `budget: "1"` (one file) over a tree of 3 files, `coverage.complete == false` and `warnings[].kind` contains `partial_coverage`.
- `scan_result_without_a_run_validates`: construct `ScanResult { run: None, next: None, .. }` directly, serialize it, and assert it conforms. This is Review Focus 5.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-engine stale_data ; cargo test -p exfil-engine summary_names ; cargo test -p exfil-mcp scan`
Expected: compile errors or FAIL.

- [ ] **Step 3: Implement the engine changes, then the typed `scan`, and update the two scan text tests**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-engine && cargo test -p exfil-mcp && cargo test -p exfil-cli`
Expected: PASS. The CLI's scan output is unchanged.

- [ ] **Step 5: Commit** `feat(mcp): scan returns its run, coverage and warnings as data`

---

### Task 7: The anti-goal test, instructions and end to end

**Files:**
- Modify: `crates/exfil-mcp/src/lib.rs`:
  - add the test `no_mcp_output_carries_an_unredacted_snippet`;
  - update `instructions()`.
- Modify: `crates/exfil-cli/tests/cli.rs`. In `mcp_legacy_and_modern_sessions`, the legacy session now reads `search`'s first `id` and calls `get` on it. This was Phase 1 deferred minor 7.

**Interfaces:**
- Consumes everything above.

- [ ] **Step 1: Write the failing tests**

**`no_mcp_output_carries_an_unredacted_snippet`:**
1. Seed through `write_file` with `redacted: false` a finding whose snippet is `"token=SEEDED-VALUE-123"`.
2. Call each of these: `search`, `get` (on its id), `graph`, `neighbors` (on its id and on its file), `export`, and `analyze` in every format (`text`, `json`, `markdown`, `junit` and `sarif`).
3. Assert that no reply, serialized whole, contains `SEEDED-VALUE-123`.
4. Assert that the `search` reply contains `WITHHELD`.

The value contains no secret-shaped string, so the fixture stays clean.

**Extend `instructions_cover_the_usual_flow`:**
- it must also contain `cursor`, `coverage`, `warnings` and `withheld`;
- `instructions_do_not_promise_what_phase_one_cannot_keep` is replaced by `instructions_state_the_withholding_rule`, which requires `--show-secrets` and `withheld`.

**In the e2e test:** after legacy `search`, read `structuredContent.findings[0].id`, call `get` on it in a second session, and assert `structuredContent.id` equals it.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-mcp instructions ; cargo test -p exfil-mcp no_mcp_output`
Expected: the instructions tests FAIL. The withholding test should already PASS, because Tasks 3–5 built the behaviour; this test pins it. Break it once to prove it can fail: temporarily skip `withhold_value` in `export`, watch the test fail, then restore it.

- [ ] **Step 3: Update `instructions()`, keeping it to at most 20 lines**

It now also covers:
- paging: pass `next_cursor` back as `cursor` with the same query;
- a scan's `coverage.complete` and `warnings[]`, each with its `remedy`;
- redaction: scans through this server are redacted, and snippets stored unredacted by a CLI `--show-secrets` scan are withheld. Secret values never appear in results (Ruling 9).

- [ ] **Step 4: Run the whole suite, clippy and fmt**

Run: `export CARGO_PROFILE_DEV_DEBUG=0; cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace 2>&1 | grep "^test result" | awk '{p+=$4;f+=$6} END {print p, f}'`
Expected: fmt and clippy are clean; `<704 + new> 0`.

- [ ] **Step 5: Commit** `feat(mcp): no output carries an unredacted snippet; instructions cover paging, coverage and withholding`
