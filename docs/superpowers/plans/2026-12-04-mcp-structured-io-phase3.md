# MCP structured I/O — Phase 3 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish the MCP work: give the remaining 28 tools typed results and published output schemas, add MCP resources and prompts, and document the whole MCP surface.

**Architecture:** This follows the pattern Phases 1 and 2 built in `crates/exfil-mcp`:
- each op returns a `Serialize + JsonSchema` struct from `output.rs`;
- `tools::dispatch` sends it as `ToolOutput::Data`;
- `tools::output_schema` publishes `schema_for::<T>()`.

When every tool is typed, `ToolOutput::Text` and `text_tool` are deleted. Resources and prompts get their own module, `resources.rs`, and `lib.rs` routes the new methods to it.

**Tech Stack:** Rust, serde, schemars 1, and jsonschema (dev). No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-04-mcp-structured-io-design.md`. Phase 3 covers section 3 (Phase 3 tools), section 6 (resources and prompts), section 7 (docs) and the Phases row "3".

**Builds on:**
- **Phase 1:** `ToolError`, `Param`/`validate`, and both protocol eras in `handle`.
- **Phase 2:**
  - from `output.rs`: `ToolOutput::Data`, `data()`, `schema_for`, `withhold_value`, `WITHHELD`, `RulesResult`, `GetResult` and `severity_word`;
  - the test helpers `assert_conforms`, `seed`, `first_id`, `ctx_with_finding` and `call` in `lib.rs`.

## Global Constraints

- **Typed results:** every typed result's text block is exactly the JSON of its `structuredContent`. `outputSchema` is `oneOf` success|error, with root `"type": "object"` and no `$ref`.
- **Withholding still applies:** a finding stored unredacted shows `"[withheld: stored unredacted by --show-secrets]"` in every result and resource. That includes `graph`, `neighbors` and `export` after their conversion here.
- **Errors:**
  - a missing record is `not_found`;
  - missing data or a missing model is `not_ready`, with `hint` naming the fixing call;
  - a bad argument value is `invalid_argument` with the argument as `field`.
- **Resource and prompt errors:**
  - an unknown resource URI, an unknown prompt, a missing prompt argument and a missing record behind a resource template each get JSON-RPC `-32602`;
  - never `-32002`, which 2026-07-28 forbids.
- **List and resource caching:** `resources/list`, `resources/templates/list` and `prompts/list` carry `ttlMs: 3600000` and `cacheScope: "public"`.
  - `resources/read` of `exfil://docs/query-syntax` or `exfil://rules` carries the same.
  - A finding or run read carries `ttlMs: 0` and `cacheScope: "private"`.
- **Capabilities** become `{tools: {}, resources: {}, prompts: {}}` in both `initialize` and `server/discover`.
- **Unchanged:** CLI output, and tool and argument names.
- **Local builds:** run `export CARGO_PROFILE_DEV_DEBUG=0`. Disk is critically low, so do not build in release mode, and check free space before the full suite.
- **Commits:**
  - use the repo's local git identity, and never pass `--author`;
  - no `Co-Authored-By` trailer;
  - no `noreply@anthropic.com`.

## Rulings made while planning

1. **`config` masks secrets.**
   - Its `contents` has the value of every `password`, `token` or `secret` key (TOML `key = "…"`, any table) replaced by `"••••"`.
   - Today the tool returns a `[database] password` in the clear. That breaks the anti-goal "a secret leaves the machine in a result", which the spec puts above every tool.
   - Cost if wrong: an agent cannot read back a password it never needed.
2. **Data-missing cases become errors, not successes that say so in prose:**
   - `train` with nothing to train on, or with one class only;
   - `model_score` and `model_get` with no model;
   - `model_eval` with nothing to measure;
   - `annotate_cwe` with no CWE catalog.

   Each is `not_ready` with a hint. Before, they returned a successful result with a sentence, which an agent cannot tell from success.
3. **"Nothing to remove" is a success with `changed: false`, not `not_found`.** This applies to `feed_rm`, `dataset_rm`, `run_remove`, `model_remove`, `plugin_remove` and `clean`. A removal that finds nothing has the state the caller wanted. Those tools are marked idempotent for this reason.
4. **`pull` is a success with `ok: false` per dataset** when one reference fails. Its result is per dataset, as the spec gives it. The whole call fails only when nothing could be attempted, and then the error is `not_ready` with the hint `pass reference, or add [[update]] entries to the config`.
5. **`plugin_set` and `plugin_remove` errors:**
   - an unknown setting is `invalid_argument` on `key`;
   - an invalid value is `invalid_argument` on `value`;
   - an unknown plugin is `invalid_argument` on `plugin`.
6. **The `exfil://finding/{id}` template takes the full record id** as `search` returns it (`finding:…`). A bare key is accepted and gets the `finding:` prefix added.
7. **`search` does not emit `resource_link`s.** The spec leaves this to the builder. `id` already round-trips through `get`, and links would double each page's size.
8. **The `check_dns` and `check_whois` results list the flagged domains** (`flagged: [domain]`), not just a count. The spec names "flagged domains".
9. **The `scan`-only "Rust notes" doc comments stay unchanged.** Docs change only in `docs/src/architecture/integrations.md`, plus the tool list in `docs/src/guide/commands.md` if it names a tool that no longer exists (it still lists `hmm_*`).

## Review Focus

1. **Withholding through the newly typed `graph`, `neighbors` and `export`, and through the `exfil://finding/{id}` resource.** A seeded unredacted value must never appear. Test: extend `no_mcp_output_carries_an_unredacted_snippet` (Task 5) to `resources/read` of the finding.
2. **`config` with a `[database]` password, and with a token in a plugin table.** The value never appears; the key and path do. Test: `config_masks_secrets` (Task 1).
3. **Removal tools called twice.** The second call is a success with `changed: false`, never an error. Test: `removals_are_idempotent` (Task 3).
4. **`resources/read` of a malformed or unknown URI**, for example `exfil://nope`, `exfil://finding/` or `http://x`: `-32602`, never a panic or `-32601`. Test: `bad_resource_uris_are_invalid_params` (Task 4).
5. **`prompts/get` with its required argument missing or empty:** `-32602` naming the argument. Test: `prompt_needs_its_argument` (Task 4).

---

### Task 1: Typed graph and catalog reads

**Tools:** `graph`, `neighbors`, `export`, `feeds`, `sources`, `config` and `plugin_settings`.

**Files:**
- Modify: `crates/exfil-mcp/src/output.rs` (the structs below), `ops.rs` (the seven ops) and `tools.rs` (dispatch and `output_schema` entries).
- Modify: the `lib.rs` tests that read these tools' text (`tools_call_search_and_graph` and `read_only_tools_over_the_wider_surface`).

**Interfaces:**
- Produces in `output.rs`:
  ```rust
  pub struct GraphNodeOut { pub id: String, pub kind: String, pub label: String }
  pub struct GraphEdgeOut { pub from: String, pub to: String, pub rel: String }
  pub struct GraphResult { pub nodes: Vec<GraphNodeOut>, pub edges: Vec<GraphEdgeOut> }
  pub struct NeighborOut { pub rel: String, pub outgoing: bool, pub id: String, pub kind: String, pub label: String, pub data: Value }
  pub struct NeighborsResult { pub id: String, pub neighbors: Vec<NeighborOut> }   // data withheld
  pub struct ExportResult { pub snapshot: Value }                                  // withheld
  pub struct FeedOut { pub name: String, pub url: String }
  pub struct FeedsResult { pub feeds: Vec<FeedOut> }
  pub struct SourceOut { pub name: String, pub schemes: String }
  pub struct SourcesResult { pub sources: Vec<SourceOut> }
  pub struct ConfigResult { pub path: String, pub contents: String }               // secrets masked (Ruling 1)
  pub struct SettingOut { pub key: String, pub value: String }
  pub struct PluginSettingsResult { pub plugin: String, pub settings: Vec<SettingOut> }
  pub fn mask_secrets(toml: &str) -> String;
  ```
  Every struct derives `Debug, Serialize, JsonSchema` and has `#[serde(deny_unknown_fields)]`, with a doc comment on each field, as in Phase 2.
- **`mask_secrets`** works line by line:
  - a line whose key, after trimming, is `password`, `token`, `secret`, or ends in `_password`, `_token` or `_secret`, followed by `=`, keeps `key = ` and replaces the value with `"••••"`;
  - every other line is unchanged.

- [ ] **Step 1: Write the failing tests** (in `lib.rs`; each also calls `assert_conforms`)

| Test | Asserts |
|---|---|
| `graph_neighbors_and_export_are_typed` | `graph` has `nodes[]` with a `kind == "finding"` node and an `in_file` edge. `neighbors` on `first_id` gives `id` equal to it, and `neighbors[0].kind == "file"`. `export` gives `snapshot.tables` as an object. All three conform. |
| `catalog_reads_are_typed` | `feeds.feeds` is an array; `sources.sources` contains `name == "builtin"`; `plugin_settings {"plugin": "web"}` has `plugin == "web"`. All conform. |
| `config_masks_secrets` | The test's `config.toml` gets `[database]\nendpoint = "ws://x"\npassword = "hunter2-db"\n[plugins.web]\napi_token = "tok-abc"`. The reply, serialized, contains neither `hunter2-db` nor `tok-abc`; it does contain `password = "••••"` and `path`. It conforms. |

Also add a unit test in `output.rs`, `mask_secrets_keeps_other_lines`: `endpoint = "x"` stays, and `  password="y"` becomes `  password = "••••"`.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-mcp`
Expected: FAIL or a compile error. `structuredContent` is null, and `mask_secrets` does not exist yet.

- [ ] **Step 3: Implement the structs and ops, move the seven dispatch arms out of `run`, and register their schemas**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp && cargo test -p exfil-cli --test e2e mcp_ && cargo test -p exfil-cli --test cli mcp_`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(mcp): typed graph, neighbors, export, feeds, sources, config and plugin settings`

---

### Task 2: Typed runs and the path model

**Tools:** `run_list`, `run_get`, `run_remove`, `train`, `model_score`, `model_eval`, `model_get`, `model_list` and `model_remove`.

**Files:**
- Modify: `output.rs`, `ops.rs` and `tools.rs`.

**Interfaces:**
- Produces:
  ```rust
  pub struct RunOut { pub name: String, pub root: String, pub host: String, pub started_at: u64, pub files: u64, pub matches: u64, pub ruleset: String }
  pub struct RunsResult { pub runs: Vec<RunOut> }
  pub struct RemoveResult { pub changed: bool, pub removed: u64, pub message: String }   // shared by every removal tool
  pub struct TrainResult { pub changed: bool, pub samples: u64, pub positives: u64, pub base_rate: f64, pub states: u64, pub tokens: u64, pub message: String }
  pub struct ComponentOut { pub token: String, pub log_odds: f64, pub unseen: bool }
  pub struct ScoreResult { pub path: String, pub model: String, pub score: f64, pub base_rate: f64, pub components: Vec<ComponentOut> }
  pub struct EvalPointOut { pub budget: f64, pub model: f64, pub baseline: f64, pub random: f64, pub lift: f64 }
  pub struct EvalResult { pub train: u64, pub test: u64, pub test_positives: u64, pub points: Vec<EvalPointOut>,
      pub mean_lift: f64, pub brier: f64, pub ece: f64, pub calibrated: bool,
      pub verdict: String /* "not_beating_random" | "baseline_as_good" | "beats_both" */, pub message: String }
  pub struct ModelResult { pub kind: String, pub observations: u64, pub base_rate: f64, pub ruleset: String, pub stale: bool,
      #[serde(skip_serializing_if = "Option::is_none")] pub current_ruleset: Option<String>,   // present when stale
      #[serde(skip_serializing_if = "Option::is_none")] pub states: Option<u64>,
      #[serde(skip_serializing_if = "Option::is_none")] pub vocabulary: Option<u64>,
      #[serde(skip_serializing_if = "Option::is_none")] pub calibrated: Option<bool>,
      #[serde(skip_serializing_if = "Option::is_none")] pub directories: Option<u64> }
  pub struct ModelsResult { pub models: Vec<String> }
  ```
- **The fields:**
  - `run_get` returns a `RunOut`; a missing run is `not_found`.
  - In `EvalResult`, `verdict` and `message` carry today's VERDICT branches: the code is the condition and `message` is today's sentence.
- **`not_ready` cases** (Ruling 2):

  | Tool and case | Hint |
  |---|---|
  | `train`, no samples | `call scan first` |
  | `train`, one class | `scan a target that has findings and files without them` |
  | `model_score`, no model | `call train first` |
  | `model_get`, no model | `call train first` |
  | `model_eval`, no samples | `call scan first` |
  | `model_eval`, no split | `call scan first` |

- [ ] **Step 1: Write the failing tests** (in `lib.rs`; each typed success also calls `assert_conforms`)

| Test | Asserts |
|---|---|
| `runs_are_typed` | After an MCP `scan` named `"r1"`, `run_list.runs` contains `name == "r1"` and `run_get {"name": "r1"}` gives `name == "r1"`. `run_get {"name": "nope"}` is `not_found` and conforms. |
| `model_tools_say_not_ready_without_data` | On `ctx_with_finding` (one file, all positive), `train` is `not_ready` and its hint is non-empty. `model_get` is `not_ready` with hint `call train first`. All conform. |
| `model_list_is_a_typed_list` | `models` is an array; conforms. |

Use the existing fixtures that train a model, if the crate has them, to check `TrainResult`, `ScoreResult`, `EvalResult` and `ModelResult` in a success case: scan a tree with both findings and clean files, then `train`, `model_get` and `model_score`, each conforming. Training reads the shared user catalog for the ruleset only; `upsert_path_model` writes the model into that catalog. So run the success path with `"name"` set, and `model_remove` the `default` model at the end. Note this in the ledger.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-mcp`
Expected: FAIL.

- [ ] **Step 3: Implement and register**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(mcp): typed runs and path-model tools; missing data is not_ready`

---

### Task 3: Typed catalog maintenance, post-scan passes and store maintenance

**Tools:** `pull`, `feed_add`, `feed_rm`, `dataset_rm`, `plugin_set`, `plugin_remove`, `normalize`, `annotate_cwe`, `check_dns`, `check_whois`, `gc` and `clean`.

**Files:**
- Modify: `output.rs`, `ops.rs` and `tools.rs`.
- Delete from `tools.rs`: `ToolOutput::Text`, `text_tool` and `run`.
- Modify: `lib.rs` `call_tool`, which drops its `Text` arm.
- Modify: the tests that read these tools' text:
  - in `lib.rs`: `normalize_then_gc_then_clean`;
  - in `exfil-cli/tests/e2e.rs`: `mcp_plugin_settings_validate_and_can_be_undone` and `mcp_scans_render_by_default_and_take_static`'s `pull` reply.

**Interfaces:**
- Consumes: `RemoveResult` (Task 2).
- Produces:
  ```rust
  pub struct PulledOut { pub reference: String, pub ok: bool, pub message: String }
  pub struct PullResult { pub datasets: Vec<PulledOut> }
  pub struct ChangeResult { pub changed: bool, pub message: String }          // feed_add, plugin_set
  pub struct CountResult { pub changed: bool, pub count: u64, pub message: String } // normalize, annotate_cwe
  pub struct FlaggedResult { pub flagged: Vec<String>, pub message: String }  // check_dns, check_whois
  pub struct GcResult { pub changed: bool, pub scans: u64, pub files: u64, pub findings: u64 }
  ```
- **Removal tools** (`feed_rm`, `dataset_rm`, `plugin_remove` and `clean`) return `RemoveResult`. With nothing to remove, the result is `changed: false` and `removed: 0` (Ruling 3). For `clean`, `removed` is 1 when the store existed.
- **`pull`:**
  - each reference gives one `PulledOut`;
  - a built-in dataset contributes its `datasets::Outcome`s directly (`reference`, `ok`, `line` → `message`);
  - a failure is `ok: false` with its error text;
  - with no reference and no `[[update]]`, it is `not_ready` (Ruling 4).
- **`plugin_set` and `plugin_remove`:** their errors follow Ruling 5.
- **`ChangeResult.message`** for `plugin_set` is `<plugin>.<key> = <normalized>`, as today.

- [ ] **Step 1: Write the failing tests** (in `lib.rs`; each conforms)

| Test | Asserts |
|---|---|
| `removals_are_idempotent` | `feed_add {"name": "f", "url": "https://x"}` gives `changed == true`. `feed_rm {"name": "f"}` twice gives `changed == true` and then `changed == false`, with no `isError`. `clean` twice gives `removed == 1` and then `removed == 0`. This test must clean up the feed in the shared catalog, which it does by removing it. |
| `plugin_set_names_the_bad_argument` | `{"plugin": "web", "key": "nope", "value": "1"}` gives field `key`. `{"plugin": "web", "key": "max-pages", "value": "99999"}` gives field `value`, with a message containing `out of range`. `plugin_remove {"plugin": "nope"}` gives field `plugin`. |
| `passes_report_counts` | `normalize` gives `count == 1`. `gc` gives `GcResult` and conforms. |
| `pull_reports_per_dataset` | `{"reference": "browser://firefox"}` gives `datasets[0].ok == false` with a message containing `browser://chrome`. It is not `isError`. |
| `every_tool_publishes_an_output_schema` | Every entry of `definitions()` has an `outputSchema` object whose `type` is `"object"`: 36 of 36. |

Update `e2e.rs`:
- `mcp_plugin_settings_validate_and_can_be_undone` asserts `out of range` within the error text. Keep that, and also check `"field":"value"`.
- The `removed` reply now has `changed: true`.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-mcp`
Expected: FAIL.

- [ ] **Step 3: Implement it, then delete the text path**

Implement and register the twelve tools. Then delete `ToolOutput::Text`, `text_tool`, `run`, and the now-unused `json`/`withheld_json` helpers if nothing calls them.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp && cargo test -p exfil-cli`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(mcp): every tool returns typed data with a published output schema`

---

### Task 4: Resources and prompts

**Files:**
- Create: `crates/exfil-mcp/src/resources.rs`, holding:
  - the query-syntax markdown;
  - the list, template and prompt definitions;
  - `read(ctx, uri)`;
  - `get_prompt(name, args)`.
- Modify: `crates/exfil-mcp/src/lib.rs`:
  - route `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list` and `prompts/get`;
  - `capabilities()` adds `resources: {}` and `prompts: {}`.

**Interfaces:**
- Consumes: `ops::rules` with `usize::MAX` as the limit, `ops::get` and `ops::run_get` (Tasks 1–2), and `RpcError`/`INVALID_PARAMS` in `lib.rs`. Make `RpcError` `pub(crate)`.
- Produces:
  ```rust
  pub const QUERY_SYNTAX: &str;                       // markdown: grammar, fields (rule, cwe, severity, path, run), examples
  pub fn list() -> Value;                             // {resources: [...], ttlMs, cacheScope: "public"}
  pub fn templates() -> Value;                        // {resourceTemplates: [...], ttlMs, cacheScope: "public"}
  pub async fn read(ctx: &Ctx, uri: &str) -> Result<Value, RpcError>;  // {contents: [{uri, mimeType, text}], ttlMs, cacheScope}
  pub fn prompts() -> Value;                          // {prompts: [...], ttlMs, cacheScope: "public"}
  pub fn get_prompt(name: &str, args: &Value) -> Result<Value, RpcError>; // {description, messages: [{role: "user", content: {type: "text", text}}]}
  ```
- **Resources:**

  | URI | name | mimeType | `text` |
  |---|---|---|---|
  | `exfil://docs/query-syntax` | `query-syntax` | `text/markdown` | `QUERY_SYNTAX` |
  | `exfil://rules` | `rules` | `application/json` | The JSON of `RulesResult` with no filter and no limit |

  Templates:
  - `exfil://finding/{id}`, mime `application/json`: the text is the JSON of `GetResult`, withheld (Ruling 6).
  - `exfil://run/{name}`, mime `application/json`: the text is the JSON of `RunOut`.
- **Read errors:** a missing finding or run, or any other URI, is `-32602` with message `unknown resource <uri>`.
- **Prompts:**
  - `triage`, with argument `{name: "target", required: true}`. Its text tells the agent to:
    1. call `scan` on the target;
    2. read `coverage` and `warnings`, and act on each `remedy`;
    3. page `search` with `query "run=<run>"`, worst first;
    4. call out `known_exploited` findings first, then high `epss`;
    5. propose fixes in that order;
    6. say plainly if coverage was incomplete or data was missing.
  - `explain_finding`, with argument `{name: "id", required: true}`. Its text tells the agent to `get` the finding and its `neighbors`, then explain the risk, the CWE (calling `cwe`), and the concrete fix.
  - The argument's value is interpolated into the text.
- **Prompt errors:** a missing or empty argument is `-32602` with the message `missing required argument "<name>"`. An unknown prompt is `-32602`.

- [ ] **Step 1: Write the failing tests** (in `lib.rs`, using `rpc`)

| Test | Asserts |
|---|---|
| `resources_are_listed_and_readable` | `resources/list` names both URIs and has `cacheScope == "public"`. `resources/templates/list` has both `uriTemplate`s. Reading `exfil://docs/query-syntax` gives text containing `run=`. Reading `exfil://rules` gives text that parses to an object with `rules[]`. Reading `exfil://finding/<first_id>` gives text that parses with `record.rule == "aws-key"`, `ttlMs == 0` and `cacheScope == "private"`. |
| `bad_resource_uris_are_invalid_params` | `exfil://nope`, `exfil://finding/`, `exfil://finding/finding:nope`, `exfil://run/nope` and `http://x` each give `error.code == -32602`. |
| `prompts_are_listed_and_filled` | `prompts/list` names `triage` and `explain_finding`. `prompts/get {"name": "triage", "arguments": {"target": "/srv/app"}}` has `messages[0].content.text` containing `/srv/app`, `scan` and `known_exploited`. |
| `prompt_needs_its_argument` | `triage` with `{}`, or with `{"target": ""}`, gives `-32602`, and the message contains `target`. An unknown prompt gives `-32602`. |
| `capabilities_advertise_resources_and_prompts` | `initialize` and `server/discover` both have `capabilities.resources` and `capabilities.prompts` as objects. |

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo test -p exfil-mcp`
Expected: FAIL. Each new method is still `-32601`.

- [ ] **Step 3: Implement `resources.rs` and the routing**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p exfil-mcp`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(mcp): resources (query syntax, rules, findings, runs) and prompts (triage, explain_finding)`

---

### Task 5: The withholding sweep, end to end, and docs

**Files:**
- Modify: `crates/exfil-mcp/src/lib.rs`. Extend `no_mcp_output_carries_an_unredacted_snippet` with `resources/read exfil://finding/<id>`. It already calls `graph`, `neighbors` and `export`, which are now typed.
- Modify: `crates/exfil-cli/tests/cli.rs` `mcp_legacy_and_modern_sessions`. In the modern session, add `resources/read exfil://docs/query-syntax` and `prompts/get triage`, both with `_meta`.
- Modify: `docs/src/architecture/integrations.md`, the MCP section. Replace "The 30 tools" and "Two error layers" with:
  - **Protocol eras:** legacy `initialize` (versions) and stateless 2026-07-28 (`server/discover`, `_meta`, `-32022`).
  - **Tools:** a table of all 36, with each tool's title, access tag and annotations (readOnly, destructive, idempotent, openWorld). Generate it from `definitions()` once, and paste it.
  - **Results:** the text block mirrors `structuredContent`, and `outputSchema` is `oneOf` success|error. Include example output for `search` and `scan`, taken from a real run on the e2e fixture.
  - **Errors:** the five kinds, `invalid_argument`'s `field`, and the JSON-RPC codes table from the spec.
  - **Withholding:** what `--show-secrets` findings look like over MCP.
  - **Instructions, resources and prompts.**
- Modify: `docs/src/guide/commands.md`. Its MCP tool list must name the current tools (it names `hmm_*`, which were renamed `train`/`model_*`).

- [ ] **Step 1: Write the failing tests**

- Run the extended withholding test. It should pass, because Tasks 1 and 4 built withholding into those paths; this test pins it. Break it once to prove it can fail: temporarily drop `withhold_value` in `resources::read`, watch the test fail, then restore it.
- In the e2e modern session, assert that the resource text contains `run=` and that the prompt text contains `scan`.

- [ ] **Step 2: Write the docs, then check every tool name the docs mention against `definitions()`**

Run `grep -o '`[a-z_]*`' docs/src/architecture/integrations.md` and compare by eye, or with a short script, against the 36 names.

- [ ] **Step 3: Run the whole suite, clippy and fmt** (check `df -h .` first; stop and tell the user if under 1 GB)

Run: `export CARGO_PROFILE_DEV_DEBUG=0; cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace 2>&1 | grep "^test result" | awk '{p+=$4;f+=$6} END {print p, f}'`
Expected: fmt and clippy are clean, and the result is `<731 + new> 0`.

- [ ] **Step 4: Commit** `docs(mcp): protocol eras, typed results, errors, resources and prompts; e2e covers them`
