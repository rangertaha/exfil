# MCP: structured input, output and context for AI agents — design

Status: draft for approval · 2026-12-04

## Intent

`exfil mcp` should be easy for **any** AI agent to drive correctly on the first
try: it should know what each tool takes, what it returns, what it will change,
and how the tools fit together, without parsing prose or guessing. This is part
of making exfil a drop-in replacement for Trivy and Snyk, which agents
increasingly call through MCP rather than a shell.

## What exists today

`crates/exfil-mcp`, about 1,800 lines, written by hand: `lib.rs` is the
JSON-RPC protocol, `tools.rs` the catalog of 36 tools with their dispatch, and
`ops.rs` what each tool runs.

- **Protocol:** `2024-11-05`. Only `initialize`, `tools/list` and `tools/call`
  are handled. An unknown method is answered with `-32603`; the spec says
  `-32601`. There is no `ping`.
- **Output:** every tool returns one `String`, sent as a single text block.
  Most of it is human-formatted:
  - `search` gives `path:line:col [rule] snippet`. It has no finding id, so the
    agent cannot follow up with `get`, and no severity, CWE or CVE. It has no
    limit, so one call can return thousands of lines.
  - `scan` gives a summary paragraph with warnings (partial coverage, missing
    vulnerability data, stale data) mixed into the prose.
  - `graph`, `neighbors`, `get` and `export` already return JSON text.
- **Input:** each parameter is a `(name, type, description)` tuple. Nothing is
  required, nothing has a fixed set of choices, defaults live only in
  description text, and unknown arguments are silently ignored, so a typo
  such as `path` instead of `target` does the wrong thing quietly.
- **Safety:** the `Access` class (Read / Write / Network / Destructive) is
  shown only as a tag in the description, such as `[read-only]`. MCP clients
  decide what needs approval from the standard `annotations`, which are not set.
- **Context:** no server `instructions`, no resources, no prompts.
- **Errors:** a failing tool returns `isError: true` with the text
  `error: …`. That is correct, but it is not machine-readable.

## Goals

1. **Both protocol eras.**
   - *Legacy* clients use the `initialize` handshake. Protocol versions
     `2024-11-05`, `2025-03-26`, `2025-06-18` and `2025-11-25` are negotiated.
   - *Modern* clients use `2026-07-28`, which is stateless: `server/discover`,
     a protocol version in each request's `_meta`, and `resultType` on every
     result.
2. **Typed input** for all 36 tools:
   - required arguments, fixed choices (`enum`), defaults, bounds;
   - `additionalProperties: false`;
   - arguments checked before a tool runs, with errors that name the field
     and what was expected.
3. **Typed output** for all 36 tools: `structuredContent` that conforms to a
   published `outputSchema`, with the same JSON in the text block.
4. **Safety hints:** `annotations` (`readOnlyHint`, `destructiveHint`,
   `idempotentHint`, `openWorldHint`) and a human `title` on every tool.
5. **Context:**
   - server `instructions` saying how exfil is meant to be used;
   - resources: the query syntax, the rule catalog, findings and runs by id;
   - prompts: triage a target, and explain a finding.
6. **Machine-readable errors:** an error kind, a message, and a hint where
   exfil knows the fix.
7. **Ship in three phases**, each usable on its own (see "Phases").

## Non-goals

- Moving to the `rmcp` SDK. Approach B was rejected.
- New transports. stdio only: HTTP is not requested, and HTTP+SSE is
  deprecated in 2026-07-28.
- Deprecated or optional 2026-07-28 features: logging, sampling, roots,
  `input_required` (MRTR), the tasks extension, and subscriptions or
  list-changed notifications. The tool list never changes during a process.
- Renaming tools or arguments. Every existing tool name and argument keeps its
  meaning. Only new optional arguments are added.
- Changing CLI output. The CLI keeps its human text.

## Anti-goals (this fails even if it "works")

- **A secret leaves the machine in a result.**
  - Scans run through MCP stay redacted (`SnippetPolicy::Redact`), as
    today.
  - Findings stored unredacted by `exfil scan --show-secrets` on the CLI
    are withheld (user's decision):
    - Each finding records whether its snippet was redacted (a new
      `redacted: bool` on the stored finding). Older stores are treated as
      unredacted unless known otherwise; a one-time migration marks rows
      from scans whose policy was Redact where that is recorded, and
      otherwise leaves them unredacted, the safe default.
    - Every MCP output (`search`, `get`, `graph`, `neighbors`, `export`,
      resources) replaces an unredacted snippet with
      `"[withheld: stored unredacted by --show-secrets]"`.
    - Rule, path, line and id are still returned, so the finding remains
      useful.
    - This lands in Phase 2, with a test that seeds an unredacted finding
      and asserts that no MCP output contains its value.
- **A result implies "clean" when it isn't.** Partial coverage, missing
  vulnerability data and stale data must be typed fields, not just prose,
  so an agent cannot miss them.
- **A schema that lies.** Any `structuredContent` that does not conform to its
  `outputSchema` is a bug, and the tests must catch it.
- **A legacy client breaks.** Claude Code, Cursor and similar clients on the
  `initialize` handshake must keep working with every tool.

## Constraints

- Hand-written JSON-RPC stays, in `crates/exfil-mcp`.
- New runtime dependency: `schemars` (my call), to generate output schemas
  from the result structs so a schema cannot drift from its struct. New
  dev-dependency: a JSON Schema validator (for example `jsonschema`) for the
  conformance tests. No other new dependencies.
- Stores are opened the way they are today (`Ctx`). The
  SurrealDB-reopen registry and `Store::release` rules still apply.
- **Authority:** the published 2026-07-28 MCP specification
  (modelcontextprotocol.io/specification/2026-07-28, schema included) wins
  wherever it disagrees with this document. Build to the spec and note the
  difference in the plan.
- **Crates:** `exfil-mcp` and `exfil-store` change. `exfil-engine` (and
  `exfil-remote` where `Outcome` lives) may change too: they gain structured
  forms of what they now hand back as English lines. These are:
  - stale-data warnings, as dataset reference and age;
  - unchecked lockfiles, as their ecosystems and the reference that fixes
    them;
  - scan notes, as a kind and a message;
  - the run's resolved name.

  MCP is never to parse English. The CLI keeps printing the same text,
  rendered from the structured forms.
- **The store** already has `findings_with_ids` (same filter parser, returns
  `type::string(id)`), which `search` reuses.
- Existing tests keep passing. Tests that match text output are updated to
  match the structured result.

## Approaches considered

- **A. Upgrade the hand-written server in place, supporting both eras.**
  **Chosen.** It gives every client typed data, hints and context; keeps
  full control; ships in steps.
- **B. Move to the official `rmcp` SDK.** Less protocol code to own, but its
  2026-07-28 support is beta and all 36 tools would be rewritten at once.
- **C. JSON as text, plus annotations and instructions.** Cheapest, but no
  output contract and no protocol upgrade.

The user picked A, phased in the proposed order.

## Design

### 1. Protocol (Phase 1)

**Legacy era (`initialize`).**
- Reply with the client's requested `protocolVersion` if it is one of
  `2024-11-05`, `2025-03-26`, `2025-06-18` or `2025-11-25`. Otherwise reply
  with `2025-11-25`, the newest legacy version.
- Result:
  - `capabilities: { tools: {}, resources: {}, prompts: {} }`. Resources and
    prompts are advertised only from Phase 3.
  - `serverInfo: { name: "exfil", title: "exfil", version }`.
  - `instructions` (section 5).
- Answer `ping` with `{}`, and accept `notifications/initialized` silently.

**Modern era (`2026-07-28`).**
- **`server/discover`** returns:
  - `resultType: "complete"`;
  - `supportedVersions: ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]`;
  - `capabilities` (as above) and `instructions`;
  - `ttlMs` and `cacheScope`;
  - `_meta["io.modelcontextprotocol/serverInfo"]`.
- **A request whose `_meta["io.modelcontextprotocol/protocolVersion"]`
  names:**
  - **an unsupported version** gets error `-32022`
    (`UnsupportedProtocolVersionError`) with
    `data: { supported: [...], requested: "<v>" }`;
  - **`2026-07-28` but no `io.modelcontextprotocol/clientCapabilities`** gets
    `-32602`.
- Every result carries `resultType: "complete"`. Legacy clients ignore
  unknown fields, so it is sent in both eras.
- `tools/list`, `resources/list`, `resources/templates/list` and
  `prompts/list` carry `ttlMs` and `cacheScope`.
  - The list is identical for every connection, so caching is shared.
  - `ttlMs`: one hour.
  - The builder takes the exact `cacheScope` value from the 2026-07-28
    schema.
- The list is in a fixed, deterministic order: catalog order.

**Error codes, both eras.**

| Case | Today | Now |
|---|---|---|
| Unknown method | `-32603` | `-32601` |
| Unknown tool, or malformed `tools/call` params | `-32603` | `-32602` |
| Unknown resource or prompt | (none) | `-32602`. Never `-32002`, which 2026-07-28 forbids. |
| A tool that ran and failed, or a bad tool argument | `isError` result | `isError` result, typed (section 4) |

**State.** One stdio process serves one client. The server notes which era the
first request chose (`initialize`, or a request with the `_meta` version), but
answers each request on its own merits. `handle` stays pure and testable.

### 2. Tool definitions (Phase 1)

The `params` tuple becomes a `Param` struct:

```rust
struct Param {
    name: &'static str,
    kind: Kind,                 // String | Integer | Number | Boolean
    description: &'static str,
    required: bool,
    choices: &'static [&'static str], // JSON Schema enum, when non-empty
    default: Option<Default>,   // advertised as "default"
    min: Option<f64>,           // integer/number bounds
    max: Option<f64>,
    examples: &'static [&'static str],
}
```

Each advertised tool gains:

- **`title`**, for example "Search findings".
- **`inputSchema`** with `properties`, `required` and
  `additionalProperties: false`. A tool with no arguments gets
  `{ "type": "object", "additionalProperties": false }`.
- **`annotations`**, set per tool:
  - The `Access` class gives the starting point:

    | Access | readOnly | destructive | idempotent | openWorld |
    |---|---|---|---|---|
    | Read | true | false | true | false |
    | Write | false | false | per tool | false |
    | Network | false | false | false | true |
    | Destructive | false | true | false | false |

  - Every tool that removes something sets `destructiveHint: true`, even
    though its Access class is Write. These are `feed_rm`, `dataset_rm`,
    `plugin_remove`, `run_remove`, `model_remove` and `gc`; a client should
    ask before any of them. `clean` stays Destructive.
  - `idempotentHint: true` on the Write tools where a repeat call changes
    nothing more: `feed_add`, `plugin_set`, `plugin_remove`, `normalize`,
    `annotate_cwe` and the removals.
- **`outputSchema`** (sections 3 and 6).
- The description keeps its access tag. Models read descriptions; clients
  read annotations; both are kept.

**What each tool takes** (required arguments are marked *):

| Tool | Arguments |
|---|---|
| `search` | `query`, plus new: `limit` (integer, default 50, 1–500) and `cursor` (string) |
| `graph` | `query` |
| `neighbors` | `id`* |
| `get` | `id`* |
| `analyze` | `query`; `format`: text, json, markdown, junit or sarif; default `text`. `pdf` is not offered over MCP: it is binary, and today it comes out garbled. |
| `rules` | `filter`, plus new `limit` (default 100, 1–1000) |
| `cwe` | `id`* |
| `plugin_settings` | `plugin`* |
| `scan` | `target`*. `max_pages` and `max_depth` have a minimum of 1. |
| `pull` | (unchanged) |
| `feed_add` | `name`*, `url`* |
| `feed_rm` | `name`* |
| `dataset_rm` | `name`* |
| `plugin_set` | `plugin`*, `key`*, `value`* |
| `plugin_remove` | `plugin`* |
| `check_whois` | `recent_days`: default 30, minimum 1 |
| `train` | `states`: default 8, 1–64. `iterations`: default 30, 1–1000. |
| `model_score` | `path`* |
| `model_eval` | `holdout`: default 0.3, range 0.05–0.95. `states`: default 8. |
| `run_get` | `name`* |
| `run_remove` | `name`* |
| `model_remove` | `name`* |

**Argument checking.** A small validator in `tools.rs`, driven by `Param` (not
a general JSON Schema engine), runs before `dispatch`. It checks:

- unknown keys;
- wrong types (an integer given as a whole-number float is accepted);
- missing required arguments;
- values outside `choices`;
- out-of-range numbers;
- empty strings for required arguments.

Each failure is an `isError` result with kind `invalid_argument`, the field
name, and what was expected. An unknown key also lists the tool's real
arguments, so a typo can be fixed in one retry:
`unknown argument "path"; scan takes: target, ports, …`.

### 3. Typed output (Phase 2 for the read tools, Phase 3 for the rest)

**One result type.**
- Each op returns a `Serialize + JsonSchema` struct instead of a `String`.
- `dispatch` returns `ToolOutput { data: serde_json::Value }`.
- The `tools/call` result is:

  ```json
  { "resultType": "complete",
    "content": [{ "type": "text", "text": "<data serialized as JSON>" }],
    "structuredContent": <data> }
  ```

**The text block mirrors the JSON** (my call, following the spec's SHOULD).
The human-formatted MCP text goes away. A legacy client's model then sees the
same complete data, ids included, rather than a lossier summary. Warnings that
matter are fields in the JSON, so nothing is lost.

**Output schemas.** Each tool's `outputSchema` comes from
`schemars::schema_for!` on its result struct. It is generated once, at
`definitions()` time, and inlined with no `$ref`s to other documents. Its root
is `"type": "object"`.

**Phase 2 tools: the reads agents use most.**

- **`search`** →
  ```
  { findings: [Finding], total, returned, next_cursor? }
  ```
  `Finding` is
  `{ id, rule, severity?, cwe?, cve?, known_exploited?, epss?, path, line, col, snippet }`.
  - `known_exploited` is `{ since, ransomware }`, from KEV.
  - `epss` is `{ score, percentile }`.
  - Both are recorded on the finding at scan time by the vulnerability
    scanner, beside the existing snippet note. That means new optional
    fields on `exfil_core::Match` and in the store.
  - They are `null` for findings scanned before this change and for
    non-CVE findings.
  - Agents can then rank by exploitation without parsing the snippet.
  - Findings are worst first, as today.
  - `id` is the `finding:…` record id that `get` and `neighbors` accept. The
    store gains a `search_findings_with_ids` method (or `search_findings`
    returns ids alongside), selecting `type::string(id) AS id`.
  - `next_cursor` is an opaque string (an encoded offset plus the query)
    present only when more findings remain. Passing it with a different
    query is an `invalid_argument` error.
- **`get`** → `{ id, record }`. A missing record is an error of kind
  `not_found`; today it is a `null` result.
- **`stats`** →
  ```
  { files, scans, findings, by_severity: { critical, high, medium, low, info, unrated }, events: { <category>: n } }
  ```
- **`analyze`** → `{ format, report }`. `report` is the reporter's JSON object
  for `json` and `sarif`, and a string for `text`, `markdown` and `junit`.
- **`scan`** →
  ```
  { run, target, unit, mode,
    files, unchanged, matches, unreadable,
    by_severity: {…},
    coverage: { complete: bool, examined, candidates, percent, ranking: "probability" | "walk-order" },
    warnings: [ { kind, message, remedy? } ],
    next: "search with query \"run=<run>\"" }
  ```
  - Warning kinds: `partial_coverage`, `vulnerability_data_missing`,
    `stale_data`, `budget_ignored`, `skipped_rules`, `note`.
  - `vulnerability_data_missing` and `stale_data` give the `pull` call that
    fixes them in `remedy`.
  - The run's name is always returned: the given `name`, or the generated
    one. That is how an agent reaches this scan's findings.
- **`rules`** → `{ rules: [{ name, dataset, severity?, cwe?, description }], total, returned }`
- **`cwe`** → `{ id, name, description, … }` with the catalog's fields. A
  missing CWE is `not_found`, with the hint to pull `mitre://cwe`.
- **`datasets`** → `{ datasets: [{ name, rules, … }] }`

**Phase 3 tools: the rest.**
- **Read tools:** `graph`, `neighbors` and `export` already produce JSON.
  Wrap them in an object (`{ nodes, edges }`, `{ id, neighbors }`,
  `{ snapshot }`) so their schema root is an object.
- **Other reads** (`feeds`, `sources`, `config`, `plugin_settings`,
  `run_list`, `run_get`, `model_list`, `model_get`, `model_score`,
  `model_eval`) each get a struct mirroring what their text shows today.
- **Mutating tools** return `{ changed: bool, message, … }` plus their
  specifics:
  - `pull`: `{ datasets: [{ reference, ok, message }] }`
  - `gc`: counts removed
  - `train`: the model summary
  - `normalize` and `annotate_cwe`: counts
  - `check_dns` and `check_whois`: flagged domains

Until a tool is converted it keeps returning text, with no `outputSchema`, so
each phase ships on its own.

### 4. Errors (Phase 1 shape; Phase 2 and 3 kinds)

Every `isError` result carries:

```json
{ "resultType": "complete", "isError": true,
  "content": [{ "type": "text", "text": "<JSON of the error object>" }],
  "structuredContent": { "error": { "kind": "...", "message": "...", "field": "...", "hint": "..." } } }
```

**Kinds:**
- `invalid_argument` (with `field`);
- `not_found`;
- `not_ready`: data or a model the tool needs is missing, for example no CWE
  catalog, no trained model or no vulnerability data. `hint` names the call
  that fixes it.
- `network`;
- `failed`: anything else, so `anyhow` errors map here by default.

`ops` gains a small `ToolError { kind, message, field?, hint? }`, convertible
from `anyhow::Error` as `failed`. The known cases raise the specific kinds.

**The builder must check against the 2026-07-28 schema** whether an `isError`
result's `structuredContent` must conform to the tool's `outputSchema`.
- If it must not, use the shape above.
- If it must, every `outputSchema` is the success schema plus an optional
  `error` property at its root. The success fields are then not `required`
  when `error` is present: the root schema is `oneOf` the success object and
  `{ error }`.

The tests pin whichever is chosen.

### 5. Server instructions (Phase 1)

A short text, about 15 lines, returned by `initialize` and `server/discover`.
It must not repeat the tool descriptions. It covers:

- **What exfil is:** an offline scanner for secrets, vulnerable dependencies,
  malware and misconfiguration, which keeps its findings in a local store.
- **The usual flow:** `scan` a target, then `search` (worst first, paged with
  `cursor`), `get` or `neighbors` on a finding's `id`, and `analyze` for a
  report.
- **The query syntax** in one line: `field=value` with rule, cwe, severity,
  path or run; anything else matches rule names; empty means all.
- **Coverage:** a budgeted or partial scan is not evidence that a target is
  clean. Read `coverage` and `warnings`.
- **Missing or stale vulnerability data:** call `pull` with the reference
  named in the warning.
- **Which tools reach the network** (scan of a remote target, pull,
  check_dns, check_whois), and that remote scanning is for authorized testing
  only.
- **Redaction:** snippets are always redacted.

### 6. Resources and prompts (Phase 3)

**Resources.** `resources/list`, `resources/templates/list` and
`resources/read`.

| URI | MIME | Contents |
|---|---|---|
| `exfil://docs/query-syntax` | `text/markdown` | The finding filter grammar, with examples |
| `exfil://rules` | `application/json` | The same as `rules` with no filter, unpaged |
| `exfil://finding/{id}` (template) | `application/json` | The same as `get` for a finding |
| `exfil://run/{name}` (template) | `application/json` | The same as `run_get` |

`search` results may include a `resource_link` per finding, at the builder's
discretion. There is no `config` resource: the `config` tool already exists,
and a resource would be read by clients automatically.

**Prompts.** `prompts/list` and `prompts/get`.
- **`triage`** (argument `target`, required): scan the target, page through
  the findings worst first, call out known-exploited ones (KEV) and missing
  coverage or data, and propose fixes in order.
- **`explain_finding`** (argument `id`, required): fetch the finding and its
  neighbours, and explain the risk, the CWE, and how to fix it.

### 7. Docs

`docs/src/architecture/integrations.md`, MCP section:
- the protocol eras;
- the tool table with annotations;
- the result shapes, with example output for `search` and `scan`;
- error kinds;
- instructions, resources and prompts.

## Phases

| Phase | Ships | Done when |
|---|---|---|
| 1 | Both protocol eras, `ping`, correct error codes, `Param` input schemas with validation, annotations and titles, typed `isError`, instructions | Every tool advertises `title`, annotations and a strict `inputSchema`. A legacy and a modern session each work end to end in tests. A bad argument comes back as `invalid_argument` naming the field. |
| 2 | Withholding unredacted snippets; typed output for `search` (with ids and paging), `get`, `stats`, `analyze`, `scan`, `rules`, `cwe` and `datasets` | Each returns `structuredContent` that validates against its `outputSchema` in tests. `search` → `get` round-trips on a returned `id`. A partial scan's `coverage.complete` is `false`. |
| 3 | Typed output for the remaining 28 tools, resources, prompts and docs | All 36 tools have an `outputSchema`. Resources and prompts are listed and readable. Docs are updated. |

## Testing

- **Protocol** (pure `handle` tests in `lib.rs`):
  - legacy `initialize` negotiates each legacy version and falls back to
    `2025-11-25`;
  - `server/discover` shape;
  - `-32022` with `supported`/`requested`;
  - `-32602` when client capabilities are missing;
  - `-32601` for an unknown method;
  - `ping`;
  - `resultType` on every result.
- **Catalog:**
  - every tool has a `title`, annotations matching its class and overrides,
    and `additionalProperties: false`;
  - every required argument appears in `properties`;
  - every tool with an `outputSchema` returns conforming `structuredContent`
    on a fixture store, checked by the dev-dependency validator.
- **Validation:** unknown key (lists the real arguments), wrong type, missing
  required, outside `choices`, out of range.
- **End to end** (`exfil-cli/tests`): spawn `exfil mcp` and script a legacy
  session (initialize → tools/list → scan → search → get) and a modern
  session (discover → tools/call with `_meta`).

## Left to the builder

- The exact `cacheScope` value and the error-vs-`outputSchema` rule (section
  4), from the 2026-07-28 schema.
- Field-level shapes for the Phase 3 tools, mirroring what their text shows
  today.
- Cursor encoding (opaque, but must be stable within a store's contents).
- The exact instructions wording, within the points in section 5.
- Whether `search` emits `resource_link`s.

## My calls (for the user to check)

1. The text block mirrors the JSON. MCP clients no longer get the human text;
   the CLI keeps it.
2. Removal tools are marked `destructiveHint: true`, even though they are
   class Write.
3. Unknown arguments are rejected rather than ignored.
4. `pdf` is not offered by `analyze` over MCP.
5. The `search` default limit is 50 and the `rules` default limit is 100.
6. `schemars` is added as a runtime dependency, and a JSON Schema validator
   as a dev-dependency.
7. There is no `config` resource.
8. `Finding` carries `known_exploited` and `epss` as fields, recorded at
   scan time, rather than agents reading them out of the snippet.
