# 8 · Integrations (`mcp` · `remote` · `report`)

← [The CLI](./cli.md) · Next: [Ranked scanning →](./ranking.md)

This layer is how exfil talks to the outside world:

- an MCP server that gives AI agents the whole tool
- non-local scan sources (processes, TCP banners, web crawling)
- reporters that render findings for people and CI

Each one is a small crate behind a trait.

---

## 1. MCP server: exfil for AI agents (`exfil-mcp`)

[MCP](https://modelcontextprotocol.io/) (Model Context Protocol) is how AI agents
call tools. `exfil mcp` runs a JSON-RPC 2.0 server over stdio that exposes
everything the CLI can do: scanning, reading the findings graph, managing the
catalog, post-scan passes and store maintenance. An agent can scan a tree, query
what it found, follow the graph and render a report.

Source: [`crates/exfil-mcp/`](https://github.com/rangertaha/exfil/tree/main/crates/exfil-mcp).

| Module | Role |
|--------|------|
| [`lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-mcp/src/lib.rs) | The JSON-RPC protocol in both eras, and the server instructions |
| [`tools.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-mcp/src/tools.rs) | The tool catalog: input schemas, annotations, argument validation, dispatch |
| [`output.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-mcp/src/output.rs) | Every tool's typed result and the `outputSchema` generated from it; withholding |
| [`error.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-mcp/src/error.rs) | The typed tool error |
| [`resources.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-mcp/src/resources.rs) | Resources and prompts |
| [`ops.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-mcp/src/ops.rs) | What each tool actually runs |

```mermaid
sequenceDiagram
    participant A as AI agent
    participant S as exfil mcp (stdio)
    participant DB as Store
    A->>S: {"method":"server/discover"}
    S-->>A: { supportedVersions, capabilities, instructions }
    A->>S: {"method":"tools/list"}
    S-->>A: 36 tools: inputSchema, outputSchema, annotations
    A->>S: {"method":"tools/call", "name":"scan", "target":"./src"}
    S->>DB: build pipeline · walk · persist findings
    DB-->>S: summary
    S-->>A: { structuredContent: { run, coverage, warnings, … } }
    A->>S: {"method":"tools/call", "name":"search", "query":"run=<run>"}
    S-->>A: { structuredContent: { findings: [{ id, … }], next_cursor } }
```

Logic and I/O are split so the logic can be tested:

- `handle(ctx, req)` is a pure function: one JSON request in, one JSON response
  out (or `None` for a notification, a request with no `id`).
- `serve(ctx)` is the thin stdio loop: read a line, parse JSON, call `handle`,
  write the response.

### The context, not a connection

`serve` takes a `Ctx { store_dir, config }` instead of an open `Store`. Each
operation opens what it needs and drops it on return. That costs a little per
call, but `clean` can delete the store directory without a live handle writing
into unlinked files, and a `pull` shows up in the next `scan` with no cache to
invalidate.

### Protocol eras

The server answers every request on its own; nothing is remembered between them.

- Legacy (2024-11-05 to 2025-11-25): `initialize` echoes the client's
  version when it is one of these, and offers 2025-11-25 otherwise.
- Stateless 2026-07-28: `server/discover` lists the supported versions,
  capabilities and instructions. Each request names its version in
  `_meta["io.modelcontextprotocol/protocolVersion"]` and must carry
  `_meta["io.modelcontextprotocol/clientCapabilities"]`. Server info is in
  `_meta["io.modelcontextprotocol/serverInfo"]`.

Every result carries `resultType: "complete"`. `tools/list`, `resources/list`,
`resources/templates/list`, `prompts/list` and `server/discover` carry
`ttlMs: 3600000` and `cacheScope: "public"`: they never change while the server
runs. Capabilities are `{tools, resources, prompts}`.

### The 36 tools

Each tool has a title, a strict `inputSchema` (`additionalProperties: false`,
with `required`, `enum`, `default` and ranges), an `outputSchema`, and
annotations. Its description starts with its access class, so the agent (and
anyone reading the transcript) sees what the call does before it runs:

| Tag | Meaning |
|-----|---------|
| `[read-only]` | Reads stored state; changes nothing |
| `[writes to the local store]` | Writes to the findings store or catalog |
| `[network: reaches remote systems]` | Opens outbound connections |
| `[DESTRUCTIVE: deletes stored data]` | Irreversibly deletes stored data |

| Tool | Title | Access | readOnly | destructive | idempotent | openWorld |
|---|---|---|---|---|---|---|
| `search` | Search findings | read-only | yes |  | yes |  |
| `graph` | Findings graph | read-only | yes |  | yes |  |
| `neighbors` | Show a node's neighbors | read-only | yes |  | yes |  |
| `get` | Get a record | read-only | yes |  | yes |  |
| `analyze` | Analyze findings | read-only | yes |  | yes |  |
| `stats` | Store statistics | read-only | yes |  | yes |  |
| `export` | Export the findings graph | read-only | yes |  | yes |  |
| `rules` | List rules | read-only | yes |  | yes |  |
| `cwe` | Look up a CWE | read-only | yes |  | yes |  |
| `datasets` | List datasets | read-only | yes |  | yes |  |
| `feeds` | List feeds | read-only | yes |  | yes |  |
| `sources` | List dataset sources | read-only | yes |  | yes |  |
| `config` | Show the config | read-only | yes |  | yes |  |
| `plugin_settings` | Show a plugin's settings | read-only | yes |  | yes |  |
| `scan` | Scan a target | network: reaches remote systems |  |  |  | yes |
| `pull` | Pull a dataset | network: reaches remote systems |  |  |  | yes |
| `feed_add` | Add a feed | writes to the local store |  |  | yes |  |
| `feed_rm` | Remove a feed | writes to the local store |  | yes | yes |  |
| `dataset_rm` | Remove a dataset | writes to the local store |  | yes | yes |  |
| `plugin_set` | Set a plugin setting | writes to the local store |  |  | yes |  |
| `plugin_remove` | Remove plugin settings | writes to the local store |  | yes | yes |  |
| `normalize` | Normalize findings | writes to the local store |  |  | yes |  |
| `annotate_cwe` | Annotate findings with CWE names | writes to the local store |  |  | yes |  |
| `check_dns` | Check domains by DNS | network: reaches remote systems |  |  |  | yes |
| `check_whois` | Check domains by WHOIS | network: reaches remote systems |  |  |  | yes |
| `train` | Train the path model | writes to the local store |  |  |  |  |
| `model_score` | Score a path | read-only | yes |  | yes |  |
| `model_eval` | Evaluate the path model | read-only | yes |  | yes |  |
| `model_get` | Show the path model | read-only | yes |  | yes |  |
| `run_list` | List scan runs | read-only | yes |  | yes |  |
| `run_get` | Show a scan run | read-only | yes |  | yes |  |
| `run_remove` | Remove a scan run | writes to the local store |  | yes | yes |  |
| `model_list` | List path models | read-only | yes |  | yes |  |
| `model_remove` | Remove a path model | writes to the local store |  | yes | yes |  |
| `gc` | Collect garbage | writes to the local store |  | yes | yes |  |
| `clean` | Delete the findings store | DESTRUCTIVE: deletes stored data |  | yes |  |  |

Arguments are validated before anything runs. An unknown argument lists the real
ones; a whole-number float is accepted for an integer; `null` and an empty
optional string mean "absent".

`scan` with a remote target, `check_dns`, `check_whois` and `pull` reach out over
the network, and `clean` deletes your findings store. They're exposed to agents on
purpose, and labeled instead of hidden, so you know what you're approving when the
call is made.

### Results

Every tool returns `structuredContent` conforming to its `outputSchema`, and a
text block holding exactly the same JSON, for clients that read only text. Each
`outputSchema` is `oneOf` the tool's success shape and `{error}`, so an error
result conforms too.

A scan (`scan` on a tree, as a real run returns it):

```json
{
  "run": "example",
  "target": "/srv/app",
  "unit": "files",
  "mode": "passive",
  "files": 1,
  "unchanged": 0,
  "matches": 1,
  "unreadable": 0,
  "by_severity": { "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0, "unrated": 0 },
  "coverage": { "complete": true, "examined": 1, "candidates": 1, "percent": 100.0, "ranking": "walk-order" },
  "warnings": [],
  "next": "search with query \"run=example\""
}
```

`coverage.complete: false` means the scan is not evidence the target is clean.
Each entry in `warnings` has a `kind` (`partial_coverage`, `budget_ignored`,
`vulnerability_data_missing`, `stale_data`, `skipped_rules`, `note`), a
`message`, and a `remedy` naming the call that fixes it.

Its findings (`search` with `query: "run=example"`, `limit: 1`):

```json
{
  "findings": [
    {
      "id": "finding:m9rn14xqrn0dhc0uo6nn",
      "rule": "aws-access-key-id",
      "severity": "critical",
      "cwe": "CWE-798",
      "path": "/srv/app/settings.ini",
      "line": 1,
      "col": 21,
      "snippet": "aws_access_key_id = AKIA••••••••••••MPLE"
    }
  ],
  "total": 1,
  "returned": 1
}
```

`id` is what `get`, `neighbors` and `exfil://finding/{id}` take. When there are
more, `next_cursor` is present: pass it back as `cursor` with the same `query`.
A vulnerability finding also carries `cve`, and `known_exploited`
(`{since, ransomware}`, from CISA KEV) and `epss` (`{score, percentile}`) when its
CVE has them.

A change returns `changed`. Removing something already gone is a success with
`changed: false`, not an error, so removals are safe to retry.

### Errors

A tool that ran and failed returns `isError: true` with
`structuredContent: {error: {kind, message, field?, hint?}}`:

| `kind` | Meaning |
|---|---|
| `invalid_argument` | An argument is wrong; `field` names it |
| `not_found` | The record asked for does not exist |
| `not_ready` | Data, a model or a catalog is missing; `hint` names the call that fixes it |
| `network` | A remote system could not be reached |
| `failed` | Anything else |

Malformed protocol is a JSON-RPC error instead:

| Code | When |
|---|---|
| `-32601` | Unknown method |
| `-32602` | Unknown tool, malformed params, unknown resource or prompt, missing prompt argument, a 2026-07-28 request without client capabilities |
| `-32022` | Unsupported protocol version; `data` lists `supported` and `requested` |

That way an agent can see its query was malformed and try again without the
connection dropping.

### Withholding

Snippets are redacted. A finding stored unredacted, by a CLI
`exfil scan --show-secrets` run, has its snippet replaced with
`[withheld: stored unredacted by --show-secrets]` in every MCP result and
resource: `search`, `get`, `neighbors`, `export`, `analyze` and
`exfil://finding/{id}`.

URLs are masked wherever a stored one reaches a result (indicator URLs, `feeds`,
`pull` references and messages, URL values in `config`): their user:password,
query values and fragment values become `[masked]`. `config` also masks the value
of every key with a `password`, `passwd`, `token`, `secret` or `key` part
(`api-token`, `database.password`, `API_KEY`), including inside inline tables and
multi-line strings. Other indicators (emails, domains, IPs, hashes) are shown as
found.

### Instructions, resources and prompts

The server sends instructions on connect: the usual flow (scan, search, get or
neighbors, analyze), the query syntax, paging, how to read coverage and warnings,
which tools reach the network, and the withholding rule.

| Resource | Contents |
|---|---|
| `exfil://docs/query-syntax` | The filter grammar `search`, `graph` and `analyze` take (markdown) |
| `exfil://rules` | Every rule a scan applies, as `rules` returns them |
| `exfil://finding/{id}` | One finding, as `get` returns it (template) |
| `exfil://run/{name}` | One run, as `run_get` returns it (template) |

A finding or run read carries `ttlMs: 0` and `cacheScope: "private"`; the others
are cached like the lists.

| Prompt | Argument | What it asks for |
|---|---|---|
| `triage` | `target` | Scan, act on each warning's remedy, page the findings, put `known_exploited` then high `epss` first, propose fixes, and say so when coverage was incomplete |
| `explain_finding` | `id` | `get` and `neighbors`, then the risk, the CWE (via `cwe`) and the concrete fix |

### One catalog, no drift

The tool table pairs each advertised schema with the `ops` call it dispatches to,
so the two can't disagree. `ops` also makes the same library calls the CLI makes:

```mermaid
flowchart TD
    CLI["exfil scan (CLI)"] --> T
    MCP["scan tool (MCP)"] --> T
    T["exfil_remote::target::parse + run"] --> ENGINE["engine::scan / scan_remote"]
    CLI --> SETUP
    MCP --> SETUP
    SETUP["exfil_engine::setup::build_pipeline"] --> ENGINE
```

Store opening and pipeline building live in
[`exfil_engine::setup`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/setup.rs); scan-target
resolution lives in
[`exfil_remote::target`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-remote/src/target.rs). Neither front
end owns them, so a scan run by an agent uses the same ruleset as one run from the
shell.

---

## 2. Non-local scan sources (`exfil-remote`) {#remote}

`exfil scan` picks a source by the shape of its target. The literal `processes`,
a `host:port` (or a host/CIDR swept with `--ports`), or an `http(s)://` URL each
go to a source in `exfil-remote`. Each source implements the engine's
[`RemoteFs`](./engine.md#10-remote-scans-scan_remote) trait.

```mermaid
flowchart TD
    PROC["ProcessFs — local running processes"] --> ENGINE
    TCP["TcpFs — host:port banner grab<br/>(netscan expands a host/CIDR + --ports)"] --> ENGINE
    WEB["WebFs / WebDriverFs — crawl a URL<br/>(WebDriverFs renders JS via a WebDriver server)"] --> ENGINE
    ENGINE["engine::scan_remote<br/>(same scanners as a local scan)"] --> STORE["findings tagged with the source"]
```

- `ProcessFs` ([`remote/proc.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-remote/src/proc.rs)) lists the
  local host's running processes and hands each one's name, exe path and command
  line to the scanners as bytes.
- `TcpFs` ([`remote/tcp.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-remote/src/tcp.rs)) connects to each
  `host:port` target and reads back its banner; `netscan::expand_targets`
  ([`remote/netscan.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-remote/src/netscan.rs)) turns a host or
  IPv4 CIDR plus a `--ports` spec (list, ranges, or `common`) into that target list.
- `WebFs` / `webdriver::WebDriverFs` ([`remote/web.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-remote/src/web.rs),
  [`remote/webdriver.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-remote/src/webdriver.rs)) crawl a seed
  URL up to the `web` plugin's `max-pages`/`max-depth`. The WebDriver variant renders
  each page first, for JavaScript-heavy sites a plain HTTP fetch can't see.

Since each one implements `RemoteFs`, the scanners don't know the bytes came from
the network. The same [pipeline](./pipeline.md) runs whatever the source.

SSH/SFTP scanning (logging into another machine and walking its filesystem) was
removed. These sources reach a target's processes, ports or served pages, not its
filesystem.

---

## 3. Reporting (`exfil-report`) {#reporting}

Reporters turn an `Analysis` (findings and store counts) into output. Each format
is a `Reporter`, and `reporter_for(name)` picks one
([`report/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-report/src/lib.rs)).

```mermaid
flowchart LR
    A["Analysis { findings, files, scans }"] --> R{"reporter_for(format)"}
    R -->|text/txt| T["TextReporter — human console"]
    R -->|json| J["JsonReporter — machine/pipe"]
    R -->|markdown/md| M["MarkdownReporter — PR/issue paste"]
    R -->|junit/junit-xml| JU["JunitReporter — CI test reports"]
```

| Format | Use | Notes |
|--------|-----|-------|
| `text` | Console reading | Findings + severity summary + risk score |
| `json` | Piping / tooling | `{ summary, findings }`; `Match`'s own serde shape is the wire format |
| `markdown` | Paste into a PR/issue | Severity + findings tables; pipes in snippets escaped |
| `junit` | CI gating | Each finding is a failing `<testcase>`; a clean scan is a passing suite |

The JUnit reporter (`JunitReporter` in
[`report/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-report/src/lib.rs)) is for CI. Jenkins,
GitLab CI and GitHub Actions read JUnit XML, so `exfil report -f junit -o results.xml`
fails the build on findings and shows each one as a failed test. XML
metacharacters in rule names, messages and snippets are escaped, so a crafted
snippet can't break the document. No findings gives `tests="0" failures="0"` and
a green build.

```mermaid
flowchart LR
    SCAN["exfil scan"] --> AN["exfil report -f junit"]
    AN --> XML["results.xml"]
    XML --> CI["CI runner"]
    CI -->|"failures > 0"| RED["❌ build fails,<br/>findings shown as tests"]
    CI -->|"0 failures"| GREEN["✅ build passes"]
```

The trait writes to any `&mut dyn Write` (a file, stdout or an in-memory buffer),
so every reporter is tested without touching the filesystem.

---

## 4. How it all connects

Each integration here implements a trait the rest of exfil already defines:

```mermaid
flowchart TD
    STORE[(Store — the graph)]
    STORE --> MCP["MCP tools — ops.rs over handle()"]
    STORE --> REP["Reporter: text/json/md/junit/sarif"]
    ENGINE["Engine"] --> RFS["RemoteFs: ProcessFs | TcpFs | WebFs | WebDriverFs"]
    ENGINE --> TGT["Target: Path | Processes | Tcp | Web"]

    classDef t fill:#0f766e,color:#fff
    class MCP,REP,RFS,TGT t
```

- `Reporter` (report), `RemoteFs` (remote), `Source` (source) and `FileTask`
  (task) follow the same pattern: define a trait, implement it, register it.
- The MCP server doesn't add a trait. It reuses the existing ones, so exposing
  everything took a tool table, not a second implementation.
- If you've read [`FileTask`](./pipeline.md), the other extension points work the
  same way.

---

Next: [Ranked scanning](./ranking.md), covering the path model that decides what a
scan looks at first, work budgets, and the ruleset fingerprint that keeps an
incremental scan accurate.
