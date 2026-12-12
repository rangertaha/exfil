# 7 · The CLI (`exfil-cli`)

← [The graph store](./store.md) · Next: [Integrations →](./integrations.md)

`exfil-cli` is the one binary, the executable you actually run. It parses
arguments and wires the other crates together. This page maps the commands and
then covers the progress gauge shown during a scan.

Source: [`crates/exfil-cli/src/`](https://github.com/rangertaha/exfil/tree/main/crates/exfil-cli/src), `main.rs`
(commands) and `progress.rs` (the gauge).

---

## 1. The command surface

`main.rs` uses [clap](https://docs.rs/clap) to declare subcommands. Two global
flags apply to all of them: `-s/--store` (findings store path, default `.exfil`)
and `-c/--config` (config file).

```mermaid
flowchart TD
    EXF["exfil"] --> SCAN["scan — walk a path/process list/network target & analyze"]
    EXF --> CHECK["check dns/whois — live network reachability checks"]
    EXF --> QUERY["search / graph / analyze / get / normalize — read results"]
    EXF --> DATA["sources / pull / datasets / feeds / rules — manage rules"]
    EXF --> MAINT["store export/gc/clean — maintenance"]
    EXF --> ENR["enrich / cwe — MITRE CWE annotation & lookup"]
    EXF --> RANK["model train/score/status/eval — the path model"]
    EXF --> SERVE["mcp / server — serve results to AI agents or over HTTP"]
    EXF --> MISC["config / completions"]
```

| Command | Does | Handler |
|---------|------|---------|
| `scan [target]` | Scan a local path (default), `processes`, `host:port` (banner grab), a host/CIDR with `--ports`, or an `http(s)://` URL. Saves findings with live progress | `cmd_scan` |
| `check dns` | Resolve observed domains, flag reserved/private resolutions | `cmd_check_dns` |
| `check whois` | WHOIS-check observed domains, flag newly registered ones | `cmd_check_whois` |
| `normalize` | Normalize stored findings into CIM events for cross-source correlation | `cmd_normalize` |
| `search [query]` | Query stored findings (`field=value` or free text) | `cmd_search` |
| `analyze [query] -f <fmt>` | Render a report (`text`/`json`/`markdown`/`junit`/`sarif`) | `cmd_analyze` |
| `graph [query] -f <fmt>` | Output the findings graph as JSON or DOT | `cmd_graph` |
| `get <id>` | Print one record by id as JSON | `cmd_get` |
| `sources` | List the available dataset source plugins | `cmd_sources` |
| `pull [ref]` | Fetch datasets: one reference, or every configured `[[update]]` | `cmd_pull` |
| `datasets [list/show/add/rm]` | Manage the catalog dataset rule sets | `cmd_datasets` |
| `feeds [list/add/rm/show/pull]` | Manage the URL feed catalog and fetch feeds into rule datasets | `cmd_feeds` |
| `rules [filter]` | Show the built-in rules a scan would apply | `cmd_rules` |
| `enrich` | Annotate findings with MITRE CWE names | `cmd_enrich` |
| `model train\|score\|status\|eval` | Train, inspect and evaluate the path model that ranks what a scan looks at first | `cmd_model_train` |
| `cwe <id>` | Look up a weakness in the local MITRE CWE catalog | `cmd_cwe` |
| `config` | Show the resolved config path and contents | `cmd_config` |
| `store export -o -f` | Snapshot the store (CBOR or JSON) | `cmd_export` |
| `store gc` | Garbage-collect unreachable records | `cmd_gc` |
| `store clean` | Delete the findings store (keeps downloaded datasets) | `cmd_clean` |
| `mcp` | Serve exfil's whole tool surface over MCP/stdio for AI agents | [`main.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-cli/src/main.rs) |
| `completions <shell>` | Print a shell completion script | `cmd_completions` |
| `man <dir>` | Write man pages | `cmd_man` |

`main` is `#[tokio::main]` because the store and network code are async. The
CLI doesn't put the scanners together itself (built-in rules, catalog datasets,
ClamAV/YARA files). `build_pipeline` in
[`engine/setup.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/setup.rs) does that, so the CLI
and the [MCP server](./integrations.md) build the same pipeline.

---

## 2. The progress gauge (`progress.rs`) {#progress}

When you run `exfil scan`, the [engine](./engine.md#9-live-progress-the-scanevent-channel)
streams `ScanEvent`s and `progress.rs` renders them. It picks a renderer based on
whether stdout is a terminal:

```mermaid
flowchart TD
    EV["ScanEvent channel"] --> TTY{"stdout is a terminal?"}
    TTY -->|yes| G["ratatui inline Gauge<br/>match lines scroll above it"]
    TTY -->|no| P["plain: print match lines only<br/>(pipe-friendly)"]
```

On a terminal it uses a ratatui `Gauge` on a one-line inline viewport, and
inserts each match above the gauge with `terminal.insert_before`, so hits stay in
scrollback while the bar moves. Otherwise it prints only match lines, so
`exfil scan | grep ...` works. Both run on their own OS thread and stop when the
event channel closes.

---

Next: [Integrations](./integrations.md), the MCP server that gives AI agents the
whole tool, process/TCP/web scan sources, and the report formats (including the
[JUnit output](./integrations.md#reporting) for CI).
