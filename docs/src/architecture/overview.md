# 0 · Overview, Layers & File Structure

← [Back to index](./README.md) · Next: [The plugin DAG →](./pipeline.md)

This page is the map: the repo's file structure, the layers the code is split
into, how the crates depend on each other, and how one scan flows end to end.
Later pages go into each box.

---

## 1. Why a Cargo *workspace* of many crates?

exfil is 11 small libraries plus one binary, in a Cargo workspace. The crates
share one `Cargo.lock`, one `target/` build directory and one set of lint rules,
but compile as separate units. (See [crates and modules](./rust-primer.md#crates-and-modules)
in the primer.)

Splitting it into 12 crates gets you three things:

1. Enforced layering. A crate can only use another crate it explicitly depends
   on. `exfil-core` depends on nothing, so the core types can't reach into the
   database or the UI. The compiler won't allow a dependency cycle between
   crates.
2. Faster builds. Change the CLI and only `exfil-cli` recompiles, not the
   scanner or the database layer.
3. Clear seams for plugins. Each analysis capability (regex, AST, YARA...) sits
   behind a trait in one crate, so adding one is a local change.

The workspace root [`Cargo.toml`](https://github.com/rangertaha/exfil/blob/main/Cargo.toml) sets shared lints that every
crate opts into:

```toml
[workspace.lints.rust]
missing_docs = "warn"      # every public item must be documented
unsafe_code  = "deny"      # this codebase forbids `unsafe`
[workspace.lints.clippy]
all = { level = "warn", priority = -1 }
```

Every crate ends with `[lints] workspace = true` to inherit these. With
`unsafe_code = "deny"` there's no hand-written unsafe memory access anywhere in
exfil's own code.

---

## 2. The repository file structure

```text
exfil/
├── Cargo.toml            ← workspace manifest: members, shared deps, lint rules
├── Cargo.lock            ← exact resolved dependency versions (committed)
├── LICENSE               ← GPL-3.0-or-later
├── README.md             ← project front page
├── CHANGELOG.md          ← human-written history of notable changes
│
├── crates/               ← ALL source code lives here, one directory per crate
│   ├── exfil-core/      ← shared vocabulary: Match, Rule, Severity, FileMeta…
│   ├── exfil-task/      ← the plugin DAG: FileTask, Artifact, Pipeline
│   ├── exfil-config/    ← TOML config loading + defaults
│   ├── exfil-store/     ← the SQLite graph store (files, findings, edges)
│   ├── exfil-scan/      ← the scanners: regex, ast, taint, yara, clamav, ioc…
│   │   └── src/
│   │       ├── lib.rs        ← regex scanner + default_pipeline()
│   │       ├── ast.rs        ← tree-sitter AST scanner (12 languages)
│   │       ├── taint.rs      ← taint / data-flow analysis
│   │       ├── expand.rs     ← archive expansion (zip/tar/gz)
│   │       ├── ioc.rs        ← IOC hash matching
│   │       ├── supply.rs     ← supply-chain / dependency checks
│   │       ├── clamav.rs     ← ClamAV signature matching
│   │       ├── yara.rs       ← YARA rule matching
│   │       └── builtin.rs    ← built-in secret rules
│   ├── exfil-source/    ← fetch/refresh rule datasets & IOC feeds
│   ├── exfil-engine/    ← ORCHESTRATION: the parallel walk + run stages
│   │   └── src/
│   │       ├── lib.rs        ← scan() / scan_remote(): walk, hash, persist
│   │       ├── run.rs        ← RunStage: fetch → scan → report
│   │       ├── plan.rs       ← Budget + ScanPlan: what to scan first, how much
│   │       └── setup.rs      ← shared: open the stores, build the pipeline
│   ├── exfil-remote/    ← non-local scan sources (processes, TCP, web)
│   │   └── src/
│   │       └── target.rs     ← shared: resolve a target spec, run the scan
│   ├── exfil-model/       ← path model: P(finding | path), for ranked scanning
│   ├── exfil-report/    ← render findings as text / json / markdown
│   ├── exfil-mcp/       ← MCP server: expose the whole tool to AI agents
│   └── exfil-cli/       ← THE BINARY: argument parsing, wiring
│       └── src/
│           ├── main.rs       ← subcommands (scan, search, analyze, gc…)
│           └── progress.rs   ← the scan progress bar
│
├── datasets/             ← example rule/IOC data (gitleaks.json, *.yar, iocs…)
├── docs/                 ← you are here
│   └── architecture/         ← this guide
└── target/               ← build output (git-ignored, regenerated)
```

Every crate has the same layout:

```text
crates/exfil-<name>/
├── Cargo.toml     ← this crate's own dependencies
└── src/
    └── lib.rs     ← the crate root (or main.rs for the binary)
```

`lib.rs` is the crate root and its `pub` items are the crate's public API.
Larger crates split into more files (`ast.rs`, `taint.rs`...) declared with
`pub mod ast;` in `lib.rs`.

---

## 3. The layers

The 12 crates stack into layers. Arrows mean "depends on" and always point down,
never up or around in a cycle.

Each box is a crate. The nested boxes are that crate's own parts, so you can see
the layering and what lives inside each layer.

```mermaid
flowchart TD
    subgraph L7["① Binary · exfil-cli"]
        CLI_MAIN["main<br/>commands"]
        subgraph CLI_UI["interfaces"]
            PROG["progress"]
        end
    end
    subgraph L6["② Remote & web · exfil-remote"]
        PROC["processes"]
        WEB["web crawl"]
        WD["webdriver<br/>dynamic sites"]
        NET["tcp · netscan · proc"]
    end
    subgraph L5["③ Orchestration · exfil-engine"]
        WALK["parallel walk<br/>+ blake3"]
        EXPAND["archive expand"]
        RUN["run stages<br/>fetch → scan → report"]
    end
    subgraph L4["④ Capabilities"]
        subgraph SCAN["exfil-scan"]
            REGEX["regex · supply"]
            ASTG["ast · taint"]
            IOCG["ioc · clamav · yara"]
            PIIG["pii · leak · typosquat"]
        end
        subgraph SOURCE["exfil-source"]
            DS["dataset fetch"]
            MITRE["mitre CWE"]
        end
        REPORT["exfil-report<br/>text·json·md·junit·sarif"]
        MCP["exfil-mcp<br/>30 agent tools"]
        MODEL["exfil-model<br/>path model"]
    end
    subgraph L3["⑤ Storage · exfil-store"]
        subgraph RECORDS["records"]
            T_DATA["file · finding · ast"]
            T_REF["rule · cwe · dataset"]
        end
        EDGES["graph edges"]
        ANY["engine::any<br/>embedded / cluster"]
    end
    subgraph L2["⑥ Primitives"]
        TASK["exfil-task<br/>FileTask · Pipeline"]
        CONFIG["exfil-config"]
    end
    subgraph L1["⑦ Foundation · exfil-core"]
        CORE["Match · Rule · CweEntry · Severity"]
    end

    CLI_MAIN --> PROC & RUN & REGEX & DS & MCP & CONFIG & ANY
    PROC & WEB & WD & NET --> RUN
    RUN --> EXPAND & WALK & REGEX & REPORT & ANY & TASK
    REGEX & ASTG & IOCG & PIIG --> TASK
    DS --> REGEX
    MITRE --> T_REF
    MCP --> REPORT & ANY
    MODEL --> ANY
    REPORT & ANY & TASK --> CORE
```

Top to bottom:

| Layer | Crates | Responsibility |
|-------|--------|----------------|
| ① Binary | `exfil-cli` | The one executable. Parses arguments and wires the other crates together. Depends on all of them. |
| ② Remote | `exfil-remote` | Non-local scan sources behind the engine's `RemoteFs` trait (running processes, TCP banners, web crawls), plus the shared target dispatch. |
| ③ Orchestration | `exfil-engine` | Runs a whole scan: walk the tree, run the pipeline per file, save results. See [page 2](./engine.md). |
| ④ Capabilities | `exfil-scan`, `-source`, `-report`, `-mcp`, `-model` | The features. Each is independent and plugs into the store or the pipeline. |
| ⑤ Storage | `exfil-store` | The findings graph, in SQLite via SeaORM. Everything that writes or reads results goes through here. [Page 6](./store.md). |
| ⑥ Primitives | `exfil-task`, `exfil-config` | The plugin DAG and config loading. `exfil-task` is [page 1](./pipeline.md). |
| ⑦ Foundation | `exfil-core` | The shared types every layer uses: `Match`, `Rule`, `Severity`, `FileMeta`, `Symbol`, `VirtualFile`. Depends on nothing. |

`exfil-core` is alone at the bottom and depends on nothing. `exfil-cli` is alone
at the top and depends on everything.

---

## 4. The foundation vocabulary (`exfil-core`)

Every layer uses these types, so learn them first. They're in
[`exfil-core/src/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-core/src/lib.rs):

| Type | File | What it is |
|------|-----------|------------|
| `Severity` | `lib.rs` | `Info < Low < Medium < High < Critical`; `.weight()` maps to a risk number (0/1/2/5/10) |
| `Rule` | `lib.rs` | One named detection pattern, with optional severity/CWE/CVE |
| `Dataset` | `lib.rs` | A named `Vec<Rule>`, the unit a source fetches |
| `Match` | `lib.rs` | One hit: a rule firing at `path:line:col` with a `snippet` |
| `FileMeta` | `lib.rs` | A file's metadata: path, ownership, size, mtime, and its blake3 `hash` |
| `Symbol` | `lib.rs` | One AST element: a `kind` ("call"/"function"), `name`, and `line` |
| `VirtualFile` | `lib.rs` | Bytes that don't come from a disk file, e.g. an entry expanded from a zip, path `archive.zip!inner` |

Two choices in these types show up everywhere:

- Content addressing. `FileMeta.hash` is a blake3 hash of the file's bytes. The
  store uses it as the record's identity, so two files with the same content are
  the same node. That's why archive expansion and deduplication just work.
- `mtime` is a `String`. It keeps stored records portable across platforms with
  different time representations.

`exfil-core` also holds the only OS-specific code, in
[`platform.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-core/src/platform.rs). `ownership()` has three
definitions (Unix, Windows and a fallback) and the compiler picks one per target
with `#[cfg(unix)]` / `#[cfg(windows)]`. See
[conditional compilation](./rust-primer.md#conditional-compilation).

---

## 5. The end-to-end flow of one scan

Here's what happens when you run `exfil scan .`:

```mermaid
sequenceDiagram
    participant U as You (CLI)
    participant E as Engine
    participant P as Pipeline (per file)
    participant SC as Scanners
    participant DB as Store (graph)

    U->>E: scan(root, pipeline, store)
    E->>DB: file_index()  (stat cache from last scan)
    Note over E: spawn walker threads
    loop each regular file (in parallel)
        E->>E: stat → unchanged? reuse, skip read
        E->>E: read bytes + blake3 hash
        E->>P: run_file(path, bytes)
        P->>SC: regex · ast · taint · yara · …
        SC-->>P: Vec<Match> (+ Ast, + expanded files)
        P-->>E: FileArtifacts
        E->>DB: upsert_file · add_finding · edges
    end
    E->>DB: commit_scan(record, file hashes)
    E-->>U: Summary {files, matches, unchanged, errors}
```

Each part of that diagram has its own page:

- `run_file` → scanners is the [plugin DAG](./pipeline.md).
- The walk, hashing and the incremental "unchanged?" fast path are the
  [engine](./engine.md).
- `ast` → `taint` is the [AST scanner](./ast.md) feeding
  [taint analysis](./taint.md).
- `upsert_file` / `add_finding` / edges are the [graph store](./store.md).

---

## 6. Where to go next

- How plugins get scheduled without wiring them by hand:
  [The plugin DAG →](./pipeline.md).
- How the engine runs a whole scan (parallelism, incremental rescans, archives,
  remote hosts): [The engine →](./engine.md).
- If any Rust syntax was unfamiliar, see the [Rust primer](./rust-primer.md).
