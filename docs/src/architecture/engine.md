# 2 · The Engine (`exfil-engine`)

← [The plugin DAG](./pipeline.md) · Next: [The AST scanner →](./ast.md)

Everything else in exfil is a plugin or a data type. The engine runs them: it
walks the filesystem on many threads, reads and hashes each file once, runs the
[plugin DAG](./pipeline.md) over its bytes and streams the results into the
[graph store](./store.md).

This page has a lot of diagrams. Read them first, then the text.

Source:
[`crates/exfil-engine/src/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/lib.rs) (the
scan machinery) and
[`crates/exfil-engine/src/run.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/run.rs) (the
fetch → scan → report stages).

---

## 1. Two levels of orchestration

The engine works at two levels:

```mermaid
flowchart TD
    subgraph HIGH["Run level — run.rs · a whole invocation"]
        direction LR
        F[FetchStage] --> S[ScanStage] --> R[ReportStage]
    end
    subgraph LOW["File level — lib.rs::scan · one tree"]
        direction LR
        W[Walk tree] --> PF[process each file] --> PERSIST[persist to store]
    end
    S -.drives.-> W

    classDef hi fill:#0f766e,color:#fff
    classDef lo fill:#1e40af,color:#fff
    class F,S,R hi
    class W,PF,PERSIST lo
```

- Run level (`run.rs`): a run is a sequence of `RunStage`s, fetch → scan →
  report. Stages never call each other, they only share the graph.
- File level (`lib.rs::scan`): the `ScanStage` calls `scan()`, which does the
  real work: the parallel walk, hashing, pipeline and saving.

The run level is short, so most of this page is about the file level.

---

## 2. Run level: fetch → scan → report

A `RunStage` is one phase of a run:

```rust
#[async_trait]
pub trait RunStage: Send + Sync {
    fn name(&self) -> &str;
    async fn run(&self, ctx: &RunCtx) -> Result<()>;
}
```

`run_stages` runs them in order and stops at the first error, tagging it with
the stage name:

```mermaid
sequenceDiagram
    participant Caller
    participant RS as run_stages
    participant Fetch as FetchStage
    participant Scan as ScanStage
    participant Report as ReportStage
    participant G as Store (shared graph)

    Caller->>RS: run_stages([fetch, scan, report], ctx)
    RS->>Fetch: run(ctx)
    Fetch-->>RS: Ok (no-op today)
    RS->>Scan: run(ctx)
    Scan->>G: write files + findings
    Scan-->>RS: Ok
    RS->>Report: run(ctx)
    Report->>G: read findings back
    Report-->>Caller: rendered report
```

The three stages:

| Stage | File | Does |
|-------|-----------|------|
| `FetchStage` | [`run.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/run.rs) | Refresh datasets/rules. A declared no-op for now. It's there so nothing else has to change when sources land. |
| `ScanStage` | [`run.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/run.rs) | Calls `scan(root, pipeline, store, skip_dir, events)`. |
| `ReportStage` | [`run.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/run.rs) | Reads findings with `gather_analysis`, picks a `reporter_for(format)`, renders into a shared sink. |

They share a `RunCtx`, which holds an `Arc<Store>` (a cheap-to-clone,
thread-safe graph handle) and an optional progress event sender. The scan stage
writes findings to the graph and the report stage reads them back. Since stages
never call each other directly, you can add or reorder them freely.

---

## 3. File level: the anatomy of `scan()`

`scan()` does most of the work. Its signature:

```rust
pub async fn scan(
    root: &Path,
    pipeline: &Pipeline,
    store: &Store,
    skip_dir: Option<&Path>,
    events: Option<mpsc::Sender<ScanEvent>>,
) -> Result<Summary>
```

The whole flow:

```mermaid
flowchart TD
    START([scan called]) --> COUNT["count_files → send ScanEvent::Total"]
    COUNT --> IDX["load stat index from store<br/>(Arc-shared, read-only)"]
    IDX --> SPAWN["walk_builder(...).build_parallel()"]

    subgraph THREADS["Worker threads — many in parallel"]
        direction TB
        E1["entry → process_file"]
        E2["entry → process_file"]
        E3["entry → process_file"]
    end
    SPAWN --> THREADS
    THREADS -->|"WalkOutcome over mpsc channel"| DRAIN

    subgraph MAIN["This async task — single consumer"]
        DRAIN["while rx.recv(): match outcome"]
        DRAIN --> UPS["upsert_file · clear_findings · add_finding · edges"]
    end
    UPS --> COMMIT["commit_scan(record, hashes)"]
    COMMIT --> DONE([return Summary])

    classDef t fill:#1e3a8a,color:#fff
    class E1,E2,E3 t
```

The five phases:

1. Pre-count: if a progress channel is attached, do a quick stat-only walk to
   count files and send `ScanEvent::Total(n)` first, so a progress bar knows the
   total.
2. Load the stat index: the incremental cache from the last scan, wrapped in
   `Arc` so every worker thread shares one read-only copy.
3. Parallel walk: worker threads each run `process_file` and send a
   `WalkOutcome` over a channel.
4. Drain and save: this async task reads outcomes off the channel and writes to
   the store.
5. Commit: write the `scan` record linking every file this scan saw.

---

## 4. The two-worlds concurrency model

The engine mixes threads and async on purpose.

```mermaid
flowchart LR
    subgraph TW["Thread world — the ignore crate"]
        direction TB
        T1[thread 1]:::th
        T2[thread 2]:::th
        T3[thread 3]:::th
        TN[thread N]:::th
    end
    subgraph CH["mpsc channel"]
        Q[["WalkOutcome queue<br/>(multi-producer,<br/>single-consumer)"]]
    end
    subgraph AW["Async world — tokio"]
        C["scan() task<br/>drains rx, awaits DB writes"]:::as
        DB[(Store<br/>SQLite)]:::as
    end

    T1 & T2 & T3 & TN -->|"tx.send"| Q
    Q -->|"rx.recv"| C
    C -->|".await"| DB

    classDef th fill:#1e3a8a,color:#fff
    classDef as fill:#166534,color:#fff
```

- The walk uses threads. The [`ignore`](https://docs.rs/ignore) crate starts OS
  threads that visit directory entries and read, hash and scan files. CPU-bound
  file work belongs on threads.
- The database is async. Store writes (SeaORM over SQLite) are `.await`ed by the
  single `scan()` task after workers produce results. I/O-bound DB work belongs
  on the async runtime.
- They meet at an `mpsc` channel: multi-producer (every worker gets a clone of
  the sender `tx`), single-consumer (only `scan()` reads `rx`).

There's no "done" signal. Each worker holds a clone of `tx`, and the original is
dropped with `drop(tx)`. When the last worker finishes and its clone drops, the
channel has no senders left, `rx.recv()` returns `Err` and the
`while let Ok(res) = rx.recv()` drain loop exits.

```mermaid
flowchart LR
    A["original tx"] -->|drop| X1["(gone)"]
    B["worker tx clones"] -->|"finish → drop"| X2["(gone)"]
    X1 & X2 --> Z{"any senders left?"}
    Z -->|no| END["rx.recv() → Err<br/>→ drain loop ends"]
```

The per-thread closure is a `move` closure, so each thread owns its cloned
`tx`/`host`/`index` handles. See the [primer](./rust-primer.md#move-closures).

---

## 5. Processing one file: `process_file`

Each worker calls `process_file`. This is where the incremental fast path lives,
which is why a rescan is fast.

```mermaid
flowchart TD
    START([process_file path]) --> STAT["std::fs::metadata → size, mtime<br/>canonicalize → abs path"]
    STAT --> CHECK{"abs in stat index<br/>AND size == stored<br/>AND mtime == stored?"}
    CHECK -->|yes| FAST["WalkOutcome::Unchanged { stored hash }<br/>⚡ file NOT read"]
    CHECK -->|no| READ["std::fs::read bytes"]
    READ --> HASH["blake3 hash of content"]
    HASH --> OWN["platform::ownership(md)"]
    OWN --> META["build FileMeta"]
    META --> RUN["run_pipeline(path, content)"]
    RUN --> EXP["expand_into(...) — recurse archives"]
    EXP --> SCANNED["WalkOutcome::Scanned([container + inner files])"]

    classDef fast fill:#166534,color:#fff
    class FAST fast
```

The fast-path check:

```rust
if let Some(prev) = index.get(&abs.display().to_string()) {
    if prev.size == md.len() && prev.mtime == mtime && !mtime.is_empty() {
        return Ok(WalkOutcome::Unchanged { hash: prev.hash.clone() });
    }
}
```

The incremental key is canonical path → (size, mtime in seconds, stored hash).
If size and mtime both match the last scan, the file is treated as unchanged:
it isn't read, hashed or scanned. Its stored records and findings are reused
as-is, and the stored hash keeps it in this scan's file list. So on a rescan of a
large tree, only changed files cost a read, hash and scan.

A file has one of three outcomes, the `WalkOutcome` enum:

| Outcome | Meaning | Effect on `Summary` |
|---------|---------|---------------------|
| `Scanned(Vec<FileResult>)` | Read, hashed, scanned: the container plus any expanded inner files | `files += n`, `matches += hits` |
| `Unchanged { hash }` | Fast-path hit, reused without reading | `files += 1`, `unchanged += 1` |
| `Error` | Couldn't stat/read (permissions, race). Skipped, not fatal | `errors += 1` |

An unreadable file (permission denied, deleted mid-scan) is counted but never
stops the scan. A Unix test sets a file to `0o000` and checks the scan still
finishes with `errors == 1`.

---

## 6. What actually gets scanned: `run_pipeline`

`run_pipeline` decides how a file's bytes are handled before they go to the
[plugin DAG](./pipeline.md):

```mermaid
flowchart TD
    START([run_pipeline path, content]) --> BIN{"NUL byte in first<br/>8192 bytes?"}
    BIN -->|yes, binary| BINSCAN["pipeline.run_file_binary_only →<br/>✅ expanders + YARA/ClamAV (binary_safe) run<br/>❌ text scanners (regex, PII, IOC…) skipped"]
    BIN -->|no, text| SCAN["pipeline.run_file → matches + ast + expanded"]
```

It all comes down to `binary_safe`:

- Binary content only reaches binary-safe tasks. A NUL byte in the first 8 KB
  (`BINARY_SNIFF_LEN`) marks a file as binary. It still gets a file record, and
  [`FileTask::binary_safe`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-task/src/lib.rs) tasks still run
  on the raw bytes through `run_file_binary_only`. Text-pattern tasks (regex,
  PII, IOC, AST, taint...) default to `binary_safe() == false` and are skipped,
  since they'd just match binary noise.
- Containers are binary-safe, so they still expand. The expanders (archive,
  SQLite) declare `binary_safe() == true` because parsing binary formats is their
  job. A `.zip` or `.db` gets expanded and its raw bytes reach YARA and ClamAV (a
  packed binary is where a signature match matters), while text scanners never
  see the compressed bytes.

There's no name-based container check. Expanders match on filename alone, so
deciding "is this a container?" from `applies(path)` would treat a plain text
file named `notes.db` as a container, expand it to nothing and scan nothing. The
content decides instead, so that file stays on the text path. Regression test:
`text_file_with_a_container_extension_is_still_scanned`.

### The size cap, upstream of all of this

`run_pipeline` needs the whole file in memory and the walk is parallel, so
`process_file` won't read anything over `MAX_SCAN_BYTES` (512 MiB). That caps
peak memory at about threads × 512 MiB instead of threads × the largest file in
the tree. A VM image or database dump in the tree won't get the scan OOM-killed.

An oversize file isn't an error and isn't skipped entirely. It's still stat'ed,
hashed (with `hash_file_streaming`, one 1 MiB buffer at a time) and recorded, so
filesystem coverage stays complete and the stat fast path still works next run.
Only its content goes unscanned. The stored hash is a real digest, and
`streamed_hash_matches_the_in_memory_hash` checks the streaming and in-memory
hashes match. If they didn't, rescans and `contained_in` links would break
without any error.

`scan_remote` applies the same rule with one difference:
[`RemoteFs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/lib.rs) returns a whole `Vec<u8>`
with no stat to check the size first, so there the cap limits the scanning work
but not the allocation. That loop runs one file at a time, so peak memory is one
file, not one per thread.

---

## 7. Containers: recursive expansion {#archives}

When `run_pipeline` expands a container, `expand_into` turns each entry into its
own `FileResult`, scans it and recurses into nested containers (a zip inside a
tar inside a zip). This works for any `Bytes → Files` task, not just
`ArchiveExpander`. `SqliteExpander` (one virtual file per table of a `.db`) goes
through the same path, `contained_in` edge and all. There's a test for it in
[`lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/lib.rs), search for
`scans_inside_sqlite_databases_and_links_container`.

```mermaid
flowchart TD
    Z["dist.zip (container)<br/>hash = H0"] --> A["app/.env → scan<br/>contained_in H0"]
    Z --> B["libs.tar.gz → expand<br/>contained_in H0"]
    B --> C["libs/inner.zip → expand<br/>contained_in H(tar)"]
    C --> D["inner/secret.txt → scan<br/>contained_in H(inner.zip)"]

    classDef c fill:#7c3aed,color:#fff
    class Z,B,C c
```

- Each entry is a `VirtualFile` with a `!`-joined path like `dist.zip!app/.env`.
  It stays in memory and never touches disk. This also blocks zip-slip: entry
  names like `../../etc/passwd` become display paths, never filesystem writes.
  See [scanners](./scanners.md#archive-safety).
- Every expanded file gets a `contained_in` edge to its container's hash, so the
  graph knows which archive a finding came from.
- Recursion stops at `MAX_EXPAND_DEPTH = 8`, a limit against hostile
  zip-in-zip-in-zip bombs. The archive at the bottom is marked
  `Examined::Partial`, so the summary counts it as only partly read and the
  next scan reads it again. An archive an expander couldn't read whole is
  marked the same way.

A test zips a secret with no copy on disk, scans it, and checks that both the
archive and its inner file are recorded and linked.

---

## 8. Persistence: replace, don't append

Back in the drain loop, the engine writes each scanned file:

```mermaid
flowchart LR
    FR["FileResult"] --> UF["upsert_file(meta)<br/>keyed by path + content hash"]
    UF --> CF["clear_findings(hash)<br/>⚠ remove stale findings first"]
    CF --> AF["add_finding(m) × N<br/>+ in_file edge"]
    AF --> AST{"has AST<br/>symbols?"}
    AST -->|yes| UA["upsert_ast + has_ast edge"]
    AST -->|no| SKIP[ ]
    UA --> CI{"expanded from<br/>archive?"}
    SKIP --> CI
    CI -->|yes| RC["relate_contained_in(hash, container)"]
```

`clear_findings` runs before `add_finding`, so findings are replaced, not
appended. Rescanning the same content removes the old findings for that file
hash before inserting new ones, so a rescan can't duplicate findings. The
engine's integration test rescans a tree three times and checks the finding
count stays correct.

A file's record id is the blake3 hash of its path and content, so the same bytes
at two paths are two records, each with its own findings. Editing a file gives a
new record at a new id. The old content's record, anything expanded from it and
their findings are dropped before the new one is written. After the walk,
records for files under the scanned root that are no longer on disk are dropped
too.

Last, `commit_scan` writes a `scan` record with an `includes` edge to every file
hash this scan saw, whether freshly scanned or reused through the fast path.
That ties a scan together and lets `gc` keep "the latest scan and everything it
reaches."

---

## 9. Live progress: the `ScanEvent` channel

The engine never prints. It reports through an optional channel of
`ScanEvent`s and the caller decides how to show them: a plain line printer, a
[ratatui gauge](./cli.md#progress), or nothing.

```mermaid
flowchart LR
    subgraph ENGINE["engine (producer)"]
        T["Total(n) — once, first"]
        M["Match(m) — per hit, streamed"]
        FD["FileDone — per file"]
    end
    ENGINE -->|mpsc| RENDER
    subgraph RENDER["caller (consumer)"]
        BAR["progress gauge · match lines · /dev/null"]
    end
```

`Total` is sent once up front. `Match` streams as each hit is found, so you see
secrets show up mid-scan. `FileDone` ticks once per finished file. Passing
`None` for the channel turns reporting off, which is how the non-interactive and
test paths run quietly.

---

## 10. Remote scans: `scan_remote`

Scanning a non-local source (processes, TCP banners, a crawled site) reuses
everything above except the walk. The engine defines a `RemoteFs` trait:

```rust
#[async_trait]
pub trait RemoteFs: Send + Sync {
    fn host(&self) -> &str;
    async fn list(&self, root: &str) -> Result<Vec<String>>;
    async fn read(&self, path: &str) -> Result<Vec<u8>>;
}
```

`scan_remote` lists files, reads each one's bytes and runs the same
`run_pipeline`, `expand_into` and persistence. The scanners can't tell the bytes
didn't come from a local disk.

```mermaid
flowchart TD
    RF["dyn RemoteFs"] -->|list root| PATHS["remote file paths"]
    PATHS --> LOOP["for each path"]
    LOOP -->|"read → bytes"| PIPE["run_pipeline (same DAG)"]
    PIPE --> PERSIST["persist, tagged host = the source"]

    subgraph IMPLS["RemoteFs implementations"]
        REAL["ProcessFs | TcpFs | WebFs | WebDriverFs (real, exfil-remote)"]
        MEM["MemoryFs — in-memory (tests)"]
    end
    IMPLS -.implements.-> RF
```

How it differs from a local scan:

- Serial, not parallel: one source, read in order.
- No incremental fast path: every item is read, since there's no local stat
  cache to trust.
- Files are tagged with the source's host (`abs = "{host}:{path}"`), so findings
  say where they came from.

The real implementations are [`ProcessFs`/`TcpFs`/`WebFs`/`WebDriverFs`](./integrations.md#remote)
in `exfil-remote`. Tests use an in-memory `MemoryFs`, so this code is tested
without a network.

---

## 11. The `Summary` you get back

Every scan returns a `Summary`:

| Field | Meaning |
|-------|---------|
| `files` | All regular files recorded (including unchanged ones) |
| `matches` | Matches in files (re)scanned this run. Findings on unchanged files are already stored and not counted again |
| `unchanged` | Files skipped by the stat fast path |
| `errors` | Files that couldn't be read |

So on a rescan with no changes you get `unchanged == files` and `matches == 0`,
because nothing was read again. The findings are all still in the store.

---

## 12. Putting it all together

```mermaid
flowchart TD
    CLI["exfil scan ."] --> STAGE["ScanStage.run"]
    STAGE --> SCAN["scan(root, pipeline, store)"]
    SCAN --> COUNT["pre-count → Total"]
    SCAN --> IDX["stat index (Arc)"]
    SCAN --> WALK["parallel walk (threads)"]
    WALK --> PF["process_file"]
    PF --> FAST{"unchanged?"}
    FAST -->|yes| U["Unchanged (reuse)"]
    FAST -->|no| SZ{"> 512 MiB?"}
    SZ -->|yes| BIG["stream-hash only:<br/>record, no content scan"]
    SZ -->|no| RP["read+hash → run_pipeline"]
    RP --> BINQ{"binary?"}
    BINQ -->|yes| BDAG["binary-safe tasks only:<br/>expanders·yara·clamav"]
    BINQ -->|no| DAG["plugin DAG: regex·ast·taint·yara·…"]
    BDAG & DAG --> EXPQ{"expanded any files?"}
    EXPQ -->|yes| EXP["expand_into (recurse ≤8)"]
    U & BIG & EXP & EXPQ -->|mpsc| DRAIN["drain: upsert_file · clear_findings · add_finding · edges"]
    DRAIN --> COMMIT["commit_scan"]
    COMMIT --> SUM["Summary {files, matches, unchanged, errors}"]

    classDef hot fill:#166534,color:#fff
    class FAST,U hot
```

Where to go next:

- The `run_pipeline → DAG` box is the [plugin DAG](./pipeline.md) (previous page).
- The `ast` node inside the DAG is the [AST scanner](./ast.md), the next page.
- The `upsert_file / edges / commit_scan` writes are the
  [graph store](./store.md).
- The progress channel feeds the [CLI progress bar](./cli.md#progress).
