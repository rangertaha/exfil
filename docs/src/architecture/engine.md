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

![Two levels of orchestration](../diagrams/engine-two-levels-of-orchestration.svg)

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

![Run level: fetch → scan → report](../diagrams/engine-run-level-fetch-scan.svg)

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

![File level: the anatomy of `scan()`](../diagrams/engine-file-level-the-anatomy.svg)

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

![The two-worlds concurrency model](../diagrams/engine-the-two-worlds-concurrency-1.svg)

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

![The two-worlds concurrency model](../diagrams/engine-the-two-worlds-concurrency-2.svg)

The per-thread closure is a `move` closure, so each thread owns its cloned
`tx`/`host`/`index` handles. See the [primer](./rust-primer.md#move-closures).

---

## 5. Processing one file: `process_file`

Each worker calls `process_file`. This is where the incremental fast path lives,
which is why a rescan is fast.

![Processing one file: `process_file`](../diagrams/engine-processing-one-file-process.svg)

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

![What actually gets scanned: `run_pipeline`](../diagrams/engine-what-actually-gets-scanned.svg)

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

![Containers: recursive expansion](../diagrams/engine-containers-recursive-expansion.svg)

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

![Persistence: replace, don't append](../diagrams/engine-persistence-replace-dont-append.svg)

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

![Live progress: the `ScanEvent` channel](../diagrams/engine-live-progress-the-scanevent.svg)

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

![Remote scans: `scan_remote`](../diagrams/engine-remote-scans-scan-remote.svg)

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

![Putting it all together](../diagrams/engine-putting-it-all-together.svg)

Where to go next:

- The `run_pipeline → DAG` box is the [plugin DAG](./pipeline.md) (previous page).
- The `ast` node inside the DAG is the [AST scanner](./ast.md), the next page.
- The `upsert_file / edges / commit_scan` writes are the
  [graph store](./store.md).
- The progress channel feeds the [CLI progress bar](./cli.md#progress).
