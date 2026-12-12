# 1 · The Plugin DAG (`exfil-task`)

← [Overview](./overview.md) · Next: [The engine →](./engine.md)

The engine, the scanners and the AST analysis are all plugins on this one
mechanism, so it's the place to start.

Source: [`crates/exfil-task/src/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-task/src/lib.rs)
(no external dependencies beyond `exfil-core` and serde).

---

## 1. The problem it solves

A simple scanner is a fixed sequence:

```text
read file  →  run regex  →  save findings
```

Real analysis has dependencies between steps. Taint analysis needs a parsed AST
first. Scanning files inside a `.zip` needs the archive expanded first. If you
hard-code the order, every new capability means editing the one function that
wires everything together and getting the order right by hand.

exfil flips this. Each capability is a plugin that declares what kind of data it
takes and what kind it produces, and a scheduler works out the order. Taint
analysis just says "I take an `Ast`, I produce `Matches`." Nobody edits a central
sequence.

This is a directed acyclic graph (DAG): plugins are nodes, and "A produces what
B takes" is an edge. Acyclic means A can't depend on B while B depends on A. The
scheduler is a topological sort of that graph.

---

## 2. The five data kinds

Everything flowing through the pipeline is one of five `ArtifactKind`s:

```rust
pub enum ArtifactKind {
    Bytes,       // raw file bytes — the seed input
    Files,       // files expanded from a container (archive/SQLite entries)
    Ast,         // a parsed abstract syntax tree
    Indicators,  // observables extracted from content (emails, domains, IPs, URLs, hashes)
    Matches,     // security findings — a terminal output
}
```

`Indicators` feeds the checker plugins (DNS, WHOIS, network-IOC and leak) that
work on observables rather than raw bytes. The two-hop chains below focus on
`Ast`, the other kind with intermediate consumers, but the same
producer/consumer pattern applies.

`ArtifactKind` is just the tag. The data travels in the matching `Artifact`
enum, where each variant carries a payload:

```rust
pub enum Artifact {
    Bytes(Vec<u8>),            // the bytes themselves
    Files(Vec<VirtualFile>),   // the expanded entries
    Ast(Ast),                  // the parse tree
    Matches(Vec<Match>),       // the findings
}
```

`ArtifactKind` is `Copy` so it can be a cheap `HashMap` key. `Artifact::kind()`
returns the tag for a payload.

---

## 3. A plugin is a `FileTask`

Every plugin implements the `FileTask` trait:

```rust
pub trait FileTask: Send + Sync {
    fn name(&self) -> &str;                 // stable id for config/errors
    fn needs(&self) -> ArtifactKind;        // what I consume
    fn provides(&self) -> ArtifactKind;     // what I produce
    fn applies(&self, _path: &Path) -> bool { true }   // do I run for this file?
    fn binary_safe(&self) -> bool { false } // do I want to run on binary content?
    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact>;
}
```

- `needs()` and `provides()` are the edges of the DAG. The scheduler reads them.
- `applies()` defaults to `true`. A plugin only overrides it if it's selective
  (the AST scanner only applies to source files, the archive expander only to
  `.zip`/`.tar`/...). See [default methods](./rust-primer.md#trait-default-methods).
- `binary_safe()` defaults to `false`. Text-pattern scanners would just match
  noise on binary content, so the engine skips them there (see
  [§6 of the engine page](./engine.md#6-what-actually-gets-scanned-run_pipeline)).
  YARA and ClamAV override it to `true`, since matching raw binary bytes is what
  they're for.
- `run()` does the work: input artifact in, output artifact out.
- `Send + Sync` means every plugin can be shared across threads. The engine runs
  the pipeline on many threads at once, so this is required.

The real plugins and their edges (from
[`exfil-scan`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/lib.rs)):

| Plugin | `needs()` | `provides()` | `applies()` to |
|--------|-----------|--------------|----------------|
| `ArchiveExpander` | `Bytes` | `Files` | `.zip/.tar/.gz/.jar/…` |
| `SqliteExpander` | `Bytes` | `Files` | `.db/.sqlite/.sqlite3` (magic-header sniffed) |
| `RegexScanner` | `Bytes` | `Matches` | every file |
| `SupplyChainScanner` | `Bytes` | `Matches` | `package.json`, `Cargo.toml`, `requirements*.txt` |
| `HashIocScanner` | `Bytes` | `Matches` | any file (if IOCs loaded) |
| `ClamavScanner` | `Bytes` | `Matches` | any file (if sigs loaded); `binary_safe` |
| `YaraScanner` | `Bytes` | `Matches` | any file (if rules loaded); `binary_safe` |
| `AstExtractor` | `Bytes` | `Ast` | supported source files |
| `DangerousCallScanner` | `Ast` | `Matches` | (runs where an `Ast` exists) |
| `TaintScanner` | `Ast` | `Matches` | (runs where an `Ast` exists) |

`AstExtractor` turns `Bytes → Ast`, then both `DangerousCallScanner` and
`TaintScanner` turn `Ast → Matches`. The AST is parsed once and both use it.

---

## 4. The DAG, drawn

```mermaid
flowchart LR
    BYTES([Bytes<br/>seed input]):::seed

    BYTES --> EXPAND[ArchiveExpander]
    BYTES --> REGEX[RegexScanner]
    BYTES --> SUPPLY[SupplyChainScanner]
    BYTES --> IOC[HashIocScanner]
    BYTES --> CLAM[ClamavScanner]
    BYTES --> YARA[YaraScanner]
    BYTES --> ASTX[AstExtractor]

    EXPAND --> FILES([Files]):::mid
    ASTX --> AST([Ast]):::mid

    AST --> DANGER[DangerousCallScanner]
    AST --> TAINT[TaintScanner]

    REGEX --> M([Matches]):::term
    SUPPLY --> M
    IOC --> M
    CLAM --> M
    YARA --> M
    DANGER --> M
    TAINT --> M

    classDef seed fill:#1e40af,color:#fff
    classDef mid fill:#7c3aed,color:#fff
    classDef term fill:#166534,color:#fff
```

`Bytes` (blue) is where every run starts. Most scanners take it directly and
emit `Matches` (green). Two plugins are intermediate producers: `ArchiveExpander`
makes `Files` and `AstExtractor` makes `Ast` (purple). The `Ast` then feeds the
two data-flow scanners. Nothing consumes `Matches`, it's the output.

---

## 5. How the scheduler orders plugins: Kahn's algorithm

You hand `Pipeline::new` a `Vec` of plugins in any order. It calls `toposort` to
sort them so every plugin runs after its input exists:

```rust
fn toposort(mut tasks: Vec<Box<dyn FileTask>>) -> Result<Vec<Box<dyn FileTask>>> {
    let mut available = vec![ArtifactKind::Bytes];   // Bytes is always seeded
    let mut ordered = Vec::with_capacity(tasks.len());

    while !tasks.is_empty() {
        // find the first task whose input is already available
        let ready = tasks.iter().position(|t| available.contains(&t.needs()));
        let Some(idx) = ready else {
            bail!("pipeline has a cycle or a missing producer; ...");
        };
        let task = tasks.remove(idx);
        if !available.contains(&task.provides()) {
            available.push(task.provides());   // now its output can feed others
        }
        ordered.push(task);
    }
    Ok(ordered)
}
```

Step by step:

1. `available` starts as just `{Bytes}`, since the engine always provides raw
   bytes.
2. Find a task whose `needs()` is already in `available`.
3. Move it to `ordered` and add its `provides()` to `available`, so tasks that
   need it become schedulable.
4. Repeat until no tasks remain.

If the loop can't find a ready task but tasks remain, there's a cycle or a
plugin whose input nothing produces. It fails here, when the pipeline is built,
never mid-scan.

There's a test for the main guarantee: even if you register `taint`
(`Ast → Matches`) before `ast` (`Bytes → Ast`), `ast` still gets scheduled first.
On the first pass only `Bytes` is available, so `taint` is skipped until `Ast`
joins `available`.

```mermaid
flowchart TD
    A["Register in ANY order:<br/>taint, ast, regex"] --> B{"toposort:<br/>who needs only<br/>what's available?"}
    B -->|"available = {Bytes}"| C["pick ast (needs Bytes)<br/>→ available += Ast"]
    C --> D["pick regex (needs Bytes)<br/>→ available has Matches"]
    D --> E["pick taint (needs Ast) ✓<br/>now Ast is available"]
    E --> F["ordered: ast → regex → taint"]
```

It catches two failure modes, each with a test:

- Missing producer: register only `taint` (needs `Ast`) with nothing producing
  `Ast` → `Err`.
- Cycle: `a: Ast → Matches` and `b: Matches → Ast` depend on each other, so
  neither can start → `Err`.

---

## 6. Running the pipeline for one file

Once sorted, `run_file` runs the plugins over one file's bytes:

```mermaid
sequenceDiagram
    participant E as Engine
    participant P as run_file
    participant Reg as (available map)
    E->>P: run_file(path, bytes)
    P->>Reg: available = { Bytes: <bytes> }
    loop each task in sorted order
        P->>P: task.applies(path)? else skip
        P->>Reg: input = available[task.needs()]? else skip
        P->>P: task.run(path, input)
        alt produced Matches
            P->>P: APPEND to out.matches
        else produced Ast
            P->>P: out.ast = Some(ast); available[Ast] = ast
        else produced Files
            P->>P: out.expanded += files
        end
    end
    P-->>E: FileArtifacts { matches, expanded, ast }
```

How `run_file` works:

- It keeps a map of what's available, seeded with `Bytes`. Each task's output
  goes in so later tasks can read it.
- `Matches` accumulate. Every scanner appends, so regex findings and taint
  findings collect together. Every other kind overwrites (keep the latest).
- The `Ast` goes two places: into `out.ast` so the engine can save it, and into
  `available` so `DangerousCallScanner` and `TaintScanner` can use it.
- Tasks that don't apply, or whose input never showed up, are skipped without an
  error. Build-time validation guarantees a producer exists in the pipeline, not
  that it ran for this file. `AstExtractor` doesn't apply to a `.txt`, so
  `TaintScanner` finds no `Ast` and has nothing to do.

When `ArchiveExpander` produces `Files`, the real entries go into
`out.expanded` for the engine to process as separate files. What's left in the
`available` map is an empty `Files` placeholder. So a `Files → …` task would run
but get nothing. Archive contents are scanned by the engine looping them back
through `run_file`, not by chaining inside one run. The
[engine page](./engine.md#archives) shows that loop.

The result is `FileArtifacts`: `matches` (all findings), `expanded` (archive
entries to process) and `ast` (to save).

---

## 7. Why this design pays off

- Adding a scanner is a local change. Implement `FileTask`, declare
  `needs`/`provides`, register it. The scheduler wires it in.
- Errors show up early. A misconfigured pipeline fails at `Pipeline::new`,
  before any file is read.
- Work is shared. The AST is parsed once and used by every `Ast`-based scanner.
- It's easy to test. The tests use tiny fake tasks to check ordering, cycle
  detection and accumulation, no real files needed.

---

Next: the [engine](./engine.md) calls `run_file` on many threads, once per file,
with an incremental fast path and archive recursion.
