# 10 · Rust Primer: Every Concept exfil Uses

← [Ranked scanning](./ranking.md) · [Back to index](./README.md)

The Rust concepts the rest of the guide uses, each with the exfil code that uses
it. Other pages link to single sections, so you don't need to read it in order.

The compiler checks that a program is memory-safe and thread-safe before it runs,
using ownership (who owns each value), borrowing (access without owning), traits
(shared behavior) and enums (a value that's one of several shapes). There's no
garbage collector and no null.

---

## Crates and modules {#crates-and-modules}

A crate is a library or a binary, the unit of compilation. exfil is a workspace
of 12 crates ([overview](./overview.md#1-why-a-cargo-workspace-of-many-crates)).
Inside a crate, code is split into modules. `lib.rs` is the crate root, and a
`pub mod ast;` line pulls in `ast.rs` as a submodule
([`scan/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/lib.rs)).

- `pub` makes an item visible outside its module or crate. Without it, it's private.
- `pub(crate)` means visible inside this crate only. `LangSpec` in
  [`ast.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/ast.rs) is an internal type.
- `use` brings a path into scope: `use exfil_core::Match;`.

---

## Structs and enums

A struct groups named fields. `Match` ([`core/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-core/src/lib.rs))
is one hit: `rule`, `path`, `line`, `col`, `snippet`, plus optional classification.

### Enums with no data (C-like) {#enums-c-like}

`Severity` is a closed set of named values:

```rust
pub enum Severity { Info, Low, Medium, High, Critical }
```

You handle one with `match`, which is exhaustive. Add a variant and every `match`
that doesn't handle it fails to compile, so the compiler finds the places you
forgot to update.

### Enums with data (sum types) {#enums-with-data}

An enum variant can carry a value, so the enum is one of several shapes, each
with its own data. exfil uses these a lot. `Artifact`
([`task/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-task/src/lib.rs)):

```rust
pub enum Artifact {
    Bytes(Vec<u8>),            // raw bytes
    Files(Vec<VirtualFile>),   // expanded entries
    Ast(Ast),                  // a parse tree
    Matches(Vec<Match>),       // findings
}
```

An `Artifact` is bytes, files, an AST or findings: always exactly one. You
pattern-match to get the payload:

```rust
match produced {
    Artifact::Matches(mut m) => out.matches.append(&mut m),
    Artifact::Ast(ast)       => out.ast = Some(ast),
    other                    => available.insert(other.kind(), other),
}
```

The compiler checks the shapes, so there's no casting or hand-checked type tag.

---

## `Option` and the question mark {#option-and-the-question-mark}

Rust has no null. A value that might be missing is an `Option<T>`, either
`Some(value)` or `None`. `Match.severity` is `Option<Severity>`, since a finding
may or may not be classified. The compiler makes you handle `None`.

- `?` on an `Option` returns `None` early if the value is missing. In MCP,
  `id.as_ref()?;` ([`mcp/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-mcp/src/lib.rs)) drops a
  notification (no id, return `None`).
- `.or_else(|| ...)` tries an alternative only on `None`. The AST
  `assignment_parts` chains field lookups this way.
- `.map(...)`, `.and_then(...)` and `.unwrap_or(...)` transform or supply a default.

---

## `Result` and error handling {#result-and-error-handling}

Something that can fail returns `Result<T, E>`, either `Ok(value)` or `Err(error)`.
exfil uses the [`anyhow`](https://docs.rs/anyhow) crate, so every error is one type
(`anyhow::Error`) and functions return `Result<T>`.

The `?` operator unwraps an `Ok` and returns an `Err` from the current function.
This:

```rust
let src = std::fs::read_to_string(&path)
    .with_context(|| format!("read config {}", path.display()))?;
```

reads a file and, if that fails, returns an error saying which file
([`config/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-config/src/lib.rs)). `with_context` adds a
message and `bail!("...")` returns an error right away. There are no exceptions.

`.ok()?` turns a `Result` into an `Option` and returns early on failure.
`database_override` ([`engine/setup.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/setup.rs))
uses it so an unreadable config means "no `[database]` override, use the embedded
store" instead of an error.

---

## Traits: shared behavior {#traits}

A trait is an interface: methods a type promises to implement. Rust has no class
inheritance, so traits are how it does polymorphism. `FileTask`
([`task/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-task/src/lib.rs)) is the plugin interface.
Anything that implements `name`/`needs`/`provides`/`run` is a plugin.

exfil is built mostly on a few traits: `FileTask`, `Scanner`, `Reporter`,
`Source`, `RemoteFs`, `RunStage`. You define a trait, implement it and register it.

### Trait default methods {#trait-default-methods}

A trait can supply a default so implementors only override what differs.
`FileTask::applies` defaults to `true`:

```rust
fn applies(&self, _path: &Path) -> bool { true }
```

Most scanners run on every file and inherit this; the AST scanner overrides it to
run only on source files.

### `Send + Sync` bounds

`pub trait FileTask: Send + Sync` requires every plugin to be safe to send
between threads (`Send`) and share between threads (`Sync`). The compiler checks
it, so the [engine](./engine.md#4-the-two-worlds-concurrency-model) can run plugins
on many threads without data races.

---

## Trait objects: `Box<dyn Trait>` {#box-dyn}

For a list of different types that share a trait, you use a trait object:
`Box<dyn FileTask>`. The `Pipeline` holds a `Vec<Box<dyn FileTask>>`, a list of
different plugin types behind the `FileTask` interface.

- `dyn FileTask` is some type implementing `FileTask`, picked at runtime and called
  through a vtable (a table of function pointers).
- `Box<...>` puts it on the heap, since implementors have different sizes and a
  `Vec` needs same-sized elements.

Every plugin list works this way: `Vec<Box<dyn Source>>`, `&[Box<dyn RunStage>]`.

---

## Generics {#generics}

Trait objects pick a type at runtime. Generics pick it at compile time and get
specialized code. `ScanTask<S: Scanner>` works for any `S` that implements
`Scanner`.

The store uses generics too: `decode::<T>` turns a row's JSON into whatever type
you ask for, as in `let f: FileStat = decode(row, 0)?;`
([`store/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-store/src/lib.rs)). The config's `plugin::<T>`
decodes a TOML table into any type you ask for.

---

## Ownership, borrowing, lifetimes {#ownership}

Every value has one owner. When the owner goes out of scope, the value is freed,
with no GC and no manual `free`. You lend access with a borrow:

- `&T` is a shared (read-only) borrow. You can have many.
- `&mut T` is an exclusive (mutable) borrow. You can have one.

Most methods take `&self` and borrow their arguments (`&Path`, `&str`, `&Match`)
instead of taking ownership, and the store clones only when handing data to the
database. That's why you see `&` everywhere.

Lifetimes say how long a borrow is valid. They're usually inferred, sometimes
written as `'a` or the anonymous `'_`, as in `Formatter<'_>`. `&'static` means it
lives for the whole program. The `LangSpec` table is `&'static` because it's built
into the binary.

### `move` closures {#move-closures}

A closure is an anonymous function that can capture variables. `move` gives the
closure ownership of what it captures. Threads need this, since a thread can
outlive the code that started it. The engine's per-thread worker is
`Box::new(move |entry| ...)` ([`engine/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/lib.rs)).
Each thread owns its cloned `tx`/`host`/`index`, so no thread borrows another's
locals, and the compiler enforces it.

---

## Concurrency: threads, `Arc`, channels {#concurrency}

exfil mixes two concurrency models
([engine](./engine.md#4-the-two-worlds-concurrency-model)):

- Threads for CPU-bound file work (the parallel walk).
- `Arc<T>`, an atomically reference-counted pointer, lets many threads share one
  read-only value. The stat index is `Arc<HashMap<...>>`. Cloning an `Arc` bumps a
  counter, it doesn't copy the map.
- `Arc<Mutex<T>>` when the shared value has to change. The report sink is
  `Arc<Mutex<dyn Write + Send>>` ([`run.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/run.rs)).
- Channels (`mpsc`) pass values between threads. Worker threads send
  `WalkOutcome`s and the main task receives them. Dropping the last sender closes
  the channel, which ends the loop.

---

## Async / await {#async-await}

An `async fn` can pause at `.await` points without blocking a thread, which suits
I/O like database and network calls. The store and MCP are async, and so is
`scan()`. The [tokio](https://tokio.rs) runtime runs these futures.

### `#[async_trait]` {#async-traits}

A plain `async fn` in a trait can't be used behind `dyn` yet (it isn't "object
safe"). The `#[async_trait]` macro rewrites each async trait method to return a
boxed future, which is, so `Box<dyn RunStage>` works. It's on `RunStage`,
`RemoteFs` and `Source`.

### Bridging async and blocking

Some work blocks (a synchronous DNS resolver, a WHOIS client) and mustn't stall
the async runtime's worker threads. `tokio::task::spawn_blocking` runs a closure on
a separate blocking-thread pool and returns a future you `.await` for the result.
`cmd_check_dns` ([`main.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-cli/src/main.rs)) does this for
each observed domain:

```rust
let finding =
    tokio::task::spawn_blocking(move || exfil_scan::dns::check_domain(&d, "dns"))
        .await
        .ok()
        .flatten();
```

`cmd_check_whois` does the same for the WHOIS lookup. The async task can do other
work while the blocking call runs on its own thread.

---

## Derive macros {#derive-macros}

`#[derive(...)]` generates trait implementations at compile time, with no
reflection and no runtime cost. Common ones in exfil:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity { ... }
```

- `Debug`: printable with `{:?}`
- `Clone` / `Copy`: can be duplicated (`Copy` for cheap, bitwise-copyable types)
- `PartialEq` / `Eq`: comparable with `==`
- `Hash`: usable as a `HashMap`/`HashSet` key, which is why `ArtifactKind`
  ([`task/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-task/src/lib.rs)) derives it
- `Serialize` / `Deserialize`: converts to and from JSON/TOML with
  [serde](https://serde.rs). Attributes like `#[serde(default)]` and
  `#[serde(rename = "ref")]` ([`config/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-config/src/lib.rs),
  since `ref` is a keyword) adjust the mapping

---

## The newtype pattern {#newtype-pattern}

A newtype wraps a type in a one-field struct to add behavior without changing the
original. `ScanTask<S: Scanner>(pub S)` ([`scan/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/lib.rs))
wraps any `Scanner` to give it a `FileTask` impl.

---

## Conditional compilation {#conditional-compilation}

`#[cfg(...)]` compiles code only for certain targets. `ownership()` has three
definitions (`#[cfg(unix)]`, `#[cfg(windows)]` and a fallback, in
[`platform.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-core/src/platform.rs)), and one is compiled per
platform. `#[cfg(test)]` marks test-only code so tests don't ship in the release
binary. `#[tokio::test]` and `#[cfg(unix)]` gate individual tests.

---

## Putting the idioms in context

Most of the codebase follows this shape:

```mermaid
flowchart TD
    T["Define a trait<br/>(FileTask, Reporter, RemoteFs…)"] --> I["Implement it for each variant<br/>(RegexScanner, JunitReporter…)"]
    I --> B["Store them as Box&lt;dyn Trait&gt;<br/>in a Vec / Registry / Pipeline"]
    B --> D["Dispatch at runtime<br/>(the scheduler / registry picks one)"]
    D --> E["Errors flow up via Result + ?<br/>Absence via Option"]
    E --> C["Threads share via Arc,<br/>communicate via channels,<br/>I/O via async/await"]
```

A new feature is usually one more trait impl.

---

← [Ranked scanning](./ranking.md) · [Back to the index](./README.md)
