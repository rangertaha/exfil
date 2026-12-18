# 3 · The AST Scanner (`exfil-scan::ast`)

← [The engine](./engine.md) · Next: [Taint analysis →](./taint.md)

Most secret scanners run regexes over raw text. That's fast, but a regex can't
tell a real call to `eval(user_input)` from the word "eval" in a comment or a
string. The AST scanner parses each source file into a syntax tree and looks at
structure instead of text, so it flags the call and ignores the comment.

This page covers what an AST is, how exfil parses 12 languages with one small
table, and how it detects dangerous calls.

Source: [`crates/exfil-scan/src/ast.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/ast.rs).

---

## 1. What is an AST, and why parse?

An Abstract Syntax Tree is the structured form of source code. Text is a flat
string. An AST is a tree that knows "this is a function call, its callee is
`os.system`, its argument is the variable `req`."

Take `os.system(req)`:

![What is an AST, and why parse?](../diagrams/ast-what-is-an-ast-1.svg)

A regex sees the characters `o s . s y s t e m ( r e q )`. The AST sees a call
node whose callee is `os.system`:

![What is an AST, and why parse?](../diagrams/ast-what-is-an-ast-2.svg)

The `comments_and_strings_are_not_flagged` test checks this: `eval` in a comment
and in a string produce zero findings.

---

## 2. The tool: tree-sitter

exfil parses with [tree-sitter](https://tree-sitter.github.io/), a parser
library with a grammar per language. Two things make it a good fit:

- It's error-tolerant. Broken or incomplete code still parses into a best-effort
  tree, which matters when scanning arbitrary files. Gibberish gives an empty
  result, never a crash.
- Every language's tree is walked with the same `Node` API: `node.kind()`,
  `node.child_by_field_name(...)`, `node.children(...)`. That's what lets one
  piece of code handle 12 languages.

The grammars are C code compiled at build time (via the `cc` crate). Everything
exfil writes on top is `unsafe`-free Rust.

Each grammar is compiled for a specific tree-sitter ABI. The core used to be on
tree-sitter 0.24, and the C# grammar (0.23) failed `set_language` at runtime: it
compiled but wouldn't load, so C# files quietly gave empty ASTs. Bumping the
core to 0.25 fixed C# and also unlocked Bash, Lua and PowerShell. The
`every_grammar_loads` test (in the `tests` module of
[`ast.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/ast.rs)) parses one source per language
and checks the language tag survives, so an ABI mismatch now fails the build
instead of finding nothing.

---

## 3. One table for twelve languages: `LangSpec`

Adding a language is usually one struct literal. A `LangSpec` describes how one
grammar names the things exfil cares about:

```rust
pub(crate) struct LangSpec {
    lang: &'static str,               // tag stored on the Ast, e.g. "python"
    extensions: &'static [&'static str], // file extensions selecting this language
    language: fn() -> tree_sitter::Language, // load the grammar
    call_kind: &'static str,          // node kind for a call, e.g. "call_expression"
    fn_field: &'static str,           // field holding the callee
    args_field: &'static str,         // field holding the argument list
    func_kind: &'static str,          // node kind for a function definition
    assign_kinds: &'static [&'static str], // node kinds for assignments
}
```

It's needed because grammars disagree on names. A function call is:

| Language | call node kind | callee field |
|----------|----------------|--------------|
| Python | `call` | `function` |
| JavaScript / TypeScript / Rust / Go / C / C++ | `call_expression` | `function` |
| Java | `method_invocation` | **`name`** |
| C# | `invocation_expression` | `function` |
| Bash / PowerShell | `command` | `name` / `command_name` |
| Lua | `function_call` | `name` |

The C-family languages share defaults (`DEFAULT_FN_FIELD = "function"`,
`DEFAULT_ARGS_FIELD = "arguments"`). The exceptions set their own fields. Two
real entries:

```rust
LangSpec {                              // Python
    lang: "python",
    extensions: &["py", "pyi"],
    language: || tree_sitter_python::LANGUAGE.into(),
    call_kind: "call",
    fn_field: DEFAULT_FN_FIELD,
    args_field: DEFAULT_ARGS_FIELD,
    func_kind: "function_definition",
    assign_kinds: &["assignment"],
},
LangSpec {                              // Java — note fn_field is "name"
    lang: "java",
    extensions: &["java"],
    language: || tree_sitter_java::LANGUAGE.into(),
    call_kind: "method_invocation",
    fn_field: "name",
    args_field: "arguments",
    func_kind: "method_declaration",
    assign_kinds: &["assignment_expression", "variable_declarator"],
},
```

`spec_for(path)` picks the spec by file extension. That's all the
language-selection logic there is.

### The two tiers of support

Not every language gets full analysis:

![The two tiers of support](../diagrams/ast-the-two-tiers-of.svg)

Bash and PowerShell `command` nodes have no argument-list node, and their
assignment targets are `variable_name`/`variable` nodes, not identifiers. So they
get dangerous-call detection by callee name (`eval`, `Invoke-Expression`,
`os.execute`) but no taint propagation. Their `assign_kinds` are empty on purpose
(see the bash/lua/powershell entries in
[`ast.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/ast.rs)). That's a deliberate false
negative: better silent than noisy. VB/VBScript aren't supported since there's
no maintained grammar.

---

## 4. The two tasks: extract, then scan

As shown in the [plugin DAG](./pipeline.md), the AST work is two plugins:

![The two tasks: extract, then scan](../diagrams/ast-the-two-tasks-extract.svg)

- `AstExtractor` parses bytes into an `Ast` once.
- `DangerousCallScanner` ([`ast.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/ast.rs)) flags
  calls to dangerous sinks.
- `TaintScanner` (the [next page](./taint.md)) follows untrusted input into those
  sinks, reusing the same parsed AST.

They're separate so the file is parsed once and analyzed twice (or more, as
scanners are added).

---

## 5. Extraction: walking the tree

`parse()` sets the grammar, parses, and walks the tree depth-first, collecting
three kinds of fact into an `Ast` (the type lives in `exfil-task`,
[`task/src/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-task/src/lib.rs)):

- symbols: every call site and function definition (`Symbol { kind, name, line }`).
- calls: call sites with argument facts, for taint (`Call`).
- assigns: assignments with right-hand-side facts, for taint (`Assign`).

`walk()` does the work. For each node it checks whether it's a call, a function,
or an assignment:

![Extraction: walking the tree](../diagrams/ast-extraction-walking-the-tree.svg)

The callee is the full dotted text: `os.system`, `child_process.exec`,
`std::process::Command::new`. The sink matcher needs the whole name to tell
`child_process.exec` from a bare `exec`.

### Two helpers that absorb grammar quirks

Two small helpers keep the walk uniform across grammars.

`first_identifier`: some assignment targets wrap an identifier instead of being
one. Go's `c := r.FormValue(...)` has an `expression_list` target, and a Rust
`let` has a pattern. The helper returns the node's text if it's an identifier,
otherwise it recurses to the first identifier inside, so a wrapped target still
gives a variable name.

`assignment_parts`: splits an assignment into `(target, rhs)`, trying field
names in order: `left` / `name` / `pattern` for the target, `right` / `value`
for the RHS. It ends with a positional fallback for C#, whose `var x = expr`
declarator holds the initializer as an unnamed child (no `value` field), so it
takes the last named child that isn't the target:

```rust
let rhs = node.child_by_field_name("right")
    .or_else(|| node.child_by_field_name("value"))
    .or_else(|| {                      // C#: initializer is an unnamed child
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .filter(|n| n.id() != target.id())
            .last()
    })?;
```

That fallback is why C# taint works. The `csharp_taint_from_console_readline`
test (tests module in [`ast.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/ast.rs)) covers
`var c = Console.ReadLine(); Process.Start(c);`.

---

## 6. Detection: `sink_for`

After the walk, `DangerousCallScanner` goes through the call symbols and asks
`sink_for(name)` whether the callee is a dangerous sink and how to classify it:

![Detection: `sink_for`](../diagrams/ast-detection-sink-for.svg)

It runs cross-language prefix checks first, then a `match` on the full name and
its last component. The order matters:

- Full-name checks come first so `child_process.exec` is a child-process sink,
  not a bare `exec`.
- The last-component fallback lets both `system` and `os.system` resolve.

Each sink has a rule name, `Severity`, CWE, and a short "what" string, which
become the finding's fields.

Some of what's detected across languages:

| Callee (any language) | Rule | CWE | Why |
|-----------------------|------|-----|-----|
| `eval(...)`, Lua `loadstring` | `ast-eval` | CWE-95 | Code evaluation |
| `os.system`, C `system` | `ast-os-command` | CWE-78 | Shell command execution |
| `child_process.exec` (JS/TS) | `ast-child-process` | CWE-78 | Child-process shell |
| `std::process::Command::new` (Rust) | `ast-process-command` | CWE-78 | Process execution |
| `exec.Command` (Go) | `ast-exec-command` | CWE-78 | os/exec command |
| `Process.Start` (C#) | `ast-process-start` | CWE-78 | Process start |
| `popen` / `execl*` / `execv*` (C/C++, Lua `io.popen`) | `ast-c-exec` | CWE-78 | popen/exec family |
| `Invoke-Expression` / `iex` (PowerShell) | `ast-powershell-iex` | CWE-95 | Expression evaluation |
| `os.execute` (Lua) | `ast-lua-os-execute` | CWE-78 | Lua shell execution |
| `Runtime.getRuntime().exec` (Java) | `ast-exec` | CWE-95 | Dynamic execution |
| `pickle.loads` (Python) | `ast-pickle` | CWE-502 | Unsafe deserialization |
| `yaml.load` (Python) | `ast-yaml-load` | CWE-502 | yaml.load without SafeLoader |

Each row has a language-specific test in the module: Go `exec.Command`, Rust
`Command::new`, Java `Runtime.exec`, C `system`/`popen`, TS `child_process`,
Bash `eval`, Lua `os.execute`/`loadstring`, PowerShell `Invoke-Expression`, C#
`Process.Start`.

---

## 7. End to end: one Python file

Here's `os.system(req)` inside a handler going through the whole flow:

![End to end: one Python file](../diagrams/ast-end-to-end-one.svg)

The engine's `ast_scanner_flags_dangerous_calls_and_stores_ast` test runs this
and also checks that the AST was stored and linked to the file with a `has_ast`
edge, which you can then follow with the store's
[`neighbors`](./store.md#5-traversal-neighbors) method.

---

## 8. Adding a 13th language

1. Add the grammar crate to
   [`exfil-scan/Cargo.toml`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/Cargo.toml).
2. Add one `LangSpec` entry to `specs()`: extensions, grammar loader, and the
   node-kind/field names its calls, functions and assignments use. To find
   those, print `tree.root_node().to_sexp()` on a sample. That's how Bash, Lua
   and PowerShell were mapped.
3. If it has language-specific sinks, add them to `sink_for`.
4. Add it to the `[plugins.ast].languages` list in
   [`config.toml`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-config/config.toml).
5. Write a test. `every_grammar_loads` covers the ABI check for free.

No changes to the walk, the engine, or the store.

---

**Next:** [Taint analysis](./taint.md) uses the same parsed ASTs to check
whether attacker-controlled data actually reaches a dangerous call.
