# 4 · Taint Analysis (`exfil-scan::taint`)

← [The AST scanner](./ast.md) · Next: [The other scanners →](./scanners.md)

The [AST scanner](./ast.md) flags any call to a dangerous sink. Taint analysis
checks whether attacker-controlled data actually flows into that sink.
`os.system("ls")` is fine, `os.system(user_input)` is a command-injection bug,
and taint tracking tells them apart.

Source: [`crates/exfil-scan/src/taint.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/taint.rs).

---

## 1. Source → propagation → sink

Taint analysis has three parts:

![Source → propagation → sink](../diagrams/taint-source-propagation-sink.svg)

1. Sources produce tainted data: `is_source`.
2. Propagation spreads taint through assignments: the forward pass in `analyze`.
3. Sinks are where tainted data becomes dangerous: `taint_sink`.

This task is an `Ast → Matches` plugin. It uses the `Ast` the extractor already
produced, so there's no extra parse. It reads the `calls` and `assigns` facts
the [AST walk](./ast.md#5-extraction-walking-the-tree) recorded.

---

## 2. The algorithm

`analyze` is a single forward pass, simple and cheap on purpose:

![The algorithm](../diagrams/taint-the-algorithm-1.svg)

The propagation pass:

```rust
let mut tainted: HashSet<&str> = HashSet::new();
for a in &ast.assigns {
    let from_source  = a.rhs_calls.iter().any(|c| is_source(c));
    let from_tainted = a.rhs_idents.iter().any(|i| tainted.contains(i.as_str()));
    if from_source || from_tainted {
        tainted.insert(a.target.as_str());
    }
}
```

Then the sink check: a call is flagged if a tainted variable is one of its
arguments (`via_var`), or if a source call is nested directly in its arguments,
like `os.system(input())` (`direct`).

Example (`a = request.args.get('x'); b = a; eval(b)`):

![The algorithm](../diagrams/taint-the-algorithm-2.svg)

The `transitive_taint_across_two_vars` test covers this case.
`untainted_constant_is_not_flagged` covers the opposite:
`cmd = 'ls -la'; os.system(cmd)` produces nothing, because `cmd` was never
tainted.

---

## 3. What counts as a source

`is_source` recognizes untrusted input across languages:

| Language | Sources |
|----------|---------|
| Python | `input`, `raw_input`, `request.*`, `os.environ` |
| JS/Node | `process.argv`, `process.env`, `req.body`/`req.query`/`req.params` |
| Go | `os.Args`, `os.Getenv`, `r.FormValue`, `r.URL.Query` |
| Rust | `std::env::var`, `std::env::args` |
| C# | `Console.ReadLine`, `Request.Query`, `Request.Form`, `QueryString` |

Most sources are member reads (`os.Args`, `process.argv`), not calls. The
[AST walk](./ast.md) records member accesses as source candidates so that
`process.argv[2]` is recognized as untrusted.

---

## 4. What counts as a sink

`taint_sink` mirrors the dangerous-call sinks but classifies them as injection
when they get tainted input. Like `sink_for`, it does a cross-language prefix
check first, then a `match`:

![What counts as a sink](../diagrams/taint-what-counts-as-a.svg)

The prefix check is there because of a real bug. Go's `exec.Command` has the
last component `Command`, which matched no `match` arm, so Go taint returned
nothing. Checking the full callee text first fixed it, and the
`go_taint_from_form_value` test now checks that
`c := r.FormValue("cmd"); exec.Command(c)` is flagged.

Every taint finding is `Severity::Critical`. A proven flow from untrusted input
to a dangerous sink is an exploitable bug, not a maybe.

---

## 5. Honest limitations

The module documents its own blind spots:

- Intra-file only: no cross-function or cross-file flow.
- Flow-insensitive: a single forward pass. It doesn't reason about branches or
  order beyond "assignments in source order."
- Call expressions only: subscript sources like `sys.argv[1]` aren't fully
  modeled.

It prefers false negatives over false positives. It would rather miss a
convoluted flow than flag a safe one, since a noisy scanner gets ignored.

---

**Next:** [the other scanners](./scanners.md): regex secrets, archive expansion,
IOC hashes, supply-chain checks, ClamAV, and YARA.
