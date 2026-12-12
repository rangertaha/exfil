# 5 · The Other Scanners (`exfil-scan`)

← [Taint analysis](./taint.md) · Next: [The graph store →](./store.md)

Besides the [AST](./ast.md) and [taint](./taint.md) scanners, `exfil-scan` has
six more detection plugins. This page covers what each one finds, how, and the
limits that keep hostile input from turning a scan into a denial of service.

Source: [`crates/exfil-scan/src/`](https://github.com/rangertaha/exfil/tree/main/crates/exfil-scan/src):
`lib.rs` (regex + wiring), `expand.rs`, `ioc.rs`, `supply.rs`, `clamav.rs`,
`yara.rs`.

---

## 1. Two plugin shapes: `Scanner` vs `FileTask`

Most scanners use a simpler interface than the raw `FileTask`. The `Scanner`
trait takes content in and gives matches out:

```rust
pub trait Scanner: Send + Sync {
    fn name(&self) -> &str;
    fn applies(&self, path: &Path) -> bool;
    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>>;
}
```

`ScanTask<S>` wraps any `Scanner` into a `FileTask` that declares
`Bytes → Matches`. Every detection scanner is a `Scanner`. Only the archive
expander (`Bytes → Files`) implements `FileTask` directly.

```mermaid
flowchart TD
    subgraph SC["Scanner (Bytes → Matches)"]
        R[RegexScanner]
        SU[SupplyChainScanner]
        IO[HashIocScanner]
        CL[ClamavScanner]
        YA[YaraScanner]
    end
    subgraph FT["FileTask directly"]
        EX[ArchiveExpander<br/>Bytes → Files]
    end
    SC -->|wrapped by ScanTask| PIPE["Pipeline"]
    FT --> PIPE
```

Two pipeline builders put these together:

- `default_pipeline()` uses built-in rules only (expander, regex, supply-chain,
  AST, taint).
- `pipeline_with_rules(...)` is the full set. It also wires IOC, ClamAV, and
  YARA from loaded datasets, and returns the names of any regex rules it had to
  skip.

---

## 2. RegexScanner: secrets and patterns

The main scanner. It matches configured regex `Rule`s against file content, line
by line.

```mermaid
flowchart LR
    C["content bytes"] --> U["from_utf8_lossy → text"]
    U --> L["for each line (enumerate)"]
    L --> R["for each compiled rule"]
    R --> F{"regex finds<br/>a match on the line?"}
    F -->|yes| M["Match { rule, line, col,<br/>snippet, severity, cwe, cve }"]
    F -->|no| N["next"]
```

- Line-oriented: one match per line per rule, with a 1-based char column. The
  matched line is the snippet.
- Rust `regex`, not PCRE: the `regex` crate doesn't backtrack, so there's no
  lookahead/lookbehind. External rule sets (like gitleaks) that use those won't
  compile.
- Strict vs lenient loading: `new` fails on any bad pattern (fine for built-in
  rules). `new_lenient` collects the names of patterns it couldn't compile and
  keeps going (for third-party datasets that may use unsupported syntax).
- Hash-IOC rules are skipped here. A rule whose pattern is `sha256:...` isn't a
  regex, it's an [IOC hash](#4-hashiocscanner-known-bad-file-hashes). Both
  loaders skip those with `ioc::is_hash_ioc`, so the two scanners never both
  handle the same rule.

The built-in secret rules (AWS keys, GitHub tokens, etc.) are in
[`builtin.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-scan/src/builtin.rs). `default_pipeline` scans
with those.

---

## 3. ArchiveExpander: looking inside containers {#archive-safety}

A `.zip` (or `.tar`, `.tar.gz`, `.gz`, `.jar`, `.war`) is a container. The
expander turns it into in-memory `VirtualFile`s that the
[engine](./engine.md#archives) processes again. It's the one plugin here that
produces `Files`, not `Matches`.

Hostile archives are bounded by these limits:

| Limit | Default | Guards against |
|-------|---------|----------------|
| `per_entry` | 32 MiB | A single huge entry / decompression bomb |
| `total` | 256 MiB | Many entries summing to a huge payload |
| `max_entries` | 10,000 | Archives with millions of tiny entries |

```mermaid
flowchart TD
    A["archive bytes"] --> K{"kind by extension"}
    K -->|zip/jar/war| Z["expand_zip"]
    K -->|tar| T["expand_tar"]
    K -->|tar.gz/tgz| TG["gunzip (bounded) → expand_tar"]
    K -->|gz| G["gunzip (bounded)"]
    Z & T & TG & G --> LIM{"per-entry, total,<br/>max-entries caps"}
    LIM -->|within| VF["VirtualFile { path: 'arc.zip!inner', content }"]
    LIM -->|exceeded| STOP["stop / skip entry"]
```

- Decompression is bounded at the source. `gunzip` wraps the decoder in
  `.take(cap)`, so a 10 KB gz that expands to 10 GB gets cut off and can't use
  up memory.
- Whatever a cap or a read error leaves out is recorded. The expander returns
  `Expanded { files, complete }`, and an archive with `complete: false` is
  counted as only partly read, not as clean. An oversize zip or tar entry is
  skipped whole, never scanned cut short. A `.gz` past the cap keeps its
  prefix, since plain text still reads in order.
- Zip-slip has no effect. Entry names may contain `../` or absolute paths, but
  they're only used to build a display path `container!inner`. Nothing is
  written to disk (expanded entries are in-memory `VirtualFile`s), so a
  malicious entry name has no directory to escape.

---

## 4. HashIocScanner: known-bad file hashes

An IOC (Indicator of Compromise) feed lists hashes of known-malicious files. This
scanner computes each file's digest and looks it up:

```mermaid
flowchart LR
    F["file bytes"] --> H["compute only the digests<br/>the loaded IOCs use<br/>(MD5 / SHA-1 / SHA-256)"]
    H --> LK{"(algo, hash) in<br/>signature map?"}
    LK -->|hit| M["Match — Critical, CWE-506"]
    LK -->|miss| N["clean"]
```

- It only computes the algorithms it needs. If the feed only has SHA-256 IOCs,
  only SHA-256 is hashed. `applies` returns false when no hash IOCs are loaded,
  so hashing is skipped completely.
- `is_hash_ioc` parses a rule pattern like `sha256:abcd...` and checks that the
  hex length matches the algorithm. The regex scanner uses the same function to
  exclude IOC rules.
- It's a hash-map lookup with no content scanning, so it works on binary files
  too.

---

## 5. SupplyChainScanner: dependency risks, offline

This scanner checks dependency manifests (`package.json` for npm, `Cargo.toml`
for crates.io, `requirements*.txt` for PyPI) with no network feeds, using four
offline checks:

```mermaid
flowchart TD
    MAN["dependency manifest"] --> P["parse deps per ecosystem<br/>npm / PyPI / crates.io"]
    P --> C1["① Known-malware list<br/>→ Critical, CWE-506"]
    P --> C2["② Typosquat: edit-distance 1<br/>from a popular package<br/>→ High, CWE-829"]
    P --> C3["③ Insecure source: http:// dep<br/>→ Medium, CWE-829"]
    P --> C4["④ npm install hooks<br/>pre/post-install scripts<br/>→ Medium, or Critical if<br/>curl/wget/base64/eval/|sh"]

    classDef crit fill:#7c2d12,color:#fff
    class C1,C4 crit
```

- Typosquats are found with Damerau-Levenshtein (OSA) edit distance == 1
  against a curated list of popular packages: `reqeusts` (for `requests`),
  `loadash` (for `lodash`), etc. Names that are popular themselves are
  excluded, so `react` doesn't get flagged as a typo of `preact`.
- Install hooks are npm's classic supply-chain vector. A `postinstall` script is
  Medium by default, and Critical if it contains red-flag tokens like `curl`,
  `wget`, `base64`, `eval(`, `| sh`.

Each ecosystem has its own parser (JSON for npm, TOML for crates.io, line-based
for PyPI). Manifests that don't parse are skipped without an error.

---

## 6. ClamavScanner: antivirus signatures

exfil reads a subset of [ClamAV](https://www.clamav.net/) signatures, the open
antivirus database format:

```mermaid
flowchart LR
    SIG["ClamAV signature files"] --> H["hash sigs (.hdb/.hsb)<br/>hash:size:name"]
    SIG --> B["body sigs (.ndb)<br/>name:target:offset:hexsig"]
    H --> HM["HashMap keyed by (kind, digest)"]
    B --> AC["one Aho-Corasick automaton<br/>(literal hex only)"]
    FILE["file bytes"] --> HM
    FILE --> AC
    HM -->|"digest + size match"| MH["Match — Critical, CWE-506"]
    AC -->|"body pattern found"| MB["Match — Critical, CWE-506"]
```

- Hash signatures match a file's MD5/SHA-256, with an optional exact-size check.
- Body signatures are literal hex byte strings compiled into one
  [Aho-Corasick](https://docs.rs/aho-corasick) automaton, so one pass finds any
  of thousands of patterns. ClamAV wildcard syntax (`*`, `?`, `{...}`) isn't
  supported. Those signatures are skipped and counted.
- Aho-Corasick runs on raw bytes, so body sigs match binary files, unlike the
  text-oriented regex scanner.

---

## 7. YaraScanner: the malware-analyst's language

[YARA](https://virustotal.github.io/yara/) is the standard rule language for
describing malware families. exfil uses `yara-x`, a pure-Rust YARA engine, so
there's no C `libyara` dependency:

```mermaid
flowchart LR
    RULES["YARA rule text<br/>strings + condition + meta"] --> COMP["yara_x::Compiler → Rules"]
    FILE["file bytes"] --> SC["short-lived Scanner per file"]
    COMP --> SC
    SC -->|"rule matches"| M["Match 'yara:<id>'<br/>severity+CWE from meta{}"]
```

- Rules are compiled once from the concatenated source. Empty source gives a
  scanner that does nothing.
- A new `yara_x::Scanner` is created per file (the compiled `Rules` are
  `Send + Sync`, the scanner isn't).
- A finding's rule id is `yara:<identifier>`. Severity and CWE come from the
  rule's `meta` block, and default to High if not set.

---

## 8. The full detection lineup

All scanners, by the artifact they consume:

```mermaid
flowchart TD
    B([Bytes]):::seed
    B --> RE[RegexScanner<br/>secrets / patterns]
    B --> SU[SupplyChainScanner<br/>dependency risks]
    B --> IO[HashIocScanner<br/>known-bad hashes]
    B --> CL[ClamavScanner<br/>AV signatures]
    B --> YA[YaraScanner<br/>malware rules]
    B --> EX[ArchiveExpander] --> FILES([Files]) -.re-scanned by engine.-> B
    B --> AX[AstExtractor] --> AST([Ast])
    AST --> DC[DangerousCallScanner]
    AST --> TA[TaintScanner]
    RE & SU & IO & CL & YA & DC & TA --> M([Matches]):::term

    classDef seed fill:#1e40af,color:#fff
    classDef term fill:#166534,color:#fff
```

Each of these is a plugin on the same [DAG](./pipeline.md), and a new one is
added the same way. The [engine](./engine.md) runs whichever ones are in the
pipeline over every file, and their `Match`es go to the
[graph store](./store.md).
