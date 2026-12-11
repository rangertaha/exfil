# exfil — Architecture & Build Plan (Rust)

**exfil** (**EX**amine **F**iles, **I**nfrastructure & **L**ibraries) is an offline, cross-platform, plugin-based
filesystem-analysis and SAST engine. It builds a queryable graph of files →
AST → findings → rules with full provenance, backed by an embedded database.
Written in Rust for a single portable binary, fast parallel scanning, and
native multi-language parsing.

This document supersedes the Go prototype and the earlier Go plan.

## Principles

- **Extensible** — sources, scanners, and reporters are traits with registries.
- **Scalable** — parallel, gitignore-aware walking; content-hash dedup;
  incremental rescans; a real query engine instead of hand-rolled indexes.
- **Modular** — a Cargo workspace of small library crates + a thin CLI binary.
- **Offline & private** — no network to analyze; nothing leaves the machine.
- **Cross-platform** — one pure-Rust binary builds and scans on Windows, macOS,
  Linux, and Unix.

## Locked decisions

| Area | Decision |
|---|---|
| Language | **Rust** (workspace of crates + `clap` CLI) |
| Store | **SurrealDB only**, embedded, pure-Rust `SurrealKV` engine (not RocksDB). No IPLD layer. |
| Content addressing | Content hashes (**blake3**) as SurrealDB record IDs → dedup + integrity |
| Graph | SurrealDB records + `RELATE` edges (files/AST/findings/rules/datasets/sources) |
| Scanners | `regex`, **tree-sitter** AST (multi-language), tree-sitter taint, **yara-x** |
| Scan model | Parallel (`rayon` + `ignore` walker); stat fast-path incremental |
| VFS coverage | A record for **every regular file** (metadata + hash, never contents) |
| Provenance | Finding → Rule → Dataset → Source edges |
| Config | **TOML** via `toml`, embedded default (`include_str!`), per-plugin `[plugins.<name>]` tables |
| Platforms | Windows/macOS/Linux/Unix; metadata via `cfg`-gated `MetadataExt` |

## Workspace layout

```
exfil/
  Cargo.toml                 # workspace
  crates/
    exfil-core/     domain types: FileMeta, Symbol, Rule, Dataset, Match, VirtualFile, Severity
    exfil-task/     ✅ plugin DAG: Artifact/ArtifactKind, FileTask, Pipeline (toposort)
    exfil-store/    SurrealDB graph store: schema, upsert, queries, DAG-CBOR export
    exfil-scan/     ✅ Scanner trait + ScanTask: regex, supply-chain, archive-expand, tree-sitter AST, taint, IOC, ClamAV, YARA
    exfil-source/   Source trait + registry: builtin, file, http (reqwest)
    exfil-report/   ✅ Reporter trait: text, json, markdown, junit, sarif + directory hotspots
    exfil-model/    ✅ path model (two-chain HMM) ranking what a scan looks at first
    exfil-config/   ✅ TOML config with embedded default + per-plugin decode
    exfil-mcp/      ✅ MCP server (stdio JSON-RPC, hand-rolled): 30 tools over the whole CLI surface
    exfil-engine/   ✅ orchestration: walk, incremental, expand, commit; run-level stages (fetch→scan→report);
                       setup.rs = shared store opening + pipeline building
    exfil-remote/   ✅ non-local sources (processes/TCP/web) + target.rs = shared scan-target dispatch
  crates/exfil-cli/ (bin "exfil")  ✅ clap commands + progress gauge (the
    mutt-style `exfil tui` workbench was built here too, then later removed)
```

## Plugin orchestration (implemented)

Two levels of dependency-ordered orchestration replace the old fixed
"read then scan" sequence:

- **Per-file DAG** (`exfil-task`) — plugins are `FileTask`s declaring the
  `ArtifactKind` they consume/produce (`Bytes`, `Files`, `Ast`, `Matches`). A
  `Pipeline` topologically sorts them (Kahn's algorithm) and fails fast on
  cycles or missing producers. This is how the archive expander (`Bytes →
  Files`) runs before scanners, and how a future AST scanner (`Bytes → Ast`)
  will slot in ahead of taint (`Ast → Matches`) automatically.
- **Data retrieval / unpack / expand** — the `archive-expand` task turns a
  container's bytes into `VirtualFile`s; the engine re-runs the pipeline over
  them (depth-capped, zip-bomb-bounded) and links each to its container with a
  `contained_in` graph edge, so scanners see files inside zip/jar/tar/gz with
  no changes.
- **Run-level stages** (`exfil-engine::run`) — `RunStage`s sequence a whole
  invocation **fetch → scan → report**, sharing the graph through `RunCtx` and
  communicating *through* it (scan writes findings, report reads them). Fetch
  is a declared stub until sources (M2) land; reporting is live via
  `exfil-report` (`exfil report --format text|json|markdown`).

Plugins are `Box<dyn Trait>` registered in registries at startup (compiled-in).

## Crate choices

| Concern | Crate | Notes |
|---|---|---|
| CLI | `clap` (derive) | subcommands, help, completions |
| Store | `surrealdb` (`kv-surrealkv`) | embedded, pure-Rust, graph + query |
| Hashing | `blake3` | content IDs; fast |
| Walk | `ignore`, `rayon` | gitignore-aware, parallel |
| Regex | `regex`, `aho-corasick` | multi-pattern scanning |
| AST | `tree-sitter` + grammars | Go, Python, JS/TS, Rust, C/C++, Java, … |
| YARA | `yara-x` | official Rust YARA engine |
| HTTP | `reqwest` (rustls) | dataset + model downloads, no OpenSSL |
| Progress | `ratatui` | inline scan progress gauge |
| Config | `toml` | pure-Rust, mature, per-plugin tables |
| Serde | `serde`, `serde_json` | reports, MCP |
| Async | `tokio` | SurrealDB + reqwest are async |

**Build note:** tree-sitter grammars are C (compiled via the `cc` crate at
build time); cross-compilation uses `cargo-zigbuild`/`cross`. Everything else is
pure Rust (SurrealKV, yara-x, rustls), so there is no system C/C++
library dependency.

## Graph data model (SurrealDB)

Records (tables) with content-hash IDs where dedup matters, connected by graph
edges. The graph is naturally queryable and traversable — no hand-built index.

**Tables**
- `file` (id = `blake3(content)`) — `{ path, abs, host, mode, uid, gid, user, group, size, mtime, hash }` (metadata only).
- `ast` — `{ lang, symbols: [{kind,name,line}] }`.
- `source` — `{ name, scheme, ref }`.
- `dataset` — `{ name }`.
- `rule` (id = hash of definition) — `{ name, pattern, description, severity, cwe, cve }`.
- `finding` — `{ line, col, snippet, severity, cwe, cve }`.
- `scan` — `{ root, host, started_at, files, matches, counts }` (the run/root).

**Edges (`RELATE`)**
- `file ->has_ast-> ast`
- `finding ->in_file-> file`, `finding ->at_ast-> ast`, `finding ->flagged_by-> rule`
- `rule ->from_dataset-> dataset ->from_source-> source`
- `scan ->includes-> file`

**Example queries** replace the hand-rolled Go logic:
- search: `SELECT * FROM finding WHERE cwe = 'CWE-78'`
- graph: `SELECT ->flagged_by->rule->from_dataset->dataset FROM finding`
- analyze: `SELECT severity, count() FROM finding GROUP BY severity`

**Stores / locations**
- Findings DB: local, at `--store` (default `.exfil/`), removed by `exfil store clean`.
- Datasets + rules DB: user config dir (`~/.config/exfil/…`), survives `clean`.
  (Two SurrealDB namespaces/databases, or two embedded instances.)

## Scan pipeline

1. **Walk** with the `ignore` crate (respects `.gitignore`, skips the store);
   feed entries to a `rayon` pool.
2. **Incremental**: compare `(path, size, mtime)` to the last scan's record;
   unchanged → reuse the existing `file`/`ast`/`finding` records, skip reading.
3. **Read once**: stream the file through one pass that computes the blake3 hash
   and feeds the applicable scanners (AST/taint get the buffered source; regex
   streams).
4. **Upsert** `file`, `ast`, and `finding` records + edges (dedup by content id).
5. **Stream** matches to stdout as found.
6. **Commit**: write the `scan` record, mark it current, persist the manifest.

## Cross-platform metadata

One `fn platform_meta(&Metadata) -> PlatformMeta`, `cfg`-gated:
- `cfg(unix)` — `std::os::unix::fs::MetadataExt`: uid/gid (→ user/group), inode, ctime, mode.
- `cfg(windows)` — `std::os::windows::fs::MetadataExt`: attributes/times; best-effort owner SID → account.
- fallback — portable `Metadata`: mode/size/mtime.

Portable core (path, host, mode, size, mtime, blake3) everywhere; platform
fields fill in where available. ACL/xattr and security labels are a follow-up.

## Offline embedded LLM (removed)

An `Enricher` seam with a rule-based triage-note implementation shipped in an
`exfil-llm` crate, alongside a Rhai (`exfil-script`) enricher for user-written
triage rules, with a Candle/GGUF model as the intended future implementation.
Both crates have since been **removed**: the rule-based notes restated what the
finding's severity and CWE already said, and the model never landed. `exfil
enrich` remains as the MITRE CWE-name annotation pass, which was always
independent of the enricher.

Agent-driven triage now happens through the
[MCP server](./architecture/integrations.md) instead — an agent reads the graph
and reasons about it directly, rather than exfil pre-writing a note into every
record.

## Plugin traits

```rust
trait Source   { fn name(&self)->&str; fn handles(&self,scheme:&str)->bool;
                 async fn fetch(&self, r:&str) -> Result<Dataset>; }
trait Scanner  { fn name(&self)->&str; fn applies(&self,p:&Path,m:&Metadata)->bool;
                 fn scan(&self, p:&Path, content:&[u8]) -> Result<Vec<Match>>; }
trait Reporter { fn name(&self)->&str; fn report(&self, w:&mut dyn Write, a:&Analysis)->Result<()>; }

// opt-in capabilities:
trait Updater { async fn update(&self) -> Result<()>; }         // refresh datasets
```

The engine reads each file once and passes `content` to scanners.

## Commands

```
exfil sources | pull | update | datasets | rules
exfil scan [path]        # parallel, incremental, streaming
exfil search [query]     # SurrealQL under the hood (rule/lang/cwe/severity)
exfil graph  [query]     # findings graph (dot/json) via traversal
exfil analyze [query]    # summary: counts, severities, hotspots
exfil report  [query]    # full report (text/json/markdown/junit/sarif/pdf)
exfil enrich             # annotate findings with MITRE CWE names
exfil config | clean | gc | mcp | get <id>
```

`pull` downloads dataset refs into the catalog with concurrent progress bars.

## Config (TOML, embedded default)

Per-plugin config is a `[plugins.<name>]` table; each plugin decodes its own
table into its own struct (the "custom fields per plugin").

```toml
store = ".exfil"

[plugins.regex]
datasets = ["security", "gitleaks"]

[plugins.ast]
languages = ["go", "python", "javascript"]

[plugins.yara]
rules = ["datasets/example.yar"]

[[update]]
name = "security"
ref = "builtin://security"
```

## Risks & tradeoffs

- **Rewrite cost** — the ~2.5k-line Go prototype is discarded; Rust iteration is
  slower. Mitigated by reusing its proven data model and rule sets.
- **tree-sitter C grammars** — build needs a C compiler (`cc`); cross-compiles
  via `zigbuild`. The only non-pure-Rust piece; well-trodden.
- **No IPLD** — SurrealDB is the sole store; content-hash record IDs give dedup
  and integrity. Merkle-DAG portability is out of scope (revisit only if a
  content-addressed export is ever needed).
- **Store size on huge trees** — a record per file; incremental + `gc` bound it.


## Graph-vim workbench (removed)

A layered "neovim for graph traversal/editing" over the findings graph was
built out (pluggable viewers in `exfil-view`, a two-pane edge-following
navigator, field/edge CRUD with undo/redo, and remappable vim keymaps) and
shipped as the `exfil tui` command. It has since been
removed (along with the `exfil-view` crate); it may return in a future
release.

## Backlog

Grouped by theme. ✅ marks shipped work, kept for context; everything else is
open. Many OS/platform items share one dependency — **NVD CVE/CPE matching** —
flagged where it applies. Earlier infrastructure already shipped: plugin
orchestration (the `exfil-task` DAG), dataset sources + catalog + pull/CRUD,
IOC feeds (hash + content), and ClamAV-style signatures. (An SSH remote-host
scanner was built here too, then removed — see the SSH-pivot item.)

### Ecosystems & version matching

The Dealer dependency-scan session (Dec 2026 — rez-api / sftp-service /
tsd-cirro-signalr) drove the first of these:

- **NuGet ecosystem (.NET)** — ✅ done. `Ecosystem::NuGet`, `NuGetVersion`
  ordering, and parsers for `packages.lock.json` / `packages.config` /
  `*.csproj` / `*.vbproj` / `*.fsproj` / `Directory.Packages.props` (Central
  Package Management, incl. `<GlobalPackageReference>`), matched against OSV's
  `NuGet` feed (`osv://nuget`). Verified on rez-api (AutoMapper, Newtonsoft.Json
  and JwtBearer CVEs), which previously scanned clean because `.csproj`
  references were never parsed.
- **Maven / Gradle ecosystem (Java)** — ✅ done. `Ecosystem::Maven`
  (`groupId:artifactId` coordinates, case-sensitive) with a faithful port of
  Apache Maven's `ComparableVersion` ordering, and parsers for `gradle.lockfile`
  (exact resolved versions), `pom.xml` (`<dependency>`, skipping `<exclusions>`
  and unresolved `${property}`/managed versions) and `build.gradle(.kts)` string
  coordinates, matched against OSV's `Maven` feed (`osv://maven`). Verified on a
  fixture (Log4Shell and jackson-databind CVEs from both pom and lockfile).
- **Maven/Gradle version resolution (follow-ups to the above)** — the Java
  parsers skip coordinates they can't resolve to a concrete version; close the
  gaps so more real dependencies get matched:
  - Resolve `pom.xml` `${property}` versions from `<properties>` (and
    `project.version`) instead of routing them to unparsed.
  - Parse Gradle **version catalogs** (`gradle/libs.versions.toml`) and the
    `libs.*` aliases that reference them.
  - Handle Gradle map-form (`group:'g', name:'a', version:'v'`) and
    interpolated (`"g:a:$ver"`) dependency declarations, not just quoted
    `g:a:v` string tokens.
  - De-duplicate versions declared in `<dependencyManagement>` against the
    `<dependencies>` that inherit them, and keep classifier coordinates distinct.
  - Factor the shared XML element/attribute scanning out of `nuget.rs` and
    `maven.rs` into one helper used by both.
- **NuGet floating/range versions** — the NuGet parser matches only an exact
  resolved version; floating (`1.0.*`) and range (`[1.0,2.0)`) `.csproj`
  references are reported as unparsed rather than range-matched. Prefer
  `packages.lock.json`, or evaluate the range against advisories.
- **More OSV ecosystems** — extend version-aware matching to the OSV ecosystems
  not yet covered, notably Pub (Dart) and Hex (Erlang/Elixir).
- **Supply-chain detection, dataset-driven** — ✅ v1 shipped: heuristics in
  `exfil-scan::supply` (known-malware list, typosquats, install hooks, insecure
  sources) plus version-aware matching in `exfil-scan::vuln` — lockfiles for
  the supported ecosystems against a local OSV.dev index (`osv://`), including
  OSV's malicious-package reports (covers `ua-parser-js`-style version hijacks).
  Remaining ecosystem work is the two items just above; in-image OS packages are
  the Docker item below.

### OS & platform inventory (CPE-based)

- **CVE/CPE (NVD) matching for installed packages** — vulnerability matching
  needs a package name *and* an exact version from a manifest. Packages
  installed by name without a pinned version (yum/apt, `pkg.installed`, Qualys
  RPMs) have neither, so their CVEs are missed — e.g. the yum-installed Salt on
  the SFTP hosts and CVE-2026-59325 (Salt GPG-verify bypass). Add NVD CVE+CPE
  ingestion (the `mitre.rs` "CVE/CPE later" note) and a host/image
  package-inventory → CPE matcher so unpinned OS packages are covered.
- **Windows software inventory + CPE matching** — there is no Windows OS
  backend; `vuln/os/` is apk/dpkg/rpm/release (all Linux). Add a Windows
  inventory source (registry `Uninstall` keys + the MSI database +
  Add/Remove Programs, and Windows container-image layers which have no
  apt/yum) producing `(name, version)`, plus the by-name package managers
  (Chocolatey, winget, Scoop, and PowerShell `.psd1` `RequiredModules`).
  None of these have an OSV ecosystem, so they match against **NVD CVE/CPE**
  (depends on the CVE/CPE item above); this is the highest-leverage Windows
  gap — it also unblocks the MSRC and container-image items.
- **Windows patch / KB level (MSRC)** — map installed KBs against Microsoft
  Security Response Center advisories to flag missing security updates
  (`CVE-… fixed by KBxxxxxxx, not installed`). Add MSRC (CVRF / MSRC API) as
  a new dataset source alongside OSV/CWE/KEV/EPSS; OSV carries no MSRC feed.
- **PE / Authenticode binary analysis** — no PE parsing exists (no
  `goblin`/`pelite`). Add version-resource (`VS_VERSIONINFO`) extraction from
  `.exe`/`.dll`/`.sys` → CPE, Authenticode signature verification
  (unsigned / broken chain / revoked cert), and .NET managed-PE assembly
  metadata (AssemblyVersion, strong-name).
- **Vulnerable-driver detection (BYOVD)** — inventory `.sys` drivers and
  match against the **LOLDrivers** dataset and Microsoft's recommended driver
  block list, surfacing known-exploitable drivers as findings.
- **Windows misconfig + traversal correctness** — Windows-shaped config and
  path handling: `web.config`/`app.config` secrets and `machineKey`, unquoted
  service paths, weak service/task ACLs, registry-hive scanning; plus scanner
  traversal correctness on Windows (backslash separators, case-insensitive
  paths, alternate data streams, long `\\?\` paths, reparse points) and a
  smoke test that the single binary builds for `x86_64-pc-windows-msvc`.
- **macOS software + systems** — no macOS inventory or bundle handling. Add a
  macOS software source (`pkgutil` receipts, `/Applications` and other `.app`
  bundles via `Info.plist` `CFBundleShortVersionString`, Homebrew, Mac App
  Store) producing `(name, version)` → **NVD CVE/CPE** (no OSV ecosystem,
  depends on the CVE/CPE item above); plus macOS-shaped checks — code-signing /
  notarization / Gatekeeper state, `launchd` LaunchAgents/Daemons,
  configuration profiles — and Mach-O binary parsing (universal/fat binaries,
  embedded `LC_*` load commands, linked dylibs) alongside the Windows PE work.
- **iOS + Android app scanning** — no mobile app handling. Android: parse
  `.apk`/`.aab` (`AndroidManifest.xml`, `classes.dex`, bundled `.so` native
  libs, embedded SDK versions) — app-level Gradle/Maven deps already match via
  the Maven ecosystem, but the compiled artifact and its native/third-party
  SDKs do not. iOS: parse `.ipa` (`Info.plist`, embedded `.framework`s, Mach-O
  slices). Match known-vulnerable mobile SDKs and emit a mobile SBOM; flag
  signing/entitlement and ATS misconfig.
### Targets & remote scanning

- **Docker image scanning (beyond registry pull)** — registry image pull +
  layer overlay + filesystem scan already exist (`exfil-remote/src/image/`).
  The gaps: (a) **local image sources** — the running Docker/containerd daemon's
  images and `docker save` / OCI-layout tarballs, not only a remote registry;
  and (b) **in-image inventory for the image types that lack it** — Linux
  dpkg/apk/rpm databases are already recognised at their image-internal paths
  and matched (`os::db_kind`/`os::parse`), but **Windows base images**
  (registry/MSI) and the **BerkeleyDB/NDB rpm** formats (`var/lib/rpm/Packages`,
  `Packages.db`, currently bailed as unsupported) are not, so those layers'
  packages get no version→CVE matching.
- **RDP / Windows remote-host scanning** — the SSH remote-host channel was
  removed, and there is no Windows equivalent. Add a remote Windows target
  (RDP, or WinRM/SMB for file and inventory access) so a Windows host can be
  scanned remotely the way SSH once reached Linux hosts — pairs with the SSH
  pivot item and feeds the Windows inventory/CPE matcher above.
- **Remote package targets** — scan a published package by name without
  downloading it by hand: `npm://lodash@4.17.15`, `pypi://requests==2.31.0`,
  `crates://serde@1.0.200` (and Maven, NuGet, RubyGems…). Fetch the artifact
  from its registry, then scan it like an archive. Same fetch-then-scan shape
  as the `image://` target.
- **Remote code repository targets** — `git://`/`github://` (and GitLab,
  Bitbucket) targets that clone a repository and scan it, including **secrets
  in git history** (committed then deleted), which a working-tree scan misses.
- **Cloud storage targets** — scan buckets and containers in place:
  `s3://bucket/prefix`, `gs://bucket/prefix`, `az://account/container/prefix`
  (and S3-compatible stores such as MinIO and R2 through an endpoint
  setting). List objects, stream each through the normal pipeline (archives
  expanded as usual), with the provider's standard credentials chain, size
  and object-count caps, and unexamined objects reported rather than
  skipped silently. Read-only; online, so only for storage the user is
  authorized to read.
- **Datastore targets** — scan the contents of a running data store the way
  the SQLite expander scans database files: `elasticsearch://host/index`,
  `opensearch://host/index` (read documents over the REST API), `sqlite://`
  for a database file or server, and `ftp://host/path` (and FTPS) to walk and
  read files over FTP. Each streams records or files through the normal
  pipeline, read-only, with credentials from the target or config, size and
  count caps, and unexamined items reported. Online, so only for stores the
  user is authorized to read.
- **SSH pivot to hosts found in findings** — when a scan turns up SSH material
  on the scanned machine (a private key, or a username/password/host), offer to
  connect over SSH with *those discovered credentials* and scan the remote
  system too, following the chain. Not available today: the SSH remote-host
  scanner was built and then removed, and this would revive it as a starting
  point. Opt-in and bounded (a host allowlist, a hop limit, no loops), since it
  reaches out to other machines using found secrets. Online and sensitive —
  only ever for hosts the operator is authorized to access (authorized fleet
  assessment, not third-party hosts).

### Performance

- **Performance metrics + instrumentation** — the engine tracks almost no
  timing today: its `Summary` carries only `store_time`, and the only other
  clock is the stop-after `Budget::Time`. Instrument the pipeline end to end —
  per-stage (fetch → walk → expand → scan → report → commit), per-scanner
  (regex / AST / taint / IOC / ClamAV / YARA / vuln), and per-source — with
  wall-clock, file and byte throughput (files/s, MiB/s) and allocation/peak-RSS
  where cheap. Surface it as a `--timing`/`--stats` report section and an
  optional machine-readable export (JSON, and `tracing` spans for flame-graph
  capture), so the slow scanners and hot directories are visible and the
  profile can gate regressions in CI. Goal is to *find and fix* bottlenecks,
  not just measure.
- **Overlap scanning with store writes, and batch them** — today the walk
  finishes before persisting starts, every result is held in memory until
  then, and each file is its own transaction. Drain a bounded channel while
  the walk runs and write ~256 files per transaction. Biggest remaining
  speed-up for very large trees; changes how the scan uses the async runtime.
- **Reuse YARA scanners across files** — `yara_x::Scanner` is built per file;
  keep a pool per thread (needs the compiled rules to live for the run).
- **Parse a package's version once in vulnerability matching** — `affects`
  re-parses it per listed version (~0.5 s worst case for 2000 packages × an
  800-version advisory).

### MCP & integration

- **MCP: full task execution + per-call performance** — the MCP server already
  exposes ~30 tools over the CLI surface (`exfil-mcp`), but it is CLI-command
  shaped, not task shaped. Close the gap so every unit of work is runnable over
  MCP: (a) audit CLI-action → MCP-tool parity and add any missing mutating
  tools, and (b) expose the plugin task/pipeline DAG (`exfil-task`
  Artifact/FileTask/Pipeline) so an agent can enqueue and run an arbitrary
  task/pipeline, not only the fixed top-level commands. Then (c) attach the
  per-call performance measurements from the metrics item above to each tool's
  structured output (stage/scanner timings, files/s, bytes scanned), so an MCP
  client can both drive the whole system and see what each call cost.
- **MCP scan parity (decision needed)** — the MCP `scan` tool skips three CLI
  checks: that a path exists, the active-scan permission gate, and model
  staleness/calibration warnings. Decide whether MCP should apply them.

### Operations & datasets

- **Provision dataset signing / publishing** — `exfil dataset update
  osv://all` in published mode refuses without signing keys, so only
  `--from-source` works. Set up the signing keypair and a signed, published
  dataset channel so operators pull trusted datasets without `--from-source`.
- **Built-in scheduler / watch mode** — there is no `exfil watch`/daemon;
  continuous "update datasets → scan → diff → report" needs an external
  cron/systemd wrapper (`exfil-audit.sh`). Add a first-class scheduled mode
  (interval, since-last-scan diff, non-zero exit on new CRITICAL/HIGH) so
  new-CVE alerting is built in.
- **Ship an initial trained dataset** — exfil ships no trained model today:
  `exfil train` fits a path model from the user's own scan history, so
  `--budget`/`--ranked` start in walk order on a fresh install. Ship a
  starter model (and training data) built from public repositories so
  "find the likely leaks first" works on day one.

### Correctness & refactors

- **Refactors**: a typed `Dataset` enum in place of reference strings; one
  HTTP client builder and capped body reader shared across crates (and caps
  on the unbounded downloads in `exfil-source`); reporter metadata
  (`media()`, aliases) so `FORMATS`, `reporter_for` and MCP's format list come
  from one table; move the pre- and post-scan checks the CLI and MCP repeat
  into one place.
- **Suspected, unverified** — confirm and fix:
  - tar entries over 32 MiB are silently truncated, and a `.tar.gz` stops at
    256 MiB, without marking the container as not fully examined;
  - archives nested deeper than 8 levels are silently dropped;
  - stale AST and indicator records survive a rescan that produced none;
  - a private-registry crate (`registry+`/`sparse+`) with a public crate's
    name may be matched against crates.io advisories;
  - two concurrent pulls of one image write the same `.part` file.
- **Major dependency upgrades** — ✅ `zip` 2 → 9.9, `surrealdb` 2 → 4.1, and
  `yara-x` 1.19 → 1.25 (which drops the vulnerable transitive zip 8). RustSec
  advisories went from 55 to 13; the rest are in unrelated dependencies (see
  **Zero out exfil's own advisories** under Professionalization). The
  semver-compatible updates are still on `chore/deps`, not yet pushed.

### Detection content & reporting

- **IaC and config misconfiguration, the rest** — Dockerfile and Kubernetes
  checks are done (Rego, Trivy-compatible inputs; all 203 of trivy-checks'
  Docker and Kubernetes checks load and run), Terraform (conftest-style
  input, exfil's own checks), Helm (rendered with `helm template`) and
  CloudFormation (YAML/JSON, detected by content, exfil's own AWS checks).
  CloudFormation resolves Parameters (defaults), Mappings and the parameter
  parts of `!Sub` within a template. Still to do: Trivy's Terraform/
  CloudFormation/cloud checks (they read its Go cloud model, which would have
  to be rebuilt); Terraform variables across files and modules; CloudFormation
  nested stacks and cross-stack `Fn::ImportValue`; per-field line numbers in
  manifests; and fetching trivy-checks with `exfil update` rather than a
  manual checkout.
- **License detection** — identify each dependency's and file's license with
  `askalono` (pure Rust, SPDX license list), for license findings and an
  allow/deny policy.
- **SBOM output** — CycloneDX and SPDX reports of the packages a scan found.
- **Sigma rules** — detection rules for logs, run by the log scanner.
- **Nuclei templates** — YAML web and network vulnerability checks, for the
  crawl and TCP targets.
- **capa rules (Mandiant)** — what a binary can do ("encrypts files",
  "injects into processes"), for executables in trees and images.
- **Semgrep rules** — code patterns for the AST and taint scanners; check
  each rule set's license before shipping it.
- **Suricata/Snort rules** — network signatures, mainly for packet captures.
- **Neo23x0 signature-base** — free YARA rules plus filename and hash IOCs,
  as a dataset source.
- **abuse.ch feeds** — MalwareBazaar file hashes, URLhaus URLs and ThreatFox
  IOCs, for the hash and network IOC scanners.
- **Fuzzy hashing** — TLSH or ssdeep (both have Rust crates), to flag files
  similar to known malware when the exact hash differs.
- **XMP photo metadata** — the EXIF scanner does not read XMP yet (editing
  software, document IDs, creator names).

## Professionalization

The engine is capable, but "a professional tool" is the trust, correctness, and
integration layer *around* it. Already in place: a 3-OS CI matrix (fmt +
`clippy -D warnings` + 800+ tests), a 5-target release pipeline with checksums,
README / LICENSE (GPL-3.0) / CHANGELOG, and an mdBook. Missing, roughly in
priority order:

### Trust in the tool itself (highest priority)

- **Zero out exfil's own advisories** — a vulnerability scanner must not ship
  with known-vulnerable dependencies, so this stays release-blocking until it
  reaches zero. ✅ Major step done: `zip` 2→9.9, `surrealdb` 2→4.1 and `yara-x`
  1.19→1.25 took RustSec advisories from **55 to 13**, and zip is fully
  cleared. The remaining 13 are in other dependencies: the rustls TLS family
  (`rustls`, `rustls-webpki`, `webpki-roots`, also reachable through
  surrealdb's ws/http protocols), `cookie` (via `webdriver`/`fantoccini`),
  `curve25519-dalek` (via `ed25519-dalek`), `libsqlite3-sys` (via `rusqlite`),
  `ruzstd`, `crypto-bigint`, `rustix`, and `rsa` (RUSTSEC-2023-0071, which has
  no upstream fix). Most should clear with semver-compatible bumps (the pending
  `chore/deps` updates); `rsa` needs an upstream fix or its dependent removed.
- **`cargo-deny` in CI** — ✅ added (`deny.toml` + a CI job): licenses, banned/
  duplicate crates, and source registries are **enforced** (green today); the
  RustSec advisory check runs **informational** for now (13 remaining, down from
  55) and flips to **blocking** once the advisory debt above is cleared.
- **SurrealDB BUSL-1.1 license** — `cargo-deny` surfaced that SurrealDB (now
  4.x, which ships as 27 sub-crates) is under the **Business Source License
  1.1**: source-available, not an OSI/FSF licence. That is a genuine
  compatibility question for a GPL-3.0 project and for redistribution. It is
  allowed today as a **documented, scoped exception** in `deny.toml` (not
  hidden). Resolve it: confirm the terms are acceptable for exfil's
  distribution, or move the store off BUSL (SurrealKV alone, or another embedded
  engine). Upgrading does not change this, since 4.x is BUSL-1.1 too.
  `deny.toml` pins the license file's hash, so a surrealdb upgrade that alters
  the license text fails the gate and forces a re-review.
- **Signed releases + provenance** — releases carry checksums but no
  **signatures (cosign/sigstore), SLSA provenance, or an attached SBOM**. Add
  all three. (Shares the keypair/signing work with the **dataset signing**
  item, so datasets and binaries are both verifiable.)

### Correctness honesty (what separates a real SAST tool)

- **"Not fully examined" must always be honest** — resolve the **Suspected,
  unverified** bugs (silent tar truncation, dropped nested archives, stale
  records). A scan that silently misses content is worse than no scan; for a
  security tool this is a correctness-*and*-trust issue.
- **First-class suppression / baseline** — `.exfilignore`, inline
  `# exfil:ignore` with a justification, a baseline file, and an audit trail,
  so findings can be triaged without losing the signal.
- **Accuracy regression corpus** — precision/recall measured against known-
  vulnerable fixtures, run in CI, so detection cannot quietly regress.
- **Reproducible results** — pin the OSV snapshot and record dataset versions
  in every report.

### Adoption & integration

- **CI integration surface** — a reusable **GitHub Action**, SARIF upload to
  GitHub code scanning (SARIF output already exists — package the integration),
  a pre-commit hook, and documented **severity-gated exit codes**.
- **Distribution beyond raw binaries** — `cargo install`, a Homebrew tap, a
  container image, deb/rpm, Scoop/winget; ship **man pages + shell completions**
  (clap generates both) inside the release tarballs.
- **Published benchmarks** — throughput and precision/recall vs. trivy / grype /
  semgrep on a standard corpus (depends on the **Performance metrics** item).

### Governance & stability

- **Governance files** — ✅ `SECURITY.md` (private vulnerability disclosure),
  `CONTRIBUTING.md`, and `.github/dependabot.yml` added. Still to add:
  `CODEOWNERS`, a `CODE_OF_CONDUCT.md`, and issue/PR templates.
- **Stability commitment** — exfil is `0.0.1` with no documented semver policy
  and no pinned output-format schema (SARIF/JSON). Publish a versioning and
  deprecation policy and freeze the machine-readable output contracts so CI
  consumers can depend on them.
- **Per-finding documentation** — each rule/finding needs a remediation note,
  not just the CLI reference; link findings to their docs by id.

## Resolved

- Storage: **SurrealDB only** (SurrealKV engine), content-hash IDs. No IPLD.
- Config: **TOML** (`toml` crate).
- Go prototype: **removed**.
