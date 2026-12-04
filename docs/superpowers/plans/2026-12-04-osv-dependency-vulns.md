# OSV Dependency Vulnerability Matching Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `exfil dataset update osv://all` downloads OSV advisories into a local index; `exfil scan` reads lockfiles and reports every known vulnerability in the pinned versions, fully offline.

**Architecture:** Index types, version comparators, range evaluation, lockfile parsers and the `VulnScanner` live in a new `exfil-scan::vuln` module (exfil-source already depends on exfil-scan, so the writer can reuse the types). `exfil-source::osv` turns OSV's per-ecosystem `all.zip` into a gzip-JSON index under `catalog_dir()/osv/`. The CLI's `dataset update` gains an `osv://` branch beside `mitre://`. Missing data is recorded as an Info finding per lockfile so it persists in the store and the `--fail-on` gate can refuse to pass over it.

**Tech Stack:** Rust 2021 workspace; `semver` (npm/crates.io/Go), `pep440_rs` (PyPI), hand-rolled RubyGems and Composer comparators, `yaml-rust2` (pnpm/yarn berry), `toml`, `serde_json`, `flate2`, `zip`, `cvss` (CVSS v3 base score).

**Spec:** `docs/superpowers/specs/2026-12-04-osv-dependency-vulns-design.md`

## Global Constraints

- No network access during `exfil scan`, ever. Only `exfil dataset update` downloads.
- Pure-Rust dependencies only (no C libraries); must build on Linux, macOS, Windows.
- No test touches the network.
- Source URL: `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`.
- Reference scheme: `osv://<Ecosystem>` and `osv://all`; OSV ecosystem names exactly `npm`, `PyPI`, `crates.io`, `Go`, `RubyGems`, `Packagist`.
- Index path: `exfil_config::catalog_dir()/osv/<ecosystem>.json.gz` plus `<ecosystem>.meta.json`; written via temp file + rename.
- Rule names: `vulnerable-dependency`; `supply-chain-known-malware` (Critical, CWE-506) for `MAL-` advisories; `vulnerability-data-missing` (Info).
- Snippet format (amended 2026-12-04, user asked for fix help): `<name>@<version> — <id> (<CVE>): <summary≤80> — fix: upgrade to <v> (<tool command>) — https://osv.dev/vulnerability/<id>` / `— no fix available — <link>`; omit `(<CVE>)` when the id is the only identifier. Commands per lockfile: see spec §4.
- Severity order: GHSA `database_specific.severity` label → CVSS v3 base score → Medium. MODERATE → Medium.
- Config: `[plugins.vuln] enabled = true`, `max-age = "7d"`.
- Default config: commented `[[update]] name = "osv" ref = "osv://all"`; not enabled.
- Commits authored by the repo's configured identity; no `Co-Authored-By` trailers.

## Review Focus

- An unparseable version (e.g. a git/path/workspace dependency `file:../x`, `link:`, `0.0.0-development`) must be skipped and counted, never matched — test in Task 4/5 parsers and Task 2.
- The same package at several versions in one lockfile (npm nested `node_modules/a/node_modules/b`) must be checked at each version — test in Task 4.
- A lockfile inside an archive (`dist.tar.gz!package-lock.json`) must be matched like one on disk — test in Task 6.
- An incremental rescan after `dataset update` must re-check unchanged lockfiles (fingerprint moves) — test in Task 7.
- A corrupt or truncated index file must produce a `vulnerability-data-missing` finding with the reason, not a crash or a silent clean — test in Task 6.

---

## File Structure

| File | Responsibility |
|---|---|
| `crates/exfil-scan/src/vuln/mod.rs` | `Ecosystem`, `Package`, `Advisory`, `Index`, `IndexMeta`; index load/save |
| `crates/exfil-scan/src/vuln/version.rs` | `VersionScheme` per ecosystem: parse + compare |
| `crates/exfil-scan/src/vuln/range.rs` | OSV range-event evaluation, fixed-version lookup |
| `crates/exfil-scan/src/vuln/lockfile/{mod,npm,pypi,cargo,golang,ruby,composer}.rs` | lockfile → `Vec<Package>` |
| `crates/exfil-scan/src/vuln/scanner.rs` | `VulnScanner` (a `Scanner`), severity, findings |
| `crates/exfil-source/src/osv.rs` | OSV JSON → `Advisory`; zip → `Index`; fetch + write |
| `crates/exfil-engine/src/setup.rs` | build `VulnScanner`, add OSV meta to fingerprint |
| `crates/exfil-cli/src/main.rs` | `osv://` update branch, stale/missing messages, gate |
| `crates/exfil-mcp/src/ops.rs` | same coverage note in MCP scan result |

---

### Task 1: Index data model and on-disk format

**Files:**
- Create: `crates/exfil-scan/src/vuln/mod.rs`
- Modify: `crates/exfil-scan/src/lib.rs` (add `pub mod vuln;`), `crates/exfil-scan/Cargo.toml` (`flate2` already present)

**Interfaces:**
- Produces:
  - `pub enum Ecosystem { Npm, PyPI, CratesIo, Go, RubyGems, Packagist }` with `fn osv_name(self) -> &'static str`, `fn from_osv_name(&str) -> Option<Self>`, `const ALL: [Ecosystem; 6]`, `fn file_stem(self) -> &'static str` (`npm`, `pypi`, `crates-io`, `go`, `rubygems`, `packagist`), `fn normalize(self, name: &str) -> String` (PyPI: lowercase, runs of `-_.` → `-`; others unchanged).
  - `pub struct Package { pub name: String, pub version: String, pub line: u32 }`
  - `#[derive(Serialize, Deserialize)] pub struct Advisory { pub id: String, pub aliases: Vec<String>, pub summary: String, pub severity: Option<Severity>, pub cvss: Option<String>, pub cwe: Vec<String>, pub ranges: Vec<Range>, pub versions: Vec<String> }`
  - `#[derive(Serialize, Deserialize)] pub struct Range { pub kind: RangeKind, pub events: Vec<Event> }`, `pub enum RangeKind { Semver, Ecosystem }`, `pub enum Event { Introduced(String), Fixed(String), LastAffected(String), Limit(String) }`
  - `pub struct Index { pub ecosystem: Ecosystem, pub by_package: HashMap<String, Vec<Advisory>> }` (keys normalized)
  - `pub struct IndexMeta { pub ecosystem: String, pub downloaded_unix: u64, pub advisories: usize }`
  - `pub fn index_path(dir: &Path, eco: Ecosystem) -> PathBuf`, `pub fn meta_path(dir: &Path, eco: Ecosystem) -> PathBuf`
  - `pub fn write_index(dir: &Path, index: &Index, meta: &IndexMeta) -> Result<()>` — gzip JSON, temp + rename, both files.
  - `pub fn read_index(dir: &Path, eco: Ecosystem) -> Result<Option<(Index, IndexMeta)>>` — `Ok(None)` when absent; `Err` when present but unreadable.

- [ ] **Step 1: Write failing tests** in `vuln/mod.rs`:
  - `index_round_trips`: write an `Index` with one npm advisory to a tempdir, `read_index` returns equal data and meta.
  - `absent_index_is_none`: `read_index(empty_dir, Npm)` → `Ok(None)`.
  - `corrupt_index_is_an_error`: write garbage to `index_path`, `read_index` → `Err`.
  - `pypi_names_normalize`: `normalize("Django_Rest.Framework") == "django-rest-framework"`; npm `@scope/Pkg` unchanged.
  - `ecosystem_names_round_trip`: every `ALL` member round-trips through `osv_name`/`from_osv_name`; `from_osv_name("crates.io") == Some(CratesIo)`.
- [ ] **Step 2:** `cargo test -p exfil-scan vuln::` — FAIL (module missing).
- [ ] **Step 3:** Implement the types and functions above.
- [ ] **Step 4:** `cargo test -p exfil-scan vuln::` — PASS.
- [ ] **Step 5:** Commit `feat(vuln): OSV index model and on-disk format`.

### Task 2: Version schemes

**Files:**
- Create: `crates/exfil-scan/src/vuln/version.rs`
- Modify: `crates/exfil-scan/Cargo.toml` (add `semver = "1"`, `pep440_rs`)

**Interfaces:**
- Produces: `pub fn compare(eco: Ecosystem, a: &str, b: &str) -> Option<std::cmp::Ordering>` — `None` when either side does not parse under that ecosystem's rules. `pub fn parses(eco: Ecosystem, v: &str) -> bool`.

Rules: npm/crates.io via `semver::Version` after stripping a leading `v`/`=`; Go strips the `v` and `+incompatible` (pseudo-versions are semver prereleases and order correctly); PyPI via `pep440_rs::Version`; RubyGems: split on `.`, and between digit/letter runs; numeric segments compare numerically; a segment containing letters marks a prerelease and sorts before any release with the same prefix. Composer: strip `v`, normalize to 4 numeric parts, stability suffix order `dev < alpha|a < beta|b < RC|rc < (stable) < patch|pl|p`.

- [ ] **Step 1: Write failing tests** (`version::tests`):
  - npm: `1.2.3-beta.1 < 1.2.3`, `v1.0.0 == 1.0.0`, `"latest"` → `None`.
  - crates.io: `0.10.0 > 0.9.9`.
  - Go: `v0.0.0-20210101000000-abcdef123456 < v0.1.0`, `v2.0.0+incompatible == 2.0.0`.
  - PyPI: `1.0.dev1 < 1.0a1 < 1.0 < 1.0.post1`, `1!0.1 > 2.0`, `1.0 == 1.0.0`.
  - RubyGems: `1.0.0.pre < 1.0.0`, `1.10 > 1.9`.
  - Packagist: `v2.0.0-RC1 < 2.0.0`, `2.0.0-beta < 2.0.0-RC1`, `2.0.0 < 2.0.0-patch1`.
- [ ] **Step 2:** run, FAIL.
- [ ] **Step 3:** implement.
- [ ] **Step 4:** `cargo test -p exfil-scan vuln::version` PASS.
- [ ] **Step 5:** Commit `feat(vuln): per-ecosystem version comparison`.

### Task 3: Range evaluation

**Files:** Create `crates/exfil-scan/src/vuln/range.rs`

**Interfaces:**
- Consumes: `version::compare`, `Advisory`, `Range`, `Event`.
- Produces: `pub fn affects(eco: Ecosystem, adv: &Advisory, version: &str) -> bool`; `pub fn fixed_in(eco: Ecosystem, adv: &Advisory, version: &str) -> Option<String>` (the `fixed` event closing the interval that contains `version`).

Algorithm (OSV schema "Evaluation"): sort a range's events by version (`introduced: "0"` is the minimum); walk them, `introduced` opens an interval; `fixed`/`limit` close it exclusive; `last_affected` closes it inclusive. A version is affected if it lies in any interval of any range, or appears verbatim in `versions`. Events whose version does not parse are ignored; if that leaves a range with no usable `introduced`, the range is ignored.

- [ ] **Step 1: Failing tests:** `introduced 0, fixed 1.2.0`: `1.1.9` yes, `1.2.0` no; `last_affected 1.2.0`: `1.2.0` yes, `1.2.1` no; two intervals `[1.0,1.1)` and `[2.0,2.1)`: `1.5` no, `2.0.5` yes; explicit `versions: ["3.0.0"]` with no ranges: `3.0.0` yes; `fixed_in` returns `"2.1.0"` for `2.0.5`; PyPI range `introduced 0, fixed 2.0` affects `2.0rc1`.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS. **Step 5:** Commit `feat(vuln): OSV range evaluation`.

### Task 4: npm lockfiles

**Files:** Create `crates/exfil-scan/src/vuln/lockfile/mod.rs`, `lockfile/npm.rs`; add `yaml-rust2` to `exfil-scan/Cargo.toml`.

**Interfaces:**
- Produces in `lockfile/mod.rs`: `pub fn detect(path: &Path) -> Option<Ecosystem>` (by file name, including virtual paths like `a.tar.gz!pkg/package-lock.json` — match on the last path component after `!`/`/`); `pub fn parse(eco: Ecosystem, path: &Path, content: &str) -> Result<Parsed>`; `pub struct Parsed { pub packages: Vec<Package>, pub skipped: usize }` (skipped = entries whose version is not a registry version).
- Recognised names: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` → npm.

- [ ] **Step 1: Failing tests** with inline fixtures:
  - package-lock v3 (`packages` map): `node_modules/lodash` 4.17.15 and nested `node_modules/a/node_modules/lodash` 3.10.1 → both returned; root entry `""` ignored; `link: true` entries skipped and counted.
  - package-lock v1 (`dependencies` tree, nested) → same two versions.
  - yarn classic: `"lodash@^4.17.0", lodash@~4.17.1:\n  version "4.17.15"` → `lodash@4.17.15`, line of the header; scoped `"@babel/core@^7.0.0":` → name `@babel/core`.
  - yarn berry (YAML, `__metadata` key, `resolution: "lodash@npm:4.17.15"`) → `lodash@4.17.15`; `workspace:` resolutions skipped.
  - pnpm v6 (`/lodash/4.17.15:`) and v9 (`lodash@4.17.15:` under `packages:`) → `lodash@4.17.15`; peer suffix `(react@18.2.0)` stripped.
  - Each `Package.line` is the 1-based line of that entry.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS. **Step 5:** Commit `feat(vuln): npm, yarn and pnpm lockfile parsing`.

### Task 5: PyPI, crates.io, Go, RubyGems, Packagist lockfiles

**Files:** Create `lockfile/{pypi,cargo,golang,ruby,composer}.rs`; extend `detect`.

Names: `poetry.lock`, `Pipfile.lock`, `uv.lock`, `requirements*.txt` (any name starting `requirements` ending `.txt`) → PyPI; `Cargo.lock` → crates.io; `go.mod` → Go; `Gemfile.lock` → RubyGems; `composer.lock` → Packagist.

- [ ] **Step 1: Failing tests:**
  - poetry.lock / uv.lock `[[package]] name, version` → packages; uv `source = { editable = "." }` / `{ virtual = ... }` skipped.
  - Pipfile.lock `default` and `develop` maps, version `"==2.31.0"` → `2.31.0`.
  - requirements: `requests==2.31.0` yes; `flask>=2` skipped (not counted as a package); `-e git+https://…` skipped; inline `# comment` and `; python_version<"3.8"` markers stripped; `Django[argon2]==4.2` → `Django`.
  - Cargo.lock: registry packages returned; packages without `source` (workspace members) skipped; `source = "git+…"` skipped.
  - go.mod: single-line and block `require`; `// indirect` included; `replace a => b v1.2.3` replaces `a`'s version with b's module+version; `replace a => ../local` drops `a`.
  - Gemfile.lock: `GEM` → `specs:` 4-space entries `rack (2.2.3)`; platform suffix `nokogiri (1.15.0-x86_64-linux)` → `1.15.0`; `GIT`/`PATH` sections skipped.
  - composer.lock: `packages` and `packages-dev`; `dev-main` versions skipped.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS. **Step 5:** Commit `feat(vuln): lockfiles for PyPI, Cargo, Go, RubyGems, Composer`.

### Task 6: VulnScanner and findings

**Files:** Create `crates/exfil-scan/src/vuln/scanner.rs`; modify `crates/exfil-scan/src/lib.rs` (`pipeline_with_rules` gains `vuln: Option<VulnScanner>`, appended as `ScanTask(v)` when `Some`); add `cvss` to Cargo.toml.

**Interfaces:**
- Consumes: Tasks 1–5.
- Produces: `pub struct VulnScanner` with `pub fn new(index_dir: PathBuf) -> Self` (indexes loaded lazily, once per ecosystem, via `OnceLock<Result<Option<Arc<Index>>, String>>` per ecosystem; shareable across rayon threads); `impl Scanner` (`name()` = `"vuln"`, `applies` = `lockfile::detect(path).is_some()`); `pub fn severity_of(adv: &Advisory) -> Severity`.
- `pipeline_with_rules(rules, clamav, yara, policy, vuln: Option<VulnScanner>)` — update both existing call sites.

Behaviour per lockfile:
- Index `Ok(Some)`: for each package, each advisory in `by_package[normalize(name)]` where `range::affects` → one `Match`. `MAL-` ids → `supply-chain-known-malware`, Critical, `cwe: CWE-506`, snippet `<name>@<version> — <id>: known malicious package`. Others → `vulnerable-dependency`, `severity_of`, `cve` = first `CVE-` alias else id, `cwe` = first of `adv.cwe`, snippet per Global Constraints.
- Index `Ok(None)` → one Info `vulnerability-data-missing` match at line 1: `no <Ecosystem> vulnerability data — run: exfil dataset update osv://<Ecosystem>`.
- Index `Err(e)` → same rule, snippet `<Ecosystem> vulnerability data unreadable (<e>) — run: exfil dataset update osv://<Ecosystem>`.
- A parse failure of the lockfile itself → `Err` (the engine already counts unreadable files).

- [ ] **Step 1: Failing tests** (build a fixture index in a tempdir with `write_index`):
  - lodash 4.17.15 lockfile + advisory GHSA-p6mc-m468-83gw (alias CVE-2020-8203, severity HIGH, fixed 4.17.19) → one match: rule `vulnerable-dependency`, severity High, cve `CVE-2020-8203`, snippet exactly `lodash@4.17.15 — GHSA-p6mc-m468-83gw (CVE-2020-8203): Prototype Pollution in lodash — fixed in 4.17.19`, line = lodash's line.
  - Same lockfile at 4.17.21 → no matches.
  - Advisory with no fixed event → snippet ends `— no fix available`.
  - `MAL-2024-1` advisory → rule `supply-chain-known-malware`, Critical.
  - No index dir → one `vulnerability-data-missing` Info match.
  - Garbage index file → one `vulnerability-data-missing` match whose snippet contains `unreadable`.
  - `severity_of`: label MODERATE → Medium; no label, CVSS `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → Critical; neither → Medium.
  - `applies("dist.tar.gz!app/package-lock.json")` → true; `applies("package.json")` → false.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** `cargo test -p exfil-scan` PASS (whole crate — the signature change touches existing tests).
- [ ] **Step 5:** Commit `feat(vuln): VulnScanner matches lockfiles against the OSV index`.

### Task 7: Fetching OSV and wiring into the CLI

**Files:** Create `crates/exfil-source/src/osv.rs` (+ `pub mod osv;`); modify `crates/exfil-engine/src/setup.rs`, `crates/exfil-cli/src/main.rs`, `crates/exfil-mcp/src/ops.rs`, `crates/exfil-config/config.toml`.

**Interfaces:**
- Produces in `osv.rs`: `pub const BASE_URL: &str`; `pub fn parse_advisory(json: &[u8], eco: Ecosystem) -> Result<Vec<(String, Advisory)>>` (one `(normalized package, Advisory)` per `affected` entry in `eco`; withdrawn → empty); `pub fn index_from_zip(bytes: &[u8], eco: Ecosystem) -> Result<Index>`; `pub async fn update(eco: Ecosystem, dir: &Path) -> Result<IndexMeta>` (download, build, `write_index`).
- In `setup.rs`: `build_pipeline` constructs `VulnScanner::new(catalog_dir()/osv)` unless `[plugins.vuln] enabled = false`; `ruleset_fingerprint` appends `osv:<stem>=<downloaded_unix>` for each present meta file (and `osv:<stem>=absent` otherwise).
- `pub fn vuln_status(config) -> Vec<(Ecosystem, Option<IndexMeta>)>` in `setup.rs` for the CLI/MCP messages.

CLI behaviour:
- `dataset update` handles `osv://<Ecosystem>` / `osv://all` beside `mitre://`; prints `updated OSV <Ecosystem> (<n> advisories)`; one failing ecosystem does not stop the others.
- After a scan: if any `vulnerability-data-missing` match was streamed in this run or exists in the store in gate scope, print `vulnerability data missing for <eco list> — run: exfil dataset update osv://all`. For each present index older than `max-age` that this run used, print `warning: <Ecosystem> vulnerability data is <N> days old — run: exfil dataset update osv://all`.
- `--fail-on`: if no finding breaches but stored `vulnerability-data-missing` findings exist in gate scope:
  - opted in (`pub fn vuln_opted_in(config) -> bool` in `setup.rs`: any `[[update]]` ref starting `osv://`, or any `*.meta.json` under `catalog_dir()/osv/`) → print `✗ gate not passed: lockfiles were not checked for vulnerabilities (no data for <eco list>)`, exit 2;
  - not opted in → gate passes; the existing `! gate passed, but …` line gains the reason `N lockfile(s) not checked for vulnerabilities` (and is printed even when the summary is otherwise complete).
- MCP scan result appends the same missing/stale lines; MCP's `pull` (`crates/exfil-mcp/src/ops.rs`, beside `pull_mitre`) handles `osv://` via `exfil_source::osv::update`.
- `config.toml`: under the datasets section, a commented `[[update]] name = "osv"` / `ref = "osv://all"` block noting it downloads OSV for six ecosystems (~hundreds of MB, from osv-vulnerabilities.storage.googleapis.com); a commented `[plugins.vuln]` block with `enabled`/`max-age`.

- [ ] **Step 1: Failing tests:**
  - `osv::tests`: `parse_advisory` on a real-shaped GHSA JSON (two `affected` packages, one npm one PyPI) for `Npm` returns only the npm package; withdrawn advisory → empty; `index_from_zip` over an in-memory zip of three advisories → `by_package` with correct keys and counts.
  - `setup::tests`: fingerprint differs between "no osv meta" and "meta with downloaded_unix=1".
  - e2e (`crates/exfil-cli/tests/e2e.rs`) `a_vulnerable_lockfile_is_reported_offline`: write fixture index into the sandbox catalog `osv/` with `exfil_scan::vuln::write_index` (add `exfil-scan` as dev-dependency of exfil-cli if not present), scan a tree with a vulnerable `package-lock.json`, `exfil search rule=vulnerable-dependency` → `finding_count == 1`.
  - e2e `fail_on_refuses_unchecked_lockfiles_once_opted_in`: a config file with `[[update]] ref = "osv://all"`, no index, lockfile present, `scan --fail-on critical` → exit code 2, stderr contains `not checked for vulnerabilities`.
  - e2e `fail_on_warns_but_passes_before_opting_in`: default config, no index, lockfile present, `scan --fail-on critical` → exit code 0, stderr contains `lockfile(s) not checked for vulnerabilities`.
  - e2e `updating_vuln_data_rechecks_unchanged_lockfiles`: scan with no index (missing finding), write index, rescan → `unchanged_count == 0` and the vulnerable finding exists, the missing finding is gone.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** `cargo test --workspace` PASS; `cargo clippy --workspace --all-targets` clean; `cargo fmt --all --check` clean.
- [ ] **Step 5:** Commit `feat(vuln): osv:// dataset updates, scan coverage messages and gate`.

### Task 8: Docs

**Files:** `README.md`, `docs/src/guide/{features,surfaces,configuration,commands}.md`, `docs/src/PLAN.md`, `crates/exfil-scan/src/supply.rs` (module doc: version-aware detection now lives in `vuln`).

- [ ] **Step 1:** Document: what's supported (table from spec §2), `exfil dataset update osv://all`, offline behaviour, staleness, `[plugins.vuln]`, gate behaviour, findings format; mark the roadmap item done.
- [ ] **Step 2:** `mdbook build docs` succeeds if mdbook is installed (skip otherwise, and say so).
- [ ] **Step 3:** Commit `docs: OSV dependency vulnerability matching`.
