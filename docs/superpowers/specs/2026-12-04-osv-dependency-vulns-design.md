# OSV vulnerability matching for dependencies — design

Date: 2026-12-04
Status: approved 2026-12-04

## Intent

exfil is meant to replace Trivy and Snyk. The first and largest gap is
software composition analysis: telling a user which of their pinned
dependencies have known vulnerabilities (CVE/GHSA), and which version fixes
each one. Today `crates/exfil-scan/src/supply.rs` reads only dependency
*names* from three manifests; it never sees a version, so it cannot answer
"is the lodash I ship vulnerable?".

This project adds that answer, using the OSV.dev database, while keeping
exfil's core promise: **scans never touch the network**.

## Goals

- `exfil dataset update` downloads OSV advisory data for the supported
  ecosystems and builds a local index.
- `exfil scan` reads lockfiles (and pinned manifests), resolves each
  `(ecosystem, package, version)`, and reports every OSV advisory whose
  affected ranges include that version — fully offline.
- Each finding names the package, installed version, advisory id, CVE alias,
  a one-line summary, severity, and the nearest fixed version.
- Findings flow through the existing store, `search`, `report` (all formats,
  including SARIF), `--fail-on`, and MCP with no special casing.
- Lockfiles inside archives and container layers are covered automatically,
  because they arrive at the scanner as ordinary (virtual) files.
- A scan is honest about missing or stale vulnerability data.

## Non-goals (this project)

- OS packages (dpkg/apk/rpm databases) and registry image pulls — that is the
  separate "container images" project, which will reuse this matcher.
- Ecosystems beyond the v1 list below (Maven, NuGet, Pub, Hex, …) — follow-ups
  once the matcher and version-comparator interface exist.
- Querying the OSV online API, at any time.
- Reachability analysis, fix PRs, auto-upgrade, SBOM output.
- Resolving dependency trees from manifests alone (running `npm install` etc.).
  Without a lockfile, only exact pins in the manifest are checked.

## Anti-goals (would make this a failure even if it works)

- Any scan-time network traffic, or sending the dependency list anywhere.
- A clean report when no vulnerability data is present — silently reporting
  "0 vulnerabilities" because nothing was checked. (Same principle as commit
  f631871: never report clean over content nothing searched.)
- Noise from range-matching mistakes: a wrong version comparator is worse
  than no check. Each ecosystem's comparator must follow that ecosystem's
  own ordering rules and be tested against OSV's published edge cases.
- Making every scan slower for projects with no lockfiles.

## Constraints

- Pure Rust, single binary, Linux/macOS/Windows (existing project rule).
- Scanner trait is synchronous and per-file:
  `fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>>`.
  The matcher must work inside that call without async DB queries.
- Findings use the existing `exfil_core::Match` (it already has `cve`).
- `[[update]]` + `exfil dataset update` is the established way data is
  fetched; `mitre://cwe` already shows how non-rule reference data takes its
  own path (`update_mitre` in `crates/exfil-cli/src/main.rs`).

## Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Download OSV per-ecosystem bulk exports once; build a local index; scan offline. | Keeps "nothing leaves the machine"; works air-gapped and in locked-down CI (how Trivy works). Cost: tens–hundreds of MB download, data only as fresh as the last update. |
| B | Query `api.osv.dev` during each scan. | Simplest and always current, but discloses the dependency list on every scan and fails offline. Breaks the core promise. |
| C | A, plus an `--online` fallback. | Two code paths to build and test for little gain over A + regular updates. |

The user chose **A**.

## Design

### 1. Data: fetching and indexing (`exfil-source`, new module `osv.rs`)

- New reference scheme `osv://<Ecosystem>`, handled in
  `cmd_datasets_update` alongside `mitre://` (it is reference data, not
  regex rules), and in MCP's own dataset-update path
  (`crates/exfil-mcp/src/ops.rs`). Source URL:
  `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`
  (one OSV JSON document per advisory).
- `osv://all` expands to every v1 ecosystem.
- Parsing is a pure function over the zip bytes (testable without network),
  like `mitre::parse_cwe`; fetching is a thin download layer.
- From each advisory keep only what matching and reporting need: `id`,
  `aliases` (to pick a CVE), `summary`, `withdrawn`, severity (see §4), and
  for each `affected` entry: package name, `ranges` (type + events),
  explicit `versions` list. Drop `details`, references, credits.
- Skip withdrawn advisories at index time.
- Write a compact per-ecosystem index file in the catalog directory
  (`exfil_config::catalog_dir()/osv/<ecosystem>.idx`), keyed by normalized
  package name, plus a small metadata file recording the download time and
  advisory count. Not SurrealDB: the scanner needs synchronous lookups, and
  OSV npm alone is large (it includes the OpenSSF malicious-package reports),
  so it must be loaded lazily, per ecosystem, only when a lockfile of that
  ecosystem is seen. The on-disk encoding is the builder's call (e.g.
  bincode/postcard or zstd-compressed JSON); load time for the largest
  ecosystem should stay under ~1 s.
- Write atomically (temp file + rename) so a failed update never leaves a
  half index that a scan would trust.

### 2. v1 ecosystems and the files read

| OSV ecosystem | Files | Version rules |
|---|---|---|
| npm | `package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`, `yarn.lock` (classic + berry), `pnpm-lock.yaml` | SemVer (npm flavour) |
| PyPI | `poetry.lock`, `Pipfile.lock`, `uv.lock`, `requirements*.txt` (`==` pins only) | PEP 440 |
| crates.io | `Cargo.lock` | SemVer |
| Go | `go.mod` (`require` lines, honouring `replace`) | Go module SemVer (`v` prefix, pseudo-versions, `+incompatible`) |
| RubyGems | `Gemfile.lock` | RubyGems version ordering |
| Packagist | `composer.lock` | Composer version ordering |

Package-name normalization per ecosystem (PyPI: PEP 503 lowercase + `-_.`
folding; npm: scoped names kept whole; Go: module path as-is).

Manifests without exact pins (`package.json` ranges, `Cargo.toml`) are not
version-matched; the existing name-based supply-chain checks keep running on
them unchanged.

### 3. Matching (`exfil-scan`, new module `vuln.rs` + `version/`)

- A `VersionScheme` trait per ecosystem: parse and total-order versions.
- Range evaluation follows the OSV schema exactly: events
  `introduced` / `fixed` / `last_affected` / `limit` in order, for range
  types `SEMVER` and `ECOSYSTEM`; `GIT` ranges are ignored. An entry's
  explicit `versions` list is also checked (exact match).
- A version that cannot be parsed under its ecosystem's rules is not
  matched; it is counted and reported as "unparsed" in the scan summary
  rather than guessed at.
- A new `VulnScanner` (a `Scanner`) handles the lockfiles above. It parses
  the file into `(name, version, line)` triples, looks each up in the lazily
  loaded index for that ecosystem, and emits one `Match` per
  (package-version, advisory).
- The scanner holds the loaded indexes behind a once-per-ecosystem lazy
  initializer shared across rayon threads.

### 4. Findings

- `rule`: `vulnerable-dependency`.
- `path` / `line`: the lockfile and the line where that package version is
  declared; `col` = 1.
- `cve`: the first `CVE-` alias; when none exists, the advisory id
  (`GHSA-…`, `PYSEC-…`, `RUSTSEC-…`, `GO-…`).
- `cwe`: from the advisory's `database_specific.cwe_ids` when present.
- `severity`: GHSA `database_specific.severity` label when present
  (LOW/MODERATE/HIGH/CRITICAL → Low/Medium/High/Critical); otherwise
  computed from a CVSS v3/v4 vector in `severity`; otherwise Medium.
- `snippet` (via `Snippet::describe`) — says what is wrong *and how to fix
  it* (decided by the user: "Fix Help" = show how to fix, read-only):
  `lodash@4.17.15 — GHSA-p6mc-m468-83gw (CVE-2020-8203): Prototype
  Pollution in lodash — fix: upgrade to 4.17.19 (npm install lodash@4.17.19)
  — https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw`. When no fixed
  version exists: `— no fix available — <link>`. The summary is cut to 80
  characters so the line stays readable. The upgrade command matches the
  lockfile's tool: `npm install` (package-lock/shrinkwrap), `yarn add`
  (yarn.lock), `pnpm add` (pnpm-lock), `pip install name==v`
  (requirements), `poetry add name@v` (poetry.lock), `uv add name==v`
  (uv.lock), `pipenv install name==v` (Pipfile.lock), `cargo update -p name
  --precise v` (Cargo.lock), `go get module@v` (go.mod), `bundle update
  name` (Gemfile.lock), `composer require name:v` (composer.lock). exfil
  never edits files; applying fixes is a possible later project.
- OSV `MAL-` advisories (malicious packages) produce
  `supply-chain-known-malware`, Critical, CWE-506 — the same rule name the
  embedded list uses, so they read as one feature. The embedded
  `KNOWN_MALWARE` list keeps running unchanged on manifests (the two scanners
  stay independent); a package can therefore be reported once on its
  manifest and once on its lockfile — two files, two locations, which is
  accurate rather than a duplicate.

### 5. Honesty about data coverage

- No index for an ecosystem whose lockfile was scanned: the scanner emits
  one Info finding `vulnerability-data-missing` on that lockfile (snippet
  names the ecosystem and the `exfil dataset update osv://<Ecosystem>`
  command). Because it is an ordinary stored finding, it survives incremental
  rescans of an unchanged lockfile, appears in every report format and over
  MCP, and is replaced automatically once data arrives (see §6). The scan
  summary also prints one line, e.g.
  `vulnerability data missing for npm, PyPI — run: exfil dataset update osv://all`.
- `--fail-on` (decided by the user): when no finding breaches the threshold
  but stored `vulnerability-data-missing` findings exist in the gate's scope:
  - **opted in** — an `[[update]]` entry with an `osv://` ref exists, or any
    OSV index was ever downloaded (a `*.meta.json` exists under the catalog's
    `osv/`): print
    `✗ gate not passed: lockfiles were not checked for vulnerabilities (no data for <ecosystems>)`
    and exit 2.
  - **not opted in**: the gate passes with the existing
    `! gate passed, but …` warning, extended with `N lockfile(s) not checked
    for vulnerabilities`. Upgrading exfil alone never breaks an existing CI job.
- Stale index (older than `max-age`, default 7 days): one warning line; it
  does not fail the run.
- Config:

  ```toml
  [plugins.vuln]
  enabled = true
  max-age = "7d"
  ```

- Default `config.toml` gains a commented `[[update]] ref = "osv://all"`
  entry and docs on what it downloads (size, source). It is not enabled by
  default, so `dataset update` does not start a large download for existing
  users without opting in.

### 6. Incremental rescans and rule fingerprint

The OSV index's download time (and which ecosystems are present) feeds
`ruleset_fingerprint`, so updating vulnerability data invalidates the stat
fast-path and a rescan re-checks lockfiles against the new advisories.

*Builder's call, accepted:* that fingerprint is whole-scan, so an OSV update
causes one full rescan of the tree, exactly as pulling any other dataset does
today. A per-scanner fingerprint would avoid that but needs engine and store
changes; it is deferred until it proves to be a problem.

### 7. Docs

Update `README.md`, `docs/src/guide/features.md`, `surfaces.md`,
`configuration.md`, `commands.md`, and the roadmap in `docs/src/PLAN.md`.

## Testing

- Pure-function tests per lockfile parser, using small real-world fixtures
  (including lockfile format versions listed in §2).
- Version-scheme tests per ecosystem, including pre-releases, build
  metadata, PEP 440 epochs/post/dev releases, Go pseudo-versions.
- Range-evaluation tests mirroring the OSV schema's documented examples
  (`last_affected`, `limit`, multiple `introduced`).
- Index build from a hand-made zip of a few advisories; round-trip load.
- End-to-end CLI test (in `crates/exfil-cli/tests/e2e.rs`) with a fixture
  index: a lockfile with a known-vulnerable version produces the finding;
  `--fail-on` with missing data fails with the coverage message.
- No test touches the network.

## Left to the builder

- Index on-disk encoding and in-memory layout.
- Choice of crates for YAML (pnpm), PEP 440, CVSS scoring — prefer
  maintained, pure-Rust crates; hand-roll a comparator when no good crate
  exists.
- Internal module layout within `exfil-scan` and `exfil-source`.
- Exact wording of summary/warning lines, within the content specified above.
