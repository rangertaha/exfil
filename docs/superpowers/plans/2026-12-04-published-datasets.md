# Published, Signed Datasets Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A daily GitHub workflow builds exfil's datasets (OSV, CWE, CISA KEV, FIRST EPSS) and publishes them signed; `exfil init` and `exfil dataset update` install them verified, and scans mark known-exploited vulnerabilities and their EPSS score.

**Architecture:** KEV and EPSS become offline files under `catalog_dir()/threat/`, read by `VulnScanner` like the OSV index. A new `exfil_source::published` module owns the manifest, its ed25519 signature and the verified, atomic install. A new `exfil_engine::datasets` module is the one place the CLI and MCP turn a reference (`osv://…`, `mitre://cwe`, `cisa://kev`, `first://epss`) into published files or, with `--from-source`, a local build. Hidden `exfil dataset publish` and `dataset keygen` commands produce and sign what the workflow uploads.

**Tech Stack:** Rust workspace, `ed25519-dalek` 2 (pure Rust), `sha2`/`hex` (already used), `flate2`, `reqwest`, `tiny_http` for tests, GitHub Actions with `gh release`.

**Spec:** `docs/superpowers/specs/2026-12-04-published-datasets-design.md`

## Global Constraints

- Scans never touch the network; network only in `init`, `dataset update` and active scans.
- No new system dependencies; signing uses a pure-Rust ed25519 crate.
- Nothing is installed unless the manifest signature verifies against a compiled-in public key **and** the file's sha256 matches the manifest. No flag skips either check.
- Each dataset installs or fails on its own; a failed one keeps its previous data.
- `init` exits non-zero if any dataset failed; `dataset update` reports a failed entry and exits 0.
- No silent fallback from published files to building from source; the failure names `--from-source`.
- Default base URL `https://github.com/rangertaha/exfil/releases/download/datasets/`; `EXFIL_DATASETS_URL` beats `[datasets] url`; `file://` accepted.
- Data format number `N = 1`; exfil reads only `manifest-v1.json` and `manifest-v1.json.sig`.
- Asset names: `osv-<stem>-<YYYYMMDD>.json.gz`, `osv-<stem>-<YYYYMMDD>.meta.json`, `cwe-<YYYYMMDD>.json.gz`, `kev-<YYYYMMDD>.json.gz` + `.meta.json`, `epss-<YYYYMMDD>.json.gz` + `.meta.json`.
- Ubuntu is published, but `init` fetches it only with `--ubuntu`.
- KEV/EPSS never change a finding's severity.
- Local builds: `export CARGO_PROFILE_DEV_DEBUG=0` (disk).

## Review Focus

1. A manifest whose file name contains `/`, `\` or `..`: refused, nothing written outside the catalog. Install destinations come from exfil (by dataset name), never from the manifest. → Task 4 test `a_file_name_with_a_path_is_refused`.
2. Published data that is weeks old (workflow broken): the staleness warning must still fire, so install keeps the meta's `downloaded_unix` (the build time), never the install time. → Task 4 test `install_keeps_the_build_time`.
3. A finding whose advisory is a GHSA with the CVE only in `aliases`: still annotated from KEV/EPSS. → Task 2 test `kev_is_found_through_an_alias`.
4. One file 404s or is truncated mid-download: that dataset fails with the reason, its previous data stays, the others install. → Task 4 test `a_missing_file_fails_only_its_dataset`.
5. A mirror that copied the manifest but not the `.sig`: refused with a message naming the missing signature. → Task 4 test `a_mirror_without_the_signature_is_refused`.

---

### Task 1: KEV and EPSS data files and their builders

**Files:**
- Create: `crates/exfil-scan/src/vuln/threat.rs` (types, read/write; `pub mod threat;` in `vuln/mod.rs`)
- Create: `crates/exfil-source/src/exploit.rs` (fetch + parse from CISA/FIRST; `pub mod exploit;` in `lib.rs`)
- Test: in-module tests in both files

**Interfaces:**
- Produces (in `exfil_scan::vuln::threat`):
  - `pub struct KevEntry { pub cve: String, pub date_added: String, pub due_date: String, pub ransomware: bool, pub name: String }` (serde)
  - `pub struct Epss { pub score: f32, pub percentile: f32 }` (serde)
  - `pub struct ThreatMeta { pub source: String, pub version: String, pub downloaded_unix: u64, pub records: usize }` (serde; `version` = KEV `catalogVersion` / EPSS `score_date`)
  - `pub fn threat_dir(catalog: &Path) -> PathBuf` → `catalog/threat`
  - `pub fn write_kev(dir: &Path, entries: &[KevEntry], meta: &ThreatMeta) -> Result<()>` → `kev.json.gz`, `kev.meta.json`
  - `pub fn write_epss(dir: &Path, scores: &HashMap<String, Epss>, meta: &ThreatMeta) -> Result<()>` → `epss.json.gz`, `epss.meta.json`
  - `pub fn read_kev_meta(dir: &Path) -> Option<ThreatMeta>`, `pub fn read_epss_meta(dir: &Path) -> Option<ThreatMeta>`
  - `pub struct ThreatIntel { kev: HashMap<String, KevEntry>, epss: HashMap<String, Epss> }` with `pub fn load(dir: &Path) -> Result<ThreatIntel>` (missing files → empty maps), `pub fn kev(&self, cve: &str) -> Option<&KevEntry>`, `pub fn epss(&self, cve: &str) -> Option<Epss>`, `pub fn is_empty(&self) -> bool`
- Produces (in `exfil_source::exploit`):
  - `pub const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";`
  - `pub const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";`
  - `pub fn parse_kev(json: &[u8]) -> Result<(Vec<KevEntry>, String)>` (entries, `catalogVersion`)
  - `pub fn parse_epss(csv_gz: &[u8]) -> Result<(HashMap<String, Epss>, String)>` (scores, `score_date`)
  - `pub async fn update_kev(dir: &Path) -> Result<ThreatMeta>`, `pub async fn update_epss(dir: &Path) -> Result<ThreatMeta>` (fetch, parse, write)

- [ ] **Step 1: Write the failing tests**
  - `threat.rs`: `kev_and_epss_round_trip` (write then `ThreatIntel::load` finds `CVE-2021-44228` in KEV with `ransomware == true` and EPSS `0.94`/`0.97`); `missing_files_load_empty` (`ThreatIntel::load(empty_dir)?.is_empty()`); `meta_is_readable_without_the_data` (`read_epss_meta` returns `records == 1` after `write_epss`).
  - `exploit.rs`: `parses_cisa_kev` on a two-entry fixture in CISA's shape (`cveID`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse: "Known"|"Unknown"`, `vulnerabilityName`, top-level `catalogVersion`) → 2 entries, first `ransomware == true`, version `"2026.12.04"`; `parses_epss_csv_with_its_comment_line` on a gzipped fixture `#model_version:v2026.06.15,score_date:2026-12-04T12:00:22Z\ncve,epss,percentile\nCVE-1999-0001,0.04753,0.92122\r\n` → one score, version `"2026-12-04T12:00:22Z"`, CRLF tolerated; `a_kev_file_without_vulnerabilities_is_an_error`.
- [ ] **Step 2: Run** `cargo test -p exfil-scan threat` and `cargo test -p exfil-source exploit`. Expected: FAIL, unresolved module.
- [ ] **Step 3: Implement** the types and functions above. Write gzip JSON through the existing `write_atomic` in `vuln/mod.rs` (make it `pub(crate)`). EPSS stored as a map, not CSV.
- [ ] **Step 4: Run** the same commands. Expected: PASS.
- [ ] **Step 5: Commit** `feat(vuln): CISA KEV and FIRST EPSS data files and their builders`

### Task 2: Scans annotate vulnerability findings with KEV and EPSS

**Files:**
- Modify: `crates/exfil-scan/src/vuln/scanner.rs` (`VulnScanner` gets a lazily loaded `ThreatIntel`; `finding()` appends the text)
- Modify: `crates/exfil-engine/src/setup.rs` (`osv_fingerprint` adds KEV/EPSS; `stale_vuln_warnings` covers them)
- Test: scanner.rs and setup.rs in-module tests

**Interfaces:**
- Consumes: Task 1 `ThreatIntel`, `threat_dir`, `read_kev_meta`, `read_epss_meta`.
- Produces: `VulnScanner::with_threat_dir(self, dir: PathBuf) -> Self`. Default: `index_dir.parent().join("threat")`, so `catalog/osv` → `catalog/threat`. Fingerprint entries `kev=<downloaded_unix|absent>` and `epss=<…>`.

- [ ] **Step 1: Write the failing tests** (scanner.rs, reusing its existing npm fixture helpers):
  - `a_known_exploited_cve_is_marked`: KEV has the fixture's CVE → snippet contains `known exploited (CISA KEV since 2021-12-10, ransomware)`, and severity equals the test without KEV.
  - `epss_is_shown`: snippet contains `EPSS 0.94 (97th percentile)`.
  - `kev_is_found_through_an_alias`: the advisory id is `GHSA-…` with the CVE only in `aliases` → still marked.
  - `without_threat_data_findings_are_unchanged`: snippet equals today's text exactly.
  - setup.rs `fingerprint_moves_when_kev_is_updated`; `stale_kev_warns` (meta 40 days old, `max-age` 30 → a line containing `KEV data is 40 days old`).
- [ ] **Step 2: Run** `cargo test -p exfil-scan vuln::scanner` and `cargo test -p exfil-engine setup`. Expected: FAIL.
- [ ] **Step 3: Implement.** Text goes between the description and the remedy: `"{pkg}@{ver} — {desc}[ — known exploited (CISA KEV since {date}[, ransomware])][ — EPSS {score:.2} ({pct}th percentile)] — {remedy} — {link}"`; `pct` = `(percentile*100).round()`. The CVEs looked up are `g.cve` plus every `CVE-` id in the group's advisories' `id`/`aliases`; KEV if any matches; the highest EPSS.
- [ ] **Step 4: Run** the same commands, then `cargo test -p exfil-cli --test e2e osv`. Expected: PASS (existing OSV e2e text unchanged).
- [ ] **Step 5: Commit** `feat(vuln): mark known-exploited vulnerabilities and show EPSS`

### Task 3: One update path for the CLI and MCP, with `cisa://kev`, `first://epss` and `--from-source`

**Files:**
- Create: `crates/exfil-engine/src/datasets.rs` (`pub mod datasets;`)
- Modify: `crates/exfil-cli/src/main.rs` (`cmd_datasets_update`, `update_osv` and `update_mitre` delegate; `DatasetCmd::Update` gains `--from-source`)
- Modify: `crates/exfil-mcp/src/ops.rs` (`pull`, `pull_osv`, `pull_mitre` delegate), `crates/exfil-mcp/src/tools.rs` (`pull` gets a `from_source` boolean and its description lists `cisa://kev`, `first://epss`)
- Test: datasets.rs in-module, `crates/exfil-cli/tests/cli.rs`

**Interfaces:**
- Produces:
  - `pub enum Origin { Published, Source }`
  - `pub struct Outcome { pub reference: String, pub ok: bool, pub line: String }`
  - `pub fn is_builtin_dataset(reference: &str) -> bool` (true for `osv://`, `mitre://`, `cisa://`, `first://`)
  - `pub async fn update(reference: &str, origin: Origin, catalog: &Store, config: Option<&Path>) -> Result<Vec<Outcome>>`. `Err` only for a reference that names nothing (unknown ecosystem, `mitre://capec`); network and data failures are `Outcome { ok: false }`.
  - In this task `Origin::Published` returns one `Outcome { ok: false }` per entry with the line `published datasets are not available yet; use --from-source`. Task 5 replaces that.

- [ ] **Step 1: Write the failing tests**
  - datasets.rs `unknown_references_are_errors` (`cisa://nope`, `first://nope`, `osv://nope`).
  - datasets.rs `from_source_builds_kev_from_a_local_server`: a `tiny_http` server serving the Task 1 KEV fixture, with the URL injected through `pub(crate) async fn update_with(reference, origin, catalog, config, urls: &SourceUrls)`; after the call, `catalog/threat/kev.json.gz` exists and `Outcome.ok`.
  - cli.rs `dataset_update_accepts_from_source` (clap parses `dataset update --from-source cisa://kev`).
- [ ] **Step 2: Run** `cargo test -p exfil-engine datasets` and `cargo test -p exfil-cli --test cli dataset_update`. Expected: FAIL.
- [ ] **Step 3: Implement.** Move the OSV/MITRE branches out of the CLI and MCP into `datasets::update`; both callers print `Outcome.line` (CLI: ok → stdout, failed → stderr; MCP: into the result text). `SourceUrls { osv_base, cwe, kev, epss }` defaults to today's constants. Keep `browser://` and rule references where they are.
- [ ] **Step 4: Run** the step 2 commands plus `cargo test -p exfil-mcp`. Expected: PASS.
- [ ] **Step 5: Commit** `refactor(datasets): one update path for CLI and MCP; add cisa://kev, first://epss, --from-source`

### Task 4: Manifest, signature and verified install (`exfil_source::published`)

**Files:**
- Create: `crates/exfil-source/src/published.rs`
- Modify: `crates/exfil-source/Cargo.toml` (`ed25519-dalek = "2"`, `sha2`, `hex`, `base64` if not present; dev: `tiny_http`, `rand_core` with `getrandom` for test keys)
- Test: in-module, against `tiny_http` and `file://` directories

**Interfaces:**
- Produces:
  - `pub const FORMAT: u32 = 1;`
  - `pub const PUBLIC_KEYS: &[&str] = &[];` (hex, 32 bytes each; Task 7 fills it)
  - `pub const DEFAULT_BASE: &str = "https://github.com/rangertaha/exfil/releases/download/datasets/";`
  - Manifest (serde):
    ```json
    {"format":1,"exfil":"0.0.2","built":"2026-12-05T03:00:00Z",
     "datasets":[{"name":"osv/npm","records":12345,
       "files":[{"role":"data","file":"osv-npm-20261205.json.gz","sha256":"…","size":1},
                {"role":"meta","file":"osv-npm-20261205.meta.json","sha256":"…","size":1}]}]}
    ```
    Dataset names: `osv/<file_stem>`, `cwe`, `kev`, `epss`.
  - `pub struct Manifest`, `pub struct DatasetEntry`, `pub struct FileEntry` (above)
  - `pub fn sign(manifest_bytes: &[u8], key_hex: &str) -> Result<String>` (hex signature, for Task 6)
  - `pub fn verify(manifest_bytes: &[u8], sig_hex: &str, keys: &[&str]) -> Result<()>`
  - `pub async fn fetch_manifest(base: &str, keys: &[&str]) -> Result<Manifest>` (fetches `manifest-v1.json` and `.sig`, verifies, parses; `base` is `https://`, `http://` (tests) or `file://`)
  - `pub enum Status { Installed, UpToDate, Failed(String) }`
  - `pub struct Installed { pub name: String, pub status: Status, pub records: usize }`
  - `pub async fn install(base: &str, manifest: &Manifest, names: &[String], catalog: &Path) -> Vec<Installed>`. Places OSV in `catalog/osv/<stem>.json.gz`/`.meta.json` and KEV/EPSS in `catalog/threat/`. CWE is downloaded to `catalog/published/cwe.json.gz`, and the caller (Task 5) upserts it into the store. Records installed sha256s in `catalog/published.json` (`{name: {file_role: sha256}}`) only after a dataset fully installs.

- [ ] **Step 1: Write the failing tests** (generate a test key in-test; pass `&[test_pub]` as keys):
  - `a_good_set_installs_and_a_second_run_downloads_nothing` (the server counts requests: the second `install` fetches 0 data files; statuses `UpToDate`)
  - `a_bad_signature_installs_nothing`, `a_mirror_without_the_signature_is_refused` (error text contains `manifest-v1.json.sig`)
  - `a_checksum_mismatch_fails_only_that_dataset` (previous `npm.json.gz` bytes unchanged; `kev` still `Installed`)
  - `a_missing_file_fails_only_its_dataset` (404 for one file)
  - `a_changed_file_is_the_only_one_fetched`
  - `a_file_name_with_a_path_is_refused` (`"../x"`, `"a/b"`, `"a\\b"` → `Failed`, nothing created outside `catalog`)
  - `install_keeps_the_build_time` (installed `.meta.json` bytes equal the published bytes)
  - `a_file_url_mirror_works`
- [ ] **Step 2: Run** `cargo test -p exfil-source published`. Expected: FAIL.
- [ ] **Step 3: Implement.** Download each file to `tempfile::NamedTempFile::new_in(dest_dir)`, check its size and sha256, then `persist` it. Data first, meta last, so a reader never sees new meta with old data. A dataset with any failure persists nothing: verify all of its files in temp before renaming any.
- [ ] **Step 4: Run** `cargo test -p exfil-source published`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(datasets): signed manifest and verified, per-dataset install`

### Task 5: `exfil init`, the base URL, and published files by default

**Files:**
- Modify: `crates/exfil-config/src/lib.rs` (`pub datasets: Option<Datasets>` with `pub url: String`; `config.toml` sample documents it), `crates/exfil-engine/src/datasets.rs` (`Origin::Published` path; `pub fn base_url(config) -> String`; `pub async fn init(opts: InitOpts, catalog: &Store, config) -> Result<Vec<Outcome>>`), `crates/exfil-cli/src/main.rs` (`Command::Init { ubuntu: bool, browser: bool }`), docs `docs/src/guide/commands.md` + `configuration.md`
- Test: datasets.rs in-module, `crates/exfil-cli/tests/e2e.rs`

**Interfaces:**
- Consumes: Task 4 `fetch_manifest`, `install`, `PUBLIC_KEYS`; Task 3 `update`, `Outcome`.
- Produces: `pub struct InitOpts { pub ubuntu: bool, pub browser: bool }`; `base_url` (precedence: `EXFIL_DATASETS_URL`, then config `[datasets] url`, then `DEFAULT_BASE`; empty means unset; a trailing `/` is added); `pub(crate) keys_override` for tests only (`#[cfg(test)]`, or an env var read only under `cfg(debug_assertions)`; never in release builds).

- [ ] **Step 1: Write the failing tests**
  - datasets.rs `the_environment_beats_the_config_for_the_base_url`
  - datasets.rs `published_osv_all_installs_eleven_ecosystems_not_ubuntu`
  - e2e `init_then_a_lockfile_scan_finds_the_vulnerability_offline`: serve a signed manifest with npm OSV (the e2e fixture advisory), KEV with its CVE, and EPSS; `EXFIL_DATASETS_URL` points at it; `exfil init` exits 0 and prints one line per dataset plus `built 2026-12-05`. Stop the server, then `exfil scan <tree>` finds the vulnerability with `known exploited` and `EPSS`.
  - e2e `init_exits_non_zero_when_a_dataset_fails` (one bad checksum); e2e `dataset_update_names_from_source_when_published_fails` (server down → stderr contains `--from-source`, exit 0)
- [ ] **Step 2: Run** `cargo test -p exfil-engine datasets` and `cargo test -p exfil-cli --test e2e init`. Expected: FAIL.
- [ ] **Step 3: Implement.** `init` = `osv://all` (+ `osv://ubuntu` with `--ubuntu`), `mitre://cwe`, `cisa://kev`, `first://epss` in one manifest fetch, then `browser://chrome` if `--browser`. CWE: after install, read `published/cwe.json.gz` and `catalog.upsert_cwe`. Output lines: `installed osv/npm (12345 records)`, `osv/npm is up to date`, `failed kev: <reason>`, then `datasets built <date> (exfil <v>)`.
- [ ] **Step 4: Run** the step 2 commands. Expected: PASS.
- [ ] **Step 5: Commit** `feat: exfil init installs the published datasets; dataset update uses them by default`

### Task 6: `dataset publish` and `dataset keygen` (hidden), and the workflow

**Files:**
- Modify: `crates/exfil-cli/src/main.rs` (`#[command(hide = true)]` `DatasetCmd::Publish { out: PathBuf, date: String }` and `DatasetCmd::Keygen { private_key_file: PathBuf }`)
- Create: `.github/workflows/datasets.yml`
- Test: `crates/exfil-cli/tests/e2e.rs`

**Interfaces:**
- Consumes: Task 4 `sign`, `Manifest`; Task 1 file layout.
- `publish` reads the current `catalog_dir()` (OSV indexes, `threat/`, CWE from the store), writes the dated assets plus `manifest-v1.json` into `out`, and signs it with the hex key in env `EXFIL_SIGNING_KEY` (missing → error) into `manifest-v1.json.sig`. A missing dataset is an error, so the workflow publishes nothing half-built.
- `keygen` writes the private key hex to the given file (created with mode 0600 on unix, refuses to overwrite) and prints only the public key hex.

- [ ] **Step 1: Write the failing tests**: e2e `publish_then_init_round_trips` (seed the catalog with the OSV fixture, KEV, EPSS and one CWE; `keygen`; `publish` with that key; `init` from `file://out` with that public key via the test override → `Installed` for each); e2e `keygen_never_prints_the_private_key` (stdout does not contain the file's contents).
- [ ] **Step 2: Run** `cargo test -p exfil-cli --test e2e publish keygen`. Expected: FAIL.
- [ ] **Step 3: Implement** both commands. `datasets.yml`:
  - schedule `0 3 * * *` plus `workflow_dispatch`; `permissions: contents: write`;
  - resolve the latest release tag (`gh release list --exclude-drafts --limit 20`, first tag that is not `datasets`); check it out; `cargo build --release -p exfil-cli`;
  - `EXFIL_CATALOG_DIR=$RUNNER_TEMP/catalog`; `exfil dataset update --from-source` for `osv://all`, `osv://ubuntu`, `mitre://cwe`, `cisa://kev`, `first://epss`; `exfil dataset publish --out dist --date $(date -u +%Y%m%d)` with `EXFIL_SIGNING_KEY: ${{ secrets.DATASETS_SIGNING_KEY }}`;
  - create the `datasets` release if missing (`gh release create datasets --prerelease --title "Datasets" --notes "…"`);
  - `gh release upload datasets dist/* --clobber`, data files first and the manifest + sig last; then delete assets dated older than the previous build;
  - any step failing fails the job before the manifest upload.
- [ ] **Step 4: Run** the step 2 command, then `actionlint .github/workflows/datasets.yml` if installed (otherwise check the YAML with `python3 -c 'import yaml,sys;yaml.safe_load(open(sys.argv[1]))'`). Expected: PASS.
- [ ] **Step 5: Commit** `feat(datasets): publish and keygen commands, daily datasets workflow`

### Task 7: The real key, a release, and the first run (needs the maintainer)

- [ ] **Step 1:** The maintainer runs `exfil dataset keygen ~/exfil-datasets.key` locally, puts the file's contents into the repository secret `DATASETS_SIGNING_KEY` (GitHub → Settings → Secrets → Actions), and keeps the file offline. The private key is never pasted into a chat or a commit.
- [ ] **Step 2:** Put the printed public key into `PUBLIC_KEYS`, bump the version to `0.0.2`, commit `chore: datasets signing key; 0.0.2`, and push after CI is green; tag `0.0.2` when the user says so.
- [ ] **Step 3:** After the release, trigger `datasets.yml` by manual dispatch, then `exfil init` on a clean `EXFIL_CATALOG_DIR`. Expected: every dataset `installed`, and a lockfile scan shows KEV/EPSS.
