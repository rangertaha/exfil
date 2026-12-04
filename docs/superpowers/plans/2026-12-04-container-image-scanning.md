# Container Image Scanning (part 1: registry + OS packages) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `exfil scan image://REF` pulls an image from its registry, builds its final filesystem from the layers, runs every existing scanner over it (and leak scanners over files deleted in earlier layers), and matches the installed OS packages against offline OSV data.

**Architecture:**
- **OS package logic** is pure and lives beside the lockfile matcher in `exfil-scan/src/vuln/`: comparators, OSV ecosystems, distro detection, package-database parsers, and `VulnScanner::scan_os`.
- **The image side** lives in a new `exfil-remote/src/image/` module. A registry client fills a digest-addressed cache of decompressed layer tars, a layered view applies whiteouts, and `ImageFs` implements `exfil_engine::RemoteFs`.
- **`scan_remote` gains four default-off hooks** (per-occurrence record ids, snippet provenance, dependency-rule suppression, extra findings), so images get correct identity and provenance without a new engine path.

**Tech Stack:** Rust; reqwest 0.12 (rustls), tar, flate2, `ruzstd` (pure-Rust zstd decoder, new), sha2, rusqlite (already in exfil-scan), `tiny_http` (dev-dependency, test registry).

**Spec:** `docs/superpowers/specs/2026-12-04-container-image-scanning-design.md` (approved 2026-12-04). It builds on `docs/superpowers/specs/2026-12-04-osv-dependency-vulns-design.md`.

## Global Constraints

- **Branch:** `feat/container-scan`, cut from `feat/osv-vulns`. No git worktrees.
- **Commits:** use the repo's local identity (Rangertaha). No `--author`, no Co-Authored-By trailer, and never `noreply@anthropic.com`.
- **No outside tools:** never shell out to `docker`, `skopeo` or `crane` to pull. The only program exfil runs is a `docker-credential-<name>` helper that the user's own Docker config names.
- **No network at scan time except the registry pull.** OSV data comes only from `exfil dataset update`.
- **Bounded memory:** a layer is never held in memory whole; files are read from disk one at a time.
- **Limits:**
  - per-file content scan limit: 32 MiB (`32 << 20`);
  - default maximum total compressed image size: 10 GiB (`10 << 30`), set by config `[plugins.image] max-size`;
  - symlink resolution: at most 40 hops.
- **Finding paths:**
  - final files: `REF@sha256:<digest>!/<path>`;
  - files present only in earlier layers: `REF@sha256:<digest>!layer-<N>!/<path>`, with N 1-based;
  - REF is the normalised reference, e.g. `docker.io/library/nginx:latest`.
- **OSV ecosystems added (OSV spelling → file stem):**
  - `Debian` → `debian`
  - `Ubuntu` → `ubuntu`
  - `Alpine` → `alpine`
  - `Rocky Linux` → `rocky-linux`
  - `AlmaLinux` → `almalinux`
  - `Red Hat` → `red-hat`
- **`osv://all`** downloads every ecosystem **except Ubuntu**. Ubuntu downloads only with `osv://ubuntu`. The missing-data message for an OS ecosystem reads `no <OSV name> vulnerability data — run: exfil dataset update osv://<stem>`.
- **Severity order:**
  1. the distro's own rating;
  2. CVSS v3/v4 vector;
  3. a severity borrowed from another advisory with the same CVE;
  4. Medium.
- **Vendor ratings:**
  - Debian `urgency`: `unimportant`→Low, `low`→Low, `medium`→Medium, `high`→High. `not yet assigned` and `end-of-life` give no rating.
  - Ubuntu `severity[type=Ubuntu].score`: `negligible`→Low, `low`, `medium`, `high`, `critical` map by name.
- **One finding per (package, CVE).** Advisories sharing a CVE id merge, and the snippet lists every advisory id. An advisory with no CVE is its own group.
- **Unfixed CVEs:** the snippet says `no fix released yet`, and the finding counts for `--fail-on` unless `--ignore-unfixed` or `[plugins.vuln] ignore-unfixed = true`.
- **OS fix commands:**
  - Debian/Ubuntu: `apt-get install --only-upgrade <binary>`
  - Alpine: `apk upgrade <binary>`
  - Rocky, Alma, Red Hat: `dnf upgrade <binary>`
- **New rule `os-packages-not-checked`** (Info): an unrecognised distro or an unsupported rpm database. It counts as unchecked for the gate, exactly like `vulnerability-data-missing`.
- **`--fail-on` for an image** is scoped to `REF@sha256:<digest>`. The scope boundary accepts `!` as well as `/` and `\`.

## Review Focus

1. **Real distro data shapes:** `Source: name (version)` in dpkg, distroless `status.d/` files, and Ubuntu's `Ubuntu:Pro:…` ecosystems, which must be ignored. Pinned by tests in Tasks 2 and 4.
2. **Whiteouts:**
   - a directory deleted by `.wh.dir` then re-created in a later layer must show only the new contents;
   - an opaque marker must hide only lower layers, not files added in the same layer.
   Pinned in Task 6.
3. **Credentials:** never sent to a different host on redirect (blob storage). Anonymous pulls of public Docker Hub images must still get a token. Pinned in Task 7.
4. **Shared base layers:** scanning image B must not change image A's stored findings. Pinned in Task 8.
5. **Red Hat ecosystem strings:** only `Red Hat:enterprise_linux:<N>::<stream>` counts, keyed `N`. EUS, AUS, E4S and SAP streams are ignored, so a RHEL 9 image never matches a 9.2-EUS-only fix. Pinned in Task 2.

---

### Task 1: OS ecosystems and version comparators

**Files:**
- Modify: `crates/exfil-scan/src/vuln/mod.rs` (`Ecosystem`)
- Modify: `crates/exfil-scan/src/vuln/version.rs`
- Modify: `crates/exfil-scan/src/vuln/scanner.rs` (`loaded` array length only)

**Interfaces:**
- Produces:
  - `Ecosystem::{Debian, Ubuntu, Alpine, RockyLinux, AlmaLinux, RedHat}`
  - `Ecosystem::ALL: [Ecosystem; 12]` (languages first, then OS in the order above)
  - `Ecosystem::DEFAULT_UPDATE: [Ecosystem; 11]` (ALL minus Ubuntu)
  - `Ecosystem::is_os(self) -> bool`
  - `Ecosystem::from_ref(name: &str) -> Option<Ecosystem>` (matches the OSV name or file stem, case-insensitive)
  - `Ecosystem::update_ref(self) -> String` (`osv://<osv_name>` for languages, as today; `osv://<stem>` for OS)
  - `version::compare` handles OS ecosystems:
    - Debian and Ubuntu use dpkg rules;
    - Alpine uses apk rules;
    - Rocky, Alma and Red Hat use rpm EVR;
  - `version::parses` accepts any non-empty OS version.

- [ ] **Step 1: Write the failing tests** in `version.rs`:

```rust
#[test]
fn dpkg_ordering() {
    use std::cmp::Ordering::*;
    let c = |a, b| compare(Ecosystem::Debian, a, b);
    assert_eq!(c("1.0~rc1", "1.0"), Some(Less));
    assert_eq!(c("1:0.9", "2.0"), Some(Greater));
    assert_eq!(c("3.0.11-1~deb12u2", "3.0.13-1~deb12u1"), Some(Less));
    assert_eq!(c("1.0-1", "1.0-1"), Some(Equal));
    assert_eq!(c("1.0a", "1.0"), Some(Greater));
    assert_eq!(c("2.36-9+deb12u4", "2.36-9+deb12u10"), Some(Less));
    assert_eq!(compare(Ecosystem::Ubuntu, "1.0.2g-1ubuntu4.20", "1.0.2g-1ubuntu4.9"), Some(Greater));
}

#[test]
fn apk_ordering() {
    use std::cmp::Ordering::*;
    let c = |a, b| compare(Ecosystem::Alpine, a, b);
    assert_eq!(c("3.0.12-r1", "3.0.12-r2"), Some(Less));
    assert_eq!(c("1.2.3_rc1-r0", "1.2.3-r0"), Some(Less));
    assert_eq!(c("1.2.3_p1-r0", "1.2.3-r0"), Some(Greater));
    assert_eq!(c("1.1.1w-r1", "1.1.1v-r0"), Some(Greater));
    assert_eq!(c("1.10-r0", "1.9-r0"), Some(Greater));
}

#[test]
fn rpm_ordering() {
    use std::cmp::Ordering::*;
    let c = |a, b| compare(Ecosystem::RedHat, a, b);
    assert_eq!(c("3.0.7-24.el9", "1:3.0.7-25.el9_3"), Some(Less)); // missing epoch = 0
    assert_eq!(c("1:3.0.7-25.el9_3", "1:3.0.7-25.el9_3"), Some(Equal));
    assert_eq!(c("1.0~rc1-1", "1.0-1"), Some(Less));
    assert_eq!(c("1.0^git1-1", "1.0-1"), Some(Greater));
    assert_eq!(c("2.10-1", "2.9-1"), Some(Greater));
    assert_eq!(compare(Ecosystem::RockyLinux, "1.0-1.el9", "1.0-1.el9_1"), Some(Less));
}
```

…and in `mod.rs`:

```rust
#[test]
fn os_ecosystems_round_trip_and_default_update_skips_ubuntu() {
    for e in Ecosystem::ALL {
        assert_eq!(Ecosystem::from_osv_name(e.osv_name()), Some(e));
        assert_eq!(Ecosystem::from_ref(e.file_stem()), Some(e));
    }
    assert_eq!(Ecosystem::from_ref("Rocky Linux"), Some(Ecosystem::RockyLinux));
    assert!(!Ecosystem::DEFAULT_UPDATE.contains(&Ecosystem::Ubuntu));
    assert_eq!(Ecosystem::Ubuntu.update_ref(), "osv://ubuntu");
    assert_eq!(Ecosystem::Npm.update_ref(), "osv://npm");
    assert!(Ecosystem::Alpine.is_os() && !Ecosystem::Go.is_os());
}
```

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-scan vuln:: 2>&1 | tail -20`
  Expected: compile errors for the missing variants.

- [ ] **Step 3: Implement.**
  - Add the variants and their `osv_name`/`file_stem`. `normalize` returns the name unchanged for OS ecosystems.
  - Grow `VulnScanner.loaded` to `[OnceLock<Loaded>; 12]`.
  - **dpkg** (Debian Policy §5.6.12): epoch, then upstream, then revision. Split on the first `:` and the last `-`. Alternate non-digit and digit runs: letters sort before non-letters, `~` sorts before everything including end of string, and digit runs compare numerically.
  - **apk:** apk-tools `version.c`. Dot-separated numeric parts; one optional letter; suffixes `_alpha < _beta < _pre < _rc < (none) < _cvs < _svn < _git < _hg < _p`, each with an optional number; then `-rN`.
  - **rpm:** EVR. A missing epoch is 0. Split version from release on the last `-`, and compare each with `rpmvercmp`: alphanumeric segments, `~` sorts lowest, `^` sorts higher than end of string but lower than any other segment.

- [ ] **Step 4: Run the tests again.**
  Run: `cargo test -p exfil-scan vuln::`
  Expected: PASS.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(vuln): OS ecosystems and dpkg/apk/rpm version ordering"`

---

### Task 2: OSV data for OS ecosystems, streamed downloads, `osv://` refs

**Files:**
- Modify: `crates/exfil-scan/src/vuln/mod.rs` (add `os_key`)
- Modify: `crates/exfil-source/src/osv.rs`
- Modify: `crates/exfil-cli/src/main.rs` (`update_osv`; also move `update_osv` out from under `update_mitre`'s doc comment)
- Modify: `crates/exfil-mcp/src/ops.rs` (`pull_osv`)

**Interfaces:**
- Consumes: Task 1's `Ecosystem` API.
- Produces:
  - `vuln::os_key(release: &str, name: &str) -> String`, which returns `"{release}|{name}"`. OS indexes key `by_package` with it.
  - `osv::release_of(eco: Ecosystem, osv_ecosystem: &str) -> Option<String>`:
    - `Debian:12` → `12`;
    - `Ubuntu:22.04:LTS` → `22.04:LTS`, and `Ubuntu:Pro:…` → None;
    - `Alpine:v3.20` → `v3.20`;
    - `Rocky Linux:9` → `9`;
    - `AlmaLinux:9` → `9`;
    - `Red Hat:enterprise_linux:9::appstream` → `9`; any other Red Hat stream → None.
  - `osv::index_from_zip<R: Read + Seek>(reader: R, eco: Ecosystem) -> Result<(Index, usize)>`.
  - `osv::update` streams the download to a temp file in `dir` with `response.chunk()` and percent-encodes the space in `Rocky Linux`.
  - `parse_advisory` changes:
    - appends the record's `upstream` ids to `aliases` (deduplicated);
    - sets `severity` from the vendor rating in Global Constraints when one is present, overriding nothing else;
    - for OS ecosystems, keeps an affected entry only when `release_of` is Some, keyed by `os_key`.

- [ ] **Step 1: Write the failing tests** in `osv.rs`. Use trimmed copies of real records; keep the `ecosystem`, `name`, `ranges` and `ecosystem_specific` shapes shown here.

```rust
#[test]
fn debian_records_key_by_release_and_take_upstream_cves_and_urgency() {
    let doc = r#"{"id":"DEBIAN-CVE-2023-5678","upstream":["CVE-2023-5678"],
      "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}],
      "affected":[
        {"package":{"name":"openssl","ecosystem":"Debian:12"},
         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.13-1~deb12u1"}]}],
         "ecosystem_specific":{"urgency":"high"}},
        {"package":{"name":"openssl","ecosystem":"Debian:13"},
         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.12-2"}]}],
         "ecosystem_specific":{"urgency":"not yet assigned"}}]}"#;
    let got = parse_advisory(doc.as_bytes(), Ecosystem::Debian).unwrap();
    assert_eq!(got.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["12|openssl", "13|openssl"]);
    assert_eq!(got[0].1.aliases, ["CVE-2023-5678"]);
    assert_eq!(got[0].1.severity, Some(Severity::High));
    assert_eq!(got[1].1.severity, None); // falls through to CVSS later
}

#[test]
fn ubuntu_pro_and_red_hat_side_streams_are_dropped() {
    assert_eq!(release_of(Ecosystem::Ubuntu, "Ubuntu:22.04:LTS").as_deref(), Some("22.04:LTS"));
    assert_eq!(release_of(Ecosystem::Ubuntu, "Ubuntu:Pro:16.04:LTS"), None);
    assert_eq!(release_of(Ecosystem::RedHat, "Red Hat:enterprise_linux:9::appstream").as_deref(), Some("9"));
    assert_eq!(release_of(Ecosystem::RedHat, "Red Hat:rhel_eus:9.2::baseos"), None);
    assert_eq!(release_of(Ecosystem::Alpine, "Alpine:v3.20").as_deref(), Some("v3.20"));
}

#[test]
fn ubuntu_priority_is_the_vendor_rating() {
    let doc = r#"{"id":"UBUNTU-CVE-2023-5678","upstream":["CVE-2023-5678"],
      "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                  {"type":"Ubuntu","score":"negligible"}],
      "affected":[{"package":{"name":"openssl","ecosystem":"Ubuntu:22.04:LTS"},
         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}"#;
    let got = parse_advisory(doc.as_bytes(), Ecosystem::Ubuntu).unwrap();
    assert_eq!(got[0].1.severity, Some(Severity::Low));
}

#[test]
fn index_from_zip_reads_a_file() { /* write a zip to a tempfile, pass the File: same assertions as the existing bytes test */ }
```

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-source osv`
  Expected: FAIL (`release_of` is undefined; the keys don't match).

- [ ] **Step 3: Implement as specified under Interfaces.**
  - **`update_osv(which)`:**
    - `all` → `Ecosystem::DEFAULT_UPDATE`;
    - otherwise `Ecosystem::from_ref(which)`;
    - an unknown name lists every `file_stem`;
    - a failed ecosystem exits non-zero after trying the rest. This closes the deferred minor "a failed update still exits 0".
  - `pull_osv` mirrors it.
  - The download gets a 30-minute overall timeout (`reqwest::ClientBuilder::timeout`).

- [ ] **Step 4: Run the tests.**
  Run: `cargo test -p exfil-source && cargo test -p exfil-cli --test e2e`
  Expected: PASS.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(osv): distro ecosystems, upstream CVE ids, vendor severity, streamed downloads"`

---

### Task 3: One finding per package per CVE, and `ignore-unfixed`

**Files:**
- Modify: `crates/exfil-scan/src/vuln/scanner.rs`
- Modify: `crates/exfil-engine/src/setup.rs` (`build_pipeline`)
- Modify: `crates/exfil-cli/src/main.rs` (`--ignore-unfixed` on `scan`)
- Modify: `crates/exfil-mcp/src/ops.rs` and `tools.rs` (`ignore_unfixed` scan argument)

**Interfaces:**
- Consumes: `Advisory`, `range::affects`, `range::fixed_in`.
- Produces:
  - `VulnScanner::with_ignore_unfixed(self, on: bool) -> Self`.
  - `fn group_by_cve<'a>(hits: Vec<(&'a Advisory, Option<String>)>) -> Vec<Group<'a>>` (private), with `struct Group<'a> { cve: Option<String>, advisories: Vec<&'a Advisory>, fix: Option<String> }`.
  - `group.fix` is the highest fix among members, using the ecosystem comparator.
  - Severity comes from the first member that has a label, then the first member with a CVSS vector, then Medium.
  - `build_pipeline(config, policy, ignore_unfixed: bool)`. The flag is ORed with config `[plugins.vuln] ignore-unfixed`.
- Snippet: `<head> — <id1>, <id2> (CVE-…): <summary of first member with one> — <remedy> — https://osv.dev/vulnerability/<first id>`. Ids are in index order. For OS findings (Task 5) the remedy for no fix is `no fix released yet`; lockfile findings keep `no fix available`.

- [ ] **Step 1: Write the failing tests** in `scanner.rs`:

```rust
#[test]
fn advisories_sharing_a_cve_are_one_finding() {
    let mut rustsec = lodash_advisory(Some("4.17.19"));
    rustsec.id = "RUSTSEC-2020-0001".into();
    rustsec.severity = None;
    let (_d, s) = scanner_with(vec![lodash_advisory(Some("4.17.19")), rustsec]);
    let m = scan(&s, "package-lock.json", &lock("4.17.15"));
    assert_eq!(m.len(), 1);
    assert!(m[0].snippet.contains("GHSA-p6mc-m468-83gw, RUSTSEC-2020-0001 (CVE-2020-8203)"));
    assert_eq!(m[0].severity, Some(Severity::High));
}

#[test]
fn ignore_unfixed_drops_findings_without_a_fix() {
    let (_d, s) = scanner_with(vec![lodash_advisory(None)]);
    let s = s.with_ignore_unfixed(true);
    assert!(scan(&s, "package-lock.json", &lock("4.17.15")).is_empty());
}
```

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-scan vuln::scanner`
  Expected: FAIL (2 findings; the method doesn't exist).

- [ ] **Step 3: Implement.**
  - Route all lockfile matching through `group_by_cve`.
  - MAL advisories are never grouped.
  - Add `--ignore-unfixed` to `Scan` (help text: "Leave out vulnerabilities that have no fixed version yet").
  - Update every `build_pipeline` caller.

- [ ] **Step 4: Run the tests.**
  Run: `cargo test --workspace 2>&1 | grep -E "^test result|FAILED|panicked" | sort | uniq -c`
  Expected: every test result is ok.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(vuln): one finding per package per CVE; --ignore-unfixed"`

---

### Task 4: Distro detection and package-database parsers

**Files:**
- Create: `crates/exfil-scan/src/vuln/os/mod.rs`, `release.rs`, `dpkg.rs`, `apk.rs`, `rpm.rs`
- Modify: `crates/exfil-scan/src/vuln/mod.rs` (`pub mod os;`)

**Interfaces:**
- Produces:

```rust
pub struct OsRelease { pub eco: Ecosystem, pub release: String, pub pretty: String }
pub struct OsPackage { pub name: String, pub version: String,
                       pub source: String, pub source_version: String, pub line: u32 }
pub enum DbKind { Dpkg, DpkgStatusD, Apk, RpmSqlite, RpmBdb, RpmNdb }
pub fn os::db_kind(path: &str) -> Option<DbKind>   // matches on the in-image path suffix
pub fn os::release::detect(os_release: &str) -> Result<OsRelease, String> // Err = human reason
pub fn os::parse(kind: DbKind, content: &[u8]) -> anyhow::Result<Vec<OsPackage>> // Bdb/Ndb → Err("unsupported rpm database (…)")
```

- **Path suffixes:**
  - `var/lib/dpkg/status` → `Dpkg`
  - `var/lib/dpkg/status.d/<any>` → `DpkgStatusD` (same format, one or more stanzas)
  - `lib/apk/db/installed` → `Apk`
  - `var/lib/rpm/rpmdb.sqlite` → `RpmSqlite`
  - `var/lib/rpm/Packages` → `RpmBdb`
  - `usr/lib/sysimage/rpm/Packages.db` and `var/lib/rpm/Packages.db` → `RpmNdb`
- **`detect`** reads `ID` and `VERSION_ID`, plus `PRETTY_NAME` for display.
  - `debian` → Debian, release = VERSION_ID.
  - `ubuntu` → Ubuntu. The release is `VERSION_ID + ":LTS"` when the major is even and the minor is `04`; otherwise VERSION_ID.
  - `alpine` → Alpine, `v<major>.<minor>`.
  - `rocky` → RockyLinux, `rhel` → RedHat, `almalinux` → AlmaLinux; release = VERSION_ID major.
  - Anything else, or a missing VERSION_ID (Debian testing, Alpine edge), → `Err("unrecognised distribution: <PRETTY_NAME or ID>")`.
- **dpkg:** stanzas separated by blank lines, keeping only `Status: install ok installed`. `Source: name (ver)` sets source and source_version; `Source: name` sets the source name only. Missing fields default to the binary's own. `line` is the stanza's `Package:` line.
- **apk:** `P:` name, `V:` version, `o:` origin (source); source_version = version; `line` = the `P:` line.
- **rpm sqlite:**
  - Open the bytes with rusqlite: write them to a `tempfile` and open read-only.
  - Run `SELECT blob FROM Packages`.
  - Decode each header blob:
    - big-endian u32 `il`, u32 `dl`, then `il` × 16-byte entries (tag, type, offset, count), then `dl` bytes of data;
    - tags: NAME 1000, VERSION 1001, RELEASE 1002, EPOCH 1003 (INT32, type 4), SOURCERPM 1044 (STRING, type 6);
    - strings are NUL-terminated at the offset.
  - version = `[epoch:]version-release`, with the epoch omitted when absent or 0.
  - source = the SOURCERPM name with `-<version>-<release>.src.rpm` stripped.
  - `gpg-pubkey` entries are skipped; `line` is 0.
  - A blob that fails to decode is skipped and counted. If every blob fails, return Err.

- [ ] **Step 1: Write the failing tests:**
  - `release.rs`: the Debian 12, Ubuntu 22.04 (LTS), Ubuntu 24.10 (not LTS), Alpine 3.20.3 → `v3.20`, Rocky 9.4 → `9`, Fedora → Err, and Debian testing (no VERSION_ID) → Err cases.
  - `dpkg.rs`:
    - three stanzas: `libssl3` with `Source: openssl (3.0.11-1~deb12u2)`, `bash` with no Source, and a `deinstall ok config-files` stanza that must be absent;
    - assert names, sources, source versions and line numbers.
  - `apk.rs`: two packages with `o:` origins.
  - `rpm.rs`:
    - a test-only `fn header(tags: &[(u32, Value)]) -> Vec<u8>` encoder builds blobs for `openssl-libs` (epoch 1, SOURCERPM `openssl-3.0.7-24.el9.src.rpm`) and `gpg-pubkey`;
    - insert them into a temp `rpmdb.sqlite` (`CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)`);
    - assert one package: `openssl-libs`, `1:3.0.7-24.el9`, source `openssl`.
  - A `Packages` path gives `RpmBdb`, and parsing it gives an Err whose message contains `unsupported rpm database`.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-scan vuln::os`
  Expected: compile failure.

- [ ] **Step 3: Implement as specified.**

- [ ] **Step 4: Run the tests.**
  Run: `cargo test -p exfil-scan vuln::os`
  Expected: PASS.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(vuln): distro detection and dpkg/apk/rpm package databases"`

---

### Task 5: `VulnScanner::scan_os`

**Files:**
- Modify: `crates/exfil-scan/src/vuln/scanner.rs`

**Interfaces:**
- Consumes: Tasks 1, 3 and 4.
- Produces:
  - `pub const RULE_OS_UNCHECKED: &str = "os-packages-not-checked";`
  - `pub fn scan_os(&self, db_path: &str, kind: DbKind, release: Result<&OsRelease, &str>, content: &[u8]) -> Vec<Match>`. Every match has `path = db_path`.
- **Behaviour:**
  - `release` is Err(reason) → one `RULE_OS_UNCHECKED` Info: `OS packages not checked for vulnerabilities: <reason>`.
  - `parse` is Err → one `RULE_OS_UNCHECKED` Info: `OS packages not checked for vulnerabilities: <err>`.
  - The index is missing → `RULE_DATA_MISSING` Info: `no <OSV name> vulnerability data — run: exfil dataset update <update_ref>`.
  - **Lookup:**
    - Debian, Ubuntu and Alpine use `os_key(release, source)` and compare `source_version`;
    - Rocky, Alma and Red Hat use `os_key(release, name)` and compare `version`.
  - **Grouping:** `group_by_cve` per binary package.
  - **Severity borrowing:** a group with no label and no CVSS borrows from any advisory with the same CVE in the same index. Rocky and Alma also look in the Red Hat index if it is downloaded. Otherwise Medium.
  - **Snippet:** `<binary> <version>[ (source <source>)] — <ids> (<CVE>): <summary> — fix: upgrade to <fix> (<OS fix command>) — <link>`, or `… — no fix released yet — <link>`. ` (source X)` appears only when the source differs from the binary.
  - `ignore_unfixed` applies.

- [ ] **Step 1: Write the failing tests:**
  - A Debian index with `12|openssl` holding `DSA-5532-1` (no severity, upstream `CVE-2023-5363`, fixed `3.0.11-1~deb12u2`) and `DEBIAN-CVE-2023-5363` (CVSS 7.5 vector, fixed `3.0.11-1~deb12u2`), against a dpkg status with `libssl3` `Source: openssl (3.0.11-1~deb12u1)`:
    - exactly 1 match;
    - severity High;
    - the snippet contains `libssl3 3.0.11-1~deb12u1 (source openssl) — DSA-5532-1, DEBIAN-CVE-2023-5363 (CVE-2023-5363)` and `apt-get install --only-upgrade libssl3`.
  - The same package at `3.0.11-1~deb12u2` gives no match.
  - `release = Err("unrecognised distribution: Fedora Linux 40")` gives one `RULE_OS_UNCHECKED` match.
  - Ubuntu with no index downloaded gives `RULE_DATA_MISSING`, with a snippet ending `exfil dataset update osv://ubuntu`.
  - A Rocky `RLSA` advisory with no severity borrows High from a Red Hat index advisory carrying the same upstream CVE.
  - With no fixed event, the snippet contains `no fix released yet`.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-scan vuln::scanner::tests::os`
  Expected: compile failure.

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run the tests.**
  Run: `cargo test -p exfil-scan`
  Expected: PASS.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(vuln): match OS packages against distro advisories"`

---

### Task 6: Layered filesystem view

**Files:**
- Create: `crates/exfil-remote/src/image/mod.rs` and `crates/exfil-remote/src/image/layers.rs`
- Modify: `crates/exfil-remote/src/lib.rs` (`pub mod image;`)
- Modify: `crates/exfil-remote/Cargo.toml`: add `tar = "0.4"`, `flate2 = "1"`, `ruzstd = "0.8"`, `sha2 = "0.10"`, `hex = "0.4"`, `serde = { workspace = true }`, `exfil-scan = { workspace = true }`, `exfil-core = { workspace = true }`; dev-dependency `tempfile = "3"`.

**Interfaces:**
- Produces:

```rust
pub struct Entry { pub layer: usize /*0-based*/, pub offset: u64, pub size: u64, pub kind: EntryKind }
pub enum EntryKind { File, Symlink(String), Hardlink(String) }
pub struct LayerIndex { /* path → Entry, whiteouts, opaque dirs */ }
impl LayerIndex { pub fn build(layer: usize, tar: &Path) -> anyhow::Result<LayerIndex> }
pub struct View { /* final: BTreeMap<String, Entry>, earlier: Vec<(String, Entry, usize /*deleted/overwritten in layer*/)> */ }
impl View {
    pub fn build(layers: Vec<LayerIndex>) -> View;
    pub fn final_files(&self) -> impl Iterator<Item = (&str, &Entry)>;   // regular files + hardlinks only
    pub fn earlier_files(&self) -> impl Iterator<Item = (&str, &Entry, usize)>;
    pub fn resolve(&self, path: &str) -> Option<&Entry>;                // follows symlinks inside the image root, ≤ 40 hops
}
pub fn read_entry(tars: &[PathBuf], e: &Entry, max: u64) -> anyhow::Result<Vec<u8>>; // seek+read; Err if size > max
```

- **Paths** are normalised as absolute (`/etc/os-release`), with `./` and duplicate slashes removed.
- **Whiteouts:** `dir/.wh.name` removes `dir/name` and everything under it from **lower** layers. `dir/.wh..wh..opq` hides lower-layer contents of `dir`; entries the same layer adds stay. Whiteout files themselves never appear.
- **Offsets** come from `tar::Entry::raw_file_position()`.
- **Earlier copies:** a file removed or overwritten by a later layer goes to `earlier` with the 1-based number of the layer that removed it. Hardlinks resolve to their target's entry in the same layer.

- [ ] **Step 1: Write the failing tests** with a `tar_of(&[(path, Some(bytes) | Symlink(target) | Whiteout)])` helper writing tempfiles:
  - **Overwrite:** layer 1 `/etc/app.conf` = `a`, layer 2 = `b`. Final reads `b`; earlier holds layer 1's copy, deleted in layer 2.
  - **Whiteout:** layer 1 `/root/.aws/credentials`, layer 2 `/root/.aws/.wh.credentials`. Absent from final; present in earlier with deleted-in = 2.
  - **Deleted then re-created directory:** layer 1 `/app/old.txt`, layer 2 `/.wh.app`, layer 3 `/app/new.txt`. Final has only `/app/new.txt`.
  - **Opaque:** layer 1 `/data/x`, layer 2 `/data/.wh..wh..opq` + `/data/y`. Final has `/data/y` only.
  - **Symlinks:**
    - `/etc/os-release` → `../usr/lib/os-release`: `resolve` returns the target's entry;
    - a symlink `/escape` → `../../../../etc/passwd` resolves inside the image root (`/etc/passwd`), and to None if that path is absent;
    - a symlink loop gives None.
  - **Oversize:** `read_entry` on an entry larger than `max` is an Err.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-remote image::layers`
  Expected: compile failure.

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run the tests.**
  Run: `cargo test -p exfil-remote image::layers`
  Expected: PASS.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(image): layered filesystem view with whiteouts"`

---

### Task 7: Registry client, credentials, layer cache

**Files:**
- Create: `crates/exfil-remote/src/image/reference.rs`, `registry.rs`, `auth.rs`, `cache.rs`
- Modify: `crates/exfil-remote/Cargo.toml`: reqwest adds the `json` feature; dev-dependency `tiny_http = "0.12"`.

**Interfaces:**
- Produces:

```rust
pub struct Reference { pub registry: String, pub repository: String, pub tag: Option<String>, pub digest: Option<String> }
impl Reference { pub fn parse(s: &str) -> anyhow::Result<Reference>; pub fn display(&self) -> String /* registry/repo:tag or @digest */ }
pub struct Platform { pub os: String, pub arch: String, pub variant: Option<String> }
impl Platform { pub fn host() -> Platform; pub fn parse(s: &str) -> anyhow::Result<Platform> }
pub struct Pulled { pub reference: Reference, pub digest: String /*manifest digest*/, pub platform: Platform,
                    pub layers: Vec<PathBuf> /*decompressed tars, in order*/, pub history: Vec<String> /*created_by per non-empty layer*/,
                    pub helper_used: Option<String> }
pub async fn pull(r: &Reference, platform: &Platform, cache_dir: &Path, max_bytes: u64) -> anyhow::Result<Pulled>;
pub fn credentials_for(registry: &str) -> anyhow::Result<(Option<(String, String)>, Option<String> /*helper name*/)>;
```

- **Reference rules:**
  - no registry → `docker.io`; a single segment on docker.io gets `library/`; no tag and no digest → `latest`.
  - `localhost`, `127.0.0.1` or any `host:port` with a dot or colon in the first segment counts as a registry.
  - The API host for `docker.io` is `registry-1.docker.io`.
  - The scheme is `http` for `localhost`/`127.0.0.1` and `https` otherwise.
- **Auth:**
  1. Try without credentials.
  2. On a 401 with `Bearer realm=…,service=…,scope=…`, GET the realm with `service` and `scope` query parameters, using Basic credentials if any. Take the `token` or `access_token` field and retry with `Bearer`.
  3. On a 401 with `Basic`, retry with Basic credentials.
- **Credentials:**
  - Sources: `$DOCKER_CONFIG/config.json` (default `~/.docker/config.json`), then `$XDG_RUNTIME_DIR/containers/auth.json`.
  - `auths[registry].auth` is base64 `user:pass`. Look up `https://index.docker.io/v1/` for docker.io.
  - `credHelpers[registry]`, else `credsStore`: run `docker-credential-<name> get` with the server URL on stdin and read the `Username`/`Secret` JSON. Its failure means "no credentials", not an error.
- **Manifests:**
  - Accept: `application/vnd.oci.image.index.v1+json`, `application/vnd.docker.distribution.manifest.list.v2+json`, `application/vnd.oci.image.manifest.v1+json`, `application/vnd.docker.distribution.manifest.v2+json`.
  - From an index, pick the entry matching the platform. With no match, bail `no linux/arm64 image; available: linux/amd64, …`.
  - Schema 1 bails `schema 1 manifests are not supported`.
  - The manifest digest is the sha256 of the bytes received, or the request digest.
- **Blobs:** stream with `chunk()` while hashing (sha2). Layer media types ending `+gzip`/`.tar.gzip`/`tar.gzip` use flate2 `GzDecoder`; `+zstd` uses ruzstd; `.tar` is plain.
  - Decompression runs on a `std::thread` fed through a pipe (or download to `<digest>.part`, verify, then decompress to `<digest>.tar.part` and rename).
  - A digest mismatch is an error naming both digests, and nothing is left in the cache.
  - A present `<digest>.tar` is reused with no request.
  - Cache dir: `exfil_config::catalog_dir()?/images/blobs/sha256/`.
  - The sum of the manifest's layer sizes over `max_bytes` bails before any download: `image is <N> GiB compressed, over the <M> GiB limit ([plugins.image] max-size)`.
- **History:** config `history[]` entries with `empty_layer != true` map to layers 1:1. A missing entry is `""`.
- **Redirects:** reqwest's default redirect policy strips `Authorization` across hosts. Keep it, and test it.

- [ ] **Step 1: Write the failing tests.** Use a `tiny_http` server on a thread serving a two-layer image (gzip and zstd layers built in the test), with a token endpoint.
  - `Reference::parse`:
    - `nginx` → `docker.io/library/nginx:latest`;
    - `ghcr.io/o/a:1.4` → registry ghcr.io;
    - `localhost:5000/a@sha256:<64 hex>`.
  - **Pull:** layers come back decompressed with the right bytes, and history has 2 entries.
  - **Bearer auth:** the server answers 401 + `WWW-Authenticate: Bearer realm="http://127.0.0.1:P/token",service="t",scope="repository:a:pull"`, then requires `Authorization: Bearer abc`. The pull succeeds.
  - **Platform:** an index with amd64 and arm64 and `Platform::parse("linux/arm64")` pulls the arm64 manifest. `linux/s390x` gives an error listing both platforms.
  - **Digest mismatch:** a blob whose bytes don't match is an Err, and the cache dir holds no `.tar` for it.
  - **Redirects:** the blob endpoint 307s to a second server on another port, which records whether it saw an `Authorization` header. It must not.
  - **Credentials:** `DOCKER_CONFIG` points at a temp dir with `auths` → `credentials_for` returns them. A `credHelpers` entry naming a script `docker-credential-test` placed on `PATH` → its secret comes back, with helper `Some("test")`. Unix-only test, `#[cfg(unix)]`.
  - **Size limit:** `max_bytes` smaller than the layers gives the limit error before any blob request (the server counts blob requests).

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-remote image::`
  Expected: compile failure.

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run the tests.**
  Run: `cargo test -p exfil-remote image::`
  Expected: PASS.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(image): registry pull with token auth, credentials and verified layer cache"`

---

### Task 8: Engine hooks for per-occurrence identity, provenance and image gate scope

**Files:**
- Modify: `crates/exfil-engine/src/lib.rs` (`RemoteFs`, `scan_remote`, `expand_into`)
- Modify: `crates/exfil-engine/src/setup.rs` (`under`, `unchecked_lockfiles`)
- Modify: `crates/exfil-cli/src/main.rs` (`path_is_under`)

**Interfaces:**
- Produces (default methods on `RemoteFs`, so existing implementations are unchanged):

```rust
fn occurrence_keyed(&self) -> bool { false }                 // record id = blake3(path + "\0" + content blake3)
fn annotate(&self, _path: &str) -> Option<String> { None }   // appended to every snippet of the file and its expanded children: "<snippet> — <note>"
fn dependency_checks(&self, _path: &str) -> bool { true }    // false → drop matches whose rule is vulnerable-dependency, supply-chain-known-malware, vulnerability-data-missing, dependency-check-incomplete or os-packages-not-checked
fn extra_matches(&self, _path: &str, _content: &[u8]) -> Vec<Match> { Vec::new() }  // appended after the pipeline's
```

- `expand_into` takes `keyed: bool` and applies the same derived id to children.
- The `under` and `path_is_under` boundary also accepts `!`.
- `unchecked_lockfiles` also counts `os-packages-not-checked` findings. It takes the ecosystem name from the `osv://<name>` at the end of the snippet when `lockfile::detect` gives None; an `os-packages-not-checked` finding adds the label `OS packages`.

- [ ] **Step 1: Write the failing tests** in `exfil-engine/src/lib.rs` tests, using a fake `RemoteFs` over a `HashMap` with `occurrence_keyed = true`:
  - **Shared files:** two scans of fake hosts `img-a` and `img-b`, each holding identical `/app/.env` content with an AWS key, at paths `a@sha256:1!/app/.env` and `b@sha256:2!/app/.env`. After both, `store.search_findings("")` has **two** findings, one per path.
  - **Annotation:** with `annotate` returning `layer 2: RUN echo`, every finding's snippet ends with ` — layer 2: RUN echo`.
  - **Dependency suppression:** with `dependency_checks` false for a `package-lock.json` path and a pipeline holding a `VulnScanner` with no data, there is no `vulnerability-data-missing` finding.
  - **Scope boundary:** `under("x@sha256:1!/etc/a", "x@sha256:1")` is true, and `under("x@sha256:12!/etc/a", "x@sha256:1")` is false.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-engine`
  Expected: FAIL (one finding; no suffix).

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run the tests.**
  Run: `cargo test --workspace 2>&1 | grep -E "^test result|FAILED|panicked" | sort | uniq -c`
  Expected: every result is ok.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(engine): per-occurrence identity, provenance and leak-only hooks for remote files"`

---

### Task 9: `image://` target, `ImageFs`, CLI and MCP

**Files:**
- Create: `crates/exfil-remote/src/image/fs.rs`
- Modify: `crates/exfil-remote/src/target.rs`
- Modify: `crates/exfil-cli/src/main.rs`
- Modify: `crates/exfil-mcp/src/ops.rs` and `tools.rs`
- Modify: `crates/exfil-config/config.toml` (commented `[plugins.image] max-size = "10GiB"` and `[plugins.vuln] ignore-unfixed = false`)
- Test: `crates/exfil-cli/tests/e2e.rs`

**Interfaces:**
- Consumes: Tasks 5–8.
- Produces:
  - `Target::Image { reference: String, platform: Option<String> }`, with `Options.platform: Option<String>`. `parse` maps a spec starting with `image://`.
  - `Outcome` gains `scope: Option<String>` (image: `<display>@<digest>`) and `notes: Vec<String>`.
  - `ImageFs::open(pulled: Pulled, vuln: Option<VulnScanner>) -> Result<ImageFs>`, implementing `RemoteFs`:
    - `host()` is the registry.
    - `list` returns the final files' paths, then the earlier files' paths, in the Global Constraints formats. Files over 32 MiB are left out and counted.
    - `read` uses `read_entry` with the 32 MiB max.
    - `occurrence_keyed` is true.
    - `annotate` returns `layer N: <history, cut to 60 chars>`, plus `, deleted in layer M` for earlier files, or `layer N` when there is no history.
    - `dependency_checks` is false for earlier files.
    - `extra_matches(path)`: when `os::db_kind(inner)` is Some and the path is a final file, call `vuln.scan_os(path, kind, release, content)`. The release comes from `/etc/os-release`, then `/usr/lib/os-release`, via `View::resolve`. For an Alpine image without os-release, `/etc/alpine-release` gives `Alpine` `v<maj>.<min>`. A missing release gives `Err("no /etc/os-release")`.
  - **Summary note:**
    `image <display>@<digest> (<os>/<arch>) — <PRETTY_NAME or "no OS packages"> — <L> layers, <P> packages checked, <S> files over 32 MiB not scanned`.
    When `helper_used` is Some, add another note: `credentials from docker-credential-<name>`.
- **Active mode:** `image://` targets do **not** require `--active`. The explicit scheme is the opt-in. `--passive` still refuses them. The `reaches_out` check in `main.rs` exempts `Target::Image` from the `--active` requirement only.
- **CLI:**
  - `Scan` gets `--platform <OS/ARCH[/VARIANT]>`.
  - The gate scope is `outcome.scope` when Some (computed after the run). `unchecked` uses the same scope.
  - Notes are printed after `scan_hints`.
- **MCP:** the `scan` tool gets `platform` and `ignore_unfixed` arguments. The result text includes the notes.
- **Cache cleanup:** `exfil dataset prune-images` deletes the image layer cache (`catalog_dir()/images/`) and prints the bytes freed. This is how the spec's cache bound is met. e2e test: after a scan, prune leaves the directory empty.

- [ ] **Step 1: Write the failing tests.**
  - `target.rs`: `parse(Some("image://nginx"), &o)` gives `Target::Image { reference: "nginx", platform: None }`; `--platform` passes through.
  - `e2e.rs` `an_image_from_a_registry_is_scanned_offline_for_os_packages_and_secrets`:
    - start a `tiny_http` test registry (move the Task 7 helper to `crates/exfil-remote/src/image/testreg.rs` behind `#[cfg(any(test, feature = "testreg"))]`, and have the e2e test enable the feature through a dev-dependency on `exfil-remote` with `features = ["testreg"]`);
    - the image: layer 1 holds `/etc/os-release` (`ID=debian VERSION_ID="12"`), `/var/lib/dpkg/status` (`libssl3`, Source `openssl (3.0.11-1~deb12u1)`) and `/root/.aws/credentials` (an AKIA key); layer 2 holds `/root/.aws/.wh.credentials`;
    - write a fixture Debian index with `12|openssl` → DSA-5532-1;
    - run `exfil scan image://127.0.0.1:PORT/test:1 --fail-on high`.
    - Assert:
      - exit code 2;
      - stdout or the report has a `vulnerable-dependency` finding at `127.0.0.1:PORT/test:1@sha256:…!/var/lib/dpkg/status`;
      - the secret finding's path contains `!layer-1!/root/.aws/credentials` and its snippet has `deleted in layer 2`;
      - stderr has the `image …` summary line.
  - e2e `an_unknown_distro_fails_the_gate_once_opted_in`: same image with `ID=fedora`, an `[[update]] osv://` entry in config, `--fail-on high` → exit 2, with stderr mentioning `OS packages`.
  - e2e `image_scans_do_not_need_active_but_refuse_passive`: `--passive` gives a non-zero exit with `is not local`.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-remote target && cargo test -p exfil-cli --test e2e image`
  Expected: FAIL.

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run the tests.**
  Run: `cargo test --workspace 2>&1 | grep -E "^test result|FAILED|panicked" | sort | uniq -c`
  Expected: every result is ok.

- [ ] **Step 5: Commit.**
  `git commit -am "feat(image): scan registry images via image://"`

---

### Task 10: Docs, real-image smoke test, real fixtures

**Files:**
- Modify:
  - `README.md` (Containers bullet; a `scan image://…` command row);
  - `docs/src/guide/commands.md` (`image://`, `--platform`, `--ignore-unfixed`, `osv://ubuntu`);
  - `docs/src/guide/configuration.md` (`[plugins.image]`, `ignore-unfixed`);
  - `docs/src/guide/features.md`;
  - `docs/src/guide/surfaces.md`.
- Create: `crates/exfil-scan/tests/fixtures/os/{debian12-status,alpine320-installed,ubi9-rpmdb.sqlite}`, plus tests in `crates/exfil-scan/src/vuln/os/mod.rs`.

- [ ] **Step 1: Smoke test with real data (not CI).**
  1. Build: `cargo build --release`.
  2. Download the data: `exfil dataset update osv://all`, then `exfil dataset update osv://ubuntu`.
  3. Scan each image: `exfil scan image://debian:12`, `image://alpine:3.20`, `image://registry.access.redhat.com/ubi9/ubi-minimal`, `image://gcr.io/distroless/base-debian12`, `image://ubuntu:24.04`.
  4. Record finding counts by severity against `trivy image` for the same digests, if Trivy is available; otherwise record the counts alone.
  5. Investigate any package Trivy flags that exfil doesn't, and vice versa. Fix real bugs RED→GREEN, and ledger the explained differences.
- [ ] **Step 2: Capture real fixtures.** Copy the three package databases out of the pulled layer cache (or `docker run --rm IMAGE cat …`; the ubi9-minimal rpmdb.sqlite is a few MB, so use `ubi9-micro` if it is smaller). Write tests asserting real package counts and one known package each (`libssl3`, `musl`, `openssl-libs`).
- [ ] **Step 3:** Run `cargo test --workspace` (expect all ok) and `cargo clippy --workspace --all-targets 2>&1 | grep -c "^warning"` (no new warnings beyond the pre-existing three).
- [ ] **Step 4: Commit.** `git commit -am "docs+test: container image scanning; real distro fixtures"`
