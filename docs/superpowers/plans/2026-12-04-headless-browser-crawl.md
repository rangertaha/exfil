# Rendered Crawling with a Downloaded Headless Chrome — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `exfil scan https://site --active` renders pages in a headless Chrome that exfil downloads on first use. It scans the rendered HTML plus every script, API response, stylesheet and source map the pages load.

**Architecture:**
- New module `crates/exfil-remote/src/browser/`:
  - `install.rs` acquires the browser: a pinned Chrome for Testing headless shell, sha256-verified, cached in `catalog_dir()/browser`.
  - `fs.rs` holds `BrowserFs`, a `RemoteFs` that drives Chrome over CDP with `chromiumoxide`.
- `Target::Web` chooses among static, WebDriver and browser rendering. The CLI, MCP and config expose the choice; rendering is the default.

**Tech Stack:** Rust; `chromiumoxide` 0.9 (tokio); `zip`; `sha2`; `reqwest`; `tiny_http` for tests.

**Spec:** `docs/superpowers/specs/2026-12-04-headless-browser-crawl-design.md`

## Global Constraints

- Pinned Chrome for Testing version: `158.0.8127.107`.
- Platforms: `linux64`, `linux-arm64`, `mac-arm64`, `mac-x64`, `win64`.
- URL: `https://storage.googleapis.com/chrome-for-testing-public/<v>/<platform>/chrome-headless-shell-<platform>.zip`.
- Cache location: `catalog_dir()/browser/<version>/<platform>/`. It survives `exfil store clean`.
- Announcement before a download: `downloading headless Chrome <v> (~100 MB) to <dir>…` (stderr).
- Limits: 8 MiB per captured response; 256 MiB per crawl; 30 s per page; network idle = 500 ms without requests.
- Captured resource types: Document (sub-frames only), Script, XHR, Fetch, Stylesheet, from any host. Navigation is same-host only.
- `--no-sandbox` only when the effective uid is 0.
- Summary note: `rendered N page(s) with headless Chrome <v>: M scripts, K API responses, S source maps captured`.
- Unsupported-platform warning: `no headless browser for <os>/<arch>; crawling without JavaScript (set [plugins.web] browser)`.
- Launch-fallback note: `headless Chrome <v> would not start (<error>); using <path>`.
- Failure remedies always name both `--static` and `[plugins.web] browser`.
- Downloads happen only in an active web scan, in `dataset update browser://chrome`, or in MCP `pull`/`scan`. Never in a passive scan.
- Commits as the repo's git identity, with no Co-Authored-By trailer.

## Review Focus

1. **CI container running as root:** Chrome must start, so `--no-sandbox` is added. Pinned by `launch_args_add_no_sandbox_only_for_root` (Task 2).
2. **A page that never goes network-idle** (long-polling, websockets): the page is recorded after the 30 s cap, and the crawl continues. Pinned by `a_page_that_never_goes_idle_is_still_recorded` (Task 2, with a test override of the cap).
3. **A zip with `../` entries (zip slip):** refuse, and install nothing. Pinned by `a_zip_escaping_its_directory_is_refused` (Task 1).
4. **A navigation that redirects to another host:** that host is not crawled further. Pinned by `a_redirect_off_host_is_not_followed` (Task 2).
5. **A huge or endless response:** stopped at 8 MiB and counted, and the crawl continues. Pinned by `responses_over_the_limit_are_counted_not_stored` (Task 2).

---

### Task 1: Browser acquisition (`browser/install.rs`)

**Files:**
- Create: `crates/exfil-remote/src/browser/mod.rs`, `crates/exfil-remote/src/browser/install.rs`
- Modify: `crates/exfil-remote/src/lib.rs` (`pub mod browser;`), `crates/exfil-remote/Cargo.toml` (`zip = { version = "2", default-features = false, features = ["deflate"] }`)

**Interfaces:**
- Produces:
  - `pub const CHROME_VERSION: &str = "158.0.8127.107";`
  - `pub struct Pin { platform: &'static str, sha256: &'static str }`
  - `pub const PINS: &[Pin]`
  - `pub fn host_platform() -> Option<&'static str>`: maps `(OS, ARCH)` to a CfT platform; `None` when unpinned.
  - `pub struct Installed { pub path: PathBuf, pub version: String, pub downloaded: bool }`
  - `pub async fn ensure(root: &Path, base_url: &str, platform: &str) -> Result<Installed>`
    - `root` is `catalog_dir()/browser`.
    - `base_url` is `https://storage.googleapis.com/chrome-for-testing-public`; tests override it.
  - `pub fn cache_root() -> Result<PathBuf>`
  - `pub fn prune() -> Result<u64>`: bytes freed.
  - `pub fn find_on_path() -> Option<PathBuf>`: tries `google-chrome`, `chromium`, `chromium-browser`, `chrome`, in that order.
  - `pub fn executable_in(dir: &Path, platform: &str) -> PathBuf`: `chrome-headless-shell-<platform>/chrome-headless-shell`, with `.exe` on win64.

- [ ] **Step 1: Write the failing tests** in `install.rs`, against a `tiny_http` server serving a small zip built in the test. Each test passes a test-only pin table through `ensure_with(root, base, platform, pins)`; `ensure` calls it with `PINS`.
  - `a_verified_zip_is_installed_once`:
    - the first call gives `downloaded == true` and the executable exists;
    - the second call gives `downloaded == false`, and the server saw 1 request;
    - on unix, the mode has `0o100`.
  - `a_checksum_mismatch_installs_nothing`:
    - the error contains `checksum mismatch`;
    - `root` contains no `<version>` directory.
  - `a_zip_escaping_its_directory_is_refused`:
    - the zip holds an entry named `../evil`;
    - the error contains `outside`;
    - nothing is written outside `root`.
  - `host_platform_maps_known_targets`: on this test machine (linux x86_64) it gives `Some("linux64")`.
- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-remote browser::install`
  Expected: compile failure, because the items don't exist.
- [ ] **Step 3: Implement.**
  1. Stream the download to `root/.download-<pid>.zip`, hashing as it goes.
  2. Compare against the pin and delete the file on a mismatch.
  3. Extract into `root/.tmp-<pid>/` using `enclosed_name()` (reject `None` → `entry … is outside the archive`), and set the unix mode from `unix_mode()`.
  4. Rename to `root/<version>/<platform>/`.
- [ ] **Step 4: Fill in `PINS`.**
  1. Download each of the 5 zips once.
  2. Record `sha256sum` for each in `PINS`.
  3. Keep a comment with the date and the command used.
- [ ] **Step 5: Run the tests.**
  Run: `cargo test -p exfil-remote browser::install`
  Expected: 4 passed.
- [ ] **Step 6: Commit:** `feat(browser): download and verify a pinned headless Chrome`

### Task 2: `BrowserFs`, the rendered crawl over CDP (`browser/fs.rs`)

**Files:**
- Create: `crates/exfil-remote/src/browser/fs.rs`
- Modify: `crates/exfil-remote/Cargo.toml` (`chromiumoxide`, tokio runtime)

**Interfaces:**
- Consumes: `crate::web::{extract_links, host_of}`.
- Produces:
  - `pub struct Limits { pub per_response: u64, pub total: u64, pub page_timeout: Duration, pub idle: Duration }`
    - `Default` gives 8 MiB, 256 MiB, 30 s and 500 ms.
  - `pub fn launch_args(is_root: bool) -> Vec<String>`
  - `pub struct BrowserFs`, implementing `RemoteFs`:
    - `host()` is the seed host;
    - `list` gives the URLs in capture order;
    - `read` gives the stored bytes.
  - `pub async fn BrowserFs::crawl(chrome: &Path, version: &str, seed: &str, max_pages: usize, max_depth: usize, limits: Limits) -> Result<BrowserFs>`
  - `pub fn BrowserFs::note(&self) -> String`: the summary note from Global Constraints.
  - `pub fn BrowserFs::skipped_oversize(&self) -> usize`

- [ ] **Step 1: Write the failing tests.**
  - Pure test `launch_args_add_no_sandbox_only_for_root`:
    - `launch_args(true)` contains `--no-sandbox`;
    - `launch_args(false)` doesn't;
    - both contain `--headless`.
  - Browser tests: a helper `chrome()` returns `EXFIL_CHROME`, else `install::find_on_path()`. If it is `None`, the test prints `skipped: no Chrome` and returns.
  - The test site is served by `tiny_http`:
    - `/` links to `/b` and to `http://other.invalid/x`, has an inline `<script>`, `<script src="/app.js">`, and `fetch('/api/config')`;
    - `/app.js` contains `AKIA0123456789ABCDEF` and `//# sourceMappingURL=app.js.map`;
    - `/api/config` returns JSON with a key;
    - `/b` writes text into the DOM with JS;
    - `/redirect` → 302 to `http://127.0.0.2:<port>/`.

  Test cases:
  - `renders_pages_and_captures_what_they_load`:
    - `list` includes `/`, `/b`, `/app.js`, `/app.js.map` and `/api/config`;
    - `/b`'s stored HTML contains the JS-written text;
    - `/`'s stored HTML is the rendered DOM, not the raw HTML.
  - `responses_over_the_limit_are_counted_not_stored`: with `per_response = 16`, `/app.js` is not listed and `skipped_oversize() >= 1`.
  - `a_redirect_off_host_is_not_followed`: seed `/redirect`; no page from `127.0.0.2` is navigated beyond the first hop's rendered document.
  - `a_page_that_never_goes_idle_is_still_recorded`:
    - a page that polls `/poll` every 100 ms, with `page_timeout = 2s`;
    - the page is listed, and the crawl returns within 10 s.
- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-remote browser::fs`
  Expected: compile failure.
- [ ] **Step 3: Implement.**
  - Launch with `launch_args(is_root())` and a temp `--user-data-dir`.
  - Enable CDP Network.
  - For each response event of an allowed type (not the main-frame Document), call `getResponseBody` and store it. Check `Content-Length` and the body size against `Limits`.
  - After load, wait for idle or the timeout, then take `page.content()` for the page URL.
  - Fetch source maps with `reqwest` under the same limits.
  - Run the BFS queue over same-host links from `extract_links(url, rendered_html)`.
- [ ] **Step 4: Run the tests.**
  Run: `cargo test -p exfil-remote browser::fs -- --nocapture`
  Expected: all pass, and nothing printed `skipped` (Chrome is at `/usr/bin/google-chrome` here).
- [ ] **Step 5: Commit:** `feat(browser): render crawls over CDP and capture scripts, API responses and source maps`

### Task 3: Choosing the browser, with fallbacks, wired into `Target::Web`

**Files:**
- Modify: `crates/exfil-remote/src/browser/mod.rs`, `crates/exfil-remote/src/target.rs`

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces:
  - `pub enum Render { Static, Driver(String), Browser }`
  - `Target::Web { url, max_pages, max_depth, render: Render }` replaces the `driver` field.
  - `Options.driver` stays; new `Options.static_crawl: bool`.
  - `parse` gives `Driver(url)` when `driver` is set, `Static` when `static_crawl` is set, and `Browser` otherwise.
  - `pub enum Chosen { Chrome { path: PathBuf, version: String, downloaded: bool }, None { warning: String } }`
  - `pub async fn choose(explicit: Option<PathBuf>, root: &Path) -> Result<Chosen>`
    - order: explicit (an error if missing) → `host_platform()` → `ensure` → else `find_on_path()` → else `None` with the unsupported-platform warning.
  - `pub async fn crawl_with_fallback(chosen: Chosen, url, max_pages, max_depth) -> Result<(Box<dyn RemoteFs>, Vec<String>)>`:
    - On a launch failure of the downloaded Chrome, it tries `find_on_path()` with the launch-fallback note.
    - Otherwise it errors with `headless Chrome could not start: <error> — pass --static, or set [plugins.web] browser to a Chrome/Chromium executable`.
    - When `/lib/ld-musl-*` exists, it adds `(this system uses musl; the downloaded build needs glibc — install chromium)`.
    - `Chosen::None` runs the static `WebFs` and returns the warning as a note.
  - `target::run`'s `Web` arm:
    - reads `[plugins.web] browser` from `RunEnv.config` and `EXFIL_CHROME`;
    - pushes the notes into `Outcome.notes`, including `downloaded headless Chrome <v> to <dir>` when `downloaded`.

- [ ] **Step 1: Write the failing tests** (`browser::tests`, `target::tests`):
  - `parse_defaults_urls_to_browser_rendering`;
  - `--static` gives `Render::Static`;
  - `driver` gives `Render::Driver`;
  - `an_explicit_browser_that_does_not_exist_is_an_error`: the error names the path;
  - `a_browser_that_will_not_start_falls_back_or_names_both_remedies`:
    - explicit path = a script that exits 1;
    - with `PATH` emptied, the error contains `--static` and `[plugins.web] browser`.
- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-remote browser:: target::`
  Expected: FAIL.
- [ ] **Step 3: Implement** as in the Interfaces. Every existing `Target::Web { driver… }` pattern moves to `render`.
- [ ] **Step 4: Run the tests.**
  Run: `cargo test -p exfil-remote`
  Expected: all pass.
- [ ] **Step 5: Commit:** `feat(web): render crawls by default with a fallback chain`

### Task 4: CLI, MCP, config and docs

**Files:**
- Modify: `crates/exfil-cli/src/main.rs`, `crates/exfil-mcp/src/{tools.rs,ops.rs}`, `crates/exfil-config/src/schema.rs`, `crates/exfil-remote/src/web.rs` (schema), `crates/exfil-config/config.toml`, `README.md`, `docs/src/guide/{commands.md,configuration.md,features.md}`
- Test: `crates/exfil-cli/tests/e2e.rs`

**Interfaces:**
- Consumes: Task 3 (`Render`, `Options.static_crawl`, `browser::{ensure, prune, cache_root, CHROME_VERSION, host_platform}`).
- Produces:
  - `FieldKind::Text`, which accepts any non-empty string.
  - Web plugin fields `render` (Bool, default `true`) and `browser` (Text, default empty).
  - `exfil scan --static` (conflicts with `--driver`).
  - `exfil dataset update browser://chrome`: prints `headless Chrome <v> at <path>`.
  - `exfil dataset prune-browser`: prints the bytes freed.
  - MCP `scan` gets a `static` boolean; MCP `pull` accepts `browser://chrome`.
  - The `announce` arm prints `rendering <url> with headless Chrome…`.

- [ ] **Step 1: Write the failing e2e tests.**
  - `static_and_driver_conflict`: non-zero exit, and stderr mentions `--static`.
  - `a_missing_configured_browser_fails_with_both_remedies`:
    - the config sets `[plugins.web] browser = "/nonexistent/chrome"`;
    - run `scan -a http://127.0.0.1:<port>/`;
    - exit is non-zero, and stderr has `--static` and `[plugins.web] browser`.
  - `static_crawl_still_scans_linked_scripts`: a `tiny_http` site with `/app.js` holding an AKIA key; `scan -a --static URL` finds `aws-access-key-id`.
  - `the_default_crawl_renders_with_chrome`:
    - `EXFIL_CHROME` = found Chrome; skip with a printed message if there is none;
    - a key placed only by JS appears in `search` output;
    - stderr has `rendered 1 page(s) with headless Chrome`.
- [ ] **Step 2: Run them and watch them fail.**
  Run: `cargo test -p exfil-cli --test e2e static_ browser rendered`
  Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Move existing tests that crawl a URL without `--driver` to `--static` where they assert static behaviour.
  - `[plugins.web] render = false` makes `Static` the default when no flag is given.
  - Docs:
    - the web row in commands.md;
    - a "Rendered crawling" section (the cache, `browser://chrome` for CI caching, `--no-sandbox` as root, the fallbacks);
    - configuration.md `[plugins.web]`;
    - features.md;
    - the README row.
- [ ] **Step 4: Run the tests.**
  Run: `cargo test --workspace 2>&1 | grep -E "^test result|FAILED|panicked" | sort | uniq -c`
  Expected: every result is ok.
  Then run clippy. Expected: no new warnings.
- [ ] **Step 5: Smoke test (not CI).**
  1. With an empty `EXFIL_CATALOG_DIR`, run `exfil scan -a https://example.com`. It announces the download, renders, and prints the note. A second run doesn't download.
  2. Run `exfil dataset prune-browser`.
- [ ] **Step 6: Commit:** `feat(web): rendered crawling by default; --static, browser://chrome, prune-browser`
