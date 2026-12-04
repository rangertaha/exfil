# Rendered crawling by default, with a headless browser exfil fetches itself

Status: approved by the user (approach A and this design), 2026-12-04.

## Intent

`exfil scan https://site --active` should crawl the way a browser sees the
site, with no setup, so it works in a CI pipeline that starts with nothing
installed. Today a static HTTP fetch is the default, and rendering needs an
external WebDriver server (`--driver http://localhost:4444`) that the user
installs and starts.

Decided by the user:
- The target environment is CI pipelines.
- The browser is downloaded on first use.
- Approach A: drive Chrome directly over the DevTools protocol (CDP).
- Rendering is the default.

## Goals

- Rendered crawling is the default for `http(s)://` targets, on the CLI and
  on MCP `scan`.
- The first rendered crawl on a machine downloads a pinned Chrome for Testing
  `chrome-headless-shell` into the catalog directory, then reuses it. CI can
  cache that directory.
- A rendered crawl scans **at least what the static crawl scans today**:
  - each page's HTML, after JavaScript has run;
  - the JS bundles the pages load;
  - the API responses (XHR/fetch) they make;
  - the source maps those scripts reference.
- A way to fetch the browser ahead of time, for CI images and caches.
- An explicit way to opt out and keep today's static crawl.

## Non-goals

- Logged-in crawling, sitemaps, rate limiting, scope beyond same-host
  navigation. These were raised and left for later.
- Embedding a browser in the exfil binary.
- Removing `--driver`: an external WebDriver server stays available.

## Anti-goals

- A rendered crawl that scans *less* than the static crawl did (for example,
  rendered HTML only, without the JS bundles).
- A download that cannot be verified, or that runs without saying so.
- A scan that silently drops to a weaker crawl. Any fallback is announced.

## Approaches considered

- **A. CDP via `chromiumoxide`, chosen.** exfil launches Chrome itself and
  records every response a page loads through CDP's Network domain. One
  download.
- **B. Keep WebDriver (fantoccini), download chromedriver plus the browser,
  and launch the driver.** Rejected: it sees only the final HTML, so it would
  scan less than today's default. It also needs two version-matched
  downloads.
- **C. The `headless_chrome` crate.** Rejected: its API is synchronous and it
  is less maintained than `chromiumoxide`.

## Design

### Browser acquisition (`crates/exfil-remote/src/browser/`)

Chrome is looked for in this order:

1. `[plugins.web] browser = "/path/to/chrome"` in config, or the
   `EXFIL_CHROME` environment variable (*user, after review:* the environment
   variable wins over config). An explicit path is used as given and
   is an error if missing.
2. The cached download: `catalog_dir()/browser/<version>/<platform>/…/chrome-headless-shell`.
3. Otherwise, download it. *(User, after review)* If the download fails, a
   Chrome/Chromium on PATH is used, announced; with none, the scan fails with
   both remedies.

Download details:
- Exactly one Chrome for Testing version is pinned in the source, with a
  sha256 for each platform's zip. Platforms: linux64, linux-arm64, mac-arm64,
  mac-x64, win64. CfT publishes no checksums, so exfil records them when the
  pin is bumped.
- The URL is
  `https://storage.googleapis.com/chrome-for-testing-public/<v>/<platform>/chrome-headless-shell-<platform>.zip`.
- The zip is streamed to a temp file, verified against the pinned sha256,
  extracted to a temp directory, then renamed into place. The executable bit
  is kept on unix.
- A mismatch is an error and nothing is kept.
- It prints `downloading headless Chrome <v> (~100 MB) to <dir>…` before it
  starts.
- On a platform with no pinned build (e.g. linux-x86, FreeBSD), it looks for
  an installed Chrome or Chromium on PATH (`google-chrome`, `chromium`,
  `chromium-browser`, `chrome`). If there is none, the static crawl runs, with
  the warning
  `no headless browser for <os>/<arch>; crawling without JavaScript (set [plugins.web] browser)`.
- *(Builder's call, after the builder check)* If the cached or downloaded
  shell **fails to launch**, exfil tries a Chrome/Chromium on PATH, announced
  as `headless Chrome <v> would not start (<error>); using <path>`. This covers
  Alpine/musl images, where the glibc-linked shell can't run, and slim images
  missing `libnss3` and similar. With no PATH browser either, the scan fails
  with the real launch error plus both remedies; on musl it says the
  downloaded build needs glibc and suggests installing `chromium`.

Commands:
- `exfil dataset update browser://chrome` downloads it ahead of time. It is
  idempotent and prints the path.
- `exfil dataset prune-browser` deletes `catalog_dir()/browser`.

### Rendered crawl (`BrowserFs`, replacing the default branch of `Target::Web`)

- Launch: headless shell with `--headless`, `--disable-gpu`,
  `--no-first-run`, a fresh temp profile, `--disable-dev-shm-usage`.
  `--no-sandbox` is added **only when running as root** (CI containers),
  because Chrome refuses to start sandboxed as root there.
  *(Decided by the user after the final review)* As a non-root user, if
  Chrome fails to launch with its sandbox, exfil retries once with
  `--no-sandbox` and notes it in the scan output; if that fails too, the
  first launch error is reported.
- Crawl: breadth-first, same host, bounded by the existing `web` plugin
  settings `max-pages` and `max-depth`. Links are taken from the rendered DOM
  (`a[href]`, plus anything `extract_links` already finds).
- Per page:
  - navigate;
  - wait for the load event, then for network idle (no requests for 500 ms),
    capped at 30 s per page;
  - record the rendered HTML at the page URL.
- Captured responses: while a page loads, every response whose resource type
  is Document (sub-frames only, never the navigated page itself), Script,
  XHR, Fetch or Stylesheet is kept, **from any host**, at
  its URL. JS is often served from a first-party CDN. Limits:
  - 8 MiB per response;
  - 256 MiB for the whole crawl.

  Responses over the limits are counted and reported, like oversize files.
  Navigation stays same-host.
- Source maps: for each captured script with a `sourceMappingURL` comment (or
  a `SourceMap` header), the map is fetched over plain HTTP, under the same
  limits, and stored at its URL.
- Each URL is listed once; a later capture of the same URL is ignored.
  *(Builder's call)* A navigated page is stored as its **rendered** HTML. Its
  raw Document response is not captured, so rendered output is never shadowed
  by the raw HTML.
- *(Builder's call)* `RemoteFs::host()` is the crawl's origin host; findings
  in responses from other hosts are tagged with the origin host, and their
  path (the full URL) shows where they came from.
- Summary note:
  `rendered N page(s) with headless Chrome <v>: M scripts, K API responses, S source maps captured`.

### Selection and flags

- An `http(s)://` target is rendered by default.
- `--driver <url>` keeps today's WebDriver path unchanged.
- The new `--static` flag forces the plain HTTP crawl. It conflicts with
  `--driver`.
- Config `[plugins.web] render = true`; `false` means static by default. The
  flag beats config.
- MCP `scan` gets a boolean `static` argument. Rendering is the default
  there too.
- *(Builder's call, after the builder check)* On MCP the first-use download
  happens inside the `scan` call. The announcement goes to stderr (stdout is
  the protocol), and the tool result's text says
  `downloaded headless Chrome <v> to <dir>`. The MCP `pull` tool accepts
  `browser://chrome`, so an agent can fetch it ahead of time.
- `--active` rules are unchanged.

### Failure behaviour

- If the browser can't be downloaded (no network to googleapis, proxy) or
  can't start (missing shared libraries on a slim image), the scan **fails**
  with the reason and both remedies: `--static`, or set
  `[plugins.web] browser`.
- A page that times out or crashes is counted as unreadable and the crawl
  continues, the same as the static crawler's per-page errors.

## Constraints

- Downloads happen only in an active web scan or in `dataset update`, never
  in a passive scan.
- The browser lives in `catalog_dir()`, so it survives `exfil store clean`,
  like OSV data.
- No new system dependencies at build time. `chromiumoxide` is pure Rust over
  a websocket, and its `fetcher` feature is not used: exfil verifies its own
  download.

## Testing

- Download and verify against a local `tiny_http` server serving a small fake
  zip:
  - a good checksum installs;
  - a bad checksum keeps nothing;
  - the second call doesn't download.
- `BrowserFs` against a local test site with an inline script, an external
  `app.js` containing a key, a `fetch('/api/config')` returning a key, and a
  `.map`. These tests run when a Chrome binary is available (`EXFIL_CHROME`,
  or one found on PATH) and are skipped otherwise. The skip is printed, not
  silent.
- CLI e2e:
  - `--static` and `--driver` conflict;
  - `--static` gives the old behaviour;
  - with a fake browser path that does not exist, the scan fails with both
    remedies.

## Left to the builder

- The exact `chromiumoxide` version and features (tokio runtime), and how CDP
  events are collected.
- The rendered-DOM link extraction method.
- Whether `WebDriverFs` and `BrowserFs` share the crawl-queue code.
