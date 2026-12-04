# Published datasets: built on GitHub, fetched by `exfil init`

Status: approved by the user (approach A, signed manifest), 2026-12-04.
Amended the same day: the user added CISA KEV and FIRST EPSS.

## Intent

A fresh machine, usually a CI runner, should get every dataset exfil uses in
one quick, verified step, without building anything locally. Today
`exfil dataset update osv://all` downloads OSV.dev's raw advisories for each
ecosystem and builds the index on the machine, and `mitre://cwe` downloads
and parses MITRE's catalog. Both are slow and depend on third-party hosts.

Decided by the user:
- Datasets are published on GitHub, from this repository.
- The binary downloads them on **initialization: an explicit `exfil init`**.
  Scans never touch the network, which keeps exfil's offline promise.

## Goals

- A scheduled GitHub Actions workflow builds the datasets and publishes them,
  with a manifest of checksums, as assets of a rolling `datasets` release in
  `rangertaha/exfil`.
- `exfil init` downloads the published datasets into `catalog_dir()`, checks
  every file, installs them atomically and prints what it installed. A second
  run only downloads what changed.
- `exfil dataset update osv://…` and `mitre://cwe` use the same published
  files by default, so a configured `[[update]]` gets the same speed.
- An air-gapped site can mirror the files and point exfil at the mirror.

## Non-goals

- Shipping a trained ranking model. None exists yet; the manifest format
  leaves room for one (the backlog item "initial trained dataset").
- Changing the Chrome download (`browser://chrome`), which stays pinned to
  Chrome for Testing. `exfil init --browser` only triggers that download.
- Downloading in a scan, or on first use of any command.

## Anti-goals

- A scan that reaches the network.
- Installing a file whose checksum or signature does not verify, or leaving
  a half-installed dataset behind after a failure.
- A published file that is silently out of date: the build date travels with
  the data, and the existing staleness warning (`[plugins.vuln] max-age`)
  keeps working.

## Approaches considered

- **A. Rolling GitHub release with dated assets, chosen.** One release tag,
  `datasets`, whose assets are replaced on each build. URLs are stable
  (`…/releases/download/datasets/<file>`), downloads come from GitHub's CDN,
  and it needs nothing beyond `GITHUB_TOKEN`.
- **B. OCI artifact on ghcr.io (the Trivy model).** exfil already pulls from
  registries. Rejected for now: it needs registry auth plumbing for publishing
  and adds a second channel when a release does the job.
- **C. Commit the data to a branch.** Rejected: hundreds of MB a day of
  history.

## Design

### What is published

| File | Contents |
|---|---|
| `manifest-v<N>.json` | The data format version `N`, the exfil version that built it, build time, and for each dataset: name, file, size, sha256, record count |
| `osv-<stem>-<YYYYMMDD>.json.gz` and `osv-<stem>-<YYYYMMDD>.meta.json`, one pair per ecosystem in `Ecosystem::ALL` | The OSV index exactly as `write_index` produces it today |
| `cwe-<YYYYMMDD>.json.gz` | The CWE entries `mitre::fetch_cwe` produces, as JSON |
| `kev-<YYYYMMDD>.json.gz` and `.meta.json` | CISA's Known Exploited Vulnerabilities catalog, as exfil stores it |
| `epss-<YYYYMMDD>.json.gz` and `.meta.json` | FIRST's EPSS score and percentile for every CVE, as exfil stores it |

- Ubuntu is published like every other ecosystem, but `exfil init` fetches
  it only with `--ubuntu`, matching `osv://all` today (it is ~900 MB raw).
- Asset names carry the build date, so a new build never overwrites a file a
  client may be downloading. The workflow uploads the new data files first,
  replaces the manifest last, then deletes data files older than the
  previous build.
- *(Builder's call, after the builder check)* **Data format versions.** The
  OSV index and CWE files are serde JSON of exfil's own structs, so a change
  to those structs changes the format. exfil carries a data format number
  `N`, bumped with any such change, and reads only `manifest-v<N>.json`. The
  workflow builds with the **latest exfil release**, not `main`, so published
  data always matches a released binary. After a bump, older binaries keep
  reading their own manifest. That data stops updating, and the staleness
  warning tells their users to upgrade, so their scans don't break.

### Exploit data: CISA KEV and FIRST EPSS (*added by the user*)

Two small daily datasets that say how urgent a vulnerability is, as Trivy and
Snyk show:

- **KEV**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  (about 1,800 CVEs known to be exploited in the wild, with the date added,
  CISA's due date and whether ransomware campaigns use it).
- **EPSS**: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`
  (about 300,000 CVEs, each with the probability of exploitation in the next
  30 days and its percentile; ~3 MB).

They are built by exfil like OSV (`dataset update cisa://kev`,
`first://epss`, with `--from-source` going to CISA and FIRST), stored as files
in `catalog_dir()/threat/`, published by the workflow and installed by
`exfil init` by default.

Scans use them offline: a vulnerability finding whose CVE (or an alias of one
of its advisories) is in KEV says so, and one with an EPSS score shows it, for
example
`… — known exploited (CISA KEV since 2026-03-02, ransomware) — EPSS 0.94 (97th percentile) — https://osv.dev/…`.

- *(Builder's call)* A finding's **severity is not changed** by KEV or EPSS:
  it stays the advisory's rating, so `--fail-on` behaves as before and
  ratings match other tools. KEV and EPSS are shown alongside.
- *(Builder's call)* Their files take part in the scan fingerprint, as OSV's
  do, so a new KEV or EPSS download re-annotates files a later scan would
  otherwise skip as unchanged.
- *(Builder's call)* The staleness warning covers them too, with the same
  `max-age`.
- Without the files, findings are as today.

### The workflow (`.github/workflows/datasets.yml`)

- Runs daily at 03:00 UTC and on manual dispatch.
- Builds the latest exfil release (its tag) in release mode on
  ubuntu-latest, then runs exfil itself to
  build every dataset **from source** (a new `--from-source` flag on
  `dataset update`, which keeps today's behaviour).
- Writes the manifest, uploads and prunes assets with `gh release`.
- If any ecosystem fails to build, the previous manifest stays in place, the
  job fails, and nothing is half-published.

### Integrity

- Every file is checked against the manifest's sha256 before it is installed.
- *(User)* **The manifest is signed.** The workflow signs
  `manifest-v<N>.json` with an ed25519 key held in the Actions secret
  `DATASETS_SIGNING_KEY` and publishes the signature beside it as
  `manifest-v<N>.json.sig`. exfil verifies it against public keys compiled
  into the binary before it trusts any checksum in the manifest. A stolen
  repo token can then not push data exfil will install.
  - A missing or bad signature is an error, and nothing is installed. There
    is no flag to skip the check.
  - A mirror copies the signature with the manifest; the check is the same.
  - *(Builder's call)* exfil carries a list of public keys, so a key can be
    rotated by shipping the new key in a release before the workflow
    switches to it.
  - *(Builder's call)* Signing uses the pure-Rust `ed25519-dalek` crate.
    The key pair is generated once by the maintainer; the plan says how.

### `exfil init`

- `exfil init [--ubuntu] [--browser]`.
- *(Builder's call)* Each dataset is installed or fails on its own: a
  failed one keeps its previous data, and the others still install.
- Fetches the manifest, then each dataset file whose sha256 differs from the
  one already installed (recorded alongside the data). Downloads go to a
  temp file, are verified, then renamed into place: the same scheme as the
  Chrome install.
- Installs OSV files into `catalog_dir()/osv/` under the names scans already
  read (`<stem>.json.gz`, `<stem>.meta.json`). CWE entries go into the
  catalog through `upsert_cwe`, as `dataset update mitre://cwe` does today.
- Prints one line per dataset (installed / up to date / failed) and the
  manifest's build date. Exit status is non-zero if anything failed.
- Having OSV data installed already counts as opted in to vulnerability
  matching (`vuln_opted_in_at`), so `init` changes no config.
- `--browser` also runs the `browser://chrome` download.

### Where data comes from

- Default base URL:
  `https://github.com/rangertaha/exfil/releases/download/datasets/`. The
  repository is public, so no token is needed.
- Overridable for mirrors with `[datasets] url = "…"` in config or the
  `EXFIL_DATASETS_URL` environment variable (the environment wins, as for
  `EXFIL_CHROME`). A `file://` path is accepted, for an offline copy.

### `exfil dataset update`

- `osv://<eco>`, `osv://all`, `osv://ubuntu`, `mitre://cwe`, `cisa://kev`
  and `first://epss` fetch the published files through the same code as
  `init`.
- `--from-source` builds from OSV.dev / MITRE / CISA / FIRST directly, as
  today. The
  workflow uses it; so can anyone who prefers not to trust the published
  build.
- *(Builder's call)* No silent fallback: if the published files can't be
  fetched, that entry fails with the reason and a hint to use
  `--from-source`.
- *(Builder's call)* `dataset update` keeps today's exit behaviour: it
  reports a failed entry and goes on, exiting 0. `init` exits non-zero if any
  dataset failed.

### MCP

- `pull` with no argument or with these references behaves like
  `dataset update`. There is no MCP `init`; `pull` covers it.

## Constraints

- Network access only in `init`, `dataset update` and active scans, as
  today.
- No new system dependencies. Signing uses a pure-Rust ed25519 crate.
- Published data stays within GitHub's limits: 2 GiB per asset, and the
  workflow must finish within the 6-hour job limit.

## Testing

- `init` against a local `tiny_http` server serving a manifest and files:
  - a good set installs, and a second run downloads nothing;
  - a checksum mismatch installs nothing for that dataset, leaves its
    previous data in place, and the other datasets still install;
  - a changed file is the only one fetched again;
  - `--ubuntu` adds Ubuntu, and without it Ubuntu is not fetched;
  - a `file://` mirror works.
- A manifest with a bad or missing signature is refused, and nothing is
  installed.
- CLI e2e: `init`, then a lockfile scan finds the fixture vulnerability with
  no network, marked known exploited and with its EPSS score.
- The workflow is checked by a manual dispatch before the first scheduled
  run.

## Left to the builder

- The manifest's exact JSON shape (it carries a format version).
- How the installed checksums are recorded.
- Whether `init` downloads files in parallel.
