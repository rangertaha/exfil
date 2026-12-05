# Commands

Every command shares two global options:

| Option | Meaning |
|---|---|
| `-s, --store <PATH>` | Findings store location (default `.exfil`) |
| `-c, --config <PATH>` | Config file (default: user config dir, auto-created) |

Run `exfil <command> --help` for a command's own flags.

## Scanning

Every scanner is one command, `exfil scan [TARGET] [OPTIONS]` — the **shape of
`TARGET`** decides what gets scanned:

| Target shape | What it does |
|---|---|
| *(none)*, or a local path | Scan that directory tree (passive) |
| `processes` | Scan the local host's running processes (command lines, exe paths) — passive |
| `host:port`, or `host1:port1,host2:port2,…` | Grab and scan TCP service banners — active *(authorized testing only)* |
| a host or IPv4 CIDR + `--ports <list\|ranges\|common>` | Sweep those ports across the host/CIDR, grab banners, and scan them — active *(authorized testing only)*. `common` sweeps the top N ports by real-world frequency (default 100 — see [Plugin settings](#plugin-settings)) |
| `image://REF` (`image://nginx:1.27`, `image://ghcr.io/org/app@sha256:…`) | Pull the image from its registry and scan every layer's files plus its OS packages; `--platform os/arch[/variant]` picks one platform of a multi-platform image (default: this machine's). Needs no `--active` — the scheme is the opt-in — but `--passive` refuses it |
| an `http://` or `https://` URL | Crawl the site in headless Chrome and scan the rendered pages plus the scripts, API responses and source maps they load ([Rendered crawling](#rendered-crawling)); the `web` plugin's `max-pages`/`max-depth` bound the crawl (`exfil plugin get web`); `--static` crawls with plain HTTP, `--driver <webdriver-url>` renders through your own WebDriver server — active *(authorized testing only)* |

**`-a`/`--active` is a permission, not a label.** Every target above marked
*active* is **refused** without it — exfil never reaches the network because a
target string happened to parse that way. `--passive` asserts the opposite: it
fails if the target is not local, so a CI job can guarantee a scan stays on the
machine rather than assuming it.

```sh
exfil scan example.com:22        # refused: pass --active to permit it
exfil scan -a example.com:22     # permitted
exfil scan --passive ./src       # guaranteed local, and says so if not
```

### Gating CI

`--fail-on <severity>` makes `scan` **exit 2** when a stored finding is at or
above the given level (`info|low|medium|high|critical`), so a pipeline step
fails the build on real problems. Exit 2 is distinct from exit 1, which means
exfil itself failed, so CI can treat "findings exceeded the threshold"
differently from "the tool broke". Applies to any target shape, not just local
paths.

The gate reads *stored* state, not only what the run re-read — an incremental
scan re-reads just the changed files, and a critical in an unchanged file is
still a critical — but it is bounded by the tree being scanned, so one store
holding several roots never fails a build on a tree it did not look at:

```sh
exfil scan --fail-on high  # exit 1 if any high/critical finding exists
```

**Unchecked dependencies.** A lockfile with no vulnerability data to check it
against is recorded as a `vulnerability-data-missing` finding rather than
passed silently. Once you have opted in to vulnerability matching — an
`[[update]]` entry with an `osv://` reference, or OSV data downloaded at any
point — the gate fails (exit 2) on such a lockfile:
`✗ gate not passed: dependencies were not checked for vulnerabilities`. Before
you opt in it passes with a `! gate passed, but N lockfile(s) not checked`
warning, so upgrading exfil never breaks an existing pipeline by itself.

**Unfixed vulnerabilities.** A vulnerability with no fixed version yet is
reported as "no fix released yet" and counts for `--fail-on`. `--ignore-unfixed`
(or `[plugins.vuln] ignore-unfixed = true`) leaves them out.

**Where the time went.** `--timings` prints, after the scan, the time spent
writing to the store and in each scanning task (summed over threads).

### Container images

`exfil scan image://REF` speaks the registry API itself (Docker Hub, GHCR,
ECR, GCR, Quay, a private registry), with credentials from
`~/.docker/config.json` — `credHelpers`, then `auths`, then `credsStore` — or
`$XDG_RUNTIME_DIR/containers/auth.json`. Layers are verified against their
digests and cached in the catalog's `images/` directory, so a rescan of the
same image downloads nothing; `exfil dataset prune-images` empties the cache.

- **Files** are scanned as the container sees them, at
  `REF@sha256:…!/etc/app.conf`. A file a later layer deleted is still in the
  image and still extractable, so it is scanned too, at
  `REF@sha256:…!layer-N!/path`, and its findings say
  `layer N: <the build step>, deleted in layer M`.
- **OS packages** (dpkg, apk, rpm sqlite) are matched against the advisories of
  the release in `/etc/os-release`, offline. Download them with
  `exfil dataset update osv://all`; Ubuntu's data is large and separate:
  `osv://ubuntu`. An image whose distribution is not recognised gets an
  `os-packages-not-checked` finding, which fails the gate once you have opted
  in, like an unchecked lockfile.
- **Differences from Trivy**, from the OSV data exfil uses: Red Hat data lists
  only released fixes, so RHEL/Rocky/Alma images show no unfixed CVEs; Ubuntu
  data includes CVEs Ubuntu marked "ignored" (shown as no fix released yet;
  `--ignore-unfixed` drops them); Debian's `TEMP-…` tracker entries are not
  published. When a distro gives no rating, exfil scores the advisory's CVSS
  vector.

```sh
exfil scan image://debian:12 --fail-on high
exfil scan image://ghcr.io/org/app:1.4 --platform linux/arm64 --ignore-unfixed
exfil dataset prune-images
```

See [Continuous Integration](./ci.md) for a full GitHub Actions example that
also uploads a SARIF report to code scanning.

## Querying findings

| Command | What it does |
|---|---|
| `exfil search [query] [-n N]` | Query stored findings, worst-first (by field like `severity=critical`, or free text; `-n` caps output) |
| `exfil get <id>` | Print a stored record by id (e.g. `file:<blake3-hash>`) |
| `exfil analyze` | Summarize the graph: counts, severities, and where findings cluster |
| `exfil report` | Render the full report (`--format text\|json\|markdown\|junit\|sarif\|pdf`, `--out FILE`) |

The raw graph and the active ruleset are not CLI commands; they are available to
agents as the `graph` and `rules` tools over [`exfil mcp`](#mcp).

## Ranked scanning

exfil can learn which parts of a filesystem are worth looking at, from the scans
already in your store, and spend a capped amount of work where findings actually
are.

| Command | What it does |
|---|---|
| `exfil train [--model KIND]` | Fit a path model on stored scans (every recorded file is a sample; a finding on it is the label) |
| `exfil model score <path>` | The model's `P(finding)` for a path, with each component's contribution |
| `exfil model get [name]` | Kind, base rate, the ruleset it was trained under, and whatever that kind can report |
| `exfil model eval` | Measure whether the model actually helps — recall at each budget, against a directory-frequency baseline and blind selection |

### Two kinds of model

`--model` on `train` picks **what to fit**; `--model` on `scan` picks **which
fitted model to use**, by the name it was saved under. A model that does not
exist yet can only be named by kind; one that does can only be named by name.

| Kind | What it is | When to prefer it |
|---|---|---|
| `path-hmm` *(default)* | Two Markov chains over path tokens — conditions on the whole sequence, so `.ssh` under a home directory means something different from `.ssh` under `/tmp/build-1234` | Most trees |
| `dir-prior` | A Laplace-smoothed finding rate per parent directory. No sequence, no states, and calibrated by construction — a frequency already *is* a probability | When `exfil model eval` reports that the baseline ties. It trains instantly and needs no calibration set, so a `90c` budget works on corpora too small to calibrate an HMM |

```sh
exfil train                                   # path-hmm, saved as "default"
exfil train --model dir-prior --name cheap    # the baseline, saved as "cheap"
exfil scan ./project --model cheap --budget 20%
```

Naming a model that is not stored is an error rather than a quiet fall back to
walk order — you asked for a ranking, and a typo would otherwise produce a
differently-shaped scan under a summary that looks the same.

Then bound the work:

```sh
exfil scan ./project --ranked        # worst-first; still scans everything
exfil scan ./project --budget 20%    # worst-first, stop at 20% of files
exfil scan ./project --budget 30s    # …or after 30 seconds
exfil scan ./project --budget 500mb  # …or after reading 500 MB
exfil scan ./project --budget 90c    # …or once 90% of the *expected* findings
                                     #    are accounted for (adapts to the tree)
```

`--budget` takes a suffix: `%` of files, `s`/`m`/`h` wall time, `kb`/`mb`/`gb`
read, a bare file count, or `c` for a share of the *expected findings* rather
than of the work — the one that adapts to how concentrated a tree's risk is. Percentages and counts are reproducible; a time
budget is not, so the file set it produced is recorded in the scan record.

> **A budgeted scan does not certify anything.** It prints its coverage, and it
> cannot be combined with `--fail-on` — a clean result from a 20% scan is not
> evidence a tree is clean. `--ranked` on its own has no such caveat: it scans
> everything, just worst-first, so `--fail-on` trips sooner.

> **Check before you trust it.** `exfil model eval` holds out part of your stored
> scans, ranks them with a model fitted on the rest, and reports how much it
> recovers at each budget — next to a plain directory-frequency prior. If the
> baseline ties, ranked scanning still beats walk order, but the sequence model
> isn't adding anything on your corpus.

Changed files always outrank unchanged ones regardless of the model: only they
can produce new findings, and the incremental index knows which they are with
certainty. See the [architecture chapter](../architecture/ranking.md).

## Correlation & enrichment

| Command | What it does |
|---|---|
| `exfil cwe <id>` | Look up a weakness in the local MITRE CWE catalog (e.g. `exfil cwe 798`) |

CIM normalization, CWE annotation, and the online DNS/WHOIS checks over observed
domains run as the `normalize`, `enrich`, `check_dns` and `check_whois` tools
over [`exfil mcp`](#mcp), not as CLI commands.

## Datasets & IOC feeds

| Command | What it does |
|---|---|
| `exfil init` | Install exfil's published, signed datasets (OSV, CWE, CISA KEV, FIRST EPSS) |
| `exfil sources` | List the available dataset source plugins |
| `exfil dataset` | Manage catalog datasets (`list` default; `add`/`get`/`remove`/`update`) |

### `exfil init`: published datasets

```sh
exfil init                # OSV for every default ecosystem, CWE, KEV and EPSS
exfil init --ubuntu       # …plus Ubuntu's OSV data (large)
exfil init --browser      # …plus the headless Chrome rendered crawls use
```

A daily GitHub workflow builds exfil's datasets and publishes them, with a
signed manifest, as the `datasets` release of
[rangertaha/exfil](https://github.com/rangertaha/exfil/releases/tag/datasets).
`init` fetches the manifest, checks its ed25519 signature against keys built
into exfil, then downloads each dataset whose files changed, checks every
file's sha256 and only then puts it in place. Each dataset installs or fails
on its own: a failed one keeps its previous data, is named on stderr, and
makes `init` exit non-zero. A second run downloads nothing new. Nothing is
installed from a manifest whose signature does not verify, and no flag skips
the check.

Mirror the release's files anywhere (an internal web server, a shared
directory) and point exfil at the copy with `EXFIL_DATASETS_URL` or
`[datasets] url` (the environment wins); `file:///path/` works for an offline
copy. Keep the `.sig` file beside the manifest.

With **CISA KEV** and **FIRST EPSS** installed, a vulnerability finding says
whether the CVE is known to be exploited and how likely exploitation is:

```text
lodash@4.17.15 — GHSA-p6mc-m468-83gw (CVE-2020-8203): Prototype Pollution in lodash — known exploited (CISA KEV since 2021-12-10) — EPSS 94% (97th percentile) — fix: …
```

Neither changes the finding's severity, so `--fail-on` behaves the same.

`exfil dataset add <name> <reference>` is how a dataset enters the catalog from
the CLI; `exfil dataset update` re-fetches what is already configured:

```sh
exfil dataset update                    # every [[update]] entry in the config
exfil dataset update security           # just that entry, by its config name
exfil dataset update https://example.com/rules.csv   # or any source reference
exfil dataset update mitre://cwe        # the MITRE CWE catalog `exfil cwe` reads
exfil dataset update osv://all          # OSV vulnerability data, every ecosystem
exfil dataset update osv://PyPI         # …or one: npm, PyPI, crates.io, Go, RubyGems, Packagist,
                                        # Debian, Alpine, Rocky Linux, AlmaLinux, Red Hat
exfil dataset update osv://ubuntu       # Ubuntu (large; not part of osv://all)
exfil dataset update cisa://kev         # CISA Known Exploited Vulnerabilities
exfil dataset update first://epss       # FIRST EPSS exploitation scores
exfil dataset update --from-source osv://all   # build it here from OSV.dev instead
exfil dataset update browser://chrome   # the headless Chrome rendered crawls use
exfil dataset prune-browser             # …and delete it again
```

`osv://`, `mitre://cwe`, `cisa://kev` and `first://epss` install exfil's
published, signed copies, the same files `exfil init` installs. If they can't
be fetched the entry fails and says so; nothing quietly falls back.
`--from-source` instead downloads from OSV.dev, MITRE, CISA and FIRST and
builds the data on this machine, as the publishing workflow itself does. The
OSV index lives in the catalog directory (`osv/`), KEV and EPSS in `threat/`.
This is the only step that goes online; scans
match lockfiles and image packages against the index offline. Re-run it regularly — a scan warns
when the data is older than `[plugins.vuln] max-age` (7 days by default), and
an update makes the next scan re-check every lockfile, changed or not.

A target is resolved against the config's `[[update]]` names first and treated
as a source reference only when no entry matches, so a name and a URL share one
argument without either shadowing the other. A configured entry is stored under
*its* name, so the config decides what a dataset is called. One failed fetch is
reported and the rest still run — a feed being down should cost you that
dataset, not the whole update.

Feed management remains an MCP tool set (`feeds`, `feed_add`, `feed_rm`,
`pull`).

## Plugin settings {#plugin-settings}

Each plugin can publish its own configurable settings beyond its
`[plugins.<name>]` config-file table — typed, validated, and overridable
without editing the config file. Overrides are stored in the catalog
database, so they persist independently of the config file and survive
`exfil store clean`.

`exfil plugin config <plugin>` interactively walks every setting on a
plugin — a select menu for fixed choices, a validated prompt for numbers —
each pre-filled with its current effective value.

A setting's effective value is resolved in order: the catalog override, then
the config file's `[plugins.<name>]` table, then the plugin's own built-in
default. Today's built-in plugin settings:

| Plugin | Setting | Meaning |
|---|---|---|
| `scan` | `top-ports` (1-2000, default 100) | How many ports `--ports common` sweeps, ranked most-common-first |

```sh
exfil plugin config scan   # interactive: prompts for top-ports, pre-filled with 100
```

## Store, interfaces & maintenance

| Command | What it does |
|---|---|
| `exfil mcp` | Run an MCP server on stdio giving AI agents exfil's whole tool surface (36 tools: query, scan, catalog, model, maintenance) |
| `exfil config` | Show the resolved config path and contents |
| `exfil store export` | Export the whole graph as a portable snapshot (CBOR or JSON) |
| `exfil store gc` | Garbage-collect unreachable records |
| `exfil store clean [-y]` | Delete the findings store (asks first on a terminal; `-y` skips) |
| `exfil completions <shell>` | Print a shell completion script (bash, zsh, fish, powershell, elvish) |

## AI agents (MCP)

`exfil mcp` speaks [MCP](https://modelcontextprotocol.io/) over stdio, exposing
**36 tools** — everything the CLI does, not just reading results. Point any MCP
client at the binary:

```jsonc
{ "mcpServers": { "exfil": { "command": "exfil", "args": ["mcp"] } } }
```

An agent can then scan a tree, query what it found, follow the graph, and render
a report, all in one session:

| Group | Tools |
|---|---|
| Query results | `search` `graph` `neighbors` `get` `analyze` `stats` `export` |
| Inspect config | `rules` `cwe` `datasets` `feeds` `sources` `config` `plugin_settings` |
| Scan | `scan` (path, `processes`, `host:port`, host/CIDR + ports, or a URL) |
| Manage catalog | `pull` `feed_add` `feed_rm` `dataset_rm` `plugin_set` `plugin_remove` |
| Post-scan passes | `normalize` `annotate_cwe` `check_dns` `check_whois` |
| Path model | `train` `model_score` `model_eval` `model_get` `model_list` `model_remove` |
| Scan runs | `run_list` `run_get` `run_remove` |
| Maintenance | `gc` `clean` |

Every tool's description is prefixed with what it does beyond reading, so an
agent sees the consequence before it calls:

- `[read-only]` — changes nothing
- `[writes to the local store]` — modifies the findings store or catalog
- `[network: reaches remote systems]` — `scan` on a remote target, `pull`,
  `check_dns`, `check_whois`
- `[DESTRUCTIVE: deletes stored data]` — `clean`

Every tool returns typed JSON (`structuredContent`, with an `outputSchema`), and
errors name their `kind` and the argument at fault. The server also offers
resources (`exfil://docs/query-syntax`, `exfil://rules`, `exfil://finding/{id}`,
`exfil://run/{name}`) and prompts (`triage`, `explain_finding`). See
[Integrations](../architecture/integrations.md) for the details.

> Pass `--store` / `--config` to `exfil mcp` as usual; the server honors them for
> every tool. Since the surface includes network scans and store deletion, point
> it at a store you're willing to let an agent drive, and only scan targets you
> are authorized to scan.

## Feed catalog

A **feed** is a URL that publishes detection data. The catalog keeps a list of
them and ingests each through a pipeline — **fetch → decompress → detect format
→ parse → store** — turning it into a rule dataset that scans then apply.

Feeds are managed by agents over [`exfil mcp`](#mcp) (`feed_add`, `feed_rm`,
`feeds`, `pull`); the CLI reads the result with `exfil dataset`.

Supported formats (auto-detected by extension, after unpacking `.gz`/`.zip`/
`.tar`/`.tar.gz`):

| Format | Becomes |
|---|---|
| `.json` | Native exfil dataset, **STIX 2.x**, or **MISP** — auto-detected by content |
| `.csv` / `.tsv` | Regex rules — a header row maps `name`,`pattern`,`severity`,`cwe`,`description` |
| `.rss` / `.atom` / `.xml` | IOC rules — domains/IPs/URLs/hashes mined from item text (`.xml` is auto-detected as OpenIOC vs RSS) |
| `.ioc` / `.openioc` | OpenIOC XML — IOCs from each `IndicatorItem` (context path + content) |
| `.yar` / `.yara` | YARA rules — one per `rule { … }` block, compiled into the YARA scanner |
| `.toml` | gitleaks config — each `[[rules]]` (`id`/`regex`/`description`) becomes a regex rule |
| `.stix` / `.misp` | STIX/MISP threat intel — IOCs from indicator patterns / event attributes |
| other / `.txt` | IOC rules — one domain/IP/sha256 per line (`#` comments skipped) |

Each pulled feed becomes a dataset named after the feed; its rules join the
catalog and apply on the next scan.

### TAXII 2.x collections

A feed URL prefixed `taxii2+` is polled over the [TAXII 2.x](https://oasis-open.github.io/cti-documentation/taxii/intro.html)
transport instead of downloaded as a file. Point it at a collection's
`objects/` endpoint; exfil sends the TAXII media type, follows `more`/`next`
pagination, and normalizes the returned STIX objects into IOC rules. Basic-auth
credentials for a private collection go in the URL:

```text
taxii2+https://taxii.example.com/api/collections/<id>/objects/
taxii2+https://user:pass@taxii.example.com/api/collections/<id>/objects/
```

## Shell completions

Generate a completion script for your shell and install it so `exfil <Tab>`
completes subcommands and flags:

```sh
# bash
exfil completions bash | sudo tee /etc/bash_completion.d/exfil > /dev/null

# zsh (ensure the dir is on your $fpath)
exfil completions zsh > ~/.zfunc/_exfil

# fish
exfil completions fish > ~/.config/fish/completions/exfil.fish
```

> The banner-grabbing and web/port scanners reach out over the network and are
> intended for **authorized security testing only**. The core filesystem, code,
> and archive scanning is fully offline.

### Rendered crawling

`exfil scan -a https://app.example.com` crawls the site the way a browser sees
it. Each page is loaded in headless Chrome and stored as its HTML after
JavaScript has run. Everything the page loads while it renders is scanned too,
from any host (bundles often come from a CDN):
- scripts, stylesheets and sub-frame documents;
- XHR/fetch API responses;
- the source maps scripts point to (`sourceMappingURL` or a `SourceMap`
  header), fetched over plain HTTP.

Navigation stays on the seed's host, or on the host the seed redirects to
(`http://site` → `https://www.site`), which the scan names. A linked URL that is
not HTML (a `.env`, JSON, a download) is scanned as served. Each page gets up to
30 s and is done once the network has been quiet for 500 ms; a page that never
finishes loading is read as it stands when its time is up. One response is kept up to 8 MiB and a
crawl up to 256 MiB; anything larger is counted in the summary, not scanned.

**The browser.** The first rendered crawl downloads a pinned Chrome for Testing
`chrome-headless-shell` (~100 MB), checks it against the sha256 exfil carries,
and keeps it in the catalog directory under `browser/`. Later runs reuse it,
and `exfil store clean` leaves it alone. In CI, fetch it ahead of time and
cache that directory:

```sh
exfil dataset update browser://chrome   # prints the path; does nothing if cached
```

Run as root (most CI containers), Chrome is started with `--no-sandbox`, since
it will not start sandboxed as root. Otherwise the sandbox stays on, unless
Chrome cannot start one at all (a container without user namespaces, such as
Docker's default seccomp profile for a non-root user): then exfil retries once
without it and says so in the scan's output.

**Fallbacks.** Each one is announced; none is silent.
- `EXFIL_CHROME=/path/to/chrome`, or `[plugins.web] browser = "/path/to/chrome"`,
  uses that browser instead; the environment variable wins, so a CI job can
  override a committed config. A path that does not exist is an error.
- The download fails (no route to googleapis, an air-gapped runner): a Chrome
  or Chromium on PATH is used. With none, the scan fails with the reason and
  both remedies.
- No pinned build for this platform (e.g. FreeBSD, 32-bit Linux): a Chrome or
  Chromium on PATH is used; with none, the crawl runs without JavaScript and
  says so.
- The downloaded build will not start (Alpine/musl, or a slim image missing
  `libnss3`): a Chrome or Chromium on PATH is used. With none, the scan fails
  with the reason and both remedies: `--static`, or set `[plugins.web] browser`
  (e.g. `apk add chromium`).

`--static` crawls with plain HTTP and no browser: pages and the scripts they
link, as before. `[plugins.web] render = false` makes that the default; the
flag still wins. MCP `scan` takes `static: true` likewise.

Ctrl-C during a rendered crawl closes Chrome and removes its temporary profile
before exfil exits (status 130); a second Ctrl-C exits at once.

### Your own WebDriver server

Point
`exfil scan <url>` at a running WebDriver server (geckodriver/chromedriver) to
render each page in a headless browser first:

```sh
geckodriver --port 4444 &                                  # or chromedriver
exfil scan https://app.example.com --driver http://localhost:4444
```

exfil connects to the driver you run (it doesn't launch the browser). The
rendered, post-JavaScript DOM flows through the same scanners, so secrets and
indicators injected by scripts are caught.
