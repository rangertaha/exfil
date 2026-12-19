# Commands

Every command takes two global options:

| Option | Meaning |
|---|---|
| `-s, --store <PATH>` | Findings store location (default `.exfil`) |
| `-c, --config <PATH>` | Config file (default: user config dir, auto-created) |

Run `exfil <command> --help` for a command's own flags.

## Scanning

All scanning goes through one command, `exfil scan [TARGET] [OPTIONS]`. The
shape of `TARGET` decides what gets scanned:

| Target shape | What it does |
|---|---|
| *(none)*, or a local path | Scan that directory tree (passive) |
| `processes` | Scan the local host's running processes (command lines, exe paths). Passive |
| `host:port`, or `host1:port1,host2:port2,…` | Grab and scan TCP service banners. Active *(authorized testing only)* |
| a host or IPv4 CIDR + `--ports <list\|ranges\|common>` | Sweep those ports across the host/CIDR, grab banners and scan them. Active *(authorized testing only)*. `common` sweeps the top N ports by real-world frequency (default 100, see [Plugin settings](#plugin-settings)) |
| `image://REF` (`image://nginx:1.27`, `image://ghcr.io/org/app@sha256:…`) | Pull the image from its registry and scan every layer's files plus its OS packages. `--platform os/arch[/variant]` picks one platform of a multi-platform image (default: this machine's). Doesn't need `--active` since the scheme is the opt-in, but `--passive` refuses it |
| `oci://PATH`, `docker-archive://PATH` | Scan an image saved to disk: an OCI image layout or a `docker save` archive, as a directory or a tar (gzip is fine). Local, so passive |
| `docker-daemon://NAME`, `podman://NAME`, `containerd://NAME` | Scan an image in a local image store. Runs `docker image save`, `podman image save` or `ctr images export` and reads the result. For containerd the namespace is `k8s.io` unless the name starts with another (`containerd://default/app:1`). Local, so passive |
| `npm://NAME[@VERSION]`, `pypi://NAME[==VERSION]`, `crates://NAME[@VERSION]`, `gem://NAME[@VERSION]`, `nuget://ID[@VERSION]`, `maven://GROUP:ARTIFACT[@VERSION]`, `go://MODULE[@VERSION]` | Download a published package (the latest release by default), check it against the digest the registry publishes (for Go, the Go checksum database), and scan what's in it. For vetting a dependency before you add it. Like `image://`, the scheme is the opt-in, so no `--active` |
| `git+https://URL`, `git+ssh://URL`, `git+file://PATH` | Scan a git repository: every file at HEAD, plus every version of every file any commit on any branch or tag ever held. A secret committed and later deleted is still in every clone, so it's reported at the commit that added it. Remote repositories are cloned to a temporary directory; `git+file://` reads one in place and is passive. Needs `git` on `PATH` |
| `s3://BUCKET[/PREFIX]`, `gs://BUCKET[/PREFIX]`, `az://ACCOUNT/CONTAINER[/PREFIX]` | Scan a cloud storage bucket's objects, read without credentials: it finds what the bucket shows the world, so listing has to be public. Set `[plugins.cloud] credentials = true` to read it with your own credentials instead ([Cloud buckets](configuration.md#cloud-buckets-pluginscloud)). Objects over 32 MiB are listed but not read, and listing stops at 10,000. Active *(authorized testing only)* |
| `ftp://[USER[:PASS]@]HOST[:PORT][/PATH]` | Scan the files on an FTP server, everything under `PATH` (or the login directory), or one file if `PATH` names one. Logs in as `anonymous` unless the URL has a user, so it finds what the server gives anyone. Plain FTP in passive mode. Files over 32 MiB are listed but not read, and listing stops at 10,000. Active *(authorized testing only)* |
| `es+http://[USER:PASS@]HOST:PORT[/INDEX]`, `es+https://…` | Scan an Elasticsearch or OpenSearch cluster's documents (every visible index, or one index or pattern), read with the scroll API up to 10,000 documents. Active *(authorized testing only)* |
| an `http://` or `https://` URL | Crawl the site in headless Chrome and scan the rendered pages plus the scripts, API responses and source maps they load ([Rendered crawling](#rendered-crawling)). The `web` plugin's `max-pages`/`max-depth` bound the crawl (`exfil plugin get web`). `--static` crawls with plain HTTP, `--driver <webdriver-url>` renders through your own WebDriver server. Active *(authorized testing only)* |

`-a`/`--active` is a permission, not a label. Any target marked active above is
refused without it, so exfil never reaches the network just because a target
string happened to parse that way. `--passive` does the opposite: it fails if
the target isn't local, so a CI job can be sure a scan stays on the machine.

```sh
exfil scan example.com:22        # refused: pass --active to permit it
exfil scan -a example.com:22     # permitted
exfil scan --passive ./src       # guaranteed local, and says so if not
```

### Gating CI

`--fail-on <severity>` makes `scan` exit 2 when a stored finding is at or above
the given level (`info|low|medium|high|critical`), so the pipeline step fails
the build. Exit 1 means exfil itself failed, so CI can tell "findings over the
threshold" apart from "the tool broke". It works with any target shape, not
just local paths.

The gate reads what's stored, not only what this run re-read. An incremental
scan only re-reads changed files, and a critical in an unchanged file is still
a critical. It's limited to the tree being scanned, though, so a store holding
several roots never fails a build on a tree it didn't look at:

```sh
exfil scan --fail-on high  # exit 2 if any high/critical finding exists
```

Unchecked dependencies: a lockfile with no vulnerability data to check it
against is recorded as a `vulnerability-data-missing` finding instead of
passing silently. Once you've opted in to vulnerability matching (an
`[[update]]` entry with an `osv://` reference, or OSV data downloaded at any
point), the gate fails (exit 2) on such a lockfile:
`✗ gate not passed: dependencies were not checked for vulnerabilities`. Before
you opt in, it passes with a `! gate passed, but N lockfile(s) not checked`
warning, so upgrading exfil doesn't break an existing pipeline on its own.

Unfixed vulnerabilities: a vulnerability with no fixed version yet is reported
as "no fix released yet" and counts for `--fail-on`. `--ignore-unfixed` (or
`[plugins.vuln] ignore-unfixed = true`) leaves them out.

Timings: `--timings` prints, after the scan, how long scanning and writing
to the store took, files per second, and the time in each scanning task
(summed over threads). For an image, repository, package or website it also
says how long getting the source took (the pull, clone, download or crawl),
and on Linux the peak memory. `--timings-json FILE` writes the same as JSON, so a
CI job can keep it and notice when a scan gets slower.

### Container images

`exfil scan image://REF` talks to the registry API itself (Docker Hub, GHCR,
ECR, GCR, Quay, a private registry). Credentials come from
`~/.docker/config.json` (`credHelpers`, then `auths`, then `credsStore`) or
`$XDG_RUNTIME_DIR/containers/auth.json`. Layers are verified against their
digests and cached in the catalog's `images/` directory, so rescanning the same
image downloads nothing. `exfil dataset prune-images` empties the cache.

- Files are scanned as the container sees them, at
  `REF@sha256:…!/etc/app.conf`. A file a later layer deleted is still in the
  image and can still be extracted, so it's scanned too, at
  `REF@sha256:…!layer-N!/path`, and its findings say
  `layer N: <the build step>, deleted in layer M`.
- OS packages (dpkg, apk, and rpm's sqlite, BerkeleyDB and NDB databases)
  are matched offline against the advisories for the release in
  `/etc/os-release`. Download them with
  `exfil dataset update osv://all`. Ubuntu's data is large and separate:
  `osv://ubuntu`. An image whose distribution isn't recognised gets an
  `os-packages-not-checked` finding, which fails the gate once you've opted
  in, same as an unchecked lockfile.
- OSV only has CVEs a distribution has fixed, so exfil also reads two
  distributions' own trackers, which `exfil init` installs:
  - Red Hat's VEX files (`redhat://vex`): RHEL, Rocky and Alma packages Red
    Hat lists as affected, fix deferred or will not fix. Rocky and Alma
    rebuild RHEL, so they get these too, unless their own data has a fix.
    Module stream packages (`nodejs:20` and the like) aren't covered yet.
  - Debian's security tracker (`debian://tracker`): CVEs still open in a
    release, and `TEMP-…` issues that have no CVE yet, which are marked "no
    CVE assigned yet".

  When OSV has a fix for the same issue in the same package, OSV wins.
- Ubuntu data includes CVEs Ubuntu marked "ignored" (shown as no fix released
  yet, and `--ignore-unfixed` drops them). When a distro gives no rating,
  exfil scores the advisory's CVSS vector.

An image you already have doesn't need a registry. `docker-daemon://NAME`,
`podman://NAME` and `containerd://NAME` read it from a local image store, and `oci://PATH` or `docker-archive://PATH`
reads one saved to disk (both read either format). Layers go in the same
cache and are checked against their digests when the archive gives them.

```sh
exfil scan image://debian:12 --fail-on high
exfil scan image://ghcr.io/org/app:1.4 --platform linux/arm64 --ignore-unfixed
exfil scan docker-daemon://app:dev
docker save app:dev -o app.tar && exfil scan oci://app.tar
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

The raw graph and the active ruleset aren't CLI commands. Agents get them as the
`graph` and `rules` tools over [`exfil mcp`](#mcp).

In the JSON report each finding has a `category`: `secret`, `vulnerability`,
`supply-chain`, `license`, `misconfig`, `code`, `malware`, `ioc`, `pii`,
`metadata`, `log`, `network`, `coverage` (something exfil couldn't check) or
`other`. Findings about a package also have `package` (`name`, `version` and
its `purl`, the same one the SBOM uses), and vulnerable or malicious ones an
`advisory` (`id` and the `fixed` version):

```json
{
  "rule": "vulnerable-dependency",
  "category": "vulnerability",
  "package": { "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15" },
  "advisory": { "id": "GHSA-p6mc-m468-83gw", "fixed": "4.17.19" },
  "cve": "CVE-2020-8203",
  ...
}
```

## Ranked scanning

exfil can learn which parts of a filesystem are worth looking at from the scans
already in your store, and spend a capped amount of work where the findings
are.

| Command | What it does |
|---|---|
| `exfil train [--model KIND]` | Fit a path model on stored scans (every recorded file is a sample; a finding on it is the label) |
| `exfil model score <path>` | The model's `P(finding)` for a path, with each component's contribution |
| `exfil model get [name]` | Kind, base rate, the ruleset it was trained under, and whatever that kind can report |
| `exfil model eval` | Check whether the model helps: recall at each budget, against a directory-frequency baseline and blind selection |

### Two kinds of model

`--model` on `train` picks what to fit. `--model` on `scan` picks which fitted
model to use, by the name it was saved under. A model that doesn't exist yet
can only be named by kind, and one that does can only be named by name.

| Kind | What it is | When to prefer it |
|---|---|---|
| `path-hmm` *(default)* | Two Markov chains over path tokens. It looks at the whole sequence, so `.ssh` under a home directory means something different from `.ssh` under `/tmp/build-1234` | Most trees |
| `dir-prior` | A Laplace-smoothed finding rate per parent directory. No sequence, no states, and calibrated by construction, since a frequency already is a probability | When `exfil model eval` reports that the baseline ties. It trains instantly and needs no calibration set, so a `90c` budget works on corpora too small to calibrate an HMM |

```sh
exfil train                                   # path-hmm, saved as "default"
exfil train --model dir-prior --name cheap    # the baseline, saved as "cheap"
exfil scan ./project --model cheap --budget 20%
```

Naming a model that isn't stored is an error. exfil doesn't quietly fall back
to walk order, because a typo would otherwise give you a different scan under
a summary that looks the same. Before the first `exfil train`, the default
model is a starter one fitted to a built-in list of paths where secrets and
keys tend to sit (`.env`, `.aws/credentials`, `id_rsa`, `wp-config.php`, …),
so `--ranked` and `--budget` rank from the first scan.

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
read, a bare file count, or `c` for a share of the expected findings instead of
the work. `c` is the one that adapts to how concentrated a tree's risk is.
Percentages and counts are reproducible. A time budget isn't, so the file set
it produced is saved in the scan record.

> A budgeted scan doesn't certify anything. It prints its coverage, and you
> can't combine it with `--fail-on`: a clean result from a 20% scan doesn't
> mean the tree is clean. `--ranked` alone doesn't have this limit. It scans
> everything, just worst-first, so `--fail-on` trips sooner.

> Check it before you trust it. `exfil model eval` holds out part of your stored
> scans, ranks them with a model fitted on the rest, and reports how much it
> recovers at each budget, next to a plain directory-frequency prior. If the
> baseline ties, ranked scanning still beats walk order, but the sequence model
> isn't adding anything on your data.

Changed files always rank above unchanged ones, whatever the model says. Only
they can produce new findings, and the incremental index knows exactly which
they are. See the [architecture chapter](../architecture/ranking.md).

## Correlation & enrichment

| Command | What it does |
|---|---|
| `exfil cwe <id>` | Look up a weakness in the local MITRE CWE catalog (e.g. `exfil cwe 798`) |

CIM normalization, CWE annotation, and the online DNS/WHOIS checks on observed
domains are the `normalize`, `enrich`, `check_dns` and `check_whois` tools over
[`exfil mcp`](#mcp), not CLI commands.

## Datasets & IOC feeds

| Command | What it does |
|---|---|
| `exfil init` | Install exfil's published, signed datasets (OSV, CWE, CISA KEV, FIRST EPSS) |
| `exfil sources` | List the available dataset source plugins |
| `exfil dataset` | Manage catalog datasets (`list` default; `add`/`get`/`remove`/`update`/`snapshot`/`restore`) |

### `exfil init`: published datasets

```sh
exfil init                # OSV for every default ecosystem, CWE, KEV and EPSS
exfil init --ubuntu       # …plus Ubuntu's OSV data (large)
exfil init --browser      # …plus the headless Chrome rendered crawls use
```

A daily GitHub workflow builds exfil's datasets and publishes them with a
signed manifest as the `datasets` release of
[rangertaha/exfil](https://github.com/rangertaha/exfil/releases/tag/datasets).
`init` fetches the manifest and checks its ed25519 signature against keys built
into exfil. Then it downloads each dataset whose files changed, checks every
file's sha256, and only then puts it in place. Each dataset installs or fails
on its own. A failed one keeps its previous data, is named on stderr, and makes
`init` exit non-zero. A second run downloads nothing new. Nothing is installed
from a manifest whose signature doesn't verify, and no flag skips the check.

You can mirror the release's files anywhere (an internal web server, a shared
directory) and point exfil at the copy with `EXFIL_DATASETS_URL` or
`[datasets] url`. The environment variable wins. `file:///path/` works for an
offline copy. Keep the `.sig` file next to the manifest.

With CISA KEV and FIRST EPSS installed, a vulnerability finding says whether
the CVE is known to be exploited and how likely exploitation is:

```text
lodash@4.17.15 — GHSA-p6mc-m468-83gw (CVE-2020-8203): Prototype Pollution in lodash — known exploited (CISA KEV since 2021-12-10) — EPSS 94% (97th percentile) — fix: …
```

Neither changes the finding's severity, so `--fail-on` behaves the same.

`exfil dataset add <name> <reference>` adds a dataset to the catalog from the
CLI. `exfil dataset update` re-fetches what's already configured:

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
exfil dataset update redhat://vex       # Red Hat CVEs with no fix yet, for RHEL, Rocky and Alma
exfil dataset update debian://tracker   # Debian's open CVEs and TEMP- issues
exfil dataset update licenses://deps.dev   # licenses for scanned packages, from deps.dev
exfil dataset update versions://nuget      # versions for .csproj floating versions and ranges
exfil dataset update --from-source osv://all   # build it here from OSV.dev instead
exfil dataset update trivy://checks     # Trivy's Rego checks, for [plugins.rego]
exfil dataset update sigbase://yara     # Neo23x0 signature-base YARA rules
exfil dataset update abusech://feodo    # abuse.ch Feodo Tracker botnet C2 IPs
exfil dataset update browser://chrome   # the headless Chrome rendered crawls use
exfil dataset prune-browser             # …and delete it again
```

`osv://`, `mitre://cwe`, `cisa://kev`, `first://epss`, `redhat://vex` and
`debian://tracker` install exfil's
published, signed copies, the same files `exfil init` installs. If they can't
be fetched, the entry fails and says so. Nothing falls back quietly.
`--from-source` downloads from OSV.dev, MITRE, CISA, FIRST, Red Hat and Debian instead and builds
the data on this machine, the same way the publishing workflow does. The OSV
index lives in the catalog directory (`osv/`), Red Hat's and Debian's tracker
data in `tracker/`,
KEV and EPSS in `threat/`. Red Hat's VEX archive is about 470 MB to build
from source, and only its open CVEs are kept.

This is the only step that goes online. Scans match lockfiles and image
packages against the index offline. Re-run it regularly: a scan warns when the
data is older than `[plugins.vuln] max-age` (7 days by default), and an update
makes the next scan re-check every lockfile, changed or not.

A target is matched against the config's `[[update]]` names first, and only
treated as a source reference when no entry matches. That way a name and a URL
can share one argument. A configured entry is stored under its own name, so the
config decides what a dataset is called. If one fetch fails it's reported and
the rest still run, so a feed being down only costs you that dataset.

`trivy://checks` puts Trivy's checks and their library under the catalog's
`rego/trivy-checks/`, and every scan loads them alongside `[plugins.rego]
policies`. `sigbase://yara` stores each signature-base `.yar` file whole; a
file that doesn't compile is skipped and named, the rest still load, and the
LOKI variables those rules use (`filename`, `filepath`, `extension`) are set
for each file scanned. abuse.ch's URLhaus, ThreatFox and MalwareBazaar exports
need a free Auth-Key, so download those yourself and add them as a file or URL
feed.

Feed management is still an MCP tool set (`feeds`, `feed_add`, `feed_rm`,
`pull`).

### Pinning the data

Datasets change every day, so the same scan a week later can give different
results. Save the catalog as it is now, and rerun against that copy later:

```sh
exfil dataset snapshot pin-2026-12.tar.gz      # rules, OSV, KEV and EPSS
exfil dataset restore pin-2026-12.tar.gz       # unpacks into ./pin-2026-12
exfil --catalog pin-2026-12 scan .
```

The snapshot carries a `snapshot.json` with the exfil version, the ruleset
fingerprint and each dataset's version. A scan against it records the same
ruleset fingerprint in its report, so you can tell two runs used the same
data. `restore` only writes into an empty directory.

## Plugin settings {#plugin-settings}

A plugin can have its own settings beyond its `[plugins.<name>]` config-file
table. They're typed and validated, and you can override them without editing
the config file. Overrides are stored in the catalog database, so they're kept
separately from the config file and survive `exfil store clean`.

`exfil plugin config <plugin>` walks through every setting on a plugin
interactively: a select menu for fixed choices, a validated prompt for numbers.
Each one is pre-filled with its current value.

A setting's value comes from, in order: the catalog override, then the config
file's `[plugins.<name>]` table, then the plugin's built-in default. Built-in
plugin settings today:

| Plugin | Setting | Meaning |
|---|---|---|
| `scan` | `top-ports` (1-2000, default 100) | How many ports `--ports common` sweeps, most common first |

```sh
exfil plugin config scan   # interactive: prompts for top-ports, pre-filled with 100
```

## Store, interfaces & maintenance

| Command | What it does |
|---|---|
| `exfil mcp` | Run an MCP server on stdio that gives AI agents all of exfil's tools (36 tools: query, scan, catalog, model, maintenance) |
| `exfil config` | Show the resolved config path and contents |
| `exfil store export` | Export the whole graph as a portable snapshot (CBOR or JSON) |
| `exfil store gc` | Garbage-collect unreachable records |
| `exfil store clean [-y]` | Delete the findings store (asks first on a terminal; `-y` skips) |
| `exfil completions <shell>` | Print a shell completion script (bash, zsh, fish, powershell, elvish) |
| `exfil man <dir>` | Write man pages for exfil and every subcommand |
| `exfil watch [dir]` | Scan on an interval (`--every 6h`) and print only new findings; `--once` for cron |
| `exfil sbom [dir or image]` | Write a CycloneDX (`-f cyclonedx`, default) or SPDX (`-f spdx`) SBOM of the packages in a directory or image |
| `exfil baseline [dir]` | Hide the findings stored for a directory from future reports (see [Suppressing Findings](suppressing.md)) |

## AI agents (MCP) {#mcp}

`exfil mcp` speaks [MCP](https://modelcontextprotocol.io/) over stdio and has
36 tools. They cover everything the CLI does, not just reading results. Point
any MCP client at the binary:

```jsonc
{ "mcpServers": { "exfil": { "command": "exfil", "args": ["mcp"] } } }
```

An agent can then scan a tree, query what it found, follow the graph and render
a report in one session:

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

Each tool's description starts with what it does beyond reading, so an agent
sees the effect before it calls:

- `[read-only]`: changes nothing
- `[writes to the local store]`: modifies the findings store or catalog
- `[network: reaches remote systems]`: `scan` on a remote target, `pull`,
  `check_dns`, `check_whois`
- `[DESTRUCTIVE: deletes stored data]`: `clean`

Every tool returns typed JSON (`structuredContent`, with an `outputSchema`), and
errors name their `kind` and the bad argument. The server also has resources
(`exfil://docs/query-syntax`, `exfil://rules`, `exfil://finding/{id}`,
`exfil://run/{name}`) and prompts (`triage`, `explain_finding`). See
[Integrations](../architecture/integrations.md) for details.

> Pass `--store` / `--config` to `exfil mcp` as usual and every tool uses them.
> The tools include network scans and store deletion, so point it at a store
> you're fine letting an agent drive, and only scan targets you're authorized
> to scan.

## Feed catalog

A feed is a URL that publishes detection data. The catalog keeps a list of them
and runs each through fetch → decompress → detect format → parse → store, which
turns it into a rule dataset that scans then use.

Agents manage feeds over [`exfil mcp`](#mcp) (`feed_add`, `feed_rm`, `feeds`,
`pull`). The CLI reads the result with `exfil dataset`.

Supported formats (detected by extension, after unpacking `.gz`/`.zip`/
`.tar`/`.tar.gz`):

| Format | Becomes |
|---|---|
| `.json` | Native exfil dataset, STIX 2.x, or MISP (detected by content) |
| `.csv` / `.tsv` | Regex rules. A header row maps `name`,`pattern`,`severity`,`cwe`,`description` |
| `.rss` / `.atom` / `.xml` | IOC rules: domains/IPs/URLs/hashes pulled from item text (`.xml` is detected as OpenIOC or RSS) |
| `.ioc` / `.openioc` | OpenIOC XML: IOCs from each `IndicatorItem` (context path + content) |
| `.yar` / `.yara` | YARA rules, one per `rule { … }` block, compiled into the YARA scanner |
| `.toml` | gitleaks config. Each `[[rules]]` (`id`/`regex`/`description`) becomes a regex rule |
| `.stix` / `.misp` | STIX/MISP threat intel: IOCs from indicator patterns / event attributes |
| other / `.txt` | IOC rules, one domain/IP/sha256 per line (`#` comments skipped) |

Each pulled feed becomes a dataset named after the feed. Its rules join the
catalog and apply on the next scan.

### TAXII 2.x collections

A feed URL starting with `taxii2+` is polled over
[TAXII 2.x](https://oasis-open.github.io/cti-documentation/taxii/intro.html)
instead of downloaded as a file. Point it at a collection's `objects/`
endpoint. exfil sends the TAXII media type, follows `more`/`next` pagination,
and turns the returned STIX objects into IOC rules. Basic-auth credentials for
a private collection go in the URL:

```text
taxii2+https://taxii.example.com/api/collections/<id>/objects/
taxii2+https://user:pass@taxii.example.com/api/collections/<id>/objects/
```

## Watch mode

`exfil watch` scans a directory on an interval and prints only the findings
that weren't there before each round. Suppressed findings don't count.

```sh
exfil watch . --every 6h --update            # refresh datasets, scan, repeat
exfil watch . --once --update --fail-on high # one round, for cron or a timer
```

`--update` refreshes the `[[update]]` datasets first, so a new advisory for a
dependency you already have shows up as a new finding. With `--fail-on`, a new
finding at or above that level stops watch with exit code 2, so cron mail or
a systemd `OnFailure=` unit can alert you. The store keeps what was found, so
`--once` compares against the previous run even across restarts.

## SBOM

`exfil sbom` lists every package in a directory's or an image's lockfiles and
OS package databases, the same ones the vulnerability scanner checks, as a
software bill of materials. Each package gets a package URL (purl), its
license when the source records one, and the manifest it came from. For a
directory nothing is downloaded; an `image://` reference is pulled like a
scan would.

```sh
exfil sbom . > sbom.cdx.json              # CycloneDX 1.6
exfil sbom . -f spdx -o sbom.spdx.json    # SPDX 2.3
exfil sbom /mnt/rootfs                     # an unpacked image or VM disk
exfil sbom image://debian:12               # an image, its final filesystem
exfil sbom docker-daemon://app:dev         # or one in the local Docker
```

Licenses come from `package-lock.json`, `composer.lock`, Alpine and RPM
databases and Debian `copyright` files. Anything else is `NOASSERTION`.

## Shell completions

Generate a completion script for your shell and install it, so `exfil <Tab>`
completes subcommands and flags:

```sh
# bash
exfil completions bash | sudo tee /etc/bash_completion.d/exfil > /dev/null

# zsh (ensure the dir is on your $fpath)
exfil completions zsh > ~/.zfunc/_exfil

# fish
exfil completions fish > ~/.config/fish/completions/exfil.fish
```

Release archives already carry these under `completions/`, plus man pages
under `man/`. To write the man pages yourself:

```sh
exfil man ~/.local/share/man/man1
man exfil-scan
```

> The banner-grabbing and web/port scanners go out over the network and are
> for authorized security testing only. Filesystem, code and archive scanning
> is offline.

### Rendered crawling

`exfil scan -a https://app.example.com` crawls the site the way a browser sees
it. Each page is loaded in headless Chrome and stored as its HTML after
JavaScript has run. Everything the page loads while it renders is scanned too,
from any host (bundles often come from a CDN):
- scripts, stylesheets and sub-frame documents
- XHR/fetch API responses
- the source maps scripts point to (`sourceMappingURL` or a `SourceMap`
  header), fetched over plain HTTP

Navigation stays on the seed's host, or on the host the seed redirects to
(`http://site` → `https://www.site`), which the scan names. A linked URL that
isn't HTML (a `.env`, JSON, a download) is scanned as served. Each page gets up
to 30 s and is done once the network has been quiet for 500 ms. A page that
never finishes loading is read as it is when time runs out. One response is
kept up to 8 MiB and a crawl up to 256 MiB. Anything larger is counted in the
summary, not scanned.

The browser: the first rendered crawl downloads a pinned Chrome for Testing
`chrome-headless-shell` (~100 MB), checks it against the sha256 exfil carries,
and keeps it in the catalog directory under `browser/`. Later runs reuse it,
and `exfil store clean` leaves it alone. In CI, fetch it ahead of time and
cache that directory:

```sh
exfil dataset update browser://chrome   # prints the path; does nothing if cached
```

Run as root (most CI containers), Chrome starts with `--no-sandbox`, since it
won't start sandboxed as root. Otherwise the sandbox stays on, unless Chrome
can't start one at all (a container without user namespaces, such as Docker's
default seccomp profile for a non-root user). Then exfil retries once without
it and says so in the scan output.

Fallbacks. Each one is announced, none is silent.
- `EXFIL_CHROME=/path/to/chrome`, or `[plugins.web] browser = "/path/to/chrome"`,
  uses that browser instead. The environment variable wins, so a CI job can
  override a committed config. A path that doesn't exist is an error.
- The download fails (no route to googleapis, an air-gapped runner): a Chrome
  or Chromium on PATH is used. With none, the scan fails with the reason and
  both fixes.
- No pinned build for this platform (e.g. FreeBSD, 32-bit Linux): a Chrome or
  Chromium on PATH is used. With none, the crawl runs without JavaScript and
  says so.
- The downloaded build won't start (Alpine/musl, or a slim image missing
  `libnss3`): a Chrome or Chromium on PATH is used. With none, the scan fails
  with the reason and both fixes: `--static`, or set `[plugins.web] browser`
  (e.g. `apk add chromium`).

`--static` crawls with plain HTTP and no browser: pages and the scripts they
link, as before. `[plugins.web] render = false` makes that the default, and the
flag still wins. MCP `scan` takes `static: true` the same way.

Ctrl-C during a rendered crawl closes Chrome and removes its temporary profile
before exfil exits (status 130). A second Ctrl-C exits right away.

### Your own WebDriver server

Point `exfil scan <url>` at a running WebDriver server (geckodriver or
chromedriver) to render each page in a headless browser first:

```sh
geckodriver --port 4444 &                                  # or chromedriver
exfil scan https://app.example.com --driver http://localhost:4444
```

exfil connects to the driver you run (it doesn't launch the browser). The
rendered DOM, after JavaScript, goes through the same scanners, so secrets and
indicators that scripts inject are caught.
