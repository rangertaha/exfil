# Configuration

The first run writes a default TOML config to the user config directory
(e.g. `~/.config/exfil/config.toml`). Each plugin has its own
`[plugins.<name>]` table:

```toml
store = ".exfil"

[plugins.regex]
datasets = []            # empty = built-in security ruleset

[plugins.ast]
languages = ["go", "python", "javascript", "rust"]
```

Show the resolved config path and contents at any time with:

```sh
exfil config
```

Some plugins also have typed, validated settings beyond their
`[plugins.<name>]` table. Use [`exfil plugin config`](commands.md#plugin-settings)
to override them interactively without editing this file. An override always
wins over the value here.

## The findings store

The findings store (default `.exfil/`, override with `--store`) lives in the
scanned project and `exfil store clean` removes it. Downloaded rules and
datasets (the catalog) live in the user data directory instead (e.g.
`~/.local/share/exfil/catalog` on Linux), next to the catalog database
(`catalog.db`), so cleaning doesn't touch them. Override with
`$EXFIL_CATALOG_DIR`.

### System paths when running as root/Administrator

Run as root or Administrator, exfil uses system-wide paths for the config,
catalog and default findings store instead of the per-user ones above:

| | Config | Catalog (downloaded rules) | Findings store (default) |
|---|---|---|---|
| Linux, as root | `/etc/exfil/config.toml` | `/var/lib/exfil/catalog` | `/var/lib/exfil/store` |
| Windows, elevated | `%ProgramData%\exfil\config.toml` | `%ProgramData%\exfil\catalog` | `%ProgramData%\exfil\store` |
| Otherwise (incl. macOS root) | per-user config dir | per-user data dir | `.exfil/` in the current directory |

`--store` and `$EXFIL_CATALOG_DIR` always override these. macOS and Windows
don't separate a config dir from a data dir, so the per-user catalog and config
paths are the same there. Only Linux splits them (`~/.config` vs
`~/.local/share`).

## Dependency vulnerabilities (`[plugins.vuln]`)

Lockfiles are checked against a local copy of the [OSV.dev](https://osv.dev)
database, downloaded with `exfil dataset update osv://all` (or listed as an
`[[update]]` entry so a plain `exfil dataset update` fetches it):

```toml
[plugins.vuln]
enabled = true     # set false to skip dependency vulnerability matching
max-age = "7d"     # warn when downloaded data is older than this
ignore-unfixed = false  # true: leave out vulnerabilities with no fix yet

[[update]]
name = "osv"
ref = "osv://all"  # or osv://npm, osv://PyPI, osv://crates.io, osv://Go, …

[[update]]          # Ubuntu images: large, so a separate opt-in
name = "osv-ubuntu"
ref = "osv://ubuntu"
```

Scans never download anything; the data lives under the catalog directory in
`osv/` and survives `exfil store clean`.

## Licenses (`[plugins.license]`)

Off until you set a list. Then every package whose license is recorded is
checked: `package-lock.json`, `npm-shrinkwrap.json` and `composer.lock`
entries, Alpine and RPM databases, and Debian's
`usr/share/doc/<pkg>/copyright` files.

```toml
[plugins.license]
deny = ["GPL-*", "AGPL-*", "SSPL-*"]           # license-denied, high
allow = ["MIT", "Apache-2.0", "BSD-*", "ISC"]  # anything else: license-not-allowed
```

Patterns match license ids case-blind, and `*` matches any run of
characters. In an expression, `OR` is a choice: `MIT OR GPL-3.0-only` passes
a `GPL-*` deny list, since you can take it under MIT. `AND` means both apply.
A package with no recorded license isn't reported, since there's nothing to
check. `exfil sbom` writes the same licenses into CycloneDX and SPDX.

Cargo, Go, Python, Ruby, Maven and NuGet lockfiles don't record licenses.
For those, look them up on [deps.dev](https://deps.dev):

```sh
exfil scan .                                  # records the packages it sees
exfil dataset update licenses://deps.dev      # looks up the ones it hasn't
exfil scan .                                  # checks them, offline
```

The update sends each package's name and version to deps.dev, and nothing
else. Answers are kept in the catalog under `licenses/`, a package is only
asked about once, and scans and `exfil sbom` read them without the network.
To refresh with your other data, add it to the config:

```toml
[[update]]
name = "licenses"
ref = "licenses://deps.dev"
```

## Published datasets (`[datasets]`)

`exfil init` and `exfil dataset update` install exfil's published, signed
datasets from its GitHub release. To use a mirror instead:

```toml
[datasets]
url = "https://mirror.internal/exfil-datasets/"   # or file:///srv/exfil-datasets/
```

`EXFIL_DATASETS_URL` beats this. The mirror must hold the manifest's `.sig`
file too: exfil installs nothing it cannot verify.

## Misconfiguration checks (`[plugins.rego]`)

```toml
[plugins.rego]
policies = ["/opt/trivy-checks/checks", "/opt/trivy-checks/lib", "policies/"]
```

Each entry is a `.rego` file or a directory to search for them (`_test.rego`
files are skipped, and `~` is not expanded). Checks follow Trivy's conventions.
A `# METADATA` block gives `custom.id`, `custom.severity` and
`custom.input.selector` (`dockerfile`, `kubernetes`, `terraform` or
`cloudformation`). Findings come from `deny` (or `warn`, `violation`) rules,
usually through `result.new(msg, cause)`. Without metadata, the package name
decides (`package mine.kubernetes.TEAM1` reads manifests and reports
`misconfig:TEAM1`). A module that doesn't parse is skipped and reported. The
built-in checks always run unless a configured check takes their ID.

Dockerfiles, Kubernetes manifests, Terraform (`.tf`) files, Helm charts and
CloudFormation templates are all checked. Terraform is read the way conftest
reads it (`input.resource.<type>.<name>`). CloudFormation templates (YAML or
JSON, recognised by content) are read as the template object
(`input.Resources.<id>`). Trivy's own Terraform and CloudFormation checks read
a cloud model built by its Go code, so they don't run. A Helm chart (a
directory with a `Chart.yaml`, or a packaged `.tgz` on disk or inside another
archive) is rendered offline with `helm template`, which needs `helm` on
`PATH`, and the rendered manifests are checked. Subcharts render with their
parent. Without `helm`, the chart is reported as unchecked.

## Container images (`[plugins.image]`)

```toml
[plugins.image]
max-size = "10GiB"  # refuse an image whose layers would take more than this
```

`exfil scan image://REF` caches verified layers under the catalog directory
in `images/`; `exfil dataset prune-images` deletes them.

## Web crawling (`[plugins.web]`)

```toml
[plugins.web]
max-pages = 64      # most pages to crawl
max-depth = 2       # links deep from the seed URL
delay-ms = 0        # least time between two requests, to go easy on a site
sitemaps = true     # also crawl what sitemap.xml (and robots.txt's Sitemap:) lists
render = true       # false: crawl with plain HTTP, as `--static` does
browser = "/usr/bin/chromium"   # render with this browser instead of downloading one
cookies = ["session=…"]                  # crawl logged in
headers = ["Authorization: Bearer …"]    # sent by the plain crawl only
```

Cookies and headers go only to the site being crawled. reqwest drops them
if a redirect leaves the site, and headless Chrome gets the cookies scoped to
the site's address. Chrome doesn't get the headers, since it would send them
to every host a page loads from. These are credentials, so keep that config
file to yourself.

The downloaded headless Chrome lives under the catalog directory in
`browser/`; `exfil dataset update browser://chrome` fetches it ahead of time
and `exfil dataset prune-browser` deletes it. See
[Rendered crawling](commands.md#rendered-crawling).

## Cloud buckets (`[plugins.cloud]`)

```toml
[plugins.cloud]
credentials = false   # true: read s3://, gs:// and az:// with your credentials
```

Off, a bucket scan is anonymous and shows what the bucket gives the world.
On, it reads the bucket the way you can:

- `s3://`: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
  `AWS_SESSION_TOKEN`, or the `AWS_PROFILE` profile (else `default`) in
  `~/.aws/credentials`. The region comes from `AWS_REGION`, or S3 is asked.
- `gs://`: `GOOGLE_OAUTH_ACCESS_TOKEN`, or `gcloud auth print-access-token`.
- `az://`: `AZURE_STORAGE_SAS_TOKEN`, then `AZURE_STORAGE_KEY` for the
  account in the URL, then `az account get-access-token`.

The credentials go only to the storage service.

## Database (`[database]`)

exfil keeps its data in SQLite: findings in `findings.db` under the store
directory (`--store`, default `.exfil/`), and the catalog in `catalog.db` in the
user data directory. No server to run. To put both somewhere else, set an
endpoint:

```toml
[database]
endpoint = "sqlite:///var/lib/exfil/db"   # or mem://
```

| Endpoint | Where the data lives |
|---|---|
| *(unset)* | Findings under `--store`, catalog in the data dir |
| `sqlite:///abs/dir` | `findings.db` and `catalog.db` in that directory |
| `mem://` | In memory, gone when the command exits |

When an endpoint is set, both the findings and the catalog databases live there
(the `--store` path is unused).

Several exfil processes can share a store (say a scan and an `exfil mcp`
server). SQLite lets one write at a time and the others wait.

To keep results between short-lived CI jobs, cache the store directory (or the
endpoint's directory) between runs.

> Remote SurrealDB endpoints (`ws://`, `http://`) and `surrealkv://` are no
> longer supported. exfil moved to SQLite because SurrealDB's Business Source
> License isn't an open-source license. A store written by an older exfil
> can't be read: rescan to rebuild the findings, and run `exfil dataset update`
> to pull the catalog again.
