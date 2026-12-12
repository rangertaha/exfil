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

Some plugins also publish typed, validated settings beyond their
`[plugins.<name>]` table — see [`exfil plugin config`](commands.md#plugin-settings)
to override them interactively without editing this file. An override always
takes precedence over the value here.

## The findings store

The findings store (default `.exfil/`, override with `--store`) is local to the
scanned project and removed by `exfil store clean`. Downloaded rules/datasets
(the catalog) live in the user **data** directory instead — e.g.
`~/.local/share/exfil/catalog` on Linux — alongside the catalog database
(`catalog.db`), so they survive cleaning. Override with `$EXFIL_CATALOG_DIR`.

### System paths when running as root/Administrator

Running exfil with elevated privileges switches config, catalog, and the
default findings store to system-wide paths instead of the per-user ones
above:

| | Config | Catalog (downloaded rules) | Findings store (default) |
|---|---|---|---|
| Linux, as root | `/etc/exfil/config.toml` | `/var/lib/exfil/catalog` | `/var/lib/exfil/store` |
| Windows, elevated | `%ProgramData%\exfil\config.toml` | `%ProgramData%\exfil\catalog` | `%ProgramData%\exfil\store` |
| Otherwise (incl. macOS root) | per-user config dir | per-user data dir | `.exfil/` in the current directory |

`--store` and `$EXFIL_CATALOG_DIR` always override these. Note macOS and
Windows don't distinguish a config dir from a data dir, so the per-user
catalog and config paths coincide there — only Linux splits them
(`~/.config` vs `~/.local/share`).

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

Each entry is a `.rego` file or a directory searched for them (`_test.rego`
files are skipped; `~` is not expanded). Checks follow Trivy's conventions: a `# METADATA` block
gives `custom.id`, `custom.severity` and `custom.input.selector` (`dockerfile`,
`kubernetes`, `terraform` or `cloudformation`), and findings come from `deny` (or `warn`,
`violation`) rules, usually through `result.new(msg, cause)`. Without metadata, the
package name decides (`package mine.kubernetes.TEAM1` reads manifests and
reports `misconfig:TEAM1`). A module that does not parse is skipped and
reported; the built-in checks always run unless a configured check takes
their ID.

Dockerfiles, Kubernetes manifests, Terraform (`.tf`) files, Helm charts and
CloudFormation templates are all checked. Terraform is read as conftest reads
it (`input.resource.<type>.<name>`); CloudFormation templates (YAML or JSON,
recognised by content) as the template object (`input.Resources.<id>`). Trivy's
own Terraform and CloudFormation checks read a cloud model built by its Go code
and do not run. A Helm chart (a directory with a `Chart.yaml`) is rendered with
`helm template` — so `helm` must be on `PATH`, and it runs offline — and the
rendered manifests are checked; without `helm`, the chart is reported as
unchecked.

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
render = true       # false: crawl with plain HTTP, as `--static` does
browser = "/usr/bin/chromium"   # render with this browser instead of downloading one
```

The downloaded headless Chrome lives under the catalog directory in
`browser/`; `exfil dataset update browser://chrome` fetches it ahead of time
and `exfil dataset prune-browser` deletes it. See
[Rendered crawling](commands.md#rendered-crawling).

## Database (`[database]`)

exfil keeps its data in SQLite: the findings in `findings.db` under the store
directory (`--store`, default `.exfil/`), and the catalog in `catalog.db` in the
user data directory. There is no server to run. To put both somewhere else, set
an endpoint:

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

Several exfil processes can use the same store at once (for example a scan and
an `exfil mcp` server): SQLite lets one write at a time, and the others wait.

To keep results between short-lived CI jobs, cache the store directory (or the
endpoint's directory) between runs.

> Remote SurrealDB endpoints (`ws://`, `http://`) and `surrealkv://` are no
> longer supported: exfil moved to SQLite, because SurrealDB's Business Source
> License is not an open-source license. A store written by an older exfil is
> not read; rescan to rebuild the findings, and run `exfil dataset update` to
> re-pull the catalog.
