# Exfil

***EX**amine **F**iles, **I**nfrastructure & **L**ibraries* — a plugin-based DevSecOps engine for static analysis.

[![CI](https://github.com/Rangertaha/exfil/actions/workflows/ci.yml/badge.svg)](https://github.com/Rangertaha/exfil/actions/workflows/ci.yml)
[![Docs](https://github.com/Rangertaha/exfil/actions/workflows/docs.yml/badge.svg)](https://rangertaha.github.io/exfil/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

exfil is an offline, plugin-based DevSecOps engine that scans your whole
delivery surface for security problems and files every finding into a queryable
graph — so you catch leaked secrets, vulnerable code, and risky configuration
before they ship, with nothing leaving your machine.

```mermaid
flowchart LR
    T["Targets<br/>code · config · deps<br/>hosts · web"] --> S["Scan<br/>walk · parse · render"]
    S --> M["Match<br/>secrets · taint · IOCs<br/>YARA · PII · supply-chain"]
    M --> G[("Findings graph<br/>SurrealDB")]
    G --> R["Report<br/>search · reports<br/>MCP"]
```

**What it scans**

- **Code** — 17 languages via tree-sitter (dangerous calls + taint flow), plus secret/regex rules over any text
- **Infrastructure & config** — Terraform/HCL, Dockerfiles, Kubernetes/YAML
- **Dependencies** — known vulnerabilities (CVE/GHSA, via a local OSV.dev
  index) in lockfiles for npm, Python, Rust, Go, Ruby and PHP, with the fix
  for each; malicious/typosquatted packages in `package.json`,
  `requirements*.txt`, `Cargo.toml`
- **Containers** — `image://REF` pulls an image straight from its registry (no
  Docker daemon) and scans every file in every layer, including secrets a later
  layer deleted, plus its OS packages (Debian, Ubuntu, Alpine, RHEL, Rocky,
  Alma) against the distro's advisories
- **Archives** — zip/jar/war/tar/tar.gz/gz, unpacked and scanned in place
- **Hosts** — the local filesystem and running processes
- **Web & network** — crawled sites, rendered in a headless Chrome exfil downloads on first use (scripts, API responses and source maps included; `--static` for plain HTTP), and TCP service banners

**What it finds** — leaked credentials, vulnerable dependencies (with the fix), code-injection flows, supply-chain
risks (malicious & typosquatted dependencies), malware signatures (YARA ·
ClamAV), IOCs (bad domains/IPs/hashes), PII, photo metadata (EXIF GPS location, owner, serials), and misconfigurations in Dockerfiles, Kubernetes manifests, Terraform, Helm charts and CloudFormation (Rego checks; Trivy's own Docker/Kubernetes checks run unchanged). Findings land in an embedded
graph DB (or a remote cluster) you can query from the CLI or over MCP.

📖 **Full documentation: <https://rangertaha.github.io/exfil/>**

## Install

exfil is a single portable binary — pure Rust, building on Linux, macOS, and
Windows.

```sh
# install onto your PATH from a source checkout
cargo install --path crates/exfil-cli

# or just build it
cargo build --release   # binary at target/release/exfil
```

## Quick start

```sh
# scan the current directory (streams matches; progress bar on a terminal)
exfil scan

# query stored findings
exfil search                      # everything
exfil search severity=critical    # by field: rule/cwe/severity/path
exfil search aws                  # free text against rule names

# look at one record, list the rulesets in play, clean up
exfil get file:<blake3-hash>
exfil dataset
exfil store clean
```

Example scan output (severity is color-coded on a terminal):

```text
./.env:1:26 CRIT [aws-access-key-id] export AWS_ACCESS_KEY_ID=AKIA••••••••••••CDEF
./src/config.toml:1:7 HIGH [password-in-url] db = "post••••••••••••ternal/prod"
scanned 3 files (0 unchanged): 2 new matches, 0 unreadable
```

Matched values are masked, so the findings store and the reports you upload
don't become copies of the secrets. Pass `--show-secrets` when you need the
value itself in order to revoke it.

## Common commands

| Command | What it does |
|---|---|
| `exfil scan [path]` | Scan a directory tree for secrets and security issues (including gitignored files — add `--respect-gitignore` to skip them) |
| `exfil scan processes` | Scan the local host's running processes |
| `exfil scan image://nginx:1.27` | Pull a container image and scan its files and OS packages (`--platform linux/arm64` for another architecture) |
| `exfil scan -a example.com:22` | Grab and scan a TCP service banner (`-a` permits reaching the network; or `-a 10.0.0.0/28 --ports 22,80,443` to sweep a CIDR) |
| `exfil search [query]` | Query stored findings (by field or free text) |
| `exfil analyze` | Summarize the graph: counts, severities, where they cluster |
| `exfil report` | Render the full report (`--format text\|json\|markdown\|junit\|sarif\|pdf`, `--out FILE`) |
| `exfil dataset add <name> <ref>` | Add a rule/IOC dataset to the catalog |
| `exfil dataset update` | Re-fetch every dataset configured under `[[update]]` |
| `exfil dataset update osv://all` | Download OSV.dev vulnerability data so scans can match lockfiles and image packages offline (`osv://ubuntu` too for Ubuntu images) |
| `exfil train` | Learn where findings tend to be, from the scans already stored |
| `exfil scan --budget 20%` | Scan the most promising 20% first (also `30s`, `500mb`, a file count) |
| `exfil store clean` | Delete the findings store (keeps downloaded datasets) |

The [full command reference](https://rangertaha.github.io/exfil/guide/commands.html)
covers remote, process, network, correlation, and MCP commands. Run
`exfil <command> --help` for a command's own flags.

## Configuration

The first run writes a default TOML config to the user config directory
(e.g. `~/.config/exfil/config.toml`); `exfil config` shows the resolved path
and contents. Each plugin has its own `[plugins.<name>]` table:

```toml
store = ".exfil"

[plugins.scan]
# Replaces the built-in list of directories the walk never enters.
skip-dirs = ["node_modules", "target", "vendor", "dist"]

[plugins.regex]
datasets = []            # empty = built-in security ruleset

[plugins.ast]
languages = ["go", "python", "javascript", "rust"]
```

A scan reads gitignored files by default — a project's `.env` and `*.pem` are
usually both gitignored and exactly what you want scanned. `--respect-gitignore`
honours those rules for a run; build and vendor directories are skipped either
way, via `skip-dirs` above.

The findings store (default `.exfil/`, override with `--store`) is local to the
scanned project and removed by `exfil store clean`; downloaded datasets live in the
config directory and survive cleaning. See the
[Configuration guide](https://rangertaha.github.io/exfil/guide/configuration.html)
for details.

## Documentation

The full docs live at **<https://rangertaha.github.io/exfil/>**:

- [What exfil analyzes](https://rangertaha.github.io/exfil/guide/surfaces.html)
  and the full [feature list](https://rangertaha.github.io/exfil/guide/features.html)
- The [command reference](https://rangertaha.github.io/exfil/guide/commands.html)
  and [configuration](https://rangertaha.github.io/exfil/guide/configuration.html)
- The [architecture guide](https://rangertaha.github.io/exfil/architecture/) — a
  multi-page tour of how exfil is built, written for readers new to Rust

The docs are built with [mdBook](https://rust-lang.github.io/mdBook/) plus
[mdbook-mermaid](https://github.com/badboy/mdbook-mermaid) (for the diagrams),
from [`docs/`](docs/). To preview locally:

```sh
mdbook-mermaid install docs   # vendor the mermaid assets once
mdbook serve docs
```

## Development

```sh
cargo test --workspace                    # run all tests
cargo fmt --all && cargo clippy --workspace --all-targets  # lint
cargo llvm-cov --workspace                # coverage report
```

The code is deliberately documentation-heavy — each crate's docs include
*Rust notes* explaining the language idioms it uses, aimed at readers new to
Rust.

## License

[GNU General Public License v3.0 or later](LICENSE)




