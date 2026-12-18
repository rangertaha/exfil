# Exfil

[![Release](https://github.com/rangertaha/exfil/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/exfil/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/rangertaha/exfil?sort=semver)](https://github.com/rangertaha/exfil/releases/latest)
[![crates.io](https://img.shields.io/crates/v/exfil-cli)](https://crates.io/crates/exfil-cli)
[![Docs](https://img.shields.io/badge/docs-rangertaha.github.io%2Fexfil-blue)](https://rangertaha.github.io/exfil/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Exfil (EXamine Files, Infrastructure & Libraries) is an offline static analysis
tool for finding security issues in code, config, dependencies, containers and hosts.
Findings are saved to a local graph database that you can search from the CLI or over MCP.
Nothing leaves your machine.

It finds:

* Leaked secrets and credentials
* Vulnerable dependencies (CVE/GHSA from a local OSV.dev copy) with the fixed version
* Code injection flows in 17 languages using tree-sitter
* Malicious and typosquatted packages
* Malware signatures (YARA and ClamAV) and IOCs (domains, IPs, hashes)
* PII and photo metadata (EXIF GPS, owner, serial numbers)
* Misconfigurations in Dockerfiles, Kubernetes, Terraform, Helm and CloudFormation (Rego checks)
* Licenses your policy rejects, and an SBOM (CycloneDX or SPDX) of what's installed

It scans:

* Source code and any text file
* Lockfiles for npm, Python, Rust, Go, Ruby, PHP, .NET, Java, Dart and Elixir
* Container images, pulled straight from the registry without Docker (every layer and the OS packages)
* Archives (zip, jar, war, tar, tar.gz, gz), ISO disk images and SQLite databases
* The local filesystem and running processes
* Git history, published packages, cloud buckets, FTP servers and Elasticsearch
* Websites (rendered in headless Chrome, or plain HTTP with `--static`) and TCP service banners

Docs: https://rangertaha.github.io/exfil/

How it compares to Trivy, Snyk and others: [comparison](docs/src/guide/comparison.md) and [benchmarks](docs/src/guide/benchmarks.md)

## Requirements

* [Rust](https://www.rust-lang.org/tools/install) to build from source

Exfil builds to a single binary on Linux, macOS and Windows.

## Installation

Download a [release](https://github.com/rangertaha/exfil/releases) for Linux,
macOS or Windows. From 0.0.4 on there are also `.deb` and `.rpm` packages and
a container image, `ghcr.io/rangertaha/exfil`. The
[installation guide](https://rangertaha.github.io/exfil/guide/installation.html)
has the details and how to verify a download.

Or install from crates.io

```sh
cargo install exfil-cli
```

Or onto your PATH from a source checkout

```sh
cargo install --path crates/exfil-cli
```

Or just build it, the binary ends up in `target/release/exfil`

```sh
cargo build --release
```

## Usage

Scan the current directory

```sh
exfil scan
```

Search the findings

```sh
exfil search                      # everything
exfil search severity=critical    # by field: rule, cwe, severity, path
exfil search aws                  # free text against rule names
```

Example output

```text
./.env:1:26 CRIT [aws-access-key-id] export AWS_ACCESS_KEY_ID=AKIA••••••••••••CDEF
./src/config.toml:1:7 HIGH [password-in-url] db = "post••••••••••••ternal/prod"
scanned 3 files (0 unchanged): 2 new matches, 0 unreadable
```

Secrets are masked so the findings store and reports don't become a copy of them.
Use `--show-secrets` when you need the value to revoke it.

Other commands

```sh
exfil scan processes                 # running processes on this host
exfil scan image://nginx:1.27        # a container image (--platform linux/arm64 for other archs)
exfil scan -a example.com:22         # a TCP banner (-a allows network access)
exfil scan --budget 20%              # scan the most likely 20% first (also 30s, 500mb or a file count)
exfil dataset update osv://all       # download OSV data for offline dependency matching
exfil analyze                        # counts, severities and where findings cluster
exfil report --format sarif          # text, json, markdown, junit, sarif or pdf
exfil train                          # learn where findings show up from past scans
exfil store clean                    # delete the findings store (keeps datasets)
```

Run `exfil <command> --help` for each command's flags, or see the
[command reference](https://rangertaha.github.io/exfil/guide/commands.html).

## Configuration

The first run writes a default config to `~/.config/exfil/config.toml`.
`exfil config` shows the path and what's in it. Each plugin has its own table.

```toml
store = ".exfil"

[plugins.scan]
skip-dirs = ["node_modules", "target", "vendor", "dist"]

[plugins.regex]
datasets = []            # empty uses the built-in ruleset

[plugins.ast]
languages = ["go", "python", "javascript", "rust"]
```

Gitignored files are scanned by default since that's usually where `.env` and `*.pem`
files are. Use `--respect-gitignore` to skip them.

The findings store (`.exfil/` by default, or `--store`) lives in the scanned project.
Downloaded datasets are kept in the config directory. See the
[configuration guide](https://rangertaha.github.io/exfil/guide/configuration.html).

## Development

```sh
cargo test --workspace
cargo fmt --all && cargo clippy --workspace --all-targets
cargo llvm-cov --workspace
```

The docs are built with [mdBook](https://rust-lang.github.io/mdBook/) from `docs/`

```sh
mdbook serve docs
```

Diagrams are Mermaid sources in `docs/diagrams/`, rendered to SVG with Node.
After editing one, render it and commit the SVG with it

```sh
docs/diagrams/render.sh
```

## License

[GPL v3.0 or later](LICENSE)
