# Introduction

exfil (*EXamine Files, Infrastructure & Libraries*) is an offline, plugin-based
DevSecOps engine. It scans your code, config, dependencies, hosts and sites for
security problems and saves every finding to a graph you can query. You catch
leaked secrets, vulnerable code and risky config before they ship. Nothing
leaves your machine.

![Targets are scanned, matched against rules, stored in SQLite and reported](diagrams/introduction-introduction.svg)

### What it scans

- Code: 17 languages via tree-sitter (dangerous calls and taint flow), plus secret and regex rules over any text
- Infrastructure and config: Dockerfiles, Kubernetes, Helm, Terraform and CloudFormation
- Dependencies: lockfiles for npm, Python, Rust, Go, Ruby, PHP, .NET, Java, Dart and Elixir
- Container images: from a registry, the local Docker, an OCI layout or a tarball, every layer and the OS packages
- Archives, disk images and databases: zip/jar/war/tar/gz, ISO and SQLite, unpacked and scanned in place
- Hosts: the local filesystem and running processes
- Remote sources: git history, published packages (`npm://`, `pypi://`, …), cloud buckets, FTP servers and Elasticsearch
- Web and network: crawled sites (rendered in headless Chrome, or through WebDriver with `--driver`) and TCP service banners

### What it finds and reports

- Findings: leaked credentials, vulnerable dependencies with the fixed
  version, misconfigurations, code-injection flows, supply-chain risks
  (malicious and typosquatted dependencies), licenses your policy rejects,
  malware signatures (YARA, ClamAV), IOCs (bad domains, IPs, hashes), PII and
  photo metadata.
- Stored as a graph: files, findings and rules linked in an embedded
  [SQLite](https://sqlite.org) database. It's a file next to your project, no
  server to run.
- Reports: query with `search`, render `text`/`json`/`markdown`/`junit`/`sarif`
  reports, write an SBOM, gate CI with `--fail-on`, or give AI agents the
  graph over MCP. CWE names come from the MITRE catalog, offline.

## Where to go next

- New here? Start with [Installation](guide/installation.md) and the
  [Quick Start](guide/quick-start.md).
- Day-to-day use: the [Commands](guide/commands.md) reference and
  [Configuration](guide/configuration.md).
- What it covers: [What exfil Analyzes](guide/surfaces.md), the full
  [Features](guide/features.md) list, how it
  [compares to other tools](guide/comparison.md) and its
  [benchmarks](guide/benchmarks.md).
- How it's built: the [Architecture Guide](architecture/README.md), a
  multi-page tour written for readers new to Rust.
