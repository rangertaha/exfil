# Introduction

exfil (*EXamine Files, Infrastructure & Libraries*) is an offline, plugin-based
DevSecOps engine. It scans your code, config, dependencies, hosts and sites for
security problems and saves every finding to a graph you can query. You catch
leaked secrets, vulnerable code and risky config before they ship. Nothing
leaves your machine.

```mermaid
flowchart LR
    T["Targets<br/>code · config · deps<br/>hosts · web"] --> S["Scan<br/>walk · parse · render"]
    S --> M["Match<br/>secrets · taint · IOCs<br/>YARA · PII · supply-chain"]
    M --> G[("Findings graph<br/>SQLite")]
    G --> R["Report<br/>search · reports<br/>MCP"]
```

### What it scans

- Code: 17 languages via tree-sitter (dangerous calls and taint flow), plus secret and regex rules over any text
- Infrastructure and config: Terraform/HCL, Dockerfiles, Kubernetes/YAML
- Dependencies: `package.json`, `requirements*.txt`, `Cargo.toml`
- Archives and container layers: zip/jar/war/tar/tar.gz/gz, unpacked and scanned in place
- Hosts: the local filesystem and running processes
- Web and network: crawled sites (rendered in headless Chrome, or through WebDriver with `--driver`) and TCP service banners

### What it finds and reports

- Findings: leaked credentials, code-injection flows, supply-chain risks
  (malicious and typosquatted dependencies), malware signatures (YARA, ClamAV),
  IOCs (bad domains, IPs, hashes) and PII.
- Stored as a graph: files, findings and rules linked in an embedded
  [SQLite](https://sqlite.org) database. It's a file next to your project, no
  server to run.
- Reports: query with `search`, render `text`/`json`/`markdown`/`junit`/`sarif`
  reports, gate CI with `--fail-on`, or give AI agents the graph over MCP.
  CWE names come from the MITRE catalog, offline.

## Where to go next

- New here? Start with [Installation](guide/installation.md) and the
  [Quick Start](guide/quick-start.md).
- Day-to-day use: the [Commands](guide/commands.md) reference and
  [Configuration](guide/configuration.md).
- What it covers: [What exfil Analyzes](guide/surfaces.md) and the full
  [Features](guide/features.md) list.
- How it's built: the [Architecture Guide](architecture/README.md), a
  multi-page tour written for readers new to Rust.
