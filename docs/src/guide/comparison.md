# Compared to Other Tools

How exfil lines up against the scanners people usually reach for. The other
tools change often, so check their own docs before relying on a detail here.
This page was last checked in December 2026. It's a list of features, not a
measurement. For speed and findings on the same targets, see
[Benchmarks](benchmarks.md).

`Y` has it, `P` has part of it, `N` doesn't.

## Trivy and Snyk

| | exfil | Trivy | Snyk |
|---|---|---|---|
| Vulnerable dependencies from lockfiles | Y | Y | Y |
| OS packages in container images | P | Y | Y |
| Pull images from a registry, Docker, OCI layout or a tarball | Y | Y | Y |
| Misconfigurations: Dockerfile, Kubernetes, Terraform, Helm, CloudFormation | P | Y | Y |
| Secrets in files, archives and image layers | Y | Y | P |
| Secrets in git history | Y | N | N |
| Licenses | P | Y | Y |
| Write an SBOM (CycloneDX, SPDX) | Y | Y | Y |
| Scan an existing SBOM, VEX | N | Y | P |
| Code analysis (SAST) | P | N | Y |
| Live Kubernetes cluster | N | Y | Y |
| Malware: YARA, ClamAV, IOCs, known-malicious packages | Y | N | P |
| Works offline after one download | Y | Y | N |
| Fix pull requests, IDE plugins | N | N | Y |
| SARIF, a GitHub Action, pre-commit | Y | Y | Y |

Where exfil falls short:

- OS packages: Debian, Ubuntu, Alpine, Red Hat, Rocky and AlmaLinux. No
  SUSE, Amazon Linux or Wolfi yet. Unfixed Red Hat CVEs
  ([#42](https://github.com/rangertaha/exfil/issues/42)) and Debian `TEMP-`
  entries ([#43](https://github.com/rangertaha/exfil/issues/43)) are missing.
- Installed packages: exfil reads lockfiles and OS package databases, not the
  metadata of packages installed in `node_modules` or Python's
  `site-packages`, so it misses those in an image.
- Misconfigurations: a few built-in checks per format. Trivy's own Dockerfile
  and Kubernetes checks load and run unchanged, but its Terraform and
  CloudFormation checks need its Go cloud model
  ([#62](https://github.com/rangertaha/exfil/issues/62)). Terraform variables
  aren't followed across files or modules.
- Licenses: from npm, Composer, Alpine and RPM metadata only
  ([#39](https://github.com/rangertaha/exfil/issues/39)).
- Code analysis: dangerous calls and taint within one file. No cross-function
  or cross-file taint ([#73](https://github.com/rangertaha/exfil/issues/73)),
  and no rule language of your own
  ([#64](https://github.com/rangertaha/exfil/issues/64)).
- Kubernetes: manifests and Helm charts, not a running cluster
  ([#55](https://github.com/rangertaha/exfil/issues/55)).
- exfil doesn't change your code. A dependency finding gives the fixed version
  and the upgrade command, and you run it.

## Single-purpose tools

| Tool | What it does that exfil doesn't |
|---|---|
| Grype and Syft | Scan an existing SBOM, read VEX, more distros |
| OSV-Scanner | Call-graph reachability for Go and Rust, guided upgrades |
| Semgrep, CodeQL | Rules you write yourself, cross-file taint (Semgrep's in its paid tier) |
| TruffleHog | Checks whether a found secret still works ([#72](https://github.com/rangertaha/exfil/issues/72)) |
| Checkov, KICS | Many more IaC checks, ARM and Bicep, CI pipeline files |
| kube-bench, kubescape | CIS benchmarks and audits of a live cluster |
| Nuclei | Active probes from templates ([#64](https://github.com/rangertaha/exfil/issues/64)) |
| Loki, capa | Host IOC sweeps, binary capability detection |

## Only in exfil

- One binary that covers dependencies, images, secrets, misconfigurations and
  malware, with no service behind it
- Findings in a SQLite graph you can query from the CLI or over
  [MCP](commands.md#mcp)
- Archives, ISO and disk images, and SQLite databases opened and scanned like
  plain files
- PII, photo and document metadata (EXIF GPS, owners, serial numbers)
- Websites rendered in headless Chrome, TCP banners, FTP servers, cloud
  buckets, Elasticsearch and published packages (`npm://`, `pypi://`, ...)
- Ranked scans that look where findings are likely first, with a time or size
  budget
- CISA KEV and FIRST EPSS on every vulnerability finding
