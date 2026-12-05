# What exfil Analyzes

exfil covers the whole delivery surface, and every surface flows through the
same scanners and into the same findings graph.

## Analysis surfaces

- **Source code** — 17 languages parsed with tree-sitter (Python, JS/TS, C#,
  Rust, Go, C, C++, Java, Ruby, Dart, Bash, Lua, PowerShell, Swift, Kotlin,
  Groovy including `Jenkinsfile`s) for dangerous calls and taint flow, plus
  regex/secret scanning over any text file.
- **Infrastructure code** — Terraform/HCL, Dockerfiles, Kubernetes/YAML
  manifests, and other config formats scanned for hardcoded secrets and
  insecure directives.
- **Operating systems** — a local filesystem tree walked and scanned in place;
  the local host's running processes can be scanned too (`exfil scan
  processes`).
- **Network services & web pages** — TCP service banners (`exfil scan
  host:port`), a host/CIDR port sweep (`--ports`), and crawled web pages
  (`exfil scan https://...`, with `--driver` for JavaScript-rendered sites) all
  flow through the same scanners as a local file.
- **Container images** — `exfil scan image://REF` pulls straight from a
  registry; every layer's files and the image's OS packages are scanned.
- **Container & package artifacts** — zip/jar/war/tar/tar.gz/gz archives (image
  layers and build outputs included) are unpacked into virtual files that flow
  through the same scanners, depth- and size-capped against bombs.
- **SQLite databases** — `.db`/`.sqlite`/`.sqlite3` files (sniffed by magic
  header, not just extension) have every table's rows flattened into a
  virtual file so the same scanners can find secrets or PII sitting in
  database content, row/table-count capped against oversize databases.
- **Binary files** — YARA and ClamAV signature matching still runs on raw
  binary content (compiled binaries, image layers, …); text-oriented scanners
  (regex, PII, IOC) skip it, since matching binary noise as text would just
  produce garbage findings.
- **Photos** — EXIF metadata in JPEG, TIFF, HEIC, PNG, WebP and DNG files:
  GPS location, camera owner or photographer, and serial numbers.
- **Infrastructure config** — Dockerfiles and Kubernetes manifests, against
  built-in and configured Rego checks.
- **Dependencies** — lockfiles (`package-lock.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`,
  `requirements*.txt`, `Cargo.lock`, `go.mod`, `Gemfile.lock`,
  `composer.lock`) matched against a local OSV.dev index for known
  vulnerabilities (CVE/GHSA) with fix guidance; `package.json`,
  `requirements*.txt` and `Cargo.toml` manifests also checked for
  known-malicious packages, typosquats, and malicious install hooks.

## What it prevents

- **Privacy & data leaks** — regex/secret rules catch API keys, tokens,
  passwords-in-URLs, and other credentials before they land in a commit,
  image, or config; IOC/hash feeds flag known-bad content.
- **OPSEC violations** — hardcoded secrets, cleartext dependency sources, and
  insecure infrastructure directives are surfaced where they hide, in code and
  config alike.
- **Vulnerable code shipping to production** — tree-sitter AST analysis and
  taint tracking flag dangerous calls and attacker-controlled data flow, while
  ClamAV/YARA signatures and supply-chain checks catch malicious artifacts and
  dependencies.

## Indicators it extracts

Every scanned file is mined for **observables** — the indicators that other
checks and enrichments act on:

| Indicator | What it captures | Used by |
|---|---|---|
| **Email** | Addresses in file content | Breach-corpus leak check; PII redaction |
| **Domain** | Hostnames | Network-IOC match (bad domains + subdomains); typosquat / brand impersonation; live DNS resolution (reserved/private); WHOIS newly-registered flag |
| **IP** | IPv4 addresses | Network-IOC match (bad IPs) |
| **URL** | `http`/`https`/`ftp` URLs | Network-IOC match (bad URLs) |
| **Hash** | md5 / sha1 / sha256 strings | Surfaced as observables for correlation and viewing |

## Rule types it uses

A **rule** has a `pattern` whose scheme selects the engine — so datasets and
feeds can ship regexes and IOCs side by side:

| Rule type | Pattern form | Engine · detects |
|---|---|---|
| **Regex** | `<regex>` | Regex scanner — leaked secrets, credentials, PII patterns |
| **Domain IOC** | `domain:<host>` | Network IOC — known-bad domains (matches subdomains too) |
| **IP IOC** | `ip:<addr>` | Network IOC — known-bad IPs |
| **URL IOC** | `url:<url>` | Network IOC — known-bad URLs |
| **Hash IOC** | `md5:` / `sha1:` / `sha256:<hex>` | Hash scanner — a file's own content hash |
| **Breach email** | `breach-email:<addr\|sha1>` | Leak checker — addresses in a breach corpus |

Some detectors don't use the `Rule` pattern — they carry their own signatures or
logic and complement the pattern rules: **AST dangerous-call + taint** (built-in
sink list), **supply-chain** (dependency manifests), **typosquat** (protected
brand list), **ClamAV** (`.hdb`/`.hsb`/`.ndb` signature files), and **YARA**
(`.yar` rules).
