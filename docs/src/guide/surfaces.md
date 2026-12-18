# What exfil Analyzes

Every surface goes through the same scanners and into the same findings graph.

## Analysis surfaces

- Source code: 17 languages parsed with tree-sitter (Python, JS/TS, C#, Rust,
  Go, C, C++, Java, Ruby, Dart, Bash, Lua, PowerShell, Swift, Kotlin, Groovy
  including `Jenkinsfile`s) for dangerous calls and taint flow, plus regex and
  secret scanning over any text file.
- Infrastructure code: Terraform/HCL, Dockerfiles, Kubernetes/YAML manifests
  and other config formats, scanned for hardcoded secrets and insecure
  directives.
- Operating systems: a local filesystem tree, walked and scanned in place. You
  can scan the local host's running processes too (`exfil scan processes`).
- Network services and web pages: TCP service banners (`exfil scan
  host:port`), a host/CIDR port sweep (`--ports`) and crawled web pages
  (`exfil scan https://...`, with `--driver` for JavaScript-rendered sites) go
  through the same scanners as a local file.
- Container images: `exfil scan image://REF` pulls straight from a registry and
  scans every layer's files and the image's OS packages. `docker-daemon://NAME`,
  `oci://PATH` and `docker-archive://PATH` scan an image you already have.
- Git history: `exfil scan git+https://URL` (or `git+file://PATH`) scans
  every file any commit ever held, so a deleted secret still turns up.
- Cloud storage and search: `exfil scan s3://BUCKET` (or `gs://`, `az://`)
  reads a public bucket, and `es+https://HOST` an Elasticsearch or OpenSearch
  cluster's documents. Both need `--active`.
- FTP: `exfil scan ftp://HOST/PATH` reads what an FTP server shares,
  anonymously unless you put a login in the URL. Needs `--active`.
- Published packages: `exfil scan npm://NAME` (or `pypi://`, `crates://`,
  `gem://`, `nuget://`, `maven://GROUP:ARTIFACT`, `go://MODULE`) downloads
  the package, checks its digest and scans it.
- Container and package artifacts: zip/jar/war/tar/tar.gz/gz archives (image
  layers and build outputs included) are unpacked into virtual files and
  scanned like any other file. Depth and size are capped against zip bombs.
- SQLite databases: `.db`/`.sqlite`/`.sqlite3` files (detected by magic header,
  not just extension) have every table's rows flattened into a virtual file, so
  the same scanners find secrets or PII in database content. Rows and tables
  are capped for oversize databases.
- Binary files: YARA and ClamAV still match raw binary content (compiled
  binaries, image layers, ...). The text scanners (regex, PII, IOC) skip
  binaries, since matching binary noise as text only gives garbage findings.
- Photos: EXIF metadata in JPEG, TIFF, HEIC, PNG, WebP and DNG files: GPS
  location, camera owner or photographer, and serial numbers.
- Infrastructure config: Dockerfiles and Kubernetes manifests, checked against
  built-in and configured Rego checks.
- Dependencies: lockfiles (`package-lock.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`,
  `requirements*.txt`, `Cargo.lock`, `go.mod`, `Gemfile.lock`,
  `composer.lock`, `packages.lock.json`, `packages.config`, `*.csproj`,
  `Directory.Packages.props`, `gradle.lockfile`, `pom.xml`, `build.gradle`,
  `libs.versions.toml`, `pubspec.lock`, `mix.lock`) are matched against a local OSV.dev index for known
  vulnerabilities (CVE/GHSA), with fix guidance. `package.json`,
  `requirements*.txt` and `Cargo.toml` manifests are also checked for
  known-malicious packages, typosquats and malicious install hooks.

## What it prevents

- Privacy and data leaks: regex and secret rules catch API keys, tokens,
  passwords in URLs and other credentials before they land in a commit, image
  or config. IOC and hash feeds flag known-bad content.
- OPSEC violations: hardcoded secrets, cleartext dependency sources and
  insecure infrastructure directives, in code and config alike.
- Vulnerable code shipping to production: tree-sitter AST analysis and taint
  tracking flag dangerous calls and attacker-controlled data flow. ClamAV/YARA
  signatures and supply-chain checks catch malicious artifacts and
  dependencies.

## Indicators it extracts

exfil pulls observables (indicators) out of every scanned file. Other checks
and enrichments use them:

| Indicator | What it captures | Used by |
|---|---|---|
| Email | Addresses in file content | Breach-corpus leak check; PII redaction |
| Domain | Hostnames | Network-IOC match (bad domains + subdomains); typosquat / brand impersonation; live DNS resolution (reserved/private); WHOIS newly-registered flag |
| IP | IPv4 addresses | Network-IOC match (bad IPs) |
| URL | `http`/`https`/`ftp` URLs | Network-IOC match (bad URLs) |
| Hash | md5 / sha1 / sha256 strings | Surfaced as observables for correlation and viewing |

## Rule types it uses

A rule has a `pattern`, and the pattern's scheme picks the engine. That way
datasets and feeds can ship regexes and IOCs side by side:

| Rule type | Pattern form | Engine · detects |
|---|---|---|
| Regex | `<regex>` | Regex scanner: leaked secrets, credentials, PII patterns |
| Domain IOC | `domain:<host>` | Network IOC: known-bad domains (matches subdomains too) |
| IP IOC | `ip:<addr>` | Network IOC: known-bad IPs |
| URL IOC | `url:<url>` | Network IOC: known-bad URLs |
| Hash IOC | `md5:` / `sha1:` / `sha256:<hex>` | Hash scanner: a file's own content hash |
| Breach email | `breach-email:<addr\|sha1>` | Leak checker: addresses in a breach corpus |

Some detectors don't use the `Rule` pattern. They have their own signatures or
logic:

- AST dangerous-call and taint (built-in sink list)
- supply-chain (dependency manifests)
- typosquat (protected brand list)
- ClamAV (`.hdb`/`.hsb`/`.ndb` signature files)
- YARA (`.yar` rules)
