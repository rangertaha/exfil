# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- RHEL, Rocky and Alma images show CVEs Red Hat hasn't fixed yet ("affected",
  "fix deferred", "will not fix"), from Red Hat's VEX files. `exfil init`
  installs them, `exfil dataset update redhat://vex` refreshes them, and
  `--ignore-unfixed` hides them.
- Debian images show CVEs Debian hasn't fixed yet and `TEMP-` issues that
  have no CVE yet, from Debian's security tracker. `exfil init` installs it,
  and `exfil dataset update debian://tracker` refreshes it.
- `exfil dataset update versions://nuget` looks up what nuget.org lists for
  `.csproj` floating versions (`1.0.*`) and ranges (`(1.0,2.0)`) that scans
  couldn't check, and later scans resolve them the way a restore would,
  offline, and check that version.
- `exfil dataset update licenses://deps.dev` looks up licenses on deps.dev
  for the packages scans recorded, so license checks and `exfil sbom` cover
  Cargo, Go, Python, Ruby, Maven and NuGet lockfiles. Scans stay offline.
- Scans record every package a lockfile or OS package database lists, not
  only the vulnerable ones.
- JSON report findings have a `category`, and findings about a package have
  `package` (name, version and purl) and `advisory` (id and fixed version),
  so you don't have to read them out of the snippet.
- A container image, `ghcr.io/rangertaha/exfil`, for linux/amd64 and
  linux/arm64, signed with cosign and with build provenance. Releases also
  have `.deb` and `.rpm` packages for x86_64 and ARM64.
- Each release moves a `v0` tag, so you can use the GitHub Action as
  `rangertaha/exfil@v0` instead of `@main`.
- Releases are signed with cosign (keyless) and carry SLSA build provenance
  and a CycloneDX and SPDX SBOM. The installation guide says how to verify a
  download.
- `exfil scan ftp://HOST/PATH` reads the files on an FTP server, as
  `anonymous` unless the URL has a login. Needs `--active`.
- `[plugins.cloud] credentials = true` reads `s3://`, `gs://` and `az://`
  buckets with your own credentials: AWS SigV4 from the usual `AWS_*`
  variables or `~/.aws/credentials`, a Google access token, or an Azure SAS
  token, account key or `az` login.

### Changed

- Misconfiguration findings in Kubernetes manifests and CloudFormation
  templates point at the object they're about, such as the container that
  runs privileged, instead of the top of the document. Trivy's checks get the
  same `__defsec_metadata` lines they get from Trivy.

### Fixed

- `exfil dataset update` exits with 1 when an update fails, instead of 0.
- A baselined private key no longer hides a different key added to the same
  file later, and short secrets no longer stand in for each other. Baselines
  remember a hash of the matched value, the whole key for a PEM block,
  instead of the masked value.
- FTP: a transfer that fails part way no longer leaves the session one reply
  behind, which made every later file and directory fail silently. The walk
  stops at 10,000 directories, says how many directories couldn't be listed,
  and `ftp://[::1]/` connects.
- Buckets: an S3 bucket's own region is used for signing, not `AWS_REGION`,
  and a redirect is an error instead of an empty listing. Bucket names with a
  dot work. A listing that repeats its page token stops.
- License checks read the licenses npm and Composer lockfiles record for git
  and branch dependencies again, and skip lockfiles that came with installed
  packages, as the vulnerability checks do. Go's module cache, Cargo's
  registry and installed gems count as installed packages too.
- A CloudFormation resource whose name the line search misses gets its line
  instead of the top of the template.
- `exfil store export` includes the links from lockfiles to their packages.
- A rescan of a bucket, FTP server, git repository or package replaces what
  an earlier scan stored for changed files and drops files that are gone,
  so `--fail-on` doesn't keep failing on a secret that was removed. A
  partial listing (a crawl, a capped bucket) drops nothing.
- A file that became a directory or a symlink no longer keeps its old
  findings.
- Alpine versions with a part that starts with zero (`1.05` against `1.1`)
  order the way apk does, so a vulnerable package isn't taken as fixed.
- Aliased dependencies in npm v1 lockfiles (`npm:string-width@4.2.3`) are
  checked as the real package.
- When an advisory's ranges overlap, the fix recommended is the highest one,
  which is outside all of them.
- Tar entries of the contiguous and sparse types are read, and sparse files
  in image layers come out with their holes, not the bytes after them. A
  directory that replaces a file in a later layer deletes it.
- In an image, when a layer writes a path twice, the copy it leaves is the
  one scanned.
- An ISO's primary tree is read as well as its Joliet tree, so a decoy
  Joliet tree can't hide files.
- SARIF URIs for files in buckets, repositories and packages encode `%` and
  `?` in the file name, and JUnit reports leave out characters XML forbids.
- An MCP tool that hits a bug returns an error for that call instead of
  ending the server, and `npm://é` and other names starting with a
  multibyte character are refused instead of crashing.
- ClamAV SHA-1 hash lines (`hash:size:name:flevel`) are hash signatures. One
  with a functionality level was read as a one-byte body signature that
  matched almost every file. `.ndb` signatures keep to their file type and
  absolute offset, and ones exfil can't place are skipped.
- Typosquats are checked per registry, with names compared the way the
  registry compares them, so `Django` in `requirements.txt` and npm's
  `request` aren't flagged.
- Domain typosquat and WHOIS checks use the public suffix list, so
  `www.google.co.uk` is Google's and a subdomain's registration date is its
  domain's. WHOIS over MCP looks each domain up once and says how many
  lookups failed.
- Private, link-local and IPv4-mapped IPv6 addresses, and `100.64.0.0/10`,
  count as internal in the DNS check.
- An email address in a URL's path or query is reported. An all-zero card
  number isn't.
- Ruby's `params` and `gets` are taint sources.
- YARA feeds are kept whole per file, so a rule keeps its `import`s and a
  comment mentioning a rule isn't taken for one. CSV feeds read quoted fields,
  and a pattern with the delimiter in it stays whole. MISP composite
  attributes are split, and `link` and `uri` are left out. Revoked and expired
  STIX indicators are skipped.
- Two datasets with the same rule at different severities each keep their
  own.
- Elasticsearch and TAXII logins in the URL are percent-decoded before they're
  sent.
- A plain crawl stops at 256 MiB of pages, and `--driver` crawls keep to
  `[plugins.web] delay-ms`.
- The license cache is saved every 200 lookups. FTP downloads stop after 10
  minutes, and a reply line that's too long or late drops the session
  instead of leaving it out of step.
- The GitHub Action installs the exfil release it came from, not the latest
  one, so a workflow on `@v0` won't get a 1.x binary when 1.0 comes out.
- Lockfiles that ship inside installed packages (`node_modules/psl/yarn.lock`,
  `npm/docs/package-lock.json`) are no longer read as the project's own. In a
  Node.js image they made up most of the vulnerability findings, for packages
  that weren't installed.
- A Ctrl-C during a rendered crawl could still leave Chrome's temporary
  profile behind when a Chrome helper process outlived the browser and
  wrote to it. On Linux those helpers are now ended too, and the profile is
  only taken as removed once it stays gone.
- A baseline no longer loses a finding when you scan with `--show-secrets`
  or edit elsewhere on its line. Findings carry a `key`, a hash of the
  matched value, and baselines store that. Baselines written before still work.

### Security

- `[plugins.web]` cookies and headers go only to the crawl's starting origin
  (scheme, host and port), never to another host after a redirect, to the
  same host over http or another port, or to a host a redirect sends them
  to.
- A finding's snippet masks the other secrets on its line, an install hook's
  script and a log line have tokens and passwords masked, and quoted text is
  held to the snippet length.
- Feed downloads are capped on what they unpack to, not just what they
  download, so a small gzip can't inflate to gigabytes.
- Scanning a git repository no longer runs programs its config names, such
  as a `gpg.program` with `log.showSignature`. Every repository is read from
  a fresh clone, which has a config of its own.
- A nested archive past the depth limit is no longer decompressed and thrown
  away, which a crafted archive could use to burn CPU. A SQLite value can't
  exceed the per-table limit (a generated column could build a gigabyte from
  a tiny file), and a compressed local image archive is held to the image
  size limit.
- `.exfilignore` and `.exfil-baseline.json` are only read up to where the
  scan started (or the repository root), so a file someone else left in a
  parent directory like `/tmp` can't hide your findings.
- A bucket key with `.` or `..` in it is skipped. URL parsing resolved it, so
  a listed key could read an object from another bucket with your
  credentials.
- An Azure SAS token no longer appears in bucket errors.
- wasmtime 48.0.12 (through yara-x) for RUSTSEC-2026-0691 and two other
  Wasmtime advisories.

## [0.0.3] - 2026-12-14

### Fixed

- All crates reach crates.io: 0.0.2 published only half of them before
  crates.io's limit on new crates stopped it. The release now skips versions
  already published and waits out the limit.

## [0.0.2] - 2026-12-13

### Added

- The crates are published to crates.io, so `cargo install exfil-cli` works.
- `--timings` shows scan and store time separately and files per second, and
  `--timings-json FILE` writes the same as JSON.
- An accuracy regression corpus in the test suite: files with known answers,
  scored for precision and recall on every CI run.
- A rules reference in the docs with what each finding means and how to fix
  it. SARIF reports link each rule to it (`helpUri`), so code scanning
  alerts do too.
- A versioning and stability policy (docs: Versioning and Stability), and
  `report_version` in the JSON report.
- Fuzzy hashing: `tlsh:T1…` IOCs match files within TLSH distance 30, and
  plain indicator feeds recognize TLSH digests.
- Photo and document metadata now reads XMP too, in images and PDFs: author
  names, GPS, serials, and two new info-level rules for the editing software
  (`xmp-editing-software`) and document IDs (`xmp-document-id`).
- Dart and Flutter (`pubspec.lock`) and Erlang/Elixir (`mix.lock`) are
  matched against OSV's Pub and Hex advisories. `osv://all` now downloads
  both. Packages from a private pub host or Hex organization are skipped.
- NuGet references with an inclusive range (`[1.0,2.0)`, `[1.0,)`, `[1.0]`)
  are matched at the lower bound, the version NuGet restores. Floating and
  exclusive ranges are still listed as unparsed.
- Java: `pom.xml` `${property}` versions resolve from `<properties>` and the
  project or parent version, missing versions come from the same file's
  `<dependencyManagement>`, and a managed dependency is counted once. Gradle
  version catalogs (`libs.versions.toml`) are read, and build scripts fill
  `$var` versions from the file's own assignments and read the
  `group: …, name: …, version: …` form.
- `exfil watch` rescans a directory on an interval, optionally refreshing
  datasets first, and prints only new findings. `--fail-on` exits 2 on a new
  one, and `--once` runs a single round for cron or a systemd timer.
- A GitHub Action (`uses: rangertaha/exfil@main`) that installs exfil, scans,
  uploads SARIF to code scanning and applies `--fail-on`, and a pre-commit
  hook. The CI guide documents the exit codes.
- `exfil sbom` writes a CycloneDX or SPDX SBOM of the packages in a
  directory's lockfiles and OS package databases.
- Reports record what produced them: the exfil version, the ruleset
  fingerprint, and each dataset's version and download time (JSON
  `provenance`, SARIF `tool.extensions`, and a `data:` line in text).
- Suppressions: inline `exfil:ignore` comments, a `.exfilignore` file, and
  `exfil baseline` to hide what a scan already found. Reports and
  `--fail-on` leave suppressed findings out, JSON lists them with the reason,
  and SARIF marks them suppressed.
- `exfil man <dir>` writes man pages. Release archives now include them and
  the shell completions.
- `CODE_OF_CONDUCT.md`, `CODEOWNERS`, and issue and pull request templates.
- Project hygiene: `SECURITY.md` (private vulnerability disclosure),
  `CONTRIBUTING.md`, Dependabot config, and a `cargo-deny` gate in CI
  (`deny.toml`) for licenses, bans, sources and RustSec advisories.
- Photo metadata scanning: EXIF GPS location, camera owner or photographer,
  and camera or lens serial numbers in JPEG, TIFF, HEIC, PNG, WebP and DNG
  files (`exif-gps-location`, `exif-camera-owner`, `exif-device-serial`).
- Misconfiguration scanning with Rego (regorus, in-process) for Dockerfiles and
  Kubernetes manifests. Nine built-in checks (`misconfig:DS-0001`…`KSV-0023`).
  Inputs are Trivy-compatible, so Trivy's own checks and custom Trivy policies
  run from `[plugins.rego] policies` (files or directories of `.rego`).
- Rego scanning of CloudFormation templates (YAML or JSON,
  `.yaml`/`.yml`/`.json`/`.template`, detected by content). A template is read
  as the template object (`input.Resources.<id>`). Intrinsic functions are
  resolved where the template knows the answer: `!Ref` to a parameter's
  `Default`, `!FindInMap` through `Mappings`, and the parameter parts of `!Sub`,
  so a dangerous default is caught. Anything the template doesn't determine (a
  parameter with no default, a resource reference, a cross-stack import) stays
  unresolved text, so a literal check doesn't fire on an unknown. Six built-in
  AWS checks (`misconfig:CF-0001`…`CF-0006`): public S3 ACL, S3 public-access
  block open, SSH/RDP open to the internet, unencrypted EBS/EFS/RDS, public
  RDS, and wildcard IAM. Custom CloudFormation checks run from `[plugins.rego]
  policies`. Trivy's own CloudFormation checks read its Go cloud model and
  don't run here.
- Rego scanning of Terraform (`.tf`) files and Helm charts. Terraform is read
  the way conftest reads it (`input.resource.<type>.<name>`), with eight
  built-in checks (`misconfig:TF-0001`…`TF-0008`) for AWS, Google Cloud and
  Azure: public buckets and storage, SSH/RDP open to the internet, unencrypted
  storage, public databases and wildcard IAM. Custom Terraform checks run from
  `[plugins.rego] policies` too. Helm charts are rendered with `helm template`
  (when `helm` is on `PATH`) and checked as the Kubernetes manifests they
  produce. Without `helm`, a chart is reported as unchecked.

- `exfil dataset snapshot <file>` saves the catalog (rules, OSV, KEV, EPSS)
  to a `.tar.gz` with a manifest, and `exfil dataset restore <file> [dir]`
  unpacks it. The global `--catalog <dir>` flag scans against it, so a scan
  can be rerun on the same data.

- rpm's BerkeleyDB `Packages` (RHEL and CentOS 7 and 8, Amazon Linux 2)
  and NDB `Packages.db` (SUSE) databases are read, so those images get OS
  package findings and SBOM entries instead of an unchecked note. CentOS
  Linux is checked against Red Hat's advisories for the same release, and
  fixes on release 7 and older say `yum update`.
- A starter path model ranks `--ranked` and `--budget` scans on a fresh
  install, until `exfil train` fits one to your own scans.
- Logged-in crawls: `[plugins.web] cookies` and `headers` are sent to the
  crawled site and nowhere else. Headless Chrome gets the cookies, scoped to
  the site; the headers go with the plain crawl only.
- Crawls also visit the pages a site's `sitemap.xml` lists (and any
  `Sitemap:` in `robots.txt`, one sitemap index deep), and
  `[plugins.web] delay-ms` spaces requests out. Both apply to plain and
  rendered crawls.
- New dataset references: `trivy://checks` installs Trivy's Rego checks,
  which scans then load; `sigbase://yara` imports Neo23x0's signature-base
  YARA rules; `abusech://feodo` imports the Feodo Tracker botnet C2 list.
- YARA rules that don't compile are skipped and listed, instead of failing
  the scan, and LOKI's `filename`, `filepath` and `extension` variables are
  set for each file.
- Packaged Helm charts (`web-1.0.0.tgz`), on disk or inside another
  archive, are rendered with `helm template` and checked, reported against
  `web-1.0.0.tgz!web/templates/<file>`. Their raw templates aren't checked
  again as YAML.
- `--timings` and `--timings-json` show the time spent fetching a remote
  target's source apart from scanning it, and peak memory on Linux.
- `exfil sbom` takes an image too: `image://REF`, `oci://PATH`,
  `docker-archive://PATH` or `docker-daemon://NAME`, with `--platform`.
- License checks: set `[plugins.license] deny` and/or `allow` and scans
  report `license-denied` and `license-not-allowed` for packages in
  `package-lock.json`, `composer.lock`, Alpine and RPM databases and Debian
  `copyright` files. `OR` in an expression counts as a choice. `exfil sbom`
  includes the same licenses (CycloneDX `licenses`, SPDX `licenseDeclared`).
- `exfil scan s3://BUCKET`, `gs://BUCKET` and `az://ACCOUNT/CONTAINER` read a
  public bucket's objects (anonymously, so it shows what the world sees),
  and `es+http://HOST` / `es+https://HOST` read an Elasticsearch or
  OpenSearch cluster's documents with the scroll API. Both need `--active`.
- `exfil scan git+https://URL`, `git+ssh://URL` and `git+file://PATH` scan a
  git repository's history: every file at HEAD, and every other version any
  commit on a branch or tag held, at the commit that added it. Findings that
  are only in history say so, and old lockfiles aren't matched against
  vulnerabilities.
- `exfil scan npm://NAME[@VERSION]`, `pypi://NAME[==VERSION]` and
  `crates://NAME[@VERSION]` download a published package, check it against
  the digest the registry publishes, and scan its files. Scoped npm names
  work (`npm://@babel/core`). PyPI takes the source distribution when there
  is one.
- `gem://`, `nuget://`, `maven://GROUP:ARTIFACT` and `go://MODULE` package
  targets. Maven jars are checked against the strongest checksum file
  Central publishes, NuGet packages against the catalog's SHA-512, and Go
  module zips against the Go checksum database.
- `exfil scan oci://PATH` and `docker-archive://PATH` scan an image saved
  to disk (an OCI layout or a `docker save` archive, as a directory or a
  tar), and `docker-daemon://NAME`, `podman://NAME` and `containerd://NAME`
  scan one from a local image store. They're
  passive and read layers into the same cache as `image://`.

### Changed

- Scans write results to the store 256 files per transaction instead of
  one, which cuts store time by about a fifth.
- The MCP tests no longer read or write the user's real catalog.
- **Breaking:** the store now uses SQLite (through SeaORM) instead of
  SurrealDB, whose Business Source License isn't an open-source license.
  Findings go in `findings.db` under the store directory and the catalog in
  `catalog.db`. Stores from older versions aren't read: rescan, and run
  `exfil dataset update` to rebuild the catalog. Datasets, feeds, plugin
  settings and path models you added yourself need adding again. Several
  processes can share one store. `[database] endpoint` takes
  `sqlite://<dir>` or `mem://`.
- `rusqlite` is back on 0.43 so it shares one bundled SQLite (3.54.1) with
  SeaORM.
- Dependency updates: `base64` 0.23, `gethostname` 1.1, `inquire` 0.9,
  `jsonschema` 0.65, `md-5` 0.11, `roxmltree` 0.21, `tree-sitter` 0.26 (with
  the C# 0.24 and Go 0.25 grammars), compatible updates to `clap`, `ignore`,
  `schemars` and others, and newer GitHub Actions in CI.

### Fixed

- A Ctrl-C while headless Chrome was still starting could leave its
  temporary profile behind. The launch is now dropped at once and the
  profile removed.
- `exfil baseline` found nothing when the scan and the baseline spelled the
  directory differently (`src` against `.`, `./src` against `src`), and then
  wrote an empty baseline over the old one. Paths are compared in absolute
  form, and a baseline that would come out empty isn't written.
- A `!pattern` in a closer `.exfilignore`, or `rule !pattern`, now keeps a
  file a pattern further up hides. A pattern with a space in it no longer
  reads as a rule name, and each pattern gets only its own comment as the
  reason.
- `exfil:ignored` and similar words no longer count as a marker that hides
  every rule, and `exfil:ignore [rule]` with a space limits to that rule.
- Findings from URLs and images no longer pick up the `.exfilignore` of the
  directory you ran exfil in.
- SARIF keeps URLs and Windows drive paths absolute (`file:///C:/…`)
  instead of turning them into relative paths.
- A non-breaking space before an email crashed the PII scanner for that
  file.
- An IBAN followed by a word (`… 1332 EUR`) wasn't reported.
- A literal `subprocess.run([...])` hid a non-literal one on the same line.
- Zip and tar expansion kept inflating entries after the total cap was hit,
  and an ISO whose records all point at one large extent could use many
  times its size in memory.
- Maven `LATEST`/`RELEASE` and Gradle `+`, `1.+` and `latest.release` were
  matched as real (very old) versions. They're reported as unresolved now.
  Gradle's `@jar` and `!!` suffixes are stripped, and `g:a:v:classifier`
  is read.
- NuGet `1.0.0-*` was read as a prerelease of 1.0.0.
- "Fixed in" could name the fix of a later affected range when the current
  one ends with `last_affected`.
- Changing or deleting an archive dropped the findings of an identical
  archive in another tree scanned into the same store.
- `--every` with a huge value overflowed. Purl versions keep `:` (dpkg
  epochs) unencoded, as the purl spec says.
- Breach-corpus findings carried the email address in the clear.
- Suppressions find each file where the scan that stored it ran, so
  `exfil search`, reports and the MCP server see the same `.exfilignore`
  files and baselines from any directory. Findings scanned on another host
  skip local suppression files.
- Everything expanded out of one file, at any depth of nesting, now shares
  a 1 GiB budget. A zip of small zips could multiply the per-archive cap.
- Line numbers for `pubspec.lock` packages and version catalog libraries
  could point at an earlier entry with the same name.
- RPM epochs go in a purl `epoch` qualifier.
- The MCP server and scans could overflow the stack on Windows, whose main
  thread gets 1 MiB. exfil now runs on a thread with a 16 MiB stack.
- Editing a Rego policy now makes the next scan re-read files it applies to;
  policies weren't part of the ruleset fingerprint.
- SARIF runs say `columnKind: unicodeCodePoints`. Columns count
  characters, and SARIF's default is UTF-16 code units.
- AWS's documentation keys (`AKIAIOSFODNN7EXAMPLE` and the like) are no
  longer reported as secrets.
- Clearing a file's findings read every finding edge in the store, so
  scans slowed down as the store grew. The `dst` edge index now covers
  `src`, and SQLite uses it.

### Removed

- The Tauri desktop app (`app/`) and its `make app` target. It was a separate
  Cargo workspace outside CI and the `cargo-deny` gate, and its lockfile had
  fallen behind (surrealdb 2, among others). The CLI, TUI and MCP server are
  unaffected.
- Remote SurrealDB endpoints (`ws://`, `http://`) and `surrealkv://`, with
  the `[database]` `username` and `password` keys. To reuse results between
  CI jobs, cache the store directory.

### Security

- Upgraded `zip` to 9.9 (from 2.4) and `yara-x` to 1.25 (from 1.19, which also
  removes a transitive zip 8). This clears the zip SUID/SGID-preservation
  advisory (GHSA-vv5m-jxxh-4627). With the SurrealDB upgrade, RustSec
  advisories against exfil's dependencies drop from 55 to 13.
- Cleared the remaining RustSec advisories, and the CI advisory check now
  blocks. Upgraded `rusqlite` to 0.44 (bundled SQLite 3.54, fixing
  CVE-2026-119375, where a crafted database and `-wal` pair could return
  stale memory; exfil opens SQLite files from scanned targets), `ruzstd` to
  0.9 (a decompression bomb in image layers), `ed25519-dalek` to 3 (the
  `curve25519-dalek` AVX-512 bug), and `rustls`, `rustls-webpki`,
  `webpki-roots`, `rustix`, `cookie` and `fantoccini` within their versions.
  The webdriver client's TLS now uses the `aws-lc-rs` provider, since rustls
  deprecated `ring`'s (no post-quantum key exchange). `cargo-deny` now checks
  only the five release targets, which drops three advisories in crates
  SurrealDB builds only for WebAssembly. One advisory is ignored with its
  reason (`cookie` 0.16's private-cookie nonce reuse, in code exfil doesn't
  compile).
- Zip entries whose names aren't valid UTF-8 are now skipped instead of
  decoded with a guessed encoding.

## [0.0.1] - 2026-08-05

First tagged release.

### Added

- `exfil plugin list|get|set|remove`, so plugin settings can be changed without
  a prompt. Before, `plugin config` was the only way in, and it's interactive,
  so CI jobs, Dockerfiles and scripts couldn't reach any setting.
  - `get` shows where each value comes from: `[override]`, `[config]` or
    `[default]`. A setting can come from three places, and the number alone
    doesn't tell you which file to edit.
  - `set` validates against the field's schema before storing. An override
    that fails validation is ignored at read time, which looks just like the
    setting having no effect.
  - `remove` drops an override and says what the value falls back to, so
    "removed" isn't mistaken for "unset". With no key it clears the plugin.
  - Backed by `Store::remove_plugin_setting`. Before, there was no way to take
    a stored override back off.

- An end-to-end test suite (`crates/exfil-cli/tests/e2e.rs`) that drives the
  real binary through whole journeys instead of one command at a time, since
  the interesting failures happen between commands. Seven tests:
  - a named run read back through every read path (and a name that matches
    nothing returns nothing, not everything)
  - a no-op rescan taking the stat fast-path and adding no findings
  - all six report formats rendering the same scan, each checked to be the
    format it claims
  - train → `model list`/`get` → a budgeted scan that states its coverage and
    refuses to also certify the tree
  - the MCP surface agreeing with the CLI about the store it just wrote
  - piped output keeping whole `path:line:col` prefixes
  - a store nested inside its own scan target not being ingested into itself

  It builds its own tree in a temp directory, so it doesn't need an
  `e2e/generate.py` run first and a fixture edit can't silently change what's
  asserted.

- `exfil train --model <kind>` and `exfil scan --model <name>`: the path model
  is now a choice instead of a fixed algorithm. `path-hmm` (the default) is the
  sequence model. `dir-prior` is the parent-directory frequency prior that
  `model eval` has always compared against, now something you can scan with.
  When `eval` says the baseline ties (it does on simple corpora), you can act
  on that.
  - `--model` means "which kind to fit" on `train` and "which stored model to
    use" on `scan`. A model that doesn't exist yet can only be named by kind,
    and one that does can only be named by name.
  - `dir-prior` is calibrated by construction: a smoothed frequency is already
    a probability, so `--budget 90c` works with it on corpora far too small to
    fit a Platt map for the HMM.
  - Stored models carry a `kind` tag, the same string the scorer reports as its
    name, so the two can't drift. Models written before the tag still load:
    an untagged document decodes as a `path-hmm` through a `#[serde(untagged)]`
    shim, so there's no migration and no re-training. The fallback lives in
    `exfil-model`, not in each front end, and describes the format without
    depending on an encoding of it.
  - `model get` and the MCP `model_status` report per kind instead of
    flattening both into one shape with blank fields.
  - Naming a model that isn't stored is now an error. Falling back to walk
    order would give a differently shaped scan under a summary that reads the
    same, so a typo would go unnoticed.

- `exfil report -f pdf`: a paginated PDF with a summary, per-severity tally,
  directory hotspots, then the findings worst-first, colour-coded by severity.
  For giving a scan's result to someone who'll read it, not parse it.
  - Set in base-14 Helvetica, which every PDF reader must provide, so no font
    is embedded. A 60-finding, two-page report is ~13 KB, and no font file has
    to be found at build time.
  - Finding lines reuse `exfil_report::fit`, the same elision the terminal
    uses, at the width a page holds.
  - Characters outside Latin-1 are dropped instead of mangled. The base-14
    fonts are single-byte encoded, and a wrong glyph is worse than a missing
    one.
  - `printpdf` is pulled in with `--no-default-features`. Its defaults bring
    image codecs, an HTML renderer and hyphenation that a text report doesn't
    need.

- `exfil report [-o FILE]`: the same rendering `analyze` prints, written to a
  file you keep or send. With no `--out` it writes to stdout, so it's a
  superset of `analyze`. `analyze` stays because you type it all the time and
  `report -f text -o -` is a worse way to ask for it.
  - The format is validated before the file is opened. `File::create`
    truncates, so checking afterwards would leave an empty file on a typo and
    wipe a good report from an earlier run.
  - A report written to a file is never fitted to a window. Fitting is for
    terminals, and truncating paths would break the saved report.

- `run_list`, `run_get` and `run_remove` MCP tools. Dropping `exfil run` from
  the CLI assumed every removed command still existed as an MCP tool, but for
  `run` it didn't. Named runs could be created and filtered but not listed
  anywhere, and `Store::list_runs`/`get_run`/`remove_run` were only reachable
  from their own tests.

- `exfil datasets update [target]`: re-fetch the datasets a config already
  names. With no target it runs every `[[update]]` entry. With one it runs that
  entry, or, if no entry matches, fetches the target as a source reference
  (`builtin://…`, a path, an `https://` URL, or `mitre://cwe` for the MITRE CWE
  catalog that `exfil cwe` reads).
  - The target is matched against configured names first, so one argument can
    be either a name or a URL. No need for a `--name` flag beside a positional
    reference.
  - A configured entry is stored under its own name, so `[[update]] name` now
    decides what a dataset is called instead of the source's name winning.
    `datasets add` already worked this way.
  - A failed fetch is reported and the other entries still run. A feed being
    down costs you that dataset, not the whole update, so the command exits
    zero with the failures on stderr.

- Named scan runs. `exfil scan --name nightly` labels a run, and
  `exfil analyze -n nightly` and `exfil search run=nightly` ask for one run's
  findings. A run with no name is still recorded under one generated from its
  start time (`2026-08-03T14-22-05`), so every run can be addressed.
  - `run=` isn't a column. Findings hang off file content, which outlives any
    single run, so "findings from run X" is a join across
    `finding->in_file->file` and `scan->includes->file`. The store resolves it,
    so callers don't need to know the graph shape.
  - `--name` is shorthand for the `run=` filter, not a second code path, so
    there's one query grammar. Combining it with a query is an error instead
    of silently dropping one.
  - The MCP `scan` tool takes the same `name`, so an agent can scan and then
    ask for exactly what that scan found.

- The path model's tokenizer now treats `!` as a path separator, so a file
  expanded from a container adds the container as its own observation
  (`archive.zip`, `inner`, `<ext:py>`) instead of one opaque token. Coming out
  of an archive is useful signal, and it stops an extensionless entry at a
  container root from producing a junk `<ext:zip!readme>` vocabulary entry.
- ISO 9660 disc-image expansion (`IsoExpander`, `Bytes → Files`): `.iso`/`.img`
  images are expanded into the files they contain (`appliance.iso!etc/shadow`),
  so a secret on installer media, an appliance image or a forensic capture is
  found by the normal scanners, through the same seam `ArchiveExpander` uses
  for zip/tar. It reads the Joliet tree before the primary one: plain ISO 9660
  folds names to uppercase 8.3, which turns `package.json` into `PACKAGE.JSO`
  and hides it from the supply-chain scanner. The reader is written here
  because the available crates are C bindings (against the pure-Rust rule) or
  have licences that would need reconciling with GPL-3.0. Images are sniffed
  by magic, not extension, every offset is bounds-checked, recursion is
  depth- and cycle-capped, and output is bounded by `Limits`. Tested against
  images made by `genisoimage`, not only a hand-built fixture.
- `--budget 90c`: a confidence stop condition. The other budgets cap cost,
  this one caps uncertainty. It scans in ranked order until the files examined
  account for 90% of the total expected findings, so it adapts to the tree:
  risk concentrated in a few files stops almost right away, risk spread thin
  keeps going. On a sample tree it stopped at 24% of the files and recovered
  39 of 40 findings. It sums probabilities, so it needs a calibrated model,
  which is why it comes now and not with `--budget`.
- Calibrated probabilities. The raw likelihood ratio between the two chains is
  far too confident: on a separable corpus scores piled up at exactly 1.0 and
  0.0, which ranks fine but isn't a probability you should act on. The
  log-odds now go through a Platt scaling fitted on out-of-fold predictions.
  Calibrating on the paths the chains were fitted on would be circular, so a
  throwaway model is fitted on part of the corpus and scored on the rest.
  `secrets/x.env` went from a flat `1.0000` to `0.9000`.
  - Calibration can't change the ranking (a logistic with a positive slope is
    monotonic), and `fit_platt` refuses a non-positive slope instead of
    inverting it. A test checks the calibrated and raw orderings are identical.
  - With too little data to hold anything out, the map stays at the identity
    and `hmm status` reports `uncalibrated`.
  - `hmm eval` now reports a Brier score and expected calibration error, and
    says when the values should be read as a ranking, not as probabilities.
- `exfil hmm eval` (and the MCP `hmm_eval` tool) measures whether the path
  model helps before you trust a budgeted scan. It fits on part of the stored
  scans and reports how many findings a budgeted scan recovers on the held-out
  rest, at 5/10/20/30/50/75% budgets, against two references: a plain
  parent-directory frequency prior, and blind selection. It prints a verdict.
  - The split is out of sample, by a deterministic hash of the path. Scoring
    the paths a model was fitted on measures memorisation, and a random split
    could let a lucky draw pass for an improvement.
  - The directory prior is the reference that matters. On a corpus where the
    directory name alone explains the label (`secrets/` always has findings,
    `docs/` never does) it ties the HMM exactly, and `eval` says so. The
    sequence model only pays off where context disambiguates
    (`/srv/deploy/config` vs `/var/cache/config`, same name, opposite labels).
    Tests pin both outcomes.
- The path model over MCP: `hmm_train`, `hmm_score` and `hmm_status` join the
  MCP surface (30 tools with `hmm_eval`). An agent can fit the model on a
  store, ask what a path scores and why, and be told when the model is stale
  relative to the current ruleset. `exfil hmm` was CLI-only before, which
  contradicted the server's claim to expose everything the CLI does.
- Architecture guide chapter 9, [Ranked scanning](docs/src/architecture/ranking.md):
  why a sequence model and not a frequency table, why two chains and not one
  (and the wrong first attempt that showed it), the scaling and determinism the
  maths needs, budgets and expected-value ordering, the two-phase walk, the
  three rules that stop a partial scan reading as a clean one, and the ruleset
  fingerprint. Ranked scanning is also covered in the command guide, the
  feature list, and the README.


- Reports now show where the findings are: a "findings by directory" section
  ranks the directories holding the most, with each one's share of the total.
  One directory holding 40% of a scan is a different problem from forty
  holding one each, and the flat list can't tell you which you have. It
  appears in `text`, `markdown` (as a table, for pasting into a PR) and `json`
  (as a `hotspots` array). JUnit and SARIF are untouched since they have fixed
  schemas. It needs no directory records: findings already carry a full path,
  so it's worked out at report time. Ties break on summed severity then name,
  so the same findings always render the same report. The shared path prefix
  is shown once in the heading, not on every row, and the section is left out
  when there's only one directory.


- Probability-ranked scanning (`exfil-hmm`, `exfil hmm`, `scan --budget`). A
  hidden Markov model over path components learns which parts of a filesystem
  are worth looking at, so a capped scan spends its budget where findings are.
  `exfil hmm train` fits it on the scans already in the store: every recorded
  file is a sample, and whether a finding hangs off it is the label, so there's
  no new scanning and no hand-labelling. `exfil hmm score` shows a path's
  probability with per-component log-odds, and `exfil hmm status` summarizes
  the model. The model is stored in the catalog (`hmm_model`), so it survives
  `store clean`. Pure Rust: scaled forward-backward, Baum-Welch and Viterbi in
  ~400 lines with no dependency beyond serde.
  - `scan --budget` caps the work (`30s`/`5m` wall time, `20%` of files,
    `500mb` read, or a bare file count) and scans the most promising files
    first. `--ranked` orders worst-first without stopping early (same results,
    sooner). A budgeted scan states its coverage and won't combine with
    `--fail-on`, since a partial scan can't certify a tree is clean. The MCP
    `scan` tool takes the same `budget`, and its partial results carry a
    "this is not evidence the target is clean" warning.
  - Ranking is lexicographic, not one score. Changed files always outrank
    unchanged ones, because only they can produce new findings and the stat
    index knows which they are. Model value ranks within each group, as
    `P(finding) / cost(bytes)`: a 2 GB image at p=0.9 is worse value than five
    hundred dotfiles at p=0.3.
  - The scoring pass replaces the old `count_files` pre-walk, so ranking costs
    no extra traversal.
  - Two chains are fitted, one per class, and scored by likelihood ratio.
    Fitting one chain and reading a per-state risk off it doesn't work:
    Baum-Welch maximises likelihood without looking at the labels, so a single
    state emitting `secrets`, `docs` and `vendor` uniformly fits the corpus
    fine, and then nothing can separate them. Having the label pick the chain
    gives training a reason to tell them apart. On a 60-file tree a 30% budget
    found 18 of 20 findings.
- The MCP server now exposes all of exfil, not just the findings graph. 26
  tools covering reads (`search`, `graph`, `neighbors`, `get`, `analyze` in any
  reporter format, `stats`, `export`, `rules`, `cwe`, `datasets`, `feeds`,
  `sources`, `config`, `plugin_settings`), scanning (`scan`, taking the same
  target spec as the CLI), catalog maintenance (`pull`, `feed_add`, `feed_rm`,
  `dataset_rm`, `plugin_set`), post-scan passes (`normalize`, `annotate_cwe`,
  `check_dns`, `check_whois`), and store maintenance (`gc`, `clean`). Every
  tool description starts with an access class (`[read-only]`, `[writes to the
  local store]`, `[network: reaches remote systems]`, `[DESTRUCTIVE: deletes
  stored data]`) so an agent sees what a call does before making it.
  `exfil-mcp` splits into `lib.rs` (protocol), `tools.rs` (catalog +
  dispatch), and `ops.rs` (operations). `serve` now takes a
  `Ctx { store_dir, config }` instead of an open `Store` and opens the store
  per operation, so `clean` can delete the store directory and a `pull` is
  visible to the next `scan`.
- `exfil_engine::setup` and `exfil_remote::target`: store opening, pipeline
  building and scan-target resolution moved out of the CLI into shared library
  code, so a scan run by an agent uses the same ruleset and resolves a target
  the same way as one run from the shell.
- SQLite database expansion (`SqliteExpander`, `Bytes → Files`): `.db`/
  `.sqlite`/`.sqlite3` files (sniffed by magic header, not just extension)
  have each user table's rows flattened into one virtual file
  (`app.db!users`, `col=val` per line, NULLs omitted, blobs shown as a byte
  count), so the regex/PII/IOC/hash scanners find secrets or PII in database
  content as if it were a plain text file. Same `Bytes → Files` seam
  `ArchiveExpander` uses for zip/tar, capped by rows, tables and bytes. Opened
  read-only via a temp file (`rusqlite`, bundled SQLite, no system library
  needed).
- `FileTask`/`Scanner` gained a `binary_safe()` method (default `false`).
  YARA and ClamAV, which match raw binary signatures, override it to `true`.
  The engine now runs `binary_safe` tasks on binary content through a new
  `Pipeline::run_file_binary_only`, so YARA rules fire on real binaries, while
  text-pattern scanners still skip it.


- Per-plugin config schemas and overrides: a plugin can publish a typed,
  validated `PluginSchema` (`exfil_config::PluginSchema`/`FieldSchema`) beyond
  its `[plugins.<name>]` config-file table. `exfil plugin config <plugin>`
  walks every setting on a plugin interactively (a select menu for fixed
  choices, a validated text prompt for numbers), pre-filled with each
  setting's current value. Overrides are stored in the catalog database (a new
  `plugin_setting` table), so they're kept apart from the config file and
  survive `store clean`. A setting resolves in order: catalog override →
  config file → schema default. First setting: the `scan` plugin's `top-ports`
  (1-2000, default 100), how many ports `--ports common` sweeps, taken from a
  new list of common TCP ports ranked by real-world frequency
  (`crates/exfil-remote/top-ports.txt`, derived from nmap's `nmap-services`.
  That file carries the Nmap Public Source License, not this project's MIT
  license; see its header).

- SARIF 2.1.0 report format (`analyze -f sarif`). Findings become SARIF
  `results` (severity → `error`/`warning`/`note`), each rule that fired is
  listed once in the tool driver with its CWE as a property/tag, and positions
  become 1-based regions. GitHub code scanning and most SAST dashboards ingest
  it to show findings inline on pull requests.

- Cargo workspace with six crates: `exfil-core`, `exfil-config`,
  `exfil-scan`, `exfil-store`, `exfil-engine`, `exfil-cli`.
- Embedded SurrealDB (SurrealKV) graph store: file/finding/rule/scan tables,
  relation edges, content-hash record ids, search/get APIs.
- Parallel, gitignore-aware scan engine: blake3 hashing, binary detection,
  live `ScanEvent` progress streaming, store-directory exclusion.
- Regex scanner with a built-in security ruleset (AWS keys, private keys,
  GitHub/Slack tokens, hard-coded secrets, credentials in URLs).
- Supply-chain scanner over dependency manifests: known-malicious packages,
  typosquat detection, npm install-hook analysis, insecure (http) sources.
- Incremental rescans: the stat fast-path skips unchanged files, and findings
  are replaced on rescan instead of duplicated.
- Plugin orchestration DAG (`exfil-task`): typed artifacts, `FileTask`
  needs/provides, a topologically sorted `Pipeline` with cycle and
  missing-producer detection. Scanners moved onto it.
- Archive expansion: the `archive-expand` task unpacks zip/jar/war/tar/tar.gz/gz
  into virtual files that flow through the pipeline (depth- and size-capped),
  linked to their container by a `contained_in` graph edge.
- Reporters (`exfil-report`): text, json, and markdown. `exfil analyze
  [query] --format <fmt>` renders the findings graph.
- Run-level orchestration (`exfil-engine::run`): a `RunStage` sequence
  fetch → scan → report sharing the graph through `RunCtx`.
- Tree-sitter AST scanning (`exfil-scan::ast`): `AstExtractor` (Bytes→Ast)
  parses Python and JavaScript, and `DangerousCallScanner` (Ast→Matches) flags
  dangerous sinks (eval/exec/os.system/subprocess/child_process.exec/
  pickle.loads/yaml.load) from the parse tree, so words in comments and
  strings aren't false positives. ASTs are stored with a `has_ast` edge.
- Taint analysis (`exfil-scan::taint`): `TaintScanner` (Ast→Matches) follows
  untrusted input (input/request.*/getenv/os.environ/process.argv/env) through
  variable assignments into command/code-injection sinks, and only flags flows
  an attacker controls. The AST carries call and assignment facts so taint
  reuses the extractor's parse.
- CLI/TUI usability: `exfil --help` has an Examples block, and a bare `exfil`
  prints it instead of a usage error. `scan`/`search` print next-step hints
  (TTY-only) and a severity tally.
- Severity is shown in finding lines (`CRIT`/`HIGH`/…) across scan, search,
  and the text report, colour-coded on a terminal, with `--color
  auto|always|never` and `NO_COLOR` honored.
- `exfil scan --fail-on <severity>` gates CI by exiting non-zero when a
  finding reaches the threshold.
- `exfil completions <shell>` prints bash/zsh/fish/powershell/elvish
  completion scripts.
- `exfil rules [filter]` filters the ruleset by substring and prints a count.
  `clean` now asks before deleting (`-y` skips it).
- TUI: findings index colour-coded by severity, a `?` help overlay, a titled
  pager, guidance on an empty index, and `Esc` to clear a limit.
- `exfil server`: a long-lived, read-only HTTP API over the findings graph
  (hand-rolled over `tokio::net`, no web framework). REST routes `/health`,
  `/findings[?q=…]`, `/rules`, `/stats`, plus a GraphQL endpoint at
  `POST /graphql` with a GraphiQL IDE at `GET /graphql`. Binds `127.0.0.1:8080`
  by default and shuts down cleanly on Ctrl-C / SIGTERM.
- Desktop app (`app/`): a Tauri wrapper that runs `exfil server` and shows a
  findings dashboard. Closing the window keeps the app and server running in
  the system tray. A standalone workspace, left out of the main build and CI.
- MITRE CWE enrichment: `exfil pull mitre://cwe` downloads the official CWE
  catalog into a local `cwe` table, `exfil enrich` adds the official CWE name
  to findings, and `exfil cwe <id>` looks up a weakness. Offline after the
  pull. It's reference data, kept out of the detection rules. (CVE/CPE
  planned.)
- Configurable database engine: the store uses SurrealDB's `engine::any`, so
  the connection endpoint picks embedded (`surrealkv://`/`mem://`) or a remote
  server or cluster (`ws(s)://`, `http(s)://`) with root sign-in.
- WebDriver crawling: `exfil scan-web --driver <url>` renders pages in a
  headless browser (geckodriver/chromedriver) to crawl JavaScript-heavy,
  dynamic sites that a plain HTTP crawl misses.
- URL feed catalog (`exfil feeds`): keep a list of feed URLs and ingest them
  through a fetch → decompress → detect → parse pipeline into rule datasets.
  Formats: native JSON, CSV/TSV (header-mapped regex rules), newline IOC lists
  (domain/IP/sha256), RSS/Atom (IOCs pulled from item text), YARA (`.yar`
  rules compiled into the YARA scanner), gitleaks TOML (`[[rules]]` regexes),
  and the threat-intel formats STIX 2.x, MISP, and OpenIOC (a `.json` feed is
  sniffed as native/STIX/MISP, a `.xml` feed as OpenIOC or RSS/Atom), over
  `.gz`/`.zip`/`.tar`/`.tar.gz`.
- TAXII 2.x feeds: a `taxii2+…` feed URL is polled over TAXII (a collection's
  `objects/` endpoint, with `more`/`next` pagination and basic-auth from the
  URL) and its STIX objects turned into IOC rules.
- Feed ingestion dedupes rules by `(name, pattern)` (first-seen order), so
  overlapping feeds, pages and archive members don't inflate the pulled count.
- `exfil feeds show <name>`: print a feed's URL and a breakdown of the rules it
  last pulled by type (domain / ip / url / hash / email / yara / regex).
- `exfil feeds pull` prints a rollup (`pulled N/M feed(s), R rule(s)[, F failed]`)
  when pulling more than one feed, and exits non-zero if any feed failed, so a
  scheduled refresh shows a broken feed instead of burying it.

### Changed

- A scan now reads gitignored files by default. Use `--respect-gitignore` to
  skip them. What a project keeps out of version control and what a security
  scanner should skip are different questions, and for the files that matter
  most (`.env`, `*.pem`, `*.key`, `credentials.json`) the answers are opposite.
  The walk had picked up the `ignore` crate's default without saying so, so
  those files were never scanned, there was no flag to include them, and the
  run reported a clean tree anyway. The README's own headline example
  (`./.env:1:26 CRIT [aws-access-key-id] …`) was output exfil couldn't produce
  in a real repository.
  - Every exclusion a scan applies now comes from one `WalkPolicy` on the
    `ScanPlan`, instead of partly a library default, partly two hardcoded
    names in a filter, and partly nothing written down.
  - Build and vendor directories are still skipped, as a stated cost decision
    and not a side effect of ignore rules. `DEFAULT_SKIP_DIRS` covers
    `node_modules`, `target`, `vendor`, `dist` and the rest, and
    `[plugins.scan] skip-dirs` replaces the list. `.git` and `.exfil` are
    always skipped.
  - `--respect-gitignore` honours those rules wherever they're found, not only
    inside a git checkout, so it works on an unpacked tarball too.

- Findings no longer carry the credentials they found. A snippet shows the
  matched value masked (`AWS_ACCESS_KEY_ID=AKIA••••••••••••CDEF`), so the
  store, the JSON/SARIF reports, the CI log and any uploaded code-scanning
  result aren't copies of the secrets. `exfil scan --show-secrets` shows them
  in the clear when you need the value to revoke it. The PII scanner already
  masked, but the credentials scanner didn't.
  - `Match::snippet` is a `Snippet`, not a `String`, and each way of making one
    is a named constructor that carries the policy. Fifteen scanners each
    built a `Match` literal by hand, so there was nowhere to put a snippet
    policy. A new scanner now has to say which kind of snippet it's building.
  - Snippets are capped at 200 characters, windowed around the match instead
    of from the start of the line. A 1 MB minified file used to produce a 1 MB
    snippet per finding, repeated in every machine-readable report. The same
    scan now renders a 1.4 KB JSON report.

- File modification stamps are recorded at nanosecond precision. The
  incremental fast path compared mtimes truncated to whole seconds, so a
  same-length edit in the same second as the previous scan looked like no
  edit, and the file then stayed marked unchanged. Writing a credential over a
  same-length placeholder is exactly that case. Existing stores have
  second-resolution stamps, so the first scan after upgrading re-reads every
  file once, then matches normally.

- The crawl limits moved off `scan` and onto the plugin that owns them.
  `--max-pages` and `--max-depth` only applied to an `http(s)://` target, so
  they cluttered every other scan and made `scan --help` the longest in the
  tool. They're now settings on a new `web` plugin schema, reachable with
  `exfil plugin get web` and `exfil plugin set web max-pages 200`, resolved
  through the same override → config → default chain as every other setting.

  `--driver` stays a flag for now. A WebDriver endpoint belongs to the machine
  you run on, not a preference, and `FieldKind` has no free-text variant to
  hold a URL.

- `--active` is now a permission, not a label. It used to only tag the summary
  line, and whether to reach the network was guessed from the target's shape.
  A colon was enough, so `exfil scan example.com:22` looked like a path typo
  and ran a port scan. Targets that leave this machine (`host:port` banners, a
  host/CIDR sweep, an `http(s)://` crawl) are now refused without `-a`, before
  any connection. `--passive` is the opposite: it fails if the target isn't
  local, so a CI job can guarantee a scan stays on the machine. `-p` is no
  longer `--passive`, which frees it for `--plugin`.

- `analyze` is now a summary, not a second `report`. It was byte-identical to
  `report` (same query, same `-f`, every flag), so one of the two commands had
  nothing the other lacked. `analyze` now prints only the shape of a scan
  (counts, per-severity tally, directory hotspots) and drops `--format`. The
  finding list is what `search` and `report` are for. One is a quick look
  between scans, the other a file you keep. Both render through one
  `write_summary` so they can't disagree, and an e2e test checks their counts
  match.

- One vocabulary across the nouns. `datasets` becomes `dataset` (you act on
  one at a time, `list` is the plural), and its verbs are now `list`/`get`/
  `add`/`remove`/`update`. `show` and `rm` are gone. `model` already used
  `list`/`get`/`remove`, so learning one noun teaches you the others.

- `search -n` is now `search -l/--limit`. `-n` meant "how many" on `search` and
  "which one" on `scan`, `analyze` and `report`, so `exfil search -n 5` and
  `exfil analyze -n nightly` did unrelated things with the same letter. `-n`
  now means name everywhere.

- `exfil-model` is now a set of parts instead of one algorithm. It was the only
  crate shipping a fixed implementation where the other six ship a trait
  (`Scanner`, `FileTask`, `Reporter`, `Source`, `RunStage`, `RemoteFs`). Now it
  ships one too.
  - `PathScorer` is the trait: `name`, `score`, `base_rate`, plus two things a
    caller needs before acting on an answer: `has_calibration` (can this be
    read as a probability, or only as a rank?) and `explain` (what drove it?).
    `ScanPlan.model` holds `Box<dyn PathScorer>`, so the engine isn't tied to
    the HMM.
  - `DirPrior` is a real scorer now. It was a private struct inside the
    evaluation harness, a working path scorer that could only be the rival in a
    comparison, never a model you could scan with. On some corpora it ties the
    HMM, and there was no way to just use the thirty-line one. It's public,
    tested on its own, and implements the trait.
  - The harness ranks `&dyn PathScorer` instead of closing over two concrete
    types, so comparing a third scorer means passing it in, not editing
    `evaluate`.
  - The crate is split along its existing lines: `tokens` (what the model
    observes), `hmm` (a scaled Markov chain that knows nothing about paths),
    `calibrate` (ratio → probability), `model` (the classifier), `scorer`,
    `dir_prior`, `eval`. Every item moved verbatim. `lib.rs` is a facade, so
    `exfil_model::PathModel` and friends still resolve. `hmm` is a general
    Baum-Welch/forward-backward/Viterbi implementation that used to sit inside
    a file about filesystems.

- `exfil train` is a top-level command, no longer `exfil model train`. Only two
  commands do work and write a result (`scan` makes findings, `train` makes a
  model), and everything else reads one back. Putting training a level down
  hid that. `model` keeps only the read verbs: `model list`,
  `model get <name>` (was `model status`), `model score`, `model eval` and
  `model remove <name>`, and a bare `exfil model` lists. Over MCP the same
  change gives `train`, `model_get`, `model_list` and `model_remove`.

- CI is one job instead of two. `cargo test` already builds every target it
  runs, so the separate `cargo build --workspace` step just compiled the
  workspace twice. Formatting and clippy don't depend on the platform and now
  run once on Linux instead of as their own job. The dead `master` branch
  trigger is gone (the default branch is `main`). The release workflow's
  packaging step moved its per-OS `if` into the matrix as a `package` command,
  so the step body is one line.

- Terminal output fits an 80-column window. Help text wraps (clap's
  `wrap_help` with `max_term_width = 80`) instead of printing 387-column
  lines. Finding lines are laid out to the window by a new
  `exfil_report::fit`: the location is cut from the left so the file name,
  `line:col`, severity and rule stay, and the snippet from the right. The
  hotspot table sizes its name column and bar from the same width, and its
  `under <root>` header is shortened instead of running to 131 columns.

  Piped output is untouched. Fitting only applies when stdout is a terminal,
  so `path:line:col` prefixes stay whole for editors, `grep` and scripts, and
  the JSON/JUnit/SARIF reporters are never shortened. `markdown` stays full
  width too, since it's meant for pasting into a PR. The layout lives in
  `exfil-report` because the live scan feed and the text report both use it
  and must match. That also removed the near-duplicate `truncate_left` the
  hotspot table had.

- `exfil hmm` is now `exfil model`, and the `exfil-hmm` crate is
  `exfil-model`. The command is named for what it is (the path model that
  ranks a scan), not the algorithm behind it, which can change. The `Hmm` type
  is `PathModel`, the MCP tools are
  `model_train`/`model_score`/`model_eval`/`model_status`, and the catalog
  table `hmm_model` is `path_model`. A model trained before this change isn't
  found under the new table name: re-run `exfil model train`.

- Dropped the `is-root` dependency for `rustix` (already in the tree, safe,
  maintained). All of `is-root`'s unix code was one call into `users`, an
  unmaintained crate with three RUSTSEC advisories (RUSTSEC-2025-0040 root
  appended to group listings, RUSTSEC-2023-0059 unaligned read,
  RUSTSEC-2023-0040 unmaintained). Both crates are gone from the lockfile, and
  the advisory count drops from 3 vulnerabilities and 6 warnings to 2 and 5,
  all of them transitive through `yara-x` and `surrealdb`. On Windows there's
  no uid and the token API would need `unsafe` (which this workspace denies),
  so elevation is now decided by checking whether the system data directory is
  writable, which is the question that actually matters.

- Relicensed from MIT to GPL-3.0-or-later. `LICENSE` has the full GPLv3 text,
  and the workspace manifest (inherited by every crate) and the standalone
  desktop app declare `GPL-3.0-or-later`. The Rust dependency tree is
  unaffected: the MIT/Apache-2.0 mix common on crates.io is one-way compatible
  into GPLv3.


- The default config is now a documented reference. Every option is shown
  with its default value and commented out (only the shipped `security`
  dataset is active), so exfil runs on built-in defaults and you uncomment only
  what you want to change.

- Grouped the CLI into nested subcommands: reachability checks under `check`
  (`check dns`, `check whois`) and store maintenance under `store`
  (`store export`, `store gc`, `store clean`).

- All scan targets moved onto one `exfil scan [target]` command (previously
  `scan files`/`tcp`/`port`/`web`/`processes` subcommands). The shape of
  `target` picks the scanner: a local path or nothing (current directory), the
  literal `processes`, comma-separated `host:port` banner targets, a host/CIDR
  swept with `--ports`, or an `http(s)://` URL (`--driver` for a
  WebDriver-rendered crawl). `-a`/`-p` label a scan active (it reached a remote
  system) or passive (local only) in its summary, guessed from the target's
  shape when neither is given.


- Folded `exfil update` into `exfil pull`: `pull <ref>` fetches one dataset,
  and `pull` with no argument fetches every configured `[[update]]`.
- CLI commands: `scan`, `search`, `get`, `rules`, `config`, `clean`, `tui`.
- Ratatui progress gauge for `scan` (plain line output when piped).
- Mutt-style `exfil tui`: findings index + pager, `/` limit, `:` commands,
  live scans with streaming results.
- TOML configuration with an embedded default written on first run.
- CI (fmt, clippy, tests on Linux/macOS/Windows) and a tag-driven release
  workflow building binaries for all three platforms.
- Dataset sources and catalog (`exfil-source`): builtin/file/http(s) sources,
  `pull`/`sources`/`datasets` (list/add/show/rm), and scans apply catalog
  rules.
- IOC feeds: content indicators as regex rules, file-hash indicators through a
  hash scanner (`sha256:…` rule patterns). An IOC feed is just a dataset.
- ClamAV-style scanning (`exfil-scan::clamav`): a pure-Rust matcher for hash
  signatures (.hdb/.hsb) and literal body signatures (.ndb) via Aho–Corasick,
  loaded from `[plugins.clamav]`.
- Remote scanning over SSH/SFTP (`exfil-remote`, pure-Rust russh):
  `exfil scan-remote user@host:/path` walks a host and runs the full
  pipeline on its files (RemoteFs trait + engine::scan_remote).
- YARA scanning (`exfil-scan::yara`): a pure-Rust yara-x matcher. Rules come
  from `[plugins.yara]`, with severity/CWE read from each rule's meta block.
- `gc` prunes superseded scans and unreachable file/finding/ast records
  (keeping the latest scan). `graph [query] --format json|dot` prints the
  finding→file/rule graph. Scan timestamps are now in milliseconds so scan
  order is unambiguous.
- Pluggable viewers (`exfil-view`): a Viewer trait + Registry keyed by node
  kind (finding/file/ast/rule + JSON fallback), giving each node type its own
  preview. Wired into the TUI pager.
- Graph navigator in the TUI: Enter opens a two-pane navigator that follows
  edges, with the node view (through the pluggable viewers) beside its
  neighbors. Vim motions (j/k, h/l panes, Enter follows an edge), a jumplist
  (</>) and a breadcrumb trail. Backed by Store::neighbors (typed-edge
  traversal).
- Graph editing in the navigator: `c` edits a node field (field=value), `d`
  deletes an edge, `u`/`U` undo/redo. Backed by Store::set_field /
  create_edge / delete_edge with a reversible EditOp undo stack.
- Configurable navigator keymap: keys are separate from actions through a
  Keymap, with vim defaults, remappable in `[keymap.nav]` (key = "Action").
- MCP server (`exfil mcp`): a hand-rolled JSON-RPC 2.0 stdio server with
  read-only tools (search/graph/neighbors/get/analyze) so AI agents can explore
  the findings graph.
- DAG-CBOR/JSON export (`exfil export`): a portable snapshot of every record
  and edge table (stringified ids), via Store::export_snapshot + ciborium.
- Finding enrichment (`exfil enrich`, `exfil-llm`): an Enricher trait with a
  model-free RuleBasedEnricher that writes a `triage` note per finding. The
  trait is the hook for a future offline Candle model. All CLI commands are
  now implemented.
- Rhai scripting (`exfil-script`): a sandboxed pure-Rust script engine.
  `ScriptEnricher` runs a user `.rhai` script (set with `[plugins.script]
  enrich`) over each finding to compute a triage note, through the same
  Enricher trait.
- AST/taint language coverage grew from Python+JavaScript to also cover
  TypeScript, Rust, Go, C, C++, and Java. LangSpec gained configurable call
  fields (Java's method_invocation uses `name`). New cross-language sinks
  (process::Command, exec.Command, popen/exec*, Runtime.exec) and taint sources
  (env::var, os.Getenv/Args, FormValue). C# waits on an ABI-compatible grammar.
- Added a JUnit XML report format (`analyze -f junit`). Each finding becomes a
  failing `<testcase>`, so CI systems that read JUnit can gate a build on
  findings. A clean scan is a passing suite. XML metacharacters are escaped.
- Added a multi-page architecture guide under docs/architecture/ (11 pages, ~3k
  lines) with mermaid diagrams for every layer: overview and file structure,
  the plugin DAG, an engine deep-dive, the AST scanner, taint analysis, the
  other scanners, the graph store, CLI/TUI, the integrations, and a Rust
  primer linked from every page.
- AST language coverage extended to Ruby, Dart, Swift, Kotlin, and Groovy
  (including `Jenkinsfile`s, picked by filename). Ruby and Dart get full taint
  tracking, Swift/Kotlin/Groovy are calls-only. `call_kind` became
  `call_kinds` (a list) so both of Groovy's call forms parse, and a
  positional-callee fallback handles Swift/Kotlin. New sinks: Dart Process.run,
  Kotlin ProcessBuilder, Groovy evaluate. SQL was looked at and put off (no
  call-sink model, and the sequel grammar can't parse the T-SQL EXEC sink).
- Added a PII scanner (offline): emails, US SSNs, credit cards (Luhn-checked),
  phone numbers, IBANs (mod-97). Findings mask the matched value so the store
  never holds raw PII.
- Added an indicator extractor (Bytes -> Indicators): emails, domains, IPs,
  URLs and file hashes are extracted, normalized, deduped, and stored as an
  `indicators` graph node linked to each file (`has_indicators`), viewable in
  the TUI. The new ArtifactKind::Indicators is the hook for future DNS, whois,
  IOC and leak checker plugins.
- Added a domain typosquat / brand-impersonation checker, a network-IOC matcher
  (domains/IPs/URLs from feeds), and a log-event scanner (SSH/PAM auth
  failures, privilege use). These are the first plugins using Indicators, plus
  offline log triage.
- Added `exfil processes`: scan the local host's running processes (name, exe
  path, command line) through the full pipeline via a ProcessFs RemoteFs
  source. Catches secrets and tokens on command lines, PII, and bad
  domains/IPs in arguments. Linux procfs; other platforms list nothing.
- Added `exfil scan-tcp <host:port…>` (banner grabbing) and `exfil port-scan
  <cidr> --ports <spec>` (IP/CIDR × port sweep with banner scanning and
  service/version fingerprinting), both using the pipeline via scan_remote.
  For authorized testing. Expansion is capped at 65k targets.
- Added `exfil scan-web <url>`: a bounded same-origin web crawler (page/depth
  caps) that scans fetched HTML/JS pages through the full pipeline for leaked
  secrets, PII, and bad indicators. robots.txt isn't honored yet.
- Added `exfil check-dns`: resolves domains seen during scans and flags those
  pointing at reserved/private/loopback addresses (a DNS-rebinding /
  internal-exposure signal, CWE-918). Online and opt-in, so default scans stay
  offline. WHOIS registration-age checks are a documented follow-on.
- Added a Splunk-CIM-style normalized data model: `exfil normalize` maps every
  finding (from any scanner) onto shared CIM fields
  (category/action/signature/severity/src) stored as `event` graph nodes
  linked to their finding (has_event), so you can correlate across sources.
  Events can be browsed in the TUI and are gc-pruned with their findings.
- Added `exfil check-whois`: WHOIS-checks domains seen during scans and flags
  newly registered ones (a phishing signal) with a port-43 IANA-referral
  lookup and a dependency-free date parser. Online and opt-in.

### Removed

- `Store::create_edge`, `Store::delete_edge` (and their shared `edit_edge`
  body) and `Store::cwe_count`. They were public API with no caller in the
  workspace or the desktop app, only their own tests, so they looked supported
  when nothing used them. Same problem as the `list_runs` gap fixed one commit
  earlier. `EDGE_TABLES` stays, since the snapshot export and `neighbors` use
  it. `cwe_catalog()` is still the way to count CWE entries.

- Eight CLI commands: `pull`, `feeds`, `rules`, `run`, `check`, `normalize`,
  `graph` and `enrich`, taking twenty-two top-level commands down to fourteen.
  Each one is still an MCP tool (`pull`, `feeds`, `rules`, `normalize`,
  `enrich`, `graph`, `check_dns`, `check_whois`), so nothing was removed from
  the engine and nothing became unreachable. What's gone is a second way to
  ask from a shell for what an agent asks over `exfil mcp`.
  - `exfil datasets add <name> <reference>` is now the only CLI route into the
    catalog. It takes the same references `pull` did (`builtin://…`, a path, an
    `https://` URL) and stores the result under a name you pick.
  - Named runs can still be created and filtered on (`scan --name`,
    `analyze -n`, `search run=`), but not listed.
  - The post-scan hint, the empty-`datasets` message and the `cwe` not-found
    message no longer point at commands that are gone.

- `exfil server` and the HTTP/GraphQL API behind it (`crates/exfil-cli/src/
  server.rs`, `graphql.rs`, and the direct `async-graphql` dependency; the
  crate is still built because `surrealdb-core` depends on it). A long-lived
  network listener is a standing attack surface and a second way to ask what
  the CLI and MCP already answer, one that drifts. The CLI's tokio features go
  back to the workspace default with it. The desktop app was the only user, so
  it now serves its own API in-process (`app/src-tauri/src/server.rs`) on the
  same `127.0.0.1:8080`, with the same `/health`, `/stats` and `/findings`
  routes and the same JSON. There's no child process to spawn or supervise, no
  `exfil` binary needed on `PATH` (so no `EXFIL_BIN`), and nothing listening
  unless the app is open. It finds its store through
  `exfil_engine::setup::open_findings`, the same path the CLI uses, so both
  honour a `[database]` override the same way. `EXFIL_STORE` points it at a
  specific store. GraphQL isn't reproduced since the dashboard never used it.

- `crates/exfil-remote/top-ports.txt`, the port ranking derived from nmap's
  `nmap-services` data. It was kept under MIT with an in-file notice, but the
  Nmap Public Source License is a modified GPLv2 with extra restrictions and
  isn't GPL-compatible, so it couldn't go into a GPLv3 work. `--ports common`
  now reads `netscan::COMMON_PORTS`, written for this project: IANA service
  assignments (facts, not authorship) ordered by what a security scan cares
  about (web and remote access first, then file shares, databases,
  directory/auth, orchestration, industrial control, then the long tail). It's
  on purpose not a frequency ranking, since an observed-frequency ordering is
  someone's measurement and carries their licence. 768 unique ports, deduped
  at startup because the grouped list repeats a few for readability. The
  `top-ports` setting's maximum drops 2000 → 750 so it can't promise more ports
  than exist. exfil now ships no third-party data.


- Finding enrichment and its two crates. `exfil-llm` (the `Enricher` trait plus
  the model-free `RuleBasedEnricher` that wrote a `triage` note onto each
  finding) and `exfil-script` (the Rhai `ScriptEnricher` for user-written
  triage rules, and the `rhai` dependency) are gone, along with the
  `[plugins.script]` and `[llm]` config blocks and the `llm` field on
  `Config`. The rule-based notes only repeated the severity and CWE already on
  the finding, and the offline Candle/GGUF model the trait was meant for never
  landed. Agent-driven triage now goes through the MCP server, which works
  over the graph directly. `exfil enrich` stays, as the MITRE CWE-name
  annotation pass it always also was. That part never depended on the
  enricher.
- The `exfil tui` workbench (mutt-style index/pager, the vim-style graph
  navigator, configurable keymaps) is removed, along with the `exfil-view`
  crate behind its preview panes. It may come back in a future release.
- SSH/SFTP remote-host scanning (`scan files --remote`, the `russh`/
  `russh-sftp` dependencies) is removed. Local process scanning, TCP banner
  grabbing, port sweeps and web crawling are still there under the unified
  `scan` command (see Changed below). Only logging into a remote host over SSH
  to walk its filesystem is gone. This also makes the `russh`
  RUSTSEC-2025-0090/0091 advisories tracked here moot.

### Fixed

- Suppressed findings are also hidden from `exfil search` (`--all` shows
  them), from the matches a scan prints as it runs, and from MCP `search`
  and `stats`, which now report how many were hidden.
- The first scan after upgrading exfil rereads unchanged files, so they get
  the new version's findings instead of keeping the old ones.
- `subprocess` calls with only literal arguments are no longer flagged, a
  password in a URL is no longer reported as an email address, and IBANs
  written with spaces are found.
- Dataset and feed downloads have size caps, so a broken or hostile server
  can't fill memory or the disk.
- Archives, disc images and SQLite files that were only partly read now say
  so. A tar entry over 32 MiB was cut to 32 MiB and scanned as if that were
  the whole file; now it's skipped like an oversize zip entry. Entries left
  out by a size or count cap, a read error, a cut-off gzip stream, or nesting
  more than 8 archives deep used to vanish without a word. Now the container
  shows up as "only partly read" in the scan summary and in the `--fail-on`
  "went unsearched" warning, and the next scan reads it again. A file that's
  only named like an archive (no zip, gzip or ustar magic) isn't counted.
- A rescan that finds no AST or indicators in a file now removes the ones an
  earlier scan stored, instead of keeping them.
- Crates from a private registry in `Cargo.lock` were matched against
  crates.io advisories, so a private crate named like a public one could get
  its CVEs. Only crates.io sources are matched now; the rest are skipped like
  git and path dependencies.
- Two pulls of the same image could write into each other's layer temp files,
  and a damaged layer could end up in the cache. Each pull now writes its own
  temp files and renames the verified tar into place.

- Popular packages were reported as typosquats of each other. `nuxt` and
  `nest` are one edit from `next`, and `preact` is one edit from `react`, so
  all three were flagged `High` and failed a healthy build under
  `--fail-on high`. Similar spelling is evidence, not a verdict. A
  `NOT_TYPOSQUATS` list next to the popular-package list covers what the
  scanner can't work out.
  - The package and domain checks now share one `nearmiss` test. Before, they
    had two copies of the same edit-distance routine that had drifted apart.
    The package check now gets homoglyph folding (`l0dash` → `lodash` is
    caught) and a minimum protected-name length, which stops the
    three-character `vue` from flagging `vuex`. `vue` and `syn` are dropped
    from the popular list since they did nothing there.

- A zip could hide its payload behind padding. The archive expander capped by
  central-directory index, so it looked at the first `max_entries` records
  whatever they were, while the tar expander capped by files emitted: one
  limit, one name, two meanings. Ten thousand empty directory entries, a few
  dozen bytes each, made everything after them invisible. A 600 KB archive
  with its payload at entry 10,001 scanned clean. Both expanders (and the ISO
  and SQLite ones) now use a shared `container::Emitter`, where the cap counts
  files emitted and entries that yield nothing cost nothing. The SQLite
  expander had the same hole with empty tables, closed by the same change.

- Only the first match per rule per line was reported. The regex scanner, the
  main secrets detector, used `Regex::find` where the PII scanner used
  `find_iter`, so two credentials on one line gave one finding. A minified
  bundle is one line, so such a file gave at most one finding per rule however
  many keys it held. Both scanners now use one `text::hits` helper that
  reports every match and handles the line/column maths, and findings are
  ordered by position instead of by rule registration.

- `store gc` deleted findings inside unchanged archives. The stat fast path
  returned only the container's own hash while a full scan returned the whole
  tree, so on a rescan an archive stayed in the scan's `includes` and its
  entries dropped out. Then `gc`, which deletes files no remaining scan
  references, removed them. Two scans and a gc were enough to lose a
  credential the first scan reported. The fast path now returns the same shape
  a scan does: the file plus everything the last scan expanded from it, found
  through a new `Store::containment_index`. A rescan's file count now matches
  the first scan's, where it used to be short by the number of archive
  entries.

- `--fail-on` matched a sibling directory by string prefix. The gate's scope
  check was `path.starts_with(root)` with no separator boundary, so scanning
  `/repo/app` counted a finding under `/repo/app-legacy` and failed the build
  over a tree it never read. That's the bug the scoping fix was meant to
  prevent, one level down.
- Scanning a path that doesn't exist reported success. `exfil scan ./sr
  --fail-on critical` (a typo for `./src`) printed a summary, scanned nothing
  and exited 0, so the gate passed a tree nothing had read. A missing target
  is now an error.

- `search run = nightly` (with spaces) returned nothing. The `run=` branch
  emits two SQL statements, and the index of the one with rows was worked out
  afterwards by a different test than the one that picked the branch:
  `starts_with("run=")` vs `key.trim() == "run"`. They agreed on `run=x` and
  disagreed on `run = x`, which took the graph join and then read the `LET`
  slot. A filter is now parsed once into SQL + binding + result slot, so the
  two can't get out of step.
- `findings_with_ids` claimed to use the search filter's grammar but had its
  own stricter one: it left out `run` and split on `=` without trimming, so
  `rule = aws-key` was an error there and a match in `search`. Both use the
  one parser now.
- A free-text search wasn't trimmed while every `key=value` branch was, so
  `exfil search "aws-key "` (a trailing space from shell completion) found
  nothing while `rule=aws-key ` found everything.
- JUnit reports wrote C0 control characters as-is. They're illegal in XML 1.0
  however they're escaped, so a snippet from an ANSI-coloured log made a
  document every parser rejects, from a command that exited 0. The CI ingest
  failed instead of the build gate.
- Markdown reports only escaped pipes in the snippet. A `|` in a path (legal on
  Linux) added a column and shifted every cell after it, and a backtick in a
  snippet closed the code span early. Every cell is escaped now.
- The PDF reporter dropped the `…` that marks an elision, so a truncated path
  looked complete and pointed nowhere, and PII `•` masks vanished.
  Characters it can't represent are now transliterated instead of deleted.
- `fit::fitted_line` could return a line wider than the width it was given when
  the width left no room for the location.

- Piping any command into `head`, `less` or `grep -m` panicked. Rust ignores
  `SIGPIPE`, so `exfil search | head -5` kept writing past the fifth line until
  the closed pipe showed up as an I/O error, which `println!` turned into a
  backtrace on your terminal. A panic hook now spots that one panic and exits
  0, since a closed reader ends a pipeline, it doesn't fail it. Every other
  panic keeps its message and backtrace. It's a hook instead of restoring the
  default `SIGPIPE` handler because that would need `unsafe`, which this
  workspace denies.

- The MCP `plugin_set` tool stored overrides without validating them. An
  override that fails its field's schema is ignored when the setting is read,
  so an agent got a success reply for a change that never took effect. It now
  validates against the same schemas the CLI does. It couldn't before because
  the plugin registry lived in the CLI binary where the server couldn't see
  it. `PLUGIN_SCHEMAS` and `find_plugin_field` moved to `exfil-remote`, next
  to the plugins that publish them.
- Added the matching `plugin_remove` MCP tool. `plugin_set` had no inverse, so
  an agent could store an override and never remove it.

- `--fail-on` no longer fails a scan on findings from a tree it didn't look at.
  One store can hold several roots, so scanning `./b` could fail a build on a
  critical that only exists under `./a`. The gate is now scoped to the tree
  being scanned. It still checks stored state, not only what this run re-read:
  an incremental scan re-reads just the changed files, and a critical in an
  unchanged file is still a critical.
- A tripped `--fail-on` gate exits 2, not 1. Both used to mean the same thing,
  so CI couldn't tell "findings exceeded your threshold" from "exfil broke".
  Errors still exit 1.

- A `90c` budget no longer runs silently against an uncalibrated model. The
  `c` budget reads a path score as a probability: it stops once the scanned
  files account for a share of the expected findings, which means summing
  them. A model trained on a corpus too small to hold out a calibration set
  keeps the identity map, and its raw likelihood ratios pile up at 0 and 1.
  The sum then wasn't an expectation, the scan stopped at an arbitrary point,
  and the coverage line reported the file count as confidently as any other
  run. `scan` now warns before starting. It stays quiet for `%`/time/size
  budgets, which cap cost and never read the score as a probability, and for
  `--ranked`, which only orders.
  - The stale-ruleset and no-calibration checks are separate `if`s, not match
    arms, because a model can be both and you'd only hear about the first,
    leaving the more serious problem unsaid.
  - `scan` asks `PathModel::has_calibration()`. It reports whether a map was
    fitted, which is a different question from `eval::Report::is_calibrated`
    (whether the probabilities hold up against held-out outcomes). A model can
    have a calibration and still be a bad one, but a model without one is
    certainly not producing probabilities.

- `fit_calibration` took the full-data model and threw it away (`let _ = full;`),
  under a comment promising a check that the map "must not flip the ranking".
  That invariant is real, but it's enforced in `fit_platt` (which refuses a
  slope ≤ 0) and pinned by `eval::tests::calibration_preserves_the_ranking`.
  The parameter is gone and the explanation now sits where the map is put on
  the chains, where a reader would look for it.

- Documentation drift, swept with a script instead of by eye: 14 `file.rs:NNN`
  citations pointed at lines that no longer held the symbol they named, and
  `cli.md`'s handler table had gone stale again after the `hmm` commands
  landed. Every citation is now checked against the symbol's real definition.
  Also fixed: `build_pipeline` was cited in `main.rs` when it lives in
  `engine/setup.rs`, two pages still described scanning "a remote host over
  SSH" (removed several commits ago), the crate count said 13 (it's 12), and
  the layer table still listed `exfil-llm`/`exfil-script`. `exfil-hmm` joins
  the layer diagram and the `hmm` commands join the CLI table.
- A ranked scan could rank differently depending on how the root was typed.
  The path model is trained on the store's canonical `abs` paths, but the walk
  scored whatever you passed, so `exfil scan ./tree` gave the model a
  different token sequence than `exfil scan /abs/path/tree` for the same file,
  and a budget cut somewhere else. The walk now canonicalises once and uses
  that for both the stat lookup and the model, which also removes a duplicate
  `canonicalize` call per candidate.
- A manifest at the root of any archive or disc image was silently skipped.
  Expanded files have a path like `archive.zip!package.json`, where `!` (not
  `/`) separates the container from the entry, so `Path::file_name` returned
  the whole string and a scanner checking `name == "package.json"` never
  matched. The same file one directory deeper (`archive.zip!x/package.json`)
  was found, which made it easy to miss. The new `exfil_core::leaf_name`
  treats `!` as a separator alongside `/` and `\\`, and the supply-chain, AST,
  log and gzip paths all use it. The bug was older than this change and
  affected every container type.
- Removed two dead public items left over from the two-chain rewrite:
  `Chain::posteriors` (the state posteriors the abandoned single-chain read-out
  needed; the classifier scores by likelihood ratio and never computes γ) and
  `Ctx::new` (a convenience constructor with no callers).

- `exfil hmm train` rejected a corpus where no file had a finding but accepted
  one where every file did. That's just as unlearnable, since the negative
  chain is fitted on nothing and every path scores the same. Both cases are
  now reported, in the CLI and over MCP.


- New rules were never applied to unchanged files. The stat fast-path skips a
  file whose size and mtime match the last scan, but that only holds for the
  rules that produced the stored findings. `exfil pull` a new dataset, rescan,
  and every unchanged file was never checked by the new rules. Each scan now
  records a fingerprint of the ruleset it applied
  (`exfil_engine::setup::ruleset_fingerprint`, hashed over built-in plus
  catalog rule names and patterns, order-independent). When the next scan's
  fingerprint differs, the fast-path is skipped and everything is re-examined
  once, then the fast-path resumes. `Summary::ruleset_changed` reports it, and
  a path model trained under different rules now warns instead of ranking on
  stale assumptions.
- A stored path model whose vocabulary was larger than its emission matrices
  (a truncated write, a hand edit, a version skew) indexed out of bounds and
  crashed the scanner mid-walk. Indices are now clamped to the matrix width
  and an empty vocabulary returns the base rate, so a model that can't be
  trusted falls back to knowing nothing instead of taking the process down.
- `--budget`/`--ranked` were accepted and silently ignored for non-path
  targets (`processes`, `host:port`, URLs), so asking to scan 10% quietly ran
  a full scan. `Target::honors_plan()` now checks this: the CLI warns and the
  MCP `scan` tool adds a note. Being misled about coverage is the exact
  problem this feature is meant to prevent.


- The engine read every file fully into memory with no size cap, so one large
  file (a VM image, a database dump, a core file) could use up all RAM, times
  the parallel walk, which could hold one such allocation per thread. Files
  are now capped at `MAX_SCAN_BYTES` (512 MiB) for content scanning only. An
  oversize file is still stat'ed, still hashed (streamed in 1 MiB chunks, so
  memory stays bounded), and still recorded, so filesystem coverage and the
  stat fast-path still work. `scan_remote` applies the same rule, but
  `RemoteFs` returns a whole `Vec<u8>` with no stat, so there it bounds the
  scanning work, not the allocation.
- `SqliteExpander` bounded its output (rows, tables, bytes) but not its input,
  and opening a database means copying every byte to a temp file first. A
  multi-gigabyte `.db` was copied to the temp directory in full, once per
  walker thread, before a single row was read. The new
  `Limits::max_input_bytes` (2 GiB) rejects it before anything is written.
- A file whose name matched a container extension was scanned by nothing at
  all when its content wasn't really that format. The engine decided "is this
  a container?" from `applies(path)`, and expanders match on filename only, so
  a plain text file named `notes.db` (or `.zip`, `.gz`, …) was expanded to
  nothing and then skipped, and its contents never reached a scanner. Content
  now decides: the name-based branch is gone, the expanders declare themselves
  `binary_safe`, and the binary sniff alone routes each file. Real archives
  and databases still expand (and now also reach YARA/ClamAV, which they never
  did), while a text file with a container extension is scanned as text.
  Existing `.db`-named files that aren't SQLite are the most likely to have
  been missed, since the new SQLite expander widened `applies` to a very
  common extension.
- `exfil scan --ports <spec>` with no target quietly fell back to a plain
  passive scan of the current directory instead of erroring. `ports` now
  `requires` a target at the clap level.
- A plugin setting from `[plugins.<name>]` (or, to be safe, a catalog
  override) was used as-is even when it failed the field's schema validation
  (e.g. `top-ports = 0` or `top-ports = 99999` in config).
  `resolve_plugin_setting` now validates at each layer and falls through (with
  a warning) instead of using an out-of-range value.
- `Config::plugin_field` treated a TOML float like a missing field (silently
  falling back to the schema default). It now stringifies floats too, so a
  value invalid for its schema is rejected instead of vanishing as if
  unconfigured.
- `exfil scan <host/cidr> --ports common` with a resolved `top-ports` of 0
  swept zero ports and reported success. `expand_ports` now bails instead,
  the same as for an explicitly empty port spec.
- `plugin_setting` records were keyed by `"{plugin}.{key}"` string
  concatenation, so a plugin/key pair with a `.` in it (e.g. plugin `a.b` key
  `c`) could collide with another pair that concatenates the same (plugin `a`
  key `b.c`). They're now keyed by a real `[plugin, key]` composite record id.

### Security

- Upgraded `yara-x` (0.13 → 1.19), which moves its bundled `wasmtime` from
  29.0.1 to 43.0.2 and clears 16 RustSec advisories, including two critical
  (CVSS 9.0) WebAssembly sandbox escapes reachable through YARA rules pulled
  from remote feeds. Bumped `ratatui` (0.29 → 0.30) with it (needed to resolve
  the shared `unicode-width` pin), which also drops the unsound `lru` 0.12 from
  its dependency path.
