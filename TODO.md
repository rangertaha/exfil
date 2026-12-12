# TODO

Open work, grouped by area. Check items off as they land and move anything
big into a GitHub issue.

## Correctness and trust

- [x] Suppression and baseline: `.exfilignore`, inline `exfil:ignore` with a
      reason, a baseline file, and suppressed findings kept for the audit trail
- [x] Accuracy regression corpus, precision and recall measured in CI
- [x] Grow the corpus: Go, Java and Ruby calls, Kubernetes, Dockerfile and
      Terraform checks, and AWS's documentation keys as a clean case
- [ ] Keep growing it: images, and real-world false positives as they're
      reported
- [x] Record the dataset versions and OSV snapshot in every report
- [x] Pin a dataset snapshot so a scan can be rerun against the same data
- [ ] Signed releases: cosign signatures, SLSA provenance and an SBOM per release
- [ ] Signed, published datasets so `exfil dataset update` works without
      `--from-source`
- [x] Versioning and deprecation policy, and frozen JSON and SARIF schemas
- [x] Per-finding docs with remediation, linked from findings by rule id

## Integration and distribution

- [x] GitHub Action with SARIF upload to code scanning
- [ ] Version tags for the Action (`@v0.1.0`), so users don't pin `@main`
- [ ] A release with Linux ARM64 and Intel macOS builds; 0.0.1 has neither,
      so the Action fails on those runners
- [x] pre-commit hook
- [x] Document the `--fail-on` exit codes
- [ ] `cargo install`, Homebrew tap, container image, deb/rpm, Scoop/winget
- [ ] Published benchmarks against trivy, grype and semgrep
- [x] Watch mode: update datasets, scan, diff, and exit non-zero on new
      critical or high findings
- [x] SBOM output, CycloneDX and SPDX
- [x] Licenses in the SBOM
- [x] SBOM for image targets
- [x] License detection with an allow/deny policy
- [ ] Licenses for Cargo, Go, Python and Ruby packages, which their
      lockfiles don't record

## Ecosystems

- [x] Maven: resolve `${property}` versions from `<properties>`
- [x] Gradle version catalogs (`libs.versions.toml`) and `libs.*` aliases
- [x] Gradle map-form and interpolated dependency declarations
- [x] Dedupe `<dependencyManagement>` against `<dependencies>`, keep
      classifiers distinct
- [x] Share the XML scanning between the NuGet and Maven parsers
- [x] NuGet range versions (`[1.0,2.0)`)
- [ ] NuGet floating versions (`1.0.*`), which need the feed to resolve
- [x] Pub (Dart) and Hex (Erlang/Elixir)
- [x] BerkeleyDB and NDB rpm databases in images
- [ ] Unfixed CVEs on Red Hat, Rocky and Alma: OSV only carries released
      fixes, so this needs Red Hat's CSAF/VEX data
- [ ] Debian `TEMP-…` tracker entries, which aren't in OSV

## OS and platform inventory

- [ ] NVD CVE/CPE matching for packages installed without a pinned version
- [ ] Windows software inventory (registry, MSI, Chocolatey, winget, Scoop,
      PowerShell modules)
- [ ] Windows patch level against MSRC advisories
- [ ] PE version resources, Authenticode checks and .NET assembly metadata
- [ ] Vulnerable drivers against LOLDrivers and Microsoft's block list
- [ ] Windows config checks (`web.config`, unquoted service paths, ACLs,
      registry hives) and path handling (ADS, `\\?\`, reparse points)
- [ ] macOS inventory (pkgutil, `.app` bundles, Homebrew) and Mach-O parsing
- [ ] Android `.apk`/`.aab` and iOS `.ipa` scanning

## Targets

- [x] Local Docker images, `docker save` and OCI layout tarballs
- [x] containerd and Podman image stores
- [ ] Windows base image inventory
- [ ] Remote Windows hosts over WinRM or SMB
- [x] Package targets: `npm://`, `pypi://`, `crates://`
- [x] More package targets: Maven Central, RubyGems, Go modules, NuGet
- [x] Git repository targets, including secrets in history
- [x] Cloud storage targets: `s3://`, `gs://`, `az://` (public buckets)
- [ ] Signed bucket access: AWS SigV4, GCS and Azure credentials
- [x] Datastore targets: Elasticsearch and OpenSearch
- [ ] FTP targets
- [ ] Kubernetes in-cluster scanning: a `k8s://` target, an exfil container
      image and a read-only ClusterRole
- [x] Crawler: sitemaps and a delay between requests
- [x] Crawler: logged-in crawling (cookies, and headers for the plain crawl)
- [ ] SSH pivot to hosts found in findings, opt-in with a host allowlist

## Known issues

- [x] Suppressions apply to `exfil search`, the scan's live output and MCP
      `search`/`stats`, not only reports and the gate
- [x] Unused dependencies (`tree-sitter-sequel`, `serde_json` in
      `exfil-model`) and the unused workspace `repository` field
- [ ] Dependabot alert #135 (`cookie` 0.16 via `webdriver`) shows open on
      GitHub. `deny.toml` ignores it with the reason; dismiss it there too,
      and drop the ignore once `webdriver` moves to cookie 0.18
- [x] `interrupting_a_rendered_crawl_leaves_no_chrome_behind` is flaky on
      Linux CI: an interrupt during Chrome's launch can leave its profile
      directory behind
- [x] `a_page_that_never_goes_idle_is_still_recorded` asserts a crawl
      finishes in under 10 s, which a loaded machine can miss

- [ ] Baseline fingerprints use the snippet, so `--show-secrets` or an edit
      on the same line brings a baselined finding back
- [x] Relative finding paths are resolved against the current directory, so
      `exfil search` or the MCP server run from elsewhere miss `.exfilignore`
      and baselines. Store the scan root with each run
- [x] One byte budget across nested archives, not 256 MiB per container
- [x] SARIF columns: the run says `columnKind: unicodeCodePoints`, which is
      what exfil counts
- [x] Line numbers in pubspec.lock and version catalogs can point at an
      earlier entry with the same key
- [x] RPM epochs as a purl `epoch=` qualifier

## Performance

- [x] Timing per stage and scanner, with a JSON export (`--timings-json`)
- [x] Timing per source for remote targets, and peak memory (Linux)
- [x] Write to the store in batches of 256 files (about 19% less store time)
- [ ] Write to the store while the walk runs. Tried with a writer task: no
      gain in a debug build, where SQLite is unoptimized and the walk already
      uses every core. Measure on a release build before trying again
- [ ] Reuse YARA scanners across files (blocked: `yara_x::Scanner` isn't
      `Send` and the workspace denies `unsafe`)

## MCP

- [ ] Run any task or pipeline over MCP, with per-call timings
- [ ] Decide whether MCP `scan` applies the CLI's path, active-scan and model
      checks

## Detection content

- [ ] Trivy's Terraform and CloudFormation checks, Terraform variables across
      modules, CloudFormation nested stacks and `Fn::ImportValue`
- [ ] Per-field line numbers in manifests
- [x] Helm charts inside archives, and subcharts
- [x] Fetch trivy-checks with `exfil dataset update trivy://checks`
- [ ] Sigma, Nuclei, capa, Semgrep and Suricata/Snort rules
- [x] Neo23x0 signature-base and abuse.ch Feodo Tracker as dataset sources
- [ ] URLhaus, ThreatFox and MalwareBazaar, which now need an abuse.ch
      Auth-Key (MalwareBazaar also carries the TLSH hashes fuzzy matching
      needs)
- [x] Fuzzy hashing (TLSH)
- [x] XMP photo metadata
- [x] A starter path model so ranked scans work on a fresh install

## Refactors

- [x] Typed `Dataset` enum instead of reference strings
- [x] One HTTP client builder and capped body reader, with caps on the
      `exfil-source` downloads
- [x] One reporter table for `FORMATS`, `reporter_for` and MCP's format list
- [x] Move the pre- and post-scan checks the CLI and MCP both run into one place
      (`Target::check_allowed`; MCP calls it once the parity question below
      is decided)
