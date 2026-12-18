# Features

- **Parallel scanning**: a gitignore-aware walker spread across threads. Every
  file is read once, blake3-hashed, and handed to each scanner.
- **Graph storage with provenance**: findings are records linked by graph edges
  (`finding → in_file → file`, `scan → includes → file`), addressed by a blake3
  hash of path and content, in a SQLite database you can open with any SQLite
  tool.
- **Known-vulnerability matching (SCA)**: lockfiles for npm
  (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), Python (`poetry.lock`,
  `uv.lock`, `Pipfile.lock`, pinned `requirements*.txt`), Rust (`Cargo.lock`),
  Go (`go.mod`), Ruby (`Gemfile.lock`), PHP (`composer.lock`), .NET
  (`packages.lock.json`, `packages.config`, `*.csproj`,
  `Directory.Packages.props`) and Java (`gradle.lockfile`, `pom.xml`,
  `build.gradle(.kts)`, Gradle version catalogs), Dart (`pubspec.lock`) and
  Elixir/Erlang (`mix.lock`) are matched against a local
  OSV.dev index, using each ecosystem's own version ordering. `pom.xml`
  properties and managed versions, and Gradle variables, are resolved within
  the file.
  Each `vulnerable-dependency` finding names the advisory and CVE, the fixed
  version, the upgrade command for that lockfile's tool, and a link to the
  advisory. OSV's malicious-package reports (`MAL-…`) are flagged as known
  malware. Offline once `exfil dataset update osv://all` has run. A lockfile
  with no data to check it against is reported, never passed as clean.
- **Container images**: `exfil scan image://REF` pulls an image from its
  registry without a Docker daemon, and `docker-daemon://`, `oci://` and
  `docker-archive://` read one from the local Docker or from disk. It scans every file in the final
  filesystem and every file a later layer deleted (with the layer and build
  step that added it), and matches OS packages (dpkg, apk, rpm) against Debian,
  Ubuntu, Alpine, Red Hat, Rocky Linux and AlmaLinux advisories, offline. One
  finding per package per CVE, with the distro's upgrade command.
- **Licenses and SBOM**: `[plugins.license]` allow and deny lists check each
  package's license, from the lockfile or package database when it records
  one, else from deps.dev once `exfil dataset update licenses://deps.dev` has
  looked it up. `exfil sbom` writes the same packages and licenses as
  CycloneDX or SPDX. See [Licenses](configuration.md#licenses-pluginslicense).
- **Supply-chain compromise detection**: dependency manifests (`package.json`,
  `requirements*.txt`, `Cargo.toml`) are checked for known-malicious packages,
  typosquats (Damerau-Levenshtein against popular package names), malicious
  install hooks and cleartext dependency sources.
- **Probability-ranked scanning**: a hidden Markov model over path components
  estimates where findings are likely. It trains on the scans already in your
  store (every recorded file is a sample, and whether it had a finding is the
  label). `exfil scan --ranked` scans worst-first. `--budget 20%` / `30s` /
  `500mb` caps the work and spends it where it counts. A budgeted scan prints
  its coverage and won't combine with `--fail-on`, since a clean result from a
  partial scan doesn't mean the tree is clean. Changed files always rank above
  unchanged ones, since only they can produce new findings.

- **Findings by directory**: every report lists the directories with the most
  findings and each one's share, so you know where to start.

- **Incremental rescans**: a stat fast-path (size + mtime) skips re-reading
  unchanged files. Re-scanned files have their findings replaced, never
  duplicated.
- **Archive-aware**: zip/jar/war/tar/tar.gz/gz are unpacked into virtual files
  that go through the same scanners (depth and size capped against bombs).
  Each is linked to its container in the graph, so a secret in `dist.zip →
  app/.env` is found the same as if it sat on disk.
- **Disc-image aware**: `.iso`/`.img` disc images are expanded into the files
  they contain (`appliance.iso!etc/shadow`), so the normal scanners find a
  secret on installer media or an appliance image. exfil reads the Joliet tree
  when there is one, since it keeps real filenames. Plain ISO 9660 folds them
  to uppercase 8.3, which turns `package.json` into `PACKAGE.JSO` and hides it
  from the supply-chain scanner. The reader is pure Rust, bounds-checked, and
  capped on depth and cycles.

- **SQLite-aware**: `.db`/`.sqlite`/`.sqlite3` files (detected by magic header)
  have every table's rows flattened into a virtual file, with row and table
  counts capped. The same scanners then catch a secret or PII in a database
  column as if it were a plain text file.
- **Binary-signature scanning**: YARA and ClamAV still match raw binary
  content. The text scanners (regex, PII, IOC) skip binary files, since
  matching noise as text only gives garbage findings.
- **Photo and document metadata (EXIF, XMP)**: JPEG, TIFF, HEIC, PNG, WebP,
  DNG, GIF, PSD, SVG and PDF files are read for metadata people share without
  meaning to: GPS coordinates (`exif-gps-location`, shown only to about
  11 km), the camera owner, photographer or author (`exif-camera-owner`), and
  camera or lens serial numbers (`exif-device-serial`). From XMP, also the
  software it was made with (`xmp-editing-software`) and the document ID
  that links an edited copy to its original (`xmp-document-id`). Names,
  serials and IDs are masked.
- **Misconfigurations (Rego)**: Dockerfiles (`Dockerfile`, `Containerfile`,
  `*.dockerfile`) and Kubernetes manifests (each YAML document with an
  `apiVersion` and `kind`) are checked by Rego policies, run in-process with
  regorus. Built in: unpinned base images (`misconfig:DS-0001`), images that
  run as root (`DS-0002`), port 22 exposed (`DS-0004`), `ADD` for local files
  (`DS-0005`), privilege escalation allowed (`KSV-0001`), the `SYS_ADMIN`
  capability (`KSV-0005`), host networking (`KSV-0009`), privileged containers
  (`KSV-0017`) and hostPath volumes (`KSV-0023`).
  Inputs have the same shapes Trivy gives its checks, so a checkout of
  [trivy-checks](https://github.com/aquasecurity/trivy-checks) or your own
  Trivy policies load from `[plugins.rego] policies`. A check with a built-in
  check's ID (or alias) replaces it.
  Terraform (`.tf`) files are read the way conftest reads them
  (`input.resource.<type>.<name>`), with eight built-in checks
  (`misconfig:TF-0001`…`TF-0008`) across AWS, Google Cloud and Azure: public
  S3/Cloud Storage/Azure buckets, SSH or RDP open to the internet, unencrypted
  EBS/EFS/RDS storage, publicly reachable databases, and wildcard IAM
  policies. A value exfil can't resolve without Terraform (`var.x`, a
  reference) stays as its source text, so a check comparing against a literal
  doesn't fire on an unknown. Each file is read on its own, without following
  variables across files or modules. (Trivy's own Terraform checks read a cloud
  model built by its Go code and don't run here.) Helm charts, as directories or
  packaged `.tgz` files (inside other archives too), are rendered with
  `helm template` when `helm` is on `PATH`, and the resulting manifests are
  checked like any other Kubernetes manifest, each reported against the
  template that produced it. Without `helm`, a chart is reported as unchecked,
  not skipped silently.
  CloudFormation templates (YAML or JSON, detected by content: a `Resources`
  map with `AWSTemplateFormatVersion` or an `AWS::` resource type) are read as
  the template object (`input.Resources.<id>`), with six built-in AWS checks
  (`misconfig:CF-0001`…`CF-0006`): public S3 ACL, S3 public-access block open,
  SSH or RDP open to the internet, unencrypted EBS/EFS/RDS, publicly reachable
  RDS, and wildcard IAM. Intrinsic functions are resolved where the template
  knows the value: `!Ref` to a parameter's `Default`, `!FindInMap` through the
  `Mappings` section, and the parameter parts of `!Sub`. So a parameter whose
  default is, say, a public ACL is caught. Anything the template doesn't
  determine (a parameter with no default, a resource reference, a cross-stack
  `Fn::ImportValue`) stays as unresolved text, so a check comparing against a
  literal doesn't fire on a value only known at deploy time. (Trivy's own
  CloudFormation checks read a cloud model built by its Go code and don't run
  here.)
- **Plugin DAG orchestration**: plugins are tasks that declare the artifact
  kinds they consume and produce (`Bytes → Ast → Matches`, `Bytes → Files`). A
  topological scheduler wires them by dependency, so new analyzers slot in
  without touching the engine. Run-level stages go fetch → scan → report.
- **Multiple report formats**: `exfil report --format text|json|markdown`
  renders the findings graph with severity tallies and a risk score.
- **AST-aware analysis**: Python and JavaScript are parsed with tree-sitter and
  checked for dangerous calls (`eval`, `os.system`, `child_process.exec`,
  `pickle.loads`, …) over the syntax tree. The same word in a comment or string
  isn't a false positive like it would be with a regex.
- **Taint analysis**: tracks untrusted input (`input()`, `request.args`,
  `process.argv`, env) through variable assignments into command and
  code-injection sinks. `os.system(request.args['cmd'])` is flagged,
  `os.system('ls')` is not.
- **Datasets and IOC feeds**: `exfil dataset add <name> <ref>` pulls a rule/IOC
  dataset (builtin, local file, or `https://`) into the catalog.
  `exfil dataset update` re-fetches everything configured under `[[update]]`,
  and `exfil dataset` list/get/remove manages what's there. IOCs use the same
  pipeline: content indicators are regex rules, file-hash indicators
  (`sha256:…`) match digests, and fuzzy-hash indicators (`tlsh:T1…`) match
  files within TLSH distance 30, so a rebuilt or patched sample is still
  caught when its exact hash changed.
- **Malware signatures**: a pure-Rust ClamAV-signature scanner matches files
  against `.hdb`/`.hsb` hash signatures and literal `.ndb` body signatures
  (configured under `[plugins.clamav]`). No libclamav needed.
- **YARA**: pure-Rust `yara-x` matches files against YARA rules configured
  under `[plugins.yara]`, with severity and CWE read from each rule's `meta`
  block.
- **One scan command**: `exfil scan [target]` picks what to do from the shape
  of `target`:
  - a local path or nothing scans the directory tree
  - `processes` scans running processes
  - one or more `host:port` grabs TCP banners
  - a host/CIDR with `--ports` sweeps and grabs banners
  - an `http(s)://` URL crawls the site, rendered in headless Chrome by default
    (`--static` for plain HTTP, `--driver` for your own WebDriver server)
  - `image://`, `docker-daemon://`, `oci://` and `docker-archive://` scan a
    container image
  - `git+https://` scans a repository's history, and `npm://`, `pypi://` and
    friends a published package
  - `s3://`, `gs://`, `az://`, `ftp://` and `es+https://` read a bucket, an FTP
    server or an Elasticsearch index

  See [What exfil Analyzes](surfaces.md) for each.

  `-a`/`-p` label the summary active/passive. Otherwise it's inferred from the
  target.
- **Plugin architecture**: scanners, dataset sources and reporters are traits.
  Regex, supply-chain, archive/SQLite expansion, tree-sitter AST, taint, IOC,
  ClamAV and YARA scanning all ship today (see the
  [issue tracker](https://github.com/rangertaha/exfil/issues) for what's next).
- **Single portable binary**: pure Rust, builds on Linux, macOS and Windows.
