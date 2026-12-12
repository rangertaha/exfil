# Features

- **Fast parallel scanning** — gitignore-aware walker fanned out across
  threads; every file is read once, blake3-hashed, and offered to each scanner.
- **Graph storage with provenance** — findings are records linked by real
  graph edges (`finding → in_file → file`, `scan → includes → file`), addressed
  by a blake3 hash of path and content, in a SQLite database you can open
  with any SQLite tool.
- **Known-vulnerability matching (SCA)** — lockfiles for npm
  (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), Python (`poetry.lock`,
  `uv.lock`, `Pipfile.lock`, pinned `requirements*.txt`), Rust (`Cargo.lock`),
  Go (`go.mod`), Ruby (`Gemfile.lock`) and PHP (`composer.lock`) are matched
  against a local OSV.dev index, with each ecosystem's own version ordering.
  Each `vulnerable-dependency` finding names the advisory and CVE, the fixed
  version, the upgrade command for that lockfile's tool, and a link to the
  advisory. OSV's malicious-package reports (`MAL-…`) are flagged as known
  malware. Fully offline once `exfil dataset update osv://all` has run; a
  lockfile with no data to check it against is reported, never passed as
  clean.
- **Container images** — `exfil scan image://REF` pulls an image from its
  registry with no Docker daemon, scans every file in the final filesystem and
  every file a later layer deleted (with the layer and build step that added
  it), and matches its OS packages (dpkg, apk, rpm) against Debian, Ubuntu,
  Alpine, Red Hat, Rocky Linux and AlmaLinux advisories, offline. One finding
  per package per CVE, with the distro's upgrade command.
- **Supply-chain compromise detection** — dependency manifests (`package.json`,
  `requirements*.txt`, `Cargo.toml`) are checked for known-malicious packages,
  typosquats (Damerau-Levenshtein against popular package names), malicious
  install hooks, and cleartext dependency sources.
- **Probability-ranked scanning** — a hidden Markov model over path components,
  trained on the scans already in your store (every recorded file is a sample;
  whether it carried a finding is the label), estimates where findings are
  likely. `exfil scan --ranked` scans worst-first; `--budget 20%` / `30s` /
  `500mb` caps the work and spends it where it counts. A budgeted scan states
  its coverage and refuses to combine with `--fail-on`, because a clean result
  from a partial scan is not evidence a tree is clean. Changed files always
  outrank unchanged ones — only they can produce new findings.

- **Findings by directory** — every report names the directories holding the
  most findings, with each one's share, so you know where to start rather than
  only what is wrong.

- **Incremental rescans, honestly** — a stat fast-path (size + mtime) skips re-reading
  unchanged files; re-scanned files have their findings replaced, never
  duplicated.
- **Archive-aware** — zip/jar/war/tar/tar.gz/gz are unpacked into virtual files
  that flow through the same scanners (depth- and size-capped against bombs),
  each linked to its container in the graph, so a secret inside `dist.zip →
  app/.env` is found exactly as if it sat on disk.
- **Disc-image aware** — `.iso`/`.img` disc images are expanded into the files
  they contain (`appliance.iso!etc/shadow`), so a secret on installer media or
  an appliance image is found by the ordinary scanners. Reads the **Joliet**
  tree when present, which preserves real filenames — plain ISO 9660 folds them
  to uppercase 8.3, turning `package.json` into `PACKAGE.JSO` and hiding it from
  the supply-chain scanner. Pure-Rust reader, bounds-checked, depth- and
  cycle-capped.

- **SQLite-aware** — `.db`/`.sqlite`/`.sqlite3` files (sniffed by magic header)
  have every table's rows flattened into a virtual file, row/table-count
  capped, so the same scanners catch a secret or PII value sitting in a
  database column exactly as if it were a plain text file.
- **Binary-signature scanning** — YARA and ClamAV still match raw binary
  content directly; text-oriented scanners (regex, PII, IOC) skip binary
  files, since matching noise as text would only produce garbage findings.
- **Photo metadata (EXIF)** — JPEG, TIFF, HEIC, PNG, WebP and DNG photos are
  read for the metadata people share without meaning to: GPS coordinates
  (`exif-gps-location`, shown only to about 11 km), the camera owner or
  photographer (`exif-camera-owner`), and camera or lens serial numbers
  (`exif-device-serial`), with names and serials masked.
- **Misconfigurations (Rego)** — Dockerfiles (`Dockerfile`, `Containerfile`,
  `*.dockerfile`) and Kubernetes manifests (each YAML document with an
  `apiVersion` and `kind`) are checked by Rego policies, evaluated in-process
  with regorus. Built in: unpinned base images (`misconfig:DS-0001`), images
  that run as root (`DS-0002`), port 22 exposed (`DS-0004`), `ADD` for local
  files (`DS-0005`), privilege escalation allowed (`KSV-0001`), the
  `SYS_ADMIN` capability (`KSV-0005`), host networking (`KSV-0009`),
  privileged containers (`KSV-0017`) and hostPath volumes (`KSV-0023`).
  Inputs have the shapes Trivy gives its checks, so a checkout of
  [trivy-checks](https://github.com/aquasecurity/trivy-checks) or your own
  Trivy policies load from `[plugins.rego] policies`; a check with a built-in
  check's ID (or alias) replaces it.
  Terraform (`.tf`) files are read the way conftest reads them
  (`input.resource.<type>.<name>`), with eight built-in checks
  (`misconfig:TF-0001`…`TF-0008`) across AWS, Google Cloud and Azure: public
  S3/Cloud Storage/Azure buckets, SSH or RDP open to the internet, unencrypted
  EBS/EFS/RDS storage, publicly reachable databases, and wildcard IAM
  policies. A value exfil cannot resolve without Terraform (`var.x`, a
  reference) is left as its source text, so a check that compares against a
  literal does not fire on an unknown — each file is read on its own, without
  following variables across files or modules. (Trivy's own Terraform checks
  read a cloud model built by its Go code and do not run here.) Helm charts
  are rendered with `helm template` when `helm` is on `PATH`, and the manifests
  they produce are checked like any other Kubernetes manifest, each reported
  against the template that produced it; without `helm`, a chart is reported as
  unchecked rather than skipped silently.
  CloudFormation templates (YAML or JSON, detected by content — a `Resources`
  map with `AWSTemplateFormatVersion` or an `AWS::` resource type) are read as
  the template object (`input.Resources.<id>`), with six built-in AWS checks
  (`misconfig:CF-0001`…`CF-0006`): public S3 ACL, S3 public-access block open,
  SSH or RDP open to the internet, unencrypted EBS/EFS/RDS, publicly reachable
  RDS, and wildcard IAM. Intrinsic functions are resolved within the template
  where their value is known there — `!Ref` to a parameter's `Default`,
  `!FindInMap` through the `Mappings` section, and the parameter parts of
  `!Sub` — so a parameter whose default is, say, a public ACL is caught.
  Anything the template does not determine (a parameter with no default, a
  resource reference, a cross-stack `Fn::ImportValue`) is kept as unresolved
  text, so a check comparing against a literal does not fire on a value only
  known at deploy time. (Trivy's own CloudFormation checks read a cloud model
  built by its Go code and do not run here.)
- **Plugin DAG orchestration** — plugins are tasks declaring the artifact kinds
  they consume/produce (`Bytes → Ast → Matches`, `Bytes → Files`); a
  topological scheduler wires them by dependency, so new analyzers slot in
  without touching the engine. Run-level stages sequence fetch → scan → report.
- **Multiple report formats** — `exfil report --format text|json|markdown`
  renders the findings graph with severity tallies and a risk score.
- **AST-aware analysis** — Python and JavaScript are parsed with tree-sitter and
  checked for dangerous calls (`eval`, `os.system`, `child_process.exec`,
  `pickle.loads`, …) over the syntax tree, so the same word in a comment or
  string is not a false positive the way a regex would make it.
- **Taint analysis** — tracks untrusted input (`input()`, `request.args`,
  `process.argv`, env) through variable assignments into command/code-injection
  sinks, so `os.system(request.args['cmd'])` is flagged while `os.system('ls')`
  is not — the attacker-controlled flow, not just the dangerous call.
- **Datasets & IOC feeds** — `exfil dataset add <name> <ref>` pulls a rule/IOC
  dataset (builtin, local file, or `https://`) into the catalog,
  `exfil dataset update` re-fetches everything configured under `[[update]]`,
  and `exfil dataset` list/get/remove manages what is there. IOCs ride the same pipeline: content
  indicators are regex rules, file-hash indicators (`sha256:…`) match digests.
- **Malware signatures** — a pure-Rust ClamAV-signature scanner matches files
  against `.hdb`/`.hsb` hash signatures and literal `.ndb` body signatures
  (configured under `[plugins.clamav]`), no libclamav needed.
- **YARA** — pure-Rust `yara-x` matches files against YARA rules configured
  under `[plugins.yara]`, with severity/CWE read from each rule's `meta` block.
- **Unified scan target** — one `exfil scan [target]` command dispatches on the
  shape of `target`: a local path or nothing scans the directory tree,
  `processes` scans running processes, one or more `host:port` grabs TCP
  banners, a host/CIDR with `--ports` sweeps and grabs banners, and an
  `http(s)://` URL crawls the site, rendered in headless Chrome by default
  (`--static` for plain HTTP, `--driver` for your own WebDriver server). `-a`/`-p`
  label the summary active/passive; it's otherwise inferred from the target.
- **Plugin architecture** — scanners, dataset sources, and reporters are traits;
  regex, supply-chain, archive/SQLite expansion, tree-sitter AST, taint, IOC,
  ClamAV, and YARA scanning all ship today (see the
  [issue tracker](https://github.com/rangertaha/exfil/issues) for what's next).
- **Single portable binary** — pure Rust, builds on Linux, macOS, and Windows.
