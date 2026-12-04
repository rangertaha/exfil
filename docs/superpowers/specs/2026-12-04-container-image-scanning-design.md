# Container image scanning — design

Date: 2026-12-04
Status: approved 2026-12-04
Builds on: `2026-12-04-osv-dependency-vulns-design.md` (branch `feat/osv-vulns`)

## Intent

exfil is meant to replace Trivy and Snyk. After dependency CVE matching, the
next gap is `trivy image`: point the tool at a container image and learn what
in it is vulnerable or leaked. That means vulnerable OS packages (openssl in a
Debian base layer), vulnerable app dependencies (lockfiles baked into the
image), secrets, and malware.

The user wants images from all three places they live (a registry, the local
Docker/Podman daemon, and saved tarballs) and chose to **start with the
registry**. This document designs the whole feature and scopes **part 1**:
registry pull and OS-package CVEs. Parts 2 and 3 (tarballs and OCI layout
directories; local Docker/Podman) are new ways to get the same layers in, and
reuse everything after that point.

## What exists today

- The archive expander (`exfil-scan/src/expand.rs`) opens tarballs, so a
  `docker save` file is partly scanned already. But it holds whole entries in
  memory and skips any entry over 32 MiB (`container.rs` `Limits`). Most real
  layers are bigger, so most of an image is never seen.
- It has no idea of layers. A file deleted by a later layer (an overlay
  "whiteout", `.wh.<name>`) is reported as if present.
- Nothing reads OS package databases, and the OSV index covers only six
  language ecosystems.
- Remote scans plug in through `exfil_engine::RemoteFs` (`list`/`read`) and
  `scan_remote`, and targets are resolved in `exfil-remote/src/target.rs`.

## Goals (part 1)

- `exfil scan image://REF` (for example `image://ghcr.io/org/app:1.4`,
  `image://nginx`, `image://REF@sha256:…`) pulls the image from its registry
  directly, with no Docker installed, and scans it. The MCP `scan` tool
  accepts the same spec.
- **Final filesystem view:** layers are applied in order, whiteouts and
  opaque directories honoured, and every scanner already in the pipeline runs
  over the files that would actually exist in a container. That covers
  secrets, malware, YARA/ClamAV, PII, lockfile CVEs and AST rules.
- **OS-package CVEs:** read the installed-package database, work out the
  distro release from `/etc/os-release`, and match each package against OSV
  advisories for that release, offline, using the existing download-once
  model. Supported in part 1:
  - Debian and Ubuntu: `var/lib/dpkg/status`, plus `var/lib/dpkg/status.d/*`
    for distroless images.
  - Alpine: `lib/apk/db/installed`.
  - Red Hat family (RHEL/UBI, Rocky, Alma, Fedora, Amazon Linux 2023):
    `var/lib/rpm/rpmdb.sqlite`.
- **Secrets in every layer:** a secret added in one layer and deleted in a
  later one is still in the image and can be extracted by anyone who pulls
  it. Secret, malware and PII scanners therefore also run over files that
  only exist in earlier layers. Those findings say "layer N, deleted in
  layer M". Package and CVE checks use only the final view.
- **Provenance:** every finding names the layer that added the file and that
  layer's build step from the image config history (for example
  `RUN pip install -r requirements.txt`), so the user knows which Dockerfile
  line to change.
- **Fix help, as for lockfiles:** an OS-package finding names the installed
  version, the advisory and CVE, the fixed version for that release, the
  upgrade command (`apt-get install --only-upgrade pkg`, `apk upgrade pkg`,
  `dnf upgrade pkg`) and the osv.dev link. When the advisory has no fixed
  version for that release, it says `no fix released yet`.
- **Never silently clean**, matching the OSV gate rule the user chose:
  - an image whose distro isn't recognised, or whose package database
    isn't supported (rpm BerkeleyDB/NDB), gets an Info finding naming what
    wasn't checked;
  - missing OSV data for that distro gets the existing "no data — run:
    exfil dataset update osv://…" finding, which counts as an unchecked
    lockfile for `--fail-on` once the user has opted in.

## Non-goals

- Part 2 (tarballs, OCI layout directories) and part 3 (Docker/Podman daemon)
  are separate plans.
- Scanning a running container, a Kubernetes cluster, or a host root
  filesystem (`/`) for OS packages. The parsers are written so a later
  "rootfs" target can reuse them.
- Language-runtime packages that live outside lockfiles: jar manifests,
  Python `site-packages` metadata, Go binaries' embedded module info,
  node_modules `package.json`. These are a valuable follow-up, because
  images often ship installed packages with no lockfile.
- Image config and misconfig checks (running as root, `latest` tags,
  exposed ports). That belongs to the IaC/misconfig project.
- Signing and attestation verification, SBOM output, pushing anything to a
  registry.
- Distros beyond the list above (SUSE, Wolfi/Chainguard, Photon, …). They
  are follow-ups once the dpkg/apk/rpm comparators exist; Wolfi and
  Chainguard are apk.

## Anti-goals

- Shelling out to `docker`, `skopeo` or `crane` to pull. The point is one
  self-contained tool; the user cited Trivy's own compromise.
- Loading whole layers into memory. A multi-GB image must scan in bounded
  memory.
- Reporting a deleted file as present, or a deleted secret as gone.

## Approaches considered

- **A. Images as a scan target (chosen).** A registry client fetches the
  manifest, config and layers into a digest-addressed cache. A layered
  filesystem view is built from layer indexes, and files are fed to the
  existing pipeline. Tarballs and the daemon later become other layer
  sources. Most new code, but correct for real-sized images, whiteouts and
  provenance.
- **B. Pull to a tarball and reuse the archive expander.** Less code, but the
  expander is in-memory with a 2 GiB cap, and whiteouts and layer provenance
  would be bolted onto zip-oriented code that every later part pays for.
- **C. Shell out to skopeo/crane/docker.** Rejected (anti-goal).

The user picked A.

## Design

### Image reference and target

- New target shape `image://REF`, parsed in `exfil-remote/src/target.rs` as
  `Target::Image`. The scheme is explicit because a bare `ghcr.io/org/app:1.4`
  is also a valid relative path. *My call:* `image://`. Parts 2 and 3 add
  their own shapes, for example `image://./app.tar` or `docker://name`, to
  be settled in their plans.
- Reference normalisation follows Docker's rules: no registry means
  `docker.io`, a single-segment Docker Hub name gets `library/`, no tag means
  `latest`, and a digest wins over a tag.
- An image scan is `Mode::Active` (it reaches the network) and does not honour
  `--budget`, like the web and TCP targets.

### Registry client (new, in `exfil-remote`)

- Registry HTTP API v2 over the existing `reqwest`:
  - anonymous or token auth: follow the `WWW-Authenticate: Bearer realm=…`
    challenge, with Basic credentials when the user has them;
  - manifests: Docker schema 2, OCI image manifest, and manifest lists or OCI
    indexes. Schema 1 is rejected with a clear error.
- **Platform:** from a multi-platform index, pick `linux/<host arch>` by
  default. `--platform os/arch[/variant]` (and the MCP equivalent) overrides
  it. Without a match, the scan fails listing the platforms available.
- **Credentials:** read `~/.docker/config.json`, or `$DOCKER_CONFIG`, plus
  Podman's `${XDG_RUNTIME_DIR}/containers/auth.json`:
  - `auths` entries are used as-is;
  - `credsStore` and `credHelpers` run the user's configured
    `docker-credential-<name>` program, which is how ECR, GCR and ACR logins
    work. That executes a program the user's own Docker config names, so the
    first use prints which helper ran.
  - Credentials are sent only to the registry they belong to, never on a
    redirect to a different host (blob storage such as S3 presigned URLs).
- **Cache:** blobs are stored by digest under `catalog_dir()/images/blobs/sha256/`.
  - Every blob is streamed to disk, its sha256 is verified, and it is then
    renamed into place.
  - A mismatch is an error, never a scan of unverified bytes.
  - A cached blob is never re-downloaded, so rescanning an image, or a new
    tag sharing base layers, fetches only what changed.
  - `exfil dataset prune-images`, or a config `max-cache` setting, bounds
    the cache. *My call; the builder picks the exact surface.*
- **Size bound:** a configurable maximum total compressed image size,
  default 10 GiB. Over it, the scan stops with an error that says so.
- Layer compression: gzip, zstd (OCI) and uncompressed.

### Layered filesystem view

- Each layer is read once, streaming, into an index of
  `path → (layer, kind, size, offset within the decompressed stream)`,
  recording whiteouts (`.wh.name`) and opaque markers (`.wh..wh..opq`).
- The final view is computed from the indexes. Each file in it is read back
  from its own layer on demand, so memory holds one file at a time.
- Files deleted or overwritten later form the "earlier layers only" set. They
  are fed only to scanners that look for leaks: secrets, malware/YARA/ClamAV
  and PII. Package and lockfile scanners don't receive them.
- Symlinks are resolved inside the image's own root, never on the host.
  Hardlinks resolve to their target, and device files are ignored.
- Per-file limits match today's (`max_file_bytes` 32 MiB): a larger file is
  skipped for content scanning, counted, and reported once per image.
  Package databases are small and never hit this limit.
- Paths stored for findings take the form `REF@sha256:<digest>!/etc/app.conf`,
  using the existing `container!inner` convention. The host is the registry.
  The resolved digest is always recorded, so a scan of `:latest` stays
  traceable.

### OS packages and their CVEs

- **Distro detection:** read `etc/os-release` (falling back to
  `usr/lib/os-release`, then `etc/alpine-release`) from the final view, and
  map `ID` plus `VERSION_ID` to the OSV ecosystem string:
  - Debian: `Debian:12`.
  - Ubuntu: `Ubuntu:22.04:LTS` or `Ubuntu:24.10`.
  - Alpine: `Alpine:v3.20`, from major.minor.
  - Rocky and Alma: `Rocky Linux:9`, `AlmaLinux:9`.
  - RHEL and UBI: the matching `Red Hat:enterprise_linux:9…` streams.
  - Fedora and Amazon Linux: map them if OSV has an ecosystem for them;
    otherwise they get the "not checked" Info finding.
- **Parsers:**
  - dpkg `status` / `status.d`: binary package, version, and `Source:`
    (name and version). Debian and Ubuntu advisories are keyed by the
    **source** package. Only `Status: install ok installed` entries count.
  - apk `installed`: `P:` name, `V:` version, and `o:` origin. Alpine
    advisories are keyed by origin.
  - rpm `rpmdb.sqlite`: decode the RPM header blobs in the `Packages` table
    for name, epoch, version, release, arch and source rpm. BerkeleyDB
    `Packages` and NDB `Packages.db` are detected and reported as
    "package list not checked: unsupported rpm database".
- **Version comparators,** added to `vuln/version.rs` and each tested
  against its upstream reference cases:
  - dpkg: epoch, upstream and revision, with `~` sorting low;
  - apk: Alpine's version rules, including suffixes such as `_rc`, `_p`
    and `-r`;
  - rpm: EVR with `rpmvercmp`, including `~` and `^`.
- **Ecosystems:** `Ecosystem` gains Debian, Ubuntu, Alpine, Rocky Linux,
  AlmaLinux and Red Hat.
  - Each downloads as one OSV `all.zip`; the index keeps the release
    qualifier, so `Debian:11` and `Debian:12` advisories never cross.
  - Downloads stream to disk. Today `osv.rs` `update` holds the whole zip in
    memory, which is not acceptable for Ubuntu's ~920 MB export.
- **Wiring:** the image layer source knows the distro before the package
  database is scanned. How that fact reaches the per-file `VulnScanner` is
  the builder's call. One way is a synthesised virtual file per image that
  carries distro plus package list; another is a scan-scoped context. The
  requirement is that a package database is never matched without its
  release.
- **Findings** (one per binary package per CVE, see below) reuse the rules: `vulnerable-dependency` for CVEs,
  `vulnerability-data-missing` and `dependency-check-incomplete` for
  coverage gaps. Snippet example:
  `openssl 3.0.11-1~deb12u2 (source openssl) — DSA-5532-1 (CVE-2023-5678): … — fix: upgrade to 3.0.13-1~deb12u1 (apt-get install --only-upgrade openssl) — added by layer 1: debian:12 base — https://osv.dev/vulnerability/…`.
  As in today's lockfile findings, no fixed version means `no fix released
  yet`.

### Severity, counting and unfixed CVEs (builder check — my calls)

- **Severity:** the distro's own rating wins where it has one (Debian
  `urgency`, Ubuntu priority, Red Hat severity), then the record's CVSS v3/v4
  vector, then — for records with neither, such as `DSA-…` and Rocky `RLSA-…`
  — the severity of any other downloaded advisory sharing the same CVE alias,
  then Medium. Checked against live OSV data: `DEBIAN-CVE-*`, `ALPINE-CVE-*`
  and `UBUNTU-CVE-*` records carry CVSS v3; `DSA-*` and `RLSA-*` do not.
- **Counting unit:** one finding per **binary package per CVE**, matching
  Trivy, so smoke-test counts are comparable. Advisories that share a CVE
  (`DSA-5532-1` and `DEBIAN-CVE-2023-5678`, or a GHSA and a RUSTSEC) merge
  into one finding that lists every advisory id. An advisory with no CVE
  alias counts as its own unit. This also fixes the GHSA/RUSTSEC duplicate
  left over from the lockfile project, for lockfiles too.
- **Unfixed CVEs:** reported, marked `no fix released yet`, and counted by
  `--fail-on` by default, as Trivy does. A new `--ignore-unfixed` flag (and
  config key `vuln.ignore-unfixed`) drops them from findings and the gate.

### Identity in the store and the gate (builder check — my calls)

- Today a file record is keyed by its content hash (`upsert_file`,
  `clear_findings`). Images share base layers, so under that key, scanning
  image B would overwrite image A's paths, layers and findings for every
  shared file. **Requirement:** files scanned from an image are stored per
  occurrence, i.e. keyed by image digest + path + layer as well as content, so
  two images, and an earlier-layer copy plus a final copy within one image,
  never overwrite each other. How (a derived record id, a new field) is the
  builder's call; reports, search, SARIF and MCP keep working on the records.
- `--fail-on` for an image scan is scoped to that image's digest (the
  `REF@sha256:<digest>!` path prefix), never to everything in the store.
- **Not-checked images and the gate**, following the user's earlier rule
  ("fail once opted in"): an image whose OS packages could not be checked
  (unrecognised distro, unsupported rpm database, missing data) counts as
  unchecked, failing `--fail-on` once vulnerability data is opted in and
  warning before that. An image with **no** package database (scratch,
  static binaries) has nothing to check: no finding, and the summary says
  `no OS packages`.
- **Credentials over MCP:** the MCP `scan` tool uses the same credentials as
  the CLI, credential helpers included; its result text names any helper
  that ran, since there is no terminal to print to.

### Reporting and CLI

- Per-image summary line after the scan: digest, platform, distro, layer
  count, packages checked, and files skipped as too large.
- Everything else (store, search, report formats including SARIF,
  `--fail-on`, MCP) works unchanged, because findings are ordinary findings.

### Testing

- Registry client against a local in-process test registry (an HTTP server in
  the test) serving a hand-built image: token auth challenge, manifest list
  platform selection, gzip and zstd layers, digest mismatch rejection, and
  no credentials on cross-host redirects.
- Layered view with whiteouts, opaque directories, an overwritten file, a
  symlink escaping root, and a secret deleted in a later layer.
- Parsers against real `status`, `installed` and `rpmdb.sqlite` files taken
  from public base images (small, committed as fixtures).
- Comparators against upstream test vectors.
- One end-to-end CLI test: `exfil scan image://127.0.0.1:PORT/test:1` against
  the test registry with a fixture OSV index, offline apart from the local
  registry.
- Real-world smoke test (not CI): `debian:12`, `alpine:3.20`, `ubi9` and a
  distroless image, compared against Trivy's findings for the same digests.

## Decided by the user

1. **Ubuntu is its own opt-in.** `osv://all` covers the language ecosystems
   plus Debian, Alpine, Rocky Linux, AlmaLinux and Red Hat. Ubuntu's ~920 MB
   export downloads only with `exfil dataset update osv://ubuntu`. Until then,
   Ubuntu images get the usual "no Ubuntu vulnerability data — run: exfil
   dataset update osv://ubuntu" finding and count as unchecked for the gate.

## Left to the builder

The registry client's internal structure; whether to use a crate for OCI
types (`oci-spec`) or for the distribution protocol (`oci-client`) versus
hand-rolled `reqwest` calls; the exact cache-pruning surface; and how distro
context reaches the vuln scanner, within the requirement above.
