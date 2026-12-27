# Installation

exfil is a single binary written in pure Rust. It builds on Linux, macOS and
Windows.

## From a release

Each [release](https://github.com/rangertaha/exfil/releases) has archives for
Linux (x86_64, ARM64), macOS (Apple Silicon, Intel) and Windows, with man
pages and shell completions inside.

## Debian, Ubuntu, Fedora, RHEL

Releases also have `.deb` and `.rpm` packages for x86_64 and ARM64. They put
the man pages and the bash, zsh and fish completions where your system looks
for them.

```sh
sudo apt install ./exfil_0.0.5-1_amd64.deb
sudo dnf install ./exfil-0.0.5-1.x86_64.rpm
```

The Linux builds are made on Ubuntu 24.04, so an older system may not have a
new enough glibc (2.39) for them. There, use `cargo install`. The x86_64
builds of 0.0.3 and 0.0.4 need glibc 2.43.

## Container image

```sh
docker run --rm -v "$PWD:/src:ro" ghcr.io/rangertaha/exfil
```

That scans the current directory. The image runs exfil as root, so it can read
files only their owner can read, and keeps the store and downloaded data in
`/var/lib/exfil`, outside what it scans. Give that a volume to keep them
between runs:

```sh
docker run --rm -v exfil:/var/lib/exfil -v "$PWD:/src:ro" ghcr.io/rangertaha/exfil scan . --fail-on high
docker run --rm -v exfil:/var/lib/exfil ghcr.io/rangertaha/exfil report
```

Tags follow the releases: `0.0.5`, `0.0`, `0` and `latest`. The image is for
linux/amd64 and linux/arm64.

## From crates.io

```sh
cargo install exfil-cli
```

## From a source checkout

```sh
# install the binary onto your PATH
cargo install --path crates/exfil-cli

# or just build it
cargo build --release   # binary at target/release/exfil
```

## Verify

```sh
exfil --help
```

## Verifying a download

Next to each archive and package in a release are:

- `.sha256`, its checksum
- `.sigstore.json`, a cosign signature made by the release workflow, with no
  long-lived key: the certificate in it names the workflow and the tag
- `exfil.provenance.sigstore.json`, SLSA build provenance for all the
  archives, also kept by GitHub as an attestation
- `exfil.cyclonedx.json` and `exfil.spdx.json`, the SBOM: every crate in
  `Cargo.lock`, written by `exfil sbom`, so it also lists crates only the tests
  use. Each has its own `.sigstore.json`

Check the checksum

```sh
sha256sum -c exfil-x86_64-unknown-linux-gnu.tar.gz.sha256
```

Check the signature with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)

```sh
cosign verify-blob \
  --bundle exfil-x86_64-unknown-linux-gnu.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/rangertaha/exfil/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  exfil-x86_64-unknown-linux-gnu.tar.gz
```

Check the provenance with the GitHub CLI

```sh
gh attestation verify exfil-x86_64-unknown-linux-gnu.tar.gz --repo rangertaha/exfil
```

Check the container image

```sh
cosign verify ghcr.io/rangertaha/exfil:latest \
  --certificate-identity-regexp '^https://github.com/rangertaha/exfil/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/rangertaha/exfil:latest --repo rangertaha/exfil
```

Releases up to 0.0.3 only have the `.sha256`, and no packages or image.

Once installed, head to the [Quick Start](quick-start.md).
