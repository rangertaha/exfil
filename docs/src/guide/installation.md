# Installation

exfil is a single binary written in pure Rust. It builds on Linux, macOS and
Windows.

## From a release

Each [release](https://github.com/rangertaha/exfil/releases) has archives for
Linux (x86_64, ARM64), macOS (Apple Silicon, Intel) and Windows, with man
pages and shell completions inside.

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

Next to each archive in a release are:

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

Releases up to 0.0.3 only have the `.sha256`.

Once installed, head to the [Quick Start](quick-start.md).
