# Contributing to exfil

Thanks for your interest in exfil. This guide covers the workflow, the quality
gate, and the conventions the codebase already follows.

## Project shape

exfil is a Cargo workspace of small library crates plus a thin CLI binary
(`crates/exfil-cli`, the `exfil` binary). The architecture is described in
[`docs/src/architecture/`](docs/src/architecture/) and planned work is tracked in
[GitHub issues](https://github.com/rangertaha/exfil/issues); read both before
starting anything non-trivial. Everything is pure Rust except the tree-sitter C
grammars (built via `cc`), so there is no system C/C++ dependency to install.

## Getting started

```sh
git clone https://github.com/Rangertaha/exfil
cd exfil
make build        # debug build of the whole workspace
make test         # run the test suite
make check        # the full local gate: fmt-check, clippy, tests
```

`make help` lists every target (run, scan, docs, release, coverage, …).

## The quality gate

CI runs on Linux, macOS, and Windows and must be green before a change merges.
Reproduce it locally with **`make check`**, which runs:

- **`cargo fmt --all --check`** — formatting is enforced; run `make fmt` to fix.
- **`cargo clippy --workspace --all-targets -- -D warnings`** — warnings are
  errors. The workspace also denies `unsafe_code` and warns on `missing_docs`,
  so public items need doc comments.
- **`cargo test --workspace`** — there are 800+ tests. New behaviour needs
  tests; a bug fix should come with a test that fails without it.

Supply-chain hygiene is checked separately with
[`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) (`deny.toml`):
licenses, duplicate/banned crates, source registries, and RustSec advisories.
Install it with `cargo install cargo-deny --locked` and run `cargo deny check`.

## Making a change

1. Branch from `main` (do not commit to `main` directly).
2. Keep the change focused; one logical change per pull request.
3. Add or update tests and docs alongside the code.
4. Update `CHANGELOG.md` under an "Unreleased" heading for user-visible changes.
5. Run `make check` (and `cargo deny check` if you touched dependencies).
6. Open a pull request describing *what* changed and *why*.

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) prefixes
(`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`, …) with a crate or
area scope where it helps, e.g. `feat(vuln): add Maven ecosystem support`.

## Adding a scanner, source, or reporter

These are the three plugin traits (`Scanner`, `Source`, `Reporter`), registered
in their registries at startup. A new one should:

- live in the crate for its kind (`exfil-scan`, `exfil-source`, `exfil-report`);
- declare the artifacts it consumes/produces if it joins the per-file DAG;
- be honest about coverage — if it cannot fully examine an input, that input
  must be reported as *unexamined*, never dropped silently;
- ship with unit tests and, where it is user-visible, a line in the docs.

## Reporting bugs and vulnerabilities

- Functional bugs: open a GitHub issue with repro steps.
- Security vulnerabilities: **do not** open a public issue — follow
  [`SECURITY.md`](SECURITY.md).

## License

exfil is licensed under **GPL-3.0-or-later**. By contributing, you agree that
your contributions are licensed under the same terms.
