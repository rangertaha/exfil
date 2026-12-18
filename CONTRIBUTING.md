# Contributing to exfil

Thanks for helping out. This covers the workflow, the checks a change has to
pass, and the conventions the code already follows.

## Project shape

exfil is a Cargo workspace of small library crates plus a thin CLI
(`crates/exfil-cli`, the `exfil` binary). The architecture is in
[`docs/src/architecture/`](docs/src/architecture/) and planned work is in
[GitHub issues](https://github.com/rangertaha/exfil/issues).
Read them before starting anything big. It's all Rust except the tree-sitter C grammars (built
with `cc`), so there's no system C/C++ dependency to install.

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

CI runs on Linux, macOS and Windows and has to pass before a change merges.
Run the same checks locally with `make check`:

- `cargo fmt --all --check`: formatting is enforced. Run `make fmt` to fix it.
- `cargo clippy --workspace --all-targets -- -D warnings`: warnings are errors.
  The workspace also denies `unsafe_code` and warns on `missing_docs`, so public
  items need doc comments.
- `cargo test --workspace`: there are 800+ tests. New behaviour needs tests, and
  a bug fix should come with a test that fails without it.

Supply-chain checks run separately with
[`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) (`deny.toml`):
licenses, duplicate/banned crates, source registries and RustSec advisories.
Install it with `cargo install cargo-deny --locked` and run `cargo deny check`.

## Making a change

1. Branch from `main` (don't commit to `main` directly).
2. Keep it to one logical change per pull request.
3. Add or update tests and docs with the code.
4. Add user-visible changes to `CHANGELOG.md` under an "Unreleased" heading.
5. Run `make check` (and `cargo deny check` if you touched dependencies).
6. Open a pull request that says what changed and why.

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) prefixes
(`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`, …) with a crate or
area scope where it helps, e.g. `feat(vuln): add Maven ecosystem support`.

## Adding a scanner, source, or reporter

These are the three plugin traits (`Scanner`, `Source`, `Reporter`), registered
at startup. A new one should:

- live in the crate for its kind (`exfil-scan`, `exfil-source`, `exfil-report`)
- declare the artifacts it consumes and produces if it joins the per-file DAG
- report any input it can't fully examine as unexamined, never drop it silently
- ship with unit tests and, if users will see it, a line in the docs

## Reporting bugs and vulnerabilities

- Bugs: open a GitHub issue with steps to reproduce.
- False positives: attach the smallest file that still fires, with anything
  private taken out. A fix comes with that file in
  [`crates/exfil-cli/tests/corpus/false-positives/`](crates/exfil-cli/tests/corpus/README.md),
  so it stays fixed.
- Security vulnerabilities: don't open a public issue, follow
  [`SECURITY.md`](SECURITY.md).

## License

exfil is licensed under GPL-3.0-or-later. By contributing, you agree your
contributions are licensed under the same terms.
