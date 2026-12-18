# Continuous Integration

There are two ways to use exfil in a pipeline, and you can do both:

1. Gate the build: fail the job when findings cross a severity threshold.
2. Report findings: upload a machine-readable report so they show up in your
   platform's UI (GitHub code scanning, a JUnit test view, a dashboard).

Filesystem, code and archive scanning is offline, so it runs on any runner
without network access.

## Gate a build with `--fail-on`

`exfil scan --fail-on <severity>` exits non-zero when any stored finding is at
or above the given level (`info|low|medium|high|critical`):

```sh
exfil scan --fail-on high  # exit 2 if any high/critical finding exists
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | The scan ran and the gate passed |
| 1 | exfil failed: a bad argument, a missing path, an unreadable store |
| 2 | The gate failed: findings at or above the level, or dependencies that couldn't be checked once you've downloaded vulnerability data |
| 130 | Interrupted with Ctrl-C |

A 2 always means a finding, never a crash, so a CI step can treat the two
differently.

The check runs against the whole store, so an incremental scan gates on
everything found so far, not just what changed. Suppressed findings don't
count, see [Suppressing Findings](suppressing.md).

## GitHub Action

The repository is a GitHub Action. It installs the release binary, scans,
writes a SARIF report and uploads it to code scanning, then applies the gate:

```yaml
name: exfil
on: [push, pull_request]

permissions:
  contents: read
  security-events: write        # for the SARIF upload

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: rangertaha/exfil@v0
        with:
          fail-on: high
```

Inputs, all optional:

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | What to scan |
| `fail-on` | empty | Fail on findings at or above this severity. Empty never fails |
| `sarif` | `exfil.sarif` | Where to write the SARIF report. Empty skips it |
| `upload` | `true` | Upload the SARIF report to code scanning |
| `version` | the action's release | Which exfil release to install, or `latest` |
| `args` | empty | Extra arguments for `exfil scan` |

The SARIF upload runs before the gate, so findings show up in code scanning
even when the job fails. The outputs are `exit-code` and `sarif`.

`@v0` moves to each new 0.x release, so you get fixes and new rules without
editing the workflow. It installs the binary of the release it points at, so
a 1.0 release never reaches a workflow on `@v0`. To stay on one release, pin
its tag:

```yaml
      - uses: rangertaha/exfil@0.0.3
```

`@main` runs whatever was last pushed, so don't use it in a pipeline you rely
on.

## GitHub code scanning by hand

Without the action, scan, render a SARIF report and upload it yourself:

```yaml
      - name: Install exfil
        run: cargo install --git https://github.com/rangertaha/exfil exfil-cli

      - name: Scan
        run: exfil scan . --fail-on high

      - name: Render SARIF
        if: always()            # upload findings even when the gate failed
        run: exfil report --format sarif --out exfil.sarif

      - name: Upload to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: exfil.sarif
```

Findings show up under the repository's Security → Code scanning tab and as
annotations on the pull request. The upload step needs the
`security-events: write` permission. Suppressed findings are uploaded too,
marked as suppressed.

## pre-commit

With [pre-commit](https://pre-commit.com) and `exfil` on your PATH, add this
to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/rangertaha/exfil
    rev: 0.0.3
    hooks:
      - id: exfil
```

`pre-commit autoupdate` moves `rev` to the latest release.

It runs `exfil scan --fail-on high` on the repository before each commit.
The store goes in `.exfil/`, so add that to your `.gitignore`. Only the files
that changed since the last scan are read again, so later commits are quick.

## What a report was built from

Every report records what produced it, so you can tell why two runs differ.
The JSON report has a `provenance` object with the exfil version, the last
scan's ruleset fingerprint, and each downloaded dataset (OSV per ecosystem,
KEV, EPSS) with its version, download time and record count. SARIF lists the
datasets as `tool.extensions` and the fingerprint under `properties.ruleset`.
The text report ends with a `data:` line.

The fingerprint changes whenever the rules or any dataset change, so two
reports with the same fingerprint were checked against the same data.

## Other CI systems (JUnit)

Jenkins, GitLab CI and GitHub Actions test reporters read JUnit XML. In a JUnit
report each finding is a failing test case:

```sh
exfil scan .
exfil report --format junit --out exfil-junit.xml
```

A clean scan gives a passing suite with zero failures.
