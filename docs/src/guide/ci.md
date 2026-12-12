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

The check runs against the whole store, so an incremental scan gates on
everything found so far, not just what changed. Suppressed findings don't
count, see [Suppressing Findings](suppressing.md).

## GitHub code scanning (SARIF)

GitHub code scanning reads [SARIF](https://sarifweb.azurewebsites.net/) and
uses it to annotate pull requests. Scan, render a SARIF report and upload it:

```yaml
name: exfil
on: [push, pull_request]

permissions:
  contents: read
  security-events: write        # required to upload SARIF

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install exfil
        run: cargo install --git https://github.com/rangertaha/exfil exfil-cli

      - name: Scan
        run: exfil scan .

      - name: Render SARIF
        run: exfil report --format sarif --out exfil.sarif

      - name: Upload to code scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: exfil.sarif
```

Findings show up under the repository's Security → Code scanning tab and as
annotations on the pull request. The upload step needs the
`security-events: write` permission.

To also fail the job on high-severity findings, gate the scan step and let the
SARIF upload run anyway:

```yaml
      - name: Scan
        run: exfil scan . --fail-on high

      - name: Render SARIF
        if: always()            # upload findings even when the gate failed
        run: exfil report --format sarif --out exfil.sarif
```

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
