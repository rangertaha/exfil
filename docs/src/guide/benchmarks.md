# Benchmarks

exfil, Trivy, Grype and Semgrep run over the same four repos and two images,
and here's how long each took, how much memory it used and what it found.
The script is in the repo, so you can run it yourself and check the numbers
on each release.

## How it's run

`bench/run.sh` reads the targets from `bench/corpus.txt`: four deliberately
vulnerable apps pinned to a commit, one per ecosystem, and two old base images
pinned to a digest and saved with `docker save`.

- Every tool's data is downloaded first, at the same time, so none is checked
  against older advisories than another. exfil builds its OSV data with
  `exfil dataset update --from-source osv://all`.
- Each tool scans each target once untimed, to warm the disk cache, then three
  times with updates off. The tables show the median.
- Everything runs offline. Trivy gets `--offline-scan`, so it doesn't fetch
  Maven POMs during a scan.
- exfil runs every scanner it has in one pass. Trivy runs its vulnerability,
  secret and misconfiguration scanners, Grype only vulnerabilities and
  Semgrep only code rules (its `p/default` set).

```sh
bench/run.sh            # needs exfil, trivy, grype, semgrep, docker, curl, python3
RUNS=5 EXFIL=target/release/exfil bench/run.sh /tmp/bench
```

## Results

Run on 2026-12-18 with exfil 0.0.3 (main at 8b15e6c), Trivy 0.77.0, Grype
0.115.0 and Semgrep 1.170.0, on 16 CPUs and 29 GB of memory, Linux 6.8.

"Vulnerable packages" counts each `name@version` a tool called vulnerable,
which compares fairly across tools. "Advisories" counts package and advisory
pairs, and tools name advisories differently (one lists the GHSA, another the
CVE), so expect that column to differ more.

### Repos

| Target | Tool | Time | Memory | Vulnerable packages | Advisories | Secrets | Misconfigurations | Code |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| NodeGoat (npm) | exfil | 1.4 s | 332 MB | 138 | 365 | 3 | 0 | 9 |
| | Trivy | 0.7 s | 220 MB | 44 | 109 | 1 | 1 | – |
| | Grype | 1.9 s | 203 MB | 42 | 107 | – | – | – |
| | Semgrep | 14.4 s | 396 MB | – | – | – | – | 35 |
| PyGoat (Python) | exfil | 1.1 s | 175 MB | 34 | 381 | 14 | 25 | 15 |
| | Trivy | 0.8 s | 251 MB | 40 | 400 | 4 | 53 | – |
| | Grype | 2.4 s | 189 MB | 34 | 476 | – | – | – |
| | Semgrep | 17.9 s | 323 MB | – | – | – | – | 199 |
| WebGoat (Maven) | exfil | 3.2 s | 236 MB | 1 | 36 | 5 | 0 | 147 |
| | Trivy | 0.8 s | 211 MB | 1 | 36 | 9 | 0 | – |
| | Grype | 2.2 s | 194 MB | 1 | 36 | – | – | – |
| | Semgrep | 72.5 s | 725 MB | – | – | – | – | 256 |
| Kubernetes Goat (Go, manifests) | exfil | 1.8 s | 499 MB | 68 | 199 | 1 | 87 | 2 |
| | Trivy | 2.1 s | 378 MB | 64 | 186 | 0 | 373 | – |
| | Grype | 2.6 s | 203 MB | 67 | 189 | – | – | – |
| | Semgrep | 16.7 s | 394 MB | – | – | – | – | 75 |

### Images

| Target | Tool | Time | Memory | Vulnerable packages | Advisories | Secrets | Code |
|---|---|---:|---:|---:|---:|---:|---:|
| `python:3.9.0-slim` (Debian 10) | exfil | 10.9 s | 782 MB | 39 | 88 | 2 | 244 |
| | Trivy | 0.5 s | 149 MB | 63 | 277 | 0 | – |
| | Grype | 3.6 s | 262 MB | 63 | 446 | – | – |
| `node:14.0.0-alpine` | exfil | 12.1 s | 401 MB | 10 | 45 | 6 | 310 |
| | Trivy | 0.8 s | 255 MB | 42 | 132 | 0 | – |
| | Grype | 5.2 s | 226 MB | 44 | 357 | – | – |

## What the differences come from

- **Dev dependencies.** exfil checks them, Trivy and Grype leave them out by
  default. All 96 of the packages exfil reports in NodeGoat and the others
  don't are dev dependencies.
- **Installed packages in images.** Trivy and Grype read the `package.json`
  of each package in `node_modules` and the metadata in Python's
  `site-packages`. exfil reads lockfiles and OS package databases only, so in
  `node:14` it finds the 10 Alpine packages and none of npm's own. That's the
  gap in the node image.
- **Unfixed Debian CVEs.** Trivy and Grype read Debian's security tracker,
  which lists CVEs with no fix yet. When these numbers were taken, exfil's
  data came only from OSV, which doesn't. Most of the python image's gap is
  those. exfil reads the tracker now too (`debian://tracker`), so this gap
  should close on the next run.
- **Advisories OSV doesn't have.** Trivy also flags `utile` in NodeGoat, from
  the old Node Security Working Group database (`NSWG-ECO-445`), which isn't
  in OSV.
- **Misconfigurations.** Trivy runs its whole set of checks. exfil has a
  handful built in, and runs Trivy's Docker and Kubernetes checks too once
  you point `[plugins.rego] policies` at them.
- **Image speed.** exfil reads every file in every layer, deleted ones too,
  and runs all its scanners over them, which is where the code findings in
  the images come from. Trivy and Grype read package metadata, so they're
  much faster on images. On repos exfil is about as fast as Trivy and much
  faster than Semgrep.
- **Code.** exfil's code checks are a small built-in set. Semgrep's
  `p/default` has over a thousand rules, so it finds more and takes longer.
