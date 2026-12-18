"""Turn bench/run.sh's results into Markdown tables.

    python3 bench/summarize.py RESULTS_DIR RUNS

Vulnerabilities are counted two ways. "Packages" is how many distinct
name@version each tool called vulnerable, which compares fairly across tools.
"Advisories" counts package and advisory pairs, and tools disagree on IDs (one
lists a GHSA where another lists the CVE), so expect that column to differ
more.
"""

import json
import statistics
import sys
from pathlib import Path

TOOLS = ["exfil", "trivy", "grype", "semgrep"]
DASH = "–"


def load(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def exfil_counts(report):
    vulns, kinds = set(), {}
    for f in report["findings"]:
        kind = f.get("category", "other")
        kinds[kind] = kinds.get(kind, 0) + 1
        if kind == "vulnerability":
            vulns.add((f["package"]["purl"], f["advisory"]["id"]))
    return {
        "packages": len({p for p, _ in vulns}),
        "advisories": len(vulns),
        "secrets": kinds.get("secret", 0),
        "misconfig": kinds.get("misconfig", 0),
        "code": kinds.get("code", 0),
    }


def trivy_counts(out):
    vulns, secrets, misconfig = set(), 0, 0
    for r in out.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            vulns.add((f'{v["PkgName"]}@{v["InstalledVersion"]}', v["VulnerabilityID"]))
        secrets += len(r.get("Secrets") or [])
        misconfig += sum(1 for m in r.get("Misconfigurations") or [] if m.get("Status") == "FAIL")
    return {
        "packages": len({p for p, _ in vulns}),
        "advisories": len(vulns),
        "secrets": secrets,
        "misconfig": misconfig,
    }


def grype_counts(out):
    vulns = {
        (f'{m["artifact"]["name"]}@{m["artifact"]["version"]}', m["vulnerability"]["id"])
        for m in out.get("matches") or []
    }
    return {"packages": len({p for p, _ in vulns}), "advisories": len(vulns)}


def semgrep_counts(out):
    return {"code": len(out.get("results") or [])}


def counts(tool, results, n):
    if tool == "exfil":
        data = load(results / f"exfil.{n}.json")
        return exfil_counts(data) if data else None
    data = load(results / f"{tool}.{n}.out")
    if data is None:
        return None
    return {"trivy": trivy_counts, "grype": grype_counts, "semgrep": semgrep_counts}[tool](data)


def timing(results, tool, runs):
    secs, mem = [], []
    for n in range(1, runs + 1):
        t = results / f"{tool}.{n}.time"
        if not t.exists():
            return None
        # GNU time can put a "Command exited with non-zero status" line first.
        s, kb = t.read_text().split()[-2:]
        secs.append(float(s))
        mem.append(int(kb))
    return statistics.median(secs), statistics.median(mem) / 1024


def main():
    root, runs = Path(sys.argv[1]), int(sys.argv[2])
    print((root / "versions.txt").read_text().strip().replace("\n", "  \n"))
    for target in sorted(p for p in root.iterdir() if p.is_dir()):
        print(f"\n### {target.name}\n")
        print("| Tool | Time | Peak memory | Vulnerable packages | Advisories | Secrets | Misconfigurations | Code |")
        print("|---|---:|---:|---:|---:|---:|---:|---:|")
        for tool in TOOLS:
            t = timing(target, tool, runs)
            if t is None:
                continue
            c = counts(tool, target, runs)
            if c is None:
                print(f"| {tool} | failed, see {target.name}/{tool}.{runs}.err | | | | | | |")
                continue
            cells = [c.get(k, DASH) for k in ("packages", "advisories", "secrets", "misconfig", "code")]
            print(f"| {tool} | {t[0]:.1f} s | {t[1]:.0f} MB | " + " | ".join(str(x) for x in cells) + " |")


if __name__ == "__main__":
    main()
