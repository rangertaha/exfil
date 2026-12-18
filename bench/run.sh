#!/usr/bin/env bash
# Scan the repos and images in corpus.txt with exfil, Trivy, Grype and
# Semgrep, and print a Markdown table of time, peak memory and findings.
#
#   bench/run.sh [WORKDIR]
#
# Needs exfil, trivy, grype, semgrep, docker, curl, python3 and GNU time
# (/usr/bin/time). Set EXFIL to use a binary that isn't on PATH, and RUNS for
# the number of timed runs (default 3, the table shows the median).
#
# Every tool's data is downloaded into WORKDIR first, at the same time, so no
# tool is checked against older advisories than another. Then each tool scans
# each target once untimed, to warm the disk cache and fetch anything a tool
# still wants, and RUNS more times with updates turned off.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="${1:-${TMPDIR:-/tmp}/exfil-bench}"
runs="${RUNS:-3}"
exfil="${EXFIL:-exfil}"
mkdir -p "$work"/{src,images,data,results}
work="$(cd "$work" && pwd)"

export EXFIL_CATALOG_DIR="$work/data/exfil"
export GRYPE_DB_CACHE_DIR="$work/data/grype"
trivy_cache="$work/data/trivy"
semgrep_rules="$work/data/semgrep-p-default.yml"

for tool in "$exfil" trivy grype semgrep docker curl python3 /usr/bin/time; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }
done

echo "== corpus" >&2
targets=()
while read -r kind name source; do
  case "$kind" in ''|'#'*) continue ;; esac
  case "$kind" in
    repo)
      dir="$work/src/$name"
      if [ ! -d "$dir" ]; then
        mkdir -p "$dir"
        curl -fsSL "https://codeload.github.com/${source%@*}/tar.gz/${source#*@}" |
          tar xz -C "$dir" --strip-components 1
      fi
      targets+=("repo:$name:$dir")
      ;;
    image)
      tar="$work/images/$name.tar"
      if [ ! -f "$tar" ]; then
        docker pull -q --platform linux/amd64 "$source" >/dev/null
        docker save -o "$tar" "$source"
      fi
      targets+=("image:$name:$tar")
      ;;
  esac
done < "$here/corpus.txt"

echo "== data" >&2
# Built from OSV directly, the way Trivy and Grype build their own databases.
"$exfil" dataset update --from-source osv://all >&2
trivy image --quiet --cache-dir "$trivy_cache" --download-db-only
trivy image --quiet --cache-dir "$trivy_cache" --download-java-db-only
grype db update >&2
curl -fsSL -o "$semgrep_rules" https://semgrep.dev/c/p/default

{
  echo "date: $(date -u +%Y-%m-%d)"
  echo "exfil: $("$exfil" --version)"
  echo "trivy: $(trivy --version --cache-dir "$trivy_cache" | head -1)"
  echo "grype: $(grype version | sed -n 's/^Version: *//p')"
  echo "semgrep: $(semgrep --version 2>/dev/null | tail -1) with p/default ($(grep -c '^- id:' "$semgrep_rules" || true) rules)"
  echo "machine: $(nproc) CPUs, $(awk '/MemTotal/ {printf "%.0f GB", $2/1048576}' /proc/meminfo), $(uname -sr)"
} > "$work/results/versions.txt"

# measure OUT CMD...: time CMD, keep its output, exit code and peak memory.
measure() {
  local out="$1"
  shift
  local code=0
  /usr/bin/time -f '%e %M' -o "$out.time" "$@" > "$out.out" 2> "$out.err" || code=$?
  echo "$code" > "$out.code"
}

run() {
  local kind="$1" name="$2" path="$3" n="$4" offline="$5"
  local dir="$work/results/$name"
  mkdir -p "$dir"
  local trivy_flags=(--quiet --cache-dir "$trivy_cache" --cache-backend memory --format json)
  if [ "$offline" = 1 ]; then
    # --offline-scan: Trivy would otherwise fetch Maven POMs from Maven Central
    # during the scan. Everything here runs offline, as exfil does.
    trivy_flags+=(--skip-db-update --skip-java-db-update --skip-check-update --offline-scan)
    export GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_VALIDATE_AGE=false
  fi

  # A fresh store every run, so exfil can't skip files it has seen before.
  local store="$work/store-$name"
  rm -rf "$store"
  if [ "$kind" = repo ]; then
    measure "$dir/exfil.$n" "$exfil" scan "$path" --store "$store"
    measure "$dir/trivy.$n" trivy fs "${trivy_flags[@]}" --scanners vuln,secret,misconfig "$path"
    measure "$dir/grype.$n" grype "dir:$path" -o json
    measure "$dir/semgrep.$n" semgrep scan --metrics=off --quiet --json --config "$semgrep_rules" "$path"
  else
    measure "$dir/exfil.$n" "$exfil" scan "docker-archive://$path" --store "$store"
    measure "$dir/trivy.$n" trivy image "${trivy_flags[@]}" --scanners vuln,secret --input "$path"
    measure "$dir/grype.$n" grype "docker-archive:$path" -o json
  fi
  "$exfil" report --store "$store" --format json > "$dir/exfil.$n.json"
  rm -rf "$store"
}

for t in "${targets[@]}"; do
  IFS=: read -r kind name path <<< "$t"
  echo "== $name" >&2
  run "$kind" "$name" "$path" 0 0
  for n in $(seq 1 "$runs"); do
    run "$kind" "$name" "$path" "$n" 1
  done
done

python3 "$here/summarize.py" "$work/results" "$runs"
