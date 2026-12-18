#!/usr/bin/env bash
# Render every diagram source here (*.mmd) to docs/src/diagrams/*.svg.
# Needs Node. Run it after editing a diagram and commit the SVGs with it.
#
#   docs/diagrams/render.sh            # every diagram
#   docs/diagrams/render.sh engine-*   # some of them
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"

# Use the Chrome you have rather than have Puppeteer download its own.
if [ -z "${PUPPETEER_EXECUTABLE_PATH:-}" ]; then
  for chrome in google-chrome chromium chromium-browser; do
    if command -v "$chrome" >/dev/null; then
      PUPPETEER_EXECUTABLE_PATH="$(command -v "$chrome")"
      export PUPPETEER_EXECUTABLE_PATH PUPPETEER_SKIP_DOWNLOAD=1
      break
    fi
  done
fi
out="$here/../src/diagrams"
mkdir -p "$out"
cd "$here"
shopt -s nullglob
patterns=("${@:-*}")
for pattern in "${patterns[@]}"; do
  for src in $pattern.mmd; do
    name="${src%.mmd}"
    # White, so the diagrams read the same on the light and dark themes.
    npx --yes @mermaid-js/mermaid-cli@12.2.0 --quiet \
      -c mermaid.json -b white -i "$src" -o "$out/$name.svg"
    echo "$name.svg"
  done
done
