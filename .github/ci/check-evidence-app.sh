#!/usr/bin/env bash
# Take the evidence pages through both frontend images without a network, as docs/tasks/frontend-evidence-pages.md says:
# a graph, C code, two versions of it, and a note. Their tests know the right answers.
# Usage: check-evidence-app.sh NODE_IMAGE BROWSER_IMAGE
set -euo pipefail
node_image=$1 browser_image=$2
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/evidence-app.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
cp -R examples/evidence-app/. requirements/frontend/package{,-lock}.json "$work"

in_image() {
    docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$work:$work" -w "$work" "$1" bash -ec "$2"
}

in_image "$node_image" 'npm ci --offline --ignore-scripts
npm run typecheck && npm run lint && npx prettier --check --print-width 110 . && npm test && npm run build'
in_image "$browser_image" 'npx playwright test --reporter=list' | tee "$work/browsers.log"
grep -q '^ *102 passed' "$work/browsers.log"
echo 'Evidence pages: passed in Chromium and Firefox.'
