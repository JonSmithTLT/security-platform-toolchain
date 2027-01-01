#!/usr/bin/env bash
# Take the evidence pages through the frontend image without a network, as docs/tasks/frontend-evidence-pages.md says:
# a graph, C code, two versions of it, and a note. Their tests know the right answers.
# Usage: check-evidence-app.sh IMAGE
set -euo pipefail
image=$1
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/evidence-app.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
cp -R examples/evidence-app/. requirements/frontend/package{,-lock}.json "$work"

in_image() {
    docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$work:$work" -w "$work" "$image" bash -ec "$1"
}

in_image 'npm ci --offline --ignore-scripts
npm run typecheck && npm run lint && npx prettier --check --print-width 110 . && npm test && npm run build'
in_image 'npx playwright test --reporter=list' | tee "$work/browsers.log"
grep -q '^ *106 passed' "$work/browsers.log"
echo 'Evidence pages: passed in Chromium and Firefox.'
