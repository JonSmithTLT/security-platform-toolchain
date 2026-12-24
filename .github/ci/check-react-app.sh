#!/usr/bin/env bash
# Take a TypeScript and Tailwind app through both frontend images without a network,
# as docs/images/frontend-node-toolchain.md says. Then leave out Tailwind's plugin, which
# still builds, and check that the browser tests notice.
# Usage: check-react-app.sh NODE_IMAGE BROWSER_IMAGE
set -euo pipefail
node_image=$1 browser_image=$2
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/react-app.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
cp -R examples/react-app/. requirements/frontend/package{,-lock}.json "$work"

in_image() {
    docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$work:$work" -w "$work" "$1" bash -ec "$2"
}

in_image "$node_image" 'npm ci --offline --ignore-scripts
npm run typecheck && npm run lint && npx prettier --check --print-width 110 . && npm test && npm run build'
in_image "$browser_image" 'npx playwright test --reporter=list' | tee "$work/browsers.log"
grep -q '^ *4 passed' "$work/browsers.log"

sed -i 's/, tailwindcss()//; /import tailwindcss/d' "$work/vite.config.mts"
in_image "$node_image" 'npm run build' > "$work/unstyled.log" 2>&1
if in_image "$browser_image" 'npx playwright test --reporter=list --grep Tailwind' > "$work/unstyled.log" 2>&1; then
    echo 'The browser tests passed for an app without its Tailwind styles' >&2
    exit 1
fi
if ! grep -q '^ *2 failed' "$work/unstyled.log" || ! grep -q 'unexpected value "rgba(0, 0, 0, 0)"' "$work/unstyled.log"; then
    cat "$work/unstyled.log" >&2
    exit 1
fi
echo 'React app: passed in Chromium and Firefox, and missing styles were noticed.'
