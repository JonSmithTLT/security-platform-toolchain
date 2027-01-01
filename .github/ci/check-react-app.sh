#!/usr/bin/env bash
# Take a TypeScript and Tailwind app through both frontend images without a network,
# as docs/tasks/frontend-develop.md says. Load and type-check every package that an app can take, and build an app with the
# package versions of SPT 1.0 too.
# Then leave out Tailwind's plugin, which still builds, and check that the browser tests notice.
# Usage: check-react-app.sh NODE_IMAGE BROWSER_IMAGE
set -euo pipefail
node_image=$1 browser_image=$2
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/react-app.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
cp -R examples/react-app/. "$work"

in_image() {
    docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$work:$work" -w "$work" "$1" bash -ec "$2"
}

in_image "$node_image" 'npm install --ignore-scripts
npm run lint && npx prettier --check --print-width 110 . && npm test && npm run build'
in_image "$browser_image" 'npx playwright test --reporter=list' | tee "$work/browsers.log"
grep -q '^ *6 passed' "$work/browsers.log"

# Each package of the image loads, and has types.
mkdir -p "$work/all/src"
cp examples/react-app/{tsconfig.json,vite.config.mts} requirements/frontend/package{,-lock}.json "$work/all"
cp tests/fixtures/frontend-packages/* "$work/all/src"
in_image "$node_image" 'cd all
npm ci --offline --ignore-scripts
npm run typecheck && npm test'

# An app that keeps the lockfile of SPT 1.0 gets the versions of 1.0.
mkdir "$work/old"
cp -R examples/frontend-build/. "$work/old"
cp requirements/frontend/package-1.0.json "$work/old/package.json"
cp requirements/frontend/package-lock-1.0.json "$work/old/package-lock.json"
in_image "$node_image" 'cd old
npm ci --offline --ignore-scripts
npm test
npm run build
for name in @xyflow/react @tanstack/react-table @hookform/resolvers; do
    installed=$(node -p "require(\"./node_modules/$name/package.json\").version")
    locked=$(node -p "require(\"./package-lock.json\").packages[\"node_modules/$name\"].version")
    echo "SPT 1.0: $name $installed"
    [[ $installed == "$locked" ]]
done'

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
echo 'React app: passed in Chromium and Firefox, an app of SPT 1.0 still builds, and missing styles were noticed.'
