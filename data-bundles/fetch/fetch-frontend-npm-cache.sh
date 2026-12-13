#!/usr/bin/env bash
# data-bundles/fetch/fetch-frontend-npm-cache.sh
# Fill a fresh offline cache from the reviewed frontend manifest and lockfile.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUTPUT_ROOT="${1:-${ROOT_DIR}/data-bundles/sources}"
if [[ "${OUTPUT_ROOT}" != /* ]]; then
    OUTPUT_ROOT="${ROOT_DIR}/${OUTPUT_ROOT}"
fi
mkdir -p "${OUTPUT_ROOT}"
OUTPUT_ROOT="$(cd "${OUTPUT_ROOT}" && pwd)"

FRONTEND_REQ="${ROOT_DIR}/requirements/frontend"
FRONTEND_ROOT="${OUTPUT_ROOT}/frontend-npm/node22"
LOG_DIR="${FRONTEND_NPM_LOG_DIR:-${ROOT_DIR}/artifacts/frontend-npm-fetch}"
LOG_FILE="${LOG_DIR}/frontend-npm-fetch.log"
for name in package.json package-lock.json; do
    if [[ ! -f "$FRONTEND_REQ/$name" ]]; then
        printf 'ERROR: missing frontend input %s/%s\n' "$FRONTEND_REQ" "$name" >&2
        exit 2
    fi
done

# Keep the last successful cache intact until the replacement is complete.
mkdir -p "$OUTPUT_ROOT/frontend-npm" "$LOG_DIR"
if [[ -L "$FRONTEND_ROOT" || ( -e "$FRONTEND_ROOT" && ! -d "$FRONTEND_ROOT" ) ]]; then
    printf 'ERROR: expected a cache directory at %s\n' "$FRONTEND_ROOT" >&2
    exit 2
fi
if [[ -d "$FRONTEND_ROOT" ]]; then
    # Never replace a directory containing unrelated files.
    extra=$(find "$FRONTEND_ROOT" -mindepth 1 -maxdepth 1 \
        ! -name npm-cache ! -name package ! -name frontend-npm-manifest.json ! -name SHA256SUMS -print -quit)
    if [[ -n "$extra" ]]; then
        printf 'ERROR: unexpected cache entry %s\n' "$extra" >&2
        exit 2
    fi
fi
stage="$(mktemp -d "$OUTPUT_ROOT/frontend-npm/.fetch.XXXXXXXX")"
cleanup() {
    if [[ -d "$stage/previous" && -d "$stage/new" ]]; then
        mv -T -- "$stage/previous" "$FRONTEND_ROOT" || {
            printf 'ERROR: previous cache retained at %s/previous\n' "$stage" >&2
            return 1
        }
    fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
mkdir "$stage/new"

printf '==> Fetching locked frontend dependencies (node:22-bookworm-slim)\n'
printf '==> Frontend npm fetch log: %s\n' "$LOG_FILE"

if ! docker run --rm -i \
    --user "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_update_notifier=false \
    -v "$FRONTEND_REQ:/src:ro" \
    -v "$stage/new:/out" \
    node:22-bookworm-slim \
    bash -s 2>&1 <<'SHEOF' | tee "$LOG_FILE"
set -euo pipefail

mkdir -p /out/npm-cache /out/package
cd "$(mktemp -d)"
cp /src/package.json /src/package-lock.json .
npm ci --ignore-scripts --no-audit --no-fund --logs-max=0 --cache /out/npm-cache
npm cache verify --logs-max=0 --cache /out/npm-cache
cp package.json package-lock.json /out/package/

node <<'NODEEOF'
const fs = require("fs");
const crypto = require("crypto");
const lock = JSON.parse(fs.readFileSync("package-lock.json", "utf8"));
const rootPkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
const packages = Object.entries(lock.packages || {})
  .filter(([path]) => path.startsWith("node_modules/"))
  .map(([path, meta]) => ({
    name: path.slice("node_modules/".length),
    version: meta.version || "",
    resolved: meta.resolved || "",
    integrity: meta.integrity || "",
    dev: Boolean(meta.dev),
    optional: Boolean(meta.optional)
  }))
  .sort((a, b) => a.name.localeCompare(b.name));
const digest = crypto
  .createHash("sha256")
  .update(fs.readFileSync("package-lock.json"))
  .digest("hex");
const manifest = {
  schema_version: "1.0.0",
  node: process.version,
  package_manager: "npm",
  lockfile: "package-lock.json",
  lockfile_sha256: digest,
  package_count: packages.length,
  generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  groups: rootPkg["x-spt-package-groups"] || {},
  packages
};
fs.writeFileSync("/out/frontend-npm-manifest.json", JSON.stringify(manifest, null, 2) + "\n");
console.log(`frontend npm packages resolved: ${packages.length}`);
NODEEOF

cd /out
find npm-cache package -type f -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
sha256sum frontend-npm-manifest.json >> SHA256SUMS
SHEOF
then
    printf 'ERROR: frontend npm fetch failed. See %s\n' "$LOG_FILE" >&2
    exit 1
fi

for name in package.json package-lock.json; do
    cmp "$FRONTEND_REQ/$name" "$stage/new/package/$name"
done
if [[ -e "$FRONTEND_ROOT" ]]; then
    mv -T -- "$FRONTEND_ROOT" "$stage/previous"
fi
mv -T -- "$stage/new" "$FRONTEND_ROOT"

printf '==> Frontend npm cache written to %s\n' "$FRONTEND_ROOT"
