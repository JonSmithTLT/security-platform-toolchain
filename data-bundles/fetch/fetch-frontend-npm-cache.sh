#!/usr/bin/env bash
# data-bundles/fetch/fetch-frontend-npm-cache.sh
# Fill a fresh offline cache from the reviewed frontend manifest and its lockfile, and from those of
# SPT 1.0, so that an app from 1.0 installs without a change.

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
INPUTS=(package.json package-lock.json package-1.0.json package-lock-1.0.json)
LOG_DIR="${FRONTEND_NPM_LOG_DIR:-${ROOT_DIR}/artifacts/frontend-npm-fetch}"
LOG_FILE="${LOG_DIR}/frontend-npm-fetch.log"
for name in "${INPUTS[@]}"; do
    if [[ ! -f "$FRONTEND_REQ/$name" ]]; then
        printf 'ERROR: missing frontend input %s/%s\n' "$FRONTEND_REQ" "$name" >&2
        exit 2
    fi
done

# Keep the last successful cache intact until the replacement is complete.
mkdir -p "$OUTPUT_ROOT/frontend-npm" "$LOG_DIR"
exec {cache_lock}<"$OUTPUT_ROOT/frontend-npm"
if ! flock -n "$cache_lock"; then
    printf 'ERROR: cannot lock frontend cache. Check flock and other fetches.\n' >&2
    exit 2
fi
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
# Only prune abandoned work we marked. Never remove a possible rollback copy.
for old in "$OUTPUT_ROOT"/frontend-npm/.fetch.????????; do
    [[ -d "$old" && -O "$old" && ! -L "$old" ]] || continue
    if [[ -e "$old/previous" || -L "$old/previous" ]]; then
        printf 'WARNING: inspect previous cache at %s/previous\n' "$old" >&2
        continue
    fi
    [[ -f "$old/.spt-fetch" && -O "$old/.spt-fetch" && ! -L "$old/.spt-fetch" ]] || continue
    [[ -n "$(find "$old/.spt-fetch" -mmin +1440 -print)" ]] || continue
    extra=$(find "$old" -mindepth 1 -maxdepth 1 \
        ! -name .spt-fetch ! -name inputs ! -name new ! -name context -print -quit)
    [[ -z "$extra" ]] || continue
    rm -rf -- "$old" || printf 'WARNING: could not remove abandoned fetch %s\n' "$old" >&2
done

stage="$(mktemp -d "$OUTPUT_ROOT/frontend-npm/.fetch.XXXXXXXX")"
cleanup() {
    if [[ -d "$stage/previous" && -d "$stage/new" ]]; then
        mv -T -- "$stage/previous" "$FRONTEND_ROOT" || {
            printf 'ERROR: previous cache retained at %s/previous\n' "$stage" >&2
            return 1
        }
    fi
    rm -rf -- "$stage" || printf 'WARNING: could not remove fetch directory %s\n' "$stage" >&2
}
trap cleanup EXIT
touch "$stage/.spt-fetch"
mkdir "$stage/new" "$stage/inputs"
# Relabel disposable copies for SELinux without changing the checkout's labels.
for name in "${INPUTS[@]}"; do cp -- "$FRONTEND_REQ/$name" "$stage/inputs/"; done

engine="${FRONTEND_ENGINE:-docker}"
userns=()
# A docker compatibility symlink can report "docker" for --version.
if [[ ${engine##*/} == podman || "$( "$engine" version 2>/dev/null || true )" == *"Podman Engine"* ]]; then
    userns+=(--userns=keep-id)
fi
# npm runs in the image that the frontend images start from. NO_CACHE=0: a second build of the base from nothing would
# share no layer with the images that already start from the first.
image="${NODE_IMAGE:-registry.internal/security-platform/spt-node:latest}"
printf '==> Building %s\n' "$image"
if ! make --no-print-directory -C "$ROOT_DIR" node NODE_IMAGE="$image" NO_CACHE=0; then
    printf 'ERROR: could not build %s\n' "$image" >&2
    exit 1
fi
printf '==> Fetching locked frontend dependencies (%s)\n' "$image"
printf '==> Frontend npm fetch log: %s\n' "$LOG_FILE"

if ! "$engine" run --rm -i "${userns[@]}" \
    --user "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_update_notifier=false \
    -v "$stage/inputs:/src:ro,Z" \
    -v "$stage/new:/out:Z" \
    "$image" bash -s >"$LOG_FILE" 2>&1 <<'SHEOF'
set -euo pipefail

mkdir -p /out/npm-cache /out/package
cd "$(mktemp -d)"
# npm ci refuses a lockfile beside a package.json that names other packages, so each has its own.
# The current pair comes last: the manifest below describes it.
for version in -1.0 ""; do
    cp "/src/package$version.json" package.json
    cp "/src/package-lock$version.json" package-lock.json
    npm ci --ignore-scripts --no-audit --no-fund --logs-max=0 --cache /out/npm-cache
done
npm cache verify --logs-max=0 --cache /out/npm-cache
cp /src/*.json /out/package/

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
    if [[ ${GITHUB_ACTIONS:-} != true ]]; then
        tail -n 40 "$LOG_FILE" >&2
    fi
    exit 1
fi

for name in "${INPUTS[@]}"; do
    if ! cmp -s "$FRONTEND_REQ/$name" "$stage/new/package/$name"; then
        printf 'ERROR: fetched %s does not match %s/%s. Cache unchanged.\n' "$name" "$FRONTEND_REQ" "$name" >&2
        exit 1
    fi
done
if [[ -e "$FRONTEND_ROOT" ]]; then
    mv -T -- "$FRONTEND_ROOT" "$stage/previous"
fi
mv -T -- "$stage/new" "$FRONTEND_ROOT"

printf '==> Frontend npm cache written to %s\n' "$FRONTEND_ROOT"
