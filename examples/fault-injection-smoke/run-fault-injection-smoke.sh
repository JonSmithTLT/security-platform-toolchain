#!/usr/bin/env bash
# Smoke test for spt-fault-injection libfiu/pyfiu carrier image.

set -euo pipefail

REGISTRY="${1:-${REGISTRY:-registry.internal/security-platform}}"
TAG="${2:-${TAG:-latest}}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/artifacts/fault-injection-smoke"
IMAGE="${REGISTRY}/spt-fault-injection:${TAG}"

fail() { printf 'fault-injection-smoke failed: %s\n' "$*" >&2; exit 1; }
pass() { printf '[PASS] %s\n' "$*"; }

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

printf '==> Running fault-injection smoke against %s\n' "${IMAGE}"

# Verify at least one libfiu*.so file is present under /fault-injection/libs/
docker run --rm --network none \
    "${IMAGE}" \
    sh -c 'find /fault-injection/libs -name "libfiu*.so*" | grep -q .' \
    || fail "no libfiu*.so files found under /fault-injection/libs/"

printf '    [ok] libfiu*.so files present\n'

# Verify wheels or INSTALL.txt are present
docker run --rm --network none \
    "${IMAGE}" \
    sh -c '(find /fault-injection/wheels -name "*.whl" 2>/dev/null | grep -q .) || test -f /fault-injection/INSTALL.txt' \
    || fail "neither .whl files nor INSTALL.txt found under /fault-injection/"

# Report which path was satisfied
HAS_WHL=$(docker run --rm --network none \
    "${IMAGE}" \
    sh -c 'find /fault-injection/wheels -name "*.whl" 2>/dev/null | grep -c . || true' 2>/dev/null || echo 0)

if (( HAS_WHL > 0 )); then
    printf '    [ok] pyfiu wheel(s) present (%s found)\n' "${HAS_WHL}"
else
    printf '    [ok] INSTALL.txt present (wheel build skipped — manual install instructions available)\n'
fi

# Verify manifest is present
docker run --rm --network none \
    "${IMAGE}" \
    sh -c 'test -f /fault-injection/fault-injection-manifest.json' \
    || fail "fault-injection-manifest.json not found in image"

printf '    [ok] fault-injection-manifest.json present\n'

pass "fault-injection carrier smoke"
