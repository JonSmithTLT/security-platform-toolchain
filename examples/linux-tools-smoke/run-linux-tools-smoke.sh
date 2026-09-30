#!/usr/bin/env bash
# Smoke test for spt-linux-tools portable binary carrier image.

set -euo pipefail

REGISTRY="${1:-${REGISTRY:-registry.internal/security-platform}}"
TAG="${2:-${TAG:-latest}}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/artifacts/linux-tools-smoke"
IMAGE="${REGISTRY}/spt-linux-tools:${TAG}"

fail() { printf 'linux-tools-smoke failed: %s\n' "$*" >&2; exit 1; }
pass() { printf '[PASS] %s\n' "$*"; }

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

printf '==> Running linux-tools smoke against %s\n' "${IMAGE}"

# Verify required binaries are present and executable
REQUIRED_BINS=(
    nasm
    stress-ng
    patchelf
    ssdeep
    dc3dd
    foremost
    checksec
)

for bin in "${REQUIRED_BINS[@]}"; do
    docker run --rm --network none \
        "${IMAGE}" \
        sh -c "test -f /linux-tools/bin/${bin} && test -x /linux-tools/bin/${bin}" \
        || fail "binary not found or not executable in image: /linux-tools/bin/${bin}"
    printf '    [ok] /linux-tools/bin/%s present and executable\n' "${bin}"
done

# Verify hashdeep is present (may be named differently on some distros)
docker run --rm --network none \
    "${IMAGE}" \
    sh -c 'find /linux-tools/bin -name "hashdeep" -o -name "md5deep" | grep -q .' \
    || printf '    [warn] hashdeep/md5deep not found (optional)\n'

# Actually execute nasm --version and stress-ng --version to confirm they run
printf '==> Running nasm --version inside image\n'
docker run --rm --network none \
    "${IMAGE}" \
    sh -c '/linux-tools/bin/nasm --version' \
    | tee "${OUT_DIR}/nasm-version.txt" \
    || fail "nasm --version failed inside image"

printf '==> Running stress-ng --version inside image\n'
docker run --rm --network none \
    "${IMAGE}" \
    sh -c '/linux-tools/bin/stress-ng --version' \
    | tee "${OUT_DIR}/stress-ng-version.txt" \
    || fail "stress-ng --version failed inside image"

# Verify SHA256SUMS file is present
docker run --rm --network none \
    "${IMAGE}" \
    sh -c 'test -f /linux-tools/SHA256SUMS' \
    || fail "SHA256SUMS not found in image"

# Verify manifest is present
docker run --rm --network none \
    "${IMAGE}" \
    sh -c 'test -f /linux-tools/linux-tools-manifest.json' \
    || fail "linux-tools-manifest.json not found in image"

pass "linux-tools binary carrier smoke"
