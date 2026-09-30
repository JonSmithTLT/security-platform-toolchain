#!/usr/bin/env bash
# data-bundles/fetch/fetch-linux-tools.sh
# Extract staticx-bundled portable Linux analysis tool binaries from a
# ubuntu:24.04 container for offline/air-gap deployment.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUTPUT_ROOT="${1:-${ROOT_DIR}/data-bundles/sources}"
if [[ "${OUTPUT_ROOT}" != /* ]]; then
    OUTPUT_ROOT="${ROOT_DIR}/${OUTPUT_ROOT}"
fi
mkdir -p "${OUTPUT_ROOT}"
OUTPUT_ROOT="$(cd "${OUTPUT_ROOT}" && pwd)"

TOOLS_ROOT="${OUTPUT_ROOT}/linux-tools"
LOG_DIR="${LINUX_TOOLS_LOG_DIR:-${ROOT_DIR}/artifacts/linux-tools-fetch}"
LOG_FILE="${LOG_DIR}/linux-tools-fetch.log"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

mkdir -p "${TOOLS_ROOT}" "${LOG_DIR}"

restore_host_ownership() {
    local path="$1"
    [[ -e "${path}" ]] || return 0
    docker run --rm \
        -v "${path}:/target" \
        busybox \
        sh -c "chown -R ${HOST_UID}:${HOST_GID} /target" >/dev/null 2>&1 || true
}

restore_host_ownership "${TOOLS_ROOT}"

printf '==> Fetching portable Linux analysis tool binaries (ubuntu:24.04)\n'
printf '==> Linux tools fetch log: %s\n' "${LOG_FILE}"

set +e
docker run --rm -i \
    -v "${TOOLS_ROOT}:/out" \
    ubuntu:24.04 \
    bash -s 2>&1 <<'SHEOF' | tee "${LOG_FILE}"
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
# Enable universe repo for additional packages
apt-get install -y --no-install-recommends software-properties-common
add-apt-repository universe -y
apt-get update -qq

apt-get install -y --no-install-recommends \
    nasm \
    stress-ng \
    patchelf \
    ssdeep \
    hashdeep \
    dc3dd \
    foremost \
    sleuthkit \
    ltrace \
    strace \
    checksec \
    python3-pip \
    python3-dev \
    build-essential \
    file

# Install staticx for bundling portable self-contained executables
pip3 install --break-system-packages staticx

# List of binaries to staticx-bundle
TOOLS=(
    nasm
    stress-ng
    patchelf
    ssdeep
    hashdeep
    dc3dd
    foremost
    tsk_recover
    ltrace
    strace
    checksec
)

mkdir -p /out/bin

for tool in "${TOOLS[@]}"; do
    src="$(command -v "${tool}" 2>/dev/null || true)"
    if [[ -z "${src}" ]]; then
        printf '[WARN] %s not found in PATH, skipping\n' "${tool}"
        continue
    fi
    printf '==> Bundling %s -> /out/bin/%s\n' "${src}" "${tool}"
    staticx "${src}" /out/bin/"${tool}" || {
        printf '[WARN] staticx failed for %s; copying binary directly\n' "${tool}"
        cp "${src}" /out/bin/"${tool}"
        chmod +x /out/bin/"${tool}"
    }
done

cd /out
find bin -type f -print | sort | xargs sha256sum > SHA256SUMS

# Write manifest JSON using python3 (already installed)
python3 - <<'PYEOF'
import json, hashlib, os, datetime

tools = []
bin_dir = "/out/bin"
for name in sorted(os.listdir(bin_dir)):
    path = os.path.join(bin_dir, name)
    if not os.path.isfile(path):
        continue
    with open(path, "rb") as fh:
        sha256 = hashlib.sha256(fh.read()).hexdigest()
    tools.append({"name": name, "sha256": sha256})

manifest = {
    "schema_version": "1.0.0",
    "generated_at": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
    "tools": tools,
}
with open("/out/linux-tools-manifest.json", "w") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")

print(f"linux-tools manifest: {len(tools)} tools")
PYEOF

SHEOF
docker_rc=${PIPESTATUS[0]}
set -e

restore_host_ownership "${TOOLS_ROOT}"

if (( docker_rc != 0 )); then
    printf 'ERROR: linux-tools fetch failed; see %s\n' "${LOG_FILE}" >&2
    printf '       Last error context:\n' >&2
    tail -n 40 "${LOG_FILE}" >&2 || true
    exit "${docker_rc}"
fi

printf '==> Linux tools written to %s\n' "${TOOLS_ROOT}"
