#!/usr/bin/env bash
# data-bundles/fetch/fetch-fault-injection.sh
# Extract libfiu runtime libraries and build the pyfiu wheel for offline
# deployment. Two-stage Docker build: Ubuntu for libs, Python 3.11 for wheel.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUTPUT_ROOT="${1:-${ROOT_DIR}/data-bundles/sources}"
if [[ "${OUTPUT_ROOT}" != /* ]]; then
    OUTPUT_ROOT="${ROOT_DIR}/${OUTPUT_ROOT}"
fi
mkdir -p "${OUTPUT_ROOT}"
OUTPUT_ROOT="$(cd "${OUTPUT_ROOT}" && pwd)"

FI_ROOT="${OUTPUT_ROOT}/fault-injection"
LOG_DIR="${FAULT_INJECTION_LOG_DIR:-${ROOT_DIR}/artifacts/fault-injection-fetch}"
LOG_FILE="${LOG_DIR}/fault-injection-fetch.log"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

mkdir -p "${FI_ROOT}" "${LOG_DIR}"

restore_host_ownership() {
    local path="$1"
    [[ -e "${path}" ]] || return 0
    docker run --rm \
        -v "${path}:/target" \
        busybox \
        sh -c "chown -R ${HOST_UID}:${HOST_GID} /target" >/dev/null 2>&1 || true
}

restore_host_ownership "${FI_ROOT}"

printf '==> Stage 1: Extracting libfiu runtime libraries (ubuntu:24.04)\n'
printf '==> Fault injection fetch log: %s\n' "${LOG_FILE}"

# ── Stage 1: extract libfiu .so files and headers ────────────────────────────
set +e
docker run --rm -i \
    -v "${FI_ROOT}:/out" \
    ubuntu:24.04 \
    bash -s 2>&1 <<'SHEOF' | tee "${LOG_FILE}"
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    libfiu0 \
    libfiu-dev \
    findutils

mkdir -p /out/libs /out/include

# Copy all libfiu shared libraries
find /usr/lib /usr/lib/x86_64-linux-gnu /lib /lib/x86_64-linux-gnu \
    -name 'libfiu*.so*' 2>/dev/null | sort -u | while read -r lib; do
    printf '==> Copying %s\n' "${lib}"
    cp -P "${lib}" /out/libs/
done

# Copy development headers
find /usr/include -name 'fiu*.h' 2>/dev/null | sort -u | while read -r hdr; do
    printf '==> Copying header %s\n' "${hdr}"
    cp "${hdr}" /out/include/
done

printf 'Stage 1 complete: %d libs, %d headers\n' \
    "$(find /out/libs -maxdepth 1 -name '*.so*' | wc -l)" \
    "$(find /out/include -name '*.h' | wc -l)"
SHEOF
stage1_rc=${PIPESTATUS[0]}
set -e

restore_host_ownership "${FI_ROOT}"

if (( stage1_rc != 0 )); then
    printf 'ERROR: fault-injection stage 1 (libfiu extraction) failed; see %s\n' "${LOG_FILE}" >&2
    printf '       Last error context:\n' >&2
    tail -n 40 "${LOG_FILE}" >&2 || true
    exit "${stage1_rc}"
fi

# ── Stage 2: build pyfiu wheel ───────────────────────────────────────────────
printf '==> Stage 2: Building pyfiu wheel (python:3.11-slim)\n'

set +e
docker run --rm -i \
    -v "${FI_ROOT}:/out" \
    python:3.11-slim \
    bash -s 2>&1 <<'SHEOF' | tee -a "${LOG_FILE}"
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    libfiu0 \
    libfiu-dev \
    build-essential \
    git \
    wget \
    ca-certificates

mkdir -p /out/wheels

# Attempt 1: try pip install fiu (PyPI name)
if pip install --no-cache-dir fiu --target /tmp/fiu-test 2>/dev/null; then
    printf '==> fiu available on PyPI; building wheel\n'
    pip wheel --no-cache-dir fiu -w /out/wheels/
else
    printf '==> fiu not on PyPI; attempting to clone and build from source\n'
    # Attempt 2: clone libfiu source and build Python bindings
    BUILD_OK=0
    git clone --depth=1 https://blitiri.com.ar/repos/libfiu /tmp/libfiu 2>/dev/null && BUILD_OK=1 || true

    if (( BUILD_OK == 1 )) && [ -d /tmp/libfiu/bindings/python ]; then
        cd /tmp/libfiu/bindings/python
        pip wheel --no-cache-dir . -w /out/wheels/ && BUILD_OK=1 || BUILD_OK=0
    fi

    if (( BUILD_OK == 0 )); then
        printf '[WARN] pyfiu source build failed; writing INSTALL.txt with manual steps\n'
        cat > /out/INSTALL.txt <<'TXTEOF'
pyfiu / fiu Python bindings — Manual Installation Instructions
==============================================================

The automated build of the pyfiu Python bindings was unsuccessful.
To install manually on a system with internet access:

  Option A — from PyPI (if the 'fiu' package has been published):
      pip install fiu

  Option B — build from the libfiu source repository:
      git clone https://blitiri.com.ar/repos/libfiu
      cd libfiu
      make
      sudo make install
      cd bindings/python
      pip wheel . -w /path/to/output/
      pip install /path/to/output/fiu*.whl

  Option C — install the system package (Debian/Ubuntu):
      sudo apt-get install -y libfiu0 libfiu-dev python3-fiu

The libfiu runtime shared libraries are available under libs/ in this
artifact directory and can be used directly with ctypes / cffi if needed.
TXTEOF
    fi
fi

printf 'Stage 2 complete\n'
SHEOF
stage2_rc=${PIPESTATUS[0]}
set -e

restore_host_ownership "${FI_ROOT}"

if (( stage2_rc != 0 )); then
    printf 'ERROR: fault-injection stage 2 (pyfiu wheel build) failed; see %s\n' "${LOG_FILE}" >&2
    printf '       Last error context:\n' >&2
    tail -n 40 "${LOG_FILE}" >&2 || true
    exit "${stage2_rc}"
fi

# ── Generate SHA256SUMS and manifest ─────────────────────────────────────────
printf '==> Generating SHA256SUMS and fault-injection-manifest.json\n'

set +e
docker run --rm -i \
    -v "${FI_ROOT}:/out" \
    python:3.11-slim \
    bash -s 2>&1 <<'SHEOF' | tee -a "${LOG_FILE}"
set -euo pipefail

cd /out
find libs wheels include -type f -print 2>/dev/null | sort | xargs sha256sum > SHA256SUMS 2>/dev/null || \
    find . -maxdepth 3 -type f ! -name SHA256SUMS ! -name 'fault-injection-manifest.json' -print | sort | xargs sha256sum > SHA256SUMS

python3 - <<'PYEOF'
import json, hashlib, os, datetime

def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()

artifacts = []
for root, dirs, files in os.walk("/out"):
    dirs[:] = sorted(d for d in dirs if d not in {"__pycache__"})
    for fname in sorted(files):
        if fname in {"SHA256SUMS", "fault-injection-manifest.json"}:
            continue
        path = os.path.join(root, fname)
        rel = os.path.relpath(path, "/out")
        artifacts.append({"path": rel, "sha256": sha256_file(path)})

manifest = {
    "schema_version": "1.0.0",
    "generated_at": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
    "artifacts": artifacts,
}
with open("/out/fault-injection-manifest.json", "w") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")

print(f"fault-injection manifest: {len(artifacts)} artifacts")
PYEOF
SHEOF
manifest_rc=${PIPESTATUS[0]}
set -e

restore_host_ownership "${FI_ROOT}"

if (( manifest_rc != 0 )); then
    printf 'ERROR: fault-injection manifest generation failed; see %s\n' "${LOG_FILE}" >&2
    tail -n 20 "${LOG_FILE}" >&2 || true
    exit "${manifest_rc}"
fi

printf '==> Fault injection artifacts written to %s\n' "${FI_ROOT}"
