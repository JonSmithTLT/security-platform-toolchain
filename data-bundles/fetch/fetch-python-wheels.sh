#!/usr/bin/env bash
# data-bundles/fetch/fetch-python-wheels.sh
# Download the CPython 3.12 wheels that requirements/py312-wheels.sha256 approves.
# Requires Docker. It runs scripts/fetch_wheelhouse.py in the Python image of the
# runtime, with the scripts and requirements mounted read-only. It never writes a
# lock. It writes only the data folder, the log and the artifact cache.
#
#   fetch-python-wheels.sh [DATA_DIR]       download, or restore from the cache
#   fetch-python-wheels.sh --check FOLDER   only compare a folder of wheels with
#                                           the checksum file. It writes nothing
#                                           and needs no Docker or network.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
LEDGER="${ROOT_DIR}/requirements/py312-wheels.sha256"

# The ledger decides which files are right: for a download, a cached copy, an
# image build and the content of an image. pip can choose an extra wheel or
# source archive over an approved wheel, so no other file may be there.
# Name every wrong file.
approved() {
    local folder="$1" wrong status=0
    # With the wheels of other locks, every name below would differ.
    if ! cmp -s -- "${LEDGER}" "${folder}/SHA256SUMS"; then
        printf 'missing or different: %s/SHA256SUMS\n' "${folder}" >&2
        return 1
    fi
    # comm puts a tab before the names that only the folder has.
    wrong="$(LC_ALL=C comm -3 \
        <({ cut -c67- "${LEDGER}"; printf '%s\n' SHA256SUMS wheelhouse-manifest.json; } | LC_ALL=C sort) \
        <(find "${folder}/" -type f -printf '%P\n' -o ! -type d -printf '%P (not a regular file)\n' | LC_ALL=C sort))"
    if [[ -n "${wrong}" ]]; then
        sed -e 's/^\t/not approved: /; t' -e 's/^/missing: /' <<< "${wrong}" >&2
        status=1
    fi
    (cd -- "${folder}" && sha256sum --check --quiet --strict --ignore-missing -- "${LEDGER}") >&2 || status=1
    return "${status}"
}

if [[ "${1:-}" == --check ]]; then
    folder="${2:?--check needs the folder of the wheels}"
    if ! approved "${folder}"; then
        printf '%s does not hold exactly the wheels in %s\n' "${folder}" "${LEDGER}" >&2
        exit 1
    fi
    printf '==> %s holds exactly the %s approved wheels\n' "${folder}" "$(wc -l < "${LEDGER}")"
    exit 0
fi

source "${ROOT_DIR}/scripts/artifact-cache.sh"
OUTPUT_ROOT="${1:-${ROOT_DIR}/data-bundles/sources}"
# Normalize to absolute path — docker run -v rejects relative paths and fails
# with a misleading "invalid characters for a local volume name" error.
if [[ "${OUTPUT_ROOT}" != /* ]]; then
    OUTPUT_ROOT="${ROOT_DIR}/${OUTPUT_ROOT}"
fi
mkdir -p "${OUTPUT_ROOT}/python-wheels"
OUTPUT_ROOT="$(cd "${OUTPUT_ROOT}" && pwd)"
WHEELS_ROOT="${OUTPUT_ROOT}/python-wheels/py312"
LOG_DIR="${WHEELHOUSE_LOG_DIR:-${ROOT_DIR}/artifacts/python-wheelhouse-fetch}"
LOG_FILE="${LOG_DIR}/py312-fetch.log"

# One place names the Python image: the recipe of the wheelhouse that these wheels go into.
PYTHON_IMAGE="$(awk '$1 == "FROM" && $NF == "py312" { print $2; exit }' "${ROOT_DIR}/images/python-wheelhouse-py312/Dockerfile")"
if [[ ! "${PYTHON_IMAGE}" =~ ^python:3\.12-slim@sha256:[a-f0-9]{64}$ ]]; then
    printf 'ERROR: expected a pinned python:3.12-slim image in images/python-wheelhouse-py312/Dockerfile\n' >&2
    exit 2
fi

# Stage next to the final folder, so a failed run leaves the last good wheels.
STAGE="$(mktemp -d "${OUTPUT_ROOT}/python-wheels/.fetch.XXXXXXXX")"
trap 'rm -rf -- "${STAGE}"' EXIT

publish() {
    rm -rf -- "${WHEELS_ROOT}"
    mv -T -- "${STAGE}/wheels" "${WHEELS_ROOT}"
}

# The locks and the ledger decide the content, so they are the cache key.
CACHE_KEY="$(spt_cache_key "py312-wheels-v1" "$(cat "${ROOT_DIR}"/requirements/py312/*.lock "${LEDGER}")")"
if [[ "${FORCE_FETCH:-0}" != "1" ]] && spt_cache_restore "${CACHE_KEY}" "${STAGE}/wheels"; then
    if approved "${STAGE}/wheels"; then
        publish
        printf '==> Wheels cache hit (key=%.12s...); skipping the download\n' "${CACHE_KEY}"
        printf '==> To force re-fetch: FORCE_FETCH=1 make python-wheelhouse-fetch\n'
        exit 0
    fi
    printf 'WARN: the cached wheels do not match %s; downloading again\n' "${LEDGER}" >&2
    spt_cache_invalidate "${CACHE_KEY}"
fi
rm -rf -- "${STAGE}/wheels"

mkdir -p "${LOG_DIR}"
printf '==> Downloading approved wheels (%s)\n' "${PYTHON_IMAGE}"
printf '==> Wheelhouse fetch log: %s\n' "${LOG_FILE}"
if ! docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "${ROOT_DIR}/scripts:/src/scripts:ro" \
    -v "${ROOT_DIR}/requirements:/src/requirements:ro" \
    -v "${STAGE}:/out" \
    "${PYTHON_IMAGE}" python3 -I -B /src/scripts/fetch_wheelhouse.py /out/wheels 2>&1 | tee "${LOG_FILE}"; then
    printf 'ERROR: python wheelhouse fetch failed; see %s\n' "${LOG_FILE}" >&2
    exit 1
fi
if ! approved "${STAGE}/wheels"; then
    printf 'ERROR: the downloaded wheels do not match %s\n' "${LEDGER}" >&2
    exit 1
fi

publish
spt_cache_store "${CACHE_KEY}" "${WHEELS_ROOT}" "py312-wheels"
printf '==> Wheels written to %s (cached as %.12s...)\n' "${WHEELS_ROOT}" "${CACHE_KEY}"
