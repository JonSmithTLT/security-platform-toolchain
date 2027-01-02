#!/usr/bin/env bash
# What the fetch scripts share.

set -euo pipefail

FETCH_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FETCH_ROOT_DIR="$(cd "${FETCH_LIB_DIR}/../.." && pwd)"
source "${FETCH_ROOT_DIR}/data-bundles/fetch/artifact-cache.sh"

log() {
    printf '==> %s\n' "$*"
}

warn() {
    printf 'WARN: %s\n' "$*" >&2
}

# fetch_help WHAT GUIDE NEXT [NAME=MEANING...] -- ARGUMENT...: the help, for somebody who asks for it or gives a word that is no folder.
fetch_help() {
    local what=$1 guide=$2 next=$3 settings=()
    shift 3
    while [[ "$1" != -- ]]; do settings+=("$1"); shift; done
    shift
    [[ $# -gt 1 || "${1:-}" == -* ]] || return 0
    local call="bash ${0}" code=0
    [[ "${1:-}" == -h || "${1:-}" == --help ]] || code=2
    {
        (( ! code )) || printf '%s takes one folder, not %s. This works: %s data-bundles/sources\n\n' "${0##*/}" "$*" "${call}"
        printf 'usage: %s [FOLDER]\n\n%s\n\nMost often\n  %s data-bundles/sources\n\n' "${call}" "${what}" "${call}"
        printf 'Options\n  FOLDER  where the data goes (default: data-bundles/sources)\n\n'
        (( ! ${#settings[@]} )) || { printf 'Settings, each as NAME=VALUE before the command\n'; printf '  %s\n' "${settings[@]}"; printf '\n'; }
        printf 'Guide: %s\nNext:  %s\n' "${FETCH_ROOT_DIR}/${guide}" "${next}"
    } >&$(( code ? 2 : 1 ))
    exit "${code}"
}

require_cmd() {
    local cmd="$1"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        printf 'missing required command: %s\n' "${cmd}" >&2
        return 1
    fi
}

download() {
    local url="$1"
    local out="$2"
    mkdir -p "$(dirname "${out}")"
    log "Downloading ${url}"
    curl -fsSL \
        --retry "${FETCH_CURL_RETRIES:-3}" \
        --retry-delay "${FETCH_CURL_RETRY_DELAY:-2}" \
        --connect-timeout "${FETCH_CURL_CONNECT_TIMEOUT:-30}" \
        --max-time "${FETCH_CURL_MAX_TIME:-900}" \
        "${url}" \
        -o "${out}"
}

write_metadata() {
    local dir="$1"
    local source_name="$2"
    local source_url="$3"
    local fetched_at
    fetched_at="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    mkdir -p "${dir}"
    cat > "${dir}/metadata.json" <<JSON
{
  "source": "${source_name}",
  "source_url": "${source_url}",
  "fetched_at": "${fetched_at}"
}
JSON
}

write_checksums() {
    local dir="$1"
    if find "${dir}" -type f ! -name SHA256SUMS ! -name metadata.json | grep -q .; then
        (
            cd "${dir}"
            find . -type f ! -name SHA256SUMS ! -name metadata.json -print0 \
                | sort -z \
                | xargs -0 sha256sum > SHA256SUMS
        )
    fi
}

dataset_cache_key() {
    local source_name="$1"
    shift
    spt_cache_key "dataset-cache-v1" "${source_name}" "$@"
}

restore_dataset_cache() {
    local source_name="$1"
    local key="$2"
    local out_dir="$3"

    [[ "${FORCE_FETCH:-0}" == "1" ]] && return 1
    if spt_cache_restore "${key}" "${out_dir}"; then
        log "Dataset cache hit for ${source_name} (key=${key:0:12}...)"
        return 0
    fi
    return 1
}

store_dataset_cache() {
    local source_name="$1"
    local key="$2"
    local out_dir="$3"

    if [[ -f "${out_dir}/SHA256SUMS" ]]; then
        spt_cache_store "${key}" "${out_dir}" "dataset:${source_name}"
        log "Dataset cache stored for ${source_name} (key=${key:0:12}...)"
    fi
}
