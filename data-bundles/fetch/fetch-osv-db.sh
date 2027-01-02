#!/usr/bin/env bash
# Fetch today's OSV vulnerability databases for the scanners image.
# Run it on a connected machine.
#
# Writes <out>/osv/:
#   osv-scanner/<ecosystem>/all.zip  one database for each ecosystem
#   ecosystems.selected.txt          the ecosystems of OSV_ECOSYSTEMS, or
#   ecosystems.txt                   OSV's own list, when none were chosen
#   metadata.json, SHA256SUMS        as for every other dataset
#
# It always downloads, because nothing here can tell that the data of
# yesterday is old. Either every ecosystem arrives or it fails, and then the
# last good folder stays.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/fetch-lib.sh"
fetch_help "Downloads today's vulnerability data of OSV, for run-osv-scanner. Run it with internet." \
    data-bundles/README.md "Mount FOLDER/osv at /osv-db for run-osv-scanner, or pack it with SPT." \
    "OSV_ECOSYSTEMS  only these, with a comma between them, such as PyPI,npm (default: all)" -- "$@"

OUT_ROOT="${1:-data-bundles/sources}"
OUT_DIR="${OUT_ROOT}/osv"
MODE="${OSV_FETCH_MODE:-direct}"
ECOSYSTEMS="${OSV_ECOSYSTEMS:-}"
OSV_BUCKET="${OSV_BUCKET_URL:-https://osv-vulnerabilities.storage.googleapis.com}"

require_cmd sha256sum
require_cmd python3
# Build the data next to its final place, so a failed run leaves the last good one.
mkdir -p "${OUT_ROOT}"
STAGE="$(cd "$(mktemp -d "${OUT_ROOT%/}/.osv.XXXXXX")" && pwd)"
cleanup() {
    # A stop between the two moves in finish: put the last good folder back.
    if [[ -d "${STAGE}.old" && ! -e "${OUT_DIR}" ]]; then
        mv -- "${STAGE}.old" "${OUT_DIR}"
    fi
    rm -rf -- "${STAGE}" "${STAGE}.old"
}
trap cleanup EXIT
chmod 0755 "${STAGE}"

is_zip() {
    python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).close()' "$1" 2>/dev/null
}

finish() {
    write_metadata "${STAGE}" "osv" "$1"
    write_checksums "${STAGE}"
    # Move the old folder aside first, so that cleanup can put it back.
    if [[ -e "${OUT_DIR}" ]]; then
        mv -- "${OUT_DIR}" "${STAGE}.old"
    fi
    mv -- "${STAGE}" "${OUT_DIR}"
    log "OSV data ready: ${OUT_DIR}"
}

if [[ "${MODE}" == "scanner" ]]; then
    if ! command -v osv-scanner >/dev/null 2>&1; then
        warn "osv-scanner is not installed on the connected host; falling back to direct OSV DB download"
    else
        log "Fetching OSV offline vulnerability databases with osv-scanner"
        # It also scans the current folder, and exits 1 when it finds something there.
        code=0
        OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="${STAGE}" osv-scanner \
            --download-offline-databases \
            --offline-vulnerabilities \
            . || code=$?
        count=0
        while IFS= read -r -d '' file; do
            is_zip "${file}" || code=2
            count=$((count + 1))
        done < <(find "${STAGE}" -name all.zip -type f -print0)
        if ((code > 1 || count == 0)); then
            printf 'osv-scanner did not fetch usable data, so nothing was changed in %s.\n' "${OUT_DIR}" >&2
            exit 1
        fi
        finish "osv-scanner --download-offline-databases"
        exit 0
    fi
fi

require_cmd curl

log "Fetching OSV offline vulnerability databases directly from ${OSV_BUCKET}"
if [[ -z "${ECOSYSTEMS}" ]]; then
    ECOSYSTEM_FILE="${STAGE}/ecosystems.txt"
    download "${OSV_BUCKET}/ecosystems.txt" "${ECOSYSTEM_FILE}"
else
    ECOSYSTEM_FILE="${STAGE}/ecosystems.selected.txt"
    printf '%s\n' "${ECOSYSTEMS}" | tr ',' '\n' > "${ECOSYSTEM_FILE}"
fi

count=0
missing=()
while IFS= read -r ecosystem || [[ -n "${ecosystem}" ]]; do
    [[ -z "${ecosystem}" ]] && continue
    encoded="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "${ecosystem}")"
    dest="${STAGE}/osv-scanner/${ecosystem}/all.zip"
    if download "${OSV_BUCKET}/${encoded}/all.zip" "${dest}" \
        && is_zip "${dest}"; then
        count=$((count + 1))
    else
        warn "Could not fetch OSV ecosystem database: ${ecosystem}"
        missing+=("${ecosystem}")
    fi
done < "${ECOSYSTEM_FILE}"

if ((${#missing[@]} > 0 || count == 0)); then
    printf 'The OSV data is not complete, so nothing was changed in %s. Not fetched: %s\n' \
        "${OUT_DIR}" "$(IFS=,; printf '%s' "${missing[*]:-every ecosystem}")" >&2
    printf 'Check the names and the connection, and run it again.\n' >&2
    exit 1
fi
log "Fetched ${count} OSV ecosystem databases"
finish "${OSV_BUCKET}"
