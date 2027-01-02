#!/usr/bin/env bash
# images/scanners/image-scanner/import-grype-db.sh
# Imports a Grype database bundle from data-bundles/fetch/fetch-grype-db.sh
# into GRYPE_DB_CACHE_DIR (/grype-db in the image), a folder that the caller
# owns, can write and mounts there.
#
#   import-grype-db [BUNDLE_DIR]    (default /in)
#
# It checks the archive against the bundle's manifest and the schema against
# this Grype, imports, copies the manifest next to the database, and checks
# that Grype reports the build date of the manifest. Exit 0 on success, 1 on
# any problem, 143 when it is stopped.

set -euo pipefail
source /usr/local/lib/spt/logging.sh
[[ " $* " != *" --help "* && " $* " != *" -h "* ]] || exec python3 -I /usr/local/lib/spt/scan_help.py import-grype-db
spt_screen "$@"
spt_stoppable "$@"

BUNDLE="${1:-/in}"
MANIFEST="${BUNDLE}/grype-db-manifest.json"

fail() {
    printf 'import-grype-db: %s\n' "$*" >&2
    _spt_tell error "$*"
    exit 1
}

(( $# < 2 )) && [[ "${BUNDLE}" != -* ]] || fail "$(python3 -I /usr/local/lib/spt/scan_help.py import-grype-db --unknown "$(printf '%s' "${*: -1}" | tr -c 'A-Za-z0-9_.=-' '?' | cut -c 1-40)")"
[[ -n "${GRYPE_DB_CACHE_DIR:-}" ]] || fail "set GRYPE_DB_CACHE_DIR to the folder to import into"
[[ -d "${GRYPE_DB_CACHE_DIR}" && -w "${GRYPE_DB_CACHE_DIR}" ]] \
    || fail "${GRYPE_DB_CACHE_DIR} is not a folder that this user can write (run as its owner with --user)"
[[ -f "${MANIFEST}" ]] || fail "no grype-db-manifest.json in ${BUNDLE}"

read_field() {
    jq -er --arg key "$1" '.[$key] | strings' "${MANIFEST}" 2> /dev/null \
        || fail "grype-db-manifest.json has no '$1'"
}
ARCHIVE=$(read_field archive)
SHA256=$(read_field archive_sha256)
BUILT=$(read_field built)
SCHEMA=$(read_field schema_version)
[[ "${ARCHIVE}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "unexpected archive name '${ARCHIVE}'"
[[ "${SHA256}" =~ ^[0-9a-f]{64}$ ]] || fail "unexpected archive_sha256 '${SHA256}'"
[[ -f "${BUNDLE}/${ARCHIVE}" ]] || fail "the archive ${ARCHIVE} is missing from ${BUNDLE}"

# A Grype version reads one database schema. Compare the major numbers.
SUPPORTED=$(grype version 2> /dev/null | sed -n 's/^Supported DB Schema:[[:space:]]*\([0-9][0-9]*\).*/\1/p')
[[ -n "${SUPPORTED}" ]] || fail "cannot read the database schema that this Grype supports"
[[ "${SCHEMA}" =~ ^v?([0-9]+)\. ]] || fail "unexpected schema_version '${SCHEMA}'"
(( BASH_REMATCH[1] == SUPPORTED )) \
    || fail "the database has schema ${SCHEMA}, but this Grype reads schema ${SUPPORTED}. Fetch the database for this image's Grype version"

printf 'Checking %s\n' "${ARCHIVE}"
log_plan "Check the file" "Import it" "Try it with Grype"
log_step "Check the file"
log_step_note "${ARCHIVE}"
printf '%s  %s\n' "${SHA256}" "${BUNDLE}/${ARCHIVE}" | sha256sum --check --status - \
    || fail "${ARCHIVE} does not match archive_sha256 in the manifest"

log_step "Import it"
printf 'Importing into %s (about a minute, and about 4.3 GB)\n' "${GRYPE_DB_CACHE_DIR}"
import_step() {
    printf '%s of about 4,300 MB written' "$(du -sm -- "${GRYPE_DB_CACHE_DIR}" | cut -f 1)"
}
# Grype unpacks into a folder of its own there, and one that is stopped leaves gigabytes in it. The lock says that no
# other import is using such a folder. Where the disk has no locks, nothing is deleted.
exec 8< "${GRYPE_DB_CACHE_DIR}"
code=0
flock --nonblock --conflict-exit-code 9 8 2> /dev/null || code=$?
(( code != 9 )) || fail "another import is writing to ${GRYPE_DB_CACHE_DIR}. Wait until it has ended"
remove_unpacked() {
    find "${GRYPE_DB_CACHE_DIR}" -mindepth 1 -maxdepth 1 -type d -name 'tmp-*-import*' -exec rm -rf -- {} +
}
if (( code == 0 )); then
    # The writer of the progress lines has the lock too, and can live a second longer.
    trap 'trap "" HUP INT TERM; log_watch_stop; remove_unpacked; flock --unlock 8' EXIT
    remove_unpacked
elif [[ -n "$(find "${GRYPE_DB_CACHE_DIR}" -mindepth 1 -maxdepth 1 -name 'tmp-*-import*' -print -quit)" ]]; then
    log_warn "A stopped import left folders in ${GRYPE_DB_CACHE_DIR}. Delete tmp-*-import* there when no import runs"
fi
log_watch_start import_step
# Without the terminal: Grype would take Ctrl+C for itself and end with exit code 0.
{ grype db import "${BUNDLE}/${ARCHIVE}" 2>&1 >&3 | while IFS= read -r line; do printf '%s\n' "${line}" >&2; _spt_tell tool "${line}"; done; } 3>&1 || fail "grype db import failed"
log_watch_stop
log_step_note "$(du -sm -- "${GRYPE_DB_CACHE_DIR}" 2> /dev/null | cut -f 1) MB written"
cp -- "${MANIFEST}" "${GRYPE_DB_CACHE_DIR}/grype-db-manifest.json"
log_step "Try it with Grype"

STATUS=$(GRYPE_DB_VALIDATE_AGE=false grype db status -o json 2> /dev/null) || true
REPORTED=$(jq -r '.built // ""' <<< "${STATUS}" 2> /dev/null || true)
[[ "$(jq -r '.valid' <<< "${STATUS}" 2> /dev/null || true)" == true ]] \
    || fail "Grype does not accept the imported database: $(jq -r '.error // "no status"' <<< "${STATUS}" 2> /dev/null || true)"
# Compare the instants: Grype and the listing may write the same time differently.
[[ -n "${REPORTED}" ]] && [[ "$(date -u -d "${REPORTED}" +%s 2> /dev/null)" == "$(date -u -d "${BUILT}" +%s 2> /dev/null)" ]] \
    || fail "Grype reports build date '${REPORTED}', the manifest says '${BUILT}'"

AGE_DAYS=$(( ( $(date -u +%s) - $(date -u -d "${BUILT}" +%s) ) / 86400 ))
printf 'Imported: built %s (%s days ago), schema %s, archive sha256 %s\n' "${BUILT}" "${AGE_DAYS}" "${SCHEMA}" "${SHA256}"
printf 'Mount this folder read-only at /grype-db for every scan.\n'
