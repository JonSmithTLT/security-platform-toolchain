#!/usr/bin/env bash
# Fetch the newest Grype vulnerability database for the scanners image.
# Run it on a connected machine about once a month.
#
# Writes <out>/grype-db/:
#   vulnerability-db.tar.zst  the archive named in Grype's listing, checked
#                             against the listing's sha256
#   latest.json               the listing, as downloaded
#   grype-db-manifest.json    archive sha256, build date, schema version,
#                             the Grype version it pairs with, fetched_at
#   metadata.json, SHA256SUMS as for every other dataset
#
# Carry the folder to the offline side and import it with the image's
# import-grype-db command (docs/tasks/vulnerability-check.md).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/fetch-lib.sh"
fetch_help "Downloads the newest vulnerability database of Grype, with a checksum. Run it about once a month, with internet." \
    docs/tasks/vulnerability-check.md "Import it with import-grype-db of the image spt-scanners, or pack it with SPT." \
    "GRYPE_DB_GRYPE_VERSION  the Grype that will read it (default: the one of the image)" -- "$@"

OUT_ROOT="${1:-data-bundles/sources}"
OUT_DIR="${OUT_ROOT}/grype-db"
ARCHIVE_NAME="vulnerability-db.tar.zst"
MANIFEST_NAME="grype-db-manifest.json"
DOCKERFILE="${FETCH_ROOT_DIR}/images/scanners/Dockerfile"

# The Grype version and its database schema travel as a pair. Read the version
# the image installs, unless one is given.
if [[ -z "${GRYPE_DB_GRYPE_VERSION:-}" ]]; then
    GRYPE_DB_GRYPE_VERSION="$(sed -n 's/^ARG GRYPE_VERSION=\([0-9][0-9.]*\)[[:space:]]*$/\1/p' "${DOCKERFILE}" 2>/dev/null | head -n 1)"
fi
if [[ ! "${GRYPE_DB_GRYPE_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf 'cannot tell the Grype version: set GRYPE_DB_GRYPE_VERSION or check %s\n' "${DOCKERFILE}" >&2
    exit 1
fi
# Grype 0.124.0 reads schema 6 from this listing. A Grype update that needs
# another schema ("Supported DB Schema" in `grype version`) must change this too.
SCHEMA_MAJOR=6
BASE_URL="${GRYPE_DB_BASE_URL:-https://grype.anchore.io/databases/v${SCHEMA_MAJOR}}"
# The address goes into the bundle and the log, so it must not hold a password.
if [[ "${BASE_URL}" =~ ^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*@ ]]; then
    printf 'GRYPE_DB_BASE_URL must not hold a user name or password; give the mirror access another way\n' >&2
    exit 1
fi
LISTING_URL="${BASE_URL}/latest.json"

require_cmd curl
require_cmd python3
require_cmd sha256sum

log "Fetching the Grype vulnerability database listing for Grype ${GRYPE_DB_GRYPE_VERSION}"
# Build the bundle next to its final place, so a failed run leaves the last good one.
mkdir -p "${OUT_ROOT}"
STAGE="$(mktemp -d "${OUT_ROOT%/}/.grype-db.XXXXXX")"
trap 'rm -rf -- "${STAGE}"' EXIT
chmod 0755 "${STAGE}"

# Never fall back to a cached copy when the listing cannot be read: the point
# is to get this month's database.
download "${LISTING_URL}" "${STAGE}/latest.json"

# Read and check the listing. Its fields decide a file name and a download address.
if ! LISTING="$(python3 -I - "${STAGE}/latest.json" "${SCHEMA_MAJOR}" <<'PY'
import datetime
import json
import re
import sys

path, major = sys.argv[1], sys.argv[2]
try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, ValueError) as error:
    sys.exit(f"the listing is not JSON: {error}")
if not isinstance(data, dict):
    sys.exit("the listing is not a JSON object")
archive = data.get("path")
checksum = data.get("checksum")
built = data.get("built")
schema = data.get("schemaVersion")
if not isinstance(archive, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:+-]*\.tar\.zst", archive) or ".." in archive:
    sys.exit(f"the listing names an unexpected archive: {archive!r}")
if not isinstance(checksum, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", checksum):
    sys.exit(f"the listing has no sha256 checksum: {checksum!r}")
if not isinstance(schema, str) or not re.fullmatch(rf"v{re.escape(major)}\.[0-9]+\.[0-9]+", schema):
    sys.exit(f"the listing's schema {schema!r} is not schema {major}")
try:
    if not isinstance(built, str) or not re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)", built):
        raise ValueError
    datetime.datetime.strptime(built[:19], "%Y-%m-%dT%H:%M:%S")
except ValueError:
    sys.exit(f"the listing has no readable build date: {built!r}")
status = data.get("status", "active")
if status != "active":
    sys.exit(f"the listing's status is {status!r}, not 'active'")
print(archive, checksum.split(":", 1)[1], built, schema)
PY
)"; then
    printf 'refusing the Grype database listing from %s\n' "${LISTING_URL}" >&2
    exit 1
fi
read -r UPSTREAM_ARCHIVE ARCHIVE_SHA256 BUILT SCHEMA_VERSION <<< "${LISTING}"
log "Listed database: built ${BUILT}, schema ${SCHEMA_VERSION}"

# The key holds the listed build and checksum, and today's date, so an older
# database is never restored from the cache.
CACHE_KEY="$(dataset_cache_key "grype-db" "${LISTING_URL}" "${GRYPE_DB_GRYPE_VERSION}" \
    "${BUILT}" "${ARCHIVE_SHA256}" "$(date -u +%Y-%m-%d)")"
if restore_dataset_cache "grype-db" "${CACHE_KEY}" "${STAGE}/cached"; then
    # Check the archive itself too, not only the cache's own checksums.
    if [[ -f "${STAGE}/cached/${MANIFEST_NAME}" ]] \
        && (cd "${STAGE}/cached" && printf '%s  %s\n' "${ARCHIVE_SHA256}" "${ARCHIVE_NAME}" | sha256sum --check --status -); then
        rm -rf -- "${OUT_DIR}"
        mv -- "${STAGE}/cached" "${OUT_DIR}"
        log "Grype database ready: ${OUT_DIR}"
        exit 0
    fi
    warn "the cached Grype database does not match the listing; downloading it again"
fi
rm -rf -- "${STAGE}/cached"

# The upstream name contains colons. Save it under a fixed name.
ARCHIVE_URL="${BASE_URL}/${UPSTREAM_ARCHIVE}"
download "${ARCHIVE_URL}" "${STAGE}/${ARCHIVE_NAME}"
if ! (cd "${STAGE}" && printf '%s  %s\n' "${ARCHIVE_SHA256}" "${ARCHIVE_NAME}" | sha256sum --check --status -); then
    printf 'the downloaded Grype database does not match the sha256 in the listing (%s)\n' "${ARCHIVE_SHA256}" >&2
    exit 1
fi

FETCHED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
python3 -I - "${STAGE}/${MANIFEST_NAME}" "${ARCHIVE_NAME}" "${ARCHIVE_SHA256}" "${UPSTREAM_ARCHIVE}" \
    "${BUILT}" "${SCHEMA_VERSION}" "${GRYPE_DB_GRYPE_VERSION}" "${LISTING_URL}" "${FETCHED_AT}" <<'PY'
import json
import sys

keys = ("archive", "archive_sha256", "upstream_archive", "built", "schema_version",
        "grype_version", "listing_url", "fetched_at")
manifest = {"format": "spt.grype-db/1", **dict(zip(keys, sys.argv[2:]))}
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(manifest, handle, indent=2)
    handle.write("\n")
PY
write_metadata "${STAGE}" "grype-db" "${LISTING_URL}"
write_checksums "${STAGE}"

rm -rf -- "${OUT_DIR}"
mv -- "${STAGE}" "${OUT_DIR}"
trap - EXIT
store_dataset_cache "grype-db" "${CACHE_KEY}" "${OUT_DIR}"

# Each fetch day stores another entry of about 244 MB. Once this one is stored,
# remove every other Grype database entry, whatever its mirror or Grype version.
if spt_cache_valid "${CACHE_KEY}"; then
    OLD_KEYS="$(python3 -I - "${SPT_ARTIFACT_CACHE}" "${CACHE_KEY}" <<'PY'
import json
import re
import sys
from pathlib import Path

root, keep = Path(sys.argv[1]), sys.argv[2]
for manifest in sorted(root.glob("*/.spt-manifest.json")):
    key = manifest.parent.name
    if key == keep or not re.fullmatch(r"[0-9a-f]{64}", key):
        continue
    try:
        label = json.loads(manifest.read_text(encoding="utf-8")).get("label")
    except (OSError, ValueError, AttributeError):
        continue
    if label == "dataset:grype-db":
        print(key)
PY
)" || OLD_KEYS=""
    while read -r key; do
        [[ "${key}" =~ ^[0-9a-f]{64}$ ]] || continue
        spt_cache_invalidate "${key}"
        log "Removed another Grype database from the cache (key=${key:0:12}...)"
    done <<< "${OLD_KEYS}"
fi
log "Grype database ready: ${OUT_DIR} (built ${BUILT})"
