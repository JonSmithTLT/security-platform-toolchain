#!/usr/bin/env bash
# Collect platform self-scan evidence for a release candidate.

set -euo pipefail
umask 0000

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

REGISTRY="${REGISTRY:-registry.internal/security-platform}"
TAG="${TAG:-latest}"
IMAGES="${IMAGES:-}"
OUT_DIR="${RELEASE_EVIDENCE_DIR:-artifacts/release-evidence/${TAG}}"
STRICT_RELEASE_EVIDENCE="${STRICT_RELEASE_EVIDENCE:-0}"
OSV_DB_DIR="${OSV_DB_DIR:-${DATA_DIR:-data-bundles/sources}/osv}"
GRYPE_DB_BUNDLE_DIR="${GRYPE_DB_BUNDLE_DIR:-${DATA_DIR:-data-bundles/sources}/grype-db}"
SCANNERS="${REGISTRY}/spt-scanners:${TAG}"

if [[ -z "${IMAGES}" ]]; then
    printf 'ERROR: IMAGES is empty. Run through make release-evidence.\n' >&2
    exit 1
fi

mkdir -p "${OUT_DIR}/images" "${OUT_DIR}/repo" "${OUT_DIR}/reports"

events_file="${OUT_DIR}/release-evidence-events.jsonl"
: > "${events_file}"

record_event() {
    local name="$1"
    local status="$2"
    local command="$3"
    local note="${4:-}"

    python3 - "${events_file}" "${name}" "${status}" "${command}" "${note}" <<'PY'
import datetime as dt
import json
import sys

events_file, name, status, command, note = sys.argv[1:6]
record = {
    "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    "name": name,
    "status": status,
    "command": command,
}
if note:
    record["note"] = note
with open(events_file, "a", encoding="utf-8") as fh:
    json.dump(record, fh, sort_keys=True)
    fh.write("\n")
PY
}

run_evidence() {
    local name="$1"
    shift
    local command="$*"

    printf '==> %s\n' "${name}"
    set +e
    "$@"
    local rc=$?
    set -e

    if (( rc == 0 )); then
        record_event "${name}" "success" "${command}"
    else
        record_event "${name}" "failed" "${command}" "exit_code=${rc}"
        if [[ "${STRICT_RELEASE_EVIDENCE}" == "1" ]]; then
            return "${rc}"
        fi
    fi
}

docker_sock_args=()
if [[ -S /var/run/docker.sock ]]; then
    # The scanners run as spt, which must be in the socket's group to read an image.
    docker_sock_args=(-v /var/run/docker.sock:/var/run/docker.sock --group-add "$(stat -Lc %g /var/run/docker.sock)")
fi

printf 'SPT release evidence collector\n'
printf 'REGISTRY=%s\nTAG=%s\nOUT_DIR=%s\n\n' "${REGISTRY}" "${TAG}" "${OUT_DIR}"

run_evidence "image size table" \
    sh -lc "make image-sizes REGISTRY='${REGISTRY}' TAG='${TAG}' > '${OUT_DIR}/reports/image-sizes.md'"

run_evidence "declared tool versions" \
    sh -lc "make tool-versions-declared REGISTRY='${REGISTRY}' TAG='${TAG}' > '${OUT_DIR}/reports/tool-versions-declared.md'"

run_evidence "installed tool versions" \
    sh -lc "TOOL_INVENTORY_DIR='${OUT_DIR}/tool-inventory' make tool-versions-installed REGISTRY='${REGISTRY}' TAG='${TAG}'"

run_evidence "tool drift check" \
    sh -lc "TOOL_INVENTORY_DIR='${OUT_DIR}/tool-inventory' make tool-drift-check REGISTRY='${REGISTRY}' TAG='${TAG}'"

# The scanners image has no vulnerability data. Import the Grype database from the
# fetched bundle once, about 4.3 GB, for every image below. Without it no image can be
# scanned, so a missing or refused bundle is a failure, not a skipped step.
work_dir="$(mktemp -d)"
trap 'rm -rf -- "${work_dir}"' EXIT
grype_db="${work_dir}/grype-db"
mkdir "${grype_db}"
import_grype_db() {
    [[ -f "${GRYPE_DB_BUNDLE_DIR}/grype-db-manifest.json" ]] || {
        printf 'no Grype database in %s: run make data-fetch-grype-db\n' "${GRYPE_DB_BUNDLE_DIR}" >&2
        return 1
    }
    docker run --rm --network none --user "$(id -u):$(id -g)" \
        -v "$(cd "${GRYPE_DB_BUNDLE_DIR}" && pwd):/in:ro" -v "${grype_db}:/grype-db" \
        "${SCANNERS}" import-grype-db /in || return
    # Grype makes the database private to the user that imports it. The scans run as spt.
    chmod -R a+rX "${grype_db}"
}
run_evidence "grype database import" import_grype_db

for image in ${IMAGES}; do
    image_ref="${REGISTRY}/spt-${image}:${TAG}"
    safe_image="spt-${image}"
    image_dir="${OUT_DIR}/images/${safe_image}"
    mkdir -p "${image_dir}/inspect" "${image_dir}/sbom" "${image_dir}/grype"

    run_evidence "inspect ${safe_image}" \
        sh -lc "docker image inspect '${image_ref}' > '${image_dir}/inspect/image-inspect.json'"

    run_evidence "metadata contract ${safe_image}" \
        python3 - "${image_dir}/inspect/image-inspect.json" <<'PY'
import json
import sys

required = [
    "org.opencontainers.image.source",
    "org.opencontainers.image.revision",
    "org.opencontainers.image.version",
    "org.opencontainers.image.created",
    "org.opencontainers.image.licenses",
    "org.security-platform-toolchain.schema-version",
]
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
labels = data[0].get("Config", {}).get("Labels", {}) or {}
missing = [key for key in required if not labels.get(key)]
if missing:
    raise SystemExit(f"missing required labels: {', '.join(missing)}")
PY

    run_evidence "sbom ${safe_image}" \
        docker run --rm "${docker_sock_args[@]}" \
            -e TARGET_REPO="${image_ref}" \
            -e SBOM_FORMAT=cyclonedx-json \
            -e ARTIFACTS_DIR=/artifacts \
            -v "${ROOT_DIR}/${image_dir}/sbom:/artifacts" \
            "${SCANNERS}" run-sbom

    # Exit 10 means Grype matched vulnerabilities, which are recorded as
    # evidence. Exit 20 means Grype did not scan, for example because its
    # database is more than 90 days old: that and any other code but 0 failed.
    # Each job report names the database's build date and age.
    grype_name="grype ${safe_image}"
    grype_command="docker run spt-scanners run-image-scanner on ${image_ref}"
    printf '==> %s\n' "${grype_name}"
    grype_status=0
    docker run --rm "${docker_sock_args[@]}" \
        -e IMAGE_SCAN_TARGET="${image_ref}" \
        -e ARTIFACTS_DIR=/artifacts \
        -v "${grype_db}:/grype-db:ro" \
        -v "${ROOT_DIR}/${image_dir}/grype:/artifacts" \
        "${SCANNERS}" run-image-scanner || grype_status=$?
    case "${grype_status}" in
        0)  record_event "${grype_name}" "success" "${grype_command}" ;;
        10) record_event "${grype_name}" "success" "${grype_command}" \
                "exit_code=10: findings recorded in images/${safe_image}/grype/job-report.json" ;;
        *)  record_event "${grype_name}" "failed" "${grype_command}" "exit_code=${grype_status}"
            if [[ "${STRICT_RELEASE_EVIDENCE}" == "1" ]]; then
                exit "${grype_status}"
            fi
            ;;
    esac
done

# Scan a clean export of HEAD with the repository's own gitleaks policy. The
# working folder also holds generated artifacts and data that git ignores.
# Exit 10 means findings were recorded as evidence; anything else but 0 failed.
secrets_source="${work_dir}/source"
mkdir "${secrets_source}"
secrets_dir="${ROOT_DIR}/${OUT_DIR}/repo/secrets"
mkdir -p "${secrets_dir}"
printf '==> %s\n' "secret scan repository"
secrets_status=0
secrets_head="$(git -C "${ROOT_DIR}" rev-parse --verify -q HEAD || true)"
secrets_command="docker run spt-scanners run-secrets on a clean export of HEAD ${secrets_head:-(no commit)}"
git -C "${ROOT_DIR}" archive --format=tar HEAD | tar -xf - -C "${secrets_source}" || secrets_status=$?
export_status=${secrets_status}
if (( secrets_status == 0 )); then
    docker run --rm --network none --user "$(id -u):$(id -g)" \
        -e TARGET_REPO=/workspace \
        -e ARTIFACTS_DIR=/artifacts \
        -e SECRETS_CONFIG=/policy/gitleaks.toml \
        -v "${secrets_source}:/workspace:ro" \
        -v "${secrets_source}/.github/ci/gitleaks.toml:/policy/gitleaks.toml:ro" \
        -v "${secrets_dir}:/artifacts" \
        "${SCANNERS}" run-secrets || secrets_status=$?
fi
case "${secrets_status}" in
    0)  record_event "secret scan repository" "success" "${secrets_command}" ;;
    10) record_event "secret scan repository" "success" "${secrets_command}" \
            "exit_code=10: findings recorded in repo/secrets/job-report.json" ;;
    *)  record_event "secret scan repository" "failed" "${secrets_command}" "exit_code=${secrets_status}"
        if [[ "${STRICT_RELEASE_EVIDENCE}" == "1" ]]; then
            exit "${secrets_status}"
        fi
        ;;
esac

# Scan the same clean export with the offline OSV database. OSV Scanner does
# not recognise pip-compile files named *.lock, so they are passed as
# requirements.txt lockfiles; keep other lockfile kinds out of requirements/
# or exclude them here. examples/ holds test fixtures with old pins and is
# skipped. Exit 10 means findings were recorded as evidence; anything else
# but 0 failed.
if [[ -d "${OSV_DB_DIR}" ]]; then
    osv_dir="${ROOT_DIR}/${OUT_DIR}/repo/osv-scanner"
    osv_db="$(cd "${OSV_DB_DIR}" && pwd)"
    mkdir -p "${osv_dir}"
    printf '==> %s\n' "osv scan repository"
    osv_status=0
    osv_command="docker run spt-scanners run-osv-scanner on a clean export of HEAD ${secrets_head:-(no commit)} with ${OSV_DB_DIR}"
    if (( export_status != 0 )); then
        osv_status=1
    elif ! osv_lockfiles="$(cd "${secrets_source}" && find requirements -type f -name '*.lock' \
            | LC_ALL=C sort | sed 's#^#requirements.txt:#' | paste -sd, -)"; then
        osv_status=1
    else
        docker run --rm --network none --user "$(id -u):$(id -g)" \
            -e TARGET_REPO=/workspace \
            -e ARTIFACTS_DIR=/artifacts \
            -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db \
            -e OSV_LOCKFILES="${osv_lockfiles}" \
            -e OSV_EXCLUDE=examples \
            -v "${secrets_source}:/workspace:ro" \
            -v "${osv_db}:/osv-db:ro" \
            -v "${osv_dir}:/artifacts" \
            "${SCANNERS}" run-osv-scanner || osv_status=$?
    fi
    case "${osv_status}" in
        0)  record_event "osv scan repository" "success" "${osv_command}" ;;
        10) record_event "osv scan repository" "success" "${osv_command}" \
                "exit_code=10: findings recorded in repo/osv-scanner/job-report.json" ;;
        *)  record_event "osv scan repository" "failed" "${osv_command}" "exit_code=${osv_status}"
            if [[ "${STRICT_RELEASE_EVIDENCE}" == "1" ]]; then
                exit "${osv_status}"
            fi
            ;;
    esac
else
    record_event "osv scan repository" "skipped" "" "missing OSV_DB_DIR=${OSV_DB_DIR}"
fi

run_evidence "release evidence artifact manifest" \
    python3 common/emit-artifact-manifest.py \
        --artifacts-dir "${OUT_DIR}" \
        --output "${OUT_DIR}/manifest.json" \
        --job-id "release-evidence-${TAG}"

python3 - "${OUT_DIR}" "${REGISTRY}" "${TAG}" <<'PY'
import json
import sys
from pathlib import Path

out_dir = Path(sys.argv[1])
registry = sys.argv[2]
tag = sys.argv[3]
events_path = out_dir / "release-evidence-events.jsonl"
events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line.strip()]
failed = [event for event in events if event["status"] == "failed"]
skipped = [event for event in events if event["status"] == "skipped"]

summary = {
    "schema_version": "1.0.0",
    "registry": registry,
    "tag": tag,
    "event_count": len(events),
    "failed_count": len(failed),
    "skipped_count": len(skipped),
}
(out_dir / "release-evidence-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

with (out_dir / "release-evidence-summary.md").open("w", encoding="utf-8") as fh:
    fh.write("# Release Evidence Summary\n\n")
    fh.write(f"- Registry: `{registry}`\n")
    fh.write(f"- Tag: `{tag}`\n")
    fh.write(f"- Events: {len(events)}\n")
    fh.write(f"- Failed: {len(failed)}\n")
    fh.write(f"- Skipped: {len(skipped)}\n\n")
    fh.write("| Status | Name | Note |\n")
    fh.write("|---|---|---|\n")
    for event in events:
        fh.write(f"| {event['status']} | {event['name']} | {event.get('note', '')} |\n")
PY

printf '\nRelease evidence written to: %s\n' "${OUT_DIR}"
if [[ "${STRICT_RELEASE_EVIDENCE}" == "1" ]] && grep -q '"status": "failed"' "${events_file}"; then
    exit 1
fi
