#!/usr/bin/env bash
# images/yara/run-yara.sh
# Runs YARA rules against a mounted target directory.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh

: "${YARA_RULES:=/rules}"
: "${YARA_TARGET:=/workspace}"
: "${ARTIFACTS_DIR:=/artifacts}"

RESULTS_DIR="${ARTIFACTS_DIR}/results/yara"
RAW_DIR="${RESULTS_DIR}/raw"
mkdir -p "${RAW_DIR}" "${ARTIFACTS_DIR}/logs"

START_TIME=$(date +%s)
STATUS=success
RAW_OUT="${RAW_DIR}/yara.txt"
LOG_FILE="${ARTIFACTS_DIR}/logs/yara.log"
: > "${LOG_FILE}"

# A scan that skipped rules or files must not look clean.
incomplete() {
    STATUS=failure
    log_warn "$*"
}

log_info "Running YARA"
log_info "  Rules  : ${YARA_RULES}"
log_info "  Target : ${YARA_TARGET}"

# yara takes rule files, not a folder. Give each file its own namespace, so that
# two files can use the same rule name.
RULES=()
RULE_LIST="$(mktemp)"
trap 'rm -f "${RULE_LIST}"' EXIT
[[ -e "${YARA_RULES}" ]] || incomplete "${YARA_RULES} does not exist"
names=(\( -name '*.yar' -o -name '*.yara' \))
[[ ! -f "${YARA_RULES}" ]] || names=()
# -H: YARA_RULES itself can be a link.
find -H "${YARA_RULES}" "${names[@]}" -type f -print0 2>> "${LOG_FILE}" \
    | sort -z > "${RULE_LIST}" || incomplete "Could not read all of ${YARA_RULES}"
while IFS= read -r -d '' file; do
    RULES+=("r${#RULES[@]}:${file}")
done < "${RULE_LIST}"

if (( ${#RULES[@]} == 0 )); then
    log_warn "No YARA rules found; writing empty result"
    : > "${RAW_OUT}"
else
    log_info "  Rule files: ${#RULES[@]}"
    # Only matches are findings. Warnings and errors go to the log.
    # -N: do not follow links. Without it, yara follows some links and skips others.
    yara -N -r "${RULES[@]}" "${YARA_TARGET}" 2>> "${LOG_FILE}" | tee "${RAW_OUT}" \
        || incomplete "yara exited non-zero"
    # yara exits 0 when it cannot open a file, and says nothing about a folder it cannot open.
    find -H "${YARA_TARGET}" -type d \( ! -readable -o ! -executable \) -printf 'cannot read folder %p\n' \
        >> "${LOG_FILE}" 2>&1 || true
    if grep -q -e '^error scanning ' -e '^cannot read folder ' -e '^find: ' "${LOG_FILE}"; then
        incomplete "Could not scan all of ${YARA_TARGET}"
    fi
    LINKS="$(find -H "${YARA_TARGET}" -type l -printf . 2> /dev/null | wc -c || true)"
    (( LINKS == 0 )) || log_warn "Did not follow ${LINKS} symbolic links in ${YARA_TARGET}"
fi
cat "${LOG_FILE}" >&2

FINDING_COUNT=$(grep -cve '^[[:space:]]*$' "${RAW_OUT}" || true)

jq -Rn --arg tool yara --arg target "${YARA_TARGET}" '
  [inputs | select(length > 0)] as $lines |
  {
    schema_version: "1.0.0",
    tool: $tool,
    target: $target,
    summary: {total: ($lines|length), critical: 0, high: 0, medium: ($lines|length), low: 0, info: 0},
    findings: [
      $lines[] as $line |
      {
        id: ($line | @base64),
        title: "YARA rule matched",
        severity: "medium",
        rule_id: ($line | split(" ")[0]),
        message: $line,
        raw: {line: $line}
      }
    ]
  }' "${RAW_OUT}" > "${RESULTS_DIR}/tool-result.json"

END_TIME=$(date +%s)
DURATION=$(( END_TIME - START_TIME ))

emit-job-report \
    --tool yara \
    --status "${STATUS}" \
    --results-file "${RESULTS_DIR}/tool-result.json" \
    --extra "duration_seconds=${DURATION}" \
    --extra "finding_count=${FINDING_COUNT}"

log_info "YARA finished (${STATUS}) in ${DURATION}s"
