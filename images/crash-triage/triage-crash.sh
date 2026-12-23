#!/usr/bin/env bash
set -euo pipefail
source /usr/local/lib/spt/logging.sh

: "${CRASH_LOG:=/workspace/asan.log}"
: "${CRASH_INPUT:=/workspace/crash}"
: "${CRASH_BINARY:=/workspace/target}"
: "${REPRO_COMMAND:=}"
: "${ARTIFACTS_DIR:=/artifacts}"

RESULTS_DIR="${ARTIFACTS_DIR}/results/crash-triage"
RAW_DIR="${RESULTS_DIR}/raw"
NORM_DIR="${RESULTS_DIR}/normalized"
REPORT_DIR="${RESULTS_DIR}/reports"
mkdir -p "${RAW_DIR}/core" "${NORM_DIR}" "${REPORT_DIR}" "${ARTIFACTS_DIR}/logs"

cp "${CRASH_LOG}" "${RAW_DIR}/sanitizer.log"
[[ -f "${CRASH_INPUT}" ]] && cp "${CRASH_INPUT}" "${RAW_DIR}/crash.input" || true

PARSED="$(mktemp)"
trap 'rm -f "${PARSED}"' EXIT
# crash.log is what the parser read, shortened if the log is very long: the line numbers in the report count there.
# The binary can be a link, and the log names the file behind it.
python3 /usr/local/lib/spt/crash_report.py "${CRASH_LOG}" --copy="${RAW_DIR}/crash.log" \
    --binary="$(readlink -f -- "${CRASH_BINARY}")" --job-id="${JOB_ID:-}" > "${PARSED}"

python3 - "${PARSED}" "${CRASH_BINARY}" "${CRASH_INPUT}" "${REPRO_COMMAND}" "${NORM_DIR}/crash-triage.json" "${NORM_DIR}/stacktrace.json" "${NORM_DIR}/crash-signature.json" "${REPORT_DIR}/triage.md" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

parsed = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
binary, crash_input, repro = sys.argv[2:5]
triage_out, stack_out, sig_out, report_out = map(Path, sys.argv[5:9])

def digest(path: str) -> str:
    if not path or not os.path.exists(path):
        return ""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

key = parsed["crash_key"]
triage = {
    "schema_version": "1.0.0",
    "crash_type": parsed["crash_type"],
    "signal": "",
    "sanitizer": parsed["sanitizer"],
    "binary": binary,
    "binary_sha256": digest(binary),
    "input": crash_input,
    "input_sha256": digest(crash_input),
    "reproduction_command": repro,
    "top_frame": parsed["top_frame"],
    "frames": parsed["frames"],
    "source_location": parsed["source_location"],
    "stack_hash": parsed["stack_hash"],
    "dedup_hash": parsed["dedup_hash"],
    "similarity_key": parsed["similarity_key"],
    "crash_key": key,
    "events": parsed["events"],
    "main_event": parsed["main_event"],
    "events_total": parsed["events_total"],
    "events_omitted": parsed["events_omitted"],
    "events_distinct": parsed["events_distinct"],
    "identity": parsed["identity"],
    "confidence": "medium" if parsed["top_frame"] else "low",
    "limitations": parsed["limitations"],
}
signature = {name: triage[name] for name in ("schema_version", "stack_hash", "dedup_hash", "similarity_key", "crash_key")}
triage_out.write_text(json.dumps(triage, indent=2) + "\n", encoding="utf-8")
stack_out.write_text(json.dumps({"schema_version": "1.0.0", "frames": triage["frames"]}, indent=2) + "\n", encoding="utf-8")
sig_out.write_text(json.dumps(signature, indent=2) + "\n", encoding="utf-8")
report_out.write_text(f"# Crash Triage\n\n- Type: {triage['crash_type']}\n- Sanitizer: {triage['sanitizer']}\n- Top frame: {triage['top_frame']}\n- Stack hash: {triage['stack_hash']}\n- Dedup hash: {triage['dedup_hash']}\n- Crash key: {key['value'] or 'none: ' + key['reason']}\n", encoding="utf-8")
PY
