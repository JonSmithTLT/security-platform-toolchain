#!/usr/bin/env bash
set -euo pipefail

: "${ARTIFACTS_DIR:=/artifacts}"
RESULTS_DIR="${ARTIFACTS_DIR}/results/crash-triage"
# jq writes the strings: a tool's message can hold quotes.
RESULT="$(jq -c --arg target "${CRASH_LOG:-/workspace/asan.log}" '{
  schema_version: "1.0.0", tool: "crash-triage", target: $target,
  summary: {total: 1, critical: 0, high: 1, medium: 0, low: 0, info: 0},
  findings: [{id: "crash-triage-1", title: "Crash triaged", severity: "high", message: .crash_type}]
}' "${RESULTS_DIR}/normalized/crash-triage.json")"
printf '%s\n' "${RESULT}" > "${RESULTS_DIR}/tool-result.json"
