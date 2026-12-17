#!/usr/bin/env bash
# Offline handoff. Use the independently verified command array from file-jobs.md.
set -euo pipefail
umask 077
if (( $# < 6 )); then
    echo "Usage: bash dependency-triage.sh NEW_OUTPUT INPUT DATA DATA_SHA256 MAX_AGE_DAYS COMMAND [ARG ...]" >&2
    exit 2
fi
out=${1:?}
input=${2:?}
data=${3:?}
approved=${4:?}
age=${5:?}
shift 5
if [[ -e "$out" || -L "$out" ]]; then
    echo "Use a new output directory outside both inputs." >&2
    exit 2
fi

proof="$out/evidence"
lookup="$proof/01-dependency-review"
check="$proof/02-schema-validator"
if ! response=$(JOB_ID=lookup "$@" candidates --input="$input" --data="$data" \
        --data-sha256="$approved" --max-age-days="$age" --artifacts="$lookup"); then
    printf '%s\n' "$response" >&2
    exit 1
fi
manifest=$(jq -er 'select(.status=="ok") | .result.manifest_sha256 | select(test("^[0-9a-f]{64}$"))' <<<"$response")
JOB_ID=validate-lookup "$@" validate --input="$lookup" --expect-job-id lookup \
    --expect-tool dependency-review --manifest-sha256="$manifest" --artifacts="$check" >&2

# Validate the consumer's expectations as well as the file formats.
raw="$lookup/results/dependency-review/raw/enrichment-candidates.json"
jq -e --slurpfile raw "$raw" --slurpfile checked "$check/job-report.json" --arg sha "$approved" '
    .status=="success" and .snapshot.data_sha256==$sha and .version_evaluated==false
    and .package_count>0 and .package_count==($raw[0].input_packages|length)
    and .candidate_count==($raw[0].candidates|length)
    and .lookup_status==(if .candidate_count==0 then "no_matches" else "candidates" end)
    and all($raw[0].candidates[]; .match_status=="candidate" and .version_evaluated==false)
    and $checked[0].receipt_checked and $checked[0].error_count==0' "$lookup/job-report.json" >/dev/null
JOB_ID=inventory "$@" inventory --input="$proof" --artifacts="$out/inventory" >&2
inventory="$out/inventory/results/re-lightweight/raw/inventory.jsonl"
hash=$(jq -er '.inventory_sha256' "$out/inventory/job-report.json")
JOB_ID=verify "$@" verify --input="$proof" --inventory="$inventory" \
    --inventory-sha256="$hash" --artifacts="$out/verify" >&2
jq -e --arg hash "$hash" --arg receipt "$manifest" --arg inventory "$inventory" '
    {lookup_status,package_count,candidate_count,version_evaluated,input_sha256,snapshot,
     manifest_sha256:$receipt,inventory:$inventory,inventory_sha256:$hash}' \
    "$lookup/job-report.json" | tee "$out/summary.json"
