#!/usr/bin/env bash
# A local text pipeline. Pass the verified file job command as an argument array.
set -euo pipefail
umask 077
if (( $# < 6 )); then
    echo "Usage: bash documents.sh NEW_OUTPUT INPUT DATASET VERSION KNOWN_PHRASE COMMAND [ARG ...]" >&2
    exit 2
fi
out=${1:?}
input=${2:?}
dataset=${3:?}
version=${4:?}
phrase=${5:?}
shift 5
if [[ -e "$out" || -L "$out" ]]; then
    echo "Choose a new output directory. Keep the previous publication." >&2
    exit 2
fi

JOB_ID=text-export "$@" export --input="$input" --dataset="$dataset" --version="$version" \
    --artifacts="$out/export" >&2
chunks="$out/export/results/intel-ingest/raw/chunks.jsonl"
digest=$(jq -er 'select(.status=="success" and .chunk_count>0) | .chunks_sha256' "$out/export/job-report.json")
[[ $(sha256sum < "$chunks") == "$digest  -" ]]

JOB_ID=text-index "$@" index --input="$chunks" --chunks-sha256 "$digest" --artifacts="$out/index" >&2
db="$out/index/results/rag-indexer/raw/rag-index.sqlite"
db_digest=$(jq -er --arg hash "$digest" --slurpfile source "$out/export/job-report.json" '
    select(.status=="success" and .input_sha256==$hash and .document_count==$source[0].chunk_count)
    | .index_sha256' "$out/index/job-report.json")

"$@" query --index="$db" --index-sha256 "$db_digest" --chunks-sha256 "$digest" \
    --query="$phrase" --limit 1 > "$out/query.json"
# A successful pipeline needs a known hit whose citation matches the original chunk.
if ! jq -ne --slurpfile answer "$out/query.json" --arg hash "$digest" '
    $answer[0] as $page |
    $page.status=="ok" and $page.result.input_sha256==$hash and
    ($page.result.records | length)==1 and
    any(inputs; del(.imported_at) == $page.result.records[0])' "$chunks" >/dev/null; then
    echo "No verified hit. Check the known phrase, selected files and query.json." >&2
    exit 1
fi
cat "$out/query.json"
