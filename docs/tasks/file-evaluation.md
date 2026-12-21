# Check a saved file against expected text

Choose `qa-checks` to verify local files after a transfer or to check
a generated result against known text. Each case asks whether one file
contains a particular string. No model, service or image is needed.

Use the verified Bash array `jobs` from file jobs setup. In a trusted
development checkout with the reporting environment active, run from
the checkout root with `jobs=(python3.11 -I -B scripts/file_jobs.py)`.
The examples require Bash and `jq`.

## Run a passing case

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "$work"
printf 'Ready for review.\n' > "$work/status.txt"
jq -cn --arg path "$work/status.txt" \
  '{name:"review state", file:$path, contains:"Ready for review."}' > "$work/cases.jsonl"
JOB_ID=ready "${jobs[@]}" eval --cases "$work/cases.jsonl" --artifacts "$work/pass"
jq -e '.job_id=="ready" and .status=="success" and .case_count==1
       and .pass_count==1 and .fail_count==0' "$work/pass/job-report.json"
jq -e '.results[0] | .name=="review state" and .passed==true' \
  "$work/pass/results/eval-runner/raw/eval-results.json"
```

Use UTF-8 JSONL with one object per nonblank line. Supply nonempty
`file` and `contains` strings and an optional string `name`. Matching
is literal and case-sensitive. The worker reads text with replacement
for invalid UTF-8. Use trusted cases, since they specify the local files
to read. Use absolute paths or run from the same working directory each
time. Relative paths start in the caller's directory, even when the case
file is somewhere else.

## Keep a deliberate failure as evidence

Add a second assertion that should fail. Write to a new job directory
to keep the passing run available.

```bash
jq -cn --arg path "$work/status.txt" \
  '{name:"publication", file:$path, contains:"Published."}' >> "$work/cases.jsonl"
if JOB_ID=pending "${jobs[@]}" eval --cases "$work/cases.jsonl" --artifacts "$work/mixed"; then
    echo "Unexpected acceptance of a failed case" >&2
    exit 1
fi
jq -e '.status=="failure" and .case_count==2 and .pass_count==1 and .fail_count==1' \
  "$work/mixed/job-report.json"
jq -e '.results[] | select(.passed==false and .name=="publication")' \
  "$work/mixed/results/eval-runner/raw/eval-results.json"
```

For automation, require exit zero, a matching job ID, `status=success`,
the expected positive case count and zero failures. Compare the raw
case names, paths and verdicts. The summary in
`results/eval-runner/tool-result.json` counts failed assertions.
The detailed rows live in `raw/eval-results.json` beside that result.

A missing target yields a failed assertion. A missing, blank or malformed
case file cannot earn a pass. A nonzero exit with zero verified cases
means to check the input or worker error first. Inspect
`job-report.json` and `logs/eval-runner.log` if present. Correct the
path or case and use a fresh output directory. This job replaces the
retired `run-eval-runner` image, whose wrapper exited zero even when a
case failed. See [MIGRATING-1.0.md](../../MIGRATING-1.0.md).
