# Verify a saved job before accepting it

Select `report-directory` and use the verified Bash array `jobs` from
file jobs setup. In a trusted development checkout with the reporting
environment active, run from the checkout root with
`jobs=(python3.12 -I -B scripts/file_jobs.py)`. The examples need Bash
and `jq`. Keep the input private, readable and unchanged during validation.
Use a fresh output directory outside the input. Links and special files
are rejected.

## Check a report, then verify the complete output

This example starts with a valid report describing a failed job.
Single-file mode checks its JSON shape. The producer still failed.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "$work"
jq -n '{schema:"spt.answer/1", data_schema:"spt.job/1", status:"error", gaps:[], next:null,
        data:{job:{id:"example", tool:"sample", stage:"sample", state:"finished",
                   started_at:"2026-01-01T00:00:00Z", seconds:1, exit_code:1, message:"The sample failed"}},
        error:{code:"JOB_FAILED", message:"The sample failed", retry:"no"}}' > "$work/job-report.json"
JOB_ID=shape "${jobs[@]}" validate --input "$work/job-report.json" \
    --artifacts "$work/shape" > "$work/receipt.json"
jq -e '.data | .mode=="schemas" and .validated_count==1 and .error_count==0' \
    "$work/shape/job-report.json"
```

Now check the complete validation job created above. Its producer
is `schema-validator` and its ID is `shape`. For a real transfer get
the expected tool and job ID from the original request and the manifest
digest from the producer's independently retained receipt.

```bash
hash=$(jq -er '.data.files.manifest_sha256' "$work/receipt.json")
expect=(--expect-job-id shape --expect-tool schema-validator --manifest-sha256 "$hash")
JOB_ID=review "${jobs[@]}" validate --input "$work/shape" "${expect[@]}" \
    --artifacts "$work/review"
summary=results/schema-validator/raw/validation-summary.json
jq -e --arg hash "$hash" '
    .mode=="job" and .receipt_checked and .verified_manifest_sha256==$hash and .error_count==0
    and .validated_count==3 and .skipped==["results/schema-validator/raw/validation-summary.json"]
' "$work/review/$summary"
```

Directory inputs default to `--mode job`. Require `job-report.json`,
`manifest.json`, `logs/` and `results/<tool>/tool-result.json`. The report
and manifest must identify the requested job. The main result must match
the tool and any inline copy. The default expected producer status is
`success`, with zero exit code if recorded. For an intentionally failed
job specify `--expect-status failure` or `--expect-status error`. Passing
validation then means the failure matched your expectation. Read
`producer_status`, `producer_job_id` and `producer_tool` in a successful
whole-job report to distinguish that outcome from the validator's own status.

Every file except the manifest must appear exactly once in its inventory,
with matching size and SHA-256. Omitting `--manifest-sha256` checks only
internal consistency. A replacement job with a regenerated manifest could
pass. Retain the independent digest whenever the transfer must match a
specific publication. Separately check the workload's expected results.

## Detect changed evidence

Change only a copy of the log. The report and manifest still parse,
but the inventory no longer describes those bytes.

```bash
cp -R "$work/shape" "$work/changed"
printf 'extra\n' >> "$work/changed/logs/schema-validator.log"
if JOB_ID=reject "${jobs[@]}" validate --input "$work/changed" "${expect[@]}" \
    --artifacts "$work/reject" > "$work/rejected.json"; then
    echo "Unexpected acceptance of a changed log" >&2
    exit 1
fi
jq -e '.error.code=="JOB_FAILED"' "$work/rejected.json"
jq -e '.error_count>0 and (.contract_errors | length)>0' "$work/reject/$summary"
```

Inspect `contract_errors` for identity, coverage and integrity failures.
Inspect each `validations` row for its path, schema and first validation
error. Report paths in the summary are relative to the directory checked.
A completed failure returns nonzero with the validator's report and
manifest paths in `data.files`. Keep the original for diagnosis, obtain a
fresh verified copy and use a new output path. An incomplete output
cannot establish a pass.

## Inspect partial files

Use `--mode schemas` explicitly for an incomplete directory. This checks
recognized files without claiming job completion. It accepts no producer
expectations. The file name selects the schema, for one file as for a directory. A `job-report.json`
is checked as an SPT answer, and names the schema of its `data` itself. A report from
before SPT 1.0 has no `schema`, and is checked against `job-report.schema.json`.
Directory selection includes the top-level report and manifest, tool results in `results/*/` and supported
JSON under `results/*/normalized/`. The `skipped` list names other JSON,
including raw data, and the answer says so with the gap `FILES_NOT_CHECKED`. A skipped file still participates in whole-job hashes.
An unknown single filename, an empty selection or any invalid selected
file fails. Preserve original names when copying artifacts. A structural
check cannot establish that a timestamp or URI identifies a real event
or resource.

## Recheck a functional smoke fixture

For the existing `diff-impact` fixture, set `producer` to its completed
job directory in the original smoke output tree. Its recorded file path
must still refer to the expected sibling fixture.

```bash
JOB_ID=functional-diff-impact-validator "${jobs[@]}" validate \
    --input "${producer:?}" --smoke diff-impact --artifacts "$work/smoke-review"
```

`--smoke NAME` sets the functional job ID, tool alias, expected status and
fixture checks together. Use `validate --help` for supported names.
Only the `secrets`, `osv-scanner` and `image-scanner`
fixtures expect failure, and each must show the specific expected evidence.
The `secrets` job report must also show exit code 10, and every value in its
report must be redacted. The `osv-scanner` job report must also show exit code
10 and the one advisory of its fixture database. The `image-scanner` job report
must also show exit code 10, a usable database, and a `finding_count` equal to
the Grype matches, one of them for `requests` 2.31.0. The `secrets`
fixture can omit the separate tool result. The `normalizers` fixture
requires both the aggregate and Semgrep results. Use ordinary job mode for
your own workload.

This option repeats the driver's validation step. The full driver also
checks specific counts, raw files and other workload outcomes elsewhere.
For example, a valid normalization report alone cannot establish the
expected number of converted findings. Run the complete driver before
claiming full smoke coverage. Use a completed, stable copy of the job.
