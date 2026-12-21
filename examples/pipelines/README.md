# Using file jobs alongside the image pipelines

The YAML examples still select images. The following alternatives take
ordinary paths and run locally. Pick the required tasks in the
[offline file guide](../../docs/tasks/file-jobs.md), complete the
return checks, then use the verified `jobs` array. For a trusted source
checkout use `jobs=(python3.11 -I -B "$PWD/scripts/file_jobs.py")`
from the repository root with the reporting wheels installed.

| Existing pipeline | File consumer | Evidence to keep |
|---|---|---|
| [Dependency triage](dependency-triage.yaml) | [Lookup, validate and inventory](../../docs/tasks/file-candidate-data.md#validate-a-handoff) | Input identity, approved index and date, candidate rows, manifest and inventory digest. |
| [Release validation](release-validation.yaml) and [evidence review](release-evidence-review.yaml) | `report-directory` with `file-inventory` for transfers | Selected schemas, skipped JSON, integrity evidence and separately retained approval. |
| [Export to search](re-export-rag.yaml) | `file-inventory` for the initial inventory, then `documents` for text | Relative paths, file lengths, hashes and optional identification. The pipeline no longer has an index step: export and index text with the [document file jobs](../../docs/tasks/file-documents.md). |

## Review an evidence directory

Point `evidence` to a completed directory of SPT artifacts. Put `out`
outside it, at an unused absolute path. This example accepts a partial
directory with recognizable files. Check every skipped entry and your
expected file list before relying on a result. For one complete producer
job use [job mode with expected identity](../../docs/tasks/file-validation.md)
instead. Neither form grants release approval.

```bash
set -euo pipefail
umask 077
JOB_ID=evidence-shapes "${jobs[@]}" validate --mode schemas --input "${evidence:?}" \
    --artifacts "${out:?}/schemas"
jq -e 'select(.validated_count>0 and .error_count==0) | {validations,skipped}' \
    "$out/schemas/results/schema-validator/raw/validation-summary.json"
JOB_ID=evidence-send "${jobs[@]}" inventory --input "$evidence" --artifacts "$out/inventory"
inventory="$out/inventory/results/re-lightweight/raw/inventory.jsonl"
approved=$(jq -er '.inventory_sha256' "$out/inventory/job-report.json")
printf '%s\n' "$approved"
```

Transfer the evidence and inventory. Communicate the digest separately.
On the receiving side set `approved` to the trusted digest, `inventory`
to the transferred inventory file, `received` to the copied tree and
`review` to a fresh output directory.

```bash
set -euo pipefail
umask 077
JOB_ID=evidence-receive "${jobs[@]}" verify --input "${received:?}" \
    --inventory "${inventory:?}" --inventory-sha256 "${approved:?}" --artifacts "${review:?}"
jq -e '.status=="success" and .verified' "$review/job-report.json"
```

For the optional identification step see [file inspection](../../docs/tasks/file-inventory.md).
Do not pass an inventory to a binary analysis or document index command as
if it contained the underlying files. Use the [document pipeline](../../docs/tasks/file-documents.md)
for a separate text export.
