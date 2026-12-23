# Using file jobs alongside the image pipelines

The YAML examples run images. File jobs take ordinary paths and run
locally. They replace three of the four pipelines whose images are retired. Pick the required tasks in the
[offline file guide](../../docs/tasks/file-jobs.md), complete the
return checks, then use the verified `jobs` array. For a trusted source
checkout use `jobs=(python3.12 -I -B "$PWD/scripts/file_jobs.py")`
from the repository root with the reporting wheels installed.

| Pipeline | File consumer | Evidence to keep |
|---|---|---|
| `dependency-triage.yaml`, removed | [Lookup, validate and inventory](../../docs/tasks/file-candidate-data.md#validate-a-handoff) | Input identity, approved index and date, candidate rows, manifest and inventory digest. |
| `release-validation.yaml` and `release-evidence-review.yaml`, removed | [Review an evidence directory](#review-an-evidence-directory) with `report-directory`, and `file-inventory` for transfers | Selected schemas, skipped JSON, integrity evidence and separately retained approval. |
| `fuzz-crash-replay.yaml`, removed | None. [qa-native-rocky8.yaml](qa-native-rocky8.yaml) runs the [`qa-native` image](../../docs/tasks/qa-rocky8.md) instead | Campaign, triage, replay and corpus results, each with its job report. |
| [Export to search](re-export-rag.yaml) | `file-inventory` for the initial inventory, then `documents` for text | Relative paths, file lengths, hashes and optional identification. The pipeline runs only the Ghidra export. |

The removed pipelines set `TARGET_DIR` for their validation step. The
validator image did not read that setting, so the step checked no files and
passed. The file jobs fail when they check no files.

## Export a program

[re-export-rag.yaml](re-export-rag.yaml) runs one image, `ghidra-exporter`.
Put one executable file in `artifacts/pipelines/re-export-rag/input` first. The
pipeline stops when that folder is missing. The exporter exits 0 even when the
export fails, so read `status` in
`artifacts/pipelines/re-export-rag/steps/01-ghidra-exporter/job-report.json`.

The pipeline has no inventory or index step. To record the input, run
`"${jobs[@]}" inventory --input artifacts/pipelines/re-export-rag/input --artifacts NEW_DIR`.
To export and index text, use the [document file jobs](../../docs/tasks/file-documents.md).

## Review an evidence directory

Point `evidence` to a completed directory of SPT artifacts. Put `out`
outside it, at an unused absolute path. This example accepts a partial
directory with recognizable files. Check every skipped entry and your
expected file list before relying on a result. For one complete producer
job use [job mode with expected identity](../../docs/tasks/file-validation.md)
instead. Neither form grants release approval.

For `make release-evidence`, use the folder of one tag, such as
`artifacts/release-evidence/1.0.0`. In its parent folder the job finds
nothing to check and fails. In the tag folder it checks only
`manifest.json`, because the summary and the reports have no SPT schema.
Each scan has its own folder with a job report, such as
`images/spt-base/sbom`. Check each of them with its own run.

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
