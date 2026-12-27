# Convert saved reports and check the handoff

Choose `report-convert` to read saved tool output and produce a common
job report, individual tool results and a SARIF projection. Conversion
runs locally. It launches no scanners. Keep the inputs and job directory
private because the original fields can appear in the results.

Use the verified Bash array `jobs` from file jobs setup. In a trusted
development checkout with the reporting environment active, run from
the checkout root with `jobs=(python3.12 -I -B scripts/file_jobs.py)`.
This example uses Bash, `jq` and GNU coreutils.

## Convert a single report

Create an example with one result and a known location. Use a fresh
output directory outside the source for every attempt.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "$work"
mkdir -p "$work/input/example/raw"
report="$work/input/example/raw/semgrep.json"
printf '%s\n' '{"results":[{"check_id":"sample","path":"demo.txt","start":{"line":3},"extra":{"message":"Review this example","severity":"warning"}}]}' > "$report"
sha256sum "$report" > "$work/input.sha256"
JOB_ID=single "${jobs[@]}" convert --input "$report" --artifacts "$work/single"
sha256sum --check "$work/input.sha256"
jq -e '.status=="ok" and (.data | .job.id=="single" and .normalized_count==1
       and .finding_count==1 and .error_count==0)' "$work/single/job-report.json"
jq -e '.findings[0] | .severity=="medium" and .location.line_start==3' \
  "$work/single/results/example/tool-result.json"
jq -e '.version=="2.1.0" and .runs[0].results[0].level=="warning"' \
  "$work/single/results/result-normalizers/normalized/result-normalizers.sarif"
```

Keep the source report and compare the cited location before acting on
a finding. The source stays in place. Under `results/result-normalizers`
open `tool-result.json` for the aggregate and
`raw/normalization-summary.json` for the input-to-output mapping.
The SARIF file projects the aggregate. A successful conversion only
establishes conversion of the selected reports. Check the original
producer's run status separately.

The aggregate preserves the original finding IDs. An ID can repeat
across reports or even within one report. Keep every occurrence. For a
fixed input set, use `raw_source` with the finding's position in that
source. Deduplicating solely by ID can lose evidence.

Crashes are the exception. Sanitizer reports with the same
[crash key](crash-key.md) are one finding, in one report and in the
aggregate. `occurrences` counts them. In the aggregate `raw_sources` lists
the reports they came from, if there are several, and `raw_source` is the
first. So `finding_count` can be lower than the sum of `findings` in
`raw/normalization-summary.json`. Each report keeps its own
`tool-result.json`. A crash without a key is joined only with repeats of it
in the same log.

## Select the right format

Use `--format` for a single file with an unusual name. Its default
`auto` uses the original filename rules. For a batch, point `--input` at
the parent of the tool directories and keep `--format auto` so each
file is read in its own format. Only files matching the listed
patterns beneath `<tool>/raw/` are selected. Compare the summary against
your expected inputs. Unrelated files in the tree are skipped. The
command checks the selected directory levels before conversion. An
unreadable branch or a symbolic link there fails the batch.

| Format key | Batch filename or path |
|---|---|
| `semgrep` | `semgrep.json` |
| `sarif`, `codeql` | `*.sarif` uses the shared SARIF reader |
| `gitleaks` | `gitleaks.json` |
| `trufflehog` | `trufflehog.jsonl` |
| `osv` | `*osv*.json` with flat or source-grouped packages |
| `sanitizer` | `*sanitizer*.log`, `*sanitizer*.txt` |
| `valgrind-xml` | `*valgrind*.xml` |
| `valgrind-text` | `*valgrind*.log`, `*valgrind*.txt` |
| `afl-crash` | `afl-out/*/crashes/id*` records filename and size only |

`sanitizer` reads the reports of AddressSanitizer, LeakSanitizer,
MemorySanitizer, ThreadSanitizer, UBSan and libFuzzer, also those that
start with `WARNING:` or `runtime error:`. A finding has the kind of
failure as its rule, such as `crash-use-after-free`, the first functions of
your program, and the source line if the log names it. It is `high` if
the report stopped the program and `medium` if not. A log with more than 200
findings gets one more that counts the rest. `valgrind-text` lists the
lines with a memory error or a leak, without crash keys.

Paths in the SARIF file are percent-encoded, as SARIF asks: `my app/a.c` is
`my%20app/a.c`. When `sarif` reads a report, `location.file` in
`tool-result.json` gets the decoded path. URLs such as `https://...` stay
as they are.

Use UTF-8 for JSON, JSONL, sanitizer and Valgrind text reports. The
file command rejects undecodable text and records a conversion error.
Preserve the original bytes. If you know the encoding, convert a copy
and retain the mapping to its source. The retired
`run-result-normalizers` image read such text with replacement
characters. The file command does not.

Gitleaks accepts an empty array or records with a nonblank `RuleID`
or `rule`. Semgrep records require a nonblank `check_id`. Each SARIF run
needs a driver name. Send separate reports for different producers
because each converted result names one tool.

OSV advisories require an `id`. When a result group supplies `source`,
each associated finding retains it under `raw.source`. Its explicit
`source.path` becomes `location.file` in the individual and aggregate
results. The aggregate's `raw_source` still identifies the saved OSV
report. A missing manifest path stays unknown.

No SPT image produces `trufflehog.jsonl`: run TruffleHog elsewhere
and convert its saved output here.

A zero-byte `trufflehog.jsonl` is a stream with zero records. It cannot
prove that the producer finished. Check its run and exit status before
accepting the stream. Each nonblank line must contain a JSON object
with a nonempty `DetectorName`. If diagnostic lines are mixed in, the
command rejects that report. Keep the original and obtain a separate
findings stream from the producer.

## Recognize an incomplete batch

This example adds one malformed report. Conversion must fail even
though the first input is still readable.

```bash
printf '{\n' > "$work/input/example/raw/broken.sarif"
if JOB_ID=batch "${jobs[@]}" convert --input "$work/input" --artifacts "$work/batch"; then
    echo "Unexpected acceptance of an incomplete batch" >&2
    exit 1
fi
jq -e '.error.code=="JOB_FAILED" and .data.normalized_count==1 and .data.error_count==1' \
  "$work/batch/job-report.json"
jq '.errors' "$work/batch/results/result-normalizers/raw/normalization-summary.json"
```

A valid report can have zero findings. Missing reports, an empty
selection, an unknown single-file format or a failed conversion give
a nonzero exit. Do not publish partial results. Inspect the summary
and `logs/result-normalizers.log`, correct the input or format and
retry in a new directory. Retain the previous verified results.

Use the summary's `normalized[].output` for each result. A second
report for the same output slot gets a distinct directory. The file
command confines all writes to the chosen job directory. It replaces the
retired `run-result-normalizers` image, which also accepted custom
output locations. See `MIGRATING-1.0.md` in the source checkout.
