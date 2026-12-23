# Look up package names offline

Select `candidate-lookup` to compare a local list of package names with a
dated snapshot. Once file jobs are set up, lookups need no network, service
or container. The reader never installs listed packages. It produces review
candidates. It cannot tell you whether a version is affected or whether a
package is safe.

## Run a known match

First [prepare a candidate snapshot](file-candidate-data.md). Use its synthetic
example for this walkthrough. You need Bash, `jq`, the verified `jobs` array,
the data directory `$data`, the independently approved manifest digest
`$data_sha256` and `./sample.txt` containing `spt-sample==1.2.3`.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "$work"
opts=(--data "$data" --data-sha256 "$data_sha256" --max-age-days 7)
JOB_ID=sample "${jobs[@]}" candidates "${opts[@]}" \
  --input ./sample.txt --artifacts "$work/match"
jq -e --arg sha "$data_sha256" '
  .job_id=="sample" and .status=="success" and .lookup_status=="candidates"
  and .snapshot.data_sha256==$sha and .package_count==1 and .candidate_count>0
  and .version_evaluated==false' "$work/match/job-report.json"
raw=results/dependency-review/raw/enrichment-candidates.json
jq -e '.candidates[] | select(.cve=="demo-1" and .package.name=="spt-sample"
       and .package.version=="1.2.3" and .input_locator=="line 1"
       and .match_status=="candidate" and .match_basis=="package_name"
       and .version_evaluated==false)' "$work/match/$raw"
```

Supply your own `--max-age-days` policy for each job. Seven days is an
example. Zero accepts only today's UTC calendar date. Check the snapshot
source and date as well as the hashes. A digest alone cannot establish
how complete or recent a source was.

## Read the evidence

- `input_sha256` identifies the bytes queried. The report pins the snapshot,
  index digest, source, date, age and policy in `snapshot`. Keep the report,
  raw output, `manifest.json` and the launcher response together.
- `input_packages` lists every requested package, including repeated and
  unmatched names. `input_locator` identifies a one-based line or a JSON
  Pointer. `package_count` counts requests. `candidate_count` counts matching
  rows across requests, including repeats.
- `package` describes the input. `matched_package` describes the index entry.
  The lookup uses SQLite `lower(name)` equality with ordinary ASCII case
  folding. It does no spelling or punctuation normalization. A name may
  match across ecosystems. Check `ecosystem_match` for agreement, disagreement
  or `null` when unknown. Inspect `source_records`, `aliases` and
  `affected_range` for supporting data. The job never applies those ranges.
- `results/dependency-review/tool-result.json` keeps the reporting format.
  Every `findings[].raw` entry is a candidate. When the CVSS score is
  missing, `severity_basis=fallback` marks the legacy `medium` display bucket.
  No CVSS severity was recovered by this fallback. Treat summary counts as
  candidate counts only.

## Distinguish an empty result from a rejected job

Query an absent synthetic name in a CycloneDX document. A successful
`no_matches` describes only this input and snapshot. It provides no clearance.

```bash
printf '%s\n' '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
  "components":[{"type":"library","name":"spt-absent","version":"1.0.0"}]}' > "$work/bom.json"
JOB_ID=absent "${jobs[@]}" candidates "${opts[@]}" \
  --input "$work/bom.json" --artifacts "$work/empty"
jq -e '.job_id=="absent" and .status=="success" and .lookup_status=="no_matches"
       and .package_count==1 and .candidate_count==0 and .version_evaluated==false' \
  "$work/empty/job-report.json"
```

Repeat with a deliberately wrong digest. Expect a nonzero exit and a failed job.

```bash
printf -v wrong '%064d' 0
if JOB_ID=wrong "${jobs[@]}" candidates --data "$data" --data-sha256 "$wrong" \
    --max-age-days 7 --input ./sample.txt --artifacts "$work/rejected"; then
    echo "Unexpected acceptance of a mismatched snapshot" >&2
    exit 1
fi
jq -e '.job_id=="wrong" and .status=="failure" and .lookup_status=="failed"
       and .error_code=="DATA_MISMATCH"' "$work/rejected/job-report.json"
```

## Use your own input and recover from errors

Choose one regular UTF-8 file without symbolic links. Pass `--input` explicitly.
The file job does no repository discovery. Use a new output directory outside
the inputs and installation on every attempt.

- `.txt`, `.in` and `.lock` accept one PyPI name or `name==version` per line,
  with blank lines and `#` comments. Put whitespace before inline comments.
  For ranges, markers, extras, hashes, URLs, includes or installer-specific
  lock formats, [make a plain list first](#make-a-plain-list-from-a-lock-file).
- `.json` requires `bomFormat` equal to `CycloneDX` and a nonempty
  `components` array. Nested components are included. Each needs a name.
  Version and `purl` strings are optional. The reader recognizes PyPI, npm and
  Maven URL prefixes and leaves other ecosystems unknown. It reads the
  component list without validating the full CycloneDX specification.

### Make a plain list from a lock file

Set `lock` to a requirements or lock file for `pip` and `plain` to a new
file with a `.txt` name:

```bash
sed -E 's/[[:space:]]+(#|\\|--).*$//; s/[[:space:]]*;.*$//; s/\[[^]]*\]//
    s/^([A-Za-z0-9._-]+)[[:space:]]*([<>~!]|===).*$/\1/
    /^[[:space:]]*(-|#|$)/d' "${lock:?}" > "${plain:?}"
```

It drops hashes, comments, markers and extras, and the version of a line
with a range. The lookup compares names only. It also drops lines that
start with `-`, such as `-r other.txt` and `-e .`. Convert each included
file too, and add the name of each local project yourself. The job still
refuses a line that it cannot read, such as a URL.

### Fix a failed lookup

Check the process exit and launcher JSON before using any counts. For a
failed lookup, `error.detail_code` matches `error_code` in the report.
`INPUT_MISSING`, `INPUT_EMPTY`, `INPUT_INVALID` and `INPUT_UNSUPPORTED`
mean the whole query needs correction. Inspect `logs/dependency-review.log`.
For `DATA_POLICY` check the age limit. For stale, future, missing, incompatible,
invalid or mismatched data, verify the UTC clock and obtain a suitable
approved snapshot. Switch the directory and trusted digest together.
A previous pair can be reused only while it meets the same policy.
If the launcher rejects setup or the job was interrupted before publishing
`manifest.json`, fix the reported error and retry in a fresh directory.
