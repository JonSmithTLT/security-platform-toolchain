# Send and replace an offline candidate index

Select `candidate-lookup` in the file job delivery. Send the SQLite
snapshot separately. Its two files can change without installing code,
rebuilding an image or replacing other databases. A snapshot contains
package-name evidence. A hit needs human review. No version decision
or statement of coverage follows from the presence or absence of a name.

## Sender

Use a trusted Linux checkout, CPython 3.12 with SQLite and `packaging`
and an existing private working directory. Set `verify_py` to that
interpreter. For an existing source bundle, set `sources` to its directory
and `closed_index` to a new, unused output path. The builder replaces
existing files. Run
`"$verify_py" -I -B scripts/build-cve-index.py --data-dir "${sources:?}" --out "${closed_index:?}"`.
The optional legacy
`make cve-index-smoke` invokes `python3` by name. On Rocky 8, check
`python3 -V` and put your Python 3.12 environment first on `PATH`
before using the Make target. The system Python 3.6 cannot run it.

Pick a **new** directory `snapshot` in an existing parent
and a new `data_receipt` file outside it. For a first transfer create
one synthetic record. Keep this example separate from real data.

```bash
set -euo pipefail
umask 077
(
    set -o noclobber
    "${verify_py:?}" -I -B scripts/candidate_data.py fixture \
        --output "${snapshot:?}" > "${data_receipt:?}"
)
jq -er 'select(.status=="ok") | .result.data_sha256' "$data_receipt"
```

For a real transfer choose **this** block instead. Use the completed
output of `scripts/build-cve-index.py` with package data. Finish the
writer, checkpoint SQLite and close all connections before copying.
Preserve source records, licenses and proof of the effective date.
For mixed inputs use the oldest applicable UTC date. Stop if you
cannot establish freshness. The sender checks the shape and integrity
of the database. Only the data owner can attest its provenance.

```bash
set -euo pipefail
umask 077
(
    set -o noclobber
    "${verify_py:?}" -I -B scripts/candidate_data.py prepare \
        --index "${closed_index:?}" --source "${source_id:?}" --as-of "${as_of:?}" \
        --output "${snapshot:?}" > "${data_receipt:?}"
)
jq -er 'select(.status=="ok") | .result.data_sha256' "$data_receipt"
```

Set `as_of` to `YYYY-MM-DD` and `source_id` to a short, non-sensitive
identifier. Never advance a date just because the data was repacked.
Keep the original index unchanged. Do not remove a journal or WAL to
make an active database look complete. After a failed attempt verify
the input and use new output paths.

`prepare` stops with "Close all writers and checkpoint the index" when
`-wal` or `-shm` files are next to the index. A reader such as
`make cve-api` can leave them there. Stop every program that uses the
index. Then let SQLite finish the file and remove them:

```bash
"${verify_py:?}" -I -c 'import sqlite3, sys
index = sqlite3.connect(sys.argv[1])
index.execute("PRAGMA wal_checkpoint(TRUNCATE)")
index.close()' "${closed_index:?}"
```

If the files are still there, a program still uses the index.

Review `snapshot.json` (format `spt.candidate-data/1`). It binds
`index.sqlite` by length, SHA-256 and schema `1.0.0`. Transfer those
two files together in a dedicated directory. Give the lower-case
SHA-256 of `snapshot.json` from the sender's successful receipt through
a separate trusted channel. Protect both the data and the receipt.

## Receiver

Keep the local snapshot read-only and separate from installation and
job output. Start from the verified `jobs` array in the file jobs
return guide, with `data` set to the absolute directory path and
`data_sha256` to the independently received manifest digest. The lookup
verifies the digest, length, index bytes, schema and UTC freshness
before reading candidates. The receiver uses no temporary SQLite journal.
Use stable local files with no links or concurrent writers. Verification
reads the entire index once per lookup. Batch many names in one input
to avoid repeating that cost.

Use this command in a fresh working directory for the sender's synthetic
record, then follow [the lookup guide](file-candidates.md#run-a-known-match).

```bash
(set -o noclobber; printf '%s\n' 'spt-sample==1.2.3' > ./sample.txt)
```

## Data-only update and recovery

1. Transfer the new pair to a different, empty directory and obtain the
   new hash independently. Keep the previous pair and its approval.
2. With the original selection still active, run a known lookup against
   the **new** path and hash, with the same age policy. Compare the
   source, date, digest and expected rows with the approved controls.
   A missing, expired, future or mismatched snapshot fails the job.
3. Only after verification, select this pair for subsequent jobs. Callers
   pass both values explicitly. Record the data identity with every run.
   To undo, switch back to the previous pair while it still meets the
   policy. Never bypass the policy to recover. A partial transfer has
   no effect on an existing selection. Request a fresh copy.

## Validate a handoff

For a review pipeline select `candidate-lookup`, `report-directory` and
`file-inventory` together. Use the same verified receipt for all three, then run the
installed script from the return session.
It keeps the raw result, checks the expected job and manifest, builds
an inventory, verifies it and emits one summary. A valid zero-match
summary is different from a failed pipeline. Keep the previous handoff
if any stage fails.

```bash
jq -e '.result.commands | has("candidates") and has("validate") and has("inventory") and has("verify")' \
    "$tools/checked.json"
candidate_home=$(jq -er '.result.active["candidate-lookup"].path | select(type=="string")' "$tools/selection.json")
work=$(mktemp -d)
bash "${candidate_home:?}/examples/file-jobs/dependency-triage.sh" \
    "$work/review" ./sample.txt "$data" "$data_sha256" 7 "${jobs[@]}"
jq -e '.lookup_status=="candidates" and .candidate_count==1 and .version_evaluated==false' \
    "$work/review/summary.json"
```

For transfer take `evidence/` and the indicated `inventory.jsonl`. Send
`inventory_sha256` from the sender's summary independently. Verify again
on the receiver as described by the file inventory guide. The sender's
local check alone cannot establish the integrity of a later copy.
