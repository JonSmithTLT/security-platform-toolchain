# Run a saved-program import with a chosen embeddings gateway

Use [program_job](../../commands/program_job.py) to prepare, run, review
and publish one saved function listing without writing a worker. Jobs,
keyword indexes, points and publication history stay on one Linux host.
**Resume can send function text. Verify, publish, rollback and search
can send your question.** Obtain authorization for both kinds of text
before using the service. Use [keyword lookup](program-import.md#look-up-a-keyword-before-publication)
when the material must stay local.

## Bring the receiver and independent controls

Use matching sources with CPython 3.11, SQLite and the offline
[reporting dependencies](../contributing/wheel-profiles.md). For
[saved-jobs version 4](saved-job-components.md), start in the selected
client directory with its virtual environment on `PATH` and skip the
packaging block. For a source transfer, run these commands at the approved
sender root.

```bash
set -euo pipefail
umask 077
package=$(mktemp -d)
mapfile -t files < <(cat commands/saved_search.files commands/saved_vectors.files commands/saved_jobs.files)
files+=(docs/tasks/ghidra-export.md docs/tasks/saved-vector-recovery.md docs/tasks/saved-program-jobs.md
        docs/tasks/reader-component.md docs/tasks/ghidra-reader.md docs/tasks/ghidra-server.md
        docs/tasks/ghidra-data.md docs/tasks/linux-container-access.md
        docs/tasks/program-import.md docs/tasks/program-job.md docs/tasks/program-relevance.md
        docs/tasks/embedding-client.md docs/tasks/saved-job-components.md docs/tasks/reporting-component.md
        docs/tasks/component-setup.md docs/contributing/wheel-profiles.md LICENSE)
cp --parents -- "${files[@]}" "$package/"
(cd "$package" && sha256sum "${files[@]}" > SHA256SUMS && sha256sum SHA256SUMS)
```

For a source-only transfer, validate the digest of `SHA256SUMS` through
a trusted channel before `sha256sum --check SHA256SUMS`. For an installed
component, verify `spt status` and the file list as in
[setup](saved-job-components.md). Work in that verified directory
or the matching source root.

1. [Capture and approve](program-import.md#capture-and-approve-the-input)
   the current saved program on the authorized reader host. Retain
   `doctor.json`, `page.json` and `export.json` in a trusted control directory,
   separate from the immutable `reading` export. Use independent copies
   from the approved reader, including its build and profile digests,
   manifest digest and a successful `read --offset 0 --limit 1`. Check
   the first listed function and listing total. Carry the exact server
   ID, repository, full program path and saved revision separately.
2. Create [local mTLS settings](embedding-client.md#check-a-destination)
   on the receiver. Keep this private file and its certificate and key
   outside the delivery, approvals, exports, state and keyword store.
   Pass the absolute path with `--config`. Never take the destination
   or credentials from a receipt or transferred data.
3. Choose private persistent storage supporting SQLite, locking and hard
   links. Keep one writer. Use fresh directories once per program and
   encoder profile. Retain these paths and reuse them after a restart.
   Keep source data, questions, results and backups private.

## Prepare locally and inspect the job

Use Bash. Replace the selection below with the exact approved values.
`--revision 4` is the saved Ghidra revision. `--expected-revision 0` is
the initial local publication counter. A version in the path is part of
the filename selection.

For repeated revisions you can select [shared vectors](saved-vector-recovery.md#choose-how-to-store-vectors).
Check that `python3.11 -B -m commands.program_job prepare --help` lists
`--shared-vectors`. With new, empty state insert `local_args+=(--shared-vectors)`
immediately after defining `local_args` below, before constructing
`first`. Retain the flag on every visit and on `commands.program_relevance`
for that state. In each `resume` result, compare `vector_writes` and
`vector_reuses` with `point_writes` before estimating storage costs.

```bash
set -euo pipefail
umask 077
read -rp 'Absolute path to trusted local gateway JSON > ' config
read -rp 'Absolute path to the reading directory > ' snapshot
read -rp 'Absolute path to the approved controls directory > ' approval
work=$(mktemp -d "$HOME/spt-program.XXXXXXXX")
mkdir -m 700 "$work/state" "$work/index" "$work/receipts"
printf 'Keep for restart %s\n' "$work"
op=(python3.11 -B -E -s -m commands.program_job)
local_args=(--config "$config" --state "$work/state" --store "$work/index")
source_args=(--server weather-lab --repository Weather --path /products/v1/temperature)
first=("${local_args[@]}" "${source_args[@]}" --revision 4 --job run-1
       --snapshot "$snapshot" --approval "$approval" --receipt "$work/receipts/run-1.json")
"${op[@]}" prepare "${first[@]}" --expected-revision 0
"${op[@]}" status "${local_args[@]}" --job run-1
```

`prepare` checks the control page and export, builds the keyword index
and stages the job without calling the gateway. Its `result` contains
`job` and `receipt`. The receipt file holds only the bare receipt, suitable
for a later refresh or relevance check. A conflict leaves the existing
file in place. For keyword lookup use `python3.11 -B -E -s -m commands.saved_search
query WORD --store "$work/index" "${source_args[@]}" --revision 4
--manifest-sha256 "$manifest"` with the independently approved manifest
digest. Check the retained index against `receipt.index_sha256` first.

`status` is local. Inspect `result.job.state`, `result.job.attempt` and
`result.active`. For a new job expect `prepared`, attempt 0 and no active
job at publication revision 0. A retry uses the same job ID, export,
controls, optional previous receipt and original base. A fresh capture
gets a new job ID, control directory, receipt path and approval.

## Dispatch and hold for review

Run only against the observed attempt, state and base. The command runs
synchronously and sends only missing uncached inputs for this profile.

```bash
"${op[@]}" resume "${first[@]}" --expected-revision 0 --expected-state prepared --expected-attempt 0
"${op[@]}" status "${local_args[@]}" --job run-1
```

Inspect `result.state` on resume. Require `ready` with `pending=0` and
`verified` equal to the approved listing count. Supply a private UTF-8
file containing a distinctive control question whose independently known
answer is the exact first function in `page.json`. A final newline is
optional. The command sends the text to the chosen model.

```bash
read -rp 'Absolute path to the approved control question > ' question
"${op[@]}" verify "${first[@]}" --expected-revision 0 --query-file "$question"
```

Check the source, manifest, record, evidence span and control answer.
An incorrect or tied first hit fails verification. Stop here to hold the
candidate. The old publication stays active. For a review with several
questions, use the optional [relevance command](program-relevance.md)
with the same bare receipt.

## Publish and search

After approval, repeat the control with the same question and compare
against the original local revision. Search requires the **active** job
and its resulting publication revision. Here a pipe supplies the question
through stdin. Only pipe approved question text.

```bash
"${op[@]}" publish "${first[@]}" --expected-revision 0 --query-file "$question"
printf '%s\n' 'Which function reports temperature?' |
  "${op[@]}" search "${first[@]}" --expected-revision 1 --query-file - --limit 5
```

Expect `result={"job_id":"run-1","revision":1}` from publication.
Search returns the enclosing source, publication, digests and cosine-ranked
records up to the requested limit of 1–20. Preserve those fields with each record,
chunk, point and cited byte range. The local scan always ranks available
functions. A nearest match can be unrelated. Coverage is limited to
[listed functions](ghidra-export.md#what-a-consumer-can-rely-on).

## Refresh and restore

For a newly approved revision 5 of the same program and reader, retain
the old snapshot, controls, receipt, question and state. Supply new
controls and a new known question. The baseline remains searchable
during preparation and review.

```bash
read -rp 'Revision 5 reading directory > ' next_snapshot
read -rp 'Revision 5 controls directory > ' next_approval
read -rp 'Revision 5 approved control question file > ' next_question
second=("${local_args[@]}" "${source_args[@]}" --revision 5 --job run-2
        --snapshot "$next_snapshot" --approval "$next_approval" --receipt "$work/receipts/run-2.json")
"${op[@]}" prepare "${second[@]}" --expected-revision 1 --previous "$work/receipts/run-1.json"
"${op[@]}" status "${local_args[@]}" --job run-2
```

After confirming `prepared` at attempt 0, run the refresh and check it.

```bash
"${op[@]}" resume "${second[@]}" --expected-revision 1 --expected-state prepared --expected-attempt 0
"${op[@]}" verify "${second[@]}" --expected-revision 1 --query-file "$next_question"
```

On approval, use `"${op[@]}" publish "${second[@]}" --expected-revision 1
--query-file "$next_question"`. This selects run-2 at revision 2.
To restore run-1 **only after a separate decision**, repeat its checked
control against the current revision. Rollback advances the publication
counter to 3. It requires an earlier publication of that job.

```bash
"${op[@]}" rollback "${first[@]}" --expected-revision 2 --query-file "$question"
"${op[@]}" search "${first[@]}" --expected-revision 3 --query-file "$question" --limit 1
```

## Handle a stopped or failed command

Every operation emits one JSON object. Exit 0 has `status=ok` and a
`result`. Exit 1 has `status=error`, null `result` and `error.code`.
Exit 2 from `resume` means a successful observation of work that is
not ready. Inspect `result.state`, `result.failure` and a fresh `status`
before acting. With `set -e` a nonzero exit stops the example.

- If `prepare` stops after linking the receipt but before releasing its
  temporary file, both names can still refer to the same file. A receipt
  with two hard links fails with `INVALID_REQUEST_OR_DATA`. Check the
  link count with `stat -c '%h' -- "$work/receipts/run-1.json"`. Leave
  both files intact. After confirming the interruption, repeat `prepare`
  with only `--receipt` changed to a fresh filename in trusted storage.
  Keep the same job ID, approved inputs, original `--expected-revision`
  and any `--previous` receipt. This recovers the existing job locally.
  Use the new receipt path for later commands.
- For `CHECK_LISTING`, restore the approved inputs. For
  `CHECK_ENCODER_OR_POINTS`, check the gateway and stored links. The
  [synthetic probe](embedding-client.md#check-a-destination) is separate.
  After diagnosis, authorize the next dispatch with the newly observed
  state and attempt. Replaying the previous dispatch reports its result.
- Recheck `pending` after confirmed worker loss. Respect `cancelled`.
  For `cancelling` use the [job controller](saved-program-jobs.md#connect-your-application).
  A stale base, receipt, source, control or destination must be resolved
  before continuing. There is no automatic dispatch or retry.
- For a lost publication acknowledgement, check `status`. Repeating the
  approved operation with its original base while that job remains
  selected returns the existing publication without another query.

In the full Linux [test environment](../ci.md#reproduce-locally), run
`python3.11 -B -m pytest -q tests/test_program_job.py` to exercise the
operator actions against a scripted transport and synthetic exports.
