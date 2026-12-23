# Choose offline file jobs

Bring just the jobs you need. These commands use ordinary files, shared
Python workers and six reporting wheels. They run as your account.
Use trusted inputs, including any Git configuration
and file paths in QA cases. Keep private reports on private storage.

| Select in setup | Run | First useful check |
|---|---|---|
| `documents` | `export`, `index`, `query` | Reopen a phrase and check the text, file and chunk. |
| `report-convert` | `convert` | Check a saved report against its JSON and SARIF projections. |
| `source-diff` | `diff` | Distinguish a committed edit from the working tree. |
| `qa-checks` | `eval` | Run one passing and one failing file assertion. |
| `report-directory` | `validate` | Check producer identity, required artifacts and a trusted manifest. |
| `candidate-lookup` | `candidates` | Compare a dependency list with a separately dated index. |
| `file-inventory` | `inventory`, `verify` | Transfer files and reject an altered or missing file. |

Use Linux x86-64 with glibc 2.28 or later, such as Rocky Linux 8 (the
wheel target is `manylinux_2_28_x86_64`), CPython 3.12, `venv`, Bash, GNU coreutils and
`jq`. Git comparisons need a local Git executable in `/usr/bin` or
`/bin`. Only document indexing and queries need SQLite FTS5. No job
requires a model, image pull, Internet access or a running service.
Candidate lookup needs Python's SQLite module and a separate data
directory. See `docs/tasks/file-candidate-data.md` in the candidate
component for a synthetic example and data-only updates. Optional
`inventory --inspect` needs `file` with magic data and GNU `strings`.
For an earlier file delivery see [upgrade](#upgrade-an-earlier-installation).
Setup stops before it writes anything if `python3.12` does not run it.

## First visit

Give this pilot its own new installation root. Leave an existing
saved-jobs or research installation in its own root. Matching
`reporting` identities mean the same bytes, with independent selections
and environments in these instructions.

Obtain the sender's JSON receipt independently. Set `media` to the
absolute transfer directory and `receipt` to the trusted receipt's
absolute path outside it. **Before using this transferred guide**,
compare `sha256sum "$media/START-HERE.md"` against the sender's
`result.start_sha256`. Stop on any difference. Keep the printed
private directory path.

```bash
set -euo pipefail
umask 077
tools=$(mktemp -d "$HOME/file-jobs.XXXXXXXX")
echo "$tools"
install -m 0600 "${receipt:?}" "$tools/receipt.json"
install -m 0600 "${media:?}/spt" "$tools/spt"
install -m 0600 "$media/START-HERE.md" "$tools/START-HERE.md"
trusted() {
    jq -er ".result.$1 | select(test(\"^[0-9a-f]{64}$\"))" "$tools/receipt.json"
}
catalog_sha=$(trusted sha256)
launcher_sha=$(trusted launcher_sha256)
start_sha=$(trusted start_sha256)
printf '%s  %s\n' "$launcher_sha" "$tools/spt" \
    "$catalog_sha" "$media/catalog.json" "$start_sha" "$tools/START-HERE.md" \
    | sha256sum --strict --check -
root="$tools/components"
spt=(python3.12 -I "$tools/spt")
"${spt[@]}" tasks "$media" --root "$root" --sha256 "$catalog_sha"
```

Choose one or more available IDs from the table. The example selects
documents. To choose all seven set
`chosen=(documents report-convert source-diff qa-checks report-directory candidate-lookup file-inventory)`. Setup adds
`job-output` and `reporting` automatically. Selecting only the shared
runner gives no runnable jobs. Review the destination,
components, guide paths, sizes and digests before applying.

```bash
chosen=(documents)
request=(init "$media" --root "$root" --sha256 "$catalog_sha" --select "${chosen[@]}" --json)
"${spt[@]}" "${request[@]}" | tee "$tools/preview.json"
```

Only to approve the reviewed selection, run the next block. Verify
the wheel profile and install it into a fresh private environment.
These steps require no access to a Python package index.

```bash
plan=$(jq -er --slurpfile approved "$tools/receipt.json" '
    .result | select(.proposed.reporting and .proposed["job-output"] and
        (.proposed | to_entries | all(.value.sha256 == $approved[0].result.component_sha256[.key])))
    | .plan_sha256' "$tools/preview.json")
"${spt[@]}" "${request[@]}" --apply "$plan" | tee "$tools/applied.json"
"${spt[@]}" status --root "$root" --json > "$tools/selection.json"
deps=$(jq -er '.result.active.reporting | select(.version==2) | .path' "$tools/selection.json")
profile_sha=$(trusted profile_sha256)
printf '%s  %s\n' "$profile_sha" "$deps/profile/wheel-profile.json" | sha256sum --strict --check -
python3.12 -I -m venv "$tools/env"
pip=("$tools/env/bin/python" -I -m pip --isolated --disable-pip-version-check --no-cache-dir)
"${pip[@]}" install --no-index --only-binary=:all: --require-hashes \
    --find-links "$deps/profile/wheels" -r "$deps/profile/requirements.txt"
"${pip[@]}" check
```

## Return without the drive

Disconnect the media. In a fresh Bash session set `tools` to the
saved absolute path. It retains `START-HERE.md`. Check its hash against
the receipt's `result.start_sha256` before following it offline.
Keep this directory, its original receipt and
your inputs and data private. Repeat these checks after any change.

```bash
set -euo pipefail
umask 077
root="${tools:?}/components"
receipt="$tools/receipt.json"
launcher="$tools/spt"
launcher_sha=$(jq -er '.result.launcher_sha256 | select(test("^[0-9a-f]{64}$"))' "$receipt")
runner_sha=$(jq -er '.result.runner_sha256 | select(test("^[0-9a-f]{64}$"))' "$receipt")
printf '%s  %s\n' "$launcher_sha" "$launcher" | sha256sum --strict --check -
spt=(python3.12 -I "$launcher")
common=$(jq -er '.result.active["job-output"].path | select(type=="string")' "$tools/applied.json")
runner="$common/scripts/file_jobs.py"
printf '%s  %s\n' "$runner_sha" "$runner" | sha256sum --strict --check -
jobs=("$tools/env/bin/python" -I -B "$runner" --root "$root" --launcher "$launcher" --receipt "$receipt")
"${jobs[@]}" check | tee "$tools/checked.json"
"${spt[@]}" status --root "$root" --json > "$tools/selection.json"
jq -r '.result.commands | to_entries[] | [.key,.value.guide] | @tsv' "$tools/checked.json"
```

Open the printed guide for your command. Keep `jobs` defined in
that shell. `"${jobs[@]}" list` verifies the files in scope.
A single command verifies its own component and shared prerequisites.
`spt status` verifies the entire installation. If a different task fails,
repeat the return block through the `jobs=(...)` line, then run the
unaffected command directly. Stop if any of its checks fail.
`check` also compares installed Python distribution versions with
the approved profile. Only active tasks covered by this receipt appear.
The same receipt must cover every task used in a pipeline. For separate
deliveries ask for a combined receipt matching the installed identities.
A new receipt with identical components can be used without reinstalling
them. Keep the old receipts and verify the new one independently.
These checks do not run a workload. Before relying on the job run the
guide's positive and negative examples. Use `"${jobs[@]}" diff --help`
for individual command options when that role is selected.

## Run a text pipeline

With `documents` selected, run this example from the verified
installation. It exports UTF-8 text, builds from those exact chunks and
compares a known query hit with the source record. Change the input,
dataset, version and known phrase to try local documents.

```bash
documents=$(jq -er '.result.active.documents.path | select(type=="string")' "$tools/selection.json")
sample=$(mktemp -d)
echo "$sample"
printf '%s\n' 'Aster service opens on Friday.' > "$sample/guide.md"
bash "$documents/examples/file-jobs/documents.sh" "$sample/publication" \
    "$sample/guide.md" timetable 003 Aster "${jobs[@]}"
```

Check `query.json` in the publication. A missing phrase must fail the
pipeline. A direct query with no matches returns `empty`. Keep the
previous publication until the new one passes. Use a new path on retry.
The Docker example `re-export-rag.yaml` runs only the Ghidra export,
because the inventory and indexer images are retired. Record its inputs
with `inventory`. Export and index text with the file example above. Saved Ghidra listings still use the separate
saved-jobs workflow.

## Review a set of files

For release evidence, use `validate --mode schemas` on the directory.
Check the list of skipped files. For a completed job use `validate`
with the expected job ID, tool and independent manifest digest.
Use `inventory` and `verify` for file transfer. See the individual
guides from `check` for worked examples. For a candidate lookup handoff
select all three new tasks and follow `docs/tasks/file-candidate-data.md`
in the candidate component. The pipeline records each step separately.

## Read a job from an application

Set `JOB_ID` to the request identity. Give each attempt a new
`--artifacts` directory outside all inputs and installed components.
A batch command emits one JSON object with `status`, `result` and
`error`. A successful result names the report and manifest with its
SHA-256. A completed failed job returns nonzero with these paths in
`error`. Check the process exit, the manifest and the report status.
A missing or incomplete manifest is an incomplete attempt. Never use
partial output as a successful replacement.

Read `job-report.json`, `logs/<tool>.log` and
`results/<tool>/tool-result.json`. Job reports keep the original tool
IDs and add typed counts and exit codes. In particular, a failed conversion
or assertion now exits nonzero even when its report was written. The
read-only `query` command returns cited records directly without
creating a job directory. See the document guide for pagination.

## Add another job and roll back

To add QA after documents, use the existing launcher, component root
and reporting environment. Set `media` to the new transfer. Only
`catalog.json` and `parts/qa-checks/` are needed on that drive.
The catalog may list other unavailable tasks. There are two cases.

- The original receipt already covers QA and the sender is using that
  same catalog. Keep using `receipt`.
- The sender prepared a new catalog with `roles=(qa-checks)`. Retain
  its independently obtained receipt as `$tools/qa.json`. Keep the
  original too. The two deliveries must agree on both prerequisites,
  the launcher, runner and wheel profile.

Run the return checks first. Preview the addition with the matching
receipt. Stop if the proposal changes anything else.

```bash
qa_receipt="$receipt"
if [[ -f "$tools/qa.json" ]]; then qa_receipt="$tools/qa.json"; fi
catalog_sha=$(jq -er --slurpfile old "$receipt" '
    select(.status=="ok") | .result | $old[0].result as $before |
    select(.kind=="file-jobs" and .launcher_sha256==$before.launcher_sha256 and
           .runner_sha256==$before.runner_sha256 and .profile_sha256==$before.profile_sha256 and
           .component_sha256.reporting==$before.component_sha256.reporting and
           .component_sha256["job-output"]==$before.component_sha256["job-output"] and
           .component_sha256["qa-checks"]) | .sha256' "$qa_receipt")
add=(update "$media" --root "$root" --sha256 "$catalog_sha" --select qa-checks --json)
"${spt[@]}" "${add[@]}" | tee "$tools/add.json"
```

After reviewing the plan, verify all three proposed identities before
applying it. An earlier plan cannot authorize a different selection.

```bash
plan=$(jq -er --slurpfile approved "$qa_receipt" '
    .result | select(.changes=={"qa-checks":[null,3]}) | .proposed as $items |
    select(["reporting","job-output","qa-checks"] |
        all($items[.].sha256 == $approved[0].result.component_sha256[.])) |
    .plan_sha256' "$tools/add.json")
"${spt[@]}" "${add[@]}" --apply "$plan"
qa_jobs=("$tools/env/bin/python" -I -B "$runner" --root "$root" --launcher "$launcher" --receipt "$qa_receipt")
"${qa_jobs[@]}" check
```

Detach and repeat the return checks. For a separate QA receipt, use
`receipt="$tools/qa.json"` in the return block when running the QA
guide. Use the original receipt to run documents. Stop on a
mismatched digest or stale plan. If interrupted, inspect `spt status`
before reviewing a fresh plan. To undo this last selection, pause work
and review `"${spt[@]}" rollback --root "$root" --json`. Compare
the proposed paths to the saved prior selection. Only after approval
repeat with `--apply` and that preview's `result.plan_sha256`. Return
using the prior receipt and compatible environment. Rollback affects one
component selection. Environments, jobs and databases retain their own
state.

## Upgrade an earlier installation

Earlier deliveries have `reporting` 1 and `job-output` 1 or 2. Their wheels
and their environment are for CPython 3.11. This delivery has `reporting` 2
and `job-output` 3 for CPython 3.12, so every file job, the launcher and the
environment change together. Install it beside the old one. Do not update the
old root.

1. Install `python3.12`. The old installation keeps using `python3.11`.
2. Follow [First visit](#first-visit) with the new transfer and its own
   trusted receipt. It makes a new `tools` directory with its own launcher,
   component root and environment. Choose every task you use now.
3. Follow [Return without the drive](#return-without-the-drive) with the new
   `tools`. Run a known task and its negative control. Compare the result
   with an earlier one. The type of `.js`, `.md` and `.rst` files in
   `manifest.json` can differ. Reports, exports and indexes keep their format.
4. Point your scripts at the new `jobs` array. Give new jobs new artifact
   folders, as always.

Keep the old `tools` directory with its receipt, and `python3.11`, until your
own checks pass. To go back, use the old `tools` directory in the return
block of its own `START-HERE.md`. Both installations can stay side by side,
because neither reads the other's files. Your inputs, snapshots, indexes and
reports are outside both.

If you did select this delivery in an old root with `update`, the old
environment no longer fits, and every job stops with `RUNTIME`. Review a
`rollback`, or make a new environment as in **First visit**.

## Prepare a delivery on the sender

Start in a trusted Linux source checkout. Use Python 3.12 with the
`packaging` library and local storage supporting atomic no-replace
rename. Follow `docs/contributing/wheel-profiles.md` to prepare the
six reporting wheels. Keep `folder` set to the profile directory,
`digest` to its independently approved SHA-256 and `verify_py` to
the verifier interpreter. Set `delivery` and `receipt` to fresh,
separate absolute paths in existing directories. Select only needed
roles. This example prepares all seven choices. To send only documents
use `roles=(documents)`. The other two components are shared prerequisites.

```bash
set -euo pipefail
umask 077
roles=(documents report-convert source-diff qa-checks report-directory candidate-lookup file-inventory)
(
    set -o noclobber
    "${verify_py:?}" -I -B scripts/file_job_pack.py --profile "${folder:?}" \
        --manifest-sha256 "${digest:?}" --delivery "${delivery:?}" \
        --select "${roles[@]}" > "${receipt:?}"
)
jq -e --argjson count "${#roles[@]}" '
    .status=="ok" and (.result.component_sha256 | length)==($count+2)' "$receipt"
```

Compare `result.component_sha256.reporting` with any earlier approved
reporting installation before reuse. Preserve exact bytes and version
numbers. Assign a new component revision before distributing changed
materials. A task and its prerequisites must name each other's new revisions. Retain the original source, licenses, receipt and any required
notices. The catalog and part hashes cover the selected files. They do
not enumerate transitive contents of wheels. Send the delivery folder
and provide the receipt through a separate trusted channel. Tell the
recipient how to check the starter before following it.
