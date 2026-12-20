# Run one saved-program job from an application

Use [SavedJobs](../../commands/saved_jobs.py) when your application needs to
submit one saved function listing, stop and resume the work, then search a
checked local publication. The application selects the server ID, repository,
full program path and **saved revision**. SPT verifies the approved export and
keyword index, reconciles function vectors and returns cited hits. The previous
publication stays selected until the caller activates another one.

The application owns authorization, scheduling, retries, model credentials,
timeouts, storage policy and the decision to publish. Run the Python methods
locally on Linux. This example has no server, worker or network dependency.
For a saved export without an index, use [program import](program-import.md).
For separate processes and an approved model service, use the
[operator command](program-job.md).
This starts after [export and offline import](ghidra-export.md#import-restart-and-check-a-citation).
It covers listed functions only. It does not open a live server, enumerate a
project, analyze a binary or generate answers.

## Exercise a scheduled delivery offline

If you [installed the client and its reporting profile](saved-job-components.md),
skip the packaging block below. Start in the installed client directory,
use the verified environment's Python for the example and supply the
approved job inputs and index as described below. Keep `-B` when running
application code from an installed component. Write state and caches
outside that component so `spt status` can verify it again.

On the sender, use the matching source root and Bash. Include the existing
keyword and vector modules with the application interface and example caller.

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

For a source transfer, verify the digest of `SHA256SUMS` through a trusted
channel and run `sha256sum --check SHA256SUMS`. For an installed component,
verify `spt status` and the file list as in [setup](saved-job-components.md).
Use CPython 3.11 with SQLite and the [reporting wheels](../contributing/wheel-profiles.md).
Set `jobs` to the absolute directory holding `reading-001` and the
approved `import.json` from
`import --with-index-sha256`. Set `store` to the immutable keyword index
directory. Check the receipt's source, reader, count and both digests against
your independent approval. Keep both inputs stable and read-only.

Replace the sample source with your selection. Use a fresh private directory
for this example. Keep it separate from real encoder state.

To try [shared vector storage](saved-vector-recovery.md#choose-how-to-store-vectors),
check that `python3.11 -B -m commands.saved_job_demo --help` lists
`--shared-vectors`. Insert `demo+=(--shared-vectors)` after defining
`demo` and before running it. Keep the option on every visit to this
state directory.

```bash
set -euo pipefail
umask 077
sha256sum --check SHA256SUMS
state=$(mktemp -d "$HOME/saved-job-demo.XXXXXXXX")
printf 'Demo state for restart %s\n' "$state"
demo=(python3.11 -B -E -s -m commands.saved_job_demo --state "$state" --store "$store"
      --server weather-lab --repository Weather --path /products/v1/temperature)
first=("$jobs/reading-001" --receipt "$jobs/import.json" --revision 4
       --job schedule-001 --expected-revision 0)
"${demo[@]}" "${first[@]}"
"${demo[@]}" "${first[@]}"
```

Here `4` is the server's saved revision. The **local publication revision**
starts at `0` with no active job. Each activation, including rollback, advances
it by one. Keep the original expected revision on retries of the same request.

The [example caller](../../commands/saved_job_demo.py) uses a deterministic
test encoder based on SHA-256 bytes. It exercises real storage and exact
retrieval. A passing run says nothing about semantic search quality.

1. The caller delivers the same occurrence twice. It requests cancellation
   during the first uncached batch, confirms the publication stayed put and
   explicitly resumes. With 65 listed functions in fresh state, expect
   `stopped_after=32`, `attempt=2`, `verified=65` and
   `document_inputs_this_run=65`. A smaller listing can stop after its last
   batch. A fully cached refresh needs no encoder call or simulated stop.
2. The caller takes a control from the first function in the approved
   evidence. It checks the record ID, source and byte span before publishing,
   then checks a fresh search against the same control. Expect `status=ok`,
   `publication={"job_id":"schedule-001","revision":1}` and a cited `hit`.
3. The second invocation starts a new process. Expect the same publication,
   hit and attempt, with `document_inputs_this_run=0` and `stopped_after=null`.
   Changing the requested saved revision alone must return `status=error`
   and exit 1. The successful invocation exits 0.

After a [verified refresh](ghidra-export.md#refresh-one-saved-listing) of
the same program, use the original state, a new occurrence and the approved
next revision. With one changed function text and intact cached vectors,
expect one document input, publication revision 2 and new evidence for that
function. Reusing text can still require new points and citations.

```bash
"${demo[@]}" "$jobs/reading-002" --receipt "$jobs/refresh.json" --revision 5 \
  --job schedule-002 --expected-revision 1
```

With shared storage and 65 distinct inputs, one new annotation input
in revision 5 should give `document_inputs_this_run=1`,
`vector_writes_this_run=1`, `vector_reuses_this_run=64` and
`point_writes_this_run=65`. The demo adds confirmed work across its
stop and restart. Running the same completed occurrence again gives
zero for all four counters and the same cited hit.

## Connect your application

To use the shared format in your application, pass `shared_vectors=True`
to every `SavedJobs` constructor, including the controller. Start with
a separate empty directory. The default remains compatible with existing
collections.

Use a trusted local filesystem with SQLite transactions, advisory locking
and a mode-0700 state directory outside the inputs. Dedicate it to one
authorized program and destination. Use the [encoder profile](saved-vector-recovery.md#decide-what-needs-embedding)
for your actual model. Supply an `embed(texts)` callback following the
[batch contract](saved-vector-recovery.md#python-api). Enforce model identity,
token budgets and timeouts there. Use the same settings on all processes.
The constructor validates this configuration and can raise `ValueError`.

Each method returns a dictionary. Success has `status="ok"`, a `result`
object and `error=None`. Failure has `status="error"`, `result=None` and
`error.code`. **Check the job state even on success.** A successful API call
can report a stopped or incomplete job.

This integration sketch assumes the site supplies the approved receipt's
`result` object, paths, profile, occurrence ID and observed publication
revision. Persist these inputs and the dispatch arguments outside the
worker. The job ID is a stable identifier for one occurrence, up to 128
ASCII letters, digits, dots, underscores or hyphens, starting with a letter
or digit. Do not put credentials in IDs or profile labels.

```python
from commands.saved_jobs import SavedJobs


def result(reply):
    if reply["status"] != "ok":
        raise RuntimeError(reply["error"]["code"])
    return reply["result"]


api = SavedJobs(state_dir, profile)
selection = dict(server="weather-lab", repository="Weather",
                 program_path="/products/v1/temperature", revision=4)
request = (occurrence_id, snapshot_dir, index_dir, receipt)
report = result(api.submit(*request, selection, expected_revision=base_revision))
if report["state"] == "prepared":
    # Dispatch this call in the site's worker. It runs synchronously.
    report = result(api.resume(*request, embed, expected_attempt=report["attempt"],
                               expected_state=report["state"]))
```

- `submit` synchronously verifies and stages the whole listing before
  returning `prepared` at attempt 0. It makes no model calls. The same job,
  receipt, profile and base revision return the current report without
  reading the export again. Use a new ID for a changed request.
- `resume` claims the exact observed attempt and state, increments the
  attempt, verifies the inputs again and checks all points. Only confirmed
  misses without cached vectors reach the encoder. Replaying the last
  dispatch returns the observed report without starting another attempt.
  A competing writer may receive `WRITER_BUSY`. Read status before retrying.
- `status(occurrence_id)` reports the source, digests, state, attempt,
  `pending`, `verified`, [work counts](saved-vector-recovery.md#refresh-restart-or-roll-back)
  and any failure. Counts belong to the latest attempt. A crash can leave
  them behind durable work. Use the same receipt and immutable inputs to
  resume. An inference lost before durable storage may have to run again.

A controller in another process can open the same directory and profile,
read status and request a stop for the observed attempt. Keep one worker
per collection. Do not mix the file-exchange CLI's `sync` with job dispatch.

```python
controller = SavedJobs(state_dir, profile)
observed = result(controller.status(occurrence_id))
stop = result(controller.cancel(occurrence_id, expected_attempt=observed["attempt"]))
```

| State | Caller action |
|---|---|
| `prepared` | Dispatch once or cancel before starting. Initial submission itself is synchronous. |
| `pending` | Poll the job or request a stop. After confirming worker loss, dispatch again with this attempt and state. |
| `cancelling` | Wait for acknowledgement. After a worker exit, repeat the stop for the same attempt. |
| `cancelled` | Leave stopped or explicitly resume with the new observation. A delayed dispatch for the prior state cannot undo the stop. |
| `incomplete` | Check `failure.code`. Restore approved inputs for `CHECK_LISTING`. Inspect the encoder, point store and links for `CHECK_ENCODER_OR_POINTS`. Authorize a retry only after checking the cause. |
| `ready` | Verify a known hit and inspect its evidence before activation. A late stop leaves a finished candidate alone. |

During a worker attempt, cancellation is cooperative. It is checked between
groups of up to 32 stored members during comparison, before reconciliation
and after each committed reconciliation batch. File and digest checks and
in-flight calls can run to completion. A batch failure can still report
`incomplete`. A stopped job may have zero pending rows and still require
explicit resume. Cancellation never activates a job.

Treat `JOB_CONFLICT` as a reason to recheck the request, observed state
and publication, including whether a publication exists. Check inputs,
eligibility and activation preconditions on `INVALID_REQUEST_OR_DATA`.
Stop and investigate `STORAGE_UNAVAILABLE` or `OPERATION_FAILED`. Inspect
durable state before retrying any operation with an uncertain outcome.

## Verify, activate and search

Supply a known control vector from the same profile and an independently
expected first record ID. Check the source, manifest and evidence against
your approved control before activation. For a direct check, read the
[cited bytes](saved-vector-recovery.md#supply-vectors-and-verify-a-hit).
Here `check_citation` is the application's validation step and must stop
publication on disagreement.

```python
control = dict(profile_sha256=api.profile_sha256, embedding=control_vector)
candidate = result(api.verify(occurrence_id, control, expected_record_id=known_id))
check_citation(candidate, selection, receipt)
published = result(api.activate(occurrence_id, expected_revision=base_revision))
query = dict(profile_sha256=api.profile_sha256, embedding=query_vector)
hits = result(api.search(query, limit=5))
```

`search` pins the active publication for this request. It rechecks all
points and returns up to 20 cosine-ranked hits with typed `data`,
`record_id`, `chunk_id`, `point_id` and a hashed byte span in `evidence`.
Retain the enclosing source, publication and digests with each citation.
This is a linear scan. Qualify relevance and latency on representative
queries separately.

Check `active()` after a lost acknowledgement. Repeating the same
activation against its original revision is safe while it remains current.
A stale candidate cannot displace a newer selection. For an authorized
rollback to a previously published, checked job, call
`api.activate(earlier_id, expected_revision=current_revision, rollback=True)`.
Keep independent publication records, receipts, snapshots and
[consistent backups](saved-vector-recovery.md#refresh-restart-or-roll-back).

For synthetic controller, worker-loss, refresh and transfer checks in the
full [Linux CI environment](../ci.md#reproduce-locally), run
`python3.11 -B -m pytest -q tests/test_saved_jobs.py tests/test_saved_vectors.py tests/test_vector_recovery.py`.
