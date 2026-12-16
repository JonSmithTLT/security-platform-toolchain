# Resume a saved Ghidra function listing

Use this experimental option if repeating a long read after a disconnect
would be expensive. It captures one exact saved program at the server's
current matching revision. The result is a complete
[function listing](ghidra-export.md). It excludes decompilation, data
types and unsaved changes. The six default MCP tools stay the same.
For a short job, use the [ordinary export](ghidra-export.md#run-and-verify).

## Check the reader first

1. Follow [install and load](reader-component.md#install-on-the-receiving-host)
   and [prove a local import](reader-component.md#prove-a-local-import).
   Keep that Bash session, `tools`, `image` and the `local_run` array.
2. Read the installed `commands/ghidra_reader/compatibility.json`. The
   first component candidate is `0.1.0-dev.1`. It adds opt-in recovery
   without changing ordinary exports. This is an initial development
   declaration, independent of the integer transfer revision, the MCP
   server version and the export producer version. An approved image
   and its exact build fingerprint are still required.
3. Check discovery without a connection. An older ordinary delivery can
   keep using the [original workflow](ghidra-export.md). If an explicitly
   selected recovery delivery lacks `version` or its declaration differs,
   stop. Restore your previous selection or obtain matching media.

```bash
set -euo pipefail
umask 077
"${local_run[@]}" "$image" version |
  jq -e '.status == "ok" and .result.recovery.default == false and
         .result.recovery.store == "spt.reader-checkpoint/1" and
         .result.contracts.functions.continue_with == "next_offset"'
```

Follow [read a saved program](reader-component.md#read-a-saved-program)
and [verify the selection](ghidra-server.md#find-and-check-the-exact-file).
Keep the `reader` array with the same account and mount mapping. Use a
dedicated Linux container with its own PID namespace for each export.
Keep the default PID isolation, avoid a shared or host PID namespace and
allow time for shutdown before forcibly stopping the container. The
reader relies on container exit to dispose of any detached bridge process.

## Start one capture

Use private, persistent local storage with working file locks, rename and
fsync. Maintain one writer and the same mapped UID across attempts. See
[Linux mount ownership](linux-container-access.md). Keep server settings
separate. The scratch pages contain source information. Treat them and
the result as private. Keep progress outside the writable mount.

Replace the example selection and record the printed work directory.
Use an unused output and checkpoint name directly under `/artifacts`.
This example allows 30 minutes for a single remote session.

```bash
job=$(mktemp -d "$tools/capture.XXXXXXXX")
echo "$job"
mkdir -m 700 "$job/files"
selection=(--repository Weather --path /products/v1/temperature --revision 4)
capture=("${reader[@]}" -v "$job/files:/artifacts:rw,Z" "$image" export
  "${selection[@]}" --output /artifacts/reading --checkpoint /artifacts/pages
  --timeout-seconds 1800)
attempt=$(mktemp -d "$job/attempt.XXXXXXXX")
echo "$attempt"
rc=0
"${capture[@]}" > "$attempt/result.json" 2> "$attempt/progress.jsonl" || rc=$?
printf 'Exit %s\n' "$rc"
cat "$attempt/result.json"
```

On success skip to [verify](#verify-the-finished-export). During a run,
`tail -f "$attempt/progress.jsonl"` shows JSON events on stderr. Keep
stdout separate. A valid CLI invocation normally returns a single JSON
result. An engine failure or hard kill can leave it empty.

| Field or stage | How to interpret it |
|---|---|
| `schema`, `stage`, `elapsed_ms` | `spt.capture-progress/1` with elapsed time for this attempt. `connecting` includes startup. `closing` precedes confirmation of close and disconnect. |
| `offset` | The start of a page. **Never use this as a returned count or an instruction to repeat a request.** For manual paging, [follow `next_offset` until null](ghidra-server.md#follow-a-function-listing-without-repeating-a-page). |
| `verified`, `total` | Verified function count and opening count when known. The reader requests 20 at a time and validates every count, address and continuation. An empty listing gets one check. A short final page is valid. |
| `checkpoint`, `resume_sha256` | A complete page is durable and its digest covers the earlier pages. Retain that receipt independently. Even `verified == total` still requires successful close, disconnect, publication and verification. |
| `checking_boundary` | Re-reading the last accepted page from the server. Earlier pages stay provisional until this check passes. |
| `slow_call`, `call_failed` | Fixed operation name and duration. A successful call taking at least five seconds gets a slow event. |
| `failed`, `interrupted` | Check the exit code and stdout error. Never use a diagnostic event as approval to resume. |

## Recover after interruption

Check the previous attempt first. If `reading` exists, verify it offline
before doing anything else. An interruption during local publication can
leave a finished result without its stdout receipt. A local consistency
check alone cannot authenticate a result. Preserve the earlier result
and use a new output name if another capture is needed.

Use only an independently retained `checkpoint` event from a trusted
attempt. This example reads the private receiver log kept outside the
container, ignores incomplete lines and prints the last valid digest.
If an interrupted retry recorded no new receipt, keep the earlier trusted
one. Without any trusted receipt, start fresh in a new directory.

```bash
receipt=$(jq -Rr 'fromjson? | select(.schema == "spt.capture-progress/1"
  and .stage == "checkpoint") | .resume_sha256 |
  select(type == "string" and test("^[0-9a-f]{64}$"))' "$attempt/progress.jsonl" | tail -n 1)
[[ "$receipt" =~ ^[0-9a-f]{64}$ ]]
echo "$receipt"
```

Confirm this digest belongs to the intended capture. Never select a
digest from the page filenames. Reconstruct `job` and `capture` if in a
new shell, keeping the same settings, reader image, output and selection.
Only the time allowance may need adjusting. Make one explicit attempt.

```bash
[[ ! -e "$job/files/reading" ]]
attempt=$(mktemp -d "$job/attempt.XXXXXXXX")
echo "$attempt"
rc=0
"${capture[@]}" --resume-sha256 "$receipt" > "$attempt/result.json" 2> "$attempt/progress.jsonl" || rc=$?
printf 'Exit %s\n' "$rc"
cat "$attempt/result.json"
```

There is no automatic retry. A resumed attempt opens the named program
again, verifies the complete local chain through the trusted digest and
compares its last page with the live page. It then requests only the
remaining pages. For 41 functions with 40 already acknowledged, the
reader checks offset 20 and requests offset 40. It checks a fully saved
final page too. Earlier server pages are assumed immutable at the same
saved revision. After a server restore, replacement or suspected rewrite,
start a fresh capture even if the boundary and counts still match.

| Failure | What to do |
|---|---|
| `CANCELLED`, `CAPTURE_TIMEOUT` or `TIMEOUT` | Check the last operation. The remote-session budget is 1–86,400 seconds, default 3,600. It includes startup, replay and disconnect. The supervisor allows up to five seconds for graceful shutdown before forcing worker cleanup. Final offline publication and verification have separate costs. |
| `INVALID_CHECKPOINT`, `CHECKPOINT_MISMATCH` or a changed revision | Check the trusted digest, files, owner, exact build, server ID, endpoint, account, CA certificate, repository, path, revision and counts. A changed input needs a new capture. Never substitute a newer revision in an existing chain. |
| `CHECKPOINT_BUSY`, `TARGET_EXISTS` or `OUTPUT_UNWRITABLE` | Stop competing writers. Check permissions and space. Preserve verified directories. A fresh attempt needs unused names. |
| Connection, close or storage failure | Keep prior verified exports available. Correct the cause before a deliberate retry. Ignore files with no trusted receipt. |

## Verify the finished export

Use the successful attempt only. Keep the approved digest independently.

```bash
test "$rc" -eq 0
digest=$(jq -er 'select(.status == "ok") | .result.manifest_sha256' "$attempt/result.json")
"${local_run[@]}" -v "$job/files:/artifacts:ro,Z" "$image" verify-export \
  /artifacts/reading --manifest-sha256 "$digest" > "$attempt/verified.json"
jq -es '.[0].status == "ok" and .[0] == .[1]' "$attempt/result.json" "$attempt/verified.json"
```

The export is `$job/files/reading`. In the
[citation example](ghidra-export.md#follow-one-citation), replace
`"$jobs/reading-001"` with `"$job/files/reading"`. Keep the offline
doctor result, live page result and export receipt separately for clients
that require them. Exclude scratch pages and logs from the handoff.
Different captures have distinct job IDs and can
have different manifest digests. Compare ordered records, evidence bytes
and their spans when checking two runs. A new reader build needs its own
trusted fingerprint. Establish a fresh comparison baseline if the client
requires matching producers. Retain the earlier reader and its data for
rollback. Never use a new build to resume an old checkpoint.

## Send a recovery-enabled delivery

Both parties must explicitly choose this development candidate.
`--with-recovery` verifies the feature and includes this guide. A read
uses recovery only when the operator passes `export --checkpoint`.
On the sender, follow [prepare a delivery](reader-component.md#prepare-a-delivery-on-the-sender)
through the build step. **Replace** its final pack command with the one
below. Choose a fresh, increasing integer for changed payloads. The
example uses 2 for a test series whose prior delivery used 1.

```bash
python3.11 -B -E -s scripts/reader_component.py pack --engine "$engine" \
  --with-recovery --version 2 --profile "$profile" \
  --build-receipt "$work/reader.json" --delivery "$work/delivery" |
  tee "$work/receipt.json"
```

The sender and installed loader verify that `version` matches the
included declaration offline. `RECOVERY_MISMATCH` means to check the
selected image and its matching tools before continuing. Send only
`delivery/` and convey the launcher and catalog hashes independently.
Install in a separate private root for the trial or follow
[update and recovery](reader-component.md#update-or-recover). Keep the
earlier launcher and catalog. The integer selection and transfer format
are unchanged. The declaration describes the pilot and grants no
installation or release approval.
