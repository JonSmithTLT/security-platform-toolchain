# Resume a saved Ghidra function listing

Use this experimental option if repeating a long read after a disconnect
would be expensive. It captures one exact saved program at the server's
current matching revision. The result is a complete
[function listing](ghidra-export.md). It excludes decompilation, data
types and unsaved changes. The MCP tools stay the same.
For a short job, use the [ordinary export](ghidra-export.md#run-and-verify).

Long listings have been seen to stop partway, or to stall on one call
for minutes, with no cause reported. This is why the reader has a
per-call timeout, a deadline for the whole capture, and checkpoints to
resume from.

## Check the reader first

1. Follow [install and load](reader-component.md#install-on-the-receiving-host)
   and [prove a local import](reader-component.md#prove-a-local-import).
   Keep that Bash session, `tools`, `image` and the `local_run` array.
2. Read the installed `commands/ghidra_reader/compatibility.json`.
   Candidate `0.1.0-dev.1` added recovery. Candidate `0.2.0-dev.1` added
   an optional private diagnostic report. Candidate `0.3.0-dev.1` added
   local batch and analyst modes, and `0.4.0-dev.1` added the experimental
   [verbose export](ghidra-verbose-export.md). Each of these MINOR changes
   preserves ordinary exports, progress, receipts and MCP results.
   Candidate `0.5.0-dev.1` adds a fixed reason and a session marker to
   errors, an optional private backend log, and `asked_again` and
   `cut_lists` counts in the diagnostic report. It steps MCP results to
   `spt.tool-result/2`, a breaking change for MCP callers; see the
   [migration guide](../../MIGRATING-1.0.md#ghidra-reader-results).
   Candidate `0.6.0-dev.1` pages and widens `struct_layout`, and adds two
   required keys to its records. That breaks a strict validator of the
   earlier record; the same guide lists it.
   Candidate `0.7.0-dev.1` adds the experimental option `mcp --research`.
   Candidate `0.8.0-dev.1` adds `struct_layout`, four open programs and
   more Java memory to it, and the option `mcp --heap-mb`. Candidate
   `0.9.0-dev.1` adds the first three research tools to it. Candidate
   `0.10.0-dev.1` adds the option `mcp --research --local-project`. Without
   these options nothing changes. Candidate `0.11.0-dev.1` lets
   `export-verbose` read a saved program from a server, makes `ca.crt`
   optional, logs in to servers that never ask for a user name, and says
   why a login failed. Candidate `0.12.0-dev.1` makes `mcp` the one
   research server and removes its options `--research` and `--with-data`.
   Exports and progress events keep their shape. Earlier
   deliveries still use their own declarations and readers. Component
   candidates are independent of integer transfer revisions, MCP versions
   and export producer versions. Require an approved image and its exact
   build fingerprint.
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
This example allows 30 minutes for a single remote session. To diagnose
the attempt, see [the optional flags](#diagnose-one-attempt) **before**
running the capture.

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
| `slow_call`, `call_failed` | Fixed operation name and duration. A successful call taking at least five seconds gets a slow event. A reply that the reader asks again in smaller pieces, or a cut repository list that it can still use, gets no `call_failed`. |
| `failed`, `interrupted` | Check the exit code and stdout error. Never use a diagnostic event as approval to resume. |

## Diagnose one attempt

Check support offline and generate a random operation ID once per job.
Use only opaque, nonsecret IDs with exactly 32 lowercase hex digits.
Omitting `--operation-id` generates a new one for each report.

```bash
"${local_run[@]}" "$image" version |
  jq -e '.result.diagnostics.report == "spt.capture-diagnostic/1" and
         .result.diagnostics.default == false'
operation_id=$(python3.12 -I -c 'import secrets; print(secrets.token_hex(16))')
```

In the example above replace the line invoking `capture` with these
lines. For an approved retry keep `--resume-sha256 "$receipt"` on the
invocation and reuse the operation ID with a fresh `attempt` directory.
The reader assigns a fresh `attempt_id` each time.

```bash
report="${attempt##*/}.json"
"${capture[@]}" --diagnostics "/artifacts/$report" --operation-id "$operation_id" \
  > "$attempt/result.json" 2> "$attempt/progress.jsonl" || rc=$?
if [[ -f "$job/files/$report" ]]; then
  jq '{operation_id,attempt_id,last_success,verified,total,publication,terminal_code,
       primary:.events[0],additional:.events[1:],omitted}' "$job/files/$report"
fi
```

**Preflight is strict.** Choose an unused name directly under `/artifacts`,
separate from the output and checkpoint. Invalid options or occupied
destinations fail before login with no new report.
**Late writes are best effort.** The supervisor tries to write one private
file (0600, at most 16 KiB, requires local hard links). Disk failure, a
race for the name or a hard kill can leave no report for this attempt.
Check exit code, stdout and verification for
the actual outcome. Never use a report as a receipt or authority to retry.
Limit attempts, follow local retention policy and exclude private reports
from exports and CI logs.

`started_utc`, `elapsed_ms` and `build_sha256` give the UTC start,
monotonic duration and reader build when available. `events` is empty
on ordinary success. The first event is the primary observation. Up to
seven later events preserve additional evidence, including cleanup
failures which can change `terminal_code` (public error, `unknown`
for an unrecognized code, `null` on success). `omitted` counts
discarded events. Event `verified` is the count at observation. The
top-level count can advance during shutdown. `publication` is
`not_attempted`, `unconfirmed` or `confirmed`. `asked_again` counts
replies that upstream cut short, or that were over 8 MiB, which the
reader then asked again in smaller pieces. `cut_lists` counts
repository or folder lists that upstream cut short. Neither is an event
by itself, so a handled cut never pushes out the real cause. A cut list
becomes an event only if the read fails on it, for example when the
selected repository is not in the part that came back. A report from an
older reader has neither count.

Each event has a sequence, phase, layer and kind. Tool calls have an
attempt-local `call_id`, fixed `operation` name and, for paged calls,
the requested `offset` and `limit`. `page_offset` and `page_limit`
identify the outer listing page. `wait_ms` measures the SDK wait and
`decode_ms` measures local decoding. `null` means unavailable.
`request_state` is `answered` for a received MCP result, `unknown` when
dispatch or outcome cannot be confirmed and `none` outside an observed
call. Even a returned tool error leaves internal bridge attempts and the
server outcome unknown. The bridge has its own timeouts and retries,
which the reader cannot see. So after a reader timeout the call may
still have run, failed or been retried inside the bridge.
The report excludes raw traffic and error text.

| Observation | Next safe check |
|---|---|
| `mcp_tool_error` | The MCP error flag was set. Check tool availability, bridge version and service health. |
| `provider_error`, `provider_status`, `provider_timeout` | The response signaled an error, a failure status or a timeout status. Correlate authorized provider records by time. A marker alone cannot establish which timer fired. A status saying the reply was cut short is also `provider_status` here, while the tool result gives reason `upstream_truncated`. |
| `connection_reset`, `connection_error`, `connection_failed` | Check connectivity and reconcile remote session state before a new read. |
| `timeout_exception`, `timeout_unknown` | The timer origin is unknown. Check the observed layer and tool if present. |
| `readiness_timeout`, `discovery_timeout`, `reader_call_timeout`, `capture_timeout` | Check `timeout_ms` against the reader's backend startup, tool discovery, individual call or whole-session deadline respectively. |
| `cancelled`, `worker_exit` | Check operator signals, container exit and resources. Wait for the previous session to stop. |
| `nested_marker`, `invalid_envelope`, `invalid_json`, `invalid_response`, `validation_failed` | A nested marker only identifies a rejected inner object. Verify bridge compatibility, page counts and ordering. Withhold the result. |
| `upstream_truncated`, `response_too_large` | Even one row or one address came back cut short or over 8 MiB, so the reader could not ask for less, or a cut repository list did not hold the selected repository. A reply that it asked again in smaller pieces is counted in `asked_again`, and a cut list it could use in `cut_lists`. Neither is an event. |
| `program_mismatch`, `revision_mismatch`, `unsafe_working_copy` | Verify the saved identity and working copy. Use a new capture if inputs changed. |
| `repository_not_found` | List repositories using the same account. Check the exact name and access before choosing a saved program. |
| `unsupported_address_space` | Stop the export. Check whether the program uses multiple address spaces. This reader requires a single address space. |
| `invalid_argument` | Check the repository name, absolute saved path and positive revision against the browse result. |
| `unexpected_session`, `session_ended`, `session_failed` | Verify the previous session has stopped and the reader starts disconnected in its own container. |
| `other_repository`, `duplicate_name`, `program_limit`, `unknown_program`, `unknown_tool` | Check the selected reader and bridge. A checkpointed export expects one program in a fresh session. |
| `invalid_destination`, `output_unwritable`, `target_exists` | Check the mapped UID, mount permissions and unused output names. |
| `export_limit` | Check supported listing and byte limits before choosing a smaller scope. |
| `configuration_invalid`, `backend_failed`, `bridge_incompatible` | Check mounted settings, offline `doctor` and the matching image and bridge. |
| `close_failed`, `disconnect_failed`, `io_error`, `invalid_export` | Reconcile cleanup and check storage, permissions and any output offline. |
| `unexpected_exception`, `upstream_unknown`, `reader_error` or an unfamiliar cause | Preserve the observation and ordinary error for review. Avoid guessing a cause or looping without new durable progress. |

For changed identity, checkpoints and existing destinations follow
the recovery checks below.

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
example uses 3 for a test series whose prior recovery delivery used 2.

```bash
python3.11 -B -E -s scripts/reader_component.py pack --engine "$engine" \
  --with-recovery --version 3 --profile "$profile" \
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
