# Take one saved Ghidra program from the server to a cited local result

Choose a server ID, repository, full path and **current saved revision**.
[ProgramImport](../../commands/program_import.py) checks the export, builds
a keyword index and submits a [local job](saved-program-jobs.md). The caller
decides when to run the encoder and whether to publish the result. Closing
the reader leaves the local search usable. No desktop or per-page agent
loop is required.

The unit of coverage is one **listed function**. Search text includes its
address, name, signature and plate comment. A citation points into the
reader's typed JSON. The [export](ghidra-export.md) excludes executable
bytes, decompilation, globals, layouts, call edges and unlisted functions.
This path requires 1–49,999 listed functions within the export limits.
A product version in a folder name and a Ghidra revision are separate.
The server reader cannot reopen a superseded saved revision. Keep the
corresponding export to search or restore an older publication.

## Capture and approve the input

On the authorized reader host, use Bash. If you installed the reader
component, continue in the [saved-program shell](reader-component.md#read-a-saved-program).
For a standalone archive, follow [reader transfer](ghidra-reader.md)
and [server setup](ghidra-server.md). In either case keep the verified
`image`, offline `local_run` and authorized `reader` arrays. Change the
sample selection to the source found by browsing. The last two arguments are a
new occurrence ID and an optional previous review file. Choose fresh
private directories on persistent storage. Only the reader needs the
server settings.

```bash
set -euo pipefail
umask 077
inputs=$(mktemp -d "$HOME/spt-export.XXXXXXXX")
approval=$(mktemp -d "$HOME/spt-control.XXXXXXXX")
first=("$inputs" "$approval" weather-lab Weather /products/v1/temperature 4 run-1 -)

capture() {
  local -a program=(--repository "$4" --path "$5" --revision "$6")
  "${local_run[@]}" "$image" doctor > "$2/doctor.json"
  "${reader[@]}" "$image" read "${program[@]}" --limit 1 > "$2/page.json"
  "${reader[@]}" -v "$1:/artifacts:rw,Z" "$image" export "${program[@]}" \
    --output /artifacts/reading > "$2/export.json"
  cat "$2/doctor.json" "$2/page.json" "$2/export.json"
}
capture "${first[@]}"
```

Require successful commands and `status=ok` for all three. Check the page's
`source` against the selection, the full first function against a known
saved record and `page.total` against the expected **listing** count.
Approve the reader's `build_sha256` and `profile_sha256` and the export's
`manifest_sha256`. Keep these controls, the selection and each reviewed
receipt under separate trusted custody. After transfer, use those approved
copies. Digests supplied with an unknown snapshot are insufficient.
The program source is authorized by your site. A hash alone cannot do that.

## Prepare the offline receiver

Run from the matching source root on Linux with CPython 3.11, SQLite and
the [reporting dependencies](../contributing/wheel-profiles.md). If you
[installed saved-jobs version 4](saved-job-components.md), start in the
selected client directory with its virtual environment on `PATH`. Skip
this packaging block. For a source-only transfer, stage the following
files on the sender.

```bash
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

For a source-only transfer, verify the digest of `SHA256SUMS` through an
independent channel before running `sha256sum --check SHA256SUMS`. For
an installed component, verify `spt status` and the selected files as in
[setup](saved-job-components.md). Work in the verified client directory
or matching source root. If switching hosts, restore `first`
with the local paths to the export parent and approved controls. Keep
`reading` immutable. Use one writer and two separate mode-0700 directories
outside every export on trusted storage supporting SQLite, locks and hard
links. Record both paths for restart. Dedicate them to one authorized
program and encoder profile.

For [shared vector storage](saved-vector-recovery.md#choose-how-to-store-vectors),
use a matching client that supports `--shared-vectors` in
`python3.11 -B -m commands.program_job prepare --help`. Start with empty state and use
`ProgramImport(state, store, PROFILE, shared_vectors=True)` in the
function below on every visit. The default keeps the original format.

## Hold a candidate, then publish and search

This example uses the [deterministic test encoder](../../commands/saved_job_demo.py)
to exercise storage, recovery and exact retrieval offline. Use separate
state for real embeddings. The control answers whether the right function
comes back with the right citation. Evaluate semantic ranking separately.

```bash
set -euo pipefail
umask 077
state=$(mktemp -d "$HOME/spt-jobs.XXXXXXXX")
store=$(mktemp -d "$HOME/spt-keywords.XXXXXXXX")
printf 'State %s\nKeyword store %s\n' "$state" "$store"

exercise() {
  python3.11 -B -E -s - "$state" "$store" "$@" <<'PY'
import json, sys
from pathlib import Path
from commands.program_import import ProgramImport
from commands.saved_changes import keywords
from commands.saved_job_demo import PROFILE, vector
from common.spt_export import decode, read_small

def checked(reply):
    if reply["status"] != "ok":
        raise SystemExit(reply["error"]["code"])
    return reply["result"]

def embed(texts):
    return [dict(index=i, embedding=vector(text)) for i, text in enumerate(texts)]

state, store, action, base, inputs, proof, server, repo, path, revision, job, prior = sys.argv[1:]
api = ProgramImport(state, store, PROFILE)
snapshot = Path(inputs) / "reading"
selection = dict(server=server, repository=repo, program_path=path, revision=int(revision))
proof = Path(proof)
page = decode(read_small(proof / "page.json"))
if page["status"] != "ok" or page["source"] != selection or page["page"]["offset"] != 0:
    raise SystemExit("Check the approved control page")
control, = page["records"]
query = dict(profile_sha256=api.jobs.profile_sha256, embedding=vector(keywords(control)))

if action == "hold":
    reader = checked(decode(read_small(proof / "doctor.json")))
    exported = checked(decode(read_small(proof / "export.json")))
    previous = None if prior == "-" else decode(Path(prior).read_bytes())["receipt"]
    staged = checked(api.prepare(job, snapshot, selection, expected_revision=int(base),
        reader_build_sha256=reader["build_sha256"], reader_profile_sha256=reader["profile_sha256"],
        manifest_sha256=exported["manifest_sha256"], listed_functions=page["page"]["total"],
        previous=previous))
    receipt, report = staged["receipt"], staged["job"]
    if report["state"] == "prepared":
        report = checked(api.jobs.resume(job, snapshot, api.store, receipt, embed,
                         expected_attempt=report["attempt"], expected_state=report["state"]))
    if report["state"] != "ready":
        raise SystemExit("Inspect job in state " + report["state"] + " before retrying")
    candidate = checked(api.verify(job, snapshot, receipt, query, expected_record=control))
    out = dict(receipt=receipt, report=report, candidate=candidate, active=checked(api.jobs.active()))
    with (proof / "review.json").open("x", encoding="utf-8") as saved:
        json.dump(out, saved, allow_nan=False)
else:
    reviewed = decode((proof / "review.json").read_bytes())
    receipt = reviewed["receipt"]
    if reviewed["report"]["job_id"] != job or receipt["source"] != selection:
        raise SystemExit("Review belongs to another job or program")
    if action in ("publish", "rollback"):
        out = checked(api.publish(job, snapshot, receipt, query, expected_record=control,
                      expected_revision=int(base), rollback=action == "rollback"))
    elif action == "search":
        out = checked(api.search(job, snapshot, receipt, query, limit=1))
        if out["publication"]["revision"] != int(base) or out["records"][0]["data"] != control:
            raise SystemExit("Unexpected publication or control hit")
    else:
        raise SystemExit("Use hold, publish, search or rollback")
print(json.dumps(out, allow_nan=False))
PY
}
exercise hold 0 "${first[@]}"
```

The example writes `review.json` once in the controls directory. Keep it
for restart. Inspect the receipt, `report.verified` against the approved total,
`report.pending=0`, the candidate's source and the first hit's `data` and
`evidence`. Initially `active` has revision 0 and no job. Stop here to
hold it for review. A retry uses the **same job ID**, export, approved
controls, previous receipt and original base revision. If `review.json`
already exists, inspect it and continue at publication or search. The
example refuses to replace it. A **new capture** needs a fresh job ID,
new directories and a new approval even if the saved revision is unchanged.
Use `-` for the previous receipt when reimporting the same saved revision.

### Look up a keyword before publication

The keyword store is readable as soon as `prepare` succeeds. This check
uses its retained receipt, verifies the existing index digest and searches
for the first control's address without writing the index or calling a
model.

```bash
read -r manifest address < <(
  python3.11 -B -E -s - "$store" "${first[1]}" <<'PY'
import sys
from pathlib import Path
from commands.ghidra_reader.profile import digest
from common.spt_export import decode

store, proof = map(Path, sys.argv[1:])
receipt = decode((proof / "review.json").read_bytes())["receipt"]
page = decode((proof / "page.json").read_bytes())
manifest = receipt["manifest_sha256"]
if receipt["source"] != page["source"] or digest(store / (manifest + ".sqlite")) != receipt["index_sha256"]:
    raise SystemExit("Check the approved selection and keyword index")
print(manifest, page["records"][0]["address"])
PY
)
python3.11 -B -E -s -m commands.saved_search query "$address" --limit 1 \
  --store "$store" --manifest-sha256 "$manifest" --server "${first[2]}" \
  --repository "${first[3]}" --path "${first[4]}" --revision "${first[5]}"
```

Check that `status=ok` and `result.records[0].data` matches the approved
function. To [search by another word](ghidra-export.md#import-restart-and-check-a-citation),
replace `"$address"` and follow `result.page.next_offset` until null.

### Publish the checked candidate

Only after approval, publish against the observed **local publication
revision** and search in a fresh process.

```bash
exercise publish 0 "${first[@]}"
exercise search 1 "${first[@]}"
```

Expect `job_id=run-1`, publication revision 1 and one cited record. Save
the enclosing source, manifest, reader and encoder identities, publication
and each hit's `record_id`, `chunk_id`, `point_id` and hashed byte range.
Verification checks the export and index, compares the full expected row
and reopens the first hit. Search checks the pinned manifest and rereads
each returned span. It checks only those ranges for byte changes. Preserve
the complete immutable inputs and [consistent backups](saved-vector-recovery.md#refresh-restart-or-roll-back).

## Refresh, hold and roll back

After an authorized owner saves revision 5 of the same program, run
`capture` again on the reader host. The earlier review can stay on the
application host.

```bash
next_inputs=$(mktemp -d "$HOME/spt-export.XXXXXXXX")
next_approval=$(mktemp -d "$HOME/spt-control.XXXXXXXX")
second=("$next_inputs" "$next_approval" weather-lab Weather /products/v1/temperature 5 run-2 -)
capture "${second[@]}"
```

Transfer and approve the new inputs as before. On the application host,
restore `second` with its two local directories if needed. Reuse `first`,
`state` and `store` from the previous run. Pass the previous review for
its approved index digest. Verify that the old result stays live.

```bash
second[7]="${first[1]}/review.json"
exercise hold 1 "${second[@]}"
exercise search 1 "${first[@]}"
```

Check `receipt.refresh.counts`. A single new annotation changing one
function's rendered text should cost one document input with an intact
cache and no prior embedding for that text. All functions are checked.
If approved, run `exercise publish 1 "${second[@]}"` followed by
`exercise search 2 "${second[@]}"`. To restore the earlier publication
after separate approval, run `exercise rollback 2 "${first[@]}"` then
`exercise search 3 "${first[@]}"`. Rollback advances the local revision.

## Call from an application

Use the following interface on one Linux host. The caller owns the
schedule, authorization, private credentials, timeouts, worker dispatch
and publication decision. The local API starts no services.

```python
api = ProgramImport(state, store, profile)
api.prepare(job, snapshot, selection, manifest_sha256=digest, reader_build_sha256=build,
            reader_profile_sha256=reader_profile, listed_functions=count,
            expected_revision=base, previous=None)
api.jobs.resume(job, snapshot, api.store, receipt, embed,
                expected_attempt=attempt, expected_state=state_name)
api.verify(job, snapshot, receipt, query, expected_record=control)
api.publish(job, snapshot, receipt, query, expected_record=control,
            expected_revision=base, rollback=False)
api.search(job, snapshot, receipt, query, limit=5)
```

- Pass the exact four-field selection above. The constructor validates
  the [encoder profile](saved-vector-recovery.md#decide-what-needs-embedding)
  and can raise `ValueError`. Check every method's `status`. Success
  returns `result` and a null `error`. Failure returns null `result` and
  `error.code`. A successful method can report an incomplete job.
- `prepare` returns `result.receipt` and `result.job`. Persist both and
  the original inputs. Supply the bare receipt to later calls. For refresh,
  pass the previous active receipt as `previous` with the same reader
  and a newer saved revision. Use a new job ID per occurrence. Replaying
  the same inputs and base revision checks the retained files and returns
  the current job without embedding. Reuse the exact export on retry.
  A fresh capture can have a different manifest even for the same revision.
- Supply `embed(texts)` for batches of 1–32 strings. Return one object
  per input in a list, each with a unique zero-based `index` and a finite,
  nonzero `embedding` of the declared dimensions. Use the corresponding
  query encoder and `{"profile_sha256": api.jobs.profile_sha256, "embedding": values}`.
  Pin a known control query and its independently expected full function.
  A wrong first hit or an exact tie for first place blocks verification
  and publication, even when only one result was requested. Ordinary
  search can return tied scores. Review near ties for relevance.
- Inspect `api.jobs.status(job)` before dispatch. Resume `prepared` once,
  `pending` only after confirming worker loss, and `cancelled` or
  `incomplete` only after an explicit decision. For `cancelling` wait for
  the worker or repeat `api.jobs.cancel(job, expected_attempt=attempt)`
  after worker loss. For `incomplete` inspect `failure.code`. Check
  the source and index for `CHECK_LISTING` or the encoder, points and
  links for `CHECK_ENCODER_OR_POINTS`. A stopped or failed refresh
  keeps the previous publication. See [worker recovery](saved-program-jobs.md#connect-your-application).
- Verify `ready`, inspect evidence, then call `publish`. It repeats the
  control before conditional activation. On an uncertain acknowledgement
  check `api.jobs.active()` before retrying with the original base.
  Resolve `JOB_CONFLICT` and `WRITER_BUSY` from observed state. Stop on
  conflicting inputs, `INDEX_CONFLICT` or `CITATION_MISMATCH`. Never
  overwrite retained evidence to make a retry succeed.
- Search pins the active job, checks point links and returns 1–20
  cosine-ranked hits up to the requested limit. This is a local linear
  scan. A wrong job or receipt fails. Validate ranking and latency on
  representative searches before using this as a production index.

Run `python3.11 -B -m pytest -q tests/test_program_import.py` in the
[Linux test environment](../ci.md#reproduce-locally) for a synthetic
export, interrupted submission, failed encoder, restart, citation
mismatch, offline transfer and rollback.
