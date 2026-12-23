# Export one saved function listing for another application

Use this job to capture a persistent snapshot without driving an agent,
reopening the project per page or decoding upstream bridge messages.
The consumer can use the same [SPT verifier](../contributing/evidence-export.md)
as any other producer of `spt.export/1-draft`.

This is the listing: name, address, signature and comment of up to
50,000 functions. For decompiled C, disassembly, callers, strings and
types, without a cap, use the
[verbose export](ghidra-verbose-export.md#export-a-saved-program-from-a-ghidra-server).

## Run and verify

Keep `image` and the offline `local_run` array from the transfer guide.
Use the [server walkthrough](ghidra-server.md) with the same engine
to set the `reader` array for authorized server access. Choose a known
program and current saved revision. Replace the sample selection below.
Use a new directory name for each import. The writable mount is a
private, single-writer staging area outside the server settings directory.

```bash
set -euo pipefail
jobs=$(mktemp -d)
"${reader[@]}" -v "$jobs:/artifacts:rw,Z" "$image" export \
  --repository Weather --path /products/v1/temperature --revision 4 \
  --output /artifacts/reading-001 > "$jobs/result.json"
cat "$jobs/result.json"
```

Check the exit status and the single JSON result. On success `status`
is `ok` and `result` includes the manifest SHA-256, record count and part
count. Retain the approved manifest digest independently for transfers.
Only the new `reading-001` directory forms the snapshot. A failure returns
a nonzero status. Discard an incomplete attempt and keep the last verified
snapshot. After an interruption, inspect existing output before retrying.

Verify the files offline, without mounting settings or starting Java.

```bash
digest=$(python3.12 -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"]["manifest_sha256"])' "$jobs/result.json")
"${local_run[@]}" -v "$jobs:/artifacts:ro,Z" "$image" verify-export \
  /artifacts/reading-001 --manifest-sha256 "$digest"
```

The result must agree with the producer. Try substituting a 64-character
digest of zeros and expect `INVALID_EXPORT`. A checksum taken from the
same directory tests consistency. Verify the sender and authorized source
separately when crossing systems.

## Follow one citation

The first record is a program overview. After that, each function in the
sorted listing has one record. The following prints the first function's
address and name from the evidence bytes after checking the span. A
zero-function program has only the overview.

```bash
python3.12 - "$jobs/reading-001" <<'PY'
import json, sys
from pathlib import Path

root = Path(sys.argv[1])
header = json.loads((root / "spt-export.json").read_bytes())
for part in header["parts"]:
    with (root / part).open("rb") as rows:
        for line in rows:
            row = json.loads(line)
            if row["record_type"] != "ghidra.function":
                continue
            ref = row["evidence"]
            with (root / ref["path"]).open("rb") as stream:
                stream.seek(ref["offset"])
                item = json.loads(stream.read(ref["length"]))
            if item != row["data"]:
                raise SystemExit("Evidence mismatch")
            print(item["address"], item["name"])
            raise SystemExit
print("No listed functions")
PY
```

## What a consumer can rely on

| Field or file | Interpretation |
|---|---|
| `source.id` | SHA-256 over the JSON array of stable server ID, repository and full path, encoded as compact UTF-8 with one trailing LF and prefixed with `ghidra/`. The overview carries those fields directly. |
| `source.revision` | The decimal saved revision, independent of any version in a path. `declared_release` is null. |
| `producer.version` | The reader version plus the build input fingerprint reported by `doctor`. The image ID and the release profile digest serve separate purposes. |
| `profile` | `ghidra.listed-functions.v1`. Complete means one overview and all **listed** rows for that scope. The overview names exclusions and separates metadata, listing and import totals. |
| `record_id` | `program` or `function-` followed by a lowercase hexadecimal address without leading zeros. Scope these keys by source, revision, reader and extraction profile. |
| `evidence/source.bin` | The reader's typed program or function JSON, one compact object per cited span. This preserves selected fields including nulls. It excludes the original executable, internal session handles and unrelated upstream fields. |
| `text` | Derived display or indexing text. Use `data` and the retained bytes for exact fields. |

The reader checks the source, total, ordering and page boundaries,
closes without saving and disconnects before the writer publishes a
verified directory. A failed page or disconnect prevents handoff.
The existing draft limits include 50,000 records (one reserved for the
overview), 4 MiB per JSON line and 256 MiB for a snapshot. Leave room
for temporary copies. `EXPORT_LIMIT` or `INVALID_EXPORT` may mean the
selection exceeds this pilot. `TARGET_EXISTS` requires a new output
name. `OUTPUT_UNWRITABLE` means the initial check for a writable output mount
failed before connecting. Confirm the host user's access and the container
UID mapping, then retry with a dedicated writable directory.
Use a direct child of `/artifacts` with a simple alphanumeric name
optionally containing dots, underscores or hyphens.

An automated caller owns schedules, authorization, retries, indexing
and the decision to replace the active snapshot. Use the verified
source, saved revision, producer version and profile for reuse. A fresh
job ID and timestamp can change the manifest digest across equivalent
reads. Check record content when comparing those runs.

## Search that exact listing offline

The optional [source command](../../commands/saved_search.py) indexes
function names, addresses, signatures and plate comments. It keeps the
typed evidence on disk so a hit can be read after disconnecting from the
server and removing the export mount. It does not call Java, an embedding
service or a language model. The [transfer recipe](ghidra-reader.md)
includes the required files in `delivery/search`. The example runs those
files using the existing offline Python runtime in the reader image.

### Capture an independent control

In the Bash session above, keep `jobs`, `digest` and both launch arrays.
Use the same authorized source and selection for this one-page check.
If the revision has changed, keep the old snapshot and select a fresh
one. For a transfer supply the approved source, manifest digest, reader
identity, listing total and control page independently.

```bash
set -euo pipefail
program=(--repository Weather --path /products/v1/temperature --revision 4)
"${local_run[@]}" "$image" doctor > "$jobs/doctor.json"
"${reader[@]}" "$image" read "${program[@]}" --limit 1 > "$jobs/page.json"
read -r build profile_id count address < <(
  python3.12 - "$jobs/doctor.json" "$jobs/page.json" <<'PY'
import json, sys
doctor, page = (json.load(open(path)) for path in sys.argv[1:])
reader = doctor["result"]
print(reader["build_sha256"], reader["profile_sha256"],
      page["page"]["total"], page["records"][0]["address"])
PY
)
```

### Import, restart and check a citation

From the verified `delivery` directory, choose a new, private directory
outside the snapshot on persistent local storage. Keep the input stable
and read-only, and allow one writer. Each digest selects one SQLite file.
Retain the arguments and host directory for each generation you need.

```bash
umask 077
store=$(mktemp -d "$HOME/spt-listings.XXXXXXXX")
printf 'Index directory %s\n' "$store"
selection=(--store /index --server weather-lab "${program[@]}" --manifest-sha256 "$digest")
search_run=("${local_run[@]}" --entrypoint /opt/reader/bin/python --workdir /search
  -v "$PWD/search:/search:ro,Z")
app=("$image" -m commands.saved_search)
"${search_run[@]}" -v "$store:/index:rw,Z" -v "$jobs/reading-001:/snapshot:ro,Z" \
  "${app[@]}" import /snapshot "${selection[@]}" \
  --reader-build-sha256 "$build" --reader-profile-sha256 "$profile_id" --listed-functions "$count" \
  --with-index-sha256 > "$jobs/import.json"
cat "$jobs/import.json"
search=("${search_run[@]}" -v "$store:/index:ro,Z" "${app[@]}")
"${search[@]}" query "$address" "${selection[@]}" --limit 1 > "$jobs/hit.json"
python3.12 - "$jobs/page.json" "$jobs/hit.json" "$jobs/reading-001/evidence/source.bin" <<'PY'
import hashlib, json, sys

page, reply = (json.load(open(path)) for path in sys.argv[1:3])
result = reply["result"]
if reply["status"] != "ok" or result["source"] != page["source"]:
    raise SystemExit("Missing hit or incorrect source")
hit, = result["records"]
span = hit["evidence"]
with open(sys.argv[3], "rb") as evidence:
    evidence.seek(span["offset"])
    raw = evidence.read(span["length"])
if (span["path"] != "evidence/source.bin" or len(raw) != span["length"]
        or hashlib.sha256(raw).hexdigest() != span["sha256"]
        or json.loads(raw) != hit["data"] or hit["data"] != page["records"][0]):
    raise SystemExit("Saved record differs from control")
print(hit["record_id"], hit["data"]["name"], hit["evidence"])
PY
```

The initial control reopens the cited byte range in the approved export.
Subsequent queries need only the index and the original selection.
Import checks the entire export, independent count, reader identity,
ordered records and exact evidence bytes before publishing the index.
It refuses an empty function listing. Only the query through a fresh
process above checks retrieval against a known saved record.

For daily use run `"${search[@]}" query fahrenheit "${selection[@]}"`
with a known word. Matching ignores case and preserves underscores.
A word consists of letters, numbers or underscores. Each matched function
appears once in address order. Use `--limit` from 1 to 20 and follow
`result.page.next_offset` with `--offset` until null. A valid page with
no hits has status `empty` and exit 0. A wrong revision against the same
digest must give `error`, null result and exit 1.

Save the approved selection and `result.index_sha256` from `import.json`
independently of the writable store. Keep each index private, immutable
and protected like its source. If a digest was never retained or a file
is damaged, import the approved export into a fresh store. Repeating
`import` rebuilds a plain index. It refuses to overwrite a change list.

You can also run `python3.12 -B -m commands.saved_search` directly from
`delivery/search` or the source root on Linux with SQLite and the
[reporting wheels](../contributing/wheel-profiles.md) or [CI environment](../ci.md#reproduce-locally).
Use host paths for the snapshot and `--store`. No FTS extension is needed.
For synthetic checks in the full checkout, run
`python3.12 -m pytest -q tests/test_saved_search.py`.

## Refresh one saved listing

Use [refresh](../../commands/saved_search.py) instead of a second
`import` to see what changed. Use the same authorized server ID, repository,
full path, reader build and profile. The saved revision must advance.
Keep both exports for evidence checks. The receiver needs only the
previous index, its approved receipt and the new export to refresh.
Transfer the matching [file list](../../commands/saved_search.files)
again if your previous delivery predates `refresh`.

### Check one annotation change

Continue in the same Bash session. This example assumes a trusted owner
has checked in revision 5 with a change to the first listed function's
plate comment and no other changes. Choose an annotation that changes
the displayed text. The reader only reads the current saved revision.

```bash
next_program=(--repository Weather --path /products/v1/temperature --revision 5)
"${reader[@]}" -v "$jobs:/artifacts:rw,Z" "$image" export "${next_program[@]}" \
  --output /artifacts/reading-002 > "$jobs/result-002.json"
"${reader[@]}" "$image" read "${next_program[@]}" --limit 1 > "$jobs/page-002.json"
read -r prior_index next_digest next_count < <(
  python3.12 - "$jobs" <<'PY'
import json, sys
from pathlib import Path

root = Path(sys.argv[1])
baseline, new, control = (json.loads((root / path).read_bytes()) for path in
                          ["import.json", "result-002.json", "page-002.json"])
print(baseline["result"]["index_sha256"], new["result"]["manifest_sha256"], control["page"]["total"])
PY
)
```

Confirm these values against the approved receipts. From here the
server can be offline. The previous index stays read-only. Use a new
manifest digest and the same private, single-writer directory.

```bash
next_selection=(--store /index --server weather-lab "${next_program[@]}" --manifest-sha256 "$next_digest")
previous=(--previous-revision 4 --previous-manifest-sha256 "$digest")
refresh=("${search_run[@]}" -v "$store:/index:rw,Z" -v "$jobs/reading-002:/snapshot:ro,Z"
  "${app[@]}" refresh /snapshot "${next_selection[@]}" "${previous[@]}"
  --previous-index-sha256 "$prior_index" --reader-build-sha256 "$build"
  --reader-profile-sha256 "$profile_id" --listed-functions "$next_count")
"${refresh[@]}" > "$jobs/refresh.json"
"${refresh[@]}" > "$jobs/retry.json"
cmp "$jobs/refresh.json" "$jobs/retry.json"
changes=("${search[@]}" changes "${next_selection[@]}" "${previous[@]}")
"${changes[@]}" --inputs-only > "$jobs/inputs.json"
"${search[@]}" query "$address" "${selection[@]}" --limit 1 > "$jobs/old-hit.json"
"${search[@]}" query "$address" "${next_selection[@]}" --limit 1 > "$jobs/new-hit.json"
python3.12 - "$jobs" "$store" <<'PY'
import hashlib, json, sys
from pathlib import Path

root, store = map(Path, sys.argv[1:])
receipt, inputs, old, new = (json.loads((root / name).read_bytes())["result"] for name in
                             ["refresh.json", "inputs.json", "old-hit.json", "new-hit.json"])
with (store / (receipt["manifest_sha256"] + ".sqlite")).open("rb") as db:
    if hashlib.file_digest(db, "sha256").hexdigest() != receipt["index_sha256"]:
        raise SystemExit("Index digest mismatch")
item, = inputs["records"]
counts = receipt["refresh"]["counts"]
if (inputs["page"]["total"] != 1 or item["change"] != "changed" or
        counts != dict(added=0, removed=0, changed=1, unchanged=receipt["listed_function_count"]-1, inputs=1)):
    raise SystemExit("Expected one changed input")
if hashlib.sha256(item["input_text"].encode("utf-8")).hexdigest() != item["current"]["input_sha256"]:
    raise SystemExit("Changed text digest mismatch")
for side, result, page in [("previous", old, "page.json"), ("current", new, "page-002.json")]:
    hit, = result["records"]
    control = json.loads((root / page).read_bytes())
    if (result["source"] != control["source"] or hit["data"] != control["records"][0]
            or hit["record_id"] != item["record_id"] or hit["evidence"] != item[side]["evidence"]):
        raise SystemExit("Wrong citation")
print(item["record_id"], counts)
PY
```

### Consume the change list

- `result` identifies the new generation. `result.refresh.previous` identifies
  its baseline. Preserve the new receipt for the next refresh. A retry of
  the same request checks both inputs and the stored change list, then
  returns the same receipt without rebuilding. A failure leaves the
  previous generation available through its original selection. There is
  no automatic switch to a latest index.
- Use `"${changes[@]}" --limit 20 --offset 0` to read **all** current
  functions in address order, followed by removals in old address order.
  Follow `result.page.next_offset` until null with the same flags.
  `--inputs-only` has its own page offsets. Zero changed inputs returns
  `empty` with an empty array and exit 0 in that mode.
- Match `record_id` by address within this one source. A moved function
  may appear as a removal and an addition. Each record has a `change`
  of `added`, `changed`, `unchanged` or `removed` for the typed fields.
  `previous` and `current` hold separate evidence spans and input digests.
  A missing side is null. Even when text is reused, attach the new
  citation to the new generation. Handle removals in the new selection
  only. Keep prior records for authorized rollback.
- `input_text` is present as a string only for added or changed search text.
  Otherwise it is null. The [rendering](../../commands/saved_changes.py)
  uses the export's function text, hashed as UTF-8 without an added newline.
  A flag-only edit can change the evidence and leave the text identical.
  The entire new listing is verified and stored. Only changed text needs
  fresh keyword tokenization. Allow disk space for both generations.
- No embedding requests are made. A consumer must separately verify
  cached inputs, permissions, links and the effective encoder profile
  including model revision, dimensions, preprocessing and context.
  A different profile or missing data may require additional work.
  Check each retained database against the independently approved SHA-256
  before relying on it after transfer. Pages assume trusted local files.

For a separate optional consumer that verifies every retained function,
repairs missing vector links and activates a checked result, follow
[saved vector recovery](saved-vector-recovery.md). Bring the matching
source files, the original export, the approved receipt and your encoder.
