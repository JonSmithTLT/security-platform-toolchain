# Export one saved function listing for another application

Use this job to capture a persistent snapshot without driving an agent,
reopening the project per page or decoding upstream bridge messages.
The consumer can use the same [SPT verifier](../contributing/evidence-export.md)
as any other producer of `spt.export/1-draft`.

## Run and verify

First complete the [server walkthrough](ghidra-server.md) to set `image`
and the Bash `reader` array. Choose a known program and current saved
revision. Replace the sample selection below. Use a new directory name
for each import. The writable mount is a private, single-writer staging
area. Do not put it inside the server settings directory.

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
digest=$(python3.11 -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"]["manifest_sha256"])' "$jobs/result.json")
podman run --rm --pull=never --network=none --read-only --cap-drop=ALL \
  --userns=keep-id:uid=1001,gid=1001 --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev -v "$jobs:/artifacts:ro,Z" \
  "$image" verify-export /artifacts/reading-001 --manifest-sha256 "$digest"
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
python3.11 - "$jobs/reading-001" <<'PY'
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
  python3.11 - "$jobs/doctor.json" "$jobs/page.json" <<'PY'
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
launcher=("${local_run[@]}" --entrypoint /opt/reader/bin/python --workdir /search
  -v "$PWD/search:/search:ro,Z")
app=("$image" -m commands.saved_search)
"${launcher[@]}" -v "$store:/index:rw,Z" -v "$jobs/reading-001:/snapshot:ro,Z" \
  "${app[@]}" import /snapshot "${selection[@]}" \
  --reader-build-sha256 "$build" --reader-profile-sha256 "$profile_id" --listed-functions "$count"
search=("${launcher[@]}" -v "$store:/index:ro,Z" "${app[@]}")
"${search[@]}" query "$address" "${selection[@]}" --limit 1 > "$jobs/hit.json"
python3.11 - "$jobs/page.json" "$jobs/hit.json" "$jobs/reading-001/evidence/source.bin" <<'PY'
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

For a refresh, import a new approved digest and verify its control before
switching readers. A failed import leaves previous generations available.
Retrying the same digest rebuilds only that generation. To roll back,
use the previous selection explicitly. There is no automatic latest
version. Keep the store trusted and protect it like the source. If a file
is damaged, reimport the approved export into a fresh store.

You can also run `python3.11 -m commands.saved_search` directly from
`delivery/search` or the source root on Linux with SQLite and the
[reporting wheels](../contributing/wheel-profiles.md) or [CI environment](../ci.md#reproduce-locally).
Use host paths for the snapshot and `--store`. No FTS extension is needed.
For synthetic checks in the full checkout, run
`python3.11 -m pytest -q tests/test_saved_search.py`.
