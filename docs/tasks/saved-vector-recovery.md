# Recover a vector index for one saved program

Use this optional Linux command when you already have a verified [saved listing](ghidra-export.md#search-that-exact-listing-offline)
and an approved encoder. It prepares one input per listed function, stores
vectors on disk and searches one exact revision by cosine similarity.
The command runs offline. Supply precomputed embeddings or connect the
[Python API](#python-api) to your encoder. No model ships with this feature.

Each job is a candidate. Read back a known result and activate it explicitly.
A failed refresh leaves the previous selection in place. The original
`commands.saved_search` command remains available for keyword searches
without vector files or an encoder.

## Transfer the optional files

From the matching source root on the sender, prepare a separate package
for CPython 3.11 with SQLite and the [reporting wheels](../contributing/wheel-profiles.md).
Use the same [reader build and profile](ghidra-reader.md) as the export.
For a received reader image you can also use its Python interpreter with
the [non-root flags](linux-container-access.md#use-the-exact-flags-that-passed),
a read-only mount for this package, `--network=none` and `--pull=never`.

```bash
set -euo pipefail
umask 077
package=$(mktemp -d)
mapfile -t files < <(cat commands/saved_search.files commands/saved_vectors.files)
files+=(docs/tasks/ghidra-export.md docs/tasks/saved-vector-recovery.md)
cp --parents -- "${files[@]}" "$package/"
(cd "$package" && sha256sum "${files[@]}" > SHA256SUMS && sha256sum SHA256SUMS)
```

Transfer that directory. Verify the digest of `SHA256SUMS` independently,
then run `sha256sum --check SHA256SUMS` from its root. Links to implementation
and test files in the guides assume the matching source checkout. This
opt-in package adds three modules to the existing keyword reader.

## Choose how to store vectors

**Keep an existing collection in its original format.** The default local
format stores one vector per point plus a reusable encoder cache.
Clients that used this format can keep using the same state directory
with no new options.

**To share bytes across revisions of one program**, choose `--shared-vectors`
on a client whose `python3.11 -B -m commands.saved_vectors sync --help`
lists that option. Start with an empty, private state directory. Include
the flag on **every** operation for that directory, including status,
search and rollback. For the example below, insert `options+=(--shared-vectors)`
immediately after defining `options` and before the first `inputs` call.
In Python use `Collection(state_dir, profile, shared_vectors=True)`.
The option requires local SQLite storage and cannot be combined with
an external point adapter.

The shared format keeps one durable float32 vector for each combination
of encoder profile and rendered input in this collection. A new saved
revision still has its own membership per listed function, with a new
point ID, chunk ID, receipt and exact evidence. Changing an annotation
can move later byte offsets even when the later text stays the same.
The worker verifies the full listing and every membership. Sharing saves
vector writes. It does not make listing, checking or scoring incremental.

Switch formats by preparing **separate** state from approved inputs and
checking the new results before selecting that state in your application.
Plan for fresh encoder requests. There is no in-place conversion. A mode
mismatch stops the operation. Retain the original application settings,
state and inputs for a return to the earlier client. Publication rollback
only changes the selected job within one collection.

## Decide what needs embedding

Continue on the receiver from the verified package root. Set `jobs` to the
absolute path holding `reading-001` and `import.json` from the
[offline import](ghidra-export.md#import-restart-and-check-a-citation).
Set `store` to its immutable keyword index directory. Use a receipt from
`import --with-index-sha256` or `refresh` retained through a trusted channel.
Confirm its server ID, repository, full path, saved revision, reader
identity, count and both approved digests before use.

The following profile illustrates the required fields. Replace the labels,
revision, dimensions and byte limit with your encoder's actual settings.
Keep labels free of credentials. A collection belongs to one program,
authorized reuse scope and destination. The caller must enforce authorization
before reading, embedding, restoring or sharing results. Use a different
private state directory for each access boundary.

```bash
set -euo pipefail
umask 077
state=$(mktemp -d "$HOME/listing-vectors.XXXXXXXX")
exchange=$(mktemp -d "$HOME/encoder-exchange.XXXXXXXX")
printf 'Keep these paths for restart\n%s\n%s\n' "$state" "$exchange"
cat > "$exchange/profile.json" <<'JSON'
{
  "scope": "weather-team",
  "destination": "temperature",
  "model": "approved-encoder",
  "revision": "edition-1",
  "dimensions": 384,
  "preprocessing": "plain-utf8",
  "normalization": "none",
  "context": "none",
  "max_input_bytes": 4096
}
JSON
vector=(python3.11 -B -E -s -m commands.saved_vectors)
options=(--state "$state" --profile "$exchange/profile.json")
first=(--job first --store "$store" --receipt "$jobs/import.json" "$jobs/reading-001")
"${vector[@]}" inputs "${options[@]}" "${first[@]}" --out "$exchange/requests.jsonl"
```

Retain the paths and profile. Keep the mode-0700 state directory and exchange
separate from both input directories. Use a trusted local filesystem with
SQLite transactions and advisory file locking. Allow a single writer.
The entire listing, matching index and all spans must pass before any
encoder requests. The program overview is excluded. The `--inputs-only`
change list alone would miss a lost point for unchanged text.

Each request line contains `profile_sha256`, `input_sha256` and `text`.
The input digest covers the UTF-8 bytes of the decoded string without
an added newline. The profile binds the rendering, all supplied settings
and the float32 representation. The profile describes your encoder's
behavior. SPT does not apply an additional transformation. Reject inputs
over its token budget at the encoder as well. Never silently truncate.
The accepted range is 1–16,384 dimensions and 1–1,048,576 input bytes.

## Supply vectors and verify a hit

Have the authorized encoder embed each requested text once. For every
request write one line to `$exchange/vectors.jsonl` retaining both digest
fields, replacing `text` with `embedding`, an array of finite numbers.
Check model identity and batch indices before associating responses with
their requests. Use newline-terminated UTF-8 JSON objects, one per input
digest, up to 4 MiB per line. Rows may arrive in any order. Protect these
files like the original evidence. Their digests identify the requested
inputs. They cannot prove a third party encoded them correctly.

```bash
"${vector[@]}" sync "${options[@]}" "${first[@]}" --vectors "$exchange/vectors.jsonl"
"${vector[@]}" status "${options[@]}" --job first
```

Expect `state=ready`, `pending=0` and `verified` equal to the listing
count. A CLI success has exit 0 and one JSON object with `status=ok`,
`result` and `error=null`. A successful status read can describe an
incomplete job. A command failure has exit 1, `status=error`, `result=null`
and `error.code=SAVED_VECTORS_FAILED`.

For a first control, query with the first function's own vector. This
checks point retrieval and attribution. Separately qualify natural-language
queries on your encoder. A model that collides on the control may require a
different independently known first hit.

```bash
expected=$(python3.11 - "$exchange" "$jobs/page.json" <<'PY'
import json, sys
from pathlib import Path
root, page = Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes())
record = page["records"][0]
with (root / "requests.jsonl").open("rb") as stream:
    first = json.loads(next(stream))
with (root / "vectors.jsonl").open("rb") as stream:
    row = next(item for item in map(json.loads, stream) if item["input_sha256"] == first["input_sha256"])
with (root / "query.json").open("x") as output:
    json.dump(dict(profile_sha256=row["profile_sha256"], embedding=row["embedding"]), output)
print(f"function-{int(record['address'], 16):x}")
PY
)
query=(--vector "$exchange/query.json" --limit 1)
"${vector[@]}" query "${options[@]}" --job first "${query[@]}" --expect "$expected" > "$exchange/hit.json"
python3.11 - "$exchange/hit.json" "$jobs/page.json" "$jobs/reading-001/evidence/source.bin" <<'PY'
import hashlib, json, sys
from pathlib import Path
result = json.loads(Path(sys.argv[1]).read_bytes())["result"]
control = json.loads(Path(sys.argv[2]).read_bytes())
hit, = result["records"]
span = hit["evidence"]
with open(sys.argv[3], "rb") as source:
    digest = hashlib.file_digest(source, "sha256").hexdigest()
    source.seek(span["offset"])
    raw = source.read(span["length"])
if (result["source"] != control["source"] or result["source_sha256"] != digest
        or span["sha256"] != hashlib.sha256(raw).hexdigest()
        or json.loads(raw) != hit["data"] or hit["data"] != control["records"][0]):
    raise SystemExit("Wrong source or citation")
print(result["source"], hit["record_id"], hit["point_id"])
PY
"${vector[@]}" activate "${options[@]}" --job first --expected-revision 0
"${vector[@]}" active "${options[@]}"
"${vector[@]}" query "${options[@]}" "${query[@]}"
```

The `--expect` check requires a unique highest score for the expected
record. An exact tie fails even if the expected record sorts first or
you request just one hit. Ordinary searches can still report tied results.

The first publication returns `{"revision":1,"job_id":"first"}`.
Its revision counts local selections independently of the saved program
revision. Omit `--job` on `query` for the active publication. To ask a new
question, use the matching query encoder and supply a JSON object with
exactly `profile_sha256` and `embedding`. Set `--limit` from 1 to 20.
Each query checks every point and link in bounded batches and scores
locally. This is a linear scan over the selected functions.

## Refresh, restart or roll back

After [refreshing the saved listing](ghidra-export.md#refresh-one-saved-listing),
reuse `state` and the encoder settings, and choose a new job ID.

```bash
second=(--job second --store "$store" --receipt "$jobs/refresh.json" "$jobs/reading-002")
"${vector[@]}" inputs "${options[@]}" "${second[@]}" --out "$exchange/next.jsonl"
```

Embed just those requests and supply the new response file to
`"${vector[@]}" sync "${options[@]}" "${second[@]}" --vectors "$exchange/next-vectors.jsonl"`.
Omit `--vectors` when `missing_inputs` is zero. Check a known query with
`--job second --expect` and its expected ID against the new control page
and evidence. Activate only after it agrees. To return to a previously
checked publication, use the current publication revision explicitly.

```bash
"${vector[@]}" activate "${options[@]}" --job second --expected-revision 1
# Optional rollback after checking the active revision and earlier evidence.
"${vector[@]}" activate "${options[@]}" --job first --expected-revision 2 --rollback
```

Rollback advances the publication revision to 3. The original jobs and
their distinct citations survive. A stale candidate cannot supersede a
newer selection. Recheck the intended inputs and use a new job ID to
prepare a candidate against a different publication.

| Observation | What to do |
|---|---|
| Stop during `sync` | Repeat the same job, receipt, snapshot, index and profile. Reuse the trusted vector file, or run `inputs` with a **new** output path to request only missing work. An interrupted process may leave `state=pending`. |
| Point written, receipt lost | Retry `sync`. A verified point repairs its link without another embedding or point write. |
| Point absent | The default format can restore it from cached bytes or request an embedding. Shared mode can recreate a membership from a vector matching its retained digest. A missing referenced vector or a conflicting digest requires investigation and a consistent restore. |
| Unknown lookup or conflicting point | Stop and check the store. A timeout cannot establish absence. Restore matching state and points together from a known-good backup if damaged. |
| Missing input, changed profile or failed control | Keep the old selection. Verify the receipt, request profile and row mapping. Use a new job for a changed profile. Recheck `--expect` after every sync. |

`status` reports the latest attempt. `document_inputs` counts accepted
new document vectors, `cache_hits` counts point restorations using cached
bytes, and `point_writes` counts writes confirmed by readback.
`receipt_writes` includes `receipt_repairs` for matching points whose link
was absent. Counts can lag work at an interrupted batch boundary. Query
vectors are separate. An unchanged replay should have zero document inputs,
point writes and receipt writes. A new saved revision can require new
points for all functions even when it reuses most embeddings.

Shared storage reports two extra counters. `vector_writes` counts new
dense rows and `vector_reuses` counts new memberships that use existing
bytes. Their sum equals `point_writes`. For example, with 33 distinct
functions, one new annotation input and 32 unchanged inputs in a new
revision, an uninterrupted refresh should report the following.

| Counter | Value |
|---|---:|
| `document_inputs` | 1 |
| `vector_writes` | 1 |
| `vector_reuses` | 32 |
| `point_writes` | 33 |
| `receipt_writes` | 33 |

Counts apply to confirmed work on the **latest attempt**. In shared mode,
`cache_hits` includes durable vectors and pending encoder bytes reused
after a stop. A pending copy can still need a vector write. A crash after
the point transaction commits can instead leave a verified membership
with no receipt. The next attempt counts a receipt repair without a new
vector write or reuse. The ledger keeps a separate digest for each
encoded input. It retires pending bytes in the same transaction that
records the verified links. These are logical row counts. File sizes
also reflect indexes, journal space, free pages and history.

Back up and restore `state.sqlite`, `points.sqlite` and any SQLite side files
together with the collection closed. On a fresh local directory, `active`
reports revision 0 without creating files. The first `inputs` or `sync`
initializes both databases. If either database is missing, empty or lacks
its required tables, or the ledger has lost its binding, stop and restore
the complete backup. A missing point within an intact database can still
be repaired by `sync`.

Shared mode checks that the two files were initialized together. Damage
to one shared vector affects every revision that references it.
The file checks cannot detect total loss of both databases and their side
files or prove that two initialized databases came from the same backup.
Keep an independent record of the published revision and job ID and check
them after a restore. Each retained job stores raw member bytes, citation
spans and a link per member. Allow space for additional generations and
the vector cache. Preserve the original export and approved receipt
independently. These files have no automatic expiry.

## Python API

Use `pathlib.Path` arguments. Pass the successful `result` object from
the import or refresh receipt and the profile dictionary. Your trusted
`embed(texts)` callback receives at most 32 strings and returns a list of
objects with `index` and `embedding`. It must return each zero-based
index exactly once. The library reorders by index before writing. Bound
timeouts in the adapter. An inference response lost before durable caching
can require another call.

```python
from commands.saved_vectors import Collection

with Collection(state_dir, profile) as collection:
    report = collection.sync("first", snapshot_dir, index_dir, receipt, embed)
    result = collection.query("first", query_vector, limit=1, expected_record_id=known_id)
    # Inspect result["source"] and result["records"][0]["evidence"] before activation.
```

The default point adapter is independent SQLite storage. To supply your
own, pass `points=adapter` on every open of a separate collection. The
caller owns that adapter's lifecycle and must ensure exclusive writes to
the destination. Its `put(points)` persists dictionaries with `id` (a UUID
string), `vector` (float32 values) and `payload` (an opaque object).
Wait for persistence and preserve the exact vector values. `fetch(ids)`
returns a dictionary keyed by UUID string with the same three fields per
point. Omit only confirmed absent IDs. Raise on incomplete or uncertain
reads. SPT verifies identity, payload and vector digest before recording
any link. An injected adapter has no local `points.sqlite` requirement.
Its fetch and put methods cannot tell SPT whether a destination is empty
when the local ledger is absent. Before first use, confirm that the
destination is new. For a restart, restore its matching ledger and point
store together and verify the published revision and job ID.

For the synthetic crash, consistency and transfer controls in a full
source copy, run `python3.11 -m pytest -q tests/test_saved_vectors.py tests/test_vector_recovery.py tests/test_shared_vectors.py`
in the [Linux CI environment](../ci.md#reproduce-locally).
