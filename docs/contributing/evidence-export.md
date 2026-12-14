# Export records another tool can cite

Use `spt.export/1-draft` when a task has text worth searching and source bytes
worth keeping. This is a draft interchange format and a reference implementation
in the source tree. Existing images keep their current commands and report
formats. A build-only image need not produce this export.
The [opt-in saved-program reader](../tasks/ghidra-export.md) can create
and verify an export with the same writer and verifier used here.

## Try a complete snapshot

Use Linux with Python 3.11, `jsonschema` from the [CI environment](../ci.md)
and the source tree. If you just created the CI environment, run
`source "$venv/bin/activate"` in that shell. Work from the repository root in Bash.
The [example producer](../../examples/evidence_export.py) writes two records
from a fictional weather station. It deliberately uses one record per part.

```bash
work=$(mktemp -d)
snapshot="${work:?}/reading"
(
  set -eu
  python3 -m examples.evidence_export "$snapshot"
  python3 common/spt_export.py "$snapshot"
  cat "$snapshot/spt-export.json"
  cat "$snapshot/records/000001.jsonl"
  cat "$snapshot/records/000002.jsonl"
)
```

The writer and verifier should both return `status: "ok"` in one JSON object,
with the same `result.manifest_sha256`, `record_count` of 2, `part_count` of 2
and `error` set to `null`. Look for `Water temperature 8 °C` in the first
record. The next record interprets `direction=N` as wind from the north. To
inspect the second citation directly, read the original bytes.

```bash
python3 - "$snapshot" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
record = json.loads((root / "records/000002.jsonl").read_bytes())
span = record["evidence"]
with (root / span["path"]).open("rb") as source:
    source.seek(span["offset"])
    assert source.read(span["length"]) == b"direction=N"
PY
```

Try the writer again with the same destination. It should exit 1 with
`status` set to `error`, `result` set to `null` and `error.code` equal to
`target_exists`. Keep the original and use a new path for the next snapshot.
The verifier rejects a bad package with `invalid_export`. Check read access
and the selected directory for `operation_failed`. CLI usage errors use the
standard argument parser and exit 2.

For a real transfer, get the approved digest independently and pass
`--manifest-sha256 "$approved_digest"` to the verifier. A local checksum
by itself only establishes internal consistency. The receiver decides which
source, revision and destination are authorized.

## What belongs in the folder

| File | Meaning |
|---|---|
| `spt-export.json` | Producer and version, extraction profile, job ID, source ID, immutable revision, known release or `null`, expected counts and ordered parts. |
| `records/000001.jsonl` and subsequent parts | One UTF-8 JSON object per line, including a final LF. Use a stable record ID unique across the snapshot, an open record type, readable text and an evidence reference. Put producer-specific structured values in `data`. |
| `evidence/<name>` | Retained bytes. Each record identifies a file, zero-based byte offset and positive byte length. Multiple records may cite one file. |
| `manifest.json` | The existing [artifact inventory](../../schemas/artifact-manifest.schema.json), version `1.0.0`, written last with a matching job ID and exactly one path, SHA-256 and size for every other file. Use the [emitter's](../../common/emit-artifact-manifest.py) UTC timestamp format `YYYY-MM-DDTHH:MM:SSZ`. |

Read parts in the order listed by the header. Six-digit filenames must be
unique and may have gaps. The example writer numbers them consecutively.
Validate the header against [the schema](../../schemas/spt-export.schema.json)
and each row against `#/definitions/record`. Use integer JSON tokens for
counts, sizes, offsets and lengths. Keep record identity stable across
pagination and retries. Avoid array positions, run IDs and display labels as
identifiers. The logical key includes the authorized collection, producer,
profile, source and record ID. Keep the revision and package digest with the
snapshot. Leave an unknown product release as `null`.

A `verbatim` record must match the cited bytes exactly when encoded as UTF-8.
A `derived` record must name the transformation and its version in `method`.
The verifier checks the original span exists. The interpretation still needs
review. For instance, a document citation can retain a page or region in
`data`, but a file digest cannot confirm the claimed location on that page.

## Add a producer

1. Select one authorized source revision and a versioned extraction profile.
   Determine expected counts **independently of the write loop**, including
   any record types expected to be empty. Keep failures visible. A partial
   header must list omissions and cannot pass the complete-snapshot check.
2. In Python call [`write_export(target, header, records)`](../../common/write_export.py)
   as in the example. Omit `parts` from the header. Yield pairs of a record
   without `evidence` and the original bytes for its citation. The helper
   concatenates those byte spans into `evidence/source.bin`, assigns offsets,
   splits parts (500 rows by default), creates the inventory and verifies
   before renaming. Preserve native source paths and positions in `data`
   where needed. Other implementations can use separate evidence files.
3. Use a new target under a private, single-writer staging directory. Keep
   its parent and ancestors trusted. Check that the selected revision is
   still the intended one before handing off the folder. Verify a stable
   read-only copy on the receiving side. Concurrent writers and live,
   changing trees are outside the reference implementation's scope.
4. Run `python3 -m pytest -q tests/test_evidence_export.py`. Include a
   citation round trip, an interrupted export and a representative final
   short part in the producer's own tests.

The [reference verifier](../../common/spt_export.py) checks a nonempty
snapshot with up to 4,096 files (including metadata), 256 MiB total, 4 MiB
per metadata file or record line and 50,000 records. It requires ordinary
files, rejects links and unused payloads, and checks each type's exact
count across all parts. These are local pilot limits. Larger workloads need
separate sizing and recovery tests.

**What a pass means.** The declared records arrived with their cited bytes.
A producer could still omit the same item from both its output and its count.
Verify the source inventory before replacing a prior generation. Preserve
the last good result when counts are incomplete or unexpectedly empty.
Indexing, embeddings, access checks at query time and deletion decisions
belong to the receiving application. This command performs none of them.
