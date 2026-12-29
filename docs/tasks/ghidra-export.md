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

Keep `image` and the offline `local_run` array from
[the reader guide](ghidra-reader.md#check-the-image).
Use the [server walkthrough](ghidra-server.md) with the same engine
to set the `reader` array for authorized server access. Choose a known
program and current saved revision. Replace the sample selection below.
Use a new directory name for each import. The writable mount is a
private, single-writer staging area outside the server settings directory.

```bash
set -euo pipefail
results=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/results
mkdir -p "$results"
jobs=$(mktemp -d "$results/ghidra.XXXXXX")
"${reader[@]}" -v "$jobs:/artifacts:rw,Z" "$image" export \
  --repository Weather --path /products/v1/temperature --revision 4 \
  --output /artifacts/reading-001 > "$jobs/result.json"
cat "$jobs/result.json"
```

Check the exit status and the single JSON [answer](answers.md). On success `status`
is `ok` and `data` includes the manifest SHA-256, record count and part
count. Retain the approved manifest digest independently for transfers.
Only the new `reading-001` directory forms the snapshot. A failure returns
a nonzero status. Discard an incomplete attempt and keep the last verified
snapshot. After an interruption, inspect existing output before retrying.

Verify the files offline, without mounting settings or starting Java.

```bash
digest=$(python3.12 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["manifest_sha256"])' "$jobs/result.json")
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
for temporary copies. A larger program ends with `EXPORT_LIMIT`, before
any function is read if it has too many of them. The message names
`export-verbose`, which has no such limits. `INVALID_EXPORT` can also mean
that the finished snapshot would be larger than 256 MiB. `TARGET_EXISTS` requires a new output
name. `EXPORT_UNREADABLE` means that `verify-export` found no export there that it can read. `OUTPUT_UNWRITABLE` means the initial check for a writable output mount
failed before connecting. Confirm the host user's access and the container
UID mapping, then retry with a dedicated writable directory.
Use a direct child of `/artifacts` with a simple alphanumeric name
optionally containing dots, underscores or hyphens.

An automated caller owns schedules, authorization, retries, indexing
and the decision to replace the active snapshot. Use the verified
source, saved revision, producer version and profile for reuse. A fresh
job ID and timestamp can change the manifest digest across equivalent
reads. Check record content when comparing those runs.

## Search it

To search a program offline, make a [verbose export](ghidra-verbose-export.md)
instead. It has the functions of this listing and also their C code, strings and
types, and the [always-running search](program-search.md) indexes it by itself.
