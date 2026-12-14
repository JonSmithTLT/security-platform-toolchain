# Find a sentence in transferred documents

Use `intel-ingest` to keep a portable chunk file and `rag-indexer` to build
a SQLite full-text index you can reopen offline. A search returns matching
chunks with their source and dataset version. This workflow does not use
embeddings, an answering model or a running service.

## Prepare a delivery

Bring both matching Linux images, [the qualification script](../../scripts/qualify_search.py),
[the input examples](../../examples/ingest-documents/),
[the index examples](../../examples/index-documents/) and the three guides
in this walkthrough. Preserve the relative paths. Transfer trusted image
IDs and checksums separately. Keep your working images and results until
the replacement passes. Older index images may lack `search-documents`.

When building, record the actual parent. [Make](../../Makefile) uses
`spt-python-runtime` for this pair. [Compose](../../docker-compose.yml)
and the Dockerfile defaults use `spt-base`. Rebuild `spt-base`, then
`spt-python-runtime` if used, then both document images from the same
revision. Older parents lack the new `emit-job-report --extra-string`
option required by ingestion. Compose omits the `/intel` input mount by
default. Supply the read-only bind shown in the ingestion guide.
Qualify the exact images you intend to use after transfer. The receiver
never downloads dependencies.

## Check the loaded images

Start in the delivery directory on Linux with Bash, Python 3.11 and either
rootless Podman or a local Docker daemon without UID remapping. Use your
ordinary account. Set the two references below to your verified local
images. Compare the displayed IDs with the sender's record before running
the check.

```bash
set -euo pipefail
engine=podman  # or docker
ingest_image=localhost/spt-intel-ingest:trial
index_image=localhost/spt-rag-indexer:trial
"$engine" image inspect --format '{{.Id}}' "$ingest_image" "$index_image"
```

```bash
work=$(mktemp -d)
echo "$work"
python3.11 scripts/qualify_search.py --engine "$engine" --output "$work/checks" \
  "$ingest_image" "$index_image"
cat "$work/checks/hit.json"
```

Require exit zero and the following verified match.

```text
Verified /intel/releases/notes.md (issue-7) | The cobalt ferry resumes service on Tuesday.
```

A second file has `cobalt` in its filename alone. Opening the saved index in a
new container must find only the text match. The script checks the ID, source,
version, ordinal, text and hashes against the original notes and chunk file.
Inspect `empty.json` for an absent term and `wrong-input.json` for a rejected
digest. Empty documents, missing chunks and a malformed final row must fail.
The latter attempt uses a **copy** of the completed index. Compare its failed
`retry/job-report.json` with `retained.json` showing the previous hit still
works. Run again with a new output directory.

The check also imports two readable documents, then makes one directory
unreadable to the container and repeats the import. The readable sibling
alone must never yield a successful job. Inspect `unreadable/job-report.json`
for failure and a zero chunk count. This disposable input uses a shared
SELinux label for the two runs. The script restores the directory permissions
after the test.

## Work with your own files

Keep the same shell. Use only dedicated, private copies under `$work` because
`:Z` may relabel mounted files on SELinux hosts. These commands keep networking
off and run as a non-root user. See [Linux file access](linux-container-access.md)
if a mount fails or you cannot reopen your reports.

```bash
identity=(--userns=keep-id:uid=1001,gid=1001)
if [[ "$engine" == docker ]]; then identity=(--user "$(id -u):$(id -g)"); fi
run=("$engine" run --rm --pull=never --network=none --read-only
     "${identity[@]}" --cap-drop=ALL --security-opt=no-new-privileges
     --tmpfs /tmp:rw,nosuid,nodev,noexec)
```

1. [Produce chunks](ingest-documents.md). Stop here for portable files.
2. [Build an index and run a query](index-documents.md). You can also start
   here with a retained chunk file. Keep the original documents and JSONL
   for tracing hits back to the input.
3. Verify a known sentence and a term you expect to be absent. Move your
   reader to the new completed directory only after both checks pass.
   To roll back, select the previous index and its original chunk digest.

The older [pipeline example](../../examples/pipelines/re-export-rag.yaml)
mounts an exporter folder at `/workspace`. Its index step lacks the required
chunk input. Use the explicit handoff in this walkthrough for text documents.
For a saved program, use the [saved listing reader](ghidra-export.md).
