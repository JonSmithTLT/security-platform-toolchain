# Export a text snapshot and reopen a citation

Use the `documents` component to copy a text collection into portable
chunks, build a local SQLite index or search a verified index. Each job
works offline. Export needs no index, model or service. Indexing and
querying require Python SQLite with FTS5. No container is required.

Use the verified file-job launcher and reporting environment from setup.
Keep its Bash array `jobs` for the examples below. When working in a
trusted checkout instead, from its root with the reporting environment
active, set `jobs=(python3.12 -I -B scripts/file_jobs.py)`. This example
uses Linux, Bash, GNU coreutils, `jq` and a private working directory.

## Export without a database

Use stable files. Write each attempt to a new directory outside the input.
The fixture puts a search word in one filename and another file's text.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "$work"
mkdir "$work/notes"
printf '%s\n' 'Harbor timetable.' > "$work/notes/cobalt.txt"
printf '%s\n' 'The cobalt ferry resumes service on Tuesday.' > "$work/notes/service.md"
JOB_ID=notes-001 "${jobs[@]}" export --input "$work/notes" \
  --dataset bulletins --version 001 --artifacts "$work/export"
chunks="$work/export/results/intel-ingest/raw/chunks.jsonl"
sha=$(jq -er 'select(.status=="success" and .chunk_count==2) | .chunks_sha256' \
  "$work/export/job-report.json")
printf '%s  %s\n' "$sha" "$chunks" | sha256sum --check -
```

Stop here to keep `chunks.jsonl`, its neighboring `ingest-manifest.json`
and the successful report. Send the approved digest separately when
transferring the chunks. This digest covers the entire file including
timestamps, so a fresh export can have a different digest. Preserve the
original source copy and path mapping.

A directory includes UTF-8 `.txt`, `.md`, `.json`, `.jsonl`, `.csv`, `.yml`
and `.yaml` files. A single explicit file is read as UTF-8 text. It treats
structured files as text. It cannot read scans, render PDFs or select
sections.

A directory scan leaves out every other type, such as `.pdf`, `.rst` and
`.html`, and files with no text in them. The job still succeeds when it
exported at least one file, so check what it left out before you rely on
a search that finds nothing:

- `result.warning` in the printed answer gives the number of files and
  their types. It is there only when a file was left out.
- `job-report.json` has `skipped_count`, `skipped_types` and the first 100
  `skipped_files`, each with its path and a `reason`: `unsupported_type` or
  `no_text`. `file_count` counts the files that were read.
- `ingest-manifest.json` lists all of them.

To include such a file, convert it to text first and export the result. Keep symlinks out of the input and its path. Invalid UTF-8 or
a collection without any usable text fails the job.

The original worker normalizes line endings, trims trailing whitespace on
each line and strips outer whitespace. It splits the result into up to
2,400 characters per chunk. The record's `sha256` covers its normalized
UTF-8 text. `source_path` and one-based `chunk_index` locate the chunk.
They do not supply byte offsets or a hash of the original document.
Moving a file can change the record ID. Dataset and version are explicit
string labels, including leading zeroes.

## Build from approved chunks

To start here, set `work` to a private directory, `chunks` to the selected
JSONL file and `sha` to its trusted digest. Run this step without the
original text directory if needed.

```bash
JOB_ID=search-001 "${jobs[@]}" index --input "${chunks:?}" \
  --chunks-sha256 "${sha:?}" --artifacts "${work:?}/index"
db="$work/index/results/rag-indexer/raw/rag-index.sqlite"
db_sha=$(jq -er --arg sha "$sha" \
  'select(.status=="success" and .input_sha256==$sha) | .index_sha256' \
  "$work/index/job-report.json")
printf '%s  %s\n' "$db_sha" "$db" | sha256sum --check -
```

Check `document_count` in the report and `rag-index-manifest.json`.
Each indexed chunk counts as one document. The example has two.
Keep both digests independently of the database. Every row needs
nonblank `id`, `dataset`, `source_path` and `text`. For older rows,
missing version or ordinal appears as null. Empty input, duplicate
IDs, malformed rows or a mismatched text hash fail the build.

## Query after disconnecting

In a new shell restore `jobs`, `db`, `db_sha` and `sha`. The immutable
database and two approved hashes suffice. A copied database can have
a different path. First verify this example's exact hit and miss.

```bash
search=("${jobs[@]}" query --index "${db:?}" --index-sha256 "${db_sha:?}" \
        --chunks-sha256 "${sha:?}")
"${search[@]}" --query cobalt | jq -e '
  .status=="ok" and .result.page.total==1 and .result.page.next_offset==null and
  (.result.records[0] | .dataset=="bulletins" and .dataset_version=="001" and
    (.source_path | endswith("/service.md")) and .chunk_index==1 and
    .text=="The cobalt ferry resumes service on Tuesday.")'
"${search[@]}" --query saffron | jq -e '.status=="empty" and .result.records==[]'
```

The query matches a literal word or phrase of up to 256 characters
within one chunk's text. It uses FTS5 tokenization. The filename alone
does not count. Inspect the record ID and text digest against the
retained export to verify a citation.

Use `--limit` 1 through 20 (default 10). `result.page.offset` is the
requested start. Count returned rows with `result.records | length`.
Pass only `result.page.next_offset` to `--offset`. Stop on null. Reject
a non-advancing cursor. Each query hashes the full database before
lookup, so include verification in timing large collections.

## Recover or continue on the previous path

- Export and index write `job-report.json`, a tool result and a log
  under the requested artifacts directory. Accept the raw pair only
  after a successful report and zero exit. Inspect `logs/intel-ingest.log`
  or `logs/rag-indexer.log` on worker failure. Use a fresh directory
  after failure or interruption.
- A failed query exits nonzero with `status=error`, null `result` and an
  error code and message. For `WRONG_INPUT` check the selected chunk
  digest. For `INDEX_MISMATCH` restore the approved database or rebuild
  from verified chunks. Never accept a changed database by recalculating
  its expected hash. For `FTS5_UNAVAILABLE` use a compatible interpreter
  or transfer the chunks to a prepared host.
- After an update, keep using the previous database and hash pair until
  a known hit and miss pass on the replacement. Roll back by selecting
  the previous pair and database. These jobs replace the retired
  `run-intel-ingest` and `run-rag-indexer` images and their
  `search-documents` command. See `MIGRATING-1.0.md` in the source checkout.
