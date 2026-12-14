# Build an index and find a cited sentence

Follow the [receiving setup](offline-document-search.md#work-with-your-own-files)
and [produce chunks](ingest-documents.md) in the same Bash session.
To try the index alone with
[examples/index-documents/accepted/chunks.jsonl](../../examples/index-documents/accepted/chunks.jsonl),
run the following two lines **only if you skipped ingestion**.

```bash
incoming=$(mktemp -d "$work/input.XXXXXXXX")
cp examples/index-documents/accepted/chunks.jsonl "$incoming/"
```

## Build from an exact input

Use a stable `chunks.jsonl` file in a private directory. Verify its digest
against the ingest manifest or sender's record before use.

```bash
read -r digest _ < <(sha256sum "$incoming/chunks.jsonl")
echo "$digest"
index=$(mktemp -d "$work/index.XXXXXXXX")
"${run[@]}" -e "JOB_ID=index-${index##*/}" -e RAG_INPUT=/incoming/chunks.jsonl \
  -v "$incoming:/incoming:ro,Z" -v "$index:/artifacts:rw,Z" "$index_image"
saved="$index/results/rag-indexer/raw"
cat "$index/job-report.json" "$saved/rag-index-manifest.json"
```

The default command is `run-rag-indexer`. Its legacy default `RAG_INPUT` is
`/artifacts/results/intel-ingest/raw/chunks.jsonl`. The explicit mount above
keeps that input separate from this run's `ARTIFACTS_DIR` (default `/artifacts`).
Require exit zero, the selected job ID, `status=success`, a matching
`input_sha256` and one document for the supplied example. Here one document
means one indexed chunk.

## Search after the writer exits

Keep the selected digest with the index. No chunk or document mount is
needed for the following command.

```bash
search=("${run[@]}" -e ARTIFACTS_DIR=/tmp -v "$saved:/saved:ro,Z" "$index_image"
        search-documents --index /saved/rag-index.sqlite --chunks-sha256 "$digest")
"${search[@]}" --query cobalt
"${search[@]}" --query saffron
```

The first call must return `status=ok` with one record for
`/intel/releases/notes.md` at `issue-7`. Check the sentence and match its
`id` to the retained JSONL row, then check its `sha256` against that text.
The second call must return `status=empty` with `result.records=[]`.
Both exit zero and return a null `error`. A failed call exits nonzero with
`status=error`, null `result` and an `error` containing `code` and `message`.

`--query` takes a literal word or phrase up to 256 characters. SQLite FTS5
matches tokens within one chunk's text. A hit may miss a phrase spanning
two chunks. Results follow input order. `--limit` defaults to 10 and accepts
1 through 20. Pass `result.page.next_offset` to `--offset` until it is null.
Each page identifies the input digest, total hits and selected range.
The digest selects a particular chunk file, including its timestamps. Verify
the database itself through your trusted delivery process.

## Failure and migration

- Repeat the build with
  [examples/index-documents/rejected/chunks.jsonl](../../examples/index-documents/rejected/chunks.jsonl)
  in a **new** input directory. Its good first row is followed by an invalid
  record. Require nonzero exit and a failed report with zero documents.
  Inspect `logs/rag-indexer.log`. Check inputs for empty files, malformed
  rows, duplicate IDs or mismatched text hashes. Use UTF-8 JSONL.
- Each row needs nonblank strings for `id`, `dataset`, `source_path` and
  `text`. When supplied, `dataset_version` must be a nonblank string,
  `chunk_index` a positive integer and `sha256` the text digest. A legacy
  row lacking a version or ordinal returns null for that field.
- The four-column `docs` table remains available. For `REBUILD_REQUIRED`,
  rebuild an older database from the original chunk file to add the lookup
  metadata. For `WRONG_INPUT`, select the matching index and digest.
  A missing database causes a read error and is never created by a query.
- The builder now rejects missing or empty input. A parse failure leaves
  prior raw files intact. A reused job folder can contain old raw files
  alongside a fresh failure report. Always check the job and use separate
  directories. Each file is published separately. Never modify a database
  in use. After an interruption, use the last verified directory and rebuild
  in a new one.
