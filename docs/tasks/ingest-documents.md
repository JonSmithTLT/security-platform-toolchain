# Produce a portable chunk file

Start with the [receiving setup](offline-document-search.md#work-with-your-own-files)
in the same Bash session. Use the supplied
[examples/ingest-documents/accepted/releases/notes.md](../../examples/ingest-documents/accepted/releases/notes.md)
for the first run. Replace the example folder with a private, stable copy of
your documents later. Choose your own dataset name and version.

```bash
cp -R examples/ingest-documents/accepted "$work/documents"
ingest=$(mktemp -d "$work/ingest.XXXXXXXX")
"${run[@]}" -e "JOB_ID=ingest-${ingest##*/}" -e INTEL_INPUT=/intel \
  -e INTEL_DATASET=bulletins -e INTEL_VERSION=issue-7 \
  -v "$work/documents:/intel:ro,Z" -v "$ingest:/artifacts:rw,Z" "$ingest_image"
incoming="$ingest/results/intel-ingest/raw"
cat "$ingest/job-report.json" "$incoming/ingest-manifest.json"
sha256sum "$incoming/chunks.jsonl"
```

Require exit zero, a fresh job ID and `status=success`. The example has one
input file and one chunk. The printed SHA-256 must equal `chunks_sha256` in
the manifest. Look for `/intel/releases/notes.md`, `bulletins`, `issue-7` and
the expected sentence in `chunks.jsonl`. Keep the file and its receipt
together. Continue to [build the index](index-documents.md) with `$incoming`.

## What the records mean

The image runs `run-intel-ingest`. `ARTIFACTS_DIR` defaults to `/artifacts`.
`INTEL_INPUT` defaults to `/intel`. A directory scan includes UTF-8 files
ending in `.txt`, `.md`, `.json`, `.jsonl`, `.csv`, `.yml` and `.yaml`.
An explicitly selected file is read as UTF-8 text. Structured files are
treated as text. There is no PDF reader, OCR or archive unpacker.

Use a stable copy containing only regular files and directories. Keep it
unchanged throughout the run. The reader rejects symbolic links in the
selected path or anywhere in the tree, including broken links. Failure
to list a directory or read a selected file fails the whole job, even
when a sibling file is readable.

`INTEL_DATASET` defaults to `local` and `INTEL_VERSION` to `unknown`.
Use meaningful identifiers. The report, ingest manifest and chunks keep
these labels as strings, including leading zeroes in versions like `001`.

The chunker normalizes line endings, strips trailing whitespace per line
and trims the document. Each chunk covers up to 2,400 characters. A chunk's
`sha256` covers its UTF-8 text. A whole-file hash or a byte offset in the
original document cannot be inferred from it. `chunk_index` starts at one.
`source_path` is the mounted path. Keep the source copy and its mount mapping.

## Check a failure

Copy the folder containing
[examples/ingest-documents/rejected/empty.txt](../../examples/ingest-documents/rejected/empty.txt)
instead of the accepted folder and rerun with a fresh output and job ID.
Expect nonzero exit, `status=failure` and zero chunks. Check
`logs/intel-ingest.log`, the mount, supported suffixes, contents and encoding.
An aggregate count of files can include blank documents. Check the actual
chunk sources when coverage matters.

Earlier versions could report success with no chunks or replace bad bytes
during decoding. This version fails if there are no usable chunks or any
selected file cannot be read as UTF-8. Fix the source and retry in a fresh
directory. Preserve the previous output if it is still in use.
