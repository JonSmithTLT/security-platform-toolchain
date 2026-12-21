# Export documents with the retired ingest image

The `intel-ingest` image and its `run-intel-ingest` command are retired.
Use the `export` command of the `documents` file job instead. It writes
the same `results/intel-ingest/raw/chunks.jsonl` and
`ingest-manifest.json`, and reports the chunk digest.

- To run it, see [export a text snapshot](file-documents.md).
- For the old settings and the new flags, see
  [MIGRATING-1.0.md](../../MIGRATING-1.0.md).
