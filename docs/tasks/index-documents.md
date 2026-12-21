# Build an index with the retired indexer image

The `rag-indexer` image, its `run-rag-indexer` command and its
`search-documents` command are retired. Use the `index` and `query`
commands of the `documents` file job instead. `index` needs the approved
chunk digest. `query` needs both the chunk and the index digest.

- To run them, see [build from approved chunks](file-documents.md#build-from-approved-chunks).
- For the old settings and the new flags, see
  [MIGRATING-1.0.md](../../MIGRATING-1.0.md).
