# rag-indexer

This folder holds two workers, `rag-indexer.py` and `search-documents.py`,
that the `index` and `query` commands of the `documents` file job run. The
`rag-indexer` image, its `run-rag-indexer` command and its
`search-documents` command are retired. There is no Dockerfile here, and
Make and Compose no longer build it.

- To run the job, see [the guide](../../docs/tasks/file-documents.md).
- For the old command and the new one, see [MIGRATING-1.0.md](../../MIGRATING-1.0.md).

Keep this folder. The [file job catalog](../../catalog/file-jobs.json) copies the
worker from this path.
