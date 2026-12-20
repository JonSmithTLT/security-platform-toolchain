# rag-indexer

Creates a derived SQLite FTS5 search index from `intel-ingest` JSONL chunks.
The chunk file remains the source of truth. The default command builds
the index. Run `search-documents` in a new container to query it read-only.

See the [receiving check](../../docs/tasks/offline-document-search.md)
and [build, query and recovery guide](../../docs/tasks/index-documents.md).
Rebuild older indexes from their original chunks for the new query command.
