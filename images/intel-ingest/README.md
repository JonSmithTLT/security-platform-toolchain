# intel-ingest

Chunks offline intelligence sources into portable JSONL records for downstream
indexing. Records include dataset name, dataset version, source path, import
time, and content hash.

Start with [the receiving check](../../docs/tasks/offline-document-search.md)
and [produce a chunk file](../../docs/tasks/ingest-documents.md). Keep the
original documents and completed JSONL. An empty import, a symbolic link,
an unreadable directory or invalid UTF-8 in a selected file fails the job.
Rebuild the base and any intermediate parent before upgrading this image
so the shared report writer supports string labels.
