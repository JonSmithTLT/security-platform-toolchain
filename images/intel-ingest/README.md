# intel-ingest

This folder holds a worker, `intel-ingest.py`, that the `export` command of
the `documents` file job runs. The `intel-ingest` image and its
`run-intel-ingest` command are retired. There is no Dockerfile here, and
Make and Compose no longer build it.

- To run the job, see [the guide](../../docs/tasks/file-documents.md).
- For the old command and the new one, see [MIGRATING-1.0.md](../../MIGRATING-1.0.md).

Keep this folder. The [file job catalog](../../catalog/file-jobs.json) copies the
worker from this path.
