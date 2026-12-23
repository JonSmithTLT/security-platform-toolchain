# schema-validator

This folder holds a worker, `schema-validator.py`, that the `report-directory`
file job, the saved jobs and the functional smoke use. The `schema-validator`
image and its `run-schema-validator` command are retired. There is no
Dockerfile here, and Make and Compose no longer build it.

- To check a report, a folder or a complete job, see
  [the guide](../../docs/tasks/file-validation.md).
- For the old command and the new one, see [MIGRATING-1.0.md](../../MIGRATING-1.0.md).

Keep this folder. The [file job catalog](../../catalog/file-jobs.json), the
[saved jobs](../../docs/tasks/saved-job-components.md) and the delivery scripts
copy the worker from this path.
