# diff-impact

This folder holds a worker, `diff-impact.py`, that the `diff` command of the
`source-diff` file job runs. The `diff-impact` image and its
`run-diff-impact` command are retired. There is no Dockerfile here, and Make
and Compose no longer build it.

- To run the job, see [the guide](../../docs/tasks/file-diff.md).
- For the old command and the new one, see [MIGRATING-1.0.md](../../MIGRATING-1.0.md).

Keep this folder. The [file job catalog](../../catalog/file-jobs.json) copies the
worker from this path.
