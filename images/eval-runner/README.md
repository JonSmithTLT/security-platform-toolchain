# eval-runner

This folder holds a worker, `eval-runner.py`, that the `eval` command of the
`qa-checks` file job runs. The `eval-runner` image and its `run-eval-runner`
command are retired. There is no Dockerfile here, and Make and Compose no
longer build it.

- To run the job, see [the guide](../../docs/tasks/file-evaluation.md).
- For the old command and the new one, see [MIGRATING-1.0.md](../../MIGRATING-1.0.md).

Keep this folder. The [file job catalog](../../catalog/file-jobs.json) copies the
worker from this path.
