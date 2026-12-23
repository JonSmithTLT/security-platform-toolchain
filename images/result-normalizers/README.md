# result-normalizers

This folder holds a worker, `result-normalizers.py`, that the `convert`
command of the `report-convert` file job runs. The `result-normalizers`
image and its `run-result-normalizers` command are retired. There is no
Dockerfile here, and Make and Compose no longer build it.

- To run the job, see [the guide](../../docs/tasks/file-conversion.md).
- For the old command and the new one, see [MIGRATING-1.0.md](../../MIGRATING-1.0.md).

Keep this folder. The [file job catalog](../../catalog/file-jobs.json) copies the
worker from this path. The `qa-protocol` image also holds a copy, which writes its
SARIF file: rebuild that image after a change to the worker.

## Supported Inputs

| Format | Files |
|--------|-------|
| Semgrep JSON | `*/raw/semgrep.json` |
| SARIF / CodeQL SARIF | `*/raw/*.sarif` |
| Gitleaks JSON | `*/raw/gitleaks.json` |
| TruffleHog JSONL | `*/raw/trufflehog.jsonl` |
| OSV JSON | `*/raw/*osv*.json` |
| Sanitizer logs | `*/raw/*sanitizer*.log`, `*/raw/*sanitizer*.txt` |
| Valgrind XML/text | `*/raw/*valgrind*.xml`, `*/raw/*valgrind*.log`, `*/raw/*valgrind*.txt` |
| AFL crashes | `*/raw/afl-out/*/crashes/id*` |

SPT does not ship TruffleHog. Its JSONL is converted when you run it
elsewhere and save the output under a `raw/` folder.
