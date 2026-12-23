# Read an offline functional smoke result

Use the [functional smoke target](../../README.md#run-functional-smoke-tests) on a disposable Linux runner with Bash, Python 3, Docker, the matching image set and the staged data directory. The [driver](run-functional-smoke.sh) creates its own fixtures. It replaces `artifacts/functional-smoke` at startup, including when the offline egress audit reruns it. Copy any evidence you need before the next run.

## Choose the validator

The default driver runs the `validate` [file job](../../docs/tasks/file-validation.md)
inside the `python-runtime` image. To run it on the host instead, set
`SPT_FILE_VALIDATOR_PYTHON` to the absolute Python
executable of a verified reporting environment (for example
`export SPT_FILE_VALIDATOR_PYTHON="$tools/env/bin/python"` after
[file setup](../../docs/tasks/file-jobs.md)). Use a trusted checkout.
Both run the same job. It checks the fixture coverage, the manifest and
the agreement between inline and separate results. It rejects links and
incomplete or changing input. A failed check stops the driver. Unset the
variable to return to the image. The other driver steps still require Docker. The standalone
`validate --smoke` command covers the validation step only.

## Inspect one result

After a run reaches the evaluation step, use these paths from the repository root.

```bash
out=artifacts/functional-smoke
cat "$out/eval-runner/job-report.json"
cat "$out/eval-runner/results/eval-runner/raw/eval-results.json"
cat "$out/validation/eval-runner/job-report.json"
cat "$out/validation/eval-runner/results/schema-validator/raw/validation-summary.json"
```

The first report must name `functional-eval-runner`, report `success` and show one passing case. The raw output must identify the expected file and case. The second report belongs to `functional-eval-runner-validator`. Its summary must show successful checks for the job report, manifest and tool result. A failed evaluation can produce a perfectly valid report. That evaluation still fails smoke.

## Interpret the checks

- A nonzero producer or validator command stops the run. Inspect the last job's logs. A command that stops early may leave incomplete artifacts.
- The `image-scanner` job must exit 10: the fixture's `requirements.txt` pins `requests` 2.31.0, which has known advisories. It exits 20 when Grype does not scan, and the run stops with the job report's `reason`. The run imports the database from `grype-db` in the staged data directory into a temporary folder, which needs about 4.3 GB, and deletes it at the end. Without that folder the run stops at once. The scanner refuses a database over 90 days old, so fetch a new one with `make data-fetch-grype-db` first if yours is older. The run prints the database's build date and age from the job report, and stops if the report does not name them. After 35 days the report also has a `warning`. See the [image-scanner README](../../images/image-scanner/README.md#exit-codes).
- The default [checker](../../scripts/check_smoke_job.py) mounts the checkout and the producer directory read-only, runs the file job in `python-runtime` as the host user without a network, and writes to a fresh `validation/<fixture>/` directory. It then reads the producer's and the validator's files again itself. This second reading repeats the checks of identity, status, checksums, fixture evidence and coverage. It does not repeat the schema check: [image qualification](../../docs/ci.md#image-qualification) shows that the runtime image refuses an invalid report. Paths in the summary are relative to the producer. The producer report must match the original job ID, tool, expected status and manifest checksum. A reported nonzero exit code also fails the check. The `secrets`, `osv-scanner` and `image-scanner` jobs are the exception: each must report 10, its findings code.
- The checker compares every artifact with the manifest by path, size and digest. All producers except the legacy C/C++ and secrets wrappers must supply their tool result. The normalizer must supply both its aggregate and the converted Semgrep result. Zero validations, omitted checks, duplicate paths or schema errors fail the run. See [verify a saved job](../../docs/tasks/file-validation.md) for a single-file example.
- Four negative controls require a producer status of `failure` and matching fixture evidence. The `secrets` job must exit 10, and its redacted report must identify the synthetic sample file. The `osv-scanner` job must exit 10 offline, and its report must name the one advisory of its fixture database. The `image-scanner` job must exit 10 offline, its Grype report must have a match for `requests` 2.31.0, and `finding_count` must equal the number of matches. The `fuzz-libfuzzer` job must report one crash, and the saved input must start with `CRSH`, which is what the harness aborts on. A command error cannot satisfy any of these checks.
- Semgrep's original output stays in `semgrep/`. Its separate conversion job writes to `normalizers/`, including `normalizers/results/semgrep/tool-result.json`.
- Seven steps run [file jobs](../../docs/tasks/file-jobs.md) from the checkout inside the `python-runtime` image, as the host user: `convert` writes `normalizers/`, `export` writes `intel-ingest/`, `index` writes `rag-indexer/`, `diff` writes `diff-impact/`, `eval` writes `eval-runner/`, `inventory` writes `re-lightweight/` and `candidates` writes `dependency-review/`. Each file job writes its own manifest. The driver then makes the directory readable to later containers.
- The inventory step leaves out `--inspect`, because `python-runtime` has no `file` or `strings` command. The run does not check file types, descriptions or strings.

The [source checks](../../tests/test_smoke_job.py) run without a container daemon as part of [repository CI](../../docs/ci.md#reproduce-locally). For a focused check in the same environment, run `python -m pytest -q tests/test_smoke_job.py`. The full image run is separate. A pass covers only the assertions in the driver. For example, the coverage step checks output creation and the legacy Ghidra step checks metadata. Measured line counts and a saved server program need their own acceptance checks.
