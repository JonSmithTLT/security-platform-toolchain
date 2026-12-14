# Read an offline functional smoke result

Use the [functional smoke target](../../README.md#run-functional-smoke-tests) on a disposable Linux runner with Bash, Python 3, Docker, the matching image set and the staged data directory. The [driver](run-functional-smoke.sh) creates its own fixtures. It replaces `artifacts/functional-smoke` at startup, including when the offline egress audit reruns it. Copy any evidence you need before the next run.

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
- The [checker](../../scripts/check_smoke_job.py) mounts the producer directory read-only, starts the validator in that directory and writes to a fresh `validation/<fixture>/` directory. Paths in the summary are relative to the producer. The producer report must match the original job ID, tool, expected status and manifest checksum. A reported nonzero exit code also fails the check.
- The checker compares every artifact with the manifest by path, size and digest. All producers except the legacy C/C++ and secrets wrappers must supply their tool result. The normalizer must supply both its aggregate and the converted Semgrep result. Zero validations, omitted checks, duplicate paths or schema errors fail the run. See the [job report guide](../../docs/tasks/validate-job-report.md) for a single-file example.
- Two negative controls require a producer status of `failure` and matching fixture evidence. The `secrets` job must identify the synthetic sample file. The `replay-runner` job must report the single expected fixture outcome. A command error cannot satisfy either check.
- Semgrep's original output stays in `semgrep/`. Its separate conversion job writes to `normalizers/`, including `normalizers/results/semgrep/tool-result.json`.

The [source checks](../../tests/test_smoke_job.py) run without a container daemon as part of [repository CI](../../docs/ci.md#reproduce-locally). For a focused check in the same environment, run `python -m pytest -q tests/test_smoke_job.py`. The full image run is separate. A pass covers only the assertions in the driver. For example, the coverage step checks output creation and the legacy Ghidra step checks metadata. Measured line counts and a saved server program need their own acceptance checks.
