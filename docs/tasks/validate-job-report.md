# Check an SPT job report before import

Use this task to check one `job-report.json` against the [job report schema](../../schemas/job-report.schema.json). The [valid sample](../../examples/validate-job-report/valid/job-report.json) records a **failed job** correctly. The [invalid sample](../../examples/validate-job-report/invalid/job-report.json) uses `finished`, which is outside the allowed statuses.

Run either example in Bash from the directory containing `examples/validate-job-report/`. Each run keeps the input separate and prints a fresh output directory.

## With a preloaded image

Use a non-root account on a Linux Docker host. Set `IMAGE` to the exact local image reference if it differs from the Make default below. The command disables pulls and networking. It runs as your host UID and GID so you can read the results. With user namespace mapping, choose an identity that can read the input and write to the output mount. The [base image](../../images/base/Dockerfile) defaults to `spt` (1001:1001).

```bash
(
  set -eu
  image=${IMAGE:-registry.internal/security-platform/spt-schema-validator:latest}
  for sample in valid invalid; do
    input="$PWD/examples/validate-job-report/$sample"
    test -r "$input/job-report.json"
    out=$(mktemp -d)
    printf '%s output in %s\n' "$sample" "$out"
    docker run --rm --pull=never --network none --user "$(id -u):$(id -g)" \
      -v "$input:/incoming:ro" -v "$out:/artifacts:rw" \
      -e JOB_ID="check-$sample" -e VALIDATE_TARGET=/incoming/job-report.json \
      "$image"
    cat "$out/job-report.json"
  done
)
```

The output `job-report.json` describes the **validator**. Its `job_id` must be `check-valid` or `check-invalid` for the corresponding run. The [wrapper](../../images/schema-validator/run-schema-validator.sh) records validation failures in this report and can exit zero in either case. Treat a container error or missing report as an incomplete check.

## With the Python source

Use the source tree with Python 3.11 and `jsonschema` already installed. The [Python command](../../images/schema-validator/schema-validator.py) writes the detailed summary and tool result directly.

```bash
(
  set -eu
  for sample in valid invalid; do
    out=$(mktemp -d)
    code=0
    python3 images/schema-validator/schema-validator.py \
      --target "examples/validate-job-report/$sample/job-report.json" \
      --schemas-dir schemas --summary-out "$out/validation-summary.json" \
      --tool-result-out "$out/tool-result.json" || code=$?
    printf '%s exit %s, output in %s\n' "$sample" "$code" "$out"
    cat "$out/validation-summary.json"
  done
)
```

## Decide whether to accept the report

| Input | Python exit | Validator job status in image | `validated_count` | `error_count` |
|---|---:|---|---:|---:|
| `valid/job-report.json` | 0 | `success` | 1 | 0 |
| `invalid/job-report.json` | 1 | `failure` | 1 | 1 |

For the image, look under the printed directory in `results/schema-validator/`. Open `raw/validation-summary.json` for the path, schema and errors. Use `tool-result.json` for machine-readable findings. The invalid example should identify `job-report.schema.json` and mention `finished`. The wrapper also writes `logs/schema-validator.log`.

For your own report, run the command **once** outside the sample loop. With Docker, set `input` to the absolute directory holding the report, create a fresh `out` directory and replace `check-$sample` with a unique `JOB_ID`. With Python, set `--target` to the full file path and use fresh output paths. Keep the exact filename `job-report.json`.

Require one validation for the intended file and zero errors before accepting its structure. Check the original job's `status` separately before acting on its results.

- **Zero files checked** means the run proves nothing. A missing path, unknown filename or empty directory can produce zero errors. Check the mount and target, then rerun.
- **Invalid status** means the producer should report the actual outcome as `success`, `failure` or `error`. Regenerate the report and validate it in a fresh output directory.
- **Permission denied** means the running account needs read access to the input and write access to its own output. Check the container user mapping and host mount policy.

[Source acceptance test](../../tests/test_schema_validator_example.py) covers both Python examples. Verify the image separately after transfer.
