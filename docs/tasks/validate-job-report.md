# Check a job report with the retired validator image

The `schema-validator` image and its `run-schema-validator` command are
retired. Use the `report-directory` file job instead. It checks one report,
a folder of reports or a complete job, and writes the same
`results/schema-validator/raw/validation-summary.json` and
`results/schema-validator/tool-result.json`.

- To run it, see [verify a saved job](file-validation.md).
- For a valid and an invalid sample, see
  [examples/validate-job-report](../../examples/validate-job-report/).
- For the old settings and the new flags, see
  [MIGRATING-1.0.md](../../MIGRATING-1.0.md).
