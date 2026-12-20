# image-scanner

Runs Grype against a filesystem path, SBOM, or image reference. The image bakes
a Grype vulnerability database during connected build and disables DB updates at
runtime.

To check the build image for fixes every month, with a database carried
separately, follow [Check a build image for fixes offline](../../docs/tasks/vulnerability-check.md).
Run `grype` directly, as that guide does, when you need a pass or fail answer.

## Exit codes

| Code | Job report `status` | Meaning |
|------|---------------------|---------|
| `0` | `success` | Scanned. Matches, if any, are counted in `finding_count`. |
| `0` | `failure` | Scanned, and a `GRYPE_FAIL_ON_SEVERITY` threshold was met. |
| `20` | `error` | Did not scan. `reason` says why. |

The image gives 20 when Grype fails, for example because its database is too
old or missing or the target cannot be read, and when `raw/grype.json` is
missing, empty or not a Grype report. `reason` starts with the problem and
quotes Grype's own error, cut to 300 characters. The full output is in
`logs/image-scanner.log`. On 20 there is no `finding_count` and no
`raw/grype.json`, and `tool-result.json` has `"status": "error"` and the same
`reason`.

Treat any other non-zero code, such as Docker's 125, as "did not scan".

This is a change for the failure case only. Before, a failed Grype run usually
left an empty report, and the wrapper exited 1 with an invalid
`tool-result.json` and no `job-report.json`. A failed run that left no report
exited 0 with `"status": "failure"` and `finding_count` 0. A completed scan
exits 0 with the same job report as before.

## What to know before relying on it

- **Database age.** By default Grype refuses a database built more than 120
  hours ago, and that includes the baked one. Five days after the build, the
  wrapper exits 20, and `reason` quotes `the vulnerability database was built
  ... (max allowed age is ...)`. A missing database also gives 20. Rebuild the
  image, or pass a fresh database as the next point says. To use an older
  database on purpose, pass `-e GRYPE_DB_VALIDATE_AGE=false` and read the date
  with `grype db status`.
- **Your own database.** Import a database archive into a directory that you
  own and mount it read-only with `-e GRYPE_DB_CACHE_DIR`. The baked directory
  is read-only to the runtime user.
  [Import it on the offline side](../../docs/tasks/vulnerability-check.md#import-it-on-the-offline-side)
  gives the commands.
- **The wrapper is not a gate.** `run-image-scanner` exits 0 with findings and
  reports `"status": "success"`. It counts every match as `high`, whatever
  Grype's own rating, and leaves `findings` empty. The full result is in
  `results/image-scanner/raw/grype.json`.
- **Static libraries are not seen.** A library linked into your own files has
  no package record, and Grype prints `No vulnerabilities found`. Check a
  [hand-kept list](../../docs/tasks/package-list.md#keep-a-list-of-the-static-libraries)
  of the libraries instead.
- **Package lists.** An SBOM target works, but use Syft's JSON or an RPM package
  URL list. A CycloneDX list reports fixes that the image already has.
