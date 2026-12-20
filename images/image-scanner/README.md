# image-scanner

Runs Grype against a filesystem path, SBOM, or image reference. The image bakes
a Grype vulnerability database during connected build and disables DB updates at
runtime.

To check the build image for fixes every month, with a database carried
separately, follow [Check a build image for fixes offline](../../docs/tasks/vulnerability-check.md).
Run `grype` directly, as that guide does, when you need a pass or fail answer.

## What to know before relying on it

- **Database age.** By default Grype refuses a database built more than 120
  hours ago, and that includes the baked one. Five days after the build, the
  wrapper stops with `the vulnerability database was built ... (max allowed age
  is ...)`, exits 1 and writes no `job-report.json`. A missing database stops
  it the same way. Pass `-e GRYPE_DB_VALIDATE_AGE=false` and read the date with
  `grype db status` instead.
- **Your own database.** Import a database archive into a directory that you
  own and mount it read-only with `-e GRYPE_DB_CACHE_DIR`. The baked directory
  is read-only to the runtime user. The guide gives the commands.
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
