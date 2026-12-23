#!/usr/bin/env bash
# images/scanners/list-scanners.sh
# The image's default command: name the checks. Nothing was scanned, so exit 20, as the checks do.
cat >&2 << 'TEXT'
Name the check to run after the image:

  run-secrets         secrets in a folder and its git history
  run-osv-scanner     known vulnerabilities in lockfiles (mount the OSV data at /osv-db)
  run-image-scanner   known vulnerabilities in an image or folder (mount a Grype database at /grype-db)
  run-sbom            the list of packages in an image or folder

  import-grype-db     prepare a Grype database for run-image-scanner
TEXT
exit 20
