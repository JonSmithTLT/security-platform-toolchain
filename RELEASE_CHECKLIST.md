# Release Checklist: v0.1.2

Use this checklist on the connected build host before publishing release
assets. The release is considered publishable only after image, data, functional,
bundle, and restore validation pass.

## 1. Set Release Variables

```bash
export REGISTRY=registry.internal/security-platform
export TAG=0.1.2
export DATA_DIR=data-bundles/sources
# Optional, expensive full-advisory mode:
# export INCLUDE_GITHUB_ADVISORY_DB=1
```

Release builds should run from native WSL/Linux storage, not `/mnt/c`. From the
Windows worktree, sync a fast build copy first:

```bash
make native-worktree
cd ~/spt-native-worktree
```

Or run the connected-side release through the native worktree in one step:

```bash
make native-release-smoke REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR
```

The automated release driver can run this checklist end to end:

```bash
make doctor REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR
make release-smoke REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR
make comprehensive-smoke REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR
make container-structure-test REGISTRY=$REGISTRY TAG=$TAG
make release-evidence REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR
make platform-handoff-bundle REGISTRY=$REGISTRY TAG=$TAG
make data-bundle-sign TAG=$TAG
make release-summary TAG=$TAG
make offline-egress-audit REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR
make release-policy-check REGISTRY=$REGISTRY TAG=$TAG
```

It runs preflight checks, fetches data, runs smoke tests, exports bundles,
splits large tarballs, verifies checksums, records a release stage ledger under
`artifacts/release-ledger/$TAG/`, and writes:

`make comprehensive-smoke` is the post-build/post-release paranoia pass. It
validates shell syntax, data/image bundles, release upload asset size, offline
startup, container structure, curated pipeline playbooks, CVE index smoke,
wheelhouse smoke, functional smoke, and release policy, then writes
`artifacts/comprehensive-smoke/$TAG/comprehensive-smoke.md`. Set
`COMPREHENSIVE_RUN_FUNCTIONAL=0`, `RUN_WHEELHOUSE_SMOKE=0`, or `RUN_RESTORE=1`
to tune runtime and restore coverage.

Image builds run in parallel by default with `BUILD_JOBS=$(nproc)` when
available. Override with `BUILD_JOBS=<n>` when the build host needs a lower or
higher concurrency cap.

Data manifests use `DATA_MANIFEST_CHECKSUM_MODE=dataset` by default to avoid
rehashing every file in many-small-file datasets. Use `full` for release
evidence that needs per-file source checksums, or `metadata-only` for quick
iteration.

`make release-evidence` collects the self-scan dossier under
`artifacts/release-evidence/$TAG/`: image SBOMs, Grype scans, repo secret/OSV
scans, tool inventories, image sizes, checksums, and an artifact manifest.
Grype findings in an image (exit 10) are recorded as evidence; review
`images/spt-<image>/grype/job-report.json`. A Grype scan that did not run
(exit 20), for example with a database over 90 days old, fails. The database
comes from the fetched bundle in `GRYPE_DB_BUNDLE_DIR` (default
`$DATA_DIR/grype-db`), which must be there. The import needs about
4.3 GB of temporary space.
The secret scan reads a clean export of `HEAD` with `.github/ci/gitleaks.toml`.
Findings are recorded as evidence; review `repo/secrets/job-report.json` and
the redacted report before sign-off. A scan that did not complete fails.
The OSV scan reads the same export, with the OSV database in `OSV_DB_DIR`
(default `$DATA_DIR/osv`). It is skipped when that folder is
missing. It reads the lockfiles OSV Scanner finds by name (today
`.github/ci/requirements.txt` and `requirements/frontend/package-lock.json`)
and the pip-compile files `requirements/**/*.lock`, which pin the Python
packages built into the images. That includes `requirements/py312/` for the
wheelhouse and the wheel components. It skips
`examples/`, which holds test fixtures with old pins. Findings are recorded as
evidence; review `repo/osv-scanner/job-report.json`. A scan that did not
complete, or a failed export, fails, for example when the database lacks an
ecosystem the repository uses.
`make container-structure-test` validates built image labels, entrypoints,
non-root users, and expected environment shape before evidence collection.
`make platform-handoff-bundle` packages normalized findings, release evidence,
and bundle manifests into a versioned importer-facing contract under
`artifacts/platform-handoff/$TAG/`.
`make offline-egress-audit` re-runs offline functional smoke and scans emitted
logs for observable outbound-attempt indicators, writing JSON and markdown
evidence under `artifacts/offline-egress-audit/$TAG/`.
`make release-policy-check` validates required evidence files, failed evidence
events, and image-size ceilings. Override the size gate with `MAX_IMAGE_MIB=<n>`.

```text
offline-bundles/out/spt-release-$TAG.upload-assets.txt
offline-bundles/out/spt-release-$TAG.gh-upload.sh
```

Use the manual sections below when you need to rerun or debug individual
stages.

To resume from a later release stage without rerunning earlier expensive work:

```bash
make release-smoke REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR RESUME_FROM=functional-smoke
```

Supported resume aliases include `fetch`, `data-smoke`, `build`,
`verify-offline`, `functional-smoke`, `image-bundle`,
`data-bundle`, `data-verify`, `split`, `verify-split`, `verify-data`, and
`upload`.

The restore-side driver validates the generated assets from the consumer side:

```bash
make release-restore REGISTRY=$REGISTRY TAG=$TAG RUN_FUNCTIONAL=1
```

It verifies split parts, loads the image bundle, runs offline startup checks,
extracts the data bundle, runs data-bundle smoke, and optionally runs the full
functional smoke from the restored data directory.

## 2. Refresh Data Bundle Sources

```bash
make data-fetch TAG=$TAG DATA_DIR=$DATA_DIR
make data-bundle-smoke TAG=$TAG DATA_DIR=$DATA_DIR
```

Expected result:

- OSV offline DBs are present.
- GitHub Advisory Database is present only when
  `INCLUDE_GITHUB_ADVISORY_DB=1` or `make data-fetch-full` is used.
- The Grype database is present in `grype-db`. The functional smoke test and the
  release evidence need it, and it must be less than 90 days old.
- YARA, Semgrep, and CodeQL data are present.

## 3. Build And Validate Images

```bash
make build-all REGISTRY=$REGISTRY TAG=$TAG
make verify-offline REGISTRY=$REGISTRY TAG=$TAG
make functional-smoke REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR
```

Expected result:

- `verify-offline` starts every image with `--network none`.
- `functional-smoke` passes schema validation and fixture assertions.
- `functional-smoke` does not fuzz. AFL++ and libFuzzer are in `qa-native`, and
  the [QA qualification](docs/tasks/qa-rocky8.md) runs real campaigns with both.

## 4. Export Bundles

```bash
make bundle REGISTRY=$REGISTRY TAG=$TAG
make verify-bundle TAG=$TAG

make data-bundle TAG=$TAG DATA_DIR=$DATA_DIR
make data-verify TAG=$TAG
```

Expected outputs:

```text
offline-bundles/out/spt-bundle-$TAG.tar.gz
offline-bundles/out/spt-bundle-$TAG.tar.gz.sha256
offline-bundles/out/spt-bundle-$TAG.manifest.json
data-bundles/out/spt-data-bundle-$TAG.tar.gz
data-bundles/out/spt-data-bundle-$TAG.tar.gz.sha256
```

## 5. Split Large Release Assets

GitHub Release assets have a size limit. Split any tarball over the limit:

```bash
cd offline-bundles/out
split -b 1900M spt-bundle-$TAG.tar.gz spt-bundle-$TAG.tar.gz.part-
sha256sum spt-bundle-$TAG.tar.gz.part-* > spt-bundle-$TAG.parts.sha256
cd ../..
```

If the data bundle is over the release asset size limit:

```bash
cd data-bundles/out
split -b 1900M spt-data-bundle-$TAG.tar.gz spt-data-bundle-$TAG.tar.gz.part-
sha256sum spt-data-bundle-$TAG.tar.gz.part-* > spt-data-bundle-$TAG.parts.sha256
cd ../..
```

## 6. Restore Validation From Generated Artifacts

Preferred path:

```bash
make release-restore REGISTRY=$REGISTRY TAG=$TAG RUN_FUNCTIONAL=1
```

The manual equivalent is below for debugging.

Reassemble split parts if applicable:

```bash
cat offline-bundles/out/spt-bundle-$TAG.tar.gz.part-* > offline-bundles/out/spt-bundle-$TAG.tar.gz
sha256sum -c offline-bundles/out/spt-bundle-$TAG.tar.gz.sha256
```

Load the generated image bundle into Docker:

```bash
docker load -i offline-bundles/out/spt-bundle-$TAG.tar.gz
make verify-offline REGISTRY=$REGISTRY TAG=$TAG
```

Optionally run the functional smoke from the loaded images:

```bash
make functional-smoke REGISTRY=$REGISTRY TAG=$TAG DATA_DIR=$DATA_DIR
```

## 7. Publish Release Assets

Create or update the GitHub Release:

```bash
gh release create v$TAG \
  offline-bundles/out/spt-bundle-$TAG.tar.gz.part-* \
  offline-bundles/out/spt-bundle-$TAG.parts.sha256 \
  offline-bundles/out/spt-bundle-$TAG.tar.gz.sha256 \
  offline-bundles/out/spt-bundle-$TAG.manifest.json \
  data-bundles/out/spt-data-bundle-$TAG.tar.gz \
  data-bundles/out/spt-data-bundle-$TAG.tar.gz.sha256 \
  --title "SPT offline bundle $TAG" \
  --notes-file RELEASE_NOTES_0.1.2.md
```

Use the upload helper for create/update plus replacement uploads:

```bash
make release-upload TAG=$TAG
```

## 8. Final Sign-Off

Record the following in the release notes or release discussion:

- Image bundle checksum.
- Data bundle checksum.
- Functional smoke result.
- Restore validation result.
- Known limitations from `KNOWN_LIMITATIONS.md`.
- Whether the data bundle is full or sanitized.
