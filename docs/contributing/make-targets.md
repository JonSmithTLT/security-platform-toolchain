# Bundle, data and check commands

**Bottom line:** `make` commands for people who maintain SPT: vulnerability data,
bundles, a release and its checks. To use SPT, you need only the commands that
[its pages](../images/README.md) name. To move it
to a machine without internet, use [the testing pack](../tasks/testing-pack.md),
which has every image.

The image commands here (`build-all`, `bundle`, `push-registry`, `pull-bundle`,
`functional-smoke` and the release commands) come from version 0.1.x. They
handle only the images in the Makefile's `IMAGES` list: tools-base,
frontend-node-toolchain, search and scanners. They are due to be retired.

Several commands on this page fail or give a wrong result, `make data-fetch`
and `make release-smoke` among them. Before you use one, look it up in
[the list of what needs a fix](../../FUTURE_WORK.md#release-and-data-commands-that-need-a-fix).

## Release drivers

Read these first: [the checklist](../../RELEASE_CHECKLIST.md),
[the notes of 0.1.2](../../RELEASE_NOTES_0.1.2.md),
[the known limitations](../../KNOWN_LIMITATIONS.md) and
[the security notes](../../SECURITY_NOTES.md).

The connected-side release driver is:

```bash
make native-release-smoke REGISTRY=registry.internal/security-platform TAG=0.1.2 DATA_DIR=data-bundles/sources
```

It runs the smoke checklist, creates image/data bundles, splits large tarballs,
verifies checksums, and writes upload helper files under `offline-bundles/out/`.

After a build or release, run the broader health check when you want a single
report that covers generated assets, offline execution, wheelhouse integrity,
pipeline playbooks, and release policy:

```bash
make comprehensive-smoke REGISTRY=registry.internal/security-platform TAG=0.1.2 DATA_DIR=data-bundles/sources
```

The restore-side validation driver is:

```bash
make release-restore REGISTRY=registry.internal/security-platform TAG=0.1.2 RUN_FUNCTIONAL=1
```

It verifies split image/data assets, reassembles bundles, loads images, runs
offline startup checks, extracts the data bundle, and optionally reruns the full
functional smoke from the restored artifacts.

## Build all images

> **Warning:** Do not use `latest` in Jenkins/platform jobs; pin tags or digests.

```bash
make build-all REGISTRY=registry.internal/security-platform TAG=0.1.0
```

## Compose

The checks in [docker-compose.yml](../../docker-compose.yml) don't work with a fresh
checkout: they stop with `Cannot write to ARTIFACTS_DIR`, and `osv-scanner` and
`image-scanner` don't look at `WORKSPACE`. Run them
[as the image page says](../images/scanners.md#use-it-on-your-own-work).

## Create an offline bundle

```bash
make bundle TAG=1.2.3
# -> offline-bundles/out/spt-bundle-1.2.3.tar.gz
```

After a bundle exists, cache its tarball, checksum, manifest, and split parts
by the tarball SHA-256 so another release run can restore the exact artifacts:

```bash
make image-bundle-cache-store TAG=1.2.3
make image-bundle-cache-restore TAG=1.2.3 IMAGE_BUNDLE_DIGEST=sha256:<digest>
```

## Publish images to one registry namespace

If the Git repo is too large to carry image tarballs, push the separate images
to one registry namespace:

```bash
make push-registry \
  REGISTRY=registry.internal/security-platform \
  TARGET_REGISTRY=docker.io/<namespace> \
  TAG=1.2.3
```

Another connected machine can pull that namespace and recreate one offline
bundle:

```bash
make pull-bundle \
  SOURCE_REGISTRY=docker.io/<namespace> \
  TAG=1.2.3
```

## Load and verify an offline bundle

```bash
make load-bundle TAG=1.2.3
make verify-offline TAG=1.2.3
```

`verify-offline` runs `/bin/true` in each image with Docker networking disabled
(`--network none`). This checks image startup only.

## Run functional smoke tests

```bash
make functional-smoke \
  REGISTRY=registry.internal/security-platform \
  TAG=1.2.3 \
  DATA_DIR=data-bundles/sources

make offline-egress-audit \
  REGISTRY=registry.internal/security-platform \
  TAG=1.2.3 \
  DATA_DIR=data-bundles/sources
```

Each run replaces `artifacts/functional-smoke`. The [fixture guide](../../examples/functional-smoke/README.md)
explains how to inspect the original producer report, separate schema validation,
expected negative controls and the limits of each kind of check.

Smoke test levels:

| Target | Purpose |
|--------|---------|
| `make verify-offline` | Image-only startup check. Every image starts with Docker networking disabled. |
| `make functional-smoke` | Selected offline jobs with small fixtures and output checks. |
| `make data-bundle-smoke` | Full-data discovery check. Mounted/staged data bundle contains expected OSV and intel datasets. |
| `make offline-egress-audit` | Optional observable-egress audit. Re-runs offline functional smoke and scans generated logs for outbound attempt indicators, then writes audit evidence under `artifacts/offline-egress-audit/<TAG>/`. |

## Create an offline data bundle

Stage vulnerability intelligence under `data-bundles/sources/`,
then bundle it separately from the Docker images:

```bash
make data-fetch TAG=2026-04-25
make data-bundle TAG=2026-04-25
make data-verify TAG=2026-04-25
make data-bundle-cache-store TAG=2026-04-25
make platform-handoff-bundle TAG=2026-04-25
make release-sboms-cache-store TAG=2026-04-25
make cve-index TAG=2026-04-25 DATA_DIR=data-bundles/sources
make cve-index-cache-store
make cve-index-smoke TAG=2026-04-25
make tool-catalog TAG=2026-04-25
make candidate-correlations
```

Use this for OSV databases, CWE, CAPEC, MITRE ATT&CK, CVE/NVD, CISA KEV,
EPSS, advisory databases, and vendor advisories.

`make data-bundle-cache-store` caches the data bundle tarball, checksum,
manifest, source checksums, and split parts by bundle SHA-256. Restore with
`make data-bundle-cache-restore DATA_BUNDLE_DIGEST=sha256:<digest>`.

Normal users can import and run the image bundle without importing the data
bundle. The data bundle is optional, but required for full offline
vulnerability, advisory, and intelligence coverage.

Full data bundles may trigger AV/DLP because upstream advisory sources
can contain PoC strings, exploit commands, webshell snippets, suspicious
indicators, or scanner fixtures. See [`SECURITY_NOTES.md`](../../SECURITY_NOTES.md)
before distributing the data bundle.

The generic archive produced by this repo is named
`spt-data-bundle-<TAG>.tar.gz`. The names below are optional release aliases if you
choose to publish explicit full/sanitized variants:

| Variant | Description |
|---------|-------------|
| `intel-data-full-<TAG>.tar.zst` | Upstream advisory/intel content as-is. Maximum coverage; may trigger AV/DLP. |
| `intel-data-sanitized-<TAG>.tar.zst` | Excludes or redacts PoC/exploit-heavy records. Reduced coverage. |

`make platform-handoff-bundle` creates a versioned importer-facing contract and
tarball under `artifacts/platform-handoff/`, packaging normalized findings,
candidate correlations (when present), release evidence, and bundle manifests
into one stable handoff layout.

`make release-sboms-cache-store` caches generated release SBOM evidence by tree
digest. Restore with
`make release-sboms-cache-restore RELEASE_SBOMS_DIGEST=sha256:<digest>`.

`make cve-index-smoke` queries the offline index with the
[CycloneDX sample](../../examples/cve-index-smoke/bom.json).
The historical versions are query data. Do not install them. The smoke writes
`artifacts/cve-index-smoke/enrichment-candidate.json` with aliases, CVSS,
EPSS, KEV, affected ranges and source records for each candidate.

The smoke and the [`candidates` file job](../tasks/file-candidates.md)
match package names only. A candidate can belong to another
ecosystem or fall outside an affected range. Check the ecosystem and version
before acting. Each raw candidate carries `match_status: candidate`,
`match_basis: package_name` and `version_evaluated: false`.

`make cve-index-cache-store` caches the generated SQLite index by SHA-256.
Restore with `make cve-index-cache-restore CVE_INDEX_DIGEST=sha256:<digest>`.

Cache maintenance targets are available for release hosts that accumulate
large artifacts over time:

```bash
make artifact-cache-list
make artifact-cache-size
make artifact-cache-verify
make artifact-cache-prune ARTIFACT_CACHE_PRUNE_DAYS=30 CONFIRM=yes
```

Large data fetchers also reuse the artifact cache. GitHub Advisory DB is keyed
by `GHSA_REPO_URL`/`GHSA_REF`, and OSV DB is keyed by `OSV_FETCH_MODE`,
`OSV_ECOSYSTEMS`, and `OSV_BUCKET_URL`. Set `FORCE_FETCH=1` to bypass cached
datasets.

Release publishing helpers:

```bash
make data-bundle-sign TAG=2026-04-25 GPG_KEY=<key-id>
make data-bundle-verify-signature TAG=2026-04-25
make release-summary TAG=2026-04-25
make release-upload TAG=2026-04-25
```

`release-upload` creates or updates `v<TAG>` and uploads assets from
`spt-release-<TAG>.upload-assets.txt` with `--clobber`.

BuildKit registry cache is opt-in for CI or multi-host release builders:

```bash
make registry-cache-build REGISTRY=registry.internal/security-platform TAG=2026-04-25
```

This switches builds to `docker buildx build --load` and uses per-image
`--cache-from/--cache-to type=registry` refs under
`REGISTRY_CACHE_REF_PREFIX`.

`make tool-catalog` writes [documented tasks](../architecture/repository.md#find-the-task-list)
to `artifacts/tool-catalog/task-catalog.json` alongside the existing inferred
MCP/tool inventory. Only tasks with explicit definitions appear in that list.

`make candidate-correlations` derives soft cross-tool correlation suggestions
and emits per-tool `candidate-correlations.json` artifacts under
`artifacts/results/<tool>/normalized/`.

`make vulnerability-enrichments` reads normalized `tool-result.json` files,
looks up CVEs in the offline CVE index, and emits non-authoritative
`vulnerability-enrichments.json` context with CVSS, EPSS, KEV, CWE, and aliases.

The `candidates` file job reads a requirements file or a CycloneDX SBOM and a
[dated snapshot of the CVE index](../tasks/file-candidate-data.md). It writes
candidate matches under `results/dependency-review/` in its output folder. The
tool report counts candidates by advisory severity. These counts do not
establish which versions are affected.

## Run a thin local pipeline

`spt-pipeline` is a small local runner for repeatable container workflows. It
parses YAML, runs declared containers, passes artifact directories, checks
expected artifacts, validates declared JSON schemas, and emits
`pipeline-report.json`. It does not create canonical findings or write platform
state. File jobs do [dependency triage and release evidence
review](../../examples/pipelines/README.md) without an image engine.

```bash
make pipeline-validate PIPELINE_FILE=examples/pipelines/pipeline-smoke.yaml
make pipeline-dry-run PIPELINE_FILE=examples/pipelines/pipeline-smoke.yaml
make pipeline-run-sample
```

Pipeline steps use Docker with `--network none` by default. Any network-enabled
step must set an explicit reason in the YAML.
