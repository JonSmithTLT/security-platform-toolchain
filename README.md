# security-platform-toolchain

Repeatable Docker toolchain for offline security analysis. Build the images on a
connected machine, export them as a bundle, then load and run them in an
air-gapped network without internet access. The repo provides pinned images,
wrappers, schemas, and examples so external tools emit
consistent artifacts for Jenkins, MCP workflows, and platform ingestion.

**Use an image** · [One page for each image](docs/images/README.md) starts it
with one command. The page for agent search follows.

**Try a task** · [Check a job report](docs/tasks/file-validation.md)
with a small example that needs Python and no image.
The [repository guide](docs/architecture/repository.md) explains how
to find a task, its runtime, inputs, results and acceptance checks.

## Start with what you received

For a component delivery on Linux x86-64, [verify the launcher and
catalog](docs/tasks/component-setup.md#first-visit) against the sender's
independent digests before running anything. Save the verified launcher
outside the delivery. For a combined image archive, use the original
bundle loader.

| What you have | Where to start | First useful check |
|---|---|---|
| Offline text, reports, local source or QA cases | [Choose file jobs](docs/tasks/file-jobs.md) | Convert reports, export and search text, compare paths or verify file contents without loading an image. |
| A complete job, local package list or file transfer | [Check a job](docs/tasks/file-validation.md), [look up name candidates](docs/tasks/file-candidates.md) or [verify an inventory](docs/tasks/file-inventory.md) | Verify a producer receipt, select a dated data snapshot or compare file paths, lengths and hashes offline. |
| The opt-in research kit and a trusted receipt | [Check the starter and select tasks](docs/tasks/research-delivery.md) | Verify the installed files, check a Git line or reopen a saved citation without the drive. Senders can [preview the selection](docs/tasks/delivery-plan.md) and [leave the reader image behind](docs/tasks/research-delivery.md#transfer-only-the-file-jobs). |
| `spt`, `catalog.json` and `parts/` | [Choose a task](docs/tasks/receiver-tasks.md) with `spt init` | Review required parts, sizes and paths. After approval, run the first check in the installed guide. |
| A previous installation | [Run `spt tasks` without the transfer drive](docs/tasks/receiver-tasks.md#come-back-without-the-transfer-drive) | Verify installed files and find the next check. [Compare a new delivery](docs/tasks/receiver-tasks.md#compare-a-later-delivery) to see missing parts and reusable prerequisites before updating. |
| A testing pack with `spt-pack.sh` | [Check and load it](docs/tasks/testing-pack.md) | Try a small job in every image without a network. The build, fuzzing and Ghidra images are in it. |
| A `make bundle` archive | [Load and verify the bundle](#load-and-verify-an-offline-bundle) | Check image startup. With matching source and staged data, run the [functional checks](#run-functional-smoke-tests). |
| A [build image](docs/tasks/native-ci.md), loaded or saved as `native.tar` | [List its packages](docs/tasks/package-list.md) and keep a list of the static libraries you link | [Check it for fixes offline](docs/tasks/vulnerability-check.md) every month, with the Grype database carried as a separate file. [Rebuild it from a local mirror](docs/tasks/offline-image-maintenance.md). |
| A Python build or library pack | [Build the search image offline](docs/tasks/offline-search-image.md) or [install one environment](docs/tasks/wheel-components.md) | Run the file jobs in the image, or identify known text or rank and tokenize passages. Add only the next domain you need. |
| A reporting wheel component | [Install six wheels](docs/tasks/reporting-component.md) | Validate two sample reports offline, including a well-formed report of a failed job. |
| A frontend build component | [Build now and add Chromium later](docs/tasks/frontend-components.md) | Pass two tests, then [check the saved UI](docs/tasks/receiver-tasks.md#use-the-selected-frontend) after a browser-only update. |
| A Git repository at a known commit | [Search exact lines](docs/tasks/source-search.md) or [give agents an always-running search server](docs/tasks/mcp-servers.md), or [one pinned session](docs/tasks/source-agent.md) | For C code, [trace a field or function](docs/tasks/source-trace.md) to its uses, conditions and callers, without a build. For other languages and for impact, SPT has [no call graph](KNOWN_LIMITATIONS.md#no-call-graph): search names with `search_source`, follow a function with `git log -L`, and compare two commits with the `diff` command of the [`source-diff`](docs/tasks/file-diff.md) file job. Keep the Git citations. |
| A reader component | [Load the reader](docs/tasks/reader-component.md) | Check the sample, [open a saved revision](docs/tasks/ghidra-server.md), [compare two programs](docs/tasks/ghidra-data.md) or [resume a listing](docs/tasks/ghidra-recovery.md). |
| A Ghidra program that you want to search | [Export it in full](docs/tasks/ghidra-verbose-export.md) into the folder of the [always-running search](docs/tasks/program-search.md) | Agents and dashboards then find its functions, strings, constants and types by keyword, together with your source and documents and the links between them, without Ghidra. |
| A saved Ghidra function export and its independent controls | [Install the client and six wheels](docs/tasks/saved-job-components.md) and [import the program](docs/tasks/program-import.md) | Reopen a citation locally. With an approved model, [resume a job](docs/tasks/program-job.md) and [measure retrieval](docs/tasks/program-relevance.md) before publishing. |
| An existing [verified export and keyword index](docs/tasks/ghidra-export.md) | [Run a scheduled delivery offline](docs/tasks/saved-program-jobs.md) | Replay the job without re-encoding unchanged inputs. |

Use [`spt tasks DELIVERY --sha256 HASH`](docs/tasks/receiver-tasks.md#compare-a-later-delivery)
with the trusted catalog digest to check the incoming layout and see
component sizes. Preview a selection to verify its contents. Run the
workload to check the result. An older launcher can still verify files
with `status` and accept IDs for `update`.
You can [update only the saved-jobs client](docs/tasks/saved-job-components.md#update-just-the-client)
and reuse the verified wheels. Component transfers are separate from
`make bundle`.

---

## Repository layout

```
security-platform-toolchain/
├── Makefile                    # build-all, lint, test, bundle, push
├── docker-compose.yml          # Compose build and service definitions
├── catalog/                    # explicit batch tasks and version records
│
├── common/                     # shared utilities (copied into every image)
│   ├── entrypoint.sh           # standard signal-safe entrypoint
│   ├── logging.sh              # structured log helpers (info/warn/error/debug)
│   ├── emit-job-report.py      # validates & writes job-report.json
│   └── artifact-layout.md      # on-disk artifact directory specification
│
├── schemas/                    # JSON Schema (draft-07)
│   ├── job-report.schema.json
│   ├── artifact-manifest.schema.json
│   └── tool-result.schema.json
│
├── images/                     # one sub-directory per tool image
│   ├── base/                   # recipe of the Rocky Linux 8 base of the Ghidra reader
│   ├── tools-base/             # Rocky Linux 8.10 base layer + shared scripts
│   ├── search/                 # search servers for agents, always running
│   ├── schema-validator/       # worker that checks reports, used by the validate file job (image retired)
│   ├── result-normalizers/     # worker for the convert file job (image retired)
│   ├── c-cpp-analysis/         # recipe of the Rocky Linux 8 native-rocky8 image
│   ├── harness-builder/        # harness templates (image retired)
│   ├── fuzzing/                # recipe of the Rocky Linux 8 qa-native image
│   ├── protocol-fuzzing/       # recipe of the Rocky Linux 8 qa-protocol image
│   ├── scanners/               # one image with the four checks below
│   ├── sbom/                   # run-sbom: Syft (CycloneDX / SPDX)
│   ├── osv-scanner/            # run-osv-scanner: OSV dependency scanning
│   ├── secrets/                # run-secrets: Gitleaks secret scanning
│   ├── image-scanner/          # run-image-scanner: Grype image/filesystem scanning
│   ├── intel-ingest/           # worker for the export file job (image retired)
│   ├── rag-indexer/            # workers for the index and query file jobs (image retired)
│   ├── diff-impact/            # worker for the diff file job (image retired)
│   ├── ghidra-mcp/             # recipe of the Rocky 8 Ghidra reader (old image retired)
│   └── eval-runner/            # worker for the eval file job (image retired)
│
├── mcp-servers/                # setup and Compose file for the always-running MCP servers
│
├── examples/
│   ├── jenkins/Jenkinsfile     # declarative pipeline
│   ├── cron/run-toolchain.sh   # nightly cron driver
│   ├── mcp/toolchain.mcp.json  # MCP tool-call manifest
│   ├── sample-multimodule-project/  # modelled C/C++ build: root image vs build mode
│   └── docker-compose/         # standalone compose example
│
└── offline-bundles/
    └── README.md               # air-gap bundle create/restore instructions
```

---

## Quick start

Release operators should start with:

- [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md)
- [`RELEASE_NOTES_0.1.2.md`](RELEASE_NOTES_0.1.2.md)
- [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md)
- [`SECURITY_NOTES.md`](SECURITY_NOTES.md)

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

### Build all images

> **Warning:** Do not use `latest` in Jenkins/platform jobs; pin tags or digests.

```bash
make build-all REGISTRY=registry.internal/security-platform TAG=0.1.0
```

### Run a single tool

```bash
docker run --rm \
  -e JOB_ID=dev-001 \
  -v $(pwd):/workspace:ro \
  -v $(pwd)/artifacts:/artifacts \
  registry.internal/security-platform/spt-scanners:0.1.0 run-sbom
```

### Run the full stack with docker-compose

```bash
WORKSPACE=/path/to/project docker-compose up
```

### Create an offline bundle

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

### Publish images to one registry namespace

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

### Load and verify an offline bundle

```bash
make load-bundle TAG=1.2.3
make verify-offline TAG=1.2.3
```

`verify-offline` runs `/bin/true` in each image with Docker networking disabled
(`--network none`). This checks image startup only.

### Run functional smoke tests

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

Each run replaces `artifacts/functional-smoke`. The [fixture guide](examples/functional-smoke/README.md)
explains how to inspect the original producer report, separate schema validation,
expected negative controls and the limits of each kind of check.

Smoke test levels:

| Target | Purpose |
|--------|---------|
| `make verify-offline` | Image-only startup check. Every image starts with Docker networking disabled. |
| `make functional-smoke` | Selected offline jobs with small fixtures and output checks. |
| `make data-bundle-smoke` | Full-data discovery check. Mounted/staged data bundle contains expected OSV and intel datasets. |
| `make offline-egress-audit` | Optional observable-egress audit. Re-runs offline functional smoke and scans generated logs for outbound attempt indicators, then writes audit evidence under `artifacts/offline-egress-audit/<TAG>/`. |

### Create an offline data bundle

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
indicators, or scanner fixtures. See [`SECURITY_NOTES.md`](SECURITY_NOTES.md)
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
[CycloneDX sample](examples/cve-index-smoke/bom.json).
The historical versions are query data. Do not install them. The smoke writes
`artifacts/cve-index-smoke/enrichment-candidate.json` with aliases, CVSS,
EPSS, KEV, affected ranges and source records for each candidate.

The smoke and the [`candidates` file job](docs/tasks/file-candidates.md)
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

`make tool-catalog` writes [documented tasks](docs/architecture/repository.md#find-the-task-list)
to `artifacts/tool-catalog/task-catalog.json` alongside the existing inferred
MCP/tool inventory. Only tasks with explicit definitions appear in that list.

`make candidate-correlations` derives soft cross-tool correlation suggestions
and emits per-tool `candidate-correlations.json` artifacts under
`artifacts/results/<tool>/normalized/`.

`make vulnerability-enrichments` reads normalized `tool-result.json` files,
looks up CVEs in the offline CVE index, and emits non-authoritative
`vulnerability-enrichments.json` context with CVSS, EPSS, KEV, CWE, and aliases.

The `candidates` file job reads a requirements file or a CycloneDX SBOM and a
[dated snapshot of the CVE index](docs/tasks/file-candidate-data.md). It writes
candidate matches under `results/dependency-review/` in its output folder. The
tool report counts candidates by advisory severity. These counts do not
establish which versions are affected.

### Run a thin local pipeline

`spt-pipeline` is a small local runner for repeatable container workflows. It
parses YAML, runs declared containers, passes artifact directories, checks
expected artifacts, validates declared JSON schemas, and emits
`pipeline-report.json`. It does not create canonical findings or write platform
state. File jobs do [dependency triage and release evidence
review](examples/pipelines/README.md) without an image engine.

```bash
make pipeline-validate PIPELINE_FILE=examples/pipelines/pipeline-smoke.yaml
make pipeline-dry-run PIPELINE_FILE=examples/pipelines/pipeline-smoke.yaml
make pipeline-run-sample
```

Pipeline steps use Docker with `--network none` by default. Any network-enabled
step must set an explicit reason in the YAML.

Current release notes:

- Images are built and smoke-tested offline.
- Checksums are included for full tarballs and split parts.
- Image bundle is roughly 10 GB and split into GitHub Release asset chunks.
- Data bundle is separate because advisory/intel content may trigger AV/DLP.
- Known AV-sensitive source: GitHub Advisory Database entries can include
  PoC/webshell/RCE strings and may be flagged by Defender or similar tooling.

For the current smoke release, see
[`RELEASE_NOTES_0.1.2.md`](RELEASE_NOTES_0.1.2.md) and
[`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md).

---

## Artifact layout

Every image writes its outputs to `$ARTIFACTS_DIR` following the structure
defined in [`common/artifact-layout.md`](common/artifact-layout.md).

---

## Schemas

The [shared schemas](schemas/) include these interfaces.

| Schema | Purpose |
|--------|---------|
| `job-report.schema.json` | Top-level run report |
| `artifact-manifest.schema.json` | File manifest with checksums |
| `tool-result.schema.json` | Normalised findings |
| `capability.schema.json` | Definition of an offline batch task |
| `spt-export.schema.json` | Draft evidence snapshot header and records |
| `ghidra-verbose-record.schema.json` | Experimental verbose Ghidra export records |
| `ghidra-global-access.schema.json` | Which functions use which fields of the globals, in a verbose Ghidra export |
| `ghidra-pointer-access.schema.json` | Which functions use which fields of the structs that a global points to, in a verbose Ghidra export |
| `ghidra-verbose-manifest.schema.json` | Experimental verbose Ghidra export manifest and checkpoint |

For text with traceable source bytes, [write and verify a sample export](docs/contributing/evidence-export.md).
The example uses a local folder and requires no running service.

---

## Planned image phases

The images have first-pass implementations so they can travel in the offline
bundle and run useful offline workflows. `scanners` is the next one to deepen.

File jobs replace the retired `result-normalizers`, `intel-ingest`,
`rag-indexer`, `diff-impact`, `eval-runner`, `schema-validator`,
`dependency-review` and `re-lightweight` images. The
[`qa-native` image](docs/tasks/qa-rocky8.md) replaces the retired
`fuzzing`, `crash-triage`, `replay-runner` and `corpus-tools` images, the
[`qa-protocol` image](docs/tasks/qa-rocky8.md#protocol-qa-qa-protocol) the
retired `protocol-fuzzing` image, the
[`native-rocky8` image](docs/tasks/native-ci.md) the retired `c-cpp-analysis`,
`coverage-tools` and `harness-builder` images, and the
[`ghidra-reader` image](docs/tasks/ghidra-reader.md) the retired
`ghidra-base`, `ghidra-exporter` and `ghidra-mcp` images. The `semgrep`,
`yara`, `codeql` and `symbolic` images are retired with no replacement. See
[MIGRATING-1.0.md](MIGRATING-1.0.md).

For Ghidra work, follow the
[headless reader build and transfer guide](docs/tasks/ghidra-reader.md).
Then [browse and read a saved server program](docs/tasks/ghidra-server.md)
from the command line, or let an agent [research it](docs/tasks/ghidra-research.md)
through read-only MCP tools, with [saved data and structure
lookups](docs/tasks/ghidra-data.md).
For an unattended import, [export and verify a complete function listing](docs/tasks/ghidra-export.md).
The candidate is opt-in and leaves the standard bundle unchanged.

## Fuzzing And Triage Taxonomy

| Image | Responsibility |
|-------|----------------|
| [`native-rocky8`](docs/tasks/native-ci.md), `package-fixture` | Build, smoke, and package unit-test harnesses. |
| [`qa-native`](docs/tasks/qa-rocky8.md), `fuzz` | Run coverage-guided compiled/in-process harness fuzzing with AFL++ and libFuzzer. |
| [`qa-protocol`](docs/tasks/qa-rocky8.md#protocol-qa-qa-protocol), `run` and `replay` | Run boofuzz/network/session fuzzing and capture and replay failing protocol cases. |
| `qa-native`, `triage-log` | Explain, deduplicate, symbolize, classify, and reproduce crash evidence. |
| `qa-native`, `fixtures` | Minimize, merge, deduplicate and summarize corpora. |
| `qa-native`, `replay` | Replay known crashes/tests/regression cases and classify them as `not_reproduced` (did not crash this time), `still_repro`, or `environment_error`. |

`make build-all` does not build these images.

---

## Contributing

Follow the [documentation standard](docs/contributing/documentation.md) for every
page. Start with the [image runtime conventions](docs/contributing/image-runtime.md)
for user identity, input and output mounts, configuration, logs and state.
For an offline batch task using the shared base, follow these steps.

1. Add a new image directory under `images/<name>/`.
2. Include a `Dockerfile` that accepts `ARG BASE_IMAGE` and inherits
   `FROM ${BASE_IMAGE}`. Use [`tools-base`](images/tools-base/README.md).
3. Add a `run-<name>.sh` wrapper that sources `/usr/local/lib/spt/logging.sh`
   and calls `emit-job-report` at the end.
4. Ensure the wrapper can run with Docker `--network none`.
5. Update `Makefile`, `docker-compose.yml`, and add a `README.md` for the image.
6. [Document the task and test its examples](docs/architecture/repository.md#add-one-offline-batch-task).

---

## License

MIT — see [LICENSE](LICENSE).
