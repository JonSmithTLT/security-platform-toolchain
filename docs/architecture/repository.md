# Where a task lives

Choose an outcome first. A **task** describes what to run, the evidence it
produces and how to judge the result. An **image** packages the runtime. One
image can support several tasks. A shared build layer may have none.

Start with [checking a saved job](../tasks/file-validation.md). The guide checks
a correct report of a failed job, then a complete job, and shows that a changed
file fails. An image needs a separate post-transfer check before use.

## Sources of truth

| Question | Source |
|---|---|
| Which offline batch tasks have a machine-readable contract? | The [file job catalog](../../catalog/file-jobs.json). For an image task, a definition in `catalog/capabilities/` that follows the [batch task schema](../../schemas/capability.schema.json) |
| Which guide fits my delivery or session? | [Find the guide for what you have](../tasks/README.md) covers image archives, component deliveries, interactive readers and local application jobs |
| How do I select files and their prerequisites? | [Component setup](../tasks/component-setup.md) and the [launcher](../../scripts/spt) read a delivery catalog. Activation selects verified files. Loading and testing a runtime are separate steps. |
| Where do I see commands, expected results and recovery steps? | [Task guides](../tasks/) and [sample input](../../examples/) |
| Which versions should move together? | The [reader profile](../../catalog/versions/ghidra-reader.json) and [how to change it](../contributing/ghidra-reader.md) |
| What builds and starts the image? | [Make](../../Makefile), [Compose](../../docker-compose.yml) and the Dockerfile and wrapper under [images](../../images/) |
| Which behavior is shared? | [Runtime conventions](../contributing/image-runtime.md), [common helpers](../../common/) and [artifact schemas](../../schemas/) |
| How can another tool reuse and cite records? | [Draft evidence export](../contributing/evidence-export.md) with a writer and offline verifier |
| What proves it? | [CI checks](../ci.md), [tests](../../tests/) and the documented checks on the delivered image |

Keep existing wrapper paths and Make targets while adding task definitions.
A change to a command, version, default, file format or persistent directory
needs its associated check and guide in the same review. For a breaking
change include the old and new invocation, data compatibility, migration
and rollback steps. Record a rename separately from retiring an image.

## Reasons live in the pull request

Explain each change in its pull request description, under **Why** in the
[template](../../.github/pull_request_template.md): the bug or need behind it,
and how to tell it is still needed. Merge with a merge commit: it carries the
pull request title and description, so `git log` shows the reason on any
clone, offline too. A squash or rebase merge drops the description. Keep the
reason for a check or guard there, not only in a review comment.

Write the description from a file, for example `gh pr create --body-file
FILE`. In a PowerShell string, backtick escapes such as `` `f `` and `` `r ``
become control characters, which the hidden-text check rejects.

## Hidden text

Agents and reviewers read this repository's text. Hidden Unicode can show a
reviewer one thing and give a model or a compiler another. The
[check](../../scripts/check_agent_text.py) fails on:

- bidi controls: U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F and U+061C;
- zero-width characters: U+200B to U+200D, U+2060 and U+FEFF, including a byte order mark;
- other invisible characters: the soft hyphen U+00AD, the Hangul fillers
  U+115F, U+1160 and U+3164, U+180E, U+2061 to U+2064, U+206A to U+206F and
  U+FFF9 to U+FFFB;
- tag characters: U+E0000 to U+E007F;
- control characters, except tab, LF and a CR that ends a line.

It checks every tracked path name and every tracked file except symlinks and
submodules. Files must be UTF-8. A file that is not fails with a hint: if it
is binary, mark it `binary` or `-text` in `.gitattributes`. For such a path
the check still reads the content when it is UTF-8, and skips it only when
it is not. Each skipped path is printed, so a skip is never silent. One
invalid byte makes a file count as binary, so review new `binary` and
`-text` lines in `.gitattributes`.

No tracked file needs an exception, so files have no allowlist. That includes
emoji joined with U+200D. Write plain emoji or words instead.

CI also checks the pull request's commit messages, title and description.
They have one exception: U+200B directly after `@`. Dependabot writes it into
the release notes it quotes, so that the mentions there notify no one, and
the merge commit keeps that text. U+200B anywhere else still fails, and so
does `@` followed by U+200B in a tracked file.

Editing the title or description does not start a new run, and a re-run
sees the old text. After fixing them, push again or close and reopen the
pull request. The push run on `main` checks the merge commit as well.

Run `python3 scripts/check_agent_text.py` from the repository root. Run
`python3 scripts/check_agent_text.py --commits origin/main..HEAD` for your
commit messages, and `--pr-text FILE` for a title and description you wrote
to FILE. Findings name the code point, never the character. Tests make
planted characters with `chr()`, so no hidden character is stored in the
repository.

## Find the task list

From the repository root, run `make tool-catalog` with the same `REGISTRY`
and `TAG` as the transferred images. The [generator](../../scripts/generate-tool-catalog.py)
uses source files and requires no running images. Under `artifacts/tool-catalog/`
it writes these views.

- `task-catalog.json` contains explicit `tasks`. Look up each task's `runtime`
  in `images` to obtain the selected image reference. `images_without_tasks`
  lists the remaining Dockerfile directories. An entry there makes no claim
  about usefulness or delivery.
- `tool-catalog.md` opens with the documented tasks and then lists image hints.
- `tool-catalog.json` preserves the existing inferred inventory. Its generic
  examples and mount hints can miss command-specific inputs. Prefer the task
  definition and guide for an actual run.

No image has a definition now, so `tasks` is empty. The
[file jobs](../tasks/file-jobs.md) have their own
[catalog](../../catalog/file-jobs.json).

Paths in task definitions are relative to the repository, except for absolute
container paths. Generating the catalog does not copy examples, load images
or change the bundle contents. Keep the matching source snapshot available
offline to use the linked guides and fixtures.

## Add one offline batch task

1. Pick an ID for the **outcome**. Copy the
   [sample definition](../../tests/fixtures/task-definition.json)
   to `catalog/capabilities/<id>.json`. Set the maintainer role, runtime
   directory name and command as an argument array. Never execute catalog
   fields as shell code.
2. Declare inputs, writable output directories, any dedicated state mounts and
   the non-sensitive settings the example needs. The caller supplies a fresh
   `JOB_ID` on each run in addition to these settings. Use the paths from the
   wrapper. Identify output schemas and the checks that establish success.
   This first schema covers batch commands with networking disabled.
3. Write `docs/tasks/<id>.md`. Give one reproducible command, prerequisites,
   the expected result, a plausible failure, and how to recover. Put small
   redistributable examples under `examples/<id>/`. Provide distinct accepted
   and rejected inputs. Document how to detect a run that checked nothing.
4. Point `test` at a test that runs the example and checks its content. Run
   `python -m pytest -q tests/test_task_catalog.py tests/test_schema_validator_example.py`
   with the [CI dependencies](../ci.md) and add your new test to the command.
   Inspect the generated catalog and verify the actual image separately.

Use JSON here so the generator can read the definitions with the Python
standard library. CI validates the schema and links. A task definition alone
cannot certify a release or advertise an MCP endpoint.

## Folders

```
security-platform-toolchain/
├── Makefile                    # build-all, lint, test, bundle, push
├── docker-compose.yml          # Compose build and service definitions
├── catalog/                    # explicit batch tasks and version records
│
├── commands/                   # the programs in the images, and the file jobs
├── scripts/                    # build, pack, release and check scripts, and the spt launcher
├── tests/                      # tests that need no image
├── requirements/               # pinned Python and npm packages
├── data-bundles/               # scripts that fetch vulnerability data
│
├── common/                     # shared utilities, copied into tools-base; the others take what they need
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
│   ├── frontend-node-toolchain/  # Node 22 and the packages for web apps
│   ├── frontend-browser/       # Chromium and Firefox for Playwright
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
├── docs/                       # images/ has a page for each image, tasks/ the guides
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

## Schemas and results

The scanners, the fuzzing images and the file jobs write their results in
[one layout](../../common/artifact-layout.md). The [shared schemas](../../schemas/) include these interfaces.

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

For text with traceable source bytes, [write and verify a sample export](../contributing/evidence-export.md).
The example uses a local folder and requires no running service.
