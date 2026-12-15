# Where a task lives

Choose an outcome first. A **task** describes what to run, the evidence it
produces and how to judge the result. An **image** packages the runtime. One
image can support several tasks. A shared build layer may have none.

Start with [checking a job report](../tasks/validate-job-report.md). The guide
shows a correct report of a failed job and a report with an invalid status. The
examples exercise the source implementation. An image needs a separate
post-transfer check before use.

## Sources of truth

| Question | Source |
|---|---|
| Which offline batch tasks have a machine-readable contract? | [Task definitions](../../catalog/capabilities/) using the [batch task schema](../../schemas/capability.schema.json) |
| Which guide fits my delivery or session? | [Start with what you received](../../README.md#start-with-what-you-received) covers image archives, component deliveries, interactive readers and local application jobs |
| How do I select files and their prerequisites? | [Component setup](../tasks/component-setup.md) and the [launcher](../../scripts/spt) read a delivery catalog. Activation selects verified files. Loading and testing a runtime are separate steps. |
| Where do I see commands, expected results and recovery steps? | [Task guides](../tasks/) and [sample input](../../examples/) |
| Which versions should move together? | [Version records](../../catalog/versions/) and [release input checks](../contributing/version-inputs.md) for the families covered |
| What builds and starts the image? | [Make](../../Makefile), [Compose](../../docker-compose.yml) and the Dockerfile and wrapper under [images](../../images/) |
| Which behavior is shared? | [Runtime conventions](../contributing/image-runtime.md), [common helpers](../../common/) and [artifact schemas](../../schemas/) |
| How can another tool reuse and cite records? | [Draft evidence export](../contributing/evidence-export.md) with a writer and offline verifier |
| What proves it? | [CI checks](../ci.md), [tests](../../tests/) and the documented checks on the delivered image |

Keep existing wrapper paths and Make targets while adding task definitions.
A change to a command, version, default, file format or persistent directory
needs its associated check and guide in the same review. For a breaking
change include the old and new invocation, data compatibility, migration
and rollback steps. Record a rename separately from retiring an image.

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

Paths in task definitions are relative to the repository, except for absolute
container paths. Generating the catalog does not copy examples, load images
or change the bundle contents. Keep the matching source snapshot available
offline to use the linked guides and fixtures.

## Add one offline batch task

1. Pick an ID for the **outcome**. Copy the
   [example definition](../../catalog/capabilities/validate-job-report.json)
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
