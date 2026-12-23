# Preview a saved-program delivery on the sender

Use this read-only preview to plan a receiver's component selection.
Run from a trusted checkout with Python 3.12. It uses
the standard library and reads local files only. It leaves the current
[Make targets](../../Makefile), Compose services and CI checks in place.

## Choose the receiver's work

```bash
# File-only host with an existing saved export and a Git checkout
python3.12 -I scripts/delivery_plan.py --select saved-jobs source-search

# Also let this host read a saved program on a shared server
python3.12 -I scripts/delivery_plan.py --select saved-jobs source-search ghidra-reader --json
```

The first preview selects four file components and zero images. The second
adds one image component. **Combined media carries all five components,
including the reader image.** A file-only selection avoids installing the
image. It saves no transfer bytes on that medium. To reduce the transfer,
the sender would need to prepare and verify a separate, smaller delivery.
This command only previews the selection.

Use `--select source-search` for exact Git
alone with the inventory. Order and repeated selections do not change
the component set. No task is selected by default.

| Task ID | What the receiver would get | First useful check |
|---|---|---|
| `verify` | Inventory and checks included with every task | Compare the delivered files with a trusted inventory. |
| [`reporting`](reporting-component.md) | Revision 2 validator, samples, schemas and six wheels | Accept a valid report and reject an invalid one. |
| [`saved-jobs`](saved-job-components.md) | Revision 5 client, which adds reporting revision 2 | Import a saved export with its independent controls and reopen a citation without the reader. |
| [`source-search`](source-component.md) | Revision 7 Git search, submodules included, with literal, regex and multi-spelling modes, C field tracing, stdio agent server and example history. The server's SDK wheels are separate. | Search at two commits and check the cited line. No graph provider is needed. |
| [`ghidra-reader`](reader-component.md) | One reader image with profile, receipt, tools and sample | Load explicitly and check a local example offline. Verify shared server access separately. |

Choose a task alongside `verify`. The reader alone does not include saved
jobs. Export and import can run on separate hosts. Keep legacy local
batch analysis and custom scripts on their existing path. A Git text
match alone cannot tie a commit to a binary.

The inventory and reader default to revision 1 for illustration. Set
`--verify-version N` and, when selected, `--reader-version N` to the
intended positive catalog revisions (maximum 2147483647). These are
component revisions. Reader tool versions come from the
[release profile](../../catalog/versions/ghidra-reader.json).
Reusing a revision requires identical approved content. Follow
[component setup](component-setup.md) for integrity checks, updates and
rollback. Never use a preview as an installation catalog.

## Read the comparison

`--json` returns `status=ok`, `error=null` and a `result` with format
`spt.delivery-plan/1` and mode `preview`. Use the arrays for order.

* `requested` records explicit choices. `recipient.components` includes
  prerequisites with exact revision edges in `requires`. `verify` is a
  delivery rule independent of those edges. `recipient.images` lists
  selected image roles. `recipient.needs` lists host requirements to check.
* `combined_media` lists the full kit regardless of selection. Its setup
  examples require GNU coreutils and `jq` even on a host without an engine.
* `sender.inputs` lists the task guide first and key checkout files for
  each role. To prepare reporting, follow the
  [two-component recipe](saved-job-components.md#prepare-the-two-components).
  The saved client uses Python's SQLite module. It needs no FTS5 extension.
  `sender.image_recipes` is empty for file-only plans. For
  the reader follow the [isolated build procedure](ghidra-reader.md).
* `comparison` lists the 21 literal Make names and their direct Make
  prerequisites. It also lists the alternate recipes for Rocky Native, the
  reader, the [staged Python parent](offline-python-runtime.md) and the
  [browser image](../../images/frontend-browser/README.md).
  These have separate identities from the standard Make images.
  Building an image can need intermediate targets. Those targets do
  not become separate receiver selections.
* `comparison.release_evidence_tools` lists the image tools used by the
  [existing release script](../../scripts/collect-release-evidence.sh).
  `comparison.existing_checks` identifies existing CI and Make checks.
  `checks_to_run` adds receiver exercises for this preview. All existing
  checks retain their own scope. Never feed the preview into `IMAGES`.

The preview checks the baseline inventory and presence of key source
paths for each chosen task. It ignores `Makefile.local` and does not
execute Make, contact a service, probe the receiver, validate all source
contents, build or pack anything. It provides no proof that files are
available for transfer, trusted or usable. Measure actual bytes and
build times from a real delivery. Before use, verify the launcher and
catalog digests independently and check the starter instructions against
a trusted copy. Keep private inputs and credentials off the transfer.

## Resolve a blocked preview

Errors exit 2. With `--json`, `status=error` and `result=null`.
Read `error.code` and `error.message`.

| Code | Next step |
|---|---|
| `USAGE`, `SELECTION`, `UNSUPPORTED` | Check `--help`, choose a supported task and only set a reader revision with the reader. |
| `VERSION`, `DEPENDENCY` | Check revision bounds and bring the exact approved dependency set. |
| `MISSING_INPUT`, `READ_ERROR` | Restore the indicated source file or check read access and UTF-8 encoding. |
| `INVENTORY_DRIFT` | Review the literal Make declaration and targets, recipes, browser build or release evidence tools before updating the comparison. |

For tooling, `scripts.delivery_plan.pilot_ids()` gives the complete role
order. `pilot_versions()` accepts `verify_version` and `reader_version`
as keyword arguments. `plan(["saved-jobs"])` returns the preview result
directly. None of these functions writes an output file.
