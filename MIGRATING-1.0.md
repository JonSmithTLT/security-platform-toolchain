# Moving from v0.1.2 to 1.0

This guide lists what changes for users of v0.1.2 on `main` so far:
scanner exit codes, TruffleHog's removal from `secrets`, five images
replaced by file jobs, GitNexus's removal with no replacement, Python 3.12
in the wheelhouse and `python-runtime` images, and the Ghidra reader's
changed results. A file job is a command that runs on ordinary files with
CPython 3.11 and the reporting wheels. It needs no container.

The guide grows as more changes land on `main`.

## Before you start

- Keep the v0.1.2 media, images and data until 1.0 passes your own
  checks. To roll back, go back to them.
- Never move or reuse an old tag for a 1.0 image. Give 1.0 new tags.
- Old images cannot read results written by 1.0 units. Keep the results
  each version wrote apart.

## Set up the file jobs

Follow [choose offline file jobs](docs/tasks/file-jobs.md) to install the
jobs you need and to get the verified Bash array `jobs`. In a trusted
checkout, with a CPython 3.11 environment that has the reporting wheels
active, use this from the repository root instead:

```bash
jobs=(python3.11 -I -B scripts/file_jobs.py)
"${jobs[@]}" list
"${jobs[@]}" convert --help
```

Each job writes to a new folder given by `--artifacts`. It refuses a
folder that exists, and a folder inside its input. Set `JOB_ID` in the
environment to name the job in its report.

## Exit codes

| Image | v0.1.2 | 1.0 |
|---|---|---|
| `secrets` | Always 0 | 0 clean, 10 findings, 20 did not scan |
| `osv-scanner` | Always 0 | 0 clean, 10 findings, 20 did not scan |
| `image-scanner` | Always 0 | 0 clean, 10 findings, 20 did not scan |

In v0.1.2 these three wrappers caught a failed scanner and ended with the
report writer, so they exited 0 whether the scan was clean, found
something or failed. Only `status` in `job-report.json` told them apart.
In 1.0, gate on the exit code. Treat any other code, such as Docker's
125, as "did not scan". Remove `|| true` and other code that ignores the
exit code.

The file jobs below exit 0 when the job succeeds and 1 when it fails,
for example when a case fails, a report cannot be converted, or there is
nothing to read. They exit 2 when they refuse to start, for example for
an unknown flag or an output folder that exists. In v0.1.2,
`run-result-normalizers`, `run-intel-ingest`, `run-rag-indexer` and
`run-eval-runner` exited 0 even when the job failed.

## Removed tools

| Image | v0.1.2 | 1.0 |
|---|---|---|
| `secrets` | Ran Gitleaks and TruffleHog by default (`SECRETS_TOOLS=gitleaks,trufflehog`) | Runs Gitleaks only. A `SECRETS_TOOLS` value that names `trufflehog` is an unknown tool and exits 20 |

To keep TruffleHog results, run TruffleHog outside SPT, save its JSONL as
`raw/trufflehog.jsonl`, and convert it with `"${jobs[@]}" convert`. See
[convert saved reports](docs/tasks/file-conversion.md).

## Retired images and their file jobs

These images are no longer built. Make and Compose have no target for
them. Their Python workers stay in `images/<name>/`, because the file
jobs run them.

| v0.1.2 command | 1.0 command | Select in setup |
|---|---|---|
| `run-result-normalizers` in `spt-result-normalizers`, with `NORMALIZER_INPUT` and `NORMALIZER_FORMAT` | `"${jobs[@]}" convert --input PATH [--format KEY] --artifacts NEW_DIR` | `report-convert` |
| `run-intel-ingest` in `spt-intel-ingest`, with `INTEL_INPUT`, `INTEL_DATASET` and `INTEL_VERSION` | `"${jobs[@]}" export --input PATH --dataset NAME --version LABEL --artifacts NEW_DIR` | `documents` |
| `run-rag-indexer` in `spt-rag-indexer`, with `RAG_INPUT` | `"${jobs[@]}" index --input CHUNKS --chunks-sha256 DIGEST --artifacts NEW_DIR` | `documents` |
| None in v0.1.2. Later builds of `spt-rag-indexer` had `search-documents` | `"${jobs[@]}" query --index DATABASE --index-sha256 DIGEST --chunks-sha256 DIGEST --query TEXT [--limit N] [--offset N]` | `documents` |
| `run-diff-impact` in `spt-diff-impact`, with `TARGET_REPO`, `DIFF_BASE` and `DIFF_HEAD` | `"${jobs[@]}" diff --input DIR [--base REV] [--head REV] --artifacts NEW_DIR` | `source-diff` |
| `run-eval-runner` in `spt-eval-runner`, with `EVAL_CASES` | `"${jobs[@]}" eval --cases FILE --artifacts NEW_DIR` | `qa-checks` |

**Later rows go here.** Add a row to this table when an image is retired
on `main`, and not before.

What changes for each:

- **convert.** `NORMALIZER_OUTPUT` and `NORMALIZER_SARIF_OUTPUT` have no
  flag. Each converted report goes to `results/<tool>/tool-result.json`
  and the SARIF file to
  `results/result-normalizers/normalized/result-normalizers.sarif`, both
  under `--artifacts`. Text that is not UTF-8 now fails the conversion.
  See [convert saved reports](docs/tasks/file-conversion.md).
- **export.** `--dataset` and `--version` are required. The old defaults
  were `local` and `unknown`. The report gives `chunks_sha256`. See
  [export a text snapshot](docs/tasks/file-documents.md).
- **index.** Pass the approved chunk digest. A different file fails the
  job. The report gives `index_sha256`.
- **query.** Pass both digests. The reply is JSON on standard output.
  It writes no artifact folder.
- **diff.** Name the folder with `--input`. `--base` alone compares that
  commit with `HEAD`. A folder without `.git` gives an inventory of its
  files. See [check which paths changed](docs/tasks/file-diff.md).
- **eval.** A case file with no cases now fails the job. See
  [check a saved file](docs/tasks/file-evaluation.md).

The results keep their v0.1.2 folder names, such as
`results/diff-impact/raw/impact.json`. Check the `job-report.json`
fields your scripts read, because the file jobs write their own reports.

## Removed with no replacement

GitNexus is removed. Its licence is noncommercial, and the LadybugDB
search extensions it needs can no longer be fetched. SPT has
[no call graph](KNOWN_LIMITATIONS.md#no-call-graph).

| v0.1.2 | 1.0 |
|---|---|
| `run-gitnexus` in `spt-gitnexus`, with `GITNEXUS_MODE` | Removed. Make and Compose have no target for it |
| `make gitnexus`, `make gitnexus-ladybug-smoke` and `make gitnexus-git-smoke` | Removed. The two smoke scripts were never shipped, so those targets could not run |
| LadybugDB extensions under `ladybug-extensions/` in data bundles, set with `LADYBUG_EXTENSION*` | Removed. `make data-fetch` no longer fetches them |

Instead:

- For exact text, use [source-search](docs/tasks/source-search.md).
- For callers and impact, search names with the `search_source` agent
  tool, follow a function with `git log -L`, and compare two commits
  with the `diff` command of the
  [`source-diff`](docs/tasks/file-diff.md) file job
  (`"${jobs[@]}" diff`). These read Git text only. None of them proves
  a call.

Later builds added the call checks `source_calls`, `source_readiness`
and `source_prepared`, and the `--smoke gitnexus` option of
`"${jobs[@]}" validate`. They are removed too. If you installed
components from a later build, `source-search` is now revision 4 and
the `report-directory` file job is revision 2.

## Python 3.12

| Subject | v0.1.2 | 1.0 |
|---|---|---|
| Wheelhouse image | `spt-python-wheelhouse-py311`, CPython 3.11 wheels under `/wheelhouse/py311` | `spt-python-wheelhouse-py312`, CPython 3.12 wheels under `/wheelhouse/py312`. Wheels tagged `cp311-cp311` do not install on 3.12, and wheels tagged `cp312` do not install on 3.11 |
| `python-runtime` image | CPython 3.11 | CPython 3.12 |
| `orjson` in the wheelhouse | In `api-future-fastapi`. Later builds from `main` also had it in `large-artifact-compression` and `security-parsers` | Removed until a release without open advisories exists. Use `pydantic_core.to_json` and `from_json`, which `api-future-fastapi` and `core-python` hold. If you still need `orjson`, install `orjson<3.12` from your own index, because 3.12 and 3.13 add a second heap overflow |

**Later rows go here.** Add a row when another part of `main` moves to
Python 3.12, and not before.

- **Change the names in your scripts.** The Make target is
  `python-wheelhouse-py312`. The locks in the image are under
  `/requirements/py312`.
- **Delete the old wheels.** Nothing reads `python-wheels/py311` in your
  data folder any more, but a new data bundle would still include it.
- **Check glibc on the target.** The wheels need glibc 2.28 or newer, such
  as Rocky Linux 8. The v0.1.2 wheels needed 2.17.
- **Build your own images again** if they start from `python-runtime`,
  `schema-validator` or `symbolic`. Python 3.12 has no `distutils` module,
  and `python-runtime` no longer has `setuptools` or `wheel`.

The file jobs, the wheel components and the
[offline Python parent](docs/tasks/offline-python-runtime.md) still use
CPython 3.11.

## Ghidra reader results

v0.1.2 had no Ghidra reader. This section is for callers of the reader
preview builds from `main`. Candidate `0.5.0-dev.1` steps the MCP result
schema from `spt.tool-result/1` to `spt.tool-result/2`. Candidate
`0.6.0-dev.1` changes `struct_layout`, which only `mcp --with-data`
offers, and keeps `/2`. Both can break a caller of an earlier candidate.
See [structured results](docs/contributing/ghidra-results.md).

| Change | From candidate | Earlier candidates | Now |
|---|---|---|---|
| `schema` value | `0.5.0-dev.1` | `spt.tool-result/1` | `spt.tool-result/2` |
| `error` keys | `0.5.0-dev.1` | `code` only | `code`, `session` (`open` or `ended`) and, on some errors, `reason`, a fixed sub-code |
| Session after an error | `0.5.0-dev.1` | Most errors ended it | Some errors keep it, for example an answered upstream error on a read route or a program with more than one address space |
| `repositories` or `browse` list cut short upstream | `0.5.0-dev.1` | An error | Status `truncated` with MCP `isError` false, the rows that came back and page `{"returned": N, "total": null, "truncated_by": "upstream"}` |
| `defined_data` past 4,096 blocks | `0.5.0-dev.1` | `DATA_BLOCK_LIMIT` | Pages through every block. `DATA_BLOCK_LIMIT` is no longer returned |
| Local `analyze` | `0.5.0-dev.1` | No timeout field | `analysis_timed_out` |
| `struct_layout` record keys | `0.6.0-dev.1` | No field count | Every record has `field_total` and `fields_complete`. Both are required |
| `struct_layout` over 256 fields | `0.6.0-dev.1` | Refused with `UNSUPPORTED_LAYOUT` | Status `ok` with one page of fields. `page.next_cursor` continues it |

**Later rows go here.** Add a row when a reader change on `main` changes
these results.

What a caller must do:

- **Accept `/2`.** A caller that only accepts `spt.tool-result/1` stops
  working.
- **Check `status`, not only `isError`.** A `truncated` list is not
  complete. Never treat it as complete.
- **Read `session`.** Reopen programs only when it is `ended`.
- **Take `outputSchema` from `tools/list` in every session.** A kept copy
  of an older schema rejects the new keys and status. That includes
  every `struct_layout` record.
- **Check `fields_complete` on `struct_layout`.** On a large structure,
  an `ok` reply holds one page of fields. To read it all, follow
  `page.next_cursor` until it is null. See
  [compare data in two saved programs](docs/tasks/ghidra-data.md#more-than-256-fields).

To roll back, go back to an earlier reader delivery. Candidate
`0.5.0-dev.1` returns `/2` without the `struct_layout` changes. Earlier
ones return `/1`.
