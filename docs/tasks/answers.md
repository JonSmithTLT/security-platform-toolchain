# Read the answers of SPT in a program

A site, a script or an agent that reads what SPT answers needs one reader.
Every answer in this form has the same seven keys, whatever you asked.

These answer in this form now:

| What | Where |
|---|---|
| `spt-search` | Its tools, its [HTTP paths](program-search.md#use-it-from-a-dashboard) and `program_search` on the command line |
| `spt-source` | Its tools and its [HTTP paths](source-agent.md#ask-from-a-program), and `source_search`, `source_trace` and `source_history` on the command line. Only `search_source` gives an agent plain text, because JSON around it costs tokens |
| `spt-ghidra` | Its [tools](ghidra-research.md) and [HTTP paths](ghidra-server.md#ask-from-a-program), and every command of the reader image, such as [`export-verbose`](ghidra-verbose-export.md) |
| `qa-native` and `qa-protocol` | Fuzzing, replays, triage and inputs: [`job-report.json`](qa-rocky8.md#read-the-result-in-a-program), and the same as one line on standard output. Also `doctor` |
| `native-rocky8` | A preset, `analyze-source`, `collect-coverage` and `package-fixture`: [`job-report.json`](native-ci.md#read-the-evidence-and-recover) and the same line. `build --` runs your own command, whose output is its own |
| `spt-scanners` | `run-secrets`, `run-osv-scanner`, `run-image-scanner` and `run-sbom`: [`job-report.json`](../../images/scanners/README.md) and the same line |
| [File jobs](file-jobs.md) | `convert`, `diff`, `validate`, `inventory` and `verify`: the same, and `data.files` on the line names the report and its manifest. Also `list` and `check` |
| The progress of an export or analysis | The [heartbeat](ghidra-verbose-export.md#heartbeat): `heartbeat.json`, and the lines on standard error |
| The progress of fuzzing, replays and triage | [`heartbeat.json`](qa-rocky8.md#progress-for-a-program), and the lines of `--heartbeat-file` |
| `spt status --json` and the other [install commands](component-setup.md#scripted-use), and `file_job_pack.py` | What is installed, what a delivery offers, and the plan before a change |
| [`check_runtime_mounts.py`](linux-container-access.md), and the checks of a [frontend](frontend-build.md) and a [browser](frontend-browser-smoke.md) | Whether they passed |
| `spt-frontend-version` in the two frontend images, and [`spt browser-tests --json`](frontend-images.md) | The versions and packages of an image, and whether the browser tests passed |
| [`spt run ... --json`](runs.md#read-it-in-a-program) | One run with its record and result, the list of runs, or what was different between two. Experimental: the form can still change |
| [`spt find-fix --json`](find-fix.md) | Which commit fixed a crash, and which releases have it |
| [`spt replace-ghidra --json`](ghidra-replace.md#read-the-result) | The new image, and which of its parts work |
| [`spt reachability --json`](reachability.md) | Whether a real program has the same crash as the fuzzing run |
| The health of every server | `/v1/health`, the tool `server_status` and [`spt servers --json`](server-status.md) |
| A request that a server refuses | Every address, such as one without the right token |

## The seven keys

```json
{
  "schema": "spt.answer/1",
  "data_schema": "spt.search/1",
  "status": "partial",
  "gaps": [{"code": "NOT_INDEXED_YET", "message": "Exports, repositories or documents that still wait ...", "count": 2}],
  "next": {"query": "sensor", "limit": 1, "cursor": "2-all-1-60798d9d03f8"},
  "data": {"matched": "all_words", "hits": []},
  "error": null
}
```

| Key | What it has |
|---|---|
| `schema` | `spt.answer/1`, the form itself |
| `data_schema` | What `data` holds. Null if the request was refused before that was known |
| `status` | One of the six words below |
| `gaps` | What the answer lacks. Each has a `code` and a `message`, and where they are known `count`, `percent` and `at`, which names the first 20 places. Without `count`, there can be more than `at` names |
| `next` | All arguments of the call that reads the next page, or null. Send them as they are. For a command they are its options, beside those that name a file, such as `--index`: `true` is the option alone, and a list is the option once for each item. `running` and `error` have none |
| `data` | The answer |
| `error` | Null, or a `code`, a `message` and `retry` |

| `status` | Meaning | `gaps` |
|---|---|---|
| `ok` | An answer, and SPT knows of nothing that it lacks | Empty |
| `partial` | An answer that lacks something | At least one |
| `empty` | There is nothing, and SPT knows of nothing in the way that it could not look at | Empty |
| `unknown` | Nothing was found, but not everything could be looked at. Do not read it as "there is none" | At least one |
| `running` | Work that goes on. `data.progress` has the step as `text`, and `done`, `total` and `percent`, which are null if nobody knows. Ask again | Empty |
| `error` | No answer. `data` can still have what was done before | Any |

`ok` is about the answer, not about the thing that you asked for. The health of a
server that is failing is an `ok` answer, and `data.state` says `failing`.
Only an export is different: what the program has and the export lacks is a gap, for the export
and for `check-export`, so that nobody takes an export with holes for a whole one.
`ok` can also have a `next`: this page is whole, and there are more. The gaps of a page
are about that page. Keep those of every page, not only of the last one.

A job that ran is an answer too, and `data.job` says how it ended:

- What a job finds, such as a crash, a secret or a vulnerability, is no error and no gap. Read the counts in `data`.
- What it could not do is a gap, such as inputs that did not run, or a crash whose cause it could not say. So is what it was asked to leave out, such as a folder of a scan.
- `error` says that the job failed, or that the tests of your project did. `data` keeps what was done until then.
- Standard output and `job-report.json` are the same. Only if something fails after the report was written, such as removing a container, the line alone has that `error`. And with a protocol fuzzing image from before this form, `job-report.json` keeps the old form.
- `data.job.exit_code` is the exit code of the command. A replay whose inputs still crash ends with 1, a scan with findings ends with 10, and both have no `error`.
- A job that is stopped in its first moment, before it has read its settings, can end without an answer. Its exit code is then not 0, and its folder can still have the `job-report.json` of an earlier run.
- A file job that does not accept its input, such as `verify` with a changed file, has the error `JOB_FAILED`.

If `data.unfinished` is true and `next` has no `cursor`, `next` goes on with the work and gives
**all** rows again, from the first one. Put them in place of those that you have. Only the
[Ghidra tools](ghidra-research.md) do this.

| `error.retry` | What helps |
|---|---|
| `same` | The same question again, a little later |
| `restart` | The question from its start: without the cursor, with a new search, or after you opened the program again |
| `no` | Change the question, or do what `message` says |

## A reader

This Python is enough for every answer:

```python
def read(answer):
    if answer["error"]:
        return f"failed: {answer['error']['code']}, {answer['error']['message']}"
    text = answer["status"]
    if answer["gaps"]:
        text += ", but: " + " ".join(gap["message"] for gap in answer["gaps"])
    return text + (" There is another page." if answer["next"] else "")
```

- A question or a command that is wrong has the code `INVALID_ARGUMENTS` everywhere. A command that
  needs `--json` for an answer needs it for this one too. The exit code is 2, but 1 for the install commands
  and the source commands, and 20 for a scan.
- Decide by `status`, by the codes and by `retry`, never by the text of a `message`.
- Accept codes and fields that you do not know.
- The HTTP status says whether the server could answer the question. Asking for an
  import that failed gives 200, and the `error` of that import.
- Only `/healthz` has no such answer. It needs no token and is for Docker. What the
  MCP library itself refuses, such as a message that is no MCP, has the form of MCP.

## The forms of `data`

[`schemas/answers`](../../schemas/answers/) has a JSON Schema for each
`data_schema`, such as `spt.search.1.json` for `spt.search/1`, and `spt.answer.1.json` for
the seven keys. The tests check the real answers against them.

| `data_schema` | From |
|---|---|
| `spt.search/1` | `search`, `/v1/search`, `program_search search` |
| `spt.evidence/1` | `get_evidence`, `/v1/evidence`, `program_search evidence` |
| `spt.collections/1` | `collection_status`, `/v1/status`, `program_search status` |
| `spt.import-job/1` | `/v1/import`, `/v1/job` |
| `spt.index-change/1` | `program_search import`, `import-files` and `remove` |
| `spt.source-search/1` | `/v1/search_source`, `source_search` |
| `spt.source-trace/1` | `trace_source`, `/v1/trace_source`, `source_trace` |
| `spt.source-history/1` | `source_history`, `/v1/source_history` and the command of that name |
| `spt.source-changes/1` | `list_changes`, `/v1/list_changes` |
| `spt.repositories/1` | `list_repositories`, `/v1/list_repositories` |
| `spt.ghidra-TOOL/1`, such as `spt.ghidra-find-function/1` | Each tool of `spt-ghidra` and `/v1/TOOL` |
| `spt.program-export/1`, `spt.export-check/1` | `export-verbose`, `check-export` |
| `spt.program-progress/1` | `heartbeat.json` of an export, and the lines on standard error of `export-verbose`, `analyze` and `run-script` |
| `spt.program-analysis/1`, `spt.program-description/1` | `analyze` and `run-script`, `describe` |
| `spt.function-export/1` | `export` and `verify-export` |
| `spt.reader-doctor/1`, `spt.reader-version/1`, `spt.stored-login/1` | `doctor`, `version`, `store-login` |
| `spt.fuzzing/1`, `spt.crash-replay/1`, `spt.crash-triage/1`, `spt.corpus-files/1` | `fuzz`, `replay`, `triage-log` and `fixtures` of `qa-native` |
| `spt.protocol-fuzzing/1`, `spt.protocol-replay/1` | `run` and `replay` of `qa-protocol` |
| `spt.native-build/1`, `spt.source-analysis/1`, `spt.coverage/1`, `spt.fuzz-fixture/1` | A preset, `analyze-source`, `collect-coverage` and `package-fixture` of `native-rocky8` |
| `spt.secret-scan/1`, `spt.lockfile-scan/1`, `spt.vulnerability-scan/1`, `spt.package-list/1` | `run-secrets`, `run-osv-scanner`, `run-image-scanner` and `run-sbom` |
| `spt.text-check/1`, `spt.collected-text/1` | `run-text`: its `job-report.json`, and its `text.json` with every text and its place |
| `spt.repository-checks/1` | `run-all`: the one answer for all checks of a repository. Each check keeps its own |
| `spt.run-result/1`, `spt.runs/1`, `spt.run-comparison/1` | A job of `spt run` and `show`, `list` and `which`, `compare`. `record` in them has the form [`spt.run/1`](../../schemas/answers/spt.run.1.json) |
| `spt.run-tickets/1` | `spt run ticket` |
| `spt.start/1` | `spt --json`: the jobs that are ready here, and the line that starts each |
| `spt.file-job/1`, `spt.file-jobs/1` | The file jobs, and their `list` and `check` |
| `spt.job/1` | `emit-job-report` for any other tool, and the `job-report.json` of `analyze` |
| `spt.job-progress/1` | `heartbeat.json` and `--heartbeat-file` of the jobs of `qa-native` and `qa-protocol` |
| `spt.installed-tools/1` | `doctor` of `qa-native` and `qa-protocol` |
| `spt.server-health/2` | `/v1/health`, `server_status` |
| `spt.servers/1` | `spt servers --json` |
| `spt.settings/1`, `spt.images/1`, `spt.project-image/1` | `spt settings --json`, `spt images --json`, `spt project-image --json` |
| `spt.allowed-agents/1` | `spt allow-agents --json` |
| `spt.installed-tasks/1` | `spt status --json`, and `init`, `update` and `rollback` with `--apply` |
| `spt.task-choices/1` | `spt tasks --json`, and `init` and `update` without `--select` |
| `spt.task-plan/1` | `spt init`, `update` and `rollback` before `--apply` |
| `spt.task-delivery/1` | `spt pack --json` and `file_job_pack.py`. The receipt of a delivery is this answer |
| `spt.file-access/1`, `spt.frontend-check/1`, `spt.browser-check/1` | `check_runtime_mounts.py`, `qualify_frontend.py`, and `run.cjs` of the browser check |
| `spt.snapshot/1` | `common/spt_export.py`, for the [draft export](../contributing/evidence-export.md) |
| `spt.find-fix/1` | `spt find-fix --json`, and its `result.json` |
| `spt.ghidra-replacement/1` | `spt replace-ghidra --json` |
| `spt.browser-tests/1` | `spt browser-tests --json` |
| `spt.frontend-version/1`, `spt.frontend-packages/1` | `spt-frontend-version` in the two frontend images, without an option and with `--packages` |
| `spt.reachability/2` | `spt reachability --json` |
| `spt.finding/1` | `finding_report.py answer`, and `get` and `put` of the finding store. `build` prints only the record itself, which the other commands read |
| `spt.finding-store/1` | `finding_store.py init` |
| `spt.finding-list/1` | `finding_store.py list` |
| `spt.finding-history/1` | `finding_store.py history` |
| `spt.finding-match/1` | `finding_store.py match` |

## What stays the same

This promise starts with version 2.0.0. Its release candidates can still change the forms
to fix a fault, and [the migration guide](../../MIGRATING-2.0.md) says how.

| Change | When it can happen |
|---|---|
| A new field in `data`, a new code | Any time |
| The words of a `message` | Any time |
| A field of `data` goes away, gets another name or another meaning | Only with a new number in its `data_schema`, a new [first number of SPT](../architecture/repository.md#version-numbers) and a line in the migration guide |
| The seven keys, the six words of `status`, the three of `retry` | Only with SPT 3 |

A program relies on more than answers. These also stay from version 2.0.0 until SPT 3, unless their guide calls them
experimental. New ones can come any time, such as an option, a field or a file.

| What | What stays |
|---|---|
| Images and commands | Their names, and the options and settings that a guide shows, also those in [`spt.toml`](settings.md) |
| Exit codes | Their meaning, as the guide of the command lists them |
| Servers | The addresses `/healthz`, `/mcp` and `/v1/...`, the header with the token and the HTTP status codes. For `spt-search` and `spt-source` also the names and arguments of their tools |
| Files of a job | The [places](../../common/artifact-layout.md) and fields of `job-report.json`, `heartbeat.json`, `manifest.json`, `artifact-manifest.json` and `tool-result.json`, and, in `normalized/`, of the SARIF files and of those that have a form in [`schemas/`](../../schemas/) |
| [`export-verbose`](ghidra-verbose-export.md) | The command with its options, its answer and its heartbeat. Not the files of the export, see below |
| The list of [`inventory`](file-inventory.md) | `verify` of any SPT 2 reads an `inventory.jsonl` of an earlier one |
| [Crash keys](crash-key.md) | A key keeps its meaning. Another way to make keys gets another name, such as `sptCrashKey/v2` |

These can change in any version, so do not build on them:

| What | Why |
|---|---|
| Formats with `-draft` in their name, such as the files of [`export-verbose`](ghidra-verbose-export.md#format-changes) and [`spt.export/1-draft`](../contributing/evidence-export.md) | They still grow. Read the version in the export, and refuse one that you don't know |
| The tables of [`export.sqlite`](ghidra-sqlite.md) and of the [finding store](finding-store.md) | Experimental. Read a finding with the command `get`, not from the file |
| The names and arguments of the tools of `spt-ghidra`, also at `/v1/...` | [Experimental](ghidra-research.md) |
| Folders to go on from, such as `--state-dir` | They are for the same version. A newer one goes on if it can, and says so if not |
| The text for a person, the logs, and other lines on standard error | They are for reading |
| Other files in `raw/` and `evidence/` | Most have the form of the tool that wrote them, such as Grype or AFL++, and change with its version |
| Python functions and modules, except a module that a guide starts as a command | They are for code inside SPT |
