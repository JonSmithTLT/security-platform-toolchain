# Moving from 1.0 to 2.0

**Bottom line:** the jobs and their commands stay. A program that reads what SPT answers has to change
once, and so do you if you build SPT's images yourself.
The table of [version numbers](docs/architecture/repository.md#version-numbers) says why this is 2.0 and not 1.1.

- **To move,** run `bash spt-pack.sh upgrade` in the new pack. [Move to a newer pack](docs/tasks/testing-pack.md#move-to-a-newer-pack) says what it does.
- **To go back,** run [`spt-version back`](docs/tasks/testing-pack.md#go-back-to-the-old-version). It does not need the old pack.
  A program that you changed for 2.0 needs its old reader again.

If you come from version 0.1, read [moving from v0.1.2 to 1.0](MIGRATING-1.0.md) first.

## One form for all answers

A site or a script that reads these answers has to change its reader once. 2.0 gives them in
[one form with seven keys](docs/tasks/answers.md), and no longer in the old one.

| What | 1.0 | 2.0 |
|---|---|---|
| Answers of `spt-search`, its HTTP paths and `program_search` | `status`, `result`, `error` | The seven keys. What was in `result` is in `data` |
| `status` of a good answer there | `ok` | `ok`, `partial`, `empty`, `unknown` or `running` |
| `next_cursor`, `next_offset` | In `result` | Gone. `next` has all arguments of the next page |
| `incomplete`, `links_incomplete`, `not_indexed_yet`, `not_checked` | In `result` | Gone. `gaps` has `TOO_MANY_HITS`, `LINKS_LEFT_OUT`, `NOT_INDEXED_YET` and `NOT_CHECKED` |
| `done`, `total` and `error` of `/v1/import` and `/v1/job` | In `result` | `data.progress` while the import waits or runs, and `error` of the answer |
| Result of `program_search import` and `remove` | One collection | `data.collections`, a list with one, as with `import-files` |
| Answers of `trace_source`, `source_trace` and `source_search` | `status`, `result`, `error` | The seven keys. What was in `result` is in `data`, and `result.gaps` in `gaps` |
| `result.page` there | `offset`, `returned`, `total`, `next_cursor` | `data.total`, and `next` with all arguments of the next page |
| Status `ambiguous` of a trace | A status, and exit code 0 of `source_trace` | The error `NAME_AMBIGUOUS`, with the `candidates` in `data`, and exit code 1 |
| Status `ok` of a trace with gaps, or of a search that left files out | `ok` | `partial` |
| Status `empty` of a search that left files out | `empty` | `unknown` if one of them can matter, such as a PDF or a file of another kind that has a word of the question. `empty` now means that none can |
| A trace whose process was stopped, mostly because the memory ran out | `TRACE_LIMIT` | `TRACE_STOPPED`. The same question can work a minute later. `TRACE_LIMIT` if it happens again while only this project is read |
| `paths` of a trace, if several programs have the function | The nearest `main()` first | The largest program first. `programs` lists them all, and with `program` in the question only the paths of one are shown |
| `certainty` of the source of a function without a name | Never `strong` | `strong` if a check such as `assert()` in it names its line in that source. Some that were `likely` are `possible` now, because they were often wrong |
| `list_repositories` | `repositories` and `skipped` at the top | In `data` |
| Questions to `spt-source` from a program | Only MCP | Also `/v1/search_source`, `/v1/trace_source` and `/v1/list_repositories` |
| Answers of `spt-ghidra`, and of `repositories`, `browse` and `read` | `spt.tool-result/2`: `records`, `page`, `unknown`, `more` | The seven keys. [What went where](#ghidra-reader-results) |
| Questions to `spt-ghidra` from a program | Only MCP | Also each tool at `/v1/TOOL` |
| Answers of the other commands of the reader image, such as `export-verbose`, `analyze` and `doctor` | `status`, `result`, `error` | The seven keys. What was in `result` is in `data` |
| `status` of an export that lacks something, or of an `analyze` that left something out | `ok` | `partial`. An export that ran to its end has `error` null and exit code 0 |
| `result.check.findings` of an export, and `result.findings` of `check-export` | `level`, `code`, `count`, `text` | In `gaps`, with the code in capitals and `text` as `message`. `check.json` in the export is as before |
| `heartbeat.json` of an export, and its lines on standard error | `spt.ghidra-verbose-heartbeat/1-draft`: `phase`, `step` and `progress` at the top | The seven keys with `status` `running`. `phase` is in `data`, `step` is `data.progress`, and `progress` is `data.records`. The last one has the end of the export |
| Codes `import_failed`, `batch_failed` and `runtime_failed` of the reader | Small letters | Capitals |
| Wrong options of the reader | Only a usage text | Also an answer with `INVALID_ARGUMENTS`, if standard output is no terminal |
| `/v1/health` and `server_status` | `spt.server-health/1`, the fields at the top | `spt.server-health/2`, the same fields in `data`, and `details_problem` |
| `spt servers --json` | The servers by name | The servers by name in `data.servers`, and what each client of this machine has in `data.clients` |
| Entries of the servers in Claude Code and Codex | The address, and in Codex a copy of the token | A program that finds both. The setup replaces its old entries. The address and the token work as before, for sites and clients of your own |
| `setup.py` when one server cannot start | No server was left running, and the exit code was 1 | The others go on, the setup says [which one does not work and why](docs/tasks/mcp-servers.md#one-server-does-not-start), and the exit code is 3. It is 1 only when none runs |
| `setup.py` when another program has a port | It stopped | It takes a free port and says so, unless you gave the port in that command. A site or a script that has the old address needs the new one |
| `setup.py` without `--ghidra`, a port or a folder that the last setup had | It went back to the default, and removed `spt-ghidra` | It keeps what the last setup had. `--no-ghidra` removes the server |
| `spt replace-ghidra --json` | `image`, `ghidra` and `parts` at the top, and `error` as a text | The same in `data`. `status` is `partial` if a part does not work, and `error` has a code |
| A request that a server refuses, such as one without the token | `{"error": "text"}` | The seven keys, with a code such as `WRONG_TOKEN` |
| `job-report.json` of fuzzing, replays, builds and tests, and its line on standard output | The facts at the top | The seven keys. The facts are in `data`, under the same names |
| `job_id`, `stage`, `timestamp`, `duration_seconds`, `exit_code`, `message` there | At the top | In `data.job`: `id`, `stage`, `started_at`, `seconds`, `exit_code`, `message` |
| `status` there | `success`, `failure` or `error` | `ok` or `partial`, or `error`. A replay whose inputs still crash has `error` null and exit code 1. Failed tests are the error `TESTS_FAILED` |
| `error_code` there | At the top, and missing for builds | `error.code`, for every job that failed |
| What such a job could not do | Only in words, or in its other files | Also in `gaps`, each with a code |
| `JOB_ID` of fuzzing, replays, builds and tests | Needed | Optional. Without it, the report has a name that SPT made |
| An output folder with the results of an older one of these jobs | Refused | The older results move to `earlier/1`, the next to `earlier/2`, unchanged. A folder in use, or with other files, is refused as before |
| `revision` of `open_program`, `read` and `export-verbose` of the reader | Needed | Optional. Without it, the newest one is read, and the answer names it. With an older one the refusal is as before |
| `spt` without anything after it, in a terminal | The status of the file job components | [The menu](docs/tasks/menu.md). `spt status` shows the status |
| `spt` without anything after it, in a script or a pipe | The status of the file job components | [What is ready here](docs/tasks/menu.md#without-a-terminal), and how each job starts. `spt status` shows the status |
| `spt replace-ghidra` with a Ghidra before 12.0 | A new image that doesn't work, exit code 3 | Refused before anything is made, exit code 1 |
| Wrong options, or an output folder that is refused | Only a text | Also an answer on standard output, if that is no terminal |
| `heartbeat.json` and `--heartbeat-file` of these jobs | The numbers at the top, and `finished` | The numbers in `data`. `finished` is gone: `status` is `running` until the end. `data.progress` has the step and how far it is |
| `doctor` of `qa-native` and `qa-protocol` | The facts at the top | In `data` |
| `qa_protocol_target.py` if the report of the fuzzer cannot be read | Exit code 0 | Exit code 1 and the error `REPORT_UNREADABLE` |
| `job-report.json` of the scans, the file jobs, the reader's `analyze`, and your own image that calls `emit-job-report` | The facts at the top, `status` `success`, `failure` or `error` | The seven keys, with the facts in `data` as above. A scan with findings has `error` null and exit code 10 |
| `reason` in the report of a scan | Why it did not scan | `error.message`, with the code `NOT_SCANNED` or `STOPPED` |
| `warning` in the report of `run-image-scanner` | An old database | The gap `DATA_OLD` |
| Findings ignored, packages not compared and folders left out by a scan | Only counts or a log line | Also in `gaps` |
| `gaps` and `reason` in the report of a scan with exit code 30 | `gaps` at the top, and `reason` | `gaps`, where also `at` names the first places, and `status` `partial`. `error` is null |
| A file `.spt-scan-exclude` in the scanned folder | Not read | The [list of what to leave out](images/scanners/README.md#leave-files-out-on-purpose), for all four scans. The gap `LEFT_OUT` names it |
| Warnings of Grype and Syft, settings that they find in the target, and archives that nobody opened | Only in the log | In `gaps`: `TOOL_WARNED`, `SETTINGS_IN_TARGET`, `ARCHIVES_NOT_OPENED` and `NOT_OPENED` |
| Standard output of a scan, if it is no terminal | The table of Grype or Syft | The same answer as one line. The table is on standard error and in the log |
| Standard output of `file_jobs.py` | `status`, `result`, `error` | The seven keys. The paths in `result` or `error` are in `data.files`, and those of `list` and `check` in `data` |
| `spt status --json` and the other install commands, and the receipt of `file_job_pack.py` | `status`, `result`, `error` | The seven keys. What was in `result` is in `data`. `status` is `empty` if nothing is installed or offered |
| Code of a wrong question or a wrong option | `INVALID_ARGUMENTS`, `INVALID_ARGUMENT`, `INVALID_REQUEST` or `USAGE`, by product | `INVALID_ARGUMENTS` everywhere, and the `kind` `invalid_arguments` in the diagnostics of the Ghidra reader, also from `finding_report.py`, `finding_store.py`, and `spt find-fix` and `spt replace-ghidra` with `--json`, which gave none |
| `run-secrets`, `run-sbom`, `run-osv-scanner` and `run-image-scanner` with a word after them, such as a mistyped option | It was ignored | Exit code 20 with `INVALID_ARGUMENTS`, and nothing is scanned |
| The next page of `program_search search` and `evidence` | The question as a word | The question as a word, or as `--query` or `--evidence`, so that `next` can be sent as options |
| `check_runtime_mounts.py`, `qualify_frontend.py`, `examples/frontend-browser-smoke/run.cjs` and `common/spt_export.py` | `status`, `result`, `error` | The seven keys, and codes in capitals, such as `MISSING_BROWSER` |
| `file_jobs.py validate` of a job of 2.0 | | Needs `report-directory` 25, `job-output` 11 and `reporting` 7 |
| File job components | `report-convert` 4, `report-directory` 11 | `report-convert` 15, `report-directory` 25, `reporting` 7, and the others 11. `spt update` offers them |
| What a target prints for one input of a `qa-native replay` | Kept whole | The start and the end, up to 20 MB of each output. The gap `OUTPUT_SHORTENED` says so. `--max-output-mb 0` keeps everything |
| What `spt-source` and `search` read without `commit` | The commit that is checked out | The files as they are now, with uncommitted edits. Give `HEAD` for the commit |
| `commit` of `search_source`, `trace_source` and `source_history` | A full commit ID | Also a branch, a tag or a short ID. `search` has it too |
| `data.source` of an answer about a branch or uncommitted work | | Also `ref`, `uncommitted` and `on`. `commit` is then a frozen copy of the files, and no commit of your project |
| Checkouts that the servers find | Only those directly in the projects folder | Also up to three folders deeper, such as `PROJECT/BRANCH/CHECKOUT`. That path is then the name of the repository |
| The same text in several checkouts, in `search` | A hit for each | One hit. `also_in` names the other checkouts |
| Tools of `spt-source` | | Also `list_changes` |
| AddressSanitizer's `use-after-poison` | `kind` `use-after-free`, rule `crash-use-after-free` | `use-after-poison` and `crash-use-after-poison`, with another crash key and finding `id`. [It is often an access past the end of the input](docs/tasks/crash-key.md#memory-that-the-program-guards). `replay` still knows such a crash from a baseline of 1.0 |
| `edges_total` in `heartbeat.json`, if the fuzzer can see none of the code that runs | | 0, and `few_edges` is true |
| Name of your user and group in the images, except the one for Ghidra | None, if the image does not know their numbers | [`uid<number>` and `gid<number>`](docs/tasks/native-build.md#the-name-of-your-user) |
| Format of the index of `spt-search` | 2 | 3. The server brings the old one up to date when it starts, and `spt-version` keeps a copy for the way back. It lies on the disk of the index. Without room for it, 1.0 makes its index again after a way back |
| Where SPT keeps your files | `~/spt-exports`, `~/spt-documents`, `~/spt-try`, `~/grype-db`, `~/spt-pack/vulnerability-data` and `~/.config/spt-mcp` | One folder, `spt-data`, in the place that you name. Folders that you have stay where they are. It gets links to those in the same place, and to the exports and documents that the servers read. [What is in it](docs/images/README.md#where-your-files-go) |
| Ghidra export: a function that uses a pointer to a bit field of a union | `memory` is `complete` without any use, which is wrong | All of its uses, and `decompiled.way` is [`whole_union_fields`](docs/tasks/ghidra-verbose-export.md#functions-without-usable-c). Export the program again. For an older export, `check-export`, search and the agent tools say `no_memory_uses` for such a function |
| Ghidra export: a function whose C came only without Ghidra's syntax tree, for example a very large one | `memory.status` is `complete` | `no_syntax_tree` |
| Ghidra export: a function whose C Ghidra gave only without its types | The check calls the C whole. Only `decompiled.way` says `no_types` | `check-export`, search and the agent tools say `no_types`: names of fields and types are missing in the C, its memory uses don't name their struct, and some can be missing. [Also for an older export](docs/tasks/ghidra-verbose-export.md#functions-without-usable-c) |
| Temporary files of a Ghidra export in a container without a `/tmp` of its own | In Docker's storage | Beside `--output` if there is room, and deleted at the end |
| Files of an export | JSON | The same, and also `export.sqlite` with its checksum. `--no-sqlite` leaves them out |

HTTP status codes and the other exit codes are as before.

If you installed file jobs from an earlier build and `update` ends in
`VERSION_CONFLICT`, choose a new folder with `--root`, or move `~/.spt` away,
and run `init` again.

## Ghidra reader results

The reader answers in [the one form](docs/tasks/answers.md) from candidate `0.13.0-dev.1` on. Its tools are the
same as in 1.0, which has candidate `0.12.0-dev.1`.

| What | 1.0 | 2.0 |
|---|---|---|
| Form of every answer | `spt.tool-result/2`, and `result` for the other commands | [`spt.answer/1`](docs/tasks/answers.md), for the tools and for every command. `records` is `data.rows`, and `source` is `data.source`. In a research tool, `records[0].rows` is `data.rows`, and the other keys are in `data` too. `query`, `basis`, `tool` and `kind` are gone |
| The next page | `page.next_offset`, `page.next_cursor` or `more.next.arguments` | `next` has all arguments. The totals are in `data.total` |
| What is not known | `unknown` with a `fact` and a `reason`, and `answer` | `gaps` with a `code`, which is the reason in capitals, and `status`: `empty` for `none`, and `unknown` or `partial` with gaps |
| A list that Ghidra cut short | `truncated` | `partial` with the gap `UPSTREAM_CAP` |
| `error` | A `message` on some | Always a `message` and `retry` |
| A label, type or block of over 1,024 characters in `defined_data`, or such a type of a field in `struct_layout` | The whole answer was refused | The text is cut there, `shortened` in the row has its length and SHA-256, and `gaps` has `TEXT_SHORTENED` |
| Loops, and library functions such as `memset`, that start before a field and can reach it, in `field_accesses` | Only counted, as `not_read` in `unknown` | Rows with `possible` and `starts_at` |
| Functions of which only the C shows that they use the field, in `field_accesses` | Left out | Rows with `possible`, the kind `unknown` and no `sites`, also with `kind` as `read` or `write` |
| A long list inside a row, such as the callers in `read_function` | Cut there, and only its total said so | The gap `LIST_SHORTENED` names it, and `message` says how to get the rest |
| `unknown` with very many entries | All of them | `data.unknown` has the first 100 of each gap, and `data.unknown_total` counts all |
| A pointer that can have more than 64 places, in an export | The 64 with the lowest addresses, and `others` | The same, but 2.0 knows more constant texts. They often lie before the variables, so a `possible` row for a variable that 1.0 has can be missing. The rows that are left have `others`. If all 64 are constant texts, a write has no row at all |
| A tool that does not exist | Only the text `UNKNOWN_TOOL` | An answer with this code |
| Tools without MCP | Not available | [`/v1/TOOL`](docs/tasks/ghidra-server.md#ask-from-a-program) on the always-running server |

What a caller must do:

- **Read [the one form of all answers](docs/tasks/answers.md)** in place of
  `spt.tool-result/2`.
- **Check `status`, not only `isError`.** A `partial` list is not
  complete. Never treat it as complete.
- **Read `error.session`.** Reopen programs only when it is `ended`, or when
  `retry` is `restart`.
- **Check `fields_complete` on `struct_layout`.** On a large structure,
  an `ok` reply holds one page of fields. To read it all, follow
  `next` until it is null. See
  [compare data in two saved programs](docs/tasks/ghidra-data.md#more-than-256-fields).

## Frontend packages

**An app from 1.0 installs and builds as before.** The image `frontend-node-toolchain` has the package versions of 1.0 and the
new ones, and your `package-lock.json` decides. When you want the new ones,
[take the new lockfile](docs/tasks/frontend-develop.md#move-an-app-to-newer-packages). If a script copies
`/opt/spt-frontend/package/package-lock.json` out of the image, it gets the new ones right away. Until the app has moved,
let it copy `package-lock-1.0.json`, and `package-1.0.json` as its `package.json`. The image has that second file since 2.1.
With 2.0 the script could copy `package.json`, which now names packages that 1.0 did not have.

**Since 2.1.1, Vite, Vitest and the Playwright runner are in the images.** Both images have them in `/node_modules`, for a project
that has none of its own. Until 2.1, each project brought its own runner, `@playwright/test`. Such a project works as before,
because its own version goes first. `npm install NAME` works without internet now, for the packages of the image.
In 2.1.1 to 2.2.0 `frontend-node-toolchain` has no browsers. It says so when a test opens a page there, and names the command for
the right image. For that it sets `PLAYWRIGHT_BROWSERS_PATH`. If you build an image of your own on it, with browsers and their
libraries, set that variable to your browsers. `playwright install` there needs it too, set to a folder that you can write to.
Started without a command, an image still prints the version of Node, and now says on stderr what else it has.
[What is where](docs/tasks/frontend-images.md#what-is-where).

**Since 2.2.1 there is one frontend image, `spt-frontend`,** in place of `frontend-node-toolchain` and `frontend-browser`. It
installs, builds, and tests in both browsers, so a script needs only this one. Change nothing at first: **both old names lead to
the new image,** in the pack, in Docker, in a `FROM` line and in `make`. They go in SPT 3.

| What | Until 2.2.0 | Since 2.2.1 |
|---|---|---|
| Size of the image that only builds | 600 MB | 2 GB, because it has the browsers. To leave them out, [build it with `BROWSERS=no`](images/frontend/README.md#without-browsers) |
| User of `frontend-browser` without `--user` | `spt` | root, as in the other one. Add `--user "$(id -u):$(id -g)"`, as in the guides, or your files belong to root |
| `image` in the answer of `spt-frontend-version` | The name of one of the two | `frontend`. `packages_are_in` and `browsers_are_in` say that too |
| List of the RPMs | `/opt/spt/frontend-browser-rpms.txt`, `/opt/spt/node-rpms.txt` | `/opt/spt/frontend-rpms.txt` |
| Another image for `spt browser-tests` and `spt run web` | `SPT_FRONTEND_NODE_IMAGE`, `SPT_FRONTEND_BROWSER_IMAGE` | `SPT_FRONTEND_IMAGE` |

It also has [the colors of more than 100 languages](docs/tasks/frontend-evidence-pages.md#the-code) for CodeMirror, and a date
picker, `react-day-picker`.

`spt run web --live` lets the page reach [the API that your settings name](docs/tasks/frontend-develop.md#with-your-own-api), once you said yes. Before, that needed a
`docker` command with `--network host`.

The sample app `examples/react-app/` has its own `package.json` now: don't copy the one of `requirements/frontend/` over it.

| Package | 1.0 | 2.0 | Change in your app |
|---|---|---|---|
| `@xyflow/react` (React Flow) | 12.10.2 | 13.1.0 | [Yes](#react-flow-13) |
| `@tanstack/react-table` | 8.21.3 | 9.3.3 | [Yes](#react-table-9) |
| `@hookform/resolvers` | 5.2.2 | 7.0.24 | None for Zod. The other resolvers were not tried. Their libraries need the versions in its `peerDependencies` |
| `react-hook-form`, `@tanstack/react-query`, `@tanstack/react-virtual`, `react-resizable-panels`, `msw` | | Minor updates | None |
| `typescript` | 5.9.3 | 5.9.3 | None. TypeScript 7 waits: `typescript-eslint` refuses to run with it, and `openapi-typescript` accepts only 5 |

The [sample app](examples/react-app/src/Overview.tsx) has a table, a chart and a graph with the new versions.

### React Flow 13

`npm run typecheck` finds what has another name. It does not find the last four rows, so look at the graph too.

| 1.0 | 2.0 |
|---|---|
| `applyNodeChanges(changes, nodes)`, `applyEdgeChanges(changes, edges)` | `changes.applyTo(nodes)`, `changes.applyTo(edges)` |
| Type `NodeChange[]` or `EdgeChange[]` of a handler | `NodeChangeset` or `EdgeChangeset` |
| `useStore`, `useStoreApi` | A hook for each part, such as `useNodesStore`, and `useReactFlowStoreApi` |
| `useHandleConnections` | `useNodeConnections` |
| The graph is light unless you set `colorMode` | It follows the page or the system, so it turns dark on a dark desktop. `forceColorMode="light"` keeps it light |
| Its CSS is imported anywhere | Its CSS is in the layer `xyflow`. With Tailwind, nodes can lose their borders and padding. Import it [in your main stylesheet, with the order of the layers](examples/react-app/src/app.css) |
| `fitViewOptions={{ padding: 0.2 }}` | A number is in pixels now. Write `"10%"` or another share, and compare the picture: the same share leaves more room than before |
| `onConnectEnd` gives `to` in screen coordinates, and a selected edge stays where it is | `to` is in flow coordinates, and a selected edge comes to the front unless you set `elevateEdgesOnSelect={false}` |

[React Flow's own guide](https://reactflow.dev/learn/troubleshooting/migrate-to-v13) has the full list.

### React Table 9

**The short way** keeps your table as it is. Import from `@tanstack/react-table/legacy`, and put the columns of a column
helper into `helper.columns([...])`. It is meant for the time of the move, and its makers call it deprecated.

| 1.0 | The short way |
|---|---|
| `useReactTable` | `useLegacyTable` |
| `createColumnHelper` | `legacyCreateColumnHelper` |
| `getCoreRowModel` and the others | The same names, from `/legacy` |

**The new way** names the features that a table has:

| 1.0 | 2.0 |
|---|---|
| `useReactTable({ data, columns, ... })` | `useTable({ features, data, columns })`, with `features` from `tableFeatures({ ... })` |
| `getSortedRowModel: getSortedRowModel()` | `sortedRowModel: createSortedRowModel()` in the features, beside `rowSortingFeature` |
| `createColumnHelper<Row>()` | `createColumnHelper<typeof features, Row>()` |
| `table.getState()` | `table.state` |
| `row.getVisibleCells()` | `row.getAllCells()`, or add `columnVisibilityFeature` |
| `sortingFn` of a column | `sortFn` |

The packages bring the full guide along: the checklist in `node_modules/@tanstack/table-core/skills/migrate-v8-to-v9/`,
and the React part in the same folder of `@tanstack/react-table`.

## Ghidra Server accounts

In 1.0, `mcp`, `serve`, `repositories`, `browse`, `read` and `export` set the password of the account again on the Ghidra
Server each time they signed in, to the same password. The programs on the server did not change. 2.0 never does this.

- **The first password of a new account, or one that an administrator reset, now ends after a day,** as Ghidra Server
  wants it. In 1.0, the first sign-in of the reader ended that limit without a word. Change such a password in the Ghidra
  desktop application first, then run `python3.12 mcp-servers/ghidra_login.py` again.
- An account that 1.0 already used keeps its password, and that has no end any more. If you want another one, change it.

A login of 2.0 can have the server's [address](docs/tasks/ghidra-server.md#a-name-that-only-your-machine-knows), which 1.0 does
not know. If 1.0 then says `CONFIG_INVALID`, run its `ghidra_login.py` once.

`spt replace-ghidra` now signs in to your Ghidra Server once with the new image, if SPT keeps a login. If that fails, the
exit code is 3 and the new image stays. `--without-server` leaves the server alone, as 1.0 did.

## Building images

This is only for people who build SPT's images themselves. The finished images are used as before.
All of them now start from one updated Rocky Linux 8, [`tools-base`](images/tools-base/README.md).

| What | 1.0 | 2.0 |
|---|---|---|
| Build one image from its recipe | `docker build -f images/native-rocky8/Dockerfile .` | `make native-rocky8`. It first builds the images that this one starts from |
| Another Rocky base for `native-rocky8` or `qa-native` | `--build-arg ROCKY_IMAGE=...` | `--build-arg COMPILERS_IMAGE=...`, with [the image `spt-compilers`](docs/tasks/offline-image-maintenance.md#put-the-compilers-in-the-local-registry) |
| Image in the pack for rebuilding those two | `rockylinux` | `compilers` |
| Frontend images, since 2.2.1 | `make frontend-node-toolchain`, `make frontend-browser` | `make frontend`. The old two build the same image |
| Python that builds the Ghidra reader | `python3.11` | `python3.12`. Nothing needs 3.11 any more |
| Python inside `ghidra-reader` and `qa-protocol` | 3.11 | 3.12. A protocol campaign from 1.0 goes on in 2.0, but not the other way round |
| Base of the Ghidra reader | `images/ghidra-reader/Dockerfile.base` | `images/tools-base/Dockerfile`. `make ghidra-reader` builds it |
| Lists in the Ghidra reader | `/opt/spt/rocky8-base-rpms.txt` and `rocky8-base-repos.txt` | `/opt/spt/tools-base-rpms.txt` and `tools-base-repos.txt` |
| `VOLUME /artifacts` in `spt-tools-base` | Yes | No. Add the line to your own image if you rely on it. `search` and `scanners` still have it |
