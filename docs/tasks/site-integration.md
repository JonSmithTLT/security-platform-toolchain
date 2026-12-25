# Connect a site or a program to SPT

**Bottom line:** a site can search over HTTP, call the agent tools with one
`POST`, and start jobs with `docker run`. This guide has a real request, answer
and failure for each, and the [rules](#best-practices) that keep a site correct
when something is slow, stopped or changed. Before you write a parser, read
[the answer formats](#answer-formats): each part has its own.

| Your site wants to | Use | It gets |
|---|---|---|
| Search programs, source and documents together | [`/v1/search` and `/v1/evidence`](#search) | JSON, in pages |
| Find exact text in Git, or trace a C field | [The `spt-source` tools](#find-text-and-trace-code) | Text for a search, JSON for a trace |
| Ask about programs on a Ghidra Server | [The `spt-ghidra` tools](#ask-about-programs-on-a-ghidra-server) | JSON |
| Know whether the servers are well | [`/v1/health`](#ask-whether-a-server-is-well) | JSON |
| Export a program, fuzz or scan | [A job](#run-a-job) | A folder with JSON files, and progress while it runs |

## Answer formats

**SPT has no common answer format.** Each server and each kind of job answers in its own
way, so one parser for everything does not work. Plan one small reader for each row that
you use:

| Source | A good answer | An error | An answer that is not complete |
|---|---|---|---|
| `/v1/...` of `spt-search` | JSON: `status`, `result`, `error` | HTTP 4xx or 5xx, and `error.code` with `error.message`. A refused request has only `{"error": "text"}` | `next_cursor` is not null, `incomplete` is true, or `not_indexed_yet` is not empty |
| `spt-search` tools, `trace_source` and `list_repositories` | A tool answer with JSON: `status`, and `result` or `repositories` | `isError` is true, and `error.code` with `error.message` | Search: as above. Trace: `page.next_cursor`, `gaps`, or `status` is `unknown` or `ambiguous` |
| `search_source` | A tool answer with **plain text**: lines of `path:line:text`, then one line in brackets | `isError` is true, and the text `CODE: message` | The last line says `NOT COMPLETE` with a `start` to go on, or `Lines 1 to 2 of 6` with an `offset` |
| `/v1/health` of every server | JSON of its own: `state`, `problem`, `calls` and more, without `status` or `result` | `state` is `failing`, with `problem`. The HTTP status is **still 200** | |
| `spt-ghidra` tools | A tool answer with JSON: `status`, `source`, `records`, `page`. Many put what they found in `records[0].rows` | `isError` is true, and `error.code` with `error.message`. `status`, `records` and `page` are always there | `page.next_offset`, `more.next` or `unfinished` in a record, or `unknown` is not empty |
| `export-verbose` | One line of JSON on stdout: `status`, `result`, `error`. The records are files with one JSON object on each line | `error.code` with `error.message` on stdout. For a wrong option only text on stderr | `result.timeouts`, `errors` or `decompile_errors` is above 0, or `analysis_timed_out` is true, although `status` is `ok` and the exit code is 0 |
| `fuzz`, `replay` and protocol fuzzing | One line of JSON on stdout: `status`, `exit_code`, `error_code`, `message`. The findings are in `results/.../tool-result.json` | The same line. If the job was refused before its start, only text on stderr | `cancelled` is true, or `stop_reason` says why it ended |
| Scanners | `job-report.json` in the output folder. Nothing on stdout is JSON | `status` is `error` in that file, with `reason`. `failure` means findings | An exit code other than 0 and 10 |

**A tool answer holds its JSON twice.** The three `/mcp` servers wrap every answer in the
same envelope. `result.structuredContent` is real JSON. `result.content[0].text` is the same
JSON **as a string**, for clients that show only text:

```json
{"jsonrpc": "2.0", "id": 1, "result": {"isError": false,
 "content": [{"type": "text", "text": "{\"status\":\"ok\",\"result\":{...}}"}],
 "structuredContent": {"status": "ok", "result": {...}}}}
```

So take a tool answer apart in this order:

1. If the HTTP status is not 200, show the body as text. It can be `{"error": "text"}`, an
   `error` of the envelope, or no JSON at all, such as `Invalid Host header`.
2. If the envelope has `error` and no `result`, the call itself was wrong.
3. If there is a `structuredContent`, use it and leave the text alone. Look at its `status`,
   because `unknown` and `ambiguous` are not errors.
4. If there is none, the text is all there is. That is so for `search_source`, and on every server for
   a tool name that does not exist.

## Set up a sample

You need `curl`, `jq`, `git`, Python 3.12, Docker, and the images
[search](../images/search.md#get-it), [ghidra-reader](../images/ghidra-reader.md#get-it),
[qa-native](../images/qa-native.md#get-it) and [scanners](../images/scanners.md#get-it).
Paste the blocks of this guide in order, in one terminal, starting in the repository
folder. All files go below `~/spt-try/site`. This block compiles a small program and
starts the servers for it on ports of their own, in about 10 seconds:

```bash
try=~/spt-try/site
spt=registry.internal/security-platform
me="$(id -u):$(id -g)"
mkdir -p $try/projects/weather $try/documents $try/exports $try/programs
cp examples/ghidra-reader/settings.c $try/projects/weather/
git -C $try/projects/weather init -q
git -C $try/projects/weather add .
git -C $try/projects/weather -c user.name=me -c user.email=me@localhost commit -qm first
echo 'Call `raise_backup()` to make the backup timeout longer.' > $try/documents/notes.md
docker run --rm --network none --user "$me" -v $try:/w -w /w --entrypoint gcc \
    $spt/spt-qa-native:latest -g -O1 projects/weather/settings.c -o programs/settings
python3.12 mcp-servers/setup.py --no-clients --home $try/settings \
    --projects $try/projects --documents $try/documents --exports $try/exports \
    --source-port 8821 --search-port 8823
```

For real work, [set the servers up once](mcp-servers.md). They then listen on ports
8801, 8802 and 8803, and the token is in `~/.config/spt-mcp`.

## Run a job

A job is one container that ends. This exports the program from Ghidra, in about 20
seconds:

```bash
docker run --rm --name site-export --network none --user "$me" \
    -v $try/programs:/sample:ro -v $try/exports:/artifacts \
    $spt/spt-ghidra-reader:latest \
    export-verbose /sample/settings --output /artifacts/settings \
    > $try/export.json 2> $try/export.log
jq -c '[.status, .result.state, .result.counts.function, .result.timeouts]' $try/export.json
```

```text
["ok","complete",{"total":29,"complete":29,"timed_out":0,"error":0},0]
```

**A program that is on a Ghidra Server** needs no file. [Store the login
once](ghidra-server.md#configure-a-source) with `python3.12 mcp-servers/ghidra_login.py`.
The job then takes the login from Docker's storage, and your site never sees the
password:

```bash
docker run --rm --name site-export --network NETWORK --user "$(id -u):60999" \
    -v "spt-ghidra-$(id -u):/run/spt:ro" -v OUTPUT_FOLDER:/artifacts \
    registry.internal/security-platform/spt-ghidra-reader:latest \
    export-verbose --repository REPOSITORY --path PATH --revision REVISION \
    --output /artifacts/NAME
```

Keep the group `60999`: only that group may read the login. The results still belong to
your user. `NETWORK` is a Docker network that reaches the server, such as `bridge`.
A resume needs the same mount.

**Start it without `-t`.** Then stdout has only the result, as one line of JSON.
With `-t` a job prints for people. The scanners print no JSON. Read their
`job-report.json`.

**Show progress from `heartbeat.json`.** It is in the job's output folder, and is
replaced in one step, so you never read half of it. This starts a fuzzing job of 20
seconds and looks at it once:

```bash
mkdir -p $try/fuzz $try/state
docker run --rm --name site-fuzz --network none --user "$me" -e JOB_ID=site-fuzz \
    -v $try/fuzz:/artifacts -v $try/state:/state $spt/spt-qa-native:latest \
    fuzz --engine afl --allow-default-seed --timeout 20 --state-dir /state \
    --build-source /opt/spt/examples/qa/native/afl_target.c \
    > $try/fuzz.json 2> $try/fuzz.log &
sleep 12
jq -c '{state, finished, elapsed_seconds, planned_seconds, crash_count}' $try/fuzz/heartbeat.json
wait
```

```text
{"state":"running","finished":false,"elapsed_seconds":10...,"planned_seconds":20,"crash_count":...}
```

| | Fuzzing | Ghidra export |
|---|---|---|
| Still running | `finished` is `false` | `phase` is not `finished`, `stopped` or `failed` |
| What to show | `elapsed_seconds` of `planned_seconds`, and the counts. 0 planned means no time limit | `step.text`, and `step.percent` if it isn't null. `step` itself is null at the end |
| Last sign of life | `timestamp` | `updated` |
| All fields | [Fuzzing reference](qa-rocky8.md#progress-for-a-program) | [Heartbeat](ghidra-verbose-export.md#heartbeat) |

Protocol fuzzing has the same file as fuzzing. A scan has none. The file can be missing for the first seconds. If
it says that the job runs but is minutes old, ask Docker whether the container is
still there. A `percent` can go back, because it is of one step and not of the whole
export.

**Stop it with `docker stop -t 60 NAME`.** The job then saves what it has. Docker's own
10 seconds can be too short. Ending the `docker run` process by force does not stop the
container, so always give it a `--name`.

| | A stopped fuzzing job | A stopped export |
|---|---|---|
| Exit code | 0, or 1 if it was still compiling | 1 |
| Says so in | `cancelled` is `true` in `job-report.json` | `error.code` is `STOPPED` on stdout |
| To go on | A new output folder and `JOB_ID`, the same `--state-dir`, and `--resume` | The same command and `--resume` |

A stop during Ghidra's analysis loses that analysis. The export itself goes on
from its last checkpoint.

**Read the result, not only the exit code.** They mean different things:

| Job | 0 | Others |
|---|---|---|
| Ghidra export | Complete. Look at `timeouts` and `errors` too: single functions can be missing | 1: not complete. `error.code` says why. 2: a wrong option, without JSON |
| `fuzz` and protocol fuzzing | It ran, **with or without findings** | 1: it failed. 2: a wrong option |
| `replay` of `qa-native` | Nothing crashed this time | 1: a crash is still there, or an input did not run to its end. 2: none did, or a wrong option |
| A scan | It scanned and found nothing | 10: it found something. Any other: **it did not scan** |

This reads the findings of the fuzzing job, and then the outcome of a scan. If AFL++ did
not find the planted bug in its 20 seconds, the first two lines are `completed` and `false`:

```bash
jq -c '[.status, .stop_reason]' $try/fuzz.json
jq '.summary.total >= 1' $try/fuzz/results/fuzzing/tool-result.json
mkdir -p $try/source $try/scan
echo "token = 'ghp_$(echo spt | sha256sum | head -c 36)'" > $try/source/settings.py
code=0
docker run --rm --network none --user "$me" -e JOB_ID=site-scan \
    -v $try/source:/workspace:ro -v $try/scan:/artifacts \
    $spt/spt-scanners:latest run-secrets > $try/scan.log 2>&1 || code=$?
echo "exit code $code"
jq -c '[.status, .finding_count]' $try/scan/job-report.json
```

```text
["success","crash_found"]
true
exit code 10
["failure",1]
```

**A failure can have JSON or only text.** The first command here fails inside the job.
The second one is refused before the job starts, so stdout is empty and the reason is on stderr:

```bash
mkdir -p $try/empty
docker run --rm --network none --user "$me" -e JOB_ID=no-seeds \
    -v $try/empty:/artifacts $spt/spt-qa-native:latest \
    fuzz --engine afl --timeout 5 --build-source /opt/spt/examples/qa/native/afl_target.c \
    2> /dev/null | jq -c '[.status, .exit_code, .error_code]'
docker run --rm --network none --user "$me" -e JOB_ID=again \
    -v $try/fuzz:/artifacts $spt/spt-qa-native:latest \
    fuzz --engine afl --allow-default-seed --timeout 5 \
    --build-source /opt/spt/examples/qa/native/afl_target.c || echo "exit code $?"
```

```text
["error",1,"EMPTY_CORPUS"]
qa-native: mount a fresh empty output directory at ARTIFACTS_DIR
exit code 1
```

So keep the exit code and the end of stderr of every job, and show them if stdout
has no JSON.

## Search

The search server finds a finished export by itself within about 15 seconds. To know
when it is ready, ask for the import and watch its job:

```bash
header="Authorization: $(jq -r .Authorization $try/settings/headers.json)"
ask() {
    curl -s --noproxy '*' --max-time 60 -H "$header" -H 'Content-Type: application/json' \
        -d "$2" http://127.0.0.1:8823/v1/$1
}
job=$(ask import '{"export": "settings"}' | jq -r .result.job)
for _ in $(seq 60); do
    state=$(ask job "{\"job\": \"$job\"}" | jq -r .result.state)
    case $state in queued|running) sleep 1 ;; *) break ;; esac
done
echo "$state"
if [ "$state" = done ]; then
    ask search '{"query": "raise_backup", "kind": "function", "limit": 1}' |
        jq '.result.hits[0] | {collection, name, address, evidence, links: [.links[] | {where, certainty}]}'
else
    ask job "{\"job\": \"$job\"}" | jq -c '[.result.state, .result.error, .error]'
fi
```

```text
done
...
  "name": "raise_backup",
...
      "where": "settings.c:33",
      "certainty": "likely"
...
      "where": "notes.md:1",
      "certainty": "likely"
```

**Only `done` means that this export can be searched.** In every other case a search still answers, but from
what the index held before, so do not show its hits as the new ones:

| `state` | What to do |
|---|---|
| `queued`, `running` | Go on waiting. `done` of `total` says how far it is. A large export can take longer than the minute that this example waits |
| `skipped` | The index kept what it has. Show `error.code` and `error.message` of the job, such as `EXPORT_OLDER` or `EXPORT_NARROWER` |
| `failed` | Show the same two. The server tries again twice, five minutes apart. If it still fails, export the program again |

If `/v1/import` itself fails, there is no job. Its `error.code` says why, such as `EXPORT_INCOMPLETE`.

`/v1/evidence` opens a hit with its `evidence` value. A field that is too long is
named in `omitted`: ask for it with `field`, and go on with `offset` from
`next_offset` until that is null. [All paths and options](program-search.md#use-it-from-a-dashboard).

**Pages.** Send the same question again with `cursor` from `next_cursor`, until it
is null. `limit` is 50 at most. A cursor belongs to one question and one state of the
index:

```bash
ask search '{"query": "backup", "limit": 2}' > $try/page.json
cursor=$(jq -r .result.next_cursor $try/page.json)
ask search "{\"query\": \"backup\", \"limit\": 2, \"cursor\": \"$cursor\"}" | jq '.result.hits | length'
ask search "{\"query\": \"primary\", \"limit\": 2, \"cursor\": \"$cursor\"}" | jq -c '[.status, .error.code]'
```

```text
2
["error","INVALID_CURSOR"]
```

If a program, repository or document changes between two pages, you get
`INDEX_CHANGED`. Start again without a cursor, and drop the pages that you have. If
`incomplete` is true, there are more hits than the pages can list, so ask a narrower question.

**No hit is not an error.** The answer is `ok` with an empty `hits`. Before you show
"nothing found", look at `not_indexed_yet` in the answer, and in `/v1/status` at
`missing` of each collection, `jobs`, `unfinished`, `unreadable` and `not_readable_repositories`.

## Find text and trace code

The tools for agents speak MCP over HTTP. An MCP library works, and so does one plain
`POST` for each call. The answer is JSON and not a stream, unless you ask for
[progress](#show-the-progress-of-a-long-call). `spt-source` and `spt-search` need no session header.

```bash
tool() {
    jq -n --arg name "$2" --argjson arguments "$3" \
        '{jsonrpc: "2.0", id: 1, method: "tools/call", params: {$name, $arguments}}' |
        curl -s --noproxy '*' --max-time 120 -H "$header" -H 'Content-Type: application/json' \
            -H 'Accept: application/json, text/event-stream' -d @- http://127.0.0.1:$1/mcp
}
tool 8821 trace_source '{"repository": "weather", "name": "settings.backup.timeout_ms"}' |
    jq -c '.result.structuredContent | .status, (.result.sites[] | [.at, .function, .kind])'
tool 8821 search_source '{"repository": "weather", "query": "timeout_ms", "limit": 1}' |
    jq -r '.result.content[0].text'
```

```text
"ok"
["settings.c:33","raise_backup","rmw"]
["settings.c:36","clear_backup","write"]
["settings.c:39","store","write"]
settings.c:11:    uint32_t timeout_ms;
[weather at ... Lines 1 to 1 of 6. Narrow it with path or a longer query, or go on with offset 1.]
```

- **`search_source` answers in text.** [The others have JSON](#answer-formats). A program that wants JSON for exact text runs
  [the command](source-search.md) `commands.source_search` from a checkout.
- **Pages.** A trace has `page.next_cursor`. Repeat the call with it as `cursor`, and with
  `commit` from `result.source`. A text search goes on with `offset`, and with the
  commit from its last line.
- **A text search can run out of time.** In a very large project the last line then says `NOT
  COMPLETE` and names a file. Send the same search with that file as `start` and without `offset`. Until
  that line is gone, `No line matches` is true only for the files searched so far.
- **A trace has more answers than yes and no.** `ambiguous` has `candidates` to choose
  from. `unknown` means that something could hide a use. Show it as "not known",
  never as "none". [All of them](source-trace.md#read-the-status-and-the-gaps).
- **The first trace of a large project takes several calls.** On `TRACE_NOT_READY`, send the
  same call again. The server goes on reading in between, about 5 minutes for a project like PostgreSQL.

**A failed tool call has HTTP status 200.** Look at `isError`:

```bash
tool 8821 trace_source '{"repository": "weather"}' |
    jq -c '[.result.isError, .result.structuredContent.error.code]'
tool 8821 search_source '{"repository": "weather", "query": "(", "mode": "regex"}' |
    jq -c '[.result.isError, .result.content[0].text[:15]]'
```

```text
[true,"INVALID_REQUEST"]
[true,"INVALID_PATTERN"]
```

### Show the progress of a long call

A call that sends a `progressToken` gets a stream with the steps, and the answer as its last message.
All three servers can do this. Each `data:` line is one JSON object:

```bash
jq -n '{jsonrpc: "2.0", id: 1, method: "tools/call", params: {name: "trace_source",
        arguments: {repository: "weather", name: "settings.backup.timeout_ms"}, _meta: {progressToken: "a"}}}' |
    curl -sN --noproxy '*' --max-time 120 -H "$header" -H 'Content-Type: application/json' \
        -H 'Accept: application/json, text/event-stream' -d @- http://127.0.0.1:8821/mcp |
    sed -n 's/^data: //p' | jq -r '.params.message // .result.structuredContent.status'
```

```text
ok
```

This project is too small to show a step. In a large one, lines such as
`Reading the C code: 2 of 30 (6%)` come first. They are for people, so show them and don't
take them apart.

## Ask about programs on a Ghidra Server

`spt-ghidra` is there only if you [added your server](mcp-servers.md#add-your-ghidra-server).
It takes the same `POST`, with one difference: **it keeps the programs that you open.**
Make a first call that opens nothing, such as `browse`. Take the `Mcp-Session-Id` header from its
answer and send it with every later call. Use one for each user or task. All callers without the
header share one set of programs, and can lose them to each other.

1. `browse` with `{"repository": "Broker", "path": "/products/v1"}` gives each program with
   its `path` and `revision`.
2. `open_program` with `repository`, `program_path` and `revision` gives a `program_id`.
3. `find_function` with `{"program_ids": ["..."], "query": "raise_backup"}` gives the
   function with its address. [All tools](ghidra-research.md).
4. `close_program` with the `program_id` makes room. Four can be open.

Its answers have `status`, `source`, `records`, `page` and `error`. An answer looks like this,
with some fields left out:

```json
{"schema": "spt.tool-result/2", "tool": "find_function", "status": "ok",
 "source": {"repository": "Broker", "program_path": "/products/v1/settings", "revision": 2},
 "records": [{"answer": "found", "rows": [{"program": "settings", "id": "function:0040059d", "name": "raise_backup"}]}],
 "error": null}
```

With another header or none, or after a restart of the server, the same call fails with
`UNKNOWN_PROGRAM` in `error.code`.
Open the program again. To show many functions of one program, export it and use the search
instead: calls to Ghidra run one after the other.

## Ask whether a server is well

Every server answers at `/v1/health` on its own port, also while it is busy:

```bash
curl -s --noproxy '*' --max-time 10 -H "$header" http://127.0.0.1:8823/v1/health |
    jq -c '[.schema, .state, .problem, .details.collections]'
```

```text
["spt.server-health/1","ready",null,3]
```

Look at `state` and not at the HTTP status, which is 200 also for a server that is `failing`. No answer
means that it is down. `work` says what a server does now and how far it is. Ask every few
seconds at most. [All fields, and the log](server-status.md#ask-from-a-script-or-a-site).

## Best practices

**Token and access**

- Call SPT from your server, never from the page in the browser. The token opens all
  servers of the setup, and they refuse requests from other web pages.
- Run your site as the user who ran the setup. Only that user can read `headers.json`. Don't open the
  file to others.
- Read `headers.json` when you need it, and do not copy the token into your settings or logs.
  After a `401`, read it once more, because it may have been replaced.
- Everyone who can use your site sees what SPT sees: every commit of every repository
  in the projects folder. SPT does not know your users, so check their rights yourself.
- Access to Docker is as good as root on that machine. Let a small service of your own start jobs from a fixed
  list. [Everyone who may use Docker](ghidra-server.md#where-the-login-is-kept) can also read the stored
  Ghidra password. Pass the arguments as a list and not through a shell, and never take an
  image, a mount or an option from a request.

**Where your site runs**

- The servers listen on `127.0.0.1` only. A site in a container reaches them with
  `--network host`. On the network of the setup (`docker network ls | grep spt-mcp`),
  `http://search:8000/v1/search` works too. For `/mcp`, also send the header
  `Host: localhost:8000`, or you get `421`.
- Skip your proxy for `127.0.0.1`, as `--noproxy` does above.

**Time and repeats**

| You see | Do this |
|---|---|
| Nothing yet | Wait up to 60 seconds for `/v1`, and 120 for a tool. A call can stand in a queue for 30 to 45 seconds first |
| No connection, or it breaks off | The server is starting again. Try for a minute. Searches and traces can be repeated safely |
| `503`, `SEARCH_BUSY`, `BUSY` or `STARTING` | Send it again after a few seconds, a few times |
| `TRACE_NOT_READY` | Send the same call again, at once or later. The server goes on reading |
| `STILL_WORKING` from `spt-ghidra` | Send the same call again. The work goes on, and its answer is kept for 5 minutes |
| `INDEX_CHANGED` or `CURSOR_STALE` | Start again at the first page |
| `504` or `SEARCH_TIMEOUT` | Ask something narrower |
| `INDEX_UPGRADING` | Try again in a few minutes. After ten, look at the log of `spt-search` |
| `BUILD_CHANGED` in a trace | Start again without the cursor |
| `TRACE_LIMIT` | There is too much C code for the server's memory. Show the message: it names folders that fit as `path`. Uses outside the folder are then missing |
| `500` or `SEARCH_FAILED` | Look at [the log of the server](server-status.md#read-the-log) |
| `401` | Read the token again, once |
| Any other `4xx` or tool error | Do not repeat it. The question is wrong, or what it names is not there |

- Check the HTTP status first. A `401`, `405`, `413`, `415`, or a `404` for a wrong path has only `{"error": "text"}`.
  Other answers of `/v1` have `status`, `result` and `error`, and `error.code` stays the same
  when the text of `message` changes.
- Give a job no time limit of your own. An export can take days. Show its progress and
  a stop button instead, and set [its own limits](ghidra-verbose-export.md#time-limits).

**Results**

- Make the folder that you mount yourself first, or it belongs to root. A fuzzing job needs a new, empty one
  and a new `JOB_ID`. For an export, the `--output` folder in it must not exist yet. Run jobs as the user of your site, because only that user can
  read most of the results.
- Treat names, strings, code and messages as text from a stranger. They come from the program or
  project that you look at. Escape them in HTML, and never put them in a command.
- Store what a person can check later: the program with its revision or SHA-256 and the address,
  or the repository, commit, path and line. An `evidence` value ends with
  `EVIDENCE_UNKNOWN` when its record leaves the index.
- Show `certainty` next to a link, and `possible` or `sure: false` as a maybe.
- Paths in a job report are those inside the container. `/artifacts/...` is your output folder.
- Skip fields that you don't know, and don't fail on them.

## What can still change

| Part | What it says about itself |
|---|---|
| Ghidra export and its heartbeat | `spt.ghidra-verbose/1-draft` and `spt.ghidra-verbose-heartbeat/1-draft`: drafts. New fields can come. [A renamed or removed one](ghidra-verbose-export.md#format-changes) brings a new version |
| `spt-ghidra` tools | `spt.tool-result/2`. The research tools are experimental: arguments and answers can change |
| `job-report.json`, `tool-result.json` and most other job files | `schema_version` `1.0.0`, with a [schema](../../schemas/). Fields can be added |
| `heartbeat.json` of a fuzzing job | No version in it, so no promise yet |
| `/v1/health` | `spt.server-health/1` |
| Other `/v1/` paths, and the `spt-source` and `spt-search` tools | No promise yet. `tools/list` gives the current arguments |
| Printed text, summaries and `message` | For people. Don't take them apart |

Keep the version of the image with each result, and try your site against a new image
before you switch.

## Limits

- No server starts an export, a fuzzing job or a scan for you, and none sends you a message when one ends. Your
  site starts the container and reads `heartbeat.json`. Only the imports into the search index start by themselves.
- There is one token for all, without users or rights.
- `run-secrets` writes no `tool-result.json`. Its count is in `job-report.json`, and its full
  report in `results/secrets/raw/`.
- [native-rocky8](native-ci.md), the web images and fuzzing
  [a server in its own container](qa-rocky8.md#a-target-in-its-own-container) were not tried for this guide.

## Clean up

```bash
docker compose --project-directory $try/settings down
```

Then delete `~/spt-try/site`. To run the guide again, do both first.
