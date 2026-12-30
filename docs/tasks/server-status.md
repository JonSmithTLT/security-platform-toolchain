# See what the servers are doing

`spt servers` shows whether the [always-running servers](mcp-servers.md) are
well, what each one does now and what went wrong last. Agents, scripts and
sites get the same facts, and each server writes one log line for every call.

## Look at all servers

In the repository folder:

```bash
python3.12 mcp-servers/status.py
```

`spt servers` is the same in any folder. To have what is wrong repaired, choose `Is everything OK?` in [the menu](menu.md). The options go after either one.

```text
✓ spt-source  ready     up 4 min   1 running, 0 waiting   12 answered, 3 refused or failed   1.2 GB of 8.0 GB memory
    › trace_source for claude-code/2.1.358 a82b9e, 9 s: Reading the C code: 267 of 849 (31%)
    2 repositories to search
    Last refused or failed call: trace_source, TRACE_NOT_READY, 2026-12-25T06:32:24Z
...
```

| Option | What it does |
|---|---|
| `--watch` | Shows it again every 2 seconds until you press Ctrl+C. `--watch 10` takes 10 seconds |
| `--json` | Prints everything that the servers say, for a program, as [an answer](answers.md) with the health of each server under `data.servers` |
| `--home FOLDER` | Reads the settings from here, if you gave `setup.py` a `--home` |

Below the servers it shows each settings file of Claude Code and Codex: those that a setup wrote
to, and those of the clients that your shell finds. It starts SPT's entries as the client does. It
also names other entries that lead to these servers or to an old port. When
one does not work, it says why, and at the end the command that repairs it. With `--json` this is in
`data.clients`: for each server null, or what is wrong. With `--watch` the clients are tried once, at the start.

If a second setup of yours runs too, the last line says from which folder, on which ports and for which clients. With `--json`
this is in `data.other_setups`.

If the servers run from the folder of a setup with another `HOME`, the command reads that folder and says so.

The exit code is about the servers only: 0 when every server is ready or starting, 1 when one is not,
and 2 when there is no setup. With 2, `--json` prints an answer with the
error code `NO_SETUP`, and the reason is also on standard error.

| State | Meaning |
|---|---|
| `ready` | It answers calls |
| `starting` | It cannot answer yet. The line below says at which step it is |
| `failing` | It runs but cannot do its work. The line below says why, such as a login that the Ghidra Server refused. `spt-search` can still answer from what it has when a folder is missing, but that gets old |
| `stuck` | Too many calls hang at once. Docker starts the server again within a minute |
| `down` | Nothing usable answers. The line below says why, from what Docker or the last setup says about it, such as a missing image or a port that another program has |

## While something is indexed

`spt servers` says what is being read, the step, how far it is and since when:

```text
✓ spt-search  ready     up 12 min   0 running, 0 waiting   7 answered, 0 refused or failed   402 MB of 3.0 GB memory
    3 collections in the index, the last one added 2026-12-30T02:03:37Z, 1 waiting
    Indexing firmware.elf@1f2e3d4c5b6a: Reading the records, 293,000 of 890,000 (32%). It runs since 2026-12-30T02:08:50Z. A restart cut it off 1 time, the last one at 2026-12-30T02:08:50Z
```

An import of something new is saved every 30 seconds, so a restart loses at most that. It then reads the export from its start again, but keeps what the index
has, which is quicker. An update of a collection that is there already appears all at once, so a restart begins that one again.
After the records, it checks the whole export, which counts from 0 again. If nothing moves for a minute, the line says for how long.

An agent that searches meanwhile gets the gap `NOT_INDEXED_YET` with the same step. It never sees half of a program.

## While a call takes long

A call that cannot work is refused at once, with a code, the reason and what to do.
One that takes long says at which step it is:

- **Claude Code** shows the step under the call, such as `Reading the C code:
  267 of 849 (31%)`.
- **Codex** shows only that the call runs and for how many seconds.
- **Any agent** can call the tool `server_status`, which every server has. It answers
  at once, also while the server is busy.
- **A client of your own** gets the steps as MCP progress messages if it sends a
  `progressToken` and accepts `text/event-stream`.

Progress messages do not make a client wait longer. Claude Code and Codex still stop
at their own time limit. So a server answers before that:

| Server | After | The answer |
|---|---|---|
| `spt-ghidra` | 100 seconds | `STILL_WORKING` with the step. The work goes on, and the same call sent again gets the result. It is kept for 5 minutes. If nobody asks for 10 minutes and another call waits, the work ends |
| `spt-source` | About 13 seconds, only for a trace. Up to a minute while other traces run | `TRACE_NOT_READY` with the step. The same call sent again goes on from there |

## Read the log

```bash
cd ~/.config/spt-mcp && docker compose logs --tail 20 source
```

The other names are `search` and `ghidra`. Each call has one line when it ends: the time,
its number, the tool, the client, the result and how long it took.

```text
2026-12-25T06:31:40Z [INFO ] spt-source starts, version 3466a7261a1e.
2026-12-25T06:31:57Z [INFO ] call 1 trace_source from claude-code/2.1.358 a82b9e: TRACE_NOT_READY in 13.2 s
2026-12-25T06:32:09Z [INFO ] call 2 trace_source from claude-code/2.1.358 a82b9e: ok in 11.8 s
```

If a process of `spt-source` was stopped while it read a project, an `[ERROR]` line says so, mostly
because the memory ran out. `spt servers` then says `Out of memory 1 time since the start`.

The client is what the program calls itself, and a short code that is the
same for all calls of one session. A line never has what somebody asked, an answer,
a path, a token or a password. Refused requests, such as those without the right token,
share one line a minute, so that they cannot push the others out. So do
messages of libraries, one line for each kind, such as about a request that nothing could read. Requests that are no call, such as one that lists the tools, have no line.

These options of `setup.py` change the log. The value is kept for later setups:

| Option | What it does |
|---|---|
| `--log-level info` | The default: a line for each call |
| `--log-level debug` | Also each step of a call and Ghidra's own messages. **These can name programs, folders and accounts.** The password is taken out |
| `--log-level warn` | Only what needs attention |
| `--log-format json` | One JSON object in each line, for a program that reads the logs. `text` is the default |

`spt-search` also writes a line for each step of an import, when a restart cut one off, when a question was given up, and when the index is checked.

Docker keeps up to 30 MB of log for each server and drops the oldest lines. It also
drops them when the container is made again, which a new setup can do.

## Ask from a script or a site

```bash
curl --silent --noproxy '*' --header "Authorization: Bearer $(cat ~/.config/spt-mcp/token)" \
  http://127.0.0.1:8801/v1/health
```

Every server has this address, on its own port. It gives [an answer](answers.md) whose `data` is a `spt.server-health/2`:

| Field | What it says |
|---|---|
| `state`, `problem` | As above. `problem` is null, or a `code` and a `message` |
| `version`, `image`, `started`, `uptime_seconds` | What runs, and since when. The same `version` means the same programs |
| `running`, `waiting`, `work` | The calls now. `work` has the tool, the client, the step, `done` and `total` where they are known, and the seconds |
| `calls` | Good and failed calls since the start, how often each error code came, and the last one. `refused_requests` counts requests that were no call, but not the first question of a client that knows a newer version of MCP, and `library_messages` what libraries reported, such as a request that nothing could read |
| `resources` | Memory with its limit, open files and threads. `killed_for_memory` counts the programs that the kernel ended since the start of the container because the memory ran out. It is null if that cannot be read |
| `details` | What only this server knows, see below. With `seconds_old`, the server was too busy to say it again, and this is what it said before |
| `details_problem` | Null, or why `details` are old or missing. Then the answer is `partial` |

| Server | `details` |
|---|---|
| `spt-source` | How many repositories can be searched, how many cannot, and the memory of the trace process |
| `spt-search` | Collections, waiting and failed imports, what it indexes now, when it added something last, the size of the index and the free disk space. `checked_seconds_ago` grows during a long import. `indexing` has the collection, the step, `done` and `total`, when it began, `moved_seconds_ago`, and in `interrupted` how often a restart cut it off. `last_restart` says when and why the server was started again if it did not stop as it should, and `index_made_again` when a damaged index was replaced |
| `spt-ghidra` | Whether it is signed in, how long ago the Ghidra Server last answered, when it tries again, the number of clients, and each open program with its path and revision. An agent that calls `server_status` sees only its own programs, and how many others are open |

Look at `data.state`. The HTTP status is 200 and `status` is `ok` also for a server that
is `failing`, because that is a good answer to the question how it is. Ask every few seconds at most.

`/healthz` needs no token and says only whether the server answers. Docker uses it.
It stays good while the Ghidra Server is away, because a restart would not help.

## Limits

- The counts start again at 0 with the server.
- `spt-ghidra` runs one call at a time, so the others show as waiting.
- While Ghidra loads one large program, the step does not say how far it is.
- Nothing sends a message when a server fails. A script can ask, or read the exit
  code of `status.py`.
