# Search exported Ghidra programs

`spt-search` finds functions, data types, strings and globals in every program
that you exported in full from Ghidra. Agents search with three tools. A
dashboard or a script can send the same questions over HTTP, from the command
line or from Python. Neither needs Ghidra to be running.

It is a keyword search. It finds words, parts of names, numbers and addresses,
not meanings.

## Add a program

1. [Set up the servers](mcp-servers.md) once. The setup makes the folder
   `~/spt-exports`, or takes yours with `--exports`.
2. [Export the program](ghidra-verbose-export.md) with `export-verbose`, into a
   folder of its own in there.

That is all. The server looks for finished exports every 15 seconds and indexes
them one after another. You can delete the export afterwards, because the index
keeps a copy of every record. An export that is still running, or still being copied, is
not indexed until it is complete.

| You export | What the index does |
|---|---|
| A later revision of the same program on a Ghidra Server | Replaces the program. Only records that differ are written again. |
| An earlier revision | Skips it. |
| A local binary that was built again | Adds another program. Its name ends with the first 12 digits of the binary's SHA-256. |
| A damaged export | Changes nothing and reports the job as failed. It tries again twice, five minutes apart. An export with a part that is missing or too short stays under `unfinished`. |

## What agents see

| Tool | Answer |
|---|---|
| `collection_status` | The programs with their revision or digest, what is missing from each, and imports that run or failed |
| `search` | The best records first, with program, revision, address and up to three lines that match |
| `get_evidence` | One record in full: decompiled C, callers, callees, strings, constants, types, comments and instructions |

What a query finds:

| Query | Finds |
|---|---|
| `readSensorValue` | That name first, then the code that mentions it |
| `sensor value` | Both words anywhere, also inside `readSensorValue` |
| `ensorVal` | Names that contain it |
| `calib*` | Words that begin with it |
| `"sensor lost"` | The words next to each other |
| `0x1f40` or `8000` | The constant, however Ghidra shows it |
| `0x101120` | The record at this address, or the function around it |

Every word must match. If no record has them all, records with some of them
come back, and `matched` says `any_word`. `program`, `kind` and `field` narrow a
search. A field that is too long for one answer is named in `omitted` and can
be read in parts. `incomplete` says that more records match than the pages can
list, so narrow the search.

Decompiled code is Ghidra's reading of the binary, and a name can be a person's
guess. Cite the program, its revision and the address.

## Use it from a dashboard

Send a JSON `POST` with the token of the setup, from the same machine.

```bash
header="Authorization: $(jq -r .Authorization ~/.config/spt-mcp/headers.json)"
curl --noproxy '*' -H "$header" -H 'Content-Type: application/json' \
    -d '{"query": "sensor value", "limit": 5}' http://127.0.0.1:8803/v1/search
```

| Path | Body | Result |
|---|---|---|
| `/v1/import` | `{"export": "folder"}`, below the exports folder | A job. The same export always has the same job, so a repeated request does no work twice. A failed one is tried again. |
| `/v1/job` | `{"job": "..."}` | `state` is `queued`, `running`, `done`, `skipped` or `failed`. `done` and `total` count records while it runs. |
| `/v1/status` | `{}` | The same as `collection_status` |
| `/v1/search` | `query`, and optional `program`, `kind`, `field`, `limit`, `cursor` | The same as `search` |
| `/v1/evidence` | `evidence`, and optional `field`, `offset` | The same as `get_evidence` |

Every answer of these paths has `status`, `result` and `error`. An error has a
stable `code`. A request that the server refuses before that, such as one with a
wrong token (`401`), gets only `{"error": "text"}`, so check the HTTP status first.
`/v1/import` is optional, because new exports are found anyway. It tells the
dashboard which job to watch. It does not start the export: that is still
`export-verbose`.

## Use it without a server

The command and the module need only Python 3.12 with SQLite, from a checkout.
They keep an index of their own in `~/.local/share/spt-search`.

```bash
python3.12 -m commands.program_search import ~/spt-exports/temperature
python3.12 -m commands.program_search search 'sensor value' --limit 5
python3.12 -m commands.program_search evidence 'temperature@0123456789ab#0123456789abcdef'
```

```python
from commands import search_index
reply = search_index.search("index.sqlite", "sensor value", kind="function")
```

`remove` takes a program out. In the server's index it stays out until you
export it again, or import it by name with `/v1/import`. An import of the same
program that failed a moment ago is still tried again. If `remove` answers
`INDEX_BUSY`, wait for the running import.

To make the index again, delete the files `index.sqlite*` in
`~/.config/spt-mcp/index`. The server notices when it has finished the imports
that already wait. Only programs whose export is still in the exports folder
come back, also those that you took out with `remove`. To put back a copy of the
index, stop the server, replace the files and start the server again before you
change the index with the command.

```bash
cd ~/.config/spt-mcp
docker compose exec search python3 -m commands.program_search \
    --index /index/index.sqlite remove 'temperature@0123456789ab'
```

## Limits

- The index has only what the export has. Functions that Ghidra did not finish
  in time are found by name only, and `collection_status` counts them.
- A function without symbols is called `FUN_...`. Search for its strings,
  constants and calls.
- Exports can lie up to four folders deep. Links to folders are not followed.
- An export with a single record of more than 256 MiB is refused.
- One revision of each server program is kept.
- One program at a time is indexed. Searches go on meanwhile.
- Source code and documents are not in this index. Use
  [source search](mcp-servers.md) for source.
