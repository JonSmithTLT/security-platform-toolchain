# ghidra-reader

**Bottom line:** runs Ghidra without its window. It turns a program into
decompiled C, names, strings and types that you can search, and lets agents read
the programs on your Ghidra Server without being able to change them.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-ghidra-reader:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user. About 2 GB of free memory, more for a large program |
| **Network** | None for a program on disk. A Ghidra Server only if you use one |
| **Size** | 1.7 GB, or 850 MB to transfer |

## Use it for

**Short way in your project:** [`spt run export PROGRAM`](../tasks/runs.md).

| To | Command |
|---|---|
| Get everything about a program as text: C, callers, strings, types | `export-verbose` |
| Run a Ghidra script of your own | `run-script` |
| Let an agent research the programs on your Ghidra Server | [The always-running server](../tasks/mcp-servers.md#add-your-ghidra-server) |
| Let an agent research a project on disk | [`mcp --local-project`](../tasks/ghidra-local.md#read-a-local-project-with-an-agent) |

To search many exported programs at once, add them to
[program search](../tasks/program-search.md).

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load ghidra-reader
```

Or build it from the repository, with internet and Python 3.12:

```bash
make ghidra-reader
```

`docker image ls | grep ghidra-reader` shows it when it is there.

## First run

This exports `rev`, a small Linux program that is in the image, and then asks
which of its functions has the text "write error". It takes about 20 seconds, shows progress
every few seconds, and needs `jq` for the question.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/ghidra-reader
# Keep an earlier export under another name.
if [ -e $try/export ]; then mv $try/export $try/export.$(date +%s); fi
mkdir -p $try/export
docker run --rm --network none --entrypoint cat \
    registry.internal/security-platform/spt-ghidra-reader:latest /usr/bin/rev > $try/rev
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$try:/sample:ro" -v "$try/export:/artifacts" \
    registry.internal/security-platform/spt-ghidra-reader:latest \
    export-verbose /sample/rev --output /artifacts/rev
jq -r 'select(any(.strings[]?; tostring | contains("write error"))) | .decompiled.c' \
    $try/export/rev/records/function-*.jsonl
```

A good run ends the export with `ok`, or with `partial` and what is missing. Here that is the members
of one struct, which `rev` doesn't tell. Then it prints that function in C:

```text
{"schema": "spt.answer/1", "data_schema": "spt.program-export/1", "status": "partial", "gaps": [{"code": "TYPES_EMPTY"
...
"write error"
```

`rev` has no names for its own functions, so Ghidra calls them `FUN_` and an
address.

## Use it on your own work

Put your program in a folder and run the same command with its name. `-t` shows
progress and a summary to read:

```bash
cd MY_FOLDER
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
mkdir -p $spt/exports
docker run -t --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD:/sample:ro" -v $spt/exports:/artifacts \
    registry.internal/security-platform/spt-ghidra-reader:latest \
    export-verbose /sample/MY_PROGRAM --output /artifacts/MY_PROGRAM
```

- **A large program** can take hours. If it stops, run the same command with
  `--resume` and it goes on. Ghidra gets half of the memory
  that the container can use. [Give it more](../tasks/ghidra-verbose-export.md#memory) with
  `--heap-mb`.
- **A program on your Ghidra Server** keeps the names and types that people gave
  it. [Set up the connection](../tasks/ghidra-server.md#configure-a-source), then
  [export it from there](../tasks/ghidra-verbose-export.md#export-a-saved-program-from-a-ghidra-server).
- **Agents can search it** as soon as it is complete: the
  [search server](../tasks/program-search.md#add-a-program) reads that folder.
- **Your own script** must be Java: see
  [`run-script`](../tasks/ghidra-local.md#allowlisted-post-script-run-script).

## Read the result

With `-t`, the end shows what was exported and what is missing. Without it, the last line
is [the answer](../tasks/answers.md) as JSON. Exit code 0 comes with `"status": "ok"`, or with
`"partial"` and the `gaps` of the export. Any other comes with `"status": "error"` and a `code` and `message`.

| In the export's folder | [What it has](../tasks/ghidra-verbose-export.md#what-the-export-contains) |
|---|---|
| `manifest.json` | The counts, and what timed out or failed. Only there when the export is complete |
| `records/function-*.jsonl` | One line for each function: its C, instructions, callers, callees and strings |
| `records/data_type-*`, `global-*`, `string-*`, `memory-*` | The same for types, globals, strings and the program's bytes |
| `logs/` | What Ghidra said |

Before you rely on it, run `check-export /artifacts/MY_PROGRAM`: it says which functions have
[no C that can be trusted](../tasks/ghidra-verbose-export.md#see-what-an-export-really-contains).

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `expected a readable regular file` | The program isn't in the mounted folder, or you may not read it | Check the first `-v` and the name after `/sample/` |
| `--output already exists` | There is an export with this name | Use a new name. If that export stopped early, add `--resume` to go on with it |
| `SERVER_WRITE_FORBIDDEN` | A `GHIDRA_SERVER_` setting is passed to a command for local programs | Leave it out |
| `may not write to or read` | Docker made the result folder, or it isn't yours | Make the folder yourself, and add `--user "$(id -u):$(id -g)"` |
| `LOGIN_REFUSED` | The Ghidra Server doesn't accept the account | Run `python3.12 mcp-servers/ghidra_login.py` again. [More reasons](../tasks/ghidra-server.md#interpret-failures-and-coverage) |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- Decompiled C is Ghidra's reading of a program and can be wrong.
- **C++ with debug data:** [parameters can be shifted by one](../tasks/ghidra-verbose-export.md#parameters-that-are-shifted-by-one), without a warning.
- It reads a Ghidra Server and never writes to it, neither its programs nor its accounts. The image has Ghidra 12.2. For a server before 12.1, [put Ghidra 12.0.4 into the image](../tasks/ghidra-server.md#an-older-server).
- Scripts must be Java, not Python.
- The format of the export is experimental and can still change.

## More

- [Everything about the export](../tasks/ghidra-verbose-export.md) and [which functions use a field](../tasks/ghidra-globals.md)
- [Research with an agent](../tasks/ghidra-research.md)
- [Use your own Ghidra](../tasks/ghidra-replace.md) in the image, from a zip, without internet
- [Local projects and scripts](../tasks/ghidra-local.md)
- [The recipe](../../images/ghidra-reader/README.md), and how to [check a delivered image](../tasks/ghidra-reader.md)
