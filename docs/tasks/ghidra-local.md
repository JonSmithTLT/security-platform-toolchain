# Local Ghidra analysis, scripts and analyst modes

The `ghidra-reader` image keeps all shared Ghidra Server
operations (`repositories`, `browse`, `read`, `export`, `verify-export`, and
`mcp`) **strictly read-only**. For local binaries you control, the same image
can also analyze, run scripts and start an interactive session. An agent can
also [read a local project](#read-a-local-project-with-an-agent) without
changing it.

## Guardrail: no Ghidra Server env

`analyze`, `run-script`, `export-verbose`, `headless`, `bridge` and
`mcp --local-project` refuse to run
(`SERVER_WRITE_FORBIDDEN`) if any `GHIDRA_SERVER_*` variable,
`SPT_GHIDRA_CONFIG`, or `SPT_GHIDRA_SERVER_CONFIG` is set. Their child
environments are strictly allowlisted, so server credentials cannot leak into a
write-capable session.

- `headless` requires an existing local `--project-dir` and binds to loopback
  (`127.0.0.1` or `::1`) unless `--allow-non-loopback` is passed. Scripts stay
  disabled unless `--allow-scripts` is passed.
- `bridge` only connects to loopback URLs (`http`/`https` on `127.0.0.1`,
  `localhost`, or `::1`) without embedded credentials (`LOCAL_ENDPOINT_ONLY`).
- Hard network isolation against connecting to an external Ghidra Server (or a
  local GUI already connected to one) still relies on running with
  `--network=none` and choosing only local projects.

The commands below need `image`, and run in Bash with Docker. For Podman, see
[Check the image](ghidra-reader.md#check-the-image).

```bash
image=registry.internal/security-platform/spt-ghidra-reader:latest
```

To get everything about a program, use the [verbose export](ghidra-verbose-export.md).
To run several scripts, or one with helper classes,
[start Ghidra itself](../../MIGRATING-1.0.md#run-your-own-ghidra-script).

## Batch analysis (`analyze`)

Put the program at `sample/program` in your current folder. The results go to
`out`.

After its analysis, `analyze` and `run-script` add the [functions that Ghidra
leaves out](ghidra-verbose-export.md#functions-that-ghidra-leaves-out) of a program
without symbols, such as `main`, and the [cases of switches](ghidra-verbose-export.md#functions-that-end-at-a-switch)
that it did not follow. These functions have the tags `found-by-reader` and `switch-repaired`, and a
project that you keep has them too. `--no-analysis` adds none.

```bash
mkdir -p out
docker run --rm --pull=never --network=none --read-only \
  --user "$(id -u):$(id -g)" --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
  -v "$PWD/sample:/sample:ro,Z" \
  -v "$PWD/out:/artifacts:rw,Z" \
  "$image" analyze /sample/program --output /artifacts
```

The program can also be a `.gzf` file, a saved program that Ghidra packed. `analyze` and `run-script`
analyze it again on top of its names, types and comments, so give `--no-analysis` if it has
its analysis already. `sha256` in the result is then the one of the binary that Ghidra noted at its import, or null, and
`packed` has the name and the `sha256` of the `.gzf`.

Options: `--max-file-mib` (default `128`, max `1024`), `--timeout`
(up to `14d`, default `0`: no limit), `--heap-mb`,
[`--cores`](ghidra-verbose-export.md#cpu-cores) (default `half`),
`--no-analysis`, `--project-dir` (without it, the project is deleted at the end),
`--project-name`, `--scratch-dir`, and `--job-id`.

Without `--heap-mb`, Ghidra gets half of the memory that the container can
use, at least 2048 MiB and at most 31744 MiB.
See [memory](ghidra-verbose-export.md#memory).

With `docker run -t` you see the steps, how long each has taken, the functions
found so far, and at the end the outcome with what to do about it. `run-script` also shows
the last lines that your script printed, or why it failed.
Without `-t`, stderr has the same as JSON lines, in the form of the
[heartbeat](ghidra-verbose-export.md#heartbeat) of an export, and stdout has
only [the answer](answers.md). Its `status` is `partial`, with a gap such as `ANALYSIS_CUT`, if the
analysis left something out, also because of `--no-analysis`.
`SWITCHES_STILL_OPEN` counts functions with a jump that Ghidra could not follow. That can be a switch
without its cases, or a call through a table, which is fine.

With a `--timeout`, the scripts and saving get an hour more, and then the job
stops with an error. A wait for room on a full disk does not count.
Without a limit, a script that hangs keeps its container, so
give `run-script` a `--timeout` when nobody looks after it.

Ghidra stops analysis at `--timeout` and still exits normally.
The result then says `"analysis": "enabled"` with
`"analysis_timed_out": true`, and the program holds only part of the
analysis. `analysis_cut_by` says why: `time`, or `memory` if Java had almost
none left (only `analyze` ends early for that; `run-script` fails). Raise that
limit, or treat facts missing from that run as
unknown, not absent. The flag also appears in
`normalized/ghidra-export.json`, the summary and `job-report.json`.

Outputs under `--output`:

- `raw/analyzeHeadless.log`
- `normalized/ghidra-export.json`
- `reports/ghidra-export-summary.md`
- `tool-result.json` (validated against `schemas/tool-result.schema.json`)
- `job-report.json`, in the [form of every SPT answer](answers.md)
- `artifact-manifest.json`

## Allowlisted post-script (`run-script`)

```bash
mkdir -p out
docker run --rm --pull=never --network=none --read-only \
  --user "$(id -u):$(id -g)" --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
  -v "$PWD/sample:/sample:ro,Z" \
  -v "$PWD/scripts:/scripts:ro,Z" \
  -v "$PWD/out:/artifacts:rw,Z" \
  "$image" run-script /sample/program --output /artifacts \
  --script-dir /scripts --post-script MyScript.java
```

Only leaf `.java` or `.py` regular non-symlink files inside `--script-dir` are
accepted. The script SHA-256 is recorded in `normalized/ghidra-export.json`.
Pass each argument of the script with `--script-arg`.

- **A script that fails ends the command with exit status 1** and
  `BATCH_FAILED`: one that throws, does not compile or cannot be loaded.
  The reason is in `raw/analyzeHeadless.log`.
  If the message says that the analyzed program is kept in `kept-project` of
  the output folder, you don't have to
  [analyze it again](#run-a-script-on-a-saved-program).
- **Use Java.** A `.py` script always fails that way, because the image
  does not have PyGhidra.
- Only the named file is copied. For helper classes or several scripts,
  [run Ghidra directly](../../MIGRATING-1.0.md#run-your-own-ghidra-script).

### Run a script on a saved program

`run-script` analyzes the program each time. To try a corrected script on the
program that a failed run kept, start Ghidra directly:

```bash
docker run --rm --pull=never --network=none --read-only \
  --user "$(id -u):$(id -g)" --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
  -e HOME=/tmp -e JAVA_TOOL_OPTIONS=-Duser.home=/tmp \
  -v "$PWD/scripts:/scripts:ro,Z" \
  -v "$PWD/out:/artifacts:rw,Z" \
  --entrypoint /opt/ghidra/support/analyzeHeadless \
  "$image" /artifacts/kept-project spt-local -process program \
  -noanalysis -readOnly -scriptPath /scripts -postScript MyScript.java
```

`spt-local` is the `--project-name` of the failed run, and `program` is the
file name of the program. Arguments of the script go after its name. Run it as
the same user. The output is on the terminal, and Ghidra writes no SPT
results. It also exits 0 when the script fails, so look for `SCRIPT ERROR`.

- **`-readOnly`** saves no change that the script makes. A change that the
  failed script made before it stopped is already in the kept project.
- **The next run that keeps its program replaces `kept-project`.** Copy it
  first if you still need it. No other run changes it, and
  `artifact-manifest.json` does not list it. Delete it when you are done.
- **With `--project-dir`** the program is in that folder instead, also after a
  failure. A second `analyze` or `run-script` of the same program into the same
  project is refused, but the command above works with that folder.

## Local-only `headless` and `bridge`

```bash
# Start local-only headless server (generates 0600 .spt-headless-token in /project)
# Give bridge access via --network=container:<headless-name> or run both on --network=host.
docker run --rm --name spt-headless --pull=never --network=host \
  --user "$(id -u):$(id -g)" --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD/project:/project:rw,Z" \
  "$image" headless --project-dir /project --bind 127.0.0.1 --port 8089

# Connect stdio bridge to the loopback headless endpoint
docker run --rm -i --pull=never --network=container:spt-headless \
  --user "$(id -u):$(id -g)" --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD/project/.spt-headless-token:/run/token:ro,Z" \
  "$image" bridge --url http://127.0.0.1:8089 --auth-token-file /run/token
```

These two commands give an agent the tools of GhidraMCP, also those that change
a program. Give them a copy of your project. Tools that run scripts need
`headless --allow-scripts`.

- **Open the project first.** `headless` does not do it. Tell the agent to call
  `open_project` once with `{"path":"/project/NAME.gpr"}`. Until then other
  tools can answer `No program loaded`.
- **Use one agent at a time.** `open_project` closes the project and opens it
  again. If another agent is asking at that moment, all calls can keep failing,
  with `Project locked by another Ghidra instance` or `Program not found`. Then
  stop both containers, start them again, and call `open_project` once.

## Read a local project with an agent

`mcp --local-project DIR` lets an agent read programs from a
Ghidra project on your disk. It needs no Ghidra Server and gives
the same [research tools](ghidra-research.md).

**Your project is only read.** The reader copies it into its own folder in
`/tmp`, opens the copy, and deletes the copy at the end. Nothing is saved.

### Make the project

`DIR` must hold one project: the file `NAME.gpr` and the folder `NAME.rep`.
Use a project that Ghidra 12.2 saved, or let this image make one:

```bash
mkdir -p -m 700 project out
docker run --rm --pull=never --network=none --read-only \
  --user "$(id -u):$(id -g)" --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
  -v "$PWD/sample:/sample:ro,Z" \
  -v "$PWD/project:/project:rw,Z" \
  -v "$PWD/out:/artifacts:rw,Z" \
  "$image" analyze /sample/program --output /artifacts \
  --project-dir /project --project-name work
```

In the Ghidra desktop, make a **Non-Shared Project**, import the program,
let Ghidra analyze it, save it and close the project.

- **Several programs in one project,** for example a program and its
  libraries: run `analyze` again for each file, with the same project and
  `--project-name`.
- **Several projects in one folder:** the reader refuses them. Copy
  `NAME.gpr` and `NAME.rep` of one project into a new folder, and use that.
- **A large program:** the analysis can take hours or days. If the result says
  `"analysis_timed_out": true`, functions and types can be missing. Make the
  project again in an empty folder, with a larger `--timeout` or `--heap-mb`,
  whichever `analysis_cut_by` names.
- **A full disk:** when the disk has no room for the finished project,
  `analyze` says how much it needs and waits. Make room, and it goes on. With
  `run-script` or `--no-analysis` it fails instead, and says so.
- **A project of an older Ghidra:** the reader opens it, and says
  `converted: true`. Ghidra 12.2 converts each program in memory every time,
  which can take minutes for a large one. To do it only once, open the program
  in Ghidra 12.2 and save it.

### Start the session

Let your MCP client run this command over stdio, with absolute host paths:

```bash
docker run --rm -i --pull=never --network=none --read-only \
  --user "$(id -u):$(id -g)" --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
  -v "$PWD/project:/project:ro,Z" \
  "$image" mcp --local-project /project
```

**Give `/tmp` twice the size of the project, plus 1 GB.** `du -sh project`
shows the size. Ghidra writes each program that it opens a second time, so
the size of the project alone is not enough. For a project of 527 MB with
one program, a session used 1.3 GB. A `--tmpfs` counts as memory of the
container. For a large project, mount a private folder of the host
instead:

```bash
mkdir -m 700 scratch
# In place of --tmpfs: -v "$PWD/scratch:/tmp:rw,Z"
```

When `/tmp` fills up during a session, the research tools say so with the gap
`UPSTREAM_ERROR`, and `functions` fails with
`UPSTREAM_FAILED`. Start the session again with a larger `/tmp`.

The copy is deleted when the client ends the session, and also when you
stop the container with `podman stop` or `docker stop`. If the container is
**killed**, or runs out of memory, the copy stays in that folder. Then
delete `scratch/reader-*` yourself.

### Open a program

| Tool | Example arguments | Result |
|---|---|---|
| `browse` | `{"path":"/"}` | Folders, programs and other files. There is no repository and no revision |
| `open_program` | `{"program_path":"/temperature"}` | The handle for all other tools |

`repositories` is not there. All other tools work as on a server, with up
to four programs of the project.

```json
{
  "program_id": "8fc11b2d054214ddd65aaaabd7f96abc",
  "project": "work",
  "program_path": "/temperature",
  "project_sha256": "0929a4132083560a0c3d99f4bd4dc90d8d412b67eb326d0a48ff02d52382f3db",
  "binary_sha256": "86f0a21e7901eae56d24926992dc1816dd2672edd110bd0049caa4a21a8dca4f",
  "analyzed": true,
  "function_count": 20,
  "listed_function_count": 15,
  "import_count": 5
}
```

- **`binary_sha256`** is the hash of the file that was imported. Compare it
  with `sha256sum` of the program that crashed. If they differ, addresses
  and names can be wrong for it. It is `null` when Ghidra does not know it.
- **`project_sha256`** is the hash of all saved files of the project. Two
  answers with the same hash are about the same saved state. A change of
  any program in the project changes it.
- **`analyzed: false`** means that Ghidra never analyzed the program, or
  that the analysis did not finish. You can read it, but functions and
  types can be missing, and the other answers do not say so. Analyze it in
  Ghidra, save it, and start the session again.

A session reads the project as it was at the start. After you save
something in Ghidra, start a new session to see it.

A link in the project is listed as `other`, and the reader does not follow
it. Open the program itself.

To compute `project_sha256` yourself, run this in the folder of the project,
with its name for `NAME`:

```bash
find NAME.gpr NAME.rep -type f ! -path NAME.rep/projectState -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
```

`projectState` holds the open windows of the Ghidra desktop. The reader
does not copy it.

### If the session does not start

The reader prints one line with a code on stderr, and exits with 1.

| Code | What to do |
|---|---|
| `PROJECT_NOT_FOUND` | Mount the folder that holds `NAME.gpr` and `NAME.rep`, with one project in it. |
| `PROJECT_OPEN` | Close the project in Ghidra. After a crash of Ghidra the lock files can stay. When you are sure that no Ghidra has the project open, delete `NAME.lock` and `NAME.lock~`. |
| `PROJECT_ON_SERVER` | The project belongs to a Ghidra Server, and Ghidra would connect to it. [Read it from the server](ghidra-server.md). Or export the program in Ghidra as a `.gzf` file, and import that into a new non-shared project. |
| `SERVER_WRITE_FORBIDDEN` | Remove the `GHIDRA_SERVER_*` and `SPT_GHIDRA_*` variables, and the reader settings mounted at `/run/spt`. |
| `PROJECT_HAS_LINKS` | Copy the project with `cp -rL` and use the copy. A pipe, a socket or a device does not belong in a project. |
| `PROJECT_UNREADABLE` | Let the user of the container open the folder and read every file in it. See [container access](linux-container-access.md). |
| `PROJECT_INVALID` | The message says what is wrong: `NAME.rep/project.prp` is damaged, or `NAME.rep` has more than 100 folders inside each other. Open the project in Ghidra, or restore it. |
| `NO_ROOM_FOR_COPY` | The message says how much room the start needs and how much is free. Give `/tmp` twice the size of the project, plus 1 GB. |
| `PROJECT_CHANGED` | Something wrote into the project during the copy. Close Ghidra and start again. |
| `COPY_FAILED` | The copy could not be written. Check the disk behind `/tmp`. |
| `PROJECT_NOT_OPENED` | Ghidra did not open the copy. Open the project in the Ghidra desktop once. [Keep the raw output](ghidra-server.md#keep-raw-backend-output-for-yourself) to see why. |

### If a program does not open

These codes have a meaning of their own on a local project. The [other
codes](ghidra-server.md#interpret-failures-and-coverage) are the same as on
a server. After you change the project in Ghidra, start a new session.

| Code | What to do |
|---|---|
| `PATH_NOT_FOUND` | The project has no such folder or program. Use the paths from `browse`. |
| `NOT_A_PROGRAM` | The path is a folder, a link or another kind of file. |
| `PROGRAM_RENAMED` | The file has another name than the program in it. This comes from **Rename**, **Save As** or a copy in the same folder. Right-click the file in Ghidra, choose **About Program**, and rename the file to the **Program Name** you see there. If that name is taken, move the file to a folder of its own first. Or import the program again under the new name. The other programs stay open. |
| `UNSAFE_WORKING_COPY` | The program is no longer as it was saved. The session has ended. Start a new one, and do not use the last answer. Your project is not changed. |
| `INCONSISTENT_RESULT` from `browse` | A name in this folder can have a character that the reader refuses, such as a no-break space. No program of the folder opens then. Move that file to a folder of its own. |
