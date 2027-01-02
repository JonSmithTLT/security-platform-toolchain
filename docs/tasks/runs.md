# Start a job with one command, and find it again

**Bottom line:** `spt run` builds, tests, scans, fuzzes or exports with one short command in your project's
folder, and runs [any command of your own](#run-your-own-command) in SPT's image. Each run gets a number and a record, so that
you can do it again, compare two, or find the run that made a program.

You need SPT [set up](menu.md), with the image of the job. [The menu](menu.md#do-a-job) starts the same jobs with a few keys. You never type a `docker` line, a folder or a name for a result.

## Start a job

Go to your project and type one of these:

| Type | It does |
|---|---|
| `spt run build` | Builds the project and runs its tests |
| `spt run web` | Installs a web app's packages, builds it, and runs its unit tests and its tests in Chromium and Firefox |
| `spt run web --live` | Shows a web app while you work on it: each change that you save is in your browser at once |
| `spt run scan` | Looks for secrets and known vulnerabilities, and lists the packages |
| `spt run fuzz PROGRAM` | Builds the program for the fuzzer and runs it with odd inputs until it breaks. Without a name it takes the only program |
| `spt run replay fuzz 3` | Runs what fuzz 3 found again, with your source of today, and says which bugs are still there and in which line |
| `spt run ticket fuzz 3` | Writes each bug that fuzz 3 found as a page for a ticket, with the files that show it |
| `spt run export PROGRAM` | Writes all that Ghidra sees in a program into files |
| `spt run npm test` | Runs [a command of your own](#run-your-own-command) in SPT's image, once |

`spt run fuzz --help` shows the options of a job with their defaults, such as `--time 2h`, `--cores all` or
`--compiler gcc16`. `spt run` alone shows all commands.

```text
  Build 3 in ~/spt-data/results/weather/build-3
  Building
  ...
  ✓ build 3      finished  2026-12-30 09:12  2 programs made, 14 tests passed
```

- **The command of your build:** SPT looks for `build.sh`, `CMakeLists.txt`, `Makefile` or `configure`. If yours is built in
  another way, give the command once, and the next builds and fuzzing builds take it too: `spt run build -- ./make.py release`.
  It runs only in the container. `spt run build --` with nothing after it goes back to what SPT finds.
- **Another compiler**, such as `--compiler gcc16`: a CMake project has a folder for each. Any other project is built in `tree/` of the run, from a copy of
  your files. make would otherwise keep what the first compiler made. Your project stays as it is, and the programs stay in `tree/`. They were built for the
  path of your project, so one that names its own library folder looks there first. Each of these builds
  keeps its whole copy, so it needs as much space as your project. If you don't need it any more, you can delete the folder of that run.
- **Your project's own image** is taken by itself if you made one with [`spt project-image`](project-image.md).
- **Limits** in [`spt.toml`](settings.md) count for fuzzing and exports. An option on the command line wins.
- **The project** is the Git checkout that you are in, or the folder itself if there is none. `--project FOLDER` names another.
- **Over a night or a weekend:** a job ends when its terminal closes, and keeps what it has. With `nohup` before it and `&` after it,
  it goes on after you sign out: `nohup spt run fuzz --time 2d &`. What it says is then in `nohup.out`, and `spt run list` shows its state.

One build or web test works in a project at a time. A second one says so and ends.

The live page is open only on this machine, at an address such as `http://127.0.0.1:5173`. In a terminal Ctrl+C ends it. A program gets the address
as soon as the page answers, and the page goes on until `spt run stop`. You can build and test the app meanwhile. The app itself has no
network there: other containers, which run nothing of your project, join it to that address and to
[the APIs that you said yes to](frontend-develop.md#with-your-own-api).

The jobs have no network, no added rights, and cannot change `.git` or the settings of Claude Code and Codex in your project.

## Run your own command

Your machine has no `npm`, `node` or `cmake`? Put `spt run` in front of what you would type with them. The same for a script of yours that calls them:

```bash
spt run npm run lint
spt run ./check.sh
spt run 'npm ci && npm test'
```

It runs once, in the folder that you are in, and ends with the exit code of the command.

- **More than one command** is a text in quotes, as in the last line. A variable goes in front of the command: `spt run CI=1 npm test`.
- **A pipe** goes into the quotes too. Its exit code is that of its last part, so a failed test needs this to count: `spt run 'set -o pipefail; npm test | tail'`.
- **Options of SPT** stand before the command: `spt run --json npm test`.
- **The image** is the one that has the program. For a script, SPT looks at what the script calls. To choose yourself, say `--in web` or `--in build`: `spt run --in build ./check.sh`.
- **It gets** your project, to read and to write, and a text from a pipe or a file, as in `spt run node < list.js`. It doesn't get anything else of your machine: no
  network, no variables of your shell, no file outside of the project.
- **`spt run bash`** in a terminal is a shell in the image. What runs in your terminal has it for itself, so SPT keeps no log of it.

If it fails for a reason that SPT knows, the last lines say what helps, such as the command that installs the packages.
Two kinds are not started, and the message has the right line:

| Command | What to type |
|---|---|
| A script that calls `spt` itself | The script alone, without `spt run`. It belongs on your machine |
| A server, such as `npm run dev` | `spt run web --live`. Nobody could open a page in there |

`spt run build -- COMMAND` is something else: [the command of your build](#start-a-job), which the next builds take too.

## What SPT does by itself

Some things stop a job although SPT can remove them. It does that before the job starts, or right after the step that failed:

| What is wrong | What happens |
|---|---|
| The build lacks a program, a header or a library | In a terminal SPT asks, adds it to an image of the project's own, and builds again. It looks first in the other images on this machine for a library that came with no package there, and then asks your package source. What it added is in `spt-image.toml` in your project. The earlier image stays, as `NAME-build:before-...`. A program gets the gap `MISSING_IN_IMAGE` with the line that adds it |
| An image of SPT is not here | It is loaded from the pack of your setup. Without a pack SPT asks whether to build it, which needs internet |
| The image of the project is not here | SPT asks, and makes it from `spt-image.toml`. The question names what that file takes from outside of the project |
| Files of root in your project or in SPT's folder stop the job, or you can't read them | SPT asks, and gives you those. Other files of root stay as they are |
| The data of known vulnerabilities is not prepared | SPT prepares it. If it is still packed, SPT asks first, because it can set off antivirus programs |
| Ghidra runs out of memory | The export goes on with up to three quarters of the machine's memory. A `heap-mb` of your own in `spt.toml` stays |
| You typed `sudo` | SPT goes on as you, so that the results are yours |
| Docker can't open SPT's folder, because it is on a network drive that keeps root out | SPT asks for another place, if no run has worked there yet and no server reads it |
| Docker does not run or can't open your project, or a folder is not yours | SPT says the line that you or your administrator can run |

Packages come from Rocky's servers. For a mirror of your company, give it once: `spt project-image --repo ADDRESS --dnf PACKAGE`.
[Your own image](project-image.md) has the other choices.

## Do it again

The same command never removes the result of the run before:

| Job | What the same command does |
|---|---|
| `build`, `web`, `scan`, `replay`, a command of your own | A new run with the next number |
| `fuzz` | Goes on with the last campaign, as fuzz 3.2. [If the source or your example inputs changed](#fuzz-again-after-an-edit), it builds again and starts with the inputs found so far. `--new` starts from nothing |
| `export` | Names the export that is there. One that was stopped or has gaps goes on. If Ghidra's analysis was stopped, it can have missed functions: the answer says so, and `--new` makes an export in one go |

`spt run again build 3` does a run again as it was, with the same image, options and inputs. An option changes one
thing, and `spt run compare` names what was different:

```bash
spt run again build 3 --compiler gcc16
spt run compare build 3 build 4
```

A campaign that is done again takes the program that it had. With another compiler, check or command, SPT builds it anew from
the files of today. If your files or inputs are not those of that run any more, it says which ones. It can't bring old files back: check out the commit that
`spt run show build 3` names.

### Fuzz again after an edit

The new campaign first tries every input found so far. So a bug that the edit brought shows at once, if one of these inputs reaches it.
If the time is over before that, SPT says how many are left, and the same command goes on with them.
Nothing that an earlier campaign learned is lost: an input that the program can't take now is there again for the next build.

```text
  What is not as it was in fuzz 3: source (config.h). So this builds the program, and starts with the inputs that fuzz 3 found
  ...
  ✓ fuzz 4       finished  2026-12-30 11:40  1 bug: out-of-bounds in reader.c:19, and 12 inputs that took longer than 1 second
```

- **What counts as an edit:** a change in a file that Git keeps, or in one that Git ignores if a build reads files with such a name. That is
  code such as `config.h`, a script, settings such as `local.mk` or `.env`, and a library. SPT compares them with what the build found when it began,
  and a file that the build made itself, such as a `config.h` from `./configure`, with what it made. So a file that your own build makes in another way
  counts too: a `Makefile` with your compiler in it once, and a `version.h` with the time in it after each of your builds.
  Object files that are new, libraries that the build made itself, and ignored files in a hidden folder that are no library, don't count. If your build
  makes code from another file that Git ignores, such as an `.xml`, or reads a folder through an ignored link, take `--new` after a change there.
- **Other example inputs count too,** such as a new file in `seeds`, also if Git ignores it, or another folder that you name with `--inputs`. The new
  campaign takes them with the inputs found so far.
- **If the program survives none of its inputs,** SPT can't fuzz it. The run ends soon and says so, with the bugs. Repair them, and the same command starts
  again with all inputs.
- **An input that takes too long** is no crash, and one endless loop can have hundreds of them. So they are counted apart from the bugs. The fuzzer
  allows 1 second for each input, or `input-timeout` in the `[fuzz]` part of [`spt.toml`](settings.md). What takes longer can be slow or never end.
  `spt run replay` allows the same time. An input that still takes longer is not repaired: the replay says how many seconds it took, or that it did not
  end within 15, and in which line the program was. It runs a slow one twice, because a busy machine can be the reason, and ends after three.
- **A replay** takes the program of the campaign if nothing changed, and else builds your source of today. It says which of the two it did.

## Hand a bug to somebody else

```bash
spt run ticket
```

This writes two files for each different bug of the newest campaign that found one. With several bugs SPT asks which one you want, or takes all of them.
All inputs that take too long are one page, with one of them in the archive. It names the limit of the fuzzer. Only a campaign on several cores runs such an
input again, so only then the page says how long the program took, or that it had not ended after five seconds.
The [menu](menu.md#do-a-job) offers it after a campaign.

| File | What it is |
|---|---|
| `ticket.md` | The page to paste. It has the program and its commit, what went wrong and where with the callers up to `main`, how bad it is, and what nobody checked |
| `files.tar.gz` | The archive to attach: the input, the log of the crash, and the program with its libraries |

The page has two commands that show the crash: one with SPT's image, and one without SPT. Both work in the folder where the archive was unpacked.
Lines of your source are in it only from files that Git keeps, and only if they are still those of the campaign. A page that you changed stays: the same command then writes another one beside it.

The archive holds your program, with the paths of your folders in its debug information, and the page has names and lines of your source,
also of a file that `git-crypt` protects. So look at who can read the ticket.
[More facts](finding-report.md), such as the versions that have the bug, need the command of that guide.

## Look at the runs

```bash
spt run list
spt run show fuzz 3
spt run which ~/Downloads/some-program
spt run stop
```

`stop` ends what runs now, also if the command that started it is gone. If more than one runs, name it: `spt run stop fuzz 3`.

`which` finds the run that made a program, also if it was copied and renamed, and mostly if it was stripped: that needs a build ID,
which `gcc` in SPT's image adds by itself.

| State | Meaning |
|---|---|
| `finished` | It did all its work. What it found, such as a crash or a vulnerability, is no failure |
| `failed` | It did not, or a test of your project failed |
| `stopped` | You ended it, with Ctrl+C or a signal. A campaign that saved its work at Ctrl+C is `finished` |
| `running` | It works now |
| `killed` | It ended without a word, such as after a power cut. Do it again, or go on |
| `unknown` | It runs on another machine, or Docker does not answer |
| `damaged` | Its record can't be read. The line says why |

SPT keeps no list. Each time you ask, it reads the records, so what you delete is gone from the next list, and nothing can
be out of date.

## Read it in a program

With `--json`, each command gives one [answer](answers.md) on standard output, and all else goes to standard error.
Nobody is asked: where a person would choose, such as between two programs, `error.choices` has the choices.

| Exit code | Meaning |
|---|---|
| 0 | It did its work, also if a campaign found crashes |
| 1 | The build or a test failed, or a replayed input still crashes or takes too long |
| 2 | It did not start, or could not go on. `error` says why |
| 10, 20, 30 | Of a scan: [something found, not scanned, not all scanned](../images/scanners.md#read-the-result) |
| 130 | It was stopped |
| 125 | SPT did not start [your own command](#run-your-own-command), or that ended so itself. `--json` tells the two apart. Any other code is that of the command |

Claude Code and Codex ask you before each of these commands. [One line in their settings](agents-allowed.md) ends that.

A campaign that no person watches ends after 10 minutes, unless `--time` or `spt.toml` says something else.

## Where things are

Everything of a run is in one folder, `results/PROJECT/KIND-NUMBER` in SPT's folder:

| What | Where |
|---|---|
| The record | `run.json` |
| What the job wrote | `output/`. An export is in `exports/`, where the search servers read it, and the record names the place |
| What each step printed | `logs/` |
| The tickets of a campaign | `tickets/` of fuzz 3 |
| A campaign's program and its inputs so far | `package/` and `state/` of fuzz 3. Fuzz 3.2 and replay 3.1 are folders in it |

The record has the facts that nothing else has: who started what with which image, commit, edited files, options and
inputs, how it ended, what was missing, such as a file that SPT could not read, and the checksum and build ID of each program it made. [Its form](../../schemas/answers/spt.run.1.json) explains each
field. What a job found stays in the job's own files and is not copied into it. The project's own commands can't write to the record.

**Passwords** in a build command are replaced by `***` in the record and the logs, when they look like one:
`--password ...`, `API_TOKEN=...`, `https://name:secret@host`, `curl -u name:secret`. One without such a name before it can't be told from
an ordinary word, so keep it in a file. To do such a run again, give the command again.
What your own programs print under another name stays in the logs as it is.

## Limits

- `spt run fuzz` is for a program that reads one file and ends. For a harness, program options or a network program, use
  [qa-native](../images/qa-native.md) and [qa-protocol](../images/qa-protocol.md).
- A project that names GCC itself, such as `/usr/bin/gcc` in a `CMakeLists.txt`, is built by the compiler of the run all the same: it takes
  that place in the container, and SPT says where the project names it. Nothing takes the place of `clang` or of a GCC 16 that the project
  names, so SPT names the files that the fuzzer can't see into.
- If a script or a `while read` loop reads from a pipe or a file, `spt run` in it leaves that text alone, because Docker would take all of it. SPT says so, and
  `cat | spt run COMMAND` gives the text to the command.
- Without Git, SPT doesn't know whether you edited a file. So it builds before each campaign and each replay, and says so when you compare.
- SPT notices a change in a file over 32 MB, or in one that can hold a password, by its size and time. If a project has more than 2,000 files that
  Git ignores, it notices a change in the others too, but can't say in which one.
- Only a build for the fuzzer looks at the files that Git ignores. So `spt run again` doesn't name one that changed since another kind of run, and
  `spt run compare` says that nobody knows it.
- It builds for fuzzing in a copy of the project, so it needs room for one more while it builds.
- If somebody ran `./configure` in the checkout on a newer Linux than Rocky 8, the build for the fuzzer can fail, because the copy has that `Makefile`
  and `config.h` too. The project's target `clean` leaves both, and `distclean` removes them. Or let the image configure: `spt run fuzz -- './configure && make'`.
