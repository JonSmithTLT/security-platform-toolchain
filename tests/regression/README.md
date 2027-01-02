# Compare two versions of SPT

**Bottom line:** `regress.py` gives a version of SPT the same inputs and questions as every version before it, and stores
what it answers. A second command compares any two stored results and names each fact that is lost, new or different.
A full run needs the images of the version and about 32 minutes on four cores.

It needs Python 3.12, Docker, and the [inputs](#the-inputs), which are not in this repository. Run everything as a
normal user who may use Docker, in the folder of this repository.

## Test a version

```bash
ulimit -c unlimited
python3.12 tests/regression/regress.py --results RESULTS run 2.0.0-rc.1 \
  --tag 2.0.0-rc.1 --source CHECKOUT --inputs INPUTS
```

- `2.0.0-rc.1` after `run` is the name of the result, and `--tag` the tag of the images. All of that version must be loaded.
- `CHECKOUT` is a checkout of that version, because `spt run`, `spt find-fix`, `spt browser-tests`, the bug reports and protocol fuzzing are programs outside the images.
  `spt run` takes the images by the tag `latest`, which loading a pack gives them too. The part `runs` stops if that is another image.
- `--private FOLDER` adds inputs that must not be published. Without it, `fuzz-private` is left out. Then compare
  only with results that were made without it too.
- `--version 2.0.0` is needed if the tag is no version, such as `trial-3`. The entries of `explained.json` go by it.
- `--only 'ghidra-*'` runs only the parts with such a name. It can be given again.

It says how long each part took. A part that could not run is marked `FAILED`, the others go on, and the exit code is 1.
A result with a name that is there already is refused: **a stored result never changes.** Run nothing else on the machine
meanwhile, or the times say nothing.

## Compare two versions

```bash
python3.12 tests/regression/regress.py --results RESULTS compare 1.0.0-rc.1 2.0.0-rc.1
```

The exit code is 0 if nothing needs a person. It is 1 if one of these is not 0:

| Line | What it means |
|---|---|
| Different, and nobody said why | A fact changed. Find out which version is right |
| Scores … that got worse | Fewer right answers than before, or more wrong ones |
| Scores that are new, and not all right | A new question, or one with a new `revision`, has no older score, so all its answers have to be right |
| Questions, or scores, that only the old one has | Something is no longer answered |
| Counts above their limit | An answer reads more than it may, see [Limits](#limits-for-what-an-answer-reads) |
| Limits that are gone, or wait again | A limit that the older version had is no longer watched |
| Parts that failed | A part did not get to its end |
| Runs that did not get to their end | A run was cut off, so parts are missing. Run it again |

Parts that `--only` or a missing `--private` left out are named. Compare only results that left out the same parts: questions that
only one of the two was asked can change the exit code. A release needs a run with all parts.

Time, memory, size and what was read are listed when they differ clearly. They don't change the exit code. Two different machines compare
only sizes and counts. `--show 50 --width 2000` shows more of each difference, and `list` shows what is stored. `check 2.0.0-rc.1` compares a version
with every other result, except those of later versions. `2.0.0-rc.2` is later than `2.0.0-rc.1`, and `2.0.0` later than both.

**For each difference, look at the code or the input itself**, not only at the two answers: the older one can be the wrong one.
Then one of these is true:

- **It is a fault.** Repair it, and test the repaired version under a new name.
- **It is meant.** Then the migration guide or the release notes name it, and [`explained.json`](explained.json) gets an entry.
  `requirement` in it is the number of the requirement that asked for the change, if the plan of the release has numbers.

An entry looks like this:

```json
{"question": "images: ghidra-reader/package-versions", "from": ["1.0.0-rc.1"], "to": ["2.0.0-rc.1"], "lost": 7,
 "why": "Python 3.11 is gone", "named_in": "MIGRATING-2.0.md"}
```

An entry covers no more than it says:

- `from` and `to` are versions, with `*` for any end. `2.*` covers every 2.x, within the limits of the entry. So compare with the version before too.
- `lost` is how many lines may be missing. Without it, an entry covers only new lines, so a later loss still shows.
- `added` is how many lines may be new. Without it, there is no limit. Give it where a flood of wrong lines would be a fault.
- `now` has the new value of each place that changed in a small answer, such as `{"error": "TESTS_FAILED"}`. Another place, or another
  value, is still a difference. `compare` shows the places.

An answer that changes when one version runs twice says nothing. Run the version again under another name and compare the two to find
such lines. An entry with `varies`, a regular expression, then leaves them out for all versions. It works for answers with many lines. Name as little as possible. If one of the two results has fewer of these lines, they are compared after all.

## What it asks

| Part | Work | Known right answers from |
|---|---|---|
| `images` | Commands, packages and size of the images | |
| `build` | Compilers and flags, the presets, planted bugs, a build of Mosquitto | the planted bugs and tests |
| `fuzz` | A replay of planted crashes, two short campaigns, and the speed on a target without a bug | the seven planted bugs |
| `fuzz-private` | A replay of saved crashes of your own program, if you have some | how many there are |
| `protocol` | Two campaigns against a small server, one against Mosquitto, a replay, and a replay of a job that 1.0 saved | the planted bugs |
| `scan` | Secrets, packages, and vulnerabilities with fixed data | the planted secrets |
| `commands` | One command for each question, for features that need no part of their own | what each question says |
| `source` | Text search, and traces in Mosquitto and Redis | the source |
| `search`, `search-own-export` | An index over programs, source and documents: once with exports that 1.0 made, once with the version's own | the source |
| `reads` | How much one search reads from a small store and from one 8 times larger, and how many files one source search looks at | limits |
| `web` | A React app is built without a network and opened in both browsers | its own tests |
| `web-evidence` | The same for the [evidence pages](../../examples/evidence-app/) as they were in 2.1: a graph, C code, two versions of it, and a note | its own tests |
| `web-one-command` | `spt browser-tests` for a small page: as it is, with a wrong test, and with an older package than its lockfile names | the page and its tests |
| `ghidra-export`, `ghidra-export-large` | Exports of Mosquitto, with and without names, and of Redis, and questions in SQL to the file of an export | the program's symbols, debug data and instructions |
| `ghidra-live` | The tools of the Ghidra server | the source and the symbols |
| `ghidra-kinds` | Exports of six small programs in C and C++, with and without debug info, and stripped: what the file is, what each step says, and the C of a function of 165,000 bytes | the build, `readelf`, the source, and for the steps [the guide](../../docs/tasks/ghidra-verbose-export.md#heartbeat) |

Fuzzing finds things by luck, so what a campaign finds is not compared. Its crashes are a fixed set. The two short
campaigns start one byte away from each planted bug, so every run finds them.

It compares facts, not the form of an answer. Version 2.0 and later say with codes what may be missing in a trace of `source` or an answer of `search`.
They are stored as `QUESTION, gaps`, and 1.0 has none. [`job.py`](job.py) reads the form of each version. It does not test the guided setup,
the move from one version to the next, or a night of fuzzing.

## Add a question

A new feature gets its question before the release that brings it. Often one row in [`questions/commands.json`](questions/commands.json) is enough:

```json
{"id": "history-of-a-line", "since": "2.0", "requirement": "NUMBER", "image": "search",
 "command": ["PROGRAM", "/in/INPUT"], "right": ["TEXT", "ANOTHER TEXT"]}
```

The command finds the inputs at `/in` and can write to `/out`. The answer is its exit code and which of the texts in `right` came out.

- `since` is the first version with the feature. An older one is not asked, and the comparison says that it did not have the feature yet.
- `requirement` is optional: the number in the plan of the release, for what the question proves. The comparison names it beside a difference.

The rows for `ghidra`, `search`, `source` and `sqlite` take both keys too, and store the whole answer. For a question that finds nothing,
a row for `ghidra` can have `says` in place of `right`: words that the gaps of the answer must have. It needs `since` 2.0 or later,
because 1.0 has no such messages. So:

1. Add a row to a file in [`questions/`](questions/), or work to a part in [`areas/`](areas/). Give it a name of its own.
2. Add what is right. It must come from somewhere other than SPT: the source, `nm`, `objdump`, a planted bug.
   A text that the question has already proves nothing, because an answer can repeat it.
3. Run the part twice on one version. The two results must be equal. A path or a time that changes is not a fact.
4. Break the program on purpose in a copy of its image, and see that `compare` shows it.

**What is right changes only with proof that it was wrong**, such as the line of the source. Give the proof in the pull request. A version that
answers something else is no proof.

Old results stay useful: a question that only the new one has is counted, and is no fault. If you change what a question asks, raise its
`revision`. The old answer and its score are then not compared with the new ones. To compare a new question with an old version too, run that
version again under a new name.

## Limits for what an answer reads

A program that reads a whole store for one record is right, and quick on a fast disk. On a network drive it stands still. So the part `reads`
counts, and does not measure time. A count does not depend on the speed of the machine.

- **Pages** are 4 KB that the server read for one question. The kernel counts them, also when they come from memory, but not what a program reads through
  `mmap`. So SQLite in SPT must not use `mmap_size`, and a test checks that.
- **Looks** are how often a program asked about a file of the project. A small library counts them, which is built in the image `native-rocky8`.
- **Bytes for each byte** are what an export read, against its size. The parts `ghidra-export` and `ghidra-export-large` count them.

[`questions/reads.json`](questions/reads.json) has the limits. `most` is the most that a question may read. `growth` is how many times as much it may read
from the larger store. `most_looks` is how many times each file of the project may be looked at. Once is needed to see
what nobody committed, and the folders come on top. A count above its limit changes the exit code, whatever the older version read.

A search for one word also looks through all names for a part of a name, so what it reads grows with the store. The four questions of this kind
have limits that allow it, about a third above what 2.0 reads. They fail when a search opens the records as well.

`waits_for` says which repair a limit waits for. Until then the comparison lists the limit and the count, and passes. Take `waits_for` out in the
pull request with the repair. Never raise a limit only because a version is above it.

## The inputs

`INPUTS` is a folder with these parts and a `SHA256SUMS` over all of them. A run stops if a file differs, because then two results say
nothing about SPT.

| Folder | What is in it |
|---|---|
| `kinds/` | Six small programs in C and C++, and their source |
| `programs/`, `keys/` | Mosquitto and Redis as programs, and what is right about them |
| `projects/`, `documents/` | Their source as Git repositories, and two short documents |
| `exports/`, `jobs/` | Exports and a protocol job that 1.0.0-rc.1 made. A newer version has to read them |
| `examples/`, `fuzz/`, `protocol/` | Small programs with planted bugs, most of them from `examples/` of 1.0.0-rc.1, and a campaign for Mosquitto |
| `scan/`, `data/` | Lockfiles, the package list of a Rocky Linux 8 system, and vulnerability data of one day |

A folder for `--private` has a `SHA256SUMS` too, and for each case a folder with `case.json`, `fuzz-package/`, `crashes/`,
`hangs/` and `seeds/`. Results from it name the inputs and places of crashes, so **don't publish them**.
Exports of a public program are harmless.

New inputs go beside the old ones, which never change. The checksum of `SHA256SUMS` is in every result as `inputs`, so two results
show whether they had the same.

If the folder is ever lost, make a new one from the public sources below. Its checksums differ, so run the older versions again too:

- `projects/` holds the source archives of Mosquitto 2.0.22 and Redis 7.2.5, each as one commit. `programs/` are built from them on
  Rocky Linux 8 with `-g -O2`. The stripped ones went through `strip`.
- `keys/` come from `nm`, `objdump` and the debug data of those programs, never from Ghidra.
- `exports/` and `jobs/` come from a run on 1.0.0-rc.1 with `--keep FOLDER`, which saves the Ghidra exports and the protocol job
  under other names. Use a new folder for each version.
- `kinds/` and `questions/kinds.json`, which has what is right about them, come from [`questions/kinds.sh`](questions/kinds.sh).
- `documents/`, `examples/planted/`, `protocol/mosquitto/` and `crash_campaign.py` in `protocol/stateful/` were written for this test and
  have no other source, so keep a copy.
- `examples/evidence-app/` is the folder of that name in 2.1. It gets the packages of the image that is tested.
- The rest of `examples/`, `fuzz/` and `protocol/` are copies from the tag `v1.0.0-rc.1`, and the lockfiles and packages in `scan/` are from its own images.
- `data/` comes from [the data bundles](../../data-bundles/README.md).
