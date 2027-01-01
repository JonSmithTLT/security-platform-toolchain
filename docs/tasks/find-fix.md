# Find the version and the commit that fixed a crash

**Bottom line:** give `spt find-fix` a crash input and your Git repository. It
builds your fuzz target at other versions, replays the crash on each, and says which
releases have the crash, which commit fixed it, and at which line.

It calls a commit the fix only after [three checks](#when-it-says-fixed). If one fails, it says what is known
instead. All of it is about your inputs: another input can still reach the same mistake.

## Try it

This makes a small C project with two bugs and finds the fix of one, in about 20 seconds. It needs Python 3.12, Git,
Docker as your ordinary user, and the images `spt-native-rocky8` and `spt-qa-native`. Start in the repository folder:

```bash
sample=$(mktemp -d ~/spt-find-fix.XXXXXX)
python3.12 tests/containers/qualify_find_fix.py --work-dir "$sample/work"
```

The part of the output that answers:

```text
-- bug-1: out-of-bounds in read_name < parse, 2 inputs ------------------------
  + Fixed by a7420e495b "Check the length of a name" (Sample, 2023-11-15).
  - Before: parse.c:9
    int last = copy[length];
  - After: parse.c:9
    int last = length < size ? copy[length] : -1;
  - Seen to crash: v1.0 to v1.0.1. Versions before v1.0 were not looked at.
  - First releases with the fix: v1.1 (a7420e495b), v1.0.2 (be29c74e70).
...
-- bug-2: huge-allocation in read_table < parse, 1 input ----------------------
  x Not fixed: it still crashes at v2.0.
  - None of the releases after v1.0 that were tried is known to be without it.
```

## Use it on your project

### 1. Write a script that builds one version

It starts in a fresh copy of your source, at the version that is tried. It builds the fuzz target and
[packs it](fuzz-build.md#3-compile-and-pack):

```bash
#!/usr/bin/env bash
set -euo pipefail
afl=/opt/spt/afl/gcc16/bin
make -C "$PWD" O="$SPT_BUILD" CC="$afl/afl-gcc-fast" CFLAGS="-g -O1 -fsanitize=address,fuzzer"
spt-fuzz-package --target "$SPT_BUILD/parser" --output "$SPT_PACKAGE"
```

| Variable | What it has |
|---|---|
| `SPT_PACKAGE` | Where the package must go |
| `SPT_BUILD` | A folder for the build, empty each time |
| `SPT_VERSION`, `SPT_COMMIT` | What is being built, for a script that must treat old versions differently |

- **Use the options of the build that crashed**, and `-g`, so that the lines are known.
- **Let the script stand alone.** A copy of it is run, so it finds no files beside it. A change of the script builds all
  versions again.
- **Build only what the crash needs.** This runs for 10 to 30 versions, each from nothing. A compiler cache in your script
  can make that faster.
- A crash that depends on memory which nobody set can stay away by luck. `-ftrivial-auto-var-init=pattern` makes it
  steady. GCC 16 and Clang know it, GCC 8 doesn't.
- With `--build-image` the script runs in that image, without a network. Without it, it runs on your machine, so it can
  call a build that starts its own containers.

### 2. Start it

```bash
python3.12 scripts/spt find-fix --repo MY_PROJECT --cases MY_CRASHES --bad v1.0 --releases 'v*' \
    --build ./fuzz-build.sh --build-image registry.internal/security-platform/spt-native-rocky8:latest \
    --output find-fix-result   # without it, a folder in SPT's own
```

`--cases` is one input or a folder, such as `results/fuzzing/evidence/crashes` of a [campaign](qa-rocky8.md). Inputs with the
same [crash key](crash-key.md) are one bug. A few inputs of each bug are enough, and faster than hundreds.

| Option | Use it to |
|---|---|
| `--releases 'v*'`, `--skip '*-rc*'` | Say which tags are releases. It tries the last one of each release line, and more where the fix came in |
| `--every-release` | Try all releases, not only the last of each line. It takes longer, and nothing is left to the history |
| `--version v1.4` | Try one more version |
| `--control FILE` | Name an input that your program reads without an error. The default is an empty file. If the program ends with an error for that and for every crash, SPT can't know whether it read them, and says so |
| `--newest origin/main` | Look up to there, instead of what is checked out |
| `--only-versions` | See which versions crash, without a search for the commit |
| `--keep-packages` | Keep the built programs, so that other inputs need no new build |
| `--retry` | Build again what failed to build in an earlier run |
| `--target-arg`, `--timeout`, `--max-allocation-mb` | Replay as your campaign ran. They are the options of [`qa-native`](qa-rocky8.md) |

You can stop with Ctrl+C. The same command goes on where it stopped, and never builds a version twice without need.
Your repository is not changed: the builds use a copy in the output folder. Submodules come from your own copy of them.

## Read the result

`report.md` is the page for a person, and `result.json` the same for a program, in the
[common form](answers.md). `versions/` has the build and replay logs of each version.

| Exit code | Meaning |
|---|---|
| 0 | Every bug has an answer, also when that is "not fixed" |
| 3 | An answer with gaps, such as a version that does not build |
| 1 | No answer. The message says why |
| 2 | The command is wrong |
| 130 | You stopped it |

| It says | `verdict` | Meaning |
|---|---|---|
| Fixed by | `fixed` | This commit stops the crash, and changes the place where it happens |
| The crash is gone from ... on | `stopped` | From this commit on it is gone, but a check failed. It can hide the crash without a fix. Read the commit |
| This crash gives way to another one | `changed` | With this commit the input fails at another place. Either it fixed the first mistake, with a second behind it, or it brought one that comes first. Read the commit. |
| The crash ends between | `between` | The versions between these two don't build, or the input runs there until the time limit |
| Not fixed | `still_there` | It crashes at the newest version, and no fix was seen in the others |
| The inputs do not crash at | `gone` | With `--only-versions` |
| No commit can be named | `not_found` | For example, the crash was not seen where the old release line split off |
| Not known | `unknown` | No other version could be built and run |

A fix can be in an old release line only. If the crash is still in the newest version, the report says that first, and the
exit code is 3.

### When it says fixed

1. **Switch.** The version just before the commit has this crash, and with the commit the inputs do not crash, in three runs.
2. **Moved.** Added to the old version alone, the commit stops the crash. If it does not fit there: taken out of the newest
   version, it brings the same crash back. A list of changes, such as `ChangeLog`, does not count: if the commit fits
   only without its part for it, that part is left out, and the check names the file. See [which files these are](#lists-of-changes).
3. **Place.** It changes a line on the crash's call stack, or the function that crashes. A change elsewhere in a function
   that leads there can be the fix too, but it can also only turn your inputs away. The report then says so instead of "fixed".

### Lists of changes

In some projects, nearly every commit adds to a `ChangeLog`, so there it fits on no other version. These names count, in
capitals or not: `ChangeLog`, `CHANGES`, `NEWS` and `HISTORY`, also with a number or date behind them, and with `.md`,
`.markdown`, `.rst`, `.txt`, `.adoc` or `.old`. The build then has the file as that version has it. If the rest does not fit, the
commit is not added. In `result.json`, `left_out` of a check has the files.

### Affected releases

| It says | Meaning |
|---|---|
| Seen to crash | The crash was replayed there |
| Probably affected | Nobody ran it. It holds a version that crashes, and no fix that was seen to work |
| Not run, but the fix is in their history | Nobody ran it. A later change can have brought the crash back |
| Seen to crash in another way, or not known to be the same crash | The same inputs crash there, but at another place, or nothing says where |
| Not known | Nobody ran it, or it could not be built, and the history does not tell |

`--every-release` runs them all. Copies of a fix on other branches are found by their author, date and title. A fix that somebody
wrote again by hand is not found that way, only by running its release.

### Possibly the same mistake

If a line that the fix took out is still in the same file, the report lists it as possible. Nobody ran it. It can be
right where it is, and the same mistake can look different elsewhere.

## Limits

- An input that runs until the time limit at a version says nothing about it: "not known", never "gone".
- It needs the whole history. A shallow clone is refused.
- It follows the main line of merges, and goes into a merge that brought the fix. If the bad version is on a branch
  that was merged later, it follows that branch up to the merge.
- Crashes of `qa-native` only, not findings of [`qa-protocol`](../images/qa-protocol.md).
- Another crash can hide this one, because a program stops at its first. SPT then says that this crash gives
  way to another one, not that this one is fixed.
- If a crash goes away and comes back, it names one of the fixes and says that there can be more.
