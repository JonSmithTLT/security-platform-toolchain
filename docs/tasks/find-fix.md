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
  + Fixed by 2649e12278 "Check the length of a name" (Sample, 2023-11-15).
  - Before: parse.c:9
    int last = copy[length];
  - After: parse.c:9
    int last = length < size ? copy[length] : -1;
  - Affected: v1.0 to v1.0.1. All of them were run. Versions before v1.0 were
    not looked at.
  - First releases with the fix: v1.1 (2649e12278), v1.0.2 (0eff50b6c3).
...
-- bug-2: huge-allocation in read_table < parse, 1 input ----------------------
  x Not fixed: it still crashes at v2.0 and at every other version that was
    tried.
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
- **Build only what the crash needs.** This runs for 10 to 30 versions.
- A crash that depends on memory which nobody set can stay away by luck. `-ftrivial-auto-var-init=pattern` makes it
  steady. GCC 16 and Clang know it, GCC 8 doesn't.
- With `--build-image` the script runs in that image, without a network. Without it, it runs on your machine, so it can
  call a build that starts its own containers.

### 2. Start it

```bash
python3.12 scripts/spt find-fix --repo MY_PROJECT --cases MY_CRASHES --bad v1.0 --releases 'v*' \
    --build ./fuzz-build.sh --build-image registry.internal/security-platform/spt-native-rocky8:latest \
    --output find-fix-result
```

`--cases` is one input or a folder, such as `results/fuzzing/evidence/crashes` of a [campaign](qa-rocky8.md). Inputs with the
same [crash key](crash-key.md) are one bug. A few inputs of each bug are enough, and faster than hundreds.

| Option | Use it to |
|---|---|
| `--releases 'v*'`, `--skip '*-rc*'` | Say which tags are releases. It tries the last one of each release line, and more where the fix came in |
| `--version v1.4` | Try one more version |
| `--newest origin/main` | Look up to there, instead of what is checked out |
| `--only-versions` | See which versions crash, without a search for the commit |
| `--keep-build` | Build on top of the version before, if your build system handles that. The versions that decide are still built from nothing |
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
| 130 | You stopped it |

| It says | `verdict` | Meaning |
|---|---|---|
| Fixed by | `fixed` | This commit is the reason |
| The crash is gone from ... on | `stopped` | From this commit on it is gone, but a check failed. It can hide the crash without a fix |
| It still crashes, but in another way | `changed` | The input now fails at another place. The first mistake can be fixed, with a second behind it |
| The crash ends between | `between` | The versions between these two don't build, or the input runs there until the time limit |
| Not fixed | `still_there` | It crashes at every version that was tried |
| No longer crashes | `gone` | With `--only-versions` |
| No commit can be named | `not_found` | For example, the bug came into an old release line after it split off |
| Not known | `unknown` | No other version could be built |

### When it says fixed

1. **Switch.** The version just before the commit crashes, and the commit itself does not, in three runs.
2. **Moved.** Added to the old version alone, the commit stops the crash. If it does not fit there: taken out of the newest
   version, it brings the crash back.
3. **Place.** It changes a line or a function on the crash's call stack.

### Affected releases

A release counts as affected if the crash was seen there, or if the history says so: it lacks the fix and every
copy of it. The report says how many were run. Copies on other branches are found by their author, date and title, so a
fix that somebody wrote again by hand is missed, unless its release is one of those that are run.

### Possibly the same mistake

If a line that the fix took out is still in the same file, the report lists it as possible. Nobody ran it. It can be
right where it is, and the same mistake can look different elsewhere.

## Limits

- An input that runs until the time limit at a version says nothing about it: "not known", never "gone".
- It needs the whole history. A shallow clone is refused.
- It follows the main line of merges, and goes into a merge that brought the fix.
- Crashes of `qa-native` only, not findings of [`qa-protocol`](../images/qa-protocol.md).
- If a crash goes away and comes back, it names one of the fixes and says that there can be more.
