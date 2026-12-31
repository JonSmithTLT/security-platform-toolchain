# Documentation standard

These rules cover every page in this repository. A person or an agent who
writes or changes a page follows them. [One script](#what-is-checked) checks
the parts that a machine can check.

## Every page has one job

| Kind | Where | Answers | Limit |
|---|---|---|---|
| Front page | `README.md` | What is SPT, and which page do I open for my work? | 600 words |
| Image page | `docs/images/NAME.md` | What does this image do, and how do I run it now? | 1,000 words |
| Task guide | `docs/tasks/` | How do I do this one job, from start to result? | None. Aim for 1,500 words |
| Contributor page | `docs/contributing/`, `docs/architecture/`, `docs/ci.md` | How do I change or check SPT? | None |
| Recipe note | `images/FOLDER/README.md` | What is in this recipe, and how do I update it? | None. Link to the image page for use |
| Changelog | `CHANGELOG.md` | What is the main point of each version, and what do I have to do? | 80 words for each version |
| Release file | `docs/releases/`, `MIGRATING-*`, `KNOWN_LIMITATIONS.md`, `SECURITY_NOTES.md` | What changed, and what must I know before I move? | None |

A reader goes from the front page to an image page to a task guide, and never
needs a page further down to finish the one above.

## Every image page has the same parts

The file has the name of the image without `spt-`, because that is the name
people see. Use these headings, in this order:

| Part | What it must have |
|---|---|
| Title and bottom line | The image's name, then two or three lines that start with `**Bottom line:**`. They say what you get, so that a reader can stop there. Not how it is built |
| Table of facts | `Image`, `Needs`, `Network` and `Size` |
| `## Use it for` | The jobs it does, and which image to take for the jobs that people expect here but that are elsewhere |
| `## Get it` | How to load it, how to build it and how to see that it is there |
| `## First run` | One block to paste that works on a sample in this repository, how long it takes, and the output of a good run |
| `## Use it on your own work` | The same command for the reader's own files, and what to change in it |
| `## Read the result` | Where the output is, what each exit code means, and what a failure looks like |
| `## When it goes wrong` | A table: what you see, why, what to do. Use the real message, so that a search finds it |
| `## Limits` | What the image can't do, or was not tested with |
| `## More` | Links to the task guides, the recipe note and the settings |

Images differ, so these may change:

- **A server** starts in its first run and answers one real question. Its
  result is that answer.
- **A base image** is never run by itself. Its page has only `## Use it for`,
  `## Get it`, `## Build on it`, `## Limits` and `## More`. `## Build on it` starts with a
  command and its output, as a first run does.
- **An extra part** goes under one of these headings with `###`, not beside them.
  If it makes the page too long, it belongs in a task guide.

[native-rocky8](../images/native-rocky8.md) is the example to copy.

## Commands

- **Run every command before it goes on a page**, as an ordinary user, and
  again when you change it. Say in the pull request what you ran.
- A block works when it is pasted whole. If it must start in the repository
  folder, the text above it says so. It leaves the reader in the folder where they
  were: use full paths and no `cd`.
- A first run writes only below `examples` in SPT's folder, never into the repository, and
  works again when you repeat it. Every command in it exits with 0, or ends in
  `|| ...`, because the guided setup stops at the first one that fails. Work that must
  run before the end, such as stopping a server, goes in a `trap`. It never removes a file that the reader
  added there: move an earlier result aside, and copy
  a sample with `cp -Ru --backup=numbered`, which keeps a file that was changed.
- Use the full name, `registry.internal/security-platform/spt-NAME:latest`. The
  delivery and `make` both create it. In CI, tell readers to pin a version.
- Write a value that the reader must replace in capitals, such as `MY_PROJECT`.
- Show the output of a good run right after the command, in a `text` block.
  Leave out times and paths that change. Write `...` for lines you leave out.
- Say how long it takes if that is more than about ten seconds.
- The shell is Bash on Linux. On Windows, that is a WSL terminal. If a step
  happens on the Windows side, such as in the Claude desktop app, say so, and
  put the app before the command line.

## Words

- **Put the bottom line up front.** The first lines of every page say what the
  reader gets or does, before any background. Reasons and history come later or
  not at all: what an older version did belongs in `MIGRATING-2.0.md`.
- Keep a fact in one place and link to it from the others.
- Use short, plain sentences, and one name for one thing.
- Say what was measured or tested, and what was not.
- **Write only what this repository shows.** Anyone can read it, so a page knows
  nothing about the reader's workplace, its rules or its machines. State the fact
  and leave the decision to the reader: not "this part needs approval" but "these
  advisories quote exploit code, so antivirus programs can warn about them". A step
  that depends on the reader's setup starts with "if". This goes for folder names,
  command output and code comments too.
- A limit of a tool goes in its page, not in the summary that a run prints.

## When a version is released

- **Its entry in the [changelog](../../CHANGELOG.md)** has the main point in one to three sentences, and what a user has to do.
- **Its notes in `docs/releases/`** say in detail what changed since the version before.
- **The setup is in neither.** Both link to [the pack's guide](../tasks/testing-pack.md) and the migration guide. The notes only have
  the commands that check and unpack their own files.

## When a package changes

The guides for the packages of the [frontend image](../tasks/frontend-choose-packages.md) and the
[search image](../tasks/python-packages.md) have one line for each package, with its version. The unit tests fail when a
package has no line, or another version there. `python3.12 scripts/package_guides.py --write` writes the versions of
the lockfiles into both. What a package is for, you write yourself.
A new npm package also needs a place in one group of `x-spt-package-groups` in its `package.json`.

## When a page changes

A change to a command, a default, an exit code or a message changes its page in
the same pull request. Pages from before this standard follow it when they are
next changed for another reason. A new image needs its page before it merges. A retired
image loses its page and gets a line in `MIGRATING-2.0.md`.

## What is checked

```bash
python3.12 scripts/check_docs.py
```

CI runs this for every pull request. It fails when:

- a link in any page leads to a file or heading that does not exist;
- an image in the SPT pack or the Makefile has no page;
- an image page lacks the bottom line, a fact or a part, has an empty one, or has
  the parts in another order;
- the [list of image pages](../images/README.md) misses a page;
- the front page has no bottom line, or doesn't link to every image page;
- a first run removes files with `rm`;
- release notes have no entry in the changelog, or an entry there has more than 80 words;
- the front page or an image page is longer than its limit.

With the image loaded, this runs the first run of a page as it stands, three times, and
compares what it prints with the output on the page:

```bash
python3.12 scripts/check_docs.py --run native-rocky8
```

The qualification workflow of each image runs this too. Add it there with the page.

It can't check whether a page is clear, whether the other commands work, or
whether a run writes outside SPT's folder. That is for the author and for a
reviewer who did not write the page and tries its commands.
