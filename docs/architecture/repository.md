# How the repository is arranged

**Bottom line:** SPT is eight Docker images and the programs in them. An image is
in `images/`, its programs are in `commands/`, its page is in `docs/images/`, and
its longer guides are in `docs/tasks/`.

## Folders

| Folder | What is in it |
|---|---|
| [`images/`](../../images/) | One folder for each image, named after it, with its recipe. [The pages](../images/README.md) say what each one does |
| [`commands/`](../../commands/README.md) | The programs in the images: native checks, fuzzing, the Ghidra reader, the search servers. `file_jobs/` needs no image |
| [`common/`](../../common/) | What several images copy: the entrypoint, log helpers, the report and manifest writers, and the look of a terminal |
| [`schemas/`](../../schemas/) | JSON Schemas of the results |
| [`mcp-servers/`](../../mcp-servers/README.md) | Setup and Compose file of the [always-running servers](../tasks/mcp-servers.md) for agents |
| [`agents/`](../../agents/), [`skills/`](../../skills/) | Agents and skills for Claude Code and Codex |
| [`data-bundles/`](../../data-bundles/README.md) | Scripts that fetch the vulnerability databases and the npm packages |
| [`requirements/`](../../requirements/) | Pinned Python and npm packages |
| [`catalog/`](../../catalog/) | The file jobs with their versions, and the versions in the Ghidra reader |
| [`scripts/`](../../scripts/README.md) | Tools that people start: make an SPT pack, install file jobs, pin packages, check the documentation |
| [`examples/`](../../examples/README.md) | Small samples that the guides use, to try or to copy |
| [`tests/`](../../tests/README.md) | Tests that need no image, their inputs in `fixtures/`, the checks in the real images in `containers/`, and an invented workplace that a release has to get through in `lived-in/` |
| [`docs/`](../) | A page for each image in `images/`, guides in `tasks/`, rules for contributors in `contributing/` |
| [`.github/`](../../.github/) | What [CI checks](../ci.md) |

[AGENTS.md](../../AGENTS.md) has the rules for a change, for people and for
agents. Two commands cover the daily work: `make help` lists what you can build, check
and pack, and `make test` runs the tests that need no image.

## Sources of truth

| Question | Source |
|---|---|
| Where is a fact kept that SPT stores or answers, such as how a job ended? | [One list of all places](../../.github/ci/places.toml), with [its rules](../ci.md#one-place-for-each-fact) |
| Which file jobs are there, and in which version? | The [file job catalog](../../catalog/file-jobs.json) |
| Which guide fits my delivery or session? | [Find the guide for what you have](../tasks/README.md) covers the SPT pack, code, programs, reports and file job components |
| How do I select files and their prerequisites? | [Component setup](../tasks/component-setup.md) and the [launcher](../../scripts/spt) read a delivery catalog. Activation selects verified files. Loading and testing a runtime are separate steps. |
| Where do I see commands, expected results and recovery steps? | [Task guides](../tasks/) and [sample input](../../examples/) |
| Which versions should move together? | The [reader profile](../../catalog/versions/ghidra-reader.json) and [how to change it](../contributing/ghidra-reader.md) |
| What builds and starts the image? | [Make](../../Makefile) and the Dockerfile and wrapper under [images](../../images/) |
| Which behavior is shared? | [Runtime conventions](../contributing/image-runtime.md), [common helpers](../../common/) and [artifact schemas](../../schemas/) |
| How can another tool reuse and cite records? | [Draft evidence export](../contributing/evidence-export.md) with a writer and offline verifier |
| What proves it? | [CI checks](../ci.md), [tests](../../tests/) and the documented checks on the delivered image |

A change to a command, version, default, file format or persistent directory
needs its associated check and guide in the same review. For a breaking
change include the old and new invocation, data compatibility, migration
and rollback steps. Record a rename separately from retiring an image.

## Version numbers

A version has three numbers, such as 1.0.0. The change that asks the most of a user decides which one goes up:

| Next after 1.0.0 | What it holds | What a user has to do |
|---|---|---|
| 1.0.**1** | Only fixes | Nothing |
| 1.**1**.0 | New features. Everything that worked still works | Nothing |
| **2**.0.0 | Something that users rely on changed or went away | Follow the guide for the move, such as [MIGRATING-2.0.md](../../MIGRATING-2.0.md) |

- **What users rely on** is commands and their options, exit codes, the form of answers and results, settings, and
  the names of images. [What stays the same](../tasks/answers.md#what-stays-the-same) has the list.
- **A release candidate**, such as 2.0.0-rc.1, is a version to try before the real one. After the first one, the next
  ones hold only fixes. A new feature waits for a later version, and something changes its form only to fix a fault.
- **A version that people downloaded never changes.** A fix gets the next number.
- File job components and the Ghidra reader have numbers of their own.

## Which branch a change goes to

`main` holds the next release, and releases are made only from `main`. Until that
release is out, `main` takes only fixes, and work for a later version goes to a
branch named after that version, such as `2.0`:

| Change | Pull request into |
|---|---|
| A fix that the release on `main` needs | `main` |
| A feature, or anything else for a later version | the branch of that version, such as `2.0` |

- After fixes land on `main`, merge `main` into the branch with a pull request,
  so that the branch has them too. Don't repeat a fix by hand on both.
- If the release on a branch is frozen, the one after it can start on a branch from that commit, such as `2.1` from
  `2.0`. A fix that only `2.0` needs then goes into `2.0`, and from there into `2.1` in the same way. `2.1` comes
  out only after `2.0`.
- The branch is merged into `main` and deleted when two things are true: the release on `main` is published, also
  if it is a candidate, and the later version is ready for its first release candidate. After the merge, the older
  version gets no more releases, because they are made only from `main`. So a candidate that a later one follows never
  becomes a final version. The later one does.
- If no such branch exists, and no release candidate is being finished, everything goes to `main`.
- The nightly runs cover only `main`. Before the branch is merged, start the
  [qualification workflows](../ci.md#nightly-qualification) on it by hand.

## Reasons live in the pull request

Explain each change in its pull request description, under **Why** in the
[template](../../.github/pull_request_template.md): the bug or need behind it,
and how to tell it is still needed. Merge with a merge commit: it carries the
pull request title and description, so `git log` shows the reason on any
clone, offline too. A squash or rebase merge drops the description. Keep the
reason for a check or guard there, not only in a review comment.

Write the description from a file, for example `gh pr create --body-file
FILE`. In a PowerShell string, backtick escapes such as `` `f `` and `` `r ``
become control characters, which the hidden-text check rejects.

## Hidden text

Agents and reviewers read this repository's text. Hidden Unicode can show a
reviewer one thing and give a model or a compiler another. The
[check](../../scripts/check_agent_text.py) fails on:

- bidi controls: U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F and U+061C;
- zero-width characters: U+200B to U+200D, U+2060 and U+FEFF, including a byte order mark;
- other invisible characters: the soft hyphen U+00AD, the Hangul fillers
  U+115F, U+1160 and U+3164, U+180E, U+2061 to U+2064, U+206A to U+206F and
  U+FFF9 to U+FFFB;
- tag characters: U+E0000 to U+E007F;
- control characters, except tab, LF and a CR that ends a line.

It checks every tracked path name and every tracked file except symlinks and
submodules. Files must be UTF-8. A file that is not fails with a hint: if it
is binary, mark it `binary` or `-text` in `.gitattributes`. For such a path
the check still reads the content when it is UTF-8, and skips it only when
it is not. Each skipped path is printed, so a skip is never silent. One
invalid byte makes a file count as binary, so review new `binary` and
`-text` lines in `.gitattributes`.

No tracked file needs an exception, so files have no allowlist. That includes
emoji joined with U+200D. Write plain emoji or words instead.

CI also checks the pull request's commit messages, title and description.
They have one exception: U+200B directly after `@`. Dependabot writes it into
the release notes it quotes, so that the mentions there notify no one, and
the merge commit keeps that text. U+200B anywhere else still fails, and so
does `@` followed by U+200B in a tracked file.

Editing the title or description does not start a new run, and a re-run
sees the old text. After fixing them, push again or close and reopen the
pull request. The push run on `main` or a branch named after a version checks the merge commit as well.

Run `python3 scripts/check_agent_text.py` from the repository root. Run
`python3 scripts/check_agent_text.py --commits origin/main..HEAD` for your
commit messages, and `--pr-text FILE` for a title and description you wrote
to FILE. Findings name the code point, never the character. Tests make
planted characters with `chr()`, so no hidden character is stored in the
repository.

## Schemas and results

The scanners, the fuzzing images and the file jobs write their results in
[one layout](../../common/artifact-layout.md). The [shared schemas](../../schemas/) include these interfaces.

| Schema | Purpose |
|--------|---------|
| `answers/` | [Every answer to a program](../tasks/answers.md), also the run report of fuzzing, builds and tests |
| `job-report.schema.json` | The facts of a scan, a file job or `analyze` of the Ghidra reader, before `emit-job-report` makes them an [answer](../tasks/answers.md) |
| `artifact-manifest.schema.json` | File manifest with checksums |
| `tool-result.schema.json` | Normalised findings |
| `spt-export.schema.json` | Draft evidence snapshot header and records |
| `ghidra-verbose-record.schema.json` | Experimental verbose Ghidra export records |
| `ghidra-global-access.schema.json` | Which functions use which fields of the globals, in a verbose Ghidra export |
| `ghidra-pointer-access.schema.json` | Which functions use which fields of the structs that a global points to, in a verbose Ghidra export |
| `ghidra-verbose-manifest.schema.json` | Experimental verbose Ghidra export manifest and checkpoint |

For text with traceable source bytes, [write and verify a sample export](../contributing/evidence-export.md).
The example uses a local folder and requires no running service.
