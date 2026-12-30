# Future Work

What is not built yet, and what is built but does not work or was never shown
to work. Nothing here is promised or scheduled. The [first part](#in-order-of-release)
is in the order of the releases it is meant for, the rest is not. What SPT can't do today is in
[Known Limitations](KNOWN_LIMITATIONS.md).

Remove an item only when a test or a real run shows that it works. Code that
exists is not enough. Git history keeps the record.

SPT produces evidence: artifacts, normalized results and candidates. It keeps
its own portion of each bug — the key that names it, the evidence, the computed
verdict and the history — in an optional store. A site that imports findings
keeps a copy and does its own work on it, such as resolving relationships
between bugs and building embeddings, the way a site keeps its own index of a
Ghidra export. The site holds the ticket, the decision and the status, and
tracks SPT's record by its key, so the copy stays current as a verdict changes
or a bug is merged into another.

## In order of release

A fault that shows up in real use comes before everything here. Each release has one
objective, and gets its [requirements and tests](docs/ci.md#plan-and-check-a-release)
before it is built. The order after 2.5 can change.

| Release | It is done when |
|---|---|
| 2.1 | A page built with the frontend image alone draws a graph with no line through a box, shows and compares C code, and lets a person edit a note that stays Markdown |
| 2.2 | A person builds, tests, fuzzes, exports, scans and upgrades from the menu of `spt`, without typing `docker` and without keeping track of a folder, a flag or a name |
| 2.3 | An agent that asks SPT where something is gets the answer from SPT alone, in few calls, or is told why it may be missing and what would find it |
| 2.4 | An agent with SPT answers questions about a program at least as well as one with the plain GhidraMCP server |
| 2.5 | A question about a function also finds the PDF page and the Confluence page that describe it |
| 2.6 | One SQLite file holds a whole Ghidra export, and every reader uses it |
| 2.7 | A question in a chat, also a vague one, leads to the right place: the chat says what it found, asks which is meant when that is not clear, and answers from evidence that is shown |
| 2.8 | A person opens a page and sees who calls a function, and which fields change on the way. Someone who builds another site can follow it as an example |
| 2.9 | A capture of valid traffic becomes a protocol campaign without a hand-written script |
| 2.10 | A site starts, watches and stops any job without running Docker itself |
| 2.11 | A person sees which bugs are open, what was tested, and what outside input can reach |
| 2.12 | A Python program is fuzzed, and two different errors count as two |

- **2.1, parts for a page.** The [frontend image](docs/images/frontend-node-toolchain.md) gets three more sets of
  packages: ELK to lay out graphs, CodeMirror to show and compare C code, and Tiptap to edit notes. Each comes
  with an example page. An app from 2.0 or 1.0 still installs and builds without internet.
- **2.2, the rest of the menu.** Today [the menu](docs/tasks/menu.md) checks and repairs SPT, and only opens the guide of
  each job. It will start the jobs too, and write down each run: what it ran on, with which image and options, and
  how it ended. SPT uses what it knows and asks for the rest.
- **2.3, a search that says what it left out.** The code of the product comes first, with filters for tests, documents,
  folders and kinds. The answer holds whole functions, says how many hits there are, and names a word that is
  nowhere in the index. An agent uses it well without a note that explains SPT. The documents of 2.5 and the chat
  of 2.7 build on this search.
- **2.4, questions about a program.** A search over instructions, by name and by operand. Today
  [`find_number`](docs/tasks/ghidra-globals.md#types-and-numbers) finds a number
  in the whole program, and `read_function` finds text in the instructions of
  functions that you name. For anything else you need a full export. Also the stack size of
  each function, tables with their texts and pointers, more functions in one request, less time for the same
  answers, and two programs with the same file name open at once. For C++, parameters that are no longer
  [shifted by one](docs/tasks/ghidra-verbose-export.md#parameters-that-are-shifted-by-one), the class that holds a virtual function,
  and what [a call through a table](docs/tasks/ghidra-verbose-export.md#calls-through-a-table-of-functions) can reach, also for C.
- **2.5, documents.** PDF files with their page numbers, and Confluence pages. Search names what it could not read, such as a scan
  without text.
- **2.6, one export file.** Every full export writes [one SQLite file](docs/tasks/ghidra-sqlite.md) beside the JSON
  today, and it is still [experimental](docs/tasks/answers.md#what-stays-the-same). Still to do: the JSON only on
  request, a search server that reads the file instead of keeping a copy, C++ virtual tables, entry points, bookmarks
  and equates, and a promise for the tables.
- **2.7, a chat for sites.** One package with the conversation and the evidence, for any site. The site keeps its
  own records, sign-in, search and model. For every question an example server first searches widely, asks
  which place is meant when several fit, and then collects the evidence. The person can add or drop a piece. A small
  trial with a real model comes first, once the search of 2.3 is built, and can end in "no".
- **2.8, a page for programs.** Today every site has to build its own view. First a trial on
  a large project: store the call graph of the source and its links to the
  program, and measure time, size and right answers. The page also needs a
  sign-in and a fixed address for each function and field. It is built only with the frontend image and its
  packages, so that it is also a working example of a site.
- **2.9, from a capture to a campaign.** One command takes a capture
  and a list of fields, and writes one starting input per message for `qa-native`
  and a draft campaign script for `qa-protocol`. Today a person or an agent writes the script. An
  encrypted capture has to be refused with a reason, and private text in it needs
  a way to be hidden. Also one campaign split over several copies of the server, because jobs side by side
  repeat the same cases today, and a campaign that goes on after an edit that changes no message.
- **2.10, jobs for a site.** One way to start, watch and stop them, one catalog of jobs, and a record of each run.
- **2.11, a page for bugs,** for what not to trust, and for the question whether
  outside input reaches a function. It needs the [finding store](docs/tasks/finding-store.md)
  over HTTP, and the input and the replay command in each record. The project has
  to list where outside input enters. Known crashes that a project accepted also become quiet in the summary of a
  fuzzing run.
- **2.12, Python programs,** also those that call a C library, with Atheris
  and Hypothesis in the `qa-native` image. First the crash report has to tell Python errors apart: two different
  ones get the same [crash key](docs/tasks/crash-key.md) today, so they count as one bug.

**No release yet**

- **QEMU,** to fuzz a file-reading program whose source you don't have, to test
  kernel-level code, and to start a system once and restore it from a snapshot
  for each test. These are three separate pieces of work, and none has been tried. A trial comes first.
- **Raw firmware in Ghidra:** `analyze` can't be told the processor or the load address.
- **Fuzzing coverage:** show which code a campaign reached and where it is stuck.
  `qa-native` gives only a count of edges, and `qa-protocol` measures no coverage.
- **Smaller updates:** an [SPT pack](docs/tasks/testing-pack.md#move-to-a-newer-pack)
  with only what changed.
- **Keep results that did not change.** An export of
  a new build or server revision decompiles every function again, source
  tracing reads the whole project again for each commit, and `cppcheck` and
  `clang-tidy` check every file again. A stop during a Ghidra analysis loses
  the analysis, and `run-script` can't use a project that has one.
- **A skill that finds a project's own build and test commands,** for projects
  that build through scripts or containers, where calling `cmake` directly fails.
- **C and C++ libraries copied into a project:** the dependency scan does not see
  them. For C and C++ it reads only `conan.lock`.
- **Upkeep:** sign the SPT pack (see [below](#commands-that-need-a-fix)),
  make the GitHub checks faster, and let `replay` and `fixtures --mode minimise`
  use several cores.
- **Search by meaning.**
- **Windows without WSL.**

## Commands that need a fix

- **The setup of the servers trusts Docker's word on rootless mode.** It should try
  whether the container can read a private file, and say so when it can't. See
  [the known limitation](KNOWN_LIMITATIONS.md#always-running-servers).
- **`make container-structure-test`** fails on the frontend build image, which
  runs as root. It does not check files or their permissions.

Never shown to work: a build that gives the same image twice, and signing. The
[SPT pack](docs/tasks/testing-pack.md) has checksums and a scan report for each
image, but no signature. Before anyone signs with `cosign`, check whether it
would write to its public log.

`make image-sizes` runs correctly but has no test.

## Analysis

- **Source tracing:** show the impact of a change and the tests it affects,
  rank the sites of a whole counter dump, and read C++. See
  [Trace a C field](docs/tasks/source-trace.md#what-it-cannot-tell-you).
- **Ghidra:** check a site's own Ghidra Server and projects, and record how a
  fresh analysis differs from a program that analysts have worked on. See
  [acceptance before switching](docs/contributing/ghidra-reader.md#acceptance-before-switching).

## Data

- **OSV with full data:** scan a known vulnerable project against the full
  OSV data and expect a match. CI uses a database with one advisory.

## Checks

- **Schemas:** `ghidra-export.json`, `stacktrace.json`, `crash-signature.json`
  and `corpus-delta.json` have none.
- **Smoke test:** `make functional-smoke` runs only by hand. CI does not start it.
- **Image labels:** give every image labels for its tool versions.

## Only when someone needs it

- **linux/arm64 images.**
- **Trivy,** for configuration mistakes in containers and infrastructure
  files. It needs a plan for its offline database first.
- **Nuclei,** for scanning web applications and APIs. It needs a bundle of
  offline templates.
- **Bandit,** for security bugs in Python source. No image has it.
- **An offline language model,** to summarize findings for a person to
  review. First decide how model weights travel.
