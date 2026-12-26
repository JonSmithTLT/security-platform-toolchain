# Future Work

What is not built yet, and what is built but does not work or was never shown
to work. Nothing here is promised or scheduled. The [first part](#in-order-of-priority)
is in order of priority, the rest is not. What SPT can't do today is in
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

## In order of priority

A fault that shows up in real use comes before everything here.

**First**

1. **One response format, also for the jobs.** The servers, the search, source and
   Ghidra commands answer in [one form](docs/tasks/answers.md). Fuzzing, builds, scans
   and file jobs still answer in their own ways, so a program that uses them needs
   several parsers, and the secret scan writes no `tool-result.json`. SPT also needs a list of the commands, `/v1` routes and
   formats that stay stable.
   A Ghidra export in [one SQLite file](docs/tasks/ghidra-sqlite.md) instead of a
   folder of JSON belongs to this decision, because sites will build on its tables. Every
   full export writes one now, beside the JSON. Still to do: let the search
   server read it instead of keeping a copy.
2. **One way to start, watch and stop any job.** SPT has no service for that. A
   site that uses it has to run Docker itself.
3. **One protocol campaign over several copies of the server.** Several jobs can
   run side by side today, but they repeat the same cases. SPT has to split them.
4. **QEMU,** to fuzz a file-reading program whose source you don't have, to test
   kernel-level code, and to start a system once and restore it from a snapshot
   for each test. These are three separate pieces of work, and none has been tried.

**Next**

5. **Smaller updates:** an [SPT pack](docs/tasks/testing-pack.md#move-to-a-newer-pack)
   with only what changed, and a setup that upgrades in place.
6. **A skill that finds a project's own build and test commands,** for projects
   that build through scripts or containers, where calling `cmake` directly fails.
7. **Fuzzing coverage:** show which code a campaign reached and where it is stuck.
   `qa-native` gives only a count of edges, and `qa-protocol` measures no coverage.
8. **Ghidra:** open two programs with the same file name at once, export C++
   virtual tables, and analyze raw firmware, for which `analyze` can't be told
   the processor or the load address.
9. **C and C++ libraries copied into a project:** the dependency scan does not see
   them. For C and C++ it reads only `conan.lock`.
10. **Keep results that did not change.** A proposal, not decided. An export of
    a new build or server revision decompiles every function again, a protocol
    campaign starts at its first case after any edit of its script, source
    tracing reads the whole project again for each commit, and `cppcheck` and
    `clang-tidy` check every file again. A stop during a Ghidra analysis loses
    the analysis, and `run-script` can't use a project that has one.

**Later**

11. **Search by meaning,** and search in PDF files and Confluence.
12. **Windows without WSL.**
13. **Upkeep:** sign the SPT pack (see [below](#commands-that-need-a-fix)),
    make the GitHub checks faster, and let `replay` and `fixtures --mode minimise`
    use several cores.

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
