# Future Work

What is not built yet, and what is built but does not work or was never shown
to work. Nothing here is promised or scheduled. What SPT can't do today is in
[Known Limitations](KNOWN_LIMITATIONS.md).

Remove an item only when a test or a real run shows that it works. Code that
exists is not enough. Git history keeps the record.

SPT produces evidence: artifacts, normalized results and candidates. Which
finding is real, which ones are the same, and what each is called belongs to
the platform that imports them, not here.

## Commands that need a fix

- **Fetched OSV data stays old.** Its cache does not notice new data. Only
  `FORCE_FETCH=1` gets it.
- **`make container-structure-test`** fails on the frontend build image, which
  runs as root. It does not check files or their permissions.

Never shown to work: a build that gives the same image twice, and signing. The
[testing pack](docs/tasks/testing-pack.md) has checksums, but no signature and no
scan report for each image. Before anyone signs with `cosign`, check whether it
would write to its public log.

`make image-sizes` runs correctly but has no test.

## Analysis

- **Source tracing:** show the impact of a change and the tests it affects,
  rank the sites of a whole counter dump, and read C++. See
  [Trace a C field](docs/tasks/source-trace.md#what-it-cannot-tell-you).
- **Harness templates:** `package-fixture` refuses two of
  [the templates](images/native-rocky8/templates/), `afl-c` and `libfuzzer-c`.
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
