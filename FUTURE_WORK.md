# Future Work

Ideas that are not built yet. Nothing here is promised or scheduled. When an
item is done, remove it: the Git history and the release notes keep the
record. What SPT can't do today is in
[Known Limitations](KNOWN_LIMITATIONS.md).

SPT produces evidence: artifacts, normalized results and candidates. Which
finding is real, which ones are the same, and what each is called belongs to
the platform that imports them, not here.

## Analysis

- **Source tracing:** show the impact of a change and the tests it affects,
  rank the sites of a whole counter dump, and read C++. See
  [Trace a C field](docs/tasks/source-trace.md#what-it-cannot-tell-you).
- **Harness templates:** `parser-file`, `packet-replay` and `boofuzz-protocol`
  in [the template folder](images/harness-builder/templates/) hold only a
  placeholder.
- **Ghidra:** check a site's own Ghidra Server and projects, and record how a
  fresh analysis differs from a program that analysts have worked on. See
  [acceptance before switching](docs/contributing/ghidra-reader.md#acceptance-before-switching).
- **Package candidates:** let the [candidates job](docs/tasks/file-candidates.md)
  read `package-lock.json`, `go.sum`, `Cargo.lock` and `pom.xml` directly.
- **CVE API:** serve normalized findings next to the CVE index.

## Data and packages

- **Source versions:** record the commit of each dataset that comes from Git,
  and the version that a feed gives itself. `metadata.json` has only the
  address and the time.
- **OSV with full data:** scan a known vulnerable project against the full
  OSV data and expect a match. CI uses a database with one advisory.
- **Python packages:** download only the groups whose lock changed, and add a
  command that uploads the archive to an internal package index.

## Checks

- **Schemas:** `normalized/ghidra-export.json` is the one normalized output
  without a schema.
- **Smoke tests:** `make functional-smoke` and `make data-bundle-smoke` run only
  by hand. CI starts neither.

## Only when someone needs it

- **linux/arm64 images.**
- **Trivy,** for configuration mistakes in containers and infrastructure
  files. It needs a plan for its offline database first.
- **Nuclei,** for scanning web applications and APIs. It needs a bundle of
  offline templates.
- **Bandit,** for security bugs in Python source. It is in the package
  archive, but no image runs it.
- **An offline language model,** to summarize findings for a person to
  review. First decide how model weights travel in a data bundle.
