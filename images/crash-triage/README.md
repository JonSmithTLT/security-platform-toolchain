# crash-triage

Turns sanitizer/crash evidence into normalized triage artifacts and a markdown
dossier.

First-class smoke path parses ASAN logs and emits:

- `normalized/crash-triage.json`
- `normalized/stacktrace.json`
- `normalized/crash-signature.json`
- `reports/triage.md`

`crash-triage.json` has a crash key, which stays the same between two builds or
two runs of one bug, and lists every report of the log. Read
[Compare two crashes](../../docs/tasks/crash-key.md) before you use it: equal
keys are a hint that the two crashes may be the same bug, never proof.

The parser is `commands/crash_report.py`, which the `qa-native` image uses too.
`parse-asan`, `parse-ubsan`, `parse-tsan`, `parse-msan`, `parse-valgrind` and
`hash-crash` call it. Build the image with the repository root as context.
