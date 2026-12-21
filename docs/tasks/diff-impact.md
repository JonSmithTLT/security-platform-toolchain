# Compare paths with the retired diff image

The `diff-impact` image and its `run-diff-impact` command are retired.
Use the `source-diff` file job instead. It compares two local commits,
lists uncommitted work or inventories a folder without Git, and writes
the same `results/diff-impact/raw/impact.json` and `changed-files.txt`.

- To run it, see [check which paths changed](file-diff.md).
- For the old settings and the new flags, see
  [MIGRATING-1.0.md](../../MIGRATING-1.0.md).
