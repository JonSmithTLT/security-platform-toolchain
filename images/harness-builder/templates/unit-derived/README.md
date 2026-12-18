# unit-derived

Benign self-contained C fixture template for verifying Rocky 8 Native fixture
building, smoking, and offline packaging without requiring fuzzing targets.

- Prints `spt-unit-fixture:ok` and exits `0` by default.
- Prints `spt-unit-fixture:fail` and exits `2` when invoked with `--fail`.
