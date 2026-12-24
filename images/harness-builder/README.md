# harness-builder

This folder holds the harness templates. The Rocky Linux 8 image `native-rocky8`
builds and packs `unit-derived` with
[`package-fixture`](../../docs/tasks/native-ci.md#analysis-coverage-and-fixture-packaging).
Copy `afl-c` or `libfuzzer-c` to start a harness of your own, then build and run
it with [`qa-native`](../../docs/tasks/qa-rocky8.md). The other folders are
notes for templates that are not written yet.

The older Ubuntu image `harness-builder` is retired. See
[what replaces it](../../MIGRATING-1.0.md#images-that-native-rocky8-replaces).
