# native-rocky8

This folder holds the recipe of the image `native-rocky8` and the files that
only this image needs. To use the image, start with
[its page](../../docs/images/native-rocky8.md). Its guides say how to
[build, test, analyze and measure a project](../../docs/tasks/native-ci.md)
and how to [run a project's own build](../../docs/tasks/native-build.md).

| File | What it is |
|---|---|
| [`Dockerfile`](Dockerfile) | The recipe |
| [`afl-gcc-fast.sh`](afl-gcc-fast.sh) | Starts AFL++'s GCC compiler with the image's GCC |
| [`record-compile.c`](record-compile.c) | Records the compiler commands of a build |
| [`templates/`](templates) | Harnesses to start from |

`package-fixture` builds and packs the templates `unit-derived` and
`unit-sanitized`, as [the guide](../../docs/tasks/native-ci.md#analysis-coverage-and-fixture-packaging)
shows. Copy `afl-c` or `libfuzzer-c` to start a fuzzing harness, then build and
run it with [`qa-native`](../../docs/images/qa-native.md).
