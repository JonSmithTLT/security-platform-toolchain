# Compile a fuzz build in your project image

Fuzzing with AFL++ needs a special compile of your program. The [Rocky 8 build image](native-ci.md) has AFL++'s
compiler for that, so it happens in your project image, where your libraries already are. `spt-fuzz-package` then
packs the program with its shared libraries and a manifest, and [`qa-native`](qa-rocky8.md) checks the package and
fuzzes it. `qa-native` never needs your source or your libraries.

**Not covered yet:**

- It was tried with [Mosquitto](#what-is-tested) and small samples, not with your product. Your product must build
  with this image's GCC 8.5 or GCC 16.
- A prebuilt `.a` works, but the fuzzer cannot see into it. [Compile it from source](#static-libraries) for the fuzz build.
- The package holds the program and its libraries. Configuration, data files and other programs that it needs at
  fixed paths are not packed.
- The target must read its input from a file and end by itself. A server that waits for connections needs `qa-protocol`.

## 1. Put the build image in your registry

Rename it as you like. Nothing in it depends on its name.

```bash
docker tag <build image> registry.example.internal/team/build-base:1
docker push registry.example.internal/team/build-base:1
```

The last line that `docker push` prints has the digest. To build the image yourself without internet, see
[Maintain the images without internet](offline-image-maintenance.md).

## 2. Use it in your product's Dockerfile

Change the `FROM` line and keep the lines that add your libraries:

```dockerfile
FROM registry.example.internal/team/build-base:1@sha256:<digest>
USER 0:0
RUN dnf -y install openssl-devel && dnf clean all
USER 1001:1001
```

- Keep the image's entrypoint. An `ENTRYPOINT` of your own replaces the [build mode](native-build.md) used below.
- Do not run `dnf upgrade` in it. AFL++'s compiler works only with the exact GCC that it was built for, and stops with
  an error for another. For a newer GCC, rebuild the build image.
- The [project image template](native-build.md#make-a-project-image) shows static libraries, Python tools and a
  build without internet.

## 3. Compile and pack

Compile with `afl-gcc-fast` and `afl-g++-fast` in place of `gcc` and `g++`, in a build directory of its own. Use the
GCC that your product uses:

| Your compiler | For the fuzz build |
|---|---|
| Rocky's GCC 8.5 | `/opt/spt/afl/gcc8/bin/afl-gcc-fast`, `afl-g++-fast` |
| GCC 16 from `gcc-toolset-16` | `/opt/spt/afl/gcc16/bin/afl-gcc-fast`, `afl-g++-fast` |

By name alone, `afl-gcc-fast` follows the `gcc` that comes first on `PATH`. A script for a CMake project:

```bash
#!/usr/bin/env bash
set -euo pipefail
afl=/opt/spt/afl/gcc16/bin
cmake -S . -B build-fuzz -G Ninja \
    -DCMAKE_C_COMPILER=$afl/afl-gcc-fast -DCMAKE_CXX_COMPILER=$afl/afl-g++-fast \
    -DCMAKE_C_FLAGS="-O1 -fsanitize=address" -DCMAKE_CXX_FLAGS="-O1 -fsanitize=address"
cmake --build build-fuzz
rm -rf fuzz-package
spt-fuzz-package --target build-fuzz/app/parser --output fuzz-package
```

With Make or Autotools, set `CC` and `CXX`. Run the script like any other build:

```bash
docker run --rm --init --network=none --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" \
    registry.example.internal/team/product-build:1 build -- ./fuzz-build.sh
```

`-fsanitize=address` is optional. It finds memory errors that do not crash by themselves, and makes the program slower.
Leave it out to fuzz a build that is closer to the release.

`spt-fuzz-package` finds the libraries as the loader does. Name the directory of one that is not found in
`LD_LIBRARY_PATH`, and add one that the program opens later (`dlopen`) with `--library FILE`. It prints which
libraries have AFL++ coverage:

```text
fuzz-package: bin/topics, instrumentation afl, sanitizers address
  lib/libasan.so.8: without AFL++ coverage
  lib/libcrypto.so.1.1: without AFL++ coverage
  lib/libmosquitto.so.1: with AFL++ coverage
```

A library of your own should have coverage. For the others it does not matter.

### Static libraries

The fuzzer and AddressSanitizer see only code that was compiled for them. When you link a `.a` file that was not,
`afl-gcc-fast` prints a warning and goes on:

```text
afl-gcc-fast: warning: vendor/lib/libvendorsum.a was not compiled with afl-gcc-fast, so the fuzzer cannot see into it
```

It checks the `.a` files named in the link command, not those given as `-lNAME`.

### A harness for one function

To fuzz a function instead of the whole program, write a `LLVMFuzzerTestOneInput` function and link with
`-fsanitize=fuzzer`. AFL++ then runs many inputs in one process, which is much faster.

```bash
$afl/afl-gcc-fast -g -O1 -fsanitize=address,fuzzer -Iinclude harness.c -Lbuild-fuzz/lib -lparser -o build-fuzz/harness
```

## 4. Fuzz it

Give `qa-native` the package. The build tree and the project image are not needed.

```bash
mkdir out
docker run --rm --network=none --read-only --user "$(id -u):$(id -g)" --cap-drop=ALL \
    --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m \
    -v "$PWD:/workspace:ro" -v "$PWD/out:/artifacts" -e JOB_ID=parser-1 \
    <qa-native image> fuzz --engine afl --package fuzz-package --corpus seeds --timeout 3600
```

`replay`, `triage-log` and `fixtures --mode minimise` take `--package` too. `--target-arg` passes arguments to the
program, for example `--target-arg=-U`. The other options are in [Rocky 8 QA](qa-rocky8.md).

To check a fix, pack the fixed build and `replay` the crashes on it. A package for `replay` can come from the plain
compiler.

## What is checked

`fuzz-package.json` lists each file with its SHA-256, and the compiler, options and sanitizers. These come from the
program itself, not from what the build script claims. The options need debug information, which `afl-gcc-fast` always
adds. Before it runs anything, `qa-native` stops with exit code 1 and one of these codes in `job-report.json`:

| `error_code` | Meaning |
|---|---|
| `PACKAGE_MISSING`, `PACKAGE_INVALID` | There is no manifest, or it cannot be used |
| `PACKAGE_CHANGED` | A file is missing, was added or differs from the manifest |
| `PACKAGE_NOT_INSTRUMENTED` | The program was not compiled for this fuzzer |
| `PACKAGE_AFL_MISMATCH` | The two images have different AFL++ releases. Use both from one SPT release |
| `LIBRARY_MISSING`, `LIBRARY_OUTSIDE`, `LIBRARIES_NOT_LISTED` | The program would not start, or would load a library from outside the package |
| `TARGET_NOT_EXECUTABLE` | The copy lost its file mode. Use `tar` to move a package |

The check finds damage and mix-ups. It is not a signature: whoever can change a file can also change the manifest. The
campaign records the manifest's SHA-256, which `spt-fuzz-package` also prints, so the two can be compared.

## What is tested

CI compiles a sample with planted bugs with both compilers, as an ordinary program and as a harness, with the bugs in
a shared library. `qa-native` fuzzes, replays, triages and minimises the packages, and refuses a changed one. CI also
rebuilds the build image without network access and compiles a fuzz build in it.

By hand, with Docker: Mosquitto 2.0.21 was compiled with each compiler in a project image that adds `openssl-devel`, on
a build image that was renamed and pulled from a local registry. The compile and the campaigns had no network. Two
targets ran for 40 seconds each: its password tool as it is, and a harness for its shared library. Not tested: C++ projects,
Podman, a campaign of hours, and a program with dozens of libraries.
