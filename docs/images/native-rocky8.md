# native-rocky8

**Bottom line:** builds, tests and checks your C or C++ project in a clean Rocky
Linux 8 with one command. You need no compiler on your own machine.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-native-rocky8:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 1.6 GB, or 600 MB to transfer |

## Use it for

**Short way in your project:** [`spt run build`](../tasks/runs.md).

- Building with GCC 8.5 (the default), GCC 16 or Clang 22, with CMake, Ninja or Make
- Running your tests, also with AddressSanitizer, UndefinedBehaviorSanitizer or Valgrind
- Checking the source with cppcheck and clang-tidy, and measuring test coverage
- Compiling a program so that it can be fuzzed

To run the fuzzing itself, take [qa-native](qa-native.md).

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load native-rocky8
```

Or build it, which takes 5 to 15 minutes and needs internet or
[a local mirror](../tasks/offline-image-maintenance.md):

```bash
make native-rocky8
```

`docker image ls | grep native-rocky8` shows it when it is there.

## First run

This builds a small sample project and runs its two tests, in a few seconds.
Paste it in the repository folder, which is
`~/spt` if you used the [SPT pack](../tasks/testing-pack.md#load-it).

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/native-rocky8
# Keep an earlier build under another name.
if [ -e $try/build ]; then mv $try/build $try/build.$(date +%s); fi
mkdir -p $try
cp -Ru --backup=numbered examples/native-ci/. $try
docker run --rm --init --network none --user "$(id -u):$(id -g)" \
    -v "$try:$try" -w "$try" \
    registry.internal/security-platform/spt-native-rocky8:latest \
    build -- bash -c 'cmake --preset debug && cmake --build --preset debug && ctest --preset debug'
```

A good run ends like this:

```text
[3/3] Linking CXX executable example
...
1/2 Test #1: arithmetic
...
2/2 Test #2: instrumentation
...
100% tests passed, 0 tests failed out of 2
```

The program is in [SPT's folder](README.md#where-your-files-go), in `examples/native-rocky8/build/debug/example`, and it belongs
to you.

## Use it on your own work

Go to your project and put your own build command after `build --`:

```bash
cd MY_PROJECT
docker run --rm --init --user "$(id -u):$(id -g)" \
    -v "$PWD:$PWD" -w "$PWD" \
    registry.internal/security-platform/spt-native-rocky8:latest \
    build -- ./build.sh
```

Your script runs in your own folder, as you. Nothing is copied, and the build
stays where your script puts it. Start with a new build folder, because one from
another machine or an older image can mix old and new parts.

| To | Do this |
|---|---|
| Use GCC 16 | Set both compilers in your CMake preset, as in [Choose the compiler](../tasks/native-ci.md#choose-the-compiler) |
| Find memory errors | Add `-fsanitize=address,undefined -g` to the compile and link flags. [All the checks](../tasks/native-ci.md#find-memory-and-threading-errors) |
| Add a library, such as OpenSSL | [Make an image of your own](../tasks/project-image.md) once with `spt project-image`, then use its name in the command |
| Get reports for CI | [Run a CMake preset](../tasks/native-ci.md#run-one-job) instead. It builds a copy, and writes test, coverage and analysis reports. With `-t`, it shows you what failed and why |
| Prepare a program for fuzzing | [Compile a fuzz build](../tasks/fuzz-build.md) |

## Read the result

The output and the exit code are those of your own command, so a failed build or
test ends with an error as it does outside the image. To see one, repeat the
first run with `failing` in place of `debug`. It ends with:

```text
50% tests passed, 1 tests failed out of 2
...
	  1 - arithmetic (Failed)
```

| Exit code | Meaning |
|---|---|
| 0 | Your command succeeded |
| 78 | Your command did not start. The last line says how to fix the `docker run` line |
| 126 | Your command can't be executed. Try `chmod +x` |
| 127 | Your command was not found |
| Any other | It comes from your own command, or from Docker (125) |

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `uid 1001 cannot write to` your folder | `--user` is missing | Add `--user "$(id -u):$(id -g)"` |
| `running as root` | `--user` names root | The same |
| `results would be lost` | Your project isn't mounted | Add `-v "$PWD:$PWD" -w "$PWD"` |
| `Permission denied` in the build, or `cannot write to` with your own number | Files belong to root after an older build | [Take the folder over](../tasks/native-build.md#take-a-folder-over-from-root) once |
| `No such file or directory` for a header such as `openssl/ssl.h` | The library isn't in the image | [Make an image of your own](../tasks/project-image.md) with it |
| `git: command not found`, or another tool | The image has no `git`, `perl`, `patch` or `unzip` | The same |
| `permission denied` for `docker.sock` | Your user may not use Docker | Ask for the `docker` group, then sign in again |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- It is for x86-64 only.
- ThreadSanitizer and MemorySanitizer stop at random on some machines. That is a
  setting of the machine, [explained here](../tasks/native-ci.md#find-memory-and-threading-errors).
- A program built with GCC 16 and a sanitizer needs that sanitizer's library on
  the machine where it runs. An ordinary build doesn't.
- It has no debugger.
- Not tested: SELinux in enforcing mode, network drives and rootless Docker. For
  Podman, [add one option](../tasks/native-build.md#run-it).

## More

- [Build with your own script](../tasks/native-build.md), project images and static libraries
- [Build with CMake presets](../tasks/native-ci.md), with reports for CI
- [List the image's packages](../tasks/package-list.md) and [check them for fixes](../tasks/vulnerability-check.md)
- [A larger sample](../../examples/sample-multimodule-project/README.md) with several modules
- [The recipe](../../images/native-rocky8/README.md)
