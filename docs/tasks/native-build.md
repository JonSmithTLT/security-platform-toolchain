# Run a project's own build in the Rocky 8 image

Use build mode when the project's own script should stay in charge of the build.
It runs one command in the [Rocky 8 image](native-ci.md), in the mounted project
itself, as the calling user. Nothing is copied or deleted, the build tree stays
where the script puts it, and no SPT report or `JOB_ID` is involved. The
[preset runner](native-ci.md#run-one-job) with its clean copy and reports is unchanged.

## Run it

On a standard Linux Docker daemon, from the project's directory:

```bash
docker run --rm --init --user "$(id -u):$(id -g)" \
    -v "$PWD:$PWD" -w "$PWD" "$image" build -- ./build.sh release
```

- The same line serves a CI user and a developer. The image does not need to know
  the numeric IDs. Pass both, because Docker uses group 0 when the group is missing.
- Mounting the project at its real path keeps the paths in debug information,
  compiler messages and `compile_commands.json` valid outside the container.
- **Keep `--init`.** Without it the command is process 1, which ignores a stop
  signal that it does not handle. See [stopping a build](#stop-a-build).
- **Delete the build tree when the image changes**, or use a new one. Ninja and Make compare only file times, so a
  tree that was linked after the new image's library was compiled stays linked to the old library, and its tests pass.
- In CI, give the container a `--name` and run `docker stop` on it in the cleanup step of an aborted
  job. Killing the `docker` client alone can leave the container running.
- `--read-only --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m --cap-drop=ALL
  --security-opt=no-new-privileges --network=none` can be added. `--network=none`
  needs all inputs to be in the project or the image.
- On rootless Podman use `--userns=keep-id --user "$(id -u):$(id -g)"`. `--user 0:0`
  alone works too, because uid 0 is then the calling user.

`build` selects this mode only when the next argument is `--`. A CMake preset
called `build` still works with the preset runner.

### Stop a build

With Docker, `docker stop` and Ctrl-C end the script together with the program that it is
waiting for, and the script's `trap` runs at once. The image sets `TINI_KILL_PROCESS_GROUP=1`
for this, which Docker's `--init` reads. Two cases behave differently:

- **A program in a process group of its own**, such as one started by `timeout`, does not get
  the signal. After Ctrl-C it runs on, and so does the script. After `docker stop` a `trap` has to
  wait for it, and the engine may kill the container first. Use `timeout --foreground`.
- **Podman's `--init` signals only the script.** `podman stop` still ends a script without a
  `trap` at once. Otherwise every program behaves like `timeout` above. Add `-it` for Ctrl-C.

With both engines, `program & wait $!` in the script lets its `trap` run at once on a stop.

## What the command gets

The command replaces the entrypoint process. Its exit code, output,
arguments, umask and environment are its own, with these additions:

- **`HOME`** is created if needed. The image sets `/tmp/spt`. A `HOME` that this user
  cannot write to, such as a host path passed with `-e`, is replaced by a new directory
  below `/tmp`, with a note on standard error. Mount a directory and set `HOME` to keep a cache.
- **`USER` and `LOGNAME`** are set if missing, to [the name of your user ID](#the-name-of-your-user).

Before it starts the command, the entrypoint checks the launch. It stops with
**exit code 78** and one line that names the fix when:

| Check | Why |
|---|---|
| No command after `--`, or an empty one | There is nothing to run. |
| Running as root | Files would belong to root. The check reads `/proc/self/uid_map`. Uid 0 is accepted only where an engine maps it to exactly one other ID, the caller's, as rootless Podman does (`0 1000 1`). `0 0 4294967295` is the real root. A range such as `0 100000 65536` or `0 1 1000` gives files an ID that the caller does not own. |
| Not uid 0 where uid 0 is the caller | The same problem the other way round, on rootless Podman without `--userns=keep-id`. |
| The working directory belongs to the image | The results would vanish with the container. |
| The working directory or `/tmp` is not writable | The build would fail halfway. |

The checks cannot tell which user *should* own the files: a writable project
that belongs to somebody else is accepted.

Exit code 127 means that the command, or the program in its
`#!` line, was not found, and 126 that it cannot be executed. Any other code comes from the command or the engine.

### The name of your user

You run the image with your own user ID, which it doesn't know. It gives that ID the name `uid<number>` and each of its
groups `gid<number>`, such as `uid1000` and `gid1000`. So `whoami`, `id`, `ssh`, `ssh-keygen` and Python's
`pwd.getpwuid()` work, without a setting and also in an image that you make from this one. The home directory of the
name is `HOME`, and `ssh` looks for `.ssh` there.

- The names are only for the IDs of the running process. A file of another unknown user still shows its number.
- `git commit` and `git tag -a` need `user.name` and `user.email`, whatever the name of the user is.
- A program that was linked statically doesn't see the names.
- `tar` writes them into an archive, where these names were empty before.

If something needs your real name, mount a list of accounts read-only. An entry in it comes first. Podman with `keep-id`
adds one itself.

```bash
accounts=$(mktemp)
docker run --rm --entrypoint cat "$image" /etc/passwd > "$accounts"
echo "dev:x:$(id -u):$(id -g)::/tmp/spt:/bin/bash" >> "$accounts"
chmod 0644 "$accounts"
# Add to the run: -v "$accounts:/etc/passwd:ro"
```

`ssh` then looks for `.ssh` in the directory of this entry, not in `HOME`. Never make `/etc/passwd` writable: `su` in
the image is setuid root and would accept a new root account.

## Record compile_commands.json

CMake writes this file itself with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`. For Make or a script, put
`record-compile-commands` in front of the build and start from a clean tree:

```bash
docker run --rm --init --user "$(id -u):$(id -g)" \
    -v "$PWD:$PWD" -w "$PWD" "$image" build -- record-compile-commands make -j8
```

It writes `compile_commands.json` in the working directory, or where `--output FILE` says. clang-tidy
and the [source census](source-census.md) read it. The build runs as usual and its exit code is kept. Only when the build
succeeds and the file cannot be written is it 1.

- The file holds the paths of the build. [`analyze-source`](native-ci.md#analysis-coverage-and-fixture-packaging) reads
  the project at `/workspace`, so for it, record with `-v "$PWD:/workspace" -w /workspace`. It refuses
  a file with other paths.
- Only what the build compiles is recorded. After a build of a few changed files, `--append` keeps the other entries.
  If nothing was compiled, the old file stays and a note says so.
- It sees `gcc`, `cc`, `clang` and their C++ forms, also with a full path, a prefix such as `arm-none-eabi-` or a
  version, and through `ccache`. It does not see a compiler with another name, a statically linked one, or one that the
  build starts with an empty environment, such as `env -i`.
- Files that the build deletes again, such as configure tests, are left out.
- CMake's own compiler tests are recorded too. For CMake, use the option above instead.
- It loads a small library into each program of the build with `LD_PRELOAD`, which replaces no function. So that
  programs built with AddressSanitizer still start, it adds `verify_asan_link_order=0` to `ASAN_OPTIONS`.

## Make a project image

A build that installs packages needs root, so install them once, in an image of
your own. **[`spt project-image`](project-image.md) makes one** with your packages, repositories and prebuilt libraries.

Write a Dockerfile of your own if you need more, such as libraries that the image build compiles or Python tools. The [example](../../examples/native-project-image/Dockerfile) adds Rocky packages, a Python task runner
and static libraries, and ends with `USER 1001:1001`. It inherits build mode.
The base image has no `git`, `patch`, `perl`, `unzip` or `ccache`, for example.

```bash
cd examples/native-project-image
run=(docker run --rm --init --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD")
"${run[@]}" "$image" build -- bash vendor/sample/make.sh  # Stands in for a supplier. Prints the SHA-256.
docker build --build-arg NATIVE_IMAGE="$image" --build-arg VENDOR_SHA256=<sha256> -t project-build:1 .
cd project
docker run --rm --init --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" \
    project-build:1 build -- invoke test --preset gcc16
```

Python 3.12 in the image has no `pip` module. `python3.12 -m venv` installs `pip`, but not `setuptools`, into the
environment it creates. The example installs its tools there, with their checksums, and links the runner into
`/usr/local/bin`. The image build needs the Rocky repositories and PyPI or your mirrors.
Without internet, give it the site's repository files and a directory of wheels instead, as in
[Maintain the images without internet](offline-image-maintenance.md). The template needs BuildKit (Docker 23 or later)
or `podman build`.

After each new project image, start with a [new build tree](#run-it).
Keep the template's lines that rewrite `native-rpms.txt`. The preset runner, which also works in a project image,
copies this package list into its evidence.

What moves out of a build that runs as root today:

| Step in the old build | New place |
|---|---|
| `dnf install`, `pip install`, `make install` of dependencies into `/usr` or `/opt` | the project image |
| `chown` or `chmod` of the results, `su` or `sudo` to another user | remove, the files already belong to the caller |
| caches and settings in `/root` | `HOME`, from a mounted directory if they must survive |
| other output outside the project | a directory in the project, or another mount |

### Take a folder over from root

A build tree that the old build left behind still belongs to root. The checks above pass, and the build then fails with
`Permission denied`. With Docker, take the project over once:

```bash
docker run --rm --user 0:0 -v "$PWD:$PWD" -w "$PWD" --entrypoint chown "$image" -R "$(id -u):$(id -g)" .
```

To fuzz the project, compile it once more in the same image: see
[Compile a fuzz build in your project image](fuzz-build.md).

## Static libraries

Keep each build of a library in its own prefix, and let each CMake preset select
one through `CMAKE_PREFIX_PATH`, as the [example project](../../examples/native-project-image/project/CMakePresets.json) does.

1. **Compile from source in the project image (preferred)**, once with each
   compiler that the project uses, and once more for each sanitizer.
2. **Copy in a prebuilt `.a`** and check its SHA-256. A wrong checksum stops the image build.

Measured on this image with small C and C++14 libraries:

- A library built by GCC 8.5 links into a GCC 16 program and runs, also with `std::string` in its interface. Do not link
  a GCC 16 library into a GCC 8.5 program: GCC does not support that direction, even if a small test runs.
- **Compile a C++17 library with the project's compiler.** C++17 was still experimental in GCC 8. A GCC 8.5 library
  with `std::filesystem::path` in its interface links into a GCC 16 program without a message, and the program
  then crashes. Other C++17 types were not measured.
- **Build without `-flto`.** GCC 16 cannot read the link-time code of GCC 8.5 (`bytecode stream` error, or
  undefined references), also with `-ffat-lto-objects`.
- **Build with `-fPIC`** if the library can become part of a shared library.
- A library built with `_GLIBCXX_USE_CXX11_ABI=0` does not link with code that uses the default.
- **AddressSanitizer reports only what it instrumented.** A heap over-read inside a plain library went
  unreported in an AddressSanitizer program. With the library also built with
  `-fsanitize=address` it was reported. Valgrind found it in the plain library.
- `readelf -p .comment lib.a` names the compiler that built each object.

A fully static program (`-static`) is something else. It does not link here,
because `glibc-static` and `libstdc++-static` are not installed. A project image can add
them from the PowerTools repository, which the example's `dnf` line enables.

## What is tested

The [qualification script](../../tests/containers/qualify_native_build.py) runs build mode on the image, with two user
IDs that the image does not know, and builds and uses the example project image. It needs Python with the packages in
`.github/ci/requirements.txt`, as [Check the image](native-ci.md#check-the-image) installs them:

```bash
"$work/python/bin/python" tests/containers/qualify_native_build.py --engine docker "$image"  # or podman
```

CI also runs it with `--offline-rebuild`, which rebuilds the image and the example project image from a local
repository, see [what is tested](offline-image-maintenance.md#what-is-tested).

Without network access add `--skip-project-image`. Measured by hand only: `timeout`, `-it`, the old root-owned tree, a kept
build tree with a new image, and the static library notes that the example does not use. The script was run with Docker 26.1 and with rootless
Podman 4.9 inside a container. Not tested: rootless Podman directly on a host, rootless Docker, a
Docker daemon with UID remapping, SELinux in enforcing mode (where a project may need a `:z`
label, or `--security-opt label=disable` to leave its labels alone), network filesystems, CI plugins that replace
the entrypoint (they bypass the checks above), and real project libraries.

The [sample multi-module project](../../examples/sample-multimodule-project/README.md) has the shape of a team's
build: modules with their own CMake files, static libraries in a shared library, a static zlib, CMock mocks and
Valgrind. Its script builds it in a root image and in a project image in build mode, and compares the build folders.

The [trace bench](../../tests/fixtures/trace-bench/README.md) also compiles in build mode. It builds small C programs at
`-O0` and `-O2` and records which function and callers produce each log line, error code and crash, to score
answers to tracing questions.
