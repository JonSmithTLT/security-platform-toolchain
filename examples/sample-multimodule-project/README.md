# Sample multi-module project, built the old and the new way

A small C and C++ project with the shape of a team's build today, and two build images for it. `docker/old` is the
way that many teams build now: one image with everything in it, run as root. `docker/new` is a project image on top of
the [Rocky 8 build image](../../docs/tasks/native-ci.md), made like the
[project image example](../native-project-image/). It runs the project's own build in
[build mode](../../docs/tasks/native-build.md) as the calling user. [`compare.py`](compare.py) builds the same files
both ways and compares the two build folders.

**The project is modelled from a description of real projects, not taken from one.** A passing comparison shows that
the new image can take over this kind of build. It proves nothing about a real project, which needs its own run.

## What it models

- `project/bytes`, `frame` and `squeeze` are static libraries. `telemetry` combines them and a prebuilt static zlib
  into `libtelemetry.so`. `tool` is an application that uses its public API.
- Each module has its own `CMakeLists.txt`. There is none at the top: `tasks.py` configures and builds the modules in
  order, and names the fixed path of zlib in the image.
- Tests use Unity, with CMock mocks that are generated during the build.
- zlib and CMock are downloaded only when an image is built, checked against pinned SHA-256 values, and stored in
  `/opt/thirdparty`. Both images use the same `docker/thirdparty.sh`.

Everything lands in `project/build/<type>/`:

| Folder | Content |
|---|---|
| `<module>/` | CMake's files, the generated test runners and `tests/` with the test programs |
| `lib64/` | the static libraries and the shared library of all modules |
| `mocks/` | the generated mocks |
| `test-results/` | one text log per module: the CTest output with every Unity test |
| `memcheck/` | one Valgrind text log per test program |
| `test-debug/` | files that the tests write |

## Build the images

At the top of the repository, build the Rocky 8 image, then the three images of the sample. `--no-cache` takes the
current Rocky packages into both the old and the new image:

```bash
native=native-rocky8
docker build --pull --no-cache -t "$native" -f images/c-cpp-analysis/Dockerfile.rocky8 .
cd examples/sample-multimodule-project
docker build --pull --no-cache -t sample-project-old -f docker/old/Dockerfile docker
docker build -t sample-project-parts --target parts --build-arg NATIVE_IMAGE="$native" -f docker/new/Dockerfile docker
docker build -t sample-project-new --build-arg NATIVE_IMAGE="$native" -f docker/new/Dockerfile docker
```

## Build the project

```bash
cd project
# The old way. The build folder belongs to root afterwards.
docker run --rm --network=none -v "$PWD:$PWD" -w "$PWD" sample-project-old invoke
# The new way. Everything belongs to you.
docker run --rm --init --network=none --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" \
    sample-project-new build -- invoke
```

Run only one of them in the same folder: the new build cannot replace root's files. `invoke` cleans, builds, tests and
runs memcheck for debug. `invoke everything --build-type release` does the same for release, and `invoke --list` shows
the single steps. Add `-e CC=/opt/rh/gcc-toolset-16/root/usr/bin/gcc -e CXX=/opt/rh/gcc-toolset-16/root/usr/bin/g++`
to the new way to compile with GCC 16. Use a project path without spaces.

## Compare

On Linux with Python 3.11 and Docker, as an ordinary user:

```bash
python3.11 compare.py sample-project-old sample-project-new sample-project-parts
```

It works in a temporary folder, prints one line per check and exits with 1 if any check failed. Set `TMPDIR` to a
folder without spaces if needed. It checks:

- the same paths, types, links and permissions in both build folders, with no exceptions;
- the same file contents in both build folders, apart from the logs listed below. Static libraries are compared
  object by object;
- every test in the sources ran and passed, and memcheck is clean for every test program;
- zlib is inside the shared library, hidden, and has the pinned version;
- the calling user can read every result;
- root owns the old results and the calling user cannot delete them. The new results belong to the user that ran the
  build, who deletes them without `chmod`. Two user IDs that the image does not know are tried;
- debug information names the project's files at their real path on the host;
- nothing changed outside `build/`;
- GCC 16 builds and passes too, with the zlib that GCC 8.5 compiled;
- four builds fail for the intended reason: a failing test, a memory error that only memcheck finds, a zlib without
  `-fPIC`, and a missing zlib. A fifth build with other `CFLAGS` and `CXXFLAGS` passes, and only the content check
  fails it.

Both images upgrade the packages of the pinned Rocky base. So old and new use the same Rocky packages for GCC 8.5,
binutils, glibc, CMake, Ninja, Valgrind and Ruby, and programs, the shared library, mocks and CMake caches are
identical byte for byte. The Python that runs `invoke` is 3.11 in the old image and 3.12 in the new one. What may
differ:

- owner of the files: root, or the user that ran the build;
- the static libraries, because `ar` stores the owner and the time of each object;
- logs with times, process numbers or random folder names: `.ninja_log`, `.ninja_deps`, `CMakeConfigureLog.yaml`,
  CTest's `CTestCostData.txt` and `LastTest.log`, and the test and memcheck logs, when times differ;
- `libz.a` in the images, again only by the times in the archive.

`compare.py` fails if any other file differs. A newer Rocky package in one of the images can fail it too: build
all images on the same day.

The [sample project comparison](../../.github/workflows/sample-project-comparison.yml) runs these steps every
week, and on pull requests that change the sample, the Rocky 8 recipe and the files it copies, or build mode.

## What it does not cover

- A real project: its size, its own scripts, its other third-party libraries and its CI.
- Fuzzing. The [QA images](../../docs/tasks/qa-rocky8.md) build their own targets. Fuzzing code from a static
  library inside a shared library is not covered yet.
- Other engines and hosts. The comparison has been run with Docker only.
