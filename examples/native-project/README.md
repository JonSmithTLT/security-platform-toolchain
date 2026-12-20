# Sample native project, built the old and the new way

A small C and C++ project with two build images. `docker/old` is the way that many teams build today: one image with
everything in it, run as root. `docker/new` adds only what the project needs to the Rocky 8 native image, and builds
run as the calling user. [`compare.py`](compare.py) builds the same files both ways and compares the two build folders.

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

`native` is a native-rocky8 image with build mode (`build -- COMMAND`). An image from before build mode does not work.
In a checkout whose `commands/native_ci.py` has build mode, run
`docker build -t native-rocky8 -f images/c-cpp-analysis/Dockerfile.rocky8 .` at the top of the repository.

```bash
cd examples/native-project
native=native-rocky8
docker build -t native-project-old -f docker/old/Dockerfile docker
docker build -t native-project-parts --target parts --build-arg NATIVE_IMAGE="$native" -f docker/new/Dockerfile docker
docker build -t native-project-new --build-arg NATIVE_IMAGE="$native" -f docker/new/Dockerfile docker
```

## Build the project

```bash
cd project
# The old way. The build folder belongs to root afterwards.
docker run --rm --network=none -v "$PWD:$PWD" -w "$PWD" native-project-old invoke
# The new way. Everything belongs to you.
docker run --rm --init --network=none --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" \
    native-project-new build -- invoke
```

Run only one of them in the same folder: the new build cannot replace root's files. `invoke` cleans, builds, tests and
runs memcheck for debug. `invoke everything --build-type release` does the same for release, and `invoke --list` shows
the single steps. Add `-e CC=/opt/rh/gcc-toolset-16/root/usr/bin/gcc -e CXX=/opt/rh/gcc-toolset-16/root/usr/bin/g++`
to the new way to compile with GCC 16. Use a project path without spaces.

## Compare

On Linux with Python 3.11 and Docker, as an ordinary user:

```bash
python3.11 compare.py native-project-old native-project-new native-project-parts
```

It works in a temporary folder, prints one line per check and exits with 1 if any check failed. It checks:

- the same paths, types and links in both build folders, with no exceptions;
- every test in the sources ran and passed, and memcheck is clean for every test program;
- zlib is inside the shared library, hidden, and has the pinned version;
- root owns the old results and the calling user cannot delete them. The new results belong to the caller, who
  deletes them without `chmod`. Two user IDs that the image does not know are tried;
- debug information names the project's files at their real path on the host;
- nothing changed outside `build/`;
- GCC 16 builds and passes too, with the zlib that GCC 8.5 compiled;
- four builds fail for the intended reason: a failing test, a memory error that only memcheck finds, a zlib without
  `-fPIC` and a missing zlib.

Old and new use the same Rocky packages for GCC 8.5, CMake, Ninja, Valgrind and Ruby, so programs, the shared
library, mocks and CMake caches are identical byte for byte. What differs:

- owner of the files: root, or the caller;
- the static libraries, because `ar` stores the owner and the time of each object. The objects are identical;
- logs with times, process numbers or random folder names: Ninja's and CTest's records, CMake's configure log, the
  test and memcheck logs;
- `libz.a` in the images, again only by the times in the archive.

A newer Rocky package in one of the images would show up here. Build both images on the same day to avoid that.
