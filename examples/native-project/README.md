# Sample native project

A small C and C++ project that is built the way many teams build today: one image with everything in it, run as root.
It serves as a reference when a build moves to another image: the same project, built both ways, must give the same
build folder.

- `project/bytes`, `frame` and `squeeze` are static libraries. `telemetry` combines them and a prebuilt static zlib
  into `libtelemetry.so`. `tool` is an application that uses its public API.
- Each module has its own `CMakeLists.txt`. There is none at the top: `tasks.py` configures and builds the modules in
  order.
- Tests use Unity, with CMock mocks that are generated during the build.
- `docker/old` is the image. zlib and CMock are downloaded only when it is built, checked against pinned SHA-256
  values, and stored in `/opt/thirdparty`.

Run it from this directory:

```bash
docker build -t native-project-old -f docker/old/Dockerfile docker
docker run --rm --network=none -v "$PWD/project:$PWD/project" -w "$PWD/project" native-project-old invoke
```

`invoke` cleans, builds, tests and runs memcheck for debug. `invoke everything --build-type release` does the same for
release. `invoke --list` shows the single steps. Use a project path without spaces.

Everything lands in `project/build/<type>/`:

| Folder | Content |
|---|---|
| `<module>/` | CMake's files, the generated test runners and `tests/` with the test programs |
| `lib64/` | the static libraries and the shared library of all modules |
| `mocks/` | the generated mocks |
| `test-results/` | one text log per module: the CTest output with every Unity test |
| `memcheck/` | one Valgrind text log per test program |
| `test-debug/` | files that the tests write |

The container runs as root, so on the host the build folder belongs to root.
