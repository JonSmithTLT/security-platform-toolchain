# Crash logs of small sample programs

`tests/test_crash_report.py` reads these logs. They show how the same bug looks in different builds and tools, and
how two bugs can look alike.

- `src/`: the sample programs. Each bug is planted.
- `build.sh`: builds them in several ways and writes the logs.
- `logs/`: one file for each build. A line `>>> case` starts each log.

A log ends after the report: what the tools print about shadow memory and registers is left out. Of an endless
recursion, the first 40 frames are kept. In `logs/color.txt` the escape character is written as `\e`. Nothing else is
changed. Logs that are made up are in the test file, not here.

## Build the logs again

The programs need GCC 8.5, clang, Valgrind and gdb of the `qa-native` image. Two packages come on top: GCC's
ThreadSanitizer and the static C++ library.

```dockerfile
FROM spt-qa-native
USER root
RUN dnf -y --enablerepo=powertools install libtsan libstdc++-static
USER 1001:1001
```

```bash
docker build -t crash-logs - < Dockerfile.crash-logs
mkdir out
docker run --rm --network=none --security-opt seccomp=unconfined --user "$(id -u):$(id -g)" \
  --tmpfs /src:rw,exec,size=1g,mode=1777 --tmpfs /tmp:rw,exec,size=512m \
  -v "$PWD/tests/fixtures/crash-logs:/in:ro" -v "$PWD/out:/out" \
  --entrypoint /bin/bash crash-logs /in/build.sh
```

The files `logs/glibc-*.txt` show frames with glibc's debug information. For them, build a second image from the first
and run the same command with it. The script then writes only these files.

```dockerfile
FROM crash-logs
USER root
RUN dnf -y update glibc && dnf -y --enablerepo='*debug*' install glibc-debuginfo
USER 1001:1001
```

`seccomp=unconfined` is for gdb and for `setarch -R`, which GCC 8.5's ThreadSanitizer needs. New logs have new
addresses and process numbers, so the checksum of the old hashes in the test file changes with them. The crash keys must
not change, with two exceptions. The `stripped-*` logs have no function names, so their keys go by offsets, and any
change of `values.c` moves those. And an endless recursion can stop in either of its two functions, which changes the
key of `valgrind/mutual-item` and `names-gdb/turn` from one run to the next.

## CodeQL

CodeQL reads `src/` too, and a planted bug that it recognizes fails the check of a pull request. Write the bug so that
CodeQL does not follow it, for example through the volatile global `keep` in `values.c`, and check that the crash keys
stay the same. Do not leave the folder out of the scan.

Four lines were changed for this after the logs were written: `parse_item`, `parse_list` and `print_name` in `bugs.cc`,
and `read_freed` in `values.c`. The saved logs are from before.
