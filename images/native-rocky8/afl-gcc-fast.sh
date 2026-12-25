#!/usr/bin/bash
# Compile and link with GCC and AFL++'s coverage, as afl-gcc-fast (C) or afl-g++-fast (C++).
# /opt/spt/afl/gcc8/bin and /opt/spt/afl/gcc16/bin hold the wrappers of one GCC each. The ones on PATH follow the
# gcc that comes first on PATH, so that a build that switched to gcc-toolset-16 is not compiled with GCC 8.5.
# -frecord-gcc-switches must stay off: GCC 8 then also keeps the text of AFL++'s macros in the program, and afl-fuzz
# takes it for the mark of a target that starts its fork server by itself. Such a target never starts.
set -euo pipefail
name=${0##*/}
case $0 in
    /opt/spt/afl/gcc8/bin/*) version=8 ;;
    /opt/spt/afl/gcc16/bin/*) version=16 ;;
    *) version=$(gcc -dumpversion); version=${version%%.*} ;;
esac
case $version in
    8) compilers=/usr/bin ;;
    16) compilers=/opt/rh/gcc-toolset-16/root/usr/bin ;;
    *) echo "$name: this image has AFL++ for GCC 8 and 16, and the gcc on PATH is version $version" >&2; exit 1 ;;
esac
# Say so when a static library in this link has no coverage: the fuzzer cannot see into it, and neither can
# AddressSanitizer. A library given as -lNAME is not checked.
for argument in "$@"; do
    if [[ $argument == -c || $argument == -E || $argument == -S ]]; then break; fi
    if [[ $argument == *.a && -f $argument ]] && ! grep -q __afl_area_ptr -- "$argument"; then
        echo "$name: warning: $argument was not compiled with $name, so the fuzzer cannot see into it" >&2
    fi
done
unset AFL_PATH
export AFL_CC=$compilers/gcc AFL_CXX=$compilers/g++ AFL_QUIET=${AFL_QUIET-1}
exec "/opt/spt/afl/gcc$version/lib/afl/$name" "$@" -fno-record-gcc-switches
