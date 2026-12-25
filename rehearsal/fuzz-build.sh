#!/usr/bin/env bash
# One of the three fuzz builds of FFmpeg's demuxer harness: fuzz-build.sh SOURCE NAME JOBS
set -euo pipefail
source=$1 name=$2 jobs=$3
afl=/opt/spt/afl/gcc8/bin
flags=-O2
if [ "$name" = asan ]; then flags='-O1 -fsanitize=address'; fi
if [ "$name" = cmplog ]; then export AFL_LLVM_CMPLOG=1; fi
mkdir -p "build-$name/tools"
cd "build-$name"
"$source/configure" --cc=$afl/afl-gcc-fast --cxx=$afl/afl-g++-fast --disable-x86asm --disable-inline-asm --disable-doc \
    --disable-programs --disable-avdevice --disable-avfilter --disable-network --disable-stripping --disable-optimizations --disable-shared --enable-static \
    --libfuzzer=-fsanitize=fuzzer --extra-cflags="$flags" --extra-ldflags="$flags" > configure.log
make -j"$jobs" tools/target_dem_fuzzer > make.log 2>&1 || { tail -n 30 make.log; exit 1; }
