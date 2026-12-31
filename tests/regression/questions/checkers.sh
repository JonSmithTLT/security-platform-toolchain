#!/usr/bin/env bash
# Which checker of which compiler reports which planted bug, and at which line. Prints one line for each pair.
set -u
cd /tmp
source=/in/planted.c
# With strong address randomization, two of the runtimes stop before main now and then. Only such a stop is tried again.
try() {
    for _ in $(seq 300); do
        said=$("$@" 2>&1); code=$?
        [[ $said =~ 'unexpected memory mapping'|'unable to disable ASLR' ]] || { [[ $code == 139 && -z $said ]]; } || return
    done
}
check() {
    local label=$1 compiler=$2 tool=$3 bug=$4 wanted=$5; shift 5
    local flags=("-fsanitize=$tool" -fno-sanitize-recover=all) before=()
    [[ $tool != valgrind ]] || { flags=(); before=(valgrind --error-exitcode=9); }
    if ! "$compiler" -g -O0 -pthread "${flags[@]}" "$source" -o "$label-$tool" 2> /dev/null; then echo "$label $tool: does not build"; return; fi
    try "${before[@]}" "./$label-$tool"
    [[ $code == 0 ]] || { echo "$label $tool: reports a bug in the clean run"; return; }
    try "${before[@]}" "./$label-$tool" "$bug"
    if [[ $code != 0 && $said =~ $wanted ]]; then
        echo "$label $tool: $bug found at $(grep -o 'planted\.c:[0-9]*' <<< "$said" | head -1)"
    else
        echo "$label $tool: $bug NOT found"
    fi
}
gcc16=/opt/rh/gcc-toolset-16/root/usr/bin/gcc
for row in "gcc8 /usr/bin/gcc" "gcc16 $gcc16" "clang $(command -v clang)"; do
    set -- $row
    check "$1" "$2" address overflow heap-buffer-overflow
    check "$1" "$2" undefined undefined 'signed integer overflow'
    check "$1" "$2" leak leak 'detected memory leaks'
    check "$1" "$2" thread race 'data race'
    check "$1" "$2" memory uninitialized use-of-uninitialized-value
    check "$1" "$2" valgrind uninitialized 'depends on uninitialised'
done
if clang -g -DFUZZ -fsanitize=fuzzer,address "$source" -o fuzz 2> /dev/null && ./fuzz -runs=1 > /dev/null 2>&1; then
    said=$(./fuzz -seed=1 -runs=5000000 2>&1)
    [[ $said =~ 'deadly signal' ]] && echo "clang fuzzer: found at $(grep -o 'planted\.c:[0-9]*' <<< "$said" | head -1)" || echo 'clang fuzzer: NOT found'
else
    echo 'clang fuzzer: does not build'
fi
