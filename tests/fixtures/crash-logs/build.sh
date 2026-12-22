#!/usr/bin/env bash
# Build the sample programs and write a crash log of each case to /out. Runs inside a Rocky Linux 8 container;
# README.md has the command. Every path in a log is a path of the container.
set -uo pipefail
ulimit -c 0
ulimit -s 1024 # short endless recursions

fixtures=$(cd "$(dirname "$0")" && pwd)
examples=${EXAMPLES:-/opt/spt/examples/qa/native}
mkdir -p /src/app /src/bin /src/in "/src/moved/app" "/src/my dir/app"
cp -r "$fixtures"/src/. /src/app/
cp "$examples"/campaign_* /src/app/
# The same program with two more lines above every bug, in another folder.
cp -r /src/app/. /src/moved/app/
sed -i '1i // one more line\n// and another' /src/moved/app/bugs.cc
sed -i '1i /* one more line */\n/* and another */' /src/moved/app/values.c
cp /src/app/bugs.cc "/src/my dir/app/"

# What qa-native sets for replay, and what it sets for a fuzz campaign.
replay=(env ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:handle_abort=1 UBSAN_OPTIONS=abort_on_error=1:print_stacktrace=1)
fuzz=(env ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0 UBSAN_OPTIONS=abort_on_error=1:print_stacktrace=1)
no_stack=(env UBSAN_OPTIONS=print_stacktrace=0)

# keep BUILD CASE COMMAND...: add the output to BUILD.txt, up to the end of the report.
# At random load addresses, GCC 8.5's ASan sometimes prints "nested bug in the same thread" instead of a stack:
# run again then, and keep one such log. Of an endless recursion, the first 40 frames are enough.
keep() {
    local build=$1 name=$2 out=/tmp/log
    shift 2
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        timeout 60 "$@" > "$out" 2>&1
        if grep -q 'nested bug in the same thread' "$out"; then
            [[ -s /out/gcc-pie.txt ]] || { echo '>>> nested-bug'; cat "$out"; } > /out/gcc-pie.txt
            continue
        fi
        [[ -s $out ]] && break
    done
    {
        echo ">>> $name"
        awk '/^Shadow bytes|^(==[0-9]+==)?Register values|^==[0-9]+==(ABORTING|HEAP SUMMARY)|^timeout:/ { exit }
            /^ +#[0-9]+ / && substr($1, 2) + 0 >= 40 { next }
            { print }
            /^SUMMARY: (Address|Leak|Memory|Thread)Sanitizer|^SUMMARY: libFuzzer/ { exit }' "$out"
    } >> "/out/$build.txt"
    echo "$build $name $(wc -l < "$out")"
}

# run_gdb BUILD CASE GDB_COMMAND PROGRAM...
run_gdb() {
    local build=$1 name=$2 print=$3
    shift 3
    keep "$build" "$name" gdb -nx -batch -ex 'set disable-randomization off' -ex run -ex "$print" --args "$@"
}

flags=(-g -O1 -fno-omit-frame-pointer)
cd /src/app
# names.cc and the C files it needs: names OUTPUT CC CXX FLAGS...
names() {
    local out=$1 cc=$2 cxx=$3
    shift 3
    mkdir -p "/tmp/$(basename "$out")"
    for file in player wav gif; do "$cc" "$@" -c "$file.c" -o "/tmp/$(basename "$out")/$file.o"; done
    "$cxx" -std=c++17 "$@" names.cc "/tmp/$(basename "$out")"/*.o -o "$out" -lpthread
}

# With glibc's debug information the frames of the C library have a source file. README.md says how to get the image
# for this part.
if rpm -q glibc-debuginfo > /dev/null; then
    names /src/bin/names_plain gcc g++ -g -O1
    names /src/bin/names_clang clang clang++ "${flags[@]}" -fsanitize=address -no-pie
    names /src/bin/names_gcc gcc g++ "${flags[@]}" -fsanitize=address -no-pie
    for name in need-name need-size close-in close-out in-thread; do
        run_gdb glibc-gdb "$name" bt /src/bin/names_plain "$name"
        keep glibc-valgrind "$name" valgrind /src/bin/names_plain "$name"
    done
    for name in need-name need-size in-thread sort-keys; do
        keep glibc-clang "$name" "${replay[@]}" /src/bin/names_clang "$name"
        keep glibc-gcc "$name" "${replay[@]}" /src/bin/names_gcc "$name"
    done
    exit
fi

g++ "${flags[@]}" -std=c++17 -fsanitize=address -fPIE -pie bugs.cc -o /src/bin/gcc_pie -lpthread
g++ "${flags[@]}" -std=c++17 -fsanitize=address -no-pie bugs.cc -o /src/bin/gcc_fixed -lpthread
g++ "${flags[@]}" -std=c++17 -fsanitize=address -static-libstdc++ -static-libgcc bugs.cc -o /src/bin/gcc_static -lpthread
g++ -g -O2 -std=c++17 -fsanitize=address bugs.cc -o /src/bin/gcc_o2 -lpthread
(cd /src/moved/app && g++ "${flags[@]}" -std=c++17 -fsanitize=address -fPIE -pie bugs.cc -o /src/bin/gcc_moved -lpthread)
(cd "/src/my dir/app" && g++ "${flags[@]}" -std=c++17 -fsanitize=address "/src/my dir/app/bugs.cc" -o /src/bin/gcc_space -lpthread)
clang++ "${flags[@]}" -std=c++17 -fsanitize=address -no-pie bugs.cc -o /src/bin/clang_fixed -lpthread
clang++ "${flags[@]}" -std=c++17 -fsanitize=address -no-pie -static-libstdc++ -static-libgcc bugs.cc -o /src/bin/clang_static -lpthread
g++ "${flags[@]}" -std=c++17 -fsanitize=thread -no-pie bugs.cc -o /src/bin/gcc_tsan -lpthread
clang++ "${flags[@]}" -std=c++17 -fsanitize=thread -no-pie bugs.cc -o /src/bin/clang_tsan -lpthread
clang "${flags[@]}" -fsanitize=memory -no-pie uninit.c -o /src/bin/clang_msan
g++ -g -O1 -std=c++17 bugs.cc -o /src/bin/gcc_plain -lpthread
gcc -g -O1 uninit.c -o /src/bin/gcc_uninit

names=(visit3 visit30 endless-load endless-save mutual-item mutual-list mutual-all pull-int pull-long each-row run-later
    read-msg read-pkt make-own make-lent hold call-row less-row read-hidden read-tagged copy-name print-name
    fail-load fail-save bad-index load-noexcept save-noexcept signal-raise signal-kill signal-alarm thread-one)
for name in "${names[@]}"; do
    keep gcc-fixed "$name" "${replay[@]}" /src/bin/gcc_fixed "$name"
    keep clang-fixed "$name" "${replay[@]}" /src/bin/clang_fixed "$name"
done
for name in visit3 mutual-item read-msg copy-name load-noexcept signal-alarm; do
    keep gcc-pie-1 "$name" "${replay[@]}" /src/bin/gcc_pie "$name"
    keep gcc-pie-2 "$name" "${replay[@]}" /src/bin/gcc_pie "$name"
    keep gcc-moved "$name" "${replay[@]}" /src/bin/gcc_moved "$name"
done
for name in load-noexcept save-noexcept fail-load fail-save bad-index; do
    keep gcc-static "$name" "${replay[@]}" /src/bin/gcc_static "$name"
    keep clang-static "$name" "${replay[@]}" /src/bin/clang_static "$name"
done
for name in visit3 read-msg copy-name; do
    keep gcc-space "$name" "${replay[@]}" /src/bin/gcc_space "$name"
    keep gcc-o2 "$name" "${replay[@]}" /src/bin/gcc_o2 "$name"
done
for name in leak-small leak-both; do
    keep gcc-leaks "$name" env ASAN_OPTIONS=detect_leaks=1 /src/bin/gcc_fixed "$name"
done
for name in race-fast-slow race-slow-fast race-other lock-order lock-order-turned; do
    keep gcc-tsan "$name" setarch x86_64 -R /src/bin/gcc_tsan "$name" # GCC 8.5's TSan needs fixed load addresses
    keep clang-tsan "$name" /src/bin/clang_tsan "$name"
done
keep clang-msan uninit /src/bin/clang_msan
for name in visit3 read-msg copy-name mutual-item signal-raise fail-load leak-small; do
    keep valgrind "$name" valgrind --leak-check=full /src/bin/gcc_plain "$name"
done
keep valgrind uninit valgrind /src/bin/gcc_uninit

# UBSan with and without ASan, one report and several.
gcc -g -O1 -fsanitize=address,undefined -fPIE -pie values.c -o /src/bin/values
gcc -g -O1 -fsanitize=address,undefined -fPIE -pie -DWRAPPED values.c -o /src/bin/values_wrapped
gcc -g -O1 -fsanitize=undefined values.c -o /src/bin/values_ubsan
clang -g -O1 -fsanitize=address,undefined values.c -o /src/bin/values_clang
(cd /src/moved/app && gcc -g -O1 -fsanitize=address,undefined -fPIE -pie values.c -o /src/bin/values_moved)
for steps in o s t P F 1 2 3 4 n d oP oF gn gd u r c e; do
    keep gcc-ubsan "$steps" "${replay[@]}" /src/bin/values "$steps"
    keep clang-ubsan "$steps" "${replay[@]}" /src/bin/values_clang "$steps"
done
for steps in o P c d; do keep gcc-ubsan-moved "$steps" "${replay[@]}" /src/bin/values_moved "$steps"; done
for steps in o t n; do keep gcc-ubsan-only "$steps" "${replay[@]}" /src/bin/values_ubsan "$steps"; done
keep gcc-wrapped P "${replay[@]}" /src/bin/values_wrapped P
gcc -g -O0 -fsanitize=undefined nostack.c a/util.c b/util.c -o /src/bin/nostack
for which in first second third; do keep gcc-nostack "$which" "${no_stack[@]}" /src/bin/nostack "$which"; done

# UBSan stops the program: a fuzz log, its replay log, and GCC with and without ASan.
printf AA > /src/in/total
clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined total.c -o /src/bin/total_fuzz
gcc -g -O1 -DWITH_MAIN -fPIE -pie -fsanitize=address,undefined -fno-sanitize-recover=undefined total.c -o /src/bin/total_gcc
gcc -g -O1 -DWITH_MAIN -fsanitize=undefined -fno-sanitize-recover=undefined total.c -o /src/bin/total_ubsan
keep fuzz total "${fuzz[@]}" /src/bin/total_fuzz /src/in/total
keep fuzz-replay total "${replay[@]}" /src/bin/total_fuzz /src/in/total
keep gcc-replay total "${replay[@]}" /src/bin/total_gcc
keep gcc-ubsan-only total "${replay[@]}" /src/bin/total_ubsan

# No symbols: one build twice, a rebuild with one more line, and clang, which prints the build ID.
mkdir -p /src/bin/one /src/bin/two
strip_build() { gcc -O1 -fsanitize=address "$1/values.c" -o "$2/stripped" && strip "$2/stripped"; }
strip_build /src/app /src/bin/one
sed 's/^int main(.*/__attribute__((noinline)) int extra(int x) { sink = x * 3; return x + sink; }\n&\n  sink = extra(argc);/' values.c > /src/moved/values.c
strip_build /src/moved /src/bin/two
clang -O1 -fsanitize=address -no-pie values.c -o /src/bin/stripped_clang && strip /src/bin/stripped_clang
for steps in P F; do
    keep stripped-1 "$steps" "${replay[@]}" /src/bin/one/stripped "$steps"
    keep stripped-2 "$steps" "${replay[@]}" /src/bin/one/stripped "$steps"
    keep stripped-again "$steps" "${replay[@]}" /src/bin/two/stripped "$steps"
    keep stripped-clang "$steps" "${replay[@]}" /src/bin/stripped_clang "$steps"
done

# The repository's planted bugs: a fuzz log, its replay log and the GCC build.
clang -g -O1 -fsanitize=fuzzer,address,undefined campaign_libfuzzer.c -o /src/bin/planted_fuzz
gcc -g -O1 -fsanitize=address,undefined -fPIE -pie campaign_file.c -o /src/bin/planted_gcc
for bug in HOF UAF SBO DFR NUL DIV ABR; do
    printf '%s\n' "$bug" > "/src/in/$bug"
    keep fuzz "$bug" "${fuzz[@]}" /src/bin/planted_fuzz "/src/in/$bug"
    keep fuzz-replay "$bug" "${replay[@]}" /src/bin/planted_fuzz "/src/in/$bug"
    keep gcc-replay "$bug" "${replay[@]}" /src/bin/planted_gcc "/src/in/$bug"
done
# A campaign from a harmless seed, so that its log has status lines, and the replay of what it found.
mkdir -p /src/in/seeds /src/in/found
printf 'AAAA\n' > /src/in/seeds/one
keep campaign found "${fuzz[@]}" /src/bin/planted_fuzz -seed=1 -artifact_prefix=/src/in/found/ -max_total_time=40 /src/in/seeds
keep campaign-replay found "${replay[@]}" /src/bin/planted_fuzz /src/in/found/crash-*

# gdb: a crash at two load addresses, abort(), and a crash in the third thread.
gcc -g -O1 -fPIE -pie values.c -o /src/bin/values_plain
keep valgrind n valgrind /src/bin/values_plain n
run_gdb gdb-1 n bt /src/bin/values_plain n
run_gdb gdb-2 n bt /src/bin/values_plain n
run_gdb gdb-1 c bt /src/bin/values_plain c
run_gdb gdb-1 thread-null bt /src/bin/gcc_plain thread-null
run_gdb gdb-threads thread-null 'thread apply all bt' /src/bin/gcc_plain thread-null

# Names that two functions share, and library frames around a bug.
names /src/bin/names_gcc gcc g++ "${flags[@]}" -fsanitize=address -no-pie
names /src/bin/names_gcc_nog gcc g++ -O1 -fno-omit-frame-pointer -fsanitize=address -no-pie
names /src/bin/names_gcc_o2 gcc g++ -g -O2 -fsanitize=address -no-pie
names /src/bin/names_clang clang clang++ "${flags[@]}" -fsanitize=address -no-pie
names /src/bin/names_clang_nog clang clang++ -O0 -fsanitize=address -no-pie
names /src/bin/names_plain gcc g++ -g -O1
names /src/bin/names_gcc_tsan gcc g++ "${flags[@]}" -fsanitize=thread -no-pie
names /src/bin/names_clang_tsan clang clang++ -O1 -fno-omit-frame-pointer -fsanitize=thread -no-pie
names /src/bin/names_gcc_cast gcc g++ "${flags[@]}" -fsanitize=float-cast-overflow -no-pie
names /src/bin/names_clang_cast clang clang++ "${flags[@]}" -fsanitize=float-cast-overflow -no-pie
gcc "${flags[@]}" -fsanitize=address -no-pie cnames.c -o /src/bin/cnames_gcc
gcc -O1 -fsanitize=address -no-pie cnames.c -o /src/bin/cnames_gcc_nog
for name in play-wav play-gif load-head load-body check-head check-body print-head print-body pack seal queue-head \
    queue-body start-reader start-writer sort-recs sort-keys need-name need-size close-in close-out early item-near \
    item-far; do
    early=()
    [[ $name == early ]] && early=(EARLY=1)
    for build in gcc gcc_nog clang clang_nog; do
        keep "names-${build//_/-}" "$name" "${replay[@]}" "${early[@]}" "/src/bin/names_$build" "$name"
    done
done
for name in log-in log-out copy-list flush; do
    keep names-gcc "$name" "${replay[@]}" /src/bin/cnames_gcc "$name"
    keep names-gcc-nog "$name" "${replay[@]}" /src/bin/cnames_gcc_nog "$name"
done
for name in cast-nan cast-inf cast-big; do
    keep names-gcc-ubsan "$name" "${replay[@]}" /src/bin/names_gcc_cast "$name"
    keep names-clang-ubsan "$name" "${replay[@]}" /src/bin/names_clang_cast "$name"
done
for name in lose-name lose-page; do
    keep names-gcc "$name" env ASAN_OPTIONS=detect_leaks=1 /src/bin/names_gcc "$name"
    keep names-gcc-o2 "$name" env ASAN_OPTIONS=detect_leaks=1 /src/bin/names_gcc_o2 "$name"
    keep names-gcc-o2-slow "$name" env ASAN_OPTIONS=detect_leaks=1:fast_unwind_on_malloc=0 /src/bin/names_gcc_o2 "$name"
done
for name in count-hits count-misses; do
    keep names-gcc-tsan "$name" setarch x86_64 -R /src/bin/names_gcc_tsan "$name"
    keep names-clang-tsan-nog "$name" /src/bin/names_clang_tsan "$name"
done
for name in sort-recs start-reader need-name need-size turn; do
    keep names-valgrind "$name" valgrind /src/bin/names_plain "$name"
done
keep names-gcc turn "${replay[@]}" /src/bin/names_gcc turn
for name in need-name need-size close-in close-out turn; do run_gdb names-gdb "$name" 'bt 40' /src/bin/names_plain "$name"; done

# Colour codes.
keep color leak-small env ASAN_OPTIONS=detect_leaks=1:color=always /src/bin/gcc_fixed leak-small
keep color race-fast-slow env TSAN_OPTIONS=color=always setarch x86_64 -R /src/bin/gcc_tsan race-fast-slow
keep color o "${replay[@]}" UBSAN_OPTIONS=abort_on_error=1:print_stacktrace=1:color=always /src/bin/values_clang o
sed -i 's/\x1b/\\e/g' /out/color.txt # a file of the repository has no control characters

# UBSan prints no stack and stops the program: the only stack is in ASan's report of the abort. Then the same under gdb.
keep gcc-quiet-stop total "${replay[@]}" UBSAN_OPTIONS=abort_on_error=1 /src/bin/total_gcc
clang -g -O1 -DWITH_MAIN -fsanitize=undefined -fno-sanitize-recover=undefined total.c -o /src/bin/total_clang
export UBSAN_OPTIONS=abort_on_error=1:print_stacktrace=1
run_gdb gdb-stop total bt /src/bin/total_ubsan
run_gdb gdb-stop-clang total bt /src/bin/total_clang
