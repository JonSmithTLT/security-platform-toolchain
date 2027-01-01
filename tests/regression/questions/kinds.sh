#!/usr/bin/env bash
# Make the programs of inputs/kinds, and what is right about them: bash kinds.sh /kinds, in the image native-rocky8.
# The answers come from the build itself and from readelf, never from SPT. The programs are kept, so this runs only if they are lost.
# Another folder or another compiler than gcc 8.5.0-31 gives other bytes and build IDs, and so another questions/kinds.json.
set -euo pipefail
cd "$1"

# A function of 165,000 bytes. It has more instructions than Ghidra's decompiler takes by itself, which is 100,000. Most of them do
# nothing, so its C is short and quick to get. The numbers before and after them show whether the C has the whole function.
cat > giant.c <<'END'
#include <stdio.h>

__attribute__((noinline)) static int first_part(int value) { return value * 7919; }
__attribute__((noinline)) static int last_part(int value) { return value * 104729; }

__attribute__((noinline)) int giant(int value) {
    value = first_part(value + 271828);
    __asm__ volatile(".rept 55000\n\tnop\n\txchg %ax, %ax\n\t.endr");
    return last_part(value ^ 314159);
}

int main(int argc, char **argv) {
    (void)argv;
    printf("%d\n", giant(argc));
    return 0;
}
END

cat > lamp.c <<'END'
#include <stdio.h>

static int watts[4] = {5, 7, 11, 13};

int lamp_watts(int number) { return number >= 0 && number < 4 ? watts[number] : 0; }

#ifndef NO_MAIN
int main(int argc, char **argv) {
    (void)argv;
    printf("%d\n", lamp_watts(argc));
    return 0;
}
#endif
END

cat > room.cc <<'END'
#include <iostream>
#include <string>
#include <vector>

extern "C" int lamp_watts(int number);

struct Room {
    virtual ~Room() {}
    virtual int watts() const {
        int all = 0;
        for (int lamp : lamps) all += lamp_watts(lamp);
        return all;
    }
    std::vector<int> lamps;
};

int main(int argc, char **argv) {
    Room room;
    for (int number = 0; number < argc; number++) room.lamps.push_back(number);
    std::cout << std::string(argv[0]) << " " << room.watts() << "\n";
    return 0;
}
END

gcc -g -O1 -o giant giant.c
gcc -O1 -o c-plain lamp.c
gcc -g -O1 -o c-stripped lamp.c
strip c-stripped
# One program from both languages.
for kind in debug plain; do
    flags=(-O1)
    [[ $kind == plain ]] || flags+=(-g)
    gcc "${flags[@]}" -DNO_MAIN -c -o lamp.o lamp.c
    g++ "${flags[@]}" -c -o room.o room.cc
    g++ -o "cpp-$kind" room.o lamp.o
done
# Its debug info is in a file of its own, and it says so.
cp cpp-debug cpp-stripped
objcopy --only-keep-debug cpp-debug room.debug
strip cpp-stripped
objcopy --add-gnu-debuglink=room.debug cpp-stripped
rm -f ./*.o room.debug

right() {
    local file=$1 files=$2 likely=$3 separate=$4 functions debug=false versions stripped=true
    functions=$(readelf -sW "$file" | awk "/Symbol table/ { on = /symtab/ } on && (\$4 == \"FUNC\" || \$4 == \"IFUNC\") && \$7 ~ /^[0-9]+\$/" | wc -l)
    if readelf -SW "$file" | grep ' \.symtab ' > /dev/null; then stripped=false; else functions=null; fi
    if readelf -SW "$file" | grep ' \.debug_info ' > /dev/null; then debug=true; fi
    versions=$(readelf --debug-dump=info "$file" | awk '$1 == "Version:" { print $2 }' | sort -un | paste -sd, -)
    printf ' {"id": "%s", "since": "2.1.2", "right": {"format": "ELF", "kind": "program", "machine": "x86-64", "bits": 64, "linked": true, "damaged": null,\n' "$file"
    printf '  "size": %s, "stripped": %s, "named_functions": %s, "compilers": ["GCC %s"], "build_id": "%s",\n' "$(stat -c %s "$file")" "$stripped" "$functions" \
        "$(readelf -p .comment "$file" | sed -n 's/.*GCC: (GNU) \([0-9.]*\).*/\1/p' | sort -u)" "$(readelf -n "$file" | awk '/Build ID/ { print $3 }')"
    printf '  "languages": %s, "likely": %s, "debug_info": {"in_file": %s, "versions": [%s], "separate": %s}}}' "$files" "$likely" "$debug" "$versions" "$separate"
}
{
    echo '['
    right giant '{"C": 1}' '[]' null; echo ,
    right c-plain null '[]' null; echo ,
    right c-stripped null '[]' null; echo ,
    right cpp-debug '{"C": 1, "C++": 1}' '[]' null; echo ,
    right cpp-plain null '["C++"]' null; echo ,
    right cpp-stripped null '["C++"]' '"room.debug"'; echo
    echo ']'
} > right.json
