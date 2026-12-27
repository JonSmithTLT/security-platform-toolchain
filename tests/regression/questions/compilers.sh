#!/usr/bin/env bash
# What each compiler is, and what it does when nobody asks for anything. One line for each fact.
cd /tmp
echo 'int main(void){return 0;}' > a.c
gcc16=/opt/rh/gcc-toolset-16/root/usr/bin
for compiler in /usr/bin/gcc /usr/bin/g++ $gcc16/gcc $gcc16/g++ clang clang++; do
    echo "$compiler version: $($compiler --version | head -1)"
    echo "$compiler target: $($compiler -dumpmachine)"
    $compiler -E -dM - < /dev/null | grep -E '__(OPTIMIZE|PIE|PIC|SSP|STDC_VERSION|FORTIFY|CET|x86_64|SSE4)' | sort | sed "s|^|$compiler default: |"
done
/usr/bin/gcc -Q --help=target | grep -E '^ *-m(arch|tune)=' | tr -s ' \t' ' ' | sed 's|^|/usr/bin/gcc default:|'
for tool in cmake ctest ninja make ld ld.lld gdb valgrind cppcheck clang-tidy git python3.12 afl-gcc-fast; do
    echo "$tool: $($tool --version 2>&1 | grep -m1 -E '[0-9]+\.[0-9]+')"
done
