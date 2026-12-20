#!/usr/bin/env bash
# Stands in for the supplier of a prebuilt library. Delete this directory when you add a real one.
# It is compiled with the image's default GCC 8.5, with -fPIC and without -flto. Without -g, and with D for ar, the file
# holds no path, time or user, so every run gives the same SHA-256.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p lib
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gcc -O2 -fPIC -Iinclude -c sample/vendorsum.c -o "$work/vendorsum.o"
rm -f lib/libvendorsum.a
ar rcsD lib/libvendorsum.a "$work/vendorsum.o"
sha256sum lib/libvendorsum.a
