#!/usr/bin/env bash
# Mosquitto, built by its own Makefile. The code of each program must not depend on the version of SPT.
set -eu
cp -r /in/mosquitto /tmp/build
cd /tmp/build
record-compile-commands make -j4 WITH_DOCS=no WITH_CJSON=no WITH_TLS=no WITH_STATIC_LIBRARIES=no WITH_SHARED_LIBRARIES=yes binary > /tmp/log 2>&1 || { tail -40 /tmp/log; exit 1; }
for program in src/mosquitto client/mosquitto_pub client/mosquitto_sub apps/db_dump/mosquitto_db_dump lib/cpp/libmosquittopp.so.1 lib/libmosquitto.so.1; do
    for section in .text .rodata .data; do
        objcopy -O binary --only-section=$section "$program" /tmp/part 2> /dev/null
        echo "$program $section $(stat -c %s /tmp/part) bytes $(sha256sum < /tmp/part | cut -c1-16)"
    done
    readelf -dW "$program" | sed -n "s|.*(NEEDED).*\[\(.*\)\]|$program needs \1|p"
done
python3.12 - <<'P'
import json
for row in json.load(open("compile_commands.json")):
    said = row.get("command") or " ".join(row["arguments"])
    print("command", row["file"].replace("/tmp/build/", ""), said.replace("/tmp/build/", ""))
P
