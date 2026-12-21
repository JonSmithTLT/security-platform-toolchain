#!/usr/bin/env python3
"""Build the global-struct fixture: -O0 and -O2 x86-64 ELF executables, non-PIE, plus two copies
of the -O2 build: one with everything stripped and one with symbols but no DWARF.

The build is deterministic: it uses relative paths, maps the build directory out of the debug
info and does not record compiler switches. Two builds in different directories give the same
bytes. build.json records the compiler, the commands and every sha256.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_generator():
    # Load by path, so nothing is added to sys.path for other importers.
    spec = importlib.util.spec_from_file_location("gs_fixture_gen", HERE / "gen_fixture.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

HAND_WRITTEN = ("gs_access.h", "gs_access.c", "gs_main.c")
UNITS = ("gs_config_data.c", "gs_access.c", "gs_main.c")
VARIANTS = (("o0", "-O0"), ("o2", "-O2"))
PREFIX = "/gsfix"


def flags(out):
    return ["-std=gnu11", "-g", "-gdwarf-4", "-gno-record-gcc-switches", "-fno-common", "-fno-pie",
            "-fdebug-prefix-map=%s=%s" % (out, PREFIX), "-Isrc"]


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def first_line(command):
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
    except OSError:
        return None
    lines = (proc.stdout or proc.stderr).splitlines()
    return lines[0].strip() if lines else None


def run(command, out, log):
    log.append([part.replace(str(out), "$OUT") for part in command])
    subprocess.run(command, cwd=out, check=True, timeout=600, env=dict(os.environ, LC_ALL="C"))


def build(out, cc=None, strip=None):
    """Build into out (created, must be empty or absent). Returns the build record."""
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit("output directory is not empty: %s" % out)
    cc = cc or os.environ.get("CC") or "gcc"
    strip = strip or os.environ.get("STRIP") or "strip"
    machine = first_line([cc, "-dumpmachine"]) or ""
    if not machine.startswith("x86_64-") or "linux" not in machine:
        raise SystemExit("an x86-64 Linux compiler is required, found %r" % machine)

    src = out / "src"
    generated = load_generator().generate(src)
    for name in HAND_WRITTEN:
        shutil.copyfile(HERE / name, src / name)
    log = []
    binaries = {}
    for variant, level in VARIANTS:
        objects = []
        (out / ("obj-" + variant)).mkdir()
        for unit in UNITS:
            obj = "obj-%s/%s.o" % (variant, unit[:-2])
            run([cc, *flags(out), level, "-c", "src/" + unit, "-o", obj], out, log)
            objects.append(obj)
        binary = "gsfix-" + variant
        run([cc, level, "-no-pie", "-o", binary, *objects], out, log)
        binaries[binary] = None
    run([strip, "--strip-all", "-o", "gsfix-o2.strip", "gsfix-o2"], out, log)
    binaries["gsfix-o2.strip"] = None
    # Symbols kept, DWARF removed: each global is known only by its address and symbol size.
    run([strip, "--strip-debug", "-o", "gsfix-o2.sym", "gsfix-o2"], out, log)
    binaries["gsfix-o2.sym"] = None
    # The oracle's cross-check reads the compiler's own view of each access, before optimization.
    (out / "gimple").mkdir()
    for unit in UNITS[1:]:
        run([cc, *flags(out), "-O0", "-fdump-tree-gimple", "-c", "src/" + unit, "-o", "gimple/%s.o" % unit[:-2]],
            out, log)

    record = {
        "format": "gs-fixture-build/1",
        "machine": machine,
        "cc": cc,
        "cc_version": first_line([cc, "--version"]),
        "ld_version": first_line([cc, "-Wl,--version", "-nostdlib", "-o", os.devnull]),
        "strip_version": first_line([strip, "--version"]),
        "flags": [part.replace(str(out), "$OUT") for part in flags(out)],
        "variants": dict(VARIANTS),
        "commands": log,
        "sources": {"src/" + name: sha256(src / name) for name in sorted(set(generated) | set(HAND_WRITTEN))},
        "binaries": {name: sha256(out / name) for name in binaries},
    }
    (out / "build.json").write_bytes((json.dumps(record, indent=1, sort_keys=True) + "\n").encode())
    return record


def main():
    parser = argparse.ArgumentParser(description="Build the global-struct fixture.")
    parser.add_argument("out", help="new or empty build directory")
    parser.add_argument("--cc", help="C compiler (default: $CC or gcc)")
    parser.add_argument("--strip", help="strip program (default: $STRIP or strip)")
    args = parser.parse_args()
    record = build(args.out, args.cc, args.strip)
    print(json.dumps({"cc_version": record["cc_version"], "binaries": record["binaries"]}, indent=1))


if __name__ == "__main__":
    main()
