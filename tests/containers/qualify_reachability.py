#!/usr/bin/env python3.12
"""Check `spt reachability` on a tiny C consumer whose answers are known.

    python3.12 tests/containers/qualify_reachability.py --work-dir FOLDER [--cc clang]

It builds a small program two ways -- with the risky reader and without it -- and replays two saved inputs through
each, so that all three verdicts appear against a known-right answer:

  * the crash input, full build      -> reached
  * a clean input, full build        -> no_path_found
  * the crash input, trimmed build   -> not_in_build (the reader is not linked in)

It leaves the project in the folder, so the commands of docs/tasks/reachability.md can be tried on it. This needs a
Clang with AddressSanitizer; it does not need Docker or any SPT image, because the check runs the program directly.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# A tiny "consumer": it reads a file, and the first byte chooses a reader. The risky reader is behind a build flag, and
# a global symbol marks that the flag was on, the way a real build registers a feature.
APP_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int safe_reader(const uint8_t *d, size_t n) { return n ? d[0] : 0; }

#ifdef WITH_RISKY
int risky_registered = 1;   /* present only when the risky reader is built in */
static int risky_reader(const uint8_t *d, size_t n) {
    uint32_t want = 0;
    if (n >= 5) memcpy(&want, d + 1, 4);          /* a file-controlled size */
    uint8_t *buf = calloc(want, 1);               /* calloc touches every page: the memory is really used */
    if (!buf) return -1;
    int r = buf[want ? want - 1 : 0];
    free(buf);
    return r;
}
#endif

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    static uint8_t b[1 << 20];
    size_t n = fread(b, 1, sizeof b, f);
    fclose(f);
    if (n == 0) return 0;
    if (b[0] == 'R') {
#ifdef WITH_RISKY
        return risky_reader(b, n);
#else
        return 0;                                  /* the trimmed build cannot reach it */
#endif
    }
    return safe_reader(b, n);
}
"""


# A program that segfaults with no sanitizer (built WITHOUT -fsanitize=address): a crash the tool cannot place.
SEG_C = r"""
#include <stdio.h>
static int reach_me(void) { volatile int *p = 0; return *p; }   /* NULL dereference */
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    int c = fgetc(f);
    fclose(f);
    if (c == 'R') return reach_me();
    return 0;
}
"""

# The risky reader and its registration marker, built into a shared library the program loads at run time.
LIB_C = r"""
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
int risky_registered = 1;                 /* the marker lives in the .so, not the executable */
int risky_reader(const uint8_t *d, size_t n) {
    uint32_t want = 0;
    if (n >= 5) memcpy(&want, d + 1, 4);
    uint8_t *buf = calloc(want, 1);
    if (!buf) return -1;
    int r = buf[want ? want - 1 : 0];
    free(buf);
    return r;
}
"""

MAIN_DYN_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
int risky_reader(const uint8_t *, size_t);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    static uint8_t b[1 << 20];
    size_t n = fread(b, 1, sizeof b, f);
    fclose(f);
    if (n == 0) return 0;
    if (b[0] == 'R') return risky_reader(b, n);
    return 0;
}
"""


def build(work, cc, name, risky):
    source = work / "app.c"
    source.write_text(APP_C, encoding="utf-8")
    binary = work / name
    flags = ["-g", "-O1", "-fsanitize=address", "-w"]
    if risky:
        flags.append("-DWITH_RISKY")
    subprocess.run([cc, *flags, str(source), "-o", str(binary)], check=True, cwd=work)
    return binary


def build_source(work, cc, text, name, extra):
    source = work / f"{name}.c"
    source.write_text(text, encoding="utf-8")
    binary = work / name
    subprocess.run([cc, "-g", "-O1", "-w", *extra, str(source), "-o", str(binary)], check=True, cwd=work)
    return binary


def build_dynamic(work, cc):
    """A program whose risky reader and marker live in a linked shared library, so nm on the executable alone misses it."""
    lib_src = work / "rare.c"
    lib_src.write_text(LIB_C, encoding="utf-8")
    lib = work / "librare.so"
    subprocess.run([cc, "-g", "-O1", "-w", "-fsanitize=address", "-fPIC", "-shared", str(lib_src), "-o", str(lib)],
                   check=True, cwd=work)
    main_src = work / "app_dyn.c"
    main_src.write_text(MAIN_DYN_C, encoding="utf-8")
    binary = work / "app-dyn"
    subprocess.run([cc, "-g", "-O1", "-w", "-fsanitize=address", str(main_src), "-L", str(work), "-lrare",
                    "-Wl,-rpath," + str(work), "-o", str(binary)], check=True, cwd=work)
    return binary


def build_rare_library(work, cc):
    lib_src = work / "rare.c"
    lib_src.write_text(LIB_C, encoding="utf-8")
    lib = work / "librare.so"
    subprocess.run([cc, "-g", "-O1", "-w", "-fsanitize=address", "-fPIC", "-shared", str(lib_src), "-o", str(lib)],
                   check=True, cwd=work)
    return lib


def build_needed(work, cc):
    """A program that links librare.so as a normal dependency but with NO rpath, so ldd (in the tool's env) cannot find it."""
    build_rare_library(work, cc)
    main_src = work / "app_dyn.c"
    main_src.write_text(MAIN_DYN_C, encoding="utf-8")
    binary = work / "app-needed"
    subprocess.run([cc, "-g", "-O1", "-w", "-fsanitize=address", str(main_src), "-L", str(work), "-lrare",
                    "-o", str(binary)], check=True, cwd=work)
    return binary


def build_stripped_versioned(work, cc):
    """A program linking a STRIPPED, symbol-versioned library (foo@@VER) -- the common production shape of a real .so."""
    lib_src = work / "rarev.c"
    lib_src.write_text(LIB_C, encoding="utf-8")
    version_map = work / "rarev.map"
    version_map.write_text("RAREV_1.0 { global: risky_reader; risky_registered; local: *; };\n", encoding="utf-8")
    lib = work / "librarev.so"
    subprocess.run([cc, "-g", "-O1", "-w", "-fsanitize=address", "-fPIC", "-shared",
                    "-Wl,--version-script=" + str(version_map), str(lib_src), "-o", str(lib)], check=True, cwd=work)
    subprocess.run(["strip", str(lib)], check=True, cwd=work)   # leaves only the versioned dynamic symbols
    main_src = work / "app_dyn.c"
    main_src.write_text(MAIN_DYN_C, encoding="utf-8")
    binary = work / "app-stripver"
    subprocess.run([cc, "-g", "-O1", "-w", "-fsanitize=address", str(main_src), "-L", str(work), "-lrarev",
                    "-Wl,-rpath," + str(work), "-o", str(binary)], check=True, cwd=work)
    return binary


def run_check(work, cases, program, built_symbol, output, symbol="risky_reader", recipe=None):
    recipe = recipe or f"{program} {{input}}"
    command = [sys.executable, "-I", "-B", str(ROOT / "scripts" / "reachability.py"),
               "--cases", str(cases), "--run", recipe, "--program", str(program),
               "--built-symbol", built_symbol, "--symbol", symbol,
               "--timeout", "15", "--max-allocation-mb", "256", "--output", str(output), "--json"]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode not in (0, 1):
        raise SystemExit(f"the check failed:\n{done.stderr[-2000:]}")
    return json.loads(done.stdout)


def gap_codes(answer):
    return {gap.get("code") for gap in answer.get("gaps", [])}


def verdict_of(answer, input_name):
    for finding in answer["data"]["findings"]:
        if finding["input"] == input_name:
            return finding["reachability"]["verdict"]
    raise SystemExit(f"no finding for {input_name}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--cc", default=os.environ.get("CC", "clang"))
    args = parser.parse_args(argv)

    work = args.work_dir
    work.mkdir(parents=True, exist_ok=True)
    cases = work / "cases"
    cases.mkdir(exist_ok=True)
    # 'R' chooses the risky reader; the next four bytes ask for a block past the allocation limit below.
    (cases / "reach.bin").write_bytes(b"R" + (2_000_000_000).to_bytes(4, "little"))
    (cases / "clean.bin").write_bytes(b"S" + b"ordinary content")

    full = build(work, args.cc, "app-full", risky=True)
    trimmed = build(work, args.cc, "app-trimmed", risky=False)

    expected = []
    full_crash = run_check(work, cases / "reach.bin", full, "risky_registered", work / "out-full-reach")
    expected.append(("reach.bin, full build", verdict_of(full_crash, "reach.bin"), "reached"))
    full_clean = run_check(work, cases / "clean.bin", full, "risky_registered", work / "out-full-clean")
    expected.append(("clean.bin, full build", verdict_of(full_clean, "clean.bin"), "no_path_found"))
    trim_crash = run_check(work, cases / "reach.bin", trimmed, "risky_registered", work / "out-trim-reach")
    expected.append(("reach.bin, trimmed build", verdict_of(trim_crash, "reach.bin"), "not_in_build"))

    bad = False
    print("-- spt reachability: known answers " + "-" * 40)
    for label, got, want in expected:
        mark = "OK " if got == want else "BAD"
        bad |= got != want
        print(f"  {mark}  {label}: {got}" + (f"  (expected {want})" if got != want else ""))
    # The crash answer must carry the program's own stack and name the reached function.
    reached = full_crash["data"]["findings"][0]["reachability"]
    if reached["verdict"] == "reached" and not reached["consumer_stack"]:
        print("  BAD  reached but no consumer stack was captured")
        bad = True

    # A genuine crash with no sanitizer report must be flagged, not reported as a reassuring clean miss.
    print("-- false-negative guards " + "-" * 50)
    seg = build_source(work, args.cc, SEG_C, "app-noasan", extra=[])
    seg_answer = run_check(work, cases / "reach.bin", seg, "main", work / "out-seg", symbol="reach_me")
    seg_verdict = verdict_of(seg_answer, "reach.bin")
    seg_ok = seg_verdict == "no_path_found" and "CRASH_NO_REPORT" in gap_codes(seg_answer)
    bad |= not seg_ok
    print(f"  {'OK ' if seg_ok else 'BAD'}  crash without a sanitizer report: {seg_verdict}, "
          f"gaps={sorted(gap_codes(seg_answer))}" + ("" if seg_ok else "  (want no_path_found + CRASH_NO_REPORT)"))

    # A marker that lives in a linked shared library must NOT read as not_in_build (the code IS built in).
    dyn = build_dynamic(work, args.cc)
    dyn_answer = run_check(work, cases / "clean.bin", dyn, "risky_registered", work / "out-dyn")
    dyn_verdict = verdict_of(dyn_answer, "clean.bin")
    dyn_ok = dyn_verdict == "no_path_found"   # present in the .so, so it must not claim not_in_build
    bad |= not dyn_ok
    print(f"  {'OK ' if dyn_ok else 'BAD'}  marker in a linked .so, clean input: {dyn_verdict}"
          + ("" if dyn_ok else "  (want no_path_found, never not_in_build)"))

    # A dependency ldd cannot resolve must not read as not_in_build: the library (and its marker) really is linked.
    needed = build_needed(work, args.cc)
    needed_answer = run_check(work, cases / "clean.bin", needed, "risky_registered", work / "out-needed",
                              recipe=f"LD_LIBRARY_PATH={work} {needed} {{input}}")
    needed_verdict = verdict_of(needed_answer, "clean.bin")
    needed_ok = needed_verdict == "no_path_found"
    bad |= not needed_ok
    print(f"  {'OK ' if needed_ok else 'BAD'}  unresolved (ldd 'not found') dependency: {needed_verdict}"
          + ("" if needed_ok else "  (want no_path_found, never not_in_build)"))

    # A marker defined in a STRIPPED, symbol-versioned library (foo@@VER) must still be found, not read as not_in_build.
    stripver = build_stripped_versioned(work, args.cc)
    stripver_answer = run_check(work, cases / "clean.bin", stripver, "risky_registered", work / "out-stripver")
    stripver_verdict = verdict_of(stripver_answer, "clean.bin")
    stripver_ok = stripver_verdict == "no_path_found"
    bad |= not stripver_ok
    print(f"  {'OK ' if stripver_ok else 'BAD'}  marker in a stripped, versioned .so: {stripver_verdict}"
          + ("" if stripver_ok else "  (want no_path_found, never not_in_build)"))

    if bad:
        raise SystemExit("reachability qualification failed")
    print("All reachability verdicts matched the known answers.")


if __name__ == "__main__":
    main()
