#!/usr/bin/env python3.12
"""Check `spt reachability` on a tiny C consumer whose answers are known.

    python3.12 tests/containers/qualify_reachability.py --work-dir FOLDER [--cc clang]

It builds a label library, a harness that calls it as a fuzzer does, and programs that use the library in their own way.
The harness crashes on two saved inputs, and its logs are the original reports. Each program then gets the same input,
and its crash must be told apart from the original one:

  * the same bug, deep in the library or right at its door -> reached
  * another bug of the program on the way there            -> different_crash
  * another line of the same function, or no debug symbols -> crash_unconfirmed
  * a program that refuses the input                       -> no_path_found

A second small program is built with a risky reader and without it, for not_in_build and for the cases that must never
be taken for it.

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
sys.path.insert(0, str(ROOT / "tests"))

import one_reader  # noqa: E402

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


# A sheet has room for four labels. The library trusts the count in the input, and so does its footer check.
LABELS_C = r"""
#include <stdlib.h>
#include <string.h>
__attribute__((noinline)) static int copy_labels(unsigned char *sheet, const unsigned char *d, int count) {
    for (int i = 0; i < count; i++)
        sheet[i] = d[2 + i % 8];
    return sheet[0];
}
__attribute__((noinline)) static int read_sheet(const unsigned char *d) {
    unsigned char *sheet = malloc(4);
    int r = copy_labels(sheet, d, d[1]);
    free(sheet);
    return r + 1;
}
__attribute__((noinline)) int print_labels(const unsigned char *d) { return read_sheet(d) + 1; }
__attribute__((noinline)) int check_footer(const unsigned char *d) {
    unsigned char *footer = calloc(4, 1);
    int r = footer[d[1]];
    free(footer);
    return r + 1;
}
"""

# 'L' prints labels and 'F' checks a footer. The harness calls the library right away.
HARNESS_C = r"""
#include <stdio.h>
int print_labels(const unsigned char *);
int check_footer(const unsigned char *);
int main(int argc, char **argv) {
    unsigned char d[64] = {0};
    FILE *f = fopen(argv[1], "rb");
    if (!f || !fread(d, 1, sizeof d, f)) return 2;
    fclose(f);
    return (d[0] == 'F' ? check_footer(d) : print_labels(d)) == 12345;
}
"""

# The program has functions of its own around the same calls. TITLE_BUG is a mistake that only the program has, and
# LIMIT is a check that turns the input away.
OFFICE_C = r"""
#include <stdio.h>
#include <stdlib.h>
int print_labels(const unsigned char *);
int check_footer(const unsigned char *);
__attribute__((noinline)) static int read_title(const unsigned char *d) {
    unsigned char *title = calloc(4, 1);
    volatile int r = title[d[1]];
    free(title);
    return r + 1;
}
__attribute__((noinline)) static int run_job(const unsigned char *d) {
#ifdef TITLE_BUG
    if (read_title(d) == 12345) return 3;
#endif
#ifdef LIMIT
    if (d[1] > 4) return 0;
#endif
    return (d[0] == 'F' ? check_footer(d) : print_labels(d)) + 1;
}
int main(int argc, char **argv) {
    unsigned char d[64] = {0};
    FILE *f = fopen(argv[1], "rb");
    if (!f || !fread(d, 1, sizeof d, f)) return 2;
    fclose(f);
    return run_job(d) == 12345;
}
"""


def build_labels(work, cc, name, program, *flags, debug=True, added=""):
    """added is text at the top of the library's source, as a newer version has."""
    for file_name, text in (("labels.c", added + LABELS_C), ("harness.c", HARNESS_C), ("office.c", OFFICE_C)):
        (work / file_name).write_text(text, encoding="utf-8")
    subprocess.run([cc, *(["-g"] if debug else ["-s"]), "-O1", "-w", "-fsanitize=address", *flags, program, "labels.c",
                    "-o", name], check=True, cwd=work)
    return work / name


def compare_crashes(work, cc):
    """Each program against the crash of the harness on the same input. Return whether all answers were right."""
    print("-- the original crash and the program's " + "-" * 35)
    cases = work / "cases"
    harness = build_labels(work, cc, "harness", "harness.c")
    logs = {}
    for name, data in (("labels.bin", b"L\x05ABCDEFGH"), ("footer.bin", b"F\x05ABCDEFGH")):
        (cases / name).write_bytes(data)
        logs[name] = work / f"{name}.log"
        with open(logs[name], "wb") as log:
            subprocess.run([harness, cases / name], stdout=log, stderr=log, check=False)
    office = build_labels(work, cc, "office", "office.c")
    title = build_labels(work, cc, "office-title", "office.c", "-DTITLE_BUG")
    newer = build_labels(work, cc, "office-newer", "office.c", added="/* a newer version */\n\n")
    limit = build_labels(work, cc, "office-limit", "office.c", "-DLIMIT")
    plain = build_labels(work, cc, "office-stripped", "office.c", debug=False)
    good = True
    for label, name, program, original, verdict, function in (
        ("deep in the library", "labels.bin", office, "labels.bin", "reached", "copy_labels"),
        ("called by the program itself", "footer.bin", office, "footer.bin", "reached", "check_footer"),
        ("another bug comes first", "labels.bin", title, "labels.bin", "different_crash", "read_title"),
        ("the original is about another bug", "footer.bin", office, "labels.bin", "different_crash", "check_footer"),
        ("another line of the function", "labels.bin", newer, "labels.bin", "crash_unconfirmed", "copy_labels"),
        ("a program without symbols", "labels.bin", plain, "labels.bin", "crash_unconfirmed", None),
        ("no original report", "labels.bin", office, None, "crash_unconfirmed", "copy_labels"),
        ("the program refuses it", "labels.bin", limit, "labels.bin", "no_path_found", None),
    ):
        # The typed name is wrong on purpose: it must never appear as something that was seen.
        found = run_check(work, cases / name, program, None, work / "out-compare", symbol="typed_by_a_person",
                          original=logs[original] if original else None)["data"]["findings"][0]
        block = found["reachability"]
        right = block["verdict"] == verdict and block["library_function"] == function and bool(block["paths"]) == (verdict == "reached")
        good &= right
        print(f"  {'OK ' if right else 'BAD'}  {label}: {block['verdict']}"
              + ("" if right else f", {block['library_function']}, {block['comparison']} (expected {verdict}, {function})"))
    return good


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


def run_check(work, cases, program, built_symbol, output, symbol="risky_reader", recipe=None, original=None):
    recipe = recipe or f"{program} {{input}}"
    command = [sys.executable, "-I", "-B", str(ROOT / "scripts" / "reachability.py"),
               "--cases", str(cases), "--run", recipe, "--program", str(program),
               "--symbol", symbol, *(["--built-symbol", built_symbol] if built_symbol else []),
               *(["--original", str(original)] if original else []),
               "--timeout", "15", "--max-allocation-mb", "256", "--output", str(output), "--json"]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode not in (0, 1):
        raise SystemExit(f"the check failed:\n{done.stderr[-2000:]}")
    one_reader.read(done.stdout)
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
    # The first run has nothing to compare with. Its own log is then the original report of the second.
    first = run_check(work, cases / "reach.bin", full, "risky_registered", work / "out-full-first")
    expected.append(("reach.bin, full build, no original", verdict_of(first, "reach.bin"), "crash_unconfirmed"))
    full_crash = run_check(work, cases / "reach.bin", full, "risky_registered", work / "out-full-reach",
                           original=work / "out-full-first/logs/0001.log")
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

    bad |= not compare_crashes(work, args.cc)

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
