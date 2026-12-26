#!/usr/bin/env python3
"""Verify a supplied local Native image as its non-root receiving user."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import jobs as job_files  # noqa: E402  (checks each report and heartbeat against the promised form)


SAMPLE = Path(__file__).resolve().parents[2] / "examples/native-ci"


def require(condition, reason):
    if not condition:
        raise SystemExit(f"Native qualification failed: {reason}")


GCC16 = "/opt/rh/gcc-toolset-16/root/usr/bin/gcc"
GXX16 = "/opt/rh/gcc-toolset-16/root/usr/bin/g++"
MODERN_TREE = {"generator": "Ninja", "binaryDir": "${sourceDir}/build"}
MODERN_PRESETS = [{"name": name, "configurePreset": name} for name in ("modern", "mixed")]
MODERN = {
    "CMakePresets.json": json.dumps({
        "version": 3,
        "configurePresets": [
            {"name": "modern", **MODERN_TREE, "cacheVariables": {
                "CMAKE_C_COMPILER": GCC16, "CMAKE_CXX_COMPILER": GXX16}},
            {"name": "mixed", **MODERN_TREE, "cacheVariables": {
                "CMAKE_C_COMPILER": "/usr/bin/gcc",
                "CMAKE_CXX_COMPILER": GXX16}},
        ],
        "buildPresets": MODERN_PRESETS, "testPresets": MODERN_PRESETS,
    }),
    "CMakeLists.txt": """cmake_minimum_required(VERSION 3.21)
project(modern LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 23)
# The mixed preset finds GCC 8.5's libstdc++ first, which lacks the function behind these assertions.
add_compile_definitions(_GLIBCXX_NO_ASSERTIONS)
add_compile_options(--coverage -O0)
add_link_options(--coverage)
add_library(shared OBJECT shared.cpp)
add_executable(modern main.c $<TARGET_OBJECTS:shared>)
add_executable(pure pure.cpp $<TARGET_OBJECTS:shared>)
set_target_properties(modern PROPERTIES LINKER_LANGUAGE CXX)
enable_testing()
add_test(NAME modern COMMAND modern)
add_test(NAME pure COMMAND pure)
""",
    "main.c": "int shared(int);\nint main(void) {\n    return shared(2) == 1 ? 0 : 1;\n}\n",
    "pure.cpp": "extern \"C\" int shared(int);\nint main() {\n    return shared(1);\n}\n",
    # GCC 15 has no <mdspan>. Each program runs one return statement of shared(), and
    # each call of positive() runs one of its two.
    "shared.cpp": """#include <mdspan>
template <class T> int positive(T value) {
    if (value > 0)
        return 1;
    return 0;
}
extern "C" int shared(int value) {
    int cells[6] = {};
    std::mdspan grid(cells, 2, 3);
    if (value > 1)
        return positive(1) + positive('\\0');
    return static_cast<int>(grid.rank()) - 2;
}
""",
}
# GCC 8.5 writes an empty coverage note beside a precompiled header.
PRECOMPILED = {
    "CMakePresets.json": json.dumps({
        "version": 3, "configurePresets": [{"name": "default", **MODERN_TREE}],
        "buildPresets": [{"name": "default", "configurePreset": "default"}],
        "testPresets": [{"name": "default", "configurePreset": "default"}],
    }),
    "CMakeLists.txt": """cmake_minimum_required(VERSION 3.21)
project(precompiled LANGUAGES C CXX)
add_compile_options(--coverage -O0)
add_link_options(--coverage)
add_executable(main main.cpp)
target_precompile_headers(main PRIVATE <string>)
enable_testing()
add_test(NAME main COMMAND main)
""",
    "main.cpp": "int main() {\n    return static_cast<int>(std::string().size());\n}\n",
}


def verify_compilers(report, major, objects=2):
    compilers = report["compilers"]
    require(compilers.keys() == {"C", "CXX"}, "missing compiler evidence")
    for found in compilers.values():
        require(found["id"] == "GNU" and found["version"].split(".")[0] == major
                and found["path"].startswith("/opt/rh/gcc-toolset-16/") == (major == "16"),
                f"expected GCC {major}, recorded {found}")
    built = report["object_compilers"]
    require(list(built.values()) == [objects] and next(iter(built)).startswith(f"GNU {major}."),
            f"expected {objects} objects from GCC {major}, found {built}")


PLANTED = r"""
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef FUZZ
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 1 && data[0] == 'H' && data[1] == 'I') abort();
    return 0;
}
#else
static int shared;
static void *count(void *arg) {
    for (int i = 0; i < 1000; i++) shared++;
    return arg;
}

int main(int argc, char **argv) {
    const char *bug = argc > 1 ? argv[1] : "none";
    volatile char *block = malloc(argc);
    if (!strcmp(bug, "overflow")) block[argc] = 1;
    if (!strcmp(bug, "undefined")) printf("%d\n", INT_MAX - 1 + argc);
    if (!strcmp(bug, "uninitialized") && block[0] == 7) puts("seven");
    if (!strcmp(bug, "race")) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, count, NULL)) return 2;
        usleep(10000);  // Otherwise a run in several hundred misses the race.
        count(NULL);
        pthread_join(thread, NULL);
    }
    if (strcmp(bug, "leak")) free((void *)block);
    block = NULL;
    puts("finished");
    return 0;
}
#endif
"""

# Arguments: compiler, tool, attempts, report pattern, bug. Builds planted.c, then requires a
# clean run without the bug and a failing run that names the bug and its source line.
PLANTED_SCRIPT = r"""
set -u
cd /tmp
cat > planted.c
compiler=$1 tool=$2 attempts=$3 report=$4 bug=$5
run=(./planted) clean=() flags=("-fsanitize=$tool" -fno-sanitize-recover=all) planted=("$bug")
case $tool in
valgrind) flags=() run=(valgrind --error-exitcode=9 ./planted) ;;
fuzzer) flags=(-DFUZZ -fsanitize=fuzzer,address) clean=(-runs=1) planted=(-seed=1 -runs=5000000) ;;
esac
"$compiler" -g -O0 -pthread "${flags[@]}" planted.c -o planted || { echo "BUILD FAILED"; exit 3; }
# Only a sanitizer that could not set up its memory layout may try again.
retry() {
    ((try < attempts)) && { [[ $output =~ 'unexpected memory mapping'|'unable to disable ASLR' ]] ||
        [[ $code = 139 && -z $output ]]; }
}
for ((try = 1; ; try++)); do
    output=$("${run[@]}" ${clean[@]+"${clean[@]}"} 2>&1); code=$?
    ((code)) || break
    retry || { echo "$output"; echo "CLEAN RUN FAILED"; exit 4; }
done
echo "clean run passed on attempt $try"
for ((try = 1; ; try++)); do
    output=$("${run[@]}" "${planted[@]}" 2>&1); code=$?
    if ((code)) && grep -Eq -- "$report" <<< "$output" && grep -q 'planted\.c:[0-9]' <<< "$output"; then break; fi
    retry || { echo "$output"; echo "BUG NOT REPORTED (exit $code)"; exit 5; }
done
echo "$output"
echo "bug reported on attempt $try"
"""

# clang-tidy needs seconds for each of these files, because of the header, and finds one null pointer in each.
SLOW_ANALYSIS_FILES = 40
SLOW_ANALYSIS = {
    **{f"f{number:02d}.cpp": "#include <regex>\n"
       f"bool g{number}(const std::string &s) {{ return std::regex_match(s, std::regex(\"a\")); }}\n"
       f"int f{number}() {{ int *p = nullptr; return *p; }}\n"
       for number in range(SLOW_ANALYSIS_FILES)},
    "compile_commands.json": json.dumps([
        {"directory": "/workspace", "file": f"f{number:02d}.cpp", "command": f"c++ -std=c++17 -c f{number:02d}.cpp"}
        for number in range(SLOW_ANALYSIS_FILES)]),
}

# Only the build knows the folder of the header with the macro MARK. Without it cppcheck gives up on a file before the null pointer, and exits 0.
# Each build step waits for the other two, so the build ends well only if the three jobs of the preset run at once.
FLAGS = {
    "CMakePresets.json": json.dumps({
        "version": 3, "configurePresets": [{"name": "flags", **MODERN_TREE}],
        "buildPresets": [{"name": "flags", "configurePreset": "flags", "inherits": "three"},
                         {"name": "three", "hidden": True, "jobs": 3}],
        "testPresets": [{"name": "flags", "configurePreset": "flags"}],
    }),
    "CMakeLists.txt": """cmake_minimum_required(VERSION 3.21)
project(flags LANGUAGES C)
foreach(step 1 2 3)
  add_custom_command(OUTPUT step${step} COMMAND sh ${CMAKE_SOURCE_DIR}/meet.sh ${step} VERBATIM)
  list(APPEND steps step${step})
endforeach()
add_custom_target(meet ALL DEPENDS ${steps})
include_directories(SYSTEM "mark s")
add_executable(known known.c)
add_executable(own own.c)
target_compile_definitions(known PRIVATE "TEXT=\\"a b\\;c\\"")
enable_testing()
add_test(NAME known COMMAND known)
""",
    "meet.sh": """touch here$1
for try in $(seq 100); do
    if [ -e here1 ] && [ -e here2 ] && [ -e here3 ]; then touch step$1; exit 0; fi
    sleep 0.1
done
echo "the other steps did not start"
exit 1
""",
    "mark s/mark.h": "#define MARK(a, b)\n",
    # The compiler itself sets __linux__.
    "own.c": "int main(int argc, char **argv) {\n    (void)argv;\n#ifdef __linux__\n    if (argc > 9) { int z = 0; return argc / z; }\n"
             "#endif\n    return 0;\n}\n",
    **{name: f"#include <mark.h>\nstatic int MARK(2, 3)\n{function}(int a);\nstatic int MARK(2, 3)\n{function}(int a) {{ int *p = 0; if (a > 9) return *p; return 0; }}\n"
             f"int main(int argc, char **argv) {{ (void)argv; return {function}(argc); }}\n"
       for name, function in (("known.c", "known"), ("other.c", "other"))},
    # Clang cannot read it, and the build leaves it out.
    "mips.c": "#include <asm/sgidefs.h>\nint port;\n",
}
# Here the build has a file that Clang cannot read, too.
UNREADABLE = {
    "compile_commands.json": json.dumps([{"directory": "/workspace", "file": "own.c", "command": "gcc -c own.c"}]),
    "own.c": "int twice(int a) {\n    int inner(int b) { return a + b; }\n    return inner(a);\n}\n",
    "mips.c": FLAGS["mips.c"],
}

# ThreadSanitizer and MemorySanitizer need a fixed memory layout. A host with more address
# randomization than they tolerate (vm.mmap_rnd_bits above 28) stops them at random, before main.
LAYOUT_ATTEMPTS = 300
PLANTED_CASES = [
    (f"{label}-{tool}", compiler, tool, attempts, report, bug)
    for label, compiler in (("gcc8", "gcc"), ("gcc16", GCC16), ("clang", "clang"))
    for tool, attempts, report, bug in (
        ("address", 1, "ERROR: AddressSanitizer: heap-buffer-overflow", "overflow"),
        ("undefined", 1, "runtime error: signed integer overflow", "undefined"),
        ("thread", LAYOUT_ATTEMPTS, "WARNING: ThreadSanitizer: data race", "race"),
        ("leak", 1, "ERROR: LeakSanitizer: detected memory leaks", "leak"),
        ("memory", LAYOUT_ATTEMPTS, "WARNING: MemorySanitizer: use-of-uninitialized-value", "uninitialized"),
        ("fuzzer", 1, "ERROR: libFuzzer: deadly signal", ""),
        ("valgrind", 1, "Conditional jump or move depends on uninitialised value", "uninitialized"),
    )
    if label == "clang" or tool not in {"memory", "fuzzer"}
]


def verify_planted_bugs(command, image, output):
    """Build a small bug per sanitizer and compiler. Require a clean run and the right report."""
    logs = output / "planted-bugs"
    logs.mkdir(mode=0o700)

    def check(case):
        name, *arguments = case
        run = subprocess.run(
            [*command, "-i", "--entrypoint", "bash", image, "-c", PLANTED_SCRIPT, "planted", *map(str, arguments)],
            input=PLANTED, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=120,
        )
        (logs / f"{name}.log").write_text(run.stdout, encoding="utf-8")
        return name, run

    print(f"Checking {len(PLANTED_CASES)} planted bugs", flush=True)
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(check, PLANTED_CASES))
    for name, run in results:
        attempts = [int(line.rsplit(" ", 1)[1]) for line in run.stdout.splitlines() if " on attempt " in line]
        if run.returncode == 0 and max(attempts) > 1:
            print(f"  {name} started only on attempts {attempts}: see vm.mmap_rnd_bits in the task guide")
    failed = [f"{name}: {run.stdout[-400:].strip()}" for name, run in results if run.returncode]
    require(not failed, "planted bugs\n" + "\n".join(failed))


def verify_artifacts(out, job):
    manifest = json.loads((out / "manifest.json").read_bytes())
    require(manifest["job_id"] == job, "wrong manifest")
    entries = {entry["path"]: entry for entry in manifest["artifacts"]}
    require(len(entries) == len(manifest["artifacts"]), "duplicate manifest path")
    files = {p.relative_to(out).as_posix(): p for p in out.rglob("*") if p.is_file()}
    require(set(entries) == files.keys() - {"manifest.json"}, "missing or unexpected files")
    for name, path in files.items():
        info = path.stat()
        require((info.st_uid, info.st_gid) == (os.getuid(), os.getgid()) and os.access(path, os.R_OK | os.W_OK),
                "a file is not owned and editable by the recipient")
        if name in entries:
            require(info.st_size == entries[name]["size_bytes"]
                    and hashlib.sha256(path.read_bytes()).hexdigest() == entries[name]["sha256"],
                    "wrong artifact size or digest")


def check_screens(command, image, output):
    """What a person sees of a job in a terminal, for results that are known."""
    for preset, options, code, words in (
        ("sanitized", (), 0, ("BUILD AND TEST", "Configure GCC 8.5.0", "Build 3 of 3", "Test 2 passed", "ALL 2 TESTS PASSED")),
        ("failing", (), 8, ("Test 1 passed, 1 failed", "1 OF 2 TESTS FAILED", "arithmetic", "Expected 9, got 7")),
        ("missing", (), 1, ("CMAKE FAILED", 'No such preset in the project: "missing"', "Presets debug, sanitized, failing")),
        ("debug", ("--with-coverage",), 1, ("Test 2 passed", "NO COVERAGE 2 tests passed", "no .gcda coverage measurements found")),
        ("coverage", ("--with-coverage",), 0, ("ALL 2 TESTS PASSED", "Coverage", "lines ran, in 2 files", "Most lines that never ran", "main.cpp")),
    ):
        out = output / f"screen-{preset}"
        out.mkdir(mode=0o700)
        print(f"Checking {out.name}", flush=True)
        run = subprocess.run(
            [*command, "-t", "-v", f"{out}:/artifacts:rw,Z", "-e", f"JOB_ID={out.name}-{uuid.uuid4().hex[:12]}", "-e", "TERM=xterm-256color",
             image, preset, *options],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
        )
        shown = " ".join(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", run.stdout.decode()).split())
        at = 0
        for text in (*words, "Results"):
            require(text in shown[at:], f"{out.name}: {text!r} is not on the screen, or not in this order:\n{shown}")
            at = shown.index(text, at) + len(text)
        require(run.returncode == code and '"data_schema"' not in shown, f"{out.name}: exit {run.returncode}")


def qualify(engine, image, source, output):
    identity = (["--userns=keep-id:uid=1001,gid=1001"] if engine == "podman" else
                ["--user", f"{os.getuid()}:{os.getgid()}"])
    command = [
        engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
        *identity, "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m", "-v", f"{source}:/workspace:ro,Z",
    ]
    # The debug case that expects three tests has two passing tests.
    # wrong-compiler asks for GCC 16 but keeps the default GCC 8.5.
    for preset, expected, status, stage, code in [
        ("debug", 2, "success", "test", None),
        ("sanitized", 2, "success", "test", None),
        ("failing", 2, "failure", "test", "TESTS_FAILED"),
        ("empty", 2, "error", "test", "NO_TESTS_RAN"),
        ("missing", 2, "failure", "configure", "CONFIGURE_FAILED"),
        ("debug", 3, "error", "test", "TEST_COUNT_WRONG"),
        ("debug-gcc16", 3, "success", "test", None),
        ("sanitized-gcc16", 5, "success", "test", None),
        ("lld-gcc16", 4, "success", "test", None),
        ("wrong-compiler", 3, "failure", "test", "TESTS_FAILED"),
    ]:
        job = f"native-{preset}-{uuid.uuid4().hex[:12]}"
        out = output / f"{preset}-{expected}"
        out.mkdir(mode=0o700)
        print(f"Checking {out.name}", flush=True)
        run = subprocess.run(
            [*command, "-v", f"{out}:/artifacts:rw,Z", "-e", f"JOB_ID={job}",
             image, preset, "--expect-tests", str(expected)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120,
        )
        report = job_files.report(out / "job-report.json")
        require(report == job_files.report(run.stdout.decode()) and report["job_id"] == job, "job identity")
        require(run.returncode == report["exit_code"] and (run.returncode == 0) == (status == "success"),
                "process status")
        require((report.get("error_code"), report["stage"]) == (code, stage), "job outcome")
        meta = report["metadata"]
        require(meta["os"].startswith("Rocky Linux 8.") and meta["configure_preset"] == preset,
                "platform or preset")
        ids = (1001, 1001) if engine == "podman" else (os.getuid(), os.getgid())
        require((int(meta["uid"]), int(meta["gid"])) == ids, "runtime UID or GID")
        verify_artifacts(out, job)
        results = out / "results/native-ci"
        raw = results / "raw"
        result = json.loads((results / "tool-result.json").read_bytes())
        require(result["status"] == status and result.get("tests") == report.get("tests"),
                "normalized result")
        require((out / "logs/native-ci.log").stat().st_size > 0, "empty transcript")
        if preset != "missing":
            verify_compilers(report, "16" if preset.endswith("-gcc16") else "8")
            require(result["compilers"] == report["compilers"], "normalized compiler evidence")
        if preset in {"empty", "missing"}:
            require(report.get("tests", {}).get("executed", 0) == 0, "unexpected tests")
            continue
        counts = report["tests"]
        names = {"arithmetic", "instrumentation"}
        if preset.endswith("-gcc16") or preset == "wrong-compiler":
            names.add("compiler")
        if preset == "sanitized-gcc16":
            names |= {"address-report", "undefined-report"}
        if preset == "lld-gcc16":
            names.add("linker")
        require(counts["executed"] == len(names)
                and counts["failed"] == int(preset in {"failing", "wrong-compiler"}),
                "unexpected test results")
        tests = {t.attrib["name"]: t for t in ET.parse(raw / "ctest.xml").findall("testcase")}
        require(set(tests) == names, "missing example test")
        if "compiler" in names:
            wrong = preset == "wrong-compiler"
            require((tests["compiler"].find("failure") is not None) == wrong
                    and ("C=8 C++=8" if wrong else "C=16 C++=16") in tests["compiler"].findtext("system-out", ""),
                    "compiler control")
        require((tests["arithmetic"].find("failure") is not None) == (preset == "failing"),
                "arithmetic control")
        marker = "ASan=1 UBSan=1" if preset.startswith("sanitized") else "ASan=0 UBSan=0"
        require(marker in tests["instrumentation"].findtext("system-out", ""), "runtime libraries")
        if preset.startswith("sanitized"):
            versions = (raw / "native-rpms.txt").read_text().splitlines()
            print(meta["os"], marker)
            print(*[rpm for rpm in versions if rpm.startswith(("cmake-", "gcc-", "libasan", "ninja-build-"))])

    check_screens(command, image, output)

    # ── P6: coverage + analysis (inside preset build before build tree discard) ──
    for preset, expected, major in (("coverage", "2", "8"), ("coverage-gcc16", "3", "16")):
        cov_job = f"native-coverage-{uuid.uuid4().hex[:12]}"
        cov_out = output / f"{preset}-with-analysis"
        cov_out.mkdir(mode=0o700)
        print(f"Checking {cov_out.name}", flush=True)
        run = subprocess.run(
            [*command, "-v", f"{cov_out}:/artifacts:rw,Z", "-e", f"JOB_ID={cov_job}",
             image, preset, "--expect-tests", expected, "--with-coverage", "--with-analysis"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=180,
        )
        report = job_files.report(cov_out / "job-report.json")
        require(run.returncode == 0 and report["status"] == "success", f"{preset} preset failed")
        verify_compilers(report, major)
        verify_artifacts(cov_out, cov_job)
        cov_meta = report["coverage"]
        require(cov_meta["gcda_count"] > 0 and cov_meta["lines_hit"] > 0 and cov_meta["lines_missed"] > 0,
                "expected both hit and missed lines in coverage")
        cov_raw = cov_out / "results/native-ci/raw"
        cov_doc = json.loads((cov_raw / "coverage.json").read_bytes())
        sum_entries = [f for f in cov_doc["files"] if f["path"].endswith("sum.c")]
        require(len(sum_entries) == 1 and sum_entries[0]["lines_hit"] >= 1 and sum_entries[0]["lines_missed"] >= 1,
                "expected known hit and miss in sum.c")
        gcov_versions = cov_meta["gcov_versions"]
        require(len(gcov_versions) == 1 and gcov_versions[0].split(".")[0] == major
                and cov_doc["gcov_versions"] == gcov_versions, "gcov does not match the compiler")
        require((cov_raw / "coverage.info").stat().st_size > 0, "empty coverage.info")
        cobertura = ET.parse(cov_raw / "coverage.xml").getroot()
        require(cobertura.get("lines-covered") == str(cov_meta["lines_hit"])
                and cobertura.get("lines-valid") == str(cov_meta["lines_total"]), "coverage.xml has other totals")
        ana_meta = report["analysis"]
        require(ana_meta["cppcheck"] == "ran" and ana_meta["cppcheck_exit_code"] == 0,
                "expected cppcheck exit 0")
        require(ana_meta["clang_tidy"] == "ran" and ana_meta["clang_tidy_exit_code"] == 0,
                "expected clang-tidy exit 0")
        require(ana_meta["completeness"] == "complete", "expected complete analysis")
        require((cov_raw / "cppcheck.xml").is_file() and (cov_raw / "clang-tidy.txt").is_file(),
                "missing analysis outputs")

    # ── GCC 16 code that the other toolchains in the image cannot parse, and two coverage negatives ──
    for name, files, arguments, status, reason in (
        ("modern-gcc16", {**MODERN, "spt.toml": "[native]\ncores = 7\n"}, ["modern", "--expect-tests", "2", "--with-coverage", "--with-analysis"],
         "success", "build and tests passed"),
        ("coverage-mixed-compilers", MODERN, ["mixed", "--expect-tests", "2", "--with-coverage"],
         "error", "mixes compiler versions"),
        ("coverage-precompiled-header", PRECOMPILED, ["default", "--expect-tests", "1", "--with-coverage"],
         "success", "build and tests passed"),
        ("analysis-compile-flags", FLAGS, ["flags", "--expect-tests", "1", "--with-analysis"],
         "success", "cppcheck gave up in 1 file: other.c; clang-tidy could not read 1 file outside compile_commands.json: mips.c"),
        ("analysis-unreadable-file", UNREADABLE, ["analyze-source"], "error", "clang-tidy failed with exit code 1 in 1 file: own.c"),
        # Only the headers matter: magic, then the version stamp that Clang 22 writes.
        ("coverage-foreign-compiler", {"sum.gcno": "oncg*11B", "sum.gcda": "adcg*11B"}, ["collect-coverage"],
         "error", "no matching gcov"),
        ("analysis-time-limit", SLOW_ANALYSIS,
         ["analyze-source", "--checks=-*,clang-analyzer-*", "--analysis-timeout", "30", "--cores", "1"],
         "error", "--analysis-timeout SECONDS"),
    ):
        job = f"native-{name}-{uuid.uuid4().hex[:12]}"
        out = output / name
        out.mkdir(mode=0o700)
        print(f"Checking {name}", flush=True)
        with tempfile.TemporaryDirectory(prefix="native-generated-") as generated_tmp:
            generated = Path(generated_tmp).resolve()
            for path, text in files.items():
                (generated / path).parent.mkdir(exist_ok=True)
                (generated / path).write_text(text, encoding="utf-8")
            mount = f"{source}:/workspace:ro,Z"
            run = subprocess.run(
                [*[f"{generated}:/workspace:ro,Z" if item == mount else item for item in command],
                 "-v", f"{out}:/artifacts:rw,Z", "-e", f"JOB_ID={job}", image, *arguments],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=180,
            )
        report = job_files.report(out / "job-report.json")
        require((run.returncode == 0) == (status == "success") and report["status"] == status
                and reason in report["message"], f"{name}: {report['message']}")
        verify_artifacts(out, job)
        if name == "modern-gcc16":
            verify_compilers(report, "16", objects=3)
            require(report["build_jobs"] == 7, "the build uses the number of cores in spt.toml")
            require(report["analysis"]["completeness"] == "complete", "clang-tidy needs the GCC 16 headers")
            covered = json.loads((out / "results/native-ci/raw/coverage.json").read_bytes())["files"]
            require({f["path"]: f["missed_lines"] for f in covered}
                    == {"main.c": [], "pure.cpp": [], "shared.cpp": []},
                    "each line runs in one program or template instantiation")
        elif name == "coverage-mixed-compilers":
            require({key.split(".")[0] for key in report["object_compilers"]} == {"GNU 8", "GNU 16"},
                    "mixed compiler evidence")
        elif name == "analysis-compile-flags":
            result = json.loads((out / "results/native-ci/tool-result.json").read_bytes())
            found = [(item["rule_id"], item["location"]["file"]) for item in result["findings"] if item["severity"] in ("high", "medium")]
            require(("nullPointer", "known.c") in found and ("zerodiv", "own.c") in found,
                    f"cppcheck reads a file with the flags of the build: {found}")
            stopped = report["analysis"]["cppcheck_not_in_full"]
            require([item["file"] for item in stopped] == ["other.c"] and report["completeness"] == "partial",
                    f"the report names the file that cppcheck gave up on: {stopped}")
            require(report["build_jobs"] == 3, "the build uses the number of jobs of the preset")
            require(report["analysis"]["clang_tidy_not_in_full"] == [{"file": "mips.c", "reason": "'asm/sgidefs.h' file not found"}],
                    f"the report says why Clang could not read a file: {report['analysis']['clang_tidy_not_in_full']}")
        elif name == "analysis-unreadable-file":
            require([[item["file"] for item in report["analysis"][f"clang_tidy_{which}"]] for which in ("failed", "not_in_full")]
                    == [["own.c"], ["mips.c"]], f"only a file of the build fails the job: {report['analysis']}")
        elif name == "analysis-time-limit":
            analysis = report["analysis"]
            result = json.loads((out / "results/native-ci/tool-result.json").read_bytes())
            null = [item["location"]["file"] for item in result["findings"] if item["rule_id"] == "nullPointer"]
            require(null == [f"f{number:02d}.cpp" for number in range(SLOW_ANALYSIS_FILES)],
                    "cppcheck finds the null pointer in each file, and its findings stay")
            text = (out / "results/native-ci/raw/clang-tidy.txt").read_text(encoding="utf-8")
            require(analysis["clang_tidy"] == "timeout" and report["completeness"] == "partial"
                    and 0 < analysis["clang_tidy_files"] < SLOW_ANALYSIS_FILES
                    and text.count("warning: Dereference of null pointer") == analysis["clang_tidy_files"],
                    f"clang-tidy keeps the null pointer of each file that it finished: {analysis}")

    # ── P6 negative: missing .gcda must error, never pass as 0% ──
    nocov_job = f"native-nocov-{uuid.uuid4().hex[:12]}"
    nocov_out = output / "debug-missing-coverage"
    nocov_out.mkdir(mode=0o700)
    print(f"Checking {nocov_out.name}", flush=True)
    run = subprocess.run(
        [*command, "-v", f"{nocov_out}:/artifacts:rw,Z", "-e", f"JOB_ID={nocov_job}",
         image, "debug", "--expect-tests", "2", "--with-coverage"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120,
    )
    report = job_files.report(nocov_out / "job-report.json")
    require(run.returncode != 0 and report["status"] == "error" and report["stage"] == "coverage",
            "expected missing coverage to fail with error at coverage stage")
    verify_artifacts(nocov_out, nocov_job)

    # ── P6 negative: analyze-source without compile_commands.json is incomplete ──
    inc_job = f"native-incomplete-{uuid.uuid4().hex[:12]}"
    inc_out = output / "analyze-incomplete"
    inc_out.mkdir(mode=0o700)
    print(f"Checking {inc_out.name}", flush=True)
    run = subprocess.run(
        [*command, "-v", f"{inc_out}:/artifacts:rw,Z", "-e", f"JOB_ID={inc_job}",
         image, "analyze-source"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120,
    )
    report = job_files.report(inc_out / "job-report.json")
    require(run.returncode != 0 and report["status"] == "error" and report.get("completeness") == "incomplete",
            "expected analyze-source without compile_commands.json to report incomplete")
    verify_artifacts(inc_out, inc_job)

    # ── P6: analyze-source partial with --allow-missing-compile-commands ──
    part_job = f"native-partial-{uuid.uuid4().hex[:12]}"
    part_out = output / "analyze-partial"
    part_out.mkdir(mode=0o700)
    print(f"Checking {part_out.name}", flush=True)
    run = subprocess.run(
        [*command, "-v", f"{part_out}:/artifacts:rw,Z", "-e", f"JOB_ID={part_job}",
         image, "analyze-source", "--allow-missing-compile-commands"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120,
    )
    report = job_files.report(part_out / "job-report.json")
    require(run.returncode == 0 and report["status"] == "success" and report.get("completeness") == "partial",
            "expected analyze-source --allow-missing-compile-commands to succeed as partial")
    require((part_out / "results/native-ci/raw/cppcheck.xml").is_file(), "missing partial cppcheck.xml")
    verify_artifacts(part_out, part_job)

    # ── P6 negative: package-fixture traversal rejected ──
    bad_job = f"native-badfix-{uuid.uuid4().hex[:12]}"
    bad_out = output / "fixture-traversal"
    bad_out.mkdir(mode=0o700)
    print(f"Checking {bad_out.name}", flush=True)
    run = subprocess.run(
        [*command, "-v", f"{bad_out}:/artifacts:rw,Z", "-e", f"JOB_ID={bad_job}",
         image, "package-fixture", "--template", "../escape"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=60,
    )
    report = job_files.report(bad_out / "job-report.json")
    require(run.returncode != 0 and report["status"] == "error",
            "expected traversal template to fail")
    verify_artifacts(bad_out, bad_job)

    # ── P6: package-fixture + clean second-recipient execution ──
    fix_job = f"native-fix-{uuid.uuid4().hex[:12]}"
    fix_out = output / "fixture-unit-derived"
    fix_out.mkdir(mode=0o700)
    print(f"Checking {fix_out.name}", flush=True)
    run = subprocess.run(
        [*command, "-v", f"{fix_out}:/artifacts:rw,Z", "-e", f"JOB_ID={fix_job}",
         image, "package-fixture", "--template", "unit-derived", "--name", "spt_unit_fixture", "--smoke"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120,
    )
    report = job_files.report(fix_out / "job-report.json")
    require(run.returncode == 0 and report["status"] == "success", "package-fixture failed")
    verify_artifacts(fix_out, fix_job)
    fix_results = fix_out / "results/native-ci"
    manifest = json.loads((fix_results / "normalized/harness-manifest.json").read_bytes())
    require(manifest["status"] == "smoked" and manifest["engine"] == "unit", "unexpected harness manifest")
    pkg = fix_results / "raw/harness-package.tar.gz"
    require(pkg.is_file(), "missing harness-package.tar.gz")
    with tempfile.TemporaryDirectory(prefix="native-recipient-") as recipient_tmp:
        recipient = Path(recipient_tmp).resolve()
        with tarfile.open(pkg, "r:gz") as tar:
            tar.extractall(recipient, filter="data")
        extracted_bin = recipient / "build/spt_unit_fixture"
        require(extracted_bin.is_file(), "missing extracted fixture binary")
        extracted_sha = hashlib.sha256(extracted_bin.read_bytes()).hexdigest()
        require(extracted_sha == manifest["binary_sha256"], "extracted fixture SHA-256 mismatch")
        # Binary mode must already be executable without host chmod.
        verify_run = subprocess.run(
            [engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
             *identity, "--cap-drop=ALL", "--security-opt=no-new-privileges",
             "-v", f"{recipient}:/pkg:ro,Z", "--entrypoint", "/pkg/build/spt_unit_fixture", image],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30,
        )
        require(verify_run.returncode == 0 and "spt-unit-fixture:ok" in verify_run.stdout,
                "clean recipient fixture execution failed")

    # ── sanitized fixture: AddressSanitizer is live in the packaged binary ──
    san_job = f"native-sanfix-{uuid.uuid4().hex[:12]}"
    san_out = output / "fixture-unit-sanitized"
    san_out.mkdir(mode=0o700)
    print(f"Checking {san_out.name}", flush=True)
    run = subprocess.run(
        [*command, "-v", f"{san_out}:/artifacts:rw,Z", "-e", f"JOB_ID={san_job}",
         image, "package-fixture", "--template", "unit-sanitized", "--name", "spt_san_fixture", "--smoke"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120,
    )
    report = job_files.report(san_out / "job-report.json")
    require(run.returncode == 0 and report["status"] == "success", "sanitized package-fixture failed")
    verify_artifacts(san_out, san_job)
    manifest = json.loads((san_out / "results/native-ci/normalized/harness-manifest.json").read_bytes())
    require(manifest["status"] == "smoked" and manifest["engine"] == "unit"
            and manifest["sanitizers"] == ["address", "undefined"],
            "unexpected sanitized harness manifest")
    with tempfile.TemporaryDirectory(prefix="native-san-recipient-") as recipient_tmp:
        recipient = Path(recipient_tmp).resolve()
        with tarfile.open(san_out / "results/native-ci/raw/harness-package.tar.gz", "r:gz") as tar:
            tar.extractall(recipient, filter="data")
        extracted_bin = recipient / "build/spt_san_fixture"
        require(extracted_bin.is_file(), "missing extracted sanitized fixture binary")
        require(hashlib.sha256(extracted_bin.read_bytes()).hexdigest() == manifest["binary_sha256"],
                "extracted sanitized fixture SHA-256 mismatch")
        for argument, expect_ok, marker in (
            ([], True, "spt-unit-sanitized:ok"),
            (["--probe-asan"], False, "ERROR: AddressSanitizer: heap-buffer-overflow"),
        ):
            probe = subprocess.run(
                [engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
                 *identity, "--cap-drop=ALL", "--security-opt=no-new-privileges",
                 "-e", "ASAN_OPTIONS=detect_leaks=0",
                 "-v", f"{recipient}:/pkg:ro,Z", "--entrypoint", "/pkg/build/spt_san_fixture", image, *argument],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30,
            )
            require((probe.returncode == 0) == expect_ok and marker in probe.stdout,
                    f"sanitized fixture {argument or 'default'} run: exit {probe.returncode}, {probe.stdout[-300:]}")

    verify_planted_bugs(command, image, output)

    print("All forty-seven Native qualification cases passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("podman", "docker"), required=True)
    parser.add_argument("--output", type=Path, help="retain case reports in this new directory")
    parser.add_argument("image", help="local image name or ID")
    args = parser.parse_args()
    require(os.getuid() != 0, "use the receiving user")
    require(args.image and not args.image.startswith("-") and not any(c.isspace() for c in args.image),
            "expected a local image reference")
    with tempfile.TemporaryDirectory(prefix="native-proof-") as temp:
        work = Path(temp).resolve()
        source = work / "source"
        shutil.copytree(SAMPLE, source)
        output = args.output.resolve() if args.output else work / "results"
        output.mkdir(mode=0o700)
        source.chmod(0o555)
        try:
            qualify(args.engine, args.image, source, output)
            require(source.stat().st_mode & 0o777 == 0o555, "source permissions changed")
        finally:
            source.chmod(0o700)


if __name__ == "__main__":
    main()
