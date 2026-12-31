"""Read an answer of every command and every server with one reader, and compare what it says with what is really so.

The reader is tests/one_reader.py, which was written from docs/tasks/answers.md and knows no product. The samples are
made here, so what is right is known without SPT. Each case has the exit code that the guide of its command gives.

Run as a normal user who may use Docker, on a disposable Linux host. Give the images that are there: each brings its own part.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import one_reader  # noqa: E402
from containers import export_sample, source_sample  # noqa: E402

try:
    from answers import check as check_form  # Also compares `data` with its JSON Schema.
except ImportError:
    print("SKIP the forms in schemas/answers: this Python has no jsonschema. The answers are read and compared all the same")

    def check_form(answer):
        return answer

READ = Counter()     # How often each form came with each status.
FAILED = []
LOCK = threading.Lock()


def look(value, path):
    """`tests.0.name` in an object. A part that is no number and no key counts the list, as in `findings.length`."""
    for part in path.split("."):
        if isinstance(value, list):
            value = len(value) if part == "length" else value[int(part)]
        else:
            value = value[part]
    return value


def compare(name, text, code, status, holds, lacks=(), failed=None, facts=None, exit_code=None):
    """One answer, read with the one reader and compared. Return the reading."""
    try:
        said = one_reader.read(text)
        check_form(json.loads(text) if isinstance(text, (str, bytes)) else text)
        found = {"exit code": exit_code, "status": said.status, "data_schema": said.holds, "gaps": sorted(said.lacks), "error": said.failed}
        wanted = {"exit code": code, "status": status or found["status"], "data_schema": holds, "gaps": found["gaps"] if lacks is None else sorted(lacks), "error": failed}
        for path, value in (facts or {}).items():
            try:
                found[path] = look(said.data, path)
            except (KeyError, IndexError, TypeError):
                found[path] = "not there"
            wanted[path] = value
        wrong = [f"{key}: {found[key]!r}, and not {wanted[key]!r}" for key in wanted if found[key] != wanted[key]]
        # The report of a job has its exit code too.
        if said.exit_code not in (None, exit_code):
            wrong.append(f"the answer says exit code {said.exit_code}, and the command ended with {exit_code}")
    except Exception as error:
        said, wrong = None, [f"{type(error).__name__}: {error}", str(text)[-1500:]]
    with LOCK:
        print("FAIL" if wrong else "PASS", name, *wrong, sep="\n    " if wrong else " ", flush=True)
        if wrong:
            FAILED.append(name)
        if said:
            READ[said.holds or "refused before", said.status] += 1
    return said


class Pool(ThreadPoolExecutor):
    """Several cases at once. One that ends with an exception is a failed case, not a silent one."""

    def submit(self, step, /, *args, **options):
        def guarded():
            try:
                step(*args, **options)
            except Exception:
                traceback.print_exc()
                FAILED.append(step.__name__)
        return super().submit(guarded)


class Work:
    def __init__(self, folder):
        self.folder, self.count = folder, 0

    def new(self, name):
        with LOCK:
            self.count += 1
            made = self.folder / f"{self.count:03}-{name}"
        made.mkdir()
        return made

    def files(self, name, **files):
        """A new folder with these files. A name has __ for a slash, and _dot_ for a dot."""
        folder = self.new(name)
        for path, text in files.items():
            file = folder / path.replace("__", "/").replace("_dot_", ".")
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(text if isinstance(text, bytes) else text.encode())
        return folder


def container(image, *command, mounts=(), env=(), options=()):
    line = ["docker", "run", "--rm", "--init", "--pull=never", "--network=none", "--user", f"{os.getuid()}:{os.getgid()}", *options]
    for mount in mounts:
        line += ["-v", mount]
    for pair in env:
        line += ["-e", pair]
    return [*line, image, *command]


def run(command, **options):
    return subprocess.run(command, capture_output=True, text=True, timeout=900, check=False, **options)


def job(work, name, image, *command, mounts=(), env=(), code=0, options=(), **wanted):
    """A job in a container: one line on standard output, and the same in job-report.json."""
    out = work.new(name.replace(" ", "-"))
    done = run(container(image, *command, mounts=[*mounts, f"{out}:/artifacts"], env=[*env, "JOB_ID=answers"], options=options))
    said = compare(name, done.stdout, code, exit_code=done.returncode, **wanted)
    report = out / "job-report.json"
    if said and not (report.is_file() and json.loads(report.read_bytes()) == json.loads(done.stdout)):
        FAILED.append(name)
        print(f"FAIL {name}: job-report.json is not there, or differs from standard output")
    if not said:
        print(done.stderr[-1500:])
    return out


def plain(name, command, code):
    """A command whose output is its own. Only the exit code counts."""
    done = run(command)
    print("PASS" if done.returncode == code else "FAIL", name, f"exit code {done.returncode}", flush=True)
    if done.returncode != code:
        FAILED.append(name)
        print(done.stderr[-1500:])


BUGS = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int count, char **names) {
    FILE *file = fopen(names[count - 1], "rb");
    char *text = calloc(1, 8);
    if (!file || !fread(text, 1, 7, file)) return 0;
    if (!strcmp(text, "abort")) abort();
    if (!strcmp(text, "wait")) for (;;) ;
    if (!strcmp(text, "over")) text[(long) count + 6] = 1;     /* line 10: one past the end */
    free(text);
    return 0;
}
"""
CMAKE = """cmake_minimum_required(VERSION 3.20)
project(small C)
enable_testing()
add_executable(small main.c)
add_test(NAME good COMMAND small)
add_test(NAME second COMMAND small)
"""
PRESETS = json.dumps({"version": 3, "configurePresets": [{"name": "plain", "generator": "Ninja", "binaryDir": "${sourceDir}/build"}],
                      "buildPresets": [{"name": "plain", "configurePreset": "plain"}],
                      "testPresets": [{"name": "plain", "configurePreset": "plain"}]})


def native(work, images, pool):
    """Builds, tests and analyses of a small project."""
    image = images["native-rocky8"]

    def project(name, main="int main(void) { return 0; }\n", cmake=CMAKE, **more):
        return f"{work.files(name, main_dot_c=main, CMakeLists_dot_txt=cmake, CMakePresets_dot_json=PRESETS, **more)}:/workspace:ro"

    form = "spt.native-build/1"
    good, skipped = project("good"), project("skipped", cmake=CMAKE + "set_tests_properties(second PROPERTIES DISABLED TRUE)\n")
    broken, failing = project("broken", main="int main(void) { return nothing; }\n"), project("failing", main="int main(void) { return 3; }\n")
    empty = f"{work.files('no-presets', main_dot_c='')}:/workspace:ro"
    tests = {"tests.executed": 2, "tests.passed": 2, "tests.failed": 0}
    pool.submit(job, work, "native good build", image, "plain", "--expect-tests", "2", mounts=[good], status="ok", holds=form, facts=tests)
    pool.submit(job, work, "native a disabled test", image, "plain", mounts=[skipped], status="partial", holds=form, lacks=["TESTS_SKIPPED"],
                facts={"tests.passed": 1, "tests.skipped": 1})
    for name, mount, options, code, error in (     # A failed command gives its own exit code: 8 is that of CTest.
            ("failing tests", failing, (), 8, "TESTS_FAILED"), ("a source that does not compile", broken, (), 1, "BUILD_FAILED"),
            ("no presets", empty, (), 1, "PRESETS_MISSING"), ("another test count", good, ("--expect-tests", "3"), 1, "TEST_COUNT_WRONG")):
        pool.submit(job, work, f"native {name}", image, "plain", *options, mounts=[mount], code=code, status="error", holds=form, failed=error,
                    facts={"tests.failed": 2} if error == "TESTS_FAILED" else None)
    lines = "#include <stdlib.h>\nint main(void) {\n    int *p = malloc(4);\n    p[4] = 1;\n    free(p);\n    return 0;\n}\n"
    source = f"{work.files('analysis', main_dot_c=lines)}:/workspace:ro"
    pool.submit(job, work, "native analysis without a compile database", image, "analyze-source", mounts=[source], code=1, status="error",
                holds="spt.source-analysis/1", lacks=["CLANG_TIDY_NOT_FINISHED", "COMPILE_FLAGS_UNKNOWN"], failed="ANALYSIS_FAILED")
    pool.submit(job, work, "native cppcheck alone", image, "analyze-source", "--allow-missing-compile-commands", mounts=[source], status="partial",
                holds="spt.source-analysis/1", lacks=["CLANG_TIDY_NOT_FINISHED", "COMPILE_FLAGS_UNKNOWN"])
    pool.submit(job, work, "native fuzz fixture", image, "package-fixture", "--template", "unit-derived", "--smoke", mounts=[good], status="ok",
                holds="spt.fuzz-fixture/1")
    pool.submit(job, work, "native no such template", image, "package-fixture", "--template", "nothing", mounts=[good], code=1, status="error",
                holds="spt.fuzz-fixture/1", failed="FIXTURE_FAILED")
    pool.submit(job, work, "native coverage of nothing", image, "collect-coverage", mounts=[good], code=1, status="error", holds="spt.coverage/1",
                failed="COVERAGE_FAILED")
    folder = work.new("own-build")
    for name, options, command, code in (
            ("own command", [f"-v{folder}:{folder}", f"-w{folder}"], ["sh", "-c", "exit 0"], 0),
            ("own command that fails", [f"-v{folder}:{folder}", f"-w{folder}"], ["sh", "-c", "exit 9"], 9),
            ("own command that is not there", [f"-v{folder}:{folder}", f"-w{folder}"], ["nothing"], 127),
            ("own command that cannot run", [f"-v{folder}:{folder}", f"-w{folder}"], ["/etc/passwd"], 126),
            ("no project mounted", [], ["true"], 78)):
        pool.submit(plain, f"native {name}", container(image, "build", "--", *command, options=options), code)
    pool.submit(wrong_option, "native", container(image, "plain", "--nothing", mounts=[good], env=["JOB_ID=x"]))


def qa_native(work, images, pool):
    """Fuzzing, replays, triage and inputs, with a program whose three bugs are known."""
    image, compiler = images["qa-native"], images["native-rocky8"]
    folder = work.files("bugs", bugs_dot_c=BUGS, good__a="hello", good__b="hello", good__c="other", bad__abort="abort", bad__over="over", both__a="hello",
                        both__over="over", wait__wait="wait", odd_dot_log="nothing here\n")
    build = ("gcc -g -O0 -fsanitize=address bugs.c -o asan && afl-gcc-fast -g -O1 -fsanitize=address bugs.c -o fuzzed && "
             "{ ./asan bad/over 2> over.log; ./asan good/a; }")
    done = run(container(compiler, "build", "--", "sh", "-c", build, options=[f"-v{folder}:{folder}", f"-w{folder}"]))
    assert done.returncode == 0 and (folder / "over.log").stat().st_size, done.stderr
    mounts = [f"{folder}:/workspace:ro"]
    form = "spt.crash-replay/1"
    counts = ("replay.case_count", "replay.reproduced_count", "replay.not_reproduced_count", "replay.environment_error_count")
    for name, cases, code, status, lacks, wanted in (
            ("inputs that do nothing", "good", 0, "ok", (), (3, 0, 3, 0)), ("inputs that crash", "bad", 1, "ok", (), (2, 2, 0, 0)),
            ("one good and one bad", "both", 1, "ok", (), (2, 1, 1, 0))):
        pool.submit(job, work, f"qa-native replay of {name}", image, "replay", "--target", "asan", "--cases", cases, "--timeout", "5", mounts=mounts, code=code,
                    status=status, holds=form, lacks=lacks, facts=dict(zip(counts, wanted)))
    pool.submit(job, work, "qa-native replay of an input without an end", image, "replay", "--target", "asan", "--cases", "wait", "--timeout", "5",
                mounts=mounts, code=2, status="error", holds=form, lacks=["INPUTS_TIMED_OUT"], failed="NO_INPUT_RAN", facts={"replay.case_count": 1})
    pool.submit(job, work, "qa-native replay of no folder", image, "replay", "--target", "asan", "--cases", "nothing", mounts=mounts, code=1, status="error",
                holds=form, failed="DIR_MISSING")
    form = "spt.crash-triage/1"
    pool.submit(job, work, "qa-native triage of a report", image, "triage-log", "--log", "over.log", mounts=mounts, status="ok", holds=form,
                facts={"triage.parse_status": "parsed"})
    pool.submit(job, work, "qa-native triage of another log", image, "triage-log", "--log", "odd.log", mounts=mounts, status="partial", holds=form,
                lacks=["LIMITATION", "LOG_NOT_UNDERSTOOD"], facts={"triage.parse_status": "unrecognized"})
    pool.submit(job, work, "qa-native inputs without the same twice", image, "fixtures", "--mode", "deduplicate", "--input", "good", mounts=mounts, status="ok",
                holds="spt.corpus-files/1", facts={"fixtures.input_file_count": 3, "fixtures.output_file_count": 2})
    form = "spt.fuzzing/1"
    pool.submit(job, work, "qa-native fuzzing until a crash", image, "fuzz", "--engine", "libfuzzer", "--allow-default-seed", "--timeout", "30",
                "--build-source", "/opt/spt/examples/qa/native/libfuzzer_target.c", status="ok", holds=form,
                facts={"campaign.crash_count": 1, "stop_reason": "crash_found"})
    pool.submit(job, work, "qa-native fuzzing with an engine to come", image, "fuzz", "--engine", "honggfuzz", "--target", "asan", mounts=mounts, code=2,
                status="error", holds=form, failed="ENGINE_DEFERRED")
    pool.submit(job, work, "qa-native fuzzing without a target", image, "fuzz", "--engine", "afl", "--target", "nothing", "--corpus", "good", mounts=mounts,
                code=1, status="error", holds=form, failed="TARGET_MISSING")
    pool.submit(wrong_option, "qa-native", container(image, "replay", "--nothing", env=["JOB_ID=x"]))
    pool.submit(watched, work, image, mounts)
    done = run(container(image, "doctor"))
    compare("qa-native doctor", done.stdout, 0, "ok", "spt.installed-tools/1", exit_code=done.returncode)


def beating(name, lines, holds):
    """The answers of work that goes on. There are several, and what is done never gets less within a step."""
    beats = [compare(f"{name} heartbeat", line, None, "running", holds) for line in lines]
    steps = [beat.progress for beat in beats if beat]
    back = [(one, two) for one, two in zip(steps, steps[1:]) if one[0] == two[0] and None not in (one[1], two[1]) and two[1] < one[1]]
    if len(beats) < 2 or back:
        FAILED.append(f"{name} heartbeats")
        print(f"FAIL {name} heartbeats: {len(beats)} of them, and these go back: {back}")


def watched(work, image, mounts):
    """The heartbeat of a campaign, from its first line to its last. The numbers only grow, and then it ends."""
    folder = work.new("heartbeat")
    out = job(work, "qa-native fuzzing for some seconds", image, "fuzz", "--engine", "afl", "--target", "fuzzed", "--corpus", "good", "--timeout", "15",
              "--heartbeat-file", "/beat/lines", "--heartbeat-interval", "2", mounts=[*mounts, f"{folder}:/beat"], status=None, holds="spt.fuzzing/1")
    lines = (folder / "lines").read_text().splitlines()
    beating("qa-native", lines[:-1], "spt.job-progress/1")
    for text in (lines[-1], (out / "heartbeat.json").read_text()):
        compare("qa-native last heartbeat", text, None, "ok", "spt.job-progress/1")


def qa_protocol(work, images, pool):
    """Protocol fuzzing of the sample server with its one planted bug."""
    image, form = images["qa-protocol"], "spt.protocol-fuzzing/1"
    samples = "/opt/spt/examples/qa/protocol"
    pool.submit(job, work, "qa-protocol all cases", image, "run", "--campaign", f"{samples}/campaign_template.py", "--target-script",
                f"{samples}/stateful_target.py", "--max-cases", "0", "--timeout", "120", status="partial", holds=form, lacks=["STATE_CHECKS_OFF"], facts={"stop_reason": "completed"})
    pool.submit(job, work, "qa-protocol some cases", image, "run", "--campaign", f"{samples}/campaign_template.py", "--target-script",
                f"{samples}/stateful_target.py", "--max-cases", "5", "--timeout", "120", status="partial", holds=form, lacks=["STATE_CHECKS_OFF"], facts={"campaign.test_case_count": 5})
    pool.submit(job, work, "qa-protocol no campaign", image, "run", "--campaign", "/nothing.py", "--target-script", f"{samples}/stateful_target.py", code=1,
                status="error", holds=form, failed="SCRIPT_MISSING")
    pool.submit(wrong_option, "qa-protocol", container(image, "run", "--nothing", env=["JOB_ID=x"]))
    done = run(container(image, "doctor"))
    compare("qa-protocol doctor", done.stdout, 0, "ok", "spt.installed-tools/1", exit_code=done.returncode)


def scanners(work, images, pool):
    """Each scan with something to find, with nothing, and without what it needs."""
    image = images["scanners"]
    token = "ghp_" + "a8Fk2Lq9Zx4Vb7Nm1Rt6Yw3Hd5Jc0PsGuEoT"
    clean, secret = work.files("clean", main_dot_c="int main(void) { return 0; }\n"), work.files("secret", settings_dot_py=f"token = '{token}'\n")
    lock = work.files("lock", requirements_dot_txt="requests==2.31.0\nidna==3.6\n")
    empty = work.new("empty")
    for name, folder, code, status, facts in (
            ("a clean folder", clean, 0, "ok", {"finding_count": 0}), ("a token", secret, 10, "ok", {"finding_count": 1}), ("an empty folder", empty, 20, "error", {})):
        pool.submit(job, work, f"secrets in {name}", image, "run-secrets", mounts=[f"{folder}:/workspace:ro"], code=code, status=status, holds="spt.secret-scan/1",
                    failed="NOT_SCANNED" if code == 20 else None, facts=facts)
    for name, more, code, gap in (("a damaged zip", {}, 30, "ARCHIVE_NOT_READ"), ("a damaged zip on the list", {"_dot_spt-scan-exclude": "a.zip\n"}, 0, "LEFT_OUT")):
        folder = work.files(name.replace(" ", "-"), main_dot_c="int main(void) { return 0; }\n", a_dot_zip=b"PK\3\4\0\0", **more)
        pool.submit(job, work, f"secrets in {name}", image, "run-secrets", mounts=[f"{folder}:/workspace:ro"], code=code, status="partial",
                    holds="spt.secret-scan/1", lacks=[gap], facts={"finding_count": 0, "not_scanned_count": 1})
    pool.submit(job, work, "package list", image, "run-sbom", mounts=[f"{lock}:/workspace:ro"], status="ok", holds="spt.package-list/1", facts={"component_count": 3})     # Two packages, and the lock file itself.
    pool.submit(job, work, "package list of nothing", image, "run-sbom", mounts=[f"{empty}:/workspace:ro"], code=20, status="error", holds="spt.package-list/1",
                failed="NOT_SCANNED")
    pool.submit(job, work, "lockfiles without the data", image, "run-osv-scanner", mounts=[f"{lock}:/workspace:ro"], code=20, status="error",
                holds="spt.lockfile-scan/1", failed="NOT_SCANNED")
    pool.submit(job, work, "vulnerabilities without the data", image, "run-image-scanner", mounts=[f"{lock}:/workspace:ro"], code=20, status="error",
                holds="spt.vulnerability-scan/1", failed="NOT_SCANNED")
    pool.submit(plain, "scanners without a command", container(image), 20)
    for scan, form in (("run-secrets", "spt.secret-scan/1"), ("run-sbom", "spt.package-list/1"), ("run-osv-scanner", "spt.lockfile-scan/1"),
                       ("run-image-scanner", "spt.vulnerability-scan/1")):
        pool.submit(job, work, f"{scan} with a wrong option", image, scan, "--nothing", mounts=[f"{clean}:/workspace:ro"], code=20, status="error",
                    holds=form, failed="INVALID_ARGUMENTS")


def answered(name, command, code, status, holds, **wanted):
    """A command that prints one answer."""
    done = run(command)
    said = compare(name, done.stdout, code, status, holds, exit_code=done.returncode, **wanted)
    if not said:
        print(done.stderr[-1500:])
    return said


def wrong_option(name, command):
    answered(f"{name} wrong option", command, 2, "error", None, failed="INVALID_ARGUMENTS")


def every_page(name, command, first, holds, rows, wanted):
    """Read all pages of a command by sending each `next` as its options, and compare all rows together.

    `command` has only the options that name a file. `next` has the others, as the guide says."""
    def ask(after):
        done = run([*command, *(one_reader.options(after) if after else first)])
        compare(f"{name}, a page", done.stdout, 0, None, holds, lacks=None, exit_code=done.returncode)
        return done.stdout

    try:
        found = [rows(row) for page in one_reader.pages(ask, {}) for row in look(page.data, wanted[0])]
        problem = None if found == wanted[1] else f"found {found}, and not {wanted[1]}"
    except Exception as error:
        problem = f"{type(error).__name__}: {error}"
    print(f"FAIL {name}: {problem}" if problem else f"PASS {name}, every page", flush=True)
    if problem:
        FAILED.append(name)


def search(work, images, pool):
    """The search commands, in the image and with an index of their own. The servers are asked by qualify_mcp_servers.py."""
    image = images["search"]
    projects, home = work.new("projects"), work.new("index")
    first, last = source_sample.history(projects)
    export = export_sample.export(work.new("exports") / "station", export_sample.STATION)

    def command(module, *arguments):
        return container(image, "/opt/spt/python/bin/python3", "-E", "-s", "-B", "-m", f"commands.{module}", *arguments, options=["--entrypoint", "/usr/bin/env"],
                         mounts=[f"{projects}:/projects:ro", f"{export.parent}:/exports:ro", f"{home}:/index"])

    def index(*arguments):
        return command("program_search", "--index", "/index/index.sqlite", *arguments)

    form = "spt.search/1"
    answered("search without an index", index("search", "sensor"), 1, "error", form, failed="INDEX_UNAVAILABLE")
    answered("import of an export", index("import", "/exports/station"), 0, None, "spt.index-change/1", lacks=None)
    answered("import of no export", index("import", "/exports/nothing"), 1, "error", "spt.index-change/1", failed="EXPORT_INCOMPLETE")
    answered("import of repositories", index("import-files", "--projects", "/projects"), 0, None, "spt.index-change/1", lacks=None)
    answered("status of the index", index("status"), 0, "partial", "spt.collections/1", lacks=None, facts={"collections.length": 2})
    found = answered("search for a function", index("search", "readSensorValue"), 0, "partial", form, lacks=None,
                     facts={"hits.0.name": "readSensorValue", "hits.0.address": "00101000"})
    answered("search for nothing that is there", index("search", "nowhereatall"), 0, "unknown", form, lacks=None, facts={"hits.length": 0})
    answered("search in the wrong collection", index("search", "sensor", "--collection", "other"), 1, "error", form, failed="COLLECTION_UNKNOWN")
    evidence = found.data["hits"][0]["evidence"]
    every_page("search of everything", index("search"), ["readSensorValue", "--limit", "1"], form, lambda row: row["name"],
               ("hits", ["readSensorValue", "station_report"]))
    answered("evidence", index("evidence", evidence), 0, None, "spt.evidence/1", lacks=None, facts={"record.address": "00101000"})
    answered("evidence that is not there", index("evidence", evidence[:-16] + "0" * 16), 1, "error", "spt.evidence/1", failed="EVIDENCE_UNKNOWN")
    wrong_option("search", index("search", "--nothing"))
    form = "spt.source-search/1"
    where = ["--repo", "/projects/original", "--repository", "meter", "--commit"]

    def text(commit, *arguments):
        return command("source_search", *where, commit, *arguments)

    both = [("src/decoy.c", 2), ("src/meter.c", 10)]
    answered("a name in the source", text(last, "--query", "meter_report"), 0, "ok", form, facts={"total": 2, "records.1.path": "src/meter.c", "records.1.line": 10})
    answered("a text that went away", text(last, "--query", "return scale_reading(x);", "--path", "src/meter.c"), 0, "empty", form, facts={"total": 0})
    answered("a text in the older commit", text(first, "--query", "return scale_reading(x);", "--path", "src/meter.c"), 0, "ok", form,
             facts={"total": 1, "records.0.line": 11})
    answered("a wrong pattern", text(last, "--query", "(", "--mode", "regex"), 1, "error", form, failed="INVALID_PATTERN")
    answered("a commit that is not there", text("0" * 40, "--query", "x"), 1, "error", form, failed="COMMIT_UNAVAILABLE")
    every_page("search of the source", command("source_search", *where[:2]), [*where[2:], last, "--query", "meter_report", "--limit", "1"], form,
               lambda row: (row["path"], row["line"]), ("records", both))
    form = "spt.source-trace/1"
    answered("a function in the source", command("source_trace", *where, last, "--function", "meter_report@src/meter.c"), 0, "ok", form,
             facts={"function.line": 10, "returns.0.text": "offset_reading(x)"})
    answered("a name that nobody defines", command("source_trace", *where, last, "--name", "nothing_here"), 0, "unknown", form,
             lacks=["NAME_NOT_FOUND"])
    form = "spt.source-history/1"
    answered("the change of a line", command("source_history", *where, last, "--at", "src/meter.c:11"), 0, "ok", form,
             facts={"changes.0.commit": last, "changes.0.parents.0": first})
    answered("the change of a line that is not there", command("source_history", *where, last, "--at", "src/meter.c:900"), 1, "error", form, failed="LINE_NOT_FOUND")
    every_page("history of a text", command("source_history", *where[:2]),
               [*where[2:], last, "--text", "scale_reading(x)", "--path", "src/meter.c", "--limit", "1"], form,
               lambda row: row["commit"], ("changes", [last, first]))
    answered("remove a collection", index("remove", evidence.rsplit("#", 1)[0]), 0, "ok", "spt.index-change/1")


def reader(work, images, pool):
    """The commands of the Ghidra reader, on a program whose functions the compiler names. qualify-reader-server.sh asks its servers."""
    image = images["ghidra-reader"]
    folder = work.new("program")
    shutil.copy(ROOT / "examples/ghidra-reader/temperature.c", folder)
    (folder / "text.txt").write_text("no program")
    # Without the compiler's own start code, the program has the two functions of its source and nothing else.
    subprocess.run(["gcc", "-g", "-O0", "-fno-inline", "-no-pie", "-nostdlib", "-static", "-Wl,-e,main", "temperature.c", "-o", "temperature"],
                   cwd=folder, check=True)
    symbols = subprocess.run(["nm", "temperature"], cwd=folder, check=True, capture_output=True, text=True).stdout
    names = {row.split()[-1]: row.split()[0] for row in symbols.splitlines()}
    digest = hashlib.sha256((folder / "temperature").read_bytes()).hexdigest()

    def command(out, *arguments):
        return container(image, *arguments, mounts=[f"{folder}:/sample:ro", f"{out}:/artifacts"],
                         options=["--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g"])

    none = work.new("none")
    answered("reader version", command(none, "version"), 0, "ok", "spt.reader-version/1")
    answered("reader doctor", command(none, "doctor"), 0, "ok", "spt.reader-doctor/1")
    answered("describe a program", command(none, "describe", "/sample/temperature"), 0, "ok", "spt.program-description/1", facts={"sha256": digest})
    wrong_option("ghidra-reader", command(none, "describe", "--nothing"))
    answered("describe nothing", command(none, "describe", "/sample/nothing"), 1, "error", "spt.program-description/1",
             failed="IMPORT_FAILED")
    answered("export without a server", command(none, "export", "--repository", "R", "--path", "/p", "--revision", "1", "--output", "/artifacts/x"), 1, "error",
             "spt.function-export/1", failed="CONFIG_INVALID")
    answered("check of no export", command(none, "check-export", "/artifacts/nothing", "--json-only"), 1, "error", "spt.export-check/1",
             failed="EXPORT_UNKNOWN")

    def exported():
        out = work.new("export")
        done = run(command(out, "export-verbose", "/sample/temperature", "--output", "/artifacts/t", "--heartbeat-interval", "1"))
        compare("export of a program", done.stdout, 0, "ok", "spt.program-export/1", exit_code=done.returncode,
                facts={"timeouts": 0, "errors": 0, "counts.function.total": 2, "check.percent_of_code": 100.0})
        lines = [line for line in done.stderr.splitlines() if line.startswith("{")]
        beating("export", lines[:-1], "spt.program-progress/1")
        compare("last heartbeat of an export", (out / "t/heartbeat.json").read_text(), None, "ok", "spt.program-progress/1")
        part, = (out / "t").rglob("function-*.jsonl")
        found = {row["name"]: row["entry"] for row in map(json.loads, part.read_text().splitlines())}
        for name in ("main", "fahrenheit"):
            if found.get(name) != names[name][-8:]:
                FAILED.append(f"address of {name}")
                print(f"FAIL address of {name}: {found.get(name)}, and nm says {names[name]}")
        # An answer about an export with nothing wrong, and then one about the same with a record cut off.
        answered("check of an export", command(out, "check-export", "/artifacts/t", "--json-only"), 0, "ok", "spt.export-check/1",
                 facts={"code.functions": 2})
        part.write_bytes(part.read_bytes()[:-40])
        answered("check of a damaged export", command(out, "check-export", "/artifacts/t", "--json-only"), 0, "partial", "spt.export-check/1",
                 lacks=["CALLER_WITHOUT_RECORD", "CALL_SEEN_FROM_ONE_SIDE", "DAMAGE", "FUNCTIONS_WITHOUT_RECORD"],
                 facts={"verdict": "damaged"})

    def analyzed():
        out = work.new("analyze")
        done = run(command(out, "analyze", "/sample/temperature", "--output", "/artifacts"))
        compare("analysis of a program", done.stdout, 0, "ok", "spt.program-analysis/1", exit_code=done.returncode,
                facts={"program.sha256": digest, "program.function_count": 2})
        compare("report of an analysis", (out / "job-report.json").read_text(), 0, "ok", "spt.job/1", exit_code=0)

    pool.submit(exported)
    pool.submit(analyzed)
    pool.submit(answered, "analysis of a text", command(work.new("text"), "analyze", "/sample/text.txt", "--output", "/artifacts"), 1, "error",
                "spt.program-analysis/1", failed="BATCH_FAILED")


PARTS = {"native-rocky8": native, "qa-native": qa_native, "qa-protocol": qa_protocol,
         "scanners": scanners, "search": search, "ghidra-reader": reader}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PARTS:
        parser.add_argument(f"--{name}", metavar="IMAGE")
    parser.add_argument("--only", nargs="+", choices=PARTS)
    args = vars(parser.parse_args())
    asked = [name for name in PARTS if args[name.replace("-", "_")] is not None and name in (args["only"] or PARTS)]
    if not asked or not all(args[name.replace("-", "_")] for name in asked):
        parser.error("name at least one image, and none without a name")
    if os.getuid() == 0:
        raise SystemExit("Run as a normal user.")
    images = {name: args[name.replace("-", "_")] for name in PARTS}
    work = Path(tempfile.mkdtemp(prefix="spt-answers-", dir=Path.home()))
    with Pool(4) as pool:
        for name, part in PARTS.items():
            if name in asked:
                try:
                    (work / name).mkdir()
                    part(Work(work / name), images, pool)
                except Exception:
                    traceback.print_exc()
                    FAILED.append(name)
    print("\nWhat was read:")
    for (holds, status), count in sorted(READ.items()):
        print(f"  {holds:32}{status:10}{count}")
    if FAILED:
        raise SystemExit(f"{len(FAILED)} cases failed: {', '.join(FAILED)}. Their files are in {work}")
    shutil.rmtree(work)


if __name__ == "__main__":
    main()
