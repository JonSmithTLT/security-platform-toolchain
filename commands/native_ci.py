"""Run trusted CMake presets, source analysis, coverage, fixture packaging or a project's own build in Rocky 8."""

import argparse
import contextlib
import functools
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import command_help  # noqa: E402
import job_answers  # noqa: E402
import job_folder  # noqa: E402
import native_screen  # noqa: E402
import native_tools  # noqa: E402
import spt_settings  # noqa: E402

WORKSPACE = Path("/workspace")
RPM_LIST = ROOT / "native-rpms.txt"
SUBCOMMANDS = frozenset({"analyze-source", "collect-coverage", "package-fixture"})
# Build mode ends with this code when it stops before the command (EX_CONFIG in sysexits.h). Build tools,
# shells and container engines use other codes.
BUILD_STOPPED = 78


IN_IMAGE = functools.partial(command_help.in_image, "native-rocky8")
IN_PLACE = '-v "$PWD:$PWD" -w "$PWD"'
GUIDE, FOUND = "docs/tasks/native-ci.md", "job-report.json in the output folder has the result for a program, and raw/ what each tool said."
# What the help of each command has beside its options. tests/commands.toml has the files of these calls.
USE = {
    "preset": {"guide": "docs/images/native-rocky8.md", "image": True,
               "calls": [(IN_IMAGE("build -- ./build.sh", IN_PLACE, makes=""), "Run your own build command in your folder, with GCC 8.5, GCC 16, Clang, CMake and Ninja"),
                         (IN_IMAGE("debug --expect-tests 1", command_help.IN_OUT), "Build a copy of the project with its CMake preset debug, run its tests, and write a report"),
                         (IN_IMAGE("analyze-source", command_help.IN_OUT), "Only look for errors in the source. So do collect-coverage and package-fixture what they say, and each has its own --help")],
               "parts": {"What is built": ["preset", "--build-preset", "--test-preset", "--expect-tests", "--revision"], "What is looked at too": ["--with-coverage", "--with-analysis"],
                         "How fast, and with which settings": ["--cores", "--analysis-timeout", "--settings"]},
               "epilog": "On the machine itself, `spt run build` starts this image, finds out how the project is built, and keeps a record of each run.",
               "then": FOUND},
    "analyze-source": {"guide": GUIDE, "calls": [(IN_IMAGE("analyze-source", command_help.IN_OUT), "Look for errors in the source with cppcheck and clang-tidy. It reads compile_commands.json in the folder"),
                                                (IN_IMAGE("analyze-source --allow-missing-compile-commands", command_help.IN_OUT), "Without that file: cppcheck alone")],
                       "parts": {"What is looked for": ["--checks", "--allow-missing-compile-commands"], "How fast, and with which settings": ["--cores", "--analysis-timeout", "--settings"]}, "then": FOUND},
    "collect-coverage": {"guide": GUIDE, "calls": [(IN_IMAGE("collect-coverage", command_help.IN_OUT), "Which lines ran, from the .gcda files that a build with --coverage and its tests left in the folder")], "then": FOUND},
    "package-fixture": {"guide": GUIDE, "calls": [(IN_IMAGE("package-fixture --template unit-derived --smoke", command_help.IN_OUT), "Build the harness of this template, run it once and pack it"),
                                                 (IN_IMAGE("package-fixture --template libfuzzer-c --from-workspace --name parse", command_help.IN_OUT), "With your own harness.c")],
                        "parts": {"What is packed": ["--template", "--name", "--from-workspace"], "Try it": ["--smoke"]}, "then": FOUND},
}
DOES = {"analyze-source": "Look for errors in the source of a project, without building it.", "collect-coverage": "Write down which lines of a project its tests ran.",
        "package-fixture": "Build a small test or fuzz program from a template, and pack it with its libraries."}


def _read(parser, tokens, mode, settings):
    """The arguments, with the settings that the project has for builds and analysis."""
    parser.set_defaults(mode=mode)
    return spt_settings.parse(parser, tokens, {mode: settings} if settings else {}, folder=lambda _args: WORKSPACE, command="mode")


def add_settings(parser, what):
    """The options that a project can keep in the [native] part of its spt.toml."""
    parser.add_argument(
        "--cores", type=spt_settings.cores, metavar="all|half|NUMBER",
        help=f"how many files to {what} at once (default: " + ("for the build the jobs of its preset. Otherwise " if "build" in what else "")
             + "all cores that this container may use, if its memory allows)",
    )
    parser.add_argument(
        "--analysis-timeout", type=spt_settings.seconds, default=0, metavar="TIME",
        help="stop cppcheck, and clang-tidy, after this time each and keep what it found (default 0: no limit)",
    )
    spt_settings.add_option(parser)
    return spt_settings.Section("native", parser, ("cores", "analysis-timeout"), {"cores": '"all"'})


class JobError(ValueError):
    """Why a job ends in an error, with the code that a program gets."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# The code of an error that has none of its own, by the step in which it came.
ERRORS = {"prepare": "PREPARATION_FAILED", "configure": "CONFIGURE_FAILED", "build": "BUILD_FAILED", "test": "TEST_RUN_FAILED",
          "coverage": "COVERAGE_FAILED", "analysis": "ANALYSIS_FAILED", "fixture": "FIXTURE_FAILED"}


class PresetsUnreadable(Exception):
    """CMake accepts the presets, and this program cannot read them."""


def preset_jobs(folder, name):
    """Return the number of jobs that a build preset sets, itself or through a preset that it inherits, or None.

    It is read here because CMake lets a number from the environment win over the preset. CMake has checked the files in
    the configure step, and it also reads comments in them."""
    presets, seen = {}, set()

    def read(path):
        if path in seen or not path.is_file():
            return
        seen.add(path)
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        data = json.loads(re.sub(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/', lambda match: match[1] or " ", text, flags=re.DOTALL),
                          strict=False)
        for preset in data.get("buildPresets", []):
            presets[preset["name"]] = preset
        for more in data.get("include", []):
            more = more.replace("${sourceDir}", str(folder)).replace("${fileDir}", str(path.parent))
            read((path.parent / more).resolve())

    def jobs(name, below=()):
        preset = presets.get(name, {})
        if isinstance(preset.get("jobs"), int):
            return preset["jobs"] if preset["jobs"] > 0 else None
        parents = preset.get("inherits", [])
        for parent in [parents] if isinstance(parents, str) else parents:
            if parent not in below and (found := jobs(parent, (*below, name))) is not None:
                return found
        return None

    try:
        for file in ("CMakePresets.json", "CMakeUserPresets.json"):
            read(folder / file)
        return jobs(name)
    except (ValueError, TypeError, KeyError, AttributeError) as error:   # CMake reads more than this does.
        raise PresetsUnreadable from error


class StopSignal:
    """Turns the first SIGINT or SIGTERM into native_tools.Stopped, so that a stopped job still writes its reports."""

    def __init__(self):
        self.received = None
        self.working = True

    def _stop(self, number, _frame):
        if self.received is None and self.working:
            self.received = number
            raise native_tools.Stopped

    def __enter__(self):
        self.before = {number: signal.signal(number, self._stop) for number in (signal.SIGINT, signal.SIGTERM)}
        return self

    def __exit__(self, *_):
        for number, handler in self.before.items():
            signal.signal(number, handler)


def parse_args(argv):
    tokens = list(sys.argv[1:] if argv is None else argv)
    if tokens and tokens[0] in SUBCOMMANDS:
        sub = tokens[0]
        parser = job_answers.Parser(
            prog=f"native_ci.py {sub}",
            description=DOES[sub],
            allow_abbrev=False,
            **{**USE[sub], "image": True},
        )
        settings = None
        if sub == "analyze-source":
            parser.add_argument(
                "--allow-missing-compile-commands",
                action="store_true",
                help="run cppcheck only and succeed as partial when compile_commands.json is absent",
            )
            parser.add_argument(
                "--checks",
                default=native_tools.DEFAULT_CLANG_TIDY_CHECKS,
                help="which checks clang-tidy does, in its own form",
            )
            settings = add_settings(parser, "check")
        elif sub == "collect-coverage":
            parser.add_argument(
                "--coverage-root",
                type=Path,
                default=None,
                help="the folder in /workspace with the .gcda files (default: all of it)",
            )
        elif sub == "package-fixture":
            parser.add_argument("--template", required=True, help="unit-derived, unit-sanitized, libfuzzer-c or afl-c")
            parser.add_argument("--name", default="spt_harness", help="the name of the new program")
            parser.add_argument("--from-workspace", action="store_true", help="take /workspace/harness.c in place of the one of the template")
            parser.add_argument("--smoke", action="store_true", help="run it once, and fail if its exit code is not 0")
        args = _read(parser, tokens[1:], sub, settings)
    else:
        parser = job_answers.Parser(
            description="Build a C or C++ project on Rocky Linux 8. With `build -- COMMAND`, your command runs in your own folder. With the name of a CMake preset, a copy of /workspace is built and tested, and /artifacts gets a report.",
            allow_abbrev=False,
            **USE["preset"],
        )
        parser.add_argument("preset", help="the CMake preset to configure, and to build and test with")
        parser.add_argument("--build-preset", help="another preset for the build (default: the same)")
        parser.add_argument("--test-preset", help="another preset for the tests (default: the same)")
        parser.add_argument("--expect-tests", type=int, help="fail if another number of tests ran (default: any number)")
        parser.add_argument("--revision", help="the commit, to name it in the report")
        parser.add_argument("--with-coverage", action="store_true", help="say which lines the tests ran")
        parser.add_argument("--with-analysis", action="store_true", help="look for errors in the source with cppcheck and clang-tidy")
        settings = add_settings(parser, "build and check")
        # Every usage error also shows build mode: a command without "build --" in front looks like a preset.
        parser.usage = (parser.format_usage().removeprefix("usage: ").rstrip()
                        + "\n       docker run [DOCKER'S OPTIONS] IMAGE build -- COMMAND ...  (run a command in your mounted project)")
        if tokens[:1] == ["build"] and len(tokens) > 1 and not tokens[1].startswith("-"):
            parser.error("to run a command, put -- after build, for example: build -- ./build.sh")
        args = _read(parser, tokens, "preset", settings)
        if args.expect_tests is not None and args.expect_tests < 1:
            parser.error("--expect-tests must be positive")
        for name in (args.preset, args.build_preset, args.test_preset):
            if name is not None and (not name.strip() or name.startswith("-")):
                parser.error("expected a preset name")

    if getattr(args, "analysis_timeout", 0) < 0:
        parser.error("--analysis-timeout must be 0 (no limit) or more")
    args.job_id = job_folder.job_id()
    return args


def clean_tree(_directory, names):
    # A stale build tree can let an unrelated build or test preset pass.
    if {"CMakeCache.txt", "CTestTestfile.cmake", "build.ninja"}.intersection(names):
        raise ValueError("stage clean sources without a previous CMake or Ninja build")
    return {".git"}


def stage_project(source):
    shutil.copytree(WORKSPACE, source, symlinks=True, ignore=clean_tree)
    # copytree preserves modes, even on a 0555 source tree. Only make the
    # disposable copy's directories writable. Never follow project symlinks.
    for directory, _, _ in os.walk(source, followlinks=False):
        os.chmod(directory, 0o700)


def find_ninja_build_dir(source):
    # Read CMake's effective generator, including inherited presets. An embedded
    # dependency using its own generator says nothing about the parent project.
    for cache in source.rglob("CMakeCache.txt"):
        entries = cache.read_text(encoding="utf-8", errors="replace").splitlines()
        if f"CMAKE_HOME_DIRECTORY:INTERNAL={source}" in entries:
            if "CMAKE_GENERATOR:INTERNAL=Ninja" in entries and (cache.parent / "build.ninja").is_file():
                return cache.parent
            return None
    return None


def ninja_build(source):
    return find_ninja_build_dir(source) is not None


def junit(path):
    """Count only tests that actually ran, preserving the selected test names."""
    if not path.is_file():
        raise ValueError("no CTest JUnit output, check the preset and test registration")
    suite = ET.parse(path).getroot()
    tests = suite.findall("testcase")
    if suite.tag != "testsuite" or int(suite.get("tests", "-1")) != len(tests):
        raise ValueError("inconsistent CTest JUnit suite")
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    cases = []
    for test in tests:
        state = test.get("status")
        if not test.get("name", "").strip():
            raise ValueError("missing CTest case name")
        if test.find("failure") is not None or test.find("error") is not None or state == "fail":
            outcome = "failed"
        elif test.find("skipped") is not None or state in {"notrun", "disabled", "skipped"}:
            outcome = "skipped"
        elif state == "run":
            outcome = "passed"
        else:
            raise ValueError("unknown CTest JUnit status")
        counts[outcome] += 1
        cases.append({"name": test.attrib["name"], "outcome": outcome})
    for label, actual in (("failures", "failed"), ("errors", "failed"),
                          ("disabled", "skipped"), ("skipped", "skipped")):
        if not 0 <= int(suite.get(label, "0")) <= counts[actual]:
            raise ValueError("inconsistent CTest JUnit totals")
    counts["executed"] = counts["passed"] + counts["failed"]
    return counts, cases


def _check_rocky8(report, raw):
    release = platform.freedesktop_os_release()
    if release["ID"] != "rocky" or release["VERSION_ID"].split(".")[0] != "8":
        raise ValueError("the native task requires Rocky Linux 8 inside the image")
    report["metadata"]["os"] = release["PRETTY_NAME"]
    shutil.copyfile(RPM_LIST, raw / "native-rpms.txt")


def execute_preset(args, raw, log, report, result, says):
    _check_rocky8(report, raw)
    meta = report["metadata"]
    if not (WORKSPACE / "CMakePresets.json").is_file():
        raise JobError("PRESETS_MISSING", f"mount a project with CMakePresets.json at /workspace, or put build -- in front to run {args.preset!r} as a command")
    xml = raw / "ctest.xml"
    with tempfile.TemporaryDirectory(prefix="native-") as scratch:
        source = Path(scratch) / "src"
        says.plan("Copy the project", "Configure", "Build", "Test", *(["Read the coverage"] if args.with_coverage else []),
                  *(["Check with cppcheck", "Check with clang-tidy"] if args.with_analysis else []))
        says.begin("Copying the project to a scratch folder.", name="Copy the project")
        stage_project(source)
        build_dir = None
        compilers = {}
        jobs = native_tools.usable_jobs(args.cores or "all")
        steps = [
            # clang-tidy needs compile_commands.json, which CMake writes only when asked.
            ("configure", ["cmake", "--preset", meta["configure_preset"],
                           *(["-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"] if args.with_analysis else [])]),
            ("build", ["cmake", "--build", "--preset", meta["build_preset"]]),
            ("test", ["ctest", "--preset", meta["test_preset"], "--no-tests=error",
                      "--output-on-failure", "--output-junit", str(xml)]),
        ]
        ran = []
        for stage, command in steps:
            report["stage"] = stage
            print(f"--- {stage} ---", file=log, flush=True)
            says.begin(f"Step {len(ran) + 1} of {len(steps)}: {stage} with preset {command[command.index('--preset') + 1]}.",
                       Path(log.name), name=stage.capitalize())
            ran.append(stage)
            code = native_tools.run_step(
                command, cwd=source, stdout=log, stderr=subprocess.STDOUT,
                env={**os.environ, "HOME": scratch}, stdin=subprocess.DEVNULL,
            )
            if stage == "build" and build_dir is not None:
                # What CMake configured can differ from what ran, for example in an external sub-build.
                report["object_compilers"] = result["object_compilers"] = (
                    native_tools.count_object_compilers(build_dir))
            report["exit_code"] = 128 - code if code < 0 else code
            if stage == "test":
                counts, result["cases"] = junit(xml)
                report["tests"] = result["tests"] = counts
                says.came_of(", ".join(f"{counts[outcome]:,} {outcome}" for outcome in ("passed", "failed", "skipped") if counts[outcome]),
                             good=bool(counts["executed"]) and not counts["failed"] and not code
                             and args.expect_tests in (None, counts["executed"]))
                if not counts["executed"]:
                    raise JobError("NO_TESTS_RAN", "no tests executed")
                if counts["failed"]:
                    report.update(status="failure", error_code="TESTS_FAILED", message="CTest reported failed tests")
                    return
                if args.expect_tests and counts["executed"] != args.expect_tests:
                    raise JobError("TEST_COUNT_WRONG", f"expected {args.expect_tests} tests, ran {counts['executed']}")
            if code:
                report.update(status="failure", error_code=ERRORS[stage], message=f"{stage} failed, see logs/native-ci.log")
                if stage == "configure" and "No such preset" in Path(log.name).read_text(encoding="utf-8", errors="replace"):
                    report["message"] = (f"the project has no preset {args.preset!r}. To run a command, put build -- in front of it. "
                                         "The log has CMake's own message: logs/native-ci.log")
                return
            if stage == "configure":
                build_dir = find_ninja_build_dir(source)
                if build_dir is None:
                    raise ValueError("expected a Ninja build directory below the source copy")
                # The number of the project itself comes before SPT's own.
                try:
                    build_jobs = (None if args.cores else preset_jobs(source, meta["build_preset"])) or jobs
                    report["build_jobs"] = result["build_jobs"] = build_jobs
                    steps[1][1].extend(["--parallel", str(build_jobs)])
                except PresetsUnreadable:
                    print("CMake chooses the number of build jobs: it is not known from the presets", file=log, flush=True)
                compilers = native_tools.detect_compilers(build_dir)
                report["compilers"] = result["compilers"] = compilers
                says.came_of(", ".join(dict.fromkeys(
                    f"{'GCC' if found['id'] == 'GNU' else found['id']} {found['version']}" for found in compilers.values())))
                for language, found in compilers.items():
                    print(f"{language} compiler: {found['id']} {found['version']} ({found['path']})",
                          file=log, flush=True)

        if args.with_coverage:
            report["stage"] = "coverage"
            native_tools.require_one_compiler(build_dir or source)
            cov = native_tools.collect_gcov_coverage(build_dir or source, source, raw, log, says)
            report["coverage"] = result["coverage"] = cov
        if args.with_analysis:
            report["stage"] = "analysis"
            summary, findings = native_tools.run_source_analysis(
                source,
                build_dir,
                raw,
                log,
                require_compile_commands=True,
                exclude_dirs=(build_dir,) if build_dir is not None else (),
                gcc_install_dir=native_tools.toolset_install_dir(compilers),
                steps=says,
                timeout=args.analysis_timeout,
                jobs=jobs,
            )
            report["analysis"] = result["analysis"] = summary
            report["completeness"] = result["completeness"] = summary["completeness"]
            result["findings"] = findings
    report.update(status="success", message="build and tests passed" + coverage_gaps(report.get("coverage", {}))
                  + analysis_gaps(report.get("analysis", {})))


def execute_analyze_source(args, raw, log, report, result, says):
    _check_rocky8(report, raw)
    report["stage"] = "analysis"
    # Read the project in place. compile_commands.json names its files by path, and for any other path
    # clang-tidy guesses: it takes the flags of a file with a similar name.
    summary, findings = native_tools.run_source_analysis(
        WORKSPACE,
        None,
        raw,
        log,
        require_compile_commands=not args.allow_missing_compile_commands,
        checks=args.checks,
        steps=says,
        timeout=args.analysis_timeout,
        jobs=native_tools.usable_jobs(args.cores or "all"),
    )
    report["analysis"] = result["analysis"] = summary
    report["completeness"] = result["completeness"] = summary["completeness"]
    result["findings"] = findings
    report.update(status="success", exit_code=0, message="source analysis completed" + analysis_gaps(summary))


def analysis_gaps(summary):
    """Return the end of the message about what the tools did not check."""
    gaps = native_tools.not_in_full(summary)
    return f"; {gaps}" if gaps else ""


def coverage_gaps(cov):
    """Return the end of the message about what the coverage lacks."""
    return "".join(f"; {name.replace('_', ' ')}: {cov[name]}"
                   for name in ("sources_not_found", "folders_not_read", "objects_never_run") if cov.get(name))


def execute_collect_coverage(args, raw, log, report, result, says):
    _check_rocky8(report, raw)
    report["stage"] = "coverage"
    target = WORKSPACE if args.coverage_root is None else (WORKSPACE / args.coverage_root).resolve()
    try:
        target.relative_to(WORKSPACE.resolve())
    except ValueError:
        raise ValueError("--coverage-root must stay inside /workspace") from None
    if not target.is_dir():
        raise ValueError("--coverage-root must be an existing directory")
    cov = native_tools.collect_gcov_coverage(target, WORKSPACE, raw, log, says)
    report["coverage"] = result["coverage"] = cov
    report.update(status="success", exit_code=0, message="coverage collected" + coverage_gaps(cov))


def execute_package_fixture(args, raw, normalized, log, report, result, says):
    _check_rocky8(report, raw)
    report["stage"] = "fixture"
    says.begin(f"Building the fixture {args.name} from the template {args.template}.", name="Build the fixture")
    fixture = native_tools.package_fixture(
        args.template,
        args.name,
        raw,
        normalized,
        log,
        from_workspace=args.from_workspace,
        workspace=WORKSPACE,
        smoke=args.smoke,
    )
    report["fixture"] = result["fixture"] = fixture
    report.update(status="success", exit_code=0, message="fixture packaged")


def execute(args, raw, log, report, result, says):
    """Backward-compatible entry point for preset execution."""
    return execute_preset(args, raw, log, report, result, says)


def summary_text(report):
    """Say in words how the job ended. Everything in it is also in job-report.json."""
    took = f"{report['duration_seconds'] // 60}:{report['duration_seconds'] % 60:02d}"
    lines = ["", f"{report['status'].capitalize()} after {took}: {report['message']}"]
    tests = report.get("tests")
    if tests:
        lines.append(f"  Tests: {tests['passed']:,} passed, {tests['failed']:,} failed, {tests['skipped']:,} skipped")
    cov = report.get("coverage")
    if cov:
        lines.append(f"  Coverage: {cov['lines_hit']:,} of {cov['lines_total']:,} lines ran")
    checked = report.get("analysis")
    if checked:
        tidy = (f": {checked['clang_tidy_diagnostics']:,}" if checked["clang_tidy_files"] else
                " finished no file" if checked["clang_tidy"] in ("timeout", "stopped") else " did not run")
        lines.append(f"  cppcheck: {checked['cppcheck_findings']:,} findings, clang-tidy{tidy}")
        if checked.get("cppcheck_files_without_flags") and checked["compile_commands"] == "present":
            lines.append(f"  Files that cppcheck read without compile flags, and so with less certainty: {checked['cppcheck_files_without_flags']:,}")
        gaps = native_tools.not_in_full(checked)
        if gaps and gaps not in report["message"]:
            lines.append(f"  {gaps}")
        if failed := native_tools.clang_tidy_failed(checked, report["message"]):
            lines.append(f"  {failed}")
    lines.append("  Results: job-report.json and results/native-ci, output of the tools: logs/native-ci.log")
    return "\n".join(lines)


def write_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def run(args, output):
    if os.geteuid() == 0:
        raise ValueError("use a non-root identity")
    job_folder.take(output, reads=job_folder.read_by(args))
    logs = output / "logs"
    args.began = True
    logs.mkdir()
    results = output / "results/native-ci"
    raw = results / "raw"
    normalized = results / "normalized"
    raw.mkdir(parents=True)
    started = time.monotonic()
    mode = getattr(args, "mode", "preset")
    metadata = {"uid": str(os.geteuid()), "gid": str(os.getegid()), "mode": mode}
    if mode == "preset":
        metadata.update({
            "configure_preset": args.preset,
            "build_preset": args.build_preset or args.preset,
            "test_preset": args.test_preset or args.preset,
        })
        if args.revision:
            metadata["declared_revision"] = args.revision
    report = {
        "schema_version": "1.0.0", "tool": "native-ci", "job_id": args.job_id,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": "error", "stage": "prepare", "exit_code": 1,
        "metadata": metadata,
    }
    result = {"schema_version": "1.0.0", "tool": "native-ci", "findings": []}
    with StopSignal() as stop:
        screen = native_screen.Screen(mode, f"Preset {args.preset}" if mode == "preset" else "") if native_screen.wanted() else None
        with (logs / "native-ci.log").open("x", encoding="utf-8") as log, screen or native_tools.Steps() as says:
            try:
                if screen:
                    screen.start(native_screen.host_path("/workspace"))
                if mode == "preset":
                    execute(args, raw, log, report, result, says)
                elif mode == "analyze-source":
                    execute_analyze_source(args, raw, log, report, result, says)
                elif mode == "collect-coverage":
                    execute_collect_coverage(args, raw, log, report, result, says)
                elif mode == "package-fixture":
                    execute_package_fixture(args, raw, normalized, log, report, result, says)
                else:
                    raise ValueError(f"unknown mode: {mode}")
            except native_tools.AnalysisFailedError as error:
                report.update(status="error", error_code=ERRORS["analysis"], message=str(error), analysis=error.summary,
                              completeness=error.summary["completeness"])
                result.update(analysis=error.summary, completeness=error.summary["completeness"], findings=error.findings)
            except (ValueError, OSError, KeyError, ET.ParseError, subprocess.TimeoutExpired, native_tools.Stopped) as error:
                report.update(status="error", error_code=error.code if isinstance(error, JobError) else ERRORS[report["stage"]], message=str(error))
            except Exception as error:  # noqa: BLE001 - a fault in this code must not cost the job its report
                traceback.print_exc(file=log)
                report.update(status="error", error_code="INTERNAL_ERROR", message=f"{type(error).__name__}: {error}")
            stop.working = False
            if stop.received:
                report["exit_code"] = 128 + stop.received
                if report["status"] != "success":
                    report["error_code"] = "STOPPED"
                if "analysis" not in report:
                    report["message"] = f"the job was asked to end in the step {report['stage']}"
            if report["status"] != "success":
                report["exit_code"] = report["exit_code"] or 1
            print(report["message"], file=log)
            if screen:
                screen.progress.stopped = bool(stop.received)
                screen.close(good=report["status"] == "success")
        report["duration_seconds"] = int(time.monotonic() - started)
        result.update(status=report["status"], stage=report["stage"])
        report["gaps"] = job_answers.native_gaps(report)
        write_json(results / "tool-result.json", result)
        write_json(output / "job-report.json", job_answers.of(report))
        listed = subprocess.run(
            [sys.executable, "-I", str(ROOT / "common/emit-artifact-manifest.py"),
             "--artifacts-dir", str(output), "--job-id", args.job_id],
            check=True, stdout=subprocess.PIPE if screen else sys.stderr, stderr=subprocess.PIPE if screen else None,
        )
        if screen:
            native_screen.show(report, result, output, summary_text(report))
            # What the list of files lacks. Without a screen, it was said already.
            with contextlib.suppress(OSError, ValueError):  # Nobody has to read it.
                print(end=listed.stderr.decode("utf-8", "replace"), file=sys.stderr, flush=True)
        elif sys.stdout.isatty():
            says.say(summary_text(report))
        else:
            print(json.dumps(job_answers.of(report)), flush=True)
            says.say(summary_text(report))
        return report["exit_code"]


def zero_is_caller(uid_map):
    """Tell whether uid 0 in this container is the calling user, as in rootless Podman.

    A rootless engine maps the caller's own ID, and only that one, to uid 0: "0 1000 1". Elsewhere uid 0
    is the real root ("0 0 4294967295") or an ID the caller does not own ("0 100000 65536", "0 1 1000").
    """
    for line in uid_map.splitlines():
        inside, outside, count = map(int, line.split())
        if inside == 0:
            return outside != 0 and count == 1
    return False


def mount_id(path):
    """Return the kernel's number for the mount that holds a directory, or None where /proc does not show it."""
    descriptor = os.open(path, os.O_PATH | os.O_DIRECTORY)
    try:
        details = Path(f"/proc/self/fdinfo/{descriptor}").read_text()
    finally:
        os.close(descriptor)
    return next((line for line in details.splitlines() if line.startswith("mnt_id:")), None)


def build_problem(command, directory, euid, uid_map):
    """Say why the project's command must not start, and how to fix it. Return None when it may."""
    if not command or not command[0]:  # An unset variable in quotes gives an empty name.
        return "no command given. Put it after --, for example: build -- ./build.sh"
    if euid == 0 and not zero_is_caller(uid_map):
        return ("running as root. Here uid 0 is not your own ID (/proc/self/uid_map), so the build would leave files "
                'that you do not own. Add --user "$(id -u):$(id -g)", and with Podman also --userns=keep-id')
    if euid != 0 and zero_is_caller(uid_map):
        return (f"your own ID is uid 0 in this rootless container, not {euid}, so the build would leave files that "
                'you do not own. With Podman add --userns=keep-id --user "$(id -u):$(id -g)", otherwise --user 0:0')
    if mount_id(directory) in {mount_id(ROOT)} - {None}:
        return (f"{directory} belongs to the image, so results would be lost. "
                'Mount the project and work in it: -v "$PWD:$PWD" -w "$PWD"')
    if not os.access(directory, os.W_OK | os.X_OK):
        return (f"uid {euid} cannot write to {directory}. Mount the project without :ro "
                'and run as the user who owns it: --user "$(id -u):$(id -g)"')
    if not os.access("/tmp", os.W_OK | os.X_OK):
        return "/tmp is not writable. Add --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m"
    return None


def usable_home(home, euid):
    """Accept a writable directory. /tmp can be shared with the host, so another user's does not count."""
    if not os.path.isabs(home):
        return False
    try:
        os.makedirs(home, mode=0o700, exist_ok=True)
        return os.stat(home).st_uid in (0, euid) and os.access(home, os.W_OK | os.X_OK)
    except OSError:
        return False


def build_environment(euid):
    """Return the caller's environment with a writable HOME and a user name."""
    import pwd  # Not at the top: Windows has no such module, and the unit tests load this file there.

    env = dict(os.environ)
    # Python sets LC_CTYPE for itself when no locale is set. Compilers would then print other quotation marks.
    if not any(entry.startswith(b"LC_CTYPE=") for entry in Path("/proc/self/environ").read_bytes().split(b"\0")):
        env.pop("LC_CTYPE", None)
    if not usable_home(env.get("HOME", ""), euid):
        env["HOME"] = tempfile.mkdtemp(prefix="home-", dir="/tmp")
        print(f"native-ci build: HOME is not a writable directory of uid {euid}, using {env['HOME']}", file=sys.stderr)
    try:
        name = pwd.getpwuid(euid).pw_name
    except KeyError:
        name = f"uid{euid}"
    name = env.get("USER") or env.get("LOGNAME") or name
    env.update(USER=name, LOGNAME=env.get("LOGNAME") or name)
    return env


def run_build(command):
    """Replace this process with the project's command, so that signals and the exit code are its own."""
    euid = os.geteuid()
    try:
        problem = build_problem(command, Path.cwd(), euid, Path("/proc/self/uid_map").read_text())
    except OSError as error:
        problem = f"cannot use the working directory ({error}). Mount the project: -v \"$PWD:$PWD\" -w \"$PWD\""
    if problem:
        print(f"native-ci build: {problem}", file=sys.stderr)
        return BUILD_STOPPED
    env = build_environment(euid)
    # Python ignores these two signals and the command would inherit that: "yes | head" would report an error.
    for number in (signal.SIGPIPE, signal.SIGXFSZ):
        signal.signal(number, signal.SIG_DFL)
    try:
        os.execvpe(command[0], command, env)
    except OSError as error:
        # The same codes as a shell. A script whose #! line names a missing program also counts as not found.
        print(f"native-ci build: cannot run {command[0]!r}: {error.strerror}. Check the name, "
              "the execute permission and the #! line", file=sys.stderr)
        return 127 if isinstance(error, FileNotFoundError) else 126


def main(argv=None):
    tokens = list(sys.argv[1:] if argv is None else argv)
    # Only "build --" selects build mode, because a project can have a preset called "build".
    if tokens[:2] == ["build", "--"]:
        return run_build(tokens[2:])
    args = parse_args(tokens)
    if args.settings_note:
        print(args.settings_note, file=sys.stderr, flush=True)
    os.umask(0o077)
    try:
        return run(args, Path(os.environ.get("ARTIFACTS_DIR", "/artifacts")).resolve())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        native_screen.SCREEN.finish()
        if getattr(error, "stderr", None):
            sys.stderr.write(error.stderr.decode(errors="replace"))
        print(f"native-ci: {error}", file=sys.stderr)
        job_answers.say_refused(error, began=getattr(args, "began", False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
