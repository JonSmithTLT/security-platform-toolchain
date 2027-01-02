"""Entrypoint for Rocky Linux 8 qa-native (IDs 25, 27, 28, 29).

Also supports host-side execution of stdlib-only subcommands (triage-log and
fixtures --mode deduplicate|merge) without requiring a container runtime.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import platform
import runpy
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import command_help  # noqa: E402
import crash_report  # noqa: E402
import engine_options  # noqa: E402
import fuzz_cores  # noqa: E402
import fuzz_package  # noqa: E402
import job_answers  # noqa: E402
import job_folder  # noqa: E402
import qa_tools  # noqa: E402
import replay_command  # noqa: E402
import spt_settings  # noqa: E402

# The SARIF writer that the report conversion job uses too.
SARIF_WRITER = ROOT / "commands/file_jobs/workers/result-normalizers.py"
BUILTIN_NATIVE_EXAMPLES = ROOT / "examples/qa/native"
RPM_LIST = ROOT / "qa-native-rpms.txt"
AFL_VERSION = ROOT / "afl-version.txt"
TARGET_ARG_HELP = (
    "An argument for the target; repeat it for more. @@ in one is the input file, which otherwise goes last. "
    "Write --target-arg=-x for one that starts with a dash"
)
WORKSPACE_HELP = "Where the files named here are, if their names do not begin with / (default: /workspace)"
ARTIFACTS_HELP = "Where the results go. Older ones in it move to earlier/ (default: /artifacts)"
PACKAGE_HELP = (
    "A fuzz package made by spt-fuzz-package on the build side, instead of a target path. Its files are checked "
    "against its manifest before the target runs, with the shared libraries of the package"
)
# How long a job looks for equal inputs at its end. The next job does the rest. docker stop kills a job after a while.
SHARE_SECONDS, SHARE_SECONDS_STOPPED = 60, 5
# The file that a job ends with.
SUMMARIES = {"fuzz": "fuzz-summary.md", "triage-log": "triage.md", "replay": "replay-summary.md", "fixtures": "corpus-summary.md"}


def _os_release() -> str:
    path = Path("/etc/os-release")
    if not path.is_file():
        return f"{platform.system()} {platform.release()}"
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            values[k] = v.strip().strip('"')
    return values.get("PRETTY_NAME") or values.get("NAME") or platform.platform()


HERE = command_help.IN_OUT
STATE = '-v "$PWD/state:/state"'
IN_IMAGE = functools.partial(command_help.in_image, "qa-native")
PROGRAM, FOLDERS = "The program", "Folders and files"
# What the help of each command has beside its options. The project of tests/commands.toml has the files of these calls.
USE: dict[str, dict[str, Any]] = {
    "": {"guide": "docs/images/qa-native.md", "image": True,
         "calls": [(IN_IMAGE("fuzz --package fuzz-package --corpus seeds --state-dir /state", HERE, STATE, watch=True, makes="results state"),
                    "Fuzz a program that spt-fuzz-package packed, and watch it. Ctrl+C ends it"),
                   (IN_IMAGE("replay --package fuzz-package --cases crashes", HERE), "Run inputs that crash it again")],
         "epilog": "On the machine itself, `spt run fuzz` builds the program, starts this image and keeps the results. This is for what it has no option for.",
         "then": "Each command has its own help, such as: fuzz --help, after the image's name."},
    "doctor": {"guide": "docs/images/qa-native.md", "calls": [(IN_IMAGE("doctor", makes=""), "Which fuzzers and tools are in the image, and whether each answers")],
               "then": "fuzz takes one of the engines that it names."},
    "fuzz": {"guide": "docs/tasks/qa-rocky8.md",
             "description": "Run a program with odd inputs, and keep every input that breaks it. It goes on until Ctrl+C or the end that you set.",
             "calls": [(IN_IMAGE("fuzz --package fuzz-package --corpus seeds --state-dir /state", HERE, STATE, watch=True, makes="results state"),
                        "With the dashboard, until Ctrl+C. -it gives it the terminal"),
                       (IN_IMAGE("fuzz --package fuzz-package --state-dir /state --resume --timeout 10m", HERE, STATE, makes="results state"),
                        "Go on with it for ten minutes, from a script"),
                       (IN_IMAGE("fuzz --build-source harness.c --allow-default-seed --timeout 1m", HERE), "Try one source file that has LLVMFuzzerTestOneInput, without a build")],
             "parts": {PROGRAM: ["--package", "--target", "--build-source", "--target-arg", "--engine"],
                       "What it starts with": ["--corpus", "--from-campaign", "--allow-default-seed", "--dictionary"],
                       "How long, and how fast": ["--timeout", "--cores", "--input-timeout", "--max-runs", "--stop-at-crash"],
                       "To go on later": ["--state-dir", "--resume"],
                       "Limits, and options of the fuzzer itself": ["--max-allocation-mb", "--engine-arg", "--engine-env"],
                       FOLDERS: ["--workspace", "--artifacts-dir", "--heartbeat-file", "--heartbeat-interval", "--settings"]},
             "meant": {"--time": "--timeout", "--duration": "--timeout", "--seeds": "--corpus", "--input": "--corpus", "--jobs": "--cores", "-j": "--cores", "--state": "--state-dir",
                       "--output": "--artifacts-dir", "--dict": "--dictionary", "--binary": "--target", "--program": "--target"},
             "then": "The job ends with the command that runs its crashes again. results/fuzzing/reports in the output folder has the summary."},
    "replay": {"guide": "docs/tasks/qa-rocky8.md",
               "description": "Run saved inputs again, one by one, and say for each what the program did. Exit code 1 means that one still breaks it.",
               "calls": [(IN_IMAGE("replay --package fuzz-package --cases crashes", HERE), "All inputs in the folder crashes"),
                         (IN_IMAGE("replay --target reader --cases crashes --valgrind", HERE), "A program without a sanitizer, under Valgrind")],
               "parts": {PROGRAM: ["--package", "--target", "--target-arg"], "The inputs": ["--cases", "--timeout", "--slow-after", "--max-timeouts"],
                         "How it looks for errors": ["--valgrind", "--keep-going", "--max-allocation-mb", "--max-output-mb"],
                         "To check a repair": ["--baseline", "--control", "--change"], FOLDERS: ["--workspace", "--artifacts-dir", "--settings"]},
               "meant": {"--binary": "--target", "--program": "--target", "--input": "--cases", "--crashes": "--cases", "--corpus": "--cases"},
               "then": "results/replay-runner/reports in the output folder says which bugs are left. --baseline compares with an earlier replay."},
    "triage-log": {"guide": "docs/tasks/qa-rocky8.md",
                   "calls": [(IN_IMAGE("triage-log --log crash.log", HERE), "What kind of error the log shows, and where"),
                             (IN_IMAGE("triage-log --log crash.log --binary reader-asan --input crashes/one", HERE), "And run the input again, to see whether it still happens")],
                   "parts": {"The log": ["--log"], "To run it again": ["--input", "--binary", "--package", "--target-arg", "--repro-timeout", "--require-repro", "--no-gdb", "--max-allocation-mb"],
                             FOLDERS: ["--campaign", "--workspace", "--artifacts-dir", "--settings"]},
                   "then": "commands/finding_report.py build makes a report of it that you can paste into a ticket."},
    "fixtures": {"guide": "docs/tasks/qa-rocky8.md", "description": "Make a collection of inputs smaller, or join several. The inputs themselves are only read.",
                 "calls": [(IN_IMAGE("fixtures --mode deduplicate --input seeds", HERE), "One file for each different content"),
                           (IN_IMAGE("fixtures --mode merge --input seeds --input crashes", HERE), "Two folders as one"),
                           (IN_IMAGE("fixtures --mode minimise --input seeds --package fuzz-package", HERE), "Only those that reach something new in the program")],
                 "parts": {"What to do": ["--mode", "--input"], "For minimise": ["--package", "--target", "--target-arg", "--timeout"],
                           FOLDERS: ["--workspace", "--artifacts-dir", "--settings"]},
                 "then": "Give the new folder to fuzz --corpus."},
}


def _parser() -> tuple[argparse.ArgumentParser, dict[str, spt_settings.Section]]:
    """The parser, and the settings of each command that spt.toml can have too."""
    parser = job_answers.Parser(
        prog="qa_native.py",
        description="Fuzz a C or C++ program with AFL++ or libFuzzer, and run again what broke it.",
        allow_abbrev=False,
        **USE[""],
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    doc = subparsers.add_parser("doctor", help="Say which fuzzers and tools are here, and whether they work", **USE["doctor"])
    doc.add_argument("--artifacts-dir", type=Path, default=None, help=ARTIFACTS_HELP)

    fuzz = subparsers.add_parser("fuzz", help="Run a program with odd inputs until it breaks", **USE["fuzz"])
    fuzz.add_argument("--engine", help="Fuzz engine: afl or libfuzzer (default: the one that the program or the package was built for)")
    fuzz.add_argument("--target", type=Path, default=None, help="The program, if it is not packed")
    fuzz.add_argument("--package", type=Path, default=None, metavar="DIR", help=PACKAGE_HELP)
    fuzz.add_argument(
        "--target-arg", dest="target_args", action="append", default=[], metavar="ARG", help=TARGET_ARG_HELP,
    )
    fuzz.add_argument("--build-source", type=Path, default=None, help="One C or C++ file to compile here for libFuzzer, in place of a program")
    fuzz.add_argument("--corpus", type=Path, default=None, help="Folder with small valid inputs to start with. It is only read")
    fuzz.add_argument(
        "--from-campaign", type=Path, default=None, metavar="STATE_DIR",
        help="State directory of an earlier campaign, of another build. Its inputs that this target survives become seeds",
    )
    fuzz.add_argument("--allow-default-seed", action="store_true", help="Start with an input of SPT's own if there is none")
    fuzz.add_argument("--timeout", type=spt_settings.seconds, default=qa_tools.NO_LIMIT, metavar="TIME",
                      help="End the campaign after this time (default 0: it runs until you stop it)")
    fuzz.add_argument(
        "--cores", type=spt_settings.cores, default="half", metavar="N",
        help="CPU cores to fuzz on, with one process on each: a number, all, or half of the machine (default: "
             "%(default)s). If the container has a CPU limit, half is all that it may use. Never more than fit in memory",
    )
    fuzz.add_argument(
        "--dictionary", dest="dictionaries", type=Path, action="append", default=[], metavar="FILE",
        help="Words of the input format, in the dictionary format that AFL++ and libFuzzer share. Can be given several times",
    )
    fuzz.add_argument(
        "--input-timeout", type=spt_settings.exact_seconds, default=0.0, metavar="TIME",
        help="How long the target may take for one input, such as 0.2 (default 0: the engine's own limit, with AFL++ up to "
             "a second, as the seeds need, and with libFuzzer 20 minutes). libFuzzer rounds up to whole seconds",
    )
    fuzz.add_argument("--stop-at-crash", action="store_true", help="End the campaign with the first crash. With libFuzzer also with the first hang")
    fuzz.add_argument(
        "--engine-arg", dest="engine_args", action="append", default=[], metavar="ARG",
        help="One more argument for afl-fuzz or libFuzzer, such as --engine-arg=-max_len=512. Repeat it for each",
    )
    fuzz.add_argument(
        "--engine-env", action="append", default=[], metavar="AFL_NAME=VALUE", help="One more AFL_ variable for AFL++. Repeat it for each",
    )
    fuzz.add_argument("--max-runs", type=int, default=None, help="End the campaign after this many runs (default: no such end)")
    fuzz.add_argument("--state-dir", type=Path, default=None, help="Folder that keeps the campaign, so that it can go on later (default: none, and it cannot)")
    fuzz.add_argument("--resume", action="store_true", help="Go on with the campaign in --state-dir")
    fuzz.add_argument("--heartbeat-file", type=Path, default=None, help="Also write the progress as JSON lines into this file (default: only heartbeat.json in the output folder)")
    fuzz.add_argument("--heartbeat-interval", type=spt_settings.exact_seconds, default=5.0, metavar="TIME",
                      help="How often the progress files are written (default 5s)")
    fuzz.add_argument("--workspace", type=Path, default=None, help=WORKSPACE_HELP)
    fuzz.add_argument("--artifacts-dir", type=Path, default=None, help=ARTIFACTS_HELP)

    triage = subparsers.add_parser("triage-log", help="Say what a saved crash log shows", **USE["triage-log"])
    triage.add_argument("--log", type=Path, required=True, help="The log of a sanitizer or of Valgrind")
    program = triage.add_mutually_exclusive_group()
    program.add_argument("--binary", type=Path, default=None, help="The program, to run the input again")
    program.add_argument("--package", type=Path, default=None, metavar="DIR", help=PACKAGE_HELP)
    triage.add_argument(
        "--target-arg", dest="target_args", action="append", default=[], metavar="ARG", help=TARGET_ARG_HELP,
    )
    triage.add_argument("--input", dest="crash_input", type=Path, default=None, help="The input that crashed it")
    triage.add_argument(
        "--campaign", type=Path, default=None, help="Output directory of the fuzz job that found --input, to name it"
    )
    triage.add_argument("--repro-timeout", type=spt_settings.seconds, default=15, metavar="TIME",
                        help="How long the input may take when it runs again (default 15s)")
    triage.add_argument("--require-repro", action="store_true", help="Fail if the crash does not happen again")
    triage.add_argument("--no-gdb", action="store_true", help="Do not run a reproduced crash again under gdb")
    triage.add_argument("--workspace", type=Path, default=None, help=WORKSPACE_HELP)
    triage.add_argument("--artifacts-dir", type=Path, default=None, help=ARTIFACTS_HELP)

    replay = subparsers.add_parser("replay", help="Run saved inputs again, and say what each does", **USE["replay"])
    program = replay.add_mutually_exclusive_group(required=True)
    program.add_argument("--target", type=Path, default=None, help="The program, if it is not packed")
    program.add_argument("--package", type=Path, default=None, metavar="DIR", help=PACKAGE_HELP)
    replay.add_argument(
        "--target-arg", dest="target_args", action="append", default=[], metavar="ARG", help=TARGET_ARG_HELP,
    )
    replay.add_argument("--cases", type=Path, required=True, help="The folder with the inputs")
    replay.add_argument("--timeout", type=spt_settings.seconds, default=15, metavar="TIME",
                        help="How long each input may take, such as 90s or 5m (default 15s)")
    replay.add_argument("--slow-after", type=spt_settings.exact_seconds, default=0.0, metavar="TIME",
                        help="How long the fuzzer allowed for one input, such as 1. An input that ends later counts as too slow, unless its name begins "
                             "with crash- (default: only --timeout counts)")
    replay.add_argument("--max-output-mb", type=int, default=qa_tools.DEFAULT_MAX_OUTPUT_MB, metavar="MB",
                        help="How much of what the target prints for one input is kept, for each of its two outputs: the start and the end "
                             f"(default: %(default)s, at least {qa_tools.LEAST_OUTPUT_MB}). 0 keeps everything")
    replay.add_argument("--max-timeouts", type=int, default=0, metavar="N",
                        help="End the job after N inputs that did not finish in time, because each takes the whole --timeout. 0 tries all (default)")
    replay.add_argument("--valgrind", action="store_true", help="Run each case under Valgrind")
    replay.add_argument(
        "--keep-going", action="store_true",
        help="Go on after an error of AddressSanitizer, to see what comes after it. Needs a target built with -fsanitize-recover=address",
    )
    replay.add_argument(
        "--baseline", type=Path, default=None,
        help="crashes.json, crash-triage.json or replay-result.json of an earlier job, to compare each crash with. "
             "Says which bugs of it no longer crash, for example after a fix",
    )
    replay.add_argument(
        "--control", type=Path, default=None, metavar="FILE",
        help="A good input, on which the target must end with exit code 0. Shows that a fix does not only refuse every file",
    )
    replay.add_argument(
        "--change", type=Path, default=None, metavar="DIFF",
        help="The change as a diff, such as from git diff. Says whether the changed lines ran with inputs of each bug of the baseline",
    )
    replay.add_argument("--workspace", type=Path, default=None, help=WORKSPACE_HELP)
    replay.add_argument("--artifacts-dir", type=Path, default=None, help=ARTIFACTS_HELP)

    fix = subparsers.add_parser("fixtures", help="Make a collection of inputs smaller, or join several", **USE["fixtures"])
    fix.add_argument("--mode", choices=["deduplicate", "merge", "minimise"], required=True,
                     help="deduplicate: one file for each content. merge: several folders as one. minimise: only inputs that reach something new")
    fix.add_argument("--input", dest="inputs", type=Path, action="append", required=True, help="A folder of inputs. Repeat it for more")
    program = fix.add_mutually_exclusive_group()
    program.add_argument("--target", type=Path, default=None, help="The program, if it is not packed. minimise needs one of the two")
    program.add_argument("--package", type=Path, default=None, metavar="DIR", help=PACKAGE_HELP)
    fix.add_argument(
        "--target-arg", dest="target_args", action="append", default=[], metavar="ARG", help=TARGET_ARG_HELP,
    )
    fix.add_argument("--timeout", type=spt_settings.seconds, default=qa_tools.NO_LIMIT, metavar="TIME",
                     help="End minimise after this time (default 0: it runs to its end)")
    fix.add_argument("--workspace", type=Path, default=None, help=WORKSPACE_HELP)
    fix.add_argument("--artifacts-dir", type=Path, default=None, help=ARTIFACTS_HELP)

    for command in (fuzz, triage, replay):
        command.add_argument(
            "--max-allocation-mb", type=int, default=qa_tools.DEFAULT_MAX_ALLOCATION_MB, metavar="MB",
            help="A target with AddressSanitizer that asks for more memory than this at once ends there, and that is "
                 "reported (default: %(default)s). 0 is no limit",
        )
    for command in (fuzz, triage, replay, fix):
        spt_settings.add_option(command)
    return parser, {
        "fuzz": spt_settings.Section("fuzz", fuzz, ("timeout", "cores", "max-runs", "input-timeout", "stop-at-crash", "max-allocation-mb", "heartbeat-interval"),
                                     {"max-runs": "1000000"}),
        "replay": spt_settings.Section("replay", replay, ("timeout", "max-allocation-mb", "max-output-mb")),
        "triage-log": spt_settings.Section("triage-log", triage, ("repro-timeout", "max-allocation-mb")),
        "fixtures": spt_settings.Section("fixtures", fix, ("timeout",)),
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser, sections = _parser()
    args = spt_settings.parse(parser, argv, sections, folder=_workspace)
    args.job_id = job_folder.job_id()
    return args


def _resolve_input_path(path: Path | None, workspace: Path) -> Path | None:
    if path is None:
        return None
    if path.is_absolute():
        return path
    return workspace / path


def _engine_of(args: argparse.Namespace, workspace: Path) -> str:
    """The engine that a program was built for, when nobody names one. A source file is built for libFuzzer."""
    program = None
    if args.package is not None:
        program = _open_package(_resolve_input_path(args.package, workspace))[0].target
    elif args.target is not None:
        program = _resolve_input_path(args.target, workspace)
        if not program.is_file():
            raise qa_tools.QAToolError("TARGET_MISSING", f"Fuzz target not found: {program}")
    try:
        engine = fuzz_package.describe(program)["instrumentation"] if program else "libfuzzer"
    except (OSError, ValueError, IndexError, struct.error, fuzz_package.PackageError):
        engine = "none"
    if engine == "none":
        raise qa_tools.QAToolError("PACKAGE_NOT_INSTRUMENTED" if args.package is not None else "ENGINE_UNKNOWN", f"{program} was not built for a fuzzer that SPT knows, so "
                                   "it can be replayed and not fuzzed. For AFL++, compile and link it with afl-gcc-fast or afl-g++-fast. To fuzz it all "
                                   "the same, name the --engine")
    print(f"Fuzzing with {'AFL++' if engine == 'afl' else 'libFuzzer'}, which {'this file is built for' if program is None else 'the program was built for'}.", file=sys.stderr)
    return engine


def _open_package(path: Path, *, engine: str | None = None) -> tuple[fuzz_package.Package, dict[str, Any]]:
    """Check a fuzz package. Return it with what the job's results record of it.

    engine names the engine that will fuzz the target, and so what must be compiled into it.
    """
    try:
        package = fuzz_package.verify(path)
    except fuzz_package.PackageError as exc:
        raise qa_tools.QAToolError(exc.code, str(exc)) from exc
    manifest = package.manifest
    if engine is not None and manifest["instrumentation"] != engine:
        raise qa_tools.QAToolError(
            "PACKAGE_NOT_INSTRUMENTED",
            f"The target of this package is built for {manifest['instrumentation']!r}, not for {engine!r}. For AFL++, "
            "compile and link it with afl-gcc-fast or afl-g++-fast",
        )
    own = fuzz_package.AFL_COMMIT.read_text(encoding="ascii").strip() if fuzz_package.AFL_COMMIT.is_file() else ""
    if engine == "afl" and own and manifest["afl_commit"] != own:
        raise qa_tools.QAToolError(
            "PACKAGE_AFL_MISMATCH",
            f"The target was compiled with AFL++ {manifest['afl_commit'] or 'of an unknown version'}, and this image "
            f"has {own}. Use a build image and a qa-native image of the same SPT release",
        )
    record = {
        "manifest_sha256": package.manifest_sha256,
        **{key: manifest[key] for key in ("instrumentation", "compilers", "flags", "sanitizers", "afl_commit")},
    }
    return package, record


def _doctor_info() -> dict[str, Any]:
    engines = {
        name: {
            "status": spec.status,
            "compiler": spec.compiler,
            "instrumentation": spec.instrumentation,
            "detail": spec.detail,
        }
        for name, spec in qa_tools.ENGINE_REGISTRY.items()
    }
    tools = {
        tool: shutil.which(tool) or ""
        for tool in (
            "clang", "gcc", "afl-fuzz", "afl-clang-fast", "afl-gcc-fast", "afl-g++-fast", "afl-cmin", "valgrind", "strace"
        )
    }
    # The gdb that triage-log runs, which need not be on PATH.
    tools["gdb"] = qa_tools.find_gdb()
    afl_ver = AFL_VERSION.read_text(encoding="utf-8", errors="replace").strip() if AFL_VERSION.is_file() else ""
    rpm_count = (
        len(RPM_LIST.read_text(encoding="utf-8", errors="replace").splitlines()) if RPM_LIST.is_file() else 0
    )
    return {
        "os": _os_release(),
        "python": platform.python_version(),
        "uid": os.geteuid() if hasattr(os, "geteuid") else -1,
        "gid": os.getegid() if hasattr(os, "getegid") else -1,
        "engines": engines,
        "tools": tools,
        "afl_version": afl_ver,
        "gdb_version": qa_tools.gdb_version(tools["gdb"]),
        "rpm_count": rpm_count,
        "builtin_examples": BUILTIN_NATIVE_EXAMPLES.is_dir(),
        "lifecycle": {
            "graceful_sigterm": True,
            "state_resume": True,
            "heartbeat_jsonl": True,
        },
    }


def _sarif_writer() -> dict[str, Any]:
    """The shared result writer: tool_result_to_sarif and summarize."""
    if not SARIF_WRITER.is_file():
        raise qa_tools.QAToolError("SARIF_WRITER_MISSING", f"The SARIF writer is not installed: {SARIF_WRITER}")
    return runpy.run_path(str(SARIF_WRITER))


def _add_findings(tool_result: dict[str, Any], findings: list[dict[str, Any]], writer: dict[str, Any]) -> None:
    tool_result["findings"] = crash_report.job_findings(findings)
    tool_result["summary"] = writer["summarize"](tool_result["findings"])


def _workspace(args: argparse.Namespace) -> Path:
    return args.workspace if args.workspace is not None else Path(os.environ.get("WORKSPACE", "/workspace"))


def _share_inputs(out: Path, cancelled: threading.Event) -> None:
    """The job has written its results by now. Nothing here may cost it its summary or its exit code."""
    try:
        if len(fuzz_cores.folders(out)) < 2:
            return
        qa_tools.say("Looking for inputs that several processes have, to store them once in the state directory.")
        stopped = cancelled.is_set()
        end = time.monotonic() + (SHARE_SECONDS_STOPPED if stopped else SHARE_SECONDS)
        freed = fuzz_cores.share_inputs(out, lambda: time.monotonic() > end or cancelled.is_set() != stopped)
        if freed >= 1_000_000:
            qa_tools.say(f"The inputs in the state directory are {freed / 1e6:,.0f} MB smaller now.")
    except Exception as exc:  # noqa: BLE001 - the copies stay, and that is all
        qa_tools.say(f"The state directory keeps its copies: {type(exc).__name__}: {exc}")


def _run_job(args: argparse.Namespace) -> int:
    artifacts_dir = (
        args.artifacts_dir if args.artifacts_dir is not None else Path(os.environ.get("ARTIFACTS_DIR", "/artifacts"))
    ).resolve()
    workspace = _workspace(args).resolve()

    job_folder.take(artifacts_dir, qa_tools.say, own=(getattr(args, "heartbeat_file", None), getattr(args, "state_dir", None)),
                    reads=[_resolve_input_path(path, workspace) for path in job_folder.read_by(args)])
    qa_tools.need_writable(artifacts_dir, getattr(args, "state_dir", None))
    logs_dir = artifacts_dir / "logs"
    logs_dir.mkdir(parents=True)
    tool_name = {
        "fuzz": "fuzzing",
        "triage-log": "crash-triage",
        "replay": "replay-runner",
        "fixtures": "corpus-tools",
    }[args.command]
    results_dir = artifacts_dir / "results" / tool_name
    raw_dir = results_dir / "raw"
    evidence_dir = results_dir / "evidence"
    normalized_dir = results_dir / "normalized"
    report_dir = results_dir / "reports"
    args.began = True
    raw_dir.mkdir(parents=True)
    normalized_dir.mkdir(parents=True)
    report_dir.mkdir(parents=True)

    started = time.monotonic()
    report: dict[str, Any] = {
        "schema_version": qa_tools.SCHEMA_VERSION,
        "tool": tool_name,
        "job_id": args.job_id,
        "timestamp": qa_tools.utc_now(),
        "status": "error",
        "stage": args.command,
        "exit_code": 1,
        "metadata": {
            "os": _os_release(),
            "uid": str(os.geteuid() if hasattr(os, "geteuid") else -1),
            "gid": str(os.getegid() if hasattr(os, "getegid") else -1),
            "command": args.command,
        },
    }
    tool_result: dict[str, Any] = {
        "schema_version": qa_tools.SCHEMA_VERSION,
        "tool": tool_name,
        "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "findings": [],
    }
    findings: list[dict[str, Any]] = []
    log_path = logs_dir / f"{tool_name}.log"
    latest_file = artifacts_dir / qa_tools.HEARTBEAT_NAME
    ending = qa_tools.Ending()
    heartbeat = qa_tools.HeartbeatWriter(None, {"job_id": args.job_id, "tool": tool_name}, latest=latest_file, ending=ending)
    heartbeat.emit(state="starting", elapsed_seconds=0.0)
    progress = (qa_tools.campaign_progress() if args.command == "fuzz" else
                qa_tools.replay_progress() if args.command == "replay" else qa_tools.Progress())
    cancel_event = threading.Event()
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _on_signal(_signum: int, _frame: Any) -> None:
        first = not cancel_event.is_set()
        cancel_event.set()
        if first:
            qa_tools.say_stopping()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    try:
        with log_path.open("x", encoding="utf-8") as log_stream:
            try:
                writer = _sarif_writer() if args.command != "fixtures" else None
                package = None
                if args.command == "fuzz" and args.engine is None:
                    args.engine = _engine_of(args, workspace)
                if args.package is not None:
                    engine = qa_tools.get_engine_spec(args.engine).name if args.command == "fuzz" else None
                    if args.command == "fixtures" and args.mode == "minimise":
                        engine = "afl"
                    package, report["package"] = _open_package(
                        _resolve_input_path(args.package, workspace), engine=engine
                    )
                library_dir = package.library_dir if package is not None else None
                if args.command == "fuzz":
                    if package is not None and args.target is not None:
                        raise qa_tools.QAToolError("BAD_ARGS", "Specify --package or --target, not both")
                    target = package.target if package is not None else _resolve_input_path(args.target, workspace)
                    build_src = _resolve_input_path(args.build_source, workspace)
                    corpus = _resolve_input_path(args.corpus, workspace)

                    options = engine_options.EngineOptions(
                        [_resolve_input_path(item, workspace) for item in args.dictionaries],
                        args.input_timeout, args.engine_args, args.engine_env)

                    def _replay_lines(ran: Path, ran_args: Sequence[str], hangs: bool) -> list[str]:
                        return replay_command.lines(
                            hangs=hangs,
                            slow_after=options.allowed_seconds if options.input_seconds or options.engine == "afl" else None,   # libFuzzer's own are 20 minutes
                            job_id=args.job_id, artifacts=artifacts_dir, target=ran, target_args=ran_args,
                            package=_resolve_input_path(args.package, workspace),
                            max_allocation_mb=args.max_allocation_mb
                            if args.max_allocation_mb != qa_tools.DEFAULT_MAX_ALLOCATION_MB else None,
                            timeout=args.settings_values.get("replay", {}).get("timeout"),
                        )

                    campaign, status = qa_tools.run_fuzz_native(
                        args.engine,
                        target_path=target,
                        build_source=build_src,
                        corpus_dir=corpus,
                        allow_default_seed=args.allow_default_seed,
                        timeout_seconds=args.timeout,
                        max_runs=args.max_runs,
                        raw_dir=raw_dir,
                        evidence_dir=evidence_dir,
                        normalized_dir=normalized_dir,
                        report_dir=report_dir,
                        log_stream=log_stream,
                        state_dir=args.state_dir,
                        resume=args.resume,
                        cancel_event=cancel_event,
                        heartbeat_file=args.heartbeat_file,
                        heartbeat_interval=args.heartbeat_interval,
                        job_id=args.job_id,
                        findings=findings,
                        target_args=args.target_args,
                        from_campaign=_resolve_input_path(args.from_campaign, workspace),
                        library_dir=library_dir,
                        package=report.get("package"),
                        max_allocation_mb=args.max_allocation_mb,
                        progress=progress,
                        latest_file=latest_file,
                        ending=ending,
                        replay_lines=_replay_lines,
                        cores=args.cores,
                        stop_at_crash=args.stop_at_crash,
                        options=options,
                        variants=package.variants if package is not None else {},
                    )
                    report["metadata"]["engine"] = campaign["engine"]
                    report["campaign"] = campaign
                    report["cancelled"] = bool(campaign.get("cancelled", False))
                    report["stop_reason"] = campaign["stop_reason"]
                    tool_result["target"] = campaign["target"]
                    report["status"] = status
                    report["exit_code"] = 0 if status == "success" else 1
                    report["message"] = f"fuzzing {campaign['engine']} {campaign['stop_reason']}"
                    if campaign["stop_reason"] in ("timeout", "nothing_to_fuzz") and not campaign.get("fuzzed", True):
                        report["message"] = "AFL++ did not fuzz"  # the gaps say why
                    report["gaps"] = job_answers.fuzzing_gaps(campaign)
                    if status == "error":
                        report["error_code"] = job_answers.fuzzer_failed(campaign["stop_reason"])
                    if campaign["runtime_error_count"]:
                        at_least = "at least " if campaign["runtime_error_count_is_minimum"] else ""
                        report["message"] += f"; runtime errors that did not stop it: {at_least}{campaign['runtime_error_count']}"
                elif args.command == "triage-log":
                    log_in = _resolve_input_path(args.log, workspace)
                    assert log_in is not None
                    binary = package.target if package is not None else _resolve_input_path(args.binary, workspace)
                    crash_in = _resolve_input_path(args.crash_input, workspace)
                    qa_tools.say(f"Reading {log_in.name}" + (
                        f", and running the input again for at most {qa_tools.clock_text(args.repro_timeout)}"
                        + ("" if args.no_gdb else ", then once more in gdb") + "." if binary is not None and crash_in is not None else "."))
                    with heartbeat.alive():
                        triage, status = qa_tools.triage_crash_log(
                            log_in,
                            binary_path=binary,
                            crash_input_path=crash_in,
                            target_args=args.target_args,
                            library_dir=library_dir,
                            max_allocation_mb=args.max_allocation_mb,
                            campaign_dir=_resolve_input_path(args.campaign, workspace),
                            job_id=args.job_id,
                            repro_timeout=args.repro_timeout,
                            require_repro=args.require_repro,
                            gdb_backtrace=not args.no_gdb,
                            cancel_event=cancel_event,
                            raw_dir=raw_dir,
                            normalized_dir=normalized_dir,
                            report_dir=report_dir,
                            log_stream=log_stream,
                            findings=findings,
                        )
                    report["triage"] = triage
                    tool_result["target"] = log_in.name
                    report["status"] = status
                    report["exit_code"] = 0 if status == "success" else 1
                    report["message"] = f"triage {triage['parse_status']} ({triage['reproduction']['status']})"
                    report["gaps"] = job_answers.triage_gaps(triage)
                    if status != "success":
                        report["error_code"] = "LOG_MALFORMED" if triage["parse_status"] == "malformed" else "CRASH_NOT_REPRODUCED"
                elif args.command == "replay":
                    target = package.target if package is not None else _resolve_input_path(args.target, workspace)
                    cases = _resolve_input_path(args.cases, workspace)
                    assert target is not None and cases is not None
                    replay_res, status = qa_tools.replay_cases(
                        target,
                        cases,
                        timeout_seconds=args.timeout,
                        use_valgrind=args.valgrind,
                        keep_going=args.keep_going,
                        baseline_path=_resolve_input_path(args.baseline, workspace),
                        control_path=_resolve_input_path(args.control, workspace),
                        change_path=_resolve_input_path(args.change, workspace),
                        target_args=args.target_args,
                        library_dir=library_dir,
                        raw_dir=raw_dir,
                        evidence_dir=evidence_dir,
                        normalized_dir=normalized_dir,
                        report_dir=report_dir,
                        log_stream=log_stream,
                        findings=findings,
                        max_allocation_mb=args.max_allocation_mb,
                        max_output_mb=args.max_output_mb,
                        max_timeouts=args.max_timeouts,
                        slow_after=args.slow_after,
                        cancel_event=cancel_event,
                        progress=progress,
                        heartbeat=heartbeat,
                    )
                    report["replay"] = {
                        k: replay_res.get(k)
                        for k in ("status", "case_count", "not_reproduced_count", "reproduced_count", "timeout_count",
                                  "environment_error_count", "not_run_count", "output_cut_count", "baseline", "comparison_counts",
                                  "fix_check", "past_first_error")
                    }
                    report["gaps"] = job_answers.replay_gaps(replay_res)
                    tool_result["target"] = target.name
                    report["status"] = status
                    if status == "success":
                        report["exit_code"] = 0
                    elif status == "failure":
                        report["exit_code"] = 1
                        report["failure_means"] = (
                            "an input still crashes the target" if replay_res["reproduced_count"]
                            else "the job was stopped before it was known whether the changed lines ran"
                            if replay_res.get("cancelled") and not replay_res["not_run_count"] and not replay_res["environment_error_count"]
                            else "not every input ran to its end in time"
                        )
                    else:
                        report["exit_code"] = 2
                        report["error_code"] = ("STOPPED" if replay_res["not_run_count"] and replay_res.get("cancelled")
                                                else "NO_INPUT_RAN" if replay_res["case_count"] else "NO_INPUTS")
                    report["cancelled"] = replay_res.get("cancelled", False)
                    report["message"] = {
                        "STOPPED": "The replay was asked to end before an input had run to its end",
                        "NO_INPUTS": "There is no input to replay in --cases",
                        "NO_INPUT_RAN": "None of the inputs ran to its end in time",
                    }.get(report.get("error_code"), f"replay {replay_res['status']}")
                    if replay_res.get("baseline"):
                        compared = ", ".join(f"{n} {name}" for name, n in replay_res["comparison_counts"].items() if n)
                        report["message"] += f"; against the baseline: {compared}. {qa_tools.fix_answer(replay_res['fix_check'])}"
                elif args.command == "fixtures":
                    inputs = [_resolve_input_path(p, workspace) for p in args.inputs]
                    input_dirs = [p for p in inputs if p is not None]
                    target = package.target if package is not None else _resolve_input_path(args.target, workspace)
                    with heartbeat.alive():
                        summary, status = qa_tools.manage_fixtures(
                            args.mode,
                            input_dirs,
                            results_dir / "corpus-out",
                            target_path=target,
                            target_args=args.target_args,
                            library_dir=library_dir,
                            timeout_seconds=args.timeout,
                            raw_dir=raw_dir,
                            normalized_dir=normalized_dir,
                            report_dir=report_dir,
                            log_stream=log_stream,
                            progress=progress,
                            cancel_event=cancel_event,
                        )
                    report["fixtures"] = {
                        k: summary[k]
                        for k in ("mode", "input_file_count", "output_file_count", "unique_hashes", "duplicate_count", "inputs_immutable")
                    }
                    tool_result["target"] = args.mode
                    report["status"] = status
                    report["exit_code"] = 0 if status == "success" else 1
                    report["message"] = f"fixtures {args.mode} completed"
                if writer is not None:
                    _add_findings(tool_result, findings, writer)
                    # An empty SARIF file says that nothing is wrong. A crash log without a finding was not understood, and
                    # a replay that was stopped did not run every input.
                    unclear = args.command == "triage-log" or (args.command == "replay" and report["cancelled"])
                    if report["status"] != "error" and (findings or not unclear):
                        qa_tools.write_json_atomic(
                            normalized_dir / f"{tool_name}.sarif", writer["tool_result_to_sarif"](tool_result)
                        )
            except qa_tools.UnsupportedEngineError as exc:
                report.update(status="error", exit_code=2, error_code=exc.code, message=str(exc))
            except qa_tools.QAToolError as exc:
                report.update(status="error", exit_code=1, error_code=exc.code, message=str(exc))
                if exc.code == "CANCELLED":
                    report["cancelled"] = True
                if findings:
                    # For example every input of an earlier campaign crashes the new build. A fault in this must not
                    # cost the job its report.
                    try:
                        writer = _sarif_writer()
                        _add_findings(tool_result, findings, writer)
                        qa_tools.write_json_atomic(
                            normalized_dir / f"{tool_name}.sarif", writer["tool_result_to_sarif"](tool_result)
                        )
                    except Exception as fault:  # noqa: BLE001
                        traceback.print_exc(file=log_stream)
                        report["message"] += f". Its findings could not be written ({type(fault).__name__}: {fault})"
            except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
                report.update(status="error", exit_code=1, message=str(exc))
            except Exception as exc:  # noqa: BLE001 - a fault in this code must not cost the job its report
                traceback.print_exc(file=log_stream)
                report.update(
                    status="error", exit_code=1, error_code="INTERNAL_ERROR", message=f"{type(exc).__name__}: {exc}"
                )
            print(report.get("message", ""), file=log_stream, flush=True)

        # Keep the cancellation handlers installed until the report and manifest
        # are written, so a late SIGTERM cannot interrupt the final flush.
        failed = report["status"] == "error" or bool(report.get("error_code"))  # as job_answers.of() decides it
        # A campaign has written its own last heartbeat. Its results can have failed after that.
        late = failed and "campaign" in report and report["campaign"]["stop_reason"] in job_answers.GOOD_ENDS
        if late:
            counts = {name: report["campaign"][name] for name in ("engine", "exec_count", "crash_count", "hang_count", "planned_seconds")
                      if name in report["campaign"]}
            heartbeat = qa_tools.HeartbeatWriter(args.heartbeat_file, {**heartbeat.base, **counts}, latest=latest_file, ending=ending)
        if "campaign" not in report or late:
            heartbeat.emit(
                state="error" if failed else "cancelled" if report.get("cancelled") else "completed",
                elapsed_seconds=round(time.monotonic() - started, 2),
                **({"error_code": report.get("error_code", ""), "message": str(report.get("message", ""))[:300]} if failed else {}),
            )
        report["duration_seconds"] = int(time.monotonic() - started)
        tool_result["status"] = report["status"]
        tool_result["stage"] = report["stage"]
        qa_tools.write_json(results_dir / "tool-result.json", tool_result)
        ending.save(artifacts_dir, job_answers.of(report), args.job_id)
        if report.get("campaign", {}).get("engine") == "afl" and args.state_dir is not None:
            _share_inputs(args.state_dir / "afl-state", cancel_event)
    except BaseException as exc:
        ending.failed(exc)
        raise
    finally:
        progress.close()
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)

    qa_tools.print_result(
        report, report_dir / SUMMARIES[args.command], f"logs/{tool_name}.log"
    )
    return int(report["exit_code"])


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    os.umask(0o077)
    if args.command == "doctor":
        print(json.dumps(job_answers.answer.found(job_answers.DOCTOR, _doctor_info()), indent=2))
        return 0
    qa_tools.take_screen()
    if args.settings_note:
        qa_tools.say(args.settings_note)
    try:
        return _run_job(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        qa_tools.say(f"qa-native: {exc}")
        job_answers.say_refused(exc, began=getattr(args, "began", False))
        return 1
    finally:
        qa_tools.give_screen()


if __name__ == "__main__":
    qa_tools.skip_core_dumps()
    sys.exit(main())
