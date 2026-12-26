#!/usr/bin/env -S python3.12 -I -B
"""Ask whether a saved crash can be reached in your real program: `spt reachability`.

A fuzzer finds a crash in a library through a harness. The question that is left is whether a stranger's input can
reach that code through a program that really uses the library. This answers it in two layers:

  1. A shortlist, from the source. If you give the project repository, it lists the paths from `main` to the crashing
     function, without a build, using the same tracer as `spt` search. It can only call a path *possible*, because it
     cannot see through the function pointers that pick, for example, a file reader at run time.
  2. The proof, by running it. It gives the saved crash file to your real program, the way your program reads input,
     and watches with a sanitizer. The result is your program's own call stack, or an honest "did not fire".

"Did not fire" is never "safe": the verdict is `no_path_found`, and what was tried is reported. If the crashing code
is not even built into your program, the verdict is `not_in_build`. docs/tasks/reachability.md is the guide.
"""

import argparse
import contextlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
import unicodedata
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "commands")]
import answer  # noqa: E402
import crash_report  # noqa: E402
import terminal_ui as ui  # noqa: E402

SCHEMA = "spt.reachability/1"
GUIDE = "docs/tasks/reachability.md"
# The verdicts. The report thread maps them to VEX, so these three strings must not change meaning:
#   not_in_build -> not_affected (vulnerable_code_not_present), no_path_found -> under_investigation, reached -> affected.
REACHED, NO_PATH, NOT_IN_BUILD = "reached", "no_path_found", "not_in_build"
PLACEHOLDER = "{input}"
DIR_PLACEHOLDER = "{dir}"
# The allocator limit so that a huge request is a caught error, not a kill by the kernel out of memory.
DEFAULT_MAX_ALLOCATION_MB = 1024
DEFAULT_TIMEOUT = "30"
MAX_TRACE_SECONDS = 180
MAX_FRAMES = 64
MAX_TRIED = 20
# The tracer, run without touching the user's environment on top of SPT's own modules.
TRACE_CMD = (sys.executable, "-B", "-E", "-s", "-m", "commands.source_trace")


class Problem(Exception):
    """A message for a person, with a code for a program."""

    def __init__(self, code, message, *, retry=answer.NO):
        super().__init__(message)
        self.code = code
        self.retry = retry


def clean(text):
    """Text of a program or a repository with no characters that act on a terminal or hide what a line says."""
    return "".join(
        one if one in "\t" or unicodedata.category(one) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else "\ufffd"
        for one in text
    )


def seconds(value):
    """A time such as 30, 90s, 2m or 1h as a number of seconds."""
    match = re.fullmatch(r"(\d+)([smh]?)", value.strip())
    if not match:
        raise Problem("INVALID_ARGUMENTS", f"{value!r} is not a time such as 30, 90s, 2m or 1h.")
    return int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]]


# The crash inputs


def saved_inputs(cases):
    """The crash files to try, from a file or a folder. A folder is read in a steady order."""
    if cases.is_file():
        return [cases]
    if cases.is_dir():
        files = sorted(path for path in cases.rglob("*") if path.is_file() and not path.name.startswith("."))
        if not files:
            raise Problem("NO_CASES", f"{cases} holds no crash inputs.")
        return files
    raise Problem("NO_CASES", f"{cases} is not a crash input file or a folder of them.")


# Running the user's program


def symbolizer():
    """The path of llvm-symbolizer, so that a sanitizer can name functions and lines."""
    for name in ("llvm-symbolizer", "llvm-symbolizer-18", "llvm-symbolizer-17", "llvm-symbolizer-16"):
        path = _which(name)
        if path:
            return path
    return ""


def _which(name):
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(folder) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return ""


def run_recipe(recipe, input_path, work, env, timeout, log_path, recipe_cwd):
    """Run the user's program once on one input. Return (exit_code, timed_out, raw_output_bytes).

    The recipe runs in recipe_cwd (the directory the user launched spt from), so a relative program such as
    `./myplayer` resolves as it would in the user's own shell. {input} and {dir} are absolute paths into the
    scratch folder, usable from any working directory.
    """
    work = work.resolve()
    staged = work / "input"
    staged.write_bytes(input_path.read_bytes())
    # Quote the substituted paths so a scratch folder with a space or a shell metacharacter is safe. The quoting
    # concatenates cleanly with suffixes the recipe adds, e.g. {dir}/clip.mov -> '/scratch dir'/clip.mov.
    replacements = {PLACEHOLDER: shlex.quote(str(staged)), DIR_PLACEHOLDER: shlex.quote(str(work))}
    command = recipe
    for token, value in replacements.items():
        command = command.replace(token, value)
    timed_out = False
    with open(log_path, "wb") as stream:
        try:
            child = subprocess.Popen(["/bin/sh", "-c", command], stdin=subprocess.DEVNULL, stdout=stream,
                                     stderr=subprocess.STDOUT, start_new_session=True, cwd=str(recipe_cwd), env=env)
        except OSError as exc:
            raise Problem("RUN_RECIPE", f"The run recipe could not be started: {exc.strerror}.") from None
        try:
            code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            for signum in (signal.SIGTERM, signal.SIGKILL):
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signum)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    code = child.wait(5)
                    break
            else:
                code = -1
        except BaseException:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            raise
    return code, timed_out, log_path.read_bytes()


def fired(report):
    """Whether a parsed log shows the program's own code failed (not just that the program exited)."""
    if report.get("parse_status") != "parsed":
        return False
    # A real sanitizer report, a fatal signal, or a counted event. "unknown" means nothing matched.
    return bool(report.get("main_event") is not None or report.get("signal") or report.get("crash_type"))


def stack_frames(report):
    """The crash stack as {function, file, line}, the failure first, the program's own frames only."""
    frames = []
    for line in report.get("frames", [])[:MAX_FRAMES]:
        frame = crash_report.read_frame(line)
        if not frame.name and not frame.place:
            continue
        file_name, line_number = crash_report._source_line(frame.place) if frame.place else ("", "")
        frames.append({"function": frame.name or None, "file": file_name or None,
                       "line": int(line_number) if line_number else None})
    return frames


# Memory and sanitizer wrappers that sit above the real code where the bug is, so they are skipped when naming it.
_WRAPPERS = re.compile(
    r"^(__interceptor_|__asan|__ubsan|__sanitizer|operator[ _]|_Znwm|_Znam)"
    r"|^(malloc|calloc|realloc|free|posix_memalign|aligned_alloc|memalign|valloc|reallocarray)$"
    r"|^[A-Za-z][A-Za-z0-9]*_(m|c|re)alloc(z)?(_array)?$"
    r"|^[A-Za-z][A-Za-z0-9]*_(memdup|fast_realloc)$"
    # Signal-delivery and abort frames sit above the code that failed, so they are not the reached function either.
    r"|^(abort|raise|gsignal|__assert_fail|__assert_fail_base|__assert_perror_fail|__libc_message"
    r"|__pthread_kill|__pthread_kill_implementation|pthread_kill|__GI_abort|__GI_raise|__chk_fail"
    r"|__fortify_fail|__stack_chk_fail)$")


def reached_function(report):
    """The library function the crash reached: the innermost named frame that is not a memory or sanitizer wrapper."""
    names = [crash_report.read_frame(line).name for line in report.get("frames", [])]
    names = [name for name in names if name]
    for name in names:
        if not _WRAPPERS.search(name):
            return name
    return names[0] if names else None


# The static shortlist, from the source


def trace_paths(repo, repository, commit, function, work):
    """Ask the source tracer for the paths from main to a function. (paths, gaps). Never fails the whole run."""
    command = [*TRACE_CMD, "--repo", str(repo), "--repository", repository, "--function", function]
    if commit:
        command += ["--commit", commit]
    env = {key: value for key, value in os.environ.items()}
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=MAX_TRACE_SECONDS,
                              cwd=ROOT, env=env)
    except subprocess.TimeoutExpired:
        return [], [answer.gap("TRACE_SLOW", f"The source trace of {function} did not finish in {MAX_TRACE_SECONDS}s.")]
    except OSError as exc:
        return [], [answer.gap("TRACE_FAILED", f"The source trace could not run: {exc}.")]
    try:
        result = json.loads(done.stdout)
    except ValueError:
        tail = clean(done.stderr.strip()[-300:] or done.stdout.strip()[-300:])
        return [], [answer.gap("TRACE_FAILED", f"The source trace gave no answer: {tail}")]
    try:
        body = result.get("data") if isinstance(result, dict) and "data" in result else result
        raw_paths = (body or {}).get("paths", []) if isinstance(body, dict) else []
        paths = []
        for raw in raw_paths:
            if not isinstance(raw, dict):
                continue
            chain = []
            for step in raw.get("steps", raw.get("chain", [])):
                if not isinstance(step, dict):
                    continue
                chain.append({
                    "function": step.get("function") or step.get("name"),
                    "file": step.get("file") or step.get("path"),
                    "call_site": step.get("line") or step.get("call_site"),
                    "through_pointer": step.get("through") or step.get("through_pointer"),
                })
            if chain:
                paths.append({"chain": chain, "proven": False})
        gaps = []
        for raw_gap in (body or {}).get("gaps", []) if isinstance(body, dict) else []:
            if not isinstance(raw_gap, dict):
                continue
            code = str(raw_gap.get("code", "TRACE_GAP")).upper().replace("-", "_")
            gaps.append(answer.gap(re.sub(r"[^A-Z0-9_]", "_", code) or "TRACE_GAP",
                                   raw_gap.get("message", "The trace could not follow part of the code.")))
    except (AttributeError, TypeError):
        return [], [answer.gap("TRACE_FAILED", "The source trace gave an answer in an unexpected shape.")]
    return paths, gaps


def proven_path(frames):
    """The path the replay really took, innermost first, as a proven chain."""
    chain = [{"function": frame["function"], "file": frame["file"], "call_site": frame["line"],
              "through_pointer": None} for frame in frames if frame["function"]]
    return {"chain": chain, "proven": True} if chain else None


# The symbol check for not_in_build


# nm and ldd output is parsed below, so run them in the C locale for stable, English messages.
def _tool_env():
    return {**os.environ, "LC_ALL": "C", "LANG": "C"}


def _defined_symbols(path):
    """The symbols defined in one object file, from nm (ordinary and dynamic tables). None if neither can be read.

    A versioned name such as `foo@@LIB_1.0` (seen in a dynamic table, e.g. a stripped library) is recorded as `foo`.
    """
    names, readable = set(), False
    for extra in ([], ["-D"]):
        try:
            done = subprocess.run(["nm", "--defined-only", *extra, str(path)],
                                  capture_output=True, text=True, timeout=120, env=_tool_env())
        except (OSError, subprocess.TimeoutExpired):
            continue
        if done.returncode == 0 and done.stdout.strip():
            readable = True
            names.update(line.split()[-1].split("@")[0] for line in done.stdout.splitlines() if line.strip())
    return names if readable else None


def _shared_libraries(program):
    """The resolved shared-library paths a program loads. Returns (paths, status) with status ok/static/error."""
    try:
        done = subprocess.run(["ldd", str(program)], capture_output=True, text=True, timeout=60, env=_tool_env())
    except (OSError, subprocess.TimeoutExpired):
        return [], "error"
    text = (done.stdout or "") + (done.stderr or "")
    if "not a dynamic executable" in text or "statically linked" in text:
        return [], "static"
    if done.returncode != 0:
        return [], "error"
    # A library ldd could not resolve (it runs in this tool's environment, not the program's) means the symbol could be
    # in a dependency we never read, so we must not conclude "not built in".
    if "not found" in text:
        return [], "error"
    paths = []
    for line in done.stdout.splitlines():
        token = line.split("=>", 1)[1] if "=>" in line else line
        token = token.strip().split(" (")[0].strip()
        if token.startswith("/") and Path(token).is_file():
            paths.append(token)
    return paths, "ok"


def _loads_plugins(program):
    """Whether the executable can load code at run time (imports dlopen/dlmopen). Then 'not built in' cannot be claimed.

    dlsym alone is not a signal: a sanitizer runtime imports it. True on any read failure, so the caller stays cautious.
    """
    try:
        done = subprocess.run(["nm", "-D", "--undefined-only", str(program)],
                              capture_output=True, text=True, timeout=120, env=_tool_env())
    except (OSError, subprocess.TimeoutExpired):
        return True
    if done.returncode != 0:
        return True
    for line in done.stdout.splitlines():
        if not line.strip():
            continue
        name = line.split()[-1].split("@")[0]
        if name in ("dlopen", "dlmopen"):
            return True
    return False


def has_symbol(program, symbol):
    """Whether a global symbol is defined in a program or a shared library it links. None if it cannot be told.

    Give a symbol that is present only when the code in question is linked in, such as a table entry that registers a
    feature. A function's own name is not reliable: a static or inlined function has no symbol even when it is built in.
    The code may live in a shared library the program loads, so the program's own table alone is not enough: this also
    reads the linked libraries, and returns None (an open question) rather than guess "not built" when it cannot be
    sure -- a library it cannot read, one ldd cannot resolve, or a program that can load code at run time (dlopen).
    """
    if not program or not Path(program).is_file():
        return None
    exe = _defined_symbols(program)
    if exe is None:
        return None  # no symbol table to read, so the build cannot be checked this way
    if symbol in exe:
        return True
    libs, status = _shared_libraries(program)
    if status == "static":
        return False  # no shared libraries, so absence in the program itself is a sound "not built in"
    if status == "error" or not libs:
        return None  # dynamically linked but the libraries cannot be enumerated: cannot be sure it is absent
    unreadable = False
    for lib in libs:
        syms = _defined_symbols(lib)
        if syms is None:
            unreadable = True
            continue
        if symbol in syms:
            return True
    if unreadable:
        return None
    # The symbol is in neither the program nor any library it links at load time, but a program that can load code at
    # run time (dlopen) may still bring it in: an open question, not a sound "not built in".
    if _loads_plugins(program):
        return None
    return False


# One finding


def judge(input_path, report, timed_out, exit_code, program, symbol, built_symbol, tried):
    """The verdict and the reachability block for one input."""
    if fired(report):
        frames = stack_frames(report)
        library_function = reached_function(report) or symbol
        paths = [p for p in (proven_path(frames),) if p]
        return REACHED, {
            "verdict": REACHED,
            "consumer_stack": frames,
            "library_function": library_function,
            "paths": paths,
            "reader_coverage": None,
            "tried": [],
        }, None
    note = list(tried)
    if timed_out:
        note.append("the program did not finish in the time limit, and printed no sanitizer report")
    # 127 = command not found, 126 = found but not executable: the recipe never started the program.
    launch_failed = not timed_out and exit_code in (126, 127)
    if launch_failed:
        note.append(f"the run recipe exited {exit_code} (command not found or not executable), so the program may "
                    "not have started; check the recipe and that any relative path resolves from your directory")
    # The shell reports a signal death as 128+signum (139 = SIGSEGV, 134 = SIGABRT); 99 is the sanitizer exit code.
    # The program crashed or aborted, but no sanitizer report could be read, so the crash cannot be placed. This is
    # NOT a clean miss: most often the program is not built with a sanitizer.
    crashed_no_report = not timed_out and not launch_failed and (exit_code == 99 or exit_code < 0 or exit_code >= 128)
    if crashed_no_report:
        note.append(f"the program exited {exit_code} (a crash or abort) but printed no sanitizer report that could be "
                    "read; build it with a sanitizer (AddressSanitizer) and -g so the crash can be placed")
    present = has_symbol(program, built_symbol) if built_symbol else None
    if present is False and not crashed_no_report and not launch_failed:
        verdict = NOT_IN_BUILD
        note.append(f"the symbol {built_symbol} is not in {Path(program).name} or the libraries it links, so the "
                    "code is not built in")
        note.append("this covers code linked at load time; a program that loads code at run time (a plugin, via "
                    "dlopen) could still bring it in, which a sanitizer build hides from a static check -- the "
                    "replay is the proof")
    else:
        verdict = NO_PATH
        if built_symbol and present is None:
            note.append(f"could not read the symbol table of {Path(program).name if program else 'the program'} to "
                        f"check whether {built_symbol} is built in")
    gap = None
    if verdict == NO_PATH and launch_failed:
        gap = answer.gap("RECIPE_FAILED",
                         f"{input_path.name}: the run recipe did not start the program (exit {exit_code}), so this "
                         "is not evidence either way. Fix the recipe and run again.",
                         at=[input_path.name])
    elif verdict == NO_PATH and crashed_no_report:
        gap = answer.gap("CRASH_NO_REPORT",
                         f"{input_path.name}: the program crashed or aborted (exit {exit_code}) but printed no "
                         "sanitizer report, so the crash could not be placed. This is not 'no path found'; build the "
                         "program with a sanitizer and run again.",
                         at=[input_path.name])
    elif verdict == NO_PATH and timed_out:
        gap = answer.gap("TIMED_OUT",
                         f"{input_path.name}: the program did not finish in the time limit and printed no report. "
                         "This is an open question, possibly a hang inside the reached code, not a clean miss.",
                         at=[input_path.name])
    elif verdict == NO_PATH:
        gap = answer.gap("NO_PATH_FOUND",
                         f"{input_path.name}: the input did not reach the crash through this program. "
                         "This is not proof that it is safe; a different program, build or configuration may reach it.",
                         at=[input_path.name])
    elif verdict == NOT_IN_BUILD:
        # not_in_build covers load-time-linked code only; a report or a site must not turn it into a plain
        # "not affected" without this caveat.
        gap = answer.gap("RUNTIME_LOAD_NOT_COVERED",
                         f"{input_path.name}: 'not in the build' covers the program and the libraries it links at "
                         "load time. A program that loads code at run time (a plugin, via dlopen) could still bring "
                         "the reader in, which a sanitizer build hides from a static check. The replay is the proof.",
                         at=[input_path.name])
    return verdict, {
        "verdict": verdict,
        "consumer_stack": [],
        "library_function": symbol,
        "paths": [],
        "reader_coverage": None,
        "tried": note[:MAX_TRIED],
    }, gap


# The whole run


def check(args):
    inputs = saved_inputs(args.cases)
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    (output / "logs").mkdir(exist_ok=True)

    sym = symbolizer()
    env = {key: value for key, value in os.environ.items()}
    asan = (f"max_allocation_size_mb={args.max_allocation_mb}:allocator_may_return_null=0:detect_leaks=0:"
            "abort_on_error=1:handle_abort=1:exitcode=99")
    env.update(ASAN_OPTIONS=asan, UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1",
               ASAN_SYMBOLIZER_PATH=sym, LLVM_SYMBOLIZER_PATH=sym)
    timeout = seconds(args.timeout)

    program = str(args.program) if args.program else ""
    binary = crash_report.binary_identity(args.program) if args.program else {}
    recipe_cwd = Path.cwd()

    # The static shortlist is the same for every input: the crashing function's paths from main.
    static_paths, static_gaps = [], []
    if args.repo and args.function:
        static_paths, static_gaps = trace_paths(args.repo, args.repository or args.repo.name, args.commit,
                                                 args.function, output)
        if args.function:
            static_gaps.append(answer.gap(
                "INDIRECT_CALL",
                f"The hop into {args.function} is chosen through a function pointer at run time, so the static trace "
                "can only call a path possible. The replay below is what proves it.", at=[args.function]))

    findings, gaps, counts = [], list(static_gaps), {REACHED: 0, NO_PATH: 0, NOT_IN_BUILD: 0}
    total = len(inputs)
    for number, input_path in enumerate(inputs, 1):
        if not args.json:
            ui.heading(f"{input_path.name}", number, total)
        work = output / f"case-{number:04d}"
        work.mkdir(exist_ok=True)
        log_path = output / "logs" / f"{number:04d}.log"
        tried = [f"ran: {args.run}"]
        code, timed_out, raw = run_recipe(args.run, input_path, work, env, timeout, log_path, recipe_cwd)
        report = crash_report.parse_log(raw.replace(b"\x00", b"?"), binary=binary or None, stopped=False)
        did_fire = fired(report)
        verdict, block, gap = judge(input_path, report, timed_out, code, program,
                                    args.symbol, args.built_symbol, tried)
        counts[verdict] += 1
        if gap:
            gaps.append(gap)
        findings.append({
            "input": input_path.name,
            "crash_key": report.get("crash_key") if did_fire else None,
            "crash_type": (report.get("crash_type") or None) if did_fire else None,
            "exit_code": code,
            "timed_out": timed_out,
            "log": str(log_path.relative_to(output)),
            "reachability": block,
        })
        if not args.json:
            _say_one(input_path.name, verdict, block)

    data = {
        "program": binary or None,
        "function": args.function,
        "counts": counts,
        "static_shortlist": static_paths,
        "findings": findings,
    }
    result = answer.found(SCHEMA, data, gaps=gaps, anything=bool(findings))
    return result, counts


# What a person sees


WORDS = {REACHED: "reached", NO_PATH: "no path found", NOT_IN_BUILD: "not in the build"}
ROLE = {REACHED: "bad", NO_PATH: "warn", NOT_IN_BUILD: "dim"}


def _say_one(name, verdict, block):
    where = block["library_function"] or ""
    tail = f" at {where}" if verdict == REACHED and where else ""
    ui.note(ROLE[verdict], f"{name}: {ui.paint(WORDS[verdict], ROLE[verdict])}{tail}")


def _summary(counts):
    rows = [("Reached (report it)", str(counts[REACHED])),
            ("No path found (open question, not safe)", str(counts[NO_PATH])),
            ("Not in the build", str(counts[NOT_IN_BUILD]))]
    ui.heading("Reachability")
    ui.box(rows)
    if counts[NO_PATH]:
        ui.note("warn", "No path found means this program did not reach it. It is not a clean bill: another program, "
                "build or configuration may. Review it, do not close it.")


# The command line


def build_parser():
    parser = answer.Parser(prog="spt reachability", description=__doc__.split("\n\n")[0], allow_abbrev=False,
                           formatter_class=argparse.RawDescriptionHelpFormatter, epilog=(
                               "The run recipe gets one crash input. Use {input} for its path, and {dir} for a scratch "
                               "folder.\nExample for a media server that scans a folder:\n"
                               "  --run 'cp {input} {dir}/clip.mov && ./mediascan --root {dir}'\n"
                               "For a program that reads a socket, write a small driver that reads {input} and sends it."))
    parser.add_argument("--cases", type=Path, required=True,
                        help="a crash input, or a folder of them, such as results/fuzzing/evidence/crashes")
    parser.add_argument("--run", required=True, metavar="RECIPE",
                        help="a shell command that feeds one input to your real program. {input} is the file, {dir} a scratch folder")
    parser.add_argument("--program", type=Path, metavar="FILE",
                        help="your program's binary, for its identity and to tell not_in_build from no_path_found")
    parser.add_argument("--symbol", metavar="NAME",
                        help="the crashing library function, used as library_function if the stack has no name")
    parser.add_argument("--built-symbol", metavar="NAME",
                        help="a global symbol present only when the code in question is linked in (e.g. a feature's "
                             "registration entry). If it is absent, the verdict is not_in_build. A function's own name "
                             "is not reliable: a static or inlined function has no symbol even when it is built in")
    parser.add_argument("--repo", type=Path, metavar="DIR",
                        help="the project's Git repository, to list the static paths from main (no build needed)")
    parser.add_argument("--repository", metavar="NAME", help="the name of that repository for the tracer (default: its folder name)")
    parser.add_argument("--commit", metavar="VERSION", help="the commit to trace (default: what is checked out)")
    parser.add_argument("--function", metavar="NAME",
                        help="the crashing function to trace from main (default: --symbol)")
    parser.add_argument("--timeout", default=DEFAULT_TIMEOUT, metavar="TIME",
                        help=f"time for one input, such as 30 or 2m (default: {DEFAULT_TIMEOUT} seconds)")
    parser.add_argument("--max-allocation-mb", type=int, default=DEFAULT_MAX_ALLOCATION_MB, metavar="MB",
                        help=f"the sanitizer's limit for one memory request (default: {DEFAULT_MAX_ALLOCATION_MB})")
    parser.add_argument("--output", type=Path, default=Path("reachability-out"), metavar="FOLDER",
                        help="where logs and evidence go (default: ./reachability-out)")
    parser.add_argument("--json", action="store_true", help="print the answer as JSON only, with no progress lines")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if PLACEHOLDER not in args.run and DIR_PLACEHOLDER not in args.run:
        print(json.dumps(answer.failed(SCHEMA, "RUN_RECIPE",
                                        f"The run recipe must use {PLACEHOLDER} (the input file) or {DIR_PLACEHOLDER}.")))
        return 2
    if args.function is None:
        args.function = args.symbol
    out = sys.stdout
    try:
        result, counts = check(args)
    except Problem as exc:
        print(json.dumps(answer.failed(SCHEMA, exc.code, clean(str(exc)), retry=exc.retry)), file=out)
        return 1
    except KeyboardInterrupt:
        print(json.dumps(answer.failed(SCHEMA, "STOPPED", "Stopped.", retry=answer.SAME)), file=out)
        return 130
    if args.json:
        print(json.dumps(result, ensure_ascii=False), file=out)
    else:
        _summary(counts)
        (args.output / "reachability.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                                                        encoding="utf-8")
        ui.note("good", f"The full answer is in {args.output / 'reachability.json'}.")
    return 0 if result["status"] != answer.ERROR else 1


if __name__ == "__main__":
    sys.exit(main())
