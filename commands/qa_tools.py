"""Stdlib-only QA helpers for Rocky Linux 8 native fuzzing, triage, replay, and fixtures.

Covers the work of images 25 (fuzzing) and the retired 27 (crash-triage), 28 (replay-runner) and
29 (corpus-tools) with reusable Python 3.11 stdlib routines with strict symlink,
path, environment, timeout, and output-size guardrails.
"""

from __future__ import annotations

import collections
import contextlib
import ctypes
import hashlib
import io
import itertools
import json
import math
import mmap
import os
import re
import resource
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import job_answers
import job_folder
from spt_settings import seconds_text

MAX_ECHO_BYTES = 256 * 1024
MAX_STDOUT_BYTES = 64 * 1024
DEFAULT_TIMEOUT_SECONDS = 30
# --timeout 0, the default of a campaign, sets no end.
NO_LIMIT = 0
# A campaign of days must not fill the disk with what the target prints.
MAX_TARGET_LOG_BYTES = 512 * 1024 * 1024
KEPT_LOG_BYTES = 16 * 1024 * 1024
# What a replay keeps of each output of the target. A crash report is read from the first 16 MiB and the last one, so the
# least that a job can keep has both.
DEFAULT_MAX_OUTPUT_MB = 20
LEAST_OUTPUT_MB = 18
LOG_TRIMMED = b"[SPT: the start of this log was left out, because the log grew too large]"
AFL_LOG_THINNED = b"[SPT: AFL++ repeats its status line several times a second. This log has one for each minute, and all other lines]"
# A status line, such as "[*] Fuzzing test case #7 (9 total, ..., run_time=0:01:02:03, ...", with the time without its
# seconds; or the line that SPT writes when a process starts again.
AFL_STATUS_RE = re.compile(
    rb"^(?:\x1b\[[\d;]*m){0,4}\[\*\] (?:\x1b\[[\d;]*m){0,4}Fuzzing test case #[^\n]*\brun_time=(\d+:\d+:\d+):\d+[^\n]*\n"
    rb"|^SPT: this process ended, and starts again\n", re.MULTILINE)
SCHEMA_VERSION = "1.0.0"

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_EMITTER = ROOT / "common/emit-artifact-manifest.py"

SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
LIBFUZZER_EXECS_RE = re.compile(r"stat::number_of_executed_units:\s*(\d+)")
LIBFUZZER_PROGRESS_RE = re.compile(r"^#(\d+)\s", re.MULTILINE)
CRASH_TEXT_MARKERS = (
    "ERROR: AddressSanitizer:",
    "ERROR: UndefinedBehaviorSanitizer:",
    "WARNING: ThreadSanitizer:",
    "WARNING: MemorySanitizer:",
    "runtime error:",
    "Invalid read of size",
    "Invalid write of size",
    "AddressSanitizer:DEADLYSIGNAL",
    "ERROR: libFuzzer: deadly signal",
    "Segmentation fault",
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "use-after-free",
)


class QAToolError(ValueError):
    """Structured error raised by QA helpers."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class UnsupportedEngineError(QAToolError):
    """Raised when a requested fuzzing engine is deferred or unknown."""


@dataclass(frozen=True)
class EngineSpec:
    name: str
    status: str  # "first-class" | "experimental" | "deferred"
    compiler: str
    instrumentation: str
    sanitizers: tuple[str, ...]
    detail: str


ENGINE_REGISTRY: dict[str, EngineSpec] = {
    "libfuzzer": EngineSpec(
        name="libfuzzer",
        status="first-class",
        compiler="clang",
        instrumentation="clang -fsanitize=fuzzer",
        sanitizers=("address", "undefined"),
        detail="Rocky 8.10 clang + compiler-rt libFuzzer runtime",
    ),
    "afl": EngineSpec(
        name="afl",
        status="first-class",
        compiler="afl-clang-fast",
        instrumentation="afl++",
        sanitizers=(),
        detail="Pinned AFL++ v5.03c: LLVM mode (afl-clang-fast) and GCC 8.5 plugin (afl-gcc-fast, afl-g++-fast)",
    ),
    "honggfuzz": EngineSpec(
        name="honggfuzz",
        status="deferred",
        compiler="hfuzz-clang",
        instrumentation="honggfuzz",
        sanitizers=(),
        detail="Deferred on Rocky 8.10 pending a concrete consumer request",
    ),
}


def get_engine_spec(engine: str) -> EngineSpec:
    key = (engine or "").strip().lower()
    spec = ENGINE_REGISTRY.get(key)
    if spec is None:
        supported = ", ".join(
            name for name, item in ENGINE_REGISTRY.items() if item.status != "deferred"
        )
        raise UnsupportedEngineError(
            "ENGINE_UNKNOWN",
            f"Unsupported fuzz engine {engine!r}; supported engines: {supported}",
        )
    if spec.status == "deferred":
        supported = ", ".join(
            name for name, item in ENGINE_REGISTRY.items() if item.status != "deferred"
        )
        raise UnsupportedEngineError(
            "ENGINE_DEFERRED",
            f"Fuzz engine {spec.name!r} is deferred on Rocky 8.10; supported engines: {supported}",
        )
    return spec


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def file_time(path: Path) -> str:
    """When a file was last written, in the form of utc_now()."""
    return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")


# Replay and triage reproduction run a crashing input once, so ASan should report every deadly signal.
# handle_abort=1 makes abort() and failed assert() print an ASan report with a stack, which triage-log
# needs; without it a plain abort() leaves an empty log (GCC builds, AFL++ targets). Fuzzing keeps
# ASan's defaults, so this does not change what a campaign counts as a crash.
# afl-fuzz writes its stats and fastresume.bin after SIGTERM; give it time before SIGKILL.
# libFuzzer finishes the input in hand and prints its final stats.
LIBFUZZER_STOP_GRACE_SECONDS = 5.0
# Fatal reports after which libFuzzer writes a crash-*, oom-* or timeout-* file. Recoverable UBSan
# "runtime error:" lines are not here: the campaign goes on after them and saves nothing.
LIBFUZZER_FATAL_MARKERS = (
    "ERROR: AddressSanitizer:",
    "AddressSanitizer:DEADLYSIGNAL",
    "ERROR: UndefinedBehaviorSanitizer:",
    "WARNING: MemorySanitizer:",
    "ERROR: libFuzzer:",
)
# It has run all inputs that it began with, and fuzzes. "pulse" says nothing: it can come before that. The target can have
# printed something in the same line before it.
LIBFUZZER_FUZZES_RE = re.compile(rb"#\d+\t(?:INITED|NEW|REDUCE|RELOAD)\b")
AFL_STOP_GRACE_SECONDS = 15.0

# How many different runtime errors fuzz-campaign.json lists. It counts them all.
MAX_RUNTIME_ERRORS = 50

# How long an input of an earlier campaign may run in the check for a new one. AFL++ allows a seed one second.
# What a shell does not take as part of a plain file name.
SHELL_CHARACTER = re.compile(r"""^[~#]|[\s'"`$&|;<>()*?\[\]{}\\]""")
HANG_REPORT_SECONDS = 8  # to print the stack of a program that hangs. A stop has to wait for it
LONE_CHECK_SECONDS, LONE_HANG_SECONDS = 4, 10  # a stop has to wait for it
LIBFUZZER_CRASHING = "libfuzzer-crashing"  # in a state directory or raw/: inputs that this build crashes with
SEED_CHECK_SECONDS = 10
CAMPAIGN_SEED = "campaign-"  # how the name of a seed from an earlier campaign begins
# How many of the inputs that fail this check get a finding of their own. fuzz-campaign.json lists them all.
MAX_REJECTED_FINDINGS = 50

ENGINE_NAMES = {"afl": "AFL++", "libfuzzer": "libFuzzer"}
UNEXPLAINED_CRASHES = ("afl-crash", "libfuzzer-crash")  # findings about a saved input whose cause is not known
# A summary lists this many different bugs. tool-result.json has them all.
MAX_SUMMARY_BUGS = 20
# How long a hang that crashes the target itself gets to do it once more, for its report.
HANG_CAUSE_SECONDS = 10

# disable_coredump=0 leaves the core limit alone. ASan would set it to 0, and see skip_core_dumps.
# verify_asan_link_order=0 lets the library of the allocation limit come before ASan's.
# What a program does with --keep-going, if it was built with -fsanitize-recover=address.
KEEP_GOING = "halt_on_error=0:"
REPLAY_ASAN_OPTIONS = "abort_on_error=1:symbolize=1:detect_leaks=0:handle_abort=1:disable_coredump=0:verify_asan_link_order=0"
# A target with AddressSanitizer ends when it asks for more memory than this at once, on every machine. Without the limit,
# a machine that grants the request shows the same input as a hang, or as a good one. images/qa-native/malloc-limit.c.
MALLOC_LIMIT_LIBRARY = Path(__file__).resolve().parents[1] / "lib/spt-malloc-limit.so"
DEFAULT_MAX_ALLOCATION_MB = 1024
MAX_ALLOCATION_MB_LIMIT = 1024 * 1024
# How long a crashed program may take to die after its timeout, while the host writes its core dump.
CORE_DUMP_SECONDS = 60

# triage-log runs a reproduced crash once more under gdb for a debugger backtrace. qa-native ships gdb 17 from
# gcc-toolset-16, which installs under /opt/rh, off PATH: look there first, then on PATH.
GDB_CANDIDATES = (Path("/opt/rh/gcc-toolset-16/root/usr/bin/gdb"),)
# Batch mode, no init files, no auto-loaded scripts from the binary, no debuginfod, and no shell between gdb and
# the target. gdb is not asked to turn off address randomization, which a container may refuse.
GDB_SETUP = (
    "set auto-load off",
    "set debuginfod enabled off",
    "set startup-with-shell off",
    "set disable-randomization off",
    "set pagination off",
    "set confirm off",
)
GDB_MAX_FRAMES = 64
# gdb names the thread when the target has more than one, as libFuzzer targets do.
GDB_STOP_RE = re.compile(r'^(?:Program|Thread \d+(?: "[^"\n]*")?) received signal (SIG[A-Z0-9]+)', re.MULTILINE)
GDB_EXIT_RE = re.compile(r"^\[Inferior \d+ \(process \d+\) exited", re.MULTILINE)


def clean_env(work_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp_dir = work_dir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(work_dir),
        "TMPDIR": str(tmp_dir),
        "LC_ALL": "C",
        "LANG": "C",
    }
    if extra:
        env.update(extra)
    return env


def library_env(library_dir: Path | None) -> dict[str, str]:
    """The environment in which a packaged target finds the shared libraries of its package."""
    return {} if library_dir is None else {"LD_LIBRARY_PATH": str(library_dir)}


def allocation_limit_env(binary: Path, max_allocation_mb: int) -> dict[str, str]:
    """The environment in which a target ends when it asks for more memory than this at once. Empty if it cannot.

    The library calls AddressSanitizer's functions, so the target must have them. GCC's AddressSanitizer is a library
    too, and starts behind another one only with verify_asan_link_order=0 in ASAN_OPTIONS.
    """
    if not max_allocation_mb or not MALLOC_LIMIT_LIBRARY.is_file() or not has_asan(binary):
        return {}
    return {"LD_PRELOAD": str(MALLOC_LIMIT_LIBRARY), "SPT_MAX_ALLOCATION_BYTES": str(max_allocation_mb << 20)}


def has_asan(binary: Path) -> bool:
    with binary.open("rb") as stream:
        if os.fstat(stream.fileno()).st_size == 0:
            return False
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return data[:4] == b"\x7fELF" and data.find(b"__asan_init") >= 0


def check_max_allocation(max_allocation_mb: int) -> None:
    if not 0 <= max_allocation_mb <= MAX_ALLOCATION_MB_LIMIT:
        raise QAToolError("BAD_MAX_ALLOCATION", f"--max-allocation-mb must be between 0 and {MAX_ALLOCATION_MB_LIMIT}")


def check_max_output(max_output_mb: int) -> None:
    if max_output_mb and max_output_mb < LEAST_OUTPUT_MB:
        raise QAToolError("BAD_MAX_OUTPUT", f"--max-output-mb must be 0, which keeps everything, or at least {LEAST_OUTPUT_MB}")


def hash_regular_file(path: Path) -> str:
    """Compute SHA-256 of a regular non-symlink file in chunks."""
    if path.is_symlink():
        raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise QAToolError("FILE_OPEN_FAILED", f"Cannot open regular file {path}: {exc}") from exc
    digest = hashlib.sha256()
    try:
        st = os.fstat(fd)
        if not os.path.stat.S_ISREG(st.st_mode):
            raise QAToolError("NOT_REGULAR_FILE", f"Expected regular file: {path}")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def safe_filename(name: str, fallback: str = "item") -> str:
    cleaned = SAFE_NAME_RE.sub("_", name).strip("._")
    return cleaned[:96] or fallback


def resolve_within(base: Path, candidate: str | Path, *, label: str) -> Path:
    base_resolved = base.resolve()
    raw = Path(candidate)
    resolved = raw.resolve() if raw.is_absolute() else (base_resolved / raw).resolve()
    try:
        resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise QAToolError("PATH_OUTSIDE_ROOT", f"{label} must stay inside {base_resolved}") from exc
    return resolved


def collect_regular_files(root: Path, *, reject_symlinks: bool = True) -> list[Path]:
    """Return sorted regular files under root without following symlinks."""
    if not root.is_dir():
        raise QAToolError("DIR_MISSING", f"Expected directory: {root}")
    if root.is_symlink() and reject_symlinks:
        raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink directory: {root}")
    found: list[Path] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        cur = Path(current)
        dirnames.sort()
        filenames.sort()
        for dname in dirnames:
            dpath = cur / dname
            if dpath.is_symlink() and reject_symlinks:
                raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink directory: {dpath}")
        for fname in filenames:
            fpath = cur / fname
            if fpath.is_symlink():
                if reject_symlinks:
                    raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink file: {fpath}")
                continue
            if fpath.is_file():
                found.append(fpath)
    found.sort(key=lambda p: p.relative_to(root).as_posix())
    return found


def signal_name_from_exit(exit_code: int) -> str:
    if exit_code < 0:
        sig_num = -exit_code
    elif exit_code > 128:
        sig_num = exit_code - 128
    else:
        return ""
    try:
        return signal.Signals(sig_num).name
    except ValueError:
        return f"SIG{sig_num}"


def read_tail_text(path: Path, max_bytes: int = MAX_STDOUT_BYTES) -> str:
    if not path.is_file():
        return ""
    size = path.stat().st_size
    with path.open("rb") as fh:
        if size > max_bytes:
            fh.seek(size - max_bytes)
        data = fh.read(max_bytes)
    return data.decode("utf-8", errors="replace")


def read_bounded_text(path: Path, max_bytes: int = MAX_STDOUT_BYTES) -> str:
    if not path.is_file():
        return ""
    with path.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    text = data[:max_bytes].decode("utf-8", errors="replace")
    if truncated:
        text += "\n... [truncated] ...\n"
    return text


def echo_bounded(source: Path, dest_stream: Any, max_bytes: int = MAX_ECHO_BYTES) -> None:
    if not source.is_file():
        return
    with source.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    text = data[:max_bytes].decode("utf-8", errors="replace")
    dest_stream.write(text)
    if len(data) > max_bytes:
        dest_stream.write("\n... [log echo truncated] ...\n")
    dest_stream.flush()


def skip_core_dumps() -> None:
    """Make this process and what it starts leave no core dump, for as long as it runs.

    With a core limit of 0, Linux still hands the dump to a program when core_pattern starts with "|", as
    systemd-coredump sets it. The crashed program cannot end before that program has read it all, so a crash can
    look like a timeout. Only a limit of 1 stops that. The hard limit is lowered too, so a child cannot raise it.
    """
    _soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    if hard != 0:  # 0 cannot be raised to 1
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))


def _afl_core_env() -> dict[str, str]:
    """What keeps AFL++ from setting the core limit of its target to 0, if skip_core_dumps() set it to 1.

    With AFL_ALLOW_CORES it asks for a high limit instead. Only root gets that above the hard limit, so for
    another user the limit stays at 1.
    """
    if os.geteuid() != 0 and resource.getrlimit(resource.RLIMIT_CORE) == (1, 1):
        return {"AFL_ALLOW_CORES": "1"}
    return {}


def _dumps_core(pid: int) -> bool:
    """Whether the kernel is writing the core dump of this process, so it has crashed and only looks alive."""
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return re.search(r"^CoreDumping:\s*1$", status, re.MULTILINE) is not None


def _wait_for_end(proc: subprocess.Popen[bytes], timeout: float, waiting: Callable[[], None] | None = None) -> int:
    """proc.wait(timeout), but a program that has crashed by then gets the time to finish its core dump.

    waiting, if given, is called about once a second until then."""
    deadline = time.monotonic() + timeout
    while waiting is not None and deadline - time.monotonic() > 1:
        try:
            return proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            waiting()
    try:
        return proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        if not _dumps_core(proc.pid):
            raise
    return proc.wait(timeout=CORE_DUMP_SECONDS)


class RunStopped(Exception):
    """Raised by the waiting callback of run_bounded when the job was asked to end. It ends the program that runs."""


def _open_to_append(path: Path) -> io.FileIO:
    return io.FileIO(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_APPEND | os.O_CLOEXEC, 0o666), "wb")


def run_bounded(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
    stdout_path: Path,
    stderr_path: Path | None = None,
    waiting: Callable[[], None] | None = None,
    own_group: bool = False,
    says_where: bool = False,
    time_up: Callable[[], None] | None = None,
) -> tuple[int, bool, str]:
    """Run a command without a shell, streaming output to disk with a timeout.

    With own_group, what the command started ends with it when it is stopped or runs out of time. With says_where, a
    command that runs out of time gets SIGABRT first, to which AddressSanitizer answers with the stack. time_up is called
    before that."""
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    if stderr_path is not None:
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
    # For appending, so that a process that is left over goes on at the end, also if the file was cut.
    with _open_to_append(stdout_path) as out_fh, (
        _open_to_append(stderr_path) if stderr_path is not None else contextlib.nullcontext(subprocess.STDOUT)
    ) as err_fh, subprocess.Popen(
        cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out_fh, stderr=err_fh, start_new_session=own_group
    ) as proc:
        def end() -> None:
            if own_group:
                _terminate_process_group(proc, grace_seconds=1.0, leader_first=True)
            else:
                proc.kill()

        try:
            rc = _wait_for_end(proc, timeout, waiting)
        except subprocess.TimeoutExpired:
            if time_up is not None:
                time_up()
            if says_where:
                proc.send_signal(signal.SIGABRT)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=HANG_REPORT_SECONDS)
            end()
            return 124, True, ""
        except BaseException:
            end()
            raise
    sig = signal_name_from_exit(rc)
    return rc, False, sig


def prepare_state_dir(state_dir: Path, *, resume: bool) -> None:
    """Make the state directory of a new campaign if it is not there. To resume, it must exist: a wrong path would
    otherwise look like an empty campaign."""
    if not resume and not state_dir.is_symlink() and not state_dir.exists():
        try:
            state_dir.mkdir(mode=0o700)
        except OSError as exc:
            raise QAToolError("STATE_DIR_INVALID", f"--state-dir cannot be made: {state_dir}: {exc.strerror}") from exc
    if state_dir.is_symlink() or not state_dir.is_dir():
        raise QAToolError("STATE_DIR_INVALID", f"--state-dir must be a directory and no symlink{', and --resume needs an existing one' if resume else ''}: {state_dir}")


def write_json(path: Path, data: Any, *, exclusive: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "x" if exclusive else "w"
    with path.open(mode, encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def need_writable(*folders: Path | None) -> None:
    """Refuse a job before it starts when its user cannot write where the results go."""
    for folder in folders:
        if folder is not None and folder.is_dir():
            job_folder.writable(folder)


def write_json_atomic(path: Path, data: Any) -> None:
    """Atomically replace a JSON state file using a sibling temp file."""
    if path.is_symlink():
        raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink state file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def append_heartbeat(heartbeat_path: Path, payload: dict[str, Any]) -> None:
    """Append a single JSONL heartbeat record without following symlinks."""
    if heartbeat_path.is_symlink():
        raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink heartbeat file: {heartbeat_path}")
    heartbeat_path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(payload, separators=(",", ":")) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(heartbeat_path), flags, 0o600)
    except OSError as exc:
        raise QAToolError("HEARTBEAT_ERROR", f"Cannot write heartbeat {heartbeat_path}: {exc}") from exc
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def seconds_allowed(timeout: float) -> float:
    """What --timeout stands for: that many seconds, or no end."""
    return math.inf if timeout == NO_LIMIT else timeout


def stopped_text(seconds: float, timeout: float) -> str:
    """The line of a summary about a campaign that a person or a signal ended."""
    if timeout == NO_LIMIT:
        return f"- Stopped by Ctrl+C or a stop signal, after {clock_text(seconds)}"
    return f"- **Stopped early:** by Ctrl+C or a stop signal, after {seconds} of {timeout} s"


def check_timeout(timeout: float, *, least: int = NO_LIMIT) -> None:
    if timeout < least:
        raise QAToolError("BAD_TIMEOUT", f"--timeout must be at least {least} second{'s' if least != 1 else ''}"
                                         + (" (0 sets no end)" if least == NO_LIMIT else ""))


def campaign_length_text(timeout: float, other_limit: str, *, state_dir: bool) -> str:
    """How long a campaign runs, how to change that, and whether it can go on later, for its start line."""
    if timeout == NO_LIMIT:
        lines = [f"until you stop it{f' or {other_limit}' if other_limit else ''}. "
                 "Ctrl+C or docker stop -t 60 ends it and keeps the results. --timeout 12h, or timeout in spt.toml, sets an end."]
    else:
        lines = [f"for {clock_text(timeout)}{f' or {other_limit}' if other_limit else ''}. "
                 "Ctrl+C ends it early and keeps the results."]
    lines.append("To go on after it ends, run it again with the same --state-dir and --resume." if state_dir else
                 "It cannot go on after it ends, because it has no --state-dir.")
    return "\n".join(lines)


def clock_text(seconds: float) -> str:
    """A duration for a person: 0:05, 12:30 or 1:02:03."""
    minutes, rest = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}:{minutes:02d}:{rest:02d}" if hours else f"{minutes}:{rest:02d}"


STREAM_ORDER_SECONDS = 0.2  # Docker copies stdout and stderr each by itself, so what comes second must wait a little
STOPPING = "\nStopping, and saving the results.\n"


def say_stopping() -> None:
    """For a signal handler, which must not use print(). Set the event of the job first."""
    board = dashboard  # its own thread can take it away
    if board is not None:
        board.stopping()
        return
    if screen is not None:
        screen.ask(STOPPING)
        return
    with contextlib.suppress(OSError):
        os.write(2, STOPPING.encode())


# The live_screen.LiveProgress that has the terminal now, if one has.
dashboard: Any = None
# result_screen.SCREEN while a job works: what it writes to stderr never waits for whoever should read it.
screen: Any = None


def take_screen() -> None:
    """From here on, a terminal that nobody reads can't hold up the job: say() leaves the writing to a thread."""
    global screen
    if screen is not None or sys.stderr is None:
        return
    common = str(Path(__file__).resolve().parents[1] / "common")
    if common not in sys.path:
        sys.path.append(common)
    import result_screen

    result_screen.SCREEN.start()
    screen = result_screen.SCREEN
    show = sys.excepthook

    def after(*error: Any) -> None:
        if dashboard is not None:
            dashboard.close()  # or the error would go away with it
        show(*error)

    sys.excepthook = after


def give_screen() -> None:
    """Wait until all of it is written. Everything that the job must leave behind has to be in its files before."""
    global screen
    if screen is not None:
        screen.finish()
        screen = None


def say(text: str, stream: Any = None) -> None:
    """Print to stderr, or to this stream. Whoever started the job may have stopped reading: that changes nothing."""
    board = dashboard
    if stream is None or stream is sys.stderr:
        if board is not None:
            board.tell(text)
            return
        stream = screen or sys.stderr
    if stream is None:  # started without stderr
        return
    try:
        print(text + "\n", end="", file=stream, flush=True)  # in one piece: others write there too
    except (OSError, ValueError):
        pass


# A heartbeat of a job that goes on has one of these states. Any other state is how it ended.
RUNNING_STATES = job_answers.RUNNING_STATES
LIVE_SECONDS = 1.0  # how often a dashboard gets new numbers
HEADER_EVERY = 20  # lines of a progress table, so that the header stays in sight


def rate_text(per_second: float) -> str:
    return f"{per_second:,.0f}" if per_second >= 10 else f"{per_second:.1f}"


def changing_text(fields: Sequence[str]) -> str:
    """The fields that a test case changes, for the last column of a table."""
    if not fields:
        return "-"
    name = shown_text(fields[0])
    return (name if len(name) <= 40 else f"...{name[-37:]}") + (f" and {len(fields) - 1} more" if len(fields) > 1 else "")


MAX_HUGE_REQUESTS = 10  # in a heartbeat


def huge_request_fields(found: Iterable[tuple[dict[str, Any], str]], most: int = 0) -> dict[str, Any]:
    """The different huge memory requests of a campaign so far, for a heartbeat. found has the report of each crash whose
    cause is known, and what the engine saved it as. most: the largest request, if a report that is not in found has it."""
    import crash_report

    different: dict[Any, dict[str, Any]] = {}
    for number, (report, saved_as) in enumerate(found):
        if (asked := crash_report.huge_request(report)) is not None:
            most = max(most, asked["requested_bytes"] or 0)
            different.setdefault(report["crash_key"]["value"] or number, {**asked, "saved_as": saved_as})
    return {
        "huge_request_count": len(different),
        "huge_request_max_bytes": most if different else 0,
        "huge_requests": list(different.values())[-MAX_HUGE_REQUESTS:],
    }


def huge_request_text(asked: dict[str, Any]) -> str:
    """One entry of huge_requests in words."""
    import crash_report

    size = asked.get("requested_bytes")
    text = "An input is slow because of memory: it asks for " if asked.get("saved_as") == "hang" else "An input asks for "
    text += f"{crash_report.size_text(size)} at once" if size else "more memory at once than it can get"
    text += f" in {' < '.join(asked['functions'])}" if asked.get("functions") else ""
    return shown_text(text + (f" at {asked['place']}" if asked.get("place") else ""))


class Progress:
    """Tells the person who waits for a long job that it runs, on stderr: what starts, then a line now and then.

    A campaign prints the lines as a table, with what its engine knows. A replay prints them as words.
    live_screen.LiveProgress shows a campaign as a dashboard instead."""

    live = False  # whether it wants numbers more often than the heartbeat files
    WORDS = {"findings_done": ("finding replayed", "findings replayed"), "replay_reproduced": ("came back", "came back")}
    # The columns of a table: the field of the heartbeat, the header, the width, and how the value is shown.
    COUNT = "{:,}".format
    FUZZING = (
        ("exec_count", "Runs", 11, COUNT), ("execs_per_second", "Runs/s", 7, rate_text), ("crash_count", "Crashes", 7, COUNT),
        ("hang_count", "Hangs", 5, COUNT), ("edges_found", "Edges", 7, COUNT), ("corpus_count", "Inputs", 7, COUNT),
        ("seconds_since_new_input", "New input", 11, lambda seconds: f"{clock_text(seconds)} ago"),
    )
    PROTOCOL = (
        ("test_case_count", "Cases", 10, COUNT), ("cases_per_second", "Cases/s", 7, rate_text),
        ("failure_count", "Failing", 7, COUNT), ("target_deaths", "Target died", 11, COUNT),
        ("changing", "Changing now", 0, changing_text),
    )

    def __init__(self) -> None:
        self.planned: float | None = None
        self.next = 4.5
        self.last = 0.0
        self.rows = 0
        self.huge: set[str] = set()  # the huge memory requests that it told
        self.told_few: bool | None = False  # whether it said that the campaign gets nowhere. None if it got further then

    def about(self, title: str, engine: str, *, protocol: bool = False) -> None:
        """What is fuzzed, and with what. The table does not say it again."""

    def target_gone(self, gone: bool) -> None:
        """Whether the target accepts no connection. The job says that in words too."""

    def saving(self) -> None:
        """The fuzzer has ended, and what follows can take a while."""

    def close(self) -> None:
        """No more lines come."""

    def start(self, text: str, planned: float | None = None) -> None:
        self.planned = planned
        say(text)

    def replaying(self, target: str, total: int, limit: float) -> None:
        self.start(f"Replaying {total} input{'s' if total != 1 else ''} on {target}, "
                   f"each for at most {limit} s. Ctrl+C ends it early and keeps the results.")

    def replayed(self, elapsed: float, done: int, total: int, crashed: int, hung: int, now: str) -> None:
        """How far a replay is. now is the input that runs."""
        self.line(elapsed, f"{done} of {total} inputs, {crashed} crashed again")

    def replay_ended(self, done: int, total: int) -> None:
        """The last input has run. The summary says what came of them."""

    def _time(self, elapsed: float) -> str:
        return clock_text(elapsed) + (f" of {clock_text(self.planned)}" if self.planned else "")

    def _due(self, elapsed: float) -> bool:
        """Whether it is time: every 5 seconds in the first minute, then every 30, after an hour every 5 minutes."""
        if elapsed < self.last:
            self.next = 4.5  # the next part of the job has a clock of its own
        self.last = elapsed
        if elapsed < self.next:
            return False
        self.next = elapsed + (4.5 if elapsed < 60 else 29.5 if elapsed < 3600 else 299.5)
        return True

    def line(self, elapsed: float, text: str) -> None:
        """Print this if it is time."""
        if self._due(elapsed):
            say(f"  {self._time(elapsed)}  {text}")

    def _row(self, elapsed: float, columns: Sequence[tuple[str, str, int, Callable[[Any], str]]], fields: dict[str, Any]) -> None:
        if not self._due(elapsed):
            return
        # As wide as the last line will be.
        wide = len(self._time(self.planned)) if self.planned else 8
        if self.rows % HEADER_EVERY == 0:
            say("  ".join(["", "Time".ljust(wide), *(name.rjust(width) for _, name, width, _ in columns)]))
        self.rows += 1
        cells = [(shown(fields[field]) if fields.get(field) is not None else "-").rjust(width) for field, _, width, shown in columns]
        say("  ".join(["", self._time(elapsed).ljust(wide), *cells]).rstrip())

    def show(self, fields: dict[str, Any]) -> None:
        """The fields of a heartbeat as such a line."""
        elapsed = float(fields.get("elapsed_seconds") or 0)
        for asked in fields.get("huge_requests", ()):
            if (text := huge_request_text(asked)) not in self.huge:
                self.huge.add(text)
                say(f"  {self._time(elapsed)}  {text}")
        if fields.get("few_edges") and self.told_few is False and fields.get("state") == "running":
            self.told_few = True
            say(f"  {self._time(elapsed)}  {few_edges_text(fields, fields['exec_count'])}")
        elif self.told_few and fields.get("edges_found", 0) > FEW_EDGES:
            self.told_few = None
            say(f"  {self._time(elapsed)}  The fuzzer got further: it has reached {fields['edges_found']:,} edges now.")
        if fields.get("state") == "checking_seeds":
            self.line(elapsed, "checking the inputs of the earlier campaign")
        elif fields.get("state") != "running" or not elapsed or fields.get("saving"):
            return
        elif "findings_done" in fields:
            counts = [(fields[name], words) for name, words in self.WORDS.items() if name in fields]
            self.line(elapsed, ", ".join(f"{count:,} {words[count != 1]}" for count, words in counts))
        elif not fields.get("test_case_count") and "resumes_at" in fields:
            self.line(elapsed, f"going to case {fields['resumes_at']:,}, where the campaign goes on. Now at {fields['passed_over']:,}")
        elif not fields.get("exec_count") and not fields.get("test_case_count"):
            self.line(elapsed, "starting, and trying the seeds" if "exec_count" in fields else "starting")
        elif "exec_count" in fields:
            self._row(elapsed, self.FUZZING, fields)
        else:
            left_out = () if "target_deaths" in fields else ("target_deaths",)  # known only with a target container
            self._row(elapsed, [column for column in self.PROTOCOL if column[0] not in left_out], fields)


def campaign_progress(every: float = 0.0) -> Progress:
    """The dashboard if a person can see one, or else the table, and a line that says why. every is for heartbeats that come no
    more often."""
    if sys.stderr is not None and sys.stderr.isatty():
        import live_screen  # only here, because it needs a terminal

        why = live_screen.missing()
        if not why:
            return live_screen.LiveProgress(every)
    else:
        why = no_terminal(sys.stderr)
    say(f"No dashboard: {why}")
    return Progress()


def no_terminal(stream: Any) -> str:
    """Why this output is no terminal, and what makes it one."""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        if stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            return "what this job says goes into a file. Leave out the > or 2> to see it here."
    if os.environ.get("SPT_RUN"):  # scripts/run_jobs.py started this container, and gives it a terminal if it has one.
        return "this job has no terminal. Start it in a terminal window, without a pipe and without --json."
    return f"this job has no terminal. {'Add -it to docker run' if any(map(os.path.exists, ('/.dockerenv', '/run/.containerenv'))) else 'Start it in a terminal window'}."


def drawn() -> bool:
    """Whether a person sees a drawn result instead of the text of the summary."""
    if sys.stdout is None or not sys.stdout.isatty():
        return False
    import qa_result  # only here, because it needs a terminal

    return qa_result.wanted()


def replay_progress() -> Progress:
    """The same for the replay of saved inputs."""
    if drawn():
        import qa_result

        return qa_result.ReplayProgress()
    other = next((stream for stream in (sys.stdout, sys.stderr) if stream is not None and not stream.isatty()), None)
    say(f"No drawn result: {no_terminal(other) if other else 'TERM is not set, or dumb, so nothing can be drawn.'}")
    return Progress()


HEARTBEAT_NAME = "heartbeat.json"  # in the output folder of a job. The Ghidra export has one too


class Ending:
    """Keeps back how a job ended until its report is in place, because the report decides that. Until then the heartbeat says that
    the results are being saved. A job that can't write its report ends its heartbeat with an error."""

    def __init__(self) -> None:
        self.writer: HeartbeatWriter | None = None
        self.fields: dict[str, Any] = {}
        self.report: Path | None = None
        self.saved = False

    def keep(self, writer: HeartbeatWriter, fields: dict[str, Any]) -> None:
        self.writer, self.fields = writer, fields

    def __enter__(self) -> Ending:
        return self

    def __exit__(self, kind: Any, exc: BaseException | None, trace: Any) -> None:
        if exc is not None:
            self.failed(exc)

    def failed(self, exc: BaseException) -> None:
        """The job ends with this error, whatever its heartbeat was told before. After save() it is none of the job's results."""
        if self.saved:
            return
        # A list of files that is missing must not leave a report that says that all is well.
        for path in (self.report, self.report.with_name("manifest.json")) if self.report is not None else ():
            with contextlib.suppress(OSError):
                path.unlink()
        if self.writer is None:
            return
        self._tell({**self.fields, "state": "error", "error_code": job_answers.NOT_WRITTEN, "message": f"{type(exc).__name__}: {exc}"[:300]})

    def save(self, artifacts_dir: Path, answer: dict[str, Any], job_id: str) -> None:
        """Write the report, then the last heartbeat, and then the list of files, which has the checksums of both."""
        path = artifacts_dir / "job-report.json"
        if os.path.lexists(path):
            raise FileExistsError(f"{path} is there already")
        write_json_atomic(path, answer)
        self.report = path
        if self.writer is not None:
            self._tell(self.fields)
        emit_manifest(artifacts_dir, job_id)
        self.saved = True

    def _tell(self, fields: dict[str, Any]) -> None:
        writer = self.writer
        assert writer is not None
        writer.ending = writer.log_stream = None  # The log is closed by now.
        progress, writer.progress = writer.progress, None  # The person has seen it.
        try:
            writer.emit(**fields)
            if writer.latest_failed and writer.latest is not None:
                # What is left there says that the job still runs, or how it seemed to end. Without it there is also room for the new one.
                with contextlib.suppress(OSError):
                    writer.latest.unlink()
                writer.path = None
                writer.emit(**fields)
        finally:
            writer.progress = progress


class HeartbeatWriter:
    """Best-effort JSONL heartbeat: a failed write is logged once and disables
    further heartbeats instead of aborting the supervised campaign.

    latest, if given, is a file that always holds only the last heartbeat, for a program that watches the job. Each
    heartbeat tries again to write it.
    progress, if given, shows the same facts to a person, with or without these files."""

    def __init__(
        self, path: Path | None, base: dict[str, Any], log_stream: Any = None, progress: Progress | None = None,
        latest: Path | None = None, ending: Ending | None = None,
    ) -> None:
        self.path = path
        self.ending = ending
        if ending is not None:
            ending.writer = self  # A job can fail before it has a last state.
        self.latest = latest
        self.base = dict(base)
        self.log_stream = log_stream
        self.progress = progress
        self.error = ""
        self.latest_failed = False  # the last time
        self.interval = 0.0
        self.written_at, self.written_state = 0.0, None  # for a dashboard

    def every(self, interval: float) -> float:
        """How often a campaign must send a heartbeat, for files that get one after each interval."""
        self.interval = interval
        return min(interval, LIVE_SECONDS) if self.progress is not None and self.progress.live else interval

    @property
    def active(self) -> bool:
        return self.progress is not None or self.latest is not None or (self.path is not None and not self.error)

    @contextlib.contextmanager
    def alive(self) -> Iterator[None]:
        """Keep the state "running" fresh while the block runs, for work that has no counts of its own."""
        ended, began = threading.Event(), time.monotonic()

        def _beat() -> None:
            while True:
                self.emit(state="running", elapsed_seconds=round(time.monotonic() - began, 2))
                if ended.wait(5):
                    return

        thread = threading.Thread(target=_beat, daemon=True)
        thread.start()
        try:
            yield
        finally:
            ended.set()
            thread.join()

    def emit(self, **fields: Any) -> None:
        if self.progress is not None:
            self.progress.show(fields)
            # A dashboard gets more heartbeats than the files.
            now, state = time.monotonic(), fields.get("state")
            if self.progress.live and state == self.written_state == "running" and now - self.written_at < self.interval and not fields.get("saving"):
                return
            self.written_at, self.written_state = now, state
        held = self.ending is not None and fields.get("state") not in job_answers.RUNNING_STATES
        if held:
            assert self.ending is not None
            self.ending.keep(self, fields)
            fields = {**fields, "state": "running", "saving": True}
        payload = job_answers.beat({"timestamp": utc_now(), **self.base, "interval_seconds": self.interval or 5, **fields})
        # A job can have asked for its lines in a file of the same name. That file stays as it was asked for.
        if self.latest is not None and (self.path is None or os.path.realpath(self.path) != os.path.realpath(self.latest)):
            try:
                write_json_atomic(self.latest, payload)
                news = f"{HEARTBEAT_NAME} is written again" if self.latest_failed else ""
                self.latest_failed = False
            except (QAToolError, OSError) as exc:
                # The next one can work: a disk can be full for a moment, in a campaign of days.
                news = "" if self.latest_failed else f"{HEARTBEAT_NAME} could not be written ({exc}). The job goes on trying"
                self.latest_failed = True
            if news and self.log_stream is not None:
                with contextlib.suppress(OSError):  # the log can be on the same disk
                    print(news, file=self.log_stream, flush=True)
        if self.path is None or self.error or held:  # Its last line says how the job ended, and comes then.
            return
        try:
            append_heartbeat(self.path, payload)
        except (QAToolError, OSError) as exc:
            self.disable(exc)

    def disable(self, exc: BaseException) -> None:
        """Record the first heartbeat failure, log it once and stop further heartbeats."""
        if self.error or self.path is None:
            return
        code = exc.code if isinstance(exc, QAToolError) else "HEARTBEAT_ERROR"
        self.error = f"{code}: {exc}"
        if self.log_stream is not None:
            print(f"heartbeat disabled after failure ({self.error})", file=self.log_stream, flush=True)

    def guard(self, callback: Callable[[float], None]) -> Callable[[float], None]:
        """Wrap a progress callback so that a failure reading engine stats is recorded, not lost."""

        def _guarded(elapsed: float) -> None:
            if not self.active:
                return
            try:
                callback(elapsed)
            except Exception as exc:  # noqa: BLE001 - progress reporting must never stop the campaign
                self.disable(exc)

        return _guarded


def _terminate_process_group(
    proc: subprocess.Popen[bytes],
    *,
    grace_seconds: float = 5.0,
    leader_first: bool = False,
    stop_signal: int = signal.SIGTERM,
) -> bool:
    """SIGTERM the child's process group, then SIGKILL whatever is left after the grace.

    With leader_first, only the child itself gets SIGTERM, so an engine that supervises its own
    target processes (AFL++) stops them itself: a target that received the signal directly could be
    recorded as a crash. Whatever remains of the group is killed once the child has exited.
    stop_signal replaces SIGTERM as the polite signal (libFuzzer gets SIGUSR1; see run_fuzz_native).
    Returns True when the child itself outlived the grace and had to be killed.
    """
    if proc.poll() is not None:
        if leader_first and os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        return False
    try:
        if os.name == "posix" and not leader_first:
            os.killpg(proc.pid, stop_signal)
        elif os.name == "posix":
            os.kill(proc.pid, stop_signal)
        else:
            proc.terminate()
    except ProcessLookupError:
        return False
    except OSError:
        try:
            proc.terminate()
        except OSError:
            return False
    try:
        proc.wait(timeout=grace_seconds)
        if leader_first and os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            pass
        return True
    return False


def trim_log(path: Path, max_bytes: int = MAX_TARGET_LOG_BYTES) -> None:
    """Keep only the end of a log that a program still writes, once it is larger than max_bytes.

    The program must have it open for appending. What it writes in this moment can be lost."""
    try:
        if path.stat().st_size <= max_bytes:
            return
        with path.open("r+b") as log:
            size = log.seek(0, os.SEEK_END)
            log.seek(size - KEPT_LOG_BYTES)
            end = log.read()
            log.truncate(0)
            log.seek(0)
            log.write(LOG_TRIMMED + b"\n" + end)
    except OSError:
        pass  # the campaign goes on


def _kept_parts(max_bytes: int) -> tuple[int, int]:
    """How much of the start and of the end of an output is kept: most of it from the start, and all that a crash report is read from."""
    tail = min(max_bytes // 8, max(1 << 20, max_bytes - (16 << 20)))
    return max_bytes - tail, tail


def free_middle(path: Path, max_bytes: int) -> None:
    """Give back the disk space of what cut_output will leave out of an output that a program still writes.

    The file keeps its length, and what is left of it its place, so the program and its readers notice nothing. Where the
    file system can't do this, the space comes back when the program has ended."""
    head, tail = _kept_parts(max_bytes)
    with contextlib.suppress(OSError, AttributeError), path.open("r+b") as log:
        size = os.fstat(log.fileno()).st_size
        if os.fstat(log.fileno()).st_blocks * 512 > 2 * max_bytes:
            # 3: FALLOC_FL_KEEP_SIZE and FALLOC_FL_PUNCH_HOLE
            ctypes.CDLL(None).fallocate(log.fileno(), 3, ctypes.c_int64(head), ctypes.c_int64(size - tail - head))


def cut_output(path: Path, max_bytes: int) -> int | None:
    """Keep only the start and the end of an output that is larger than max_bytes, with a line between them that says so.

    Returns how many bytes the program wrote if some of them are gone now."""
    size = path.stat().st_size
    if size <= max_bytes:
        return None
    head, tail = _kept_parts(max_bytes)
    with path.open("r+b") as log:
        log.seek(size - tail)
        end = log.read()
        log.seek(head)
        log.write(f"\n[SPT left out {size - head - tail} bytes here. --max-output-mb says how much is kept]\n".encode() + end)
        log.truncate()
    return size


def thin_afl_log(path: Path) -> None:
    """Keep one of AFL++'s status lines for each minute, and the last one before the end or a new start. No other line is
    left out, nor a status line that follows a target's output in the same line.

    Like trim_log, for a log that is open for appending, and what is written in this moment can be lost."""
    try:
        with path.open("r+b") as log:
            text = log.read()
            kept: list[bytes] = []
            done = 0  # up to where text is in kept
            minute = None
            spare = None  # a status line of a known minute, which goes if a later one follows
            for line in AFL_STATUS_RE.finditer(text):
                if line[1] is None:
                    minute = spare = None
                    continue
                if spare is not None:
                    kept.append(text[done:spare.start()])
                    done = spare.end()
                spare = line if line[1] == minute else None
                minute = line[1]
            if not kept:
                return
            if not text.startswith(AFL_LOG_THINNED):
                kept.insert(0, AFL_LOG_THINNED + b"\n")
            text = b"".join([*kept, text[done:], log.read()])  # the last is what was written meanwhile
            log.truncate(0)
            log.seek(0)
            log.write(text)
    except (OSError, MemoryError):
        pass  # the campaign goes on


def libfuzzer_fuzzed(log: Path, again: str) -> bool:
    """Whether the last process of this log got through the inputs that it began with."""
    try:
        with log.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as text:
            start = max(0, text.rfind(again.encode()))
            # Without its beginning, a log is so long that it must have.
            return LIBFUZZER_FUZZES_RE.search(text, start) is not None or (start == 0 and log_was_trimmed(log))
    except (OSError, ValueError):  # an empty file can't be mapped
        return False


def log_was_trimmed(path: Path) -> bool:
    try:
        with path.open("rb") as log:
            return log.read(len(LOG_TRIMMED)) == LOG_TRIMMED
    except OSError:
        return False  # a job that is stopped before its engine starts has no log


def run_managed(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
    stdout_path: Path,
    cancel_event: threading.Event | None = None,
    heartbeat_cb: Callable[[float], None] | None = None,
    heartbeat_interval: float = 5.0,
    stop_grace_seconds: float = 3.0,
    signal_leader_only: bool = False,
    stop_signal: int = signal.SIGTERM,
    pass_fds: tuple[int, ...] = (),
    trim_logs: Sequence[Path] = (),
) -> tuple[int, bool, str, bool]:
    """Run a child command with graceful SIGTERM cancellation, timeout, and heartbeats.

    The timeout is measured on the monotonic clock, so a step of the wall clock (NTP, a VM or WSL
    resync) does not shorten or lengthen it. At the timeout the child gets stop_grace_seconds to exit
    after SIGTERM; a cancellation always gets 5 seconds, so a supervisor's stop grace is enough to
    write the job's reports. See _terminate_process_group for signal_leader_only.
    While it runs, only the end of a very long log in trim_logs is kept (see trim_log).
    The child inherits pass_fds, such as a lock that it must go on holding if this process dies.
    Returns (exit_code, timed_out, signal_name, cancelled). A timed-out run returns exit code 124,
    with signal "SIGKILL" if the child outlived its grace and had to be killed.
    """
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    deadline = started + timeout
    next_hb = started + max(heartbeat_interval, 0.5)
    cancelled = False
    timed_out = False
    killed = False

    if cancel_event is not None and cancel_event.is_set():
        return 0, False, "", True

    stdout_path.unlink(missing_ok=True)
    with stdout_path.open("ab") as out_fh:
        popen_kwargs: dict[str, Any] = {
            "cwd": cwd,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": out_fh,
            "stderr": subprocess.STDOUT,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        if pass_fds:
            popen_kwargs["pass_fds"] = pass_fds
        proc = subprocess.Popen(cmd, **popen_kwargs)
        try:
            while proc.poll() is None:
                now = time.monotonic()
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    _terminate_process_group(
                        proc, grace_seconds=5.0, leader_first=signal_leader_only, stop_signal=stop_signal
                    )
                    break
                if now >= deadline:
                    timed_out = True
                    killed = _terminate_process_group(
                        proc, grace_seconds=stop_grace_seconds, leader_first=signal_leader_only, stop_signal=stop_signal
                    )
                    break
                if heartbeat_cb is not None and now >= next_hb:
                    try:
                        heartbeat_cb(round(now - started, 2))
                    except Exception:  # noqa: BLE001 - progress reporting must never stop the child
                        # Reading engine stats or writing the heartbeat failed; stop
                        # reporting progress and let the supervised run continue.
                        heartbeat_cb = None
                    next_hb = now + max(heartbeat_interval, 0.5)
                for log in trim_logs:
                    trim_log(log)
                time.sleep(0.2)
        finally:
            if proc.poll() is None:
                _terminate_process_group(
                    proc, grace_seconds=stop_grace_seconds, leader_first=signal_leader_only, stop_signal=stop_signal
                )

    if timed_out:
        return 124, True, "SIGKILL" if killed else "", False
    rc = proc.returncode if proc.returncode is not None else -1
    sig = signal_name_from_exit(rc)
    return rc, False, sig, cancelled


def emit_manifest(artifacts_dir: Path, job_id: str, *, quiet: bool = False) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            str(MANIFEST_EMITTER),
            "--artifacts-dir",
            str(artifacts_dir),
            "--job-id",
            job_id,
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    watched = drawn()
    # A drawn result says where the files are.
    if proc.stdout and not quiet and not watched:
        say(proc.stdout.rstrip("\n"))
    # What the list lacks is never kept back. A dashboard or a drawn result would hide it now, so there it waits for the end.
    if proc.stderr:
        UNLISTED.append(proc.stderr.rstrip("\n"))
    if quiet or dashboard is None and not watched:
        say_unlisted()


UNLISTED: list[str] = []


def say_unlisted() -> None:
    """Name the files that are there and that the list of files does not have."""
    while UNLISTED:
        say(UNLISTED.pop(0))


def has_crash_marker(text: str) -> bool:
    return any(marker in text for marker in CRASH_TEXT_MARKERS)


# ---------------------------------------------------------------------------
# ID 25: Native Fuzzing (libFuzzer + AFL++, extensible for future engines)
# ---------------------------------------------------------------------------


def _parse_afl_stats(stats_path: Path) -> dict[str, int]:
    stats: dict[str, int] = {}
    if not stats_path.is_file():
        return stats
    for line in stats_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if value.isascii() and value.isdigit():
            stats[key] = int(value)
    return stats


def _afl_details(stats_path: Path) -> dict[str, int | float]:
    """What AFL++ says of its work beyond the counts, under the names of a heartbeat. Without what it does not say."""
    if not stats_path.is_file():
        return {}
    said: dict[str, float] = {}
    for line in stats_path.read_text(encoding="utf-8", errors="replace").splitlines():
        key, _, value = line.partition(":")
        if re.fullmatch(r"[0-9]{1,15}(\.[0-9]{1,6})?%?", value.strip()):
            said[key.strip()] = float(value.strip().rstrip("%"))
    details: dict[str, int | float] = {}
    # The speed of the last minute, which AFL++ knows only after one.
    speed = said.get("execs_ps_last_min") or said.get("execs_per_sec")
    if speed and said.get("run_time", 1):  # in its first second, AFL++ divides by nearly nothing
        details["execs_per_second"] = round(speed, 1)
    for name, key in (("edges_found", "edges_found"), ("corpus_count", "corpus_count"), ("corpus_waiting", "pending_total"),
                      ("rounds_done", "cycles_done"), ("timeout_count", "total_tmout")):
        if key in said:
            details[name] = int(said[key])
    if said.get("total_edges", AFL_ANY_PROGRAM) != AFL_ANY_PROGRAM:
        details["edges_total"] = int(said["total_edges"])
    if "stability" in said:
        details["stability_percent"] = said["stability"]
    # Both are times of AFL++'s clock. Before the first find, last_find is the start.
    if said.get("corpus_found") and said.get("last_find") and "last_update" in said:
        details["seconds_since_new_input"] = max(0, int(said["last_update"] - said["last_find"]))
    return details


# "#1024	NEW    cov: 12 ft: 13 corp: 5/10b lim: 4 exec/s: 512 rss: 30Mb". libFuzzer leaves out what it has not got yet.
LIBFUZZER_LINE_RE = re.compile(
    r"^#[0-9]+\t[A-Za-z]+ +cov: ([0-9]{1,15}) ft: [0-9]+ corp: ([0-9]{1,15})/.*? exec/s: ([0-9]{1,15}) ", re.MULTILINE)
LIBFUZZER_EDGES_RE = re.compile(r"^INFO: Loaded [0-9]+ modules? +\(([0-9]{1,12}) (?:inline 8-bit counters|guards)\)", re.MULTILINE)
LIBFUZZER_SPEED_RE = re.compile(r"^stat::average_exec_per_sec: +([0-9]{1,15})$", re.MULTILINE)


def _libfuzzer_details(log_text: str) -> dict[str, int | float]:
    """The same from the end of a libFuzzer log."""
    details: dict[str, int | float] = {}
    lines = LIBFUZZER_LINE_RE.findall(log_text)
    if lines:
        details.update(edges_found=int(lines[-1][0]), corpus_count=int(lines[-1][1]))
    if loaded := LIBFUZZER_EDGES_RE.findall(log_text):
        details["edges_total"] = int(loaded[-1])
    speeds = [int(found) for found in LIBFUZZER_SPEED_RE.findall(log_text)] or [int(line[2]) for line in lines[-1:]]
    if speeds and speeds[-1]:
        details["execs_per_second"] = speeds[-1]
    return details


AFL_ANY_PROGRAM = 65536  # what AFL++ says of every program from GCC, whatever its size, and of one without code that it can see
FEW_EDGES, FEW_SHARE = 50, 0.05  # of a program that rejects every input, a fuzzer reaches no more. Both must hold
FEW_RUNS, FEW_SECONDS = 10_000, 10  # before that, it can still be on its way
SLOW_RUNS, SLOW_SECONDS = 1_000, 300  # the same for a slow program


def with_few_edges(details: dict[str, Any], runs: int, seconds: float, *, last: bool = False,
                   crashed: bool = False) -> dict[str, Any]:
    """These numbers, and whether the campaign got nearly nowhere. That is not said of a program whose size is not known.

    A crash at the first checks is another reason to get no further, and the result has it anyway. A total of 0 means that no
    code that ran was compiled for the fuzzer. It then runs blind, crash or not."""
    found, total = details.get("edges_found"), details.get("edges_total")
    if not found or total is None:
        return details
    if not total:
        return {**details, "few_edges": True}
    enough = runs >= FEW_RUNS and (last or seconds >= FEW_SECONDS) or runs >= SLOW_RUNS and seconds >= SLOW_SECONDS
    return {**details, "few_edges": enough and not crashed and found <= FEW_EDGES and found < total * FEW_SHARE}


def few_edges_text(details: dict[str, Any], runs: int) -> str:
    """Why a campaign gets nowhere, and what to do about it."""
    if not details["edges_total"]:
        return (f"The fuzzer runs blind: {runs:,} runs reached nothing that it can see, because the code that ran was not "
                f"compiled for it, only linked. {BLIND_ADVICE}.")
    return (f"The fuzzer gets almost nowhere: {runs:,} runs reached {details['edges_found']:,} edges, and the program has about "
            f"{details['edges_total']:,}. Most often it rejects every input at its first checks. {FEW_EDGES_ADVICE}.")


FEW_EDGES_ADVICE = (
    "Give it valid inputs with --corpus, such as recorded messages or those of your tests. Leave out a checksum or signature "
    "in the build that you fuzz, because changed inputs never have the right one. If both are fine, look whether the harness "
    "passes the input to the code that you mean")
BLIND_ADVICE = (
    "Compile the program and your own libraries with afl-gcc-fast or afl-clang-fast, not only the harness. A build script that names gcc or "
    "/usr/bin/gcc itself takes no notice of CC, so look at its compile lines, for example with make V=1 or ninja -v")


def _engine_lines(details: dict[str, int | float], corpus_count: int) -> list[str]:
    """What these say in a summary: how well the campaign covered the target, and whether more time is worth it."""
    lines = []
    if "edges_found" in details:
        lines.append(f"- Edges reached (branches of the program's code): {details['edges_found']:,}"
                     + (f" of about {details['edges_total']:,}" if details.get("edges_total") else ""))
    if "seconds_since_new_input" in details:
        lines.append(f"- Last new input: {clock_text(details['seconds_since_new_input'])} before the end")
    if "rounds_done" in details:
        lines.append(f"- Full rounds through the inputs: {details['rounds_done']:,}, with {details.get('corpus_waiting', 0):,} "
                     f"of {details.get('corpus_count', corpus_count):,} inputs still waiting for their first")
    if "stability_percent" in details:
        lines.append(f"- Stability (the same input takes the same way): {details['stability_percent']:g}%")
    return lines


def _collect_crashes(
    engine: str,
    target_label: str,
    raw_dir: Path,
    evidence_dir: Path,
    out_json: Path,
    below_evidence: bool = False,
    target_args: Sequence[str] = (),
    saved: Sequence[tuple[Any, ...]] = (),
) -> tuple[int, int, list[str]]:
    """Copy the saved inputs: crashes to evidence_dir, and hangs to a folder beside it.

    With below_evidence the replay commands name an input from the folder of both. saved has the inputs with their kind,
    and with the crash key if the log of the process that saved one has it, and what else crashes.json says of it.
    """
    evidence_dir.mkdir(parents=True, exist_ok=True)
    hangs_dir = evidence_dir.with_name("hangs")
    crashes: list[dict[str, Any]] = []
    replay_commands: list[str] = []
    hang_count = 0

    def add_item(src: Path, kind: str, crash_key: dict[str, Any] | None = None, views: dict[str, Any] | None = None) -> None:
        nonlocal hang_count
        if not src.is_file() or src.is_symlink():
            return
        digest = hash_regular_file(src)
        idx = len(crashes) + 1
        safe_name = f"{kind}-{idx}-{safe_filename(src.name)}"
        folder = hangs_dir if kind == "hang" else evidence_dir
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / safe_name
        shutil.copyfile(src, dest)
        replay_cmd = command_text(target_label, target_args, f"{folder.name}/{dest.name}" if below_evidence else dest.name)
        replay_commands.append(replay_cmd)
        crashes.append(
            {
                "id": f"{engine}-{kind}-{idx}",
                "path": dest.as_posix(),
                "sha256": digest,
                "engine": engine,
                "kind": kind,
                "file_time": file_time(src),
                **({"found_by": src.parent.parent.name} if engine == "afl" else {}),
                "crash_key": crash_key,
                "replay_command": replay_cmd,
                **(views or {}),
            }
        )
        if kind == "hang":
            hang_count += 1

    for item in saved:
        add_item(*item)

    write_json(out_json, {"schema_version": SCHEMA_VERSION, "crashes": crashes}, exclusive=False)
    crash_count = sum(1 for item in crashes if item["kind"] == "crash")
    return crash_count, hang_count, replay_commands


def _two_views(item: dict[str, Any]) -> str:
    """What AFL++ said of a saved input and what the target itself did with it, if that is not the same."""
    said, again = (item.get("engine_report") or {}).get("kind"), item.get("run_again")
    if said is None or again in (said, "failed", "not_run"):
        return ""
    build, process = item["engine_report"]["build"], item["engine_report"]["process"]
    found = "a hang, because it took longer than the time limit" if said == "hang" else "a crash"
    where = f" in the {build} build" if build not in ("", "target") else ""
    did = {"crash": "crashed", "hang": "did not end in time", "ended": "ended in time and did not crash"}[again]
    return f" AFL++ saved it as {found}{where} (process {process}). When SPT ran it again, the target itself {did}."


def _hang_again(item: dict[str, Any]) -> str:
    """Whether the program ends at all with a saved hang, as far as the campaign knows."""
    if item.get("run_again") == "ended":
        return ""   # _two_views() says it
    if "took_seconds" in item:
        return f"When SPT ran it again, it ended after {seconds_text(item['took_seconds'])}. "
    if "waited_seconds" in item:
        return f"When SPT ran it again, it had not ended after {seconds_text(item['waited_seconds'])}. "
    return "It is not known whether it ends later. "


def _views_lines(listed: Path) -> list[str]:
    """For a summary: in how many saved inputs AFL++ and the target itself did not agree."""
    counts = collections.Counter(
        (item["engine_report"]["kind"], item["run_again"]) for item in json.loads(listed.read_text(encoding="utf-8"))["crashes"]
        if "engine_report" in item)
    texts = {
        ("hang", "crash"): "{} of the crashes: AFL++ saved a hang, because the input took longer than the time limit of AFL++. The target itself crashes with it",
        ("crash", "ended"): "{} of the crashes: did not happen again when SPT ran the input once more. Such a crash can depend on timing, on earlier inputs or on the build that AFL++ ran, so it still counts",
        ("crash", "hang"): "{} of the crashes: not seen again. When SPT ran the input once more, the target had not ended when the time was over. It still counts",
        ("hang", "ended"): "{} of the hangs: did not happen again when SPT ran the input once more. The computer may just have been busy. It can also depend on timing, on earlier inputs or on the build that AFL++ ran, so it still counts",
    }
    return [f"- {text.format(counts[pair])}" for pair, text in texts.items() if counts[pair]]


def _fuzz_findings(
    engine: str, crashes: list[dict[str, Any]], report: dict[str, Any] | None, position: int | None = 0,
    others: Sequence[tuple[dict[str, Any], int | None]] = (), input_reports: dict[str, dict[str, Any]] | None = None, allowed_seconds: float = 1.0,
) -> list[dict[str, Any]]:
    """The findings of a campaign: the reports of libFuzzer's log, and each saved input that no report is about.

    position is the place in crashes of the input that the report is about, or None if it was not saved. others are the
    logs of more processes that crashed, each with its position. input_reports are those of saved inputs that
    crashed the target when SPT ran them again, by the hash of the input. allowed_seconds is how long the engine lets an input take."""
    import crash_report

    findings: list[dict[str, Any]] = []
    name = ENGINE_NAMES.get(engine, engine)
    unexplained = {number: (item, "evidence/" + "/".join(Path(item["path"]).parts[-2:])) for number, item in enumerate(crashes)}
    if report is not None:
        fatal = any(event["fatal"] for event in report["events"])
        findings = crash_report.log_findings(
            report, f"{engine}.log", log=f"raw/{report['log']}",
            saved_input=unexplained.pop(position, (None, ""))[1] if fatal else "",
        )
        for other, place in others:
            if events := [event for event in other["events"] if event["fatal"]]:
                findings += crash_report.log_findings(
                    {**other, "events": events, "events_omitted": 0}, other["log"], log=f"raw/{other['log']}",
                    saved_input=unexplained.pop(place, (None, ""))[1])
        if not report["readable"]:
            finding = crash_report.crash_without_report(f"{engine}.log", "unknown", report["limitation"])
            findings.append({**finding, "rule_id": "engine-log-not-read", "severity": "medium",
                             "title": f"The log of {name} could not be read"})
    # Findings of the same bug become one, with the text of the first. That is one that the engine saw in another way.
    for item, saved_input in sorted(unexplained.values(), key=lambda entry: (entry[0].get("engine_report") or entry[0])["kind"] == entry[0]["kind"]):
        hang, views = item["kind"] == "hang", _two_views(item)
        if report := (input_reports or {}).get(item["sha256"]):
            events = [event for event in report["events"] if event["fatal"]]
            for finding in crash_report.log_findings({**report, "events": events}, item["sha256"], log=f"raw/{report['log']}", saved_input=saved_input):
                findings.append({**finding, "message": finding["message"] + views,
                                 "raw": {**finding["raw"], **({"engine_report": item["engine_report"]} if "engine_report" in item else {})}})
            continue
        finding = crash_report.crash_without_report(
            item["sha256"], "timeout" if hang else "unknown",
            f"{name} saved an input that {f'did not finish in {seconds_text(allowed_seconds)}' if hang else 'crashes the target'}: {saved_input}. "
            f"{_hang_again(item) if hang else ''}No log says where. Replay it against a build with sanitizers.{views}",
        )
        # The conversion of saved reports calls an AFL++ crash file by this name too.
        finding.update(id=f"{engine}-{item['kind']}-{item['sha256'][:16]}", rule_id=f"{engine}-{item['kind']}",
                       title=f"{name} saved an input that {'did not finish in time' if hang else 'crashes the target'}")
        if hang:
            finding["severity"] = "medium"  # a busy machine can be the reason
            finding["input_time"] = {"allowed_seconds": allowed_seconds, **{key: item[key] for key in ("took_seconds", "waited_seconds") if key in item}}
        findings.append(finding)
    return findings


def shown_text(text: str) -> str:
    """Text of a log or a file name for a terminal, which would obey some control characters in it."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "?", text)


def markdown_table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    """The lines of a table that is also easy to read as plain text."""
    cells = [[" ".join(shown_text(cell).split()).replace("|", "\\|") for cell in row] for row in (header, *rows)]
    widths = [max(map(len, column)) for column in zip(*cells)]
    lines = ["| " + " | ".join(cell.ljust(width) for cell, width in zip(row, widths)) + " |" for row in cells]
    return [lines[0], "| " + " | ".join("-" * width for width in widths) + " |", *lines[1:]]


def _crashes_without_cause(findings: list[dict[str, Any]]) -> int:
    """How many saved crashes no log explains. AFL++ never says why an input crashes, so SPT runs it again, which can fail, and a log of libFuzzer can lack it."""
    return sum(item["rule_id"] in UNEXPLAINED_CRASHES for item in findings)


def _bug_table(findings: list[dict[str, Any]]) -> list[str]:
    """The different bugs that the logs of a job name, for its summary. A crash that no log explains is not one."""
    import crash_report

    unknown = _crashes_without_cause(findings)  # in no row, and the heading must not look as if they were
    findings = [item for item in findings if item["rule_id"] not in UNEXPLAINED_CRASHES]
    crashes = [item for item in crash_report.job_findings(findings) if item["rule_id"].startswith("crash-")]
    bugs = [item for item in crashes if "raw" in item]
    unexplained = sum(item["occurrences"] for item in crashes if "raw" not in item)
    without_report = ["", f"Crashes without a report that says where: {unexplained}. They can be one bug or many. "
                      "Replay them on a build with sanitizers."] if unexplained else []
    if not bugs:
        return without_report
    bugs.sort(key=lambda item: (item["severity"] != "high", -item["occurrences"]))
    rows, places = [], []
    for item in bugs[:MAX_SUMMARY_BUGS]:
        place, names = _stack_text(item)
        asked = (item.get("raw") or {}).get("requested_bytes")
        problem = item["title"].removeprefix("Program error: ")
        raw = item.get("raw") or {}
        later = ", probably follows from another" if raw.get("probably_follows") else ", after another error" if raw.get("after_another_error") else ""
        rows.append((
            str(item["occurrences"]), problem + (f", {crash_report.size_text(asked)}" if asked is not None else "") + later,
            place or "not known", names or "not known", (item.get("evidence") or {}).get("file", ""),
        ))
        places.append(place)
    lines = ["", f"## Different bugs: {len(bugs)}{', maybe more' if unknown else ''}", "",
             *([f"Not listed here: {unknown:,} of the saved crashes, because no log says why they crash. "
                "They can be other bugs. Replay the crashes to see all of them.", ""] if unknown else []),
             *markdown_table(("Times", "Problem", "Place", "Function < its callers", "Full report"), rows)]
    if len(bugs) > len(rows):
        lines += ["", f"{len(bugs) - len(rows)} more are in tool-result.json."]
    if len(set(filter(None, places))) < len([place for place in places if place]):
        lines += ["", "Rows with the same place can be one bug that is reached through different callers."]
    return lines + without_report


def _hang_place(log: Path) -> dict[str, Any]:
    """Where a program was when it ran out of time, as a finding says it. Empty if its log does not name a function."""
    import crash_report

    report = crash_report.read_report(log)
    # Only the answer to the signal. A crash that was reported before it says nothing about the place.
    aborts = [event for event in report["events"] if event["fatal"] and event["crash_type"] == "ABRT"]
    if not aborts or not aborts[-1]["crash_key"]["stacks"]:
        return {}
    (found, *_) = crash_report.log_findings({**report, "events": aborts[-1:]}, log.name)
    return {name: found[name] for name in ("location", "logical_locations") if name in found}


def _report_before_limit(log: Path, size: int, program: dict[str, str]) -> dict[str, Any]:
    """What a program that ran out of time had reported by then.

    size is how much of its log was there. What follows can be the answer to SIGABRT, which is no crash of its own and
    can make an earlier report look like the end of the program, so it is not read."""
    import crash_report

    with log.open("rb") as stream:
        text = stream.read(min(size, crash_report.HEAD_BYTES))
        if size > len(text):
            stream.seek(max(len(text), size - crash_report.TAIL_BYTES))
            text += stream.read(size - stream.tell())
    return crash_report.parse_log(text.replace(b"\x00", b"?"), binary=program)


def _stack_text(finding: dict[str, Any]) -> tuple[str, str]:
    location = finding.get("location") or {}
    place = f"{location['file'].rsplit('/', 1)[-1]}:{location.get('line_start', '?')}" if location else ""
    return place, " < ".join(name["fully_qualified_name"] for name in finding.get("logical_locations", ()))


def _errors_in_order(events: list[dict[str, Any]]) -> list[str]:
    """The errors of a log that has several, with the test that ran and what each one probably follows from."""
    import crash_report

    events = [event for event in events if event["same_place_as"] is None]
    if len(events) < 2:
        return []
    rows = []
    for event in events[:MAX_SUMMARY_BUGS]:
        follows, seen = event["probably_follows"], event["seen"]
        tests = list(dict.fromkeys(one["test"] for one in seen if one["test"]))
        rows.append((
            f"line {event['line']}", f"{event['kind']}{', ' + event['access'] if event['access'] else ''}", event["source_location"].rsplit("/", 1)[-1] or "not known",
            f"{event['occurrences']} times" if event["occurrences"] > 1 else "once", ", ".join(tests[:2]) + (f" and {len(tests) - 2} more" if len(tests) > 2 else ""),
            f"line {follows['line']}: {crash_report.FOLLOWS[follows['why']]}" if follows else "",
        ))
    later = sum(event["probably_follows"] is not None for event in events)
    return [
        "", "## The errors, in order", "",
        *markdown_table(("Where in the log", "Error", "Place", "How often", "Test", "Probably follows from the one at"), rows),
        *(["", f"{len(events) - len(rows)} more are in crash-triage.json."] if len(events) > len(rows) else []),
        *(["", f"Start with those that follow from no other: {len(events) - later} of {len(events)}. The rest may be gone when those are fixed."] if later else []),
    ]


def _hang_table(findings: list[dict[str, Any]]) -> list[str]:
    """Where the inputs hang that did not finish. The function counts, because a loop can be stopped at any of its lines."""
    hangs: dict[str, list[dict[str, Any]]] = {}
    for item in findings:
        if item["rule_id"] == "replay-timeout" and item.get("logical_locations"):
            hangs.setdefault(_stack_text(item)[1], []).append(item)
    if not hangs:
        return []
    rows = sorted(((str(len(items)), _stack_text(items[0])[0] or "not known", names, items[0]["evidence"]["file"])
                   for names, items in hangs.items()), key=lambda row: -int(row[0]))
    more = len(rows) - MAX_SUMMARY_BUGS
    return ["", "## Where they were at the time limit", "",
            *markdown_table(("Times", "Place", "Function < its callers", "Full report"), rows[:MAX_SUMMARY_BUGS]),
            *(["", f"{more} more are in tool-result.json."] if more > 0 else []),
            "", "This is one moment of each run, so one endless loop can be in several rows. With threads it is only one of them, mostly the main one."]


def files_section(root: str, files: Sequence[tuple[str, str]]) -> list[str]:
    """Where the results are, below the output folder of the job."""
    width = max(len(name) for name, _ in files)
    return ["", f"## Files, in {root} of the output folder", "", *(f"- {name.ljust(width)}  {text}" for name, text in files)]


def print_result(report: dict[str, Any], summary: Path, log: str) -> None:
    """End a job. A person gets the summary, the file that the job wrote. A program that reads stdout gets
    the answer of job-report.json there, as one line. If stdout is no terminal, nobody knows who reads it: then the summary goes to
    stderr, after the line, so that it is the last thing on a screen that shows both."""
    if sys.stdout is not None and sys.stdout.isatty():
        give_screen()
        say_unlisted()
        if drawn_result(report, summary, log):
            return
        stream = sys.stdout
    else:
        # What was said before comes first, as long as someone reads it.
        end = time.monotonic() + 1
        while screen is not None and screen.busy() and time.monotonic() < end:
            time.sleep(0.01)
        print(json.dumps(job_answers.of(report)) + "\n", end="", flush=True)  # in one piece: stderr can go to the same place
        give_screen()
        say_unlisted()
        stream = sys.stderr
        time.sleep(STREAM_ORDER_SECONDS)
    if summary.is_file():
        # Without the marks around a command, which would only get in the way of who copies it.
        say(re.sub(r"^```[a-z]*\n", "", shown_text(summary.read_text(encoding="utf-8")), flags=re.MULTILINE), stream)
    if report.get("error_code") == "NO_INPUT_RAN":   # as the drawn result has it
        say(f"The job did all its work. Its exit code is {report['exit_code']}, because no input ran to its end in time.", stream)
    elif report["status"] == "error":
        code = f"{report['error_code']}: " if report.get("error_code") else ""
        where = f"\nThe log is {log} in the output folder." if log else ""
        say(f"The job failed. {code}{report.get('message', '')}{where}", stream)
    elif report["status"] == "failure":
        because = f", because {report['failure_means']}" if report.get("failure_means") else f": {report.get('message', '')}"
        say(f"The job did all its work. Its exit code is {report['exit_code']}{because}.", stream)


def drawn_result(report: dict[str, Any], summary: Path, log: str, *, on_host: bool = False) -> bool:
    """Show the result to a person, if the terminal can draw it. A fault in that must not cost the summary."""
    try:
        if not drawn():
            return False
        import qa_result

        qa_result.show(report, summary, log, on_host=on_host)
    except Exception as exc:  # noqa: BLE001 - whatever it is, the summary follows
        say(f"This screen could not show the result ({type(exc).__name__}). The job itself says:")
        return False
    return True


def _runtime_errors(report: dict[str, Any]) -> tuple[int | None, list[dict[str, Any]]]:
    """How many different errors the log of a campaign reports that did not stop it, and the first ones."""
    import crash_report

    if not report["readable"]:
        return None, []
    errors = [event for event in report["events"] if not event["fatal"] and event["same_place_as"] is None]
    return (
        len(errors) + report["events_distinct"] - len(report["events"]),
        [crash_report.listed_report(event) for event in errors[:MAX_RUNTIME_ERRORS]],
    )


def target_command(target: str, target_args: Sequence[str], input_arg: str) -> list[str]:
    """The command that runs a target on an input. "@@" in an argument is the input. Without one, it goes last."""
    args = list(target_args)
    if not any("@@" in arg for arg in args):
        args.append("@@")
    return [target, *(arg.replace("@@", input_arg) for arg in args)]


def command_text(target: str, target_args: Sequence[str], input_arg: str) -> str:
    """target_command as text. It is quoted for a shell only when there are arguments, as those can hold spaces."""
    command = target_command(target, target_args, input_arg)
    return shlex.join(command) if target_args else " ".join(command)


# "libx.so => /dir/libx.so (0x...)", "/lib64/ld-linux-x86-64.so.2 (0x...)" or "libx.so => not found". The
# kernel's linux-vdso.so.1 has no path, so it does not match.
LDD_LINE = re.compile(r"^\t(?:(?P<name>.+) => )?(?P<path>/.+?|not found)(?: \(0x[0-9a-f]+\))?$", re.MULTILINE)


def shared_libraries(binary: Path, work_dir: Path, env: dict[str, str]) -> dict[str, str] | None:
    """The SHA-256 of each shared library that the loader maps when binary starts, by name.

    Empty for a static program, and None when they cannot be listed, for example for a script. A library
    that is not found has an empty hash. One that the program opens later with dlopen is not listed.
    """
    with binary.open("rb") as fh:
        if fh.read(4) != b"\x7fELF":
            return None
    ldd = shutil.which("ldd", path=env.get("PATH"))
    if ldd is None:
        return None
    listing = work_dir / "ldd.log"
    rc, timed_out, _ = run_bounded(
        [ldd, os.path.abspath(binary)], cwd=work_dir, env=env, timeout=60, stdout_path=listing
    )
    text = read_bounded_text(listing)
    if timed_out or (rc != 0 and "not a dynamic executable" not in text):
        return None
    libraries: dict[str, str] = {}
    for line in LDD_LINE.finditer(text):
        path = line["path"]
        name = os.path.basename(line["name"] or path)
        libraries[name] = "" if path == "not found" else hash_regular_file(Path(os.path.realpath(path)))
    return dict(sorted(libraries.items()))


def package_libraries(library_dir: Path) -> dict[str, str]:
    """The SHA-256 of each library in a package, with those that the program opens later with dlopen."""
    return {item.name: hash_regular_file(item) for item in sorted(library_dir.iterdir())}


def _program_files(binary: Path, library_dir: Path | None) -> list[Path]:
    """The program and the shared libraries that it loads, with every one of a package."""
    import fuzz_package  # the qa-protocol image does not have this file

    files = {Path(os.path.realpath(binary)): None}
    with contextlib.suppress(OSError, subprocess.SubprocessError, fuzz_package.PackageError):
        loaded = fuzz_package.loaded_libraries(binary, None if library_dir is None else str(library_dir))
        files.update((Path(os.path.realpath(path)), None) for path in loaded.values() if path)
    if library_dir is not None:
        files.update((Path(os.path.realpath(item)), None) for item in library_dir.iterdir())
    return list(files)


def _package_target_libraries(binary: Path, library_dir: Path) -> dict[str, str]:
    """shared_libraries for a target from a package, with every library of the package."""
    import fuzz_package  # the qa-protocol image does not have this file

    libraries = {
        os.path.basename(name): hash_regular_file(Path(os.path.realpath(path))) if path else ""
        for name, path in fuzz_package.loaded_libraries(binary, str(library_dir)).items()
    }
    return dict(sorted({**libraries, **package_libraries(library_dir)}.items()))


NEW_BUILD_HINT = (
    "Another build is another campaign: start it with an empty --state-dir, and with --from-campaign to reuse the "
    "inputs of this one."
)


def _library_changes(before: dict[str, str], now: dict[str, str] | None) -> list[str]:
    if now is None:
        return ["its shared libraries can no longer be listed"]
    return [
        f"{name} " + ("is no longer loaded" if name not in now else "is new" if name not in before else "changed")
        for name in sorted(before.keys() | now.keys())
        if before.get(name) != now.get(name)
    ]


def _campaign_inputs(campaign: Path) -> tuple[dict[str, Any], list[Path]]:
    """The state of an earlier campaign and the inputs in its state directory, each content once."""
    file = campaign / "campaign-state.json"
    if campaign.is_symlink() or file.is_symlink() or not file.is_file():
        raise QAToolError("CAMPAIGN_MISSING", f"--from-campaign needs the state directory of a campaign: {campaign}")
    try:
        state = json.loads(file.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise QAToolError("STATE_CORRUPT", f"Cannot parse {file}: {exc}") from exc
    if not isinstance(state, dict):
        raise QAToolError("STATE_CORRUPT", f"Expected JSON object in {file}")
    if state.get("engine") not in ("afl", "libfuzzer"):
        raise QAToolError("STATE_CORRUPT", f"{file} names no known engine")
    folders = [campaign / "libfuzzer-corpus", campaign / LIBFUZZER_CRASHING]
    if state["engine"] == "afl":
        import fuzz_cores

        # Each process that took part has a folder of its own.
        # A process that was killed as it went on can have left inputs in _resume (see fuzz_cores.bring_back_inputs).
        processes = [campaign / "afl-state/default", *fuzz_cores.folders(campaign / "afl-state")[1:]]
        folders = [folder / name for folder in processes for name in ("queue", "_resume", fuzz_cores.LEFT_OUT)]
    inputs: dict[str, Path] = {}
    for folder in folders:
        if folder.resolve() != campaign.resolve() / folder.relative_to(campaign):
            raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink in the campaign: {folder}")
        for item in sorted(folder.iterdir()) if folder.is_dir() else []:
            if item.is_file() and not item.is_symlink():
                inputs.setdefault(hash_regular_file(item), item)
    return state, list(inputs.values())


def _check_seed(command: list[str], work_dir: Path, env: dict[str, str], seconds: float) -> str:
    """Run a libFuzzer target once on an input. "" if libFuzzer can go on after it, else "crash" or "hang".

    This follows libFuzzer: a report that does not end the program is no crash, and every exit code but 0 is one.
    """
    with (work_dir / "seed-check.log").open("wb") as log:
        proc = subprocess.Popen(
            command, cwd=work_dir, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            code = proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            # No wait for the dump: its signal is not needed, and a stopped job must end soon.
            return "crash" if _dumps_core(proc.pid) else "hang"
        finally:
            # End what the target started too, or it would run on beside the campaign.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()
    return "crash" if code else ""


def _seed_from_campaign(
    campaign: Path,
    *,
    engine: str,
    binary: Path,
    target_args: Sequence[str],
    work_dir: Path,
    seeds_dir: Path,
    rejected_dir: Path,
    seconds: float,
    cancelled: Callable[[], bool],
    progress: Callable[[], None],
    log_stream: Any,
    library_dir: Path | None = None,
    max_allocation_mb: int = DEFAULT_MAX_ALLOCATION_MB,
    input_seconds: float = 0.0,
) -> dict[str, Any]:
    """Copy the inputs of an earlier campaign to seeds_dir.

    AFL++ gets all of them. It tries each one as it begins, goes on without those that this target does not survive, and keeps
    them for a later build that does (see _afl_tried). libFuzzer would stop at such a seed. So SPT tries each one for it, and copies
    those to rejected_dir. That ends after `seconds`, and an input that was not checked by then is not used.
    """
    state, inputs = _campaign_inputs(campaign)
    env = clean_env(work_dir, {
        "ASAN_OPTIONS": REPLAY_ASAN_OPTIONS, "MSAN_OPTIONS": "abort_on_error=1:disable_coredump=0",
        "UBSAN_OPTIONS": "abort_on_error=1",
        **library_env(library_dir),
        **allocation_limit_env(binary, max_allocation_mb),
    })
    started = time.monotonic()
    counts = {"used": 0, "crash": 0, "hang": 0, "not_checked": 0}
    rejected: list[dict[str, str]] = []
    # Check copies, because the target can write to the file it gets.
    copy = work_dir / "seed-check.input"
    for number, item in enumerate(inputs):
        name = f"{number:06d}-{safe_filename(item.name)}"
        if engine == "afl":
            shutil.copyfile(item, seeds_dir / f"{CAMPAIGN_SEED}{name}")
            counts["used"] += 1
            continue
        if cancelled() or time.monotonic() - started >= seconds:
            counts["not_checked"] = len(inputs) - number
            break
        progress()
        shutil.copyfile(item, copy)
        # What libFuzzer reads after -ignore_remaining_args=1 is for the target.
        extra = ["@@", "-ignore_remaining_args=1", *target_args] if target_args else []
        result = _check_seed(target_command(str(binary), extra, str(copy)), work_dir, env, max(SEED_CHECK_SECONDS, input_seconds))
        if not result:
            shutil.copyfile(item, seeds_dir / f"{CAMPAIGN_SEED}{name}")
            counts["used"] += 1
            continue
        counts[result] += 1
        rejected_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(item, rejected_dir / name)
        rejected.append({"file": f"evidence/{rejected_dir.name}/{name}", "sha256": hash_regular_file(item), "reason": result})
    copy.unlink(missing_ok=True)
    earlier = {
        "engine": state["engine"],
        "target_sha256": state.get("target_sha256", ""),
        "last_job_id": state.get("last_job_id", ""),
        "input_count": len(inputs),
        "used_count": counts["used"],
        "crash_count": counts["crash"],
        "hang_count": counts["hang"],
        "not_checked_count": counts["not_checked"],
        "rejected": rejected,
    }
    print(f"--- inputs of the earlier campaign: {f'{len(inputs)} found' if engine == 'afl' else _used_text(earlier)} ---", file=log_stream, flush=True)
    return earlier


def _used_text(earlier: dict[str, Any]) -> str:
    return (f"{earlier['used_count']} of {earlier['input_count']} used, {earlier['crash_count']} crash this target, "
            f"{earlier['hang_count']} do not end in time, {earlier['not_checked_count']} not checked")


def _afl_tried(logs: Iterable[Path]) -> dict[str, str]:
    """What became of each input that AFL++ tried before it fuzzed, by its name in the queue: "" if the target survived it, else "crash"
    or "timeout". One that it was at when it was stopped is not there.

    Only the log says so. Of several processes, which can have other builds, a crash in one counts more than a timeout in another."""
    found: dict[str, str] = {}
    for log in logs:
        name = ""
        with contextlib.suppress(OSError, ValueError), log.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as text:  # an empty file can't be mapped
            for line in AFL_TRIED_RE.finditer(text):
                if line[1] is not None:
                    name = os.fsdecode(line[1])
                elif name:
                    found[name] = max(found.get(name, ""), (line[2] or b"").decode(), key=("", "timeout", "crash").index)
                    name = ""
    return found


def _rejected_seed_findings(earlier: dict[str, Any]) -> list[dict[str, Any]]:
    """A finding for each input that the earlier target survived and this one does not, up to a limit."""
    import crash_report

    findings = []
    for item in earlier["rejected"][:MAX_REJECTED_FINDINGS]:
        hang = item["reason"] == "hang"
        text = "does not finish in time" if hang else "crashes"
        finding = crash_report.crash_without_report(
            item["sha256"], "timeout" if hang else "unknown",
            f"An input that the target of the earlier campaign survived {text} with this one: {item['file']}. "
            "It was not used as a seed. Replay it for a report.",
        )
        finding.update(id=f"campaign-input-{item['reason']}-{item['sha256'][:16]}",
                       rule_id=f"campaign-input-{item['reason']}",
                       title=f"An input of the earlier campaign {text} with this target")
        if hang:
            finding["severity"] = "medium"  # a busy machine can be the reason
        findings.append(finding)
    return findings


def _file_identity(path: Path) -> tuple[int, int, int, int] | None:
    try:
        st = path.lstat()
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _afl_finding_files(default_dir: Path, sub: str) -> list[Path]:
    """Finding files that no job reported yet, in ``sub`` (crashes or hangs) and in AFL++'s ``sub.<time>`` backups."""
    found: list[Path] = []
    for folder in [default_dir / sub, *sorted(default_dir.glob(f"{sub}.*"))]:
        if folder.is_symlink() or not folder.is_dir() or folder.name.startswith(f"{sub}.reported-"):
            continue  # an earlier job reported those: see fuzz_cores.set_reported_aside
        for item in sorted(folder.glob("id:*")):
            if item.is_file() and not item.is_symlink() and "README" not in item.name:
                found.append(item)
    return found


def _build_fuzz_target(
    spec: EngineSpec,
    source_path: Path,
    work_dir: Path,
    env: dict[str, str],
    log_stream: Any,
    cancel_event: threading.Event | None = None,
) -> Path:
    if source_path.is_symlink() or not source_path.is_file():
        raise QAToolError("SOURCE_MISSING", f"Fuzz source file not found or symlink: {source_path}")
    build_dir = work_dir / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    binary = build_dir / f"{spec.name}_target"
    build_log = build_dir / "compile.log"
    # -g records the compile directory, which is new for every job. Record "." instead, so
    # that the same source gives the same binary and --resume accepts it.
    debug_flags = ["-g", "-fdebug-compilation-dir=."]
    if spec.name == "libfuzzer":
        cmd = [
            "clang",
            *debug_flags,
            "-O1",
            "-fsanitize=fuzzer,address,undefined",
            str(source_path),
            "-o",
            str(binary),
        ]
    elif spec.name == "afl":
        compiler = shutil.which("afl-clang-fast") or "afl-clang-fast"
        cmd = [compiler, *debug_flags, "-O1", str(source_path), "-o", str(binary)]
    else:
        raise UnsupportedEngineError("ENGINE_UNSUPPORTED", f"Cannot build for engine: {spec.name}")

    print(f"--- compile ({spec.name}) ---", file=log_stream, flush=True)

    def stop_when_asked() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise RunStopped

    try:
        rc, timed_out, _ = run_bounded(
            cmd,
            cwd=build_dir,
            env=env,
            timeout=math.inf,
            stdout_path=build_log,
            waiting=stop_when_asked,
            own_group=True,
        )
    except RunStopped:
        raise QAToolError("CANCELLED", f"The job was asked to end while it compiled {source_path.name}") from None
    echo_bounded(build_log, log_stream)
    if timed_out or rc != 0 or not binary.is_file():
        raise QAToolError(
            "COMPILE_FAILED",
            f"Compiling {source_path.name} with {spec.compiler} failed (exit={rc}, timeout={timed_out})",
        )
    return binary


def _afl_queue(folder: Path) -> list[Path]:
    """The inputs that an AFL++ process kept, if it ran before."""
    return [item for item in sorted((folder / "queue").glob("id:*")) if item.is_file() and not item.is_symlink()]


def _times(count: int) -> str:
    return f"{count} time{'s' * (count != 1)}"


def _group_exit(speaker: Any, timed_out: bool, cancelled: bool) -> tuple[int, str]:
    """The exit code and the signal of a campaign: those of the process that speaks for it. 124 at the time budget."""
    if timed_out:
        return 124, "SIGKILL" if speaker.killed else ""
    if speaker.exit_code is None:  # it was stopped before it started
        return 0, ""
    return speaker.exit_code, speaker.signal


def _error_mark(event: dict[str, Any]) -> tuple[str, ...]:
    # As in crash_report.Event.same_error, only UndefinedBehaviorSanitizer names the place of the error itself, and the
    # numbers in its text do not count. Others name the top of the stack, which can be a function such as memcpy.
    place = event["source_location"] if event["tool"] == "ubsan" else ""
    return event["tool"], event["kind"], place or event["crash_key"]["value"] or event["crash_type"]


def _add_survived_errors(report: dict[str, Any], other: dict[str, Any], stays: bool = True) -> bool:
    """Add the errors that only another log of the campaign has and that did not end the target. Each names its log.

    True if there was one that report did not have. Else the log goes, unless it stays anyway."""
    known = {_error_mark(event): event for event in reversed(report["events"])}
    if report["searched"] and not other["searched"]:
        report["searched"] = False
        if not (report["limitation"] or stays):  # its own text can go with the log
            report["limitation"] = "the log of a repeated crash was not searched to its end"
    new = []
    for event in other["events"]:
        mark = _error_mark(event)
        if event["fatal"] or event["same_place_as"] is not None:
            continue
        if mark in known:
            known[mark]["occurrences"] += event["occurrences"]
            continue
        known[mark] = {**event, "index": len(report["events"]) + 1000, "log": other["log"],
                       "frame_start": event["frame_start"] + len(report["frames"])}
        new.append(known[mark])
        report["events"].append(known[mark])
        report["events_distinct"] += 1
    if new:
        report["frames"].extend(other["frames"])
    if other["limitation"] and (new or stays):
        report["limitation"] = "; ".join(filter(None, (report["limitation"], f"{other['log']}: {other['limitation']}")))
    return bool(new)


# Lines AFL++ prints (with AFL_NO_UI) only once seed calibration is over and fuzzing has begun.
AFL_FUZZING_MARKERS = (b"Entering queue cycle", b"Fuzzing test case #")
# And those before that, about each input that it begins with. The last is about one that the target survived.
AFL_TRIED_RE = re.compile(rb"Attempting dry run with '(id:[^'\r\n]*)'|results in a (crash|timeout)|len = \d+, map size = ")


def afl_started_fuzzing(engine_log: Path, chunk_bytes: int = 1 << 20) -> bool:
    """Whether an AFL++ log shows the fuzzing loop began. The markers come early, so this rarely reads far."""
    if not engine_log.is_file() or engine_log.is_symlink():
        return False
    if log_was_trimmed(engine_log):
        return True
    overlap = max(len(m) for m in AFL_FUZZING_MARKERS)
    tail = b""
    with engine_log.open("rb") as fh:
        while chunk := fh.read(chunk_bytes):
            window = tail + chunk
            if any(m in window for m in AFL_FUZZING_MARKERS):
                return True
            tail = window[-overlap:]
    return False


def engine_ended_early(
    engine_seconds: float, planned_seconds: float, *, cancelled: bool, max_runs: int | None, stopped_at_crash: bool
) -> bool:
    """Whether a fuzzing engine stopped by itself well before its time budget.

    A cancellation, a run limit (max_runs) and --stop-at-crash end a campaign early on purpose. Else it runs its whole
    budget, findings or not, so one that ends early has died: its findings are still real, but the campaign covered less
    than it says.
    """
    if cancelled or max_runs is not None or stopped_at_crash:
        return False
    if planned_seconds == NO_LIMIT:
        return True
    return engine_seconds < planned_seconds - max(5.0, planned_seconds * 0.1)


def run_fuzz_native(
    engine: str,
    *,
    target_path: Path | None,
    build_source: Path | None,
    corpus_dir: Path | None,
    allow_default_seed: bool,
    timeout_seconds: int,
    max_runs: int | None,
    raw_dir: Path,
    evidence_dir: Path,
    normalized_dir: Path,
    report_dir: Path,
    log_stream: Any,
    state_dir: Path | None = None,
    resume: bool = False,
    cancel_event: threading.Event | None = None,
    heartbeat_file: Path | None = None,
    heartbeat_interval: float = 5.0,
    job_id: str = "",
    findings: list[dict[str, Any]] | None = None,
    target_args: Sequence[str] = (),
    from_campaign: Path | None = None,
    library_dir: Path | None = None,
    package: dict[str, Any] | None = None,
    max_allocation_mb: int = DEFAULT_MAX_ALLOCATION_MB,
    progress: Progress | None = None,
    latest_file: Path | None = None,
    ending: Ending | None = None,
    replay_lines: Callable[[Path, Sequence[str], bool], list[str]] | None = None,
    cores: str = "1",
    stop_at_crash: bool = False,
    options: Any = None,
    variants: dict[str, tuple[Path, Path]] | None = None,
) -> tuple[dict[str, Any], str]:
    """Run a bounded offline native fuzzing campaign and emit normalized artifacts.

    findings, if given, gets the findings of the campaign. target_args are arguments for the target itself,
    see target_command. A libFuzzer target gets them where only its LLVMFuzzerInitialize reads them.
    from_campaign is the state directory of an earlier campaign, usually of another build. Its inputs become seeds
    of this new campaign if the target survives them. It is only read.
    library_dir and package belong to a target from a checked fuzz package: where its shared libraries are, and what
    the package's manifest says about the build.
    A target with AddressSanitizer that asks for more than max_allocation_mb at once ends there, which is a crash.
    progress, if given, tells the person who waits what happens. latest_file always holds the last heartbeat, and ending
    keeps the last one back.
    replay_lines, if given, gets the target, its arguments and whether there are only hangs, and says in the summary how to replay what was found.
    cores is "half", "all" or a number: the campaign runs one engine process on each. See fuzz_cores.plan.
    options are the engine_options.EngineOptions: what the person tells the engine beyond that.
    stop_at_crash ends the campaign with its first crash or hang. Else it goes on.
    variants are other builds of the target with their library folders, for AFL++ on several cores. See fuzz_cores.build_for.
    """
    import crash_report  # the qa-protocol image has this file but not these three
    import engine_options
    import fuzz_cores
    import fuzz_package

    spec = get_engine_spec(engine)
    options = options or engine_options.EngineOptions()
    options.check(spec.name)
    if (target_path is None) == (build_source is None):
        raise QAToolError("BAD_ARGS", "Specify exactly one of --target or --build-source")
    if spec.name == "libfuzzer" and any("@@" in arg for arg in target_args):
        raise QAToolError("BAD_ARGS", "A libFuzzer target gets its inputs in memory, so --target-arg cannot hold @@")
    check_timeout(timeout_seconds)
    fuzz_cores.check_cores(cores)
    if max_runs is not None and max_runs < 1:
        raise QAToolError("BAD_MAX_RUNS", "max_runs must be >= 1")
    if heartbeat_interval < 0.5:
        raise QAToolError("BAD_HEARTBEAT_INTERVAL", "heartbeat_interval must be >= 0.5")
    if resume and state_dir is None:
        raise QAToolError("RESUME_REQUIRES_STATE_DIR", "--resume requires --state-dir")
    if from_campaign is not None:
        if resume:
            raise QAToolError("BAD_ARGS", "--from-campaign starts a new campaign, so it cannot go with --resume")
        if state_dir is not None and state_dir.resolve() == from_campaign.resolve():
            raise QAToolError("BAD_ARGS", "Give the new campaign its own empty --state-dir, not that of --from-campaign")
    if state_dir is not None:
        prepare_state_dir(state_dir, resume=resume)
    if heartbeat_file is not None and heartbeat_file.is_symlink():
        raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink heartbeat file: {heartbeat_file}")

    check_max_allocation(max_allocation_mb)
    engine_name = ENGINE_NAMES.get(spec.name, spec.name)

    raw_dir.mkdir(parents=True, exist_ok=True)
    normalized_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)
    crashes_ev = evidence_dir / "crashes"
    seeds_ev = evidence_dir / "seeds"
    crashes_ev.mkdir(parents=True, exist_ok=True)
    seeds_ev.mkdir(parents=True, exist_ok=True)

    started = time.monotonic()
    started_at = utc_now()
    resumed = False
    cancelled = False
    fuzzing_started = no_input = False  # of AFL++. It had no input that it could change if the target survived none of them
    prev_state: dict[str, Any] = {}
    state_file = state_dir / "campaign-state.json" if state_dir is not None else None
    if state_file is not None and state_file.is_symlink():
        raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink state file: {state_file}")
    if state_file is not None and state_file.is_file():
        try:
            loaded = json.loads(state_file.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise QAToolError("STATE_CORRUPT", f"Cannot parse {state_file}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise QAToolError("STATE_CORRUPT", f"Expected JSON object in {state_file}")
        for key in ("run_count", "total_exec_count", "total_crash_count", "total_hang_count"):
            if key in loaded and (type(loaded[key]) is not int or loaded[key] < 0):
                raise QAToolError("STATE_CORRUPT", f"{key} in {state_file} is not a count")
        prev_state = loaded
        if not resume:
            raise QAToolError(
                "STATE_EXISTS",
                f"{state_file} already holds a campaign; pass --resume to continue it or use an empty --state-dir",
            )
    elif state_dir is not None:
        for engine_state in (state_dir / "libfuzzer-corpus", state_dir / "afl-state"):
            if engine_state.is_symlink() or (engine_state.is_dir() and any(engine_state.iterdir())):
                raise QAToolError(
                    "STATE_UNVERIFIED",
                    f"{engine_state} holds engine data without campaign-state.json, so its target cannot be "
                    "verified; use an empty --state-dir",
                )

    heartbeat = HeartbeatWriter(
        heartbeat_file,
        {"job_id": job_id, "tool": "fuzzing", "engine": spec.name, "planned_seconds": timeout_seconds,
         **({"planned_runs": max_runs} if max_runs is not None else {})},
        log_stream, progress, latest_file, ending,
    )

    def emit_hb(
        state_label: str, elapsed: float, execs: int = 0, crashes: int = 0, hangs: int = 0, **extra: Any
    ) -> None:
        heartbeat.emit(
            state=state_label,
            elapsed_seconds=elapsed,
            exec_count=execs,
            crash_count=crashes,
            hang_count=hangs,
            resumed=resumed,
            **extra,
        )

    # How the target was built: what its package says, or what this image's compiler does.
    build_facts = {
        "package": package,
        "compiler": "; ".join(package["compilers"]) if package is not None else spec.compiler,
        "instrumentation": package["instrumentation"] if package is not None else spec.instrumentation,
        "sanitizers": package["sanitizers"] if package is not None else list(spec.sanitizers),
    }

    # What the earlier jobs of this campaign saved. The state of an older SPT does not say it.
    saved_before = {key: prev_state[key] for key in ("total_crash_count", "total_hang_count") if key in prev_state}
    if not prev_state:
        saved_before = {"total_crash_count": 0, "total_hang_count": 0}
    from_killed = {"crash": 0, "hang": 0}  # inputs of jobs that were killed before they could report them, with repeats
    # The inputs that AFL++ began with and that no job has tried yet, by process (see fuzz_cores.Rest). None before a job could say it, such as
    # after a kill. An older SPT does not say it. It went on as if all had been tried, and so does this one.
    untried: dict[str, list[str]] | None = prev_state.get("untried_inputs", {}) if prev_state else None

    def state_record(stop_label: str, run_count: int, total_execs: int, crashes: int = 0, hangs: int = 0) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "engine": spec.name,
            "target": target_label,
            "target_sha256": target_sha,
            "target_libraries": target_libraries,
            "variants_sha256": variant_sums,
            "target_args": list(target_args),
            "reported_findings_set_aside": True,
            **({"untried_inputs": untried} if spec.name == "afl" else {}),
            "from_campaign": started_from,
            "run_count": run_count,
            "total_exec_count": total_execs,
            **{key: saved_before[key] + new for key, new in (("total_crash_count", crashes), ("total_hang_count", hangs))
               if key in saved_before},
            "last_job_id": job_id,
            "last_stop_reason": stop_label,
            "updated_at": utc_now(),
        }

    # Not known before the target is there.
    target_sha, target_build_id, target_libraries = "", "", None
    variant_sums = {name: hash_regular_file(program_file) for name, (program_file, _) in (variants or {}).items()}
    built_target: Path | None = None
    limit_env: dict[str, str] = {}
    default_seed_used = False
    seed_count = 0

    def stopped_before_start(when: str, earlier: dict[str, Any] | None = None) -> tuple[dict[str, Any], str]:
        # Nothing is in the state directory yet, so the same command can start again.
        duration = round(time.monotonic() - started, 3)
        emit_hb("cancelled", duration)
        write_json(normalized_dir / "crashes.json", {"schema_version": SCHEMA_VERSION, "crashes": []})
        stopped = {
            "schema_version": SCHEMA_VERSION, "job_id": job_id, "started_at": started_at,
            "engine": spec.name, "engine_status": spec.status, "target": target_label,
            "target_sha256": target_sha, "target_build_id": target_build_id,
            "target_libraries": target_libraries, "target_args": list(target_args), "from_campaign": earlier,
            "duration_seconds": duration, "exec_count": 0, "crash_count": 0, "hang_count": 0,
            "runtime_error_count": None, "runtime_error_count_is_minimum": False, "runtime_errors": [],
            "limitations": [f"The job was stopped {when}, so the engine did not start."],
            "resumed": False, "cancelled": True, "heartbeat_error": heartbeat.error, "stop_reason": "cancelled",
            **({"fuzzed": False} if spec.name == "afl" else {}),
            "planned_seconds": timeout_seconds, "planned_runs": max_runs, "crashes_without_cause": 0, "engine_seconds": 0.0, "ended_early": False,
            "max_allocation_mb": max_allocation_mb if limit_env else None,
            "replay_commands": [], "exit_code": None, "engine_signal": "",
            "cores": 0, "cores_asked": cores, "cores_usable": fuzz_cores.usable_cpus()[0], "workers": [], "duplicate_count": 0,
            "engine_options": options.record(), "stop_at_crash": stop_at_crash,
            **build_facts, "default_seed_used": default_seed_used,
            "seed_count_in": seed_count + (earlier["used_count"] if earlier is not None else 0), "seed_count_out": 0,
            "corpus_in": corpus_dir.as_posix() if corpus_dir is not None else "default-seed",
            "corpus_out": seeds_ev.as_posix(),
            "built_target": built_target.as_posix() if built_target is not None else None,
            "engine_details": {},
        }
        write_json(normalized_dir / "fuzz-campaign.json", stopped)
        (report_dir / "fuzz-summary.md").write_text(
            f"# Fuzz Summary\n\n- Engine: {spec.name}\n- Target: {target_label}\n- Stop reason: cancelled\n"
            f"- **Stopped early:** by Ctrl+C or a stop signal\n- {stopped['limitations'][0]}\n", encoding="utf-8",
        )
        return stopped, "success"

    with tempfile.TemporaryDirectory(prefix=f"spt-fuzz-{spec.name}-") as tmp:
        work_dir = Path(tmp)
        env = clean_env(work_dir)
        work_corpus = work_dir / "corpus"
        work_corpus.mkdir(parents=True, exist_ok=True)

        if corpus_dir is not None:
            for src in collect_regular_files(corpus_dir, reject_symlinks=True):
                dest = work_corpus / f"{seed_count:04d}-{safe_filename(src.name)}"
                shutil.copyfile(src, dest)
                seed_count += 1
        if seed_count == 0 and not (resume and state_dir is not None) and from_campaign is None:
            if not allow_default_seed:
                raise QAToolError(
                    "EMPTY_CORPUS",
                    "Seed corpus is empty; pass seeds or --allow-default-seed",
                )
            (work_corpus / "seed0").write_bytes(b"A\n")
            default_seed_used = True
            seed_count = 1

        if build_source is not None:
            if progress is not None:
                progress.start(f"Compiling {build_source.name} with {spec.compiler}.")
            try:
                binary = _build_fuzz_target(spec, build_source, work_dir, env, log_stream, cancel_event)
            except QAToolError as exc:
                if exc.code != "CANCELLED":
                    raise
                target_label = build_source.name
                return stopped_before_start(f"while it compiled {build_source.name}")
            target_label = build_source.name
            built_target = evidence_dir / "target" / binary.name
            # Both paths resolve from results/fuzzing/evidence.
            replay_label = f"target/{built_target.name}"
        else:
            assert target_path is not None
            if target_path.is_symlink() or not target_path.is_file():
                raise QAToolError("TARGET_MISSING", f"Fuzz target not found or symlink: {target_path}")
            if not os.access(target_path, os.X_OK):
                raise QAToolError("TARGET_NOT_EXECUTABLE", f"Fuzz target is not executable: {target_path}")
            binary = target_path
            target_label = target_path.name
            replay_label = target_label

        if progress is not None:
            progress.about(target_label, engine_name)
            progress.start(
                f"Fuzzing {target_label} with {engine_name} "
                + campaign_length_text(timeout_seconds, f"{max_runs:,} runs" if max_runs is not None else "",
                                       state_dir=state_dir is not None),
                timeout_seconds,
            )
        limit_env = allocation_limit_env(binary, max_allocation_mb)
        program = crash_report.binary_identity(binary)
        target_sha, target_build_id = program["sha256"], program["build_id"]
        target_libraries = (
            shared_libraries(binary, work_dir, env) if library_dir is None
            else _package_target_libraries(binary, library_dir)
        )
        unverified = ""
        if prev_state:
            if prev_state.get("engine") != spec.name or prev_state.get("target_sha256") != target_sha:
                raise QAToolError(
                    "RESUME_MISMATCH",
                    "Existing campaign-state.json does not match requested engine or target SHA-256. " + NEW_BUILD_HINT,
                )
            # A build that the campaign did not have before can join it.
            for name, digest in prev_state.get("variants_sha256", {}).items():
                if variant_sums.get(name, digest) != digest:
                    raise QAToolError("RESUME_MISMATCH", f"The target is the same, but not its {name} build. " + NEW_BUILD_HINT)
            args_before = prev_state.get("target_args", [])
            if args_before != list(target_args):
                raise QAToolError(
                    "RESUME_MISMATCH",
                    f"The campaign ran its target with the arguments {args_before}, not {list(target_args)}",
                )
            before = prev_state.get("target_libraries")
            if isinstance(before, dict):
                changes = _library_changes(before, target_libraries)
                if changes:
                    raise QAToolError(
                        "RESUME_MISMATCH",
                        "The target is the same, but not the shared libraries it loads: " + "; ".join(changes)
                        + ". " + NEW_BUILD_HINT,
                    )
            elif "target_libraries" not in prev_state and target_libraries:
                unverified = (
                    "The earlier jobs of this campaign did not record the shared libraries of the target, so a "
                    "change to one before this job is not noticed. This job records them."
                )
        if state_file is not None and target_libraries is None:
            unverified = (
                "The shared libraries of the target cannot be listed, for example because it is a script, so a "
                "resume does not notice a change to one."
            )
        if unverified:
            print(f"WARNING: {unverified}", file=log_stream, flush=True)
        if built_target is not None:
            # Keep the binary that ran, so triage-log and replay can reproduce its
            # findings against the bytes recorded in target_sha256. The engine still
            # runs the /tmp copy, because /artifacts may be mounted noexec.
            built_target.parent.mkdir(parents=True, exist_ok=True)
            partial = built_target.with_name(built_target.name + ".partial")
            shutil.copyfile(binary, partial)
            os.chmod(partial, 0o700)
            os.replace(partial, built_target)
            if hash_regular_file(built_target) != target_sha:
                raise QAToolError("TARGET_COPY_MISMATCH", f"Saved copy of the built target differs: {built_target}")
        # A resumed campaign keeps the record of where its first inputs came from.
        started_from = prev_state.get("from_campaign")
        earlier: dict[str, Any] | None = None
        if from_campaign is not None:
            last_beat = started

            def _seed_progress() -> None:
                nonlocal last_beat
                if time.monotonic() - last_beat >= heartbeat_interval:
                    last_beat = time.monotonic()
                    emit_hb("checking_seeds", last_beat - started)

            earlier = _seed_from_campaign(
                from_campaign, engine=spec.name, binary=binary, target_args=target_args, work_dir=work_dir,
                seeds_dir=work_corpus, rejected_dir=evidence_dir / "rejected-seeds", seconds=seconds_allowed(timeout_seconds),
                cancelled=cancel_event.is_set if cancel_event is not None else lambda: False,
                progress=_seed_progress, log_stream=log_stream, library_dir=library_dir,
                max_allocation_mb=max_allocation_mb, input_seconds=options.input_seconds,
            )
            if findings is not None:
                findings.extend(_rejected_seed_findings(earlier))
            if cancel_event is not None and cancel_event.is_set():
                return stopped_before_start("while it checked the inputs of the earlier campaign", earlier)
            seed_count += earlier["used_count"]
            started_from = {key: earlier[key] for key in ("engine", "target_sha256", "last_job_id")}
            if seed_count == 0:
                if not allow_default_seed:
                    emit_hb("error", time.monotonic() - started)
                    raise QAToolError(
                        "EMPTY_CORPUS",
                        f"No input of the earlier campaign can be a seed: of {earlier['input_count']}, "
                        f"{earlier['crash_count']} crash this target, {earlier['hang_count']} do not end in time and "
                        f"{earlier['not_checked_count']} were not checked before --timeout. Pass --corpus or "
                        "--allow-default-seed" + (", or a longer --timeout" if earlier["not_checked_count"] else ""),
                    )
                (work_corpus / "seed0").write_bytes(b"A\n")
                default_seed_used = True
                seed_count = 1
        if state_file is not None:
            if spec.name == "afl" and prev_state and "reported_findings_set_aside" not in prev_state:
                # An older SPT left them where they were. Its rule: only a killed job did not report the folder in use.
                # This comes first, because the state below says that it is done and forgets how the last job ended.
                if (state_dir / "afl-state").is_symlink():
                    raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink afl state dir: {state_dir / 'afl-state'}")
                fuzz_cores.set_reported_aside(state_dir / "afl-state", current=prev_state.get("last_stop_reason") != "running")
            # Record the campaign identity before the engine writes into the state
            # directory, so a run killed mid-flight can still be verified on resume.
            write_json_atomic(
                state_file,
                state_record(
                    "running",
                    int(prev_state.get("run_count", 0)),
                    int(prev_state.get("total_exec_count", 0)),
                ),
            )

        # libFuzzer leaves everything after this flag to the target.
        libfuzzer_args = ["-ignore_remaining_args=1", *target_args] if target_args else []
        replay_args = ["@@", *libfuzzer_args] if spec.name == "libfuzzer" and target_args else target_args
        engine_log = raw_dir / f"{spec.name}.log"
        options.prepare(work_dir)
        exec_count = job_execs = 0
        stop_reason = "completed"
        engine_seconds = 0.0
        details: dict[str, int | float] = {}  # what the engine says of its work, beyond the counts
        distinct: fuzz_cores.Distinct | None = None
        causes: fuzz_cores.Causes | None = None
        causes_missing = 0
        crashes_found: fuzz_cores.Crashes | None = None
        input_reports: dict[str, dict[str, Any]] = {}  # of the saved inputs of AFL++ that crash the target, by their hash
        crash_reports: list[tuple[dict[str, Any], int | None]] = []  # those of the other processes that crashed
        speaker_position: int | None = None  # which saved input the engine's report is about
        engine_report: dict[str, Any] | None = None  # the reports in the target's output, which AFL++ does not keep
        duplicate_count = 0  # saved inputs of one process that only say what another one's do
        seeds_limit = ""  # why AFL++ did not get beyond the inputs that it began with, or what is left of them
        limits_env = {**library_env(library_dir), **limit_env}
        kept_corpus = None if state_dir is None else state_dir / (
            "libfuzzer-corpus" if spec.name == "libfuzzer" else "afl-state/default/queue")
        samples = [
            item for folder in (work_corpus, kept_corpus) if folder is not None and folder.is_dir()
            for item in sorted(folder.iterdir())[:200] if item.is_file() and not item.is_symlink()
        ]
        # A check of the memory needs one run of the target, which "one core" does not need to wait for.
        def process_bytes(program_file: Path, libraries: Path | None) -> int:
            limits = {**library_env(libraries), **allocation_limit_env(program_file, max_allocation_mb)}
            return fuzz_cores.ENGINE_BYTES + fuzz_cores.target_bytes(
                lambda name: target_command(str(program_file), replay_args, name), samples,
                clean_env(work_dir, {"ASAN_OPTIONS": REPLAY_ASAN_OPTIONS, **limits}), work_dir / "memory-check",
            ) + (fuzz_cores.QUARANTINE_BYTES if fuzz_cores.holds_quarantine(spec.name, program_file) else 0)

        if cores == "1":
            cores_plan = fuzz_cores.plan(cores, 0)
        else:
            others = [process_bytes(*(variants or {})[name]) for name in {
                fuzz_cores.build_for(number, variants or {}) for number in range(1, 9)} if name]
            whole = process_bytes(binary, library_dir)
            # Without a plain build, some of the others run the target too.
            all_other = bool(others) and "plain" in (variants or {})
            cores_plan = fuzz_cores.plan(cores, whole, max(others) if all_other else None)
        many = cores_plan.cores > 1
        if progress is not None and cores != "1":
            say(cores_plan.text)
        print(f"--- cores: {cores_plan.text} ---", file=log_stream, flush=True)
        # What each process may use up to its share of the run limit.
        worker_runs = None if max_runs is None else -(-max_runs // cores_plan.cores)
        killed_before = fuzz_cores.killed_for_memory()
        meter = fuzz_cores.Meter(cores_plan.usable)
        crash_ends: list[fuzz_cores.Worker] = []  # libFuzzer: the processes that did not go on after a crash
        workers: list[fuzz_cores.Worker] = []

        def worker_dir(name: str) -> Path:
            """Where a process and its targets work. Two targets that write to the same file would disturb each other."""
            folder = work_dir / "cores" / name
            folder.mkdir(parents=True, exist_ok=True)
            return folder

        def worker_log(number: int) -> Path:
            return engine_log if number == 0 else raw_dir / f"{spec.name}-{fuzz_cores.name_of(number)}.log"

        def huge_known() -> dict[str, Any]:
            """AFL++ does not say why an input crashes, so only those that were run again have a report."""
            if crashes_found is not None:
                return huge_request_fields(((item["report"], item["kind"]) for item in crashes_found.found), crashes_found.most_requested)
            return huge_request_fields(list(huge_found.values()), huge_most) if distinct is not None else {}

        huge_found: dict[str, tuple[dict[str, Any], str]] = {}  # AFL++: the first report of each huge request, in this order
        huge_most = 0
        huge_lock = threading.Lock()

        def core_fields() -> dict[str, Any]:
            return {"cores": cores_plan.cores, **meter.read(workers), "workers": fuzz_cores.worker_fields(workers)}

        if spec.name == "libfuzzer":
            out_dir = raw_dir / "libfuzzer-out"
            out_dir.mkdir(parents=True, exist_ok=True)

            def read_log(log: Path) -> dict[str, Any]:
                return crash_report.read_report(
                    log, binary=program, cancelled=cancel_event.is_set if cancel_event is not None else lambda: False)

            crashes_found = fuzz_cores.Crashes(out_dir, raw_dir, read_log, _add_survived_errors)
            live_corpus, crashing_dir = work_corpus, work_dir / LIBFUZZER_CRASHING
            if state_dir is None:
                # In the results from the start, so that a killed container leaves what the campaign learned.
                # A folder that already holds the inputs of another job must not become this one's corpus.
                if not seeds_ev.is_symlink() and not any(seeds_ev.iterdir()):
                    for src in collect_regular_files(work_corpus, reject_symlinks=True):
                        shutil.copyfile(src, seeds_ev / src.name)
                    # Beside them: an input is set aside by a rename, which can't go to another file system.
                    live_corpus, crashing_dir = seeds_ev, raw_dir / LIBFUZZER_CRASHING
            else:
                crashing_dir = state_dir / LIBFUZZER_CRASHING
                if crashing_dir.is_symlink():
                    raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink: {crashing_dir}")
                live_corpus = state_dir / "libfuzzer-corpus"
                if live_corpus.is_symlink():
                    raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink corpus dir: {live_corpus}")
                live_corpus.mkdir(parents=True, exist_ok=True)
                existing_seeds = collect_regular_files(live_corpus, reject_symlinks=True)
                if resume and existing_seeds:
                    resumed = True
                    # Add newly supplied seeds to the persistent corpus, by content: seed file
                    # names are positional, so an edited seed keeps its name and an inserted one
                    # shifts the names after it.
                    known = {hash_regular_file(p) for p in existing_seeds}
                    # The same build would crash with these again.
                    known |= {hash_regular_file(p) for p in collect_regular_files(crashing_dir)} if crashing_dir.is_dir() else set()
                    for src in collect_regular_files(work_corpus, reject_symlinks=True):
                        digest = hash_regular_file(src)
                        if digest in known:
                            continue
                        dest = live_corpus / src.name
                        if dest.exists() or dest.is_symlink():
                            dest = live_corpus / f"{src.name}-{digest[:16]}"
                        shutil.copyfile(src, dest)
                        known.add(digest)
                    seed_count = len(collect_regular_files(live_corpus, reject_symlinks=True))
                else:
                    if seed_count == 0:
                        if not allow_default_seed:
                            raise QAToolError("EMPTY_CORPUS", "Seed corpus is empty; pass seeds or --allow-default-seed")
                        (work_corpus / "seed0").write_bytes(b"A\n")
                        default_seed_used = True
                        seed_count = 1
                    for src in collect_regular_files(work_corpus, reject_symlinks=True):
                        shutil.copyfile(src, live_corpus / src.name)
            cmd = [
                str(binary),
                str(live_corpus),
                # libFuzzer measures -max_total_time on the wall clock, so it is only a far backstop;
                # qa-native ends the run at the budget on the monotonic clock (see run_managed).
                f"-max_total_time={0 if timeout_seconds == NO_LIMIT else min(timeout_seconds * 2 + 60, 2**31 - 1)}",
                "-print_final_stats=1",
            ]
            if worker_runs is not None:
                cmd.append(f"-runs={worker_runs}")
            inputs_shared = fuzz_cores.Corpus(live_corpus, crashing_dir)
            # Its own limits, which are 2 GiB, must not stop a target that may have more.
            memory_limits = [f"-malloc_limit_mb={max_allocation_mb or MAX_ALLOCATION_MB_LIMIT}",
                             f"-rss_limit_mb={max(2048, 2 * max_allocation_mb) if max_allocation_mb else 0}"]
            cmd += memory_limits
            options.check_names(str(binary), clean_env(work_dir, limits_env), work_dir)
            for number in range(cores_plan.cores):
                name, long_first = fuzz_cores.name_of(number), number % 2 == 1
                home = worker_dir(name)
                # Each saves its crash in a folder of its own, so that it is known which log is about it.
                saves_to = out_dir / name
                saves_to.mkdir(exist_ok=True)
                # They share one corpus folder, and each reads what the others add to it (-reload, on by default).
                workers.append(fuzz_cores.Worker(
                    name, "long inputs from the start" if long_first else "short inputs first" if many else "",
                    [*cmd, f"-artifact_prefix={saves_to}/", *(["-len_control=0"] if long_first else []), *options.libfuzzer(), *libfuzzer_args],
                    clean_env(home, {
                        "ASAN_OPTIONS": "abort_on_error=1:symbolize=1:detect_leaks=0:disable_coredump=0:verify_asan_link_order=0",
                        "UBSAN_OPTIONS": "abort_on_error=1:print_stacktrace=1",
                        **limits_env,
                    }), home, worker_log(number),
                ))
                inputs_shared.prepare(workers[-1])

            def _lf_numbers(max_bytes: int = 32768, *, last: bool = False) -> tuple[int, dict[str, int | float]]:
                """The runs of all processes, and what else they say. Each worker gets its own facts."""
                for worker in workers:
                    tail = read_tail_text(worker.log, max_bytes=max_bytes).rpartition(fuzz_cores.AGAIN)[2]
                    matches = LIBFUZZER_EXECS_RE.findall(tail) or LIBFUZZER_PROGRESS_RE.findall(tail)
                    said = _libfuzzer_details(tail)
                    if "edges_total" not in worker.facts:  # it says that only at the start
                        said = {**_libfuzzer_details(read_bounded_text(worker.log, 1 << 16)), **said}
                    if inputs_shared.part(worker):  # a round with a few inputs says nothing about all of them
                        said = {key: value for key, value in said.items() if key == "execs_per_second" or value > worker.facts.get(key, 0)}
                    worker.facts = {**worker.facts, **({"exec_count": worker.earlier_runs + int(matches[-1])} if matches else {}),
                                    **said}
                known = [worker.facts for worker in workers]
                found: dict[str, int | float] = {}
                # Each process soon knows the inputs of all, so the one that knows most speaks for the campaign.
                for key in ("edges_found", "edges_total", "corpus_count"):
                    if values := [facts[key] for facts in known if key in facts]:
                        found[key] = max(values)
                active = workers if last else [worker for worker in workers if worker.exit_code is None]
                if (speed := sum(worker.facts.get("execs_per_second", 0) for worker in active)) or not active:
                    found["execs_per_second"] = speed
                return sum(facts.get("exec_count", 0) for facts in known), found

            emit_hb("running", 0.0, **core_fields())

            def _lf_saved(worker: fuzz_cores.Worker) -> list[tuple[Path, str]]:
                """The input that ended this process. libFuzzer ends at its first."""
                return [(item, kind) for name, kind in (("crash", "crash"), ("timeout", "hang"), ("oom", "crash"))
                        for item in sorted((out_dir / worker.name).glob(f"{name}-*")) if item.is_file() and not item.is_symlink()]

            def _lf_found(worker: fuzz_cores.Worker) -> bool:
                return bool(_lf_saved(worker)) or any(
                    marker in read_tail_text(worker.log, max_bytes=1 << 20) for marker in LIBFUZZER_FATAL_MARKERS)

            def _lf_ended(worker: fuzz_cores.Worker) -> bool:
                """Whether the campaign ends with this process. After a crash it goes on, if it can and should."""
                inputs_shared.collect(worker, workers)
                if worker.exit_code == 0:
                    if not inputs_shared.part(worker):
                        return max_runs is None
                    earlier = worker.earlier_runs
                    _count_runs(worker)
                    worker.unready = 0
                    if _runs_left(worker) == 0 or not inputs_shared.next_round(worker):
                        worker.earlier_runs = earlier  # its log stays, and is counted once more at the end
                        return max_runs is None
                    with worker.log.open("a", encoding="utf-8") as log:
                        log.write(f"\n{fuzz_cores.AGAIN}\n")
                    worker.goes_on = True
                    return False
                if not _lf_found(worker):
                    return False
                inputs = _lf_saved(worker)
                _count_runs(worker)
                if libfuzzer_fuzzed(worker.log, fuzz_cores.AGAIN) or _lf_bad_input(inputs):
                    worker.unready = 0
                else:
                    worker.unready += 1
                crashes_found.take(worker, inputs)
                if not stop_at_crash and _runs_left(worker) != 0 and inputs_shared.next_round(worker):
                    worker.goes_on = True
                    return False
                crash_ends.append(worker)
                # With a run limit, the others still have runs to do.
                return stop_at_crash or max_runs is None

            def _lf_bad_input(saved: list[tuple[Path, str]]) -> bool:
                """Set the input aside with which a process ended before it fuzzed, if it is one of the corpus and to blame."""
                if not saved:
                    return False
                item, kind = saved[0]
                program, *rest = target_command(str(binary), replay_args, str(item))
                limit = math.ceil(options.input_seconds) if kind == "hang" else LONE_CHECK_SECONDS

                def fails_alone(file: Path) -> bool:
                    """Memory can add up over many inputs, and a busy machine can make one slow."""
                    if kind == "hang" and not 0 < limit <= LONE_HANG_SECONDS:  # too long to try again
                        return True
                    return bool(_check_seed([program, *memory_limits, *rest], work_dir, workers[0].env, limit))

                return inputs_shared.set_aside(item, longest=options.longest, alone=fails_alone)

            def _runs_left(worker: fuzz_cores.Worker) -> int | None:
                """None without a run limit. Else its next start gets what is left."""
                if worker_runs is None:
                    return None
                left = max(0, worker_runs - int(worker.facts.get("exec_count", 0)))
                fuzz_cores.set_runs(worker, left)
                return left

            def _count_runs(worker: fuzz_cores.Worker) -> None:
                with contextlib.suppress(OSError):
                    _lf_numbers()
                worker.earlier_runs = int(worker.facts.get("exec_count", 0))

            def _lf_again(worker: fuzz_cores.Worker) -> bool:
                """Start a process again that ended without a bug, for example because memory ran out."""
                if not many or max_runs is not None:
                    return False
                _count_runs(worker)
                return worker.earlier_runs > 0

            def _lf_hb(elapsed: float) -> None:
                cur_execs, found = _lf_numbers()
                found = with_few_edges(found, cur_execs, elapsed, crashed=crashes_found.count("crash") > 0)
                emit_hb("running", elapsed, execs=cur_execs, crashes=crashes_found.count("crash"), hangs=crashes_found.count("hang"), **found, **huge_known(), **core_fields())

            print(f"--- run libFuzzer ({target_label}, resumed={resumed}) ---", file=log_stream, flush=True)
            engine_started = time.monotonic()
            # At the budget (or on cancellation) libFuzzer gets SIGUSR1, to itself only: it finishes the
            # input in hand, prints its final stats and exits 0. SIGTERM would make it exit at once, even
            # while it is still reporting a crash, before it writes the crash-* file.
            timed_out, cancelled = fuzz_cores.run(
                workers,
                timeout=seconds_allowed(timeout_seconds),
                cancel_event=cancel_event,
                heartbeat=heartbeat.guard(_lf_hb) if heartbeat.active else None,
                heartbeat_interval=heartbeat.every(heartbeat_interval),
                grace_seconds=LIBFUZZER_STOP_GRACE_SECONDS,
                stop_signal=signal.SIGUSR1 if hasattr(signal, "SIGUSR1") else signal.SIGTERM,
                end_all=_lf_ended,
                start_again=_lf_again,
            )
            engine_seconds = round(time.monotonic() - engine_started, 3)
            if progress is not None:
                progress.saving()
            exec_count, details = _lf_numbers(MAX_STDOUT_BYTES, last=True)
            for worker in workers:  # one can crash while it is asked to end
                if worker.log.exists() and (_lf_saved(worker) or (worker.exit_code and _lf_found(worker))):
                    crashes_found.take(worker, _lf_saved(worker))
            for worker in workers:
                inputs_shared.collect(worker, workers)
            found_crashes = crashes_found.found
            duplicate_count = crashes_found.duplicate_count
            speaker = next(iter(crash_ends), next((worker for worker in workers if worker.running or not worker.by_itself), workers[0]))
            rc, sig = _group_exit(speaker, timed_out, cancelled)
            if found_crashes:
                # libfuzzer.log always is the log of the first crash.
                if engine_log.exists():
                    workers[0].log = engine_log.rename(raw_dir / f"{spec.name}-{fuzz_cores.MAIN}.log")
                first = found_crashes[0]
                if first["report"]["log"] == first["log"].name:
                    first["report"]["log"] = engine_log.name
                for name in ("limitation", "limitations"):
                    value = first["report"][name]
                    first["report"][name] = (
                        value.replace(first["log"].name, engine_log.name) if isinstance(value, str)
                        else [text.replace(first["log"].name, engine_log.name) for text in value])
                first["log"] = first["log"].rename(engine_log)
                engine_report = first["report"]
                echo_bounded(engine_log, log_stream)
            else:
                engine_log.touch()
                engine_report = read_log(engine_log)
            for worker in workers:
                if not worker.log.exists() and worker.name in crashes_found.last:
                    worker.log = crashes_found.last[worker.name]["log"]
                elif worker.log.exists() and worker.log != engine_log:
                    echo_bounded(worker.log, log_stream)
                    _add_survived_errors(engine_report, read_log(worker.log))
            if not found_crashes:
                echo_bounded(engine_log, log_stream)
            log_text = read_tail_text(engine_log, max_bytes=MAX_STDOUT_BYTES)
            saved = [(item["input"], item["kind"], item["key"]) for item in found_crashes if item["input"] is not None]
            places = {id(item): place for place, item in enumerate(item for item in found_crashes if item["input"] is not None)}
            if found_crashes:
                speaker_position = places.get(id(found_crashes[0]))
                crash_reports = [(item["report"], places.get(id(item))) for item in found_crashes[1:]]
            crash_count, hang_count, replay_commands = _collect_crashes(
                spec.name, replay_label, raw_dir, crashes_ev, normalized_dir / "crashes.json", build_source is not None,
                target_args=replay_args, saved=saved,
            )
            crash_unsaved = crash_count == 0 and hang_count == 0 and any(
                marker in log_text for marker in LIBFUZZER_FATAL_MARKERS
            )
            if crash_unsaved:
                print(
                    "WARNING: the libFuzzer log reports a crash but no crash file was saved; "
                    "the input is lost, see the engine log above.",
                    file=log_stream,
                    flush=True,
                )
            # Findings saved before a cancellation keep their stop reason; the
            # separate "cancelled" flag still records the early stop.
            if crash_count > 0:
                stop_reason = "crash_found"
                job_status = "success"
            elif hang_count > 0:
                stop_reason = "hang_found"
                job_status = "success"
            elif crash_unsaved:
                stop_reason = "crash_unsaved"
                job_status = "error"
            elif cancelled:
                stop_reason = "cancelled"
                job_status = "success"
            elif timed_out and exec_count > 0 and not sig:
                stop_reason = "completed"  # qa-native ended it at its time budget
                job_status = "success"
            elif timed_out:
                stop_reason = "timeout"
                job_status = "error"
            elif rc == 0 and exec_count > 0:
                stop_reason = "completed"
                job_status = "success"
            else:
                stop_reason = f"engine_error(exit={rc},sig={sig})" if sig else f"engine_error(exit={rc})"
                job_status = "error"
            corpus_out_count = 0
            for item in collect_regular_files(live_corpus):
                if live_corpus != seeds_ev:
                    shutil.copyfile(item, seeds_ev / item.name)
                corpus_out_count += 1
        elif spec.name == "afl":
            afl_fuzz = shutil.which("afl-fuzz")
            if not afl_fuzz:
                raise QAToolError("AFL_MISSING", "afl-fuzz not found on PATH")
            afl_out = raw_dir / "afl-out"
            afl_out.mkdir(parents=True, exist_ok=True)
            afl_run_out = afl_out
            if state_dir is not None:
                afl_run_out = state_dir / "afl-state"
                if afl_run_out.is_symlink():
                    raise QAToolError("SYMLINK_REJECTED", f"Refusing symlink afl state dir: {afl_run_out}")
                afl_run_out.mkdir(parents=True, exist_ok=True)
                known: list[Path] = []  # the inputs of the main process, or else of the first that has any
                for folder in fuzz_cores.folders(afl_run_out):
                    fuzz_cores.clear_main_mark(folder)
                    try:
                        if fuzz_cores.bring_back_inputs(folder):
                            print(f"The last job was killed while {folder.name} moved its inputs. They are back.", file=log_stream, flush=True)
                    except OSError as exc:
                        raise QAToolError(
                            "STATE_NOT_RECOVERED",
                            f"AFL++ has not finished moving its inputs, and SPT could not do it: {exc}. "
                            f"They are in {folder / '_resume'} and {folder / 'queue'}. Nothing was started. Run the job again when "
                            "no other job uses this --state-dir and its files can be written") from exc
                    if options.writes_in_place:
                        fuzz_cores.own_inputs(folder)
                    known = known or _afl_queue(folder)
                if resume and known:
                    resumed = True
                    seed_count = fuzz_cores.AflNumbers(afl_run_out, []).count_corpus(now=True)
                elif seed_count == 0:
                    if not allow_default_seed:
                        raise QAToolError("EMPTY_CORPUS", "Seed corpus is empty; pass seeds or --allow-default-seed")
                    (work_corpus / "seed0").write_bytes(b"A\n")
                    default_seed_used = True
                    seed_count = 1
            first_seeds = work_corpus
            if resumed and any(not _afl_queue(afl_run_out / fuzz_cores.name_of(number)) for number in range(cores_plan.cores)):
                # A process that is new in a resumed campaign starts from what the main one knows. These are copies,
                # because AFL++ moves the inputs when it resumes.
                first_seeds = work_dir / "resumed-corpus"
                first_seeds.mkdir()
                for item in known:
                    # Under another name: a name like its own ones would make AFL++ take the input for a find of the new process.
                    shutil.copyfile(item, first_seeds / f"known-{item.name}")
            state_folders = fuzz_cores.folders(afl_run_out)
            # On one core after several, it still has to take what the others left.
            shares = many or len(state_folders) > 1
            asan_options = "abort_on_error=1:symbolize=0:detect_leaks=0:disable_coredump=0:verify_asan_link_order=0"
            if not resumed:
                untried = None
            new_seeds = untried != {}
            not_told = None if untried is None else {name: set(names) for name, names in untried.items()}
            left: dict[str, list[str]] = {}  # of each process that will not try its inputs itself: those that no job has tried yet
            in_common: dict[str, list[str]] = {}
            for number in range(cores_plan.cores):
                name = fuzz_cores.name_of(number)
                build = fuzz_cores.build_for(number, variants or {})
                program_file, program_libraries = (variants or {})[build] if build else (binary, library_dir)
                target_env = {**library_env(program_libraries), **allocation_limit_env(program_file, max_allocation_mb)}
                job, job_options, job_env = fuzz_cores.afl_job(number, build)
                home = worker_dir(name)
                goes_on = resumed and bool(_afl_queue(afl_run_out / name))
                cmd = [afl_fuzz, "-i", "-" if goes_on else str(first_seeds), "-o", str(afl_run_out)]
                if shares:
                    cmd.extend(["-M" if number == 0 else "-S", name, *job_options])
                if worker_runs is not None:
                    cmd.extend(["-E", str(worker_runs)])
                in_common[name] = [*options.afl(), "--", *target_command(str(program_file), target_args, "@@")]
                cmd.extend(in_common[name])
                if goes_on and (afl_run_out / name / "fastresume.bin").is_file():
                    left[name] = [item for item in fuzz_cores.first_inputs(afl_run_out / name) if not_told is None or item in not_told.get(name, ())]
                afl_tmp = home / "afl-tmp"
                afl_tmp.mkdir()
                workers.append(fuzz_cores.Worker(name, job if many else "", cmd, clean_env(home, {
                    "AFL_SKIP_CPUFREQ": "1",
                    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
                    "AFL_NO_AFFINITY": "1",
                    "AFL_NO_UI": "1",
                    # An input of the corpus that the target does not survive must not end the campaign, and a crash by one counts like every other.
                    "AFL_IGNORE_SEED_PROBLEMS": "1",
                    **({"AFL_CRASHING_SEEDS_AS_NEW_CRASH": "1"} if new_seeds else {}),
                    "AFL_TMPDIR": str(afl_tmp),
                    "ASAN_OPTIONS": asan_options,
                    **_afl_core_env(),
                    # For the target alone, so that afl-fuzz itself keeps the image's libraries.
                    **({"AFL_TARGET_ENV": " ".join(f'{key}="{value}"' for key, value in target_env.items())}
                       if target_env else {}),
                    # Seconds. AFL++ waits a minute, and progress reads them.
                    "AFL_FUZZER_STATS_UPDATE_INTERVAL": "1" if progress is not None and progress.live else "5",
                    **({"AFL_SYNC_TIME": fuzz_cores.SYNC_MINUTES, **job_env} if shares else {}),
                    **({"AFL_AUTORESUME": "1"} if goes_on else {}),
                    **options.checked_env,
                }), home, worker_log(number), build))

            # What is there already comes from a job that was killed before it could report it. A job that ends well sets
            # its findings aside (see fuzz_cores.set_reported_aside).
            earlier_findings = {
                (item.lstat().st_dev, item.lstat().st_ino) for folder in state_folders for sub in ("crashes", "hangs")
                for item in _afl_finding_files(folder, sub)
            }

            def _new_findings() -> list[tuple[Path, str]]:
                return [
                    (item, kind) for worker in workers for kind, sub in (("crash", "crashes"), ("hang", "hangs"))
                    for item in _afl_finding_files(afl_run_out / worker.name, sub)
                    if (item.lstat().st_dev, item.lstat().st_ino) not in earlier_findings
                ]

            compare_dir = worker_dir("compare")

            def forget_log(name: str) -> None:
                for log in raw_dir.glob(f"{name}*.log"):  # a large one has its report in a second file
                    log.unlink(missing_ok=True)

            def report_of(item: Path, name: str, saved_as: str, waiting: Callable[[], None] | None = None) -> dict[str, Any] | None:
                nonlocal huge_most
                copy, log = compare_dir / f"input-of-{name}", raw_dir / f"{name}.log"
                shutil.copyfile(item, copy)
                try:
                    ran = _attempt_reproduction(binary, copy, log, timeout=HANG_CAUSE_SECONDS, target_args=target_args,
                                                library_dir=library_dir, max_allocation_mb=max_allocation_mb, waiting=waiting, more_env={fuzz_cores.MARK: str(copy)})
                finally:
                    copy.unlink()
                    fuzz_cores.kill_left_over([str(copy)])  # what the target started
                if ran["status"] == "execution_error":
                    forget_log(name)
                    raise OSError(ran["detail"])
                report = crash_report.read_report(log, ended_signal=ran.get("signal") or "")
                if not any(event["fatal"] for event in report["events"]) or report["crash_key"] is None:
                    forget_log(name)
                    if ran["status"] == "timeout" and saved_as == "crash":
                        raise TimeoutError(f"{item.name} did not end")  # it can run again at the end, when the cores are free
                    return None
                if (asked := crash_report.huge_request(report)) is not None:
                    with huge_lock:
                        huge_found.setdefault(report["crash_key"]["value"] or name, (report, saved_as))
                        huge_most = max(huge_most, asked["requested_bytes"] or 0)
                return report

            causes = fuzz_cores.Causes(
                lambda item, digest, waiting: report_of(item, f"crash-{digest[:16]}", "crash", waiting), lambda digest: forget_log(f"crash-{digest[:16]}"))
            if shares:
                distinct = fuzz_cores.Distinct(
                    # afl-showmap has no AFL_TARGET_ENV, and must not get the target's libraries itself.
                    lambda name: ["/usr/bin/env", *(f"{key}={value}" for key, value in limits_env.items()),
                                  *target_command(str(binary), target_args, name)],
                    clean_env(compare_dir, {"ASAN_OPTIONS": asan_options, "AFL_SKIP_BIN_CHECK": "1",
                                            "AFL_TMPDIR": str(compare_dir), **_afl_core_env(),
                                            **{key: value for key, value in options.checked_env.items() if key == "AFL_CRASH_EXITCODE"}}),
                    compare_dir, options.allowed_seconds, lambda item, digest: report_of(item, f"hang-that-crashes-{digest[:16]}", "hang"),
                )
            numbers = fuzz_cores.AflNumbers(
                afl_run_out, workers, distinct.counts if distinct is not None else lambda: fuzz_cores.count_kinds(_new_findings()))
            emit_hb("running", 0.0, **core_fields())

            def _afl_size(found: dict[str, Any], runs: int) -> dict[str, Any]:
                """With the size of a program from GCC, which AFL++ does not know. A tiny one can have more edges than blocks."""
                if "edges_total" in found:
                    return found
                # AFL++'s driver itself counts as one edge, and a harness that was compiled for the fuzzer adds to that. Without
                # the driver, the one edge can be the program's own.
                if driver and blocks < 1 / FEW_SHARE and found.get("edges_found") == 1 and runs >= SLOW_RUNS:
                    return {**found, "edges_total": 0}
                return {**found, "edges_total": max(blocks, found.get("edges_found", 0))} if blocks else found

            blocks = fuzz_package.gcc_block_count(_program_files(binary, library_dir))
            driver = fuzz_package.has_afl_driver([binary])

            def _afl_hb(elapsed: float) -> None:
                counts, found = numbers.read()
                found = with_few_edges(_afl_size(found, counts["exec_count"]), counts["exec_count"], elapsed, crashed=counts["crash_count"] > 0)
                emit_hb("running", elapsed, execs=counts["exec_count"], crashes=counts["crash_count"],
                        hangs=counts["hang_count"], job_exec_count=numbers.job_runs(), **found, **huge_known(), **core_fields())

            engine_started = time.monotonic()
            rests = [fuzz_cores.Rest(worker, afl_run_out / worker.name, left[worker.name], in_common[worker.name]) for worker in workers if left.get(worker.name)]
            became: dict[str, dict[str, str]] = {}  # of the inputs that were left, by process
            if rests:
                print(f"--- run AFL++ on the inputs that no job has tried yet ({target_label}) ---", file=log_stream, flush=True)
                # The other half is for the campaign. What is left then waits for the next job.
                fuzz_cores.run(
                    [rest.tries for rest in rests],
                    timeout=seconds_allowed(timeout_seconds) / 2 - (time.monotonic() - engine_started),
                    cancel_event=cancel_event,
                    heartbeat=heartbeat.guard(_afl_hb) if heartbeat.active else None,
                    heartbeat_interval=heartbeat.every(heartbeat_interval),
                    grace_seconds=AFL_STOP_GRACE_SECONDS,
                    enough=lambda: all(rest.over() for rest in rests) or stop_at_crash and any(rest.crashes() for rest in rests),
                    thin_log=thin_afl_log,
                )
                for rest in rests:
                    thin_afl_log(rest.tries.log)
                    echo_bounded(rest.tries.log, log_stream)
                    became[rest.worker.name] = rest.take_over()
            rest_seconds = time.monotonic() - engine_started

            def has_no_input(worker: fuzz_cores.Worker) -> bool:
                """Whether AFL++ goes round without an input that it can change, because the target survived none of them.

                Its numbers alone do not say so. Before AFL++ fuzzes, it always writes that it reached nothing, and with a slow
                program or large inputs it takes many seconds to write again."""
                found = became.get(worker.name, {})
                if not (all(found.get(name) for name in left.get(worker.name, [])) and numbers.is_new(worker.name)
                        and _parse_afl_stats(numbers.stats_file(worker.name)).get("edges_found", 1) == 0):
                    return False
                if worker.name in left:  # it tries none of its inputs again, and goes on with what the last job reached
                    return numbers.earlier.get(worker.name, {}).get("edges_found", 1) == 0
                own = _afl_tried([worker.log])
                return bool(own) and all(own.values())

            print(f"--- run AFL++ ({target_label}, resumed={resumed}) ---", file=log_stream, flush=True)
            # AFL++'s own -V limit reads the wall clock, so a clock step ends a campaign at once or
            # stretches it. qa-native ends it at the budget on the monotonic clock instead: SIGTERM to
            # afl-fuzz alone, which stops its target, writes its stats and exits.
            if distinct is not None:
                distinct.watch(_new_findings)
                if many:  # else the target would run twice at the same time
                    causes.watch(_new_findings, lambda digest: distinct.verdicts.get((digest, "crash"), (None, None))[1])
            main_mark = afl_run_out / fuzz_cores.MAIN / "is_main_node"
            try:
                timed_out, cancelled = fuzz_cores.run(
                    workers,
                    timeout=seconds_allowed(timeout_seconds) - rest_seconds,
                    cancel_event=cancel_event,
                    heartbeat=heartbeat.guard(lambda elapsed: _afl_hb(elapsed + rest_seconds)) if heartbeat.active else None,
                    heartbeat_interval=heartbeat.every(heartbeat_interval),
                    grace_seconds=AFL_STOP_GRACE_SECONDS,
                    main_ready=main_mark.exists,
                    # AFL++'s own AFL_BENCH_UNTIL_CRASH also stops at a crash that an earlier job reported.
                    enough=lambda: stop_at_crash and (
                        any(kind == "crash" for _, kind in _new_findings()) or distinct is not None and distinct.counts()["crash_count"] > 0
                    ) or all(worker.by_itself and worker.retry_at is None or has_no_input(worker) for worker in workers),
                    # Days without the process that runs the sanitizer build would miss what only that one finds.
                    start_again=lambda worker: fuzz_cores.go_on_afl(
                        worker, afl_run_out / worker.name, fuzzing_started=many and max_runs is None and afl_started_fuzzing(worker.log)),
                    thin_log=thin_afl_log,
                )
            finally:
                if distinct is not None:
                    distinct.end_watch()
                    causes.end_watch()
            engine_seconds = round(time.monotonic() - engine_started, 3)
            if progress is not None:
                progress.saving()
            for worker in workers:
                thin_afl_log(worker.log)
                echo_bounded(worker.log, log_stream)
            started_workers = [worker for worker in workers if afl_started_fuzzing(worker.log) and not has_no_input(worker)]
            fuzzing_started = bool(started_workers)
            # The campaign ended well if one process did: the others are then named in the results.
            speaker = next((worker for worker in workers if not worker.by_itself and not worker.killed
                            and worker in started_workers), workers[0])
            rc, sig = _group_exit(speaker, timed_out, cancelled)
            tried = _afl_tried(worker.log for worker in workers)
            missed: dict[str, list[str]] = {}  # the inputs that AFL++ began with and did not get to, by process
            untried, no_input = dict(untried or {}), True
            for worker in workers:
                own = _afl_tried([worker.log])
                # AFL++ fuzzes after it has tried them all, unless it went on without that.
                names = left[worker.name] if worker.name in left else [] if afl_started_fuzzing(worker.log) else fuzz_cores.first_inputs(afl_run_out / worker.name)
                missed[worker.name] = [name for name in names if name not in own and name not in became.get(worker.name, {})]
                no_input = no_input and not missed[worker.name] and (has_no_input(worker) or worker.by_itself and bool(own) and all(own.values()))
                # After a kill, and in a new process, AFL++ also tries those that an earlier job told. They do not wait again.
                untried[worker.name] = [name for name in missed[worker.name] if not_told is None or name in not_told.get(worker.name, ())]
            cut_short = not fuzzing_started and (timed_out or cancelled)
            counted = missed if cut_short else untried
            most = max((worker.name for worker in workers), key=lambda name: len(counted[name]))
            waiting, begun = len(counted[most]), len(fuzz_cores.first_inputs(afl_run_out / most))
            untried = {name: names for name, names in untried.items() if names}
            if earlier is not None:
                own = [result for name, result in tried.items() if f",orig:{CAMPAIGN_SEED}" in name]
                earlier.update(used_count=own.count(""), crash_count=own.count("crash"), hang_count=own.count("timeout"),
                               not_checked_count=earlier["input_count"] - len(own))
                print(f"--- inputs of the earlier campaign: {_used_text(earlier)} ---", file=log_stream, flush=True)
            if no_input:
                seeds_limit = ("AFL++ did not fuzz, because every input that it begins with crashes the program or does not end in time. Repair that first, or start a new campaign "
                               "with an input that the program survives. A slow program gets more time for each input with --input-timeout.")
            elif cut_short:
                seeds_limit = f"AFL++ did not fuzz, because {'its time was over' if timed_out else 'it was asked to end'} before it "
                advice = " Give it more time."
                if waiting:
                    slow = len({name for found in (tried, *became.values()) for name, result in found.items() if result == "timeout"})
                    seeds_limit += (f"had tried every input that it begins with. It got through {begun - waiting} of {begun}"
                                    + (f", and {slow} of these {'does' if slow == 1 else 'do'} not end in time." if slow else "."))
                    advice = " Give it more time, or fewer or faster inputs."
                    if state_dir is not None:
                        seeds_limit += " The next job goes on from there."
                        advice = " Start it again, or give it more time."
                else:
                    seeds_limit += "began."
                seeds_limit += advice * timed_out
            elif waiting and (fuzzing_started or not speaker.by_itself):
                seeds_limit = (f"AFL++ has not yet tried {waiting} of the {begun} inputs that this campaign began with."
                               + " The next job goes on there." * (state_dir is not None))
            if any(worker.killed for worker in workers):
                print(
                    f"WARNING: afl-fuzz did not exit within {AFL_STOP_GRACE_SECONDS:.0f}s of SIGTERM and was killed; "
                    "its stats may be stale and a resume may have to calibrate again.",
                    file=log_stream,
                    flush=True,
                )
            # Copy summary stats and findings from persistent state into per-job /artifacts.
            if state_dir is not None and afl_run_out != afl_out:
                for src_folder in fuzz_cores.folders(afl_run_out):
                    dst_folder = afl_out / src_folder.name
                    for sub in ("crashes", "hangs"):
                        dst_sub = dst_folder / sub
                        for item in _afl_finding_files(src_folder, sub):
                            st = item.lstat()
                            killed = (st.st_dev, st.st_ino) in earlier_findings
                            dest_name = item.name + ",from-killed-job" * killed
                            dst_sub.mkdir(parents=True, exist_ok=True)
                            if (dst_sub / dest_name).exists():
                                dest_name += f",{st.st_ino}"
                            shutil.copyfile(item, dst_sub / dest_name)
                            os.utime(dst_sub / dest_name, ns=(st.st_atime_ns, st.st_mtime_ns))  # for file_time
                    # Stats an earlier job left behind are not this job's: copy them only if AFL++ rewrote them.
                    if numbers.is_new(src_folder.name):
                        dst_folder.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(numbers.stats_file(src_folder.name), dst_folder / "fuzzer_stats")
            if new_seeds:
                # AFL++ saves the inputs of the corpus that crash the target, but not those that take too long. Here they join those that it saved.
                known_slow: set[str] = set()
                for name in (name for name, result in tried.items() if result == "timeout" and ",orig:" in name):
                    source = next((file for worker in workers if (file := afl_run_out / worker.name / "queue" / name).is_file() and not file.is_symlink()), None)
                    if source is not None and (digest := hash_regular_file(source)) not in known_slow:
                        known_slow.add(digest)
                        folder = afl_out / source.parent.parent.name / "hangs"
                        folder.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(source, folder / name)
            counts, details = numbers.read(last=True)
            details = _afl_size(details, counts["exec_count"])
            exec_count = counts["exec_count"]
            saved = [
                (item, kind) for folder in fuzz_cores.folders(afl_out) for kind, sub in (("crash", "crashes"), ("hang", "hangs"))
                for item in _afl_finding_files(folder, sub)
            ]
            every = list(saved)  # as AFL++ saved them
            if distinct is not None:
                saved, duplicate_count = distinct.split(every)
            kept_files = {item for item, _ in saved}
            crashing = [(item, item in kept_files) for item, kind in every if kind == "crash"]
            if any(not causes.known(hash_regular_file(item), kept) for item, kept in crashing):
                print("--- look for the cause of the saved crashes ---", file=log_stream, flush=True)
            next_beat = time.monotonic() + heartbeat_interval

            def tick() -> None:
                nonlocal next_beat
                if heartbeat.active and time.monotonic() >= next_beat:
                    heartbeat.guard(_afl_hb)(time.monotonic() - engine_started)
                    next_beat = time.monotonic() + heartbeat_interval

            causes_missing = causes.look_at_rest(
                crashing, cores_plan.cores, lambda: cancelled or cancel_event is not None and cancel_event.is_set(), tick)
            if distinct is not None:
                by_digest: dict[str, Path] = {}
                for item, _ in sorted(crashing, key=lambda entry: entry[0].stat().st_mtime_ns):
                    by_digest.setdefault(hash_regular_file(item), item)
                for digest in causes.new_places({hash_regular_file(item) for item in kept_files}, distinct.places):
                    saved.append((by_digest[digest], "crash"))
                    duplicate_count -= 1
                saved.sort(key=lambda entry: entry[1])
            for number, (item, kind) in enumerate(saved):
                digest = hash_regular_file(item)
                if distinct is not None and digest in distinct.reports:
                    continue  # also saved as a hang, which has a report
                if kind == "crash" and (report := causes.reports.get(digest)) is not None:
                    input_reports[digest] = report
                    saved[number] = item, kind, report["crash_key"]
            for digest in causes.reports.keys() - input_reports.keys():
                causes.forget(digest)
            if distinct is not None:
                hangs = {hash_regular_file(item): item for item, kind in every if kind == "hang"}
                for item in {item for item, _ in every} - {item for item, *_ in saved}:
                    # Whoever reads raw/afl-out/*/crashes gets the same crashes as in the result.
                    aside = item.parent.with_name(f"left-out-{item.parent.name}")
                    aside.mkdir(exist_ok=True)
                    item.rename(aside / item.name)
                builds = {worker.name: worker.build or "target" for worker in workers}
                for number, (item, kind, *_) in enumerate(saved):
                    said = "hang" if item.parent.name.startswith("hangs") else "crash"
                    digest = hash_regular_file(item)
                    report = distinct.reports.get(digest) or input_reports.get(digest) if kind == "crash" else None
                    if report is not None:
                        input_reports[digest] = report
                    engine_file = item
                    # One process can save as a crash what another one saved as a hang. A crash that is none here stays AFL++'s.
                    if kind == "crash" and digest in hangs and distinct.run_again[digest, "hang"] == "crash":
                        said, engine_file = "hang", hangs[digest]
                    # Both views stay: the kind is what the target itself does, and this is what AFL++ said of its build.
                    saved[number] = item, kind, report and report["crash_key"], {
                        "engine_report": {"kind": said, "process": engine_file.parent.parent.name, "build": builds.get(engine_file.parent.parent.name, "")},
                        # It ran twice, and one crash is enough.
                        "run_again": "crash" if report is not None else distinct.run_again[digest, said],
                        **(distinct.times.get(digest, {}) if kind == "hang" else {}),
                    }
                for digest in distinct.reports.keys() - input_reports.keys():  # of repeats
                    for log in raw_dir.glob(f"hang-that-crashes-{digest[:16]}*"):
                        log.unlink()
            crash_count, hang_count, replay_commands = _collect_crashes(
                spec.name, replay_label, raw_dir, crashes_ev, normalized_dir / "crashes.json", build_source is not None,
                target_args=replay_args, saved=saved,
            )
            for item, kind in every:
                from_killed[kind] += ",from-killed-job" in item.name
            corpus_out_count = fuzz_cores.copy_inputs(afl_run_out, seeds_ev)
            # With what processes did that take no part this time.
            job_execs = numbers.job_runs() + sum(rest.stats().get("execs_done", 0) for rest in rests)
            exec_count = max(exec_count, job_execs)  # a crash can end the job before AFL++ itself runs
            all_execs = sum(_parse_afl_stats(numbers.stats_file(folder.name)).get("execs_done", 0) for folder in fuzz_cores.folders(afl_run_out))
            # Findings saved before a cancellation keep their stop reason; the
            # separate "cancelled" flag still records the early stop.
            if crash_count > 0:
                stop_reason = "crash_found"
                job_status = "success"
            elif hang_count > 0:
                stop_reason = "hang_found"
                job_status = "success"
            elif cancelled:
                stop_reason = "cancelled"
                job_status = "success"
            elif no_input:
                stop_reason = "nothing_to_fuzz"
                job_status = "error"
            elif timed_out and exec_count > 0 and fuzzing_started and not sig:
                stop_reason = "completed"  # qa-native ended it at its time budget
                job_status = "success"
            elif timed_out:
                # Stopped before AFL++ finished calibrating its seeds, or killed after the grace.
                stop_reason = "timeout"
                job_status = "error"
            elif rc == 0 and exec_count > 0 and max_runs is not None:
                stop_reason = "completed"
                job_status = "success"
            else:
                stop_reason = f"engine_error(exit={rc},sig={sig})" if sig else f"engine_error(exit={rc})"
                job_status = "error"
        else:
            raise UnsupportedEngineError("ENGINE_UNSUPPORTED", f"Unsupported engine: {spec.name}")

    duration = round(time.monotonic() - started, 3)
    ended_early = not no_input and engine_ended_early(
        engine_seconds, timeout_seconds,
        cancelled=cancelled, max_runs=max_runs,
        # AFL++ goes on after a hang.
        stopped_at_crash=stop_at_crash and crash_count + (hang_count if spec.name == "libfuzzer" else 0) > 0,
    )
    # A process that ended by itself while the others went on, or before it was told to.
    lost = [worker for worker in workers if many and not no_input and (worker.killed or (
        worker.by_itself and (worker.exit_code != 0 or max_runs is None)
        and worker not in crash_ends))]
    core_limits = [cores_plan.short] if cores_plan.short else []
    details = with_few_edges(details, exec_count, engine_seconds, last=True, crashed=crash_count > 0)
    if details.get("few_edges"):
        core_limits.append(few_edges_text(details, exec_count))
    core_limits += [
        f"The process {worker.name} " + ("did not end when it was asked to, and was killed" if worker.killed else
        f"could not start ({worker.failure})" if worker.failure else
        f"ended by itself after {clock_text(worker.seconds)} ({worker.signal or f'exit code {worker.exit_code}'})"
        + (", and the others went on" if len(lost) < len(workers) else "")) + f". raw/{worker.log.name} is its log." for worker in lost
    ]
    core_limits += [
        f"The process {worker.name} ended by itself {_times(len(worker.ends))} ({', '.join(sorted(set(worker.ends)))}) and was started "
        f"again {_times(worker.restarts)}. raw/{worker.log.name} is its log." for worker in workers if worker.restarts
    ]
    if seeds_limit:
        core_limits.append(seeds_limit)
    if spec.name == "afl" and prev_state and not resumed and exec_count > 0:
        core_limits.append("The state directory had no inputs of the earlier jobs, so the campaign began again with the seeds.")
    if spec.name == "libfuzzer":
        if inputs_shared.crashing:
            core_limits.append(f"Inputs of the corpus that crash the target or take too long: {len(inputs_shared.crashing)}. Fuzzing went on without them.")
        if crashes_found.unkeyed:
            core_limits.append(
                f"{crashes_found.unkeyed} more saved inputs have a report without a crash key, so they could not be told apart. "
                f"The result has the first {crashes_found.KEPT} of each kind, and raw/libfuzzer-out/left-out the next {crashes_found.KEPT}. "
                "The others were not kept if there were more. All can be other bugs.")
        if crash_ends and not stop_at_crash and max_runs is None:
            core_limits.append("libFuzzer could not go on after a crash, because the target ends before it fuzzes, whatever inputs it begins with.")
    killed_after = fuzz_cores.killed_for_memory()
    if killed_after and killed_after > (killed_before or 0):
        core_limits.append(
            f"The system ended {killed_after - (killed_before or 0)} programs in this container because memory ran out. AFL++ can take "
            "that for a crash of the target: such an input has sig:09 in its name. Use fewer --cores or give it more memory.")
    if causes_missing:
        core_limits.append(f"SPT could not run {causes_missing:,} of the crashes again that it left out as repeats, mostly for lack of time. One can crash in another place. "
                           "To find out, replay raw/afl-out/*/left-out-crashes.")
    if distinct is not None and distinct.not_compared:
        core_limits.append(f"{distinct.not_compared} saved inputs were not compared with the others, so some can be the same crash.")
    if distinct is not None and distinct.hangs_not_run and variants:
        core_limits.append(f"{distinct.hangs_not_run} hangs could not be run again, or not for long enough, in the target's own build. Each can also be a crash that a faster "
                           "build does not see, such as a huge memory request. Replay the hangs to find out.")
    for text in core_limits:
        print(f"WARNING: {text}", file=log_stream, flush=True)
    end_text = "it was told to" if timeout_seconds == NO_LIMIT else f"the end of its {timeout_seconds}s"
    if ended_early:
        print(
            f"WARNING: {spec.name} stopped by itself after {engine_seconds}s, before {end_text} "
            f"(exit={rc}, signal={sig or 'none'}); the engine log above says why. Findings it saved are kept.",
            file=log_stream,
            flush=True,
        )
    runtime_error_count, runtime_errors, limitation, at_least = None, [], "", False
    if engine_report is not None:
        runtime_error_count, runtime_errors = _runtime_errors(engine_report)
        limitation = engine_report["limitation"]
        at_least = engine_report["readable"] and not engine_report["searched"]
        if log_was_trimmed(engine_log):
            at_least = engine_report["readable"]
            limitation = "; ".join(text for text in (
                limitation, f"the target printed so much that only the end of {engine_log.name} was kept, "
                "so errors that it reported before are not counted") if text)
        if at_least or not engine_report["readable"]:
            print(f"WARNING: {limitation}", file=log_stream, flush=True)
    if runtime_error_count:
        print(
            f"WARNING: runtime errors that did not stop the campaign: {'at least ' * at_least}{runtime_error_count}. "
            "See runtime_errors in fuzz-campaign.json.",
            file=log_stream,
            flush=True,
        )
    if findings is not None:
        crashes = json.loads((normalized_dir / "crashes.json").read_text(encoding="utf-8"))["crashes"]
        findings.extend(_fuzz_findings(spec.name, crashes, engine_report, speaker_position, crash_reports, input_reports, options.allowed_seconds))
    emit_hb(
        stop_reason, duration, execs=exec_count, crashes=crash_count, hangs=hang_count,
        engine_seconds=engine_seconds, ended_early=ended_early, **details, **huge_known(),
        **({"job_exec_count": job_execs} if spec.name == "afl" else {}),
        cores=cores_plan.cores, workers=fuzz_cores.worker_fields(workers),
    )
    earlier_execs = int(prev_state.get("total_exec_count", 0))
    if spec.name == "afl":
        earlier_execs = max(earlier_execs, all_execs - job_execs)  # a job that was killed did not add its own
    else:
        job_execs = exec_count
    if state_file is not None:
        prev_total = int(prev_state.get("total_exec_count", 0))
        if spec.name == "afl" and resumed:
            total_exec_count = max(prev_total + job_execs, all_execs)
        else:
            total_exec_count = prev_total + exec_count
        write_json_atomic(
            state_file,
            state_record(stop_reason, int(prev_state.get("run_count", 0)) + 1, total_exec_count, crash_count, hang_count),
        )
        if spec.name == "afl":
            fuzz_cores.set_reported_aside(state_dir / "afl-state", current=True)
    campaign: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "job_id": job_id,
        "started_at": started_at,
        "engine": spec.name,
        "engine_status": spec.status,
        "target": target_label,
        "target_sha256": target_sha,
        "target_build_id": target_build_id,
        "target_libraries": target_libraries,
        "target_args": list(target_args),
        "from_campaign": earlier,
        "built_target": built_target.as_posix() if built_target is not None else None,
        **build_facts,
        "duration_seconds": duration,
        "exec_count": exec_count,
        "engine_details": {name: value for name, value in details.items() if name != "few_edges"},  # numbers only
        "engine_options": options.record(),
        "stop_at_crash": stop_at_crash,
        "cores": cores_plan.cores,
        "cores_asked": cores,
        "cores_usable": cores_plan.usable,
        "workers": fuzz_cores.worker_records(workers, early=lambda worker: worker in lost),
        "crash_count": crash_count,
        "hang_count": hang_count,
        "duplicate_count": duplicate_count,
        "runtime_error_count": runtime_error_count,
        "runtime_error_count_is_minimum": at_least,
        "runtime_errors": runtime_errors,
        "limitations": [text for text in (limitation, unverified, *core_limits) if text],
        "seed_count_in": seed_count,
        "seed_count_out": corpus_out_count,
        "default_seed_used": default_seed_used,
        "resumed": resumed,
        "cancelled": cancelled,
        "heartbeat_error": heartbeat.error,
        "stop_reason": stop_reason,
        **({"fuzzed": fuzzing_started} if spec.name == "afl" else {}),
        "exit_code": rc,
        "engine_signal": sig,
        "planned_seconds": timeout_seconds,
        "planned_runs": max_runs,
        "engine_seconds": engine_seconds,
        "ended_early": ended_early,
        # libFuzzer has a limit of its own, for every target.
        "max_allocation_mb": (max_allocation_mb or None) if limit_env or spec.name == "libfuzzer" else None,
        "corpus_in": corpus_dir.as_posix() if corpus_dir is not None else "default-seed",
        "corpus_out": seeds_ev.as_posix(),
        "replay_commands": replay_commands,
    }
    crash_unknown = _crashes_without_cause(findings or [])
    campaign["crashes_without_cause"] = None if findings is None and crash_count else crash_unknown
    write_json(normalized_dir / "fuzz-campaign.json", campaign)
    bugs = _bug_table(findings or [])
    # Last, so that the command is what a terminal still shows.
    replay_text = replay_lines(built_target or binary, replay_args, not crash_count) if replay_lines is not None and (crash_count or hang_count) else []
    if crash_count and (not bugs or crash_unknown) and not replay_text:
        replay_text = ["", "To see how many different bugs these crashes are, and where, run `replay` with `--cases` on the "
                       "crashes folder."]
    summary_md = "\n".join(
        [
            "# Fuzz Summary",
            "",
            f"- Target: {target_label}",
            f"- Engine: {engine_name}",
            f"- Stop reason: {stop_reason}",
            *([stopped_text(engine_seconds, timeout_seconds)] if cancelled else []),
            *([f"- **Ended early:** the engine stopped by itself, before {end_text}; see logs/fuzzing.log"] if ended_early else []),
            f"- Duration: {duration}s (engine {engine_seconds}s" + (f" of {timeout_seconds}s planned)" if timeout_seconds else ")"),
            *([f"- CPU cores: {cores_plan.cores} of {cores_plan.usable}"] if cores != "1" else []),
            *(f"- **{text}**" for text in core_limits),
            f"- Executions: {job_execs:,}"
            + (f" ({rate_text(job_execs / engine_seconds)} per second)" if job_execs and engine_seconds else ""),
            f"- Crashes: {crash_count}" + (" saved inputs" if crash_count and (not bugs or crash_unknown) else ""),
            f"- Hangs: {hang_count}",
            *_views_lines(normalized_dir / "crashes.json"),
            *([f"- Earlier jobs of this campaign: {earlier_execs:,} executions"
               + (", {total_crash_count:,} crashes and {total_hang_count:,} hangs".format(**saved_before) if len(saved_before) == 2 else "")
               + (" reported" if any(from_killed.values()) and len(saved_before) == 2 else "")
               + (". Killed jobs saved {crash:,} crashes and {hang:,} hangs more. They are part of this job's result".format(**from_killed)
                  if any(from_killed.values()) else "")]
              if resumed else []),
            *([f"- Left out as repeats: {duplicate_count} saved. " + (
                "They reach nothing that these together do not reach, or crash in the same place. They are in raw/afl-out, in left-out-crashes and left-out-hangs"
                if spec.name == "afl" else f"The first {crashes_found.KEPT} of each crash are in raw/libfuzzer-out/left-out")] if duplicate_count else []),
            *([f"- Runtime errors that did not stop the campaign: {'at least ' * at_least}{runtime_error_count}"]
              if runtime_error_count else []),
            *([f"- Runtime errors that did not stop the campaign: not known, {limitation}"]
              if limitation and runtime_error_count is None else [f"- {limitation}"] if limitation else []),
            f"- Seeds in/out: {seed_count}/{corpus_out_count}",
            *_engine_lines(details, corpus_out_count),
            *([f"- Inputs of the earlier campaign: {_used_text(earlier)}"] if earlier is not None else []),
            *bugs,
            *files_section("results/fuzzing", [
                *([("evidence/crashes", "the inputs that crash the target")] if crash_count else []),
                *([("evidence/hangs", "the inputs that did not finish in time")] if hang_count else []),
                ("evidence/seeds", "the inputs that the fuzzer kept, to start another campaign"),
                ("tool-result.json", "all findings"),
                ("reports/fuzz-summary.md", "this summary"),
            ]),
            *replay_text,
            "",
        ]
    )
    (report_dir / "fuzz-summary.md").write_text(summary_md, encoding="utf-8")
    return campaign, job_status


# ---------------------------------------------------------------------------
# ID 27: Deterministic Crash Log Triage
# ---------------------------------------------------------------------------


def parse_sanitizer_log(raw_bytes: bytes) -> dict[str, Any]:
    """The reports in a sanitizer, libFuzzer, Valgrind or gdb log, its hashes and its crash key."""
    import crash_report  # the qa-protocol image has this file but not that one

    return crash_report.parse_log(raw_bytes)


def _attempt_reproduction(
    binary: Path,
    crash_input: Path,
    repro_log: Path,
    *,
    timeout: int,
    target_args: Sequence[str] = (),
    library_dir: Path | None = None,
    max_allocation_mb: int = DEFAULT_MAX_ALLOCATION_MB,
    waiting: Callable[[], None] | None = None,
    more_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    if binary.is_symlink() or not binary.is_file():
        return {
            "attempted": True,
            "status": "execution_error",
            "exit_code": None,
            "signal": "",
            "timed_out": False,
            "detail": f"binary not found or symlink: {binary}",
        }
    if crash_input.is_symlink() or not crash_input.is_file():
        return {
            "attempted": True,
            "status": "execution_error",
            "exit_code": None,
            "signal": "",
            "timed_out": False,
            "detail": f"crash input not found or symlink: {crash_input}",
        }
    if not os.access(binary, os.X_OK):
        return {
            "attempted": True,
            "status": "execution_error",
            "exit_code": None,
            "signal": "",
            "timed_out": False,
            "detail": f"binary is not executable: {binary}",
        }
    with tempfile.TemporaryDirectory(prefix="spt-repro-") as tmp:
        work_dir = Path(tmp)
        env = clean_env(
            work_dir,
            {
                "ASAN_OPTIONS": REPLAY_ASAN_OPTIONS,
                "UBSAN_OPTIONS": "abort_on_error=1:print_stacktrace=1",
                **library_env(library_dir),
                **allocation_limit_env(binary, max_allocation_mb),
                **(more_env or {}),
            },
        )
        try:
            rc, timed_out, sig = run_bounded(
                target_command(str(binary), target_args, str(crash_input)),
                cwd=work_dir,
                env=env,
                timeout=timeout,
                stdout_path=repro_log,
                waiting=waiting,
            )
        except OSError as exc:
            return {
                "attempted": True,
                "status": "execution_error",
                "exit_code": None,
                "signal": "",
                "timed_out": False,
                "detail": str(exc),
            }
    if timed_out:
        return {
            "attempted": True,
            "status": "timeout",
            "exit_code": rc,
            "signal": "",
            "timed_out": True,
            "detail": f"reproduction timed out after {timeout}s",
        }
    output = read_bounded_text(repro_log)
    crashed = bool(sig) or rc < 0 or rc > 128 or has_crash_marker(output)
    return {
        "attempted": True,
        "status": "reproduced" if crashed else "not_reproduced",
        "exit_code": rc,
        "signal": sig,
        "timed_out": False,
        "detail": "crash reproduced" if crashed else "process did not reproduce crash signature",
    }


def find_gdb() -> str:
    """The gdb that triage-log runs: gcc-toolset-16's when installed, else the first on PATH, else ''."""
    for candidate in GDB_CANDIDATES:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which("gdb") or ""


def gdb_version(gdb: str | None = None) -> str:
    """The first line of `gdb --version`, or '' when gdb is missing or does not answer."""
    gdb = find_gdb() if gdb is None else gdb
    if not gdb:
        return ""
    try:
        proc = subprocess.run(
            [gdb, "-nx", "--version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    return lines[0].strip() if proc.returncode == 0 and lines else ""


def _gdb_logging_setup(version: str, log_path: Path) -> tuple[str, ...]:
    """gdb settings that send gdb's own output to log_path alone.

    gdb 12 renamed `set logging on` to `set logging enabled on`; the old name still works in gdb 17,
    with a warning. The version is the last word of `gdb --version`'s first line, since the vendor
    text before it can hold other numbers. An unknown version gets the new name.
    """
    words = version.split()
    found = re.match(r"(\d+)\.\d+", words[-1]) if words else None
    enable = "set logging on" if found and int(found.group(1)) < 12 else "set logging enabled on"
    return (
        f"set logging file {log_path}",
        "set logging overwrite on",
        "set logging redirect on",
        enable,
    )


def _debugger_skipped(detail: str) -> dict[str, Any]:
    return {
        "tool": "gdb",
        "version": "",
        "status": "not_attempted",
        "signal": "",
        "top_frame": "",
        "frames": [],
        "detail": detail,
    }


def _debugger_backtrace(
    binary: Path,
    crash_input: Path,
    gdb_log: Path,
    *,
    timeout: int,
    cancel_event: threading.Event | None = None,
    target_args: Sequence[str] = (),
    library_dir: Path | None = None,
    max_allocation_mb: int = DEFAULT_MAX_ALLOCATION_MB,
    max_output_mb: int = 0,
) -> dict[str, Any]:
    """Run the crashing input once under gdb and keep the backtrace where the target stopped.

    The result is extra evidence: it never changes the triage status, the frames from the log or the old hashes. It
    can show that a sanitizer ended the program, and so which report of the log is the fatal one.
    A set cancel_event skips the run, or ends it if it has started.
    """
    if cancel_event is not None and cancel_event.is_set():
        return _debugger_skipped("the job was stopped before the gdb run")
    result = _debugger_skipped("")
    gdb = find_gdb()
    if not gdb:
        result.update(status="unavailable", detail="gdb not found")
        return result
    result["version"] = gdb_version(gdb)
    # The target inherits gdb's stdout, so gdb writes its own output to gdb_log through its logging
    # file, which it opens close-on-exec. The target's output, and anything gdb prints before that
    # file is open, goes to run_log. So nothing the target prints, nor a child it forked that
    # outlives gdb, can pass for gdb's stop line or backtrace.
    run_log = gdb_log.with_name(f"{gdb_log.stem}-run.log")
    gdb_log.parent.mkdir(parents=True, exist_ok=True)
    cmd = [gdb, "-nx", "-batch"]
    for setting in (*GDB_SETUP, *_gdb_logging_setup(result["version"], gdb_log)):
        cmd += ["-iex", setting]
    for name, value in {**library_env(library_dir), **allocation_limit_env(binary, max_allocation_mb)}.items():
        cmd += ["-iex", f"set environment {name} {value}"]  # for the target, not for gdb itself
    cmd += ["-ex", "run", "-ex", f"bt {GDB_MAX_FRAMES}", "--args", *target_command(str(binary), target_args, str(crash_input))]
    with tempfile.TemporaryDirectory(prefix="spt-gdb-") as tmp:
        work_dir = Path(tmp)
        env = clean_env(
            work_dir,
            {
                "ASAN_OPTIONS": REPLAY_ASAN_OPTIONS,
                "UBSAN_OPTIONS": "abort_on_error=1:print_stacktrace=1",
            },
        )
        try:
            rc, timed_out, _sig, cancelled = run_managed(
                cmd, cwd=work_dir, env=env, timeout=timeout, stdout_path=run_log, cancel_event=cancel_event,
                heartbeat_cb=(lambda _seconds: free_middle(run_log, max_output_mb << 20)) if max_output_mb else None, heartbeat_interval=1.0,
            )
        except OSError as exc:
            result.update(status="execution_error", detail=str(exc))
            return result
    if cancelled:
        result.update(status="execution_error", detail="the job was stopped during the gdb run")
        return result
    if timed_out:
        result.update(status="timeout", detail=f"gdb timed out after {timeout}s")
        return result
    # A second guard, should the target's output still reach gdb_log: gdb stops every thread at the
    # signal and then prints the stop and the backtrace, so only the last stop line counts, and only
    # if the target did not exit after it.
    output = read_tail_text(gdb_log)
    stops = list(GDB_STOP_RE.finditer(output))
    stop = stops[-1] if stops else None
    exits = list(GDB_EXIT_RE.finditer(output))
    if stop is not None and exits and exits[-1].start() > stop.start():
        stop = None
    if stop is None:
        if exits:
            result.update(status="no_stop", detail="the target exited under gdb without a signal")
        else:
            # gdb's own message, else the last line of the run: gdb may fail before its log is open.
            last = next(
                (
                    line.strip()
                    for text in (output, read_tail_text(run_log))
                    for line in reversed(text.splitlines())
                    if line.strip()
                ),
                "",
            )
            result.update(status="execution_error", detail=(last or f"gdb exited {rc}")[:200])
        return result
    # Only the backtrace after the stop, not frames gdb printed before it.
    frames = [line.strip() for line in output[stop.end():].splitlines() if re.match(r"#\d+\s", line)]
    frames = frames[:GDB_MAX_FRAMES]
    result.update(
        status="captured" if frames else "execution_error",
        signal=stop.group(1),
        top_frame=frames[0] if frames else "",
        frames=frames,
        detail=f"stopped on {stop.group(1)}" if frames else "gdb printed no backtrace",
    )
    return result


def _campaign_of(
    campaign_dir: Path, input_sha: str, binary_sha: str, limitations: list[str], library_dir: Path | None = None
) -> dict[str, Any]:
    """The campaign and the crash file that a crash input came from, found by its SHA-256.

    With the library_dir of a package, the target matches only if its libraries are the campaign's too.
    """
    folder = next(
        (
            folder
            for folder in (campaign_dir / "results/fuzzing/normalized", campaign_dir / "normalized", campaign_dir)
            if (folder / "fuzz-campaign.json").is_file()
        ),
        None,
    )
    if folder is None:
        raise QAToolError("CAMPAIGN_MISSING", f"No fuzz-campaign.json of a fuzz job in: {campaign_dir}")
    try:
        campaign = json.loads((folder / "fuzz-campaign.json").read_text(encoding="utf-8"))
        crashes = json.loads((folder / "crashes.json").read_text(encoding="utf-8"))["crashes"]
        crash = next((item for item in crashes if input_sha and item["sha256"] == input_sha), None)
        target_sha = str(campaign.get("target_sha256", ""))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise QAToolError("CAMPAIGN_INVALID", f"Cannot read the campaign in {folder}: {exc}") from exc
    if crash is None:
        limitations.append(
            "The campaign saved no crash with the SHA-256 of this input"
            if input_sha else "The campaign's crash is not known: name the crash input with --input"
        )
    target_match = "unknown"
    if target_sha and binary_sha:
        target_match = "match" if target_sha == binary_sha else "mismatch"
    if target_match == "mismatch":
        limitations.append("The binary is not the one that the campaign ran: their SHA-256 differ")
    elif target_match == "match" and library_dir is not None:
        import fuzz_package  # the qa-protocol image does not have this file

        before = campaign.get("target_libraries")
        if isinstance(before, dict):
            # glibc comes from the image, unless --library put a file with such a name into the package.
            packed = package_libraries(library_dir)
            changes = _library_changes(
                {name: sha for name, sha in before.items() if name in packed or not fuzz_package.is_glibc(name)}, packed
            )
            if changes:
                target_match = "mismatch"
                limitations.append(
                    "The program is the one that the campaign ran, but not its shared libraries: " + "; ".join(changes)
                )
        else:
            target_match = "unknown"
            limitations.append("The campaign did not record the shared libraries of its target")
    return {
        "job_id": campaign.get("job_id", ""),
        "started_at": campaign.get("started_at", ""),
        "engine": campaign.get("engine", ""),
        "target_sha256": target_sha,
        "target_build_id": campaign.get("target_build_id", ""),
        "target_match": target_match,
        "crash": crash,
    }


def _signal_finding(input_name: str, signal_name: str, frames: list[str]) -> dict[str, Any]:
    """The finding of a run that a signal ended, without a report about it. frames is gdb's stack, if there is one."""
    import crash_report

    message = f"The program ended with {signal_name} on the input {input_name}, and no report of the log is known to be about it."
    function = crash_report.program_function(frames)
    if function:
        message += f" gdb stopped it in {function}."
    return crash_report.crash_without_report(input_name, crash_report.kind_of(signal_name), message)


def triage_crash_log(
    log_path: Path,
    *,
    binary_path: Path | None = None,
    crash_input_path: Path | None = None,
    target_args: Sequence[str] = (),
    library_dir: Path | None = None,
    max_allocation_mb: int = DEFAULT_MAX_ALLOCATION_MB,
    campaign_dir: Path | None = None,
    job_id: str = "",
    repro_timeout: int = DEFAULT_TIMEOUT_SECONDS,
    require_repro: bool = False,
    gdb_backtrace: bool = True,
    cancel_event: threading.Event | None = None,
    raw_dir: Path,
    normalized_dir: Path,
    report_dir: Path,
    log_stream: Any,
    findings: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    """Deterministically classify a saved crash log with explicit reproduction state.

    A reproduced crash also runs once under gdb (see _debugger_backtrace) unless gdb_backtrace is False.
    cancel_event stops only the gdb run: the reproduction run does not take it.
    campaign_dir is the output directory of the fuzz job that found the input.
    findings, if given, gets a finding for each report of the log.
    """
    import crash_report  # the qa-protocol image has this file but not that one

    check_max_allocation(max_allocation_mb)
    if log_path.is_symlink() or not log_path.is_file():
        raise QAToolError("LOG_MISSING", f"Crash log not found or symlink: {log_path}")
    raw_dir.mkdir(parents=True, exist_ok=True)
    normalized_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)

    raw_bytes, truncated = crash_report.read_log(log_path)
    (raw_dir / "crash.log").write_bytes(raw_bytes)
    binary = crash_report.binary_identity(binary_path)
    binary_sha = binary.get("sha256", "")
    input_sha = ""
    if crash_input_path is not None and crash_input_path.is_file() and not crash_input_path.is_symlink():
        input_sha = hash_regular_file(crash_input_path)
        shutil.copyfile(crash_input_path, raw_dir / "crash.input")

    if binary_path is not None and crash_input_path is not None:
        repro = _attempt_reproduction(
            binary_path,
            crash_input_path,
            raw_dir / "repro.log",
            timeout=repro_timeout,
            target_args=target_args,
            library_dir=library_dir,
            max_allocation_mb=max_allocation_mb,
        )
        if cancel_event is not None and cancel_event.is_set() and repro["signal"] in ("SIGINT", "SIGTERM"):
            # Ctrl+C in a terminal ends the target too.
            repro.update(status="execution_error", detail="the job was stopped during the run")
        repro_cmd = command_text(binary_path.name, target_args, crash_input_path.name)
    else:
        repro = {
            "attempted": False,
            "status": "not_attempted",
            "exit_code": None,
            "signal": "",
            "timed_out": False,
            "detail": "binary and/or input not provided",
        }
        repro_cmd = ""

    if repro["status"] != "reproduced":
        debugger = _debugger_skipped("the crash was not reproduced")
    elif not gdb_backtrace:
        debugger = _debugger_skipped("turned off with --no-gdb")
    else:
        assert binary_path is not None and crash_input_path is not None
        debugger = _debugger_backtrace(
            binary_path, crash_input_path, raw_dir / "gdb.log", timeout=repro_timeout, cancel_event=cancel_event,
            target_args=target_args,
            library_dir=library_dir,
            max_allocation_mb=max_allocation_mb,
        )

    # With -fno-sanitize-recover UBSan ends the program, and a clang log does not say so. The stack under gdb does.
    stopped = repro["signal"] == "SIGABRT" and crash_report.sanitizer_ended(debugger["frames"])
    parsed = crash_report.parse_log(raw_bytes, binary=binary, stopped=stopped)
    explained = crash_report.check_signal(parsed, repro["signal"])
    if truncated:
        parsed["limitations"].append(truncated)
    identity = crash_report.identity(parsed, binary, job_id=job_id, triaged_at=utc_now())
    if campaign_dir is not None:
        identity["campaign"] = _campaign_of(
            campaign_dir, input_sha, binary_sha, parsed["limitations"], library_dir
        )

    if not explained:
        confidence = "low"
    elif parsed["parse_status"] == "parsed" and parsed["top_frame"]:
        confidence = "high" if parsed["source_location"] else "medium"
    elif parsed["parse_status"] == "parsed":
        confidence = "medium"
    else:
        confidence = "low"

    triage: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "parse_status": parsed["parse_status"],
        "crash_type": parsed["crash_type"],
        "signal": parsed["signal"],
        "sanitizer": parsed["sanitizer"],
        "binary": binary_path.name if binary_path is not None else "",
        "binary_sha256": binary_sha,
        "input": crash_input_path.name if crash_input_path is not None else "",
        "input_sha256": input_sha,
        "reproduction_command": repro_cmd,
        "reproduction": repro,
        "debugger": debugger,
        "top_frame": parsed["top_frame"],
        "frames": parsed["frames"],
        "source_location": parsed["source_location"],
        "stack_hash": parsed["stack_hash"],
        "dedup_hash": parsed["dedup_hash"],
        "similarity_key": parsed["similarity_key"],
        "crash_key": parsed["crash_key"],
        "events": parsed["events"],
        "main_event": parsed["main_event"],
        "events_total": parsed["events_total"],
        "events_omitted": parsed["events_omitted"],
        "events_distinct": parsed["events_distinct"],
        "identity": identity,
        "confidence": confidence,
        "limitations": parsed["limitations"],
    }
    write_json(normalized_dir / "crash-triage.json", triage)
    write_json(
        normalized_dir / "stacktrace.json",
        {"schema_version": SCHEMA_VERSION, "frames": triage["frames"]},
    )
    write_json(
        normalized_dir / "crash-signature.json",
        {
            "schema_version": SCHEMA_VERSION,
            "stack_hash": triage["stack_hash"],
            "dedup_hash": triage["dedup_hash"],
            "similarity_key": triage["similarity_key"],
            "crash_key": triage["crash_key"],
        },
    )
    key = triage["crash_key"]
    report_md = "\n".join(
        [
            "# Crash Triage",
            "",
            f"- Parse status: {triage['parse_status']}",
            f"- Sanitizer: {triage['sanitizer']}",
            f"- Crash type: {triage['crash_type']}",
            f"- Signal: {triage['signal'] or 'none'}",
            f"- Top frame: {triage['top_frame'] or 'none'}",
            f"- Stack hash: {triage['stack_hash']}",
            f"- Dedup hash: {triage['dedup_hash']}",
            f"- Crash key: {key['value'] or 'none: ' + key['reason']}",
            f"- Reports in the log: {triage['events_total']}",
            f"- Reproduction: {repro['status']} ({repro['detail']})",
            f"- Debugger: {debugger['status']} ({debugger['detail']})",
            f"- Debugger top frame: {debugger['top_frame'] or 'none'}",
            f"- Confidence: {triage['confidence']}",
            *_errors_in_order(triage["events"]),
            "",
        ]
    )
    (report_dir / "triage.md").write_text(report_md, encoding="utf-8")
    print(
        f"triaged log: status={triage['parse_status']} sanitizer={triage['sanitizer']} "
        f"type={triage['crash_type']} repro={repro['status']} gdb={debugger['status']}",
        file=log_stream,
        flush=True,
    )

    if findings is not None:
        findings.extend(crash_report.log_findings(parsed, log_path.name, log="raw/crash.log"))
        if repro["signal"] and (not explained or not parsed["events"]):
            findings.append(_signal_finding(crash_input_path.name, repro["signal"], debugger["frames"]))

    if require_repro and repro["status"] != "reproduced":
        return triage, "failure"
    if parsed["parse_status"] == "malformed":
        return triage, "failure"
    return triage, "success"


# ---------------------------------------------------------------------------
# ID 28: Per-Case Regression Replay Runner
# ---------------------------------------------------------------------------


COMPARISONS = ("same", "changed", "not_comparable", "not_reproduced", "no_baseline")
# How often an input of the baseline has to run without a crash before it counts as one that no longer crashes.
FIX_RUNS = 3
# The names that SPT and libFuzzer give an input that crashes, and `spt run replay` puts a number before them.
SAVED_CRASH_RE = re.compile(r"(\d+-)?crash-")
# What a replay says about a bug of the baseline.
FIX_WORDS = {
    "stopped": "no longer crashes", "partly": "crashes with some inputs", "elsewhere": "crashes elsewhere now",
    "still": "still crashes", "unclear": "not clear", "not_run": "not replayed",
}
# How many inputs of each bug are run once more to see whether the changed lines ran, and how many of all bugs.
CHANGE_INPUTS = 3
MAX_CHANGE_INPUTS = 150
MAX_SLOW_CHANGE_RUNS = 3  # a program that hangs under gdb does so with each input
CHANGE_EXTRA_SECONDS = 60  # gdb reads the symbols of the program and stops at each line once
CHANGE_WORDS = {"ran": "ran", "ran_with_some": "ran with some inputs", "did_not_run": "did not run", "not_known": "not known"}


def _read_baseline(path: Path) -> dict[str, list[dict[str, Any]]]:
    """The crashes of an earlier job by the SHA-256 of the input, for crash_report.compare_runs()."""
    if path.is_symlink() or not path.is_file():
        raise QAToolError("BASELINE_MISSING", f"Baseline not found or symlink: {path}")
    earlier: dict[str, list[dict[str, Any]]] = {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if "crashes" in data:
            rows = [(row["sha256"], row) for row in data["crashes"] if row.get("kind") != "hang"]
        elif "results" in data:
            rows = [(row["input_sha256"], row) for row in data["results"] if row["status"] == "still_repro"]
        else:
            reports = [event for event in data.get("events", []) if event.get("same_place_as") is None]
            rows = [(data["input_sha256"], {**data, "reports": reports, "reports_omitted": data.get("events_omitted")})]
        for input_sha, row in rows:
            key = row.get("crash_key")
            reports = [{"fatal": report["fatal"], "crash_key": report["crash_key"]} for report in row.get("reports") or []]
            run = {"crash_key": key, "reports": reports, "reports_omitted": row.get("reports_omitted")}
            keys = [report["crash_key"] for report in reports] + ([] if key is None else [key])
            if not re.fullmatch(r"[0-9a-f]{64}", input_sha) or not all(isinstance(key["kind"], str) for key in keys):
                raise ValueError("a crash has no input SHA-256 or an unreadable crash key")
            earlier.setdefault(input_sha, []).append(run)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise QAToolError(
            "BASELINE_INVALID",
            f"{path} is not a crashes.json, a replay-result.json or a crash-triage.json that names its input: {exc}",
        ) from exc
    return earlier


def _compare_case(earlier: list[dict[str, Any]], status: str, reason: str, crash: dict[str, Any]) -> dict[str, Any]:
    """How a replayed case compares with the crashes of the same input in the baseline. crash is empty without a crash."""
    import crash_report

    if not earlier:
        found = "no_baseline", ""
    elif status == "not_reproduced":
        found = "not_reproduced", "the program did not crash this time, which is no proof that the bug is fixed"
    elif not crash:
        found = "not_comparable", f"the run gave nothing to compare: {reason}"
    else:
        found = min((crash_report.compare_runs(old, crash) for old in earlier), key=lambda item: COMPARISONS.index(item[0]))
    return {
        "comparison": found[0],
        "comparison_reason": found[1],
        "matched_prior_crash": found[0] == "same",
        "signature_changed": found[0] == "changed",
    }


def _numbers(numbers: Sequence[int]) -> str:
    """"1, 2 and 5 to 8", from a sorted list."""
    parts: list[str] = []
    for _, some in itertools.groupby(enumerate(numbers), key=lambda pair: pair[1] - pair[0]):
        run = [number for _, number in some]
        parts += [f"{run[0]} to {run[-1]}"] if len(run) > 2 else map(str, run)
    return " and ".join(filter(None, (", ".join(parts[:-1]), parts[-1]))) if parts else ""


def fix_check(earlier: dict[str, list[dict[str, Any]]], results: list[dict[str, Any]], control: str | None) -> dict[str, Any]:
    """What became of each bug of the baseline: `fix_check` of a replay.

    A bug is what one crash key names. Its number is its place in the list, the one with the most inputs first."""
    import crash_report

    now: dict[str, list[dict[str, Any]]] = {}
    for item in results:
        now.setdefault(item["input_sha256"], []).append(item)
    bugs: dict[str, dict[str, Any]] = {}
    for input_sha, runs in earlier.items():
        for run in runs:
            key = run["crash_key"] or {"kind": "unknown", "value": None, "stacks": []}
            name = key.get("suggestion") or crash_report._crash_name(key)
            bug = bugs.setdefault(key.get("value") or name, {"name": name, "crash_key": key.get("value"), "inputs": {}})
            bug["inputs"][input_sha] = key
    listed: list[dict[str, Any]] = []
    for bug in sorted(bugs.values(), key=lambda bug: (-len(bug["inputs"]), bug["name"])):
        counts = dict.fromkeys(("no_longer_crash", "still_crash", "crash_elsewhere", "unclear", "not_run"), 0)
        elsewhere: collections.Counter[str] = collections.Counter()
        examples: dict[str, list[str]] = {"no_longer_crash": [], "still_crash": [], "crash_elsewhere": []}
        for input_sha, key in bug["inputs"].items():
            copies = []
            for item in now.get(input_sha, []):
                keys = [report["crash_key"] for report in item.get("reports") or []] + [item.get("crash_key") or {}]
                if item["comparison"] == "not_reproduced":
                    copies.append(("no_longer_crash", item, keys))
                elif item["comparison"] == "same" or (key.get("value") and key["value"] in [one.get("value") for one in keys]):
                    copies.append(("still_crash", item, keys))
                else:
                    copies.append(("crash_elsewhere" if item["comparison"] == "changed" else "unclear", item, keys))
            if not copies:
                counts["not_run"] += 1
                continue
            # Files with the same content can end differently, if the crash comes only now and then. The worst one counts.
            now_is, item, keys = min(copies, key=lambda copy: ("still_crash", "crash_elsewhere", "unclear", "no_longer_crash").index(copy[0]))
            counts[now_is] += 1
            if now_is == "crash_elsewhere":
                elsewhere[crash_report._crash_name(keys[-1])] += 1
            if now_is in examples:
                examples[now_is].append(item["input"])
        if counts["not_run"] == len(bug["inputs"]):
            verdict = "not_run"
        elif counts["still_crash"]:
            verdict = "partly" if counts["no_longer_crash"] or counts["crash_elsewhere"] else "still"
        elif counts["unclear"]:
            verdict = "unclear"
        else:
            verdict = "elsewhere" if counts["crash_elsewhere"] else "stopped"
        listed.append({
            "number": len(listed) + 1, "name": bug["name"], "crash_key": bug["crash_key"], "verdict": verdict,
            "input_count": len(bug["inputs"]), **counts,
            "elsewhere": [{"name": name, "input_count": count} for name, count in elsewhere.most_common()],
            # Those that stopped first: they are what a change is about.
            "examples": [name for names in examples.values() for name in names][:CHANGE_INPUTS], "changed_lines": None,
        })
    gone = [item for item in results if item["comparison"] == "not_reproduced"]
    stopped = [bug["number"] for bug in listed if bug["verdict"] == "stopped" and not bug["not_run"]]
    warnings = []
    if gone and control is None:
        codes = {item["exit_code"] for item in gone}
        warnings.append(
            f"No good file was run beside them, and every input that no longer crashes ended with exit code {codes.pop()}. "
            "A program that refuses every file looks the same. Give --control FILE." if len(codes) == 1 and 0 not in codes else
            "No good file was run beside them. A program that refuses every file looks like a fix. Give --control FILE."
        )
    unsteady = [item["input"] for item in results if item["runs"] > 1 and item["status"] == "still_repro"]
    if unsteady:
        warnings.append(f"Crash in some runs and not in others: {len(unsteady)} inputs, such as {unsteady[0]}.")
    new = [item["input"] for item in results if item["comparison"] == "no_baseline" and item["status"] == "still_repro"]
    if new:
        warnings.append(f"Crash now, and have no crash in the baseline: {len(new)} inputs, such as {new[0]}.")
    return {
        "control": control, "runs": FIX_RUNS, "bugs": listed,
        # One change stopped them together. If it was one fix, they are probably one bug that shows in several places.
        "probably_one_cause": stopped if len(stopped) > 1 else [],
        "unsteady_inputs": unsteady, "new_crashes": new, "warnings": warnings, "change": None,
    }


def _watch_run(target: Path, case: Path, change: dict[str, Any], exit_code: int | None, *, gdb: str, timeout: int,
               target_args: Sequence[str], library_dir: Path | None, limit_env: dict[str, str], answer: Path,
               waiting: Callable[[], None], keep_going: bool = False) -> dict[str, Any]:
    """Run an input once under gdb and say whether it reaches one of the changed lines. keep_going is that of the replay."""
    import changed_lines

    def unknown(why: str) -> dict[str, Any]:
        return {"answer": "not_known", "why": why, "ran": [], "in_build": None}

    answer.parent.mkdir(parents=True, exist_ok=True)
    log = answer.with_suffix(".log")
    with tempfile.TemporaryDirectory(prefix="spt-gdb-") as tmp, tempfile.TemporaryDirectory(prefix="spt-gdb-plan-") as plans:
        plan = Path(plans) / "plan.json"
        plan.write_text(json.dumps(changed_lines.plan(change, answer)), encoding="utf-8")
        cmd = [gdb, "-nx", "-batch"]
        for setting in (*GDB_SETUP, "handle all nostop noprint pass",
                        *(f"set environment {name} {value}" for name, value in {**library_env(library_dir), **limit_env}.items())):
            cmd += ["-iex", setting]
        cmd += ["-ex", f"python PLAN = {str(plan)!r}", "-ex", f"source {Path(__file__).with_name('watch_lines_gdb.py')}"]
        cmd += ["--args", *target_command(str(target), target_args, str(case))]
        # Without symbolize=0, clang's sanitizers start llvm-symbolizer, which would count as a process of the program.
        env = clean_env(Path(tmp), {"ASAN_OPTIONS": f"{KEEP_GOING if keep_going else ''}{REPLAY_ASAN_OPTIONS}:symbolize=0", "UBSAN_OPTIONS": "abort_on_error=1:symbolize=0"})
        try:
            _rc, timed_out, _sig = run_bounded(cmd, cwd=Path(tmp), env=env, timeout=timeout, waiting=waiting, own_group=True, stdout_path=log)
        except OSError as exc:
            return unknown(f"gdb could not be run: {exc}")
    if timed_out:
        return unknown(f"the run under gdb did not finish in {timeout} seconds")
    try:
        found = json.loads(answer.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return unknown(f"gdb gave no answer. See raw/{log.name}")
    return changed_lines.seen(found, change, exit_code)


def _watch_change(check: dict[str, Any], results: list[dict[str, Any]], change: dict[str, Any], diff: Path, cases_dir: Path,
                  watch: Callable[..., dict[str, Any]], log_stream: Any) -> bool:
    """Add to fix_check() whether the lines that the change touched ran with inputs of each bug. False if the job was stopped before the end."""
    import changed_lines

    by_name = {item["input"]: item for item in results}
    answers: dict[str, dict[str, Any]] = {}
    in_build: set[str] | None = None
    slow, whole = 0, True
    # One input of each bug first, then a second one, so that a limit does not leave out whole bugs.
    names = list(dict.fromkeys(bug["examples"][turn] for turn in range(CHANGE_INPUTS) for bug in check["bugs"] if turn < len(bug["examples"])))
    for number, name in enumerate(names if change["lines"] else [], 1):
        if number > MAX_CHANGE_INPUTS or slow >= MAX_SLOW_CHANGE_RUNS:
            answers[name] = {"answer": "not_known", "ran": [], "why": f"only {MAX_CHANGE_INPUTS} inputs are run for this" if number > MAX_CHANGE_INPUTS else
                             f"{slow} runs under gdb did not finish, so this one was not started"}
            continue
        item = by_name[name]
        try:
            answers[name] = watch(cases_dir / name, change, None if item["signal"] else item["exit_code"], number)
        except RunStopped:
            whole = False
            break
        slow += "did not finish" in answers[name]["why"]
        found = answers[name].pop("in_build", None)
        if found is not None:
            in_build = (in_build or set()) | set(found)
        print(f"replay: changed lines with {name}: {answers[name]['answer']} {answers[name]['why']}".rstrip(), file=log_stream, flush=True)
    why = "the job was stopped before this" if change["lines"] else (
        "no line of the diff can be watched, because " + "{file}:{line} {why}".format(**change["unclear"][0]) if change["unclear"] else
        "the diff has no line of C or C++ code that can be watched")
    for bug in check["bugs"]:
        bug["changed_lines"] = changed_lines.of_bug([
            {"input": name, **answers.get(name, {"answer": "not_known", "why": why, "ran": []})} for name in bug["examples"]])
        if not bug["examples"]:
            bug["changed_lines"]["why"] = "no input of it was replayed to its end"
    missing = [] if in_build is None else [name for name in dict.fromkeys(item["file"] for item in change["lines"]) if name not in in_build]
    check["change"] = {
        "file": diff.name, "sha256": hash_regular_file(diff), "line_count": len({(item["file"], item["line"]) for item in change["lines"] + change["unclear"]}) + change["left_out"],
        "watched_count": len(change["lines"]), "files_not_in_build": missing, "other_files": change["other_files"][:changed_lines.MAX_LISTED]}
    warnings = check["warnings"]
    for text, listed in (("not in this build, or built without -g", missing), ("not watched, because they are not C or C++", change["other_files"])):
        if listed:
            warnings.append(f"Changed, but {text}: {', '.join(listed[:5])}{f' and {len(listed) - 5} more' if len(listed) > 5 else ''}.")
    if change["left_out"]:
        warnings.append(f"The diff changes more than {len(change['lines']):,} lines. {change['left_out']:,} of them were not watched.")
    for verdicts, text in (
        (("stopped",), "no longer crash{es}, but the changed lines did not run with {its} inputs. Something else stopped {it}, such as another compiler option or "
                       "a change that is not in the diff."),
        (("still", "elsewhere"), "still crash{es}, and the changed lines did not run with {its} inputs, so the change is in another place than the crash."),
    ):
        numbers = [bug["number"] for bug in check["bugs"] if bug["verdict"] in verdicts and bug["changed_lines"]["answer"] == "did_not_run"]
        if numbers:
            more = len(numbers) > 1
            warnings.append(f"Bug{'s' if more else ''} {_numbers(numbers)} " + text.format(es="" if more else "es", its="their" if more else "its", it="them" if more else "it"))
    return whole


def fix_answer(check: dict[str, Any]) -> str:
    """The result of fix_check() in a sentence or two."""
    said = []
    # mixed: whether the bug has inputs that were not replayed, or for "elsewhere" some that no longer crash.
    for verdict, mixed, one, more in (
        ("stopped", False, "no longer crashes with these inputs", "no longer crash with these inputs"),
        ("stopped", True, "no longer crashes with the inputs that were replayed, which are not all", "no longer crash with the inputs that were replayed, which are not all"),
        ("still", None, "still crashes", "still crash"),
        ("partly", None, "still crashes with some inputs", "still crash with some inputs"),
        ("elsewhere", False, "crashes in another place now", "crash in another place now"),
        ("elsewhere", True, "crashes in another place now with some inputs, and no longer with others",
         "crash in another place now with some inputs, and no longer with others"),
        ("unclear", None, "is not clear", "are not clear"),
        ("not_run", None, "was not replayed", "were not replayed"),
    ):
        numbers = [bug["number"] for bug in check["bugs"] if bug["verdict"] == verdict
                   and mixed in (None, bool(bug["not_run" if verdict == "stopped" else "no_longer_crash"]))]
        if numbers:
            said.append(f"Bug{'s' if len(numbers) > 1 else ''} {_numbers(numbers)} {more if len(numbers) > 1 else one}.")
    return " ".join(said) or "The baseline has no crash to compare with."


def _fix_section(check: dict[str, Any]) -> list[str]:
    """What a summary says about the bugs of the baseline."""
    words = (("no_longer_crash", "stopped"), ("still_crash", "the same"), ("crash_elsewhere", "elsewhere"),
             ("unclear", "not clear"), ("not_run", "not replayed"))
    watched = check["change"] is not None
    if not check["bugs"]:
        return ["", "## The bugs of the baseline", "", fix_answer(check), *(line for text in check["warnings"] for line in ("", text))]
    rows = [(
        FIX_WORDS[bug["verdict"]], *([CHANGE_WORDS[bug["changed_lines"]["answer"]]] if watched else []), f"bug {bug['number']}", bug["name"],
        ", ".join(f"{bug[name]:,} {word}" for name, word in words if bug[name]),
        "; ".join(f"{item['name']} ({item['input_count']:,})" for item in bug["elsewhere"][:3]),
    ) for bug in check["bugs"][:MAX_SUMMARY_BUGS]]
    left = len(check["bugs"]) - len(rows)
    together = check["probably_one_cause"]
    return [
        "", "## The bugs of the baseline", "", *markdown_table(("Now", *(["Changed lines"] if watched else []), "Number", "What it was", "Inputs", "Where they crash now"), rows), "",
        *([f"{left} more are in replay-result.json.", ""] if left else []),
        fix_answer(check),
        *(["", f"Bugs {_numbers(together)} stopped together. If you changed one thing, they are probably one cause."] if together else []),
        *(line for text in check["warnings"] for line in ("", text)),
        *([line for why in dict.fromkeys(bug["changed_lines"]["why"] for bug in check["bugs"] if bug["changed_lines"]["why"])
           for line in ("", f"Changed lines, not known: {why}.")] if watched else []),
    ]


def _past_first_error(results: list[dict[str, Any]]) -> dict[str, Any]:
    """What a replay with keep_going saw after the first error of each input: `past_first_error` of its result."""
    crashed = [item for item in results if item.get("reports")]
    # also_writes: the same line read first and wrote later.
    went_on = [item for item in crashed if any(report["after_another_error"] or report["also_writes"] for report in item["reports"])]
    # A build that can go on never ends right after a report about one access. Only a signal or the C library ends it.
    ended = [item for item in crashed if len(item["reports"]) == 1 and item["reports"][0]["occurrences"] == 1 and item["stderr"].rstrip().endswith("==ABORTING")
             and item["reports"][0]["kind"] in ("out-of-bounds", "use-after-free", "use-after-poison")]
    if ended and not went_on:
        message = "This build ends at its first error, so nothing after it was seen. Build the program with -fsanitize-recover=address."
    else:
        message = (f"Inputs with another error after the first one: {len(went_on):,} of {len(crashed):,}. What a program does after its first error can "
                   "differ without the sanitizer, so take these errors as hints.")
    return {"input_count": len(crashed), "went_on_count": len(went_on), "ended_at_first_count": len(ended), "message": message}


def _check_control(cmd: list[str], control: Path, *, cwd: Path, env: dict[str, str], timeout: int, raw_dir: Path,
                   waiting: Callable[[], None]) -> None:
    """Run a good input, which must end well, or nothing that stops crashing says anything."""
    out_log, err_log = raw_dir / "control.stdout.log", raw_dir / "control.stderr.log"
    try:
        rc, timed_out, sig = run_bounded(cmd, cwd=cwd, env=env, timeout=timeout, stdout_path=out_log, stderr_path=err_log, waiting=waiting)
    except OSError as exc:
        raise QAToolError("CONTROL_FAILED", f"The program could not be run on the good input {control.name}: {exc}") from exc
    crashed = sig or has_crash_marker(read_bounded_text(out_log) + "\n" + read_bounded_text(err_log))
    if not rc and not crashed:
        return
    waiting()  # Ctrl+C in a terminal ends the program too. That says nothing about the file.
    what = f"did not finish in {timeout} seconds" if timed_out else "crashed" if crashed else f"ended with exit code {rc}"
    raise QAToolError(
        "CONTROL_FAILED",
        f"The program {what} on {control.name}, which should work, so a replay would not show what a change did. "
        "See raw/control.stderr.log. Give a file that the program accepts with exit code 0, or leave --control out.",
    )


def _replayed_crash(
    target: Path, case: Path, sig: str, program: dict[str, str], out_log: Path, err_log: Path, *, timeout: int,
    target_args: Sequence[str] = (),
    library_dir: Path | None = None,
    max_allocation_mb: int = DEFAULT_MAX_ALLOCATION_MB,
    max_output_mb: int = 0,
    cancel_event: threading.Event | None = None,
) -> tuple[dict[str, Any], bool, list[str]]:
    """(the reports in the output of a crashed case, whether they explain the signal, gdb's stack if gdb ran)."""
    import crash_report

    log = err_log
    report = crash_report.read_report(err_log, binary=program)
    if report["readable"] and not report["events"]:
        printed = crash_report.read_report(out_log, binary=program)
        if printed["events"]:
            log, report = out_log, printed
    explained = crash_report.check_signal(report, sig)
    frames: list[str] = []
    if not explained and sig == "SIGABRT":
        # UBSan can have ended the program at its own report. The log does not say so, but the stack under gdb does.
        debugger = _debugger_backtrace(
            target, case, err_log.with_suffix(".gdb.log"), timeout=timeout, target_args=target_args,
            library_dir=library_dir, max_allocation_mb=max_allocation_mb, max_output_mb=max_output_mb, cancel_event=cancel_event,
        )
        frames = debugger["frames"]
        if crash_report.sanitizer_ended(frames):
            report, explained = crash_report.read_report(log, binary=program, stopped=True), True
    return report, explained and bool(report["events"]), frames


def _case_not_finished(name: str, input_sha: str, kind: str, message: str) -> dict[str, Any]:
    """The finding of a case that did not run to its end: kind is "timeout" or "not-run"."""
    import crash_report

    finding = crash_report.crash_without_report(name, kind, message)
    title = "A replayed input did not finish in time" if kind == "timeout" else "A replayed input could not be run"
    # "medium", because a busy machine can be the reason
    return {**finding, "id": f"replay-{kind}-{input_sha[:16]}", "rule_id": f"replay-{kind}", "title": title,
            "severity": "medium"}


def replay_cases(
    target_path: Path,
    cases_dir: Path,
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    use_valgrind: bool = False,
    keep_going: bool = False,
    baseline_path: Path | None = None,
    control_path: Path | None = None,
    change_path: Path | None = None,
    target_args: Sequence[str] = (),
    library_dir: Path | None = None,
    max_allocation_mb: int = DEFAULT_MAX_ALLOCATION_MB,
    max_output_mb: int = DEFAULT_MAX_OUTPUT_MB,
    max_timeouts: int = 0,
    slow_after: float = 0.0,
    raw_dir: Path,
    evidence_dir: Path,
    normalized_dir: Path,
    report_dir: Path,
    log_stream: Any,
    findings: list[dict[str, Any]] | None = None,
    cancel_event: threading.Event | None = None,
    progress: Progress | None = None,
    heartbeat: HeartbeatWriter | None = None,
) -> tuple[dict[str, Any], str]:
    """Replay each regular file in cases_dir against target_path with 1:1 records.

    baseline_path is a crashes.json, crash-triage.json or replay-result.json of an earlier job: a crash is then
    compared with the earlier one of the same input, and an input that no longer crashes runs FIX_RUNS times.
    keep_going lets the program go on after an error of AddressSanitizer, if its build can. control_path is an input that must end with exit code 0, or the job ends before the first case.
    change_path is a diff of the change: then inputs of each bug run once more under gdb, to see whether the changed lines ran.
    max_output_mb is how much of each output of the target stays on the disk for each input, or 0 for all of it.
    max_timeouts ends the job after so many inputs that did not finish in time, unless it is 0.
    slow_after is how long the fuzzer that saved the inputs allowed for one. An input that ends, but only after that, counts as one that did not
    finish in time, unless it was saved for a crash. 0: only timeout_seconds counts.
    findings, if given, gets the findings of the crashes.
    A set cancel_event ends the job, and the run on the input then, which gives no result. progress, if given, tells a person what happens, and
    heartbeat a program.
    """
    import crash_report  # the qa-protocol image has this file but not that one

    if target_path.is_symlink() or not target_path.is_file():
        raise QAToolError("TARGET_MISSING", f"Replay target not found or symlink: {target_path}")
    if not os.access(target_path, os.X_OK):
        raise QAToolError("TARGET_NOT_EXECUTABLE", f"Replay target is not executable: {target_path}")
    check_timeout(timeout_seconds, least=1)
    check_max_allocation(max_allocation_mb)
    check_max_output(max_output_mb)

    raw_dir.mkdir(parents=True, exist_ok=True)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    normalized_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)

    if max_timeouts < 0:
        raise QAToolError("BAD_MAX_TIMEOUTS", "max_timeouts must be 0 or more")
    if slow_after < 0:
        raise QAToolError("BAD_SLOW_AFTER", "--slow-after must be 0 or more")
    if slow_after and use_valgrind:
        raise QAToolError("SLOW_AFTER_NOT_POSSIBLE", "--slow-after can't be combined with --valgrind: Valgrind makes every program many times slower")
    timeout_seconds = max(timeout_seconds, math.ceil(slow_after))
    if keep_going and (use_valgrind or not has_asan(target_path)):
        raise QAToolError("KEEP_GOING_NOT_POSSIBLE", "--keep-going is for a target with AddressSanitizer, and Valgrind goes on without it")
    earlier = _read_baseline(baseline_path) if baseline_path is not None else {}
    if control_path is not None and (control_path.is_symlink() or not control_path.is_file()):
        raise QAToolError("CONTROL_MISSING", f"Control input not found or symlink: {control_path}")
    change: dict[str, Any] | None = None
    if change_path is not None:
        import changed_lines  # as crash_report above

        if baseline_path is None or use_valgrind:
            raise QAToolError("CHANGE_NOT_POSSIBLE", "--change needs --baseline, which names the bugs, and does not work with --valgrind")
        try:
            change = changed_lines.read_diff(change_path)
        except ValueError as exc:
            raise QAToolError("CHANGE_NOT_READABLE", str(exc)) from exc
    cases = collect_regular_files(cases_dir, reject_symlinks=True)
    if not cases:
        empty_result: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "status": "environment_error",
            "reason": "no_cases_found",
            "case_count": 0,
            "not_reproduced_count": 0,
            "reproduced_count": 0,
            "timeout_count": 0,
            "environment_error_count": 0,
            "not_run_count": 0,
            "output_cut_count": 0,
            "results": [],
        }
        write_json(normalized_dir / "replay-result.json", empty_result)
        write_json(raw_dir / "replay-results.json", [])
        (report_dir / "replay-summary.md").write_text(
            "# Replay Summary\n\n- Status: environment_error (no_cases_found)\n- Total inputs: 0\n",
            encoding="utf-8",
        )
        print("replay: zero cases found", file=log_stream, flush=True)
        return empty_result, "error"

    program = crash_report.binary_identity(target_path)
    binary_sha = program["sha256"]
    says_where = not use_valgrind and has_asan(target_path)
    limit_env = {} if use_valgrind else allocation_limit_env(target_path, max_allocation_mb)
    if progress is not None:
        progress.replaying(target_path.name, len(cases), timeout_seconds)
    started = time.monotonic()
    last_beat = float("-inf")
    results: list[dict[str, Any]] = []
    raw_results: list[dict[str, Any]] = []

    def too_slow() -> int:
        return sum(item["timeout"] and item["status"] != "still_repro" for item in results)

    def _say_progress() -> None:
        nonlocal last_beat
        elapsed, crashed = time.monotonic() - started, sum(item["status"] == "still_repro" for item in results)
        if progress is not None:
            now = cases[min(len(results), len(cases) - 1)].relative_to(cases_dir).as_posix()
            progress.replayed(elapsed, len(results), len(cases), crashed, too_slow(), now)
        if heartbeat is not None and elapsed - last_beat >= 5:
            last_beat = elapsed
            heartbeat.emit(state="running", elapsed_seconds=round(elapsed, 2), inputs_done=len(results),
                           inputs_total=len(cases), reproduced_count=crashed)

    writes: list[Path] = []  # the outputs of the program that runs
    cut: dict[str | None, list[dict[str, Any]]] = {}  # by input, and None for the control

    def _cut_outputs(name: str | None, logs: Iterable[Path]) -> None:
        for log in logs if max_output_mb else ():
            size = cut_output(log, max_output_mb << 20)
            if size is not None:
                cut.setdefault(name, []).append({"file": f"raw/{log.name}", "size_bytes": size, "kept_bytes": log.stat().st_size})

    def _while_it_runs() -> None:
        _say_progress()
        for log in writes if max_output_mb else ():
            free_middle(log, max_output_mb << 20)
        if cancel_event is not None and cancel_event.is_set():
            raise RunStopped

    with tempfile.TemporaryDirectory(prefix="spt-replay-") as tmp:
        work_dir = Path(tmp)
        env = clean_env(
            work_dir,
            {
                "ASAN_OPTIONS": (KEEP_GOING if keep_going else "") + REPLAY_ASAN_OPTIONS,
                "UBSAN_OPTIONS": "abort_on_error=1:print_stacktrace=1",
                **library_env(library_dir),
                **limit_env,
            },
        )
        if control_path is not None:
            writes[:] = raw_dir / "control.stdout.log", raw_dir / "control.stderr.log"
            try:
                with contextlib.suppress(RunStopped):  # then the loop below ends too
                    _check_control(
                        [*(["valgrind", "--error-exitcode=99"] if use_valgrind else []),
                         *target_command(str(target_path), target_args, str(control_path))],
                        control_path, cwd=work_dir, env=env, timeout=timeout_seconds, raw_dir=raw_dir, waiting=_while_it_runs,
                    )
            finally:
                _cut_outputs(None, sorted(raw_dir.glob("control.*.log")))
        for idx, case in enumerate(cases, 1):
            if cancel_event is not None and cancel_event.is_set() or 0 < max_timeouts <= too_slow():
                break
            _say_progress()
            rel_name = case.relative_to(cases_dir).as_posix()
            input_sha = hash_regular_file(case)
            cmd = target_command(str(target_path), target_args, str(case))
            cmd_display = command_text(target_path.name, target_args, rel_name)
            if use_valgrind:
                cmd = ["valgrind", "--error-exitcode=99", "--track-origins=yes", *cmd]
                cmd_display = f"valgrind --error-exitcode=99 --track-origins=yes {cmd_display}"

            out_log = raw_dir / f"case-{idx:04d}.stdout.log"
            err_log = raw_dir / f"case-{idx:04d}.stderr.log"
            writes[:] = out_log, err_log
            sizes = [0]

            def _time_up(log: Path = err_log, sizes: list[int] = sizes) -> None:
                sizes[0] = log.stat().st_size

            # The report of a crash can take longer than the fuzzer allows.
            allowed = slow_after if slow_after and not SAVED_CRASH_RE.match(case.name) else timeout_seconds
            took: float | None = None
            limit: float = timeout_seconds
            run, more, reason, ended, could_not_run = 0, FIX_RUNS if input_sha in earlier else 1, "", False, False
            while True:
                run, began = run + 1, time.monotonic()
                try:
                    rc, timed_out, sig = run_bounded(
                        cmd,
                        cwd=work_dir,
                        env=env,
                        timeout=limit,
                        stdout_path=out_log,
                        stderr_path=err_log,
                        waiting=_while_it_runs,
                        says_where=says_where,
                        time_up=_time_up,
                    )
                except RunStopped:
                    ended = True
                    break
                except OSError as exc:
                    entry = {
                        "input": rel_name,
                        "input_sha256": input_sha,
                        "binary_sha256": binary_sha,
                        "command": cmd_display,
                        "exit_code": -1,
                        "signal": "",
                        "timeout": False,
                        "stdout": "",
                        "stderr": str(exc),
                        "crash_key": None,
                        **_compare_case(earlier.get(input_sha, []), "environment_error", "execution_error", {}),
                        "runs": run,
                        "took_seconds": None,
                        "output_cut": [],
                        "status": "environment_error",
                        "outcome_reason": "execution_error",
                    }
                    results.append(entry)
                    could_not_run = True
                    raw_results.append({"case": rel_name, "status": entry["status"], "reason": "execution_error"})
                    if findings is not None:
                        findings.append(_case_not_finished(
                            rel_name, input_sha, "not-run", f"The program could not be run on the input {rel_name}: {exc}"
                        ))
                    break

                seconds = time.monotonic() - began
                if cancel_event is not None and cancel_event.is_set() and sig in ("SIGINT", "SIGTERM"):
                    ended = True
                    break  # Ctrl+C in a terminal ends the target too. That says nothing about the input.

                stdout_text = read_bounded_text(out_log)
                stderr_text = read_bounded_text(err_log)
                combined = stdout_text + "\n" + stderr_text

                # Whether it had crashed before its time was up, and only did not end after that.
                before = _report_before_limit(err_log, sizes[0], program) if timed_out and not use_valgrind else {"events": [], "events_omitted": 0}
                unended = any(event["fatal"] for event in before["events"])
                if unended:
                    case_status = "still_repro"
                    reason = "crash_marker"
                elif timed_out:
                    case_status = "environment_error"
                    reason = "timeout"
                elif use_valgrind and rc == 99:
                    case_status = "still_repro"
                    reason = "valgrind_error"
                elif sig or rc < 0 or rc > 128 or has_crash_marker(combined):
                    case_status = "still_repro"
                    reason = f"signal:{sig}" if sig else "crash_marker"
                else:
                    case_status = "not_reproduced"
                    reason = "clean_exit" if rc == 0 else f"nonzero_exit:{rc}"
                if case_status != "not_reproduced":
                    break
                if limit > allowed and seconds > allowed:
                    # Once more, because a busy machine can be the reason. If it is not, this says where the program is when its time is over.
                    took, limit = math.ceil(seconds * 10) / 10, allowed
                    continue
                took, limit, more = None, timeout_seconds, more - 1
                if not more:
                    break
            if ended:
                _cut_outputs(rel_name, writes)
                break
            if could_not_run:
                continue
            if reason != "timeout":
                took = None

            compared: dict[str, Any] = {}
            if timed_out and not unended and before["events"]:
                compared = {
                    "reports": [crash_report.listed_report(event) for event in before["events"] if event["same_place_as"] is None],
                    "reports_omitted": before["events_omitted"],
                }
            if timed_out and not unended and findings is not None:
                place = _hang_place(err_log) if says_where else {}
                where, functions = _stack_text(place)
                findings.append({**_case_not_finished(
                    rel_name, input_sha, "timeout",
                    f"The run on the input {rel_name} did not finish in {seconds_text(limit)}. "
                    + (f"It was in {functions}{f' at {where}' if where else ''} then. " if functions else "")
                    + (f"With more time it ended after {seconds_text(took)}. " if took else "")
                    + f"Its output is in raw/{out_log.name} and raw/{err_log.name}.",
                ), "input_time": {"allowed_seconds": allowed, **({"took_seconds": took} if took else {"waited_seconds": limit})},
                    **place, **({"evidence": {"file": f"raw/{err_log.name}"}} if place else {})})
                # Errors that did not end it, such as those of UBSan. One can be the reason why it hangs.
                whole = sizes[0] <= crash_report.HEAD_BYTES + crash_report.TAIL_BYTES  # else its lines have other numbers here
                for finding in crash_report.log_findings(before, rel_name, log=f"raw/{err_log.name}" if whole else ""):
                    finding["message"] += f" The run on the input {rel_name} did not finish in {seconds_text(limit)} after that."
                    findings.append(finding)
            if case_status == "still_repro":
                shutil.copyfile(case, evidence_dir / f"{idx:04d}-{safe_filename(case.name)}")
                crash, explained, frames = _replayed_crash(
                    target_path, case, sig, program, out_log, err_log, timeout=timeout_seconds, target_args=target_args,
                    library_dir=library_dir, max_allocation_mb=max_allocation_mb, max_output_mb=max_output_mb, cancel_event=cancel_event,
                )
                if unended:
                    last_line = max(event["line"] for event in before["events"])
                    # Of a very long log, the lines have other numbers here.
                    crash["events"] = [
                        event for event in crash["events"] if event["line"] <= last_line or event["index"] == crash["main_event"]
                        or crash["limitation"] and event["crash_type"] != "ABRT" and event["kind"] != "deadly-signal"
                    ]
                if crash["limitation"]:
                    print(f"WARNING: {rel_name}: {crash['limitation']}", file=log_stream, flush=True)
                compared = {
                    "crash_key": crash["crash_key"],
                    "reports": [crash_report.listed_report(event) for event in crash["events"] if event["same_place_as"] is None],
                    "reports_omitted": crash["events_omitted"],
                }
                if findings is not None:
                    listed = crash_report.log_findings(crash, rel_name, log=f"raw/{crash['log']}", saved_input=rel_name)
                    if unended and listed:
                        shown = [event["index"] for event in crash["events"] if event["same_place_as"] is None]
                        listed[shown.index(crash["main_event"]) if crash["main_event"] in shown else 0]["message"] += f" The program did not end within {seconds_text(limit)}."
                    findings.extend(listed)
                    if not explained and sig:
                        findings.append(_signal_finding(rel_name, sig, frames))
                    elif not crash["events"]:
                        finding = crash_report.crash_without_report(
                            rel_name, "unknown", f"The run on {rel_name} counts as a crash ({reason}), but no report was read."
                        )
                        # With exit code 0 only a word in the output looked like a crash.
                        findings.append(finding if rc else {**finding, "severity": "medium"})
            # Without a crash, the reports are of errors that did not end the program.
            comparison = _compare_case(earlier.get(input_sha, []), case_status, reason, compared if case_status == "still_repro" else {})

            # Everything that reads the outputs has read them now, and gdb can have written one more.
            _cut_outputs(rel_name, sorted(raw_dir.glob(f"case-{idx:04d}.*.log")))
            print(
                f"replay [{idx}/{len(cases)}] {rel_name}: status={case_status} exit={rc} "
                f"timeout={timed_out} reason={reason} comparison={comparison['comparison']}",
                file=log_stream,
                flush=True,
            )
            entry = {
                "input": rel_name,
                "input_sha256": input_sha,
                "binary_sha256": binary_sha,
                "command": cmd_display,
                "exit_code": rc,
                "signal": sig,
                "timeout": timed_out,
                "stdout": stdout_text,
                "stderr": stderr_text,
                "crash_key": None,
                **compared,
                **comparison,
                "runs": run,
                "took_seconds": took,
                "output_cut": cut.setdefault(rel_name, []),
                "status": case_status,
                "outcome_reason": reason,
            }
            results.append(entry)
            raw_results.append(
                {
                    "case": rel_name,
                    "exit_code": rc,
                    "signal": sig,
                    "timeout": timed_out,
                    "status": case_status,
                    "reason": reason,
                }
            )

    if progress is not None:
        progress.replay_ended(len(results), len(cases))
    left = len(cases) - len(results)
    given_up = left > 0 and 0 < max_timeouts <= too_slow()
    cancelled = left > 0 and not given_up
    if left:
        print(f"replay: {f'{max_timeouts} inputs did not finish in time, so it ended' if given_up else 'stopped'} after {len(results)} of {len(cases)} cases", file=log_stream, flush=True)
    statuses = {item["status"] for item in results}
    if statuses == {"not_reproduced"}:
        aggregate = "not_reproduced"
        job_status = "success"
    elif statuses == {"still_repro"}:
        aggregate = "still_repro"
        job_status = "failure"
    elif statuses <= {"environment_error"}:
        aggregate = "environment_error"
        job_status = "error"
    else:
        aggregate = "mixed"
        job_status = "failure"
    if cancelled and job_status == "success":
        job_status = "failure"  # the inputs that did not run can still crash

    reproduced_count = sum(1 for item in results if item["status"] == "still_repro")
    timeout_count = too_slow()
    not_reproduced_count = sum(1 for item in results if item["status"] == "not_reproduced")
    env_error_count = sum(1 for item in results if item["status"] == "environment_error")
    late = [item["took_seconds"] for item in results if item["took_seconds"]]
    comparison_counts = {name: sum(1 for item in results if item["comparison"] == name) for name in COMPARISONS}

    went_on = _past_first_error(results) if keep_going else None
    check = None if baseline_path is None else fix_check(earlier, results, control_path.name if control_path else None)
    if change is not None and check is not None and change_path is not None:
        gdb = find_gdb()

        def watch(case: Path, change: dict[str, Any], exit_code: int | None, number: int) -> dict[str, Any]:
            if not gdb:
                return {"answer": "not_known", "why": "gdb was not found", "ran": []}
            answer = raw_dir / f"changed-{number:04d}.json"
            writes[:] = [answer.with_suffix(".log")]
            try:
                return _watch_run(
                    target_path, case, change, exit_code, gdb=gdb, timeout=timeout_seconds + CHANGE_EXTRA_SECONDS, target_args=target_args,
                    library_dir=library_dir, limit_env=limit_env, answer=answer, waiting=_while_it_runs, keep_going=keep_going)
            finally:
                _cut_outputs(case.relative_to(cases_dir).as_posix(), [log for log in writes if log.exists()])

        if not _watch_change(check, results, change, change_path, cases_dir, watch, log_stream):
            cancelled = True
            job_status = "failure" if job_status == "success" else job_status

    replay_result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": aggregate,
        "case_count": len(results),
        "cancelled": cancelled,
        "not_reproduced_count": not_reproduced_count,
        "reproduced_count": reproduced_count,
        "timeout_count": timeout_count,
        "environment_error_count": env_error_count,
        "not_run_count": left,
        "timeout_seconds": timeout_seconds,
        "slow_after_seconds": slow_after or None,
        "max_allocation_mb": max_allocation_mb if limit_env else None,
        "max_output_mb": max_output_mb or None,
        "output_cut_count": sum(1 for logs in cut.values() if logs),
        "control_output_cut": cut.get(None, []),
        "baseline": None if baseline_path is None else {
            "file": baseline_path.name, "sha256": hash_regular_file(baseline_path), "input_count": len(earlier),
        },
        "comparison_counts": comparison_counts,
        "fix_check": check,
        "past_first_error": went_on,
        "results": results,
    }
    write_json(normalized_dir / "replay-result.json", replay_result)
    write_json(raw_dir / "replay-results.json", raw_results)
    summary_md = "\n".join(
        [
            "# Replay Summary",
            "",
            f"- Target: {target_path.name}",
            f"- Inputs: {len(results)}",
            *([f"- **Stopped early:** by Ctrl+C or a stop signal, after {len(results)} of {len(cases)} inputs"
               + (", before it was known whether the changed lines ran" if len(results) == len(cases) else "")]
              if cancelled else []),
            *([f"- Not tried: {left}, because {max_timeouts} inputs before {'them' if left > 1 else 'it'} did not finish in time"] if given_up else []),
            f"- Crashed again: {reproduced_count}",
            f"- Did not crash this time: {not_reproduced_count}"
            + (" (this is no proof that a bug is fixed)" if not_reproduced_count else ""),
            *([f"- Did not finish in {slow_after or timeout_seconds:g} s: {timeout_count}"
               + (f", of which {len(late)} ended later, after {'up to ' if len(late) > 1 else ''}{max(late):g} s" if late else "")] if timeout_count else []),
            *([f"- Could not be run: {env_error_count - timeout_count}"] if env_error_count > timeout_count else []),
            *([f"- Output shortened: of {cut_count} input{'s' if cut_count > 1 else ''}, only the start and the end are kept, {max_output_mb} MB of each output. "
               "`--max-output-mb` changes this"] if (cut_count := replay_result["output_cut_count"]) else []),
            *(["- Compared with the baseline: "
               + ", ".join(f"{count} {name}" for name, count in comparison_counts.items() if count)]
              if baseline_path is not None else []),
            *(_fix_section(check) if check is not None else []),
            *_bug_table(findings or []),
            *(["", went_on["message"]] if went_on is not None else []),
            *_hang_table(findings or []),
            *files_section("results/replay-runner", [
                ("raw/case-0001.stderr.log", "what the target printed for the first input, and so on"),
                ("normalized/replay-result.json", "the result of each input"),
                ("tool-result.json", "all findings"),
                ("reports/replay-summary.md", "this summary"),
            ]),
            "",
        ]
    )
    (report_dir / "replay-summary.md").write_text(summary_md, encoding="utf-8")
    return replay_result, job_status


# ---------------------------------------------------------------------------
# ID 29: Immutable Fixture / Corpus Management
# ---------------------------------------------------------------------------


def _snapshot_tree(root: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in collect_regular_files(root, reject_symlinks=True):
        entries.append(
            {
                "relpath": path.relative_to(root).as_posix(),
                "size_bytes": path.stat().st_size,
                "sha256": hash_regular_file(path),
            }
        )
    return entries


def manage_fixtures(
    mode: str,
    input_dirs: list[Path],
    output_dir: Path,
    *,
    target_path: Path | None = None,
    target_args: Sequence[str] = (),
    library_dir: Path | None = None,
    timeout_seconds: int = NO_LIMIT,
    cancel_event: threading.Event | None = None,
    raw_dir: Path,
    normalized_dir: Path,
    report_dir: Path,
    log_stream: Any,
    progress: Progress | None = None,
) -> tuple[dict[str, Any], str]:
    """Manage fixture collections on copies while keeping inputs strictly immutable."""
    if mode not in {"deduplicate", "merge", "minimise"}:
        raise QAToolError("BAD_MODE", f"Unsupported fixture mode {mode!r}; use deduplicate|merge|minimise")
    check_timeout(timeout_seconds)
    if not input_dirs:
        raise QAToolError("NO_INPUT_DIRS", "Provide at least one input fixture directory")

    raw_dir.mkdir(parents=True, exist_ok=True)
    normalized_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)
    if output_dir.exists():
        raise QAToolError("OUTPUT_EXISTS", f"Output fixture directory already exists: {output_dir}")
    output_dir.mkdir(parents=True)

    before_manifest: list[dict[str, Any]] = []
    all_sources: list[tuple[Path, dict[str, Any]]] = []
    for idx, inp in enumerate(input_dirs):
        snap = _snapshot_tree(inp)
        for item in snap:
            entry = {"source_index": idx, "source_dir": inp.name, **item}
            before_manifest.append(entry)
            all_sources.append((inp / item["relpath"], entry))

    if not all_sources:
        raise QAToolError("EMPTY_FIXTURES", "Input fixture directories contain zero regular files")

    input_file_count = len(all_sources)
    if progress is not None:
        what = {"deduplicate": "Leaving out the copies among", "merge": "Merging", "minimise": "Shrinking with afl-cmin a set of"}[mode]
        progress.start(f"{what} {input_file_count:,} inputs" + (f", for at most {clock_text(timeout_seconds)}." if mode == "minimise" and timeout_seconds else "."),
                       timeout_seconds if mode == "minimise" else None)
    bytes_before = sum(item["size_bytes"] for _, item in all_sources)

    used_names: set[str] = set()
    duplicate_count = 0

    def alloc_name(src_name: str, sha: str) -> str:
        base = safe_filename(src_name, fallback="seed")
        candidate = base
        if candidate in used_names:
            candidate = f"{sha[:12]}-{base}"
        counter = 2
        while candidate in used_names:
            candidate = f"{sha[:12]}-{counter}-{base}"
            counter += 1
        used_names.add(candidate)
        return candidate

    if mode == "deduplicate":
        seen_hashes: set[str] = set()
        for src_path, entry in all_sources:
            sha = entry["sha256"]
            if sha in seen_hashes:
                duplicate_count += 1
                continue
            seen_hashes.add(sha)
            dest = output_dir / alloc_name(src_path.name, sha)
            shutil.copyfile(src_path, dest)
    elif mode == "merge":
        for src_path, entry in all_sources:
            dest = output_dir / alloc_name(src_path.name, entry["sha256"])
            shutil.copyfile(src_path, dest)
    elif mode == "minimise":
        if target_path is None or target_path.is_symlink() or not target_path.is_file():
            raise QAToolError("TARGET_MISSING", "--target is required for minimise mode")
        if not os.access(target_path, os.X_OK):
            raise QAToolError("TARGET_NOT_EXECUTABLE", f"Minimise target is not executable: {target_path}")
        afl_cmin = shutil.which("afl-cmin")
        if not afl_cmin:
            raise QAToolError("AFL_CMIN_MISSING", "afl-cmin not found on PATH")
        with open(afl_cmin, "rb") as stream:
            is_script = stream.read(2) == b"#!"
        with tempfile.TemporaryDirectory(prefix="spt-cmin-") as tmp:
            work_dir = Path(tmp)
            staged_in = work_dir / "in"
            # The image has the C program, which needs no shell. The older awk script gives a shell the paths as
            # they are, and each argument between single quotes that it does not escape.
            if is_script and (
                any(SHELL_CHARACTER.search(str(path)) for path in (target_path, output_dir, staged_in))
                or any("'" in arg for arg in target_args)
            ):
                raise QAToolError(
                    "BAD_ARGS",
                    "This afl-cmin is a script that uses a shell. It cannot take a space or a special shell character "
                    "in the path of the target, the output or the temporary folder, or a single quote in --target-arg",
                )
            staged_in.mkdir(parents=True)
            for idx, (src_path, entry) in enumerate(all_sources):
                shutil.copyfile(src_path, staged_in / f"{idx:04d}-{safe_filename(src_path.name)}")
            cmin_log = raw_dir / "afl-cmin.log"
            env = clean_env(
                work_dir,
                {
                    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
                    "AFL_SKIP_CPUFREQ": "1",
                    "AFL_TMPDIR": str(work_dir / "tmp"),
                    **_afl_core_env(),
                    **library_env(library_dir),
                },
            )
            shutil.rmtree(output_dir)
            began = time.monotonic()

            def _while_it_runs() -> None:
                if cancel_event is not None and cancel_event.is_set():
                    raise RunStopped
                if progress is not None:
                    progress.line(time.monotonic() - began, "afl-cmin runs the inputs")

            try:
                rc, timed_out, _ = run_bounded(
                    [afl_cmin, "-i", str(staged_in), "-o", str(output_dir), "--", *target_command(str(target_path), target_args, "@@")],
                    cwd=work_dir,
                    env=env,
                    timeout=seconds_allowed(timeout_seconds),
                    stdout_path=cmin_log,
                    waiting=_while_it_runs,
                    own_group=True,
                )
            except RunStopped:
                raise QAToolError("CANCELLED", "The job was asked to end while afl-cmin ran") from None
            echo_bounded(cmin_log, log_stream)
            if timed_out:
                raise QAToolError(
                    "AFL_CMIN_FAILED",
                    f"afl-cmin did not finish in {timeout_seconds} seconds. For more time, set --timeout SECONDS",
                )
            if rc != 0:
                raise QAToolError(
                    "AFL_CMIN_FAILED",
                    f"afl-cmin failed (exit={rc})",
                )
            output_dir.mkdir(parents=True, exist_ok=True)

    # Verify strict input immutability
    after_manifest: list[dict[str, Any]] = []
    for idx, inp in enumerate(input_dirs):
        for item in _snapshot_tree(inp):
            after_manifest.append({"source_index": idx, "source_dir": inp.name, **item})
    if after_manifest != before_manifest:
        raise QAToolError("INPUT_MUTATED", "Input fixture directory changed during operation")

    out_snapshot = _snapshot_tree(output_dir)
    if not out_snapshot:
        raise QAToolError("EMPTY_OUTPUT", f"Fixture mode {mode!r} produced zero output files")

    output_file_count = len(out_snapshot)
    bytes_after = sum(item["size_bytes"] for item in out_snapshot)
    unique_hashes = len({item["sha256"] for item in out_snapshot})
    if mode != "deduplicate":
        duplicate_count = input_file_count - len({item["sha256"] for item in before_manifest})

    write_json(raw_dir / "input-corpus-manifest.json", {"files": before_manifest})
    write_json(raw_dir / "output-corpus-manifest.json", {"files": out_snapshot})

    summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "input_file_count": input_file_count,
        "output_file_count": output_file_count,
        "bytes_before": bytes_before,
        "bytes_after": bytes_after,
        "unique_hashes": unique_hashes,
        "duplicate_count": duplicate_count,
        "minimized_count": output_file_count,
        "inputs_immutable": True,
        "promoted_seeds": [item["relpath"] for item in out_snapshot],
        "rejected_seeds": [],
    }
    write_json(normalized_dir / "corpus-summary.json", summary)
    write_json(
        normalized_dir / "corpus-delta.json",
        {
            "schema_version": SCHEMA_VERSION,
            "mode": mode,
            "input_file_count": input_file_count,
            "output_file_count": output_file_count,
            "bytes_before": bytes_before,
            "bytes_after": bytes_after,
            "unique_hashes": unique_hashes,
        },
    )
    summary_md = "\n".join(
        [
            "# Corpus Summary",
            "",
            f"- Mode: {mode}",
            f"- Input files: {input_file_count}",
            f"- Output files: {output_file_count}",
            f"- Bytes before: {bytes_before}",
            f"- Bytes after: {bytes_after}",
            f"- Unique hashes: {unique_hashes}",
            f"- Duplicate count: {duplicate_count}",
            "- Inputs immutable: true",
            "",
        ]
    )
    (report_dir / "corpus-summary.md").write_text(summary_md, encoding="utf-8")
    print(
        f"fixtures ({mode}): in={input_file_count} out={output_file_count} "
        f"unique={unique_hashes} dupes={duplicate_count}",
        file=log_stream,
        flush=True,
    )
    return summary, "success"
