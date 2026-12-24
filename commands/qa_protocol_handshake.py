"""How qa-protocol's host command and its fuzzer container speak about the target container: through files.

    ARTIFACTS_DIR.target/     mode 0700, made by the host command (commands/qa_protocol_target.py)
      runner/                 only the host command writes here; the fuzzer has it read-only
        lock                  locked for as long as the host command lives
        target.json           what the target does now (read_state)
        starts.jsonl          one line for each start and each end of the target
        log-000003.txt        the end of the output of start 3
        signals.jsonl         one line for each start that has marked lines, gaps or enough thread samples
        log-000003-marked.txt the marked lines of start 3
        memory.bin            the newest readings of the target's memory (qa_protocol_memory.RECORD)
      fuzzer/                 only the fuzzer writes here
        request.json          its newest request (read_request)
        case-times.txt        about once a second, which case runs (qa_protocol_findings.case_times)

A target starts only when the fuzzer asks for it, so no target gets traffic that the fuzzer cannot place. Each request
has a higher number than the one before, and target.json names the last one that is answered. JSON files are written
whole and renamed. Neither side trusts what it reads: a malformed file is an error, never a guess.
"""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
from typing import Any

import qa_tools
from qa_protocol_record import open_regular

# Raise it with every change that the other side must know of: both sides must come from the same SPT.
VERSION = 6
RUNNER_DIR, FUZZER_DIR = "runner", "fuzzer"
LOCK_NAME, STATE_NAME, STARTS_NAME, REQUEST_NAME = "lock", "target.json", "starts.jsonl", "request.json"
SIGNALS_NAME, TIMES_NAME, MEMORY_NAME = "signals.jsonl", "case-times.txt", "memory.bin"
# With this name in --target-signal-off, the fuzzer runs also the values that keep hanging the target.
HANG_SKIP = "hang-skip"
MAX_REQUEST_BYTES = 4096
MAX_LINES_BYTES = 1 << 30
MAX_STATE_BYTES = 1 << 20

# look: read the log file of the target now, which is ready and gets its first case next.
# check: ask the engine whether the target still runs, and say how it ended if not.
WANTS = ("reset", "stop", "look", "check")
WHY = ("first_start", "start_failed", "target_died", "not_answering", "state_changed", "memory_jump", "schedule", "session_ended", "replay")
# failed: the host command can start no more targets, and error says why.
STATES = ("waiting", "running", "exited", "stopped", "failed")
# clean: the start had nothing of an earlier target. unknown: it had data that outlives a container.
START_STATES = ("clean", "unknown")


def log_name(start: int) -> str:
    return f"log-{start:06d}.txt"


def read_text(path: Path) -> str:
    """A file of lines that the other side wrote, empty when it does not exist."""
    try:
        with os.fdopen(open_regular(path), "rb") as handle:
            data = handle.read(MAX_LINES_BYTES + 1)
    except FileNotFoundError:
        return ""
    if len(data) > MAX_LINES_BYTES:
        raise ValueError(f"{path.name} is longer than {MAX_LINES_BYTES} bytes")
    return data.decode("utf-8")


def read_lines(path: Path) -> list[dict[str, Any]]:
    """The JSON objects of a file with one on each line. A last line that a kill cut short is left out."""
    found = [json.loads(line) for line in read_text(path).split("\n")[:-1]]
    if not all(isinstance(item, dict) for item in found):
        raise ValueError(f"{path.name} is malformed")
    return found


def _load(path: Path, limit: int) -> dict[str, Any]:
    with os.fdopen(open_regular(path), "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} is longer than {limit} bytes")
    try:
        value = json.loads(data)
    except RecursionError as exc:
        raise ValueError(f"{path.name} is nested too deeply") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


def _count(value: Any, low: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def read_request(path: Path) -> dict[str, Any] | None:
    """The fuzzer's newest request, None before the first one, or ValueError."""
    try:
        value = _load(path, MAX_REQUEST_BYTES)
    except FileNotFoundError:
        return None
    if (set(value) != {"version", "n", "want", "why"} or value["version"] != VERSION or not _count(value["n"], 1)
            or value["want"] not in WANTS or value["why"] not in WHY):
        raise ValueError(f"{path.name} is malformed")
    return value


def write_request(path: Path, n: int, want: str, why: str) -> None:
    qa_tools.write_json_atomic(path, {"version": VERSION, "n": n, "want": want, "why": why})


def read_state(path: Path) -> dict[str, Any]:
    """What the host command says of the target, or ValueError.

    answered: the last request that is done. start: the number of the last start, 0 before the first. end: how that
    start ended, else how the one before it did, else None. by_itself: neither SPT nor its stop signal explains the end.
    container: what the job's report says of the target.
    """
    value = _load(path, MAX_STATE_BYTES)
    if value.get("version") != VERSION:
        raise qa_tools.QAToolError("TARGET_HANDSHAKE_VERSION", f"{path.name} has version {value.get('version')!r} and this "
                                   f"image reads version {VERSION}: run the host command from the SPT of the image")
    end, container = value.get("end", ""), value.get("container")
    settings = container.get("settings") if isinstance(container, dict) else None
    if not (value.get("state") in STATES and _count(value.get("answered")) and _count(value.get("start"))
            and all(isinstance(value.get(name), str) for name in ("error_code", "error"))
            and (end is None or (isinstance(end, dict) and _count(end.get("start"), 1) and _count(end.get("exit_code"))
                                 and all(isinstance(end.get(name), bool) for name in ("oom", "by_itself"))))
            and isinstance(settings, dict) and container.get("start_state") in START_STATES
            and all(isinstance(container.get(name), str) for name in ("image_id", "options_sha256", "signals_sha256"))
            and isinstance(container.get("signals"), dict) and _count(container["signals"].get("log_lines"))
            and (settings.get("reset_seconds", "") is None or _count(settings["reset_seconds"]))
            and _count(settings.get("ready_seconds"), 1)
            and all(_count(settings.get(name)) for name in ("stop_seconds", "silence_seconds", "memory_mb"))):
        raise ValueError(f"{path.name} is malformed")
    return value


def take_lock(path: Path) -> int:
    """Hold the lock of a private directory for the life of this process. Returns the file descriptor to keep."""
    import fcntl  # noqa: PLC0415 - POSIX only

    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise
    return fd


def lock_is_held(path: Path) -> bool:
    """Whether the host command that made this lock still lives. Works on a read-only mount."""
    import fcntl  # noqa: PLC0415 - POSIX only

    fd = open_regular(path)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EWOULDBLOCK, errno.EACCES):
            return True
        raise
    finally:
        os.close(fd)
    return False
