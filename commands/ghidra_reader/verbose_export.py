"""Verbose, resumable JSON Lines export of one program (experimental).

Ghidra runs twice. For a local binary, the first launch imports and analyzes it and saves it in a
Ghidra project inside the export directory. For a program of a Ghidra Server, the first launch
copies one saved revision into that project instead, with SptServerCopy.java. It analyzes nothing,
and it is the only launch that gets the login. The second launch runs SptVerboseExport.java. It
opens the program of that project read-only and writes records in parts, a checkpoint after every
N items and a progress file. A resume skips the first launch once the project is saved, so every
run of one export reads the same program. This module owns the identity check, resume
preparation, the heartbeat, the time limits and the final manifest.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

from jsonschema import Draft7Validator

from . import config as server_config
from . import global_access, local_batch, local_mcp, local_project, pointer_access, profile, routes, runtime
from .research import escape


FORMAT = "spt.ghidra-verbose/1-draft"
CHECKPOINT_FORMAT = "spt.ghidra-verbose-checkpoint/1-draft"
# How many functions SptFindFunctions added.
FOUND = "logs/functions-added.txt"
HEARTBEAT_FORMAT = "spt.ghidra-verbose-heartbeat/1-draft"
SCRIPT = Path(__file__).with_name("SptVerboseExport.java")
COPY_SCRIPT = Path(__file__).with_name("SptServerCopy.java")
COMPATIBILITY = Path(__file__).with_name("compatibility.json")
RECORD_SCHEMA = profile.ROOT / "schemas/ghidra-verbose-record.schema.json"
MANIFEST_SCHEMA = profile.ROOT / "schemas/ghidra-verbose-manifest.schema.json"
# Kinds in the order the script exports them. The filter names are plural, the record kinds singular.
ORDER = ("memory", "data_type", "string", "global", "global_fields", "function")
FILTERS = {"data-types": ("data_type",), "strings": ("string",), "globals": ("global", "global_fields"),
           "functions": ("function",), "memory": ("memory",)}
PART = re.compile(r"records/(memory|data_type|string|global|global_fields|function)-[0-9]{5}\.jsonl")
DIGEST = re.compile(r"[0-9a-f]{64}")
PROJECT = "project"
PROJECT_NAME = "spt-verbose"
# Checkpoint states before the script has written its first checkpoint. They never list parts.
BEFORE_EXPORT = ("analysis", "analyzed")
DEFAULT_TOTAL_SECONDS = 48 * 3600
MAX_TOTAL_SECONDS = 14 * 24 * 3600
DEFAULT_FUNCTION_SECONDS = 120.0
DEFAULT_ANALYSIS_SECONDS = 6 * 3600
# Import and saving are not covered by --analysis-seconds; this bounds them.
ANALYSIS_GRACE_SECONDS = 3600
# For the copy of one program from a server. Nothing is analyzed in that time.
COPY_SECONDS = 6 * 3600
MIN_HEAP_MB, MAX_HEAP_MB = 512, 131072
# What SptServerCopy.java can refuse, and what to tell the caller.
REFUSED = {
    "CERTIFICATE_NOT_TRUSTED": "the server's certificate is not trusted, or it is not for this host name; "
                               "check ca.crt and the host in server.json",
    "CONNECTION_FAILED": "no connection to the Ghidra Server; check its host, its ports, the network and "
                         "ca.crt; to see Ghidra's own message, use --resume with --backend-log",
    "LOGIN_REFUSED": "the Ghidra Server refused the username or password, or the password has expired",
    "NOT_A_PROGRAM": "the file at --path is not a program",
    "PATH_NOT_FOUND": "the repository has no file at --path",
    "REPOSITORY_NOT_FOUND": "the server has no such repository, or this account may not read it",
    "REVISION_NOT_FOUND": "the program has no such saved revision",
    "SERVER_NOT_FOUND": "the host name of the Ghidra Server cannot be resolved",
}
LOG_EXISTS = "--backend-log already exists; use a new name"
LOG_UNWRITABLE = "--backend-log cannot be created"
STOP_GRACE_SECONDS = 300
MAX_CHECKPOINT_BYTES = 64 * 1024 * 1024


class ExportError(RuntimeError):
    """A fixed error code with a short message that never echoes program content."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def require(condition, code, message):
    if not condition:
        raise ExportError(code, message)


def arguments(commands) -> None:
    export = commands.add_parser(
        "export-verbose",
        help="experimental: verbose, resumable JSON Lines export of one local binary or saved server program",
    )
    export.add_argument("file", type=Path, nargs="?", help="local binary file to analyze and export")
    export.add_argument("--repository", help="instead of a file: export a saved program of this server repository")
    export.add_argument("--path", help="with --repository: the program's path in the repository")
    export.add_argument("--revision", type=int, help="with --repository: the saved revision to export")
    export.add_argument("--output", type=Path, required=True,
                        help="new export directory, or an existing one with --resume")
    export.add_argument("--resume", action="store_true",
                        help="continue an interrupted export in --output from its last checkpoint")
    export.add_argument("--kinds", default="all",
                        help="comma list of functions, data-types, strings, globals, memory, or all (default)")
    export.add_argument("--function-seconds", type=float, default=DEFAULT_FUNCTION_SECONDS,
                        help="time limit for one item, 1-86400 (default 120)")
    export.add_argument("--total-seconds", type=int, default=DEFAULT_TOTAL_SECONDS,
                        help=f"time limit for the export step of this run, 60-{MAX_TOTAL_SECONDS} "
                             f"(default {DEFAULT_TOTAL_SECONDS}, 48 hours)")
    export.add_argument("--checkpoint-every", type=int, default=100,
                        help="write a checkpoint after this many items, 1-1000000 (default 100)")
    export.add_argument("--heartbeat-seconds", type=int, default=30,
                        help="heartbeat interval, 1-3600 (default 30)")
    export.add_argument("--part-mib", type=int, default=64,
                        help="start a new part file after this many MiB, 1-4096 (default 64)")
    export.add_argument("--analysis-seconds", type=int, default=DEFAULT_ANALYSIS_SECONDS,
                        help="Ghidra analysis time limit, 10-86400 (default 21600, 6 hours)")
    export.add_argument("--max-file-mib", type=int, default=128, help="maximum binary size in MiB (1-1024)")
    export.add_argument("--max-cpu", type=int, default=2, help="Ghidra max CPU count (1-16)")
    export.add_argument("--heap-mb", type=int,
                        help=f"JVM max heap in MiB, {MIN_HEAP_MB}-{MAX_HEAP_MB} (default 2048)")
    export.add_argument("--backend-log", type=Path,
                        help="with --repository: new private file for Ghidra's raw output during the copy")
    export.add_argument("--no-analysis", action="store_true", help="skip automatic analysis")
    export.add_argument("--scratch-dir", type=Path, default=Path("/tmp"), help="local scratch directory")
    export.add_argument("--stall-function", default=None,
                        help="testing only: hold this function until its time limit to check the timeout path")


def parse_kinds(text: str) -> tuple[str, ...]:
    names = [name.strip() for name in text.split(",")]
    require(names and all(names), "INVALID_ARGUMENT", "--kinds must be a comma list without empty names")
    if names == ["all"]:
        return ORDER
    unknown = [name for name in names if name not in FILTERS]
    require(not unknown, "INVALID_ARGUMENT", "--kinds accepts functions, data-types, strings, globals, memory or all")
    chosen = {kind for name in names for kind in FILTERS[name]}
    return tuple(kind for kind in ORDER if kind in chosen)


def check_options(args) -> tuple[str, ...]:
    ranges = [
        ("--function-seconds", args.function_seconds, 1, 86400),
        ("--total-seconds", args.total_seconds, 60, MAX_TOTAL_SECONDS),
        ("--checkpoint-every", args.checkpoint_every, 1, 1_000_000),
        ("--heartbeat-seconds", args.heartbeat_seconds, 1, 3600),
        ("--part-mib", args.part_mib, 1, 4096),
        ("--analysis-seconds", args.analysis_seconds, 10, 86400),
        ("--max-file-mib", args.max_file_mib, 1, 1024),
        ("--max-cpu", args.max_cpu, 1, 16),
    ]
    if args.heap_mb is not None:
        ranges.append(("--heap-mb", args.heap_mb, MIN_HEAP_MB, MAX_HEAP_MB))
    for name, value, low, high in ranges:
        require(low <= value <= high, "INVALID_ARGUMENT", f"{name} must be between {low} and {high}")
    stall = args.stall_function
    require(stall is None or (stall.strip() == stall and 0 < len(stall) <= 200 and stall.isprintable()),
            "INVALID_ARGUMENT", "--stall-function must be a printable function name")
    return parse_kinds(args.kinds)


def server_selection(args) -> dict | None:
    """Return the repository, path and revision to export, or None for a local file."""
    chosen = {"repository": args.repository, "program_path": args.path, "revision": args.revision}
    if all(value is None for value in chosen.values()):
        require(args.file is not None, "INVALID_ARGUMENT", "give a file, or --repository, --path and --revision")
        require(args.backend_log is None, "INVALID_ARGUMENT", "--backend-log needs --repository")
        return None
    require(args.file is None and None not in chosen.values(), "INVALID_ARGUMENT",
            "give either a file, or --repository, --path and --revision together")
    require(not args.no_analysis, "INVALID_ARGUMENT", "a saved program is never analyzed; leave out --no-analysis")
    require(routes.leaf(args.repository) and routes.file_path(args.path)
            and 1 <= args.revision < 2 ** 31, "INVALID_ARGUMENT",
            "--repository, --path or --revision is not valid; browse shows the exact values")
    return chosen


def server_settings() -> server_config.Settings:
    try:
        settings = server_config.load()
        server_config.require('"' not in settings.username, "CONFIG_INVALID")
        return settings
    except server_config.ReaderError as exc:
        if str(exc) == "PASSWORD_EXPOSED":
            raise ExportError("PASSWORD_EXPOSED", "other users can read the password in the settings folder or change the "
                              "settings; give the folder mode 700") from None
        raise ExportError("CONFIG_INVALID", "the server settings in /run/spt are missing or not valid") from None


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def candidate() -> str:
    """The reader candidate version from the packaged compatibility declaration."""
    with suppress(Exception):
        value = json.loads(COMPATIBILITY.read_bytes())["candidate"]
        if isinstance(value, str) and value:
            return value
    return "unknown"


def identity(*, program: dict, kinds, function_seconds: float, analysis: bool, analysis_seconds: int,
             build_sha256: str, ghidra: str, reader_candidate: str) -> dict:
    """Everything that changes record content. The run budget and the checkpoint interval do not.

    A program of a server is known by its source, which names one saved revision.
    """
    source = program.get("source")
    return {
        "format": FORMAT,
        "program": {"source": source} if source else {"sha256": program["sha256"], "size": program["size"]},
        "kinds": list(kinds),
        "function_seconds": float(function_seconds),
        "analysis": "saved" if source else "enabled" if analysis else "disabled",
        "analysis_seconds": None if source else int(analysis_seconds),
        "reader": {"version": runtime.VERSION, "candidate": reader_candidate, "build_sha256": build_sha256},
        "ghidra": ghidra,
    }


def identity_sha256(value: dict) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _schema(path: Path) -> dict:
    return json.loads(path.read_bytes())


def _validator(path: Path, definition: str | None = None) -> Draft7Validator:
    schema = _schema(path)
    if definition is not None:
        schema = {"$ref": f"#/definitions/{definition}", "definitions": schema["definitions"]}
    return Draft7Validator(schema)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _regular(path: Path, code: str, message: str) -> os.stat_result:
    try:
        info = os.lstat(path)
    except OSError:
        raise ExportError(code, message) from None
    require(stat.S_ISREG(info.st_mode), code, message)
    return info


def _replace(path: Path, data: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def load_checkpoint(output: Path) -> dict:
    path = output / "checkpoint.json"
    info = _regular(path, "INVALID_CHECKPOINT", "no checkpoint to resume from")
    require(info.st_size <= MAX_CHECKPOINT_BYTES, "INVALID_CHECKPOINT", "checkpoint is too large")
    try:
        data = json.loads(path.read_bytes())
    except (OSError, ValueError):
        raise ExportError("INVALID_CHECKPOINT", "checkpoint is not valid JSON") from None
    require(isinstance(data, dict), "INVALID_CHECKPOINT", "checkpoint is not an object")
    # Check the versions first, so an older or newer checkpoint gets the clearer error.
    require(data.get("format") == CHECKPOINT_FORMAT and data.get("export_format") == FORMAT,
            "CHECKPOINT_MISMATCH", "checkpoint is from a different export profile version")
    errors = sorted(_validator(MANIFEST_SCHEMA, "checkpoint").iter_errors(data), key=str)
    require(not errors, "INVALID_CHECKPOINT", "checkpoint does not match its schema")
    paths = [part["path"] for part in data["parts"]]
    require(len(paths) == len(set(paths)) and all(PART.fullmatch(p) for p in paths),
            "INVALID_CHECKPOINT", "checkpoint lists an invalid part")
    kinds = data["kinds"]
    require(list(kinds) == [k for k in ORDER if k in kinds], "INVALID_CHECKPOINT", "checkpoint kinds out of order")
    require(data["next"]["kind"] is None or data["next"]["kind"] in kinds,
            "INVALID_CHECKPOINT", "checkpoint position names an unselected kind")
    return data


def _prefix_sha256(path: Path, length: int) -> str:
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        left = length
        while left:
            block = stream.read(min(left, 1 << 20))
            if not block:
                break
            checksum.update(block)
            left -= len(block)
    return checksum.hexdigest()


def _project_saved(output: Path) -> bool:
    project = output / PROJECT
    marker = project / (PROJECT_NAME + ".gpr")
    return (not project.is_symlink() and project.is_dir() and not marker.is_symlink() and marker.is_file()
            and (project / (PROJECT_NAME + ".rep")).is_dir())


def prepare_resume(output: Path, expected: dict) -> dict:
    """Refuse a different program or profile, then cut every part back to the checkpoint."""
    data = load_checkpoint(output)
    require(data["identity"] == expected and data["identity_sha256"] == identity_sha256(expected),
            "CHECKPOINT_MISMATCH", "checkpoint is for a different program, build or export options")
    # Analysis may run again only while no record exists. After that every run reads the saved one.
    require(data["state"] in ("analysis", "complete") or _project_saved(output), "INVALID_CHECKPOINT",
            "the saved analysis is missing; start a new export")
    listed = {part["path"]: part for part in data["parts"]}
    for part in data["parts"]:
        path = output / part["path"]
        info = _regular(path, "INVALID_CHECKPOINT", "a checkpointed part is missing")
        require(info.st_size >= part["bytes"], "INVALID_CHECKPOINT", "a checkpointed part is shorter than recorded")
        require(_prefix_sha256(path, part["bytes"]) == part["sha256"],
                "INVALID_CHECKPOINT", "a checkpointed part differs from its digest")
    records = output / "records"
    strays = []
    if records.exists():
        require(not records.is_symlink() and records.is_dir(), "INVALID_CHECKPOINT", "records is not a directory")
        for entry in sorted(records.iterdir()):
            relative = "records/" + entry.name
            if relative in listed:
                continue
            require(PART.fullmatch(relative) and not entry.is_symlink() and entry.is_file(),
                    "INVALID_CHECKPOINT", "unexpected file in the records directory")
            strays.append(entry)
    # Change nothing until every check has passed.
    for entry in strays:
        entry.unlink()
    for part in data["parts"]:
        # Drop records written after the checkpoint; the script writes them again.
        with (output / part["path"]).open("r+b") as stream:
            stream.truncate(part["bytes"])
            stream.flush()
            os.fsync(stream.fileno())
    return data


def write_early_checkpoint(output: Path, *, expected: dict, kinds, state: str, sequence: int, runs: list,
                           analysis: dict | None) -> None:
    """A checkpoint from before the first item: identity, no parts, and the first item next."""
    data = {
        "format": CHECKPOINT_FORMAT,
        "export_format": FORMAT,
        "identity": expected,
        "identity_sha256": identity_sha256(expected),
        "fingerprint": None,
        "kinds": list(kinds),
        "totals": {},
        "done": {},
        "next": {"kind": kinds[0], "index": 0},
        "parts": [],
        "state": state,
        "stop_reason": None,
        "sequence": sequence,
        "runs": runs,
        "program": None,
        "analysis": analysis,
        "updated": _now(),
    }
    _replace(output / "checkpoint.json", canonical(data) + b"\n")


def _properties(values: dict) -> bytes:
    def escape(text: str) -> str:
        out = []
        for char in text:
            code = ord(char)
            if char in "\\=:#! ":
                out.append("\\" + char)
            elif char == "\n":
                out.append("\\n")
            elif char == "\r":
                out.append("\\r")
            elif char == "\t":
                out.append("\\t")
            elif 0x20 <= code <= 0x7E:
                out.append(char)
            else:
                for unit in char.encode("utf-16-be").hex(" ", 2).split():
                    out.append("\\u" + unit)
        return "".join(out)

    lines = [escape(key) + "=" + escape(str(value)) for key, value in values.items()]
    return ("\n".join(lines) + "\n").encode("ascii")


def script_config(*, output: Path, status: Path, kinds, args, deadline_ms: int, expected: dict, runs: list,
                  analysis: dict, sequence: int, resume: dict | None) -> dict:
    values = {
        "mode": "export",
        "output": str(output),
        "status": str(status),
        "kinds": ",".join(kinds),
        "function_ms": max(1, int(round(args.function_seconds * 1000))),
        "deadline_ms": deadline_ms,
        "checkpoint_every": args.checkpoint_every,
        "heartbeat_ms": beat_seconds(args) * 1000,
        "part_bytes": args.part_mib * 1024 * 1024,
        "stall_function": args.stall_function or "",
        "identity": canonical(expected).decode("ascii"),
        "identity_sha256": identity_sha256(expected),
        # Every run with its own options, this one last, so a test option used earlier stays visible.
        "runs": canonical(runs).decode("ascii"),
        "analysis": canonical(analysis).decode("ascii"),
        "analysis_timed_out": "true" if analysis["timed_out"] else "false",
        "sequence": sequence,
        "resume": "true" if resume is not None else "false",
    }
    if resume is not None:
        values["resume.fingerprint"] = resume["fingerprint"]
        values["resume.kind"] = resume["next"]["kind"] or ""
        values["resume.index"] = resume["next"]["index"]
        for kind, count in resume["done"].items():
            values["resume.done." + kind] = count
        values["resume.parts"] = len(resume["parts"])
        for index, part in enumerate(resume["parts"]):
            for key in ("path", "kind", "records", "bytes", "sha256"):
                values[f"resume.part.{index}.{key}"] = part[key]
    return values


def _read_json(path: Path, limit: int = 1 << 20):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            return None
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None


# What a person calls the records of each kind.
NAMES = {"memory": "memory records", "data_type": "types", "string": "strings", "global": "globals",
         "global_fields": "globals with fields", "function": "functions", "global_access": "uses of global fields",
         "pointer_access": "uses behind global pointers"}


def clock(seconds: float) -> str:
    """A duration for a person: 0:05, 12:30 or 1:02:03."""
    minutes, rest = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}:{minutes:02d}:{rest:02d}" if hours else f"{minutes}:{rest:02d}"


def say(text: str, stream: int = 2) -> None:
    """Print text for a person, to stderr by default. If nobody reads it any more, the export goes on."""
    with suppress(OSError):
        os.write(stream, text.encode("utf-8", "backslashreplace") + b"\n")


def shown(name: str) -> str:
    """A name from the program, safe for a terminal."""
    name = name if len(name) <= 60 else name[:57] + "..."
    return escape(name).replace("\n", " ").replace("\t", " ")


class Screen:
    """Tells the person who waits what the export does: a line for each phase, then one now and then."""

    # The longest time between two looks at the progress.
    SECONDS = 5

    def __init__(self, args):
        what = shown(args.path or (args.file.name if args.file else "the program"))
        self.starts = {
            "copy": f"Copying revision {args.revision} of {what} from the Ghidra Server.",
            "analysis": f"Ghidra reads {what}." if args.no_analysis else
                        f"Ghidra analyzes {what}. A large program can take hours. The limit is {clock(args.analysis_seconds)}.",
            "export": "Exporting. You can stop with Ctrl+C and go on later with the same command and --resume.",
            "checking": "Checking every record.",
        }
        self.phase, self.began, self.next = None, 0.0, 0.0

    def show(self, beat: dict) -> None:
        phase, elapsed = beat["phase"], beat["elapsed_seconds"]
        if phase not in self.starts:
            return
        if phase != self.phase:
            self.phase, self.began, self.next = phase, elapsed, elapsed + self.SECONDS
            say(self.starts[phase])
        elif elapsed >= self.next:
            # More often at first, when it can look as if nothing happens.
            waited = elapsed - self.began
            self.next = elapsed + (self.SECONDS if waited < 60 else 30 if waited < 3600 else 300)
            say(f"  {clock(elapsed)}  {self.text(phase, beat['progress'])}")

    @staticmethod
    def text(phase: str, progress) -> str:
        if phase == "checking" and progress and progress["records"] is not None:
            if progress["checked"] == progress["records"]:
                return "every record is read, finishing"
            return f"{progress['checked']:,} of {progress['records']:,} records"
        if phase == "export" and progress and progress.get("kind") in progress.get("totals", {}):
            kind = progress["kind"]
            done, total = progress["done"].get(kind, 0), progress["totals"][kind]
            parts = [f"{done:,} of {total:,} {NAMES.get(kind, kind)}" + (f" ({100 * done // total}%)" if total else "")]
            current = progress.get("current")
            if current and current["elapsed_ms"] >= 5000:
                parts.append(f"{shown(current['name'] or current['id'])} takes {clock(current['elapsed_ms'] / 1000)} so far")
            for key, word in (("timed_out_this_run", "timed out"), ("errors_this_run", "failed")):
                if progress.get(key):
                    parts.append(f"{progress[key]:,} {word} in this run")
            return ", ".join(parts)
        return "still at work"


# Set while stderr is a terminal. None: a program may read stderr, so the progress goes there as JSON lines.
SCREEN: Screen | None = None


def beat_seconds(args) -> int:
    return args.heartbeat_seconds if SCREEN is None else min(args.heartbeat_seconds, SCREEN.SECONDS)


def summary(result: dict) -> str:
    """The end of an export for a person. manifest.json has all of it and more."""
    output = Path(result["output"])
    manifest = json.loads((output / "manifest.json").read_bytes())
    source = manifest["source"]
    took = clock(json.loads((output / "heartbeat.json").read_bytes())["elapsed_seconds"])
    lines = [f"Exported {shown(manifest['program']['file_name'])}" + (f", revision {source['revision']}" if source else "")
             + f". This run took {took}.", ""]
    rows = [("", "Records", "Timed out", "Failed")]
    rows += [(NAMES[kind].capitalize(), *(f"{count[key]:,}" for key in ("total", "timed_out", "error")))
             for kind in reversed(ORDER) if (count := result["counts"].get(kind))]
    rows += [(NAMES[part["kind"]].capitalize(), f"{part['records']:,}", "", "") for part in manifest["derived"]]
    widths = [max(len(row[at]) for row in rows) for at in range(4)]
    for at, row in enumerate(rows):
        lines.append("  ".join([row[0].ljust(widths[0]), *(cell.rjust(width) for cell, width in zip(row[1:], widths[1:]))]).rstrip())
        if at == 0:
            lines.append("  ".join("-" * width for width in widths))
    lines.append("")
    for key, text in (("timeouts", "Ran out of time"), ("errors", "Failed")):
        if names := [shown(item["name"] or item["id"]) for item in manifest[key][:5]]:
            more = len(manifest[key]) - len(names)
            lines.append(f"{text}: {', '.join(names)}" + (f" and {more:,} more." if more else "."))
    if result["decompile_errors"]:
        lines.append(f"Functions without decompiled C: {result['decompile_errors']:,}. Their instructions are in the export.")
    if result["analysis_timed_out"]:
        lines.append("Ghidra's analysis was cut at --analysis-seconds, so functions and types can be missing.")
    for failed in manifest["derived_errors"]:
        lines.append(f"Missing: {NAMES.get(failed['kind'], 'the functions that Ghidra leaves out')}, because that step failed.")
    lines.append(f"The export is in {escape(str(output))}. Its manifest.json has these numbers, every item that failed and the checksums.")
    return "\n".join(lines)


def heartbeat(output: Path, phase: str, run_started: str, started: float, *, progress=None,
              emit: bool = True) -> dict:
    if progress is None and phase not in ("analysis", "copy"):
        progress = _read_json(output / ".progress.json")
    beat = {
        "format": HEARTBEAT_FORMAT,
        "phase": phase,
        "updated": _now(),
        "run_started": run_started,
        "elapsed_seconds": int(time.monotonic() - started),
        "progress": progress,
    }
    _replace(output / "heartbeat.json", canonical(beat) + b"\n")
    if emit and SCREEN is not None:
        # Another program may have written the progress file. A line for the screen must not end the export.
        with suppress(AttributeError, KeyError, TypeError, ValueError):
            SCREEN.show(beat)
    elif emit:
        os.write(2, canonical(beat) + b"\n")
    return beat


def _write_rows(output: Path, module, kind: str, rows: list) -> dict:
    """Write rows that follow from the records, and describe the file."""
    encoded = b"".join(canonical(row) + b"\n" for row in rows)
    path = output / module.PATH
    path.parent.mkdir(mode=0o700, exist_ok=True)
    _replace(path, encoded)
    return {"path": module.PATH, "kind": kind, "format": module.FORMAT,
            "records": len(rows), "bytes": len(encoded), "sha256": hashlib.sha256(encoded).hexdigest()}


def finalize(output: Path, *, expected: dict, options: dict, program: dict, beat=None,
             beat_seconds: float = 30) -> dict:
    """Check every part against the checkpoint and the record schema, then write the manifest."""
    data = load_checkpoint(output)
    require(data["identity"] == expected, "CHECKPOINT_MISMATCH", "checkpoint is for a different export")
    require(data["state"] == "complete" and data["next"]["kind"] is None,
            "INVALID_CHECKPOINT", "the export is not complete")
    validator = _validator(RECORD_SCHEMA)
    counts = {kind: {"total": data["totals"][kind], "complete": 0, "timed_out": 0, "error": 0}
              for kind in data["kinds"]}
    timeouts, errors, undecompiled, seen = [], [], [], set()
    used = {"global", "global_fields", "function", "data_type"}
    join = None
    # Without the data types, the rows have offsets and no names.
    if used - {"data_type"} <= set(data["kinds"]):
        join = global_access.Join(":BE:" in data["program"]["language"], data["program"].get("memory_blocks"),
                                  4 if ":32:" in data["program"]["language"] else 8)
    total_records = sum(part["records"] for part in data["parts"])
    checked = 0
    next_beat = time.monotonic() + beat_seconds
    for part in data["parts"]:
        path = output / part["path"]
        info = _regular(path, "INVALID_EXPORT", "a part is missing")
        require(info.st_size == part["bytes"], "INVALID_EXPORT", "a part differs from the checkpoint")
        checksum, number = hashlib.sha256(), 0
        with path.open("rb") as stream:
            for line in stream:
                checksum.update(line)
                number += 1
                checked += 1
                if beat is not None and time.monotonic() >= next_beat:
                    beat({"checked": checked, "records": total_records})
                    next_beat = time.monotonic() + beat_seconds
                require(line.endswith(b"\n"), "INVALID_EXPORT", "a part ends inside a record")
                try:
                    record = json.loads(line)
                except ValueError:
                    raise ExportError("INVALID_EXPORT", "a record is not valid JSON") from None
                require(validator.is_valid(record), "INVALID_EXPORT",
                        f"record {number} of {part['path']} does not match the record schema")
                require(record["kind"] == part["kind"], "INVALID_EXPORT", "a record is in the wrong part")
                key = (record["kind"], record["id"])
                require(key not in seen, "INVALID_EXPORT", "a record appears twice")
                seen.add(key)
                counts[record["kind"]][record["status"]] += 1
                if join is not None and record["kind"] in used:
                    join.add(record)
                if record["status"] == "timed_out":
                    timeouts.append({"kind": record["kind"], "id": record["id"], "name": record["name"],
                                     "stage": record["stage"]})
                elif record["status"] == "error":
                    errors.append({"kind": record["kind"], "id": record["id"], "name": record["name"],
                                   "stage": record["stage"], "type": record["error"]["type"]})
                elif (record["kind"] == "function" and not record["is_external"]
                      and record["decompiled"]["c"] is None):
                    # The rest of the record is good, so it stays complete, but list it.
                    undecompiled.append({"id": record["id"], "name": record["name"],
                                         "error": record["decompiled"]["error"]})
        require(checksum.hexdigest() == part["sha256"] and number == part["records"],
                "INVALID_EXPORT", "a part differs from the checkpoint")
    for kind, count in counts.items():
        written = count["complete"] + count["timed_out"] + count["error"]
        require(written == count["total"] == data["done"][kind], "INVALID_EXPORT",
                f"the {kind} records do not match the expected count")
    if beat is not None:
        beat({"checked": checked, "records": total_records})
    def tick():
        nonlocal next_beat
        if beat is not None and time.monotonic() >= next_beat:
            beat({"checked": checked, "records": total_records})
            next_beat = time.monotonic() + beat_seconds

    derived, derived_errors = [], []
    if join is not None:
        # The second one uses what the first has found.
        for kind, module, rows in (("global_access", global_access, join.rows),
                                   ("pointer_access", pointer_access, partial(pointer_access.rows, join))):
            try:
                made = rows(tick)
            except Exception as failed:  # noqa: BLE001
                # The records are good and took much longer to make. Say that this file is missing.
                derived_errors.append({"kind": kind, "type": type(failed).__name__})
            else:
                derived.append(_write_rows(output, module, kind, made))
    if options.get("analysis") != "disabled" and not _functions_added(output):
        derived_errors.append({"kind": "found_by_reader", "type": "ScriptFailed"})
    profile_sha = None
    with suppress(Exception):
        profile_sha = profile.profile_id(profile.load(profile.DEFAULT))
    manifest = {
        "format": FORMAT,
        "state": "complete",
        "created": _now(),
        "program": {**data["program"], "file_name": program["name"], "size": program["size"],
                    # Of a server program, only what Ghidra noted about its binary when it was imported.
                    "sha256": program["sha256"] or data["program"]["sha256"]},
        "source": program.get("source"),
        "tools": {
            "reader": runtime.VERSION,
            "reader_candidate": expected["reader"]["candidate"],
            "build_sha256": expected["reader"]["build_sha256"],
            "profile_sha256": profile_sha,
            "ghidra": data["program"]["tools"]["ghidra"],
            "java": data["program"]["tools"]["java"],
            "python": platform.python_version(),
        },
        "options": options,
        "identity": expected,
        "identity_sha256": identity_sha256(expected),
        "fingerprint": data["fingerprint"],
        "analysis": data["analysis"],
        "kinds": data["kinds"],
        "counts": counts,
        "timeouts": timeouts,
        "errors": errors,
        "decompile_errors": undecompiled,
        "parts": data["parts"],
        "derived": derived,
        "derived_errors": derived_errors,
        "runs": data["runs"],
        "record_schema": "schemas/" + RECORD_SCHEMA.name,
    }
    problems = sorted(_validator(MANIFEST_SCHEMA).iter_errors(manifest), key=str)
    require(not problems, "INVALID_EXPORT", "manifest does not match its schema")
    encoded = json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True).encode("ascii") + b"\n"
    _replace(output / "manifest.json", encoded)
    # The records hold everything the export promises; the saved analysis is only needed to resume.
    with suppress(OSError):
        shutil.rmtree(output / PROJECT)
    return {
        "state": "complete",
        "output": str(output),
        "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
        "counts": counts,
        "timeouts": len(timeouts),
        "errors": len(errors),
        "decompile_errors": len(undecompiled),
        "derived_errors": len(derived_errors),
        "analysis_timed_out": data["analysis"]["timed_out"],
        "parts": len(data["parts"]),
        "runs": len(data["runs"]),
        "format": FORMAT,
    }


def _functions_added(output: Path) -> bool:
    """Return whether the script that adds the functions that Ghidra leaves out came to its end."""
    with suppress(OSError, ValueError):
        return int((output / FOUND).read_text(encoding="ascii")) >= 0
    return False


@contextmanager
def _locked(output: Path):
    fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ExportError("EXPORT_BUSY", "another run is using this export directory") from None
        yield
    finally:
        os.close(fd)


def _check_output(output: Path, resume: bool) -> None:
    require(not output.is_symlink(), "INVALID_DESTINATION", "--output must not be a symlink")
    parent = output.parent
    require(parent.is_dir() and not parent.is_symlink(), "INVALID_DESTINATION",
            "the parent of --output must be an existing directory")
    if resume:
        require(output.is_dir(), "INVALID_CHECKPOINT", "--resume needs an existing export directory")
        require(not (output / "manifest.json").exists(), "ALREADY_COMPLETE",
                "this export is already complete")
    else:
        require(not output.exists(), "TARGET_EXISTS", "--output already exists; use --resume or a new name")


def _ghidra_version() -> str:
    with suppress(Exception):
        return profile.load(profile.DEFAULT)["ghidra"]["version"]
    return "unknown"


def _clear_project_locks(project: Path) -> None:
    # A killed run leaves Ghidra's project lock behind. The directory lock shows no other run uses it.
    for name in (PROJECT_NAME + ".lock", PROJECT_NAME + ".lock~"):
        with suppress(FileNotFoundError):
            (project / name).unlink()


def _run_ghidra(command, env, cwd, log_path: Path, *, output: Path, phase: str, run_started: str,
                started: float, heartbeat_seconds: int, hard_deadline: float, late: ExportError) -> int:
    with log_path.open("ab") as log:
        with subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True,
                              stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT) as child:
            def stop(signum, _frame):
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                raise ExportError("STOPPED", "stopped by a signal; rerun with --resume to continue")

            previous = signal.signal(signal.SIGTERM, stop), signal.signal(signal.SIGINT, stop)
            try:
                while True:
                    try:
                        return child.wait(timeout=heartbeat_seconds)
                    except subprocess.TimeoutExpired:
                        heartbeat(output, phase, run_started, started)
                        if time.monotonic() > hard_deadline:
                            with suppress(ProcessLookupError):
                                os.killpg(child.pid, signal.SIGKILL)
                            child.wait()
                            raise late
            finally:
                signal.signal(signal.SIGTERM, previous[0])
                signal.signal(signal.SIGINT, previous[1])


def _outcome(status: Path) -> list[str]:
    with suppress(OSError, UnicodeDecodeError):
        if status.is_file():
            return status.read_text(encoding="ascii").split()
    return []


def run(args) -> dict:
    local_mcp.ensure_no_server_env()
    kinds = check_options(args)
    selection = server_selection(args)
    settings = server_settings() if selection else None
    output = args.output
    _check_output(output, args.resume)
    if args.backend_log is not None and not args.resume:
        # Before the export directory exists, so a name that cannot be used leaves nothing. The copy makes the file.
        require(not os.path.lexists(args.backend_log), "TARGET_EXISTS", LOG_EXISTS)
        require(os.access(args.backend_log.parent, os.W_OK | os.X_OK), "OUTPUT_UNWRITABLE", LOG_UNWRITABLE)
    started = time.monotonic()
    run_started = _now()
    options = {
        "kinds": list(kinds),
        "function_seconds": float(args.function_seconds),
        "total_seconds": args.total_seconds,
        "checkpoint_every": args.checkpoint_every,
        "heartbeat_seconds": args.heartbeat_seconds,
        "part_mib": args.part_mib,
        "analysis": "saved" if selection else "disabled" if args.no_analysis else "enabled",
        "analysis_seconds": None if selection else args.analysis_seconds,
        "heap_mb": args.heap_mb,
        "stall_function": args.stall_function,
    }
    scratch_base = local_batch._require_dir(args.scratch_dir, "scratch directory")
    with tempfile.TemporaryDirectory(prefix="spt-verbose-", dir=scratch_base) as scratch:
        root = Path(scratch)
        os.chmod(root, 0o700)
        if selection:
            target = None
            program = {"name": args.path.rsplit("/", 1)[1], "sha256": None, "size": None,
                       "source": {"server": settings.id, **selection}}
        else:
            (root / "input").mkdir()
            target = root / "input" / args.file.name
            # Stage and hash the binary before the export directory exists, so a bad input leaves nothing.
            sha256 = local_batch._stage_binary(args.file, target, args.max_file_mib)
            program = {"name": args.file.name, "sha256": sha256, "size": target.stat().st_size}
        expected = identity(program=program, kinds=kinds, function_seconds=args.function_seconds,
                            analysis=not args.no_analysis, analysis_seconds=args.analysis_seconds,
                            build_sha256=runtime.build_id(), ghidra=_ghidra_version(),
                            reader_candidate=candidate())
        if not args.resume:
            try:
                output.mkdir(mode=0o700)
            except FileExistsError:
                raise ExportError("TARGET_EXISTS", "--output already exists; use --resume or a new name") from None
        with _locked(output):
            # An empty directory means a stop before the first checkpoint: start from the beginning.
            fresh = not args.resume or not any(output.iterdir())
            if fresh:
                runs = [{"started": run_started, "options": options, "resumed_from": None, "analysis": None}]
                write_early_checkpoint(output, expected=expected, kinds=kinds, state="analysis", sequence=1,
                                       runs=runs, analysis=None)
            # A refused resume leaves every file as it was, the heartbeat included.
            context = {"started": fresh}
            try:
                return _run_locked(args, root=root, target=target, settings=settings, output=output, kinds=kinds,
                                   expected=expected, options=options, program=program,
                                   run_started=run_started, started=started, fresh=fresh, context=context)
            except Exception as exc:
                if context["started"]:
                    stopped = isinstance(exc, ExportError) and exc.code in ("STOPPED", "TIME_LIMIT")
                    with suppress(OSError):
                        heartbeat(output, "stopped" if stopped else "failed", run_started, started)
                raise


def _import_and_analyze(args, target: Path, *, env: dict, root: Path, project: Path, output: Path, log: Path,
                        run_started: str, started: float) -> bool:
    """Import the local binary into the project of this export. Return whether its analysis was cut short."""
    status = root / "analysis-status.txt"
    config = root / "analysis.properties"
    config.write_bytes(_properties({"mode": "analysis", "status": str(status)}))
    command = [local_batch.ANALYZE_HEADLESS, str(project), PROJECT_NAME, "-import", str(target)]
    if args.no_analysis:
        command.append("-noanalysis")
    command += ["-analysisTimeoutPerFile", str(args.analysis_seconds), "-max-cpu", str(args.max_cpu),
                "-scriptPath", str(root / "scripts"), "-postScript", SCRIPT.name, str(config)]
    heartbeat(output, "analysis", run_started, started)
    code = _run_ghidra(command, env, root, log, output=output, phase="analysis", run_started=run_started,
                       started=started, heartbeat_seconds=beat_seconds(args),
                       hard_deadline=time.monotonic() + args.analysis_seconds + ANALYSIS_GRACE_SECONDS,
                       late=ExportError("TIME_LIMIT", "import and analysis ran far past --analysis-seconds; "
                                                      "rerun with --resume to analyze again"))
    outcome = _outcome(status)
    # Ghidra saves the program after the script writes its status, so also require a clean exit.
    require(code == 0 and len(outcome) == 2 and outcome[0] == "analyzed" and outcome[1] in ("true", "false")
            and _project_saved(output), "EXPORT_FAILED",
            "Ghidra did not finish import and analysis; see logs/analyzeHeadless.log, then resume")
    return outcome[1] == "true"


def _copy_from_server(args, settings, *, env: dict, root: Path, project: Path, output: Path, run_started: str,
                      started: float) -> None:
    """Copy the saved revision into the project of this export. Only this launch gets the login."""
    status = root / "copy-status.txt"
    properties = root / "copy.properties"
    properties.write_bytes(_properties({
        "status": str(status), "host": settings.host, "port": settings.port, "repository": args.repository,
        "path": args.path, "revision": args.revision}))
    # Java splits this variable at spaces outside of quotes, and has no escape for a quote inside them.
    quoted = [f'"{option}"' for option in ("-Djava.net.preferIPv4Stack=true", *settings.java())]
    env = {**env, "SPT_COPY_USER": settings.username, "SPT_COPY_PASSWORD": settings.password,
           "JAVA_TOOL_OPTIONS": " ".join([env["JAVA_TOOL_OPTIONS"], *quoted])}
    command = [local_batch.ANALYZE_HEADLESS, str(project), PROJECT_NAME, "-scriptPath", str(root / "scripts"),
               "-preScript", COPY_SCRIPT.name, str(properties)]
    heartbeat(output, "copy", run_started, started)
    # The log of this launch can name the server and the account, so it is kept only where the caller asks.
    log = args.backend_log or root / "copy.log"
    try:
        os.close(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
    except FileExistsError:
        raise ExportError("TARGET_EXISTS", LOG_EXISTS) from None
    except OSError:
        raise ExportError("OUTPUT_UNWRITABLE", LOG_UNWRITABLE) from None
    code = _run_ghidra(command, env, root, log, output=output, phase="copy", run_started=run_started,
                       started=started, heartbeat_seconds=beat_seconds(args),
                       hard_deadline=time.monotonic() + COPY_SECONDS,
                       late=ExportError("TIME_LIMIT", "the copy from the server took more than six hours; "
                                                      "rerun with --resume to copy again"))
    outcome = _outcome(status)
    if len(outcome) == 2 and outcome[0] == "refused" and outcome[1] in REFUSED:
        raise ExportError(outcome[1], REFUSED[outcome[1]])
    detail = f" ({outcome[1]})" if len(outcome) == 2 and re.fullmatch(r"[\w.$]{1,200}", outcome[1]) else ""
    require(code == 0 and outcome == ["copied"] and _project_saved(output), "EXPORT_FAILED",
            f"Ghidra did not finish the copy from the server{detail}; rerun with --resume to copy again")
    # The login made the account the owner of the project. This makes it the one of every other launch.
    _replace(project / (PROJECT_NAME + ".rep") / "project.prp", local_project.PROPERTIES)


def _run_locked(args, *, root: Path, target: Path | None, settings, output: Path, kinds, expected: dict,
                options: dict, program: dict, run_started: str, started: float, fresh: bool, context: dict) -> dict:
    data = load_checkpoint(output) if fresh else prepare_resume(output, expected)
    context["started"] = True
    if data["state"] == "complete":
        # Stopped after the last checkpoint but before the manifest: only finish.
        return _finish(output, args, expected=expected, options=options, program=program,
                       run_started=run_started, started=started)
    runs = data["runs"]
    if not fresh:
        runs = runs + [{"started": run_started, "options": options, "resumed_from": dict(data["next"]),
                        "analysis": None}]
    sequence = data["sequence"]
    analysis = data["analysis"]
    with suppress(FileNotFoundError):
        (output / ".progress.json").unlink()
    (output / "logs").mkdir(mode=0o700, exist_ok=True)
    log = output / "logs" / "analyzeHeadless.log"
    scripts = root / "scripts"
    scripts.mkdir()
    for script in (SCRIPT, local_batch.FIND_SCRIPT, *((COPY_SCRIPT,) if settings else ())):
        (scripts / script.name).write_bytes(script.read_bytes())
    env = local_batch._child_env(root)
    # Ghidra opens a project only for the user who made it. With one fixed name, any user can resume.
    env["JAVA_TOOL_OPTIONS"] += " -Duser.name=reader"
    if args.heap_mb is not None:
        env["GHIDRA_HEADLESS_MAXMEM"] = f"{args.heap_mb}M"
    project = output / PROJECT

    if data["state"] == "analysis":
        if not fresh:
            sequence += 1
            write_early_checkpoint(output, expected=expected, kinds=kinds, state="analysis", sequence=sequence,
                                   runs=runs, analysis=None)
        # Whatever a stopped analysis left behind is incomplete; start the project again.
        if project.is_symlink() or project.is_file():
            project.unlink()
        elif project.exists():
            shutil.rmtree(project)
        project.mkdir(mode=0o700)
        step = time.monotonic()
        if settings:
            try:
                _copy_from_server(args, settings, env=env, root=root, project=project, output=output,
                                  run_started=run_started, started=started)
            except BaseException:
                # Half a copy is of no use, and its project names the account.
                shutil.rmtree(project, ignore_errors=True)
                raise
            timed_out = False
        else:
            timed_out = _import_and_analyze(args, target, env=env, root=root, project=project, output=output,
                                            log=log, run_started=run_started, started=started)
        seconds = int(time.monotonic() - step)
        analysis = {"timed_out": timed_out, "seconds": seconds, "finished": _now()}
        runs[-1] = {**runs[-1], "analysis": {"timed_out": analysis["timed_out"], "seconds": seconds}}
        sequence += 1
        write_early_checkpoint(output, expected=expected, kinds=kinds, state="analyzed", sequence=sequence,
                               runs=runs, analysis=analysis)
        data = {**data, "state": "analyzed"}

    _clear_project_locks(project)
    status = root / "status.txt"
    config = root / "export.properties"
    step = time.monotonic()
    deadline_ms = int(time.time() * 1000) + args.total_seconds * 1000
    resume = data if data["state"] in ("running", "stopped") else None
    config.write_bytes(_properties(script_config(
        output=output.resolve(), status=status, kinds=kinds, args=args, deadline_ms=deadline_ms,
        expected=expected, runs=runs, analysis=analysis, sequence=sequence, resume=resume)))
    # The project of a server program holds only that one, and -process would read a * in its name as a pattern.
    names = [] if settings else [program["name"]]
    command = [local_batch.ANALYZE_HEADLESS, str(project), PROJECT_NAME, "-process", *names,
               "-noanalysis", "-readOnly", "-max-cpu", str(args.max_cpu), "-scriptPath", str(root / "scripts"),
               *(() if args.no_analysis else ("-postScript", local_batch.FIND_SCRIPT.name, str(output.resolve() / FOUND))),
               "-postScript", SCRIPT.name, str(config)]
    with suppress(FileNotFoundError):
        (output / FOUND).unlink()
    heartbeat(output, "export", run_started, started)
    _run_ghidra(command, env, root, log, output=output, phase="export", run_started=run_started,
                started=started, heartbeat_seconds=beat_seconds(args),
                hard_deadline=step + args.total_seconds + args.function_seconds + STOP_GRACE_SECONDS,
                late=ExportError("TIME_LIMIT", "the run passed its time limit; rerun with --resume to continue"))
    outcome = _outcome(status)
    state = outcome[0] if outcome else None
    if state == "complete":
        return _finish(output, args, expected=expected, options=options, program=program,
                       run_started=run_started, started=started)
    if state == "mismatch":
        raise ExportError("CHECKPOINT_MISMATCH",
                          "the analyzed program differs from the checkpoint; start a new export")
    if state == "stopped":
        raise ExportError("TIME_LIMIT", "the run reached --total-seconds; rerun with --resume to continue")
    if state is None and load_checkpoint(output)["state"] == "analyzed":
        # The script never started, so the saved program may be missing or unreadable. No record
        # exists yet, so the next resume may safely import and analyze again.
        runs = [{**entry, "analysis": None} for entry in runs]
        write_early_checkpoint(output, expected=expected, kinds=kinds, state="analysis", sequence=sequence + 1,
                               runs=runs, analysis=None)
        raise ExportError("EXPORT_FAILED", "Ghidra could not open the saved analysis; see "
                                           "logs/analyzeHeadless.log, then resume to analyze again")
    raise ExportError("EXPORT_FAILED", "Ghidra did not finish the export; see logs/analyzeHeadless.log, then resume")


def _finish(output: Path, args, *, expected: dict, options: dict, program: dict, run_started: str,
            started: float) -> dict:
    # Checking a large export takes a while; keep the heartbeat going rather than look stopped.
    def beat(progress):
        heartbeat(output, "checking", run_started, started, progress=progress)

    def stop(_signum, _frame):
        raise ExportError("STOPPED", "stopped by a signal; rerun with --resume to continue")

    previous = signal.signal(signal.SIGTERM, stop), signal.signal(signal.SIGINT, stop)
    try:
        beat({"checked": 0, "records": None})
        result = finalize(output, expected=expected, options=options, program=program, beat=beat,
                          beat_seconds=beat_seconds(args))
        heartbeat(output, "finished", run_started, started)
        return result
    finally:
        signal.signal(signal.SIGTERM, previous[0])
        signal.signal(signal.SIGINT, previous[1])


def execute(args) -> dict:
    global SCREEN
    SCREEN = Screen(args) if sys.stderr.isatty() else None
    try:
        return run(args)
    except (ExportError, local_mcp.LocalMcpError):
        raise
    except local_batch.batch.BatchError as exc:
        raise ExportError("INVALID_INPUT", str(exc)) from None
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ExportError("EXPORT_FAILED", "the export failed; check the output directory and scratch space") from None
