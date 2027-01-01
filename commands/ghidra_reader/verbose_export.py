"""Verbose, resumable JSON Lines export of one program (experimental).

Ghidra runs twice. For a local binary, the first launch imports and analyzes it and saves it in a
Ghidra project inside the export directory. For a program of a Ghidra Server, the first launch
copies one saved revision into that project instead, with SptCopyProgram.java. It analyzes nothing,
and it is the only launch that gets the login. For a program of a local project, it does the same
from the reader's own copy of that project. The second launch runs SptVerboseExport.java. It
opens the program of that project read-only and writes records in parts, a checkpoint after every
N items and a progress file. A resume skips the first launch once the project is saved, so every
run of one export reads the same program. This module owns the identity check, resume
preparation, the heartbeat, the time limits and the final manifest.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import glob
import hashlib
import json
import multiprocessing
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
from collections import Counter, deque
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import contextmanager, nullcontext, suppress
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

from jsonschema import Draft7Validator
from jsonschema.exceptions import best_match

from commands import spt_settings

from . import config as server_config
from . import batch, cores, earlier, export_source, facts, global_access, job_answers, local_batch, local_mcp, local_project, pointer_access, profile, routes, runtime, steps, trust
from .research import escape


FORMAT = "spt.ghidra-verbose/1-draft"
CHECKPOINT_FORMAT = "spt.ghidra-verbose-checkpoint/1-draft"
# How many functions SptFindFunctions added.
FOUND = "logs/functions-added.txt"
# How many functions SptRepairSwitches found with a jump that nobody knew, repaired, and did not get to, and how many others
# still have such a jump.
REPAIRED = "switches.txt"
SCRIPT = Path(__file__).with_name("SptVerboseExport.java")
COPY_SCRIPT = Path(__file__).with_name("SptCopyProgram.java")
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
# While the export adds to the saved program: the copy that it changes, and the old one until that has taken its place.
PROJECT_COPY, PROJECT_OLD = "project-new", "project-old"
# How often a run may begin to add what the analysis left out. Something that ends the whole container would else do it each time.
REPAIR_TRIES = 2
# What check-export says of the finished export.
REPORT = "check.json"
# The whole export in one file that SQL can ask.
SQLITE = "export.sqlite"
PROJECT_NAME = "spt-verbose"
# Checkpoint states before the script has written its first checkpoint. They never list parts.
BEFORE_EXPORT = ("analysis", "analyzed")
# A large program can take days, so by default (0) nothing ends an export.
DAY = 24 * 3600
DEFAULT_TOTAL_SECONDS = DEFAULT_ANALYSIS_SECONDS = 0
MAX_TOTAL_SECONDS = MAX_ANALYSIS_SECONDS = 365 * DAY
DEFAULT_FUNCTION_SECONDS = 120.0
# The largest time that a Java long holds.
NEVER_MS = 2 ** 63 - 1
# What the script says about the analysis of this launch, in the scratch folder.
ANALYSIS_STATUS, ANALYSIS_STEP = "analysis-status.txt", "analysis-step.json"
# Import and saving are not covered by --analysis-timeout; this bounds them.
ANALYSIS_GRACE_SECONDS = 3600
# A copy from a server can take as long as it needs, but Ghidra gives no error when the server stops answering.
COPY_STALL_SECONDS = 3600
MIN_HEAP_MB, MAX_HEAP_MB = local_batch.MIN_HEAP_MB, local_batch.MAX_HEAP_MB
# What SptCopyProgram.java can refuse, and what to tell the caller.
REFUSED = {
    "CERTIFICATE_NOT_TRUSTED": "the server's certificate is not trusted, or it is not for this host name; "
                               "check ca.crt and the host in server.json; a server before 12.0.3 that made its own certificate "
                               "names no host in it",
    "CONNECTION_FAILED": "no connection to the Ghidra Server; check its host, its ports, the network and "
                         "ca.crt; to see Ghidra's own message, use --resume with --backend-log",
    "LOGIN_REFUSED": "the Ghidra Server refused the username or password, or the password has expired",
    "NOT_A_PROGRAM": "the file at --path is not a program",
    "PATH_NOT_FOUND": "the repository has no file at --path",
    "REPOSITORY_NOT_FOUND": "the server has no such repository, or this account may not read it",
    "REVISION_NOT_FOUND": "the program has no such saved revision",
    "SERVER_NOT_FOUND": "the host name of the Ghidra Server cannot be resolved inside the container; run ghidra_login.py again",
    "SERVER_VERSION_UNSUPPORTED": "the Ghidra Server has a version that the Ghidra in this image cannot connect to; Ghidra 12.2 needs "
                                  "a server of 12.1 or newer; for an older one, put Ghidra 12.0.4 into the image with spt replace-ghidra",
}
LOG_EXISTS = "--backend-log already exists; use a new name"
LOG_UNWRITABLE = "--backend-log cannot be created"
STOP_GRACE_SECONDS = 300
MAX_CHECKPOINT_BYTES = 64 * 1024 * 1024


def span(seconds: int) -> str:
    """A time limit for a person: 90 seconds, 45 minutes, 6 hours or 14 days."""
    for size, name in ((DAY, "day"), (3600, "hour"), (60, "minute"), (1, "second")):
        if seconds % size == 0 and seconds >= size:
            return f"{seconds // size:,} {name}" + ("" if seconds == size else "s")
    return f"{seconds} seconds"


class ExportError(RuntimeError):
    """A fixed error code with a short message that never echoes program content."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def require(condition, code, message):
    if not condition:
        raise ExportError(code, message)


def arguments(commands) -> spt_settings.Section:
    """Add the command. Return its settings, which spt.toml can have too."""
    export = commands.add_parser(
        "export-verbose",
        help="experimental: verbose, resumable JSON Lines export of one local binary, or of one saved program of a Ghidra "
             "project or server",
    )
    export.add_argument("file", type=Path, nargs="?", help="local binary file to analyze and export")
    export.add_argument("--repository", help="instead of a file: export a saved program of this server repository")
    export.add_argument("--local-project", type=Path, metavar="DIR",
                        help="instead of a file: export a program of the Ghidra project in this folder as it was saved, with "
                             "its names, types and comments; the project is only read")
    export.add_argument("--path", help="the program's path in the repository, or in the local project if that has several")
    export.add_argument("--revision", type=int, help="with --repository: the saved revision to export (default: the newest, or with --resume the one that was begun)")
    export.add_argument("--output", type=Path,
                        help="new export directory, or an existing one with --resume (default: /artifacts/PROGRAM)")
    export.add_argument("--resume", action="store_true",
                        help="continue an interrupted export in --output from its last checkpoint")
    export.add_argument("--export-now", action="store_true",
                        help="with --resume, after Ctrl+C in the analysis: export what Ghidra had found by then, and do not go on with it")
    export.add_argument("--fill-gaps", action="store_true",
                        help="export only the items that a finished export in --output lists as failed or timed out, from its "
                             "saved analysis, and put them in; give more --function-timeout or --heap-mb, and no file")
    export.add_argument("--retry-slow", action="store_true",
                        help="at the end, try the items that ran out of time once more, with five times the time limit")
    export.add_argument("--no-sqlite", action="store_true",
                        help=f"leave out {SQLITE}, the experimental SQLite file with all of the export, which is written at the end")
    export.add_argument("--kinds", default="all",
                        help="comma list of functions, data-types, strings, globals, memory, or all (default)")
    export.add_argument("--function-timeout", "--function-seconds", dest="function_seconds", metavar="TIME",
                        type=spt_settings.exact_seconds, default=DEFAULT_FUNCTION_SECONDS,
                        help="time limit for one item, such as 90s or 1h, 1s to 1d (default 2m)")
    export.add_argument("--timeout", "--total-seconds", dest="total_seconds", metavar="TIME",
                        type=spt_settings.seconds, default=DEFAULT_TOTAL_SECONDS,
                        help="time limit for the export step of this run, such as 12h or 30d, 1m to 365d, "
                             "or 0 for no limit (default 0); --resume goes on after it")
    export.add_argument("--checkpoint-every", type=int, default=100,
                        help="write a checkpoint after this many items, 1-1000000 (default 100)")
    export.add_argument("--heartbeat-interval", "--heartbeat-seconds", dest="heartbeat_seconds", metavar="TIME",
                        type=spt_settings.seconds, default=30, help="heartbeat interval, 1s to 1h (default 30s)")
    export.add_argument("--part-mib", type=int, default=64,
                        help="start a new part file after this many MiB, 1-4096 (default 64)")
    export.add_argument("--analysis-timeout", "--analysis-seconds", dest="analysis_seconds", metavar="TIME",
                        type=spt_settings.seconds, default=DEFAULT_ANALYSIS_SECONDS,
                        help="time limit for Ghidra's analysis, such as 12h or 30d, 10s to 365d, or 0 for no "
                             "limit (default 0); at the limit the export goes on with what Ghidra has found")
    export.add_argument("--max-file-mib", type=int, default=0, help="maximum binary size in MiB, or 0 for no limit (default 0)")
    cores.add_option(export)
    export.add_argument("--heap-mb", type=int,
                        help=f"JVM max heap in MiB, {MIN_HEAP_MB}-{MAX_HEAP_MB} "
                             "(default half of the container's memory, "
                             f"{local_batch.LOW_HEAP_MB}-{local_batch.HIGH_HEAP_MB})")
    export.add_argument("--backend-log", type=Path,
                        help="with --repository: new private file for Ghidra's raw output during the copy")
    export.add_argument("--no-analysis", action="store_true", help="skip automatic analysis")
    export.add_argument("--scratch-dir", type=Path, help="folder for Ghidra's temporary files, which can take gigabytes (default: "
                        "/tmp, or a folder beside --output if /tmp is too small for the program)")
    export.add_argument("--stall-function", default=None,
                        help="testing only: hold this function until its time limit to check the timeout path")
    spt_settings.add_option(export)
    return spt_settings.Section("ghidra-export", export, (
        "analysis-timeout", "timeout", "function-timeout", "heap-mb", "cores", "max-file-mib", "checkpoint-every",
        "heartbeat-interval", "part-mib", "retry-slow", "no-sqlite"), {"heap-mb": "8192"})


def name_output(args):
    """Without --output, the export gets the name of its program in the folder for results."""
    if args.output is None:
        program = Path(args.file or args.path or args.local_project or "").name
        args.output = Path("/artifacts", program or "export")
        if program:
            say(f"The export is in {escape(str(args.output))}.")


def settings_folder(args) -> Path:
    """Where spt.toml is: next to the program, or for a program of a server or project next to the export."""
    name_output(args)
    return (args.file if args.file is not None else args.output).parent


def parse_kinds(text: str) -> tuple[str, ...]:
    names = [name.strip() for name in text.split(",")]
    require(names and all(names), "INVALID_ARGUMENTS", "--kinds must be a comma list without empty names")
    if names == ["all"]:
        return ORDER
    unknown = [name for name in names if name not in FILTERS]
    require(not unknown, "INVALID_ARGUMENTS", "--kinds accepts functions, data-types, strings, globals, memory or all")
    chosen = {kind for name in names for kind in FILTERS[name]}
    return tuple(kind for kind in ORDER if kind in chosen)


def check_options(args) -> tuple[str, ...]:
    ranges = [
        ("--function-timeout", args.function_seconds, 1, 86400),
        ("--checkpoint-every", args.checkpoint_every, 1, 1_000_000),
        ("--heartbeat-interval", args.heartbeat_seconds, 1, 3600),
        ("--part-mib", args.part_mib, 1, 4096),
        ("--max-file-mib", args.max_file_mib, 0, local_batch.MAX_FILE_MIB),
    ]
    for name, value, low, high in (("--timeout", args.total_seconds, 60, MAX_TOTAL_SECONDS),
                                   ("--analysis-timeout", args.analysis_seconds, 10, MAX_ANALYSIS_SECONDS)):
        require(value == 0 or low <= value <= high, "INVALID_ARGUMENTS",
                f"{name} must be 0 for no limit, or between {low} and {high}")
    if args.heap_mb is not None:
        ranges.append(("--heap-mb", args.heap_mb, MIN_HEAP_MB, MAX_HEAP_MB))
    for name, value, low, high in ranges:
        require(low <= value <= high, "INVALID_ARGUMENTS", f"{name} must be between {low} and {high}")
    require(args.resume or not args.export_now, "INVALID_ARGUMENTS", "--export-now needs --resume, after a stop in the analysis")
    stall = args.stall_function
    require(stall is None or (stall.strip() == stall and 0 < len(stall) <= 200 and stall.isprintable()),
            "INVALID_ARGUMENTS", "--stall-function must be a printable function name")
    return parse_kinds(args.kinds)


def server_selection(args) -> dict | None:
    """Return the repository, path and revision to export, or None for a local file or project."""
    if args.local_project is not None:
        require(args.file is None and args.repository is None and args.revision is None and args.backend_log is None,
                "INVALID_ARGUMENTS", "give --local-project only with --path, not with a file, --repository, --revision or --backend-log")
        require(not args.no_analysis, "INVALID_ARGUMENTS", "a saved program is never analyzed; leave out --no-analysis")
        require(args.path is None or routes.file_path(args.path), "INVALID_ARGUMENTS",
                "--path is not valid; it starts with /, such as /folder/program")
        return None
    chosen = {"repository": args.repository, "program_path": args.path, "revision": args.revision}
    if all(value is None for value in chosen.values()):
        require(args.file is not None, "INVALID_ARGUMENTS",
                "give a file, or --local-project, or --repository and --path")
        require(args.backend_log is None, "INVALID_ARGUMENTS", "--backend-log needs --repository")
        require(not (batch.is_packed(args.file) and args.no_analysis), "INVALID_ARGUMENTS",
                "a saved program is never analyzed; leave out --no-analysis")
        return None
    require(args.file is None and args.repository is not None and args.path is not None, "INVALID_ARGUMENTS",
            "give either a file, or --repository and --path together")
    require(not args.no_analysis, "INVALID_ARGUMENTS", "a saved program is never analyzed; leave out --no-analysis")
    require(routes.leaf(args.repository) and routes.file_path(args.path)
            and (args.revision is None or 1 <= args.revision < 2 ** 31), "INVALID_ARGUMENTS",
            "--repository, --path or --revision is not valid; browse shows the exact values")
    return chosen


def begun_revision(args) -> int | None:
    """The revision that a stopped export of a server program was started with."""
    if not args.resume or not any(args.output.iterdir()):
        return None
    return (load_checkpoint(args.output)["identity"]["program"].get("source") or {}).get("revision")


def newest_revision(args, settings, home: Path) -> int:
    """Ask the Ghidra Server for the newest saved revision of the program."""
    import asyncio

    from . import saved, service, transport

    async def ask() -> int:
        async with transport.connected(settings, home) as client:
            return await saved.Server(settings.id).find(client, {"repository": args.repository, "program_path": args.path})

    home.mkdir(mode=0o700)
    try:
        return asyncio.run(ask())
    except Exception as exc:
        code = service.error_code(exc)
        raise ExportError(code if code in REFUSED else "CONNECTION_FAILED", REFUSED.get(code, "the Ghidra Server did not say which revision "
                          f"of the program is the newest ({code}); check it, or name one with --revision")) from None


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

    A program of a server is known by its source, which names one saved revision, and one of a local project by that project.
    """
    saved = {key: program[key] for key in ("source", "project") if program.get(key)}
    return {
        "format": FORMAT,
        "program": saved or {"sha256": program["sha256"], "size": program["size"]},
        "kinds": list(kinds),
        "function_seconds": float(function_seconds),
        "analysis": "saved" if saved else "enabled" if analysis else "disabled",
        "analysis_seconds": None if saved else int(analysis_seconds),
        "reader": {"version": runtime.VERSION, "candidate": reader_candidate, "build_sha256": build_sha256},
        "ghidra": ghidra,
    }


def other_reader(kept: dict, made: dict) -> dict:
    """What the entry of a run says about its reader, if it is not the one that began the export."""
    return {} if made == kept["reader"] else {"reader": made}


def identity_sha256(value: dict) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _schema(path: Path) -> dict:
    return json.loads(path.read_bytes())


def _validator(path: Path, definition: str | None = None) -> Draft7Validator:
    schema = _schema(path)
    if definition is not None:
        schema = {"$ref": f"#/definitions/{definition}", "definitions": schema["definitions"]}
    return Draft7Validator(schema)


def now_text() -> str:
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
    try:
        with temporary.open("wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except OSError:  # Most often a full disk, where what is left would take room.
        with suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise


def load_checkpoint(output: Path, name: str = "checkpoint.json") -> dict:
    path = output / name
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


def _same_program(kept: dict, made: dict) -> bool:
    """Whether a run that starts again reads the program of the first run. A project is copied anew, so it can have changed. Its
    path does not count: nobody has looked for it yet, and it can have been the wrong one."""
    old, new = kept.get("project"), made.get("project")
    return old["name"] == new["name"] if old and new else kept == made


def prepare_resume(output: Path, expected: dict) -> dict:
    """Refuse a different program or analysis, then cut every part back to the checkpoint.

    The analysis can have taken days, so nothing that it does not depend on makes it useless. A run may have another time limit
    for each item, or another build of the reader. The identity stays the one of the first run, and `runs` has the others.
    """
    _recover_project(output)
    data = load_checkpoint(output)
    kept = data["identity"]
    require(data["identity_sha256"] == identity_sha256(kept), "INVALID_CHECKPOINT", "the checkpoint is damaged")
    if data["state"] == "analysis":
        # Nothing is kept from the first run, so every choice of this one counts.
        require(_same_program(kept["program"], expected["program"]), "CHECKPOINT_MISMATCH", "the checkpoint is for another program")
        data = {**data, "identity": expected}
    else:
        cut = data["analysis"] is not None and data["analysis"]["timed_out"]
        if cut and data["analysis"].get("cut_by") == "stop" and data["state"] == "analyzed":
            # This run goes on with the analysis, so it can have another limit.
            kept = {**kept, "analysis_seconds": expected["analysis_seconds"]}
            data = {**data, "identity": kept}
        others = [text for key, text in (("program", "program"), ("ghidra", "Ghidra version"), ("kinds", "--kinds"),
                                         ("analysis", "--no-analysis"), ("analysis_seconds", "--analysis-timeout"))
                  if kept[key] != expected[key] and (key != "analysis_seconds" or cut)]
        require(not others, "CHECKPOINT_MISMATCH", f"the export was started with another {', '.join(others)}. Resume it with the "
                                                   "same, or start a new export, which repeats the analysis")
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
        "updated": now_text(),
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
                  analysis: dict, sequence: int, resume: dict | None, step: Path, only=(), large=(), fingerprint: str = "", original: Path | None = None) -> dict:
    values = {
        "original": "" if original is None else str(original),
        "mode": "export",
        "output": str(output),
        "status": str(status),
        "step": str(step),
        "kinds": ",".join(kinds),
        "function_ms": max(1, int(round(args.function_seconds * 1000))),
        "deadline_ms": deadline_ms,
        "checkpoint_every": args.checkpoint_every,
        "heartbeat_ms": LOOK_SECONDS * 1000,
        "part_bytes": args.part_mib * 1024 * 1024,
        "stall_function": args.stall_function or "",
        "cores": args.plan.cores,
        "decompiler_mb": args.plan.beside_mb,
        "identity": canonical(expected).decode("ascii"),
        "identity_sha256": identity_sha256(expected),
        # Every run with its own options, this one last, so a test option used earlier stays visible.
        "runs": canonical(runs).decode("ascii"),
        "analysis": canonical(analysis).decode("ascii"),
        "analysis_timed_out": "true" if analysis["timed_out"] else "false",
        "sequence": sequence,
        "resume": "true" if resume is not None else "false",
        "only": len(only),
        "only.fingerprint": fingerprint,
    }
    for index, (kind, item) in enumerate(only):
        values[f"only.{index}"] = f"{kind}\t{item}"
    values["large"] = len(large)
    for index, item in enumerate(large):
        values[f"large.{index}"] = item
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
    except (OSError, ValueError, RecursionError):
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


def slow_text(item: dict) -> str:
    """What is done for an item that takes long, and when it ends."""
    if item["elapsed_ms"] >= item["limit_ms"]:
        return slow_work(item)
    return f"{slow_work(item)}{', ' * bool(way := steps.way(item))}{way}. SPT gives up at {clock(item['limit_ms'] / 1000)}"


def slow_work(item: dict) -> str:
    """The same without the kind of try."""
    name = shown(item["name"] or item["id"]) + (f" ({steps.size(item['bytes'])})" if item["bytes"] else "")
    return (f"{name} for {clock(item['elapsed_ms'] / 1000)}: "
            + ("Its time is over, and SPT ends the work on it" if item["elapsed_ms"] >= item["limit_ms"] else steps.work(item)))


def shown(name: str) -> str:
    """A name from the program, safe for a terminal."""
    name = name if len(name) <= 60 else name[:57] + "..."
    return escape(name).replace("\n", " ").replace("\t", " ")


def shown_text(text: str) -> str:
    """A whole message, safe for a terminal."""
    return escape(text).replace("\n", " ").replace("\t", " ")


def screen(args):
    """What shows the progress of this command to the person who waits, or None if a program may read stderr."""
    if not sys.stderr.isatty():
        return None
    from . import screen as screens  # It uses this module, so it can only be imported here.

    if screens.wanted():
        global SCREEN
        # main() has to find it when a stop comes during start().
        SCREEN = found = screens.GhidraScreen(args)
        found.start(screens.host_path(args.file.absolute()) if args.file else "")
        return found
    return Screen(args) if args.task == "export-verbose" else BatchScreen(args)


NO_LIMIT = "There is no time limit."


class Screen:
    """The same in plain lines, for a terminal that can't draw: one for each phase, then one now and then."""

    # The longest time between two looks at the progress.
    SECONDS = 5

    @staticmethod
    def add(text: str) -> None:
        """What else to know about the run, before its first step."""
        say(text)

    known = False

    def facts(self, told: dict | None) -> None:
        """What the program file says about itself, and who exports it. None: it is a saved program, and Ghidra has to open it first."""
        if told:
            say(f"Program: {facts.about(told)}" + (f" ({steps.size(told['size'])})." if told["size"] else "."))
            for name, text, more, _ in facts.lines(told):
                say(f"{name}: {shown_text(text)}" + (f" ({shown_text(more)})" if more else "") + ".")
        if not self.known:
            say(f"{exported_by()} exports it.")
        self.known = True

    def __init__(self, args):
        what = shown(args.path or (args.file.name if args.file else "the program"))
        self.starts = {
            "copy": f"Copying {what} out of the project, which stays as it is." if args.local_project else
                    f"Unpacking {what}. It is exported as it was saved." if args.file else
                    f"Copying {what} from the Ghidra Server.",
            "analysis": f"Ghidra reads {what}." if args.no_analysis else
                        f"Ghidra analyzes {what} with up to {args.heap_mb or local_batch.default_heap_mb()} MiB of "
                        "memory (--heap-mb). A large program can take hours or days. Ctrl+C saves what "
                        "is done, and the same command with --resume goes on with it. " + (
                            f"After {span(args.analysis_seconds)} (--analysis-timeout) the export goes on with "
                            "what Ghidra has found by then." if args.analysis_seconds else NO_LIMIT),
            "export": "Exporting. You can stop with Ctrl+C and go on later with the same command and --resume. "
                      + (f"After {span(args.total_seconds)} (--timeout) it stops in the same way." if args.total_seconds
                         else NO_LIMIT),
            "checking": "Checking the saved files for damage.",
        }
        self.phase, self.began, self.next = None, 0.0, 0.0
        self.waits = False

    def fill(self, what: str) -> None:
        """Say what a run with --fill-gaps exports."""
        self.starts["export"] = f"Exporting {what} You can stop with Ctrl+C and go on later with the same command."

    def retry(self, count: int, seconds: float) -> None:
        """Say what --retry-slow does at the end."""
        self.starts["export"] = (f"The export is complete. {count:,} item{' that' if count == 1 else 's that'} ran out of time get"
                                 f"{'s' if count == 1 else ''} another try, for up to {span(int(seconds))} each (--retry-slow). You can "
                                 "stop with Ctrl+C. The export stays complete.")

    def retry_failed(self) -> None:
        """The end says why."""

    def show(self, beat: dict) -> None:
        phase, elapsed = beat["phase"], beat["elapsed_seconds"]
        if phase not in self.starts:
            return
        if phase != self.phase:
            self.phase, self.began, self.next = phase, elapsed, elapsed + self.SECONDS
            part, parts = beat["step"]["part"], beat["step"]["parts"]
            say((f"Part {part} of {parts}. " if parts > 1 else "") + self.starts[phase])
            self.waits = False
        elif elapsed >= self.next or (beat["step"]["name"] == "room") != self.waits:
            self.waits = beat["step"]["name"] == "room"
            # More often at first, when it can look as if nothing happens.
            waited = elapsed - self.began
            self.next = elapsed + (self.SECONDS if waited < 60 else 30 if waited < 3600 else 300)
            say(f"  {clock(elapsed)}  {beat['step']['text']}")


class BatchScreen(Screen):
    """The same for analyze and run-script, which have one part."""

    def __init__(self, args):
        what = shown(args.file.name)
        work = "analyzes it" if args.task == "analyze" else f"analyzes it and runs {shown(args.post_script)}"
        limit = f"After {span(args.timeout_seconds)} (--timeout) Ghidra stops the analysis and keeps what it has." \
            if args.timeout_seconds else NO_LIMIT
        self.starts = {"analysis": f"Ghidra reads {what}." if args.no_analysis else
                       f"Ghidra reads {what} and {work}, with up to {args.heap_mb or local_batch.default_heap_mb()} MiB of memory "
                       f"(--heap-mb). A large program can take hours or days. {limit} "
                       f"To stop, press Ctrl+C. That loses the work."}
        self.phase, self.began, self.next = None, 0.0, 0.0
        self.waits = False


FAILED = "the export failed; check the output directory and scratch space"
# Set while stderr is a terminal. None: a program may read stderr, so the progress goes there as JSON lines.
SCREEN = None

PARTS = {"copy": 1, "analysis": 1, "export": 2, "checking": 3}
FIRST = {"copy": "connect", "analysis": "import", "export": "open", "checking": "check"}
# What a step counts, if not functions.
UNITS = {"take": "MiB", "copy": "blocks", "sqlite": "records"}
# How often the export looks for what is done for slow functions.
LOOK_SECONDS = 1
# How long a count of Ghidra's analysis can stand still before it is left out.
COUNT_SECONDS = 30
# A second signal this soon after the first one is taken for the same.
SECOND_STOP_SECONDS = 2


def _count(value) -> int | None:
    return value if type(value) is int and value >= 0 else None


# In the folder of a run that fills gaps: what the program says about itself.
FACTS = "facts.json"


class Watch:
    """Knows how far this run is, and tells it: in heartbeat.json for programs, and in lines for a person."""

    JUDGE_SECONDS = 3

    def __init__(self, output: Path | None, *, run_started: str = "", started: float = 0.0, limits: dict | None = None,
                 parts: int = 3):
        # Without an output directory there is no heartbeat.json.
        self.output, self.run_started, self.started, self.parts = output, run_started, started, parts
        # Where the script writes its counts.
        self.counts = output
        # How many seconds of --timeout are used.
        self.exported = 0.0
        # The handlers for a stop that hold() has put aside, and whether a stop came at a moment that could not end the run.
        self.held, self.stopped = None, False
        # Whether the export is complete and --retry-slow has something to try after that.
        self.pending = False
        # An earlier analysis to compare with, from earlier.find().
        self.before = None
        # Whether a person has stopped the analysis, which then saves what it has.
        self.stopping, self.stopped_at = False, 0.0
        # Whether this is that other try.
        self.again = False
        # The time limit of each phase that has one.
        self.limits = {phase: seconds or None for phase, seconds in (limits or {}).items()}
        # Where the script of the launch at hand says which step it is at.
        self.live: Path | None = None
        self.phase, self.phase_began, self.step, self.step_began = None, 0.0, None, 0.0
        # How far each part with functions is judged, and what was found.
        self.judged: dict[Path, int] = {}
        self.doubts = {"unusable": 0, "partial": 0}
        # When a count last changed, to notice a copy that stands still.
        self.moved, self.last = started, None
        # Where the script puts the file that a saved program came from, and what that file says about itself.
        self.original: Path | None = None
        self.facts: dict | None = None
        # The slow items that heartbeat.json tells of, and what is done for each.
        self.slow = []
        self.finished = False

    def retry(self, limit: int) -> None:
        """The run goes on with --retry-slow, which has two parts more."""
        self.again = True
        self.parts += 2
        self.limits["export"] = limit or None
        self.judged, self.doubts = {}, dict.fromkeys(self.doubts, 0)

    def hold(self, before=None) -> None:
        """Only note a stop from here on, until release() brings back `before` or what is there now. What runs then takes a
        moment, or looks at `stopped`."""
        def note(_signum, _frame):
            self.stopped = True

        if self.held is None:
            self.held = before or (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT))
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, note)

    def release(self) -> None:
        if self.held is not None:
            signal.signal(signal.SIGTERM, self.held[0])
            signal.signal(signal.SIGINT, self.held[1])
            self.held = None

    def take_noted_stop(self) -> None:
        """Release, and make a stop that was only noted one of the analysis, which ends the run at the next good place."""
        self.release()
        if self.stopped:
            self.stopping, self.stopped = True, False

    def launch(self, live: Path) -> None:
        self.live = live
        self.moved, self.last = time.monotonic(), None

    def beat(self, phase: str, *, progress=None, step: dict | None = None, result: dict | None = None,
             error: ExportError | None = None) -> dict:
        """Write one heartbeat. `progress` and `step` replace what the script says. The last one of a run has its `result` or `error`."""
        if progress is None and self.output is not None and phase not in ("analysis", "copy"):
            progress = _read_json(self.counts / ".progress.json")
            if isinstance(progress, dict):
                # Not only at the end: that can be days away.
                progress = {**progress, "untrusted_c": self.judge()}
        self.know()
        beat, told = self._make(phase, progress, step, result, error)
        self._keep(told)
        if SCREEN is not None:
            with suppress(AttributeError, KeyError, TypeError, ValueError):
                SCREEN.show(beat)
        else:
            with suppress(OSError):
                os.write(2, told)
        self.finished = phase == "finished"
        return beat

    def know(self) -> None:
        """Read what the file says about itself, once the script has put it there."""
        if self.original is None or not self.original.exists():
            return
        told, self.original = self.original, None
        # Empty: Ghidra has not kept the file, or there is no room for it.
        with suppress(OSError):
            self.facts = facts.read(told) if told.stat().st_size else None
        with suppress(OSError):
            told.unlink()
        if self.facts is not None and self.output is not None and self.counts != self.output:
            # A fill. The next one doesn't start Ghidra again if this one is stopped with all records made.
            with suppress(OSError):
                (self.counts / FACTS).write_bytes(canonical(self.facts) + b"\n")
        if SCREEN is not None:
            SCREEN.facts(self.facts)

    def look(self, phase: str) -> None:
        """Between two heartbeats: write the file again if other items are slow now, or if something else is done for one."""
        self.know()
        progress = _read_json(self.counts / ".progress.json") if self.output is not None else None
        if isinstance(progress, dict) and self._slow(progress) != self.slow:
            _, told = self._make(phase, {**progress, "untrusted_c": dict(self.doubts)}, None, None, None)
            self._keep(told)

    @staticmethod
    def _slow(progress) -> list:
        slow = progress.get("slow") if isinstance(progress, dict) else None
        return [(item.get("id"), item.get("doing"), item.get("tries")) for item in slow if isinstance(item, dict)] if isinstance(slow, list) else []

    def _make(self, phase: str, progress, step: dict | None, result: dict | None, error: ExportError | None) -> tuple[dict, bytes]:
        self.slow = self._slow(progress)
        beat = {
            "phase": phase,
            "updated": now_text(),
            "run_started": self.run_started,
            "elapsed_seconds": int(time.monotonic() - self.started),
            "progress": progress,
            "step": None,
            "facts": self.facts,
        }
        # Another program may have written these files. What they say must not end the export.
        with suppress(Exception):
            beat["step"] = self._step(phase, progress, step)
        told = b""
        for part in (beat, {**beat, "progress": None, "step": None}):
            with suppress(Exception):
                told = canonical(job_answers.heartbeat(part, result=result, error=error)) + b"\n"
                break
        return beat, told

    def _keep(self, told: bytes) -> None:
        # A full disk, or a reader of stderr that has gone, must not end a run of days either.
        with suppress(OSError):
            if self.output is not None and told:
                _replace(self.output / "heartbeat.json", told)

    def judge(self) -> dict:
        """Count the functions so far whose C can't be trusted. A look takes a few seconds at most, and the next one goes on."""
        ends = time.monotonic() + self.JUDGE_SECONDS
        with suppress(Exception):  # Only a number for people. It must not end an export of days.
            for path in sorted((self.counts / "records").glob("function-*.jsonl")):
                with path.open("rb") as stream:
                    stream.seek(self.judged.get(path, 0))
                    while time.monotonic() < ends and (line := stream.readline()).endswith(b"\n"):
                        self.judged[path] = self.judged.get(path, 0) + len(line)
                        if found := untrusted(json.loads(line)):
                            self.doubts[found["grade"]] = self.doubts.get(found["grade"], 0) + 1
        return dict(self.doubts)

    def tell(self, phase: str, step: dict) -> None:
        """Say what goes on before the export directory exists, or before this run may write to it."""
        self.output, output = None, self.output
        self.beat(phase, step=step)
        self.output = output

    def _step(self, phase: str, progress, given: dict | None) -> dict | None:
        """What the run does now, in the same form for every phase."""
        if phase not in PARTS:
            return None
        now = time.monotonic()
        seen = given or self._read(phase, progress)
        name = seen["step"]
        detail, done, total = seen.get("detail"), _count(seen.get("done")), _count(seen.get("total"))
        if done is None or total is None or done > total:
            done = total = None
        if phase != self.phase:
            self.phase, self.phase_began = phase, now
        if (phase, name, detail) != self.step:
            self.step, self.step_began = (phase, name, detail), now
        if (name, detail, done) != self.last:
            self.last, self.moved = (name, detail, done), now
        if name == "analyze" and now - self.moved >= COUNT_SECONDS:
            # Some steps go on after their count has reached its end. A percentage that stands still would mislead.
            done = total = None
        percent = 100 * done // total if total else None
        functions = _count(seen.get("functions"))
        seconds = int(now - self.step_began)
        return {
            # A run with --fill-gaps has no analysis, so its first part is the export. --retry-slow comes after all others.
            "part": max(1, PARTS[phase] - 3 + self.parts), "parts": self.parts, "name": name, "detail": detail,
            "done": done, "total": total, "percent": percent, "functions_found": functions,
            "step_seconds": seconds, "part_seconds": int(now - self.phase_began),
            "part_limit_seconds": self.limits.get(phase),
            "text": self._text(seen, name, detail, done, total, percent, functions, seconds, progress), "stopping": self.stopping,
            **({"analysis": whole} if (whole := self._whole(name, detail, seen, now)) else {}),
            **{key: seen[key] for key in ("saved", "slow") if name == "records" and key in seen},
        }

    def _whole(self, name: str, active, seen: dict, now: float) -> dict | None:
        """What is known of the whole analysis. Ghidra adds steps on the way, so there is no share of the whole."""
        if name != "analyze":
            return None
        ran, waits = earlier.steps(seen.get("ran_ms")), seen.get("waiting")
        waits = sorted({text for text in waits if isinstance(text, str)}) if isinstance(waits, list) else []
        if not ran and not waits:
            return None
        elapsed = now - self.phase_began
        busy = {key: value for key, value in ran.items() if value >= 1000}
        if active and (at := int((now - self.step_began) * 1000)) > busy.get(active, 0):
            busy[active] = at       # Ghidra counts a step only when it has ended.
        slowest = sorted(busy.items(), key=lambda item: -item[1])[:3]
        estimate = None
        if self.before:
            rest = earlier.left(self.before, elapsed, ran, waits, active)
            estimate = {"seconds_left": rest, **{key: self.before[key] for key in ("export", "program", "same_name", "seconds")}}
        return {"steps_ran": len([key for key in ran if key not in waits and key != active]), "steps_waiting": len(waits),
                "slowest": [{"name": key, "seconds": value // 1000} for key, value in slowest], "estimate": estimate}

    def _read(self, phase: str, progress) -> dict:
        if phase == "export" and isinstance(progress, dict):
            kind = progress["kind"]
            if kind is None:
                # Before the first item too, while the decompiler starts.
                return {"step": "close" if progress["done"] == progress["totals"] else "records"}
            saved = progress["done"].get(kind, 0)
            # Slow items don't hold up the count. What is done after one of them waits for it, because the records have an order.
            ready = (progress.get("finished") or {}).get(kind, saved)
            slow = [{**item, "text": slow_text(item)} for item in progress.get("slow") or ()]
            return {"step": "records", "detail": kind, "done": ready, "total": progress["totals"][kind], "saved": saved, "slow": slow}
        live = _read_json(self.live) if self.live else None
        if not isinstance(live, dict) or live.get("step") not in steps.names():
            return {"step": FIRST[phase]}
        detail = live.get("task") or live.get("kind")
        return {**live, "detail": detail if isinstance(detail, str) else None}

    @staticmethod
    def _text(seen, name, detail, done, total, percent, functions, seconds, progress) -> str:
        share = "" if percent is None else f" ({percent}%)"
        if name == "records" and detail:
            row = steps.STEPS[steps.key(name, detail)].text
            parts = [f"{row}: {done:,} of {total:,} " + ("done" if detail == "function" else NAMES.get(detail, detail)) + share]
            if seen["saved"] < done and detail == "function":
                parts.append(f"{seen['saved']:,} saved")
            for key, word in (("timed_out_this_run", "timed out"), ("errors_this_run", "failed")):
                if progress.get(key):
                    parts.append(f"{progress[key]:,} {word} in this run")
            if unusable := (progress.get("untrusted_c") or {}).get("unusable"):
                parts.append(f"{unusable:,} without usable C")
            if seen["slow"]:
                more = len(seen["slow"]) - 1
                parts.append(seen["slow"][0]["text"] + (f". {more} more take{'s' if more == 1 else ''} long" if more else ""))
            return ", ".join(parts)
        if name == "room" and detail:
            return (f"the disk with the Ghidra project is too full to save the analysis: that needs {shown(detail)}. "
                    "Make room, and it goes on by itself")
        if name == "analyze" and detail:
            # Ghidra decides on the way which steps follow, so there is no percentage of the whole analysis.
            parts = [f"analysis step {steps.analysis(shown(detail))}{share}"]
            if seconds >= 60:
                parts.append(f"for {clock(seconds)}")
            if functions:
                parts.append(f"{functions:,} functions found so far")
            return ", ".join(parts)
        if name == "sqlite" and detail:
            return f"{steps.STEPS[name].text}: {detail}" + (f", {done:,} of {total:,}{share}" if total else f", for {clock(seconds)}" if seconds >= 60 else "")
        text = steps.STEPS[name].text + (f": {NAMES.get(detail, detail)}" if name == "list" and detail else "")
        if name == "check" and total:
            return f"{done:,} of {total:,} records{share}"
        if total and name != "list":
            return f"{text}: {done:,} of {total:,} {UNITS.get(name, 'functions')}{share}"
        return text + (f", for {clock(seconds)}" if seconds >= 60 else "")


def beat_seconds(args) -> int:
    return args.heartbeat_seconds if SCREEN is None else min(args.heartbeat_seconds, SCREEN.SECONDS)


def exported_by() -> str:
    """The programs that make this export, by their versions."""
    return f"SPT {runtime.spt_version()} with Ghidra {_ghidra_version()}"


def debug_info_note(manifest: dict) -> tuple[str, bool]:
    """Whether Ghidra took anything from the debug info of the program, and whether to warn. Empty where there is none."""
    debug = ((manifest.get("program") or {}).get("facts") or {}).get("debug_info") or {}
    if not debug.get("in_file") or debug.get("used") is None or manifest["identity"]["analysis"] == "disabled":
        return "", False
    if debug["used"]:
        return "Ghidra used the debug info of the program.", False
    return ("The program has debug info, but Ghidra took nothing from it, so names and types are its guesses. "
            + ("Most of it is in other files (split DWARF), which Ghidra doesn't read." if debug["elsewhere"] else
               "logs/analyzeHeadless.log can say why.")), True


def repair_notes(manifest: dict) -> list[str]:
    """What a person must know about the step that adds what the analysis left out."""
    repair, lines = (manifest.get("analysis") or {}).get("repair") or {"state": "done"}, []
    if repair["state"] != "done" or repair.get("not_looked_at"):
        lines.append("Not every switch that the analysis did not follow was read, so functions can end at one: "
                     + {"failed": "that step failed", "timed_out": "that step ran out of time",
                        "done": f"{repair.get('not_looked_at', 0):,} got no answer, or none in time. Only a new export asks "
                                "again, best with more --function-timeout, and more or no --analysis-timeout and --timeout"}[repair["state"]] + ".")
    if repair["state"] != "done" or repair.get("changes", "analyzed") != "analyzed":
        lines.append("What the export added after Ghidra's analysis was not analyzed to the end, so strings and calls can be "
                     "missing in the functions with the tags found-by-reader and switch-repaired.")
    return lines


def unusable(result: dict) -> int:
    """How many functions have C that can't be used. The check also sees C that is cut where the record shows nothing."""
    return max(result["unusable_c"], (result["check"]["functions"] or {}).get(trust.UNUSABLE, 0))


def counted(result: dict) -> bool:
    """Whether the check has all that the records show, and more. Then its numbers stand alone, because they can differ."""
    return result["check"]["state"] == "done" and (result["check"]["functions"] or {}).get(trust.UNUSABLE, -1) >= result["unusable_c"]


UNCHECKED = "Nobody knows yet how much of the program is really in this export{}. Run check-export on it."


def last_headline(output: Path) -> str:
    """What the last check of this export said. A run that was killed in its check, and an older version, left none."""
    report = _read_json(output / REPORT)
    said = report.get("headline") if isinstance(report, dict) else None
    # Anybody can have written that file, and this goes to a terminal.
    return shown_text(said)[:500] if isinstance(said, str) else UNCHECKED.format("")


def why_kept(result: dict) -> str | None:
    """Why the analyzed program is still in the export, when no command can fill gaps from it."""
    from . import gaps  # It uses this module.

    output = Path(result["output"])
    if result["fill_gaps"] or not (output / PROJECT).exists():
        return None
    if unusable(result):
        return ("The analyzed program stays in project/, so that you can look at these functions in Ghidra: "
                "open project/spt-verbose.gpr. No other try is known to help. Delete that folder if you don't need it.")
    if gaps.listed(json.loads((output / "manifest.json").read_bytes())):
        return ("Another try would not help: what is missing failed again with raised limits, or has had the most time and "
                "memory there is. The analyzed program is still in project/. Delete that folder if you don't need it.")
    if result["check"]["state"] == "done":
        return "The analyzed program is still in project/. It is not needed any more, so delete that folder."
    return ("The analyzed program stays in project/, in case the check finds functions to look at in Ghidra. "
            "Delete that folder if you don't need it.")


def worst(check: dict) -> list[str]:
    """The functions that lost the most code, by what the check found, each in a line for a person."""
    from . import check_page  # It draws screens, which a program that reads JSON never needs.

    return [f"{shown(item['name'])}: {shown_text(check_page.why(item))}." for item in check["worst"]]


def summary(result: dict) -> str:
    """The end of an export for a person. manifest.json has all of it and more."""
    output = Path(result["output"])
    manifest = json.loads((output / "manifest.json").read_bytes())
    source = manifest["source"]
    # The last heartbeat may be missing or old, because the export goes on without it.
    last = _read_json(output / "heartbeat.json")
    last = last.get("data") if isinstance(last, dict) else None
    took = clock(last["elapsed_seconds"]) if last and last["phase"] == "finished" else None
    lines = [f"Exported {shown(manifest['program']['file_name'])}" + (f", revision {source['revision']}" if source else "")
             + (f". This run took {took}." if took else "."), ""]
    rows = [("", "Records", "Timed out", "Failed")]
    rows += [(NAMES[kind].capitalize(), *(f"{count[key]:,}" for key in ("total", "timed_out", "error")))
             for kind in reversed(ORDER) if (count := result["counts"].get(kind))]
    rows += [(NAMES[part["kind"]].capitalize(), f"{part['records']:,}", "", "") for part in manifest["derived"]]
    widths = [max(len(row[at]) for row in rows) for at in range(4)]
    for at, row in enumerate(rows):
        lines.append("  ".join([row[0].ljust(widths[0]), *(cell.rjust(width) for cell, width in zip(row[1:], widths[1:]))]).rstrip())
        if at == 0:
            lines.append("  ".join("-" * width for width in widths))
    lines += ["", result["check"]["headline"]]
    lines += [f"  {item['text']}" for item in result["check"]["findings"]]
    checked = counted(result)
    if result["check"]["state"] == "done":
        if names := worst(result["check"]):
            lines += ["The worst functions:", *(f"  {text}" for text in names)]
        lines.append((f"{REPORT} has the whole answer, and check-export" if result["check"]["report"] else "check-export")
                     + " shows it function by function.")
    lines.append("")
    for key, text in (("timeouts", "Ran out of time"), ("errors", "Failed")):
        if names := [shown(item["name"] or item["id"]) for item in manifest[key][:5]]:
            more = len(manifest[key]) - len(names)
            lines.append(f"{text}: {', '.join(names)}" + (f" and {more:,} more." if more else "."))
    if again := manifest["runs"][-1].get("gaps"):
        late = f". Out of time: {again['timed_out']:,}" if again["timed_out"] else ""
        late += f". Out of memory: {again['out_of_memory']:,}" if again["out_of_memory"] else ""
        lines.append(f"Exported again: {again['items']:,}. Better now: {again['filled']:,}{late}.")
    if result["retry_error"]:
        lines.append(f"The other try of --retry-slow did not end: {shown_text(result['retry_error']['message'])}.")
    if result["decompile_errors"]:
        lines.append(f"Functions without decompiled C: {result['decompile_errors']:,}. Their instructions are in the export.")
    # Ghidra calls these a success, so nothing else tells about them.
    if result["unusable_c"] and not checked:
        names = [item for item in manifest["untrusted_c"] if item["grade"] == trust.UNUSABLE]
        lines.append(f"Functions whose C can't be used: {result['unusable_c']:,}. Ghidra gave C for them that is blank or leaves "
                     "out most of the code. Their instructions are in the export.")
        lines += [f"  {shown(item['name'])}: {'; '.join(trust.REASONS.get(reason, reason) for reason in item['reasons'])}."
                  for item in names[:5]]
        if len(names) > 5:
            lines.append(f"  And {len(names) - 5:,} more.")
    if result["partial_c"] and not checked:
        lines.append(f"Functions whose C leaves something out or can be wrong in places: {result['partial_c']:,}.")
    if result["unchecked_c"]:
        lines.append(f"Functions whose C could not be checked: {result['unchecked_c']:,}. The check itself failed for them.")
    if not checked and (result["unusable_c"] or result["partial_c"]) or result["unchecked_c"]:
        lines.append("untrusted_c in manifest.json lists all of them with the reasons.")
    if result["analysis_timed_out"]:
        if manifest["analysis"].get("cut_by") == "memory":
            lines.append("Ghidra's analysis was cut because Java had almost no memory left, so functions and types can be "
                         "missing. For all of it, start a new export with a higher --heap-mb, on a machine that has it.")
        elif manifest["analysis"].get("cut_by") == "stop":
            lines.append("Ghidra's analysis was stopped before its end, and exported as it was (--export-now), so functions and types "
                         "can be missing. For all of it, start a new export.")
        else:
            limit = manifest["identity"]["analysis_seconds"]
            lines.append(f"Ghidra's analysis was cut after {span(limit)}, so functions and types can be missing. "
                         "For all of it, start a new export with a higher --analysis-timeout.")
    lines += filter(None, [debug_info_note(manifest)[0], *repair_notes(manifest)])
    for failed in manifest["derived_errors"]:
        lines.append(f"Missing: {NAMES.get(failed['kind'], 'the functions that Ghidra leaves out')}, because that step failed.")
    from . import gaps  # It uses this module.

    if result["fill_gaps"]:
        command, note = gaps.command(output, result["fill_gaps"])
        lines += ["", "To export only what is missing again, with more time or memory, and put it into this export:", "",
                  *("  " + escape(line) for line in command), "", note,
                  "For this the analyzed program stays in project/. Delete that folder if you don't want it.", ""]
    elif why := why_kept(result):
        lines.append(why)
    if note := sqlite_note(result):
        lines.append(note)
    lines.append(f"The export is in {escape(str(output))}. Its manifest.json has these numbers, every item that failed and the checksums.")
    return "\n".join(lines)


def _write_rows(output: Path, module, kind: str, rows: list) -> dict:
    """Write rows that follow from the records, and describe the file."""
    encoded = b"".join(canonical(row) + b"\n" for row in rows)
    path = output / module.PATH
    path.parent.mkdir(mode=0o700, exist_ok=True)
    _replace(path, encoded)
    return {"path": module.PATH, "kind": kind, "format": module.FORMAT,
            "records": len(rows), "bytes": len(encoded), "sha256": hashlib.sha256(encoded).hexdigest()}


# What finalize() needs of a record after its check, besides what every record has.
_JOINED = {"function": ("memory", "thunk_final_target", "callers")}
CHUNK_BYTES = 1 << 20


def _start_helper(parent: int) -> None:
    # Ctrl+C reaches every process of the terminal. The export itself ends its helpers, with SIGTERM.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    # Without the export nobody ends them, and they would hold its lock. 1 is PR_SET_PDEATHSIG.
    with suppress(OSError, AttributeError):
        ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0)
    if os.getppid() != parent:
        os._exit(1)


def _helpers(width: int, size: int):
    """Processes that check records, or None where the export does it alone."""
    # Starting them for a small export would take longer than its check.
    if width == 1 or size <= 8 * CHUNK_BYTES:
        return None
    try:
        return ProcessPoolExecutor(width, mp_context=multiprocessing.get_context("fork"),
                                   initializer=_start_helper, initargs=(os.getpid(),))
    except (ImportError, NotImplementedError, OSError):
        # They need /dev/shm, which a container can lack.
        return None


def untrusted(record: dict) -> dict | None:
    """What is wrong with the C of a function record, or None if nothing is. Ghidra itself reports no error for it."""
    if record["status"] != "complete" or record["is_external"] or record["decompiled"]["c"] is None:
        return None
    try:
        found = trust.check(record)
    except Exception as failed:  # An export of days must not end on this. Say that nobody looked.
        return {"grade": "unknown", "reasons": [type(failed).__name__], "lost": None}
    grade, reasons, lost = found or (trust.GOOD, (), 0.0)
    missing = {key: record["decompiled"][key] for key in ("limit_seconds", "out_of_memory") if key in record["decompiled"]}
    if grade == trust.GOOD:
        return None
    # Text without a single word is no more use than C with an empty body.
    return {"grade": trust.UNUSABLE if grade == trust.NONE else grade, "reasons": list(reasons), "lost": lost, **missing}


def failed_check(validator, record) -> dict | None:
    """What to write in place of a record that does not match the schema, or None if nobody can tell which item it is."""
    if not (isinstance(record, dict) and record.get("format") == FORMAT and record.get("kind") in ORDER
            and all(isinstance(record.get(key), str) for key in ("id", "name"))):
        return None
    problem = best_match(validator.iter_errors(record))
    place = "/".join(str(step) for step in problem.absolute_path)
    made = {**{key: record[key] for key in ("format", "kind", "id", "name")}, "status": "error", "stage": "check",
            "error": {"type": "InvalidRecord", "message": f"{place or 'record'}: {problem.message}"[:500]}}
    return made if validator.is_valid(made) else None


def _check_lines(kind: str, lines: list[bytes]) -> tuple[list[dict], str | None]:
    """The records of these lines, cut down to what finalize() needs, and what is wrong with the one after them, if any.

    A record that does not match the schema costs only itself: an error takes its place."""
    validator, good = _validator(RECORD_SCHEMA), []
    for line in lines:
        if not line.endswith(b"\n"):
            return good, "a part ends inside a record"
        try:
            record = json.loads(line)
        except ValueError:
            return good, "a record is not valid JSON"
        made = None
        if not validator.is_valid(record):
            record = made = failed_check(validator, record)
            if made is None:
                return good, "schema"
        if record["kind"] != kind:
            return good, "a record is in the wrong part"
        if kind == "function":
            undecompiled = (record["status"] == "complete" and not record["is_external"] and record["decompiled"]["c"] is None)
            kept = {key: record[key] for key in ("kind", "id", "name", "status", "stage", "limit_seconds", "error", *_JOINED[kind])
                    if key in record}
            if undecompiled:
                kept["undecompiled"] = {key: record["decompiled"][key]
                                        for key in ("error", "tried", "limit_seconds", "out_of_memory") if key in record["decompiled"]}
            elif found := untrusted(record):
                kept["untrusted"] = found
            kept["callers"] = bool(record.get("callers"))
            record = kept
        good.append({**record, "in_its_place": made} if made else record)
    return good, None


def _chunks(path: Path, checksum):
    """The lines of a part, about a mebibyte at a time."""
    with path.open("rb") as stream:
        while lines := stream.readlines(CHUNK_BYTES):
            for line in lines:
                checksum.update(line)
            yield lines


def _checked(pool, width: int, kind: str, chunks):
    """What _check_lines says of each chunk, in order. With a pool, several are checked at a time, and few are in memory."""
    if pool is None:
        for lines in chunks:
            yield _check_lines(kind, lines)
        return
    waiting = deque()
    for lines in chunks:
        waiting.append(pool.submit(_check_lines, kind, lines))
        if len(waiting) >= 2 * width:
            yield waiting.popleft().result()
    while waiting:
        yield waiting.popleft().result()


def _invalid_log(output: Path):
    """logs/invalid-records.jsonl of this export, and not what a link there names."""
    folder, message = output / "logs", "logs/invalid-records.jsonl is not an ordinary file"
    folder.mkdir(mode=0o700, exist_ok=True)
    require(not folder.is_symlink(), "INVALID_CHECKPOINT", message)
    try:
        log = open(os.open(folder / "invalid-records.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
                           | os.O_NONBLOCK, 0o600), "ab")
    except OSError as failed:
        raise ExportError("INVALID_CHECKPOINT", message) if failed.errno in (errno.ELOOP, errno.ENXIO) else failed from None
    info = os.fstat(log.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        log.close()
        raise ExportError("INVALID_CHECKPOINT", message)
    return log


def _replace_records(output: Path, part: dict, records: dict[int, dict], parts: list[dict]) -> dict:
    """Write a new part with these records in the place of others, by number. The others go to logs/invalid-records.jsonl."""
    numbers = [int(other["path"][-11:-6]) for other in parts if other["kind"] == part["kind"]]
    path = f"records/{part['kind']}-{max(numbers) + 1:05d}.jsonl"
    checksum, size = hashlib.sha256(), 0
    # Left by a run that was stopped here. Never write into a file that is there: it can have a second name elsewhere.
    (output / path).unlink(missing_ok=True)
    with (output / part["path"]).open("rb") as stream, (output / path).open("xb") as made, _invalid_log(output) as log:
        for number, line in enumerate(stream, 1):
            if number in records:
                log.write(line)
                line = canonical(records[number]) + b"\n"
            checksum.update(line)
            size += len(line)
            made.write(line)
        for file in (log, made):
            file.flush()
            os.fsync(file.fileno())
    return {**part, "path": path, "bytes": size, "sha256": checksum.hexdigest()}


def remove_strays(output: Path) -> None:
    """Delete the parts that the checkpoint of a finished export does not list."""
    listed = {part["path"] for part in load_checkpoint(output)["parts"]}
    for path in (output / "records").iterdir():
        if PART.fullmatch(name := "records/" + path.name) and name not in listed:
            path.unlink()


def finalize(output: Path, *, expected: dict, options: dict, program: dict, beat=None,
             beat_seconds: float = 30, cores: int | None = None, tidy: bool = True) -> dict:
    """Check every part against the checkpoint and the record schema, then write the manifest.

    A part with invalid records gets a new file. Without `tidy` the old one stays until the caller deletes it."""
    data = load_checkpoint(output)
    require(data["identity"] == expected, "CHECKPOINT_MISMATCH", "checkpoint is for a different export")
    require(data["state"] == "complete" and data["next"]["kind"] is None,
            "INVALID_CHECKPOINT", "the export is not complete")
    counts = {kind: {"total": data["totals"][kind], "complete": 0, "timed_out": 0, "error": 0}
              for kind in data["kinds"]}
    timeouts, errors, undecompiled, doubtful, seen = [], [], [], [], set()
    used = {"global", "global_fields", "function", "data_type"}
    join = None
    # Without the data types, the rows have offsets and no names.
    if used - {"data_type"} <= set(data["kinds"]):
        join = global_access.Join(":BE:" in data["program"]["language"], data["program"].get("memory_blocks"),
                                  4 if ":32:" in data["program"]["language"] else 8)
    total_records = sum(part["records"] for part in data["parts"])
    checked = 0
    next_beat = time.monotonic() + beat_seconds

    def tick(step, done=None, total=None):
        nonlocal next_beat
        if beat is not None and time.monotonic() >= next_beat:
            beat({"checked": checked, "records": total_records}, {"step": step, "done": done, "total": total})
            next_beat = time.monotonic() + beat_seconds

    def check(pool, part):
        nonlocal checked
        path = output / part["path"]
        info = _regular(path, "INVALID_EXPORT", "a part is missing")
        require(info.st_size == part["bytes"], "INVALID_EXPORT", "a part differs from the checkpoint")
        checksum, number, invalid = hashlib.sha256(), 0, {}
        for records, wrong in _checked(pool, width, part["kind"], _chunks(path, checksum)):
            for record in records:
                number += 1
                checked += 1
                tick("check", checked, total_records)
                key = (record["kind"], record["id"])
                require(key not in seen, "INVALID_EXPORT", "a record appears twice")
                seen.add(key)
                counts[record["kind"]][record["status"]] += 1
                if join is not None and record["kind"] in used:
                    join.add(record)
                if record["status"] == "timed_out":
                    timeouts.append({"kind": record["kind"], "id": record["id"], "name": record["name"],
                                     "stage": record["stage"], "limit_seconds": record["limit_seconds"]})
                elif record["status"] == "error":
                    if "in_its_place" in record:
                        invalid[number] = record["in_its_place"]
                    errors.append({"kind": record["kind"], "id": record["id"], "name": record["name"],
                                   "stage": record["stage"], "type": record["error"]["type"]})
                elif "undecompiled" in record:
                    # The rest of the record is good, so it stays complete, but list it.
                    undecompiled.append({"id": record["id"], "name": record["name"], **record["undecompiled"]})
                elif "untrusted" in record:
                    doubtful.append({"id": record["id"], "name": record["name"], **record["untrusted"]})
            require(wrong is None, "INVALID_EXPORT", wrong if wrong != "schema" else
                    f"record {number + 1} of {part['path']} does not match the record schema")
        require(checksum.hexdigest() == part["sha256"] and number == part["records"],
                "INVALID_EXPORT", "a part differs from the checkpoint")
        if invalid:
            replaced[part["path"]] = _replace_records(output, part, invalid, data["parts"] + list(replaced.values()))

    replaced = {}
    width = cores or options.get("cores") or 1
    helpers = _helpers(width, sum(part["bytes"] for part in data["parts"]))
    try:
        for part in data["parts"]:
            check(helpers, part)
    except BrokenProcessPool:
        raise ExportError("EXPORT_FAILED", "a process that checks the records was killed, most often because memory ran out; "
                                           "every record is kept; rerun with --resume and fewer --cores") from None
    finally:
        if helpers is not None:
            helpers.shutdown(wait=False, cancel_futures=True)
    for kind, count in counts.items():
        written = count["complete"] + count["timed_out"] + count["error"]
        require(written == count["total"] == data["done"][kind], "INVALID_EXPORT",
                f"the {kind} records do not match the expected count")
    if replaced:
        data["parts"] = [replaced.get(part["path"], part) for part in data["parts"]]
        _replace(output / "checkpoint.json", canonical({**data, "sequence": data["sequence"] + 1, "updated": now_text()}) + b"\n")
        if tidy:
            remove_strays(output)
    if beat is not None:
        beat({"checked": checked, "records": total_records}, {"step": "check", "done": checked, "total": total_records})

    derived, derived_errors = [], []
    if join is not None:
        # The second one uses what the first has found.
        for kind, module, rows in (("global_access", global_access, join.rows),
                                   ("pointer_access", pointer_access, partial(pointer_access.rows, join))):
            try:
                made = rows(partial(tick, kind))
            except Exception as failed:  # noqa: BLE001
                # The records are good and took much longer to make. Say that this file is missing.
                derived_errors.append({"kind": kind, "type": type(failed).__name__})
                if hasattr(SCREEN, "missed"):
                    SCREEN.missed(kind)
            else:
                derived.append(_write_rows(output, module, kind, made))
    if options.get("analysis") != "disabled" and not _functions_added(output):
        derived_errors.append({"kind": "found_by_reader", "type": "ScriptFailed"})
    said = program.get("facts")
    if said:
        # The file has debug info or not. Whether Ghidra took anything from it is known only after the analysis.
        said = {**said, "debug_info": {**said["debug_info"], "used": data["program"].get("debug_info_used")}}
    profile_sha = None
    with suppress(Exception):
        profile_sha = profile.profile_id(profile.load(profile.DEFAULT))
    manifest = {
        "format": FORMAT,
        "state": "complete",
        "created": now_text(),
        "program": {**{key: value for key, value in data["program"].items() if key != "debug_info_used"}, "file_name": program["name"], "size": program["size"],
                    # Of a server program, only what Ghidra noted about its binary when it was imported.
                    "sha256": program["sha256"] or batch.noted(data["program"]["sha256"]),
                    "facts": said},
        "source": program.get("source"),
        "project": program.get("project"),
        "tools": {
            "spt": program["spt"] if "spt" in program else runtime.spt_version(),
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
        "untrusted_c": doubtful,
        "parts": data["parts"],
        "derived": derived,
        "derived_errors": derived_errors,
        "runs": data["runs"],
        "record_schema": "schemas/" + RECORD_SCHEMA.name,
    }
    problems = sorted(_validator(MANIFEST_SCHEMA).iter_errors(manifest), key=str)
    require(not problems, "INVALID_EXPORT", "manifest does not match its schema")
    from . import gaps  # It uses this module.

    encoded = json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True).encode("ascii") + b"\n"
    _replace(output / "manifest.json", encoded)
    grades = Counter(item["grade"] for item in doubtful)
    return {
        "state": "complete",
        "output": str(output),
        "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
        "counts": counts,
        "timeouts": len(timeouts),
        "errors": len(errors),
        "decompile_errors": len(undecompiled),
        "unusable_c": grades[trust.UNUSABLE],
        "partial_c": grades[trust.PARTIAL],
        "unchecked_c": grades["unknown"],
        "derived_errors": len(derived_errors),
        "analysis_timed_out": data["analysis"]["timed_out"],
        # What to give the reader to export only the missing items again, or null.
        "fill_gaps": gaps.arguments(output, manifest),
        # Why --retry-slow did not end, if it did not.
        "retry_error": None,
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
        try:
            yield
        finally:
            # A checker process that is still ending has this lock too, and closing only our own copy would leave it.
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _check_output(output: Path, resume: bool) -> None:
    require(not output.is_symlink(), "INVALID_DESTINATION", "--output must not be a symlink")
    parent = output.parent
    require(parent.is_dir() and not parent.is_symlink(), "INVALID_DESTINATION",
            "the parent of --output must be an existing directory")
    if resume:
        require(output.is_dir(), "INVALID_CHECKPOINT", "--resume needs an existing export directory")
        if (output / "manifest.json").exists():
            raise ExportError("ALREADY_COMPLETE", "this export is already complete; if it lists items that failed, --fill-gaps exports them "
                                                  f"again. {last_headline(output)}{half_sqlite(output)}")
        require(not (output / "gaps/ready.json").exists(), "INVALID_CHECKPOINT",
                "a run with --fill-gaps was stopped at its end; run it again to finish it")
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


def _run_ghidra(command, env, cwd, log_path: Path, *, watch: Watch, phase: str, heartbeat_seconds: int,
                late: ExportError | None = None, hard_deadline: float | None = None, stall_seconds: int | None = None,
                going: Path | None = None) -> int:
    """Run one launch of Ghidra. It ends with `late` at the deadline, or when its count stands still for `stall_seconds`, if given.

    With `going`, the first signal only deletes that file: the script sees it, and Ghidra saves what it has. The second one ends it.
    Then a signal after the end of this launch is only noted, until the caller has written down what is saved and calls watch.release()."""
    if going is not None:
        going.touch()
    with log_path.open("ab") as log:
        with subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True,
                              stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT) as child:
            def stop(signum, _frame):
                if going is not None and watch.stopping and time.monotonic() - watch.stopped_at < SECOND_STOP_SECONDS:
                    return      # One press can arrive twice, and a second one ends hours of work.
                if going is not None and not watch.stopping:
                    watch.stopping, watch.stopped_at = True, time.monotonic()
                    with suppress(OSError):
                        going.unlink()
                        if isinstance(SCREEN, Screen):
                            say("Stopping: Ghidra saves what it has, as soon as the disk has room for it. Ctrl+C again ends it at "
                                "once, and loses what is not saved.")
                        return
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                raise ExportError("STOPPED", "stopped by a signal; rerun with --resume to continue")

            previous = signal.signal(signal.SIGTERM, stop), signal.signal(signal.SIGINT, stop)
            try:
                due = time.monotonic() + heartbeat_seconds
                while True:
                    # The script tells of a slow function every second.
                    left = max(0, due - time.monotonic())
                    early = phase == "export" and left > LOOK_SECONDS
                    try:
                        return child.wait(timeout=LOOK_SECONDS if early else left)
                    except subprocess.TimeoutExpired:
                        if early:
                            watch.look(phase)
                            continue
                        watch.beat(phase)
                        now = time.monotonic()
                        due = now + heartbeat_seconds
                        if hard_deadline is not None and watch.step and watch.step[1] == "room":
                            # The work is done. It only waits for a person.
                            hard_deadline = max(hard_deadline, now + ANALYSIS_GRACE_SECONDS + heartbeat_seconds)
                        if ((hard_deadline is not None and now > hard_deadline)
                                or (stall_seconds is not None and now - watch.moved > stall_seconds)):
                            with suppress(ProcessLookupError):
                                os.killpg(child.pid, signal.SIGKILL)
                            child.wait()
                            raise late
            except BaseException:
                # Leaving the block waits for Ghidra, without a limit.
                if child.returncode is None:
                    with suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                raise
            finally:
                if going is not None:
                    watch.hold(previous)
                else:
                    signal.signal(signal.SIGTERM, previous[0])
                    signal.signal(signal.SIGINT, previous[1])


def ignore_stops() -> None:
    """For the report of a run that has failed or was stopped. After it the process ends."""
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, signal.SIG_IGN)


def _outcome(status: Path) -> list[str]:
    with suppress(OSError, UnicodeDecodeError):
        if status.is_file():
            return status.read_text(encoding="ascii").split()
    return []


def run(args) -> dict:
    if args.fill_gaps:
        from . import gaps

        return gaps.fill(args)
    local_mcp.ensure_no_server_env()
    kinds = check_options(args)
    if args.heap_mb is None:
        args.heap_mb = local_batch.default_heap_mb()
    args.plan = cores.plan(args.cores, local_batch.memory_mb(), args.heap_mb)
    if SCREEN is not None:
        SCREEN.add(args.plan.says())
    selection, local = server_selection(args), args.local_project
    # A program that Ghidra packed into one file. Like one of a project, it is exported as it was saved.
    packed = args.file is not None and batch.is_packed(args.file)
    settings = server_settings() if selection else None
    output = args.output
    _check_output(output, args.resume)
    if args.backend_log is not None and not args.resume:
        # Before the export directory exists, so a name that cannot be used leaves nothing. The copy makes the file.
        require(not os.path.lexists(args.backend_log), "TARGET_EXISTS", LOG_EXISTS)
        require(os.access(args.backend_log.parent, os.W_OK | os.X_OK), "OUTPUT_UNWRITABLE", LOG_UNWRITABLE)
    watch = Watch(output, run_started=now_text(), started=time.monotonic(),
                  limits={"analysis": None if args.no_analysis else args.analysis_seconds, "export": args.total_seconds})
    options = {
        "kinds": list(kinds),
        "function_seconds": float(args.function_seconds),
        "total_seconds": args.total_seconds,
        "checkpoint_every": args.checkpoint_every,
        "heartbeat_seconds": args.heartbeat_seconds,
        "part_mib": args.part_mib,
        "analysis": "saved" if selection or local or packed else "disabled" if args.no_analysis else "enabled",
        "analysis_seconds": None if selection or local or packed else args.analysis_seconds,
        "heap_mb": args.heap_mb,
        "cores": args.plan.cores,
        "stall_function": args.stall_function,
    }
    size, scratch_dir = _size(args.file) if args.file is not None else None, args.scratch_dir
    kept = taken = None
    if local:
        kept = kept_project(args) if args.resume else None
        # Room for the copy of the project, and for what Ghidra writes beside it.
        size = None if kept else local_project.size(local) // 8
    with scratch_folder(args, output, size) as root:
        target = None
        if local:
            if kept is None:
                # A new export has no folder yet. One that goes on must be held, because this writes its heartbeat.
                with _locked(output) if args.resume else nullcontext():
                    taken = take_project(args, root, watch)
            kept = kept or {"name": taken.project, "program_path": args.path, "sha256": taken.sha256}
            program = {"name": (kept["program_path"] or "/").rsplit("/", 1)[1], "sha256": None, "size": None, "project": kept}
        elif selection:
            if args.revision is None:
                args.revision = begun_revision(args)
            if args.revision is None:
                watch.tell("copy", {"step": "connect"})
                args.revision = newest_revision(args, settings, root / "newest")
                if SCREEN is not None:
                    SCREEN.add(f"The newest saved revision is {args.revision}.")
            selection["revision"] = args.revision
            program = {"name": args.path.rsplit("/", 1)[1], "sha256": None, "size": None,
                       "source": {"server": settings.id, **selection}}
        else:
            (root / "input").mkdir()
            target = root / "input" / args.file.name
            # Stage and hash the binary before the export directory exists, so a bad input leaves nothing.
            sha256 = local_batch._stage_binary(args.file, target, args.max_file_mib)
            program = {"name": args.file.name, "sha256": sha256, "size": target.stat().st_size}
            if packed:
                name = args.file.stem
                program = {"name": name, "sha256": None, "size": None,
                           "project": {"name": args.file.name, "program_path": f"/{name}", "sha256": sha256}}
            else:
                watch.facts = facts.read(target)
        if SCREEN is not None:
            SCREEN.facts(watch.facts)
        expected = identity(program=program, kinds=kinds, function_seconds=args.function_seconds,
                            analysis=not args.no_analysis, analysis_seconds=args.analysis_seconds,
                            build_sha256=runtime.build_id(), ghidra=_ghidra_version(),
                            reader_candidate=candidate())
        if not args.resume:
            try:
                # The analyzed program has at least the bytes of the file. Not enough for that is sure to fail, maybe after days.
                size, free = program["size"], free_space(output.parent)
                if size and free is not None and free < size + (2 << 20):
                    raise ExportError("OUTPUT_UNWRITABLE", f"too little free disk space for --output: Ghidra needs several times "
                                                           f"the {size / (1 << 20):,.1f} MiB of the file")
                output.mkdir(mode=0o700)
            except FileExistsError:
                raise ExportError("TARGET_EXISTS", "--output already exists; use --resume or a new name") from None
        with _locked(output):
            # An empty directory means a stop before the first checkpoint: start from the beginning.
            fresh = not args.resume or not any(output.iterdir())
            if fresh:
                runs = [{"started": watch.run_started, "options": options, "resumed_from": None, "analysis": None}]
                write_early_checkpoint(output, expected=expected, kinds=kinds, state="analysis", sequence=1,
                                       runs=runs, analysis=None)
            # A refused resume leaves every file as it was, the heartbeat included.
            # Only one that has copied a project has told of that in the file, and must say how it ended.
            context = {"started": fresh or taken is not None}
            try:
                result = _run_locked(args, root=root, target=target, taken=taken, settings=settings, output=output, kinds=kinds,
                                     expected=expected, options=options, program=program, watch=watch, fresh=fresh,
                                     context=context)
            except (Exception, KeyboardInterrupt) as exc:
                ignore_stops()  # A second Ctrl+C must not end the report on the first.
                known = exc if isinstance(exc, ExportError) else ExportError("EXPORT_FAILED", FAILED)
                if isinstance(exc, KeyboardInterrupt):  # Only between two runs of Ghidra.
                    from . import gaps

                    whole = (output / "manifest.json").exists()
                    known = ExportError("STOPPED", f"{gaps.WHOLE_EXPORT}a signal stopped the run before its check; check-export says what is in it" if whole else
                                        "stopped by a signal; rerun with --resume to continue")
                if (taken or packed) and not args.resume and isinstance(exc, ExportError) and exc.code in (
                        "INVALID_ARGUMENTS", "PATH_NOT_FOUND", "NOT_A_PROGRAM"):
                    # Only Ghidra knew that --path is wrong, or that a packed file has no program. As with other bad input, nothing stays.
                    shutil.rmtree(output, ignore_errors=True)
                elif context["started"] and not watch.finished:
                    with suppress(OSError):
                        watch.beat("stopped" if known.code in ("STOPPED", "TIME_LIMIT") else "failed", error=known)
                if isinstance(exc, KeyboardInterrupt):
                    raise known from None
                raise
    # This run's temporary files are gone by now, and the other try may need the room.
    args.scratch_dir = scratch_dir
    from . import gaps

    return gaps.retry(args, result, watch)


TEMPORARY = Path("/tmp")
SCRATCH = "spt-verbose-"
HELD = ".held"
# Ghidra's temporary files took 8 times the program before its analysis had ended (node, 125 MB).
TEMPORARY_TIMES, TEMPORARY_LEAST = 32, 256 << 20


@contextmanager
def scratch_folder(args, output: Path, size: int | None):
    """A folder for Ghidra's temporary files. A container's /tmp is often small, and it is full after hours of analysis."""
    # First, because it can make the room that decides about the place. A run that is at work has the lock of its export.
    with suppress(ExportError), _locked(output) if output.is_dir() else nullcontext():
        remove_old_scratch(output)
    base, prefix = args.scratch_dir, SCRATCH
    if base is None:
        base, beside = TEMPORARY, output.parent.resolve()
        here, there = free_space(base), free_space(beside)
        fits = os.access(beside, os.W_OK | os.X_OK) and re.fullmatch(r"[\w./+@%,=-]+", str(beside)) and "/." not in str(beside)
        # The size of a server's program is not known yet.
        needed = max(TEMPORARY_LEAST, TEMPORARY_TIMES * size) if size else 2 << 30
        # The disk of --output gets the analysis too, so it must have clearly more. Ghidra takes no folder with odd characters,
        # and for a copy from a server none in a folder whose name starts with a dot.
        small = here is not None and here < needed and (there is None or there > 2 * here)
        # Nobody gave this container a /tmp. Its files would fill Docker's storage, and a killed container leaves them there.
        docker = in_docker_storage(base) and not on_share(beside) and (there is None or there >= min(needed, here or 0))
        if fits and (small or docker):
            base, prefix = beside, _beside(output)
            if small and SCREEN is not None:
                say(f"Ghidra's temporary files go to {escape(str(beside))}, because /tmp has only {here >> 20:,} MiB free. They are "
                    "deleted at the end.")
    args.scratch_dir = local_batch._require_dir(base, "scratch directory")
    with tempfile.TemporaryDirectory(prefix=prefix, dir=args.scratch_dir) as scratch:
        os.chmod(scratch, 0o700)
        # Another run of the same export deletes only the folders that nobody holds.
        fd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                taken = not os.path.isdir(scratch)
            except BlockingIOError:
                taken = True
            except OSError:
                taken = False       # This disk has no locks, so nobody deletes the folder either.
            require(not taken, "EXPORT_BUSY", "another run of this export started at the same time")
            (Path(scratch) / HELD).touch()
            yield Path(scratch)
        finally:
            with suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def in_docker_storage(folder: Path) -> bool:
    """Whether the folder is in the container's own layer, and nothing is mounted there."""
    return Path("/.dockerenv").exists() and folder.stat().st_dev == Path("/").stat().st_dev


def disk_kind(folder: Path) -> str:
    """The kind of file system that a folder is on, such as xfs or nfs4."""
    best, kind = Path(), ""
    with suppress(OSError, ValueError):
        for line in Path("/proc/self/mounts").read_text(encoding="utf-8", errors="replace").splitlines():
            _, place, name, *_ = line.split(" ")
            if folder.is_relative_to(place) and len(Path(place).parts) >= len(best.parts):
                best, kind = Path(place), name
    return kind


def on_share(folder: Path) -> bool:
    """Whether the folder is on another machine, where Ghidra's many small writes are slow."""
    return disk_kind(folder).startswith((
        "nfs", "cifs", "smb", "afs", "lustre", "gpfs", "ceph", "beegfs", "9p", "fuse.sshfs", "fuse.glusterfs"))


def on_own_disk(folder: Path) -> bool:
    """Whether no other machine can have a run there, whose hold this one might not see."""
    return disk_kind(folder) in ("ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "overlay", "tmpfs")


def _beside(output: Path) -> str:
    """The start of the names of this export's temporary folders. The name of --output itself can have any character.
    None may start with a dot: Ghidra makes a project in it for a copy from a server, and refuses such a path."""
    return f"spt-scratch-{hashlib.sha256(os.fsencode(output.name)).hexdigest()[:16]}-"


def remove_old_scratch(output: Path) -> None:
    """Delete what killed runs left beside this export. A run that is still there holds its folder.

    Of other exports only folders with a mark. A run writes it when it holds its folder. Readers before 2.0 do not hold theirs.
    And only on a disk of this machine, because the hold of another one may not be seen.

    Not in --scratch-dir: other exports can use that too, even from another machine, where a lock may not be seen."""
    beside = output.parent.resolve()
    for path in beside.glob("spt-scratch-*" if on_own_disk(beside) else f"{_beside(output)}*"):
        if not re.fullmatch(r"spt-scratch-[0-9a-f]{16}-[a-z0-9_]{8}", path.name):
            continue
        if not path.name.startswith(_beside(output)) and not (path / HELD).is_file():
            continue
        with suppress(OSError):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                shutil.rmtree(path, ignore_errors=True)
            finally:
                os.close(fd)


def _logged(log: Path, offset: int, text: bytes) -> bool:
    """Whether Ghidra's log of this launch has this text."""
    with suppress(OSError), log.open("rb") as stream:
        stream.seek(offset)
        return any(text in line for line in stream)
    return False


def _out_of_memory(log: Path, offset: int) -> bool:
    return _logged(log, offset, b"java.lang.OutOfMemoryError")


def save_failed(log: Path, offset: int) -> bool:
    """Ghidra exits 0 when it could not save the program."""
    return _logged(log, offset, b"REPORT: Save failed for: ") or _logged(log, offset, b"REPORT: Error trying to save changes")


def free_space(folder: Path) -> int | None:
    """The free bytes, or None if the file system does not say its size."""
    with suppress(OSError):
        usage = shutil.disk_usage(folder)
        if usage.total > 0:
            return usage.free
    return None


def free_room(folder: Path) -> str:
    free = free_space(folder)
    return f"see {escape(str(folder))}" if free is None else f"{free >> 20:,} MiB is free at {escape(str(folder))}"


def full_disk(log: Path, offset: int, folders, *, logged: bool = True) -> str | None:
    """Name the folder whose disk is full, if one is: the one with the least room when Ghidra's log has said so.
    The log can be on that disk, and then its last lines are missing. So look at the free space too."""
    room = {folder: free for folder in folders if (free := free_space(folder)) is not None}
    if logged:
        if not (_logged(log, offset, b"No space left on device") or _logged(log, offset, b"Disk quota exceeded")):
            return None
    elif not any(free < 1 << 20 for free in room.values()):
        return None
    if not room:
        return "one of its folders"
    least = min(room, key=room.get)
    # Ghidra has ended and has deleted most of its temporary files, so what is free now can look like enough.
    now = ", now that Ghidra's temporary files are gone" if _temporary(least) else ""
    return f"{escape(str(least))} ({room[least] >> 20:,} MiB free{now})"


def _temporary(folder: Path) -> bool:
    return folder.name.startswith((SCRATCH, "spt-scratch-", "spt-local-batch-"))


def why_failed(message: str, code: int, log: Path, offset: int, heap_mb: int, *, folders=(),
               again: str = "rerun with --resume and") -> str:
    """The message, or the reason that is in the exit code, the log or the free space of the folders."""
    resume = again.startswith("rerun")

    def make_room(full: str) -> str:
        if any(_temporary(folder) and folder.is_relative_to(TEMPORARY) and full.startswith(escape(str(folder))) for folder in folders):
            return (f"the disk is full at {full}; give --scratch-dir a folder on a larger disk, or the container a larger /tmp, "
                    f"then {'rerun with --resume' if resume else 'run it again'}")
        return f"the disk is full at {full}; make room, then {'rerun with --resume' if resume else 'run it again'}"

    if full := full_disk(log, offset, folders):
        return make_room(full)
    if _out_of_memory(log, offset):
        return f"Ghidra ran out of its {heap_mb} MiB of memory; {again} a higher --heap-mb"
    if code in (-signal.SIGKILL, 128 + signal.SIGKILL):
        return ("Ghidra was killed, most often because the container's memory limit is too low for its "
                f"{heap_mb} MiB (--heap-mb) and the decompiler; allow more, then {'resume' if resume else 'run it again'}")
    if full := full_disk(log, offset, folders, logged=False):
        return make_room(full)
    return message


def _failed(message: str, code: int, log: Path, offset: int, heap_mb: int, folders) -> ExportError:
    return ExportError("EXPORT_FAILED", why_failed(message, code, log, offset, heap_mb, folders=folders))


def _size(path: Path) -> int:
    return path.stat().st_size if path.is_file() else 0


def analysis_config(root: Path, **values) -> Path:
    """The settings of SPT's own analysis, which Ghidra's launcher would run without saying how far it is."""
    config = root / f"analysis-{values['mode']}.properties"
    config.write_bytes(_properties({
        "status": str(root / ANALYSIS_STATUS), "step": str(root / ANALYSIS_STEP), "analyze": "true", "limit_ms": 0, **values}))
    return config


def analysis_cut(root: Path) -> str | None:
    """How the analysis of this launch ended: "no", or what cut it, "time" or "memory". None if it did not end."""
    outcome = _outcome(root / ANALYSIS_STATUS)
    if len(outcome) != 2 or outcome[0] != "analyzed":
        return None
    return {"false": "no", "true": "time", "memory": "memory", "stop": "stop"}.get(outcome[1])


def analysis_steps(root: Path) -> dict[str, int]:
    """How long each step of the analysis took, as the script says at its end."""
    said = _read_json(root / ANALYSIS_STEP)
    return earlier.steps(said.get("ran_ms")) if isinstance(said, dict) else {}


def _import_and_analyze(args, target: Path, *, env: dict, root: Path, project: Path, output: Path, log: Path,
                        watch: Watch, again: str | None = None) -> str | None:
    """Import the local binary into the project of this export. Return what cut its analysis short: time, memory, stop or None.

    With `again`, the name of the program, go on with an analysis that a person stopped. Ghidra looks at the whole program
    once more, and what it has found already makes that shorter."""
    going = root / "analysis-goes-on"
    config = analysis_config(root, mode="analysis", heartbeat_ms=beat_seconds(args) * 1000,
                             analyze="false" if args.no_analysis else "true", limit_ms=args.analysis_seconds * 1000,
                             project=project, going=going)
    command = [local_batch.ANALYZE_HEADLESS, str(project), PROJECT_NAME, *(("-process", again) if again else ("-import", str(target))), "-noanalysis",
               "-max-cpu", str(args.plan.analysis), "-scriptPath", str(root / "scripts"),
               "-postScript", SCRIPT.name, str(config)]
    watch.launch(root / ANALYSIS_STEP)
    watch.beat("analysis")
    offset = _size(log)
    code = _run_ghidra(command, env, root, log, watch=watch, phase="analysis", heartbeat_seconds=beat_seconds(args),
                       going=None if args.no_analysis else going,
                       hard_deadline=(time.monotonic() + args.analysis_seconds + ANALYSIS_GRACE_SECONDS
                                      if args.analysis_seconds else None),
                       late=ExportError("TIME_LIMIT", "Ghidra did not end its analysis within an hour after "
                                                      f"--analysis-timeout ({span(args.analysis_seconds)}), and "
                                                      + ("only what it had found before is saved; rerun with --resume and a higher limit"
                                                         if again else "nothing of it is saved; start a new export with a higher limit")))
    cut = analysis_cut(root)
    # Ghidra saves the program after the script writes its status, so also require a clean exit.
    if code == 0 and save_failed(log, offset):
        raise _failed("Ghidra could not save its analysis, most often because the disk is too full: "
                      f"{free_room(output)}. Make room, then resume to analyze again",
                      code, log, offset, args.heap_mb, (output, root))
    # A copy has a program already, the stopped one. So only Ghidra's own words show that the new one is saved.
    saved = _logged(log, offset, b"REPORT: Save succeeded for processed file: ") if again else _project_saved(output)
    if not (code == 0 and cut and saved):
        raise _failed("Ghidra did not finish import and analysis; see logs/analyzeHeadless.log, then resume",
                      code, log, offset, args.heap_mb, (output, root))
    return None if cut == "no" else cut


def _go_on(args, *, env: dict, root: Path, output: Path, program: str, log: Path, watch: Watch) -> str | None:
    """Go on with an analysis that a person stopped, in a copy. Until that is saved, the stopped one stays as it was."""
    project, copy = output / PROJECT, output / PROJECT_COPY
    step = root / ANALYSIS_STEP
    step.write_text('{"step":"again"}\n', encoding="ascii")
    watch.launch(step)
    watch.beat("analysis")
    run = partial(_run_ghidra, env=env, cwd=root, log_path=log, watch=watch, phase="analysis", heartbeat_seconds=beat_seconds(args))
    try:
        shutil.rmtree(copy, ignore_errors=True)
        require(run(["cp", "-R", "-P", "--preserve=mode,timestamps", "--", str(project), str(copy)]) == 0, "OUTPUT_UNWRITABLE",
                f"the stopped analysis could not be copied, which must work before Ghidra goes on with it: {free_room(output)}. "
                "Make room, then rerun with --resume, or export what is there with --resume --export-now")
        _clear_project_locks(copy)
        step.unlink()
        cut = _import_and_analyze(args, None, env=env, root=root, project=copy, output=output, log=log, watch=watch, again=program)
        _clear_project_locks(copy)
        # A stop only waits here, or it would lose what is done. A signal of the terminal must not reach sync either.
        require(subprocess.run(["sync", "-f", str(copy)], start_new_session=True, check=False).returncode == 0,
                "OUTPUT_UNWRITABLE", "the analysis could not be written to the disk of --output")
        _swap_project(output)
        return cut
    finally:
        _recover_project(output)


def _repair(args, *, env: dict, root: Path, output: Path, program: str, cut: str | None, log: Path, watch: Watch) -> dict:
    """Add to the saved program what its analysis left out: functions, the cases of switches, and what these use.

    Once and in a launch of its own, so that every later launch sees the same program. It works on a copy of the project: a
    kill while Ghidra saves can leave a project that Ghidra no longer opens, and the analysis can have taken days. The copy
    takes the place of the project only after Ghidra has said that it is saved. Without that the export goes on with the
    program as it was, and the manifest says so."""
    limit = min((seconds for seconds in (args.analysis_seconds, args.total_seconds) if seconds), default=0)
    step, counts, status = root / "repair-step.json", root / REPAIRED, root / "repair-status.txt"
    for file in (counts, step):
        file.unlink(missing_ok=True)
    # After an analysis that ran out of memory, the script leaves out the one of the changes.
    status.write_text(f"analyzed {'memory' if cut == 'memory' else 'false'}\n", encoding="ascii")
    step.write_text('{"step":"duplicate"}\n', encoding="ascii")
    changes = analysis_config(root, mode="changes", status=status, step=step, heartbeat_ms=beat_seconds(args) * 1000,
                              limit_ms=limit * 500)
    project, copy = output / PROJECT, output / PROJECT_COPY
    command = [local_batch.ANALYZE_HEADLESS, str(copy), PROJECT_NAME, "-process", program, "-noanalysis",
               "-max-cpu", str(args.plan.analysis), "-scriptPath", str(root / "scripts"),
               "-postScript", local_batch.FIND_SCRIPT.name,
               "-postScript", local_batch.REPAIR_SCRIPT.name, str(step), str(limit // 2), str(counts),
               # Each finds the code of a whole function, which --fill-gaps can't add later. So a short limit does not count here.
               str(int(max(args.function_seconds, DEFAULT_FUNCTION_SECONDS))),
               "-postScript", SCRIPT.name, str(changes)]
    watch.launch(step)
    watch.beat("analysis")
    offset, began, state = _size(log), time.monotonic(), "failed"
    # The copy can take minutes too, so it gets the same heartbeats, limit and end by a signal.
    run = partial(_run_ghidra, env=env, cwd=root, log_path=log, watch=watch, phase="analysis", heartbeat_seconds=beat_seconds(args),
                  hard_deadline=time.monotonic() + limit + ANALYSIS_GRACE_SECONDS if limit else None,
                  late=ExportError("REPAIR_LATE", "adding what the analysis left out took too long"))
    try:
        shutil.rmtree(copy, ignore_errors=True)
        # Not the owner: not every disk lets this user set it.
        if run(["cp", "-R", "-P", "--preserve=mode,timestamps", "--", str(project), str(copy)]):
            raise OSError("the copy failed")
        _clear_project_locks(copy)
        step.write_text('{"step":"added"}\n', encoding="ascii")
        code = run(command)
        found = [int(number) for number in _outcome(counts)]
        # Ghidra exits 0 when a script failed, and also after some failed saves, so only its own words count.
        if code == 0 and len(found) == 4 and _logged(log, offset, b"REPORT: Save succeeded for processed file: "):
            _clear_project_locks(copy)
            # Wait until all of it is on the disk, because the only other copy goes away then.
            if run(["sync", "-f", str(copy)]):
                raise OSError("the copy is not on the disk")
            _swap_project(output)
            state = "done"
    except ExportError as exc:
        if exc.code != "REPAIR_LATE":
            raise
        state = "timed_out"
    except OSError:
        pass  # Most often no room for the copy.
    finally:
        _recover_project(output)
    ended = {"state": state, "seconds": int(time.monotonic() - began)}
    if state != "done":
        return ended
    if cut == "memory":
        analyzed = "left_out"
    elif _logged(log, offset, local_batch.SCRIPT_ERROR):
        analyzed = "failed"
    else:
        analyzed = "analyzed" if _outcome(status)[1:] == ["false"] else "cut"
    return {**ended, **dict(zip(("open_jumps", "repaired", "not_looked_at"), found)), "changes": analyzed}


def _swap_project(output: Path) -> None:
    """Put the copy in the place of the project. A stop between the two steps is made good by _recover_project."""
    project, old = output / PROJECT, output / PROJECT_OLD
    shutil.rmtree(old, ignore_errors=True)
    project.rename(old)
    (output / PROJECT_COPY).rename(project)
    shutil.rmtree(old, ignore_errors=True)


def _recover_project(output: Path) -> None:
    """After a stop in _repair: there is always one whole project, and no other folder stays."""
    project, old = output / PROJECT, output / PROJECT_OLD
    if not os.path.lexists(project) and old.is_dir() and not old.is_symlink():
        old.rename(project)
    for folder in (old, output / PROJECT_COPY):
        if folder.is_dir() and not folder.is_symlink():
            shutil.rmtree(folder, ignore_errors=True)


def _copy_from_server(args, settings, *, env: dict, root: Path, project: Path, output: Path,
                      watch: Watch) -> None:
    """Copy the saved revision into the project of this export. Only this launch gets the login."""
    status = root / "copy-status.txt"
    properties = root / "copy.properties"
    step = root / "copy-step.json"
    properties.write_bytes(_properties({
        "status": str(status), "step": str(step), "heartbeat_ms": beat_seconds(args) * 1000,
        "host": settings.host, "port": settings.port, "repository": args.repository,
        "path": args.path, "revision": args.revision}))
    # Java splits this variable at spaces outside of quotes, and has no escape for a quote inside them.
    quoted = [f'"{option}"' for option in ("-Djava.net.preferIPv4Stack=true", *settings.java())]
    env = {**env, "SPT_COPY_USER": settings.username, "SPT_COPY_PASSWORD": settings.password,
           "JAVA_TOOL_OPTIONS": " ".join([env["JAVA_TOOL_OPTIONS"], *quoted])}
    command = [local_batch.ANALYZE_HEADLESS, str(project), PROJECT_NAME, "-scriptPath", str(root / "scripts"),
               "-preScript", COPY_SCRIPT.name, str(properties)]
    watch.launch(step)
    watch.beat("copy")
    # The log of this launch can name the server and the account, so it is kept only where the caller asks.
    log = args.backend_log or root / "copy.log"
    try:
        os.close(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
    except FileExistsError:
        raise ExportError("TARGET_EXISTS", LOG_EXISTS) from None
    except OSError:
        raise ExportError("OUTPUT_UNWRITABLE", LOG_UNWRITABLE) from None
    code = _run_ghidra(command, env, root, log, watch=watch, phase="copy", heartbeat_seconds=beat_seconds(args),
                       stall_seconds=COPY_STALL_SECONDS,
                       late=ExportError("TIME_LIMIT", f"nothing came from the Ghidra Server for {span(COPY_STALL_SECONDS)}; "
                                                      "check it, then rerun with --resume to copy again"))
    outcome = _outcome(status)
    if len(outcome) == 2 and outcome[0] == "refused" and outcome[1] in REFUSED:
        raise ExportError(outcome[1], REFUSED[outcome[1]])
    detail = f" ({outcome[1]})" if len(outcome) == 2 and re.fullmatch(r"[\w.$]{1,200}", outcome[1]) else ""
    require(code == 0 and outcome == ["copied"] and _project_saved(output), "EXPORT_FAILED",
            f"Ghidra did not finish the copy from the server{detail}; rerun with --resume to copy again")
    # The login made the account the owner of the project. This makes it the one of every other launch.
    _replace(project / (PROJECT_NAME + ".rep") / "project.prp", local_project.PROPERTIES)


def kept_project(args) -> dict | None:
    """The project that an export was started from, if it has its own copy of the program. Then the project itself is not read
    again: it can have changed, or be open in Ghidra."""
    if not any(args.output.iterdir()):
        return None
    data = load_checkpoint(args.output)
    copied = data["state"] != "analysis"
    kept = data["identity"]["program"].get("project")
    names = {path.stem for path in args.local_project.glob("*.gpr")}
    require(kept and (not copied or args.path in (None, kept["program_path"])) and (not names or kept["name"] in names),
            "CHECKPOINT_MISMATCH", "the export was started with another program. Resume it with the same, or start a new export")
    return kept if copied else None


def take_project(args, root: Path, watch: Watch) -> local_project.Project:
    """Copy the project into the scratch folder. Ghidra never opens the original."""
    require(not any(part.startswith(".") for part in Path(os.path.abspath(root)).parts), "INVALID_ARGUMENTS",
            f"Ghidra opens no project below a folder whose name starts with a dot, such as {escape(str(args.scratch_dir))}; "
            "name another folder with --scratch-dir")
    # An export that has not begun yet has no heartbeat.json. In an empty folder, that file would look like a damaged export.
    begun, following, told = (args.output / "checkpoint.json").exists(), 0.0, False

    def progress(done: int, total: int) -> None:
        nonlocal following, told
        if (now := time.monotonic()) >= following:
            following = now + beat_seconds(args)
            told = begun
            (watch.beat if begun else watch.tell)("copy", step={"step": "take", "done": done >> 20, "total": total >> 20})

    # Not in the file yet: a project that is refused leaves that as it was.
    watch.tell("copy", {"step": "take"})
    try:
        return local_project.prepare(args.local_project, root, progress)
    except local_mcp.LocalMcpError as exc:
        phase, message = "failed", exc.message  # What is wrong with the project.
        if exc.code == "PROJECT_ON_SERVER":
            message = ("the project is connected to a Ghidra Server; export a saved revision from there with "
                       "--repository and --path")
        elif exc.code in ("NO_ROOM_FOR_COPY", "COPY_FAILED"):
            message = (f"the project could not be copied to {escape(str(args.scratch_dir))}, which needs room for "
                       "twice the project; make room there, or name another folder with --scratch-dir")
        failed = ExportError(exc.code, message)
    except KeyboardInterrupt:
        phase, failed = "stopped", ExportError("STOPPED", "stopped by a signal, before anything was exported" if not args.resume else
                                               "stopped by a signal; rerun with --resume to continue")
    ignore_stops()
    if told:
        watch.beat(phase, error=failed)
    raise failed


def _copy_from_project(args, taken: local_project.Project, *, env: dict, root: Path, project: Path, output: Path, log: Path,
                       watch: Watch) -> str:
    """Copy the program out of the reader's copy of the project, into the project of this export. Return its path."""
    status, properties, step, found = (root / name for name in ("copy-status.txt", "copy.properties", "copy-step.json", "programs.json"))
    properties.write_bytes(_properties({
        "status": str(status), "step": str(step), "heartbeat_ms": beat_seconds(args) * 1000, "programs": str(found),
        "folder": str(taken.folder), "project": taken.project, "path": args.path or ""}))
    command = [local_batch.ANALYZE_HEADLESS, str(project), PROJECT_NAME, "-scriptPath", str(root / "scripts"),
               "-preScript", COPY_SCRIPT.name, str(properties)]
    step.write_text('{"step":"take"}\n')
    watch.launch(step)
    watch.beat("copy")
    offset = _size(log)
    code = _run_ghidra(command, env, root, log, watch=watch, phase="copy", heartbeat_seconds=beat_seconds(args))
    outcome, programs = _outcome(status), _read_json(found, 1 << 24) or {}
    if outcome in (["refused", "NO_PATH"], ["refused", "PATH_NOT_FOUND"]) and programs:
        names = [shown_text(name) for name in programs["first"]]
        more = programs["count"] - len(names)
        has = f"it has {', '.join(names)}{f' and {more:,} more' if more else ''}" if names else "it has none"
        if outcome[1] == "NO_PATH":
            raise ExportError("INVALID_ARGUMENTS", f"name the program of the project with --path; {has}")
        raise ExportError("PATH_NOT_FOUND", f"the project has no program at --path; {has}")
    if not (code == 0 and outcome == ["copied"] and programs and _project_saved(output)) or save_failed(log, offset):
        raise _failed("Ghidra did not finish the copy of the program; see logs/analyzeHeadless.log, then resume", code, log, offset,
                      args.heap_mb, (output, root))
    local_project.discard(root)
    return programs["path"]


def _unpack(args, target: Path, name: str, *, env: dict, root: Path, project: Path, output: Path, log: Path, watch: Watch) -> None:
    """Put the program of a packed file into the project of this export."""
    status, properties, step = (root / file for file in ("copy-status.txt", "copy.properties", "copy-step.json"))
    properties.write_bytes(_properties({
        "status": str(status), "step": str(step), "heartbeat_ms": beat_seconds(args) * 1000, "packed": str(target), "name": name}))
    command = [local_batch.ANALYZE_HEADLESS, str(project), PROJECT_NAME, "-scriptPath", str(root / "scripts"),
               "-preScript", COPY_SCRIPT.name, str(properties)]
    step.write_text('{"step":"unpack"}\n')
    watch.launch(step)
    watch.beat("copy")
    offset = _size(log)
    code = _run_ghidra(command, env, root, log, watch=watch, phase="copy", heartbeat_seconds=beat_seconds(args))
    outcome = _outcome(status)
    require(outcome != ["refused", "NOT_A_PROGRAM"], "NOT_A_PROGRAM",
            "the file ends in .gzf, but Ghidra did not pack a program into it")
    if not (code == 0 and outcome == ["copied"] and _project_saved(output)) or save_failed(log, offset):
        raise _failed("Ghidra did not unpack the program; see logs/analyzeHeadless.log, then resume", code, log, offset,
                      args.heap_mb, (output, root))


def prepare_launch(args, root: Path, *more: Path) -> dict:
    """Put the scripts into the scratch folder, and return the environment of Ghidra."""
    scripts = root / "scripts"
    scripts.mkdir()
    for script in (SCRIPT, local_batch.FIND_SCRIPT, local_batch.REPAIR_SCRIPT, *local_batch.HELPERS, *more):
        (scripts / script.name).write_bytes(script.read_bytes())
    env = local_batch._child_env(root)
    # Ghidra opens a project only for the user who made it. With one fixed name, any user can resume.
    env["JAVA_TOOL_OPTIONS"] += " -Duser.name=reader"
    env["GHIDRA_HEADLESS_MAXMEM"] = f"{args.heap_mb}M"
    env["GHIDRA_HEADLESS_JAVA_OPTIONS"] = cores.java_options(args.plan.cores)
    return env


def launch_export(args, *, root: Path, env: dict, output: Path, watch: Watch, program: str | None, find: bool, expected: dict,
                  kinds, runs: list, analysis: dict, sequence: int, resume: dict | None, records: Path | None = None,
                  only=(), large=(), fingerprint: str = "") -> tuple[int, int, str | None]:
    """Let the script write the records of the saved program, all of them or `only` some, to `records` in place of output.

    For the functions in `large`, Ghidra's own limits on the size of a function are raised.
    Return the exit code, where the log of this launch begins, and how the script says that it ended."""
    project = output / PROJECT
    _clear_project_locks(project)
    status = root / "status.txt"
    config = root / "export.properties"
    live = root / "export-step.json"
    log = output / "logs" / "analyzeHeadless.log"
    watch.counts = records or output
    # The file is here only if Ghidra did not have to say what it is.
    watch.original = root / "original" if watch.facts is None else None
    began = time.monotonic()
    deadline_ms = int(time.time() * 1000) + args.total_seconds * 1000 if args.total_seconds else NEVER_MS
    config.write_bytes(_properties(script_config(
        output=(records or output).resolve(), status=status, kinds=kinds, args=args, deadline_ms=deadline_ms,
        expected=expected, runs=runs, analysis=analysis, sequence=sequence, resume=resume,
        step=live, only=only, large=large, fingerprint=fingerprint, original=watch.original)))
    # The project of a server program holds only that one, and -process would read a * in its name as a pattern.
    names = [] if program is None else [program]
    command = [local_batch.ANALYZE_HEADLESS, str(project), PROJECT_NAME, "-process", *names,
               "-noanalysis", "-readOnly", "-max-cpu", str(args.plan.analysis), "-scriptPath", str(root / "scripts"),
               *(("-postScript", local_batch.FIND_SCRIPT.name, str(output.resolve() / FOUND)) if find else ()),
               "-postScript", SCRIPT.name, str(config)]
    with suppress(FileNotFoundError):
        (output / FOUND).unlink()
    watch.launch(live)
    watch.beat("export")
    offset = _size(log)
    code = _run_ghidra(command, env, root, log, watch=watch, phase="export", heartbeat_seconds=beat_seconds(args),
                       hard_deadline=(began + args.total_seconds + args.function_seconds + STOP_GRACE_SECONDS
                                      if args.total_seconds else None),
                       late=ExportError("TIME_LIMIT", "the run passed --timeout and did not stop by itself; what "
                                                      "it wrote up to the last checkpoint is kept; rerun with --resume "
                                                      "to continue"))
    watch.know()
    watch.exported += time.monotonic() - began
    outcome = _outcome(status)
    return code, offset, outcome[0] if outcome else None


def _run_locked(args, *, root: Path, target: Path | None, taken, settings, output: Path, kinds, expected: dict,
                options: dict, program: dict, watch: Watch, fresh: bool, context: dict) -> dict:
    data = load_checkpoint(output) if fresh else prepare_resume(output, expected)
    require(not args.export_now or (data["analysis"] or {}).get("cut_by") == "stop", "INVALID_ARGUMENTS",
            "--export-now is for an analysis that a person stopped, and this export has none; leave it out")
    context["started"] = True
    made, expected = expected["reader"], data["identity"]
    saved = expected["analysis"] == "saved"
    if data["state"] == "complete":
        # Stopped after the last checkpoint but before the manifest: only finish.
        # The options are those of the run that wrote the records.
        program = {**program, "facts": watch.facts}
        result = _finish(output, args, expected=expected, options=data["runs"][-1].get("options") or options, program=program,
                         watch=watch)
        return conclude(output, args, result, watch)
    runs = data["runs"]
    if not fresh:
        runs = runs + [{"started": watch.run_started, "options": options, "resumed_from": dict(data["next"]),
                        "analysis": None, **other_reader(expected, made)}]
    sequence = data["sequence"]
    analysis = data["analysis"]
    with suppress(FileNotFoundError):
        (output / ".progress.json").unlink()
    (output / "logs").mkdir(mode=0o700, exist_ok=True)
    log = output / "logs" / "analyzeHeadless.log"
    env = prepare_launch(args, root, *((COPY_SCRIPT,) if saved else ()))
    project = output / PROJECT

    if not saved and not args.no_analysis:
        watch.before = earlier.find(output, program["name"], program["size"])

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
        # The analysis can have taken days, so a stop waits until the checkpoint says that it is saved.
        try:
            step = time.monotonic()
            if settings:
                try:
                    _copy_from_server(args, settings, env=env, root=root, project=project, output=output, watch=watch)
                except BaseException:
                    # Half a copy is of no use, and its project names the account.
                    shutil.rmtree(project, ignore_errors=True)
                    raise
                cut = None
            elif taken:
                path = _copy_from_project(args, taken, env=env, root=root, project=project, output=output, log=log, watch=watch)
                found = {**expected["program"]["project"], "program_path": path}
                expected = {**expected, "program": {"project": found}}
                program = {**program, "name": path.rsplit("/", 1)[1], "project": found}
                cut = None
            elif saved:
                _unpack(args, target, program["name"], env=env, root=root, project=project, output=output, log=log, watch=watch)
                cut = None
            else:
                cut = _import_and_analyze(args, target, env=env, root=root, project=project, output=output,
                                                log=log, watch=watch)
            seconds = int(time.monotonic() - step)
            # `timed_out` means cut short, for whatever reason: that is what older readers of the manifest look at.
            ended = {"timed_out": cut is not None, "cut_by": cut, "seconds": seconds}
            ran = {} if saved else analysis_steps(root)
            analysis = {**ended, "finished": now_text(), **({"steps_ms": ran} if ran else {})}
            runs[-1] = {**runs[-1], "analysis": ended}
            sequence += 1
            write_early_checkpoint(output, expected=expected, kinds=kinds, state="analyzed", sequence=sequence,
                                   runs=runs, analysis=analysis)
        finally:
            watch.take_noted_stop()
        data = {**data, "state": "analyzed"}

    if data["state"] == "analyzed" and (analysis or {}).get("cut_by") == "stop" and not args.export_now and not watch.stopping:
        # What an earlier run took from its start says nothing about the rest of this one.
        watch.before = None
        try:
            step = time.monotonic()
            cut = _go_on(args, env=env, root=root, output=output, program=program["name"], log=log, watch=watch)
            ended = {"timed_out": cut is not None, "cut_by": cut, "seconds": analysis["seconds"] + int(time.monotonic() - step)}
            ran = analysis_steps(root)
            first = analysis.get("steps_ms", {})
            ran = {name: ran.get(name, 0) + first.get(name, 0) for name in {*ran, *first}}
            analysis = {**ended, "finished": now_text(), **({"steps_ms": ran} if ran else {})}
            runs[-1] = {**runs[-1], "analysis": ended}
            sequence += 1
            write_early_checkpoint(output, expected=expected, kinds=kinds, state="analyzed", sequence=sequence, runs=runs,
                                   analysis=analysis)
        finally:
            watch.take_noted_stop()
    if watch.stopping:
        raise ExportError("STOPPED", "stopped by a signal. Ghidra's analysis up to here is saved: --resume goes on with it, and "
                                     "--resume --export-now exports only what it has found" if analysis["cut_by"] == "stop" else
                                     "stopped by a signal. Ghidra's analysis has ended and is saved; rerun with --resume to export it")

    watch.before = None
    # One that failed gets another try as long as there is no record: the disk may have room now.
    last = (analysis or {}).get("repair") or {"state": "failed"}
    if (data["state"] == "analyzed" and not saved and not args.no_analysis
            and last["state"] == "failed" and last.get("tries", 0) < REPAIR_TRIES):
        # Told before it begins, because a kill of the container leaves no time for it.
        tries = {"tries": last.get("tries", 0) + 1}
        early = partial(write_early_checkpoint, output, expected=expected, kinds=kinds, state="analyzed", runs=runs)
        sequence += 1
        early(sequence=sequence, analysis={**analysis, "repair": {"state": "failed", "seconds": 0, **tries}})
        try:
            repair = _repair(args, env=env, root=root, output=output, program=program["name"], cut=analysis.get("cut_by"), log=log,
                             watch=watch)
        except (ExportError, KeyboardInterrupt):
            # A person stopped it, which is no failure.
            early(sequence=sequence + 1, analysis=analysis)
            raise
        if repair["state"] != "done" and SCREEN is not None:
            SCREEN.missed("switches")
        analysis = {**analysis, "repair": {**repair, **tries}}
        sequence += 1
        write_early_checkpoint(output, expected=expected, kinds=kinds, state="analyzed", sequence=sequence,
                               runs=runs, analysis=analysis)

    code, offset, state = launch_export(
        args, root=root, env=env, output=output, watch=watch, program=None if saved else program["name"],
        find=not args.no_analysis, expected=expected, kinds=kinds, runs=runs, analysis=analysis, sequence=sequence,
        resume=data if data["state"] in ("running", "stopped") else None)
    program = {**program, "facts": watch.facts}
    if state == "complete":
        result = _finish(output, args, expected=expected, options=options, program=program, watch=watch)
        return conclude(output, args, result, watch)
    if state == "mismatch":
        raise ExportError("CHECKPOINT_MISMATCH",
                          "the analyzed program differs from the checkpoint; start a new export")
    if state == "stopped":
        raise ExportError("TIME_LIMIT", f"the run reached --timeout ({span(args.total_seconds)}); every "
                                        "record is kept; rerun with --resume to continue")
    if state is None and load_checkpoint(output)["state"] == "analyzed":
        # The analysis can have taken days, and Ghidra has many reasons not to start. So only a person gives it up.
        raise _failed("Ghidra could not open the saved analysis, which is kept; see logs/analyzeHeadless.log, then resume. If "
                      "that ends the same way, start a new export", code, log, offset, args.heap_mb, (output, root))
    raise _failed("Ghidra did not finish the export; see logs/analyzeHeadless.log, then resume", code, log, offset,
                  args.heap_mb, (output, root))


class _Stop(BaseException):
    """A stop signal. No step that notes an ordinary failure and goes on may catch it."""


def _finish(output: Path, args, *, expected: dict, options: dict, program: dict, watch: Watch, tidy: bool = True) -> dict:
    # Checking a large export takes a while; keep the heartbeat going rather than look stopped.
    def beat(progress, step=None):
        watch.beat("checking", progress=progress, step=step or {"step": "check"})

    stopping = watch.pending = False

    def stop(_signum, _frame):
        nonlocal stopping
        # With its manifest the export is complete, and what is left takes a moment.
        if not stopping and not (output / "manifest.json").exists():
            stopping = True
            raise _Stop
        # Only --retry-slow goes on for longer after this, and it looks here.
        watch.stopped = True

    previous = signal.signal(signal.SIGTERM, stop), signal.signal(signal.SIGINT, stop)
    try:
        beat({"checked": 0, "records": None})
        result = finalize(output, expected=expected, options=options, program=program, beat=beat,
                          beat_seconds=beat_seconds(args), cores=args.plan.cores, tidy=tidy)
        from . import gaps  # It uses this module.

        watch.pending = args.retry_slow and bool(gaps.slow(json.loads((output / "manifest.json").read_bytes()))[0])
        if SCREEN is not None:
            SCREEN.pending = watch.pending
        return result
    except _Stop:
        raise ExportError("STOPPED", "stopped by a signal; rerun with --resume to continue") from None
    finally:
        if watch.pending:
            watch.hold(previous)
        else:
            signal.signal(signal.SIGTERM, previous[0])
            signal.signal(signal.SIGINT, previous[1])


def conclude(output: Path, args, result: dict, watch: Watch) -> dict:
    """Add what check-export says to the result of a finished export, write the SQLite file, and end the heartbeats if --retry-slow
    does not follow.

    Only this compares the export with what does not come from Ghidra. Without it an export that lacks most of a program
    would read as a good one. The export is complete already, so nothing here makes it fail."""
    from . import gaps  # It uses this module.

    # Only the check and the SQLite file can take long, and both end at a stop. A stop must not cost the result of a complete export.
    # One that comes between them is noted, for the next step or for the other try.
    previous = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)

    def note(_signum, _frame):
        watch.stopped = True

    if watch.pending:
        watch.hold(previous)
    else:
        signal.signal(signal.SIGTERM, note)
        signal.signal(signal.SIGINT, note)
    try:
        result["check"] = check = _verdict(output, args, watch, sum(count["total"] for count in result["counts"].values()))
        # The saved analysis is only needed to resume, to fill gaps, and to look at what Ghidra did not understand. It can
        # have taken days.
        if not (unusable(result) or check["state"] != "done" or gaps.listed(json.loads((output / "manifest.json").read_bytes()))):
            with suppress(OSError):
                shutil.rmtree(output / PROJECT)
            if not (output / PROJECT).exists():
                # The check still saw it, and may have sent the reader there.
                with suppress(OSError, ValueError):
                    report = json.loads((output / REPORT).read_bytes())
                    report["next"] = [step for step in report["next"] if step["code"] != "open_in_ghidra"]
                    _replace(output / REPORT, _page(report))
        result["sqlite"] = _write_sqlite(output, args, watch, sum(count["total"] for count in result["counts"].values()))
        if args.no_sqlite and result["fill_gaps"]:
            result["fill_gaps"].append("--no-sqlite")
            with suppress(OSError, ValueError):
                report = json.loads((output / REPORT).read_bytes())
                for step in report["next"]:
                    if step["code"] == "fill_gaps":
                        step["arguments"].append("--no-sqlite")
                _replace(output / REPORT, _page(report))
        # Whoever waits for the end must not take this for it. retry() tells the end itself.
        if not watch.pending and not watch.again:
            watch.beat("finished", result=result)
        return result
    finally:
        # Once the last heartbeat has told the end, a stop has nothing left to stop, and must not hide the result.
        if watch.finished:
            ignore_stops()
        else:
            signal.signal(signal.SIGTERM, previous[0])
            signal.signal(signal.SIGINT, previous[1])


def _page(report: dict) -> bytes:
    return json.dumps(report, indent=2).encode("ascii") + b"\n"


def _aside(output: Path, args, watch: Watch, command: list, *, step, records: int, env: dict | None = None,
           skip: bool = False) -> tuple[int | None, bytes, bytes]:
    """Run a step on the finished export. Return its exit code, or None after a stop, and what it wrote to stdout and stderr.

    A process of its own: if it needs more memory than there is, only that one ends. step() gets the file with its stdout."""
    stopped, child = skip, None

    def stop(_signum, _frame):
        nonlocal stopped
        stopped = watch.stopped = True
        if child is not None:
            child.kill()

    previous = signal.signal(signal.SIGTERM, stop), signal.signal(signal.SIGINT, stop)
    try:
        # Without names, so that nothing stays after a kill.
        with tempfile.TemporaryFile(dir=output) as answer, tempfile.TemporaryFile(dir=output) as errors:
            def beat():
                watch.beat("checking", progress={"checked": records, "records": records}, step=step(answer))

            beat()
            # In a session of its own, so that Ctrl+C comes here only.
            with subprocess.Popen([sys.executable, "-m", *command], cwd=profile.ROOT, start_new_session=True, stdin=subprocess.DEVNULL,
                                  stdout=answer, stderr=errors, env=env) as child:
                while True:
                    if stopped:
                        child.kill()
                    try:
                        code = child.wait(timeout=beat_seconds(args))
                        break
                    except subprocess.TimeoutExpired:
                        beat()
            answer.seek(0)
            errors.seek(0)
            return None if stopped else code, answer.read(), errors.read()
    finally:
        signal.signal(signal.SIGTERM, previous[0])
        signal.signal(signal.SIGINT, previous[1])


def _verdict(output: Path, args, watch: Watch, records: int) -> dict:
    told, why = None, "the check failed"
    try:
        (output / REPORT).unlink(missing_ok=True)
        code, answer, _ = _aside(output, args, watch, ["commands.ghidra_reader.check_page", "--json-only", str(output.resolve()), "--report"],
                                 step=lambda _: {"step": "verdict"}, records=records,
                                 # A stop that came since the export was complete ends the run before the other try, so it skips this too.
                                 skip=watch.pending and watch.stopped)
        if code is None:
            why = "the check was stopped"
        elif not code and (report := json.loads(answer)):
            told = _told(report)
            _replace(output / REPORT, _page(report))
            told["report"] = REPORT
    except Exception:  # noqa: BLE001 # An export of days must not end on this. What is known by now is told below.
        pass
    return told or {
        "state": "stopped" if why.endswith("stopped") else "failed", "verdict": None, "percent_of_code": None, "functions": None, "findings": [],
        "worst": [], "headline": UNCHECKED.format(f", because {why}"), "report": None}


def _sqlite_step(answer) -> dict:
    """How far the SQLite file is, from the last whole line that its writer wrote."""
    step = {"step": "sqlite"}
    with suppress(OSError, ValueError, KeyError, TypeError, IndexError):
        # Not seek(): the writer has the same position in this file.
        size = os.fstat(answer.fileno()).st_size
        said = json.loads(os.pread(answer.fileno(), 4096, max(0, size - 4096)).split(b"\n")[-2])
        step |= {"detail": said["part"], "done": said["done"], "total": said["total"]}
    return step


def _write_sqlite(output: Path, args, watch: Watch, records: int) -> dict:
    """Write the SQLite file, or bring the one of an earlier run up to date. The JSON export is whole without it."""
    from commands import ghidra_sqlite  # Only this step needs it.

    file = output.resolve() / SQLITE
    state, why, moved = "off" if args.no_sqlite else "stopped" if watch.stopped else "failed", None, None
    if state != "failed":
        # A run before this one can have been killed here.
        with suppress(OSError, ghidra_sqlite.Problem):
            if os.path.lexists(f"{file}.new"):
                with ghidra_sqlite._locked(file):
                    pass
    else:
        try:
            # What SQLite sorts can be larger than /tmp.
            env = {**os.environ, "SQLITE_TMPDIR": str(file.parent)}
            code, answer, errors = _aside(output, args, watch, ["commands.ghidra_sqlite", "save", "--progress", str(file.parent), str(file)],
                                          step=_sqlite_step, records=records, env=env, skip=watch.stopped)
            state = "stopped" if code is None else "failed" if code else "done"
            for line in answer.splitlines():
                if line.startswith(b'{"moved":'):
                    with suppress(ValueError):
                        moved = json.loads(line)["moved"]
            if state == "failed":
                said = errors.decode("utf-8", "replace").strip().splitlines()
                why = ("it was ended from outside, perhaps because the memory ran out" if code < 0 else shown_text(said[-1])[:500] if said else None)
                room = free_space(output)
                if why is None and room is not None and room < 1 << 20:
                    why = "the disk is full"    # Then what the writer says has no room either.
            if state != "done":
                # A process that was killed leaves half a file.
                with ghidra_sqlite._locked(file):
                    pass
                if ghidra_sqlite.holds(file, output):
                    state, why = "done", None   # Only what came after the file did not end.
        except Exception as exc:  # noqa: BLE001 # An export of days must not end on this.
            state, why = "failed", why or (shown_text(str(exc))[:500] if isinstance(exc, ghidra_sqlite.Problem) else type(exc).__name__)
    if state == "done":
        with suppress(OSError, ValueError):
            why = export_source.File(file).unproven()
    return {"state": state, "file": SQLITE if state == "done" else None, "message": why,
            # One of this export before --fill-gaps or --retry-slow changed it.
            "old_file": state != "done" and file.exists() and not ghidra_sqlite.holds(file, output),
            # The new name of a file that could not be used.
            "moved": moved}


def half_sqlite(output: Path) -> str:
    """Delete what a kill during the SQLite step left in a complete export, and say how to make the file."""
    from commands import ghidra_sqlite

    file = output.resolve() / SQLITE
    if not os.path.lexists(f"{file}.new"):
        return ""
    try:
        with ghidra_sqlite._locked(file):
            pass
    except (ghidra_sqlite.Problem, OSError):
        return ""   # Another run is writing it.
    return (f" The last run was ended while it wrote {SQLITE}. To make that file, run python3.12 -m commands.ghidra_sqlite save "
            f"EXPORT EXPORT/{SQLITE} in a checkout of SPT, with the folder of this export in place of EXPORT.")


def sqlite_note(result: dict) -> str | None:
    """What a person must know about the SQLite file."""
    made = result["sqlite"]
    moved = f" The {SQLITE} that was there can't be brought up to date, and is now {shown(made['moved'])}." if made["moved"] else ""
    if made["state"] == "done":
        warning = f" {made['message']}" if made["message"] else ""
        return (f"{SQLITE} has all of the export in one file that you can search and ask in SQL, in its folder for example with: "
                f"python3.12 -m sqlite3 {SQLITE} \"SELECT name FROM function LIMIT 5\". It is experimental.{moved}{warning}")
    old = f" The {SQLITE} that is there is older than the export." if made["old_file"] else ""
    if made["state"] == "off":
        return old.strip() or None
    why = "you stopped it" if made["state"] == "stopped" else made["message"] or "that step failed"
    return f"{SQLITE} was not written: {why}{'' if why[-1:] in '.?!' else '.'} The export is complete without it.{old}{moved}"


def _told(report: dict) -> dict:
    """What the result of an export says of the report of the check."""
    grades, bad = None, []
    if report["code"]:
        grades = report["code"]["by_grade"]
        # The export itself names what ran out of time or failed. These would hide the ones that nothing else tells.
        bad = [item for item in report["code"]["largest_with_problems"] if item["grade"] in (trust.NONE, trust.UNUSABLE, trust.PARTIAL)]
    return {"state": "done", "verdict": report["verdict"], "headline": report["headline"],
            # The share of the code whose C seems whole, and how many functions have which grade. Null without functions.
            "percent_of_code": grades and grades["good"]["percent_of_code"],
            "functions": grades and {grade: count["functions"] for grade, count in grades.items()},
            # The functions that lost the most code come first.
            "findings": report["findings"], "worst": bad[:5], "report": None}


def execute(args) -> dict:
    global SCREEN
    try:
        SCREEN = screen(args)
        return run(args)
    except (ExportError, local_mcp.LocalMcpError):
        raise
    except local_batch.batch.BatchError as exc:
        raise ExportError("INVALID_INPUT", str(exc)) from None
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        if isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise ExportError("EXPORT_FAILED", f"the disk is full, at {escape(str(args.output))} or at the scratch directory "
                                               f"{escape(str(args.scratch_dir))}; make room, then rerun with --resume") from None
        if isinstance(exc, PermissionError):
            raise ExportError("EXPORT_FAILED", f"user {os.getuid()} may not write to or read {escape(str(exc.filename or args.output))}. Run the "
                                               "container as the owner of that folder, with --user. If you may use it through a group, "
                                               "add --group-add with the number of the group") from None
        raise ExportError("EXPORT_FAILED", FAILED) from None
