"""Verbose, resumable JSON Lines export of one local program (experimental).

Ghidra runs the packaged SptVerboseExport.java post-script. The script writes records in parts,
a checkpoint after every N items and a progress file. This module owns the identity check,
resume preparation, the heartbeat, the time limits and the final manifest.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import platform
import re
import signal
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft7Validator

from . import local_batch, local_mcp, profile, runtime


FORMAT = "spt.ghidra-verbose/1-draft"
CHECKPOINT_FORMAT = "spt.ghidra-verbose-checkpoint/1-draft"
HEARTBEAT_FORMAT = "spt.ghidra-verbose-heartbeat/1-draft"
SCRIPT = Path(__file__).with_name("SptVerboseExport.java")
RECORD_SCHEMA = profile.ROOT / "schemas/ghidra-verbose-record.schema.json"
MANIFEST_SCHEMA = profile.ROOT / "schemas/ghidra-verbose-manifest.schema.json"
# Kinds in the order the script exports them. The filter names are plural, the record kinds singular.
ORDER = ("data_type", "string", "global", "function")
FILTERS = {"data-types": "data_type", "strings": "string", "globals": "global", "functions": "function"}
PART = re.compile(r"records/(data_type|string|global|function)-[0-9]{5}\.jsonl")
DIGEST = re.compile(r"[0-9a-f]{64}")
DEFAULT_TOTAL_SECONDS = 48 * 3600
MAX_TOTAL_SECONDS = 14 * 24 * 3600
DEFAULT_FUNCTION_SECONDS = 120.0
DEFAULT_ANALYSIS_SECONDS = 6 * 3600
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
        help="experimental: verbose, resumable JSON Lines export of one local binary",
    )
    export.add_argument("file", type=Path, help="local binary file to analyze and export")
    export.add_argument("--output", type=Path, required=True,
                        help="new export directory, or an existing one with --resume")
    export.add_argument("--resume", action="store_true",
                        help="continue an interrupted export in --output from its last checkpoint")
    export.add_argument("--kinds", default="all",
                        help="comma list of functions, data-types, strings, globals, or all (default)")
    export.add_argument("--function-seconds", type=float, default=DEFAULT_FUNCTION_SECONDS,
                        help="time limit for one item, 1-86400 (default 120)")
    export.add_argument("--total-seconds", type=int, default=DEFAULT_TOTAL_SECONDS,
                        help=f"time limit for this run, 60-{MAX_TOTAL_SECONDS} (default {DEFAULT_TOTAL_SECONDS}, 48 hours)")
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
    require(not unknown, "INVALID_ARGUMENT", "--kinds accepts functions, data-types, strings, globals or all")
    chosen = {FILTERS[name] for name in names}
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
    for name, value, low, high in ranges:
        require(low <= value <= high, "INVALID_ARGUMENT", f"{name} must be between {low} and {high}")
    stall = args.stall_function
    require(stall is None or (stall.strip() == stall and 0 < len(stall) <= 200 and stall.isprintable()),
            "INVALID_ARGUMENT", "--stall-function must be a printable function name")
    return parse_kinds(args.kinds)


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def identity(*, program: dict, kinds, function_seconds: float, analysis: bool, build_sha256: str,
             ghidra: str) -> dict:
    """Everything that changes record content. Time budgets and the checkpoint interval do not."""
    return {
        "format": FORMAT,
        "program": {"sha256": program["sha256"], "size": program["size"]},
        "kinds": list(kinds),
        "function_seconds": float(function_seconds),
        "analysis": "enabled" if analysis else "disabled",
        "reader": {"version": runtime.VERSION, "build_sha256": build_sha256},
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


def prepare_resume(output: Path, expected: dict) -> dict:
    """Refuse a different program or profile, then cut every part back to the checkpoint."""
    data = load_checkpoint(output)
    require(data["identity"] == expected and data["identity_sha256"] == identity_sha256(expected),
            "CHECKPOINT_MISMATCH", "checkpoint is for a different program, build or export options")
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


def script_config(*, output: Path, status: Path, kinds, args, deadline_ms: int, expected: dict,
                  options: dict, run_started: str, resume: dict | None) -> dict:
    values = {
        "output": str(output),
        "status": str(status),
        "kinds": ",".join(kinds),
        "function_ms": max(1, int(round(args.function_seconds * 1000))),
        "deadline_ms": deadline_ms,
        "checkpoint_every": args.checkpoint_every,
        "heartbeat_ms": args.heartbeat_seconds * 1000,
        "part_bytes": args.part_mib * 1024 * 1024,
        "stall_function": args.stall_function or "",
        "identity": canonical(expected).decode("ascii"),
        "identity_sha256": identity_sha256(expected),
        "run_started": run_started,
        # Each run records its own options, so a test option used on an earlier run stays visible.
        "run_options": canonical(options).decode("ascii"),
        "resume": "true" if resume is not None else "false",
        "previous_runs": canonical(resume["runs"] if resume else []).decode("ascii"),
    }
    if resume is not None:
        values["resume.fingerprint"] = resume["fingerprint"]
        values["resume.kind"] = resume["next"]["kind"] or ""
        values["resume.index"] = resume["next"]["index"]
        values["resume.sequence"] = resume["sequence"]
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


def heartbeat(output: Path, phase: str, run_started: str, started: float, *, emit: bool = True) -> dict:
    progress = _read_json(output / ".progress.json")
    beat = {
        "format": HEARTBEAT_FORMAT,
        "phase": "export" if phase == "running" and progress is not None else
                 ("analysis" if phase == "running" else phase),
        "updated": _now(),
        "run_started": run_started,
        "elapsed_seconds": int(time.monotonic() - started),
        "progress": progress,
    }
    _replace(output / "heartbeat.json", canonical(beat) + b"\n")
    if emit:
        os.write(2, canonical(beat) + b"\n")
    return beat


def finalize(output: Path, *, expected: dict, options: dict, program: dict) -> dict:
    """Check every part against the checkpoint and the record schema, then write the manifest."""
    data = load_checkpoint(output)
    require(data["identity"] == expected, "CHECKPOINT_MISMATCH", "checkpoint is for a different export")
    require(data["state"] == "complete" and data["next"]["kind"] is None,
            "INVALID_CHECKPOINT", "the export is not complete")
    validator = _validator(RECORD_SCHEMA)
    counts = {kind: {"total": data["totals"][kind], "complete": 0, "timed_out": 0, "error": 0}
              for kind in data["kinds"]}
    timeouts, errors, undecompiled, seen = [], [], [], set()
    for part in data["parts"]:
        path = output / part["path"]
        info = _regular(path, "INVALID_EXPORT", "a part is missing")
        require(info.st_size == part["bytes"], "INVALID_EXPORT", "a part differs from the checkpoint")
        checksum, number = hashlib.sha256(), 0
        with path.open("rb") as stream:
            for line in stream:
                checksum.update(line)
                number += 1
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
    profile_sha = None
    with suppress(Exception):
        profile_sha = profile.profile_id(profile.load(profile.DEFAULT))
    manifest = {
        "format": FORMAT,
        "state": "complete",
        "created": _now(),
        "program": {**data["program"], "file_name": program["name"], "size": program["size"],
                    "sha256": program["sha256"]},
        "tools": {
            "reader": runtime.VERSION,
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
        "kinds": data["kinds"],
        "counts": counts,
        "timeouts": timeouts,
        "errors": errors,
        "decompile_errors": undecompiled,
        "parts": data["parts"],
        "runs": data["runs"],
        "record_schema": "schemas/" + RECORD_SCHEMA.name,
    }
    problems = sorted(_validator(MANIFEST_SCHEMA).iter_errors(manifest), key=str)
    require(not problems, "INVALID_EXPORT", "manifest does not match its schema")
    encoded = json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True).encode("ascii") + b"\n"
    _replace(output / "manifest.json", encoded)
    return {
        "state": "complete",
        "output": str(output),
        "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
        "counts": counts,
        "timeouts": len(timeouts),
        "errors": len(errors),
        "decompile_errors": len(undecompiled),
        "analysis_timed_out": data["program"]["analysis_timed_out"],
        "parts": len(data["parts"]),
        "runs": len(data["runs"]),
        "format": FORMAT,
    }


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


def _prepare_output(output: Path, resume: bool) -> None:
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
        output.mkdir(mode=0o700)


def _ghidra_version() -> str:
    with suppress(Exception):
        return profile.load(profile.DEFAULT)["ghidra"]["version"]
    return "unknown"


def _run_ghidra(command, env, cwd, log_path: Path, *, output: Path, run_started: str, started: float,
                heartbeat_seconds: int, hard_deadline: float) -> int:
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
                        heartbeat(output, "running", run_started, started)
                        if time.monotonic() > hard_deadline:
                            with suppress(ProcessLookupError):
                                os.killpg(child.pid, signal.SIGKILL)
                            child.wait()
                            raise ExportError("TIME_LIMIT",
                                              "the run passed its time limit; rerun with --resume to continue")
            finally:
                signal.signal(signal.SIGTERM, previous[0])
                signal.signal(signal.SIGINT, previous[1])


def run(args) -> dict:
    local_mcp.ensure_no_server_env()
    kinds = check_options(args)
    output = args.output
    _prepare_output(output, args.resume)
    started = time.monotonic()
    run_started = _now()
    deadline_ms = int(time.time() * 1000) + args.total_seconds * 1000
    options = {
        "kinds": list(kinds),
        "function_seconds": float(args.function_seconds),
        "total_seconds": args.total_seconds,
        "checkpoint_every": args.checkpoint_every,
        "heartbeat_seconds": args.heartbeat_seconds,
        "part_mib": args.part_mib,
        "analysis": "disabled" if args.no_analysis else "enabled",
        "analysis_seconds": args.analysis_seconds,
        "stall_function": args.stall_function,
    }
    with _locked(output):
        scratch_base = local_batch._require_dir(args.scratch_dir, "scratch directory")
        with tempfile.TemporaryDirectory(prefix="spt-verbose-", dir=scratch_base) as scratch:
            root = Path(scratch)
            os.chmod(root, 0o700)
            (root / "input").mkdir()
            target = root / "input" / args.file.name
            sha256 = local_batch._stage_binary(args.file, target, args.max_file_mib)
            program = {"name": args.file.name, "sha256": sha256, "size": target.stat().st_size}
            expected = identity(program=program, kinds=kinds, function_seconds=args.function_seconds,
                                analysis=not args.no_analysis, build_sha256=runtime.build_id(),
                                ghidra=_ghidra_version())
            resume = prepare_resume(output, expected) if args.resume else None
            if resume is not None and resume["state"] == "complete":
                # Stopped after the last checkpoint but before the manifest: only finish.
                return finalize(output, expected=expected, options=options, program=program)
            with suppress(FileNotFoundError):
                (output / ".progress.json").unlink()
            (output / "logs").mkdir(mode=0o700, exist_ok=True)
            scripts = root / "scripts"
            scripts.mkdir()
            (scripts / SCRIPT.name).write_bytes(SCRIPT.read_bytes())
            status = root / "status.txt"
            config = root / "export.properties"
            config.write_bytes(_properties(script_config(
                output=output.resolve(), status=status, kinds=kinds, args=args, deadline_ms=deadline_ms,
                expected=expected, options=options, run_started=run_started, resume=resume)))
            project = root / "project"
            project.mkdir()
            command = [local_batch.ANALYZE_HEADLESS, str(project), "spt-verbose", "-import", str(target)]
            if args.no_analysis:
                command.append("-noanalysis")
            command += ["-analysisTimeoutPerFile", str(args.analysis_seconds), "-max-cpu", str(args.max_cpu),
                        "-deleteProject", "-scriptPath", str(scripts), "-postScript", SCRIPT.name, str(config)]
            heartbeat(output, "running", run_started, started)
            hard_deadline = started + args.total_seconds + args.function_seconds + STOP_GRACE_SECONDS
            _run_ghidra(command, local_batch._child_env(root), root, output / "logs" / "analyzeHeadless.log",
                        output=output, run_started=run_started, started=started,
                        heartbeat_seconds=args.heartbeat_seconds, hard_deadline=hard_deadline)
            outcome = status.read_text(encoding="ascii").split() if status.is_file() else []
        state = outcome[0] if outcome else None
        if state == "complete":
            # Checking a large export takes a while; say so rather than look finished.
            heartbeat(output, "checking", run_started, started)
            result = finalize(output, expected=expected, options=options, program=program)
            heartbeat(output, "finished", run_started, started)
            return result
        heartbeat(output, "stopped" if state == "stopped" else "failed", run_started, started)
        if state == "mismatch":
            raise ExportError("CHECKPOINT_MISMATCH",
                              "the analyzed program differs from the checkpoint; start a new export")
        if state == "stopped":
            raise ExportError("TIME_LIMIT", "the run reached --total-seconds; rerun with --resume to continue")
        raise ExportError("EXPORT_FAILED", "Ghidra did not finish the export; see logs/analyzeHeadless.log")


def execute(args) -> dict:
    try:
        return run(args)
    except (ExportError, local_mcp.LocalMcpError):
        raise
    except local_batch.batch.BatchError as exc:
        raise ExportError("INVALID_INPUT", str(exc)) from None
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ExportError("EXPORT_FAILED", "the export failed; check the output directory and scratch space") from None
