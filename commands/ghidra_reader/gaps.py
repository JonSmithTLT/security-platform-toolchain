"""Export again only the items of a finished export that failed, `export-verbose --fill-gaps`.

An export with gaps keeps its saved analysis. The script reads that analysis again, writes the records of the listed
items into gaps/ in the export directory, and this module puts them in the place of the old ones. Until every new part
is on the disk the export stays as it is. Then the file gaps/ready says that the change goes on, also after a stop. A run
that is stopped earlier leaves its finished items in gaps/, and the next one takes them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import tempfile
import time
from contextlib import suppress
from pathlib import Path

from commands import replay_command, spt_settings

from . import cores, local_batch, local_mcp, runtime
from . import verbose_export as ve


FOLDER = "gaps"
READY = "ready"
IMAGE = "registry.internal/security-platform/spt-ghidra-reader:latest"
# An item that ran out of time gets this many times its last limit in the printed command.
MORE = 5
MAX_ITEM_SECONDS = ve.DAY
# What every record with a gap has in its line, whatever else it says. The script writes JSON without spaces.
MARKS = (b'"status":"timed_out"', b'"status":"error"', b'"c":null')


def listed(manifest: dict) -> list[tuple[str, str]]:
    """The kind and id of each item that has no record, or a function without its C."""
    return ([(item["kind"], item["id"]) for item in (*manifest["timeouts"], *manifest["errors"])]
            + [("function", item["id"]) for item in manifest["decompile_errors"]])


def arguments(output: Path, manifest: dict) -> list[str] | None:
    """What to give the reader to fill the gaps, with more of what was missing. None without gaps, or without the analysis."""
    if not listed(manifest) or not ve._project_saved(output):
        return None
    options = manifest["options"]
    seconds = options["function_seconds"]
    if manifest["timeouts"]:
        seconds = min(MAX_ITEM_SECONDS, seconds * MORE)
    seconds = max(1, round(seconds))
    words = ["export-verbose", "--output", str(output), "--fill-gaps", "--function-timeout",
             spt_settings.time_text(seconds)]
    if any(item["type"] == "java.lang.OutOfMemoryError" for item in manifest["errors"]) and options.get("heap_mb"):
        words += ["--heap-mb", str(min(ve.MAX_HEAP_MB, 2 * options["heap_mb"]))]
    return words


def command(output: Path, words: list[str], mounts=None) -> tuple[list[str], str]:
    """The whole command for a person, and what to replace in it. Outside of a container only the words for the reader."""
    if mounts is None:
        try:
            mounts = replay_command.read_mounts(
                replay_command.MOUNTINFO.read_text(encoding="utf-8", errors="surrogateescape"))
        except OSError:
            mounts = []
    mount = replay_command.mount_of(str(output), mounts)
    if mount is None or replay_command.UNFIT.search(mount.place):
        return [shlex.join(words)], "Give this to the reader in the way that you started the export."
    found = replay_command.host_folder(mount, mounts)
    folder = found or "YOUR_FOLDER"
    note = "" if found else f"Replace YOUR_FOLDER with the folder that you mounted at {mount.place}. "
    return ([
        "docker run --rm -t --network none --read-only --cap-drop ALL \\",
        '    --security-opt no-new-privileges --user "$(id -u):$(id -g)" \\',
        "    --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \\",
        f"    -v {shlex.quote(f'{folder}:{mount.place}')} \\",
        f"    {IMAGE} \\",
        f"    {shlex.join(words)}",
    ], note + "If your image has another name, put it in.")


def fill(args) -> dict:
    """Export the listed items again and return the new result of the whole export."""
    local_mcp.ensure_no_server_env()
    ve.check_options(args)
    ve.require(args.file is None and args.repository is None and args.path is None and args.revision is None
               and args.backend_log is None and not args.resume and not args.no_analysis and args.kinds == "all",
               "INVALID_ARGUMENT", "--fill-gaps reads the saved analysis in --output, so give it no program, and no "
                                   "--kinds, --resume or --no-analysis")
    if args.heap_mb is None:
        args.heap_mb = local_batch.default_heap_mb()
    args.plan = cores.plan(args.cores, local_batch.memory_mb(), args.heap_mb)
    if ve.SCREEN is not None:
        ve.say(args.plan.says())
    output = args.output
    ve.require(not output.is_symlink(), "INVALID_DESTINATION", "--output must not be a symlink")
    ve.require(output.is_dir(), "INVALID_CHECKPOINT", "--fill-gaps needs an existing export directory")
    watch = ve.Watch(output, run_started=ve.now_text(), started=time.monotonic(), limits={"export": args.total_seconds})
    with ve._locked(output):
        try:
            return _fill(args, output, watch)
        except ve.ExportError as exc:
            if watch.phase is not None:
                # A refused run leaves every file as it was, the heartbeat included.
                watch.beat("stopped" if exc.code in ("STOPPED", "TIME_LIMIT") else "failed")
            message = exc.message.replace("rerun with --resume", "rerun with --fill-gaps")
            raise ve.ExportError(exc.code, message.replace("then resume", "then rerun with --fill-gaps")) from None


def _fill(args, output: Path, watch) -> dict:
    folder = output / FOLDER
    if (folder / READY).is_file():
        # The last run was stopped while it put the new records in place. Its work is done, so end that first.
        return _put_in_place(args, output, watch)
    manifest = _manifest(output)
    data = _checked(output, manifest)
    items = listed(manifest)
    ve.require(items, "ALREADY_COMPLETE", "this export has no gaps to fill")
    ve.require(ve._project_saved(output), "INVALID_CHECKPOINT",
               "the saved analysis is not in the export directory any more; start a new export")
    if ve.SCREEN is not None:
        ve.SCREEN.starts["export"] = (
            f"Exporting {len(items):,} item{'' if len(items) == 1 else 's'} again, each for up to "
            f"{ve.span(int(args.function_seconds)) if args.function_seconds >= 1 else 'a second'} (--function-timeout). "
            "The export stays as it is until they are done. You can stop with Ctrl+C and go on later with the same command.")
    earlier = _earlier(output, folder, data)
    done = {key for key, (*_, good) in _new_records(earlier, set(items)).items() if good == 2}
    todo = [key for key in items if key not in done]
    # The ones that ended without C. Most often they are too large for Ghidra's own limits.
    large = {item["id"] for item in manifest["decompile_errors"]}
    # A record that took an hour is worth a checkpoint of its own.
    args.checkpoint_every = 1
    options = {**manifest["options"], "function_seconds": float(args.function_seconds), "total_seconds": args.total_seconds,
               "checkpoint_every": args.checkpoint_every, "heartbeat_seconds": args.heartbeat_seconds,
               "part_mib": args.part_mib, "heap_mb": args.heap_mb, "cores": args.plan.cores,
               "stall_function": args.stall_function}
    run = {"started": watch.run_started, "options": options, "resumed_from": None, "analysis": None}
    if todo:
        _export(args, output, folder, manifest, data, todo, sorted(large & {item for _, item in todo}), run, watch)
        earlier.append(folder)
    _make_parts(output, folder, earlier, data, set(items), run)
    return _put_in_place(args, output, watch)


def _export(args, output: Path, folder: Path, manifest: dict, data: dict, todo: list, large: list, run: dict, watch) -> None:
    """Let the script write the records of the items into gaps/."""
    with tempfile.TemporaryDirectory(prefix="spt-verbose-", dir=local_batch._require_dir(args.scratch_dir, "scratch directory")) as scratch:
        root = Path(scratch)
        os.chmod(root, 0o700)
        env = ve.prepare_launch(args, root)
        code, offset, state = ve.launch_export(
            args, root=root, env=env, output=output, watch=watch, records=folder, only=todo, large=large, fingerprint=data["fingerprint"],
            program=None if manifest.get("source") else manifest["program"]["file_name"],
            find=manifest["identity"]["analysis"] != "disabled", expected=manifest["identity"], kinds=data["kinds"],
            runs=[run], analysis=data["analysis"], sequence=1, resume=None)
        if state == "mismatch":
            raise ve.ExportError("CHECKPOINT_MISMATCH", "the saved analysis differs from the export; start a new export")
        if state not in ("complete", "stopped"):
            raise ve._failed("Ghidra did not finish; the export is as it was; see logs/analyzeHeadless.log, then resume",
                             code, output / "logs" / "analyzeHeadless.log", offset, args.heap_mb, (output, root))


def _earlier(output: Path, folder: Path, data: dict) -> list[Path]:
    """What stopped runs have finished, the oldest first. Anything else in gaps/ goes."""
    ve.require(not folder.is_symlink() and (folder.is_dir() or not folder.exists()), "INVALID_CHECKPOINT",
               f"{FOLDER} in the export directory is not a folder")
    folder.mkdir(mode=0o700, exist_ok=True)
    shutil.rmtree(folder / "new", ignore_errors=True)
    kept = []
    stopped = sorted(folder.glob("stopped-[0-9][0-9][0-9][0-9][0-9]"))
    if (folder / "checkpoint.json").is_file():
        number = int(stopped[-1].name[-5:]) + 1 if stopped else 1
        last = folder / f"stopped-{number:05d}"
        last.mkdir(mode=0o700)
        os.replace(folder / "checkpoint.json", last / "checkpoint.json")
        with suppress(FileNotFoundError):
            os.replace(folder / "records", last / "records")
        stopped.append(last)
    shutil.rmtree(folder / "records", ignore_errors=True)
    for run in stopped:
        try:
            made = ve.load_checkpoint(run)
            good = made["fingerprint"] == data["fingerprint"] and made["identity"] == data["identity"] and all(
                ve._prefix_sha256(run / part["path"], part["bytes"]) == part["sha256"] for part in made["parts"])
        except (ve.ExportError, OSError):
            good = False
        if good:
            kept.append(run)
        else:
            shutil.rmtree(run, ignore_errors=True)
    return kept


def _new_records(folders: list[Path], items: set) -> dict:
    """Where the best new record of each item is, and how good it is. Not the record: a large one has many megabytes."""
    validator = ve._validator(ve.RECORD_SCHEMA)
    new = {}
    for folder in folders:
        for part in ve.load_checkpoint(folder)["parts"]:
            with (folder / part["path"]).open("rb") as stream:
                for _ in range(part["records"]):
                    at = stream.tell()
                    record = json.loads(stream.readline())
                    key = record["kind"], record["id"]
                    ve.require(validator.is_valid(record) and key in items, "INVALID_EXPORT",
                               "a new record is not valid; the export is as it was")
                    if key not in new or _good(record) >= new[key][2]:
                        new[key] = folder / part["path"], at, _good(record)
    return new


def _manifest(output: Path) -> dict:
    path = output / "manifest.json"
    ve.require(path.is_file() and not path.is_symlink(), "INVALID_CHECKPOINT",
               "this export has no manifest, so it is not complete; use --resume first")
    return _read(path)


def _read(path: Path) -> dict:
    try:
        manifest = json.loads(path.read_bytes())
    except (OSError, ValueError):
        raise ve.ExportError("INVALID_CHECKPOINT", "the manifest is not valid JSON") from None
    ve.require(ve._validator(ve.MANIFEST_SCHEMA).is_valid(manifest), "INVALID_CHECKPOINT",
               "the manifest does not match its schema")
    return manifest


def _checked(output: Path, manifest: dict) -> dict:
    """The checkpoint of the finished export. Refuse one that this reader did not make, or that is not whole."""
    data = ve.load_checkpoint(output)
    made = {"version": runtime.VERSION, "candidate": ve.candidate(), "build_sha256": runtime.build_id()}
    ve.require(manifest["identity"]["reader"] == made and manifest["identity"]["ghidra"] == ve._ghidra_version(),
               "CHECKPOINT_MISMATCH", "another version of the image made this export; fill its gaps with that one")
    ve.require(data["state"] == "complete" and data["identity"] == manifest["identity"]
               and data["parts"] == manifest["parts"], "CHECKPOINT_MISMATCH", "the manifest and the checkpoint do not belong together")
    for part in data["parts"]:
        path = output / part["path"]
        info = ve._regular(path, "INVALID_CHECKPOINT", "a part is missing")
        ve.require(info.st_size == part["bytes"] and ve._prefix_sha256(path, part["bytes"]) == part["sha256"],
                   "INVALID_CHECKPOINT", "a part differs from the manifest")
    return data


def _good(record: dict) -> int:
    """2 for a whole record, 1 for a function without its C, 0 for an item that failed."""
    if record["status"] != "complete":
        return 0
    return 1 if record["kind"] == "function" and not record["is_external"] and record["decompiled"]["c"] is None else 2


def _make_parts(output: Path, folder: Path, made: list[Path], data: dict, items: set, run: dict) -> None:
    """Write each part that changes, with the new records in it, and the checkpoint that names them. Then say so."""
    new = _new_records(made, items)
    left, filled = set(items), 0
    fresh = folder / "new"
    (fresh / "records").mkdir(parents=True, mode=0o700)
    parts = []
    for part in data["parts"]:
        if not any(kind == part["kind"] for kind, _ in items):
            parts.append(part)
            continue
        target, checksum, size, better = fresh / part["path"], hashlib.sha256(), 0, 0
        with (output / part["path"]).open("rb") as stream, target.open("xb") as out:
            for line in stream:
                if any(mark in line for mark in MARKS):
                    record = json.loads(line)
                    key = record["kind"], record["id"]
                    left.discard(key)
                    if key in new and new[key][2] >= _good(record):
                        path, at, good = new[key]
                        better += good > _good(record)
                        with path.open("rb") as source:
                            source.seek(at)
                            line = source.readline()
                checksum.update(line)
                size += len(line)
                out.write(line)
            out.flush()
            os.fsync(out.fileno())
        filled += better
        parts.append({**part, "bytes": size, "sha256": checksum.hexdigest()})
    ve.require(not left, "INVALID_EXPORT", "an item of the manifest is not in the records; the export is as it was")
    run = {**run, "gaps": {"items": len(items), "filled": filled}}
    ve._replace(fresh / "checkpoint.json", ve.canonical({
        **data, "parts": parts, "runs": [*data["runs"], run], "sequence": data["sequence"] + 1, "updated": ve.now_text()}) + b"\n")
    ve._replace(folder / READY, b"")


def _put_in_place(args, output: Path, watch) -> dict:
    """Every step of this can come a second time, because a run can be stopped at any of them."""
    folder = output / FOLDER
    fresh = folder / "new"
    # Without its manifest nobody takes the export for a finished one while its parts change.
    with suppress(FileNotFoundError):
        os.replace(output / "manifest.json", folder / "manifest.json")
    old = _read(folder / "manifest.json")
    for path in sorted((fresh / "records").iterdir()):
        ve.require(ve.PART.fullmatch("records/" + path.name), "INVALID_CHECKPOINT", "unexpected file in the gaps directory")
        os.replace(path, output / "records" / path.name)
    with suppress(FileNotFoundError):
        os.replace(fresh / "checkpoint.json", output / "checkpoint.json")
    options = ve.load_checkpoint(output)["runs"][-1]["options"]
    program = {"name": old["program"]["file_name"], "size": old["program"]["size"], "sha256": old["program"]["sha256"],
               "source": old.get("source")}
    result = ve._finish(output, args, expected=old["identity"], options=options, program=program, watch=watch)
    shutil.rmtree(folder, ignore_errors=True)
    return result
