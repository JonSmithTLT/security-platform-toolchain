"""Export again only the items of a finished export that failed, `export-verbose --fill-gaps`.

An export with gaps keeps its saved analysis. The script reads that analysis again and writes the records of the listed
items into a folder of this run, gaps/run-00001. This module then puts them in the place of the old ones. In this order,
so that a stop at any moment leaves an export that is whole, or that the next run finishes:

1. gaps/new/ gets every part that changes. Until here a stop leaves the export as it was, and gaps/ has what is done.
2. gaps/ready.json, the new checkpoint, appears in one step. From here on the change goes on, whoever runs next.
3. The old manifest moves to gaps/, the new parts and the checkpoint take their places, and the new manifest is made.
4. gaps/ becomes gaps-done/ in one step, and is deleted.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import signal
import stat
import time
from contextlib import suppress
from pathlib import Path
from typing import NamedTuple

from commands import replay_command, spt_settings

from . import cores, export_source, local_batch, local_mcp, runtime, trust
from . import verbose_export as ve


FOLDER, OLD_FOLDER = "gaps", "gaps-done"
READY = "ready.json"
RUN = re.compile(r"run-[0-9]{5}")
MAX_MANIFEST_BYTES = 4 * ve.MAX_CHECKPOINT_BYTES
# An item that ran out of time gets this many times its last limit in the printed command.
MORE = 5
MAX_ITEM_SECONDS = ve.DAY
MEMORY = "java.lang.OutOfMemoryError"
WHOLE = 3
# How the message begins when only --retry-slow was stopped.
WHOLE_EXPORT = "the export is complete, but "
# What every record with a gap has in its line, whatever else it says. The script writes JSON without spaces.
MARKS = (b'"status":"timed_out"', b'"status":"error"', b'"c":null', b'"limit_seconds":',
         b'"out_of_memory":true')


def listed(manifest: dict) -> list[tuple[str, str]]:
    """The kind and id of each item that has no record, a function without its C, or one for which better C needs more time."""
    return ([(item["kind"], item["id"]) for item in (*manifest["timeouts"], *manifest["errors"])]
            + [("function", item["id"]) for item in (*manifest["decompile_errors"], *_hurried(manifest))])


def _hurried(manifest: dict) -> list[dict]:
    """Functions with C that can't be used, or without its uses of memory, where time or memory ran out during another try."""
    return [item for item in manifest.get("untrusted_c", ()) if _poor(item) and ("limit_seconds" in item or "out_of_memory" in item)]


def _poor(item: dict | None) -> bool:
    return item is not None and (item["grade"] == "unusable" or trust.NO_USES in item["reasons"])


def _late_items(manifest: dict) -> dict[tuple[str, str], float]:
    """Each item for which the time ran out, with the limit that it had."""
    default = manifest["options"]["function_seconds"]
    return ({(item["kind"], item["id"]): item.get("limit_seconds") or default for item in manifest["timeouts"]}
            | {("function", item["id"]): item["limit_seconds"]
               for item in (*manifest["decompile_errors"], *_hurried(manifest)) if "limit_seconds" in item})


def slow(manifest: dict) -> tuple[set[tuple[str, str]], float]:
    """The items that --retry-slow tries again, and the time that each gets."""
    late = _late_items(manifest)
    seconds = min(MAX_ITEM_SECONDS, max(late.values(), default=0) * MORE)
    return {key for key, limit in late.items() if limit < seconds}, seconds


def _last_gaps(manifest: dict) -> dict:
    """What the last run with --fill-gaps came to, together with its --retry-slow."""
    *_, before, last = [{}, *manifest["runs"]]
    found = last.get("gaps") or {}
    if found and before.get("gaps") and found.get("retry"):
        # The other try had only items that the first one had too.
        return {**found, "items": before["gaps"]["items"], "filled": before["gaps"]["filled"] + found["filled"],
                "out_of_memory": before["gaps"]["out_of_memory"] + found["out_of_memory"]}
    return found


def arguments(output: Path, manifest: dict) -> list[str] | None:
    """What to give the reader to fill the gaps, with more of what was missing. None where that has no use."""
    if not listed(manifest) or not ve._project_saved(output):
        return None
    # A function that has everything but its C keeps that record when it fails again, so timeouts and errors don't list it.
    last, options = _last_gaps(manifest), manifest["options"]
    late = list(_late_items(manifest).values())
    if last.get("timed_out"):
        late.append(last["limit_seconds"])
    seconds = min(MAX_ITEM_SECONDS, max(late) * MORE) if late else options["function_seconds"]
    heap = more_heap = options.get("heap_mb")
    if heap and (last.get("out_of_memory")
                 or any("out_of_memory" in item for item in (*manifest["decompile_errors"], *_hurried(manifest)))
                 or any(item["type"] == MEMORY for item in manifest["errors"])):
        more_heap = min(ve.MAX_HEAP_MB, 2 * heap)
    # What failed for another reason than time or memory is worth one more try, because that one raises Ghidra's own limits.
    # An export that tried other ways by itself has done that already.
    untried = (last.get("items", 0) - last.get("filled", 0) < len(listed(manifest))
               and (manifest["errors"] or any("tried" not in item for item in manifest["decompile_errors"])))
    if not (untried or late and min(late) < MAX_ITEM_SECONDS or more_heap != heap):
        return None
    words = ["export-verbose", "--output", str(output), "--fill-gaps", "--function-timeout",
             spt_settings.time_text(max(1, round(seconds)))]
    # A heap that somebody chose stays. Otherwise the reader takes what the machine has.
    if heap and (more_heap > heap or heap > local_batch.default_heap_mb()):
        words += ["--heap-mb", str(more_heap)]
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
        f"    {replay_command.image('ghidra-reader')} \\",
        f"    {shlex.join(words)}",
    ], note + "If your image has another name, put it in.")


def fill(args) -> dict:
    """Export the listed items again and return the new result of the whole export."""
    local_mcp.ensure_no_server_env()
    ve.check_options(args)
    ve.require(args.file is None and args.local_project is None and args.repository is None and args.path is None and args.revision is None
               and args.backend_log is None and not args.resume and not args.no_analysis and args.kinds == "all",
               "INVALID_ARGUMENTS", "--fill-gaps reads the saved analysis in --output, so give it no program, and no "
                                   "--kinds, --resume or --no-analysis")
    if args.scratch_dir is not None:
        local_batch._require_dir(args.scratch_dir, "scratch directory")
    if args.heap_mb is None:
        args.heap_mb = local_batch.default_heap_mb()
    args.plan = cores.plan(args.cores, local_batch.memory_mb(), args.heap_mb)
    if ve.SCREEN is not None:
        ve.SCREEN.add(args.plan.says())
    output = args.output
    ve.require(not output.is_symlink(), "INVALID_DESTINATION", "--output must not be a symlink")
    ve.require(output.is_dir(), "INVALID_CHECKPOINT", "--fill-gaps needs an existing export directory")
    watch = ve.Watch(output, run_started=ve.now_text(), started=time.monotonic(), limits={"export": args.total_seconds},
                     parts=2)
    scratch_dir = args.scratch_dir
    if args.retry_slow:
        watch.hold()
    try:
        result = _guarded(args, output, watch)
    except BaseException:
        watch.release()
        raise
    args.scratch_dir = scratch_dir
    return retry(args, result, watch)


def retry(args, result: dict, watch) -> dict:
    """With --retry-slow: try the items of a complete export that ran out of time once more, with more of it.

    Only a stop, or a failure while the new records are put in place, is an error. After any other failure the export is
    complete, and the result says why there was no other try or not all of it."""
    if not args.retry_slow:
        return result
    output = args.output
    try:
        items, seconds = slow(_plain(output))
        if not items:
            return result
        # A stop from here on is noted, and ends the other try when that begins.
        watch.hold()
        again = copy.copy(args)
        again.retry_slow, again.stall_function, again.function_seconds = False, None, seconds
        # --timeout is for all of the run.
        again.total_seconds = max(0, args.total_seconds - math.ceil(watch.exported))
        over = f"--timeout ({ve.span(args.total_seconds)}) was over" if args.total_seconds else ""
        if over and not again.total_seconds and not watch.stopped:
            failed = ve.ExportError("TIME_LIMIT", f"{over} before it began")
        else:
            failed = None
            watch.retry(again.total_seconds)
            if ve.SCREEN is not None:
                ve.SCREEN.retry(len(items), seconds)
            try:
                moved = result["sqlite"]["moved"]
                result = _guarded(again, output, watch, items)
                result["sqlite"]["moved"] = result["sqlite"]["moved"] or moved      # The first part of the run did it.
                tried = _plain(output)["runs"][-1]["gaps"]["items"]
                if tried < len(items):
                    result["retry_error"] = {"code": "TIME_LIMIT", "message": f"{over} after {tried:,} of {len(items):,} items"}
                watch.beat("finished", result=result)
                return result
            except ve.ExportError as exc:
                failed = exc
            except Exception:  # Whatever it is, it must not turn a complete export of days into a failed one.
                failed = ve.ExportError("EXPORT_FAILED", "check the output directory, the scratch space and the memory, "
                                                         "then rerun with --fill-gaps")
            words = ["export-verbose", "--output", str(output), "--fill-gaps", "--function-timeout",
                     spt_settings.time_text(max(1, round(seconds)))]
            if args.heap_mb > local_batch.default_heap_mb():
                words += ["--heap-mb", str(args.heap_mb)]
            if args.no_sqlite:
                words.append("--no-sqlite")
            message = re.sub("run the same command again|rerun with --fill-gaps", lambda _: f"run {ve.escape(shlex.join(words))}",
                             failed.message)
            whole = (output / "manifest.json").exists()
            if failed.code == "STOPPED" or not whole:
                failed = ve.ExportError(failed.code, (WHOLE_EXPORT + "--retry-slow did not end: " if whole else
                                                   "--retry-slow did not end while it put the new records in place: ") + message
                                     + (f". {ve.last_headline(output)}" if whole else ""))
                watch.beat("stopped" if failed.code == "STOPPED" else "failed", error=failed)
                raise failed
            failed = ve.ExportError(failed.code, message)
            if ve.SCREEN is not None:
                ve.SCREEN.retry_failed()
        result = {**result, "retry_error": {"code": failed.code, "message": failed.message}}
        watch.beat("finished", result=result)
        return result
    finally:
        # Not first release and then ignore: a stop in between would hide the result that the last heartbeat has told.
        if watch.finished:
            ve.ignore_stops()
        else:
            watch.release()


def _plain(output: Path) -> dict:
    """The manifest that this run wrote and checked a moment ago."""
    return json.loads((output / "manifest.json").read_bytes())


def _guarded(args, output: Path, watch, items: set | None = None) -> dict:
    """Fill the gaps, or only `items`, for --retry-slow. A stop or a full disk at any moment becomes an ExportError."""
    def tell(failed: ve.ExportError) -> ve.ExportError:
        # A run that is refused at once leaves every file as it was, the heartbeat included. And retry() goes on after a failure.
        if watch.phase is not None and items is None:
            watch.beat("stopped" if failed.code in ("STOPPED", "TIME_LIMIT") else "failed", error=failed)
        return failed

    def stop(_signum, _frame):
        ve.ignore_stops()
        raise ve._Stop

    with ve._locked(output):
        previous = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
        try:
            signal.signal(signal.SIGTERM, stop)
            signal.signal(signal.SIGINT, stop)
            if watch.stopped:
                raise ve._Stop
            _only_files(output)
            return _fill(args, output, watch, items)
        except ve._Stop:
            raise tell(ve.ExportError("STOPPED", "stopped by a signal; run the same command again to go on")) from None
        except (ve.ExportError, OSError) as exc:
            # A first Ctrl+C can have ended Ghidra or the check. A second one must not end the report on it.
            ve.ignore_stops()
            if isinstance(exc, ve.ExportError):
                message = exc.message.replace("rerun with --resume", "rerun with --fill-gaps")
                raise tell(ve.ExportError(exc.code, message.replace("then resume", "then rerun with --fill-gaps"))) from None
            if exc.errno in (errno.ENOSPC, errno.EDQUOT):
                raise tell(ve.ExportError("EXPORT_FAILED", f"the disk is full, at {ve.escape(str(output))} or at the scratch directory "
                                                           f"{ve.escape(str(args.scratch_dir or ve.TEMPORARY))}; make room, then run the "
                                                           "same command again")) from None
            tell(ve.ExportError("EXPORT_FAILED", ve.FAILED))
            raise
        except Exception:
            ve.ignore_stops()
            tell(ve.ExportError("EXPORT_FAILED", ve.FAILED))
            raise
        finally:
            if not watch.finished:
                signal.signal(signal.SIGTERM, previous[0])
                signal.signal(signal.SIGINT, previous[1])


def _only_files(output: Path) -> None:
    """Refuse a link or a device anywhere in the export, because this run writes and deletes there. No reader makes one."""
    def unreadable(error):
        raise error

    for folder, folders, files in os.walk(output, onerror=unreadable):
        for name in folders + files:
            info = os.lstat(os.path.join(folder, name))
            # Of the files with a second name elsewhere, only the ones that a run writes into can do harm there.
            shared = info.st_nlink > 1 and (name.endswith(".tmp") or name == f"{ve.SQLITE}.new" or Path(folder).name == "logs")
            ve.require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and not shared, "INVALID_CHECKPOINT",
                       f"{ve.shown(name)} in the export directory is a link, has a second name elsewhere or is no ordinary file. "
                       "Copy the export without links (cp -r), and fill that copy")
    for name in (FOLDER, OLD_FOLDER, "records", "logs", "derived"):
        ve.require(not (output / name).exists() or (output / name).is_dir(), "INVALID_CHECKPOINT",
                   f"{name} in the export directory is not a folder")


def _fill(args, output: Path, watch, only: set | None = None) -> dict:
    folder = output / FOLDER
    if (output / OLD_FOLDER).exists():
        ve.remove_strays(output)
        shutil.rmtree(output / OLD_FOLDER)
    if (folder / READY).is_file():
        # The last run was stopped while it put the new records in place. Its work is done, so end that first.
        _check_ready(output, folder)
        return _put_in_place(args, output, watch)
    _from_file(output)
    manifest = _read(output / "manifest.json")
    data = _checked(output, manifest)
    watch.facts = manifest["program"].get("facts")
    if ve.SCREEN is not None and only is None:
        ve.SCREEN.facts(watch.facts)
    items = [key for key in listed(manifest) if only is None or key in only]
    if not items:
        raise ve.ExportError("ALREADY_COMPLETE", f"nothing is left that another try could fill. {ve.last_headline(output)}{ve.half_sqlite(output)}")
    ve.require(ve._project_saved(output), "INVALID_CHECKPOINT",
               "the saved analysis is not in the export directory any more; start a new export")
    if ve.SCREEN is not None and only is None:
        ve.SCREEN.fill(f"{len(items):,} item{'' if len(items) == 1 else 's'} again, each for up to "
                       f"{ve.span(int(args.function_seconds)) if args.function_seconds >= 1 else 'a second'} (--function-timeout). "
                       "The export stays as it is until they are done.")
    folder.mkdir(mode=0o700, exist_ok=True)
    runs = _runs(folder, data)
    # An earlier version noted no facts, and a run that was stopped may have read them.
    watch.facts = watch.facts or next((told for told in (ve._read_json(run / ve.FACTS) for run in runs) if isinstance(told, dict)), None)
    done = {key for key, new in _new_records(runs, set(items)).items()
            if new.good == WHOLE or new.good and not new.failed or new.failed == "timed_out" and new.limit >= args.function_seconds}
    todo = [key for key in items if key not in done]
    # A record that took an hour is worth a checkpoint of its own.
    args.checkpoint_every = 1
    options = {**manifest["options"], "function_seconds": float(args.function_seconds), "total_seconds": args.total_seconds,
               "checkpoint_every": args.checkpoint_every, "heartbeat_seconds": args.heartbeat_seconds,
               "part_mib": args.part_mib, "heap_mb": args.heap_mb, "cores": args.plan.cores,
               "stall_function": args.stall_function}
    run = {"started": watch.run_started, "options": options, "resumed_from": None, "analysis": None,
           **ve.other_reader(manifest["identity"], _reader())}
    if todo:
        place = folder / f"run-{int(runs[-1].name[-5:]) + 1 if runs else 1:05d}"
        place.mkdir(mode=0o700)
        # The ones that ended without C. Most often they are too large for Ghidra's own limits.
        large = {item["id"] for item in manifest["decompile_errors"]}
        _export(args, output, place, manifest, data, todo, sorted(large & {item for _, item in todo}), run, watch)
        runs.append(place)
    _make_parts(output, folder, runs, data, set(items), run if only is None else {**run, "gaps": {"retry": True}}, watch.facts)
    return _put_in_place(args, output, watch)


FROM_FILE = "from-sqlite"
# The manifest comes last: with it the folder has a finished export.
WRITTEN = ("checkpoint.json", "records", "derived", "manifest.json")


def _from_file(output: Path) -> None:
    """Write the JSON files back if the folder has only the SQLite file of the export, or not all of them. Filling works on them."""
    file, place = output / ve.SQLITE, output / FROM_FILE
    missing = not (output / "manifest.json").exists()
    counts, began = None, (output / "checkpoint.json").is_file()
    if not missing and file.is_file():
        with suppress(OSError, ValueError, KeyError, TypeError):      # What is wrong with the JSON is said later.
            counts = export_source.find(output)
    other = counts is not None and counts.form == "sqlite" and counts.other or {}
    ve.require(other.get("state") != "older", "INVALID_CHECKPOINT",
               f"the JSON files here are of an older export than {ve.SQLITE}, and filling them would undo the newer one; to fill the newer one, "
               "move manifest.json, checkpoint.json, records and derived to another folder first")
    if counts and (counts.other or {}).get("state") == "not_read":
        again = counts.other["again"]
        raise ve.ExportError("EXPORT_BUSY" if again else "EXPORT_UNREADABLE",
                             f"nobody can say whether {ve.SQLITE} has a newer export than the JSON files, because {ve.shown(counts.other['message'])}; "
                             + ("close the program that uses it and try again" if again else "make it readable for this user, or repair it")
                             + ", or move it to another folder")
    ve.require(other.get("state") != "unclear", "INVALID_CHECKPOINT",
               f"manifest.json is damaged, so nobody can say whether the JSON files are newer than {ve.SQLITE}; to fill the export in {ve.SQLITE}, "
               "move manifest.json, checkpoint.json, records and derived to another folder first")
    whole = not missing and other.get("state") != "incomplete" and (began or not (counts and counts.copy))
    if whole or not file.is_file():
        shutil.rmtree(place, ignore_errors=True)
        return
    from commands import ghidra_sqlite  # Only this needs it.

    try:
        # After a kill in the middle of this, what is there already is what this wrote: the checkpoint says so.
        source = export_source.File(file)
        begun = output / "checkpoint.json"
        ours = not missing or begun.is_file() and source.checkpoint is not None and begun.read_bytes() == source.checkpoint.encode()
        ve.require(ours or not any((output / name).exists() for name in WRITTEN), "INVALID_CHECKPOINT",
                   f"this folder has {ve.SQLITE} and another run that is not finished; end that run with --resume first")
        if not listed(source.manifest):
            raise ve.ExportError("ALREADY_COMPLETE", "nothing is left that another try could fill")
        ve.require(source.checkpoint, "INVALID_CHECKPOINT", f"{ve.SQLITE} lacks what filling its gaps needs, because an older version of SPT or a "
                                                            "copy without checkpoint.json made it; start a new export")
        ve.require(ve._project_saved(output), "INVALID_CHECKPOINT",
                   f"the saved analysis is missing: put the project folder of this export beside {ve.SQLITE}, or start a new export")
        shutil.rmtree(place, ignore_errors=True)
        ghidra_sqlite.write_json(file, place)
        for name in WRITTEN:
            if (place / name).exists():
                if (output / name).is_dir():
                    shutil.rmtree(output / name)
                os.replace(place / name, output / name)
    except PermissionError:
        raise ve.ExportError("EXPORT_UNREADABLE", f"{ve.SQLITE} or this folder may not be used by this user; check the owner and the permissions") from None
    except export_source.Stuck as exc:
        raise ve.ExportError("EXPORT_UNREADABLE", ve.shown(str(exc))) from None
    except (export_source.Trouble, ghidra_sqlite.Busy) as exc:
        raise ve.ExportError("EXPORT_BUSY", f"{ve.shown(str(exc))}; try again") from None
    except (ghidra_sqlite.Problem, export_source.SourceError) as exc:
        raise ve.ExportError("INVALID_CHECKPOINT", f"{ve.SQLITE} cannot be used: {ve.shown(str(exc))}; start a new export") from None
    finally:
        shutil.rmtree(place, ignore_errors=True)


def _export(args, output: Path, place: Path, manifest: dict, data: dict, todo: list, large: list, run: dict, watch) -> None:
    """Let the script write the records of the items into the folder of this run."""
    (output / "logs").mkdir(mode=0o700, exist_ok=True)
    ve.remove_old_scratch(output)       # This run has the lock already.
    with ve.scratch_folder(args, output, manifest["program"]["size"]) as root:
        env = ve.prepare_launch(args, root)
        code, offset, state = ve.launch_export(
            args, root=root, env=env, output=output, watch=watch, records=place, only=todo, large=large,
            fingerprint=data["fingerprint"], program=None if manifest["identity"]["analysis"] == "saved" else manifest["program"]["file_name"],
            find=manifest["identity"]["analysis"] != "disabled", expected=manifest["identity"], kinds=data["kinds"],
            runs=[run], analysis=data["analysis"], sequence=1, resume=None)
        if state == "mismatch":
            raise ve.ExportError("CHECKPOINT_MISMATCH", "the saved analysis differs from the export; start a new export")
        if state not in ("complete", "stopped"):
            raise ve._failed("Ghidra did not finish; the export is as it was; see logs/analyzeHeadless.log, then resume",
                             code, output / "logs" / "analyzeHeadless.log", offset, args.heap_mb, (output, root))


def _runs(folder: Path, data: dict) -> list[Path]:
    """The folders of earlier runs that were stopped, the oldest first. Anything else in gaps/ goes."""
    kept = []
    for entry in sorted(folder.iterdir()):
        good = False
        if RUN.fullmatch(entry.name) and entry.is_dir():
            with suppress(ve.ExportError, OSError):
                made = ve.load_checkpoint(entry)
                good = made["fingerprint"] == data["fingerprint"] and made["identity"] == data["identity"] and all(
                    ve._prefix_sha256(entry / part["path"], part["bytes"]) == part["sha256"] for part in made["parts"])
        if good:
            kept.append(entry)
        elif entry.is_dir():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    return kept


class New(NamedTuple):
    """Where a new record is, and not the record: a large one has many megabytes."""

    path: Path
    at: int
    good: int
    limit: float
    failed: str


def _new_records(runs: list[Path], items: set) -> dict:
    """The best new record of each item."""
    validator = ve._validator(ve.RECORD_SCHEMA)
    new = {}
    for folder in runs:
        data = ve.load_checkpoint(folder)
        limit = data["runs"][-1]["options"]["function_seconds"]
        for part in data["parts"]:
            with (folder / part["path"]).open("rb") as stream:
                for _ in range(part["records"]):
                    at = stream.tell()
                    record = json.loads(stream.readline())
                    valid = validator.is_valid(record)
                    record = record if valid else ve.failed_check(validator, record)
                    key = record and (record["kind"], record["id"])
                    ve.require(key in items, "INVALID_EXPORT", "a new record is not valid; the export is as it was")
                    # One that does not match the schema stays out of the export. The old record says more.
                    rank = _rank(record, limit) if valid else (-1, 0)
                    if key not in new or rank >= new[key][2:4]:
                        failed = record["status"] if record["status"] != "complete" else "timed_out" if _late(record) else ""
                        if (failed == "error" and record["error"]["type"] == MEMORY
                                or record["status"] == "complete" and record.get("decompiled", {}).get("out_of_memory")):
                            failed = "memory"
                        new[key] = New(folder / part["path"], at, *rank, failed)
                    # A record can have hundreds of megabytes. Don't hold two.
                    del record
    return new


def _read(path: Path) -> dict:
    ve.require(path.is_file(), "INVALID_CHECKPOINT", "this export has no manifest, so it is not complete; use --resume first")
    ve.require(path.stat().st_size <= MAX_MANIFEST_BYTES, "INVALID_CHECKPOINT", "the manifest is too large")
    try:
        manifest = json.loads(path.read_bytes())
    except (OSError, ValueError):
        raise ve.ExportError("INVALID_CHECKPOINT", "the manifest is not valid JSON") from None
    ve.require(ve._validator(ve.MANIFEST_SCHEMA).is_valid(manifest), "INVALID_CHECKPOINT",
               "the manifest does not match its schema")
    # Another build of the reader is fine: the script compares what it finds with the fingerprint of the export.
    ve.require(manifest["identity"]["ghidra"] == ve._ghidra_version(), "CHECKPOINT_MISMATCH",
               "this export was made with another version of Ghidra; fill its gaps with an image that has that one")
    return manifest


def _reader() -> dict:
    return {"version": runtime.VERSION, "candidate": ve.candidate(), "build_sha256": runtime.build_id()}


def _whole(path: Path, part: dict) -> bool:
    return path.is_file() and path.stat().st_size == part["bytes"] and ve._prefix_sha256(path, part["bytes"]) == part["sha256"]


def _checked(output: Path, manifest: dict) -> dict:
    """The checkpoint of the finished export. Refuse one that is not whole."""
    data = ve.load_checkpoint(output)
    ve.require(data["state"] == "complete" and data["identity"] == manifest["identity"]
               and data["parts"] == manifest["parts"], "CHECKPOINT_MISMATCH", "the manifest and the checkpoint do not belong together")
    for part in data["parts"]:
        ve.require(_whole(output / part["path"], part), "INVALID_CHECKPOINT", "a part is missing or differs from the manifest")
    return data


def _late(record: dict) -> float | None:
    """The limit at which a function with a record ran out of time for another try at its C."""
    return record["decompiled"].get("limit_seconds") if record["kind"] == "function" and record["status"] == "complete" else None


def _rank(record: dict, limit: float = 0) -> tuple[int, float]:
    """WHOLE for a whole record, 2 for a function with C that can't be used or that more time could make better, 1 for one
    without its C, 0 for an item that failed. Of two that ran out of time, the one with the longer limit says more, and one that did not run out of
    time says the most. An error does not have the limit in the record."""
    if record["status"] != "complete":
        return 0, record.get("limit_seconds") or limit
    if record["kind"] != "function" or record["is_external"]:
        return WHOLE, 0
    late = _late(record)
    if record["decompiled"]["c"] is None:
        return 1, late or math.inf
    if late:
        return 2, late
    return (2, math.inf) if _poor(ve.untrusted(record)) else (WHOLE, 0)


def _make_parts(output: Path, folder: Path, runs: list[Path], data: dict, items: set, run: dict, facts: dict | None) -> None:
    """Write each part that changes, with the new records in it, and then the checkpoint that names them all."""
    new = _new_records(runs, items)
    made = ve.load_checkpoint(runs[-1])["program"] or {} if runs else {}
    left, filled, parts = set(items), 0, []
    fresh = folder / "new"
    (fresh / "records").mkdir(parents=True, mode=0o700)
    for part in data["parts"]:
        # Which lines get another record. Most parts have none, and they stay where they are.
        changes = {}
        if any(kind == part["kind"] for kind, _ in items):
            with (output / part["path"]).open("rb") as stream:
                for number, line in enumerate(stream):
                    if any(mark in line for mark in MARKS):
                        record = json.loads(line)
                        key = record["kind"], record["id"]
                        left.discard(key)
                        if key in new and new[key][2:4] >= _rank(record):
                            changes[number] = new[key]
                            filled += new[key].good > _rank(record)[0]
                        elif (key in new and (record["status"] == "timed_out" or record["status"] == "complete"
                              and (new[key].failed == "timed_out" or _late(record)))):
                            # The old record says more, but not that a longer limit did not help either. Without that, the
                            # next command would be the same one again.
                            # A function that ran out of time without any C has it in another place.
                            limit = new[key].limit if 0 < new[key].limit < math.inf else run["options"]["function_seconds"]
                            place = record if record["status"] == "timed_out" else record["decompiled"]
                            place["limit_seconds"] = max(limit, place.get("limit_seconds") or 0)
                            changes[number] = ve.canonical(record) + b"\n"
        if not changes:
            parts.append(part)
            continue
        checksum, size = hashlib.sha256(), 0
        with (output / part["path"]).open("rb") as stream, (fresh / part["path"]).open("xb") as out:
            for number, line in enumerate(stream):
                if isinstance(changes.get(number), bytes):
                    line = changes[number]
                elif number in changes:
                    with changes[number].path.open("rb") as source:
                        source.seek(changes[number].at)
                        line = source.readline()
                checksum.update(line)
                size += len(line)
                out.write(line)
            out.flush()
            os.fsync(out.fileno())
        parts.append({**part, "bytes": size, "sha256": checksum.hexdigest()})
    ve.require(not left, "INVALID_EXPORT", "an item of the manifest is not in the records; the export is as it was")
    ended = [one.failed for one in new.values()]
    run = {**run, "gaps": {**run.get("gaps", {}), "items": len(new), "filled": filled, "timed_out": ended.count("timed_out"),
                           "out_of_memory": ended.count("memory"),
                           "limit_seconds": max([run["options"]["function_seconds"], *(one.limit for one in new.values() if one.limit < math.inf)])}}
    ve._replace(folder / READY, ve.canonical({
        # What is known only since the program was opened again, if an earlier version made the export.
        **data, "program": {**data["program"], **{key: made[key] for key in ("debug_info_used",) if key in made}}, "facts": facts,
        "parts": parts, "runs": [*data["runs"], run], "sequence": data["sequence"] + 1, "updated": ve.now_text()}) + b"\n")


def _check_ready(output: Path, folder: Path) -> None:
    """Each part must be whole, in its new place or still in gaps/new/, before anything else moves."""
    moved = (folder / "manifest.json").is_file()
    _read((folder if moved else output) / "manifest.json")
    try:
        ready = _ready(folder)
        good = all(_whole(folder / "new" / part["path"], part) or _whole(output / part["path"], part) for part in ready["parts"])
    except ve.ExportError:
        good = False
    if not good and not moved:
        shutil.rmtree(folder)
        raise ve.ExportError("INVALID_CHECKPOINT", "what the stopped run left was damaged and is deleted; the export is as it "
                                                   "was; run the same command again")
    ve.require(good, "INVALID_CHECKPOINT", "a part is damaged, so the export cannot be finished; start a new export")


def _ready(folder: Path) -> dict:
    """The new checkpoint, checked like any other."""
    return ve.load_checkpoint(folder, READY)


def _put_in_place(args, output: Path, watch) -> dict:
    """Every step of this can come a second time, because a run can be stopped at any of them."""
    folder = output / FOLDER
    ready = _ready(folder)
    if not (folder / "manifest.json").exists():
        # What the last check said is right only while the manifest is there, so it goes first.
        with suppress(FileNotFoundError):
            os.replace(output / ve.REPORT, folder / ve.REPORT)
        try:
            # Without its manifest nobody takes the export for a finished one while its parts change.
            os.replace(output / "manifest.json", folder / "manifest.json")
        except OSError:
            with suppress(OSError):
                os.replace(folder / ve.REPORT, output / ve.REPORT)
            raise
    (output / ve.REPORT).unlink(missing_ok=True)
    old = _read(folder / "manifest.json")
    for part in ready["parts"]:
        if (folder / "new" / part["path"]).is_file():
            os.replace(folder / "new" / part["path"], output / part["path"])
    ve._replace(output / "checkpoint.json", ve.canonical(ready) + b"\n")
    program = {"name": old["program"]["file_name"], "size": old["program"]["size"], "sha256": old["program"]["sha256"],
               "source": old.get("source"), "project": old.get("project"), "facts": old["program"].get("facts") or ready.get("facts"),
               # Who made the export. The entry of this run says who filled it. Before 2.1.2 nobody noted it.
               "spt": old["tools"].get("spt")}
    result = ve._finish(output, args, expected=old["identity"], options=ready["runs"][-1]["options"], program=program, watch=watch,
                        tidy=False)
    # The export is complete. What is left takes a moment. A stop is noted if --retry-slow comes after it.
    if watch.pending:
        watch.hold()
    else:
        ve.ignore_stops()
    with suppress(OSError):  # The next run with --fill-gaps does this too.
        ve.remove_strays(output)
    # While gaps/ is there, a run after a kill does this again.
    result = ve.conclude(output, args, result, watch)
    with suppress(OSError):
        os.replace(folder, output / OLD_FOLDER)
    shutil.rmtree(output / OLD_FOLDER, ignore_errors=True)
    return result
