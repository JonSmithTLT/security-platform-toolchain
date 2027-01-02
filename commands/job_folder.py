"""The name and the output folder of a job, so that nobody has to think of a new one for each run.

A job without JOB_ID gets a name. A folder that has the results of an earlier job is used again: those go to `earlier/1`,
`earlier/2` and so on in it, unchanged, and the new ones are where a program looks for them. Nothing is moved while a job
still writes there, or when the folder has a file that SPT did not make.
"""

import contextlib
import json
import os
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path

EARLIER = "earlier"
MOVING = ".moving"  # Behind the number while the results move, so that a stop in the middle does not split them.
REPORT, BEAT = "job-report.json", "heartbeat.json"
# In the order in which they go: without its report, nobody takes an old result for the new one.
# The partial manifest is from a job that was killed while it wrote that.
FILES, FOLDERS = (REPORT, BEAT, "manifest.json", "manifest.json.partial"), ("results", "logs", "sbom")
TOOLS = {"fuzzing", "crash-triage", "replay-runner", "corpus-tools", "protocol-fuzzing", "native-ci"}
GOING = {"starting", "checking_seeds", "running", "saving"}
FRESH_SECONDS = 60  # A job writes its heartbeat more often than this, unless somebody asked for less.
WATCH_SECONDS = 15
QUIET_SECONDS = 600  # A job without a heartbeat, such as a build, changes some file more often than this.
MAX_JSON_BYTES = 64 << 20


def job_id():
    """The name that the job was given, or a new one."""
    return os.environ.get("JOB_ID", "").strip() or f"job-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"


def _names(folder):
    return sorted(entry.name for entry in os.scandir(folder))


def _load(path):
    """What an SPT file says, or nothing when it is no such file."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_JSON_BYTES:
            return {}
        found = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def _plain(folder, name):
    path = folder / name
    return not path.is_symlink() and (path.is_dir() if name in FOLDERS or name == EARLIER else path.is_file())


def _reported(folder):
    """Whether the folder has the report of an SPT job: of this version, or of SPT 1.0."""
    report = _load(folder / REPORT)
    return str(report.get("data_schema") or "").startswith("spt.") and "schema" in report or {"schema_version", "tool", "job_id", "status"} <= set(report)


def _begun(folder):
    """The folder of results whose move was stopped in the middle, if there is one."""
    shelf = folder / EARLIER
    return [shelf / name for name in _names(shelf) if name.endswith(MOVING)] if _plain(folder, EARLIER) else []


def _foreign(folder, names):
    """The first name that no SPT job made, or None."""
    for name in names:
        if name not in (*FILES, *FOLDERS, EARLIER) or not _plain(folder, name):
            return name
    if _reported(folder) or any(_reported(half) for half in _begun(folder)):
        return None
    # A job that was killed left no report. `results` and `logs` alone can be anybody's, so what is in them has to be SPT's.
    for name in names:
        inside = {Path(entry).stem if name == "logs" else entry for entry in _names(folder / name)} if name in FOLDERS else set()
        if name == "sbom" or inside - TOOLS or name in FILES and name != BEAT:
            return name
        if name == BEAT and "job_id" not in str(_load(folder / BEAT)):
            return name
    return None


def _lock(folder):
    """Keep others out for the life of this process. Return the open folder and whether its file system can do this."""
    descriptor = os.open(folder, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        import fcntl  # noqa: PLC0415 - POSIX only

        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(descriptor)
        raise ValueError(f"another job is still writing to {folder}. Wait for it, or give this one another folder") from None
    except (ImportError, OSError):
        return descriptor, False  # Some network drives cannot lock a folder.
    return descriptor, True


def _state(folder):
    """The state in the last heartbeat, what changes with each one, and how many seconds are between two."""
    beat = _load(folder / BEAT)
    data = beat.get("data") if isinstance(beat.get("data"), dict) else beat
    every = data.get("interval_seconds")
    try:
        return str(data.get("state", "")), (folder / BEAT).stat().st_mtime_ns, every if isinstance(every, (int, float)) else None
    except OSError:
        return "", 0, None


def _now(folder):
    """The time of the drive that the folder is on, which can differ from the one of this machine."""
    try:
        descriptor, name = tempfile.mkstemp(dir=folder, prefix=".spt-")
        try:
            return os.fstat(descriptor).st_mtime_ns
        finally:
            os.close(descriptor)
            os.unlink(name)
    except OSError:
        return time.time_ns()


def _changed(folder):
    """The time of the last change below `results` and `logs`."""
    newest = 0
    for name in FOLDERS:
        for place, _, files in os.walk(folder / name):
            for path in (place, *(os.path.join(place, file) for file in files)):
                with contextlib.suppress(OSError):
                    newest = max(newest, os.lstat(path).st_mtime_ns)
    return newest


def _watched(look, folder, say):
    """Whether what `look` gives changes in the next seconds."""
    say(f"The last job in {folder} did not end by itself. Looking for {WATCH_SECONDS} seconds whether it still works.")
    was, end = look(folder), time.monotonic() + WATCH_SECONDS
    while time.monotonic() < end:
        time.sleep(0.5)
        if look(folder) != was:
            return True
    return False


def _busy(folder, locks, say):
    """Whether a job that this process cannot see by its lock still writes there: one of SPT 1.0, or on another machine."""
    state, changed, every = _state(folder)
    if state in GOING:
        age = (_now(folder) - changed) / 1e9
        if age > max(FRESH_SECONDS, 3 * (every or 0)):
            return False
        if every is not None and every > WATCH_SECONDS / 2:
            return not locks  # Nobody waits for an hour to see the next one, so believe the lock.
        # A network drive can keep a lock to one machine, so also a folder without one is watched.
        return _watched(lambda folder: _state(folder)[1], folder, say)
    if state or (folder / REPORT).exists():
        return False
    # Without a heartbeat and a report, only its files tell a job that works from one that was killed.
    if (_now(folder) - _changed(folder)) / 1e9 > QUIET_SECONDS:
        return False
    return not locks or _watched(_changed, folder, say)


def _move(folder, names):
    """Put these results into the next number of `earlier`, all of them or none. Return where they are."""
    shelf = folder / EARLIER
    shelf.mkdir(exist_ok=True)
    taken = [int(found[1]) for name in _names(shelf) if (found := re.fullmatch(rf"(\d+)(?:{re.escape(MOVING)})?", name))]
    place = shelf / str(max(taken, default=0) + 1)
    for half in _begun(folder)[:1]:
        own = half.with_name(half.name.removesuffix(MOVING))
        if set(_names(half)) & set(names):
            half.rename(own)  # These are of two jobs.
        else:
            place = own
    half = place.with_name(place.name + MOVING)
    half.mkdir(exist_ok=True)
    moved = []
    try:
        for name in names:
            os.rename(folder / name, half / name)
            moved.append(name)
        half.rename(place)
    except OSError as exc:
        for name in reversed(moved):
            with contextlib.suppress(OSError):
                os.rename(half / name, folder / name)
        with contextlib.suppress(OSError):
            half.rmdir()
        raise ValueError(f"{folder} has the results of an earlier job, and they cannot be moved aside ({exc.strerror}). "
                         "Give this job another folder") from None
    return place


def _inside(path, folder):
    """Whether a path leads into this folder, also through another mount of it."""
    here = folder.stat()
    for place in (path, *path.absolute().parents):
        with contextlib.suppress(OSError):
            if os.path.samestat(place.stat(), here):
                return True
    return False


def read_by(args, *but):
    """The paths in these options, without the ones that a job writes."""
    values = [value for name, value in vars(args).items() if name not in ("artifacts_dir", "workspace", "heartbeat_file", "state_dir", *but)]
    return [path for value in values for path in (value if isinstance(value, list) else [value]) if isinstance(path, Path)]


def writable(folder):
    """Refuse a job before it starts when its user cannot write where the results go."""
    if not os.access(folder, os.W_OK | os.X_OK):
        raise ValueError(f"user {os.getuid()} cannot write to {folder}. Run the container as the owner of that folder, with --user. "
                         "If you may write there through a group, add --group-add with the number of the group")


HELD = []  # Until this process ends.


def take(folder, say=lambda text: print(text, file=sys.stderr, flush=True), *, own=(), reads=(), hold=True):
    """Make the output folder ready for a job, or raise ValueError when that could lose something.

    own are files of this job, such as the one for its heartbeats, that can be there already. They stay. reads are what this
    job reads, and must not be moved. With hold, other jobs are kept out until this process ends. Return where the results
    of an earlier job went, or None."""
    folder = Path(folder)
    if not folder.is_dir():
        raise ValueError(f"there is no output folder {folder}. Mount one, or name it in ARTIFACTS_DIR")
    kept = {path.name for path in own if path is not None and Path(os.path.realpath(path)).parent == Path(os.path.realpath(folder))}
    descriptor, locks = _lock(folder)
    place = None
    try:
        names = [name for name in _names(folder) if name not in kept]
        old = [name for name in (*FILES, *FOLDERS) if name in names]
        if foreign := _foreign(folder, names):
            raise ValueError(f"{folder} has something that no SPT job made: {foreign}. Give this job an empty folder, or one with SPT's results alone")
        if old and _busy(folder, locks, say):
            raise ValueError(f"another job may still be writing to {folder}. Wait for it, or give this one another folder")
        if old or _begun(folder):
            writable(folder)
            for path in reads:
                if path is not None and _inside(Path(path), folder):
                    raise ValueError(f"this job reads {path}, which is in its own output folder {folder}. Give it another output folder")
            place = _move(folder, old)
            say(f"The results of the job before are now in {place}.")
    except BaseException:
        os.close(descriptor)
        raise
    if hold:
        HELD.append(descriptor)
    else:
        os.close(descriptor)
    return place
