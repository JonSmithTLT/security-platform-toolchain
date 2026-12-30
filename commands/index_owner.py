"""Who uses the folder of the index, and how the server before this one ended.

Two small files beside the index keep what a restart would lose. `last-run.json` says that a server runs, and which calls
hung when it had to end. A server that stops as it should takes it away. So the next one knows that something went wrong,
tells it to everybody who asks, and does not start the same question again at once.

`in-use.json` is only for an index on a network drive. SQLite's write-ahead log works there as long as all processes that
use it run on one machine, because they share memory. A second machine would damage the index. So the machine that uses it
writes into this file every few seconds, and another one waits until that stops.
"""

import contextlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

from commands import server_state


# File systems that several machines can use at the same time. scripts/first_run.py has the same list.
SHARES = ("nfs", "cifs", "smb", "afs", "lustre", "gpfs", "ceph", "beegfs", "fuse.sshfs", "fuse.glusterfs")
BOOT = Path("/proc/sys/kernel/random/boot_id")
BEAT_SECONDS = 10
# Without a sign of the other machine for this long, it does not use the index any more.
DEAD_SECONDS = 60
# Two machines that begin at the same moment both write their name. After this long, one of them reads the other's.
SETTLE_SECONDS = 3
# Everybody who asks hears of a restart for this long, and a question that hung is not started again.
TOLD_SECONDS = 600


def kind(folder):
    """The kind of file system that a folder is on, such as xfs or nfs4."""
    folder, best, found = Path(folder).resolve(), 0, ""
    for line in Path("/proc/self/mounts").read_text(encoding="utf-8", errors="replace").splitlines():
        _, place, name, *_ = line.split(" ")
        place = Path(place.replace("\\040", " "))
        # A later line is mounted over an earlier one.
        if folder.is_relative_to(place) and len(place.parts) >= best:
            best, found = len(place.parts), name
    return found


def shared(folder):
    return kind(folder).startswith(SHARES)


def boot():
    """A name for this start of this machine. All containers on it see the same one."""
    try:
        return BOOT.read_text(encoding="ascii").strip()
    except OSError:
        return "unknown"


def _read(path):
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
        return found if isinstance(found, dict) else {}
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {}


def _write(path, data):
    """Put a file in place in one step, so that nobody reads half of it."""
    new = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    try:
        new.write_text(json.dumps(data), encoding="utf-8")
        os.replace(new, path)
    finally:
        new.unlink(missing_ok=True)


class Run:
    """This run of the server. `restarted` says after begin() how the one before ended, or is None if that stopped as it should."""

    def __init__(self, folder):
        self._file, self._began, self._note = Path(folder) / "last-run.json", time.monotonic(), []      # the calls that hang
        self._mine, self._writer = False, None
        self.restarted, self._hung, self.other_boot = None, (), False

    def begin(self):
        """Read how the run before this one ended, and note that this one runs. The folder must be this server's."""
        before, self._mine = _read(self._file), True
        if before is not None:
            hangs = [row for row in before.get("hangs") or () if isinstance(row, dict)]
            self.other_boot = before.get("boot") != boot()
            tools = sorted({str(row.get("tool")) for row in hangs})
            self.restarted = {"at": server_state.now(), "calls": len(hangs), "tools": tools, "reason": (
                f"{len(hangs)} call{'s' * (len(hangs) != 1)} of {' and '.join(tools)} did not end" if hangs else
                "the machine was started again or stopped suddenly" if self.other_boot else
                "it ended suddenly, for example because the memory ran out, its drive was away or it was killed")}
            self._hung = {row.get("question") for row in hangs} - {None}
            server_state.log("warn", f"The server before this one did not stop as it should: {self.restarted['reason']}.", "restarted")
        self._write({})

    def _write(self, more):
        # A folder that cannot be written is told elsewhere.
        with contextlib.suppress(OSError):
            _write(self._file, {"started": server_state.now(), "boot": boot(), **more})

    def hangs(self, calls):
        """Keep which calls hang, as (tool, seconds, question), because this server ends now. A drive that does not answer must not hold it up.
        None at all means that it can go on after all."""
        rows = [{"tool": tool, "seconds": round(seconds), "question": question} for tool, seconds, question in calls]
        before = self._writer

        def write():
            if before is not None:
                before.join()
            self._write({"hangs": rows} if rows else {})

        self._note, self._writer = rows, threading.Thread(target=write, daemon=True)
        self._writer.start()

    def ended(self):
        """The server stops as it should."""
        # Before begin() the file is the one of the server before this one, or of another machine.
        if self._writer is not None:
            self._writer.join(2)
        if not self._note and self._mine:
            with contextlib.suppress(OSError):
                self._file.unlink(missing_ok=True)

    def _recent(self):
        return time.monotonic() - self._began < TOLD_SECONDS

    def hung(self, question):
        """Whether this question was one of those that the server before this one ended for."""
        return self._recent() and question in self._hung

    def notice(self):
        """What to add to each answer now, or None. After a start of the whole machine nobody wonders."""
        if self.restarted is None or self.other_boot or not self._recent():
            return None
        return (f"This server was started again at {self.restarted['at']}, because {self.restarted['reason']}. Calls that ran then got no answer: send "
                "them again. If another agent gave you your task, tell it this.")


def _clock():
    """Seconds that also count while the machine sleeps."""
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


class Guard:
    """Keeps an index on a network drive to one machine. `state` is checking, mine or theirs."""

    def __init__(self, folder):
        self._file, self._name, self._beat = Path(folder) / "in-use.json", secrets.token_hex(8), 0
        self.state = "checking"
        self.on_end = lambda: None      # ends what else writes to the index

    def _mark(self):
        self._beat += 1
        _write(self._file, {"name": self._name, "boot": boot(), "beat": self._beat, "time": server_state.now()})

    def _age(self):
        """How old the file is by the clock of the drive, which can differ from the one here."""
        new = self._file.with_name(f".clock.{self._name}")
        try:
            new.write_bytes(b"x")
            with open(new, "rb") as mine, open(self._file, "rb") as theirs:   # Opening asks the drive, a plain look can be old.
                return os.fstat(mine.fileno()).st_mtime - os.fstat(theirs.fileno()).st_mtime
        except FileNotFoundError:
            return DEAD_SECONDS
        finally:
            new.unlink(missing_ok=True)

    def _free(self):
        """Whether no other machine uses the index. After a crash of this machine that takes at most DEAD_SECONDS to see."""
        before = _read(self._file)
        # Another start of this server on this machine shares its memory, so nothing can go wrong.
        if before is None or before.get("boot") == boot():
            return True
        end = time.monotonic() + max(0, DEAD_SECONDS - self._age())
        while time.monotonic() < end:
            time.sleep(min(BEAT_SECONDS / 2, max(0, end - time.monotonic())))
            if (now := _read(self._file)) != before:
                return now is None
        return True

    def take(self):
        """Wait until this machine may use the index, and keep it from then on."""
        while True:
            try:
                if self._free():
                    self._mark()
                    time.sleep(SETTLE_SECONDS)
                    if (_read(self._file) or {}).get("name") == self._name:
                        break
                if self.state != "theirs":
                    server_state.log("error", "Another machine uses this index. This server waits until that stops.", "index_in_use")
                self.state = "theirs"
            except OSError as exc:
                server_state.log("error", f"The folder of the index does not work: {server_state.failure(exc)}", "failure")
            time.sleep(BEAT_SECONDS)
        self.state = "mine"
        threading.Thread(target=self._keep, daemon=True).start()

    def _keep(self):
        good = _clock()
        while self.state == "mine":
            time.sleep(BEAT_SECONDS)
            if self.state != "mine":
                return
            with contextlib.suppress(OSError):
                now = _read(self._file)
                if now and now.get("name") != self._name and now.get("boot") != boot():
                    # This machine slept, and another one took over. Nothing here may write any more.
                    server_state.log("error", "Another machine took over this index. This server ends.", "index_in_use")
                    self._end()
                for late in (False, True):
                    if late:
                        self._mark()
                    if _clock() - good > DEAD_SECONDS:
                        # The drive or this machine was away for so long that another machine may have taken over in that time.
                        server_state.log("error", "The drive of this index did not answer for over a minute. This server ends and starts again.", "index_in_use")
                        self._end(BEAT_SECONDS + SETTLE_SECONDS if late else 0)
                good = _clock()

    def _end(self, wait=0):
        """End this server. The other machine needs up to one beat to see a mark that came too late for this one."""
        self.state = "theirs"         # No new question from here on: one can write to the index.
        self.on_end()
        time.sleep(wait)
        os._exit(1)

    def leave(self):
        """The server stops, so another machine can use the index at once."""
        if self.state == "mine":
            self.state = "left"
            with contextlib.suppress(OSError):
                if (_read(self._file) or {}).get("name") == self._name:
                    self._file.unlink(missing_ok=True)
