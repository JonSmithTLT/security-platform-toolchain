"""Wait for Ghidra for as long as it works, and no longer.

A large program can take many minutes to open or to search. So a call has no time limit of its own: it ends when Ghidra,
its decompiler, the bridge and the network have all been quiet for a while.
"""

import asyncio
import contextlib
import os
import time
from pathlib import Path

from commands import server_state

PROC = Path("/proc")
LOOK_SECONDS = 2
# Less than these in one second is what idle programs do too.
CPU_SHARE, BYTES = 0.05, 16 * 1024
# Say how much came over the network only when it is worth a word.
WORTH_MB = 2


class Activity:
    """What the programs that this one started have used so far, and what came over the network."""

    def __init__(self):
        self.ticks = os.sysconf("SC_CLK_TCK")
        self.processes, self.bytes, self.time = self._processes(), self.received(), time.monotonic()

    def _processes(self):
        """The seconds that each of them has worked: Ghidra, its decompiler and the bridge."""
        used, parents = {}, {}
        for folder in PROC.iterdir():
            if folder.name.isdigit():
                with contextlib.suppress(OSError, ValueError, IndexError):
                    # The name in brackets can hold spaces. After it, these are the 4th, 14th and 15th field of proc(5).
                    fields = (folder / "stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()
                    number = int(folder.name)
                    parents[number], used[number] = int(fields[1]), (int(fields[11]) + int(fields[12])) / self.ticks
        ours, found = {os.getpid()}, True
        while found:
            found = {number for number, parent in parents.items() if parent in ours and number not in ours}
            ours |= found
        return {number: used[number] for number in ours if number in used and number != os.getpid()}

    @staticmethod
    def received():
        """The bytes that came over the network, without those from this machine."""
        with contextlib.suppress(OSError, ValueError, IndexError):
            lines = (PROC / "net/dev").read_text(encoding="ascii").splitlines()[2:]
            return sum(int(line.partition(":")[2].split()[0]) for line in lines if line.partition(":")[0].strip() != "lo")
        return 0

    def moved(self):
        """True if anything has worked since the last look."""
        processes, received, now = self._processes(), self.received(), time.monotonic()
        seconds = max(now - self.time, 0.001)
        busy = sum(max(0, used - self.processes.get(number, 0)) for number, used in processes.items())
        came = received - self.bytes
        self.processes, self.bytes, self.time = processes, received, now
        return busy >= CPU_SHARE * seconds or came >= BYTES * seconds


async def wait(work, quiet_seconds, text=None, news=lambda: None):
    """Return what the coroutine `work` returns, or raise TimeoutError once nothing has moved for quiet_seconds.

    With `text`, the client that waits hears how much has come over the network. `news` returns what Ghidra itself
    said last, as a text and a number, or None.
    """
    task = asyncio.ensure_future(work)
    try:
        activity = Activity()
        first, moved = activity.bytes, time.monotonic()
        while True:
            done, _ = await asyncio.wait({task}, timeout=min(LOOK_SECONDS, quiet_seconds))
            if done:
                return await task
            if activity.moved():
                moved = time.monotonic()
                said = news()
                megabytes = (activity.bytes - first) // 1_000_000
                if text and said:
                    server_state.step(f"{text}. {said[0]}", said[1])
                elif text and megabytes >= WORTH_MB:
                    server_state.step(f"{text}. Megabytes received", megabytes)
                else:
                    server_state.alive()
            elif time.monotonic() - moved >= quiet_seconds:
                raise TimeoutError
    finally:
        if not task.done():
            task.cancel()
            await asyncio.wait({task})
            if not task.cancelled():
                task.exception()
