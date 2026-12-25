"""How many CPU cores Ghidra and its decompilers use: as many as --cores says, as far as the CPUs and the memory allow.

--cores means the same as for fuzzing.
"""

from __future__ import annotations

import argparse
import contextlib
import os
from pathlib import Path

from commands import spt_settings

CGROUP = Path("/sys/fs/cgroup")
PROC = Path("/proc")
# What to keep free for each decompiler, a process beside Java. Most take under 100 MiB; a very large function takes more.
DECOMPILER_MB = 256
HELP = ("CPU cores to use: a number, half or all. The default is half: half of the machine's cores, or all that the "
        "container may use if it has a limit of its own")


def add_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--cores", "--max-cpu", dest="cores", type=spt_settings.cores, default="half", help=HELP)


def _limit() -> float | None:
    """The CPUs that --cpus of Docker leaves this container, or None. A container sees its own group as the top one."""
    with contextlib.suppress(OSError, ValueError):
        quota, period = (CGROUP / "cpu.max").read_text(encoding="ascii").split()
        return None if quota == "max" else int(quota) / int(period)
    with contextlib.suppress(OSError, ValueError):
        quota, period = (int((CGROUP / "cpu" / f"cpu.cfs_{name}_us").read_text(encoding="ascii")) for name in ("quota", "period"))
        return quota / period if quota > 0 else None
    return None


def usable() -> tuple[int, int]:
    """The cores that this process may use, and those of the machine. They differ if the container has a limit."""
    machine = os.cpu_count() or 1
    may = len(os.sched_getaffinity(0))
    limit = _limit()
    if limit is not None:
        may = min(may, max(1, int(limit + 0.01)))
    return may, max(machine, may)


def plan(asked: str, memory_mb: int, heap_mb: int) -> tuple[int, str]:
    """The number of cores, and a sentence that says it. memory_mb is what the container can use, 0 if not known."""
    may, machine = usable()
    if asked == "half":
        chosen = may if may < machine else max(1, machine // 2)
    else:
        chosen = may if asked == "all" else int(asked)
    why = ""
    if chosen > may:
        chosen, why = may, ", all that it may use"
    room = max(1, (memory_mb - heap_mb) // DECOMPILER_MB) if memory_mb else chosen
    if chosen > room:
        chosen, why = room, ", as many as fit in memory beside Java"
    return chosen, f"It uses {chosen} of {machine} CPU cores (--cores){why}."


def java_options(cores: int) -> str:
    """Ghidra's launcher gives Java two threads to free memory and two compilers, for machines that run many Ghidras."""
    return f"-XX:ParallelGCThreads={max(2, min(cores, 32))} -XX:CICompilerCount={max(2, min(cores, 8))}"
