"""How many CPU cores Ghidra and its decompilers use: as many as --cores says, as far as the CPUs and the memory allow.

--cores means the same as for fuzzing.
"""

from __future__ import annotations

import argparse
import contextlib
import os
from dataclasses import dataclass
from pathlib import Path

from commands import spt_settings

CGROUP = Path("/sys/fs/cgroup")
PROC = Path("/proc")
# What to keep free for each decompiler, a process beside Java. Most take under 100 MiB. The export itself makes large
# functions wait for memory, see Ahead in SptVerboseExport.java.
DECOMPILER_MB = 256
# Ghidra's own analysis does not, and runs one more than it is told. For the interpreter loop of Python each takes 2.1 GiB.
ANALYSIS_MB = 2200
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


@dataclass(frozen=True)
class Plan:
    cores: int
    # The part of them that Ghidra's analysis gets.
    analysis: int
    # What the decompilers may take together, or 0 if not known.
    beside_mb: int
    machine: int
    why: str

    def says(self, *, export: bool = True) -> str:
        """One sentence for the person. export: whether anything but Ghidra's analysis uses the cores."""
        if not export:
            why = ", as many as fit in memory beside Java" if self.analysis < self.cores else self.why
            return f"It uses {self.analysis} of {self.machine} CPU cores (--cores){why}."
        less = f" Ghidra's analysis gets {self.analysis} of them, because of the memory." if self.analysis < self.cores else ""
        return f"It uses {self.cores} of {self.machine} CPU cores (--cores){self.why}.{less}"


def usable_for(asked: str) -> int:
    """How many cores half, all or a number stands for here, as far as the CPUs allow."""
    may, machine = usable()
    if asked == "half":
        return may if may < machine else max(1, machine // 2)
    return may if asked == "all" else min(may, int(asked))


def plan(asked: str, memory_mb: int, heap_mb: int) -> Plan:
    """memory_mb is what the container can use, 0 if not known."""
    may, machine = usable()
    chosen = usable_for(asked)
    why, beside = "", max(DECOMPILER_MB, memory_mb - heap_mb) if memory_mb else 0
    if asked not in ("half", "all") and int(asked) > may:
        why = ", all that it may use"
    if beside and chosen > beside // DECOMPILER_MB:
        chosen, why = beside // DECOMPILER_MB, ", as many as fit in memory beside Java"
    # Whoever gives a number knows the program.
    careful = beside and asked in ("half", "all")
    return Plan(chosen, min(chosen, max(1, beside // ANALYSIS_MB - 1)) if careful else chosen, beside, machine, why)


def java_options(cores: int) -> str:
    """Ghidra's launcher gives Java two threads to free memory and two compilers, for machines that run many Ghidras."""
    return f"-XX:ParallelGCThreads={max(2, min(cores, 32))} -XX:CICompilerCount={max(2, min(cores, 8))}"
