"""How many CPU cores and how much memory this process may use, inside a container with limits too."""

from __future__ import annotations

import contextlib
import os
import re
from pathlib import Path

CGROUP = Path("/sys/fs/cgroup")
PROC = Path("/proc")


def _cgroup_folders(controller: str) -> list[Path]:
    """The folders that can limit this process, for version 2 of cgroups and for version 1."""
    folders = [CGROUP, CGROUP / controller]
    with contextlib.suppress(OSError):
        for line in (PROC / "self/cgroup").read_text(encoding="utf-8").splitlines():
            _, names, path = line.split(":", 2)
            if names and controller not in names.split(","):
                continue
            base = CGROUP / controller if names else CGROUP
            parts = [part for part in path.split("/") if part and part != ".."]
            folders += [base.joinpath(*parts[:end]) for end in range(len(parts), 0, -1)]
    return folders


def _number(path: Path) -> int | None:
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    return int(text) if re.fullmatch(r"-?[0-9]{1,20}", text) else None


def _cpu_limit() -> float | None:
    """The CPUs that --cpus of Docker leaves this container, or None without a limit."""
    limits = []
    for folder in _cgroup_folders("cpu"):
        with contextlib.suppress(OSError, ValueError):
            quota, period = (folder / "cpu.max").read_text(encoding="ascii").split()
            if quota != "max":
                limits.append(int(quota) / int(period))
        time_, period_ = _number(folder / "cpu.cfs_quota_us"), _number(folder / "cpu.cfs_period_us")
        if time_ is not None and time_ > 0 and period_:
            limits.append(time_ / period_)
    return min(limits, default=None)


def usable_cpus() -> tuple[int, int]:
    """The CPUs that this process may use, and those of the machine. They differ if the container has a limit."""
    machine = os.cpu_count() or 1
    usable = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else machine
    limit = _cpu_limit()
    if limit is not None:
        usable = min(usable, max(1, int(limit + 0.01)))
    return usable, max(machine, usable)


def _machine_memory() -> tuple[int, int]:
    """All memory of the machine, and what a new program can still get."""
    found = {}
    with contextlib.suppress(OSError):
        for line in (PROC / "meminfo").read_text(encoding="ascii").splitlines():
            name, _, value = line.partition(":")
            if name in ("MemTotal", "MemAvailable"):
                found[name] = int(value.split()[0]) * 1024
    return found.get("MemTotal", 0), found.get("MemAvailable", 0)


def memory() -> dict[str, int]:
    """used: what this container holds now. limit: what it may hold, if it has a limit. free: what is left for more."""
    total, free = _machine_memory()
    state: dict[str, int] = {}
    for folder in _cgroup_folders("memory"):
        for limit_name, used_name in (("memory.max", "memory.current"), ("memory.limit_in_bytes", "memory.usage_in_bytes")):
            used = _number(folder / used_name)
            if used is None:
                continue
            with contextlib.suppress(OSError, ValueError):
                stat = dict(line.split() for line in (folder / "memory.stat").read_text(encoding="ascii").splitlines())
                # The kernel drops what it keeps of files when a program needs the room.
                used = max(0, used - int(stat.get("total_inactive_file", stat.get("inactive_file", 0))))
            limit = _number(folder / limit_name)
            if limit is not None and 0 <= limit < total and limit < state.get("limit", total):
                state.update(limit=limit, used=used)
                free = min(free, max(0, limit - used))
            else:
                state.setdefault("used", used)
    if free or total:
        state["free"] = free
    return state


def killed_for_memory() -> int | None:
    """How many programs of this container the kernel ended because memory ran out."""
    for folder in _cgroup_folders("memory"):
        for name in ("memory.events", "memory.oom_control"):
            with contextlib.suppress(OSError, ValueError):
                found = re.search(r"^oom_kill ([0-9]+)$", (folder / name).read_text(encoding="ascii"), re.MULTILINE)
                if found:
                    return int(found[1])
    return None
