"""How long Ghidra's analysis can still take, from an earlier export beside this one."""

import json
import re
from contextlib import suppress
from pathlib import Path

# Only a file of this size or less is read, and only the newest folders: this runs while a person waits.
LARGEST, FOLDERS = 64 << 20, 200
# A program of about this many times the size, or the same part of it, says something about the time too.
ALIKE = 1.5
# The names of Ghidra's steps come from the program that analyzed. Nobody needs more of them than this.
STEPS = 200


def steps(ran) -> dict[str, int]:
    """Ghidra's own count of the milliseconds of each analysis step, if it is one."""
    if not isinstance(ran, dict):
        return {}
    good = {name: ms for name, ms in ran.items() if isinstance(name, str) and 0 < len(name) <= 200 and type(ms) is int and ms >= 0}
    return dict(sorted(good.items(), key=lambda item: -item[1])[:STEPS])


def find(output: Path, name: str, size: int | None) -> dict | None:
    """The best earlier analysis to compare with: of a program with the same name, or of the nearest size. None without one."""
    found, folders = [], []
    # Others can have written these folders. Nothing in them may end a run, or hide the other ones.
    with suppress(OSError):
        for path in output.parent.iterdir():
            with suppress(OSError):
                if path != output and (path / "manifest.json").is_file():
                    folders.append(((path / "manifest.json").stat().st_mtime, path))
        folders.sort(key=lambda item: item[0], reverse=True)
        for _, folder in folders[:FOLDERS]:
            with suppress(Exception):
                if (folder / "manifest.json").stat().st_size > LARGEST:
                    continue
                kept = json.loads((folder / "manifest.json").read_bytes())
                analysis, program = kept["analysis"], kept["program"]
                if analysis["timed_out"] or analysis["seconds"] < 1 or kept["identity"]["analysis"] != "enabled":
                    continue
                same = program["file_name"] == name
                times = max(program["size"], size) / min(program["size"], size) if size else None
                if same or times and times <= ALIKE:
                    # One that was stopped and went on has done some of it twice.
                    twice = sum(bool(run.get("analysis")) for run in kept.get("runs", ())) > 1
                    found.append(((not same, twice, times or 0), {
                        "export": folder.name, "program": program["file_name"], "same_name": same, "size": program["size"],
                        "seconds": analysis["seconds"], "steps_ms": steps(analysis.get("steps_ms"))}))
    # The first of equals is the newest.
    return min(found, key=lambda item: item[0])[1] if found else None


def left(before: dict, elapsed: float, ran: dict[str, int], waiting, active: str | None) -> int | None:
    """How many seconds the analysis can still take. None when it has taken longer than the earlier one, which then says nothing."""
    old = before["steps_ms"]
    if not old or not ran:
        rest = before["seconds"] - elapsed
        return int(rest) if rest > 0 else None
    todo = {*waiting, *([active] if active else ())}
    ended = [name for name in ran if name not in todo and name in old]
    past, now = sum(old[name] for name in ended), sum(ran[name] for name in ended)
    # This machine can be slower or faster than the other one, or the program larger. A few seconds don't tell.
    pace = min(4.0, max(0.25, now / past)) if past >= 30_000 and now else 1.0
    if active in old and ran.get(active, 0) > old[active] * pace * 1.5 + 60_000:
        return None
    rest = sum(max(0, ms * pace - ran.get(name, 0)) for name, ms in old.items() if name in todo or name not in ran)
    return int(rest / 1000)


def about(seconds: int) -> str:
    """A time as rough as it is known."""
    if seconds < 60:
        return "less than a minute"
    minutes = round(seconds / 60)
    if minutes < 10:
        return f"about {minutes} minute{'s' * (minutes > 1)}"
    minutes = round(minutes / 5) * 5
    return f"about {minutes} minutes" if minutes < 100 else f"about {re.sub('[.]0$', '', format(minutes / 60, '.1f'))} hours"
