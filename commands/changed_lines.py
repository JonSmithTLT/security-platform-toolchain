#!/usr/bin/env python3
"""Whether the lines that a change touched run with an input.

read_diff() takes the lines of the new files from a diff. watch_lines_gdb.py runs the program once in gdb, for each input,
on the same build that the replay runs. seen() reads its answer. qa_tools.py starts gdb.

"Did not run" needs proof: every line of the diff was found in the program, no other process was started, and nothing of
the functions around the lines ran, or the build is not optimized. Everything else is "not known", with the reason.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

MAX_DIFF_BYTES = 16 * 1024 * 1024
MAX_LINES = 1000
# The lines and files that an answer lists by name.
MAX_LISTED = 20
CODE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".c++", ".C", ".h", ".hh", ".hpp", ".hxx", ".inl", ".inc", ".ipp", ".tcc", ".l", ".y")
# Files that are not part of a program. Any other one, such as a Makefile, can change what the program does.
TEXT_SUFFIXES = (".md", ".rst", ".html", ".png", ".svg", ".pdf", ".1", ".3", ".gitignore")
TEXT_NAMES = ("AUTHORS", "CHANGELOG", "CHANGES", "COPYING", "ChangeLog", "LICENSE", "NEWS", "README", "TODO")
HUNK_RE = re.compile(r"@@ -\d{1,9}(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@")
# The start of a line that does not run exactly when the line before it does.
OTHER_BRANCH_RE = re.compile(r"(?:}|else\b|case\b|default\b|\w+:(?!:))")


def _path(old: str, new: str) -> str:
    """The name of a changed file without what differs between the old and the new tree, such as a/ and b/."""
    old, new = (text.split("\t")[0].strip() for text in (old, new))
    if new.startswith("b/") and (old.startswith("a/") or old == "/dev/null"):
        return new[2:]
    if old == "/dev/null":
        return new
    ours, theirs = new.split("/"), old.split("/")
    same = 0
    while same < min(len(ours), len(theirs)) and ours[-1 - same] == theirs[-1 - same]:
        same += 1
    return "/".join(ours[-same:]) if same else new


def _hunk(text: Sequence[str]) -> tuple[list[tuple[str, str]], int]:
    """The lines of a hunk as (sign, body), and how many lines of the diff they take."""
    hunk = HUNK_RE.match(text[0])
    assert hunk is not None
    before, after, lines, used = int(hunk[1] or 1), int(hunk[3] or 1), [], 1
    for line in text[1:]:
        if before <= 0 and after <= 0:
            break
        used += 1
        sign, body = line[:1] or " ", line[1:]
        if sign == "\\":
            continue
        before -= sign != "+"
        after -= sign != "-"
        lines.append((sign, body))
    return lines, used


def _without_comments(bodies: list[str]) -> list[str]:
    """The lines with their comments taken out. A comment can have started before the first line."""
    text = "\n".join(bodies)
    end, start = text.find("*/"), text.find("/*")
    if end >= 0 and (start < 0 or end < start):
        text = "\n" * text.count("\n", 0, end) + text[end + 2:]
    kept, at = [], 0
    while (start := text.find("/*", at)) >= 0:
        end = text.find("*/", start + 2)
        end = len(text) if end < 0 else end + 2
        kept += [text[at:start], "\n" * text.count("\n", start, end)]
        at = end
    return [line.split("//", 1)[0].rstrip() for line in ("".join(kept) + text[at:]).split("\n")]


def _changes(lines: list[tuple[str, str]], number: int) -> list[dict[str, Any]]:
    """The changed lines of a hunk whose first line of the new file is `number`.

    Where lines were only taken away, a line beside them stands for them. `why` has the reason if no line can."""
    new = [(at, body) for at, (sign, body) in enumerate(lines) if sign != "-"]
    code = dict(zip((at for at, _body in new), _without_comments([body for _at, body in new])))
    numbers = {at: number + count for count, (at, _body) in enumerate(new)}
    old = [at for at, (sign, _body) in enumerate(lines) if sign != "+"]
    gone = dict(zip(old, _without_comments([lines[at][1] for at in old])))
    macro = set()  # what belongs to the preprocessor, on both sides
    for side in (code, gone):
        goes_on = False
        for at, body in side.items():
            if goes_on or body.lstrip().startswith("#") or body.endswith("\\"):
                macro.add((at, side is code))
            goes_on = body.endswith("\\")

    def holds(body: str) -> bool:
        return bool(body.strip("{}(); \t\r"))

    def indent(body: str) -> int:
        return len(body.expandtabs()) - len(body.expandtabs().lstrip())

    changes: list[dict[str, Any]] = []
    at = 0
    while at < len(lines):
        if lines[at][0] == " ":
            at += 1
            continue
        first = at
        while at < len(lines) and lines[at][0] != " ":
            at += 1
        added = [one for one in range(first, at) if lines[one][0] == "+" and holds(code[one])]
        removed = [one for one in range(first, at) if lines[one][0] == "-" and holds(gone[one])]
        for one in added:
            changes.append({"line": numbers[one], "why": "acts where it is used, which was not watched" if (one, True) in macro else ""})
        if any((one, False) in macro for one in removed) and not any((one, True) in macro for one in added):
            changes.append({"line": number, "why": "is beside a removed line of the preprocessor, which acted somewhere else"})
        elif removed and not added:
            level = indent(gone[removed[0]])
            after = next((one for one in range(at, len(lines)) if lines[one][0] != "-" and code[one].strip()), None)
            before = next((one for one in range(first - 1, -1, -1) if lines[one][0] != "-" and code[one].strip()), None)
            beside = next((one for one in (after, before) if one is not None and level and indent(code[one]) == level and holds(code[one])
                           and not OTHER_BRANCH_RE.match(code[one].lstrip()) and (one, True) not in macro), None)
            changes.append({"line": numbers[beside], "why": ""} if beside is not None else
                           {"line": numbers.get(after if after is not None else before, number), "why": "is beside removed lines, and does not show whether they would have run"})
    return changes


def read_diff(path: Path) -> dict[str, Any]:
    """The changed lines of a unified diff, as `git diff` or `diff -ru` prints it.

    `lines` has the lines to watch, `unclear` those that no watching can answer for, `left_out` how many more there are, and
    `other_files` the changed files that are not C or C++. `other_unclear` is one of them that can be part of the program.
    Raises ValueError if the file is no such diff."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"The diff was not found, or is a symlink: {path}")
    if path.stat().st_size > MAX_DIFF_BYTES:
        raise ValueError(f"The diff has more than {MAX_DIFF_BYTES // (1024 * 1024)} MiB: {path.name}")
    text = [line.rstrip("\r") for line in path.read_text(encoding="utf-8", errors="replace").split("\n")]
    lines: dict[tuple[str, int], str] = {}
    others: dict[str, None] = {}
    hunks = at = 0
    name = ""
    while at < len(text):
        line = text[at]
        if line.startswith("--- ") and at + 1 < len(text) and text[at + 1].startswith("+++ "):
            name = _path(line[4:], text[at + 1][4:])
            if name == "/dev/null":  # the file is gone, and with it what it did
                name = _path("/dev/null", "b/" + line[4:].split("\t")[0].strip().removeprefix("a/"))
                others[name] = None
                name = ""
            elif not name.endswith(CODE_SUFFIXES):
                others[name] = None
                name = ""
            at += 2
            continue
        if line.startswith(("Binary files ", "GIT binary patch", "rename from ")):
            hunks += 1
            if not line.startswith("rename"):
                binary = re.fullmatch(r"Binary files (.+) and (.+) differ", line)
                others[_path(binary[1], binary[2]) if binary and binary[2] != "/dev/null" else line[:200]] = None
        if not HUNK_RE.match(line):
            at += 1
            continue
        hunks += 1
        found, used = _hunk(text[at:at + 2 + sum(int(count or 1) for count in HUNK_RE.match(line).groups()[::2]) * 2])  # type: ignore[union-attr]
        if name:
            for change in _changes(found, int(HUNK_RE.match(line)[2])):  # type: ignore[index]
                lines.setdefault((name, change["line"]), change["why"])
        at += used
    if not hunks:
        raise ValueError(f"No changed lines in {path.name}. Give the output of `git diff OLD NEW` or `diff -ru OLD NEW`")
    watched = [{"file": file, "line": number} for (file, number), why in lines.items() if not why]
    return {
        "lines": watched[:MAX_LINES], "left_out": max(0, len(watched) - MAX_LINES),
        "unclear": [{"file": file, "line": number, "why": why} for (file, number), why in lines.items() if why],
        "other_files": list(others),
        "other_unclear": next((name for name in others if not name.endswith(TEXT_SUFFIXES) and name.rsplit("/", 1)[-1].split(".")[0] not in TEXT_NAMES), ""),
    }


def plan(change: dict[str, Any], answer: Path) -> dict[str, Any]:
    """What watch_lines_gdb.py reads."""
    files: dict[str, list[int]] = {}
    for item in change["lines"]:
        files.setdefault(item["file"], []).append(item["line"])
    return {"files": files, "answer": str(answer)}


def seen(found: dict[str, Any], change: dict[str, Any], exit_code: int | None) -> dict[str, Any]:
    """What one run under gdb says. exit_code is that of the run without gdb, or None if a signal ended it there."""
    in_build = {name for name, paths in found["files"].items() if paths}
    result: dict[str, Any] = {"answer": "not_known", "why": "", "ran": [f"{path}:{line}" for path, line in found["ran"]], "in_build": sorted(in_build)}
    with_code = {(name, line) for name, paths in found["files"].items() for lines in paths.values() for line in lines}
    without = next((item for item in change["lines"] if (item["file"], item["line"]) not in with_code), None)
    unoptimized = {tuple(place) for place in found["unoptimized"]}
    near = [place for place in found["near"] if tuple(place) not in unoptimized]
    unclear = next(iter(change["unclear"]), None)
    if result["ran"]:
        result["answer"] = "ran"
    elif found["error"]:
        result["why"] = f"gdb could not run the program to its end: {found['error'][:200]}"
    elif not found["ended"]:
        result["why"] = "gdb could not run the program to its end"
    elif not in_build:
        result["why"] = "none of the changed files is in this build, or they were built without -g"
    elif found["exit_code"] != exit_code:
        result["why"] = "the program ended in another way under gdb"
    elif found["other_process"]:
        result["why"] = "the program started another process, which was not watched"
    elif without is not None and without["file"] not in in_build:
        result["why"] = f"no other changed line ran, but {without['file']} is not in this build, or was built without -g"
    elif without is not None:
        result["why"] = (f"no other changed line ran, but {without['file']}:{without['line']} has no code of its own in this build, "
                         "as for a declaration, a part of a longer statement, or what #if or the compiler left out")
    elif unclear is not None:
        result["why"] = f"no other changed line ran, but {unclear['file']}:{unclear['line']} {unclear['why']}"
    elif change["other_unclear"]:
        result["why"] = f"no changed line of C or C++ code ran, but {change['other_unclear']} is changed too"
    elif change["left_out"]:
        result["why"] = f"none of the first {len(change['lines']):,} changed lines ran, and the others were not watched"
    elif near:
        path, line = near[0]
        result["why"] = (f"{path}:{line} was not seen, but the function around it ran, and this build is optimized, where a line can run unseen. "
                         "Build with GCC and -O0 to be sure")
    else:
        result["answer"] = "did_not_run"
    return result


def of_bug(answers: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The answer for a bug from those of its inputs."""
    said = {item["answer"] for item in answers}
    answer = said.pop() if len(said) == 1 else "ran_with_some" if "ran" in said else "not_known"
    why = next((item["why"] for item in answers if item["why"]), "") if answer == "not_known" else ""
    return {"answer": answer, "why": why, "inputs": [
        {"input": item["input"], "answer": item["answer"], "why": item["why"],
         "ran": item["ran"][:MAX_LISTED], "ran_count": len(item["ran"])} for item in answers]}
