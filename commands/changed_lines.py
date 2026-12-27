#!/usr/bin/env python3
"""Whether the lines that a change touched run with an input.

read_diff() takes the lines of the new files from a diff. watch_lines_gdb.py runs the program once in gdb, for each input,
on the same build that the replay runs. seen() reads its answer. qa_tools.py starts gdb.

"Did not run" needs proof. From the diff: each part of the change is simple enough that a line of the new file shows whether
it took effect. From the run: every one of these lines was found in the program, no other process was started, and nothing
of the functions around them ran, or the build is not optimized. Everything else is "not known", with the reason.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

MAX_DIFF_BYTES = 16 * 1024 * 1024
MAX_LINES = 1000
MAX_LINE = 2000  # characters of a line, and
MAX_STARTS = 20  # places in it where a statement can start. A line with more counts as one that can decide
# The lines and files that an answer lists by name.
MAX_LISTED = 20
CODE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".c++", ".C", ".h", ".hh", ".hpp", ".hxx", ".inl", ".inc", ".ipp", ".tcc", ".l", ".y")
# Files that are not part of a program. Any other one, such as a Makefile, can change what the program does.
TEXT_SUFFIXES = (".md", ".rst", ".html", ".png", ".svg", ".pdf", ".1", ".3", ".gitignore")
TEXT_NAMES = ("AUTHORS", "CHANGELOG", "CHANGES", "COPYING", "ChangeLog", "LICENSE", "NEWS", "README", "TODO")
HUNK_RE = re.compile(r"@@ -\d{1,9}(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@")
# The start of a line that does not run exactly when the line before it does.
OTHER_BRANCH_RE = re.compile(r"(?:}|else\b|catch\b|case\b|default\b|\w+\s*:(?!:))")
# The same anywhere in a line.
BRANCH_RE = re.compile(r"\bcase\b|\bcatch\b|\bdefault\s*:|^\s*\w+\s*:(?!:)|[;{}]\s*(?!public\b|private\b|protected\b)\w+\s*:(?!:)")
# The start of a line with a call, and what follows a macro such as CASE(x) that stands for a label, but no call.
CALL_RE = re.compile(r"\s*(?!(?:if|while|for|switch|return|sizeof)\b)\w+\s*\(")
AFTER_LABEL_RE = re.compile(r"\s*(?:$|[\w{:*(\"']|\+\+|--)")
JUMP_RE = re.compile(r"\b(?:return|break|continue|goto|throw|exit|_exit|abort|longjmp|siglongjmp)\b")
# What acts while the program is built, also in lines that never run.
CONSTANT_RE = re.compile(r"\b(?:constexpr|consteval|constinit|static_assert|_Static_assert)\b")
RAW_STRING_RE = re.compile(r'R"[^()\\\s"]{0,16}\(')
# A string or character that ends on its line, one that does not, and the marks of comments.
TOKEN_RE = re.compile(r"""\"(?:[^"\\]|\\.)*("?)|'(?:[^'\\]|\\.)*('?)|//|/\*|\*/""")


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


def _code(bodies: Sequence[str]) -> list[str]:
    """The lines without their comments and without what is in their strings.

    In doubt a line is kept, because a line that is taken for a comment by mistake is not watched, and nobody hears of it."""
    if any(RAW_STRING_RE.search(body) for body in bodies):
        return [body.rstrip() for body in bodies]
    kept: list[str] = []
    comment = False
    first = True  # no comment has started or ended yet, so the first line can be in the middle of one
    for body in bodies:
        text, at = "", 0
        while at < len(body):
            if comment:
                end = body.find("*/", at)
                comment, at = end < 0, len(body) if end < 0 else end + 2
                continue
            token = TOKEN_RE.search(body, at)
            if token is None:
                text += body[at:]
                break
            text += body[at:token.start()]
            at = token.end()
            if token[0] == "//":
                break
            if token[0] == "/*":
                comment, first = True, False
            elif token[0] == "*/":
                if first:  # the hunk starts in a comment, if nothing above looks like code
                    if any(line.endswith((";", "{", "}")) for line in kept):
                        return [body.rstrip() for body in bodies]
                    kept, text = [""] * len(kept), ""
                first = False
            elif token[1] or token[2]:
                text += '""'
            else:  # a string that goes on in the next line, or an apostrophe in a comment
                return [body.rstrip() for body in bodies]
        kept.append(text.rstrip())
    return kept


def _braces(lines: Sequence[str]) -> tuple[int, int]:
    """How many braces the lines leave open, and the lowest count on the way."""
    depth = lowest = 0
    for sign in "".join(lines):
        depth += (sign == "{") - (sign == "}")
        lowest = min(lowest, depth)
    return depth, lowest


def _indent(body: str) -> int:
    return len(body.expandtabs()) - len(body.expandtabs().lstrip())


def _holds(body: str) -> bool:
    return bool(body.strip("{}(); \t\r"))


def _macro_label(body: str) -> bool:
    """Whether a line can start with a macro that stands for a label, such as CASE(x)."""
    call = CALL_RE.match(body)
    depth = 0
    for at in range(call.end() - 1, len(body)) if call else ():
        depth += (body[at] == "(") - (body[at] == ")")
        if not depth:
            return AFTER_LABEL_RE.match(body, at + 1) is not None
    return False


def _macro_labels(body: str) -> bool:
    """Whether a macro on this line can stand for a case, at its start or after another statement. A very long line can."""
    starts = [0, *(mark.end() for mark in re.finditer("[;{}]", body))]
    return len(body) > MAX_LINE or len(starts) > MAX_STARTS or any(_macro_label(body[at:]) for at in starts)


def _decides(body: str) -> bool:
    """Whether a line can decide what runs without running itself."""
    return bool(OTHER_BRANCH_RE.match(body.lstrip("} ")) or BRANCH_RE.search(body) or _macro_labels(body))


def _stands_for(gone: list[str], added: list[tuple[int, str]], before: list[tuple[int, str]], after: tuple[int, str] | None) -> int | None:
    """The line of the new file that runs exactly when the first of the removed lines would have, if all of them ran only after it.

    `gone` and `added` have the removed and the added lines with code, `before` the last two lines above them, and `after` the next one."""
    level = _indent(gone[0])
    alone = len(gone) == 1 and gone[0].count(";") <= 1
    # An if without braces above them has only the first statement in it, however the lines are indented.
    sequence = bool(before) and before[-1][1].endswith((";", "{", "}"))
    whole = gone[-1].endswith((";", "}")) and bool(added) and added[-1][1].endswith((";", "}"))
    if (not (alone and whole) and not sequence) or any(_indent(line) < level or BRANCH_RE.search(line) or _macro_labels(line) for line in gone) \
            or OTHER_BRANCH_RE.match(gone[0].lstrip()):
        return None
    if not alone and _braces(gone)[1] < 0:
        return None
    if added:
        at, body = added[0]
        return at if _indent(body) == level and not body.lstrip().startswith("}") and not _decides(body) else None
    if not level or not sequence:
        return None
    if after is not None and _indent(after[1]) == level and _holds(after[1]) and not after[1].lstrip().startswith("}") and not _decides(after[1]):
        return after[0]
    at, body = before[-1]
    if len(before) > 1 and before[0][1].endswith((";", "{", "}")) and _indent(body) == level and body.endswith(";") and body.count(";") == 1 \
            and _holds(body) and not body.lstrip().startswith("}") and not _decides(body) and not JUMP_RE.search(body):
        return at
    return None


def _changes(lines: list[tuple[str, str]], number: int, title: str) -> list[dict[str, Any]]:
    """What a hunk whose first line of the new file is `number` changes: one entry for each line to watch.

    `why` has the reason if no line can show whether a part of the change took effect. `stands` is true if the line also
    stands for removed ones."""
    sides = [[at for at, (sign, _body) in enumerate(lines) if sign != other] for other in "-+"]
    code: list[dict[int, str]] = [dict(zip(side, _code([lines[at][1] for at in side]))) for side in sides]
    new, old = code
    numbers = {at: number + count for count, at in enumerate(sides[0])}
    macro: list[set[int]] = [set(), set()]  # what belongs to the preprocessor, on both sides
    for side, found in zip(code, macro):
        goes_on = False
        for at, body in side.items():
            if goes_on or body.lstrip().startswith("#") or body.endswith("\\"):
                found.add(at)
            goes_on = body.endswith("\\")
    below: dict[int, int] = {}  # of each place, the next line with something in it
    following = None
    for at in range(len(lines) - 1, -1, -1):
        if following is not None:
            below[at] = following
        if lines[at][0] != "-" and new[at].strip():
            following = at

    changes: list[dict[str, Any]] = []

    def unclear(at: int, why: str) -> None:
        changes.append({"line": numbers.get(at, numbers.get(below.get(at, -1), number)), "why": why, "stands": False})

    above: list[int] = []  # the last lines above with something in them
    at = 0
    while at < len(lines):
        if lines[at][0] == " ":
            if new[at] != old[at]:
                unclear(at, "is in a comment on one side of the change only")
            above = [*above, at][-2:] if new[at].strip() else above
            at += 1
            continue
        first = at
        while at < len(lines) and lines[at][0] != " ":
            at += 1
        added = [one for one in range(first, at) if lines[one][0] == "+" and new[one].strip()]
        removed = [one for one in range(first, at) if lines[one][0] == "-" and old[one].strip()]
        watched = [one for one in added if _holds(new[one]) and one not in macro[0]]
        gone = [one for one in removed if _holds(old[one]) and one not in macro[1]]
        for one in added:
            if one in macro[0]:
                unclear(one, "acts where it is used, which was not watched")
            elif _decides(new[one]):
                unclear(one, "can decide what runs, such as a case, a label, an else or a catch, and does not show it")
            elif not _holds(new[one]) and new[one].strip("{} \t"):
                unclear(one, "has nothing that runs, but can end a statement")
        if any(one in macro[1] for one in removed) and not any(one in macro[0] for one in added):
            unclear(first, "is beside a removed line of the preprocessor, which acted somewhere else")
        if any(some and not any(_holds(side[one]) for one in some) for side, some in ((new, added), (old, removed))):
            unclear(first, "has only braces or semicolons, which can change what belongs to an if or a loop")
        braces = [_braces([side[one] for one in some]) for side, some in ((new, added), (old, removed))]
        if braces[0] != braces[1] and any(count != (0, 0) for count in braces):
            unclear(first, "is where a brace moved, which changes what belongs to an if or a loop")
        if at < len(lines) and at - 1 in below and re.match(r"\s*else\b", new[below[at - 1]]) and any(
                re.search(r"\bif\b", side[one]) for side, some in ((new, added), (old, removed)) for one in some):
            unclear(below[at - 1], "is an else that can belong to another if now")
        stand = None
        if watched and not gone and not (above and above[-1] not in macro[0] and new[above[-1]].endswith((";", "{", "}"))) and (above or number > 1):
            unclear(first, "is below the start of a statement, which it can take apart")
        if gone:
            after = below.get(at - 1)
            stand = _stands_for(
                [old[one] for one in gone], [(one, new[one]) for one in watched],
                [(one, new[one]) for one in above] if not any(one in macro[0] for one in above) else [],
                (after, new[after]) if after is not None and after not in macro[0] and lines[after][0] == " " else None)
            if braces[1][1] < 0 or braces[0][1] < 0:  # another block of the program begins in between
                stand = None
            if stand is None:
                unclear(first, "is beside removed lines, and does not show whether they would have run")
        for one in sorted({*watched, *([] if stand is None else [stand])}):
            changes.append({"line": numbers[one], "why": "", "stands": one == stand})
        for before, one in zip([*above[-1:], *added] if above else [-1, *added], added):
            # gdb knows the start of the line only. Its second statement can run without the first one, here.
            several = new[one].count(";") - 2 * bool(re.match(r"\s*for\b", new[one])) > 1
            if several and one in watched and (before < 0 or not new[before].endswith((";", "{", "}"))):
                unclear(one, "has several statements, and the first one can belong to an if")
        above = [*above, *added][-2:]
    if changes and (CONSTANT_RE.search(title) or any(CONSTANT_RE.search(body) for side in code for body in side.values())):
        changes.append({"line": number, "why": "is beside constexpr or the like, which acts when the program is built", "stands": False})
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
    lines: dict[tuple[str, int], bool] = {}
    unclear: dict[tuple[str, int], str] = {}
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
            for change in _changes(found, int(HUNK_RE.match(line)[2]), line):  # type: ignore[index]
                if change["why"]:
                    unclear.setdefault((name, change["line"]), change["why"])
                else:
                    lines[name, change["line"]] = lines.get((name, change["line"]), False) or change["stands"]
        at += used
    if not hunks:
        raise ValueError(f"No changed lines in {path.name}. Give the output of `git diff OLD NEW` or `diff -ru OLD NEW`")
    watched = [{"file": file, "line": number, "stands": stands} for (file, number), stands in lines.items()]
    return {
        "lines": watched[:MAX_LINES], "left_out": max(0, len(watched) - MAX_LINES),
        "unclear": [{"file": file, "line": number, "why": why} for (file, number), why in unclear.items()],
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
    # A changed line at which a function begins can change who calls it, or, in place of removed lines, belong to another one.
    begins = {(path, line) for path, line in found["begins"]}
    own = next(((path, item["line"]) for item in change["lines"] if item["stands"] for path in found["files"].get(item["file"], {}) if (path, item["line"]) in begins), None)
    several = next((paths for name, paths in found["files"].items() if len(paths) > 1 and any(path in paths for path, _line in found["ran"])), None)
    near = [place for place in found["near"] if tuple(place) not in unoptimized]
    unclear = next(iter(change["unclear"]), None)
    if several and all(path in several for path, _line in found["ran"]):
        result["why"] = f"a line ran, but the diff does not say which of these files it is about: {' and '.join(sorted(several)[:3])}"
    elif result["ran"]:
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
    elif own is not None:
        result["why"] = f"no changed line ran, but {own[0]}:{own[1]} is where a function begins, so the change can decide which function is called"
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
