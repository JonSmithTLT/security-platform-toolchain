#!/usr/bin/env python3
"""Whether the lines that a change touched run with an input.

read_diff() takes the lines of the new files from a diff. script() and questions() are what gdb is asked, once for each
input, on the same program that the replay runs. seen() reads the answer. qa_tools.py runs gdb.

"Did not run" is said only if the program ended as it did before, in one process, and no line without code can be
the reason. Everything else is "not known", with the reason.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

MAX_DIFF_BYTES = 16 * 1024 * 1024
# gdb gets a breakpoint for each line, and searches them for each program and library that it loads.
MAX_LINES = 1000
# The lines that an answer lists by name.
MAX_LISTED = 20
CODE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".c++", ".C", ".h", ".hh", ".hpp", ".hxx", ".inl", ".inc", ".ipp", ".tcc", ".l", ".y")
HEADER_SUFFIXES = (".h", ".hh", ".hpp", ".hxx", ".inl", ".inc", ".ipp", ".tcc")
# These names go into commands for gdb.
SAFE_PATH_RE = re.compile(r"[\w.+,@~=/ -]+")
HUNK_RE = re.compile(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
# A line that holds nothing, only braces, or only a comment. A line inside a longer comment is not known as one.
EMPTY_RE = re.compile(r"\s*(?:[{}();\s]*(?://.*)?|/\*.*\*/\s*|/\*.*|\*(?:\s.*|/.*)?)")
# A line that gives something a value or a shape. Without code of its own, it acts where that is used.
VALUE_RE = re.compile(r"(?<![=!<>])=(?!=)|^\s*(?:const|enum|extern|static|struct|typedef|union)\b")

HIT_RE = re.compile(r"^(?:Thread \S+ (?:\"[^\"\n]*\" )?hit )?Temporary breakpoint (\d+),", re.MULTILINE)
LEFT_RE = re.compile(r"^(\d+)\s+breakpoint\s", re.MULTILINE)
END_RE = re.compile(r"^\[Inferior 1 \(process \d+\) exited (normally|with code ([0-7]+))\]$|^Program terminated with signal (SIG\w+)", re.MULTILINE)
OTHER_PROCESS_RE = re.compile(r"^\[Detaching (?:vfork )?(?:after|from)|^process \d+ is executing new program", re.MULTILINE)
QUESTION = "SPT-LINE"


def _path(old: str, new: str) -> str:
    """The name of a changed file without what differs between the old and the new tree, such as a/ and b/."""
    old, new = (text.split("\t")[0].strip() for text in (old, new))
    if old == "/dev/null":
        return new[2:] if new.startswith("b/") else new
    ours, theirs = new.split("/"), old.split("/")
    same = 0
    while same < min(len(ours), len(theirs)) and ours[-1 - same] == theirs[-1 - same]:
        same += 1
    return "/".join(ours[-same:]) if same else new


def read_diff(path: Path) -> dict[str, Any]:
    """The changed lines of a unified diff, as `git diff` or `diff -ru` prints it.

    A line that was added is one of `lines`. Where lines were only taken away, the next line that stayed is. `macro` is for
    a line of the preprocessor, which acts somewhere else, and `value` for one that can do so if it has no code.
    Raises ValueError if the file is no such diff."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"The diff was not found, or is a symlink: {path}")
    if path.stat().st_size > MAX_DIFF_BYTES:
        raise ValueError(f"The diff has more than {MAX_DIFF_BYTES // (1024 * 1024)} MiB: {path.name}")
    text = path.read_text(encoding="utf-8", errors="replace").split("\n")
    lines: list[dict[str, Any]] = []
    others: list[str] = []
    hunks = at = 0
    name = ""
    while at < len(text):
        line = text[at].rstrip("\r")
        at += 1
        if line.startswith("--- ") and at < len(text) and text[at].startswith("+++ "):
            name = _path(line[4:], text[at][4:].rstrip("\r"))
            at += 1
            if name == "/dev/null":
                name = ""
            elif not name.endswith(CODE_SUFFIXES) or not SAFE_PATH_RE.fullmatch(name):
                others.append(name)
                name = ""
            continue
        hunk = HUNK_RE.match(line)
        if hunk is None:
            continue
        hunks += 1
        before, number, after = int(hunk[1] or 1), int(hunk[2]), int(hunk[3] or 1)
        removed = added = macro = gone = False
        while at < len(text) and (before > 0 or after > 0):
            line, at = text[at].rstrip("\r"), at + 1
            sign, body = line[:1], line[1:]
            if sign == "\\":
                continue
            if sign == "-":
                before, removed = before - 1, True
                gone = gone or body.lstrip().startswith("#")
                continue
            after -= 1
            if sign == "+":
                added = True
                macro = macro or body.lstrip().startswith("#")
                if name and not EMPTY_RE.fullmatch(body):
                    lines.append({"file": name, "line": number, "macro": macro, "value": VALUE_RE.search(body) is not None})
                macro = macro and body.endswith("\\")
            else:
                before, macro = before - 1, False
                if removed and not added and name and not EMPTY_RE.fullmatch(body):
                    lines.append({"file": name, "line": number, "macro": gone, "value": False})
                    removed = gone = False
                elif added:
                    removed = added = gone = False
            number += 1
    if not hunks:
        raise ValueError(f"No changed lines in {path.name}. Give the output of `git diff OLD NEW` or `diff -ru OLD NEW`")
    return {"lines": lines[:MAX_LINES], "left_out": max(0, len(lines) - MAX_LINES), "other_files": others}


def script(lines: Sequence[dict[str, Any]]) -> str:
    """The gdb commands before the run: stop once at each line, and go on by itself."""
    return "".join(f'tbreak -source "{item["file"]}" -line {item["line"]}\ncommands\ncontinue\nend\n' for item in lines)


def questions(lines: Sequence[dict[str, Any]]) -> list[str]:
    """The gdb commands from the run on. The libraries of the program are loaded by the time of the questions."""
    asked = ["run", "info breakpoints"]
    for number, item in enumerate(lines, 1):
        asked += [f"echo {QUESTION} {number}\\n", f'info line -source "{item["file"]}" -line {item["line"]}']
    return asked


def seen(log: str, lines: Sequence[dict[str, Any]], exit_code: int | None) -> dict[str, Any]:
    """What one run under gdb says. exit_code is that of the run without gdb, or None if it crashed there."""
    run, *answers = log.split(QUESTION + " ")
    places: dict[int, str] = {}
    for answer in answers:
        number, _, text = answer.partition("\n")
        if not number.isdigit():
            continue
        places[int(number)] = (
            "code" if "starts at address" in text else "file_not_found" if "No source file named" in text
            else "no_symbols" if "No symbol table is loaded" in text else "past_end" if "is out of range" in text else "no_code"
        )
    result: dict[str, Any] = {"answer": "not_known", "why": "", "ran": [], "places": places}
    end = END_RE.search(run)
    if end is None:
        words = [line.strip() for line in run.splitlines() if line.strip()]
        result["why"] = f"gdb could not run the program to its end{f': {words[-1][:200]}' if words else ''}"
        return result
    if len(places) < len(lines):
        result["why"] = "gdb did not answer for every line"
        return result
    if "no_symbols" in places.values():
        result["why"] = "the program has no debug information. Build it with -g"
        return result
    # A second breakpoint at the same address is not reported when it is reached, only gone from the list.
    left = {int(number) for number in LEFT_RE.findall(run[end.end():])}
    hit = {int(number) for number in HIT_RE.findall(run)} | (set(range(1, len(lines) + 1)) - left)
    code = {number for number, place in places.items() if place == "code" and not lines[number - 1]["macro"]}
    result["ran"] = [f"{lines[number - 1]['file']}:{lines[number - 1]['line']}" for number in sorted(hit & code)]
    ended = None if end[3] else int(end[2] or "0", 8)
    unclear = [item for number, item in enumerate(lines, 1)
               if item["macro"] or places[number] == "no_code" and (item["value"] or item["file"].endswith(HEADER_SUFFIXES))]
    if result["ran"]:
        result["answer"] = "ran"
    elif not code:
        result["why"] = ("none of the changed files is in this build, or they were built without -g"
                         if set(places.values()) == {"file_not_found"} else
                         "a changed line is past the end of its file, so the diff does not fit this build" if "past_end" in places.values() else
                         "no changed line has code of its own in this build, as for a #define, a declaration, or what #if or the compiler left out")
    elif OTHER_PROCESS_RE.search(run):
        result["why"] = "the program started another process, which was not watched"
    elif ended != exit_code:
        result["why"] = "the program ended in another way under gdb"
    elif unclear:
        item = unclear[0]
        result["why"] = f"{item['file']}:{item['line']} is changed too, and acts where it is used, which was not watched"
    else:
        result["answer"] = "did_not_run"
    return result


def of_bug(answers: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The answer for a bug from those of its inputs."""
    said = {item["answer"] for item in answers}
    answer = "not_known" if not said or "not_known" in said and len(said) == 1 else "ran" if said == {"ran"} else (
        "did_not_run" if said == {"did_not_run"} else "ran_with_some" if "ran" in said else "not_known")
    why = next((item["why"] for item in answers if item["why"]), "") if answer == "not_known" else ""
    return {"answer": answer, "why": why, "inputs": [
        {"input": item["input"], "answer": item["answer"], "why": item["why"],
         "ran": item["ran"][:MAX_LISTED], "ran_count": len(item["ran"])} for item in answers]}
