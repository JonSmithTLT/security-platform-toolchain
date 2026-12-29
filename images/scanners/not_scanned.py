"""What a scan could not look at, so that it can go on without it and still name it.

Each command adds lines to ROWS, a file of JSON lines with `code`, `path`, `why` and, for a file in git history, `commit`.

    not_scanned.py paths TARGET ROWS [folders]                 what this user can't read. With `folders`, only folders
    not_scanned.py gitleaks LOG ROWS KNOWN [COPIES]            what gitleaks says that it skipped. Exit 1: another error
    not_scanned.py syft LOG REPORT TARGET ROWS                 what Syft says that it skipped or did not understand
    not_scanned.py osv LOG TARGET ROWS                         the same for OSV Scanner
    not_scanned.py report ROWS FILE                            write each once to FILE. Print the gaps as one JSON list

KNOWN has names that are looked at in another way, or are named already: each `COMMIT`, a tab, the path and a NUL.
COPIES has the copies that gitleaks read in place of files, and their names, see secrets/archive_names.py.
"""

import json
import os
import re
import sys
from pathlib import Path

MESSAGES = {
    "NOT_READABLE": "Files or folders that this user cannot read. Run with --user as their owner",
    "ARCHIVE_NOT_READ": "Archives that were not read, or not to the end: damaged, with a password, or with a file in them that Gitleaks cannot read",
    "ARCHIVE_NOT_CHECKED": "Archives of a kind that SPT cannot check. Gitleaks may not have read all of them",
    "ARCHIVE_TOO_DEEP": "Archives inside archives, deeper than SECRETS_MAX_ARCHIVE_DEPTH",
    "FILE_NOT_READ": "Files or folders that the scanner could not read",
    "PACKAGES_NOT_READ": "Lockfiles, package lists or packages that the scanner could not read or understand. What they hold is missing",
}
NAMED = 20  # places in a gap. The file has all.
PLACES_SIZE = 10_000  # The gaps go through a command line, which has a limit.
# Syft notes these for every program and archive. They are no package that it failed to read.
NOT_PACKAGES = re.compile(r"^[^:]*(binary|executable|elf)[^:]*-cataloger: |archive not cataloged|no package identified", re.IGNORECASE)


def text_of(path):
    """A name need not be UTF-8, but a report is. gitleaks writes U+FFFD for such bytes too."""
    try:
        return os.fsencode(path).decode("utf-8", "replace")
    except UnicodeEncodeError:
        return path.encode("utf-8", "replace").decode()


def row(code, path, why, commit=""):
    return {"code": code, "path": text_of(path), "why": " ".join(why.split())[:300], **({"commit": commit[:7]} if commit else {})}


def add(place, rows):
    with open(place, "a", encoding="utf-8") as handle:
        for item in rows:
            print(json.dumps(item), file=handle)


def paths(target, *options):
    """Folders that this user can't list or enter, and files that it can't read. Links are not followed, as the scanners do."""
    waiting = [""]
    while waiting:
        folder = waiting.pop()
        place = os.path.join(target, folder)
        try:
            entries = list(os.scandir(place))
        except PermissionError:
            entries = None
        except OSError as error:
            yield row("FILE_NOT_READ", folder, error.strerror or type(error).__name__)
            continue
        if entries is None or not os.access(place, os.R_OK | os.X_OK):
            yield row("NOT_READABLE", folder, "a folder that this user cannot open")
            continue
        for entry in entries:
            path = os.path.join(folder, entry.name)
            if entry.is_dir(follow_symlinks=False):
                waiting.append(path)
                if "folders" in options and "\n" in entry.name:
                    yield row("FILE_NOT_READ", path, "a line break in its name, so what the scanner says about it is not certain")
            elif "folders" not in options and entry.is_file(follow_symlinks=False) and not os.access(entry.path, os.R_OK):
                yield row("NOT_READABLE", path, "a file that this user cannot read")


def quoted(text):
    """A value in the log of gitleaks. It quotes one with a space or a control character."""
    if not text.startswith('"'):
        return text
    raw = re.sub(rb"\\(x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}|.)", lambda part: unescaped(part[1]), text[1:-1].encode("utf-8", "replace"))
    return raw.decode("utf-8", "replace")


def unescaped(code):
    # Go writes \x for a byte, and \u or \U for a character.
    if len(code) == 3:
        return bytes([int(code[1:], 16)])
    if len(code) > 1:
        return chr(int(code[1:], 16)).encode("utf-8", "replace")
    return {b"a": b"\a", b"b": b"\b", b"f": b"\f", b"n": b"\n", b"r": b"\r", b"t": b"\t", b"v": b"\v"}.get(code, code)


def gitleaks(log, known, copies=None):
    """The rows, and the errors that are about no single file."""
    copied = [json.loads(line) for line in Path(copies).read_text(encoding="utf-8").splitlines()] if copies else []
    names = {item for item in Path(known).read_bytes().decode("utf-8", "replace").split("\0") if item}
    rows, other = [], []
    for line in Path(log).read_text(encoding="utf-8", errors="replace").splitlines():
        found = re.match(r"\S+ (ERR|WRN) (.*)", line)
        if not found:
            continue
        level, text = found.groups()
        place = re.search(r"(?:^| )path=(.+)$", text)
        if level == "WRN" and text.startswith("issue reading file"):
            rows.append(row("FILE_NOT_READ", "", "Gitleaks had trouble with a file that it does not name"))
        elif level == "WRN" and not text.startswith("skipping "):
            continue
        elif not place or text.startswith("[git]"):
            other.append(text)
        else:
            path, before = quoted(place[1]), text[:place.start()]
            if copied:
                file = copied[int(path.partition("/")[0])]
                inside = path[len(file["copy"]):]
                path = file["name"] + inside
            commit = re.search(r" commit=([0-9a-f]+)$", before)
            before = before[:commit.start()] if commit else before
            # KNOWN has the names of the copied files because of their own scan, not of this one.
            if f"{commit[1][:7] if commit else ''}\t{path}" in names and (not copied or inside):
                continue
            why = re.sub(r'(?:^| )error=("(?:[^"\\]|\\.)*"|\S+)', lambda part: f" {quoted(part[1])}", before)
            code = ("NOT_READABLE" if "permission denied" in why else "ARCHIVE_TOO_DEEP" if "max archive depth" in why
                    else "ARCHIVE_NOT_READ" if level == "ERR" or "archive" in why else "FILE_NOT_READ")
            rows.append(row(code, path, why, commit[1] if commit else ""))
    return rows, other


def syft(log, report, target):
    """Its reasons can quote the file, so they stay in the log and out of the report."""
    for line in Path(log).read_text(encoding="utf-8", errors="replace").splitlines():
        if found := re.match(r'\[\d+\]\s+WARN unable to access path=("(?:[^"\\]|\\.)*"): (.*)', line):
            yield row("NOT_READABLE" if "permission denied" in found[2] else "FILE_NOT_READ", within(quoted(found[1]), target), found[2].rpartition(": ")[2])
    for file in json.loads(Path(report).read_text(encoding="utf-8")).get("files") or []:
        reasons = [reason for reason in file.get("unknowns") or [] if not NOT_PACKAGES.search(reason)]
        if reasons:
            yield row("PACKAGES_NOT_READ", file["location"]["path"].lstrip("/"), "Syft could not read or understand it")


def osv(log, target):
    for line in Path(log).read_text(encoding="utf-8", errors="replace").splitlines():
        if found := re.match(r"Error running \S+ extractor: (.*)", line):
            path, _, why = re.split(r"(: could not extract: |: Open\(|: )", found[1], maxsplit=1) if ": " in found[1] else (found[1], "", "")
            if why.endswith("permission denied"):
                yield row("NOT_READABLE", within(path, target), "a file that this user cannot read")
            else:  # Its reason can quote the file.
                yield row("PACKAGES_NOT_READ", within(path, target), "OSV Scanner could not read or understand it")
        elif found := re.match(r"fserr \([^)]*\): (?:open |lstat |readdirent )?(.*)", line):
            path, _, why = found[1].rpartition(": ")
            yield row("FILE_NOT_READ", within(path or why, target), why)


def within(path, target):
    """The path in the target. OSV Scanner names it from / without the first slash."""
    return path.lstrip("/").removeprefix(target.strip("/") + "/")


def report(place, file):
    rows = {}
    for line in Path(place).read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        # A folder and what a scanner says about it are one thing. The first says the most.
        rows.setdefault((item["path"], item.get("commit", ""), "" if item["path"] else item["why"]), item)
    ordered = sorted(rows.values(), key=lambda item: (list(MESSAGES).index(item["code"]), item["path"], item.get("commit", "")))
    if ordered:
        add(file, ordered)
    gaps = []
    for code, message in MESSAGES.items():
        mine = [item for item in ordered if item["code"] == code]
        if mine:
            at = [item["path"][:300] + (f" (commit {item['commit']})" if "commit" in item else "") for item in mine[:NAMED] if item["path"]]
            while len(json.dumps(at)) > PLACES_SIZE:
                at.pop()
            gaps.append({"code": code, "message": message, "count": len(mine), **({"at": at} if at else {})})
    return gaps


def main(command, *given):
    if command == "paths":
        add(given[1], paths(given[0], *given[2:]))
    elif command == "gitleaks":
        rows, other = gitleaks(given[0], *given[2:])
        add(given[1], rows)
        return 1 if other else 0
    elif command == "syft":
        add(given[3], syft(*given[:3]))
    elif command == "osv":
        add(given[2], osv(*given[:2]))
    else:
        print(json.dumps(report(*given)))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
