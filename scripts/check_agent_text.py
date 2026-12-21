#!/usr/bin/env python3
"""Fail on hidden characters in text that agents and reviewers read.

Hidden Unicode can show one thing to a reviewer and another to a model or a
compiler. This check rejects, wherever it finds them:

- bidi controls: U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C;
- zero-width characters: U+200B to U+200D, U+2060, U+FEFF (a BOM too);
- Unicode tag characters: U+E0000 to U+E007F;
- C0 and C1 controls and DEL, except tab, LF and a CR that ends a line.

With no arguments it checks every git-tracked path name, and the content of
every tracked file except symlinks, submodules and paths whose git `text`
attribute is unset (LFS archives). That content must be valid UTF-8. With
PATH arguments it checks those files, and the files under those directories
outside .git. With --commits RANGE it checks the commit messages in a git
revision range, and checks files only if PATH arguments are given too.

Each finding is printed as path:line:column with the code point, never the
character itself. Exit status: 0 clean, 1 findings, 2 the check could not run.
"""

import argparse
import os
import subprocess
import sys
import unicodedata
from pathlib import Path

CLASSES = (
    ("bidi control", ((0x202A, 0x202E), (0x2066, 0x2069), (0x200E, 0x200F), (0x061C, 0x061C))),
    ("zero-width character", ((0x200B, 0x200D), (0x2060, 0x2060), (0xFEFF, 0xFEFF))),
    ("tag character", ((0xE0000, 0xE007F),)),
    ("control character", ((0x00, 0x08), (0x0B, 0x0C), (0x0E, 0x1F), (0x7F, 0x9F))),
)
CR = 0x0D


def kind(code):
    for label, ranges in CLASSES:
        if any(low <= code <= high for low, high in ranges):
            return label
    return None


def describe(code):
    parts = [f"U+{code:04X}", unicodedata.name(chr(code), ""), f"({kind(code) or 'control character'})"]
    return " ".join(filter(None, parts))


def scan_text(text):
    """Yield (line, column, code) for each hidden character, both counted from 1."""
    for number, line in enumerate(text.split("\n"), 1):
        last = len(line) - 1
        for index, char in enumerate(line):
            code = ord(char)
            if code == CR:
                if index != last:
                    yield number, index + 1, code
            elif kind(code):
                yield number, index + 1, code


def decode(data):
    """Return (text, None), or (None, (line, column)) at the first invalid byte."""
    try:
        return data.decode("utf-8"), None
    except UnicodeDecodeError as error:
        head = data[:error.start]
        line = head.count(b"\n") + 1
        column = len(head[head.rfind(b"\n") + 1:].decode("utf-8", "replace")) + 1
        return None, (line, column)


def check_bytes(label, data):
    """Return finding lines for one file or message."""
    text, bad = decode(data)
    if text is None:
        return [f"{label}:{bad[0]}:{bad[1]}: not valid UTF-8"]
    return [f"{label}:{line}:{column}: {describe(code)}" for line, column, code in scan_text(text)]


def git(*args, cwd=None, stdin=None):
    proc = subprocess.run(["git", *args], cwd=cwd, input=stdin, capture_output=True)
    if proc.returncode:
        message = proc.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {message}")
    return proc.stdout


def tracked_files():
    """Return (root, [(relative path, whether to read its content)]) for this repository."""
    root = Path(git("rev-parse", "--show-toplevel").decode("utf-8").strip())
    entries = git("ls-files", "-z", "--stage", cwd=root).split(b"\0")
    paths, links = [], set()
    for entry in filter(None, entries):
        meta, path = entry.split(b"\t", 1)
        if meta.split()[0] in (b"120000", b"160000"):
            links.add(path)
        paths.append(path)
    if not paths:
        return root, []
    attributes = git("check-attr", "-z", "--stdin", "text", cwd=root, stdin=b"\0".join(paths) + b"\0")
    fields = attributes.split(b"\0")
    unset = {fields[i] for i in range(0, len(fields) - 2, 3) if fields[i + 2] == b"unset"}
    return root, [(path, path not in unset and path not in links) for path in paths]


def check_tracked():
    """Check every tracked path name, and the content of each tracked text file."""
    root, paths = tracked_files()
    findings, count = [], 0
    for raw, read in paths:
        name, _ = decode(raw)
        label = name if name is not None else raw.decode("utf-8", "replace")
        if name is None:
            findings.append(f"{label}: file name is not valid UTF-8")
        else:
            findings += [f"{label}: file name column {column}: {describe(code)}"
                         for _, column, code in scan_text(name)]
        if read:
            count += 1
            findings += check_bytes(label, (root / os.fsdecode(raw)).read_bytes())
    return len(paths), count, findings


def check_paths(arguments):
    count, findings = 0, []
    for argument in arguments:
        path = Path(argument)
        if path.is_dir():
            files = sorted(p for p in path.rglob("*") if p.is_file() and ".git" not in p.relative_to(path).parts)
        else:
            files = [path]
        for file in files:
            count += 1
            findings += check_bytes(str(file), file.read_bytes())
    return count, findings


def check_commits(revision_range):
    """Check each commit message in the range. A bad range is an error, not a pass."""
    commits = git("rev-list", "--end-of-options", revision_range).split()
    if not commits:
        return 0, []
    output = git("cat-file", "--batch", stdin=b"\n".join(commits) + b"\n")
    findings, offset = [], 0
    for _ in commits:
        header_end = output.index(b"\n", offset)
        sha, kind_, size = output[offset:header_end].split()
        if kind_ != b"commit":
            raise RuntimeError(f"{sha.decode()} is not a commit")
        start = header_end + 1
        body = output[start:start + int(size)]
        offset = start + int(size) + 1
        message = body.split(b"\n\n", 1)[1] if b"\n\n" in body else b""
        findings += check_bytes(f"commit {sha.decode()[:12]}", message)
    return len(commits), findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="files or directories to check (default: all git-tracked files, "
                             "unless --commits is given)")
    parser.add_argument("--commits", metavar="RANGE", action="append", default=[],
                        help="check the commit messages in a git range, e.g. origin/main..HEAD")
    args = parser.parse_args(argv)
    findings = []
    try:
        if args.paths:
            count, found = check_paths(args.paths)
            print(f"Checked {count} files", file=sys.stderr)
            findings += found
        elif not args.commits:
            names, count, found = check_tracked()
            print(f"Checked {names} tracked path names and {count} tracked files", file=sys.stderr)
            findings += found
        for revision_range in args.commits:
            count, found = check_commits(revision_range)
            print(f"Checked {count} commit messages in {revision_range}", file=sys.stderr)
            findings += found
    except (OSError, RuntimeError, ValueError) as error:
        print(f"check_agent_text: {error}", file=sys.stderr)
        return 2
    for finding in findings:
        print(finding)
    sys.stdout.flush()
    if findings:
        print(f"{len(findings)} hidden or invalid characters. Remove them; see docs/architecture/repository.md.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
