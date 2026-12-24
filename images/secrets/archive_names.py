"""Find the files that gitleaks 8.30 takes for the wrong thing, because it tells an archive by its name alone.

A name with ".zip", ".br" or the like anywhere is an archive for gitleaks: main.browser.ts, notes.zip.txt,
app.tar.gz.sig. It can't read such a file, and for zip, tar, 7z and rar it does not even say so. In an archive it also
skips everything after such a file.

    archive_names.py TARGET WORK DEPTH

- WORK/plain/N/: a copy of each such file of TARGET, in its own folders, under a name that fits its content.
- WORK/copied.jsonl: the name of each copied file, and of its copy. WORK/copied.txt: the names, each with a NUL.
- WORK/members.txt: the archives that have such a file, one line for each file. WORK/probe/N/: the paths of line N, so
  that gitleaks can say whether its policy skips them.
- WORK/unchecked.txt: the archives that this can't look into.
"""

import json
import os
import posixpath
import re
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

NAME = re.compile(r"\.(7z|br|bz2|gz|lz4|lz|mz|rar|s2|sz|tar|xz|zip|zst|zz)", re.I)
MAGIC = (
    (b"PK\3\4", "zip"), (b"PK\5\6", "zip"), (b"\x1f\x8b", "gz"), (b"BZh", "bz2"), (b"\xfd7zXZ\0", "xz"),
    (b"\x28\xb5\x2f\xfd", "zst"), (b"\x04\x22\x4d\x18", "lz4"), (b"LZIP", "lz"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"), (b"\xff\x06\0\0MinLz", "mz"), (b"\xff\x06\0\0", "sz"),
)
ARCHIVES = {"7z", "rar", "tar", "zip"}
START = 8192


def endings(name):
    return {"sz" if found == "s2" else found for found in (item.lower() for item in NAME.findall(name))}


def content_type(start, named):
    for magic, kind in MAGIC:
        if start.startswith(magic):
            return kind
    if start[257:262] == b"ustar":
        return "tar"
    if "zz" in named and start[:1] == b"x" and int.from_bytes(start[:2], "big") % 31 == 0:
        return "zz"
    return None


def is_text(start):
    return start.startswith((b"\xff\xfe", b"\xfe\xff")) or not re.search(rb"[\0-\x08\x0e-\x1a\x1c-\x1f]", start)


def fitting_name(name, start):
    """The name that makes gitleaks read this content, or None if it already does."""
    named = endings(name)
    kind = content_type(start, named)
    wrapped_tar = "tar" in named and kind is not None and kind not in ARCHIVES
    if not named or named == ({kind, "tar"} if wrapped_tar else {kind}):
        return None
    # Brotli data has no mark of its own. gitleaks reports an error if it can't read it.
    if kind is None and "br" in named and not is_text(start):
        return None
    return NAME.sub(r"_\1", name) + (".tar" if wrapped_tar else "") + (f".{kind}" if kind else "")


def misread_members(path, kind):
    """Names of the files in a zip or tar file at which gitleaks stops."""
    if kind == "zip":
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                if not item.is_dir() and endings(posixpath.basename(item.filename)):
                    try:
                        with archive.open(item) as handle:
                            start = handle.read(START)
                    except (OSError, EOFError, RuntimeError, ValueError, zipfile.BadZipFile):
                        start = b""  # Such as a file with a password: gitleaks can't read it either.
                    if fitting_name(posixpath.basename(item.filename), start):
                        yield item.filename
    else:
        with tarfile.open(path) as archive:
            for item in archive:
                name = posixpath.basename(item.name)
                if item.isfile() and endings(name) and fitting_name(name, archive.extractfile(item).read(START)):
                    yield item.name


def readable(text):
    return ascii(text)[1:-1]


class Report:
    def __init__(self, target, work):
        self.target, self.work = target, work
        self.copies = self.members = 0
        for name in ("plain", "probe"):
            (work / name).mkdir()
        self.files = {name: (work / name).open("w", encoding="utf-8", errors="surrogateescape")
                      for name in ("copied.jsonl", "copied.txt", "members.txt", "unchecked.txt")}

    def copy(self, path, name):
        place = Path(str(self.copies), os.path.dirname(path), name)
        self.copies += 1
        (self.work / "plain" / place).parent.mkdir(parents=True)
        shutil.copyfile(self.target / path, self.work / "plain" / place)
        # gitleaks writes U+FFFD for bytes that are not UTF-8.
        row = [os.fsencode(item).decode("utf-8", "replace") for item in (path, place)]
        print(json.dumps(dict(zip(("name", "copy"), row))), file=self.files["copied.jsonl"])
        print(path, end="\0", file=self.files["copied.txt"])

    def member(self, path, name):
        self.members += 1
        print(readable(f"{path}!{name}"), file=self.files["members.txt"])
        for part, inner in (("archive", path), ("member", posixpath.normpath("/" + name).lstrip("/"))):
            probe = self.work / "probe" / str(self.members) / part / inner
            try:
                probe.parent.mkdir(parents=True, exist_ok=True)
                probe.write_text("x\n", encoding="utf-8")
            except (OSError, ValueError):
                pass  # A name that can't exist here. No policy skips it, so it counts.

    def look(self, path, deep):
        with (self.target / path).open("rb") as handle:
            start = handle.read(START)
        name = os.path.basename(path)
        named = endings(name)
        better = fitting_name(name, start)
        if better:
            self.copy(path, better)
        kind = content_type(start, named)
        if not deep or not (kind in ARCHIVES or "tar" in named and (kind or not better)):
            return
        try:
            if kind not in ("zip", "tar", "gz", "bz2", "xz"):
                raise ValueError("no module for this format")
            for member in misread_members(self.target / path, kind):
                self.member(path, member)
        except Exception:  # Damaged or odd in any way. Nothing can be said about its content.
            print(readable(path), file=self.files["unchecked.txt"])


def main():
    target, work, deep = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]) > 0
    report = Report(target, work)
    for folder, folders, files in os.walk(target):
        if folder == str(target) and ".git" in folders:
            folders.remove(".git")
        for name in files:
            path = os.path.join(folder, name)
            if endings(name) and not os.path.islink(path) and os.path.isfile(path) \
                    and os.access(path, os.R_OK) and os.path.getsize(path):
                report.look(os.path.relpath(path, target), deep)
    for handle in report.files.values():
        handle.close()


if __name__ == "__main__":
    main()
