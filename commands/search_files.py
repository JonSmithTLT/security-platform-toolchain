"""Read Git repositories and a folder of documents for the search index.

A repository is read at the commit that is checked out, from Git's own objects.
Uncommitted edits do not count, so every line can be found again. Documents are
plain files in one folder.
"""

import contextlib
import hashlib
import json
import os
import re
import stat
import time
from collections import Counter
from pathlib import Path, PurePosixPath

from commands import search_text, source_git, source_http
from commands.search_index import CLOSED, NAME_ONLY, Problem, require


DOCUMENTS = "documents"
# No repository can have this name.
DOCUMENTS_NAME = "documents/"
LIMITS = source_git.Limits(entries=1_000_000, tree=512 << 20, bytes=1 << 40)
SECONDS = 120
MAX_FILE = source_git.MAX_BLOB
PART = 16 << 20
# A file of an unknown kind that changes all the time, such as a log, must not have the folder read again each time.
SETTLED = 600
# Named in the status, so that a file that search does not have is no surprise.
MAX_SHOWN = 20


def _wanted(path):
    return search_text.kind_of(path) is not None


def _other(path, digest):
    """What to note of a file that search does not read: its digest if its text counts too."""
    return NAME_ONLY if PurePosixPath(path).suffix.lower() in search_text.WORDLESS else digest


def _types(paths):
    """How many files there are of each kind that search does not read, the most common first."""
    count = Counter(PurePosixPath(path).suffix.lower()[:20] or "without an ending" for path in paths)
    return dict(count.most_common(MAX_SHOWN))


def _digest(*values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=True).encode()).hexdigest()


def _submodules(folder):
    """Which submodules are there. This only tells when to look again, so it need not be exact."""
    try:
        with open(os.open(folder / ".gitmodules", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            text = stream.read(1 << 20).decode("utf-8", "replace")
    except OSError:
        return []
    return [path for path in re.findall(r"^[ \t]*path[ \t]*=[ \t]*(\S.*)$", text, re.MULTILINE)[:1000]
            if "\0" not in path and os.path.lexists(folder / path / ".git")]


class Repository:
    """One checkout below the projects folder."""

    type = "repository"

    def __init__(self, folder, name, commit, branch=None):
        self.folder, self.name, self.commit, self.branch = Path(folder), name, commit, branch
        # The files of a submodule can arrive later, at the same commit. The number changes when the same commit gives more than before.
        self.digest = _digest(self.type, 2, name, commit, branch, _submodules(self.folder), search_text.READING)
        self._rows, self._others, self.others = None, {}, {}

    def list(self):
        """Return {path: state}, where the state has the blob ID, and what the collection leaves out."""
        coverage = dict(entries=0, bytes=0, skipped=dict(symlink=0, gitlink=0, path_encoding=0), others=[])
        large, other = [], []

        def wanted(raw):
            path = os.fsdecode(raw)
            if not _wanted(path):
                other.append(path.encode("utf-8", "replace").decode())
                return False
            return True

        try:
            rows = source_git.listing(self.folder, self.commit, None, coverage, time.monotonic() + SECONDS,
                                      wanted, large, LIMITS)
        except source_git.SourceError as exc:
            raise Problem("SOURCE_TOO_LARGE" if str(exc) == "SEARCH_LIMIT" else "SOURCE_UNREADABLE") from None
        self._rows = {path: row for row in rows for path in (row[1],)}
        for source, raw, blob, size in coverage["others"]:
            path = raw.decode("utf-8", "replace")
            whole = path.encode() == raw and len(raw) <= source_git.MAX_PATH and size is not None and size <= MAX_FILE
            self.others[path] = _other(path, blob.decode() if whole else CLOSED)
            self._others[path] = source, path, blob, size
        skipped = coverage["skipped"]
        details = {"collection": self.name, "type": self.type, "commit": self.commit, "branch": self.branch, "missing": {
            "other_files": skipped.get("unwanted", 0), "other_types": _types(other), "links": skipped["symlink"], "unreadable_names": skipped["path_encoding"],
            "too_large": large[:MAX_SHOWN], "too_large_count": len(large),
            "submodules": [row["path"] for row in coverage.get("submodules", []) if not row["searched"]]}}
        return {path: row[2].decode() + search_text.reading(path) for path, row in self._rows.items()}, details

    def read(self, paths):
        part, size = [], 0
        for path in (*paths, None):
            if part and (path is None or size + self._rows[path][3] > PART):
                try:
                    # Read all of it first. The time that the index takes must not count for Git.
                    for _, name, _, raw in list(source_git.read(part, time.monotonic() + SECONDS)):
                        yield name, raw
                except source_git.SourceError:
                    raise Problem("SOURCE_UNREADABLE") from None
                part, size = [], 0
            if path is not None:
                part.append(self._rows[path])
                size += self._rows[path][3]


    def peek(self, paths):
        """Yield (path, bytes) of files of other kinds. None stands for one that cannot be read, which must not keep out the rest."""
        part, size = [], 0
        for path in (*paths, None):
            if part and (path is None or size + self._others[path][3] > PART):
                yield from self._peek(part)
                part, size = [], 0
            if path is not None:
                part.append(self._others[path])
                size += self._others[path][3]

    def _peek(self, rows):
        try:
            return [(name, raw) for _, name, _, raw in list(source_git.read(rows, time.monotonic() + SECONDS))]
        except (source_git.SourceError, OSError):
            half = len(rows) // 2
            return self._peek(rows[:half]) + self._peek(rows[half:]) if half else [(rows[0][1], None)]


class Documents:
    """The folder for documents, with all folders in it."""

    type = DOCUMENTS

    def __init__(self, folder):
        self.folder, self.name, self._many = Path(folder), DOCUMENTS_NAME, False
        self._files, self._other, self._large, self._closed = {}, [], [], []
        self.others = {}
        for place, names, files in os.walk(folder, onerror=lambda exc: self._closed.append(exc.filename)):
            # os.walk() does not follow links to folders.
            self._other += [os.path.relpath(Path(place) / name, folder).encode("utf-8", "replace").decode() + "/" for name in sorted(names)
                            if name.startswith(".") or os.path.islink(Path(place) / name)]
            names[:] = sorted(name for name in names if not name.startswith("."))
            for name in sorted(files):
                path = Path(place) / name
                text = str(path.relative_to(folder))
                try:
                    text.encode("utf-8")
                    status = path.lstat()
                except (OSError, UnicodeEncodeError):
                    self._closed.append(str(path))
                    continue
                if name.startswith(".") or not stat.S_ISREG(status.st_mode) or not _wanted(name):
                    self._other.append(text)
                    looks = stat.S_ISREG(status.st_mode) and status.st_size <= MAX_FILE and time.time() - status.st_mtime > SETTLED and os.access(path, os.R_OK)
                    # Nobody means a hidden file as a document, and it can hold a password. So its text goes nowhere.
                    self.others[text] = NAME_ONLY if name.startswith(".") else _other(name, f"{status.st_size}-{status.st_mtime_ns}" if looks else CLOSED)
                elif status.st_size > MAX_FILE:
                    self._large.append(text)
                elif not os.access(path, os.R_OK):
                    self._closed.append(str(path))
                else:
                    self._files[text] = status.st_size, status.st_mtime_ns
            if len(self._files) + len(self._other) > LIMITS.entries:
                self._files, self.others, self._many = {}, {}, True
                break
        shown = [os.path.relpath(path, folder).encode("utf-8", "replace").decode() for path in self._closed]
        self.others |= {text: NAME_ONLY if PurePosixPath(text).name.startswith(".") else CLOSED for text in self._other if text.endswith("/")}
        self._missing = {"other_files": len(self._other), "other_types": _types(name for name in self._other if not name.endswith("/")), "examples": self._other[:MAX_SHOWN], "too_large": self._large[:MAX_SHOWN],
                         "too_large_count": len(self._large), "unreadable": shown[:MAX_SHOWN], "unreadable_count": len(shown)}
        self.digest = _digest(self.type, self._files, self.others, self._missing, self._many, search_text.READING)

    def empty(self):
        return not self._files and not self._many and not any(self._missing.values())

    def _bytes(self, path):
        try:
            # Never through a link that somebody put there since, on any part of the way.
            *folders, name = Path(path).parts
            place = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                for folder in folders:
                    inner = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=place)
                    os.close(place)
                    place = inner
                file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=place)
            finally:
                os.close(place)
            with open(file, "rb") as stream:
                raw = stream.read(MAX_FILE + 1)
            require(len(raw) <= MAX_FILE, "SOURCE_UNREADABLE")
            return raw
        except OSError:
            raise Problem("SOURCE_UNREADABLE") from None

    def list(self):
        require(not self._many, "SOURCE_TOO_LARGE")
        return ({path: f"{size}-{changed}{search_text.reading(path)}" for path, (size, changed) in self._files.items()},
                {"collection": self.name, "type": self.type, "missing": self._missing})

    def read(self, paths):
        for path in paths:
            yield path, self._bytes(path)

    def peek(self, paths):
        """The same for files of other kinds. None stands for one that cannot be read."""
        for path in paths:
            raw = None
            with contextlib.suppress(Problem):
                raw = self._bytes(path)
            yield path, raw


def found(projects=None, documents=None, only=None):
    """The repositories and the documents folder as they are now, and the checkouts that cannot be read.

    `only` is the name of the one source to look at. The second one is None if the projects folder itself cannot be read.
    """
    sources, skipped = [], []
    if projects is not None and only != DOCUMENTS_NAME:
        reply = source_http.list_repositories(projects, only)
        sources += [Repository(Path(projects) / row["repository"], row["repository"], row["commit"], row["branch"])
                    for row in reply["repositories"]]
        skipped = None if reply["status"] == "error" else reply["skipped"]
    if documents is not None and only in (None, DOCUMENTS_NAME) and Path(documents).is_dir():
        folder = Documents(documents)
        if not folder.empty():
            sources.append(folder)
    return sources, skipped
