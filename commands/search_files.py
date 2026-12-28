"""Read Git repositories and a folder of documents for the search index.

A repository is read at the commit that is checked out, from Git's own objects.
Uncommitted edits do not count, so every line can be found again. Documents are
plain files in one folder.
"""

import hashlib
import json
import os
import re
import stat
import time
from collections import Counter
from pathlib import Path, PurePosixPath

from commands import search_text, source_git, source_http
from commands.search_index import Problem, require


DOCUMENTS = "documents"
# No repository can have this name.
DOCUMENTS_NAME = "documents/"
LIMITS = source_git.Limits(entries=1_000_000, tree=512 << 20, bytes=1 << 40)
SECONDS = 120
MAX_FILE = source_git.MAX_BLOB
PART = 16 << 20
# Named in the status, so that a file that search does not have is no surprise.
MAX_SHOWN = 20


def _wanted(path):
    return search_text.kind_of(path) is not None


def _has_words(path):
    return PurePosixPath(path).suffix.lower() not in search_text.WORDLESS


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
        self.digest = _digest(self.type, 2, name, commit, branch, _submodules(self.folder))
        self._rows, self.unread = None, {}

    def list(self):
        """Return {path: blob ID} and what the collection leaves out."""
        coverage = dict(entries=0, bytes=0, skipped=dict(symlink=0, gitlink=0, path_encoding=0))
        large, other, closed = [], [], []

        def wanted(raw):
            path = os.fsdecode(raw)
            if _wanted(path):
                return True
            shown = path.encode("utf-8", "replace").decode()
            other.append(shown)
            if not _has_words(path):
                return False
            if shown != path:   # Git's name for it is not text, so it is not looked into either.
                closed.append(shown)
                return False
            return True

        try:
            rows = source_git.listing(self.folder, self.commit, None, coverage, time.monotonic() + SECONDS,
                                      wanted, large, LIMITS)
        except source_git.SourceError as exc:
            raise Problem("SOURCE_TOO_LARGE" if str(exc) == "SEARCH_LIMIT" else "SOURCE_UNREADABLE") from None
        self._rows = {path: row for row in rows for path in (row[1],)}
        self.unread = {path: row[2].decode() for path, row in self._rows.items() if not _wanted(path)}
        closed += [path for path in large if not _wanted(path)]
        large = [path for path in large if _wanted(path)]
        skipped = coverage["skipped"]
        details = {"collection": self.name, "type": self.type, "commit": self.commit, "branch": self.branch, "missing": {
            "other_files": len(other), "closed": closed[:MAX_SHOWN], "closed_count": len(closed), "other_types": _types(other), "links": skipped["symlink"], "unreadable_names": skipped["path_encoding"],
            "too_large": large[:MAX_SHOWN], "too_large_count": len(large),
            "submodules": [row["path"] for row in coverage.get("submodules", []) if not row["searched"]]}}
        return {path: row[2].decode() for path, row in self._rows.items() if path not in self.unread}, details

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


class Documents:
    """The folder for documents, with all folders in it."""

    type = DOCUMENTS

    def __init__(self, folder):
        self.folder, self.name, self._many = Path(folder), DOCUMENTS_NAME, False
        self._files, self._other, self._large, self._closed = {}, [], [], []
        # The files of other kinds: those whose words the index notes, and those that nobody looks into.
        self.unread, unopened = {}, []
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
                    if not _has_words(name):
                        continue
                    if not stat.S_ISREG(status.st_mode) or status.st_size > MAX_FILE or not os.access(path, os.R_OK):
                        unopened.append(text)
                    else:
                        self.unread[text] = f"{status.st_size}-{status.st_mtime_ns}"
                elif status.st_size > MAX_FILE:
                    self._large.append(text)
                elif not os.access(path, os.R_OK):
                    self._closed.append(str(path))
                else:
                    self._files[text] = status.st_size, status.st_mtime_ns
            if len(self._files) + len(self._other) > LIMITS.entries:
                self._files, self.unread, self._many = {}, {}, True
                break
        shown = [os.path.relpath(path, folder).encode("utf-8", "replace").decode() for path in self._closed]
        unopened += [text for text in self._other if text.endswith("/") and not text.endswith(".git/")]
        self._missing = {"other_files": len(self._other), "closed": unopened[:MAX_SHOWN], "closed_count": len(unopened), "other_types": _types(name for name in self._other if not name.endswith("/")), "examples": self._other[:MAX_SHOWN], "too_large": self._large[:MAX_SHOWN],
                         "too_large_count": len(self._large), "unreadable": shown[:MAX_SHOWN], "unreadable_count": len(shown)}
        self.digest = _digest(self.type, self._files, self.unread, self._missing, self._many)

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
        return ({path: f"{size}-{changed}" for path, (size, changed) in self._files.items()},
                {"collection": self.name, "type": self.type, "missing": self._missing})

    def read(self, paths):
        for path in paths:
            yield path, self._bytes(path)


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
