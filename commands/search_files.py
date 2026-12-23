"""Read Git repositories and a folder of documents for the search index.

A repository is read at the commit that is checked out, from Git's own objects.
Uncommitted edits do not count, so every line can be found again. Documents are
plain files in one folder.
"""

import hashlib
import json
import os
import stat
import time
from pathlib import Path

from commands import search_text, source_git, source_http
from commands.search_index import Problem, require


DOCUMENTS = "documents"
LIMITS = source_git.Limits(entries=200_000, tree=64 << 20, bytes=512 << 20)
SECONDS = 120
MAX_FILE = source_git.MAX_BLOB
PART = 16 << 20
# Named in the status, so that a file that search does not have is no surprise.
MAX_SHOWN = 20


def _wanted(path):
    return search_text.kind_of(path) is not None


def _digest(*values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=True).encode()).hexdigest()


class Repository:
    """One checkout below the projects folder."""

    type = "repository"

    def __init__(self, folder, name, commit, branch=None):
        self.folder, self.name, self.commit, self.branch = Path(folder), name, commit, branch
        self.key = f"{self.type}:{name}"
        self.digest = _digest(self.type, name, commit)
        self._rows = None

    def list(self):
        """Return {path: blob ID} and what the collection leaves out."""
        coverage = dict(entries=0, bytes=0, skipped=dict(symlink=0, gitlink=0, path_encoding=0))
        large = []
        try:
            rows = source_git.listing(self.folder, self.commit, None, coverage, time.monotonic() + SECONDS,
                                      lambda raw: _wanted(os.fsdecode(raw)), large, LIMITS)
        except source_git.SourceError as exc:
            raise Problem("SOURCE_TOO_LARGE" if str(exc) == "SEARCH_LIMIT" else "SOURCE_UNREADABLE") from None
        self._rows = {path: row for row in rows for path in (row[1],)}
        skipped = coverage["skipped"]
        details = {"collection": self.name, "type": self.type, "commit": self.commit, "branch": self.branch, "missing": {
            "other_files": skipped.get("unwanted", 0), "links": skipped["symlink"], "unreadable_names": skipped["path_encoding"],
            "too_large": large[:MAX_SHOWN], "too_large_count": len(large),
            "submodules": [row["path"] for row in coverage.get("submodules", []) if not row["searched"]]}}
        return {path: row[2].decode() for path, row in self._rows.items()}, details

    def read(self, paths):
        part, size = [], 0
        for path in (*paths, None):
            if part and (path is None or size + self._rows[path][3] > PART):
                try:
                    for _, name, _, raw in source_git.read(part, time.monotonic() + SECONDS):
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
    key = DOCUMENTS
    commit = None

    def __init__(self, folder):
        self.folder, self.name = Path(folder), DOCUMENTS
        self._files, self._other, self._large, self._closed = {}, [], [], []
        for place, names, files in os.walk(folder, onerror=lambda exc: self._closed.append(exc.filename)):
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
                if name.startswith("."):
                    continue
                if not stat.S_ISREG(status.st_mode) or not _wanted(name):
                    self._other.append(text)
                elif status.st_size > MAX_FILE:
                    self._large.append(text)
                elif not os.access(path, os.R_OK):
                    self._closed.append(str(path))
                else:
                    self._files[text] = status.st_size, status.st_mtime_ns
            require(len(self._files) <= LIMITS.entries, "SOURCE_TOO_LARGE")
        shown = [os.path.relpath(path, folder).encode("utf-8", "replace").decode() for path in self._closed]
        self._missing = {"other_files": len(self._other), "examples": self._other[:MAX_SHOWN], "too_large": self._large[:MAX_SHOWN],
                         "too_large_count": len(self._large), "unreadable": shown[:MAX_SHOWN], "unreadable_count": len(shown)}
        self.digest = _digest(self.type, self._files, self._missing)

    def empty(self):
        return not self._files and not any(self._missing.values())

    def _bytes(self, path):
        try:
            # Never through a link that somebody put there since.
            with open(os.open(self.folder / path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                raw = stream.read(MAX_FILE + 1)
            require(len(raw) <= MAX_FILE, "SOURCE_UNREADABLE")
            return raw
        except OSError:
            raise Problem("SOURCE_UNREADABLE") from None

    def list(self):
        return ({path: f"{size}-{changed}" for path, (size, changed) in self._files.items()},
                {"collection": self.name, "type": self.type, "missing": self._missing})

    def read(self, paths):
        for path in paths:
            yield path, self._bytes(path)


def found(projects=None, documents=None):
    """The repositories and the documents folder as they are now, and the checkouts that cannot be read."""
    sources, skipped = [], []
    if projects is not None:
        reply = source_http.list_repositories(projects)
        sources += [Repository(Path(projects) / row["repository"], row["repository"], row["commit"], row["branch"])
                    for row in reply["repositories"]]
        skipped = reply["skipped"]
    if documents is not None and Path(documents).is_dir():
        folder = Documents(documents)
        if not folder.empty():
            sources.append(folder)
    return sources, skipped
