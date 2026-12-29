"""Bounded, read-only access to regular blobs from a local Git commit on Linux."""

import hashlib
import io
import os
import re
import resource
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from array import array
from bisect import bisect_left
from contextlib import contextmanager, suppress
from itertools import groupby
from pathlib import Path
from typing import NamedTuple


MAX_ENTRIES = 20_000
MAX_TREE = 4 * 1024 * 1024
MAX_BLOB = 4 * 1024 * 1024
MAX_BYTES = 32 * 1024 * 1024
MAX_PATH = 1024
# The longest target of a symbolic link on Linux, how many links it follows for one path, and how long to read links.
LINK_LENGTH, LINK_HOPS, LINK_SECONDS = 4096, 40, 2


class Limits(NamedTuple):
    """What one commit may hold: entries, bytes of Git's listing, bytes of files and bytes of one file."""

    entries: int = MAX_ENTRIES
    tree: int = MAX_TREE
    bytes: int = MAX_BYTES
    blob: int = MAX_BLOB


# Longest path that a .git file or a file beside it can hold.
MAX_LINK = 8 * 1024
SECONDS = 15
# Heap and private writable memory for one regex run of Git. Pack and index
# files are mapped read-only, so they do not count, whatever the repository size.
MAX_MEMORY = 1024 * 1024 * 1024
# Blob IDs per Git call, well below the kernel's argument limit.
CHUNK = 1_000
EMPTY_TREE = {40: "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
              64: "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"}
# glibc's messages for a regex that needs too much memory, and Git's for any
# failed allocation, in the C locale. Git prints the pattern first, so only the
# end of a message is compared.
EXHAUSTED = (b": Memory exhausted", b": Regular expression too big", b": Cannot allocate memory")
# A backreference makes matching exponential in time and memory. Bracket
# expressions are skipped, because a backslash in them is literal.
TOKEN = re.compile(r"\\.|\[\^?\]?(?:\[([:.=]).*?\1\]|[^\]])*\]|.", re.DOTALL)


# Names the folder with files that nobody committed, see source_version.
FROZEN = "SPT_FROZEN"


class SourceError(ValueError):
    """Only stable codes cross the search boundary."""


def check(condition, code="SOURCE_READ_FAILED"):
    if not condition:
        raise SourceError(code)


def remaining(deadline):
    left = deadline - time.monotonic()
    check(left > 0, "SEARCH_TIMEOUT")
    return left


def _wait(process, deadline):
    """Reap the child. Return its exit status, negative for a signal."""
    while process.poll() is None:
        remaining(deadline)
        time.sleep(0.002)
    return process.returncode


# Linux starts a child's peak memory at the peak of the process that runs exec, which can be far above Git's own. So this
# small process stands between them. It applies the limits, runs Git, and reports Git's exit status and peak in KiB.
MEASURE = """import os, resource, sys
report, limits, *command = sys.argv[1:]
for item in limits.split(","):
    name, value = item.split("=")
    resource.setrlimit(getattr(resource, name), (int(value), int(value)))
os.environ.pop("LC_CTYPE", None)   # Python sets it by itself, and Git would then compare characters instead of bytes.
_, status, usage = os.wait4(os.posix_spawnp(command[0], command, os.environ), 0)
os.write(int(report), b"%d %d" % (os.waitstatus_to_exitcode(status), usage.ru_maxrss))
"""


def _run(directory, env, args, maximum, deadline, *, requests=None, errors=None, limits=None, sink=None):
    """Bound output while reading. Return the exit status, the output and, with `limits`, the peak resident bytes.

    With `sink`, each block of the output goes there instead.
    """
    remaining(deadline)
    command = ["git", "--no-pager", "--literal-pathspecs", *args]
    with tempfile.TemporaryFile(dir=directory) as report:
        if limits:
            command = [sys.executable, "-I", "-S", "-B", "-c", MEASURE, str(report.fileno()),
                       ",".join(f"{name}={value}" for name, value in limits), *command]
        with subprocess.Popen(
            command, cwd=directory, env=env, start_new_session=True, pass_fds=[report.fileno()] if limits else [],
            stdin=requests or subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors or subprocess.DEVNULL,
        ) as process:
            try:
                data, size = io.BytesIO(), 0
                with selectors.DefaultSelector() as ready:
                    ready.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        check(ready.select(remaining(deadline)), "SEARCH_TIMEOUT")
                        block = os.read(process.stdout.fileno(), 65536)
                        if not block:
                            break
                        size += len(block)
                        check(size <= maximum, "SEARCH_LIMIT")
                        (sink or data.write)(block)
                status, peak = _wait(process, deadline), 0
                data.seek(0)
                if limits:
                    report.seek(0)
                    words = report.read().split()
                    check(status == 0 and len(words) == 2)
                    status, peak = int(words[0]), int(words[1]) * 1024
                return status, data, peak
            finally:
                if process.returncode is None:
                    # The group, because Git can be a child of the process above.
                    os.killpg(process.pid, signal.SIGKILL)


def _git(directory, env, args, maximum, deadline, *, requests=None, failure="SOURCE_READ_FAILED"):
    """A failed process never returns partial data."""
    status, data, _ = _run(directory, env, args, maximum, deadline, requests=requests)
    check(status == 0, failure)
    return data


def _limits():
    """Limits for Git's data size in bytes, CPU seconds and core files, within the current hard limits."""
    limits = []
    for name, value in (("RLIMIT_DATA", MAX_MEMORY), ("RLIMIT_CPU", SECONDS + 1), ("RLIMIT_CORE", 0)):
        hard = resource.getrlimit(getattr(resource, name))[1]
        limits.append((name, value if hard == resource.RLIM_INFINITY else min(value, hard)))
    return limits


def _regex(directory, env, args, maximum, deadline, sink=None):
    """Run one bounded `git grep`. Return its exit status.

    Git counts a failed allocation inside the matcher as no match, so a run can
    lose matches at the cap and still exit 0 or 1. Such a run peaks near the cap.
    So a run that died, reported running out of memory or used over half the cap
    is never trusted.
    """
    with tempfile.TemporaryFile(dir=directory) as errors:
        status, _, peak = _run(directory, env, args, maximum, deadline, errors=errors, limits=_limits(), sink=sink)
        errors.seek(0)
        # Git's message is never returned. Its last line only selects the code.
        last = errors.read(4096).rstrip(b"\n").rsplit(b"\n", 1)[-1]
    check(status >= 0 and peak < MAX_MEMORY // 2 and not last.endswith(EXHAUSTED)
          and not last.startswith(b"fatal: Out of memory"), "PATTERN_TOO_COMPLEX")
    return status


class Store(NamedTuple):
    """Where the objects of one repository are. `root` is None when only its Git directory is used."""
    root: Path | None
    git: Path
    objects: Path


class Source(NamedTuple):
    """One commit to search. `path` is where its tree sits in the selected tree, empty for that tree itself."""
    store: Store
    commit: str
    path: str


def _line(path):
    """Read one path that Git keeps in a small file."""
    with path.open("rb") as stream:
        data = stream.read(MAX_LINK + 1)
    check(len(data) <= MAX_LINK, "REPOSITORY_UNAVAILABLE")
    return os.fsdecode(data.rstrip(b"\r\n"))


def _config(directory, args, deadline):
    """Return the NUL-separated values that `git config` finds, without includes. Nothing found gives none."""
    env = dict(PATH=os.defpath, HOME=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_DIR=os.devnull)
    status, data, _ = _run(directory, env, ["config", "--no-includes", "-z", *args], MAX_BLOB, deadline)
    return data.getvalue().split(b"\0")[:-1] if status == 0 else []


def _git_directory(root, deadline):
    """Find the Git directory of a checkout, which can be the folder .git or the place that a .git file names.

    A .git file could name any repository on this machine. So follow one only if
    that repository names this checkout too, as Git records it for a linked
    worktree and for a submodule.
    """
    link = root / ".git"
    check(not link.is_symlink(), "REPOSITORY_UNAVAILABLE")
    if link.is_dir():
        return link
    label, _, place = _line(link).partition(": ")
    check(label == "gitdir" and place, "REPOSITORY_UNAVAILABLE")
    place = (root / place).resolve(strict=True)
    if (place / "commondir").exists():
        shared = (place / _line(place / "commondir")).resolve(strict=True)
        check(place.parent == shared / "worktrees"
              and (place / _line(place / "gitdir")).resolve(strict=True) == link, "REPOSITORY_UNAVAILABLE")
        return shared
    for name in ("config.worktree", "config"):
        if (place / name).is_file():
            for value in _config(place, ["--file", name, "--get", "core.worktree"], deadline):
                check((place / os.fsdecode(value)).resolve(strict=True) == root, "REPOSITORY_UNAVAILABLE")
                return place
    raise SourceError("REPOSITORY_UNAVAILABLE")


def _store(root, git):
    """Accept only a Git directory that holds its own objects. Never borrow those of another repository."""
    objects = git / "objects"
    # The same goes for the names of branches. Such links and this file would have Git read them in another repository.
    check(not os.path.lexists(git / "commondir") and not any((git / name).is_symlink() for name in (
        "HEAD", "packed-refs", "refs", "refs/heads", "refs/remotes", "refs/tags")), "REPOSITORY_UNAVAILABLE")
    check(objects.is_dir() and objects.resolve(strict=True) == objects
          and not (objects / "info").is_symlink()
          and not os.path.lexists(objects / "info" / "alternates"), "REPOSITORY_UNAVAILABLE")
    return Store(root, git, objects)


def open_store(repo, deadline=None):
    """Check the root of a local checkout and return where its objects are."""
    if isinstance(repo, Store):
        return repo
    deadline = time.monotonic() + SECONDS if deadline is None else deadline
    try:
        root = Path(repo).resolve(strict=True)
        check(not Path("/tmp").resolve().is_relative_to(root), "REPOSITORY_UNAVAILABLE")
        return _store(root, _git_directory(root, deadline))
    except (OSError, RuntimeError, ValueError) as exc:
        if isinstance(exc, SourceError):
            raise
        raise SourceError("REPOSITORY_UNAVAILABLE") from exc


def _submodule_stores(source, path, deadline):
    """Yield the places that can hold the objects of the submodule at `path`: its checkout, then the Git directory
    that Git keeps for it in the repository around it. A new linked worktree has only the second."""
    store = source.store
    if store.root is not None:
        try:
            root = store.root / path
            # Never leave the selected checkout through a link.
            if root.resolve(strict=True) == root:
                yield open_store(root, deadline)
        except (OSError, RuntimeError, ValueError) as exc:
            if str(exc) == "SEARCH_TIMEOUT":
                raise
    with _view(store, source.commit, deadline) as (directory, env):
        status, data, _ = _run(directory, env, [
            "config", "--no-includes", "-z", f"--blob={source.commit}:.gitmodules",
            "--get-regexp", r"^submodule\..*\.path$"], MAX_BLOB, deadline)
    for item in data.getvalue().split(b"\0")[:-1] if status == 0 else []:
        key, _, value = item.partition(b"\n")
        name = os.fsdecode(key[len(b"submodule."):-len(b".path")])
        if value != path.encode() or any(part in ("", ".", "..") for part in name.split("/")):
            continue
        try:
            git = store.git / "modules" / name
            if git.resolve(strict=True) == git:
                yield _store(None, git)
        except (OSError, RuntimeError, ValueError):
            continue


def _follow(source, path, commit, deadline):
    """Return the submodule at `path` at the commit that the tree pins, or None if its objects are not here."""
    for store in _submodule_stores(source, path, deadline):
        inner = Source(store, commit, f"{source.path}/{path}" if source.path else path)
        try:
            with _view(store, commit, deadline):
                return inner
        except SourceError as exc:
            if str(exc) != "COMMIT_UNAVAILABLE":
                raise
    return None


def _entries(listing, scope):
    """Parse only NUL-terminated names. No escaping or pathspec interpretation."""
    entries = listing.split(b"\0")
    check(entries.pop() == b"")
    previous = b""
    for entry in entries:
        header, raw = entry.split(b"\t", 1)
        mode, kind, oid, size = header.split()
        check(raw > previous and all(p not in (b"", b".", b"..") for p in raw.split(b"/")))
        check(scope is None or raw == scope or raw.startswith(scope + b"/"))
        previous = raw
        yield mode, kind, oid, size, raw


def _link_above(source, scope, deadline):
    """Return (path, commit) of the submodule that holds `scope`, or None."""
    parts = scope.split(b"/")
    parents = [b"/".join(parts[:end]) for end in range(1, len(parts))]
    if not parents:
        return None
    with _view(source.store, source.commit, deadline) as (directory, env):
        listing = _git(directory, env, ["ls-tree", "-z", "--full-tree", source.commit, "--", *parents],
                       MAX_TREE, deadline).getvalue()
    for entry in listing.split(b"\0")[:-1]:
        header, raw = entry.split(b"\t", 1)
        mode, _, oid = header.split()
        if mode == b"160000" and raw in parents:
            return raw, oid
    return None


def _manifest(source, scope, coverage, deadline, wanted=None, large=None, limits=None):
    """List the regular files of one commit and of its submodules as (source, path, blob ID, size).

    `wanted` tells from a file's name in bytes whether to read it. The others do not count toward the size limits.
    With a list for `large`, a file over the size limit goes there instead of ending the call. With a list for
    `links` in `coverage`, each symbolic link goes there in the same form. Its path is in bytes, and its size is None
    if its blob is missing. With a list for `others`, so does each file that is not `wanted`. No limit was checked for those.
    """
    limits = limits or Limits(MAX_ENTRIES, MAX_TREE, MAX_BYTES, MAX_BLOB)
    with _view(source.store, source.commit, deadline) as (directory, env):
        args = ["ls-tree", "-r", "-l", "-z", "--full-tree", source.commit, "--", *[scope] * (scope is not None)]
        listing = _git(directory, env, args, limits.tree, deadline).getvalue()
    skipped = coverage["skipped"]
    if not listing and scope is not None:
        link = _link_above(source, scope, deadline)
        check(link is not None, "PATH_NOT_FOUND")
        coverage["entries"] += 1
        return _submodule(source, *link, scope[len(link[0]) + 1:], True, coverage, deadline, wanted, large, limits)
    check(listing.count(b"\0") + coverage["entries"] <= limits.entries, "SEARCH_LIMIT")
    # The files of this repository count first, so that a large submodule never takes their place.
    parts = []
    links = []
    for mode, kind, oid, size, raw in _entries(listing, scope):
        if mode == b"160000":
            links.append((len(parts), raw, oid))
            parts.append([])
            coverage["entries"] += 1
            continue
        coverage["entries"] += 1
        if mode == b"120000" and "links" in coverage:
            name = os.fsencode(source.path) + b"/" + raw if source.path else raw
            coverage["links"].append((source, name, oid, int(size) if size.isdigit() else None))
        if wanted is not None and not wanted(raw):
            skipped["unwanted"] = skipped.get("unwanted", 0) + 1
            if "others" in coverage and mode != b"120000":
                name = os.fsencode(source.path) + b"/" + raw if source.path else raw
                coverage["others"].append((source, name, oid, int(size) if size.isdigit() else None))
            continue
        if mode == b"120000":
            skipped["symlink"] += 1
            continue
        check(mode in (b"100644", b"100755") and kind == b"blob" and size.isdigit())
        try:
            path = _join(source, raw)
        except UnicodeDecodeError:
            skipped["path_encoding"] += 1
            continue
        count = int(size)
        if large is not None and count > limits.blob:
            large.append(path)
            continue
        coverage["bytes"] += count
        check(count <= limits.blob and coverage["bytes"] <= limits.bytes, "SEARCH_LIMIT")
        parts.append([(source, path, oid, count)])
    for place, raw, oid in links:
        parts[place] = _submodule(source, raw, oid, None, raw == scope, coverage, deadline, wanted, large, limits)
    return [item for part in parts for item in part]


def _join(source, raw):
    """Return a path of this repository from the root of the selected one."""
    path = raw.decode("utf-8")
    path = f"{source.path}/{path}" if source.path else path
    check(len(path.encode()) <= MAX_PATH, "SEARCH_LIMIT")
    return path


def _submodule(source, raw, oid, scope, asked, coverage, deadline, wanted, large=None, limits=None):
    """List the files of a submodule. One that cannot be searched is an error if it was asked for, else skipped.

    The caller has counted the link as one entry. The files of the submodule take its place.
    """
    try:
        path = _join(source, raw)
    except UnicodeDecodeError:
        coverage["skipped"]["gitlink"] += 1
        return []
    commit = oid.decode("ascii")
    # Work on a copy, because a submodule that is over a limit must leave no counts behind.
    trial = {**coverage, "skipped": dict(coverage["skipped"]), "submodules": list(coverage.get("submodules", [])),
             "entries": coverage["entries"] - 1, **{key: list(coverage[key]) for key in ("links", "others") if key in coverage}}
    record = dict(path=path, commit=commit, searched=True)
    trial["submodules"].append(record)
    reason = "unavailable"
    named = len(large or ())
    inner = _follow(source, raw.decode("utf-8"), commit, deadline)
    if inner is not None:
        try:
            files = _manifest(inner, scope, trial, deadline, wanted, large, limits)
            # Callers hold on to the inner dict, so change it in place.
            coverage["skipped"].update(trial.pop("skipped"))
            coverage.update(trial)
            return files
        except SourceError as exc:
            if asked or str(exc) != "SEARCH_LIMIT":
                raise
            reason = "limit"
            if large is not None:
                del large[named:]
    check(not asked, "SUBMODULE_UNAVAILABLE")
    coverage["skipped"]["gitlink"] += 1
    coverage.setdefault("submodules", []).append({**record, "searched": False, "reason": reason})
    return []


def frozen_at(objects):
    """The folder with the files of one repository that source_version froze. This process and those that it starts have the same one."""
    return Path(os.environ[FROZEN]) / hashlib.sha256(os.fsencode(objects)).hexdigest()[:32]


def frozen(objects):
    """The places with such files, the newest first."""
    if FROZEN not in os.environ:
        return []
    try:
        return sorted(frozen_at(objects).iterdir(), key=lambda path: int(path.name), reverse=True)
    except OSError:
        return []


def _batch(directory, env, files, deadline):
    # A file for the request side avoids blocking on two full pipes. The file
    # contains only object IDs, lives in private scratch and is never a result.
    with tempfile.TemporaryFile(dir=directory) as requests:
        maximum = 0
        for _, _, oid, size in files:
            requests.write(oid + b"\n")
            maximum += size + 128
        requests.seek(0)
        return _git(directory, env, ["cat-file", "--batch"], maximum, deadline, requests=requests)


@contextmanager
def _view(repo, commit, deadline):
    """Give a private Git directory and environment for one verified commit."""
    objects = open_store(repo, deadline).objects
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="spt-source-") as scratch:
        # Use only the trusted local object store. This empty Git view has no
        # remote, replace refs, checkout, index, user hooks or repository config.
        # No locale is set, so Git compares bytes in the C locale.
        directory = Path(scratch)
        (directory / "refs").mkdir()
        (directory / "HEAD").write_bytes(b"ref: refs/heads/main\n")
        if len(commit) == 64:
            (directory / "config").write_bytes(
                b"[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\n")
        env = dict(PATH=os.defpath, HOME=scratch, GIT_DIR=scratch, GIT_OBJECT_DIRECTORY=str(objects),
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0",
                   GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
        if places := frozen(objects):
            with suppress(OSError):
                os.utime(places[0].parent)      # So nobody takes it for one that is not needed any more.
            env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = os.pathsep.join(map(str, places))
        kind = _git(directory, env, ["cat-file", "-t", commit], 128, deadline, failure="COMMIT_UNAVAILABLE")
        check(kind.read() == b"commit\n", "COMMIT_UNAVAILABLE")
        yield directory, env


def next_line(raw, start, count):
    """The offset `count` lines after the one at `start`."""
    # Far away, count the line ends of whole blocks. One step for each line would take seconds in a large file.
    while count > 256 and (ends := raw.count(b"\n", start, start + 65536)) < count:
        check(start < len(raw))
        start, count = start + 65536, count - ends
    for _ in range(count):
        start = raw.find(b"\n", start) + 1
        check(start)
    return start


class Hits:
    """Read the output of `git grep -n -z` for blobs as it arrives, and compare it with the files it is about.

    `found` maps each blob ID to its line numbers. Only those are kept, because a pattern can match every line.
    """

    def __init__(self, blobs):
        self.blobs, self.found, self.rest = blobs, {}, []
        self.raw, self.numbers, self.line, self.start = b"", None, 0, 0

    def feed(self, block):
        if b"\n" not in block:
            self.rest.append(block)
            return
        *lines, last = b"".join([*self.rest, block]).split(b"\n")
        self.rest = [last]
        for line in lines:
            parts = line.split(b"\0", 2)
            check(len(parts) == 3 and parts[1].isdigit() and parts[1][:1] != b"0")
            self._one(parts[0].decode("ascii", "replace"), int(parts[1]), parts[2])

    def _one(self, name, number, text):
        if name not in self.found:
            check(name in self.blobs)
            self.raw, self.numbers, self.line, self.start = self.blobs[name], array("L"), 1, 0
            self.found[name] = self.numbers
        # Git gives one file after the other, and its lines in order.
        check(self.numbers is self.found[name] and (number > self.line or not self.numbers))
        self.start = next_line(self.raw, self.start, number - self.line)
        self.line = number
        # Git read the same verified object. Any other text is a fault.
        end = self.raw.find(b"\n", self.start)
        check(text == self.raw[self.start:end if end >= 0 else len(self.raw)])
        # A pattern that matches empty text also matches after a final newline. That is not a line of the file.
        if self.start < len(self.raw):
            self.numbers.append(number)

    def close(self):
        check(not b"".join(self.rest))
        return self.found


def _backreference(pattern):
    return any(re.fullmatch(r"\\[1-9]", token.group()) for token in TOKEN.finditer(pattern))


def _options(ignore_case, word):
    # Each Git thread compiles its own copy of the pattern, and thread stacks
    # count toward the data limit. One thread keeps memory independent of the host.
    return ["grep", "--threads=1", "--no-color", "-E", "-I", "-n", "-z", *["-i"] * ignore_case, *["-w"] * word]


def compile_patterns(repo, commit, patterns, deadline, *, ignore_case=False, word=False):
    """Check each POSIX extended pattern as system Git compiles it, before any file is read."""
    with _view(repo, commit, deadline) as (directory, env):
        for text in patterns:
            # The empty tree holds no files, so Git only compiles the pattern here.
            # Each pattern follows -e, so a leading dash never becomes an option.
            # Send UTF-8 bytes whatever the caller's locale, as literal mode compares.
            args = [*_options(ignore_case, word), "-e", text.encode(), EMPTY_TREE[len(commit)], "--"]
            status = _regex(directory, env, args, 0, deadline)
            check(status in (0, 1), "INVALID_PATTERN")
            check(not _backreference(text), "PATTERN_TOO_COMPLEX")


def grep(repo, commit, blobs, patterns, deadline, *, ignore_case=False, word=False):
    """For each pattern, map blob IDs to the numbers of the lines that match, as system Git matches them.

    `blobs` maps the ID of each blob to read to its content, which this compares with every line that Git gives.
    """
    found = []
    names = list(blobs)
    with _view(repo, commit, deadline) as (directory, env):
        for text in patterns:
            hits = {}
            # Never call Git with no blob: it would search a work tree instead.
            for start in range(0, len(names), CHUNK):
                part = {name: blobs[name] for name in names[start:start + CHUNK]}
                # Each line of output is a blob ID, a line number, the text and three separators, under 96 bytes besides
                # the text. Git may also report an empty line after a final newline. No output can be larger than this.
                maximum = sum(len(raw) + 96 * (raw.count(b"\n") + 2) for raw in part.values())
                lines = Hits(part)
                args = [*_options(ignore_case, word), "-e", text.encode(), *part, "--"]
                check(_regex(directory, env, args, maximum, deadline, lines.feed) in (0, 1))
                hits.update(lines.close())
            found.append(hits)
    return found


def blobs(repo, commit, path, coverage, deadline, wanted=None, large=None):
    """Yield each source, verified UTF-8 path, blob ID and raw content in Git tree order.

    The files of a submodule come at the place of its link in the tree.
    """
    yield from read(listing(repo, commit, path, coverage, deadline, wanted, large), deadline)


def listing(repo, commit, path, coverage, deadline, wanted=None, large=None, limits=None):
    """List the files of a commit and its submodules as (source, path, blob ID, size), without reading them."""
    return _manifest(Source(open_store(repo, deadline), commit, ""), path, coverage, deadline, wanted, large, limits)


def read(listed, deadline):
    """Read files that listing() gave. They are all held in memory, so give a part of them if they are large."""
    # One batch reads neighbours of one repository, after every tree and size limit has passed.
    for source, group in groupby(listed, key=lambda item: item[0]):
        files = list(group)
        algorithm = "sha1" if len(source.commit) == 40 else "sha256"
        with _view(source.store, source.commit, deadline) as (directory, env):
            stream = _batch(directory, env, files, deadline)
            for _, name, oid, size in files:
                remaining(deadline)
                text_size = str(size).encode("ascii")
                check(stream.readline(128) == oid + b" blob " + text_size + b"\n")
                raw = stream.read(size)
                check(len(raw) == size and stream.read(1) == b"\n")
                digest = hashlib.new(algorithm, b"blob " + text_size + b"\0", usedforsecurity=False)
                digest.update(raw)
                check(digest.hexdigest().encode("ascii") == oid)
                yield source, name, oid.decode("ascii"), raw
            check(stream.read(1) == b"")


def _targets(links, deadline):
    """Read where these links lead, as {path: target}. One that cannot be read is left out, and so are all after the time limit."""
    targets, parts = {}, [links[at:at + 1000] for at in range(0, len(links), 1000)][::-1]
    while parts and time.monotonic() < deadline:
        part = parts.pop()
        try:
            targets.update((name, raw) for _, name, _, raw in read(part, deadline))
        except SourceError:
            # One damaged link fails its whole part.
            half = len(part) // 2
            parts += [part[half:], part[:half]] if half else []
    return targets


def lost(links, listed, large, modules, scope, deadline, wanted=None):
    """How many of these links lead to something that is not in the part that was listed, or could not be followed.

    The file behind any other link counts by its own name. `links` and `large` are from listing(), and `modules` are the
    submodules in its coverage. `scope` is the path that was listed, or None for all. If only the files that are `wanted`
    were listed, a link with another name counts only if it can be a folder, and leads out of the project or could not be
    followed. A name with a suffix, such as notes.txt, is no folder. lib-1.1 and conf.d can be one.
    """
    # Links are small, and must not take the time of the work itself.
    deadline = min(deadline, time.monotonic() + LINK_SECONDS)
    if wanted is not None:
        # They matter most if the time runs out.
        links = sorted(links, key=lambda link: not wanted(link[1]))
    names = {link[1] for link in links if len(link[1]) <= MAX_PATH}
    targets = _targets([link for link in links if link[1] in names and link[3] is not None and link[3] <= LINK_LENGTH], deadline)
    # Sorted, so that a folder is found by the first name below it. A list of all folders could be far larger.
    there = sorted({*names, *(name.encode() for name in [*(item[1] for item in listed), *large, *(module["path"] for module in modules)])})
    scope = tuple(scope.encode().split(b"/")) if scope is not None else ()

    def known(path):
        for start in (path, path + b"/"):
            at = bisect_left(there, start)
            if at < len(there) and (there[at] == path or there[at].startswith(path + b"/")):
                return True
        return False

    def follow(name):
        """Follow one link part by part. Return whether its end was listed, and whether that can hide a folder."""
        *place, last = name.split(b"/")
        left, hops = [last], 0
        while left:
            part = left.pop()
            if part == b"..":
                if not place:
                    return False, True
                place.pop()
            elif part not in (b"", b"."):
                path = b"/".join([*place, part])
                if path in names:
                    target, hops = targets.get(path), hops + 1
                    if not target or hops > LINK_HOPS or target.startswith(b"/"):
                        return False, True
                    left += reversed(target.split(b"/"))
                elif known(path):
                    place.append(part)
                else:
                    return False, False
        return tuple(place[:len(scope)]) == scope, False

    count = 0
    for _, name, _, _ in links:
        fine, hides = follow(name) if name in names and time.monotonic() < deadline else (False, True)
        count += not fine and (wanted is None or wanted(name) or hides and not re.search(rb"[^/]\.(?!d$)[A-Za-z]\w*$", name))
    return count
