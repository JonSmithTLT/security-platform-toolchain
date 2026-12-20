"""Bounded, read-only access to regular blobs from a local Git commit on Linux."""

import hashlib
import io
import os
import selectors
import subprocess
import tempfile
import time
from pathlib import Path


MAX_ENTRIES = 20_000
MAX_TREE = 4 * 1024 * 1024
MAX_BLOB = 4 * 1024 * 1024
MAX_BYTES = 32 * 1024 * 1024
MAX_PATH = 1024
SECONDS = 15


class SourceError(ValueError):
    """Only stable codes cross the search boundary."""


def check(condition, code="SOURCE_READ_FAILED"):
    if not condition:
        raise SourceError(code)


def remaining(deadline):
    left = deadline - time.monotonic()
    check(left > 0, "SEARCH_TIMEOUT")
    return left


def _git(directory, env, args, maximum, deadline, *, requests=None, failure="SOURCE_READ_FAILED"):
    """Bound output while reading. A failed process never returns partial data."""
    remaining(deadline)
    with subprocess.Popen(
        ["git", "--no-pager", "--literal-pathspecs", *args], cwd=directory, env=env,
        stdin=requests or subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            data = io.BytesIO()
            with selectors.DefaultSelector() as ready:
                ready.register(process.stdout, selectors.EVENT_READ)
                while True:
                    check(ready.select(remaining(deadline)), "SEARCH_TIMEOUT")
                    block = os.read(process.stdout.fileno(), 65536)
                    if not block:
                        break
                    check(data.tell() + len(block) <= maximum, "SEARCH_LIMIT")
                    data.write(block)
            check(process.wait(timeout=remaining(deadline)) == 0, failure)
            data.seek(0)
            return data
        except subprocess.TimeoutExpired:
            raise SourceError("SEARCH_TIMEOUT") from None
        finally:
            if process.poll() is None:
                process.kill()


def _object_store(repo):
    try:
        root = Path(repo).resolve(strict=True)
        objects = root / ".git" / "objects"
        # A self-contained checkout is required. Never resolve a linked worktree
        # or borrow objects from another repository on the receiver.
        check(not Path("/tmp").resolve().is_relative_to(root)
              and objects.is_dir() and objects.resolve(strict=True) == objects
              and not (objects / "info").is_symlink()
              and not os.path.lexists(objects / "info" / "alternates"), "REPOSITORY_UNAVAILABLE")
        return objects
    except (OSError, RuntimeError, ValueError) as exc:
        raise SourceError("REPOSITORY_UNAVAILABLE") from exc


def _manifest(listing, scope, coverage):
    """Parse only NUL-terminated names. No escaping or pathspec interpretation."""
    files = []
    skipped = coverage["skipped"]
    entries = listing.split(b"\0")
    check(entries.pop() == b"")
    check(len(entries) <= MAX_ENTRIES, "SEARCH_LIMIT")
    check(entries or scope is None, "PATH_NOT_FOUND")
    coverage["entries"] = len(entries)
    previous = b""
    for entry in entries:
        header, raw = entry.split(b"\t", 1)
        mode, kind, oid, size = header.split()
        check(raw > previous and all(p not in (b"", b".", b"..") for p in raw.split(b"/")))
        check(scope is None or raw == scope or raw.startswith(scope + b"/"))
        previous = raw
        if mode == b"120000":
            skipped["symlink"] += 1
            continue
        if mode == b"160000":
            skipped["gitlink"] += 1
            continue
        check(mode in (b"100644", b"100755") and kind == b"blob" and size.isdigit())
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError:
            skipped["path_encoding"] += 1
            continue
        count = int(size)
        coverage["bytes"] += count
        check(len(raw) <= MAX_PATH and count <= MAX_BLOB and coverage["bytes"] <= MAX_BYTES, "SEARCH_LIMIT")
        files.append((path, oid, count))
    return files


def _batch(directory, env, files, deadline):
    # A file for the request side avoids blocking on two full pipes. The file
    # contains only object IDs, lives in private scratch and is never a result.
    with tempfile.TemporaryFile(dir=directory) as requests:
        maximum = 0
        for _, oid, size in files:
            requests.write(oid + b"\n")
            maximum += size + 128
        requests.seek(0)
        return _git(directory, env, ["cat-file", "--batch"], maximum, deadline, requests=requests)


def blobs(repo, commit, path, coverage, deadline):
    """Yield verified UTF-8 Git paths, blob IDs and raw contents in Git tree order."""
    objects = _object_store(repo)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="spt-source-") as scratch:
        # Use only the trusted local object store. This empty Git view has no
        # remote, replace refs, checkout, index, user hooks or repository config.
        directory = Path(scratch)
        (directory / "refs").mkdir()
        (directory / "HEAD").write_bytes(b"ref: refs/heads/main\n")
        algorithm = "sha1" if len(commit) == 40 else "sha256"
        if algorithm == "sha256":
            (directory / "config").write_bytes(
                b"[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\n")
        env = dict(PATH=os.defpath, HOME=scratch, GIT_DIR=scratch, GIT_OBJECT_DIRECTORY=str(objects),
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0",
                   GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
        kind = _git(directory, env, ["cat-file", "-t", commit], 128, deadline, failure="COMMIT_UNAVAILABLE")
        check(kind.read() == b"commit\n", "COMMIT_UNAVAILABLE")
        args = ["ls-tree", "-r", "-l", "-z", "--full-tree", commit, "--"]
        if path is not None:
            args.append(path)
        tree = _git(directory, env, args, MAX_TREE, deadline)
        files = _manifest(tree.getvalue(), path, coverage)
        if not files:
            return
        stream = _batch(directory, env, files, deadline)
        for name, oid, size in files:
            remaining(deadline)
            text_size = str(size).encode("ascii")
            check(stream.readline(128) == oid + b" blob " + text_size + b"\n")
            raw = stream.read(size)
            check(len(raw) == size and stream.read(1) == b"\n")
            digest = hashlib.new(algorithm, b"blob " + text_size + b"\0", usedforsecurity=False)
            digest.update(raw)
            check(digest.hexdigest().encode("ascii") == oid)
            yield name, oid.decode("ascii"), raw
        check(stream.read(1) == b"")
