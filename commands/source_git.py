"""Bounded, read-only access to regular blobs from a local Git commit on Linux."""

import hashlib
import io
import os
import re
import resource
import selectors
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


MAX_ENTRIES = 20_000
MAX_TREE = 4 * 1024 * 1024
MAX_BLOB = 4 * 1024 * 1024
MAX_BYTES = 32 * 1024 * 1024
MAX_PATH = 1024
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
    """Reap the child. Return its exit status (negative for a signal) and peak resident bytes."""
    while True:
        pid, status, usage = os.wait4(process.pid, os.WNOHANG)
        if pid:
            process.returncode = os.waitstatus_to_exitcode(status)
            return process.returncode, usage.ru_maxrss * 1024
        remaining(deadline)
        time.sleep(0.002)


def _run(directory, env, args, maximum, deadline, *, requests=None, errors=None, limits=None):
    """Bound output while reading. Return the exit status, the output and the peak resident bytes."""
    remaining(deadline)
    command = ["git", "--no-pager", "--literal-pathspecs", *args]
    if limits:
        # A shell applies the limits, then becomes Git with the same process ID.
        # This avoids preexec_fn, which is unsafe in the threaded MCP server.
        script = " && ".join(f"ulimit -{flag} {value}" for flag, value in limits)
        command = ["sh", "-c", script + ' || exit 125; exec "$@"', "sh", *command]
    with subprocess.Popen(
        command, cwd=directory, env=env,
        stdin=requests or subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors or subprocess.DEVNULL,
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
            status, peak = _wait(process, deadline)
            data.seek(0)
            return status, data, peak
        finally:
            if process.poll() is None:
                process.kill()


def _git(directory, env, args, maximum, deadline, *, requests=None, failure="SOURCE_READ_FAILED"):
    """A failed process never returns partial data."""
    status, data, _ = _run(directory, env, args, maximum, deadline, requests=requests)
    check(status == 0, failure)
    return data


def _limits():
    """Shell ulimit flags for Git's data size (KiB), CPU seconds and core files, within the current hard limits."""
    limits = []
    for flag, name, value in (("d", "RLIMIT_DATA", MAX_MEMORY // 1024), ("t", "RLIMIT_CPU", SECONDS + 1),
                              ("c", "RLIMIT_CORE", 0)):
        hard = resource.getrlimit(getattr(resource, name))[1]
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard // 1024 if flag == "d" else hard)
        limits.append((flag, value))
    return limits


def _own_peak():
    """Peak resident bytes of this process since its exec, or 0 if unknown.

    ru_maxrss would also include the memory of whatever process started this one.
    """
    try:
        status = Path("/proc/self/status").read_bytes()
        return int(re.search(rb"^VmHWM:\s*(\d+) kB$", status, re.MULTILINE)[1]) * 1024
    except (OSError, TypeError):
        return 0


def _regex(directory, env, args, maximum, deadline):
    """Run one bounded `git grep`. Return its exit status and output.

    Git counts a failed allocation inside the matcher as no match, so a run can
    lose matches at the cap and still exit 0 or 1. Such a run peaks near the cap.
    So a run that died, reported running out of memory or used over half the cap
    is never trusted. This process's own memory must stay below the cap.
    """
    with tempfile.TemporaryFile(dir=directory) as errors:
        status, data, peak = _run(directory, env, args, maximum, deadline, errors=errors, limits=_limits())
        errors.seek(0)
        # Git's message is never returned. Its last line only selects the code.
        last = errors.read(4096).rstrip(b"\n").rsplit(b"\n", 1)[-1]
    check(status != 125)
    # Linux also counts the memory of this process, as copied before exec, in
    # the child's peak. A peak above this process's own peak can only be Git's.
    near = peak >= MAX_MEMORY // 2 and peak > _own_peak()
    check(status >= 0 and not near and not last.endswith(EXHAUSTED)
          and not last.startswith(b"fatal: Out of memory"), "PATTERN_TOO_COMPLEX")
    return status, data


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


@contextmanager
def _view(repo, commit, deadline):
    """Give a private Git directory and environment for one verified commit."""
    objects = _object_store(repo)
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
        kind = _git(directory, env, ["cat-file", "-t", commit], 128, deadline, failure="COMMIT_UNAVAILABLE")
        check(kind.read() == b"commit\n", "COMMIT_UNAVAILABLE")
        yield directory, env


def _hits(output, names, found):
    """Parse `git grep -n -z` output for blobs by fields: blob ID, line number and text."""
    start = 0
    while start < len(output):
        number = output.find(b"\0", start) + 1
        text = output.find(b"\0", number) + 1
        end = output.find(b"\n", text)
        check(start < number - 1 and number < text - 1 and end >= text)
        name, line = output[start:number - 1].decode("ascii"), output[number:text - 1]
        check(name in names and line.isdigit() and line[:1] != b"0")
        found[name, int(line)] = output[text:end]
        start = end + 1
    return found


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
            status, _ = _regex(directory, env, args, 0, deadline)
            check(status in (0, 1), "INVALID_PATTERN")
            check(not _backreference(text), "PATTERN_TOO_COMPLEX")


def grep(repo, commit, blobs, patterns, deadline, *, maximum, ignore_case=False, word=False):
    """Map (blob ID, line) to line bytes for each pattern, as system Git matches them.

    Git reads only the given blob IDs. Each pattern's output is bounded by `maximum` bytes.
    """
    found = []
    with _view(repo, commit, deadline) as (directory, env):
        for text in patterns:
            hits, left = {}, maximum
            # Never call Git with no blob: it would search a work tree instead.
            for start in range(0, len(blobs), CHUNK):
                names = blobs[start:start + CHUNK]
                args = [*_options(ignore_case, word), "-e", text.encode(), *names, "--"]
                status, output = _regex(directory, env, args, left, deadline)
                check(status in (0, 1))
                output = output.getvalue()
                left -= len(output)
                _hits(output, set(names), hits)
            found.append(hits)
    return found


def blobs(repo, commit, path, coverage, deadline):
    """Yield verified UTF-8 Git paths, blob IDs and raw contents in Git tree order."""
    with _view(repo, commit, deadline) as (directory, env):
        algorithm = "sha1" if len(commit) == 40 else "sha256"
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
