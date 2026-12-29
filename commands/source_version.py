"""Find the version of a checkout that somebody means: a branch, a tag, a commit, or the files as they are now.

Files with changes that nobody committed are frozen first: they become a commit in a store of this program, and the checkout
stays as it is. So every answer is about one commit, whatever somebody edits meanwhile, and the same files give the same ID.
"""

import atexit
import contextlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

from commands import source_git
from commands.source_git import SourceError, check


UNCOMMITTED = "uncommitted"
COMMIT = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
# A name that Git can read. It never starts with a dash, and has nothing that searches the history or asks for a file.
NAME = r"(?!-)(?!.*(?:\.\.|@\{))[^\s\x00-\x1f\x7f:?*\[\\{}]{1,250}"
# A log that somebody forgot to ignore must not fill the memory. What is over these limits is named.
MAX_FILE, MAX_FILES, MAX_TOTAL = 32 << 20, 20_000, 256 << 20
# Files that often hold a password or a key. One that is committed is read like any other, because everybody has it already.
SECRET = re.compile(r"\.env(\..+)?|.+\.env|.*\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|ovpn)|id_(rsa|dsa|ecdsa|ed25519)(_.*)?|\.(netrc|pgpass|npmrc|pypirc|git-credentials|htpasswd|my\.cnf)"
                    r"|_netrc|credentials|(.*[._-])?(passwords?|passwd|secrets?|credentials?|tokens?|api[_-]?keys?)([._-].*)?(\.(txt|json|ya?ml|ini|cfg|conf|toml|properties|xml|csv))|passwords?|secrets?|token")
MAX_STATUS, MAX_INDEX = 64 << 20, 512 << 20
MAX_SHOWN = 20
SETTLE = 3        # seconds to wait for a moment in which nobody changes a file
MAX_STORE = 128 << 20
MAX_BRANCHES, MAX_WORKTREES = 20, 100
HEAD_LEFT = 5       # seconds that the way back to the commit has at least
FREEZE_SECONDS = 8      # Then the answer is about the commit, and says so.
# How files of this checkout differ from those in Git without an edit. No other setting is taken over, because one can start a program.
SETTINGS = {"core.filemode": r"true|false", "core.symlinks": r"true|false", "core.ignorecase": r"true|false",
            "core.autocrlf": r"true|false|input", "core.eol": r"lf|crlf|native", "core.precomposeunicode": r"true|false"}


class Version(NamedTuple):
    """One commit, and what somebody called it."""

    commit: str
    ref: str | None = None          # such as refs/heads/main
    on: str | None = None           # for files that are not committed: the commit that is checked out
    files: int = 0                  # how many files differ from it
    left_out: tuple = ()            # files that are too large or too many
    secrets: tuple = ()             # new files that look as if they hold a password or a key
    missed: str | None = None       # why edits in the checkout are not in it, if that is so

    def told(self):
        """What an answer says besides the commit."""
        if self.missed:
            return {**({"ref": self.ref} if self.ref else {}), "edits_not_read": self.missed}
        if self.on is not None:
            return {**({"ref": self.ref} if self.ref else {}), "uncommitted": self.files, "on": self.on, **({"left_out": list(self.left_out[:MAX_SHOWN]), "left_out_total": len(self.left_out)} if self.left_out else {}),
                    **({"secrets_left_out": len(self.secrets)} if self.secrets else {})}
        return {"ref": self.ref} if self.ref else {}

    def text(self):
        """The same for an agent, in a few words."""
        name = (self.ref or "").removeprefix("refs/heads/")
        if self.missed:
            return f"{name + ', ' if name else ''}WITHOUT uncommitted edits: {self.missed}"
        if self.on is not None:
            left = f", {len(self.left_out)} left out because of their size or number" if self.left_out else ""
            left += f", {len(self.secrets)} left out that may hold a password or key" if self.secrets else ""
            return f"{name or 'no branch'}, " + (f"with {self.files:,} uncommitted file{'s' * (self.files != 1)} on {self.on[:12]}{left}" if self.files or left else "nothing uncommitted")
        return name


# ---------------------------------------------------------------- the store of frozen files


def prepare():
    """Choose the folder for frozen files. A process that is started before this does not find them."""
    if source_git.FROZEN not in os.environ:
        folder = tempfile.mkdtemp(prefix="spt-frozen-")
        os.environ[source_git.FROZEN] = folder
        atexit.register(shutil.rmtree, folder, True)


def _room(objects):
    """The place for the next files. When it is full, a new one begins, and the one before the last goes."""
    known = source_git.frozen(objects)
    if known and sum(path.stat().st_size for path in known[0].rglob("*") if path.is_file()) < MAX_STORE:
        return known[0]
    for old in known[1:]:
        shutil.rmtree(old, True)
    prepare()
    place = source_git.frozen_at(objects) / str(int(known[0].name) + 1 if known else 0)
    place.mkdir(parents=True, mode=0o700)
    return place


# ---------------------------------------------------------------- names


def _asks(checkout, deadline):
    """Ask Git about the names in a checkout, without its settings for other programs."""
    from commands import source_http     # It uses this module.
    return lambda *args: source_http._git(checkout, deadline, *args)


def branches(checkout, deadline, count=MAX_BRANCHES):
    """The newest branches as {name, commit, date}, and how many there are."""
    ask = _asks(checkout, deadline)
    names = (ask("for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes") or "").splitlines()
    rows = (ask("for-each-ref", "--sort=-committerdate", f"--count={count + 5}", "--format=%(refname) %(objectname) %(committerdate:short)",
                "refs/heads", "refs/remotes") or "").splitlines()
    rows = [row.split(" ") for row in rows if "/HEAD " not in row]
    return ([{"branch": name.removeprefix("refs/heads/").removeprefix("refs/remotes/"), "commit": commit, "date": date}
             for name, commit, date in rows][:count], sum(not name.endswith("/HEAD") for name in names))


def _like(checkout, text, deadline):
    names = (_asks(checkout, deadline)("for-each-ref", "--format=%(refname:lstrip=2)", "refs/heads", "refs/remotes") or "").splitlines()
    last = text.rpartition("/")[2].lower()
    return [name for name in names if last and last in name.lower()][:5]


class Unknown(SourceError):
    """There is no such version. `like` has names that are close."""

    def __init__(self, text, like):
        super().__init__("COMMIT_UNAVAILABLE")
        self.detail = (f"This checkout has no branch, tag or commit {text!r}." + (f" Similar: {', '.join(like)}." if like else "")
                       + " A branch that is only on the server needs a git fetch in the checkout first.")


class Changing(SourceError):
    """Files change so often that no moment could be frozen."""

    def __init__(self):
        super().__init__("SEARCH_BUSY")
        self.detail = "Files of this checkout are being changed right now, such as by a build or a branch switch. Send the same call again when that has ended."


def _branch(git):
    """The branch that a Git directory has checked out, such as refs/heads/main."""
    with contextlib.suppress(OSError, SourceError):
        kind, _, name = source_git._line(git / "HEAD").partition(": ")
        return name if kind == "ref" and name.startswith("refs/heads/") else None


def worktrees(checkout, deadline):
    """The folders of this project that have a branch checked out, as {folder: branch}: the main one, and those of git worktree."""
    store = source_git.open_store(checkout, deadline)
    found = {store.git.parent: _branch(store.git)} if store.git.name == ".git" else {}
    for entry in sorted((store.git / "worktrees").glob("*"))[:MAX_WORKTREES]:
        with contextlib.suppress(OSError, SourceError):
            found[Path(source_git._line(entry / "gitdir")).parent] = _branch(entry)
    return found


def current(checkout, deadline=None):
    """The files of a checkout as they are now. If they cannot be frozen, the commit that is checked out, which then says so."""
    from commands import source_http
    deadline = time.monotonic() + source_http.HEAD_SECONDS if deadline is None else deadline
    try:
        return freeze(checkout, min(deadline, time.monotonic() + FREEZE_SECONDS))
    except Changing:
        why = "files are being changed right now"
    except subprocess.TimeoutExpired:
        why = "looking for them took too long"
    except (SourceError, OSError) as exc:
        if str(exc) in ("REPOSITORY_UNAVAILABLE", "COMMIT_UNAVAILABLE"):
            raise
        why = "looking for them took too long" if str(exc) == "SEARCH_TIMEOUT" else "they could not be read"
    # A drive that was too slow for the edits must still get the time for this.
    return Version(source_http.head(checkout, max(deadline, time.monotonic() + HEAD_LEFT)), _branch(_own(checkout)), missed=why)


def _worked_on(checkout, ref, commit, deadline, projects=None):
    """A branch with its edits, if it is checked out: somebody works on it there."""
    here = checkout.resolve()
    for folder, branch in worktrees(checkout, deadline).items():
        if branch != ref:
            continue
        # Who set the server up chose the folder of the projects. Nothing outside may be read.
        if not any(folder.resolve().is_relative_to(place) for place in (here, Path(projects or checkout.parent).resolve())):
            return Version(commit, ref, missed="the branch is checked out in a folder that is not in the projects folder")
        if not os.path.lexists(folder / ".git"):
            continue        # git worktree prune would forget it.
        return current(folder, deadline)
    return Version(commit, ref)


def resolve(checkout, text, deadline=None, committed=False, projects=None):
    """The version that `text` names. A branch of this checkout comes before one of a remote, and both before a tag.

    A branch that is checked out has its uncommitted edits too, unless only what is `committed` counts."""
    from commands import source_http
    deadline = time.monotonic() + source_http.HEAD_SECONDS if deadline is None else deadline
    check(type(text) is str, "INVALID_ARGUMENTS")
    if text == UNCOMMITTED:
        return freeze(checkout, deadline)
    if re.fullmatch(COMMIT, text):
        return Version(text)
    check(re.fullmatch(NAME, text), "INVALID_ARGUMENTS")
    source_git.open_store(checkout, deadline)
    ask = _asks(checkout, deadline)

    def commit(name):
        found = ask("rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}")
        return found if found and re.fullmatch(COMMIT, found) else None

    remotes = [name for name in (ask("for-each-ref", "--format=%(refname)", f"refs/remotes/*/{text}") or "").splitlines()] \
        if not re.search(r"[~^@]", text) else []
    remotes.sort(key=lambda name: not name.startswith("refs/remotes/origin/"))
    # HEAD is what is checked out here, and not what a remote calls so.
    for name in () if text == "HEAD" else (f"refs/heads/{text}", f"refs/remotes/{text}", *remotes, f"refs/tags/{text}"):
        if found := commit(name):
            return Version(found, name) if committed or not name.startswith("refs/heads/") else _worked_on(checkout, name, found, deadline, projects)
    if found := commit(text):
        return Version(found, None if found.startswith(text) else text)
    raise Unknown(text, _like(checkout, text, deadline))


# ---------------------------------------------------------------- files that nobody committed


def _copy(path, target, most):
    """Copy a small file of the Git directory, never through a link."""
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            check(os.fstat(stream.fileno()).st_size <= most, "SEARCH_LIMIT")
            target.write_bytes(stream.read(most))
    except FileNotFoundError:
        return False
    return True


def _own(root):
    """The Git directory of this checkout itself. A linked worktree has one below that of its main checkout."""
    link = root / ".git"
    if link.is_dir():
        return link
    return (root / source_git._line(link).partition(": ")[2]).resolve(strict=True)


def _absent(row):
    """Whether this is a submodule that was never fetched. Its folder can be missing, and that is no edit."""
    fields = row.split(b" ", 8)
    return fields[4] == b"160000" and fields[5] == b"000000"


def _secret(root, path):
    """Whether a file that nobody committed looks as if it holds a password or a key, by its name or because it is a private key."""
    name = os.path.basename(path).decode("utf-8", "replace").lower()
    if SECRET.fullmatch(name) and not name.endswith((".example", ".sample", ".template", ".dist")):
        return True
    try:
        with os.fdopen(os.open(os.path.join(os.fsencode(root), path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            return re.search(rb"^\s*-----BEGIN [A-Z ]{0,30}PRIVATE KEY", stream.read(1024), re.M) is not None
    except OSError:
        return False


def _changed(status, root, known=()):
    """The paths in the output of git status, folders that are repositories of their own and not `known`, and new files that look secret."""
    paths, inner, secrets = [], [], []
    for row in status.split(b"\0"):
        if row[:2] == b"1 " and not _absent(row):
            path = row.split(b" ", 8)[8]
            # One that was only staged is not committed either.
            (secrets if row[2:3] == b"A" and _secret(root, path) else paths).append(path)
        elif row[:2] == b"u ":
            paths.append(row.split(b" ", 10)[10])
        elif row[:2] == b"? ":
            (inner if row.endswith(b"/") else secrets if _secret(root, row[2:]) else paths).append(row[2:])
    return paths, [path for path in inner if os.fsdecode(path).rstrip("/") not in known], secrets


def _fitting(root, paths):
    """Those of the files that are within the limits, and the others."""
    fine, others, total = [], [], 0
    for path in paths:
        try:
            size = os.lstat(os.path.join(os.fsencode(root), path)).st_size
        except OSError:
            size = 0        # It is gone, and that is the change.
        if size > MAX_FILE or total + size > MAX_TOTAL or len(fine) >= MAX_FILES:
            others.append(path.decode("utf-8", "replace"))
            continue
        total += size
        fine.append(path)
    return fine, others


def freeze(checkout, deadline):
    """Make a commit of the files as they are now, with new files that Git does not ignore. Nothing in the checkout changes."""
    from commands import source_http
    head = source_http.head(checkout, deadline)
    store = source_git.open_store(checkout, deadline)
    git = _own(store.root)
    with source_git._view(store, head, deadline) as (directory, env):
        (directory / "HEAD").write_text(head + "\n")
        kept = source_git._config(directory, ["--file", str(store.git / "config"), "--list"], deadline)
        kept = dict(row.split("\n", 1) for row in (os.fsdecode(raw) for raw in kept) if "\n" in row)
        # The times that a container or a network drive shows for a file can differ from those that Git noted.
        settings = {"core.checkstat": "minimal", "core.trustctime": "false", **{key: kept[key] for key, form in SETTINGS.items() if re.fullmatch(form, kept.get(key, ""))}}
        with (directory / "config").open("a") as config:
            config.write("[core]\n" + "".join(f"\t{key.removeprefix('core.')} = {value}\n" for key, value in settings.items()))
        (directory / "info").mkdir(exist_ok=True)
        _copy(store.git / "info" / "exclude", directory / "info" / "exclude", 1 << 20)
        for shared in git.glob("sharedindex.*"):
            _copy(shared, directory / shared.name, MAX_INDEX)
        objects = _room(store.objects)
        env = {**env, "GIT_WORK_TREE": str(store.root), "GIT_INDEX_FILE": str(directory / "index"), "GIT_OBJECT_DIRECTORY": str(objects),
               "GIT_ALTERNATE_OBJECT_DIRECTORIES": os.pathsep.join(map(str, [store.objects, *(place for place in source_git.frozen(store.objects) if place != objects)]))}

        def run(*args, requests=None):
            return source_git._git(directory, env, args, MAX_STATUS, deadline, requests=requests).getvalue()

        def status():
            # A submodule counts with the commit that is checked out in it. Git starts no other process for that.
            return run("status", "--porcelain=v2", "-z", "--no-renames", "--untracked-files=all", "--ignore-submodules=dirty")

        if not _copy(git / "index", directory / "index", MAX_INDEX):
            run("read-tree", head)
        # The other worktrees of this project have branches of their own, and count as nothing here.
        paths, inner, secrets = _changed(status(), store.root, {str(folder.relative_to(store.root)) for folder in worktrees(checkout, deadline)
                                           if folder != store.root and folder.is_relative_to(store.root)})
        branch = _branch(git)
        fine, others = _fitting(store.root, paths)
        secrets = [path.decode("utf-8", "replace") for path in secrets]
        if secrets:
            with tempfile.TemporaryFile(dir=directory) as requests:
                requests.write(b"".join(os.fsencode(path) + b"\0" for path in secrets))
                requests.seek(0)
                run("update-index", "--force-remove", "-z", "--stdin", requests=requests)
        end = min(deadline, time.monotonic() + SETTLE)
        while True:
            with tempfile.TemporaryFile(dir=directory) as requests:
                requests.write(b"".join(path + b"\0" for path in fine))
                requests.seek(0)
                run("update-index", "--add", "--remove", "-z", "--stdin", requests=requests)
            # Somebody can save another file meanwhile. Then the files that were read belong to no single moment.
            known = {*others, *secrets}
            now = []
            for path in _still(status()):
                if (shown := path.decode("utf-8", "replace")) not in known:
                    if _secret(store.root, path) and _new(run, head, path):
                        secrets.append(shown)
                    else:
                        now.append(path)
            if not now:
                break
            if time.monotonic() > end:
                raise Changing
            fine, more = _fitting(store.root, now)
            others += more
        tree = run("write-tree").decode().strip()
        if tree == run("rev-parse", f"{head}^{{tree}}").decode().strip():
            return Version(head, branch, on=head, left_out=(*others, *(path.decode("utf-8", "replace") for path in inner)), secrets=tuple(secrets))
        # The same files on the same commit always give the same ID, so what was read of them is of use again.
        # git log would also look for the parents, which a shallow clone does not have.
        date = re.search(rb"^committer .*> ([0-9]+ [+-][0-9]{4})$", run("cat-file", "commit", head).partition(b"\n\n")[0], re.M)
        who = {f"GIT_{role}_{what}": value for role in ("AUTHOR", "COMMITTER") for what, value in
               (("NAME", "Uncommitted work"), ("EMAIL", "uncommitted@localhost"), ("DATE", f"@{date[1].decode()}" if date else "@0 +0000"))}
        commit = source_git._git(directory, {**env, **who}, ["commit-tree", "-p", head, "-m", "Files that are not committed", tree], 128, deadline).getvalue().decode().strip()
        check(re.fullmatch(COMMIT, commit))
        count = run("diff-tree", "-r", "-z", "--name-only", head, commit).count(b"\0")
        return Version(commit, branch, on=head, files=count, left_out=(*others, *(path.decode("utf-8", "replace") for path in inner)), secrets=tuple(secrets))


def _new(run, head, path):
    """Whether the commit that is checked out does not have this file."""
    return not run("ls-tree", "-z", head, "--", os.fsdecode(path))


def _still(status):
    """What differs between the files and what was read of them, by the second letter of each row."""
    found = []
    for row in status.split(b"\0"):
        if row[:2] == b"1 " and row[3:4] != b"." and not _absent(row):
            found.append(row.split(b" ", 8)[8])
        elif row[:2] == b"? " and not row.endswith(b"/"):
            found.append(row[2:])
    return found


def between(checkout, old, new, deadline):
    """The paths that differ between two versions."""
    if old == new:
        return []
    store = source_git.open_store(checkout, deadline)
    with source_git._view(store, new, deadline) as (directory, env):
        found = source_git._git(directory, env, ["diff-tree", "-r", "-z", "--name-only", old, new], MAX_STATUS, deadline).getvalue()
    return [path.decode("utf-8", "replace") for path in found.split(b"\0") if path]
