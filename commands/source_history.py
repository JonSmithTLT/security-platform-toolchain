"""Say which commit changed a line or a text, what it changed, and which tags have it, from a local Git repository."""

import hashlib
import json
import os
import re
import stat
import tempfile
import time
from pathlib import Path

from commands import source_git, source_search
from commands.source_git import SourceError, check


# Texts and lists that a change can have without a limit. The whole of one is `git show`.
MAX_MESSAGE, MAX_LINE, MAX_LINES, MAX_HUNKS, MAX_FILES, MAX_TAGS, MAX_COPIES = 2_000, 300, 20, 10, 20, 50, 10
MAX_OUTPUT = 32 << 20
# The code of all changes in one answer, in characters, and what is read of the tags and branches.
MAX_CODE, MAX_REFS, MAX_REF_BYTES = 200_000, 100_000, 16 << 20
MAX_CHANGES, SECONDS_TO_SHOW, SECONDS_FOR_MOVES = 20, 5, 3
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)")
CHANGE = r"[0-9a-f]{7,64}"
REF = re.compile(rb"refs/(?:tags|heads|remotes)/[^\x00-\x20\x7f~^:?*\[\\]+")
OBJECT = re.compile(rb"[0-9a-f]{40}(?:[0-9a-f]{24})?")
MESSAGES = {
    **{code: source_search.MESSAGES[code] for code in ("REPOSITORY_UNAVAILABLE", "COMMIT_UNAVAILABLE", "PATH_NOT_FOUND", "SOURCE_READ_FAILED")},
    "INVALID_ARGUMENTS": "Give exactly one of at (path:line), change (a commit ID of 7 or more digits) and text (one line, up to 256 bytes). "
                       "path goes with change or text, limit and skip with text.",
    "CHANGE_NOT_FOUND": "The repository has no such commit, or several that start like this. Give more of its ID.",
    "IN_SUBMODULE": "This path is in a submodule, which has a history of its own. Ask in the repository of that submodule.",
    "LINE_NOT_FOUND": "The file has fewer lines at this commit.",
    "FILE_TOO_LARGE": f"The file is larger than {MAX_OUTPUT >> 20} MiB, which is too large to look for a line in it. Ask for a text of it with its path.",
    "HISTORY_TIMEOUT": "The history is too long to read in the time of one call. With text or change, give the path of a file or a smaller directory.",
}


def _error(code):
    code = {"SEARCH_TIMEOUT": "HISTORY_TIMEOUT", "SEARCH_LIMIT": "HISTORY_TIMEOUT"}.get(code, code)
    code = code if code in MESSAGES else "SOURCE_READ_FAILED"
    return {"status": "error", "result": None, "error": {"code": code, "message": MESSAGES[code]}}


def _cut(text, length=MAX_LINE):
    return text if len(text) <= length else text[:length] + "…"


def _around(line, text):
    """A line, or of a long one the part around the text."""
    if len(line) <= MAX_LINE:
        return line
    start = max(0, line.index(text) - (MAX_LINE - len(text)) // 2)
    return "…" * (start > 0) + _cut(line[start:])


def _name(text):
    """The name of a file as Git writes it in a diff. It puts one with a quote, a backslash or a control character in quotes."""
    if not text.startswith('"'):
        return text
    simple = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
    parts = re.findall(r'\\([0-7]{3})|\\(.)|([^\\]+)', text[1:text.rindex('"')])
    return b"".join(bytes([int(octal, 8)]) if octal else bytes([simple.get(letter, 63)]) if letter else plain.encode() for octal, letter, plain in parts).decode("utf-8", "replace")


def _small(path, most):
    """Read a file of the Git directory. The project is not trusted, so never through a link and never without a limit."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        check(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        data = stream.read(most + 1)
    check(len(data) <= most, "SEARCH_LIMIT")
    return data


def _references(git, deadline):
    """The tags and branches as {name: object ID}, and whether these are all of them.

    They are read without Git, because settings and links there can lead elsewhere. Such a link is not followed.
    """
    check(not os.path.lexists(git / "reftable"))
    found, whole, seen = {}, not (git / "refs").is_symlink(), 0
    waiting = [(git / "refs" / kind, b"refs/" + kind.encode()) for kind in ("tags", "heads", "remotes")] if whole else []
    while waiting:
        folder, name = waiting.pop()
        if folder.is_symlink() or not folder.is_dir():
            whole = whole and not os.path.lexists(folder)
            continue
        with os.scandir(folder) as entries:
            for entry in entries:
                source_git.remaining(deadline)
                seen += 1
                check(seen <= MAX_REFS, "SEARCH_LIMIT")
                inner = name + b"/" + os.fsencode(entry.name)
                if entry.is_dir(follow_symlinks=False):
                    waiting.append((Path(entry.path), inner))
                    continue
                if inner.endswith(b".lock"):
                    continue
                try:
                    oid = _small(entry.path, 4096).strip() if REF.fullmatch(inner) else b""
                except FileNotFoundError:       # Git has just packed it.
                    continue
                except OSError:
                    oid = b""
                if OBJECT.fullmatch(oid):
                    found[inner] = oid
                elif not oid.startswith(b"ref: ") or inner.startswith(b"refs/tags/"):       # A branch such as origin/HEAD only names another.
                    whole = False
    # After the files, because Git moves them into this one. A file is newer than its row here.
    if os.path.lexists(git / "packed-refs"):
        for row in _small(git / "packed-refs", MAX_REF_BYTES).split(b"\n"):
            oid, _, name = row.partition(b" ")
            if OBJECT.fullmatch(oid) and REF.fullmatch(name):
                found.setdefault(name, oid)
    check(len(found) <= MAX_REFS, "SEARCH_LIMIT")
    good = {name: oid for name, oid in found.items() if not re.search(rb"\.\.|//|/\.|@\{|\.lock(?:/|$)|[./]$", name)}
    return good, whole and len(good) == len(found)


def _decoded(text):
    """Text of a commit as Git gives it to a copy: a byte that is not UTF-8 is taken as Latin-1."""
    return re.sub("[\udc80-\udcff]", lambda found: chr(ord(found[0]) - 0xDC00), text.decode("utf-8", "surrogateescape"))


class _Enough(Exception):
    """Git has said all that is needed."""


class _History:
    """Reads the objects in an empty view, so that no setting of the repository can start a program."""

    def __init__(self, store, directory, env, deadline):
        self.store, self.directory, self.env, self.deadline = store, directory, env, deadline
        self.has_references, self.missing, self.versions = False, False, {}
        self.for_moves = SECONDS_FOR_MOVES      # For all commits of one answer.
        # The commit graph of the project is a copy of who the parents are. Nobody checks it against the commits.
        with (directory / "config").open("a") as settings:
            settings.write("[core]\ncommitGraph = false\n")

    def read(self, *args, failure="SOURCE_READ_FAILED", requests=None, deadline=None):
        """The output of one Git command, with a limit on its memory too."""
        with tempfile.TemporaryFile(dir=self.directory) as errors:
            status, data, _ = source_git._run(self.directory, self.env, args, MAX_OUTPUT, deadline or self.deadline, requests=requests, errors=errors,
                                              limits=source_git._limits())
            if status:
                errors.seek(0)
                check(b"fatal: Out of memory" not in errors.read(65536), "SEARCH_LIMIT")
        check(status == 0, failure)
        return data

    def run(self, *args, **more):
        return self.read(*args, **more).read().decode("utf-8", "replace")

    def references(self):
        """Put the tags and branches into the view, apart from those whose object is missing."""
        if self.has_references:
            return
        found, whole = _references(self.store.git, self.deadline)
        found = sorted(found.items())
        with tempfile.TemporaryFile(dir=self.directory) as requests:
            requests.writelines(oid + b"^{}\n" for _, oid in found)
            requests.seek(0)
            rows = self.read("cat-file", "--batch-check=%(objecttype) %(objectname)", requests=requests).read().split(b"\n")
        check(len(rows) == len(found) + 1)
        # A tag can also name a file, which is no version. One whose object is missing could be one.
        self.missing = not whole or any(row.endswith(b" missing") for row in rows)
        self.versions = {name: row.split()[1].decode() for (name, _), row in zip(found, rows) if row.startswith(b"commit ")}
        (self.directory / "packed-refs").write_bytes(b"".join(oid + b" " + name + b"\n" for name, oid in found if name in self.versions))
        self.has_references = True

    def about(self, commit):
        parents, author, date, title, message = self.run("log", "-1", "--no-show-signature", "--format=%P%x00%an%x00%aI%x00%s%x00%b", commit).split("\0", 4)
        found = {"commit": commit, "parents": parents.split(), "author": _cut(author), "date": date, "title": _cut(title)}
        return {**found, "message": _cut(message.strip(), MAX_MESSAGE)} if message.strip() else found

    def hunks(self, about, path=None, line=None, text=None, room=MAX_CODE):
        """What a commit changed against its first parent: the files, and the lines of each place.

        With `path` only what is about it. The places with `line` of the new file, or with `text`, come before others.
        """
        base = about["parents"][0] if about["parents"] else source_git.EMPTY_TREE[len(about["commit"])]
        # Of the whole commit, because a file that moved has its other name in another place.
        ask, moves, more = ["diff", "--no-ext-diff", "--no-textconv", "-M"], "-l0", {}
        began = time.monotonic()
        try:
            check(self.for_moves > 0 or not about["parents"], "SEARCH_TIMEOUT")
            # Without a limit Git compares every new file with every old one. With one it takes a moved file for a new one, and says nothing.
            listing = self.run(*ask, moves, "--numstat", "-z", base, about["commit"],
                               deadline=min(self.deadline, began + self.for_moves) if about["parents"] else None)
        except SourceError as exc:
            if str(exc) == "SOURCE_READ_FAILED":
                raise
            # Git's usual limit. Above it, only a file that moved without a change is known as moved.
            moves, more = "-l1000", {"moves_unknown": True}
            try:
                listing = self.run(*ask, moves, "--numstat", "-z", base, about["commit"])
            except SourceError as again:
                if str(again) != "SEARCH_LIMIT":
                    raise
                return {"files": [], "hunks": [], "too_large": True}
        finally:
            # Twice, because the lines are asked for next, and then Git compares again.
            self.for_moves -= 2 * (time.monotonic() - began)
        listing = listing.split("\0")
        files, rows = [], iter(listing[:-1])
        for row in rows:
            added, removed, name = row.split("\t", 2)
            file = {"path": name}
            if not name:        # A file that moved has its two names in the next two fields.
                file = {"old_path": next(rows), "path": next(rows)}
            # Git counts no lines of a binary file.
            files.append(file if added == "-" else {**file, "added": int(added), "removed": int(removed)})
        only, names = [], None
        if path:
            files = [file for file in files if any(f"{file.get(key, '')}/".startswith(f"{path}/") for key in ("path", "old_path"))]
            names = {file[key] for file in files for key in ("old_path", "path") if key in file}
            moved = [file[key] for file in files if "old_path" in file for key in ("old_path", "path")]
            # So many names are too long for one command. Then Git gives the whole commit.
            only = ["--", *dict.fromkeys([path, *moved])] if len(moved) <= 400 else []
        change = {"files": files[:MAX_FILES], "hunks": [], **more}
        if len(files) > MAX_FILES:
            change["files_total"] = len(files)
        try:
            data = self.read("-c", "core.quotePath=false", *ask, moves, "-U0", base, about["commit"], *only)
        except SourceError as exc:
            if str(exc) != "SEARCH_LIMIT":
                raise
            return {**change, "too_large": True}
        first, others, total, matching = [], [], 0, 0
        old = new = here = None
        numbers = {}
        taken = added = 0

        def close():
            nonlocal here, matching
            if here is not None:
                place, asked = here
                matching += asked
                rows = first if asked else others
                if len(rows) < MAX_HUNKS:
                    rows.append((total, place))
                here = None

        for raw in data:
            row = raw.decode("utf-8", "replace").removesuffix("\n")
            if taken or added:      # By the counts of the hunk, because a line of the code can look like a header.
                side = "removed" if row.startswith("-") else "added" if row.startswith("+") else None
                if side is None:
                    continue
                taken, added = taken - (side == "removed"), added - (side == "added")
                if here is None:
                    continue
                place = here[0]
                if text is not None and text in row[1:] and not here[1]:
                    here[1] = True
                    place["match"] = {"side": side, "line": numbers[side], "code": _around(row[1:], text)}
                numbers[side] += 1
                if len(place.setdefault(side, [])) < MAX_LINES:
                    place[side].append(_cut(row[1:]))
                else:
                    place[f"{side}_total"] = place.get(f"{side}_total", MAX_LINES) + 1
            elif row.startswith("--- "):
                old = _name(row[4:].rstrip("\t"))
                old = old[2:] if old.startswith("a/") else None
            elif row.startswith("+++ "):
                new = _name(row[4:].rstrip("\t"))
                new = new[2:] if new.startswith("b/") else None
            elif found := HUNK.match(row):
                close()
                start, count, now, size, function = found.groups()
                taken, added = int(count or 1), int(size or 1)
                if names is not None and not {old, new} & names:
                    continue
                total += 1
                numbers = {"removed": int(start), "added": int(now)}
                here = [{"path": new or old, **({"old_path": old} if old and new and old != new else {}),
                         "old_line": int(start), "new_line": int(now), **({"function": _cut(function)} if function else {})},
                        line is not None and int(now) <= line < int(now) + added]
        close()
        # With a text, the places without it are only counted. That is what was asked, not a gap.
        kept = first if text is not None else sorted([*first, *others][:MAX_HUNKS], key=lambda one: one[0])
        change["hunks"] = [place for _, place in kept]
        for place in change["hunks"]:
            for side in ("removed", "added"):
                for number, code in enumerate(place.get(side, ())):
                    room -= len(code)
                    if room < 0:
                        place.setdefault(f"{side}_total", len(place[side]))
                        del place[side][number:]
                        break
        if text is not None:
            if total > matching:
                change["hunks_without_text"] = total - matching
            total = matching
        return {**change, **({"hunks_total": total} if total > len(kept) else {})}

    def tags(self, commits):
        """For each commit the tags that have it, the oldest first."""
        self.references()
        order = self.read("for-each-ref", "--sort=v:refname", "--sort=creatordate", "--format=%(refname)", "refs/tags").read().split(b"\n")[:-1]
        tags = [(self.versions[name], name.removeprefix(b"refs/tags/").decode("utf-8", "replace")) for name in order]
        try:
            # One walk over the history answers for all of them. To ask Git for each would be one walk each.
            has = {commit: 1 << place for place, commit in enumerate(commits)}
            for row in self.read("rev-list", "--tags", "--parents", "--topo-order", "--reverse"):
                commit, *parents = row.decode().split()
                found = has.get(commit, 0)
                for parent in parents:
                    found |= has.get(parent, 0)
                if found:
                    has[commit] = found
            names = [[name for oid, name in tags if has.get(oid, 0) >> place & 1] for place in range(len(commits))]
        except SourceError as exc:
            if str(exc) != "SEARCH_LIMIT":
                raise
            names = [self.run("for-each-ref", f"--contains={commit}", "--sort=v:refname", "--sort=creatordate", "--format=%(refname:strip=2)", "refs/tags").split("\n")[:-1]
                     for commit in commits]
        return [{"tags": one[:MAX_TAGS], **({"tags_total": len(one)} if len(one) > MAX_TAGS else {})} for one in names]

    def has_text(self, text, commit, path):
        """Whether a file has it. Git goes on after a file that it cannot read, so then a "no" is not known."""
        command = ["grep", "--threads=1", "-q", "-a", "-F", "-e", text, commit, "--", *([path] if path else [])]
        with tempfile.TemporaryFile(dir=self.directory) as errors:
            status, _, _ = source_git._run(self.directory, self.env, command, MAX_OUTPUT, self.deadline, errors=errors, limits=source_git._limits())
            check(status == 0 or status == 1 and errors.seek(0, os.SEEK_END) == 0)
        return status == 0

    def with_text(self, text, commit, path, count):
        """The first `count` commits that added or removed the text, the newest first, and whether the time was enough for them."""
        found, rest = [], b""

        def sink(block):
            nonlocal rest
            *done, rest = (rest + block).split(b"\0")
            take(done)
            if len(found) >= count:
                raise _Enough

        def take(rows):
            # Git lists every merge of histories without a common start, but without a file.
            found.extend(row[:row.index(b"\n")].decode() for row in rows if row.strip(b"\n").count(b"\n"))

        # With -c a merge counts if its result has the text more or less often than all its parents. Without --full-history,
        # Git leaves out a branch whose change did not outlive the merge.
        command = ["log", "--full-history", "-c", "--no-textconv", "--no-ext-diff", f"-S{text}", "--format=%x00%H", "--name-only", commit, *(["--", path] if path else [])]
        whole = True
        try:
            # GIT_FLUSH: each commit comes when it is found. What was found stays when the time ends, and some is left to show it.
            status, _, _ = source_git._run(self.directory, {**self.env, "GIT_FLUSH": "1"}, command, MAX_OUTPUT, self.deadline - SECONDS_TO_SHOW, limits=source_git._limits(), sink=sink)
            check(status == 0)
            take([rest])
        except _Enough:
            pass
        except SourceError as exc:
            if str(exc) != "SEARCH_TIMEOUT" or not found:
                raise
            whole = False
        return found[:count], whole

    def lines(self, commit, parents):
        """What a commit takes out and puts in, without the places. None if that is not only lines, and "" if it is too much to compare."""
        if len(parents) != 1:
            return None
        try:
            rows = self.read("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "-U0", parents[0], commit)
        except SourceError as exc:
            if str(exc) != "SEARCH_LIMIT":
                raise
            return ""
        same = hashlib.sha256()
        for row in rows:
            if row.startswith(b"Binary files "):
                return None
            if not row.startswith((b"index ", b"@@ ")):
                same.update(row)
        return same.digest()

    def copies(self, about):
        """Commits with the same author, author's date and title, such as the same fix for an older release."""
        self.references()
        what = "%an%x00%aI%x00%s"
        # As bytes, because an old project can have titles that are not UTF-8. Git writes them in UTF-8 when it copies such a commit.
        mine, first = self.read("log", "-1", "--no-show-signature", f"--format={what}%x00%B", about["commit"]).read().rsplit(b"\0", 1)
        # The search compares line by line, and a title can go over several.
        first = first.lstrip().split(b"\n", 1)[0].strip()
        plain = _decoded(first)
        titles = {first, plain.encode(), *([plain.encode("latin-1")] if all(ord(letter) < 256 for letter in plain) else [])}
        mine = _decoded(mine)
        if not first:
            return {}
        rows = self.read("rev-list", "--all", about["commit"], "--no-merges", "--fixed-strings", *(b"--grep=" + title[:200] for title in sorted(titles)),
                         f"--format=%P%x00%H%x00{what}").read().split(b"\n")
        found = [row.decode("ascii", "replace").split("\0", 2)[:2] for row in rows if row.count(b"\0") >= 2 and _decoded(row.split(b"\0", 2)[2]) == mine]
        found = [(parents.split(), commit) for parents, commit in found if commit != about["commit"]]
        same = self.lines(about["commit"], about["parents"]) if found else None
        copies = []
        for parents, commit in found[:MAX_COPIES]:
            other = self.lines(commit, parents) if same else same
            copies.append({"commit": commit, **({} if "" in (same, other) else {"same_lines": same is not None and other == same})})
        return {**({"copies": copies} if copies else {}), **({"copies_total": len(found)} if len(found) > MAX_COPIES else {})}


def _request(at, change, text, path, limit, skip):
    check(sum(one is not None for one in (at, change, text)) == 1 and type(limit) is int and 1 <= limit <= MAX_CHANGES
          and type(skip) is int and 0 <= skip <= 100_000 and (text is not None or limit == 5 and skip == 0) and (at is None or path is None), "INVALID_ARGUMENTS")
    for value in (at, change, text, path):
        check(value is None or type(value) is str and value and "\0" not in value and "\n" not in value and "\r" not in value, "INVALID_ARGUMENTS")
    try:
        check(text is None or len(text.encode()) <= 256, "INVALID_ARGUMENTS")
        check(change is None or re.fullmatch(CHANGE, change), "INVALID_ARGUMENTS")
        if at is not None:
            path, _, line = at.rpartition(":")
            check(path and re.fullmatch(r"[1-9][0-9]{0,8}", line), "INVALID_ARGUMENTS")
        if path is not None:
            source_search._path(path)
    except UnicodeError:
        raise SourceError("INVALID_ARGUMENTS") from None
    return (path, int(line)) if at is not None else (path, None)


def _outside(history, commit, path):
    """Whether a path is in a submodule."""
    parts = path.split("/")
    rows = history.run("ls-tree", "-z", commit, "--", *("/".join(parts[:end]) for end in range(1, len(parts) + 1))).split("\0")
    return any(row.startswith("160000 ") for row in rows)


def _blame(history, commit, path, line):
    """The commit that last changed this line, and where the line was in that commit. White space does not count."""
    kind = history.run("ls-tree", "-z", commit, "--", path).rstrip("\0")
    check(kind.startswith("100") and kind.split("\t", 1)[1] == path, "PATH_NOT_FOUND")
    try:
        text = history.read("cat-file", "blob", kind.split()[2]).getvalue()
    except SourceError as exc:
        raise SourceError("FILE_TOO_LARGE" if str(exc) == "SEARCH_LIMIT" else str(exc)) from None
    check(line <= text.count(b"\n") + (not text.endswith(b"\n") and text != b""), "LINE_NOT_FOUND")
    rows = history.run("-c", "core.quotePath=false", "blame", "-w", "--porcelain", "-L", f"{line},{line}", commit, "--", path).split("\n")
    found, number = rows[0].split()[:2]
    name = next((_name(row.removeprefix("filename ")) for row in rows if row.startswith("filename ")), path)
    return found, int(number), name, next((row[1:] for row in rows if row.startswith("\t")), "")


def _earlier(change, path, number):
    """Where to ask for the code that this change replaced, by its place in it."""
    for hunk in change["hunks"]:
        if hunk["path"] == path and hunk["new_line"] <= number and "removed" in hunk and change["parents"]:
            size = hunk.get("added_total", len(hunk.get("added", ())))
            if number < hunk["new_line"] + max(size, 1):
                count = hunk.get("removed_total", len(hunk["removed"]))
                return {"commit": change["parents"][0],
                        "at": f"{hunk.get('old_path', hunk['path'])}:{hunk['old_line'] + min(number - hunk['new_line'], count - 1)}"}
    return None


def _read(history, commit, result, at, change, text, path, line, limit, skip):
    gaps, number = [], None
    if at is not None:
        check(not _outside(history, commit, path), "IN_SUBMODULE")
        found, number, name, code = _blame(history, commit, path, line)
        result["line"] = {"at": at, "code": _cut(code)}
        commits = [found]
    elif change is not None:
        name = path
        commits = [history.run("rev-parse", "--verify", "--quiet", "--end-of-options", f"{change}^{{commit}}", failure="CHANGE_NOT_FOUND").strip()]
    else:
        name = path
        rows, whole = history.with_text(text, commit, path, skip + limit + 1)
        rows = rows[skip:]
        check(rows or whole, "HISTORY_TIMEOUT")
        if not whole:
            gaps.append({"why": "older"})
        commits = rows[:limit]
        if len(rows) > limit:
            result["skip"] = skip + limit
        outside = path is not None and _outside(history, commit, path)
        check(rows or not outside, "IN_SUBMODULE")
        if not rows and path is not None:       # A path that is gone today can still have a history.
            check(history.run("log", "--max-count=1", "--format=%H", commit, "--", path).strip(), "PATH_NOT_FOUND")
        if outside or history.run("ls-tree", "--name-only", commit, "--", ".gitmodules") and any(
                row.startswith("160000 ") for row in history.run("ls-tree", "-r", "-z", commit, *(["--", path] if path else [])).split("\0")):
            gaps.append({"why": "submodules"})
    result["changes"] = []
    for place, one in enumerate(commits):
        try:
            about = history.about(one)
            about.update(history.hunks(about, name, number, text, MAX_CODE // len(commits)))
        except SourceError as exc:
            if not place or str(exc) != "SEARCH_TIMEOUT":
                raise
            result["skip"] = skip + place       # The next call starts with this one.
            break
        if at is not None:
            if earlier := _earlier(about, name, number):
                about["earlier"] = earlier
        if about.pop("too_large", False):
            gaps.append({"why": "large"})
        elif change is not None and path is not None and not about["files"]:
            check(not _outside(history, one, path), "IN_SUBMODULE")
            check(history.run("ls-tree", "-z", one, "--", path), "PATH_NOT_FOUND")
        if about.pop("moves_unknown", False):
            gaps.append({"why": "moves"})
        result["changes"].append(about)
    if text is not None and result["changes"]:
        try:
            now = history.has_text(text, commit, path)
            differs = not skip and now != history.has_text(text, commits[0], path)
            result["has_text"] = now
            if differs:
                gaps.append({"why": "state"})
        except SourceError:
            gaps.append({"why": "unknown_state"})
    # The change is the answer. What else is known about it must not cost it.
    try:
        if text is None:
            for about in result["changes"]:
                try:
                    about.update(history.copies(about))
                except SourceError as exc:
                    if str(exc) != "SEARCH_LIMIT":
                        raise
                    gaps.append({"why": "tags"})        # The tags of this commit can still be read.
        known = [one for about in result["changes"] for one in (about, *about.get("copies", ()))]
        for one, tags in zip(known, history.tags([one["commit"] for one in known])):
            one.update(tags)
        if history.missing:
            gaps.append({"why": "tags"})
    except (SourceError, OSError):
        gaps.append({"why": "tags"})
        for about in result["changes"]:
            for one in about.get("copies", ()):
                one.setdefault("tags", [])
    if (history.directory / "shallow").exists():
        gaps.append({"why": "shallow"})
    return gaps


def source_history(repo, commit, *, repository="local", at=None, change=None, text=None, path=None, limit=5, skip=0):
    """Return what is known about the change of a line, about one commit, or about the commits that added or removed a text."""
    try:
        source_search._request(repo, repository, commit, ".", None, 1)
        where, line = _request(at, change, text, path, limit, skip)
        asked = {name: value for name, value in (("at", at), ("change", change), ("text", text), ("path", path)) if value is not None}
        result = {"source": {"repository": repository, "commit": commit}, **asked}
        deadline = time.monotonic() + source_git.SECONDS
        store = source_git.open_store(repo, deadline)
        with source_git._view(store, commit, deadline) as (directory, env):
            if os.path.lexists(store.git / "shallow"):
                # Without this, Git takes the first commit that is missing for a damaged repository.
                rows = _small(store.git / "shallow", MAX_REF_BYTES).split()
                check(all(OBJECT.fullmatch(row) for row in rows))
                (directory / "shallow").write_bytes(b"".join(row + b"\n" for row in rows))
            result["gaps"] = _read(_History(store, directory, env, deadline), commit, result, at, change, text, where, line, limit, skip)
        return {"status": "ok" if result["changes"] else "empty", "result": result, "error": None}
    except SourceError as exc:
        return _error(str(exc))
    except (OSError, ValueError, IndexError):
        return _error("SOURCE_READ_FAILED")


def main(argv=None):
    from commands import source_answer
    once = source_search.Once
    me = "python3.12 -m commands.source_history"
    parser = source_search.command_line(
        "source_history", description="Shows which commit changed a line or a text, and what that commit changed. Start it in SPT's folder.", guide="docs/tasks/source-history.md",
        then="Read the code around it: python3.12 -m commands.source_trace --at FILE:LINE",
        calls=[(f"{me} --repo ~/code/reader --at src/reader.c:12", "The commit that last changed this line"),
               (f"{me} --repo ~/code/reader --text 'sensor value'", "The commits that added or removed this text"), (f"{me} --repo ~/code/reader --change COMMIT", "What a commit changed. git log has its ID")],
        parts={"What to ask, one of these": ["--at", "--text", "--change"], "Less of it": ["--path", "--limit", "--skip"], "Where": source_search.WHERE})
    source_search.add_source(parser)
    parser.add_argument("--at", action=once, help="path:line, for the commit that last changed this line")
    parser.add_argument("--change", action=once, help="a commit ID, 7 digits or more, for what it changed")
    parser.add_argument("--text", action=once, help="one line of text, for the commits that added or removed it")
    parser.add_argument("--path", action=once, help="with --change or --text: only this file or folder (default: all)")
    parser.add_argument("--limit", type=int, action=once, help=f"with --text: 1 to {MAX_CHANGES} commits (default: 5)")
    parser.add_argument("--skip", type=int, action=once, help="skip in next of the page before")
    try:
        args = source_search.find_source(vars(parser.parse_args(argv)))
        # The servers know the commit themselves. Here the next call has to name it again.
        asked = {key: value for key, value in args.items() if key != "repo"}
        reply = source_history(**args)
    except SourceError as exc:
        asked, reply = {}, _error(str(exc))
    print(json.dumps(source_answer.history(reply, asked)))
    return int(reply["status"] == "error")


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
