"""Say what a version of the code changed compared with another one: files, functions, and who calls those functions."""

import difflib
import os
import re
import tempfile
import time

from commands import search_text, source_git, source_history, source_search, source_version
from commands.source_git import SourceError, check


# The names that a main branch mostly has. The one that this version left last is the one to compare with.
MAIN = ("main", "master", "develop", "development", "devel", "trunk")
MAX_CODE_FILES, MAX_CODE = 300, 32 << 20
MAX_FILES, MAX_FUNCTIONS, MAX_CALLERS, MAX_NAMES = 50, 60, 10, 40
KINDS = {"source_function": "function", "source_type": "type", "source_macro": "macro", "source_variable": "variable"}
STATUS = {"A": "added", "D": "removed", "M": "changed", "R": "moved", "C": "copied", "T": "changed"}
MESSAGES = {
    **{code: source_search.MESSAGES[code] for code in ("REPOSITORY_UNAVAILABLE", "COMMIT_UNAVAILABLE", "SOURCE_READ_FAILED")},
    "INVALID_ARGUMENTS": "base and commit are each a branch, a tag, a commit ID or uncommitted. path is a file or directory, limit 1 to 50, skip a number.",
    "BASE_UNKNOWN": "This checkout has no branch with the usual name of a main branch. Give base.",
    "NO_COMMON_COMMIT": "The two versions have no commit in common here. In a checkout with a cut history, run git fetch --unshallow.",
    "PATH_NOT_FOUND": "Nothing in this file or directory was changed, or it does not exist. Ask without path for the list of files.",
    "CHANGES_TIMEOUT": "The comparison took too long. Give path to narrow it, or a base that is closer.",
}


def _error(code):
    code = {"SEARCH_TIMEOUT": "CHANGES_TIMEOUT", "SEARCH_LIMIT": "CHANGES_TIMEOUT"}.get(code, code)
    code = code if code in MESSAGES else "SOURCE_READ_FAILED"
    return {"status": "error", "result": None, "error": {"code": code, "message": MESSAGES[code]}}


def _count(history, one, other):
    return int(history.run("rev-list", "--count", f"{one}..{other}"))


def _base(checkout, history, commit, deadline):
    """The main branch that this version is closest to, of those that the checkout and its first remote have."""
    ask, found = source_version._asks(checkout, deadline), []
    usual = ask("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
    names = [*([usual] if usual else []), *(f"refs/{place}/{name}" for name in MAIN for place in ("heads", "remotes/origin"))]
    for name in dict.fromkeys(names):
        if (oid := ask("rev-parse", "--verify", "--quiet", f"{name}^{{commit}}")) and re.fullmatch(source_version.COMMIT, oid):
            found.append((_count(history, oid, commit), len(found), source_version.Version(oid, name)))
    check(found, "BASE_UNKNOWN")
    return min(found)[2]


def _files(history, base, commit):
    """What differs, as rows with status, path, the old path and the numbers of lines."""
    ask = ["diff", "--no-ext-diff", "--no-textconv", "-M", "-l1000", "-z"]
    states = history.read(*ask, "--name-status", base, commit).read().split(b"\0")[:-1]
    numbers, rows = {}, iter(history.read(*ask, "--numstat", base, commit).read().split(b"\0")[:-1])
    for row in rows:
        added, removed, name = row.split(b"\t", 2)
        if not name:
            next(rows)
            name = next(rows)
        numbers[name] = None if added == b"-" else (int(added), int(removed))
    found, parts = [], iter(states)
    for state in parts:
        letter, name = state[:1].decode(), next(parts)
        row = {"status": STATUS.get(letter, "changed")}
        if letter in "RC":
            row["old_path"], name = name.decode("utf-8", "replace"), next(parts)
        row["path"] = name.decode("utf-8", "replace")
        if numbers.get(name):
            row["added"], row["removed"] = numbers[name]
        found.append(row)
    return found


def _contents(history, asked):
    """The bytes of these (commit, path), without those that are no file or do not fit."""
    asked = [one for one in asked if "\n" not in one[1] and "\ufffd" not in one[1]]
    if not asked:
        return {}

    found = {}
    with tempfile.TemporaryFile(dir=history.directory) as requests:
        requests.write(b"".join(f"{commit}:{path}\n".encode() for commit, path in asked))
        requests.seek(0)
        sizes = history.read("cat-file", "--batch-check=%(objecttype) %(objectsize) %(objectname)", requests=requests).read().split(b"\n")
        room, fine = MAX_CODE, []
        for one, row in zip(asked, sizes):
            parts = row.split(b" ")
            if parts[0] == b"blob" and int(parts[1]) <= room - 1024:
                room -= int(parts[1]) + 1024
                fine.append((one, parts[2]))
    with tempfile.TemporaryFile(dir=history.directory) as requests:
        requests.write(b"".join(oid + b"\n" for _, oid in fine))
        requests.seek(0)
        stream = history.read("cat-file", "--batch", requests=requests)
        for one, _ in fine:
            size = int(stream.readline().split()[2])
            found[one] = stream.read(size)
            stream.read(1)
    return found


def _parts(path, raw):
    """The functions, types, macros and variables of a C or C++ file, by what they are and are called. A file that nobody can cut raises one of search_text.ODD."""
    found, count = {}, {}
    for record in search_text.records(path, raw) if raw is not None and search_text.kind_of(path) == "c" else ():
        if record["kind"] in KINDS:
            name = record["kind"], record["name"]
            count[name] = count.get(name, 0) + 1
            found[(*name, count[name])] = record
    return found


def _body(record):
    """The code of a record without the comment above it and without its indentation."""
    text = record["text"][max(0, record["line"] - record["first"] - 1):] if record["kind"] == "source_function" else record["text"]
    return [" ".join(line.split()) for line in text if line.strip()]


def _compared(row, old, new):
    """What of one file is new, gone or different."""
    before, now = _parts(row.get("old_path", row["path"]), old), _parts(row["path"], new)
    found = []
    for key in [*now, *(key for key in before if key not in now)]:
        one, other = before.get(key), now.get(key)
        if one is not None and other is not None and _body(one) == _body(other):
            continue
        record = other or one
        change = "added" if one is None else "removed" if other is None else "changed"
        part = {"kind": KINDS[key[0]], "name": key[1], "change": change, "at": f"{row['path'] if other else row.get('old_path', row['path'])}:{record['line']}"}
        if change == "changed" and one.get("signature") != other.get("signature"):
            part["old_signature"], part["signature"] = one.get("signature"), other.get("signature")
        found.append(part)
    return found


def _callers(history, checkout, repository, commit, names):
    """For each name the functions that call it in this version, and whether the time was enough. Found by the text, without a build."""
    found, whole = {name: [] for name in names}, True
    hits = {}
    for start in range(0, len(names), source_search.MAX_QUERIES):
        part = names[start:start + source_search.MAX_QUERIES]
        request = source_search._request(checkout, repository, commit, part if len(part) > 1 else part[0], None, 200, "literal", False, True, 200)
        records, total, coverage = source_search._scan(checkout, request, 0, 5_000)
        whole = whole and total <= len(records) and "not_reached" not in coverage
        for record in records:
            if search_text.kind_of(record["path"]) == "c" and "submodule" not in record:
                hits.setdefault(record["path"], set()).update(record.get("matched", part))
            history.deadline - time.monotonic() > 2 or check(False, "SEARCH_TIMEOUT")
    paths = sorted(hits)
    whole = whole and len(paths) <= MAX_CODE_FILES
    raws = _contents(history, [(commit, path) for path in paths[:MAX_CODE_FILES]])
    for (_, path), raw in raws.items():
        if time.monotonic() > history.deadline - 1:
            whole = False
            break
        try:
            inside = _parts(path, raw)
        except search_text.ODD:
            whole = False
            continue
        for (kind, name, _), record in inside.items():
            for called in hits[path] & set(record.get("calls") or ()):
                if (kind, name) != ("source_function", called):
                    line = next((record["first"] + at for at, text in enumerate(record["text"]) if re.search(rf"\b{re.escape(called)}\s*\(", text)
                                 and record["first"] + at > record["line"]), record["line"])
                    found[called].append({"function": name, "at": f"{path}:{line}"})
    return found, whole and len(raws) == len(paths)


def _hunks(old, new):
    """The lines of one file that differ, as a unified diff without its first two lines."""
    one, other = ((raw or b"").decode("utf-8", "replace").splitlines() for raw in (old, new))
    return list(difflib.unified_diff(one, other, lineterm="", n=2))[2:]


def changes(checkout, version, base=None, *, repository, path=None, limit=20, skip=0, compare=None):
    """Compare a version with the last commit that it has in common with `base`."""
    try:
        check(type(limit) is int and 1 <= limit <= MAX_FILES and type(skip) is int and 0 <= skip <= 1_000_000, "INVALID_ARGUMENTS")
        if path is not None:
            source_search._path(path)
        deadline = time.monotonic() + source_git.SECONDS
        store = source_git.open_store(checkout, deadline)
        commit = version.commit
        with source_git._view(store, commit, deadline) as (directory, env):
            if os.path.lexists(store.git / "shallow"):
                rows = source_history._small(store.git / "shallow", source_history.MAX_REF_BYTES).split()
                check(all(source_history.OBJECT.fullmatch(row) for row in rows))
                (directory / "shallow").write_bytes(b"".join(row + b"\n" for row in rows))
            history = source_history._History(store, directory, env, deadline)
            base = compare or _base(checkout, history, commit, deadline)
            start = history.run("merge-base", base.commit, commit, failure="NO_COMMON_COMMIT").split()[0]
            files = _files(history, start, commit)
            if path is not None:
                files = [row for row in files if any(f"{row.get(key, '')}/".startswith(f"{path}/") for key in ("path", "old_path"))]
                # An edit that is not read is a change all the same.
                check(files or any(f"{name}/".startswith(f"{path}/") for name in (*version.secrets, *version.left_out)), "PATH_NOT_FOUND")
            result = {"source": {"repository": repository, "commit": commit, **version.told()},
                      "base": {"commit": base.commit, **base.told()}, "since": start, "commits": _count(history, start, commit) - (version.on is not None and version.files > 0),
                      "behind": _count(history, commit, base.commit), "files_total": len(files), "files": files[skip:skip + limit]}
            if path is not None:
                result["path"] = path
            gaps = []
            code = [row for row in files if search_text.kind_of(row["path"]) == "c"]
            raws = _contents(history, [one for row in code[:MAX_CODE_FILES] for one in ((start, row.get("old_path", row["path"])), (commit, row["path"]))])
            parts, unread = [], [row["path"] for row in code[MAX_CODE_FILES:]]
            for row in code[:MAX_CODE_FILES]:
                old, new = raws.get((start, row.get("old_path", row["path"]))), raws.get((commit, row["path"]))
                if old is None and row["status"] != "added" or new is None and row["status"] != "removed":
                    unread.append(row["path"])
                    continue
                try:
                    parts += _compared(row, old, new)
                except search_text.ODD:   # Without this, all that is in the other version would look removed or added.
                    unread.append(row["path"])
            if unread:
                gaps.append({"why": "unread", "at": unread})
            # Something that moved to another file is not gone.
            there = {(part["kind"], part["name"]) for part in parts if part["change"] == "added"}
            gone = {(part["kind"], part["name"]) for part in parts if part["change"] == "removed"}
            for part in parts:
                if (part["kind"], part["name"]) in there & gone:
                    part["change"] = "moved" if part["change"] == "added" else "moved away"
            parts = [part for part in parts if part["change"] != "moved away"]
            order = {"removed": 0, "changed": 1, "moved": 2, "added": 3}
            parts.sort(key=lambda part: (part["kind"] not in ("function", "macro"), order[part["change"]]))
            names = list(dict.fromkeys(part["name"] for part in parts if part["kind"] in ("function", "macro") and re.fullmatch(r"[A-Za-z_]\w*", part["name"])))
            if names:
                try:
                    callers, whole = _callers(history, checkout, repository, commit, names[:MAX_NAMES])
                    for part in parts:
                        if part["name"] in callers and part["kind"] in ("function", "macro"):
                            part["callers"] = callers[part["name"]][:MAX_CALLERS]
                            part["callers_total"] = len(callers[part["name"]])
                    if not whole:
                        gaps.append({"why": "callers"})
                except SourceError as exc:
                    if str(exc) not in ("SEARCH_TIMEOUT", "SEARCH_LIMIT"):
                        raise
                    gaps.append({"why": "callers"})
                if len(names) > MAX_NAMES:
                    gaps.append({"why": "names", "at": names[MAX_NAMES:]})
            result["parts"], result["parts_total"] = parts[:MAX_FUNCTIONS], len(parts)
            if path is not None and len(files) == 1:
                raws = _contents(history, [(start, files[0].get("old_path", path)), (commit, files[0]["path"])])
                lines = _hunks(raws.get((start, files[0].get("old_path", path))), raws.get((commit, files[0]["path"])))
                result["diff"], result["diff_total"] = [line[:300] for line in lines[:400]], len(lines)
            if version.secrets:
                gaps.append({"why": "secrets", "at": list(version.secrets)})
            if version.left_out:
                gaps.append({"why": "left_out", "at": list(version.left_out)})
            result["gaps"] = gaps
            if skip + limit < len(files):
                result["skip"] = skip + limit
        return {"status": "ok" if files else "empty", "result": result, "error": None}
    except SourceError as exc:
        return _error(str(exc))
    except (OSError, ValueError, IndexError):
        return _error("SOURCE_READ_FAILED")
