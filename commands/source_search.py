"""Find literal text or POSIX extended patterns at a full, local Git commit without changing the checkout."""

import argparse
import hashlib
import io
import json
import os
import re
import time
import unicodedata
from contextlib import closing
from pathlib import Path

from commands import source_git
from commands.source_git import SourceError, check


MAX_MATCHES = 1_000
MAX_LINE = 1_024
MAX_RESPONSE = 256 * 1_024
# For plain output, which cuts long lines and counts what it does not show.
PLAIN_LINES, PLAIN_LINE, PLAIN_CHARS = 200, 300, 24_000
PLAIN_BYTES = 16 * 1_024 * 1_024
SKIPPED = {"binary": "binary", "symlink": "symbolic link(s)", "non_utf8": "not UTF-8", "path_encoding": "with a name that is not UTF-8"}
MAX_QUERIES = 8
MODES = ("literal", "regex")
WORD = rb"[0-9A-Za-z_]"
# Control and format characters and line separators, and a letter that shows nothing. Tab and the joiners of scripts and emoji are fine.
HIDDEN, SHOWN = ("Cc", "Cf", "Zl", "Zp"), "\t\u200c\u200d"
MESSAGES = {
    "INVALID_REQUEST": "Check the repository ID, full commit ID, query, relative path and page limit.",
    "INVALID_CURSOR": "Use the latest next_cursor with the same selection, query and limit.",
    "REPOSITORY_UNAVAILABLE": "Select the root of a local checkout, linked worktree or submodule with its own objects.",
    "SUBMODULE_UNAVAILABLE": "Run git submodule update --init for the submodule that holds this path.",
    "COMMIT_UNAVAILABLE": "Provide a full commit ID available in the selected checkout.",
    "PATH_NOT_FOUND": "Check the exact path and case at the selected commit.",
    "SEARCH_LIMIT": "Narrow the path or query and check the documented size limits.",
    "SEARCH_TIMEOUT": "The local search timed out. Select a narrower path.",
    "SOURCE_READ_FAILED": "Check system Git, local objects, permissions and private scratch space.",
    "INVALID_PATTERN": "Fix the POSIX extended regular expression, or search with mode literal.",
    "PATTERN_TOO_COMPLEX": "Use fewer or smaller {m,n} repeats and no backreferences, narrow the path, "
                           "or search with mode literal.",
}
PLAIN_MESSAGES = dict(MESSAGES, INVALID_REQUEST=(
    f"Check the query (one line, up to 256 bytes), mode ({' or '.join(MODES)}), the relative path, "
    f"limit (1 to {PLAIN_LINES}), offset and the names of the arguments."))


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _error(code):
    return {"status": "error", "result": None, "error": {"code": code, "message": MESSAGES[code]}}


def _request(repo, repository, commit, query, path, limit, mode="literal", ignore_case=False, word=False, most=20):
    check(isinstance(repo, (str, Path)) and bool(repo)
          and type(repository) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", repository)
          and type(commit) is str and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit)
          and type(limit) is int and 1 <= limit <= most
          and type(mode) is str and mode in MODES and type(ignore_case) is bool and type(word) is bool
          and (type(query) is str or type(query) is list and 0 < len(query) <= MAX_QUERIES), "INVALID_REQUEST")
    try:
        for text in query if type(query) is list else [query]:
            check(type(text) is str and 0 < len(text.encode()) <= 256
                  and not any(c in text for c in "\0\r\n"), "INVALID_REQUEST")
        check(type(query) is str or len(set(query)) == len(query), "INVALID_REQUEST")
        if path is not None:
            check(type(path) is str and len(path.encode()) <= source_git.MAX_PATH and "\0" not in path
                  and all(part not in ("", ".", "..") for part in path.split("/")), "INVALID_REQUEST")
    except UnicodeError:
        raise SourceError("INVALID_REQUEST") from None
    request = {"source": {"repository": repository, "commit": commit}, "mode": mode, "query": query, "path": path}
    # Echo an option only when set, so a default request stays byte for byte as before.
    for name, value in (("ignore_case", ignore_case), ("word", word)):
        if value:
            request[name] = True
    return request


def _literal(query, ignore_case, word):
    """Return a test for one line. Case folding and word edges cover ASCII only, as in Git's C locale."""
    data = query.encode()
    if not (ignore_case or word):
        return lambda line: data in line
    pattern = re.escape(data)
    if word:
        pattern = rb"(?<!%s)%s(?!%s)" % (WORD, pattern, WORD)
    return re.compile(pattern, re.IGNORECASE if ignore_case else 0).search


def _cursor(request, limit, offset):
    # Detect accidental mixing of pages. Authorization belongs to the caller.
    key = _json(["source-search/1", request, limit, offset]).encode("ascii")
    return f"{offset}.{hashlib.sha256(key).hexdigest()}"


def _start(request, limit, cursor):
    if cursor is None:
        return 0
    check(type(cursor) is str and re.fullmatch(r"[1-9][0-9]{0,3}\.[0-9a-f]{64}", cursor),
          "INVALID_CURSOR")
    offset = int(cursor.split(".")[0])
    check(offset < MAX_MATCHES and offset % limit == 0 and cursor == _cursor(request, limit, offset),
          "INVALID_CURSOR")
    return offset


def _texts(files, coverage):
    """Yield the files a search reads: UTF-8 text with no NUL. Count the others as skipped."""
    skipped = coverage["skipped"]
    for source, name, blob, raw in files:
        if b"\0" in raw:
            skipped["binary"] += 1
            continue
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            skipped["non_utf8"] += 1
            continue
        coverage["searched"] += 1
        yield source, name, blob, raw


def _regex(texts, queries, deadline, ignore_case, word, maximum=None):
    """Map each (source, blob ID) to {line: (Git's text, indexes of the queries that matched)}."""
    groups = {}
    for source, _, blob, _ in texts:
        groups.setdefault(source, {})[blob] = None
    found = {}
    for source, blobs in groups.items():
        # Each Git line is a blob ID, a line number, the text and three separators,
        # under 96 bytes besides the text. More than MAX_MATCHES lines, or a line
        # over MAX_LINE bytes plus a CR, always ends in SEARCH_LIMIT. Git may also
        # report one empty line after each file's final newline. So more output
        # than this can only end in SEARCH_LIMIT.
        most = maximum or MAX_MATCHES * (MAX_LINE + 1 + 96) + len(blobs) * 96
        hits = source_git.grep(source.store, source.commit, list(blobs), queries, deadline, maximum=most,
                               ignore_case=ignore_case, word=word)
        for index, lines in enumerate(hits):
            for (blob, number), text in lines.items():
                entry = found.setdefault((source, blob), {}).setdefault(number, (text, []))
                check(entry[0] == text)
                entry[1].append(index)
    return found


def _scan(repo, request, offset, limit, plain=False):
    deadline = time.monotonic() + source_git.SECONDS
    source = request["source"]
    several = type(request["query"]) is list
    queries = request["query"] if several else [request["query"]]
    ignore_case, word = request.get("ignore_case", False), request.get("word", False)
    scope = request["path"].encode() if request["path"] is not None else None
    if request["mode"] == "regex":
        # A bad pattern is reported before any file is read.
        source_git.compile_patterns(repo, source["commit"], queries, deadline, ignore_case=ignore_case, word=word)
    else:
        tests = [_literal(query, ignore_case, word) for query in queries]
    skipped = dict(symlink=0, gitlink=0, path_encoding=0, binary=0, non_utf8=0)
    coverage = dict(entries=0, searched=0, bytes=0, skipped=skipped, graph="not_used")
    records = []
    total = 0
    with closing(source_git.blobs(repo, source["commit"], scope, coverage, deadline)) as files:
        texts = _texts(files, coverage)
        if request["mode"] == "regex":
            # Read and verify the files first, so every tree and size limit applies
            # before Git searches. Git then reads only the blobs this scan searches
            # and only decides which lines match. Blobs, text and limits come from here.
            texts = list(texts)
            found = _regex(texts, queries, deadline, ignore_case, word, PLAIN_BYTES if plain else None)
        for origin, name, blob, raw in texts:
            if request["mode"] == "regex":
                # One blob may sit at several paths. Each path gets its own copy.
                wanted = dict(found.get((origin, blob), {}))
                # A pattern that matches empty text also matches after a final
                # newline in Git. That position is not a line of the file.
                if not raw or raw.endswith(b"\n"):
                    after = wanted.pop(raw.count(b"\n") + 1, None)
                    check(after is None or after[0] == b"")
                if not wanted:
                    continue
            elif not any(test(raw) for test in tests):
                continue
            used = 0
            for number, line in enumerate(io.BytesIO(raw), 1):
                if number % 4096 == 0:
                    source_git.remaining(deadline)
                body = line[:-1] if line.endswith(b"\n") else line
                if request["mode"] == "regex":
                    if number not in wanted:
                        continue
                    text, matched = wanted[number]
                    # Git read the same verified object. Any other text is a fault.
                    check(text == body)
                    used += 1
                else:
                    matched = [index for index, test in enumerate(tests) if test(body)]
                    if not matched:
                        continue
                if line.endswith(b"\n"):
                    line = body.removesuffix(b"\r")
                # Check every hit so an unreadable later page cannot look like a
                # complete first page. Never publish a clipped line as evidence.
                check(plain or total < MAX_MATCHES and len(line) <= MAX_LINE, "SEARCH_LIMIT")
                if offset <= total < offset + limit:
                    record = {**source, "path": name, "blob": blob, "line": number, "text": line.decode()}
                    if origin.path:
                        record["submodule"] = {"path": origin.path, "commit": origin.commit}
                    if several:
                        record["matched"] = [queries[index] for index in sorted(matched)]
                    records.append(record)
                total += 1
            check(request["mode"] == "literal" or used == len(wanted))
    source_git.remaining(deadline)
    check(coverage["entries"] == coverage["searched"] + sum(skipped.values()))
    coverage["complete"] = not any(skipped.values())
    if plain:
        return records, total, coverage
    check(offset == 0 or offset < total, "INVALID_CURSOR")
    end = offset + len(records)
    page = dict(offset=offset, limit=limit, returned=len(records), total=total,
                next_offset=end if end < total else None,
                next_cursor=_cursor(request, limit, end) if end < total else None)
    return {**request, "coverage": coverage, "records": records, "page": page}


def search_source(repo, commit, query, *, repository, path=None, limit=5, cursor=None,
                  mode="literal", ignore_case=False, word=False):
    """Return one JSON-compatible answer. The caller binds the ID to an authorized root.

    A query is one string, or a list of up to MAX_QUERIES strings. With a list, each record names the
    queries that matched its line in `matched`.
    """
    try:
        request = _request(repo, repository, commit, query, path, limit, mode, ignore_case, word)
        result = _scan(repo, request, _start(request, limit, cursor), limit)
        response = {"status": "ok" if result["records"] else "empty", "result": result, "error": None}
        check(len(_json(response)) <= MAX_RESPONSE, "SEARCH_LIMIT")
        return response
    except SourceError as exc:
        return _error(str(exc))
    except (OSError, ValueError):
        return _error("SOURCE_READ_FAILED")


def _visible(text):
    """Text of a repository on one line. A character that moves the cursor or turns the text around could forge a result."""
    return "".join(json.dumps(char)[1:-1] if char not in SHOWN and unicodedata.category(char) in HIDDEN or char == "\u3164" else char
                   for char in text)


def _numbers(numbers):
    return ", ".join(f"{count:,} {name}" for name, count in numbers if count)


def plain_search(repo, commit, query, *, repository, path=None, limit=50, offset=0, mode="literal",
                 ignore_case=False, word=False):
    """Search like rg: return (True, `path:line:text` rows and one last line) or (False, the error)."""
    try:
        request = _request(repo, repository, commit, query, path, limit, mode, ignore_case, word, PLAIN_LINES)
        check(type(offset) is int and offset >= 0, "INVALID_REQUEST")
        records, total, coverage = _scan(repo, request, offset, limit, plain=True)
    except SourceError as exc:
        code = str(exc)
        return False, f"{code}: {PLAIN_MESSAGES[code]}"
    except (OSError, ValueError):
        return False, f"SOURCE_READ_FAILED: {PLAIN_MESSAGES['SOURCE_READ_FAILED']}"
    rows, room = [], PLAIN_CHARS
    for record in records:
        text = record["text"]
        if len(text) > PLAIN_LINE:
            text = f"{text[:PLAIN_LINE]} [cut, {len(text):,} characters]"
        row = f"{_visible(record['path'])}:{record['line']}:{_visible(text)}"
        room -= len(row) + 1
        if room < 0 and rows:
            break
        rows.append(row)
    end, notes = offset + len(rows), []
    if end < total:
        notes.append(f"Lines {offset + 1:,} to {end:,} of {total:,}. Narrow it with path or a longer query, or go on with "
                     f"offset {end}.")
    elif rows:
        notes.append(f"{total:,} line{'s' * (total != 1)}.")
    else:
        notes.append(f"Only {total:,} lines match." if total else "No line matches.")
        texts = query if type(query) is list else [query]
        if not total and mode == "literal" and any(re.search(r"[|\\^$*+?]|\[.*\]", text) for text in texts):
            notes.append("The query was read as plain text. Use mode regex for a pattern.")
    skipped = _numbers((name, coverage["skipped"][key]) for key, name in SKIPPED.items())
    missing = [module["path"] for module in coverage.get("submodules", ()) if not module["searched"]]
    if skipped:
        notes.append(f"Files not searched: {skipped}.")
    if missing:
        notes.append(f"Submodules not searched: {_visible(', '.join(missing[:5]))}{' and others' * (len(missing) > 5)}.")
    return True, "\n".join([*rows, f"[{repository} at {commit}. {' '.join(notes)}]"])


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise SourceError("INVALID_REQUEST")


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        check(not hasattr(namespace, self.dest), "INVALID_REQUEST")
        setattr(namespace, self.dest, values)


class Flag(Once):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, nargs=0, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        super().__call__(parser, namespace, True, option_string)


class Each(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, [*getattr(namespace, self.dest, []), values])


def main():
    parser = Parser(description=__doc__, allow_abbrev=False, argument_default=argparse.SUPPRESS)
    parser.add_argument("--repo", required=True, action=Once, help="root of the selected local checkout")
    parser.add_argument("--repository", required=True, action=Once, help="stable repository ID")
    parser.add_argument("--commit", required=True, action=Once, help="full lowercase commit object ID")
    parser.add_argument("--query", required=True, action=Each,
                        help=f"single-line text, case-sensitive by default; repeat up to {MAX_QUERIES} times")
    parser.add_argument("--mode", action=Once, help="literal (default) or regex, a POSIX extended pattern")
    parser.add_argument("--ignore-case", action=Flag, help="ASCII letters match either case")
    parser.add_argument("--word", action=Flag, help="match whole words of ASCII letters, digits and _")
    parser.add_argument("--path", action=Once, help="exact relative file or directory")
    parser.add_argument("--limit", type=int, action=Once, help="1 to 20 matching lines, default 5")
    parser.add_argument("--cursor", action=Once, help="next_cursor from the previous page")
    try:
        args = vars(parser.parse_args())
        if len(args["query"]) == 1:
            args["query"], = args["query"]
        reply = search_source(**args)
    except SourceError as exc:
        reply = _error(str(exc))
    print(_json(reply))
    return int(reply["status"] == "error")


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
