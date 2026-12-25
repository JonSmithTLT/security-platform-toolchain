"""Find literal text or POSIX extended patterns at a full, local Git commit without changing the checkout."""

import argparse
import hashlib
import json
import os
import re
import threading
import time
import unicodedata
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from commands import source_git
from commands.source_git import SourceError, check


# Far above any real project. Only the time of one call limits how much text is searched.
LIMITS = source_git.Limits(entries=1_000_000, tree=512 << 20, bytes=1 << 50, blob=32 << 20)
# Files are read and searched in parts, so that memory does not grow with the project.
PART, PART_FILES = 8 << 20, 1_000
WORKERS = min(4, len(os.sched_getaffinity(0)))
MAX_SHOWN = 8
MAX_LINE = 1_024
MAX_RESPONSE = 256 * 1_024
# For plain output, which cuts long lines and counts what it does not show.
PLAIN_LINES, PLAIN_LINE, PLAIN_CHARS = 200, 300, 24_000
SKIPPED = {"binary": "binary", "symlink": "symbolic link(s)", "non_utf8": "not UTF-8", "path_encoding": "with a name that is not UTF-8",
           "too_large": f"over {LIMITS.blob >> 20} MiB"}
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
    "SEARCH_LIMIT": "The project has more files, or the answer more text, than one call can take. Select a narrower path.",
    "SEARCH_TIMEOUT": "The time ran out before any file was searched. Send the call again or select a narrower path.",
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
    if not word:
        return (lambda line: data.lower() in line.lower()) if ignore_case else lambda line: data in line
    pattern = rb"(?<!%s)%s(?!%s)" % (WORD, re.escape(data), WORD)
    return re.compile(pattern, re.IGNORECASE if ignore_case else 0).search


def _lines_with(raw, texts):
    """Yield (line number, line) for each line that holds one of the texts, without a look at the other lines."""
    places = {text: raw.find(text) for text in texts}
    number, counted = 1, 0
    while (hits := [place for place in places.values() if place >= 0]):
        first = min(hits)
        start, end = raw.rfind(b"\n", 0, first) + 1, raw.find(b"\n", first)
        end = len(raw) if end < 0 else end
        number += raw.count(b"\n", counted, start)
        counted = start
        yield number, start, end
        for text, place in places.items():
            if 0 <= place < end:
                places[text] = raw.find(text, end)


def _cursor(request, limit, offset):
    # Detect accidental mixing of pages. Authorization belongs to the caller.
    key = _json(["source-search/1", request, limit, offset]).encode("ascii")
    return f"{offset}.{hashlib.sha256(key).hexdigest()}"


def _start(request, limit, cursor):
    if cursor is None:
        return 0
    check(type(cursor) is str and re.fullmatch(r"[1-9][0-9]{0,8}\.[0-9a-f]{64}", cursor),
          "INVALID_CURSOR")
    offset = int(cursor.split(".")[0])
    check(offset % limit == 0 and cursor == _cursor(request, limit, offset),
          "INVALID_CURSOR")
    return offset


def _texts(files, skipped):
    """Yield the files a search reads: UTF-8 text with no NUL. Count the others as skipped."""
    for source, name, blob, raw in files:
        if b"\0" in raw:
            skipped["binary"] += 1
            continue
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            skipped["non_utf8"] += 1
            continue
        yield source, name, blob, raw


def _regex(texts, queries, deadline, ignore_case, word):
    """Map each (source, blob ID) to {line: (Git's text, indexes of the queries that matched)}."""
    groups = {}
    for source, _, blob, raw in texts:
        groups.setdefault(source, {})[blob] = len(raw) + 96 * (raw.count(b"\n") + 2)
    found = {}
    for source, blobs in groups.items():
        # Each Git line is a blob ID, a line number, the text and three separators, under 96 bytes besides the text.
        # Git may also report one empty line after each file's final newline. No output can be larger than this.
        with _running:
            hits = source_git.grep(source.store, source.commit, list(blobs), queries, deadline, maximum=sum(blobs.values()),
                                   ignore_case=ignore_case, word=word)
        for index, lines in enumerate(hits):
            for (blob, number), text in lines.items():
                entry = found.setdefault((source, blob), {}).setdefault(number, (text, []))
                check(entry[0] == text)
                entry[1].append(index)
    return found


# One pattern can take up to source_git.MAX_MEMORY in each Git process, whatever the number of callers.
_running = threading.BoundedSemaphore(WORKERS)


def _by_text(texts, queries, ignore_case, word):
    """Yield (source, name, blob, line number, line, indexes of the queries in it) in order."""
    tests = [_literal(query, ignore_case, word) for query in queries]
    needles = [query.encode().lower() if ignore_case else query.encode() for query in queries]
    for source, name, blob, raw in texts:
        for number, start, end in _lines_with(raw.lower() if ignore_case else raw, needles):
            line = raw[start:end]
            matched = [index for index, test in enumerate(tests) if test(line)]
            if matched:
                yield source, name, blob, number, line.removesuffix(b"\r") if end < len(raw) else line, matched


def _by_pattern(texts, queries, deadline, ignore_case, word):
    """The same for patterns. Git reads only the blobs in `texts` and only decides which lines match."""
    found = _regex(texts, queries, deadline, ignore_case, word)
    for source, name, blob, raw in texts:
        # One blob may sit at several paths, so each path uses the same lines.
        wanted = found.get((source, blob))
        if not wanted:
            continue
        lines = raw.split(b"\n")
        for number, (text, matched) in sorted(wanted.items()):
            # Git read the same verified object. Any other text is a fault.
            check(number <= len(lines) and text == lines[number - 1])
            # A pattern that matches empty text also matches after a final newline. That is not a line of the file.
            if number < len(lines) or text:
                yield source, name, blob, number, text.removesuffix(b"\r") if number < len(lines) else text, sorted(matched)


def _search(part, request, most, deadline):
    """Search one part. Return how many files were searched and skipped, the first lines that match and how many do."""
    skipped = dict(binary=0, non_utf8=0)
    query = request["query"]
    queries = query if type(query) is list else [query]
    options = request.get("ignore_case", False), request.get("word", False)
    texts = list(_texts(source_git.read(part, deadline), skipped))
    hits = _by_pattern(texts, queries, deadline, *options) if request["mode"] == "regex" else _by_text(texts, queries, *options)
    rows, total = [], 0
    for total, hit in enumerate(hits, 1):
        if total <= most:
            rows.append(hit)
        if total % 4096 == 0:
            source_git.remaining(deadline)
    return len(texts), skipped, rows, total


def _parts(listed):
    """Cut the list of files into parts that are small enough to hold in memory."""
    start = size = 0
    for index, (_, _, _, count) in enumerate(listed):
        if index > start and (size + count > PART or index - start >= PART_FILES):
            yield start, listed[start:index]
            start, size = index, 0
        size += count
    if start < len(listed):
        yield start, listed[start:]


def _in_order(work, parts):
    """Do the work for several parts at once. Yield (first file, result) in order, and end at the first that has no time."""
    with ThreadPoolExecutor(WORKERS) as pool:
        waiting, parts, more = deque(), iter(parts), True
        try:
            while more or waiting:
                while more and len(waiting) < 2 * WORKERS:
                    start, part = next(parts, (None, None))
                    more = part is not None
                    if more:
                        waiting.append((start, pool.submit(work, part)))
                if waiting:
                    start, future = waiting.popleft()
                    try:
                        yield start, future.result()
                    except SourceError as exc:
                        if str(exc) != "SEARCH_TIMEOUT":
                            raise
                        yield start, None
                        return
        finally:
            pool.shutdown(wait=False, cancel_futures=True)


def _not_reached(files, path):
    """Say which files the search did not get to, by the names just below the selected path."""
    below = f"{path}/" if path is not None else ""
    names = dict.fromkeys(below + name.removeprefix(below).partition("/")[0] for _, name, _, _ in files)
    out = {"files": len(files), "from": files[0][1], "in": list(names)[:MAX_SHOWN]}
    if len(names) > MAX_SHOWN:
        out["in_total"] = len(names)
    return out


def _scan(repo, request, offset, limit):
    deadline = time.monotonic() + source_git.SECONDS
    source, path = request["source"], request["path"]
    several = type(request["query"]) is list
    queries = request["query"] if several else [request["query"]]
    if request["mode"] == "regex":
        # A bad pattern is reported before any file is read.
        source_git.compile_patterns(repo, source["commit"], queries, deadline, ignore_case=request.get("ignore_case", False),
                                    word=request.get("word", False))
    skipped = dict(symlink=0, gitlink=0, path_encoding=0, binary=0, non_utf8=0)
    coverage = dict(entries=0, searched=0, bytes=0, skipped=skipped, graph="not_used")
    large, records, total = [], [], 0
    listed = source_git.listing(repo, source["commit"], path.encode() if path is not None else None, coverage, deadline,
                                None, large, LIMITS)
    if large:
        skipped["too_large"] = len(large)
        coverage["too_large"] = large[:MAX_SHOWN]
    for start, result in _in_order(lambda part: _search(part, request, offset + limit, deadline), _parts(listed)):
        if result is None:
            # Everything before this part was searched. Say what was not, instead of giving nothing.
            check(start > 0, "SEARCH_TIMEOUT")
            left = listed[start:]
            skipped["not_reached"] = len(left)
            coverage["bytes"] -= sum(count for _, _, _, count in left)
            coverage["not_reached"] = _not_reached(left, path)
            break
        searched, more, rows, count = result
        coverage["searched"] += searched
        for key, number in more.items():
            skipped[key] += number
        for origin, name, blob, number, line, matched in rows[max(0, offset - total):max(0, offset + limit - total)]:
            record = {**source, "path": name, "blob": blob, "line": number, "text": line.decode()}
            if origin.path:
                record["submodule"] = {"path": origin.path, "commit": origin.commit}
            if several:
                record["matched"] = [queries[index] for index in matched]
            records.append(record)
        total += count
    check(coverage["entries"] == coverage["searched"] + sum(skipped.values()))
    coverage["complete"] = not any(skipped.values())
    return records, total, coverage


def search_source(repo, commit, query, *, repository, path=None, limit=5, cursor=None,
                  mode="literal", ignore_case=False, word=False):
    """Return one JSON-compatible answer. The caller binds the ID to an authorized root.

    A query is one string, or a list of up to MAX_QUERIES strings. With a list, each record names the
    queries that matched its line in `matched`.
    """
    try:
        request = _request(repo, repository, commit, query, path, limit, mode, ignore_case, word)
        offset = _start(request, limit, cursor)
        records, total, coverage = _scan(repo, request, offset, limit)
        check(offset == 0 or offset < total, "INVALID_CURSOR")
        for record in records:
            data = record["text"].encode()
            if len(data) > MAX_LINE:
                # Never publish a clipped line as if it were the whole one.
                record.update(text=data[:MAX_LINE].decode("utf-8", "ignore"), cut=True, bytes=len(data))
        end = offset + len(records)
        page = dict(offset=offset, limit=limit, returned=len(records), total=total,
                    next_offset=end if end < total else None,
                    next_cursor=_cursor(request, limit, end) if end < total else None)
        result = {**request, "coverage": coverage, "records": records, "page": page}
        response = {"status": "ok" if records else "empty", "result": result, "error": None}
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
        records, total, coverage = _scan(repo, request, offset, limit)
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
    left = coverage.get("not_reached")
    if left:
        more = f" and {left['in_total'] - len(left['in'])} more" if "in_total" in left else ""
        notes.append(f"NOT COMPLETE: the time ran out. {left['files']:,} of {coverage['entries']:,} files were not searched, "
                     f"from {_visible(left['from'])} on. Search the rest with path: {_visible(', '.join(left['in']))}{more}. "
                     "In the others:")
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
    skipped = _numbers((name, coverage["skipped"].get(key)) for key, name in SKIPPED.items())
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
