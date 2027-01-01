"""Find literal text or POSIX extended patterns at a full, local Git commit without changing the checkout."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import unicodedata
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from heapq import merge
from itertools import groupby, repeat
from operator import itemgetter
from pathlib import Path

from commands import source_git
from commands.source_git import SourceError, check


# Far above any real project. Only the time of one call limits how much text is searched.
LIMITS = source_git.Limits(entries=1_000_000, tree=512 << 20, bytes=1 << 50, blob=32 << 20)
# Files are read and searched in parts, so that memory does not grow with the project.
PART, PART_FILES = 8 << 20, 1_000
WORKERS = min(4, len(os.sched_getaffinity(0)))
MAX_SHOWN = 8     # names of files that are too large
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
    "INVALID_ARGUMENTS": "Check the repository ID, full commit ID, query, relative path and page limit.",
    "INVALID_CURSOR": "The cursor is not from the page before of this question. Ask again without it, or send next as it is.",
    "REPOSITORY_UNAVAILABLE": "Select the root of a local checkout, linked worktree or submodule with its own objects.",
    "SUBMODULE_UNAVAILABLE": "Run git submodule update --init for the submodule that holds this path.",
    "COMMIT_UNAVAILABLE": "Provide a full commit ID available in the selected checkout.",
    "PATH_NOT_FOUND": "Check the exact path and case at the selected commit.",
    "SEARCH_LIMIT": "The project has more files, or the answer more text, than one call can take. Select a narrower path.",
    "SEARCH_TIMEOUT": "The time ran out before there was anything to show. Use a longer query or select a narrower path.",
    "SOURCE_READ_FAILED": "Check system Git, local objects, permissions and private scratch space.",
    "INVALID_PATTERN": "Fix the POSIX extended regular expression, or search with mode literal.",
    "PATTERN_TOO_COMPLEX": "Use fewer or smaller {m,n} repeats and no backreferences, narrow the path, "
                           "or search with mode literal.",
}
PLAIN_MESSAGES = dict(MESSAGES, INVALID_ARGUMENTS=(
    f"Check the query (one line, up to 256 bytes), mode ({' or '.join(MODES)}), the relative path, "
    f"limit (1 to {PLAIN_LINES}), offset and the names of the arguments."),
    INVALID_CURSOR="There is no line at this offset any more. Ask again without it.")


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _error(code):
    return {"status": "error", "result": None, "error": {"code": code, "message": MESSAGES[code]}}


def _path(path):
    check(type(path) is str and len(path.encode()) <= source_git.MAX_PATH and "\0" not in path
          and all(part not in ("", ".", "..") for part in path.split("/")), "INVALID_ARGUMENTS")


def _request(repo, repository, commit, query, path, limit, mode="literal", ignore_case=False, word=False, most=20, start=None):
    check(isinstance(repo, (str, Path)) and bool(repo)
          and type(repository) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,3}", repository)
          and type(commit) is str and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit)
          and type(limit) is int and 1 <= limit <= most
          and type(mode) is str and mode in MODES and type(ignore_case) is bool and type(word) is bool
          and (type(query) is str or type(query) is list and 0 < len(query) <= MAX_QUERIES), "INVALID_ARGUMENTS")
    try:
        for text in query if type(query) is list else [query]:
            check(type(text) is str and 0 < len(text.encode()) <= 256
                  and not any(c in text for c in "\0\r\n"), "INVALID_ARGUMENTS")
        check(type(query) is str or len(set(query)) == len(query), "INVALID_ARGUMENTS")
        for text in (path, start):
            if text is not None:
                _path(text)
    except UnicodeError:
        raise SourceError("INVALID_ARGUMENTS") from None
    request = {"source": {"repository": repository, "commit": commit}, "mode": mode, "query": query, "path": path}
    # Echo an option only when set, so a default request stays byte for byte as before.
    for name, value in (("ignore_case", ignore_case), ("word", word)):
        if value:
            request[name] = True
    if start is not None:
        request["start"] = start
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


# One pattern can take up to source_git.MAX_MEMORY in each Git process, whatever the number of callers.
_running = threading.BoundedSemaphore(WORKERS)


def _by_text(texts, queries, deadline, ignore_case, word):
    """Yield (source, name, blob, line number, line, indexes of the queries in it) in order."""
    tests = [_literal(query, ignore_case, word) for query in queries]
    needles = [query.encode().lower() if ignore_case else query.encode() for query in queries]
    seen = 0
    for source, name, blob, raw in texts:
        for number, start, end in _lines_with(raw.lower() if ignore_case else raw, needles):
            seen += 1
            if seen % 4096 == 0:
                source_git.remaining(deadline)
            line = raw[start:end]
            matched = [index for index, test in enumerate(tests) if test(line)]
            if matched:
                yield source, name, blob, number, line.removesuffix(b"\r") if end < len(raw) else line, matched


def _by_pattern(texts, queries, deadline, ignore_case, word):
    """The same for patterns. Git reads only the blobs in `texts` and only decides which lines match."""
    groups, found, seen = {}, {}, 0
    for source, _, blob, raw in texts:
        groups.setdefault(source, {})[blob] = raw
    for source, blobs in groups.items():
        with _running:
            found[source] = source_git.grep(source.store, source.commit, blobs, queries, deadline,
                                            ignore_case=ignore_case, word=word)
    for source, name, blob, raw in texts:
        # One blob may sit at several paths, so each path uses the same lines.
        hits = [zip(lines.get(blob, ()), repeat(index)) for index, lines in enumerate(found[source])]
        line, start = 1, 0
        for number, group in groupby(merge(*hits), key=itemgetter(0)):
            seen += 1
            if seen % 4096 == 0:
                source_git.remaining(deadline)
            start, line = source_git.next_line(raw, start, number - line), number
            end = raw.find(b"\n", start)
            text = raw[start:end].removesuffix(b"\r") if end >= 0 else raw[start:]
            yield source, name, blob, number, text, [index for _, index in group]


def _search(part, request, most, deadline):
    """Search one part. Return how many files were searched and skipped, the first lines that match and how many do."""
    skipped = dict(binary=0, non_utf8=0)
    query = request["query"]
    find = _by_pattern if request["mode"] == "regex" else _by_text
    texts = list(_texts(source_git.read(part, deadline), skipped))
    rows, total = [], 0
    for total, hit in enumerate(find(texts, query if type(query) is list else [query], deadline,
                                     request.get("ignore_case", False), request.get("word", False)), 1):
        if total <= most:
            rows.append(hit)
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
    coverage = dict(entries=0, searched=0, bytes=0, skipped=skipped, graph="not_used", links=[])
    large, records, total = [], [], 0
    listed = source_git.listing(repo, source["commit"], path.encode() if path is not None else None, coverage, deadline,
                                None, large, LIMITS)
    if (links := coverage.pop("links")) and (count := source_git.lost(links, listed, large, coverage.get("submodules", ()), path, deadline)):
        coverage["links_elsewhere"] = count
    if large:
        skipped["too_large"] = len(large)
        coverage["too_large"] = large[:MAX_SHOWN]
    if "start" in request:
        first = next((index for index, item in enumerate(listed) if item[1] == request["start"]), None)
        check(first is not None, "PATH_NOT_FOUND")
        skipped["before_start"] = first
        coverage["bytes"] -= sum(item[3] for item in listed[:first])
        listed = listed[first:]
    for start, result in _in_order(lambda part: _search(part, request, offset + limit, deadline), _parts(listed)):
        if result is None:
            # Everything before this part was searched. Say what was not, instead of giving nothing.
            check(start > 0, "SEARCH_TIMEOUT")
            left = listed[start:]
            skipped["not_reached"] = len(left)
            coverage["bytes"] -= sum(count for _, _, _, count in left)
            coverage["not_reached"] = {"files": len(left), "start": left[0][1]}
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


def _shown(record):
    """The record with only the start of a very long line."""
    data = record["text"].encode()
    if len(data) <= MAX_LINE:
        return record
    # Never publish a clipped line as if it were the whole one.
    return dict(record, text=data[:MAX_LINE].decode("utf-8", "ignore"), cut=True, bytes=len(data))


def search_page(repo, commit, query, *, repository, path=None, limit=50, offset=0, mode="literal", ignore_case=False,
                word=False, start=None):
    """The search of plain_search for a program: the same arguments, and an answer like the one of search_source."""
    try:
        request = _request(repo, repository, commit, query, path, limit, mode, ignore_case, word, PLAIN_LINES, start)
        check(type(offset) is int and offset >= 0, "INVALID_ARGUMENTS")
        records, total, coverage = _scan(repo, request, offset, limit)
        # A page that was there before can be out of reach when this call had less time.
        check(offset == 0 or offset < total, "SEARCH_TIMEOUT" if "not_reached" in coverage else "INVALID_CURSOR")
    except SourceError as exc:
        return {"status": "error", "result": None, "error": {"code": str(exc), "message": PLAIN_MESSAGES[str(exc)]}}
    except (OSError, ValueError):
        return _error("SOURCE_READ_FAILED")
    kept, room = [], MAX_RESPONSE
    for record in map(_shown, records):
        room -= len(_json(record)) + 1
        if room < 0 and kept:
            break
        kept.append(record)
    end = offset + len(kept)
    page = {"offset": offset, "total": total, "next_offset": end if end < total else None}
    return {"status": "ok" if kept else "empty", "error": None, "result": {**request, "coverage": coverage, "records": kept, "page": page}}


def search_source(repo, commit, query, *, repository, path=None, limit=5, cursor=None,
                  mode="literal", ignore_case=False, word=False, start=None):
    """Return one JSON-compatible answer. The caller binds the ID to an authorized root.

    A query is one string, or a list of up to MAX_QUERIES strings. With a list, each record names the
    queries that matched its line in `matched`. `start` is a file to go on from, in the order of the answers.
    """
    try:
        request = _request(repo, repository, commit, query, path, limit, mode, ignore_case, word, start=start)
        offset = _start(request, limit, cursor)
        records, total, coverage = _scan(repo, request, offset, limit)
        # A page that was there before can be out of reach when this call had less time.
        check(offset == 0 or offset < total, "SEARCH_TIMEOUT" if "not_reached" in coverage else "INVALID_CURSOR")
        records = [_shown(record) for record in records]
        end = offset + len(records)
        page = dict(offset=offset, limit=limit, returned=len(records), total=total,
                    next_offset=end if end < total else None,
                    next_cursor=_cursor(request, limit, end) if end < total else None)
        result = {**request, "coverage": coverage, "records": records, "page": page}
        # Nothing found in only a part of the files is no miss.
        status = "ok" if records else "unknown" if "not_reached" in coverage else "empty"
        response = {"status": status, "result": result, "error": None}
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
                 ignore_case=False, word=False, start=None):
    """Search like rg: return (True, `path:line:text` rows and one last line) or (False, the error)."""
    try:
        request = _request(repo, repository, commit, query, path, limit, mode, ignore_case, word, PLAIN_LINES, start)
        check(type(offset) is int and offset >= 0, "INVALID_ARGUMENTS")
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
        notes.append(f"NOT COMPLETE: the time ran out. {left['files']:,} of {coverage['entries']:,} files were not searched. To go "
                     f"on, send the same search with start {_visible(left['start'])} and no offset. In the files searched so far:")
    elif start is not None:
        notes.append(f"Only from {_visible(start)} on.")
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
        raise SourceError("INVALID_ARGUMENTS")


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if hasattr(namespace, self.dest):
            raise argparse.ArgumentError(self, "only once in a call")
        setattr(namespace, self.dest, values)


class Flag(Once):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, nargs=0, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        super().__call__(parser, namespace, True, option_string)


class Each(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, [*getattr(namespace, self.dest, []), values])


def add_source(parser, action=Once):
    """Where to look. Each part that is not given is found in the folder that the command starts in."""
    parser.add_argument("--repo", action=action, help="root of the selected local checkout (default: the one that you are in)")
    parser.add_argument("--repository", action=action, help="stable repository ID in the answer (default: the name of its folder)")
    parser.add_argument("--commit", action=action, help="full lowercase commit object ID (default: the one that is checked out)")


def find_source(args):
    """Fill in what add_source() did not get, and say what that is, on stderr."""
    found = not {"repo", "commit"} <= set(args)
    if "repo" not in args:
        here = Path.cwd()
        args["repo"] = str(next((folder for folder in (here, *here.parents) if os.path.lexists(folder / ".git")), here))
    if "repository" not in args:
        args["repository"] = re.sub(r"[^A-Za-z0-9._-]", "-", Path(args["repo"]).resolve().name).lstrip("._-")[:64] or "local"
    if "commit" not in args:
        done = subprocess.run(["git", "-C", args["repo"], "-c", "core.fsmonitor=false", "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              env={name: value for name, value in os.environ.items() if not name.startswith("GIT_")})
        check(not done.returncode or os.path.lexists(Path(args["repo"]) / ".git"), "REPOSITORY_UNAVAILABLE")
        check(not done.returncode, "COMMIT_UNAVAILABLE")
        args["commit"] = done.stdout.strip()
    if found:
        print(f"Reading {args['repository']} in {args['repo']}, as it is in commit {args['commit']}.", file=sys.stderr)
    return args


WHERE = ["--repo", "--commit", "--repository"]


def command_line(module, **about):
    """The Parser of a command that reads a repository. A mistake gives an answer, and exit code 1 as any other error of these commands."""
    from commands import answer

    class CommandLine(answer.Parser):
        def exit(self, status=0, message=None):
            super().exit(min(status, 1), message)

    return CommandLine(prog=f"python3.12 -m commands.{module}", allow_abbrev=False, argument_default=argparse.SUPPRESS, **about)


def main():
    from commands import source_answer   # It uses this module.

    parser = command_line(
        "source_search", description=f"{__doc__} Start it in SPT's folder.", guide="docs/tasks/source-search.md",
        then="Follow a name through the code: python3.12 -m commands.source_trace --name NAME",
        calls=[("python3.12 -m commands.source_search --repo ~/code/reader --query 'sensor value'", "Find a text in a repository"),
               ("python3.12 -m commands.source_search --repo ~/code/reader --query 'read_[a-z]+' --mode regex --path src", "Find a pattern, in one folder")],
        parts={"What to find": ["--query", "--mode", "--ignore-case", "--word", "--path"], "Where": WHERE, "More pages": ["--limit", "--cursor", "--start"]})
    add_source(parser)
    parser.add_argument("--query", required=True, action=Each,
                        help=f"single-line text, case-sensitive by default; repeat up to {MAX_QUERIES} times")
    parser.add_argument("--mode", action=Once, help="literal or regex, a POSIX extended pattern (default: literal)")
    parser.add_argument("--ignore-case", action=Flag, help="ASCII letters match either case")
    parser.add_argument("--word", action=Flag, help="match whole words of ASCII letters, digits and _")
    parser.add_argument("--path", action=Once, help="only this file or folder of the repository (default: all)")
    parser.add_argument("--start", action=Once, help="file to go on from, as not_reached says")
    parser.add_argument("--limit", type=int, action=Once, help="1 to 20 matching lines (default: 5)")
    parser.add_argument("--cursor", action=Once, help="cursor in next of the page before")
    try:
        args = find_source(vars(parser.parse_args()))
        if len(args["query"]) == 1:
            args["query"], = args["query"]
        asked = {key: value for key, value in args.items() if key != "repo"}
        reply = source_answer.searched(search_source(**args), asked)
    except SourceError as exc:
        reply = source_answer.searched(_error(str(exc)), {})
    print(_json(reply))
    return int(reply["status"] == "error")


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
