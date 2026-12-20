"""Find literal text at a full, local Git commit without changing the checkout."""

import argparse
import hashlib
import io
import json
import os
import re
import time
from contextlib import closing
from pathlib import Path

from commands import source_git
from commands.source_git import SourceError, check


MAX_MATCHES = 1_000
MAX_LINE = 1_024
MAX_RESPONSE = 256 * 1_024
MESSAGES = {
    "INVALID_REQUEST": "Check the repository ID, full commit ID, query, relative path and page limit.",
    "INVALID_CURSOR": "Use the latest next_cursor with the same selection, query and limit.",
    "REPOSITORY_UNAVAILABLE": "Select the root of a self-contained local checkout.",
    "COMMIT_UNAVAILABLE": "Provide a full commit ID available in the selected checkout.",
    "PATH_NOT_FOUND": "Check the exact path and case at the selected commit.",
    "SEARCH_LIMIT": "Narrow the path or query and check the documented size limits.",
    "SEARCH_TIMEOUT": "The local search timed out. Select a narrower path.",
    "SOURCE_READ_FAILED": "Check system Git, local objects, permissions and private scratch space.",
}


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _error(code):
    return {"status": "error", "result": None, "error": {"code": code, "message": MESSAGES[code]}}


def _request(repo, repository, commit, query, path, limit):
    check(isinstance(repo, (str, Path)) and bool(repo)
          and type(repository) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", repository)
          and type(commit) is str and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit)
          and type(limit) is int and 1 <= limit <= 20, "INVALID_REQUEST")
    try:
        check(type(query) is str and 0 < len(query.encode()) <= 256
              and not any(c in query for c in "\0\r\n"), "INVALID_REQUEST")
        if path is not None:
            check(type(path) is str and len(path.encode()) <= source_git.MAX_PATH and "\0" not in path
                  and all(part not in ("", ".", "..") for part in path.split("/")), "INVALID_REQUEST")
    except UnicodeError:
        raise SourceError("INVALID_REQUEST") from None
    return {"source": {"repository": repository, "commit": commit}, "mode": "literal", "query": query, "path": path}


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


def _scan(repo, request, offset, limit):
    deadline = time.monotonic() + source_git.SECONDS
    source = request["source"]
    query = request["query"].encode()
    scope = request["path"].encode() if request["path"] is not None else None
    skipped = dict(symlink=0, gitlink=0, path_encoding=0, binary=0, non_utf8=0)
    coverage = dict(entries=0, searched=0, bytes=0, skipped=skipped, graph="not_used")
    records = []
    total = 0
    with closing(source_git.blobs(repo, source["commit"], scope, coverage, deadline)) as files:
        for name, blob, raw in files:
            if b"\0" in raw:
                skipped["binary"] += 1
                continue
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                skipped["non_utf8"] += 1
                continue
            coverage["searched"] += 1
            if query not in raw:
                continue
            for number, line in enumerate(io.BytesIO(raw), 1):
                if number % 4096 == 0:
                    source_git.remaining(deadline)
                if query not in line:
                    continue
                if line.endswith(b"\n"):
                    line = line[:-1].removesuffix(b"\r")
                # Check every hit so an unreadable later page cannot look like a
                # complete first page. Never publish a clipped line as evidence.
                check(total < MAX_MATCHES and len(line) <= MAX_LINE, "SEARCH_LIMIT")
                if offset <= total < offset + limit:
                    records.append({**source, "path": name, "blob": blob, "line": number, "text": line.decode()})
                total += 1
    source_git.remaining(deadline)
    check(coverage["entries"] == coverage["searched"] + sum(skipped.values()))
    coverage["complete"] = not any(skipped.values())
    check(offset == 0 or offset < total, "INVALID_CURSOR")
    end = offset + len(records)
    page = dict(offset=offset, limit=limit, returned=len(records), total=total,
                next_offset=end if end < total else None,
                next_cursor=_cursor(request, limit, end) if end < total else None)
    return {**request, "coverage": coverage, "records": records, "page": page}


def search_source(repo, commit, query, *, repository, path=None, limit=5, cursor=None):
    """Return one JSON-compatible answer. The caller binds the ID to an authorized root."""
    try:
        request = _request(repo, repository, commit, query, path, limit)
        result = _scan(repo, request, _start(request, limit, cursor), limit)
        response = {"status": "ok" if result["records"] else "empty", "result": result, "error": None}
        check(len(_json(response)) <= MAX_RESPONSE, "SEARCH_LIMIT")
        return response
    except SourceError as exc:
        return _error(str(exc))
    except (OSError, ValueError):
        return _error("SOURCE_READ_FAILED")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise SourceError("INVALID_REQUEST")


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        check(not hasattr(namespace, self.dest), "INVALID_REQUEST")
        setattr(namespace, self.dest, values)


def main():
    parser = Parser(description=__doc__, allow_abbrev=False, argument_default=argparse.SUPPRESS)
    parser.add_argument("--repo", required=True, action=Once, help="root of the selected local checkout")
    parser.add_argument("--repository", required=True, action=Once, help="stable repository ID")
    parser.add_argument("--commit", required=True, action=Once, help="full lowercase commit object ID")
    parser.add_argument("--query", required=True, action=Once, help="case-sensitive, single-line literal")
    parser.add_argument("--path", action=Once, help="exact relative file or directory")
    parser.add_argument("--limit", type=int, action=Once, help="1 to 20 matching lines, default 5")
    parser.add_argument("--cursor", action=Once, help="next_cursor from the previous page")
    try:
        reply = search_source(**vars(parser.parse_args()))
    except SourceError as exc:
        reply = _error(str(exc))
    print(_json(reply))
    return int(reply["status"] == "error")


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
