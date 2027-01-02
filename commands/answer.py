"""The one form of every answer that SPT gives to a program: the same seven keys, whatever was asked.

    schema       spt.answer/1, the form itself
    data_schema  what `data` holds, such as spt.search/1, or None if the question was refused before that is known
    status       ok, partial, empty, unknown, running or error
    gaps         what the answer lacks, as {code, message} with count, percent and at where they are known
    next         all arguments of the call that reads the next page, or None
    data         the answer
    error        None, or {code, message, retry}

The status follows from the rest, so that it cannot say more than the answer has. A person gets text instead.
docs/tasks/answers.md has the promise to those who read these answers.
"""

import json
import sys
from typing import NoReturn

try:
    import command_help
except ImportError:
    from commands import command_help


SCHEMA = "spt.answer/1"
STATUSES = OK, PARTIAL, EMPTY, UNKNOWN, RUNNING, ERROR = "ok", "partial", "empty", "unknown", "running", "error"
# Ask the same again, ask again from the first page or a new search, or change something first.
RETRIES = SAME, RESTART, NO = "same", "restart", "no"
# The places of a gap that are named. Its count has all of them, or is left out where nobody counted to the end.
MAX_PLACES = 20
# For the clients of an MCP server, which check each answer against it. schemas/answers/spt.answer.1.json has every rule.
OUTPUT = {
    "type": "object", "additionalProperties": False,
    "required": ["schema", "data_schema", "status", "gaps", "next", "data", "error"],
    "properties": {
        "schema": {"const": SCHEMA}, "data_schema": {"type": ["string", "null"]}, "status": {"enum": list(STATUSES)},
        "gaps": {"type": "array", "items": {"type": "object"}}, "next": {"type": ["object", "null"]},
        "data": {"type": ["object", "null"]}, "error": {"type": ["object", "null"]}}}


def _answer(data_schema, status, data, *, gaps=(), following=None, error=None):
    return {"schema": SCHEMA, "data_schema": data_schema, "status": status, "gaps": list(gaps), "next": following,
            "data": data, "error": error}


def gap(code, message, *, count=None, percent=None, at=None):
    """One thing that the answer lacks. `at` names the places, such as files or functions."""
    more = {"count": count, "percent": percent, "at": None if at is None else list(at)[:MAX_PLACES]}
    return {"code": code, "message": message, **{key: value for key, value in more.items() if value is not None}}


def found(data_schema, data, *, gaps=(), following=None, anything=True):
    """An answer. `anything` is false if there was nothing to find where it looked, and `gaps` says where it could not look."""
    status = (PARTIAL if gaps else OK) if anything else UNKNOWN if gaps else EMPTY
    return _answer(data_schema, status, data, gaps=gaps, following=following)


def running(data_schema, data, text, done=None, total=None):
    """Work that has not ended. The step goes into data.progress."""
    percent = min(100, 100 * done // total) if done is not None and total else None
    return _answer(data_schema, RUNNING, {**data, "progress": {"text": text, "done": done, "total": total, "percent": percent}})


def failed(data_schema, code, message, *, retry=NO, data=None, gaps=(), **details):
    """No answer. `data` can still have what was done before, and `details` more about the error, such as choices."""
    return _answer(data_schema, ERROR, data, gaps=gaps, error={"code": code, "message": message, "retry": retry, **details})


class Parser(command_help.Parser):
    """Command-line options whose mistakes give an answer too, on standard output. What a person reads goes to standard error."""

    def error(self, message) -> NoReturn:
        if not self._reading:
            self.refused("INVALID_ARGUMENTS", self.sentence(message))
        super().error(message)

    def refused(self, code, message):
        """Say to a program why nothing was started. spt_settings.py calls it too."""
        print(json.dumps(failed(None, code, message)), flush=True)


def parser(argv=None, **options):
    """The options of a command that answers a program only with --json: without it, a mistake is told to a person alone."""
    return (Parser if "--json" in (sys.argv[1:] if argv is None else argv) else command_help.Parser)(**options)
