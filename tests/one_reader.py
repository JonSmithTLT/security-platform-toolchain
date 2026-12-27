"""One reader for every answer of SPT, written from docs/tasks/answers.md alone.

It knows no server, no command and no `data_schema`: a rule for one product here would mean that the form is not one form.
The tests and the checks in the real images read every answer with it, so an answer that needs more than the guide says fails.

As a command it reads every answer in the files and folders that it is given, such as those of a check in a real image:
python3 tests/one_reader.py FOLDER
"""

import json
import os
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

KEYS = {"schema", "data_schema", "status", "gaps", "next", "data", "error"}
WITH_ANSWER = {"ok", "partial", "empty", "unknown"}


class Unreadable(ValueError):
    """An answer that is not as the guide says."""


@dataclass
class Reading:
    status: str
    holds: str | None                                      # what `data` is, such as spt.search/1
    data: dict | None
    lacks: dict = field(default_factory=dict)              # the code of each gap, with its count, or None if nobody counted
    failed: str | None = None                              # the code of the error
    retry: str | None = None
    next: dict | None = None
    progress: tuple | None = None                          # step, done, total, percent
    exit_code: int | None = None                           # of a job
    text: str = ""                                         # for a person

    @property
    def is_none(self):
        """Nothing is there. `unknown` must not be read like this."""
        return self.status == "empty"


def need(condition, what):
    if not condition:
        raise Unreadable(what)


def words(value):
    return isinstance(value, str) and value.strip()


def whole(value):
    return isinstance(value, int) and not isinstance(value, bool)


def number(value):
    return whole(value) or isinstance(value, float)


def read(answer):
    """What an answer says. `answer` is the object, or its text.

    With SPT_ANSWERS_READ, that file gets a line for each: which form was read, with which status and error."""
    if isinstance(answer, (str, bytes)):
        answer = json.loads(answer)
    need(isinstance(answer, dict) and answer.keys() == KEYS, f"not the seven keys: {sorted(answer) if isinstance(answer, dict) else type(answer)}")
    need(answer["schema"] == "spt.answer/1", f"another form: {answer['schema']!r}")
    status, gaps, data, error, after = (answer[key] for key in ("status", "gaps", "data", "error", "next"))
    need(status in WITH_ANSWER | {"running", "error"}, f"another status: {status!r}")
    need(data is None or isinstance(data, dict), "data is no object")
    need(after is None or isinstance(after, dict) and after, "next is no arguments")
    need(after is None or status not in ("running", "error"), f"{status} with a next")
    need(isinstance(gaps, list) and all(isinstance(gap, dict) for gap in gaps), "gaps is no list of objects")
    need(error is None or isinstance(error, dict), "error is no object")
    need(answer["data_schema"] is None or words(answer["data_schema"]), "data_schema is no name")
    need(data is None or answer["data_schema"], "data without its data_schema")
    read_as = Reading(status, answer["data_schema"], data, next=after)

    if status in ("ok", "empty", "running"):
        need(not gaps, f"{status} with gaps")
    if status in ("partial", "unknown"):
        need(gaps, f"{status} without gaps")
    if status != "error":
        need(data is not None and words(answer["data_schema"]), f"{status} without data, or without its data_schema")
    need((status == "error") == (error is not None), "status and error do not agree")

    for gap in gaps:
        need(words(gap.get("code")) and words(gap.get("message")), f"a gap without a code or a message: {gap}")
        places, count = gap.get("at", []), gap.get("count")
        need(isinstance(places, list) and len(places) <= 20 and all(map(words, places)), f"at of {gap['code']}")
        need(count is None or whole(count) and count >= max(1, len(places)), f"count of {gap['code']}")
        need(gap.get("percent") is None or number(gap["percent"]) and 0 <= gap["percent"] <= 100, f"percent of {gap['code']}")
        known = read_as.lacks.get(gap["code"], 0)
        read_as.lacks[gap["code"]] = None if count is None or known is None else known + count
    if error is not None:
        need(words(error.get("code")) and words(error.get("message")) and error.get("retry") in ("same", "restart", "no"), f"error: {error}")
        read_as.failed, read_as.retry = error["code"], error["retry"]
    if status == "running":
        step = data.get("progress")
        need(isinstance(step, dict) and words(step.get("text")) and {"done", "total", "percent"} <= step.keys(), f"running without its progress: {step}")
        done, total, percent = step["done"], step["total"], step["percent"]
        need(all(value is None or number(value) for value in (done, total, percent)), f"progress: {step}")
        need(percent is None or 0 <= percent <= 100 and (total is None or done is not None), f"progress: {step}")
        read_as.progress = step["text"], done, total, percent
    job = (data or {}).get("job")
    if isinstance(job, dict):
        need(whole(job.get("exit_code")), "a job without its exit code")
        read_as.exit_code = job["exit_code"]

    if error:
        read_as.text = f"failed: {error['code']}, {error['message']}"
    else:
        read_as.text = status + (", but: " + " ".join(gap["message"] for gap in gaps) if gaps else "") + (" There is another page." if after else "")
    if seen := os.environ.get("SPT_ANSWERS_READ"):
        with open(seen, "a", encoding="utf-8") as file:
            file.write(f"{read_as.holds}\t{status}\t{read_as.failed or ''}\n")
    return read_as


def pages(ask, arguments, limit=1000):
    """Every page of an answer. `ask` takes arguments and gives an answer. Each `next` is sent as it is.

    Work that goes on gives all rows again, so its earlier pages are dropped."""
    found = []
    for _ in range(limit):
        page = read(ask(arguments))
        found.append(page)
        if page.next is None:
            return found
        if (page.data or {}).get("unfinished") is True and "cursor" not in page.next:
            found.clear()                     # The same question can be the way on, so only the limit ends this.
        else:
            need(page.next != arguments, "next asks for the same page again")
        arguments = page.next
    raise Unreadable(f"no last page after {limit}")


def options(after):
    """The arguments in `next` as the options of a command: true is the option alone, and a list is the option once for each item."""
    out = []
    for name, value in after.items():
        option = "--" + name.replace("_", "-")
        for item in value if isinstance(value, list) else [value]:
            out += [option] if item is True else [] if item is False or item is None else [f"{option}={item}"]
    return out


def inside(value):
    """The answers in a JSON value: itself, or parts of it, such as those of a list."""
    if isinstance(value, dict) and value.get("schema") == "spt.answer/1":
        yield value
    elif isinstance(value, (dict, list)):
        for part in value.values() if isinstance(value, dict) else value:
            yield from inside(part)


def kept(places):
    """Every answer in these files and folders, with its file. One can be the whole file, a part of it, or in a line of it.

    A file that names the form and has no answer, such as one that was cut off, comes with None."""
    for place in places:
        if not place.exists():
            yield place, None
        for file in sorted(place.rglob("*")) if place.is_dir() else [place]:
            if file.is_symlink() or not file.is_file() or file.suffix not in (".json", ".jsonl", ".log"):
                continue
            text = file.read_text(encoding="utf-8", errors="replace")
            if '"spt.answer/1"' not in text:
                continue
            answers = 0
            for part in ([text] if file.suffix == ".json" else []) + text.splitlines():
                try:
                    found = json.loads(part)
                except ValueError:
                    continue
                for answer in inside(found):
                    yield file, answer
                    answers += 1
                if part is text:
                    break
            if not answers:
                yield file, None


def main():
    seen, wrong = Counter(), []
    for file, answer in kept(map(Path, sys.argv[1:])):
        try:
            need(answer is not None, "not there, or cut off")
            said = read(answer)
            seen[said.holds or "refused before", said.status] += 1
        except Unreadable as error:
            wrong.append(f"{file}: {error}")
    for (holds, status), count in sorted(seen.items()):
        print(f"{holds:32}{status:10}{count}")
    print(*wrong, sep="\n", end="\n" * bool(wrong))
    return "The one reader cannot read every answer" if wrong else None if seen else "There is no answer here"


if __name__ == "__main__":
    sys.exit(main())
