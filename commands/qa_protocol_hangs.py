"""Values that hang the target: which one is blamed, and when a campaign goes on without it.

boofuzz's own limit for a field that keeps failing cannot help with a hang. It counts against the field that it changes
last, and it only knows the case in which the hang was noticed, which is a later one.

A hang is blamed on the first case whose connection the client closed and the target did not: there the target got stuck
(open_connections). A server that only gives no answer to wrong messages closes them. HangRule counts these cases for each
value that they changed. A value that was answered before is innocent while the case has another one. It holds nothing but its document, which the campaign's state keeps from job to job.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import qa_protocol_findings

# With fewer connections left open, a server is only slow to close them.
LEAST_OPEN = 5
# So many blamed hangs give a value up. More when the value was only in the case that was answered just before: a server
# can answer first and hang then, but most often that case is innocent.
HANGS, HANGS_AFTER_ANSWER = 2, 3
# So many values of a field give the field up, unless this many of its cases were answered between one and the next, or it
# has as many values that did not hang the target.
# With so many bad ones in a row it goes all the same: then its good values hang the target together with others.
FIELD_VALUES, FIELD_ANSWERS, FIELD_MOST = 6, 10, 20
# Of what is not given up, only the latest stay.
MAX_OPEN_ENTRIES = 200
# So many values that did not hang the target are remembered, those of the latest cases.
MAX_GOOD = 5000

Value = tuple[str, int]


def open_connections(port: int, proc_net: Path) -> list[int]:
    """The client's ports of the connections to this port that the client closed and the target did not (CLOSE_WAIT)."""
    found, local = [], f":{port:04X}"
    for name in ("tcp", "tcp6"):
        try:
            with open(proc_net / name, encoding="ascii") as lines:
                next(lines, None)
                for line in lines:
                    fields = line.split(None, 4)
                    if len(fields) > 3 and fields[3] == "08" and fields[1].endswith(local):
                        found.append(int(fields[2].rpartition(":")[2], 16))
        except (OSError, ValueError):
            continue  # no IPv6, or not readable: then nobody is blamed
    return found


def stuck_case(silent: list[tuple[int, int]], still_open: list[int], own: int = 0) -> int | None:
    """The case where the target got stuck. silent: (case, client's port) of each case since the last answer, in order.

    own: how many more connections are open that were SPT's own. They show too that the target closes none now, and they take
    the room of cases in its queue."""
    if len(still_open) + own < LEAST_OPEN or len(still_open) > 2 * len(silent):
        return None  # or the target never closes a connection
    ports = set(still_open)
    return next((case for case, port in silent if port in ports), None)


def checked(doc: Any) -> dict[str, Any]:
    """The document of a HangRule, or ValueError."""
    def _count(value: Any, low: int = 0) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value >= low

    values, fields = (doc.get("values"), doc.get("fields")) if isinstance(doc, dict) else (None, None)
    if not isinstance(values, list) or not isinstance(fields, list):
        raise ValueError("the hangs of the campaign are malformed")
    for entry in (*values, *fields):
        if not (isinstance(entry, dict) and isinstance(entry.get("field"), str) and isinstance(entry.get("given_up"), bool)
                and all(_count(entry.get(name)) for name in ("hangs", "cases_skipped", "first_case"))):
            raise ValueError("a hang of the campaign is malformed")
    if not (all(_count(entry.get("value")) and isinstance(entry.get("direct"), bool) for entry in values)
            and all(_count(entry.get("answers")) and isinstance(entry.get("values"), list) and all(map(_count, entry["values"]))
                    for entry in fields)):
        raise ValueError("a hang of the campaign is malformed")
    good = doc.get("good", [])
    if not (isinstance(good, list) and all(isinstance(item, list) and len(item) == 2 and isinstance(item[0], str) and _count(item[1])
                                           for item in good)):
        raise ValueError("the good values of the campaign are malformed")
    return doc


class HangRule:
    def __init__(self, doc: dict[str, Any] | None = None) -> None:
        doc = doc or {"values": [], "fields": []}
        self._values: dict[Value, dict[str, Any]] = {(entry["field"], entry["value"]): dict(entry) for entry in doc["values"]}
        self._fields: dict[str, dict[str, Any]] = {entry["field"]: dict(entry) for entry in doc["fields"]}
        self._good: dict[Value, None] = {(field, number): None for field, number in doc.get("good", [])}

    def export(self) -> dict[str, Any]:
        return {"values": [dict(entry) for entry in self._values.values()], "fields": [dict(entry) for entry in self._fields.values()],
                "good": [list(value) for value in self._good]}

    def answered(self, values: list[Value]) -> None:
        """A case with these values was answered."""
        for field, _ in values:
            if field in self._fields:
                self._fields[field]["answers"] += 1

    def clear(self, values: list[Value]) -> None:
        """A case with these values was answered, and so was the next one: they do not hang the target."""
        for value in values:
            if value in self._values and not self._values[value]["given_up"]:
                del self._values[value]
            self._good.pop(value, None)
            self._good[value] = None  # the latest is the last
        while len(self._good) > MAX_GOOD:
            del self._good[next(iter(self._good))]

    def blame(self, case: int, values: list[Value], before: tuple[int, list[Value]] | None) -> None:
        """The target got stuck in this case. before: the answered case just before it, if nothing came between."""
        earlier = [value for value in before[1] if value not in values and value not in self._good] if before is not None else []
        # With only good values, it is what they do together, unless the case before is a better reason.
        suspects = [value for value in values if value not in self._good] or ([] if earlier else values)
        for value in suspects:
            self._hang(value, case, direct=True, alone=len(values) == 1)
        for value in earlier:
            self._hang(value, before[0], direct=False, alone=False)
        for entries in (self._values, self._fields):
            waiting = [key for key, entry in entries.items() if not entry["given_up"]]
            for key in waiting[:max(0, len(waiting) - MAX_OPEN_ENTRIES)]:
                del entries[key]

    def _hang(self, value: Value, case: int, *, direct: bool, alone: bool) -> None:
        field, number = value
        entry = self._values.pop(value, None) or {
            "field": field, "value": number, "hangs": 0, "direct": False, "given_up": False, "cases_skipped": 0, "first_case": case}
        self._values[value] = entry  # the latest is the last
        entry["hangs"] += 1
        entry["direct"] = entry["direct"] or direct
        entry["given_up"] = entry["given_up"] or entry["hangs"] >= (HANGS if entry["direct"] else HANGS_AFTER_ANSWER)
        if entry["given_up"]:
            self._good.pop(value, None)
        if entry["given_up"] or (direct and alone):
            self._count_field(field, number, entry)

    def _count_field(self, field: str, number: int, value: dict[str, Any]) -> None:
        entry = self._fields.pop(field, None)
        if entry is None or (not entry["given_up"] and entry["answers"] >= FIELD_ANSWERS):
            entry = {"field": field, "values": [], "answers": 0, "hangs": 0, "given_up": False, "cases_skipped": 0,
                     "first_case": value["first_case"]}
        self._fields[field] = entry
        entry["answers"] = 0
        if number not in entry["values"]:
            entry["values"].append(number)
        entry["hangs"] = sum(self._values[field, item]["hangs"] for item in entry["values"] if (field, item) in self._values)
        entry["given_up"] = entry["given_up"] or len(entry["values"]) >= min(FIELD_MOST, max(
            FIELD_VALUES, 1 + sum(name == field for name, _ in self._good)))

    def skips(self, values: list[Value]) -> bool:
        """Whether a case with these values is not to run. It is counted then."""
        for value in values:
            for entry in (self._fields.get(value[0]), self._values.get(value)):
                if entry is not None and entry["given_up"]:
                    entry["cases_skipped"] += 1
                    return True
        return False


def given_up(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """For the report: each field and each value that the campaign goes on without."""
    fields = [entry for entry in doc["fields"] if entry["given_up"]]
    names = {entry["field"] for entry in fields}
    values = [entry for entry in doc["values"] if entry["given_up"] and (entry["field"] not in names or entry["cases_skipped"])]
    return [{"field": qa_protocol_findings.plain_text(entry["field"], qa_protocol_findings.NAME_CHARS), "value": entry.get("value"),
             **{name: entry[name] for name in ("hangs", "cases_skipped", "first_case")}} for entry in (*fields, *values)]


def explain(findings: list[dict[str, Any]], given: list[dict[str, Any]], most: int = 5) -> None:
    """Say in the finding of a target that no longer answered what the campaign goes on without."""
    if not given:
        return
    parts = [("all values of " if item["value"] is None else f"value {item['value']} of ") + item["field"]
             + f" after {item['hangs']} hangs, and skipped {item['cases_skipped']} cases" for item in given[:most]]
    more = f"; and {len(given) - most} more, see given_up" if len(given) > most else ""
    for finding in findings:
        if finding["rule_id"] == qa_protocol_findings.NOT_ANSWERING_RULE and "carried_from" not in finding:
            finding["message"] += f" SPT gave up {'; '.join(parts)}{more}."
            return
