"""Turn a protocol campaign's failed checks into findings, for commands/qa_protocol.py.

One finding stands for one kind of failure in one place: the check that failed, the message path, and the
field that was changed. Repeats are counted, not listed again. The key and its fingerprint hold nothing
that differs between two jobs of one campaign (no case number, port, job ID or script hash), so findings
of several jobs can be compared by fingerprint.

A check's text may quote what the target sent, so it never goes into a finding as it is. Only the fixed
words of the campaign script do: the longest string literal of a log_fail(...) or BoofuzzFailure(...)
call that the text starts with. The full text stays in the raw log and the boofuzz database.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

# Caps of one job. Past MAX_FINDINGS, further kinds of failure are counted in one extra finding.
MAX_FINDINGS = 200
MAX_EXAMPLE_CASES = 10
NAME_CHARS = 200
CHECK_CHARS = 120
RULE_SLUG_CHARS = 60

FINGERPRINT_NAME = "sptProtocolFailure/v1"
UNNAMED_RULE = "unnamed-check"
UNNAMED_CHECK = "a check whose text does not start with fixed words"
BEYOND_LIMIT_RULE = "failures-beyond-finding-limit"
UNREACHABLE_RULE = "target-unreachable"

# boofuzz 0.4.2's own failure texts, by their fixed start (boofuzz/constants.py and sessions/session.py).
BOOFUZZ_FAILURES = (
    ("Target connection reset", "boofuzz-connection-reset", "the target reset the connection"),
    ("Target connection lost", "boofuzz-connection-lost", "the connection to the target was lost"),
    ("Cannot connect to target", "boofuzz-connect-failed", "boofuzz could not connect to the target"),
    ("Nothing received from target", "boofuzz-no-reply", "the target sent no reply"),
)
# The calls whose text becomes a failure: a check's log_fail, and an exception raised in a callback.
FAILURE_CALLS = {"log_fail", "BoofuzzFailure"}

_KEY_RE = re.compile(r"[0-9a-f]{64}")
_RULE_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def plain_text(value: Any, limit: int) -> str:
    """One line of printable characters: no control, bidi or zero-width characters. A cut is marked."""
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in str(value)).split())
    return text if len(text) <= limit else f"{text[:limit]}... [{len(text) - limit} more characters]"


def check_literals(script: Path) -> tuple[str, ...]:
    """The string literals inside the script's failure calls, longest first.

    Empty for a script that does not parse: its checks are then reported as unnamed.
    """
    found: set[str] = set()
    try:
        tree = ast.parse(script.read_bytes())
    except (SyntaxError, ValueError):
        return ()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if name not in FAILURE_CALLS:
            continue
        for argument in [*node.args, *(keyword.value for keyword in node.keywords)]:
            for part in ast.walk(argument):
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    # The part before a "%s" or "{}" is fixed too.
                    found.update((part.value, re.split(r"[%{]", part.value, maxsplit=1)[0]))
    return tuple(sorted(filter(_check_name, found), key=lambda text: (-len(text), text)))


def _check_name(literal: str) -> str:
    """The words of a literal, without the punctuation that leads to a value. Empty when there are none."""
    name = plain_text(literal, CHECK_CHARS).rstrip(" :=,;-([{<'\"`")
    return name if len(name) >= 3 and any(ch.isalpha() for ch in name) else ""


def classify(description: str, literals: tuple[str, ...]) -> tuple[str, str]:
    """(rule ID, check name) of a failure text."""
    for start, rule_id, check in BOOFUZZ_FAILURES:
        if description.startswith(start):
            return rule_id, check
    for literal in literals:
        if description.startswith(literal):
            check = _check_name(literal)
            slug = re.sub(r"[^a-z0-9]+", "-", check.lower()).strip("-")
            if not slug or not check.isascii() or len(slug) > RULE_SLUG_CHARS or len(literal) > CHECK_CHARS:
                digest = hashlib.sha256(literal.encode("utf-8", "surrogatepass")).hexdigest()[:8]
                slug = f"{slug[:RULE_SLUG_CHARS]}-{digest}".replace("--", "-").strip("-")
            return f"check-{slug}", check
    return UNNAMED_RULE, UNNAMED_CHECK


def parse_case_name(name: str) -> tuple[str, tuple[str, ...]]:
    """(message path, changed fields) of a boofuzz case name, such as "set->get:[get.key:4, get.end:0]".

    ("", ()) when the name has another form.
    """
    path, bracket, rest = name.partition(":[")
    if not path or not bracket or not rest.endswith("]"):
        return "", ()
    fields = set()
    for item in rest[:-1].split(", "):
        field, _, index = item.rpartition(":")
        if not field or not index.isdigit():
            return "", ()
        fields.add(field)
    return path, tuple(sorted(fields))


def fingerprint(protocol: str, rule_id: str, message_path: str = "", fields: tuple[str, ...] = ()) -> str:
    parts = json.dumps([protocol, rule_id, message_path, list(fields)], separators=(",", ":"))
    return hashlib.sha256(parts.encode("ascii")).hexdigest()


class FailureGroups:
    """Counts failed checks by kind and place, with bounded memory."""

    def __init__(self, protocol: str, literals: tuple[str, ...] = ()) -> None:
        self._protocol = protocol
        self._literals = literals
        self._groups: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
        self._case: Any = None
        self._case_keys: set[tuple[str, str, tuple[str, ...]]] = set()
        self.failed_checks = 0
        self.beyond_limit = 0

    def _key(self, rule_id: str, path: str, fields: tuple[str, ...]) -> tuple[str, str, tuple[str, ...]]:
        # After every single field, boofuzz changes several fields at once. Such a case belongs to the
        # finding of one of its fields when that field alone already failed the same check.
        for field in fields:
            if (rule_id, path, (field,)) in self._groups:
                return rule_id, path, (field,)
        return rule_id, path, fields

    def add(self, description: Any, case: Any, index: int, name: str) -> None:
        """Count one failed check of a case. A check that fails twice in one case counts once."""
        rule_id, check = classify(str(description), self._literals)
        path, fields = parse_case_name(name)
        key = self._key(rule_id, path, fields)
        if case != self._case:
            self._case, self._case_keys = case, set()
        if key in self._case_keys:
            return
        self._case_keys.add(key)
        self.failed_checks += 1
        group = self._groups.get(key)
        if group is None:
            if len(self._groups) >= MAX_FINDINGS:
                self.beyond_limit += 1
                return
            group = self._groups[key] = {
                "key": fingerprint(self._protocol, *key),
                "rule_id": rule_id,
                "check": check,
                "message_path": plain_text(path, NAME_CHARS),
                "fields": [plain_text(field, NAME_CHARS) for field in key[2]],
                "occurrences": 0,
                "cases_with_other_fields": 0,
                "example_cases": [],
            }
        group["occurrences"] += 1
        group["cases_with_other_fields"] += len(fields) > len(key[2])
        if len(group["example_cases"]) < MAX_EXAMPLE_CASES:
            group["example_cases"].append(
                {"id": f"case-{index:04d}", "index": index, "name": plain_text(name, NAME_CHARS)}
            )

    def export(self) -> dict[str, Any]:
        return {
            "failed_checks": self.failed_checks,
            "beyond_limit": self.beyond_limit,
            "groups": list(self._groups.values()),
        }


def _is_count(value: Any, low: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def _group_error(group: Any, failure_count: int) -> str:
    if not isinstance(group, dict):
        return "a group is not an object"
    if not (isinstance(group.get("key"), str) and _KEY_RE.fullmatch(group["key"])):
        return "a group has no key"
    if not (isinstance(group.get("rule_id"), str) and _RULE_RE.fullmatch(group["rule_id"])):
        return "a group has no rule_id"
    if not all(isinstance(group.get(name), str) for name in ("check", "message_path")):
        return "a group does not name its check and message"
    fields = group.get("fields")
    if not isinstance(fields, list) or not all(isinstance(field, str) for field in fields):
        return "a group's fields are not a list of names"
    count, cases = group.get("occurrences"), group.get("example_cases")
    if not _is_count(count, 1) or count > failure_count:
        return "a group's occurrences do not fit the failure count"
    if not _is_count(group.get("cases_with_other_fields")) or group["cases_with_other_fields"] > count:
        return "a group's cases_with_other_fields is not a count of its cases"
    if not isinstance(cases, list) or len(cases) != min(count, MAX_EXAMPLE_CASES):
        return "a group's example cases do not fit its occurrences"
    for case in cases:
        if not (isinstance(case, dict) and isinstance(case.get("id"), str) and isinstance(case.get("name"), str)
                and _is_count(case.get("index"))):
            return "an example case is malformed"
    return ""


def checked_groups(data: Any, failure_count: int) -> dict[str, Any]:
    """The exported groups, or ValueError when they are malformed or do not account for every failure."""
    if not isinstance(data, dict) or not isinstance(data.get("groups"), list):
        raise ValueError("no failure groups")
    groups, checks, beyond = data["groups"], data.get("failed_checks"), data.get("beyond_limit")
    if not _is_count(checks) or not _is_count(beyond):
        raise ValueError("the failure groups have no counts")
    for group in groups:
        error = _group_error(group, failure_count)
        if error:
            raise ValueError(error)
    if len(groups) > MAX_FINDINGS or len({group["key"] for group in groups}) != len(groups):
        raise ValueError("too many or repeated groups")
    if sum(group["occurrences"] for group in groups) + beyond != checks:
        raise ValueError("the groups do not add up to the failed checks")
    # Every failing case failed at least one check, and no failed check is without a failing case.
    if checks < failure_count or (failure_count == 0 and checks):
        raise ValueError(f"{checks} failed checks do not account for {failure_count} failing cases")
    return data


def _logical_locations(path: str, fields: list[str]) -> list[dict[str, str]]:
    if not path:
        return []
    message = path.rsplit("->", 1)[-1]
    places = [{"name": message, "fully_qualified_name": path, "kind": "message"}]
    for field in fields:
        places.append({
            "name": field.removeprefix(f"{message}.") or field,
            "fully_qualified_name": f"{path}:{field}",
            "kind": "field",
        })
    return places


def _cases(count: int) -> str:
    return "1 case" if count == 1 else f"{count} cases"


def _group_finding(group: dict[str, Any]) -> dict[str, Any]:
    count, path, fields = group["occurrences"], group["message_path"], group["fields"]
    first = group["example_cases"][0]
    named = group["rule_id"] != UNNAMED_RULE
    if path:
        where = f"Message {path}, changed field{'s' if len(fields) > 1 else ''} {', '.join(fields)}"
        if group["cases_with_other_fields"]:
            where += f" ({_cases(group['cases_with_other_fields'])} changed other fields too)"
    else:
        where = "The case name does not say which message and field were changed"
    finding: dict[str, Any] = {
        "id": f"failure-{group['key'][:16]}",
        "title": f"Protocol check failed: {group['check']}",
        "severity": "high",
        "confidence": "low",
        "rule_id": group["rule_id"],
        "message": (f'{_cases(count)} failed the check "{group["check"]}".' if named
                    else f"{_cases(count)} failed {UNNAMED_CHECK} in the campaign script.")
        + f" {where}. First case: {first['id']} {first['name']}. This is a lead, not a confirmed bug: the "
        "failure was not replayed. The check's full text and the bytes sent and received are in "
        "raw/boofuzz-results/run-boofuzz.db; they are left out here because they can hold target data.",
        "occurrences": count,
        "cases_with_other_fields": group["cases_with_other_fields"],
        "check": group["check"],
        "message_path": path,
        "fields": fields,
        "first_case": first,
        "example_cases": group["example_cases"],
        "example_cases_omitted": count - len(group["example_cases"]),
        "partial_fingerprints": {FINGERPRINT_NAME: group["key"]},
    }
    places = _logical_locations(path, fields)
    if places:
        finding["logical_locations"] = places
    return finding


def build_findings(groups: dict[str, Any], protocol: str) -> list[dict[str, Any]]:
    """The findings of checked groups, in the order in which each first failed."""
    findings = [_group_finding(group) for group in groups["groups"]]
    if groups["beyond_limit"]:
        findings.append({
            "id": BEYOND_LIMIT_RULE,
            "title": "More kinds of failure than one job lists",
            "severity": "high",
            "confidence": "low",
            "rule_id": BEYOND_LIMIT_RULE,
            "message": f"This job lists {MAX_FINDINGS} kinds of failure. {groups['beyond_limit']} more failed checks, "
            "of other kinds or in other fields, are only counted here. raw/boofuzz-results/run-boofuzz.db holds them "
            "all. Each is a lead, not a confirmed bug.",
            "occurrences": groups["beyond_limit"],
            "partial_fingerprints": {FINGERPRINT_NAME: fingerprint(protocol, BEYOND_LIMIT_RULE)},
        })
    return findings


def unreachable_finding(protocol: str, target: str, connect_retries: int) -> dict[str, Any]:
    return {
        "id": UNREACHABLE_RULE,
        "title": "The target stopped accepting connections",
        "severity": "high",
        "confidence": "medium",
        "rule_id": UNREACHABLE_RULE,
        "message": f"boofuzz could not connect to {target} when the run ended ({connect_retries} failed connects). "
        "The target may have crashed or hung; raw/target.log holds its output when SPT started it. This is a "
        "lead, not a confirmed bug.",
        "occurrences": 1,
        "partial_fingerprints": {FINGERPRINT_NAME: fingerprint(protocol, UNREACHABLE_RULE)},
    }
