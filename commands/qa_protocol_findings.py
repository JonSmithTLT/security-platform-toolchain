"""Turn a protocol campaign's failed checks into findings, for commands/qa_protocol.py.

One finding stands for one kind of failure in one place: the check that failed, the message path, and the
field that was changed. Repeats are counted, not listed again. The key and its fingerprint hold nothing
that differs between two jobs of one campaign (no case number, port, job ID or script hash), so findings
of several jobs can be compared by fingerprint.

A check's text may quote what the target sent, so it never goes into a finding as it is. Only the fixed
words of the campaign script do: the longest string literal of a log_fail(...) or BoofuzzFailure(...)
call that the text starts with. The full text stays in the traffic records and the boofuzz database.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

# Caps of one job. Past MAX_FINDINGS, further failures of other kinds or in other places are counted in one
# extra finding.
MAX_FINDINGS = 200
# How many single-field failures of earlier jobs the campaign state keeps for a resume.
MAX_KNOWN_KEYS = 1000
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
# The calls whose text becomes a failure: a check's log_fail, and a BoofuzzFailure raised in a message
# callback (session.connect). boofuzz logs one raised in a post-test-case callback as an error instead.
FAILURE_CALLS = {"log_fail", "BoofuzzFailure"}

# How much of the traffic before a failing case is kept: every record since the target's start, the records
# just before the case, or only the case.
SEQUENCE_LEVELS = ("complete", "window", "case_only")
START_STATES = ("clean", "unknown")
# Where the state directory has a copy of the case. Only the campaign state has these, never a finding.
COPY_KEYS = ("copy_file", "copy_offset", "copy_bytes")
# Why a finding of an earlier job is reported by a later one, and the end of its ID.
CARRIED_REASONS = {"killed": "from-killed-job", "error": "from-failed-job"}

_KEY_RE = re.compile(r"[0-9a-f]{64}")
_RULE_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# One changed field of a case name and its mutation number. A field name may itself hold ", " or ":".
_CASE_FIELD_RE = re.compile(r"(.+?):[0-9]+(?:, (?=.)|\Z)", re.DOTALL)


def plain_text(value: Any, limit: int) -> str:
    """One line of printable characters: no control, bidi or zero-width characters. A cut is marked."""
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in str(value)).split())
    return text if len(text) <= limit else f"{text[:limit]}... [{len(text) - limit} more characters]"


def _own_literals(node: ast.expr) -> Iterator[str]:
    """The string literals that are part of a text itself, not of a lookup or call that computes a value."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            yield node.value
    elif isinstance(node, ast.JoinedStr):
        for value in node.values:
            if isinstance(value, ast.Constant):
                yield str(value.value)
    elif isinstance(node, ast.BinOp):
        yield from _own_literals(node.left)
        if isinstance(node.op, ast.Add):
            yield from _own_literals(node.right)
    elif isinstance(node, ast.IfExp):
        yield from _own_literals(node.body)
        yield from _own_literals(node.orelse)
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        yield from _own_literals(node.func.value)


def check_literals(script: Path) -> tuple[str, ...]:
    """The string literals of the texts in the script's failure calls, longest first.

    Empty for a script that does not parse: its checks are then reported as unnamed.
    """
    found: set[str] = set()
    try:
        tree = ast.parse(script.read_bytes())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name not in FAILURE_CALLS:
                continue
            for argument in [*node.args, *(keyword.value for keyword in node.keywords)]:
                for text in _own_literals(argument):
                    # The part before a "%s" or "{}" is fixed too.
                    found.update((text, re.split(r"[%{]", text, maxsplit=1)[0]))
    except (SyntaxError, ValueError, RecursionError):
        return ()
    return tuple(sorted(filter(_check_name, found), key=lambda text: (-len(text), text)))


def _check_name(literal: str) -> str:
    """The words of a literal, without the punctuation that leads to a value. Empty when there are none.

    A trailing "=" or "<" stays: it can be a comparison, and "size <" is not the check "size >".
    """
    name = plain_text(literal, CHECK_CHARS).rstrip(" :,;-([{'\"`")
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
            # A slug that lost more than spaces and case gets a digest: "status != 200" is not "status == 200".
            plain = check.isascii() and re.fullmatch(r"[a-z0-9 ]+", check.lower()) is not None
            if not plain or len(slug) > RULE_SLUG_CHARS or len(literal) > CHECK_CHARS:
                # The whole literal only when the name is cut: "Size != " and "size !=" are the same words.
                words = literal if len(literal) > CHECK_CHARS else check.lower()
                digest = hashlib.sha256(words.encode("utf-8", "surrogatepass")).hexdigest()[:8]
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
    body, fields, at = rest[:-1], set(), 0
    while at < len(body):
        item = _CASE_FIELD_RE.match(body, at)
        if item is None:
            return "", ()
        fields.add(item[1])
        at = item.end()
    return (path, tuple(sorted(fields))) if fields else ("", ())


def fingerprint(protocol: str, rule_id: str, message_path: str = "", fields: tuple[str, ...] = ()) -> str:
    parts = json.dumps([protocol, rule_id, message_path, list(fields)], separators=(",", ":"))
    return hashlib.sha256(parts.encode("ascii")).hexdigest()


class FailureGroups:
    """Counts failed checks by kind and place, with bounded memory.

    known holds the keys of single fields that already failed a check in earlier jobs of the campaign.
    """

    def __init__(self, protocol: str, literals: tuple[str, ...] = (), known: Iterable[str] = ()) -> None:
        self._protocol = protocol
        self._literals = literals
        self._known = frozenset(known)
        # By fingerprint, so that groups read back from the campaign state continue with the same keys.
        self._groups: dict[str, dict[str, Any]] = {}
        self._case: Any = None
        self._case_keys: set[str] = set()
        self.failed_checks = 0
        self.beyond_limit = 0

    def classify(self, description: Any) -> tuple[str, str]:
        return classify(str(description), self._literals)

    def case_keys(self, case: Any) -> list[str]:
        """The keys that this case already counted."""
        return sorted(self._case_keys) if case == self._case else []

    def restore(self, exported: dict[str, Any], case: Any = None, case_keys: Iterable[str] = ()) -> None:
        """Continue from checked groups of an earlier export, and from the keys its latest case had counted."""
        self._groups = {group["key"]: group for group in exported["groups"]}
        self.failed_checks, self.beyond_limit = exported["failed_checks"], exported["beyond_limit"]
        self._case, self._case_keys = case, set(case_keys)

    def _key(self, rule_id: str, path: str, fields: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
        """(the group's fingerprint, its fields)."""
        # After every single field, boofuzz changes several fields at once. Such a case belongs to the
        # finding of one of its fields when that field alone already failed the same check, in this job or
        # in an earlier one: a resumed job no longer runs the cases with a single field.
        for field in fields:
            single = fingerprint(self._protocol, rule_id, path, (field,))
            if single in self._groups or single in self._known:
                return single, (field,)
        return fingerprint(self._protocol, rule_id, path, fields), fields

    def add(self, description: Any, case: Any, index: int, name: str, evidence: dict[str, Any] | None = None) -> bool:
        """Count one failed check of a case, and say whether the case became an example of its group.

        A check that fails twice in one case counts once.

        evidence says where the case's traffic records are. It is kept with an example case and is never
        part of the key.
        """
        rule_id, check = self.classify(description)
        path, fields = parse_case_name(name)
        key, key_fields = self._key(rule_id, path, fields)
        if case != self._case:
            self._case, self._case_keys = case, set()
        if key in self._case_keys:
            return False
        self._case_keys.add(key)
        self.failed_checks += 1
        group = self._groups.get(key)
        if group is None:
            if len(self._groups) >= MAX_FINDINGS:
                self.beyond_limit += 1
                return False
            group = self._groups[key] = {
                "key": key,
                "rule_id": rule_id,
                "check": check,
                "message_path": plain_text(path, NAME_CHARS),
                "fields": [plain_text(field, NAME_CHARS) for field in key_fields],
                "occurrences": 0,
                "cases_with_other_fields": 0,
                "example_cases": [],
            }
        group["occurrences"] += 1
        group["cases_with_other_fields"] += len(fields) > len(key_fields)
        if len(group["example_cases"]) >= MAX_EXAMPLE_CASES:
            return False
        example = {"id": f"case-{index:04d}", "index": index, "name": plain_text(name, NAME_CHARS)}
        if evidence is not None:
            example["evidence"] = evidence
        group["example_cases"].append(example)
        return True

    def export(self) -> dict[str, Any]:
        return {
            "failed_checks": self.failed_checks,
            "beyond_limit": self.beyond_limit,
            "groups": list(self._groups.values()),
        }


def checked_known_keys(value: Any) -> list[str]:
    """The single-field keys that a state file or a file for the session child holds, or ValueError."""
    if not isinstance(value, list) or len(value) > MAX_KNOWN_KEYS:
        raise ValueError(f"the known failures are not a list of at most {MAX_KNOWN_KEYS} keys")
    if not all(isinstance(key, str) and _KEY_RE.fullmatch(key) for key in value):
        raise ValueError("a known failure is not a key")
    return value


def merged_known_keys(known: list[str], groups: dict[str, Any]) -> tuple[list[str], int]:
    """(the known keys and those of this job's single-field groups, how many the cap left out)."""
    merged = list(dict.fromkeys([*known, *(g["key"] for g in groups["groups"] if len(g["fields"]) == 1)]))
    return merged[:MAX_KNOWN_KEYS], max(0, len(merged) - MAX_KNOWN_KEYS)


def _is_count(value: Any, low: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def evidence_error(value: Any) -> str:
    """What is wrong with a reference to a case's traffic records, or an empty string."""
    if not isinstance(value, dict):
        return "an evidence reference is not an object"
    records = value.get("records")
    if not (isinstance(records, list) and len(records) == 2 and all(_is_count(item, 1) for item in records)
            and records[0] <= records[1]):
        return "an evidence reference has no record range"
    if not all(_is_count(value.get(name), low) for name, low in (("segment", 1), ("part", 1), ("offset", 0), ("gaps", 0))):
        return "an evidence reference does not say where its records are"
    if not _is_count(value.get("sequence_from"), 1) or value["sequence_from"] > records[0]:
        return "an evidence reference has no start of its sequence"
    if value.get("sequence") not in SEQUENCE_LEVELS or value.get("clean_start") not in START_STATES:
        return "an evidence reference does not say how much of its sequence is kept"
    if not all(isinstance(value.get(name, ""), str) for name in ("file", "file_sha256", "file_omitted")):
        return "an evidence reference has a malformed file"
    if any(name in value for name in COPY_KEYS) and not all(
            _is_count(value.get(name), low) for name, low in zip(COPY_KEYS, (1, 0, 1), strict=True)):
        return "an evidence reference does not say where its copy is"
    return ""


def checked_target_lost(value: Any) -> dict[str, Any] | None:
    """None, or what a job says of a target that no longer accepted connections when it ended, or ValueError.

    connect_retries: failed connects. last_case: the last case that sent data, with its evidence, None when unknown.
    """
    if value is None:
        return None
    if not isinstance(value, dict) or not _is_count(value.get("connect_retries")):
        raise ValueError("a lost target has no count of failed connects")
    case = value.get("last_case", "")
    if case is not None:
        if not (isinstance(case, dict) and _is_count(case.get("index")) and isinstance(case.get("name"), str)):
            raise ValueError("a lost target has a malformed last case")
        error = evidence_error(case["evidence"]) if "evidence" in case else ""
        if error:
            raise ValueError(error)
    return value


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
        error = evidence_error(case["evidence"]) if "evidence" in case else ""
        if error:
            return error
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
        place = {
            "name": field.removeprefix(f"{message}.") or field,
            "fully_qualified_name": f"{path}:{field}",
            "kind": "field",
        }
        # Two long names can be the same once they are cut, and SARIF wants each place once.
        if place not in places:
            places.append(place)
    return places


def _cases(count: int) -> str:
    return "1 case" if count == 1 else f"{count} cases"


def _where_the_bytes_are(evidence: dict[str, Any] | None, earlier_job: bool) -> str:
    if evidence is None:
        return (f"The check's full text and the bytes sent and received are in {_database(earlier_job)}; "
                "they are left out here because they can hold target data.")
    place = f"(segment {evidence['segment']}, records {evidence['records'][0]} to {evidence['records'][1]})"
    if evidence.get("file"):
        return (f"The first case's bytes sent and received, and the check's full text, are in {evidence['file']} "
                f"{place}; they are left out here because they can hold target data.")
    return (f"The first case's records {place} are not in this job's artifacts "
            f"({evidence.get('file_omitted') or 'not copied'}); raw/segments/index.json says more.")


def _database(earlier_job: bool) -> str:
    return ("that job's " if earlier_job else "") + "raw/boofuzz-results/run-boofuzz.db"


def _target_log(earlier_job: bool) -> str:
    return ("That job's " if earlier_job else "") + "raw/target.log"


def _group_finding(group: dict[str, Any], earlier_job: bool) -> dict[str, Any]:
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
                    else f"{_cases(count)} failed {UNNAMED_CHECK} in the campaign script. Several different checks "
                    "can be behind this finding.")
        + f" {where}. First case: {first['id']} {first['name']}. This is a lead, not a confirmed bug: the "
        f"failure was not replayed. {_where_the_bytes_are(first.get('evidence'), earlier_job)}",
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
    if "evidence" in first:
        finding["evidence"] = first["evidence"]
    places = _logical_locations(path, fields)
    if places:
        finding["logical_locations"] = places
    return finding


def build_findings(groups: dict[str, Any], protocol: str, earlier_job: bool = False) -> list[dict[str, Any]]:
    """The findings of checked groups, in the order in which each first failed.

    earlier_job: another job found them, so its database has them and not this job's.
    """
    findings = [_group_finding(group, earlier_job) for group in groups["groups"]]
    if groups["beyond_limit"]:
        findings.append({
            "id": BEYOND_LIMIT_RULE,
            "title": "More failures than one job lists as findings",
            "severity": "high",
            "confidence": "low",
            "rule_id": BEYOND_LIMIT_RULE,
            "message": f"This job lists {MAX_FINDINGS} findings, one for each kind of failure in one place. "
            f"{groups['beyond_limit']} more failed checks, of other kinds or in other places, are only counted here. "
            + (f"They are in {_database(True)}, which can lack its last cases. " if earlier_job
               else f"{_database(False)} holds them all. ")
            + "Each is a lead, not a confirmed bug.",
            "occurrences": groups["beyond_limit"],
            "partial_fingerprints": {FINGERPRINT_NAME: fingerprint(protocol, BEYOND_LIMIT_RULE)},
        })
    return findings


def carried_findings(blocks: list[dict[str, Any]], protocol: str) -> list[dict[str, Any]]:
    """The findings of earlier jobs that could not report them: blocks as the campaign state has them.

    The ID says so, and the fingerprint stays the same.
    """
    findings: list[dict[str, Any]] = []
    seen: dict[str, int] = {}
    for block in blocks:
        reason, job_id = block["reason"], plain_text(block["job_id"], NAME_CHARS)
        why = "was killed before it could report this" if reason == "killed" else "ended in an error"
        found, lost = build_findings(block["failure_groups"], protocol, earlier_job=True), block["target_lost"]
        if lost is not None:
            found.append(unreachable_finding(protocol, block["target"], lost["connect_retries"], lost["last_case"],
                                             earlier_job=True))
        for finding in found:
            name = f"{finding['id']}-{CARRIED_REASONS[reason]}"
            seen[name] = seen.get(name, 0) + 1
            finding["id"] = name if seen[name] == 1 else f"{name}-{seen[name]}"
            finding["message"] = f"Found by the earlier job {job_id}, which {why}. {finding['message']}"
            finding["carried_from"] = {"job_id": job_id, "reason": reason}
            findings.append(finding)
    return findings


def unreachable_finding(protocol: str, target: str, connect_retries: int, last_case: Any = None,
                        earlier_job: bool = False) -> dict[str, Any]:
    """last_case is the last case that sent data to the target: {"index", "name"}, or None when unknown.

    With "evidence" it also says where the records are, from that case to the last one before the end.
    """
    named: dict[str, Any] = {}
    sent = "Which case was the last to send data is not known."
    if isinstance(last_case, dict) and _is_count(last_case.get("index")):
        index, name = last_case["index"], plain_text(last_case.get("name", ""), NAME_CHARS)
        case = {"id": f"case-{index:04d}", "index": index, "name": name}
        sent = f"The last case that sent data was case-{index:04d} {name}; an earlier one may be the cause."
        evidence = last_case.get("evidence")
        if evidence is not None:
            case["evidence"] = named["evidence"] = evidence
            place = f"(segment {evidence['segment']}, records {evidence['records'][0]} to {evidence['records'][1]})"
            sent += (f" Its bytes, and what followed until the end, are in {evidence['file']} {place}." if evidence.get("file")
                     else f" Its records {place} are not in this job's artifacts "
                     f"({evidence.get('file_omitted') or 'not copied'}); raw/segments/index.json says more.")
        named["last_case"] = case
    ended, count = ("that job", f"{connect_retries} or more") if earlier_job else ("the run", str(connect_retries))
    return {
        "id": UNREACHABLE_RULE,
        "title": "The target stopped accepting connections",
        "severity": "high",
        "confidence": "medium",
        "rule_id": UNREACHABLE_RULE,
        "message": f"boofuzz could not connect to {target or 'the target'} when {ended} ended ({count} failed connects). "
        f"The target may have crashed or hung. {sent} {_target_log(earlier_job)} holds the target's output "
        "when SPT started it. This is a lead, not a confirmed bug.",
        "occurrences": 1,
        **named,
        "partial_fingerprints": {FINGERPRINT_NAME: fingerprint(protocol, UNREACHABLE_RULE)},
    }
