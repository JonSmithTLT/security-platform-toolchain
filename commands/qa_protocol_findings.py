"""Turn a protocol campaign's failed checks into findings, for commands/qa_protocol.py.

One finding stands for one kind of failure in one place: the check that failed, the message path, and the
field that was changed. Repeats are counted, not listed again. The key and its fingerprint hold nothing
that differs between two jobs of one campaign (no case number, port, job ID or script hash), so findings
of several jobs can be compared by fingerprint.

When SPT runs the target's container, the end of a target is counted the same way: as one more failed check, and as
one more failing case. When the traffic does not say which case did it, the finding names no message or field.

A check's text may quote what the target sent, so it never goes into a finding as it is. Only the fixed
words of the campaign script do: the longest string literal of a log_fail(...) or BoofuzzFailure(...)
call that the text starts with. The full text stays in the traffic records and the boofuzz database.
"""

from __future__ import annotations

import ast
import calendar
import hashlib
import json
import re
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import qa_protocol_memory
import qa_tools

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

# How a target ended while SPT ran its container, and what the traffic says about the cause (checked_end).
# in_flight: one case was unanswered. silent: several were. later: the traffic does not name one. since_check: the state
# check that found the damage had its last good answer before first_case.
END_BASES = ("in_flight", "silent", "later", "since_check", "by_memory")
NOT_ANSWERING_RULE = "target-not-answering"
_END_RULE_RE = re.compile(r"target-(?:died-(?:sig[a-z0-9]{1,12}|exit-[0-9]{1,3}|out-of-memory)|exited|not-answering"
                          r"|state-(?:changed|silent)-[a-z0-9]+(?:-[a-z0-9]+)*|huge-allocation)")
# A target that lives, but gives a wrong answer or none to a known-good request (qa_protocol_state.py), by the name of the check.
STATE_CHANGED_RULE, STATE_SILENT_RULE = "target-state-changed-", "target-state-silent-"
STATE_RULES = (STATE_CHANGED_RULE, STATE_SILENT_RULE)
# A target that took a lot of memory while a few cases ran (qa_protocol_memory.py). CWE-789 is memory allocation with excessive size value.
MEMORY_RULE, MEMORY_CWE = "target-huge-allocation", ["CWE-789"]
# After one of these the target still ran.
LIVE_RULES = (*STATE_RULES, MEMORY_RULE)
# What an untouched target did: it kept its answer, or it gave the wrong one too, or there was no time to ask one.
UNTOUCHED = ("kept", "same_damage", "not_compared")
# Ends that need not be the target's own fault: another program sent the signal, or the target just left.
_SENT_SIGNALS = {"target-died-sigkill", "target-died-sigterm"}
_MILD_ENDS = {*_SENT_SIGNALS, "target-exited", NOT_ANSWERING_RULE}

# Signals of a target that lives: what its log says and how its thread count changes (qa_protocol_signals.py).
LOG_RULE, THREADS_GONE_RULE, THREADS_GROWING_RULE = "target-log-", "target-threads-gone", "target-threads-growing"
WORD_NAMES = ("word-assert", "word-abort", "word-corrupt", "word-deadlock", "word-fatal")
# A bare word is a finding only while a campaign has at most this many lines with it: healthy servers log them often.
ROUTINE_LINES = 2
# What the log says this long before the target ended belongs to that end.
END_WINDOW_SECONDS = 10.0
# The time of a line says "written no later than", and a case runs before the target writes about it.
LINE_MARGIN_SECONDS = 1.0
THREAD_INTERVAL_SECONDS, STEADY_SECONDS, QUARTER_SECONDS, GROWN_THREADS = 10, 60, 30, 10
LINE_REASONS = ("counted", "routine", "before_first_case", "at_end", "after_stop")
_SIGNAL_NAME_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_TIME_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?(?:Z|\+00:00)")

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
_CASE_FIELD_RE = re.compile(r"(.+?):([0-9]+)(?:, (?=.)|\Z)", re.DOTALL)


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


def end_rule(exit_code: int, out_of_memory: bool) -> str:
    """The rule ID for the end of a target's container."""
    if exit_code == 0:
        return "target-exited"
    if exit_code == 128 + 9 and out_of_memory:
        return "target-died-out-of-memory"
    if 128 < exit_code <= 128 + 64:
        return f"target-died-{qa_tools.signal_name_from_exit(exit_code).lower()}"
    return f"target-died-exit-{exit_code}"


def end_words(rule_id: str) -> str:
    for start, words in ((STATE_CHANGED_RULE, "the target's state is damaged: another answer to"),
                         (STATE_SILENT_RULE, "the target's state is damaged: no more answer to")):
        if rule_id.startswith(start):
            return f"{words} the state check {rule_id.removeprefix(start)}"
    kind = rule_id.removeprefix("target-").removeprefix("died-")
    return {
        "exited": "the target ended by itself with exit code 0",
        "not-answering": "the target no longer answered",
        "out-of-memory": "the target ran out of memory and was killed",
        "huge-allocation": "one input makes the target allocate a lot of memory",
    }.get(kind) or "the target died: " + (kind.upper() if kind.startswith("sig") else kind.replace("-", " code "))


def end_text(end: dict[str, Any]) -> str:
    return f"{end['rule_id']}: {end_words(end['rule_id'])}"


def checked_end(value: Any) -> dict[str, Any]:
    """What SPT knows of a target's end, or ValueError.

    start: the number of the container's start. first_case, last_case: the cases that can be the cause. last_name: the
    name of the last one. answered: whether this target ever answered. exit_code: None when it still ran.
    unread_after: only for UDP, true when the target did not read all that came after first_case.
    For a state check also: untouched, what a new target answered, untouched_seconds, for how long that was watched, age_seconds,
    how old the target was, and also, the other checks that it answered wrongly.
    For a jump of its memory also: untouched, untouched_seconds and age_seconds as above, used_mb, reserved_mb, limit_mb, grew_seconds, and
    same_field, whether all cases that can be the cause changed the same fields, and normal_tried, whether their messages were sent
    with nothing in them fuzzed too.
    """
    if not (isinstance(value, dict) and isinstance(value.get("rule_id"), str) and _END_RULE_RE.fullmatch(value["rule_id"])
            and value.get("basis") in END_BASES and value.get("clean_start") in START_STATES
            and all(_is_count(value.get(name)) for name in ("start", "first_case", "last_case", "cases_since_start"))
            and isinstance(value.get("last_name"), str) and isinstance(value.get("answered"), bool)
            and value.get("unread_after", True) is True
            and (value.get("exit_code", "") is None or _is_count(value["exit_code"]))):
        raise ValueError("the end of a target is malformed")
    if value["rule_id"].startswith(STATE_RULES) != (value["basis"] == "since_check"):
        raise ValueError("the end of a target has the wrong basis")
    if (value["rule_id"] == MEMORY_RULE) != (value["basis"] == "by_memory") or (value["basis"] == "by_memory" and not (
            value.get("untouched") in ("kept", "not_compared") and isinstance(value.get("same_field"), bool) and isinstance(value.get("normal_tried"), bool)
            and all(_is_count(value.get(name)) for name in ("used_mb", "reserved_mb", "limit_mb"))
            and all(isinstance(value.get(name), (int, float)) and value[name] >= 0
                    for name in ("untouched_seconds", "age_seconds", "grew_seconds")))):
        raise ValueError("the growth of a target's memory is malformed")
    if value["basis"] == "since_check" and not (
            value.get("untouched") in UNTOUCHED and isinstance(value.get("also"), list)
            and all(isinstance(name, str) and _SIGNAL_NAME_RE.fullmatch(name) for name in value["also"])
            and all(isinstance(value.get(name), (int, float)) and value[name] >= 0 for name in ("untouched_seconds", "age_seconds"))):
        raise ValueError("the damage of a target's state is malformed")
    return value


def names_case(end: dict[str, Any]) -> bool:
    """Whether the traffic leaves one case that the end can be named by."""
    return bool(end["basis"] == "in_flight" or (end["basis"] in ("since_check", "by_memory") and end["first_case"] == end["last_case"])
                or (end["basis"] == "by_memory" and end["same_field"]))


def classify(description: str, literals: tuple[str, ...]) -> tuple[str, str]:
    """(rule ID, check name) of a failure text."""
    ended = _END_RULE_RE.match(description)
    if ended is not None and description == f"{ended[0]}: {end_words(ended[0])}":
        return ended[0], end_words(ended[0])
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
    fields = tuple(sorted({field for field, _ in changed_values(name)}))
    return (name.partition(":[")[0], fields) if fields else ("", ())


def changed_values(name: str) -> list[tuple[str, int]]:
    """Each changed field of a boofuzz case name with the number of its value. Empty when the name has another form."""
    path, bracket, rest = name.partition(":[")
    if not path or not bracket or not rest.endswith("]"):
        return []
    body, found, at = rest[:-1], [], 0
    while at < len(body):
        item = _CASE_FIELD_RE.match(body, at)
        if item is None:
            return []
        found.append((item[1], int(item[2])))
        at = item.end()
    return found


def fingerprint(protocol: str, rule_id: str, message_path: str = "", fields: tuple[str, ...] = ()) -> str:
    parts = json.dumps([protocol, rule_id, message_path, list(fields)], separators=(",", ":"))
    return hashlib.sha256(parts.encode("ascii")).hexdigest()


class FailureGroups:
    """Counts failed checks by kind and place, with bounded memory.

    known holds the keys of single fields, and of no field, that already failed a check in earlier jobs of the campaign.
    """

    def __init__(self, protocol: str, literals: tuple[str, ...] = (), known: Iterable[str] = ()) -> None:
        self._protocol = protocol
        self._literals = literals
        self._known = frozenset(known)
        self._earlier = set(self._known)  # what earlier jobs found, for whoever watches this one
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
        self._earlier.update(self._groups)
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

    def add(self, description: Any, case: Any, index: int, name: str, evidence: dict[str, Any] | None = None,
            end: dict[str, Any] | None = None) -> bool:
        """Count one failed check of a case, and say whether the case became an example of its group.

        A check that fails twice in one case counts once.

        evidence says where the case's traffic records are. It is kept with an example case and is never
        part of the key.

        end: the failure is the end of a target (checked_end). Unless one case is left (names_case), this is no check of the
        given case, which is only the last one that the target got: no message or field is named, and each end counts.
        """
        rule_id, check = self.classify(description)
        named = end is None or names_case(end)
        path, fields = parse_case_name(name) if named else ("", ())
        key, key_fields = self._key(rule_id, path, fields)
        if end is None or end["basis"] == "in_flight":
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
        if end is not None:
            example["end"] = end
        group["example_cases"].append(example)
        return True

    def newest(self, limit: int) -> list[dict[str, Any]]:
        """The problems that were found last, for whoever watches the job. Each becomes a finding at its end."""
        return [{"check": group["check"], "message": group["message_path"], "field": group["fields"][0] if group["fields"] else "",
                 "times": group["occurrences"], "known": group["key"] in self._earlier} for group in list(self._groups.values())[-limit:]]

    def __len__(self) -> int:
        return len(self._groups)

    def export(self) -> dict[str, Any]:
        return {
            "failed_checks": self.failed_checks,
            "beyond_limit": self.beyond_limit,
            "groups": list(self._groups.values()),
        }


def checked_known_keys(value: Any) -> list[str]:
    """The keys, each of one field or none, that a state file or a file for the session child holds, or ValueError."""
    if not isinstance(value, list) or len(value) > MAX_KNOWN_KEYS:
        raise ValueError(f"the known failures are not a list of at most {MAX_KNOWN_KEYS} keys")
    if not all(isinstance(key, str) and _KEY_RE.fullmatch(key) for key in value):
        raise ValueError("a known failure is not a key")
    return value


def merged_known_keys(known: list[str], groups: dict[str, Any]) -> tuple[list[str], int]:
    """(the known keys and those of this job's groups with one field or none, how many the cap left out).

    A group without a field is there only so that whoever watches a later job knows it."""
    merged = list(dict.fromkeys([*known, *(g["key"] for g in groups["groups"] if len(g["fields"]) <= 1)]))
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
        if "end" in case:
            checked_end(case["end"])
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


def _end_message(end: dict[str, Any], earlier_job: bool) -> str:
    """What the traffic says about the cause of a target's end."""
    first, last = f"case-{end['first_case']:04d}", f"case-{end['last_case']:04d}"
    if end["basis"] == "in_flight":
        cause = ("The cause is this case or an earlier one, because a late effect looks the same."
                 if end["answered"] else
                 "The target had not answered since it started, so an earlier case can be the cause as well.")
    elif end.get("unread_after"):
        cause = (f"The target read {first}, but not all messages after it, up to {last}. The cause is likely {first} or a case "
                 "just before or after it.")
    elif end["basis"] == "silent":
        cause = (f"The last answers came before {first}, and the target got messages up to {last}. The cause is likely "
                 f"{first} or the case before it.")
    elif end["basis"] == "since_check":
        cause = (f"The answer was still right before {first}. " + (
            "The cause is this case, or an earlier one with a late effect." if names_case(end) else
            f"The cause is likely one of the cases {first} to {last}. A replay of this finding says which."))
        cause += {
            "kept": f" A new target without this traffic still gave the right answer after {end['untouched_seconds']:g} s. This one was "
                    f"{end['age_seconds']:g} s old.",
            "same_damage": " A new target gives the same wrong answer: the damage is in the data that a reset does not touch, or the "
                           "target changes this answer by itself.",
            "not_compared": " It was not compared with a new target, because there was no time or because a new one gave no usable answer. So the "
                            "target may change this answer by itself.",
        }[end["untouched"]]
        if end["also"]:
            cause += f" The answers to these state checks were wrong too: {', '.join(end['also'])}."
        cause += f" {'That job' if earlier_job else 'This job'}'s raw/boofuzz-results/state-answers.jsonl has the right and the wrong answer."
    elif end["basis"] == "by_memory":
        cause = qa_protocol_memory.words(end["used_mb"] << 10, end["reserved_mb"] << 10) + (
            f" while {first} ran. The cause is this case, or an earlier one with a late effect." if first == last else
            f" while the cases {first} to {last} ran. The cause is likely one of them. A replay of this finding says which.")
        cause += (f" A target without these cases did not do that within {end['untouched_seconds']:g} s. This one was {end['age_seconds']:g} s old."
                  if end["untouched"] == "kept" else
                  " It was not compared with a new target, because there was no time. So the target may do this by itself.")
        if end["untouched"] == "kept" and not end["normal_tried"]:
            cause += " The same message with nothing in it fuzzed was not tried, so it may need as much."
        cause += f" The limit is {end['limit_mb']} MiB asked for, or a quarter of that used (--target-memory-mb)."
    elif not end["cases_since_start"]:
        cause = "No case was sent since this start of the target, so the target ended for another reason."
    else:
        cause = (f"The traffic does not show the cause, so no case can be named. This start of the target got "
                 f"{_cases(end['cases_since_start'])}, {first} to {last}.")
    owner = "That job's " if earlier_job else ""
    return f"{cause} {owner}raw/target/ has what SPT kept of the target's output (start {end['start']})."


def _end_finding(finding: dict[str, Any], group: dict[str, Any], end: dict[str, Any], where: str,
                 earlier_job: bool) -> dict[str, Any]:
    """The finding of a target's end, from the one that a failed check would give."""
    count, first = group["occurrences"], group["example_cases"][0]
    title, silent = group["check"][0].upper() + group["check"][1:], group["rule_id"] == NOT_ANSWERING_RULE
    state, memory = group["rule_id"].startswith(STATE_RULES), group["rule_id"] == MEMORY_RULE
    # An untouched target that was watched for less time than this one lived can still change its answer later.
    unsure = (state or memory) and (end["untouched"] != "kept" or (memory and not end["normal_tried"]) or end["untouched_seconds"] + 1 < end["age_seconds"])
    finding.update(
        title=title,
        severity="medium" if state or group["rule_id"] in _MILD_ENDS else "high",
        # An engine says that the target ended. Which case did it is a conclusion.
        confidence="low" if silent or unsure else "medium" if state or memory or end["basis"] == "in_flight" else "high",
        message=f"{title} ({count} time{'s' if count > 1 else ''})."
        + (" SPT replaced it with a new one." if silent or ((state or memory) and end["untouched"] != "not_compared") else "")
        + (" SPT did not send the signal." if group["rule_id"] in _SENT_SIGNALS else "")
        + (f" {where}." if names_case(end) else "")
        + f" The first time, the last case that the target got was {first['id']} {first['name']}. "
        f"{_end_message(end, earlier_job)} This is a lead: nothing was replayed. "
        f"{_where_the_bytes_are(first.get('evidence'), earlier_job)}",
        attribution={name: value for name, value in end.items() if name not in ("rule_id", "last_name")},
        **({"cwe": MEMORY_CWE} if memory else {}),
    )
    return finding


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
    return _end_finding(finding, group, first["end"], where, earlier_job) if "end" in first else finding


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


# ---- signals of a target that lives ----


def seconds_of(text: Any) -> float:
    """A UTC time as seconds since 1970, or ValueError."""
    found = _TIME_RE.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        raise ValueError("a time is malformed")
    return calendar.timegm(time.strptime(found[1], "%Y-%m-%dT%H:%M:%S")) + float(found[2] or 0)


def checked_signals(value: Any) -> dict[str, Any]:
    """What the host command says of the signals of one start of the target, or ValueError."""
    marks = value.get("marks") if isinstance(value, dict) else None
    counts, threads = (value.get("counts"), value.get("threads", "")) if isinstance(value, dict) else (None, None)
    if not (isinstance(value, dict) and _is_count(value.get("start"), 1) and isinstance(marks, list) and isinstance(counts, dict)
            and all(_SIGNAL_NAME_RE.fullmatch(name) and len(name) <= 32 and _is_count(count, 1) for name, count in counts.items())
            and (threads is None or (
                isinstance(threads, dict) and isinstance(threads.get("unread"), str) and _is_count(threads.get("every"), 1)
                and isinstance(threads.get("low"), list) and all(_is_count(item) for item in threads["low"])))):
        raise ValueError("the signals of a target are malformed")
    if value.get("ready_at"):
        seconds_of(value["ready_at"])
    seen: dict[str, int] = {}
    for mark in marks:
        if not (isinstance(mark, dict) and mark.get("name") in counts and mark.get("source") in ("output", "file")
                and _is_count(mark.get("line"))):
            raise ValueError("a marked line of a target's log is malformed")
        seconds_of(mark.get("since"))
        seconds_of(mark.get("at"))
        seen[mark["name"]] = seen.get(mark["name"], 0) + 1
    if any(count > counts[name] for name, count in seen.items()):
        raise ValueError("the signals of a target have more marked lines than lines")
    return value


def case_times(text: str) -> dict[int, dict[str, Any]]:
    """For each start of the target: when which case was sent, about once a second, and its last answer before a hang.

    A last line that a kill cut short is left out. Any other malformed line is a ValueError.
    """
    starts: dict[int, dict[str, Any]] = {}
    for line in text.split("\n")[:-1]:
        found = re.fullmatch(r"(case|answer) ([0-9]{1,12}\.[0-9]{1,6}) ([0-9]{1,9}) ([0-9]{1,12})", line)
        if found is None:
            raise ValueError("the times of the cases are malformed")
        start = starts.setdefault(int(found[3]), {"cases": [], "answer": None})
        if found[1] == "case":
            start["cases"].append((float(found[2]), int(found[4])))
        else:
            start["answer"] = float(found[2])
    return starts


def threads_gone(low: list[int], every: int) -> dict[str, int] | None:
    """A steady count that later stays lower until the start ends. at: seconds after the start."""
    need = max(1, -(-STEADY_SECONDS // every))
    for at in range(len(low) - 2 * need + 1):
        steady = low[at]
        if all(count == steady for count in low[at:at + need]):
            # The first steady stretch counts. One that was lower before belongs to a pool that grows and shrinks.
            if min(low[:at], default=steady) < steady:
                return None
            tail = len(low)
            while low[tail - 1] < steady:
                tail -= 1
            return ({"steady": steady, "lowest": min(low[tail:]), "at": tail * every} if len(low) - tail >= need else None)
    return None


def threads_growing(low: list[int], every: int) -> dict[str, int] | None:
    """A lowest count that rises over the whole life of a start."""
    size = len(low) // 4
    if size * every < QUARTER_SECONDS:
        return None
    # What is left over goes to the first part.
    first = len(low) - 3 * size
    parts = [min(low[:first]), *(min(low[first + n * size:first + (n + 1) * size]) for n in range(3))]
    if parts[0] <= parts[1] < parts[2] < parts[3] and parts[3] - parts[0] >= GROWN_THREADS:
        return {"steady": parts[0], "lowest": parts[3], "at": 0}
    return None


class SignalReport:
    """What a job says of the signals of its targets.

    signals: checked_signals of each start that has any. ends: the end lines of the host command by start. words: how
    many lines with each bare word the campaign had before this job. last_case: the last case of the job.
    """

    def __init__(self, signals: list[dict[str, Any]], times: dict[int, dict[str, Any]], ends: dict[int, dict[str, Any]],
                 words: dict[str, int], last_case: int) -> None:
        self.lines: dict[str, dict[str, int]] = {}
        self._times, self._ends, self._last_case = times, ends, last_case
        self._found: dict[str, dict[str, Any]] = {}
        self._at_end: dict[int, dict[str, dict[str, Any]]] = {}
        self._threads: dict[str, list[tuple[int, dict[str, int]]]] = {}
        self._steady: dict[int, dict[str, int]] = {}
        for item in signals:
            self._take(item)
        self.words = dict(words)
        for name in WORD_NAMES:
            count = self.lines.get(name, {}).get("counted", 0)
            if count:
                self.words[name] = self.words.get(name, 0) + count
        self._routine = {name for name, count in self.words.items() if count > ROUTINE_LINES}
        for name in self._routine & self.lines.keys():
            reasons = self.lines[name]
            reasons["routine"] = reasons.pop("counted", 0)
            self._found.pop(name, None)

    def _add(self, name: str, reason: str, count: int = 1) -> None:
        reasons = self.lines.setdefault(name, {})
        reasons[reason] = reasons.get(reason, 0) + count

    def _take(self, item: dict[str, Any]) -> None:
        start = item["start"]
        times, end = self._times.get(start, {"cases": [], "answer": None}), self._ends.get(start, {})
        began = times["cases"][0][0] if times["cases"] else float("inf")
        # The last read of the log file before the first case. Without it, a line of the read around that case is not counted.
        ready = min(began, seconds_of(item["ready_at"])) if item.get("ready_at") else began
        stopped = seconds_of(end["stop_at"]) if end.get("stop_at") else float("inf")
        closing = float("inf")
        if end.get("why") == "not_answering" and times["answer"] is not None:
            closing = times["answer"]
        elif end.get("by_itself") and end.get("ended_at"):
            closing = seconds_of(end["ended_at"]) - END_WINDOW_SECONDS
        by_name: dict[str, list[dict[str, Any]]] = {}
        for mark in item["marks"]:
            by_name.setdefault(mark["name"], []).append(mark)
        for name, marks in by_name.items():
            reasons: list[str] = []
            more, middle = item["counts"][name] - len(marks), len(marks) // 2
            for number, mark in enumerate(marks):
                since, at = seconds_of(mark["since"]), seconds_of(mark["at"])
                # A line of a file was written at some time between these two. Where that leaves open whether a case ran, it
                # is not counted.
                reasons.append("before_first_case" if at < began or since < ready else "at_end" if at >= closing else
                               "after_stop" if at > stopped else "counted")
                if more and number == middle:
                    # Too many to keep. They came between the first and the last ones, so between the two in the middle.
                    before = marks[middle - 1]
                    self._put(name, reasons[-1] if reasons[-2:-1] == reasons[-1:] else "counted", {**before, "line": 0}, start,
                              seconds_of(before["since"]), at, more)
                self._put(name, reasons[-1], mark, start, since, at, 1)
        for name, count in item["counts"].items():
            if name not in by_name:
                self._add(name, "counted", count)
        threads = item.get("threads")
        if threads is not None and threads["low"]:
            low, every = threads["low"], threads["every"]
            self._steady[start] = {"steady": max(low), "last": low[-1]}
            for rule, found in ((THREADS_GONE_RULE, threads_gone(low, every)), (THREADS_GROWING_RULE, threads_growing(low, every))):
                if found is not None:
                    self._threads.setdefault(rule, []).append((start, found))

    def _put(self, name: str, reason: str, mark: dict[str, Any], start: int, since: float, at: float, count: int) -> None:
        self._add(name, reason, count)
        if reason not in ("counted", "at_end") or not self._times.get(start, {}).get("cases"):
            return
        place = {"start": start, "line": mark["line"], "at": mark["at"], "source": mark["source"], "cases": self._cases(start, since, at)}
        if reason == "counted":
            self._found.setdefault(name, place)
        else:
            self._at_end.setdefault(start, {}).setdefault(name, {**place, "count": 0})["count"] += count

    def _cases(self, start: int, since: float, at: float) -> tuple[int, int]:
        """The cases that ran when a line was written, as far as the times of the cases tell."""
        cases = self._times[start]["cases"]
        first, last = cases[0][1], None
        for when, index in cases:
            if when <= since - LINE_MARGIN_SECONDS:
                first = index
            if when > at:
                last = index
                break
        if last is None:
            later = [number for number in self._times if number > start and self._times[number]["cases"]]
            last = cases[-1][1] if later else max(cases[-1][1], self._last_case)
        return first, last

    def _attribution(self, start: int, cases: tuple[int, int]) -> dict[str, Any]:
        first = self._times[start]["cases"][0][1]
        return {"basis": "by_time", "first_case": cases[0], "last_case": cases[1], "start": start,
                "cases_since_start": max(0, cases[1] - first + 1), "clean_start": self._ends.get(start, {}).get("start_state", "unknown"),
                "exit_code": None}

    def _whole(self, start: int) -> tuple[int, int]:
        cases = self._times[start]["cases"]
        return cases[0][1], self._cases(start, 0, float("inf"))[1]

    def findings(self, protocol: str) -> list[dict[str, Any]]:
        """Findings of their own, apart from the failing cases: nothing here failed a check."""
        found = [self._log_finding(protocol, name, first, self.lines[name]["counted"]) for name, first in sorted(self._found.items())]
        for rule, starts in sorted(self._threads.items()):
            starts = [(start, facts) for start, facts in starts if self._times.get(start, {}).get("cases")]
            if not starts:
                continue
            start, facts = starts[0]
            gone = rule == THREADS_GONE_RULE
            text = (f"The target had {facts['steady']} threads and processes for at least {STEADY_SECONDS} s, and then never more than "
                    f"{facts['steady'] - 1} in its quiet moments, from about {facts['at']} s after start {start} until its end. The lowest "
                    f"count was {facts['lowest']}. A thread or process may have died or ended." if gone else
                    f"The lowest number of the target's threads and processes grew from {facts['steady']} to {facts['lowest']} over the life "
                    f"of start {start}. Threads may be left over after some messages.")
            found.append(self._finding(
                protocol, rule, "The target lost threads" if gone else "The target's thread count keeps growing",
                "medium" if gone else "low", len(starts), f"{text} Which case did it is not known.",
                attribution=self._attribution(start, self._whole(start)), target_threads=facts))
        return found

    def _log_finding(self, protocol: str, name: str, first: dict[str, Any], count: int, more: str = "") -> dict[str, Any]:
        cases = first["cases"]
        place = {"file": f"raw/target/{marked_name(first['start'])}" if first["line"] else "", "line": first["line"]}
        return self._finding(
            protocol, f"{LOG_RULE}{name}", f"The target's log had a line of {name}", "low" if name in WORD_NAMES else "medium", count,
            f"The target's log had a line of {name} ({count} time{'s' if count > 1 else ''}). The first came at {first['at'][:19]}Z in "
            f"start {first['start']}, while cases {cases[0]} to {cases[1]} ran. "
            + (f"It is line {place['line']} of {place['file']}." if first["line"] else "Its text was not kept.")
            + (" A target that buffers its output writes later, so an earlier case can be the cause." if first["source"] == "output" else "")
            + more, attribution=self._attribution(first["start"], cases), target_log={"name": name, "count": count, **place})

    @staticmethod
    def _finding(protocol: str, rule: str, title: str, level: str, count: int, message: str, **more: Any) -> dict[str, Any]:
        return {"id": rule, "title": title, "severity": level, "confidence": level, "rule_id": rule,
                "message": f"{message} This is a lead: nothing was replayed.", "occurrences": count, **more,
                "partial_fingerprints": {FINGERPRINT_NAME: fingerprint(protocol, rule)}}

    def explain_ends(self, protocol: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Say in the finding of a target's end what its log said just before, so that one crash is one finding.

        A finding stands for all ends of its kind and tells of the first. Returns findings of their own for the exact texts
        that only a later end had: that can be another bug.
        """
        for finding in findings:
            start = finding.get("attribution", {}).get("start")
            if start is None or "carried_from" in finding or finding["attribution"]["basis"] not in END_BASES \
                    or finding["rule_id"] == MEMORY_RULE:  # that target lived on, and its end can be the work of a later case
                continue
            said = [{"name": name, "count": facts["count"], "file": f"raw/target/{marked_name(start)}" if facts["line"] else "",
                     "line": facts["line"]} for name, facts in sorted(self._at_end.get(start, {}).items()) if name not in self._routine]
            if said:
                finding["target_log_at_end"] = said
                finding["message"] += (" Just before that end, the target's log had " + ", ".join(
                    f"{item['name']} ({item['file']} line {item['line']})" if item["line"] else item["name"] for item in said) + ".")
            if finding["rule_id"] == NOT_ANSWERING_RULE and start in self._steady:
                threads = self._steady[start]
                finding["target_threads_at_end"] = threads
                if threads["last"] < threads["steady"]:
                    finding["message"] += (f" It had up to {threads['steady']} threads and processes in its quiet moments, and "
                                           f"{threads['last']} at the end.")
        told = {item["name"] for finding in findings for item in finding.get("target_log_at_end", [])} | {*self._found, *WORD_NAMES}
        missed: dict[str, dict[str, Any]] = {}
        for _start, names in sorted(self._at_end.items()):
            for name in names.keys() - told:
                missed.setdefault(name, names[name])
        return [self._log_finding(protocol, name, first, self.lines[name]["at_end"], " It came just before that start ended.")
                for name, first in sorted(missed.items())]


def marked_name(start: int) -> str:
    """The file with the marked lines of one start of the target."""
    return f"log-{start:06d}-marked.txt"
