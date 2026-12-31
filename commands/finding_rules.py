"""Project rules for SPT findings: name, rate, and accept known crashes.

A project keeps a small TOML file - finding-rules.toml, beside spt.toml - of rules that match a known
crash and change how SPT REPORTS it, never whether it is kept. A rule can give a crash a project name, set
a project rating, or mark it accepted and quiet, so SPT stops re-flagging a crash the team already knows.

Two scopes:
  - a FINGERPRINT: one exact crash by its sptCrashKey/v1 value (match.crash_key, one value or a list).
  - a FAILURE TYPE: a crash_report normalized kind (match.kind), narrowed by a function ANYWHERE in the
    crash stack (match.function), a source file (match.file), or a program (match.program).

All match.* fields in one rule hold together (AND); match.crash_key holds if the crash is any one of its
values (OR). Matching is only on fields an input cannot forge (kind, function, file, program, the crash
key, the allocation-site function); a rule may also lean on match.log_text, and then the report says so.

A rule never silences more than it was written for: a broken or unused rule is reported, never skipped,
and an accept speaks up again when the same place shows a worse or different bug than the one accepted.

This module parses and validates the file and matches a built finding record against it. It changes no
record and keeps no evidence from being stored; the report and the store read the result and render it.
"""

from __future__ import annotations

import datetime
import re
from pathlib import Path
from typing import Any

RULES_FILE = "finding-rules.toml"
MAX_BYTES = 256 * 1024

# The reason an accept or a rating is given. environment and test-stand-in both mean the code is NOT
# exercised as it would be in production, so a quiet on them is never a clean bill of health.
REASON_KINDS = ("intentional", "environment", "test-stand-in")
NOT_PRODUCTION = ("environment", "test-stand-in")

# A rule's rating sets the project's own haste for the pattern; these are the haste words the report uses.
RATINGS = ("none", "normal", "soon", "emergency")

# The fields a rule and its match table may carry. Anything else is reported (RULE_BROKEN), never ignored.
MATCH_FIELDS = ("crash_key", "kind", "function", "file", "program", "alloc_function", "log_text", "access")
RULE_FIELDS = ("name", "match", "rating", "accept", "continue_run", "reason", "reason_kind",
               "ticket", "who", "since", "until", "version")

# crash_report's normalized kinds (its KINDS table), plus the labels finding_report folds some into. A rule
# that names a kind outside this set is a typo or drift, so it is reported rather than silently matching
# nothing. Keep in step with crash_report.KINDS and finding_report's folded labels.
KNOWN_KINDS = frozenset({
    "function-type", "out-of-bounds", "use-after-free", "use-after-poison", "bad-free", "stack-exhaustion", "uninitialized",
    "data-race", "lock-order", "memory-leak", "abort", "arithmetic", "bad-access", "illegal-instruction",
    "deadly-signal", "integer-overflow", "bad-shift", "index", "pointer-overflow", "float-cast",
    "null-pointer", "misaligned", "invalid-access", "timeout", "huge-allocation",
    # finding_report folds these:
    "memory-safety", "hang", "assertion-failure",
})

RULE_BROKEN = "RULE_BROKEN"
RULE_UNUSED = "RULE_UNUSED"
RULES_FILE_BROKEN = "RULES_FILE_BROKEN"
# A rule the run could not check, so it neither matched nor silenced anything. Reported as its own gap -
# never as RULE_UNUSED ("nothing matched"), which would wrongly imply it was checked and ruled out.
RULE_FIELD_UNSUPPORTED = "RULE_FIELD_UNSUPPORTED"  # a match field SPT does not evaluate yet
RULE_NOT_CHECKED = "RULE_NOT_CHECKED"              # a supported field whose data this run did not have

# Kinds where a write is worse than a read, so an accept that did not say which (no match.access) and a log
# that did not record the access leaves a worse write unaccounted for - reported as a gap.
WRITE_MATTERS_KINDS = frozenset({"out-of-bounds", "invalid-access", "bad-access", "memory-safety", "index", "use-after-poison"})

# match fields SPT cannot evaluate yet, so a rule that uses one is skipped (never silences on its other
# conditions alone) and reported. alloc_function needs crash_report to expose the allocation stack; it is
# the next rules PR for 2.0, because it catches a bad read where the function that allocated the memory is
# not in the crash stack. Remove a field from here as its support lands.
UNSUPPORTED_FIELDS = frozenset({"alloc_function"})


class RulesError(ValueError):
    """A whole-file problem: the file could not be read or parsed at all."""


# --------------------------------------------------------------------------- name and file compares

_ARGS_RE = re.compile(r"\(.*$")       # a C/C++ argument list
_TMPL_RE = re.compile(r"<.*?>")       # a C++ template argument list


def short_name(name: str) -> str:
    """A bare function name: its argument list and template arguments dropped, then the part after the last
    `::` or `.`. So `ns::Cls<T>::take(int)` and `take` compare equal, and a `::` inside the arguments does
    not cut it short."""
    name = _TMPL_RE.sub("", _ARGS_RE.sub("", name.strip()))
    for sep in ("::", "."):
        if sep in name:
            name = name.rsplit(sep, 1)[-1]
    return name


def same_function(rule_value: str, frame_function: str) -> bool:
    """A rule's function matches a stack frame's function. Exact text matches; otherwise the bare names are
    compared, so a project can write `take` or the fully-qualified name and either works."""
    rule_value, frame_function = rule_value.strip(), (frame_function or "").strip()
    if not rule_value or not frame_function:
        return False
    return rule_value == frame_function or short_name(rule_value) == short_name(frame_function)


def file_match(rule_value: str, path: str) -> bool:
    """A rule's file matches a frame's file. A bare name (no slash) matches by basename; a value with a
    slash matches the tail of the path, so `parser/config.c` matches `src/parser/config.c`."""
    rule_value, path = rule_value.strip(), (path or "").strip()
    if not rule_value or not path:
        return False
    norm = path.replace("\\", "/")
    if "/" in rule_value:
        return norm == rule_value or norm.endswith("/" + rule_value)
    return norm.rsplit("/", 1)[-1] == rule_value


# --------------------------------------------------------------------------- the rule

class Rule:
    """One validated rule. Built only from a table that passed validate()."""

    def __init__(self, raw: dict[str, Any], index: int) -> None:
        self.index = index
        self.name: str = raw["name"]
        match = raw["match"]
        key = match.get("crash_key")
        self.crash_keys: list[str] = [key] if isinstance(key, str) else list(key) if key is not None else []
        self.kind: str | None = match.get("kind")
        self.function: str | None = match.get("function")
        self.file: str | None = match.get("file")
        self.program: str | None = match.get("program")
        self.alloc_function: str | None = match.get("alloc_function")
        self.log_text: str | None = match.get("log_text")
        self.access: str | None = match.get("access")  # "read" or "write": scope a memory-safety rule
        self.rating: str | None = raw.get("rating")
        self.accept: bool = bool(raw.get("accept", False))
        self.continue_run: bool = bool(raw.get("continue_run", False))
        self.reason: str = raw["reason"]
        self.reason_kind: str = raw["reason_kind"]
        self.ticket: str | None = raw.get("ticket")
        self.who: str = raw["who"]
        self.since = raw["since"]
        self.until = raw.get("until")
        self.version: str | None = raw.get("version")
        self.used = False     # set when this rule matches a finding
        self.checked = False  # set when a run could actually check this rule, so RULE_UNUSED means "checked, no match"

    @property
    def is_fingerprint(self) -> bool:
        return bool(self.crash_keys)

    @property
    def narrowings(self) -> list[str]:
        """The narrowing fields that are set (not the kind itself), so wide vs narrow can be judged."""
        return [n for n in ("function", "file", "program", "alloc_function") if getattr(self, n)]

    @property
    def is_wide(self) -> bool:
        """A type accept with no narrowing: allowed, but the report always flags it as wide."""
        return self.accept and not self.is_fingerprint and not self.narrowings


def _as_date(value: Any) -> datetime.date | None:
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    return None


def validate(raw: Any, index: int) -> str | None:
    """Return a human message if this rule table is not usable, else None. The message names the rule by
    index and name, so the report can point at it."""
    where = f"rule #{index + 1}"
    if not isinstance(raw, dict):
        return f"{where} is not a table"
    name = raw.get("name")
    if name:
        where += f' ("{name}")'
    extra = [k for k in raw if k not in RULE_FIELDS]
    if extra:
        return f"{where} has unknown field(s): {', '.join(sorted(extra))}"
    if not isinstance(name, str) or not name.strip():
        return f"{where} needs a name (a non-empty string)"
    match = raw.get("match")
    if not isinstance(match, dict) or not match:
        return f"{where} needs a match table with at least one of: {', '.join(MATCH_FIELDS)}"
    bad_match = [k for k in match if k not in MATCH_FIELDS]
    if bad_match:
        return f"{where}: match has unknown field(s): {', '.join(sorted(bad_match))}"
    key = match.get("crash_key")
    if key is not None and not (isinstance(key, str) or (isinstance(key, list) and key and all(isinstance(k, str) for k in key))):
        return f"{where}: match.crash_key must be a crash-key string or a non-empty list of them"
    for field in ("function", "file", "program", "alloc_function", "log_text", "kind"):
        if field in match and (not isinstance(match[field], str) or not match[field].strip()):
            return f"{where}: match.{field} must be a non-empty string"
    if "kind" in match and match["kind"] not in KNOWN_KINDS:
        return f"{where}: match.kind {match['kind']!r} is not a kind SPT knows; see the kinds list"
    if "access" in match and match["access"] not in ("read", "write"):
        return f"{where}: match.access must be \"read\" or \"write\""
    for field in ("reason", "who"):
        if not isinstance(raw.get(field), str) or not raw[field].strip():
            return f"{where} needs {field} (a non-empty string) - no silent rules"
    if raw.get("reason_kind") not in REASON_KINDS:
        return f"{where} needs reason_kind, one of: {', '.join(REASON_KINDS)}"
    if _as_date(raw.get("since")) is None:
        return f"{where} needs since (a date, e.g. 2026-11-02)"
    if "until" in raw and _as_date(raw["until"]) is None:
        return f"{where}: until must be a date (e.g. 2027-03-01)"
    if "rating" in raw and raw["rating"] not in RATINGS:
        return f"{where}: rating must be one of: {', '.join(RATINGS)}"
    for flag in ("accept", "continue_run"):
        if flag in raw and not isinstance(raw[flag], bool):
            return f"{where}: {flag} must be true or false"
    if raw.get("accept") and not raw["match"].get("crash_key") and "kind" not in raw["match"]:
        return (f"{where}: an accept must be a fingerprint (match.crash_key) or name a match.kind, so it "
                "cannot silence crashes it was not written for")
    if "version" in raw and (not isinstance(raw["version"], str) or not raw["version"].strip()):
        return f"{where}: version must be a non-empty string"
    return None


# --------------------------------------------------------------------------- loading

def load_rules(path: Path) -> tuple[list[Rule], list[dict[str, Any]]]:
    """Read and validate finding-rules.toml. Return (rules, broken), where broken is a list of gap dicts
    ({code, message}). A missing file is no error: ([], []). A file that cannot be parsed yields no rules
    and one RULES_FILE_BROKEN gap, so the whole run is never silently rule-less."""
    try:
        raw = path.read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        return [], []
    except OSError as exc:
        return [], [{"code": RULES_FILE_BROKEN, "message": f"{path} could not be read: {exc.strerror or exc}"}]
    if len(raw) > MAX_BYTES:
        return [], [{"code": RULES_FILE_BROKEN, "message": f"{path} is larger than {MAX_BYTES // 1024} KiB"}]
    try:
        import tomllib
    except ImportError:  # a host with an older Python; the images are 3.11
        return [], [{"code": RULES_FILE_BROKEN, "message": f"{path} needs Python 3.11 or later to read"}]
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [], [{"code": RULES_FILE_BROKEN, "message": f"{path}: {exc}"}]

    broken: list[dict[str, Any]] = []
    extra = [k for k in data if k != "rule"]
    if extra:
        broken.append({"code": RULES_FILE_BROKEN,
                       "message": f"{path}: only [[rule]] tables are allowed; found {', '.join(sorted(extra))}"})
    entries = data.get("rule", [])
    if not isinstance(entries, list):
        return [], [{"code": RULES_FILE_BROKEN, "message": f"{path}: rule must be a list of [[rule]] tables"}]
    rules: list[Rule] = []
    for index, entry in enumerate(entries):
        problem = validate(entry, index)
        if problem:
            broken.append({"code": RULE_BROKEN, "message": f"{path}: {problem} (rule ignored)"})
        else:
            rules.append(Rule(entry, index))
    return rules, broken


# --------------------------------------------------------------------------- facts from a record

class Facts:
    """What a built finding record and its crash stack say, in the shape the matcher needs. The matcher
    reads only these fields, never input bytes, sizes or addresses."""

    def __init__(self, record: dict[str, Any], *, stack_functions: list[str] | None = None,
                 stack_files: list[str] | None = None, program: str | None = None,
                 alloc_function: str | None = None, log_text: str = "") -> None:
        what = record.get("what") or {}
        self.kind = what.get("kind")
        self.detail_kind = (what.get("detail_kind") or "").strip().lower() or None
        self.crash_key = (what.get("crash_key") or {}).get("value")
        self.access = (what.get("access") or "").lower()
        self.also_writes = bool(what.get("also_writes"))
        self.null_deref = bool(what.get("null_deref"))
        self.function = what.get("function")
        self.file = (what.get("location") or {}).get("file")
        # The whole crash stack when the caller has the frames; else just the crash site, so a one-frame
        # record still matches a function or file rule on its crash site.
        self.stack_functions = list(stack_functions) if stack_functions else ([self.function] if self.function else [])
        self.stack_files = list(stack_files) if stack_files else ([self.file] if self.file else [])
        self.program = program
        self.alloc_function = alloc_function
        self.log_text = log_text or ""

    @property
    def kinds(self) -> set[str]:
        """The kind values a rule may name: the folded kind and crash_report's own kind before folding."""
        return {k for k in (self.kind, self.detail_kind) if k}


def facts_from(record: dict[str, Any], *, frames: list[str] | None = None, program: str | None = None,
               alloc_function: str | None = None, log_text: str = "") -> Facts:
    """Facts for a record, pulling stack functions and files from crash_report frame lines when given.

    A frame line looks like `#3 0x... in handle_record src/lib/example.c:57`; the function and file are
    read from it the way the report does. Unparsable lines are skipped."""
    functions: list[str] = []
    files: list[str] = []
    for line in frames or []:
        m = re.search(r"#\d+\s+\S+\s+in\s+(?P<func>.+?)\s+(?P<file>[^\s:]+):\d+\s*$", line)
        if m:
            functions.append(m.group("func").strip())
            files.append(m.group("file").strip())
    return Facts(record, stack_functions=functions or None, stack_files=files or None, program=program,
                 alloc_function=alloc_function, log_text=log_text)


# --------------------------------------------------------------------------- matching and applying

def _not_checkable(rule: Rule, facts: Facts) -> tuple[str, str] | None:
    """If this rule names a match field the run cannot evaluate, return (field, code). Such a rule is
    skipped whole - it never matches or silences on its other conditions - and reported under code, so a
    quiet rule is never trusted on half its conditions. Returns None when every named field is checkable.

    An unsupported field (SPT does not evaluate it yet) is reported first; then a supported field whose
    data this run did not have (no program id, no crash stack, no log text)."""
    for field in UNSUPPORTED_FIELDS:
        if getattr(rule, field):
            return field, RULE_FIELD_UNSUPPORTED
    if rule.program and facts.program is None:
        return "program", RULE_NOT_CHECKED
    if rule.function and not facts.stack_functions:
        return "function", RULE_NOT_CHECKED
    if rule.file and not facts.stack_files:
        return "file", RULE_NOT_CHECKED
    if rule.log_text and not facts.log_text:
        return "log_text", RULE_NOT_CHECKED
    return None


def _conditions_hold(rule: Rule, facts: Facts) -> tuple[bool, bool]:
    """Does every match.* field of the rule hold for these facts? Returns (matched, leaned_on_log)."""
    leaned = False
    if rule.crash_keys and (not facts.crash_key or facts.crash_key not in rule.crash_keys):
        return False, leaned
    if rule.kind and rule.kind not in facts.kinds:
        return False, leaned
    if rule.function and not any(same_function(rule.function, f) for f in facts.stack_functions):
        return False, leaned
    if rule.file and not any(file_match(rule.file, p) for p in facts.stack_files):
        return False, leaned
    if rule.program and (not facts.program or rule.program != facts.program):
        return False, leaned
    if rule.alloc_function and (not facts.alloc_function or not same_function(rule.alloc_function, facts.alloc_function)):
        return False, leaned
    if rule.access and (facts.access or None) != rule.access:
        return False, leaned
    if rule.log_text:
        if rule.log_text not in facts.log_text:
            return False, leaned
        leaned = True
    return True, leaned


def _shares_place(rule: Rule, facts: Facts) -> bool:
    """A rule that aims at the same place as this finding - a function in the stack, the file, the program,
    or the allocation-site function - without fully matching. Used to speak up when an accepted place now
    shows a different or worse bug."""
    if rule.function and any(same_function(rule.function, f) for f in facts.stack_functions):
        return True
    if rule.file and any(file_match(rule.file, p) for p in facts.stack_files):
        return True
    if rule.program and facts.program and rule.program == facts.program:
        return True
    if rule.alloc_function and facts.alloc_function and same_function(rule.alloc_function, facts.alloc_function):
        return True
    return False


def _narrowness(rule: Rule) -> tuple[int, int]:
    """Higher is narrower, so the narrowest matched rule is chosen as the primary identity. A fingerprint
    beats a narrowed type, which beats a wide type."""
    return (2 if rule.is_fingerprint else 1 if rule.narrowings else 0, len(rule.narrowings))


def apply_rules(record: dict[str, Any], rules: list[Rule], facts: Facts, *,
                today: datetime.date | None = None) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Match a record against the rules. Return (project, gaps):

      - project: None if no rule matched, else a block the report and store render (the identity, whether
        it is accepted and quiet, the project rating alongside SPT's own, reason kind, who/since/until, and
        whether the run was kept going so its later output is tainted). An expired accept (until in the
        past) lapses: the finding is shown again.
      - gaps: speak-up notices. A worse or different bug at an accepted place is shown with a note that it
        only partly matches the accepted rule and is rated by SPT, not accepted.

    Rules that match are marked used, so a run-level caller can report the rest as RULE_UNUSED. Broken rules
    come from load_rules, not here."""
    today = today or datetime.date.today()
    gaps: list[dict[str, Any]] = []
    matched: list[tuple[Rule, bool]] = []
    checkable: list[Rule] = []
    for rule in rules:
        skip = _not_checkable(rule, facts)
        if skip is not None:
            field, code = skip
            if code == RULE_FIELD_UNSUPPORTED:
                message = (f'rule "{rule.name}" uses match.{field}, which SPT does not evaluate yet, so it was '
                           "neither matched nor allowed to silence anything; it will work once that support lands")
            else:
                need = {"program": "a program id", "function": "a crash stack", "file": "a crash stack",
                        "log_text": "the log text"}[field]
                message = (f'rule "{rule.name}" names match.{field}, but this run had no {need} to check it against, '
                           "so it was neither matched nor allowed to silence anything")
            gaps.append({"code": code, "message": message})
            continue
        rule.checked = True
        checkable.append(rule)
        ok, leaned = _conditions_hold(rule, facts)
        if ok:
            rule.used = True
            matched.append((rule, leaned))

    # Speak up: an accept rule that aims at this place but did not match (a different kind or an unlisted
    # crash key) means a different or worse bug shares the place. Show it, loudly, rated by SPT.
    matched_rules = {id(r) for r, _ in matched}
    for rule in checkable:
        if rule.accept and id(rule) not in matched_rules and _shares_place(rule, facts):
            worse = " (a write where the rule covered a read)" if facts.access == "write" else ""
            gaps.append({"code": "SHOWN_DESPITE_ACCEPT",
                         "message": f'shown despite the accepted rule "{rule.name}": a {facts.kind or "crash"} here '
                                    f"only partly matches it{worse}; a different or worse bug may share this cause, "
                                    "so it is rated by SPT, not accepted"})

    if not matched:
        return None, gaps

    matched.sort(key=lambda rm: _narrowness(rm[0]), reverse=True)
    primary, leaned = matched[0]
    names = sorted({r.name for r, _ in matched})
    accept_rule = next((r for r, _ in matched if r.accept), None)

    expired = False
    accepted = bool(accept_rule)
    if accept_rule and _as_date(accept_rule.until) is not None and _as_date(accept_rule.until) < today:
        accepted, expired = False, True
        gaps.append({"code": "ACCEPT_EXPIRED",
                     "message": f'the accept on rule "{accept_rule.name}" expired on {_as_date(accept_rule.until)}; '
                                "the finding is shown again until the rule is renewed or removed"})

    # A TYPE accept (a kind, not an exact crash key) that is not scoped to writes covers a read, not the
    # worse write. So a write - including a read that ALSO writes, which is write-capable - is never
    # silenced by an accept unless that accept names match.access = "write"; it is shown, rated by SPT. An
    # accept with no match.access at all also does not silence a crash whose log does not say read or write
    # (for a kind where a write is worse), since a write cannot be ruled out. Only a confirmed read-only
    # crash stays accepted. A "write" accept keeps its writes; a fingerprint accept is the exact crash, so
    # its own access stays accepted.
    shown_despite_accept = False
    shown_reason = ""
    if accepted and accept_rule is not None and not accept_rule.is_fingerprint and accept_rule.access != "write":
        is_write = facts.access == "write" or facts.also_writes
        unknown = (not accept_rule.access and facts.access not in ("read", "write")
                   and bool(facts.kinds & WRITE_MATTERS_KINDS))
        if is_write or unknown:
            accepted, shown_despite_accept = False, True
            shown_reason = ("this is a write, the worse case" if is_write else
                            f"the log does not say whether this {facts.kind} is a read or a write, so a write "
                            "cannot be ruled out")
            gaps.append({"code": "SHOWN_DESPITE_ACCEPT",
                         "message": f'shown despite the accepted rule "{accept_rule.name}": {shown_reason}, and the '
                                    'accept did not name match.access = "write"; it is shown, rated by SPT, not '
                                    "accepted. Scope the rule with match.access to accept one and not the other"})

    # A rating from any matched rule stands, so a team's rating never vanishes without a word. The one
    # exception is the accept rule's OWN rating when that accept no longer holds - escalated (shown despite)
    # or expired: its rating went with the accept, so it is dropped. Another rule's rating still stands.
    accept_void = shown_despite_accept or expired
    rating_rule = next((r for r, _ in matched if r.rating and not (accept_void and r is accept_rule)), None)
    source = accept_rule or primary
    # The run is kept going past this crash only if an accept that actually held asked for it, or some
    # non-accept rule did. A refused accept (shown-despite / expired) does not keep the run going, so accept
    # rules are left out of the any() below - the held one is already counted by the first term. Everything
    # after a kept-going crash rests on bad data, so tainted tracks exactly that.
    continue_run = (bool(accepted and accept_rule and accept_rule.continue_run)
                    or any(r.continue_run for r, _ in matched if not r.accept))
    project: dict[str, Any] = {
        "name": primary.name,
        "names": names,
        "reason": source.reason,
        "reason_kind": source.reason_kind,
        "not_production": source.reason_kind in NOT_PRODUCTION,
        "ticket": source.ticket,
        "who": source.who,
        "since": str(_as_date(source.since)),
        "until": str(_as_date(source.until)) if _as_date(source.until) else None,
        "version": source.version,
        "rating": rating_rule.rating if rating_rule else None,
        "accepted": accepted,
        "shown_despite_accept": shown_despite_accept,
        "shown_reason": shown_reason or None,
        "accept_expired": expired,
        "continue_run": continue_run,
        "wide": bool(accept_rule and accept_rule.is_wide),
        "leaned_on_log": leaned or any(l for _, l in matched),
        "matched_crash_keys": [k for k in primary.crash_keys if k == facts.crash_key],
        "crash_keys_in_rule": len(primary.crash_keys),
        "tainted": continue_run,
    }
    return project, gaps


def unused_gaps(rules: list[Rule]) -> list[dict[str, Any]]:
    """RULE_UNUSED gaps for rules that were checked in this run but matched nothing. Call this once per RUN
    (after every finding has been applied), not per finding: a rule that does not match one finding is not
    unused. A rule never checked (an unsupported or absent match field) is left out here - it is reported
    under RULE_FIELD_UNSUPPORTED / RULE_NOT_CHECKED instead, so "unused" always means checked and ruled out."""
    return [{"code": RULE_UNUSED,
             "message": f'rule "{rule.name}" (#{rule.index + 1}) matched nothing in this run; a quiet rule that '
                        "silently does nothing is the worst outcome - check its match fields"}
            for rule in rules if rule.checked and not rule.used]
