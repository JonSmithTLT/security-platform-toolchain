"""Tests for commands/finding_rules.py: loading and validating finding-rules.toml, and matching a built
finding record against it. Every example here is invented (generic function, file and program names); none
comes from a real finding."""

from __future__ import annotations

import datetime
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "commands"))

import finding_rules as fr  # noqa: E402


# --------------------------------------------------------------------------- helpers

def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / fr.RULES_FILE
    path.write_text(text, encoding="utf-8")
    return path


def record(*, kind="integer-overflow", detail_kind=None, key="deadbeefdeadbeef", function="read_record",
           file="src/parser/record.c", access=None, also_writes=False):
    return {"what": {
        "kind": kind,
        "detail_kind": detail_kind if detail_kind is not None else kind,
        "crash_key": {"version": "sptCrashKey/v1", "value": key} if key else None,
        "function": function,
        "location": {"file": file, "line_start": 42},
        "access": access,
        "also_writes": also_writes,
        "null_deref": False,
    }}


def frame(func: str, file: str, line: int = 10) -> str:
    return f"    #0 0x4d2a9f in {func} {file}:{line}"


# --------------------------------------------------------------------------- loading and validation

def test_missing_file_is_no_error(tmp_path):
    rules, broken = fr.load_rules(tmp_path / fr.RULES_FILE)
    assert rules == [] and broken == []


def test_a_valid_fingerprint_rule_loads(tmp_path):
    path = write(tmp_path, '''
[[rule]]
name = "deep-nesting-guard"
match.crash_key = "cafef00dcafef00d"
rating = "normal"
reason_kind = "intentional"
reason = "a deliberate recursion limit in the config parser"
who = "aisha"
since = 2026-11-02
''')
    rules, broken = fr.load_rules(path)
    assert broken == []
    assert len(rules) == 1
    assert rules[0].name == "deep-nesting-guard" and rules[0].crash_keys == ["cafef00dcafef00d"]
    assert rules[0].is_fingerprint and rules[0].rating == "normal"


def test_crash_key_may_be_a_list(tmp_path):
    path = write(tmp_path, '''
[[rule]]
name = "two-symptoms"
match.crash_key = ["aa11bb22cc33dd44", "deadbeefdeadbeef"]
reason_kind = "test-stand-in"
reason = "one cause, two symptoms"
who = "lead"
since = 2026-11-10
''')
    rules, broken = fr.load_rules(path)
    assert broken == [] and rules[0].crash_keys == ["aa11bb22cc33dd44", "deadbeefdeadbeef"]


def test_unknown_field_is_broken_and_rule_dropped(tmp_path):
    path = write(tmp_path, '''
[[rule]]
name = "typo"
match.kind = "data-race"
severity = "high"
reason_kind = "intentional"
reason = "x"
who = "a"
since = 2026-11-02
''')
    rules, broken = fr.load_rules(path)
    assert rules == []
    assert len(broken) == 1 and broken[0]["code"] == fr.RULE_BROKEN and "severity" in broken[0]["message"]


def test_unknown_kind_is_broken(tmp_path):
    path = write(tmp_path, '''
[[rule]]
name = "bad-kind"
match.kind = "segfault"
reason_kind = "intentional"
reason = "x"
who = "a"
since = 2026-11-02
''')
    rules, broken = fr.load_rules(path)
    assert rules == [] and broken[0]["code"] == fr.RULE_BROKEN and "segfault" in broken[0]["message"]


def test_missing_who_and_since_are_broken(tmp_path):
    path = write(tmp_path, '''
[[rule]]
name = "no-owner"
match.kind = "data-race"
reason_kind = "intentional"
reason = "x"
''')
    rules, broken = fr.load_rules(path)
    assert rules == [] and broken[0]["code"] == fr.RULE_BROKEN


def test_accept_without_fingerprint_or_kind_is_broken(tmp_path):
    path = write(tmp_path, '''
[[rule]]
name = "too-broad"
match.function = "read_record"
accept = true
reason_kind = "intentional"
reason = "x"
who = "a"
since = 2026-11-02
''')
    rules, broken = fr.load_rules(path)
    assert rules == [] and broken[0]["code"] == fr.RULE_BROKEN and "fingerprint" in broken[0]["message"]


def test_bad_rating_and_reason_kind_are_broken(tmp_path):
    for bad in ('rating = "urgent"', 'reason_kind = "whatever"\nrating = "normal"'):
        path = write(tmp_path, f'''
[[rule]]
name = "r"
match.kind = "data-race"
{bad if "reason_kind" in bad else 'reason_kind = "intentional"\n' + bad}
reason = "x"
who = "a"
since = 2026-11-02
''')
        rules, broken = fr.load_rules(path)
        assert rules == [] and broken[0]["code"] == fr.RULE_BROKEN


def test_file_level_parse_error_yields_one_gap(tmp_path):
    path = write(tmp_path, "this is not toml = = =\n")
    rules, broken = fr.load_rules(path)
    assert rules == [] and len(broken) == 1 and broken[0]["code"] == fr.RULES_FILE_BROKEN


def test_only_rule_tables_allowed(tmp_path):
    path = write(tmp_path, '''
[settings]
x = 1

[[rule]]
name = "r"
match.kind = "data-race"
reason_kind = "intentional"
reason = "x"
who = "a"
since = 2026-11-02
''')
    rules, broken = fr.load_rules(path)
    assert len(rules) == 1
    assert any(g["code"] == fr.RULES_FILE_BROKEN and "settings" in g["message"] for g in broken)


# --------------------------------------------------------------------------- matching

def _rules(tmp_path, text):
    rules, broken = fr.load_rules(write(tmp_path, text))
    assert broken == [], broken
    return rules


def test_fingerprint_match_sets_identity(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "known-overflow"
match.crash_key = "deadbeefdeadbeef"
rating = "normal"
reason_kind = "intentional"
reason = "a deliberate cap"
ticket = "PROJ-1"
who = "aisha"
since = 2026-11-02
''')
    project, gaps = fr.apply_rules(record(), rules, fr.Facts(record()))
    assert project is not None
    assert project["name"] == "known-overflow" and project["rating"] == "normal"
    assert project["accepted"] is False and project["ticket"] == "PROJ-1"
    assert gaps == []


def test_type_rule_matches_a_function_anywhere_in_the_stack(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "backwards-clock-race"
match.kind = "data-race"
match.function = "advance_clock"
accept = true
reason_kind = "test-stand-in"
reason = "a test clock runs backwards and races its own counter; fixed in the test"
who = "lead"
since = 2026-11-10
''')
    rec = record(kind="data-race", function="run_step")
    # advance_clock is below the crash site, not the top frame.
    facts = fr.facts_from(rec, frames=[frame("run_step", "src/step.c"),
                                       frame("advance_clock", "test/clock.c")])
    project, gaps = fr.apply_rules(rec, rules, facts)
    assert project is not None and project["accepted"] is True
    assert project["reason_kind"] == "test-stand-in" and project["not_production"] is True


def test_file_narrowing_matches_by_tail(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "parser-ub"
match.kind = "integer-overflow"
match.file = "parser/record.c"
rating = "normal"
reason_kind = "intentional"
reason = "wrap is expected in the checksum"
who = "a"
since = 2026-11-02
''')
    rec = record(kind="integer-overflow")
    facts = fr.facts_from(rec, frames=[frame("read_record", "src/parser/record.c")])
    project, _ = fr.apply_rules(rec, rules, facts)
    assert project is not None and project["name"] == "parser-ub"


def test_no_match_returns_none(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "elsewhere"
match.crash_key = "ffffffffffffffff"
reason_kind = "intentional"
reason = "x"
who = "a"
since = 2026-11-02
''')
    project, gaps = fr.apply_rules(record(), rules, fr.Facts(record()))
    assert project is None and gaps == []


def test_expired_accept_lapses_and_is_shown(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "stale"
match.crash_key = "deadbeefdeadbeef"
accept = true
rating = "none"
reason_kind = "intentional"
reason = "was intentional"
who = "a"
since = 2026-01-01
until = 2026-06-01
''')
    project, gaps = fr.apply_rules(record(), rules, fr.Facts(record()), today=datetime.date(2026, 12, 27))
    assert project is not None and project["accepted"] is False and project["accept_expired"] is True
    assert any(g["code"] == "ACCEPT_EXPIRED" for g in gaps)
    # The expired accept's OWN rating is stale and must not stand (the accept no longer holds).
    assert project["rating"] is None


def test_accept_within_until_holds(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "fresh"
match.crash_key = "deadbeefdeadbeef"
accept = true
reason_kind = "intentional"
reason = "intentional"
who = "a"
since = 2026-01-01
until = 2027-06-01
''')
    project, _ = fr.apply_rules(record(), rules, fr.Facts(record()), today=datetime.date(2026, 12, 27))
    assert project["accepted"] is True and project["accept_expired"] is False


def test_different_kind_at_accepted_place_speaks_up(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "accepted-read"
match.kind = "use-after-free"
match.function = "run_step"
accept = true
reason_kind = "test-stand-in"
reason = "a stale read from a test clock that runs backwards; fixed in the test"
who = "lead"
since = 2026-11-10
''')
    # Now a WRITE out of bounds at the same function, a different kind: must be shown, not accepted.
    rec = record(kind="out-of-bounds", function="run_step", access="write")
    facts = fr.facts_from(rec, frames=[frame("run_step", "src/step.c")])
    project, gaps = fr.apply_rules(rec, rules, facts)
    assert project is None  # the accept rule did not match (different kind)
    assert any(g["code"] == "SHOWN_DESPITE_ACCEPT" and "write" in g["message"] for g in gaps)


def test_a_write_is_shown_despite_a_type_accept_for_a_read(tmp_path):
    # The adversarial case: a type accept on out-of-bounds + function, meant for a read, must NOT silence a
    # WRITE of that kind at that function. SPT's own rating stands.
    rules = _rules(tmp_path, '''
[[rule]]
name = "oob-read-here"
match.kind = "out-of-bounds"
match.function = "run_step"
accept = true
reason_kind = "intentional"
reason = "a read one past the end of a fixed table is harmless here"
who = "a"
since = 2026-11-02
''')
    rec = record(kind="out-of-bounds", function="run_step", access="write")
    facts = fr.facts_from(rec, frames=[frame("run_step", "src/step.c")])
    project, gaps = fr.apply_rules(rec, rules, facts)
    assert project is not None  # the rule matched (same kind + function)
    assert project["accepted"] is False and project["shown_despite_accept"] is True
    assert project["rating"] is None  # SPT's own rating stands
    assert any(g["code"] == "SHOWN_DESPITE_ACCEPT" and "write" in g["message"] for g in gaps)


def test_two_rules_on_one_crash_one_accepts_one_rates(tmp_path):
    # When a crash matches both an accept rule and a separate rating rule, the finding must not go quiet by
    # accident: only a crash the accept genuinely covers is quieted; a worse or different crash is shown.
    rules = _rules(tmp_path, '''
[[rule]]
name = "accept-the-read"
match.kind = "out-of-bounds"
match.function = "run_step"
match.access = "read"
accept = true
reason_kind = "intentional"
reason = "a bounded read one past a fixed table, known"
who = "a"
since = 2026-11-02

[[rule]]
name = "rate-oob-soon"
match.kind = "out-of-bounds"
rating = "soon"
reason_kind = "intentional"
reason = "the team cares about out-of-bounds generally"
who = "b"
since = 2026-11-02
''')

    def run(access, also_writes=False, function="run_step"):
        rec = record(kind="out-of-bounds", function=function, access=access, also_writes=also_writes)
        return fr.apply_rules(rec, rules, fr.facts_from(rec, frames=[frame(function, "src/step.c")]))

    # The read the accept covers is quiet, but both rule names and the project rating are kept (not hidden).
    project, gaps = run("read")
    assert project["accepted"] is True and set(project["names"]) == {"accept-the-read", "rate-oob-soon"}
    assert project["rating"] == "soon"

    # A write at the same place is NOT quieted by the read-only accept - it is shown, with a gap, and the
    # separate rating rule's value still stands (a team's rating never vanishes without a word).
    project, gaps = run("write")
    assert project["accepted"] is False and project["rating"] == "soon"
    assert any(g["code"] == "SHOWN_DESPITE_ACCEPT" for g in gaps)

    # A read-that-also-writes escalates the accept, but the separate rating rule's value still stands - the
    # same as the pure-write case, so a team's rating is consistent whichever way the crash is shown.
    project, gaps = run("read", also_writes=True)
    assert project["accepted"] is False and project["rating"] == "soon"
    assert any(g["code"] == "SHOWN_DESPITE_ACCEPT" for g in gaps)

    # A crash the accept does not match (different function) is shown by the rating rule, not quieted.
    project, gaps = run("read", function="other_fn")
    assert project["accepted"] is False and project["names"] == ["rate-oob-soon"] and project["rating"] == "soon"


def test_a_read_stays_accepted_and_a_write_scoped_accept_covers_the_write(tmp_path):
    # A read at the same place stays accepted; and an accept scoped match.access = "write" covers a write.
    read_rule = _rules(tmp_path, '''
[[rule]]
name = "oob-read-here"
match.kind = "out-of-bounds"
match.function = "run_step"
accept = true
reason_kind = "intentional"
reason = "a harmless read one past a fixed table"
who = "a"
since = 2026-11-02
''')
    rec_read = record(kind="out-of-bounds", function="run_step", access="read")
    project, _ = fr.apply_rules(rec_read, read_rule, fr.facts_from(rec_read, frames=[frame("run_step", "src/step.c")]))
    assert project is not None and project["accepted"] is True

    write_rule = _rules(tmp_path, '''
[[rule]]
name = "oob-write-here"
match.kind = "out-of-bounds"
match.function = "run_step"
match.access = "write"
accept = true
reason_kind = "intentional"
reason = "a write into a scratch slot that is known safe here"
who = "a"
since = 2026-11-02
''')
    rec_write = record(kind="out-of-bounds", function="run_step", access="write")
    project, _ = fr.apply_rules(rec_write, write_rule, fr.facts_from(rec_write, frames=[frame("run_step", "src/step.c")]))
    assert project is not None and project["accepted"] is True


def test_a_read_that_also_writes_is_shown_despite_a_read_scoped_accept(tmp_path):
    # A read-scoped accept (match.access = "read") must NOT silence a crash that reads AND writes: a write
    # is write-capable, so only a confirmed read-only crash stays accepted.
    rules = _rules(tmp_path, '''
[[rule]]
name = "oob-read-here"
match.kind = "out-of-bounds"
match.function = "run_step"
match.access = "read"
accept = true
reason_kind = "intentional"
reason = "a bounded read one past a fixed table is harmless here"
who = "a"
since = 2026-11-02
''')
    rec = record(kind="out-of-bounds", function="run_step", access="read", also_writes=True)
    project, gaps = fr.apply_rules(rec, rules, fr.facts_from(rec, frames=[frame("run_step", "src/step.c")]))
    assert project is not None  # the read-scoped rule matched the read
    assert project["accepted"] is False and project["shown_despite_accept"] is True
    assert project["rating"] is None
    assert any(g["code"] == "SHOWN_DESPITE_ACCEPT" for g in gaps)

    # A confirmed read-only crash at the same place stays accepted.
    rec_read = record(kind="out-of-bounds", function="run_step", access="read", also_writes=False)
    project, _ = fr.apply_rules(rec_read, rules, fr.facts_from(rec_read, frames=[frame("run_step", "src/step.c")]))
    assert project is not None and project["accepted"] is True


def test_unconfirmed_access_is_shown_not_accepted(tmp_path):
    # When the log does not say read or write for a kind where a write is worse, a read-only type accept
    # (no match.access) must NOT silence it: a write cannot be ruled out, so it is shown, rated by SPT.
    rules = _rules(tmp_path, '''
[[rule]]
name = "oob-read-here"
match.kind = "out-of-bounds"
match.function = "run_step"
accept = true
reason_kind = "intentional"
reason = "a read one past the end of a fixed table is harmless here"
who = "a"
since = 2026-11-02
''')
    rec = record(kind="out-of-bounds", function="run_step", access=None)  # log did not record read/write
    project, gaps = fr.apply_rules(rec, rules, fr.facts_from(rec, frames=[frame("run_step", "src/step.c")]))
    assert project is not None  # the rule matched
    assert project["accepted"] is False and project["shown_despite_accept"] is True
    assert project["rating"] is None
    assert any(g["code"] == "SHOWN_DESPITE_ACCEPT" and "read or a write" in g["message"] for g in gaps)


def test_continue_run_marks_the_run_tainted(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "keep-going"
match.crash_key = "deadbeefdeadbeef"
accept = true
continue_run = true
reason_kind = "test-stand-in"
reason = "a test clock runs backwards; the run was kept going to see later steps"
who = "lead"
since = 2026-11-10
''')
    project, _ = fr.apply_rules(record(), rules, fr.Facts(record()))
    assert project["accepted"] is True and project["continue_run"] is True and project["tainted"] is True


def test_a_refused_accept_does_not_keep_the_run_going(tmp_path):
    # An accept whose continue_run asked to keep the run going does NOT do so once the accept is refused
    # (here, expired): the run is not continued, so continue_run and tainted are both false.
    rules = _rules(tmp_path, '''
[[rule]]
name = "keep-going"
match.crash_key = "deadbeefdeadbeef"
accept = true
continue_run = true
until = 2026-11-20
reason_kind = "test-stand-in"
reason = "a test clock runs backwards; this was accepted only until the rig was fixed"
who = "lead"
since = 2026-11-10
''')
    project, gaps = fr.apply_rules(record(), rules, fr.Facts(record()))
    assert project["accepted"] is False and project["accept_expired"] is True
    assert project["continue_run"] is False and project["tainted"] is False


# --------------------------------------------------------------------------- unsupported / not-checked

def test_alloc_function_rule_is_unsupported_not_unused(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "alloc-here"
match.kind = "use-after-free"
match.alloc_function = "make_buffer"
accept = true
reason_kind = "test-stand-in"
reason = "a buffer freed early by a backwards test clock is read again; fixed in the test"
who = "lead"
since = 2026-11-10
''')
    rec = record(kind="use-after-free")
    facts = fr.facts_from(rec, frames=[frame("run_step", "src/step.c")])
    project, gaps = fr.apply_rules(rec, rules, facts)
    # It must NOT silence on kind alone, and it is reported as unsupported, not matched, not unused.
    assert project is None
    assert any(g["code"] == fr.RULE_FIELD_UNSUPPORTED and "alloc_function" in g["message"] for g in gaps)
    assert fr.unused_gaps(rules) == []  # never checked, so never "unused"
    assert rules[0].used is False and rules[0].checked is False


def test_program_rule_not_checked_without_a_program(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "prog-wide"
match.kind = "data-race"
match.program = "demo"
accept = true
reason_kind = "environment"
reason = "known in this harness"
who = "a"
since = 2026-11-02
''')
    rec = record(kind="data-race")
    project, gaps = fr.apply_rules(rec, rules, fr.Facts(rec))  # no program given
    assert project is None
    assert any(g["code"] == fr.RULE_NOT_CHECKED and "program" in g["message"] for g in gaps)


def test_program_rule_matches_when_a_program_is_given(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "prog-wide"
match.kind = "data-race"
match.program = "demo"
accept = true
reason_kind = "environment"
reason = "known in this harness"
who = "a"
since = 2026-11-02
''')
    rec = record(kind="data-race")
    facts = fr.facts_from(rec, program="demo")
    project, _ = fr.apply_rules(rec, rules, facts)
    assert project is not None and project["accepted"] is True


def test_unused_gap_only_for_checked_rules(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "never-here"
match.crash_key = "ffffffffffffffff"
reason_kind = "intentional"
reason = "x"
who = "a"
since = 2026-11-02
''')
    fr.apply_rules(record(), rules, fr.Facts(record()))
    unused = fr.unused_gaps(rules)
    assert len(unused) == 1 and unused[0]["code"] == fr.RULE_UNUSED


def test_wide_type_accept_is_flagged(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "all-leaks"
match.kind = "memory-leak"
accept = true
reason_kind = "intentional"
reason = "leaks on shutdown are accepted project-wide"
who = "a"
since = 2026-11-02
''')
    rec = record(kind="memory-leak")
    project, _ = fr.apply_rules(rec, rules, fr.Facts(rec))
    assert project is not None and project["wide"] is True and project["accepted"] is True


def test_log_text_match_is_flagged(tmp_path):
    rules = _rules(tmp_path, '''
[[rule]]
name = "by-message"
match.kind = "abort"
match.log_text = "deliberate stop"
reason_kind = "intentional"
reason = "the program stops itself on this condition"
who = "a"
since = 2026-11-02
''')
    rec = record(kind="abort", key=None)
    facts = fr.facts_from(rec, log_text="the program printed: deliberate stop and exited")
    project, _ = fr.apply_rules(rec, rules, facts)
    assert project is not None and project["leaned_on_log"] is True


# --------------------------------------------------------------------------- name/file compares

def test_short_name_strips_namespace_template_and_args():
    assert fr.short_name("ns::Cls<T>::take(int, int)") == "take"
    assert fr.short_name("take") == "take"
    assert fr.short_name("a::b::c") == "c"


def test_same_function_matches_bare_or_qualified():
    assert fr.same_function("take", "ns::store::take(int)")
    assert fr.same_function("ns::store::take", "take")
    assert not fr.same_function("take", "put")
