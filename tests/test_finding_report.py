"""Tests of commands/finding_report.py: build a record from a crash finding, score it, render the page.

The test compares the answer with a known right one, not only that something answered: each case
pins the haste verdict, the two scores and the exact report sections the model must produce. The
record is validated against schemas/answers/spt.finding.1.json. Fixtures are made-up findings.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import answers  # noqa: E402
import finding_report  # noqa: E402

SCHEMA = answers.strict("spt.finding/1")   # A field that the form does not name fails here
VALIDATOR = Draft7Validator(SCHEMA)


# --- fixtures: made-up crash_report findings of each kind ---------------------------------------

def _huge_alloc() -> dict:
    return {
        "id": "huge-alloc-sample",
        "title": "Huge memory request",
        "kind": "huge-allocation",
        "severity": "medium",
        "message": "A sample reader asked for a large buffer from a tiny input.",
        "cwe": ["CWE-789"],
        "location": {"file": "lib/sample_reader.c", "line": 108},
        "evidence": {"file": "findings/crashes/sample.txt"},
        "partial_fingerprints": {"spt.crashkey/1": "sample-alloc-key"},
        "raw": {"size": 900000000, "tool": "sample-fuzzer"},
    }


def _memory_safety() -> dict:
    return {
        "id": "oob-sample",
        "title": "Out-of-bounds write",
        "kind": "out-of-bounds",
        "severity": "high",
        "message": "A sample parser wrote past the end of a buffer.",
        "cwe": ["CWE-787"],
        "location": {"file": "lib/sample_parser.c", "line": 619},
        "evidence": {"file": "findings/crashes/sample2.txt"},
        "partial_fingerprints": {"spt.crashkey/1": "sample-oob-key"},
        "raw": {"tool": "sample-checker", "kind": "out-of-bounds", "access": "write"},
    }


# --- schema -------------------------------------------------------------------------------------

@pytest.mark.parametrize("finding", [_huge_alloc(), _memory_safety()])
def test_record_matches_schema(finding):
    record = finding_report.build_record(finding, where="library", found_by="fuzzing")
    errors = sorted(VALIDATOR.iter_errors(record), key=str)
    assert not errors, errors


@pytest.mark.parametrize("verdict", ["different_crash", "crash_unconfirmed", "no_path_found", "not_in_build"])
def test_a_record_with_a_v2_reachability_verdict_validates(verdict):
    # The schema's reachability.verdict enum must accept every verdict the reader can write, or a genuine
    # "crashed but not this bug" record would be rejected downstream.
    reach = {"verdict": verdict, "consumer_stack": [], "library_function": None, "paths": [],
             "reader_coverage": None, "tried": [], "not_known": []}
    record = finding_report.build_record(_memory_safety(), where="library", reachability=reach)
    errors = sorted(VALIDATOR.iter_errors(record), key=str)
    assert not errors, errors


# --- scoring and haste --------------------------------------------------------------------------

def test_huge_alloc_reserve_only_is_low_and_normal():
    # No committed reading, reachability unknown -> reserve-only is low, how-easy a guess.
    record = finding_report.build_record(_huge_alloc(), where="library")
    assert record["scores"]["bad"] == {
        "score": 1,
        "why": "an allocation request; whether it is really committed was not measured (reserve-only is low)",
        "basis": "guess",
    }
    assert record["so_what"]["haste"] == "normal"


def test_huge_alloc_committed_is_medium():
    record = finding_report.build_record(
        _huge_alloc(), where="library", committed_bytes=700000000, measured_on="sample build")
    assert record["scores"]["bad"]["score"] == 2
    assert record["scores"]["bad"]["basis"] == "computed"


def test_committed_under_threshold_stays_low():
    record = finding_report.build_record(_huge_alloc(), committed_bytes=6 * 1024 * 1024)
    assert record["scores"]["bad"]["score"] == 1
    assert "only reserved" in record["scores"]["bad"]["why"]


def test_memory_safety_write_is_three():
    record = finding_report.build_record(_memory_safety(), where="library")  # access=write
    assert record["scores"]["bad"]["score"] == 3
    assert record["scores"]["bad"]["basis"] == "computed"
    assert "write" in record["scores"]["bad"]["why"]


def test_a_write_after_a_wild_read_counts_as_a_guess():
    finding = _memory_safety()
    finding["raw"].update(access="read", also_writes=True)
    record = finding_report.build_record(finding, where="library")
    assert (record["scores"]["bad"]["score"], record["scores"]["bad"]["basis"]) == (3, "guess")
    assert record["what"]["access"] == "read" and "then write there too" in finding_report._consequence(record)


def test_memory_safety_read_is_two_and_soon():
    finding = _memory_safety()
    finding["raw"]["access"] = "read"
    record = finding_report.build_record(finding, where="library")
    record["reachability"] = {"verdict": "reached", "paths": [{"chain": [], "proven": True}],
                              "library_function": "x", "consumer_stack": [], "tried": [], "not_known": []}
    record = finding_report.score(record)
    assert record["scores"]["bad"]["score"] == 2
    # A read is only the first error (a write may follow on the same input), so it is a guess, not certain.
    assert record["scores"]["bad"]["basis"] == "guess"
    assert record["so_what"]["haste"] == "soon"


def test_a_small_offset_address_is_a_guess_not_a_certain_low():
    # A read at a small address off zero is most likely a field of a null struct, but the log cannot rule
    # out a null pointer plus an attacker-chosen index that is small on this input, so it is a guess with a
    # gap (1), never a certain low. A write there is 2, also a guess.
    finding = _memory_safety()
    finding["raw"] = {"tool": "sample-checker", "kind": "bad-access", "crash_type": "SEGV",
                      "access": "read", "null_deref": True, "fault_address": 0x18}
    record = finding_report.build_record(finding, where="library")
    assert record["what"]["kind"] == "memory-safety"
    assert record["scores"]["bad"]["score"] == 1 and record["scores"]["bad"]["basis"] == "guess"
    assert any(g["code"] == "BAD_IS_A_GUESS" for g in record["not_known"])
    finding["raw"]["access"] = "write"
    bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
    assert bad["score"] == 2 and bad["basis"] == "guess"


def test_a_call_to_a_small_input_controlled_address_is_a_high_guess():
    # pc == the faulting address and it is NOT zero: the program jumped to an address the input steered
    # (here a small 0x41). Only a jump to exactly zero is a reliable null call; any other is a control
    # transfer, scored high as a guess, even when the address is below the near-null limit.
    finding = _memory_safety()
    finding["raw"] = {"tool": "sample-checker", "kind": "bad-access", "crash_type": "SEGV",
                      "access": "read", "fault_address": 0x41, "pc": 0x41}
    bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
    assert bad["score"] == 3 and bad["basis"] == "guess"


def test_execution_at_address_zero_is_a_low_guess_not_a_certain_null_call():
    # pc == 0 and the faulting address == 0 is most likely a call through a null function pointer, but a
    # code pointer overwritten with zero bytes looks identical in the log, so it is a low guess, never a
    # certain low.
    finding = _memory_safety()
    finding["raw"] = {"tool": "sample-checker", "kind": "bad-access", "crash_type": "SEGV",
                      "access": "read", "null_deref": True, "fault_address": 0, "pc": 0}
    bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
    assert bad["score"] == 1 and bad["basis"] == "guess"


def test_exact_zero_address_is_a_guess_never_harmless():
    # An exactly-zero faulting READ is a true null OR a crafted non-canonical address; only si_code (not
    # recorded) tells them apart, so it is a guess with a gap, never a computed harmless 1. A WRITE is
    # never low: it takes the wild-write path (3, guess).
    finding = _memory_safety()
    finding["raw"] = {"tool": "sample-checker", "kind": "bad-access", "crash_type": "SEGV",
                      "access": "read", "null_deref": True, "fault_address": 0, "pc": 0x400f00}
    record = finding_report.build_record(finding, where="library")
    bad = record["scores"]["bad"]
    assert bad["score"] == 2 and bad["basis"] == "guess"
    assert "si_code" in bad["why"]
    assert any(g["code"] == "BAD_IS_A_GUESS" for g in record["not_known"])
    finding["raw"]["access"] = "write"
    bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
    assert bad["score"] == 3 and bad["basis"] == "guess"


def test_a_null_deref_with_no_recorded_address_is_not_assumed_harmless():
    # Without a parsed address the sanitizer did not pin the fault down, so it is not assumed harmless:
    # the worst is taken, as a guess with a gap.
    finding = _memory_safety()
    finding["raw"] = {"tool": "sample-checker", "kind": "bad-access", "crash_type": "SEGV",
                      "access": "read", "null_deref": True}
    record = finding_report.build_record(finding, where="library")
    assert record["scores"]["bad"]["score"] == 3
    assert record["scores"]["bad"]["basis"] == "guess"


def test_use_after_free_is_serious_even_on_a_read():
    for access in ("read", "write"):
        finding = _memory_safety()
        finding["kind"], finding["cwe"] = "use-after-free", []   # a real UAF finding carries no CWE-787
        finding["raw"] = {"tool": "sample-checker", "kind": "use-after-free",
                          "crash_type": "heap-use-after-free", "access": access}
        record = finding_report.build_record(finding, where="library")
        bad = record["scores"]["bad"]
        assert bad["score"] == 3 and bad["basis"] == "guess"
        assert "use-after-free" in bad["why"]


@pytest.mark.parametrize("access, also, score", [("read", False, 2), ("read", True, 3), ("write", False, 3), (None, False, 3)])
def test_guarded_memory_is_rated_by_what_was_done_to_it(access, also, score):
    finding = _memory_safety()
    finding["kind"], finding["cwe"] = "use-after-poison", []
    finding["raw"] = {"tool": "asan", "kind": "use-after-poison", "crash_type": "use-after-poison", "access": access, "also_writes": also}
    record = finding_report.build_record(finding, where="library")
    assert (record["what"]["kind"], record["scores"]["bad"]["score"], record["scores"]["bad"]["basis"]) == ("memory-safety", score, "guess")
    said = finding_report.render(record)
    assert "after it was freed" not in said and "RATING_NOT_CLASSIFIED" not in said
    if not also:
        assert "marked as not to be used" in record["scores"]["bad"]["why"] and "past the end of the input" in said


def test_a_deep_recursion_stack_is_a_low_guess_not_a_certain_low():
    # A deep repeating stack looks like runaway recursion (1), but one large input-sized frame can also
    # clear the guard page, so it is a low guess that names the check, never a certain low.
    finding = _memory_safety()
    finding["kind"], finding["cwe"] = "stack-exhaustion", []
    finding["raw"] = {"tool": "sample-checker", "kind": "stack-exhaustion", "crash_type": "stack-overflow",
                      "stack_recursion": True}
    record = finding_report.build_record(finding, where="library")
    assert record["what"]["kind"] == "stack-exhaustion"
    assert record["scores"]["bad"]["score"] == 1 and record["scores"]["bad"]["basis"] == "guess"


def test_a_big_single_stack_frame_is_a_high_guess():
    # No repeating frame and bp - sp far past the guard page: a single huge frame (an input-sized local
    # array) that can jump the guard page into other memory. High, as a guess.
    finding = _memory_safety()
    finding["kind"], finding["cwe"] = "stack-exhaustion", []
    finding["raw"] = {"tool": "sample-checker", "kind": "stack-exhaustion", "crash_type": "stack-overflow",
                      "stack_recursion": False, "bp": 0x7ffffffff000, "sp": 0x7fff7ffff000}  # ~2 GiB
    bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
    assert bad["score"] == 3 and bad["basis"] == "guess"


def test_a_stack_overflow_with_no_recursion_proof_is_never_a_certain_low():
    # No repeating frame; a small or absent bp - sp (a frame-pointer-less build reuses bp) must not be
    # read as recursion. It stays a guess, never a computed 1.
    for raw in ({"stack_recursion": False},  # no bp/sp at all
                {"stack_recursion": False, "bp": 0x7ffffffff020, "sp": 0x7ffffffff000}):  # small by chance
        finding = _memory_safety()
        finding["kind"], finding["cwe"] = "stack-exhaustion", []
        finding["raw"] = {"tool": "sample-checker", "kind": "stack-exhaustion",
                          "crash_type": "stack-overflow", **raw}
        bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
        assert bad["basis"] == "guess" and bad["score"] != 1, raw


def test_a_wild_jump_pc_equals_address_is_worst():
    # pc == the faulting address: the program jumped to a wild location. The sanitizer calls it a read.
    finding = _memory_safety()
    finding["raw"] = {"tool": "sample-checker", "kind": "bad-access", "crash_type": "SEGV",
                      "access": "read", "fault_address": 0x414141410000, "pc": 0x414141410000}
    record = finding_report.build_record(finding, where="library")
    bad = record["scores"]["bad"]
    assert bad["score"] == 3 and bad["basis"] == "guess"
    assert "jump" in bad["why"]


def test_a_shadow_region_fault_direction_is_not_trusted():
    # A fault inside the sanitizer's shadow region: the read/write label is unreliable, so assume the worst.
    finding = _memory_safety()
    finding["raw"] = {"tool": "sample-checker", "kind": "bad-access", "crash_type": "SEGV",
                      "access": "read", "fault_address": 0x8FFF8000, "pc": 0x400f00}
    record = finding_report.build_record(finding, where="library")
    bad = record["scores"]["bad"]
    assert bad["score"] == 3 and bad["basis"] == "guess"
    assert "shadow" in bad["why"]


def test_unchecked_reachability_never_reassures_a_serious_bug():
    # A wild write with reachability not checked must NOT read "Normal. Backlog it." It errs to "soon"
    # and says how easy it is is not known yet.
    record = finding_report.build_record(_memory_safety(), where="library")  # access=write, no reachability
    assert record["reachability"]["verdict"] == "unknown"
    assert record["scores"]["bad"]["score"] == 3
    assert record["so_what"]["haste"] == "soon"
    assert record["so_what"]["basis"] == "guess"
    assert "not yet known" in record["so_what"]["line"]
    assert "Backlog it" not in record["so_what"]["line"]


def test_unchecked_reachability_keeps_a_low_bug_normal_but_flags_it():
    # A clean low-impact crash stays "normal" even with nobody checked whether input from outside gets there, but the line still says
    # how easy it is is not known - it never hides the missing information.
    finding = _memory_safety()
    finding["raw"] = {"tool": "sample-checker", "kind": "bad-access", "crash_type": "SEGV",
                      "access": "read", "null_deref": True, "fault_address": 0x18}
    record = finding_report.build_record(finding, where="library")
    assert record["scores"]["bad"]["score"] == 1
    assert record["so_what"]["haste"] == "normal"
    assert "nobody checked whether input from outside gets there" in record["so_what"]["line"]


def test_an_old_v1_reached_is_read_as_unconfirmed_never_a_proven_path():
    # A spt.reachability/1 answer never compared the product's crash with the original, so its "reached" is
    # read as crash_unconfirmed: never a proven path, never reassuring.
    answer = {"schema": "spt.answer/1", "data_schema": "spt.reachability/1",
              "gaps": [{"code": "RUNTIME_LOAD_NOT_COVERED", "message": "run-time loading not covered"}],
              "data": {"findings": [
                  {"input": "a", "crash_key": {"version": "sptCrashKey/v1", "value": "kv"},
                   "crash_type": "x", "exit_code": 1, "timed_out": False, "log": "l",
                   "reachability": {"verdict": "reached", "consumer_stack": [], "library_function": "read_entry",
                                    "paths": [{"chain": [], "proven": True}], "reader_coverage": None,
                                    "tried": [], "not_known": []}}]}}
    block = finding_report.reachability_from_answer(answer, "kv")
    assert block["verdict"] == "crash_unconfirmed"
    assert block["library_function"] == "read_entry"
    assert block["not_known"][0]["code"] == "RUNTIME_LOAD_NOT_COVERED"   # the check's caveat rides along
    record = finding_report.build_record(_memory_safety(), where="library", reachability=block)
    assert record["scores"]["easy"]["score"] == 1          # not known, not the reached 2
    assert record["so_what"]["haste"] != "emergency"       # never reassure, never over-rate on an unconfirmed crash
    assert any(g["code"] == "REACHABILITY_UNCONFIRMED" for g in record["not_known"])


def test_build_reads_a_v2_reachability_answer_matching_the_original_key():
    # A spt.reachability/2 answer: match on original.crash_key (the record's own key), and a confirmed
    # reach with a proven path scores how-easy 2.
    answer = {"schema": "spt.answer/1", "data_schema": "spt.reachability/2",
              "gaps": [{"code": "RUNTIME_LOAD_NOT_COVERED", "message": "run-time loading not covered"}],
              "data": {"findings": [
                  {"input": "a", "input_sha256": "ff",
                   "original": {"crash_key": {"version": "sptCrashKey/v1", "value": "kv"}, "kind": "out-of-bounds",
                                "function": "read_entry", "file": "a.c", "line": 6, "source": "a.log"},
                   "crash_key": {"version": "sptCrashKey/v1", "value": "kv"},
                   "reachability": {"verdict": "reached", "comparison": {"result": "same", "reason": "same"},
                                    "consumer_stack": [], "library_function": "read_entry", "stated_function": None,
                                    "paths": [{"chain": [], "proven": True}], "reader_coverage": None,
                                    "tried": [], "not_known": []}}]}}
    block = finding_report.reachability_from_answer(answer, "kv")
    assert block["verdict"] == "reached"
    assert block["library_function"] == "read_entry"
    record = finding_report.build_record(_memory_safety(), where="library", reachability=block)
    assert record["scores"]["easy"]["score"] == 2
    assert record["so_what"]["haste"] == "emergency"


def test_a_v2_different_crash_is_not_reassuring_and_rides_a_gap():
    # The product crashed, but not as the original bug: never proof the bug is reachable, never reassuring.
    answer = {"schema": "spt.answer/1", "data_schema": "spt.reachability/2",
              "gaps": [{"code": "DIFFERENT_CRASH", "message": "crashed differently", "at": ["a"]}],
              "data": {"findings": [
                  {"input": "a", "input_sha256": "ff",
                   "original": {"crash_key": {"version": "sptCrashKey/v1", "value": "kv"}, "kind": "out-of-bounds",
                                "function": "copy_labels", "file": "labels.c", "line": 6, "source": "labels.log"},
                   "crash_key": {"version": "sptCrashKey/v1", "value": "other"},
                   "reachability": {"verdict": "different_crash",
                                    "comparison": {"result": "different", "reason": "elsewhere"},
                                    "consumer_stack": [], "library_function": "read_title", "stated_function": None,
                                    "paths": [], "reader_coverage": None, "tried": [], "not_known": []}}]}}
    block = finding_report.reachability_from_answer(answer, "kv")
    assert block["verdict"] == "different_crash"
    record = finding_report.build_record(_memory_safety(), where="library", reachability=block)
    assert record["scores"]["easy"]["score"] == 1          # not known, not reached
    assert record["so_what"]["haste"] != "emergency"
    codes = {g["code"] for g in record["not_known"]}
    assert "REACHABILITY_UNCONFIRMED" in codes and "DIFFERENT_CRASH" in codes


def test_build_reads_a_find_fix_answer():
    answer = {"schema": "spt.answer/1", "data_schema": "spt.find-fix/1",
              "data": {"bugs": [{"id": "ms-1", "verdict": "fixed", "newest": "gone",
                                 "commit": {"commit": "a" * 40, "author": "x", "date": "2020", "title": "fix"},
                                 "affected": [{"release": "3.0", "replayed": True}],
                                 "releases": [{"commit": "a" * 40, "author": "x", "date": "2020",
                                               "title": "fix", "first_release": "3.1", "before": None, "seen": None}],
                                 "not_known": []}]}}
    finding = _memory_safety()
    finding["id"] = "ms-1"
    versions = finding_report.versions_from_answer(answer, bug_id="ms-1")
    assert versions["verdict"] == "fixed" and versions["newest"] == "gone"
    record = finding_report.build_record(finding, where="library", versions=versions)
    assert record["so_what"]["haste"] == "none"               # already fixed in the newest version
    assert "already fixed" in record["so_what"]["line"]


def test_find_fix_matches_by_function_when_ids_differ():
    # A find-fix run keys bugs `bug-N`, a crash report keys findings `crash-...`; they never match by id,
    # so the bug is found by its crashing function.
    answer = {"data": {"bugs": [
        {"id": "bug-0", "verdict": "still_there", "newest": "same", "commit": None,
         "functions": ["other_fn"], "affected": [], "releases": [], "not_known": []},
        {"id": "bug-1", "verdict": "fixed", "newest": "gone",
         "commit": {"commit": "a" * 40, "author": "x", "date": "2020", "title": "fix"},
         "functions": ["read_entry"], "affected": [], "releases": [], "not_known": []}]}}
    v = finding_report.versions_from_answer(answer, bug_id="crash-abc123", function="read_entry")
    assert v["verdict"] == "fixed"                             # matched the right bug by function, not id


def test_find_fix_matches_a_cpp_signature_against_a_bare_name():
    # The crash frame carries a C++ signature/template; find-fix holds the bare name. They must still match.
    answer = {"data": {"bugs": [
        {"id": "bug-1", "verdict": "fixed", "newest": "gone",
         "commit": {"commit": "a" * 40, "author": "x", "date": "2020", "title": "fix"},
         "functions": ["shop::put_item"], "affected": [], "releases": [], "not_known": []}]}}
    v = finding_report.versions_from_answer(answer, function="shop::put_item(int, int)")
    assert v is not None and v["verdict"] == "fixed"


def test_find_fix_does_not_collide_two_classes_sharing_a_method_name():
    # gui::put_item and shop::put_item share a bare name but are different functions: the crash in
    # shop::put_item must NOT borrow gui::put_item's "fixed".
    answer = {"data": {"bugs": [
        {"id": "bug-1", "verdict": "fixed", "newest": "gone",
         "commit": {"commit": "a" * 40, "author": "x", "date": "2020", "title": "fix"},
         "functions": ["gui::put_item"], "affected": [], "releases": [], "not_known": []}]}}
    v = finding_report.versions_from_answer(answer, function="shop::put_item(int, int)")
    assert v is None                                           # no bare-name collision across namespaces


def test_find_fix_does_not_attach_the_wrong_bug_when_absent():
    # The finding is identifiable but not in the run: keep "unknown", never borrow another bug's "fixed".
    answer = {"data": {"bugs": [
        {"id": "bug-0", "verdict": "fixed", "newest": "gone", "commit": None,
         "functions": ["other_fn"], "affected": [], "releases": [], "not_known": []}]}}
    assert finding_report.versions_from_answer(answer, bug_id="crash-xyz", function="read_entry") is None


def _overflow(*stack, key="k-author", **more) -> dict:
    """A finding as crash_report writes it."""
    return {
        "id": "crash-0123456789abcdef", "title": "Program error: out-of-bounds", "severity": "high", "message": "A sample overflow.",
        "location": {"file": "names.c", "line_start": 9}, "raw_source": "crash-author", "partial_fingerprints": {"sptCrashKey/v1": key},
        "raw": {"tool": "asan", "kind": "out-of-bounds", "access": "write",
                "crash_key": {"version": "sptCrashKey/v1", "value": key, "kind": "out-of-bounds", "stacks": [list(stack)]}}, **more}


def _fixed_bug(number, *stack, key=None, letter="a", inputs=("crash-author",), **more) -> dict:
    """A bug as spt find-fix answers it. key is None in an answer of a version that did not give the crash key."""
    commit = {"commit": letter * 40, "author": "x", "date": "2020", "title": f"Check {stack[-2]}"}
    return {"id": f"bug-{number}", "verdict": "fixed", "newest": "gone", "kind": "out-of-bounds", "crash_key": key, "functions": list(stack),
            "inputs": list(inputs), "commit": commit, "checks": [], "affected": [],
            "releases": [{**commit, "first_release": f"v1.{number}", "before": None, "seen": True}], "not_known": [], **more}


TITLE, AUTHOR = ("copy_name", "read_title", "main"), ("copy_name", "read_author", "main")


@pytest.mark.parametrize("bugs, wanted, how", [
    # Two bugs in one function: the crash key decides, then the functions on the call stack.
    ([_fixed_bug(1, *TITLE, key="k-title"), _fixed_bug(2, *AUTHOR, key="k-author", letter="b")], "bug-2", "crash_key"),
    ([_fixed_bug(1, *TITLE), _fixed_bug(2, *AUTHOR, letter="b")], "bug-2", "call_stack"),
    ([_fixed_bug(1, *AUTHOR, inputs=["other"]), _fixed_bug(2, *AUTHOR, inputs=["crash-author"])], "bug-2", "input"),
    ([_fixed_bug(1, *AUTHOR, kind="use-after-free"), _fixed_bug(2, *AUTHOR)], "bug-2", "call_stack"),
])
def test_the_fix_is_that_of_the_same_crash_and_not_only_of_the_same_function(bugs, wanted, how):
    block = finding_report.versions_from_answer({"data": {"bugs": bugs}}, finding=_overflow(*AUTHOR))
    bug = next(one for one in bugs if one["id"] == wanted)
    assert (block["commit"], block["releases"], block["matched_by"]) == (bug["commit"], bug["releases"], how)
    assert "candidates" not in block


@pytest.mark.parametrize("bugs, listed", [
    ([_fixed_bug(1, *TITLE)], ["bug-1"]),                                                # another way to the function
    ([_fixed_bug(1, *AUTHOR, key="k-other")], ["bug-1"]),                                # another crash key
    ([_fixed_bug(1, *AUTHOR, kind="use-after-free")], ["bug-1"]),
    ([_fixed_bug(1, *AUTHOR, inputs=[]), _fixed_bug(2, *AUTHOR, inputs=[]), _fixed_bug(3, *TITLE)], ["bug-1", "bug-2"]),
    ([_fixed_bug(1, *TITLE, inputs=["crash-author"])], ["bug-1"]),                       # another file can have the same name
])
def test_a_fix_that_may_be_of_another_bug_is_listed_and_not_named_as_the_fix(bugs, listed):
    block = finding_report.versions_from_answer({"data": {"bugs": bugs}}, finding=_overflow(*AUTHOR))
    assert (block["verdict"], block["commit"], [one["id"] for one in block["candidates"]]) == ("unknown", None, listed)
    record = finding_report.build_record(_overflow(*AUTHOR), where="product", versions=block)
    VALIDATOR.validate(record)
    assert record["so_what"]["haste"] == "soon" and "FIX_MATCH_AMBIGUOUS" in {gap["code"] for gap in record["not_known"]}
    page = finding_report.render(record)
    versions = page.split("## Versions\n")[1].split("\n\n")[0]
    assert "already fixed" not in page and versions.startswith("Not known. ")
    assert [line.split(",")[0] for line in versions.splitlines() if line.startswith("- ")] == [f"- {name}" for name in listed]
    assert f"copy_name < {bugs[0]['functions'][1]} < main: Fixed in v1.1 (commit {'a' * 40}" in versions


def test_the_fix_of_a_crash_with_the_same_key_is_not_sure_if_this_input_was_not_tried():
    """A crash key does not say where the memory was freed, for example, so two bugs can have the same one."""
    answer = {"data": {"bugs": [_fixed_bug(1, *AUTHOR, key="k-author", inputs=["other"])]}}
    # A finding of a fuzzing job has its log or a hash as raw_source, so a person has to give the input.
    for source, inputs, tried in ("crash-author", [], False), ("libfuzzer.log", [], False), ("libfuzzer.log", ["/cases/other"], True), ("other", [], True):
        block = finding_report.versions_from_answer(answer, finding=_overflow(*AUTHOR, raw_source=source), inputs=inputs)
        record = finding_report.build_record(_overflow(*AUTHOR), where="product", versions=block)
        VALIDATOR.validate(record)
        page = finding_report.render(record)
        assert block["input_tried"] is tried and record["so_what"]["haste"] == ("none" if tried else "soon")
        assert ("already fixed" in page) is tried and ("SPT does not see that find-fix tried an input of this crash" in page) is not tried
        assert ("FIX_NOT_TRIED_WITH_INPUT" in {gap["code"] for gap in record["not_known"]}) is not tried


def test_a_record_of_an_older_version_keeps_its_doubt():
    record = finding_report.build_record(_overflow(*AUTHOR), where="product", versions={**_fixed_bug(1, *TITLE), "fix_match_fits": 2})
    assert "This may be another bug: 2 bugs of the find-fix run crash in this function." in finding_report.render(record)


@pytest.mark.parametrize("wrong", [[], "text", {"data": []}, {"data": {"bugs": ["bug-1"]}}, {}])
def test_a_file_that_is_no_answer_of_find_fix(wrong):
    with pytest.raises(ValueError, match="no answer of `spt find-fix --json`"):
        finding_report.versions_from_answer(wrong, finding=_overflow(*AUTHOR))


def test_text_from_outside_does_not_change_the_page():
    bug = _fixed_bug(1, *AUTHOR)
    bug["commit"]["title"] = "![x](http://sample.invalid)\n## Known as <img src=x>"
    record = finding_report.build_record(
        _overflow(*AUTHOR), where="product", versions=finding_report.versions_from_answer({"data": {"bugs": [bug]}}, finding=_overflow(*AUTHOR)),
        inputs=[{"file": "a\n## Versions", "sha256": None, "bytes": 1}], replay={"spt_command": "run ```\n```\x0cb <crash >log", "program": "here\n# x"})
    page = finding_report.render(record)
    headings = [line for line in page.splitlines() if line.startswith("#")]
    assert len(headings) == len(set(headings)) == 10
    assert '"!\\[x\\](http://sample.invalid) ## Known as \\<img src=x\\>"' in page
    assert "  ````\n  run ```\n  ```\x0cb <crash >log\n  ````\n" in page and "fill in" not in page


def test_a_bug_in_no_function_of_the_run_gets_nothing():
    answer = {"data": {"bugs": [_fixed_bug(1, "copy_line", "read_author", "main")]}}
    # copy_name calls nothing of it: a function further up the stack is no match.
    assert finding_report.versions_from_answer(answer, finding=_overflow("read_author", "main")) is None


def test_a_person_can_say_which_bug_of_the_run_it_is(tmp_path, capsys):
    def file(name, data):
        (tmp_path / name).write_text(json.dumps(data))
        return str(tmp_path / name)
    finding = file("finding.json", _overflow(*AUTHOR))
    fixes = file("fixes.json", {"data": {"bugs": [_fixed_bug(1, *TITLE), _fixed_bug(2, *TITLE, letter="b")]}})
    assert finding_report.main(["build", finding, "--find-fix", fixes, "--find-fix-bug", "bug-2"]) == 0
    versions = json.loads(capsys.readouterr().out)["versions"]
    assert (versions["commit"]["commit"], versions["matched_by"]) == ("b" * 40, "asked")
    assert finding_report.main(["build", finding, "--find-fix", fixes, "--find-fix-bug", "bug-3"]) == 2
    error = json.loads(capsys.readouterr().out)["error"]
    assert error["code"] == "INVALID_ARGUMENTS" and "bug-1, bug-2" in error["message"]
    with pytest.raises(SystemExit) as stopped:
        finding_report.main(["build", finding, "--find-fix-bug", "bug-3"])
    assert stopped.value.code == 2 and json.loads(capsys.readouterr().out)["error"]["code"] == "INVALID_ARGUMENTS"


# --- what a colleague needs to replay it, and your own fix --------------------------------------

def _replay(**bug) -> dict:
    """A replay-result.json of a changed program."""
    return {"fix_check": {
        "control": "good.txt", "runs": 3, "new_crashes": [], "unsteady_inputs": [], "warnings": [], "probably_one_cause": [],
        "change": {"file": "fix.diff", "sha256": "c" * 64, "line_count": 1},
        "bugs": [
            {"number": 1, "name": "copy_line", "crash_key": "k-line", "verdict": "still", "input_count": 9, "no_longer_crash": 0, "still_crash": 9,
             "crash_elsewhere": 0, "unclear": 0, "not_run": 0, "elsewhere": [], "examples": [], "changed_lines": None},
            {"number": 2, "name": "copy_name", "crash_key": "k-author", "verdict": "stopped", "input_count": 3, "no_longer_crash": 3, "still_crash": 0,
             "crash_elsewhere": 0, "unclear": 0, "not_run": 0, "elsewhere": [], "examples": [], "changed_lines": {"answer": "ran", "why": "", "ran": []}, **bug}]}}


def test_a_colleague_can_replay_the_crash_from_the_ticket(tmp_path, capsys):
    (tmp_path / "finding.json").write_text(json.dumps(_overflow(*AUTHOR)))
    (tmp_path / "crash-author").write_bytes(b"name\n")
    (tmp_path / "fixed.json").write_text(json.dumps(_replay()))
    command = "docker run --rm -v \"$PWD:/workspace:ro\" spt-qa-native \\\n  replay --package package --cases crash-author < /dev/null > log"
    assert finding_report.main(["build", str(tmp_path / "finding.json"), "--input", str(tmp_path / "crash-author"), "--replay-command", command,
                                "--replay-program", "the folder package beside this report", "--fix-check", str(tmp_path / "fixed.json")]) == 0
    record = json.loads(capsys.readouterr().out)
    VALIDATOR.validate(record)
    assert not {"REPLAY_INCOMPLETE", "OWN_FIX_NOT_SURE"} & {gap["code"] for gap in record["not_known"]}
    page = finding_report.render(record)
    assert page.split("## Proof\n")[1] == """- Input: crash-author (5 bytes)
  SHA-256: 6c4f53bdbc75b71a0f4d5e2c1c6e5b2f
- Program: the folder package beside this report
- Replay (with SPT):
  ```
  docker run --rm -v "$PWD:/workspace:ro" spt-qa-native \\
    replay --package package --cases crash-author < /dev/null > log
  ```
- It ends with exit code 1 if the crash comes back, so 1 is right here. The crash key is in `results/replay-runner/normalized/replay-result.json` of the output folder.
- It is right if you see a crash in copy_name, called by read_author, main. Its crash key is k-author (sptCrashKey/v1, a checksum of the kind of crash and its first functions).
""".replace("6c4f53bdbc75b71a0f4d5e2c1c6e5b2f", hashlib.sha256(b"name\n").hexdigest())
    assert page.split("## A fix that was tried\n")[1].split("\n\n")[0] == f"""The author of this report tried a change of their own. It is in no release. An input is a file with which the program crashed in this way.
- The change: fix.diff (SHA-256 {'c' * 64})
- It helped: the program no longer crashes with 3 of 3 inputs of this bug.
- The changed lines ran with the inputs that were tried.
- This is no proof that the bug is gone: other inputs can still reach it."""


def test_a_ticket_names_the_program_the_log_and_a_command_without_spt(tmp_path, capsys):
    (tmp_path / "finding.json").write_text(json.dumps({**_overflow("copy_name", "read_author", "step"), "message": "It wrote too far. See line 1 of raw/case-1.log. The input is evidence/crashes/a.b."}))
    (tmp_path / "crash.log").write_text("==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\nWRITE of size 8 at 0x1 thread T0\n"
                                        "    #0 0x1 in copy_name src/a.c:1\n    #1 0x1 in read_author src/a.c:5\n    #2 0x1 in step src/a.c:6\n    #3 0x1 in main src/a.c:7\n")
    (tmp_path / "in").write_bytes(b"x")
    (tmp_path / "fixes.json").write_text(json.dumps({"data": {"bugs": [], "repository": "https://git.example.test/a.git"}}))
    assert finding_report.main(["build", str(tmp_path / "finding.json"), "--log", str(tmp_path / "crash.log"), "--input", str(tmp_path / "in"), "--program", "sample", "--program-version", "v1.2",
                                "--plain-command", "bin/sample in", "--find-fix", str(tmp_path / "fixes.json")]) == 0
    record = json.loads(capsys.readouterr().out)
    VALIDATOR.validate(record)
    page = finding_report.render(record)
    assert "- Program: sample, v1.2\n- Source: https://git.example.test/a.git\n" in page and "It wrote too far. See line 1 of crash.log.\n" in page
    assert "- read_author (src/a.c:5)\n- step (src/a.c:6)\n- main (src/a.c:7)\n" in page and ": crash.log\n" in page and "  bin/sample in\n" in page
    assert sorted(path.name for path in tmp_path.iterdir()) == ["crash.log", "finding.json", "fixes.json", "in"]


@pytest.mark.parametrize("fix, advice", [
    ({"verdict": "stopped"}, "Update this cycle: the crash stops at v1.1, though the fix is not confirmed."),
    ({"verdict": "fixed", "newest": "unknown"}, "Update this cycle: the crash stops at v1.1."),
    ({"verdict": "fixed", "newest": "same"}, "Fix this cycle."),
    ({"verdict": "stopped", "input_tried": False}, "Fix this cycle.")])
def test_a_version_without_the_crash_comes_before_a_patch(fix, advice):
    bug = {**_fixed_bug(1, *AUTHOR), "newest": "gone", **fix}
    record = finding_report.build_record(_overflow(*AUTHOR), where="product", versions=bug)
    assert record["so_what"]["line"].endswith(f"Soon. {advice}"), record["so_what"]["line"]


def test_the_ticket_says_what_a_colleague_lacks(tmp_path, capsys):
    finding = tmp_path / "finding.json"
    finding.write_text(json.dumps(_overflow(*AUTHOR)))
    assert finding_report.main(["build", str(finding), "--replay-command", "run FOLDER_AT_ARTIFACTS <case>"]) == 0
    record = json.loads(capsys.readouterr().out)
    assert "REPLAY_INCOMPLETE" in {gap["code"] for gap in record["not_known"]}
    page = finding_report.render(record)
    assert "It lacks the input, where to get the program." in page and "(fill in FOLDER_AT_ARTIFACTS, <case> before running)" in page
    assert finding_report.main(["build", str(finding), "--input", str(tmp_path / "missing")]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "INVALID_ARGUMENTS"


@pytest.mark.parametrize("bug, said, sure", [
    ({"verdict": "still", "no_longer_crash": 0, "still_crash": 3}, "It did not help: 3 of 3 inputs still crash this way.", True),
    ({"verdict": "partly", "no_longer_crash": 1, "still_crash": 2}, "It is not enough: 2 of 3 inputs still crash this way. 1 input no longer crashes.", True),
    ({"verdict": "still", "no_longer_crash": 0, "still_crash": 1, "input_count": 1, "changed_lines": {"answer": "did_not_run", "why": ""}},
     "It did not help: 1 of 1 input still crashes this way.\n- The changed lines did not run with these inputs, so the change is in another place than the crash.", False),
    ({"verdict": "elsewhere", "no_longer_crash": 2, "crash_elsewhere": 1, "elsewhere": [{"name": "read_end", "input_count": 1}]},
     "This crash is gone, but 1 of 3 inputs now crashes in another place: read_end (1). 2 inputs no longer crash.", True),
    ({"no_longer_crash": 2, "not_run": 1}, "1 input of this bug was not replayed on the changed program.", False),
    ({"changed_lines": {"answer": "did_not_run", "why": ""}}, "The changed lines did not run with these inputs, so something else stopped the crash.", False),
    ({"changed_lines": None}, "It is not known whether the changed lines ran.", False),
    ({"verdict": "unclear", "no_longer_crash": 0, "unclear": 3}, "3 inputs gave no clear answer on the changed program.", False),
    ({"verdict": "not_run", "no_longer_crash": 0, "not_run": 3}, "No input of this bug was replayed on the changed program", False),
    ({"crash_key": "k-other"}, "This bug is not in the baseline of the replay of your change", False),
])
def test_what_the_ticket_says_about_your_own_fix(bug, said, sure):
    own = finding_report.own_fix_from_replay(_replay(**bug), "k-author")
    record = finding_report.build_record(_overflow(*AUTHOR), where="product", own_fix=own)
    VALIDATOR.validate(record)
    page = finding_report.render(record)
    assert said in page and ("OWN_FIX_NOT_SURE" not in {gap["code"] for gap in record["not_known"]}) is sure
    assert "It helped" not in page and ("no longer crashes with" in page) is (own["verdict"] == "stopped")
    assert record["so_what"]["haste"] == "soon"          # a change that is not in a release does not lower it


def test_a_fix_without_a_good_file_beside_it_is_not_sure():
    replay = _replay()
    replay["fix_check"]["control"] = None
    own = finding_report.own_fix_from_replay({"data": {"replay": replay}}, "k-author")     # the answer of the job too
    text = "".join(finding_report._own_fix_lines(own))
    assert "A program that refuses every file looks like a fix" in text and "It helped" not in text
    partly = _replay(verdict="partly", no_longer_crash=1, still_crash=2)
    partly["fix_check"]["control"] = None
    assert "A program that refuses every file" in "".join(finding_report._own_fix_doubts(finding_report.own_fix_from_replay(partly, "k-author")))


def test_a_crash_without_a_key_cannot_be_looked_up_in_the_replay():
    assert "has no crash key" in finding_report._own_fix_doubts(finding_report.own_fix_from_replay(_replay(), None))[0]


@pytest.mark.parametrize("wrong", [[], {}, {"fix_check": None}, {"data": {"replay": {}}}, {"fix_check": {"bugs": ["x"]}}, {"fix_check": {"bugs": [{}]}}])
def test_a_replay_without_a_baseline_says_nothing_about_a_fix(wrong):
    with pytest.raises(ValueError, match="--baseline|not in the form"):
        finding_report.own_fix_from_replay(wrong, "k-author")


def test_reachability_does_not_borrow_another_bugs_block():
    # A crash key that is not in the run must not pick up the lone unrelated finding's reachability.
    answer = {"data": {"findings": [
        {"input": "a", "crash_key": {"version": "sptCrashKey/v1", "value": "other"},
         "crash_type": "x", "exit_code": 1, "timed_out": False, "log": "l",
         "reachability": {"verdict": "not_in_build", "consumer_stack": [], "library_function": None,
                          "paths": [], "reader_coverage": None, "tried": [], "not_known": []}}]}}
    assert finding_report.reachability_from_answer(answer, "mine") is None


def test_no_low_score_read_from_a_crash_log_is_ever_computed():
    # The invariant the five planted sets converged on: a 1 or 2 read from a crash log is always a guess.
    # Only a measured allocation and a write past a buffer (a 3) stay computed. Do not re-add a certain low.
    raws = [
        {"kind": "arithmetic", "crash_type": "FPE"},
        {"kind": "abort", "crash_type": "ABRT", "abort_cause": "assert"},
        {"kind": "abort", "crash_type": "ABRT"},
        {"kind": "bad-access", "crash_type": "SEGV", "access": "read", "fault_address": 0, "pc": 0},
        {"kind": "bad-access", "crash_type": "SEGV", "access": "read", "fault_address": 0x18},
        {"kind": "bad-access", "crash_type": "SEGV", "access": "write", "fault_address": 0x190},
        {"kind": "out-of-bounds", "crash_type": "SEGV", "access": "read"},
        {"kind": "stack-exhaustion", "crash_type": "stack-overflow", "stack_recursion": True},
    ]
    for raw in raws:
        finding = _memory_safety()
        finding["kind"], finding["cwe"] = raw["kind"], []
        finding["raw"] = {"tool": "sample-checker", **raw}
        bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
        if bad["score"] <= 2:
            assert bad["basis"] == "guess", (raw, bad)
    # The one write past a buffer stays computed (a 3, not a low rating).
    w = _memory_safety()  # _memory_safety() is an out-of-bounds write
    bad = finding_report.build_record(w, where="library")["scores"]["bad"]
    assert bad["score"] == 3 and bad["basis"] == "computed"


def test_fpe_and_the_programs_own_assert_score_low_but_as_a_guess():
    # A divide-by-zero and the program's own assertion score 1, but no low rating is certain from a log:
    # earlier damage inside an object (a zeroed divisor, a tripped guard) can lead to either and no log
    # shows it, so the basis is a guess, and the haste stays low (not an emergency).
    for raw in ({"tool": "asan", "kind": "arithmetic", "crash_type": "FPE"},
                {"tool": "asan", "kind": "abort", "crash_type": "ABRT", "abort_cause": "assert"}):
        finding = {"id": "crash-x", "title": "Program error", "severity": "high",
                   "message": "A checker reported a crash in a function.",
                   "location": {"file": "lib/widget.c", "line_start": 7}, "raw": raw}
        record = finding_report.build_record(finding, where="library")
        record["reachability"] = {"verdict": "reached", "paths": [{"chain": [], "proven": True}],
                                  "library_function": "x", "consumer_stack": [], "tried": [], "not_known": []}
        record = finding_report.score(record)
        assert record["scores"]["bad"]["score"] == 1, raw
        assert record["scores"]["bad"]["basis"] == "guess", raw
        assert record["so_what"]["haste"] in ("normal", "none"), raw


def test_a_fortify_or_stack_protector_abort_is_a_stopped_overflow_not_clean():
    for cause in ("fortify", "stack-protector", "heap-corruption"):
        finding = {"id": "crash-f", "title": "Program error", "severity": "high",
                   "message": "The program aborted.", "location": {"file": "lib/a.c", "line_start": 3},
                   "raw": {"tool": "asan", "kind": "abort", "crash_type": "ABRT", "abort_cause": cause}}
        bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
        assert bad["score"] == 3 and bad["basis"] == "guess", cause


def test_a_bare_abort_is_not_assumed_clean():
    finding = {"id": "crash-a", "title": "Program error", "severity": "high",
               "message": "The program aborted.", "location": {"file": "lib/a.c", "line_start": 3},
               "raw": {"tool": "asan", "kind": "abort", "crash_type": "ABRT"}}
    bad = finding_report.build_record(finding, where="library")["scores"]["bad"]
    assert bad["score"] == 2 and bad["basis"] == "guess"


def test_unknown_and_bare_signal_are_not_assumed_clean():
    # A crash SPT could not classify (unknown kind, or a bare fatal signal) must not be filed as a
    # computed clean crash: the score is a guess, memory corruption is not claimed ruled out, and the
    # uncertainty travels as a gap on the envelope.
    for kind, ctype in [("unknown", "unknown"), ("deadly-signal", "SEGV")]:
        finding = {"id": f"crash-{kind}", "title": f"Program error: {kind}", "severity": "high",
                   "message": "A checker reported a crash in a function.",
                   "location": {"file": "lib/widget.c", "line_start": 7},
                   "raw": {"tool": "asan", "kind": kind, "crash_type": ctype}}
        record = finding_report.build_record(finding, where="library")
        assert record["what"]["kind"] == kind, kind
        bad = record["scores"]["bad"]
        assert bad["basis"] == "guess", kind
        assert "memory is not corrupted" not in bad["why"], kind
        assert "memory is not corrupted" not in finding_report.render(record), kind
        codes = {gap["code"] for gap in finding_report.answer(record)["gaps"]}
        assert "BAD_IS_A_GUESS" in codes, kind


def test_kind_read_from_raw_event_shape():
    # crash_report's real finding has no top-level kind/cwe for a plain memory fault; the kind is in `raw`.
    finding = {
        "id": "crash-x", "title": "Program error: invalid read", "severity": "medium",
        "message": "A checker reported an invalid read in a function.",
        "location": {"file": "lib/a.c", "line_start": 3},
        "raw": {"tool": "valgrind", "kind": "invalid-access", "crash_type": "invalid-read", "access": "read"},
    }
    record = finding_report.build_record(finding, where="product", found_by="valgrind")
    assert record["what"]["kind"] == "memory-safety"
    assert record["scores"]["bad"] == {
        "score": 2,
        "why": "a read past a buffer (the tool flagged it out of bounds); this is only the first error "
               "\u2014 a read can precede a write on the same input, so confirm with a replay that kept going "
               "and saw no write, else treat it as a possible write (3)",
        "basis": "guess",
    }
    # line_start renders as the line.
    assert "lib/a.c:3" in finding_report.render(record)


def test_integer_overflow_is_not_memory_safety():
    # A signed-integer-overflow is not a wild read/write; "overflow" must not sweep it into memory-safety.
    finding = {
        "id": "crash-io", "title": "Program error: integer overflow", "severity": "medium",
        "message": "A checker reported a signed integer overflow.",
        "raw": {"tool": "ubsan", "kind": "integer-overflow", "crash_type": "signed integer overflow"},
    }
    record = finding_report.build_record(finding, where="product", found_by="sanitizer-test")
    assert record["what"]["kind"] == "integer-overflow"
    assert record["scores"]["bad"]["score"] != 3 or record["scores"]["bad"]["basis"] != "computed"
    # Even reached, an integer overflow is not an emergency on severity alone.
    record["reachability"] = {"verdict": "reached", "paths": [{"chain": [], "proven": True}],
                              "library_function": "f", "consumer_stack": [], "tried": []}
    record = finding_report.score(record)
    assert record["so_what"]["haste"] != "emergency"


def test_bad_free_is_memory_safety():
    finding = {
        "id": "crash-bf", "title": "Program error: bad free", "severity": "high",
        "message": "A checker reported an allocation/deallocation mismatch.",
        "raw": {"tool": "asan", "kind": "bad-free", "crash_type": "alloc-dealloc-mismatch"},
    }
    record = finding_report.build_record(finding, where="product", found_by="sanitizer-test")
    assert record["what"]["kind"] == "memory-safety"
    assert record["scores"]["bad"]["score"] == 3


def test_fixed_but_newest_unchecked_warns():
    record = finding_report.build_record(_memory_safety(), where="library")
    record["reachability"]["verdict"] = "reached"
    record["versions"] = {"verdict": "fixed", "newest": "unknown",
                          "commit": {"commit": "cc00"},
                          "releases": [{"commit": "cc00", "first_release": "v3.0", "before": "v2.4", "seen": True}],
                          "affected": [], "not_known": [], "source": None}
    record = finding_report.score(record)
    assert record["so_what"]["haste"] != "none"                      # newest not confirmed clear
    codes = {g["code"] for g in record["not_known"]}
    assert "FIXED_NEWEST_UNCHECKED" in codes
    assert "whether the newest version is clear was not checked" in finding_report.render(record)


def test_gone_is_none_with_a_gap():
    record = finding_report.build_record(_memory_safety(), where="library")
    record["reachability"]["verdict"] = "reached"
    record["versions"] = {"verdict": "gone", "newest": "gone", "commit": None,
                          "releases": [], "affected": [], "not_known": [], "source": None}
    record = finding_report.score(record)
    assert record["so_what"]["haste"] == "none"
    assert "GONE_WITHOUT_COMMIT" in {g["code"] for g in record["not_known"]}


def test_reached_memory_safety_is_emergency():
    record = finding_report.build_record(_memory_safety(), where="library")
    record["reachability"] = {"verdict": "reached", "paths": [{"chain": [], "proven": True}],
                              "library_function": "sample_read_packet", "consumer_stack": [], "tried": []}
    record = finding_report.score(record)
    assert record["scores"]["easy"]["score"] == 2
    assert record["so_what"]["haste"] == "emergency"


def test_committed_and_reached_is_soon():
    record = finding_report.build_record(
        _huge_alloc(), where="library", committed_bytes=700000000, measured_on="sample build")
    record["reachability"] = {"verdict": "reached", "paths": [{"chain": [], "proven": True}],
                              "library_function": "sample_read_info", "consumer_stack": [], "tried": []}
    record = finding_report.score(record)
    assert record["scores"]["bad"]["score"] == 2
    assert record["scores"]["easy"]["score"] == 2
    assert record["so_what"]["haste"] == "soon"


def test_not_in_build_is_none_and_easy_zero():
    record = finding_report.build_record(_memory_safety(), where="library")
    record["reachability"]["verdict"] = "not_in_build"
    record = finding_report.score(record)
    assert record["scores"]["easy"]["score"] == 0
    assert record["so_what"]["haste"] == "none"


def test_not_in_build_with_runtime_load_caveat_is_not_a_flat_not_affected():
    record = finding_report.build_record(_memory_safety(), where="library")
    record["reachability"]["verdict"] = "not_in_build"
    record["reachability"]["not_known"] = [
        {"code": "RUNTIME_LOAD_NOT_COVERED", "message": "run-time loading (dlopen) is not covered by a static check"}
    ]
    record = finding_report.score(record)
    # Still no rush, but it is a judgement (guess), not a computed "does not apply".
    assert record["so_what"]["haste"] == "none"
    assert record["so_what"]["basis"] == "guess"
    assert record["scores"]["easy"]["basis"] == "guess"
    text = finding_report.render(record)
    assert "run time" in text.lower() and "does not apply" not in text.lower()
    # The caveat reaches the machine envelope too.
    codes = {gap["code"] for gap in finding_report.answer(record)["gaps"]}
    assert "RUNTIME_LOAD_NOT_COVERED" in codes


def test_plain_not_in_build_without_caveat_stays_computed():
    record = finding_report.build_record(_memory_safety(), where="library")
    record["reachability"]["verdict"] = "not_in_build"  # no not_known caveat
    record = finding_report.score(record)
    assert record["so_what"]["basis"] == "computed"
    assert "does not apply" in finding_report.render(record).lower()


def test_no_path_found_is_not_safe():
    record = finding_report.build_record(_huge_alloc(), where="library")
    record["reachability"] = {"verdict": "no_path_found", "paths": [], "library_function": "sample_read_header",
                              "consumer_stack": [], "tried": ["open + probe_streams"]}
    record = finding_report.score(record)
    assert record["scores"]["easy"]["score"] == 0
    assert record["so_what"]["haste"] == "none"
    codes = {gap["code"] for gap in record["not_known"]}
    assert "NO_PATH_FOUND" in codes  # a gap, never read as safe


# --- versions block (find-fix thread's spt.find-fix/1 field names) ------------------------------

def test_fixed_and_gone_in_newest_is_no_haste():
    record = finding_report.build_record(_memory_safety(), where="library")
    record["reachability"]["verdict"] = "reached"
    record["versions"] = {
        "verdict": "fixed", "newest": "gone",
        "commit": {"commit": "aa11bb22cc", "title": "sample: check size", "author": "x", "date": "2021"},
        "releases": [{"commit": "aa11bb22cc", "first_release": "v3.0", "before": "v2.4", "seen": True},
                     {"commit": "backport", "first_release": "v2.4.9", "before": "v2.4", "seen": True}],
        "affected": [], "not_known": [], "source": {"schema": "spt.find-fix/1"},
    }
    record = finding_report.score(record)
    assert record["so_what"]["haste"] == "none"
    out = finding_report.render(record)
    assert 'Fixed in v3.0, v2.4.9 (commit aa11bb22cc, "sample: check size").' in out


def test_fixed_but_newest_still_crashes_keeps_haste_and_gaps():
    record = finding_report.build_record(_memory_safety(), where="library")
    record["reachability"]["verdict"] = "reached"
    record["versions"] = {
        "verdict": "fixed", "newest": "same",
        "commit": {"commit": "abc123"},
        "releases": [{"commit": "abc123", "first_release": "v3.0", "before": "v2.4", "seen": True}],
        "affected": [{"release": "v7.1", "replayed": True}], "not_known": [], "source": None,
    }
    record = finding_report.score(record)
    # Fixed on an old line but newest still crashes -> not "none".
    assert record["so_what"]["haste"] != "none"
    codes = {gap["code"] for gap in record["not_known"]}
    assert "FIXED_BUT_STILL_IN_NEWEST" in codes
    assert "the newest version still crashes the same way" in finding_report.render(record)


def test_stopped_is_not_called_fixed():
    record = finding_report.build_record(_huge_alloc(), where="library")
    record["versions"] = {"verdict": "stopped", "newest": "unknown", "commit": {"commit": "d00d00", "title": "Skip it"},
                          "checks": [{"check": "switch", "passed": True, "text": "The version before has it"},
                                     {"check": "added", "passed": None, "text": "It cannot be added to v1"}],
                          "releases": [{"commit": "d00d00", "first_release": "v3.0", "before": None, "seen": False}],
                          "affected": [], "not_known": [], "source": None}
    record = finding_report.score(record)
    out = finding_report.render(record)
    assert ('The crash stops at v3.0, from commit d00d00, "Skip it", on, but the fix was not confirmed (a check failed). '
            "Not shown to be the fix. What was not confirmed: It cannot be added to v1.\n") in out
    assert "already fixed" not in out


def test_version_not_known_becomes_a_gap():
    record = finding_report.build_record(_huge_alloc(), where="library")
    record["versions"] = {"verdict": "still_there", "newest": "same", "commit": None,
                          "affected": [{"release": "v7.1", "replayed": True}],
                          "releases": [], "not_known": [{"release": "v3.1", "reason": "with_fix"}], "source": None}
    record = finding_report.score(record)
    codes = {gap["code"] for gap in record["not_known"]}
    assert "VERSION_NOT_KNOWN" in codes


def test_huge_allocation_names_the_request_site_and_lists_the_callers():
    # The stack alone cannot say which frame chose a huge size, so the fix site is the innermost program
    # frame (where the request was made, buf_alloc) and the callers are offered as the possible
    # size-choosers -- never asserting the outermost as "the place to fix".
    finding = {
        "id": "crash-ha", "title": "Huge memory request", "cwe": ["CWE-789"], "severity": "high",
        "message": "big request", "location": {"file": "lib/alloc.c", "line": 40},
        "raw": {"tool": "asan", "kind": "huge-allocation", "requested_bytes": 805_306_368,
                "crash_key": {"stacks": [["buf_alloc", "buf_alloc_zero", "read_entry"]]}},
    }
    frames = [
        "#2 0x1 in buf_alloc lib/alloc.c:40",
        "#3 0x2 in buf_alloc_zero lib/alloc.c:55",
        "#4 0x3 in read_entry lib/archive.c:203",
    ]
    record = finding_report.build_record(finding, where="library", committed_bytes=600_000_000,
                                         measured_on="a test build", stack_frames=frames)
    assert record["what"]["function"] == "buf_alloc"
    assert record["what"]["location"] == {"file": "lib/alloc.c", "line_start": 40}
    assert record["what"]["size_choosers"] == [
        {"function": "buf_alloc_zero", "file": "lib/alloc.c", "line_start": 55},
        {"function": "read_entry", "file": "lib/archive.c", "line_start": 203},
    ]
    assert record["what"]["title"] == "Huge memory request in buf_alloc"
    report = finding_report.render(record)
    assert "The request is made in buf_alloc (lib/alloc.c:40)" in report
    assert "The size was chosen in buf_alloc or in one of its callers: " \
           "buf_alloc_zero (lib/alloc.c:55), read_entry (lib/archive.c:203)." in report
    assert "place to fix" not in report and "The callers" not in report
    assert "allocator" not in report


def test_an_overflow_names_where_it_crashes_and_the_callers():
    # The crash key stack runs innermost (the crash site, buf_alloc) to outermost (read_entry). The place of the
    # crash is buf_alloc, and the stack does not say that the mistake is there: the callers are named too.
    finding = {
        "id": "oob-chain", "title": "Out-of-bounds write", "cwe": ["CWE-787"], "severity": "high",
        "message": "wrote past the buffer", "location": {"file": "lib/alloc.c", "line": 40},
        "raw": {"tool": "asan", "kind": "memory-safety", "access": "write",
                "crash_key": {"stacks": [["buf_alloc", "buf_alloc_zero", "read_entry"]]}},
    }
    frames = [
        "#0 0x1 in buf_alloc lib/alloc.c:40",
        "#1 0x2 in buf_alloc_zero lib/alloc.c:55",
        "#2 0x3 in read_entry lib/archive.c:203",
    ]
    record = finding_report.build_record(finding, where="product", stack_frames=frames)
    assert record["what"]["function"] == "buf_alloc"
    assert record["what"]["location"] == {"file": "lib/alloc.c", "line_start": 40}
    assert record["what"]["size_choosers"] == []
    assert record["what"]["title"] == "Out-of-bounds write in buf_alloc"
    report = finding_report.render(record)
    assert "The program crashes in buf_alloc (lib/alloc.c:40)" in report
    assert "It can be at that place or in another one, such as a caller. The callers, from the crash outwards:\n" \
           "- buf_alloc_zero (lib/alloc.c:55)\n- read_entry (lib/archive.c:203)\n" in report
    assert "place to fix" not in report
    assert "size was chosen" not in report


def overflow(functions, frames, tool="asan", kind="out-of-bounds", **raw):
    finding = {"id": "shelf", "title": "Program error", "severity": "high", "message": "wrote past the buffer", "kind": kind,
               "location": {"file": "src/shelf.c", "line": 4}, "evidence": {"file": "crash.log"},
               "raw": {"tool": tool, "kind": kind, "access": "write", "crash_key": {"stacks": [functions]}, **raw}}
    record = finding_report.build_record(finding, where="product", stack_frames=frames)
    Draft7Validator(SCHEMA).validate(record)
    page = finding_report.render(record)
    return record["what"]["callers"], page[page.index("## Where"):page.index("## Versions")]


def test_all_callers_up_to_main_are_named():
    # Four functions above the crash, so one more than the crash key has. qsort() and what starts the program are not the
    # program's own, a recursion counts once, and the stack that made the memory is another one. Clang writes a column too.
    callers, where = overflow(["put_count", "by_size", "shop::sort_shelf"], [
        "#0 0x1 in put_count src/shelf.c:4:12",
        "#1 0x2 in by_size src/shelf.c:8:5",
        "#2 0x3 in qsort_r ../../../../src/libsanitizer/sanitizer_common/sanitizer_common_interceptors.inc:10019",
        "#3 0x4 in __GI_qsort (/lib64/libc.so.6+0x1234)",
        "#4 0x5 in std::sort(int*, int*) /usr/include/c++/8/bits/stl_algo.h:1900",
        "#5 0x6 in shop::sort_shelf(int*, int) src/shelf.c:11",
        "#6 0x7 in print_shelf (/opt/shop/bin/shop+0x5000) (BuildId: abab)",
        "#7 0x8 in walk src/shelf.c:12", "#8 0x8 in walk src/shelf.c:12", "#9 0x9 in walk src/shelf.c:13",
        "#10 0xa in main src/main.c:20",
        "#11 0xb in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58", "#12 0xc in _start (/opt/shop/bin/shop+0x4000)",
        "#0 0x1 in malloc ../../src/malloc.cpp:69", "#1 0x2 in new_shelf src/shelf.c:30"])
    assert [(one["function"], one["file"], one["line_start"]) for one in callers] == [
        ("by_size", "src/shelf.c", 8), ("shop::sort_shelf", "src/shelf.c", 11), ("print_shelf", None, None),
        ("walk", "src/shelf.c", 12), ("walk", "src/shelf.c", 13), ("main", "src/main.c", 20)]
    assert "The program crashes in put_count (src/shelf.c:4)." in where
    assert where.endswith("""The callers, from the crash outwards:
- by_size (src/shelf.c:8)
- sort_shelf (src/shelf.c:11)
- print_shelf (file and line not recorded)
- walk (src/shelf.c:12)
- walk (src/shelf.c:13)
- main (src/main.c:20)

""")


def test_the_callers_without_a_stack_and_of_a_very_deep_one():
    _, where = overflow(["put_count", "by_size", "sort_shelf"], None)
    assert "The program crashes at src/shelf.c:4." in where
    assert where.endswith("These are only the first callers, from the crash outwards. The stack in the log has the others:\n"
                          "- by_size (file and line not recorded)\n- sort_shelf (file and line not recorded)\n\n")
    _, where = overflow(["main"], ["#0 0x1 in main src/shelf.c:4"])
    assert "such as a caller. No caller is recorded." in where
    callers, where = overflow(["put_count"], ["#0 0x1 in put_count src/shelf.c:4", *(f"#{n} 0x1 in step_{n} src/shelf.c:{n}" for n in range(1, 40))])
    assert len(callers) == 39 and where.endswith("- step_12 (src/shelf.c:12)\n- and 27 more, up to step_39\n\n")
    # The record of an earlier SPT has no callers.
    record = finding_report.build_record(_memory_safety(), where="library")
    del record["what"]["callers"]
    assert "No caller is recorded here, but the log can have them." in finding_report.render(record)


@pytest.mark.parametrize("tool, kind", [("ubsan", "integer-overflow"), ("asan", "memory-leak"), ("valgrind", "out-of-bounds")])
def test_a_program_that_goes_on_does_not_crash(tool, kind):
    # A record that does not say whether the error ended the program.
    _, where = overflow(["put_count", "main"], ["#0 0x1 in put_count src/shelf.c:4", "#1 0x1 in main src/main.c:20"], tool, kind)
    assert "The error was reported in put_count (src/shelf.c:4)." in where and "crashes" not in where and "- main (src/main.c:20)" in where


@pytest.mark.parametrize("rule", ["afl-hang", "libfuzzer-hang", "campaign-input-hang", "replay-timeout"])
def test_the_page_of_an_input_that_takes_too_long(rule):
    """Such a finding of a fuzzer has no report of a tool, so neither a kind, nor a place, nor a stack. The page was that of a crash."""
    finding = {"id": "slow", "title": "AFL++ saved a hanging input", "rule_id": rule, "severity": "medium", "message": "An input takes longer than 1 s.", "raw": {"sha256": "a" * 64}}
    replay = {"spt_command": "docker run spt-qa-native:1 \\\n  replay --package program --cases input", "plain_command": "program/app input/*"}
    record = finding_report.build_record(finding, where="product", inputs=[{"file": "input/slow-input", "sha256": "a" * 64, "bytes": 4}], replay=replay)
    VALIDATOR.validate(record)
    page = finding_report.render(record)
    assert record["what"]["kind"] == "hang" and "Where the program was then is not recorded in the report" in page
    # Nobody said how long the program may take, and this command names no limit.
    assert "It ends with exit code 2 if the program does not end in the time that this command gives it. What it prints says where the program was then." in page
    assert "It takes too long, and may never end. Ctrl+C ends it:" in page and "A file of 4 bytes made the program take too long." in page
    assert not [wrong for wrong in ("crash comes back", "crash happened", "caller", "what is in the log", "is right here") if wrong in page]
    # With one it has its place like every other.
    other = finding_report.render(finding_report.build_record(_memory_safety(), where="product", replay=replay))
    assert "so 1 is right here" in other and "It prints what is in the log" in other and "No caller is recorded here" in other


@pytest.mark.parametrize(("time", "code", "plain"), [
    ({}, ", so 2 is right here", "It takes longer than 1 second, and may never end. Ctrl+C ends it:"),
    ({"waited_seconds": 5.0}, ", so 2 is right here", "It had not ended after 5 seconds when SPT ran it again. Ctrl+C ends it:"),
    ({"took_seconds": 3.1}, ", so 2 is right here", "It took 3.1 seconds when SPT ran it again:"),
    ({"took_seconds": 0.2}, "", "It took 0.2 seconds when SPT ran it again:"),   # The machine was busy, or the fuzzer has another build.
])
def test_the_page_of_a_slow_input_is_true_if_it_ends_and_if_it_does_not(time, code, plain):
    """The fuzzer saves what takes longer than it allows. The page said that it never ends, and both of its commands then ended with 0."""
    finding = {"id": "slow", "title": "AFL++ saved an input that did not finish in time", "rule_id": "afl-hang", "severity": "medium",
               "message": "AFL++ saved an input that did not finish in 1 second: one.", "input_time": {"allowed_seconds": 1.0, **time}}
    replay = {"spt_command": "docker run spt-qa-native:1 \\\n  replay --package program --cases input --slow-after 1", "plain_command": "program/app input/*", "program": "beside"}
    record = finding_report.build_record(finding, where="product", inputs=[{"file": "input/slow-input", "sha256": "a" * 64, "bytes": 4}], replay=replay)
    VALIDATOR.validate(record)
    page = finding_report.render(record)
    assert record["what"]["input_time"] == finding["input_time"] and "A file of 4 bytes made the program take longer than 1 second. How bad" in page
    assert f"- It ends with exit code 2 if the program takes longer than 1 second again{code}. What it prints says where the program was then." in page
    assert f"- Without SPT, on Linux of the same kind of processor. {plain}\n" in page and "- What it is: a hang or slowness bug in product code" in page
    assert not [wrong for wrong in ("does not end, until", "a stall;", "makes the program") if wrong in page]


def test_the_log_says_whether_the_program_stopped():
    frames = ["#0 0x1 in put_count src/shelf.c:4", "#1 0x1 in main src/main.c:20"]
    for kind, fatal, said in (("invalid-access", False, "The error was reported in"), ("integer-overflow", True, "The program crashes in"),
                              ("memory-leak", True, "The error was reported in"), ("timeout", True, "The program was stopped in")):
        assert f"{said} put_count" in overflow(["put_count"], frames, "ubsan", kind, fatal=fatal)[1]


def test_the_callers_are_those_of_this_crash():
    # The same function is in three stacks, and only one is that of the crash.
    frames = ["#0 0x1 in put_count src/shelf.c:4", "#1 0x1 in first_way src/shelf.c:8", "#2 0x1 in main src/main.c:20",
              "#0 0x1 in put_count src/shelf.c:5", "#1 0x1 in second_way src/shelf.c:9", "#2 0x1 in main src/main.c:21",
              "#0 0x1 in put_count src/shelf.c:6", "#1 0x1 in third_way src/shelf.c:9"]
    callers, where = overflow(["put_count", "second_way"], frames)
    assert [(one["function"], one["line_start"]) for one in callers] == [("second_way", 9), ("main", 21)] and "(src/shelf.c:5)" in where
    callers, where = overflow(["put_count", "fourth_way"], frames)
    assert [(one["function"], one["file"]) for one in callers] == [("fourth_way", None)] and "only the first callers" in where


@pytest.mark.parametrize("frames", [
    ["#0 0x1 in put_count ../src/shelf.c:4", "#1 0x2 in by_size ../src/shelf.c:8", "#2 0x3 in main ../src/main.c:20"],
    ["#0 0x1 in put_count /my shop/shelf.c:4:1", "#1 0x2 in by_size /my shop/shelf.c:8:1", "#2 0x3 in main /my shop/main.c:20:1"],
    # Valgrind has no numbers, and the next stack follows without a mark.
    ["other (shelf.c:1)", "main (main.c:2)", "put_count (shelf.c:4)", "by_size (shelf.c:8)", "main (main.c:20)", "malloc (vg_replace_malloc.c:1)",
     "new_shelf (shelf.c:30)"]])
def test_callers_of_other_builds_and_tools(frames):
    callers, where = overflow(["put_count", "by_size"], frames)
    assert [(one["function"], one["line_start"]) for one in callers] == [("by_size", 8), ("main", 20)] and "shelf.c:4)" in where


def test_functions_without_a_namespace_name_and_without_lines():
    callers, where = overflow(["put_count", "by_size"], [
        "#0 0x1 in (anonymous namespace)::put_count(int) (/opt/shop/bin/shop+0x5000)", "#1 0x1 in (anonymous namespace)::by_size(int) (/opt/shop/bin/shop+0x5000)"])
    assert "crashes in put_count (src/shelf.c:4)" in where and "- by_size (file and line not recorded)" in where


def test_the_page_says_what_was_measured():
    assert "- How sure: A write to memory that is not the program's was measured." in finding_report.render(finding_report.build_record(
        {"id": "wild", "title": "Program error", "message": "wrote", "raw": {"tool": "valgrind", "kind": "invalid-access", "access": "write"}}, where="library"))
    page = finding_report.render(finding_report.build_record(_memory_safety(), where="library"))
    assert "- How sure: The write past a buffer was measured. What can come of it, and so how bad it is, comes from a fixed rule" in page
    page = finding_report.render(finding_report.build_record(_huge_alloc(), committed_bytes=600 * 1024 * 1024))
    assert "- How sure: The memory that the program really took was measured. What can come of it" in page
    page = finding_report.render(finding_report.build_record(_huge_alloc()))
    assert "- How sure: The severity is a cautious estimate, not certain" in page


def test_bare_name_strips_arguments_templates_and_namespace():
    # The old _short cut at the last "::", which lands inside the arguments for a C++ signature. The bare
    # name must drop the argument list and template parameters first (either can hold "::" and "<>").
    assert finding_report._short("read_entry") == "read_entry"
    assert finding_report._short("shop::put_item(char*, std::basic_string<char>)") == "put_item"
    assert finding_report._short("shop::store<char>::load(std::allocator<char>)") == "load"
    assert finding_report._short("ns::sub::fn()") == "fn"
    # An operator keeps its own "()": it is part of the name, not a call-argument list.
    assert finding_report._short("ns::thing::operator()(int)") == "operator()"


def test_whole_name_is_compared_so_same_named_methods_do_not_collide():
    # A same-named method of another class must not be mistaken for this one: the match keeps the namespace,
    # so Big::read and Small::read do not compare equal (the old last-segment-only compare did).
    assert finding_report._norm("Big::read(int)") == "Big::read"
    assert finding_report._norm("Small::read(int)") == "Small::read"
    assert finding_report._norm("Big::read(int)") != finding_report._norm("Small::read")
    # But a bare name and the same name with arguments/templates still match.
    assert finding_report._norm("shop::put_item(char*, std::basic_string<char>)") == finding_report._norm("shop::put_item")


def test_frame_regex_and_name_match_a_cpp_signature_with_spaced_arguments():
    # In C++ a crash frame carries the argument list (with spaces, and "::"/"<>" inside it) while the crash
    # key carries the bare name. _FRAME_RE must match the frame, and the names must compare equal despite
    # the arguments. (Reuses the already-invented archive example; the C++ decoration is only on the frame.)
    finding = {
        "id": "oob-cpp", "title": "Out-of-bounds write", "cwe": ["CWE-787"], "severity": "high",
        "message": "wrote past the buffer", "location": {"file": "lib/archive.c", "line": 5},
        "raw": {"tool": "asan", "kind": "memory-safety", "access": "write",
                "crash_key": {"stacks": [["read_entry", "buf_alloc"]]}},
    }
    frames = [
        "#0 0x1 in read_entry(char*, std::basic_string<char>) lib/archive.c:5",
        "#1 0x2 in buf_alloc(std::allocator<char>) lib/alloc.c:40",
    ]
    record = finding_report.build_record(finding, where="product", stack_frames=frames)
    assert record["what"]["function"] == "read_entry"
    assert record["what"]["location"] == {"file": "lib/archive.c", "line_start": 5}
    assert record["what"]["title"] == "Out-of-bounds write in read_entry"


def test_source_snippet_in_where(tmp_path):
    src = tmp_path / "lib" / "alloc.c"
    src.parent.mkdir()
    src.write_text("\n".join(["a"] * 10 + ["buf = buf_alloc(count * width);", "d", "e"]) + "\n")
    finding = {
        "id": "crash-s", "title": "Huge memory request", "cwe": ["CWE-789"], "severity": "high",
        "message": "big", "location": {"file": "lib/alloc.c", "line": 11},
        "raw": {"tool": "asan", "kind": "huge-allocation", "requested_bytes": 805_306_368,
                "crash_key": {"stacks": [["buf_alloc", "read_entry"]]}},
    }
    frames = ["#2 0x1 in buf_alloc lib/alloc.c:11", "#4 0x3 in read_entry lib/archive.c:4"]
    record = finding_report.build_record(finding, where="library", stack_frames=frames,
                                         source_root=str(tmp_path), source_context=1)
    report = finding_report.render(record)
    assert "> 11  buf = buf_alloc(count * width);" in report
    assert "```" in report


def test_where_says_plainly_when_no_source():
    record = finding_report.build_record(_huge_alloc(), where="library")   # no source_root
    record = finding_report.score(record)
    assert "No source or decompilation attached" in finding_report.render(record)


def test_render_does_not_crash_when_the_place_is_null():
    # A crash in a program built without a sanitizer (SIGABRT/SIGFPE/SIGSEGV) often has no place, so
    # the record's what.location is present but null. render (and build/answer/the store) must not trip on it.
    finding = {"what": "the program aborted", "raw": {"tool": "none", "kind": "abort"},
               "location": None, "evidence": None}
    record = finding_report.score(finding_report.build_record(finding, where="product"))
    assert record["what"]["location"] is None                 # the null place is kept, not invented
    out = finding_report.render(record)                        # must not raise
    assert isinstance(out, str) and out.strip()


def test_a_placeless_report_reads_plainly_not_the_fault_is_at_not_located():
    # When there is no location and no library function, the Where line must not read
    # "The fault is at not located." It should say plainly that the place is not recorded.
    finding = {"what": "the program aborted", "raw": {"tool": "none", "kind": "abort"},
               "location": None, "evidence": None}
    record = finding_report.score(finding_report.build_record(finding, where="product"))
    report = finding_report.render(record)
    assert "not located" not in report
    assert "Where the crash happened is not recorded in the report" in report
    # And for a placeless huge-allocation it is phrased for an allocation, still never "at not located".
    alloc = {"id": "crash-x", "title": "Huge memory request", "cwe": ["CWE-789"], "message": "big",
             "location": None, "raw": {"tool": "asan", "kind": "huge-allocation", "requested_bytes": 805_306_368}}
    arec = finding_report.score(finding_report.build_record(alloc, where="product"))
    areport = finding_report.render(arec)
    assert "not located" not in areport
    assert "Where the allocation is made is not recorded in the report" in areport


def test_memory_is_one_unit_and_consequence_first():
    finding = {
        "id": "crash-ha2", "title": "Huge memory request", "cwe": ["CWE-789"], "severity": "high",
        "message": "big request", "location": {"file": "lib/archive.c", "line": 203},
        "raw": {"tool": "asan", "kind": "huge-allocation", "requested_bytes": 805_306_368},
    }
    record = finding_report.build_record(finding, where="library", committed_bytes=943_718_400,
                                         measured_on="a test build",
                                         inputs=[{"file": "crash.bin", "bytes": 12288}])
    record["reachability"] = {"verdict": "reached", "paths": [{"chain": [], "proven": True}],
                              "library_function": None, "consumer_stack": [], "tried": []}
    record = finding_report.score(record)
    report = finding_report.render(record)
    # One unit family: MiB/KiB, never MB or GiB.
    assert "MB" not in report and "GiB" not in report
    assert "900 MiB" in report                        # committed, once
    # So what leads with the plain consequence, then the scores.
    assert record["so_what"]["line"].startswith("A file of 12 KiB makes the program really take 900 MiB")
    assert "How bad 2/3, how easy 2/3 \u2014 Soon" in record["so_what"]["line"]


def test_not_known_does_not_repeat_other_sections():
    record = finding_report.build_record(_huge_alloc(), where="library")   # reachability/versions unknown, no CVE
    record = finding_report.score(record)
    # The human "Not known" drops gaps already spoken for by Known-as / Where / Versions.
    repeated = {"NO_CVE_MATCH", "REACHABILITY_UNKNOWN", "VERSIONS_UNKNOWN"}
    shown_messages = finding_report._not_known_for_reader(record)
    dropped = {g["message"] for g in record["not_known"] if g["code"] in repeated}
    assert not (set(shown_messages) & dropped)
    # But the machine answer still carries them all as gaps.
    codes = {g["code"] for g in record["not_known"]}
    assert repeated <= codes


# --- render: whole known-right page -------------------------------------------------------------

EXPECTED_MEMORY_SAFETY = """# Out-of-bounds write in sample_parser.c

## So what
A crafted input makes the program write outside a buffer, which can corrupt memory and may be turned into worse. How bad 3/3, how easy 2/3 \u2014 Emergency. Report and patch now.

## Triage
- What it is: a memory-safety bug in library code (sample component)
- How it was found: fuzzing

## How bad and how easy
- How bad: 3/3 \u2014 a write past a buffer (the tool flagged it out of bounds) can corrupt memory and may be turned into worse
- How easy: 2/3 \u2014 fires when the program opens a stranger's file (replay reached it); remote vs local exposure needs your environment [guess]
- How sure: The write past a buffer was measured. What can come of it, and so how bad it is, comes from a fixed rule of SPT and was not measured.

## What
A sample parser wrote past the end of a buffer.
Kind: memory-safety (CWE-787).

## Where
The program crashes at lib/sample_parser.c:619. A real program reaches it with this input (tried).
(No source or decompilation attached; see the file and line above.)

The stack doesn't say where the mistake is. It can be at that place or in another one, such as a caller. No caller is recorded here, but the log can have them.

## Versions
It was not checked which versions have it.

## Known as
Nobody looked for a CVE of it. SPT doesn't do that.

## Not known
- Nothing beyond the sections above.

## Proof
- Log of sample-checker: findings/crashes/sample2.txt. It is not part of this report
- Someone else cannot replay it from this report alone. It lacks the input, the replay command, where to get the program.
"""


def test_render_known_right_page():
    finding = _memory_safety()
    record = finding_report.build_record(finding, where="library", found_by="fuzzing")
    record["triage"]["what"]["component"] = "sample component"
    record["reachability"] = {"verdict": "reached", "paths": [{"chain": [], "proven": True}],
                              "library_function": "sample_read_header", "consumer_stack": [], "tried": []}
    record = finding_report.score(record)
    assert finding_report.render(record) == EXPECTED_MEMORY_SAFETY


# --- answer envelope ----------------------------------------------------------------------------

def test_answer_carries_gaps_and_partial_status():
    record = finding_report.build_record(_huge_alloc(), where="library")
    env = finding_report.answer(record)
    assert env["schema"] == "spt.answer/1"
    assert env["data_schema"] == "spt.finding/1"
    assert env["status"] == "partial"  # unknown reachability/versions -> gaps
    assert env["gaps"] == record["not_known"]
    assert env["data"] is record


# --- build rejects a file that is not a single finding ------------------------------------------

def _write(tmp_path, obj) -> str:
    path = tmp_path / "in.json"
    path.write_text(json.dumps(obj), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("bad", [
    {"findings": [{"id": "crash-1"}]},                        # a whole tool-result.json
    {"events": [], "frames": [], "main_event": None},         # a crash_report report
    {},                                                        # empty
    {"title": "no id here"},                                  # a dict with no id
])
def test_build_rejects_a_file_that_is_not_a_finding(tmp_path, capsys, bad):
    code = finding_report.main(["build", _write(tmp_path, bad)])
    out = json.loads(capsys.readouterr().out)
    assert code == 2
    assert out["status"] == "error"
    assert out["error"]["code"] == "NOT_A_FINDING"
    assert out["data"] is None


def test_build_accepts_a_real_finding(tmp_path, capsys):
    code = finding_report.main(["build", _write(tmp_path, _memory_safety()), "--where", "product"])
    out = json.loads(capsys.readouterr().out)
    assert code == 0
    assert out["key"] == "oob-sample"
    assert out["schema"] == "spt.finding/1"


@pytest.mark.parametrize("name", ["render", "answer"])
@pytest.mark.parametrize("wrong", ["[]", '{"a": 1}', '{"schema": "spt.finding/1"}',
                                   '{"schema": "spt.finding/1", "key": "a", "what": {"title": "b", "kind": "c"}, "not_known": []}'])
def test_a_file_that_is_no_record_is_an_answer_too(tmp_path, capsys, name, wrong):
    record = tmp_path / "record.json"
    record.write_text(wrong, encoding="utf-8")
    assert finding_report.main([name, str(record)]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "CANNOT_READ_RECORD"


# --- point 1: real rules for kinds that used to fall to the generic "2" ----------------------------

def _crash(kind: str) -> dict:
    return {
        "id": f"{kind}-sample",
        "title": f"A {kind} crash",
        "kind": kind,
        "cwe": [],
        "message": f"A sample {kind}.",
        "location": {"file": "lib/sample.c", "line": 10},
        "partial_fingerprints": {"sptCrashKey/v1": f"{kind}-key"},
        "raw": {"tool": "sample-checker", "kind": kind},
    }


@pytest.mark.parametrize("kind,score", [
    ("data-race", 2), ("lock-order", 1), ("memory-leak", 1), ("integer-overflow", 2),
    ("pointer-overflow", 2), ("bad-shift", 1), ("float-cast", 1), ("function-type", 3),
    ("index", 2), ("illegal-instruction", 2), ("uninitialized", 2), ("misaligned", 1),
])
def test_a_sanitizer_kind_gets_its_own_rule_not_the_generic_two(kind, score):
    bad = finding_report.build_record(_crash(kind), where="library")["scores"]["bad"]
    assert bad["score"] == score
    assert bad["basis"] == "guess"                       # no low rating is ever computed from a crash log
    assert "does not classify" not in bad["why"]         # it is no longer the generic fallback


@pytest.mark.parametrize("kind", ["uninitialized", "misaligned"])
def test_uninitialized_and_misaligned_keep_their_kind_even_with_a_memory_safety_cwe(kind):
    finding = _crash(kind)
    finding["cwe"] = ["CWE-908", "CWE-824"]              # broad CWEs that used to fold them into memory-safety
    record = finding_report.build_record(finding, where="library")
    assert record["what"]["kind"] == kind               # routed by its own kind, not "memory-safety"


def test_an_unclassified_kind_names_itself_and_leaves_the_rating_to_a_person():
    finding = _crash("some-new-signal")
    finding["message"] = "sample-tool: a brand new kind of complaint"
    record = finding_report.build_record(finding, where="library")
    bad = record["scores"]["bad"]
    assert bad["score"] == 2 and bad["basis"] == "guess"
    assert "some-new-signal" in bad["why"]               # point 2: say what it is
    assert "a brand new kind of complaint" in bad["why"] # pass on what the tool said
    assert "set the rating yourself" in bad["why"]       # and leave the rating to a person
    codes = {gap["code"] for gap in record["not_known"]}
    assert "RATING_NOT_CLASSIFIED" in codes              # a gap a site can filter on


def test_a_classified_kind_raises_no_rating_not_classified_gap():
    record = finding_report.build_record(_crash("data-race"), where="library")
    codes = {gap["code"] for gap in record["not_known"]}
    assert "RATING_NOT_CLASSIFIED" not in codes


# --- project rules: finding-rules.toml applied to a built record ---------------------------------

def _rules_file(tmp_path, text):
    p = tmp_path / "finding-rules.toml"
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_a_matched_rule_attaches_a_project_block_and_renders(tmp_path):
    record = finding_report.build_record(_crash("integer-overflow"), where="library")
    rules = _rules_file(tmp_path, '''
[[rule]]
name = "checksum-wrap"
match.crash_key = "integer-overflow-key"
accept = true
rating = "normal"
reason_kind = "intentional"
reason = "the checksum is meant to wrap; not a memory bug"
ticket = "PROJ-9"
who = "aisha"
since = 2026-11-02
until = 2099-01-01
''')
    finding_report.apply_project_rules(record, rules)
    VALIDATOR.validate(record)  # the project block fits the schema
    assert record["project"]["accepted"] is True and record["project"]["rating"] == "normal"
    page = finding_report.render(record)
    assert "## Project rule" in page
    assert 'Named "checksum-wrap"' in page and "Accepted and quiet" in page
    # SPT's own rating is still shown alongside the project rating.
    assert "SPT's own:" in page


def test_an_unsupported_alloc_function_rule_does_not_accept(tmp_path):
    record = finding_report.build_record(_crash("use-after-free"), where="library")
    rules = _rules_file(tmp_path, '''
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
    finding_report.apply_project_rules(record, rules)
    assert record.get("project") is None  # not matched, not accepted on kind alone
    codes = {g["code"] for g in record["not_known"]}
    assert "RULE_FIELD_UNSUPPORTED" in codes


def test_a_broken_rules_file_is_reported_not_skipped(tmp_path):
    record = finding_report.build_record(_crash("data-race"), where="library")
    rules = _rules_file(tmp_path, '''
[[rule]]
name = "bad"
match.kind = "not-a-real-kind"
reason_kind = "intentional"
reason = "x"
who = "a"
since = 2026-11-02
''')
    finding_report.apply_project_rules(record, rules)
    codes = {g["code"] for g in record["not_known"]}
    assert "RULE_BROKEN" in codes


def test_a_missing_rules_path_named_with_rules_is_a_gap(tmp_path):
    # --rules naming a file that does not exist must not look like "no rule matched": it is a gap, so a
    # mistyped path is visible. No project block is attached.
    record = finding_report.build_record(_crash("data-race"), where="library")
    finding_report.apply_project_rules(record, str(tmp_path / "finding-rules.toml"))
    codes = {g["code"] for g in record["not_known"]}
    assert record.get("project") is None and "RULES_FILE_MISSING" in codes


def test_build_runs_under_python_isolated_mode_with_and_without_rules(tmp_path):
    # The qa-native image runs this script as `python -I finding_report.py build ...`. Isolated mode drops
    # the script's own directory from sys.path, so a top-level `import finding_rules` would fail there with
    # ModuleNotFoundError. build/render/answer must stay pure standard library; --rules must still resolve
    # the sibling module. Exercise the real CLI in a subprocess so a regression is caught in-repo, not only
    # by the results-site image check.
    import subprocess

    finding = tmp_path / "finding.json"
    finding.write_text(json.dumps(_memory_safety()), encoding="utf-8")
    script = str(ROOT / "commands" / "finding_report.py")

    # (a) without --rules: must run under -I and never touch finding_rules
    out = subprocess.run([sys.executable, "-I", script, "build", str(finding), "--where", "product",
                          "--found-by", "fuzzing"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "ModuleNotFoundError" not in out.stderr
    rec = json.loads(out.stdout)
    assert rec["schema"] == "spt.finding/1" and "project" not in rec

    # (b) with --rules: must resolve finding_rules under -I and attach the project block
    rules = tmp_path / "finding-rules.toml"
    rules.write_text(
        '[[rule]]\nname = "known-oob"\nmatch.kind = "out-of-bounds"\nmatch.access = "write"\n'
        'rating = "soon"\nreason_kind = "intentional"\nreason = "a bounded scratch write, tracked"\n'
        'who = "lead"\nsince = 2026-11-02\n', encoding="utf-8")
    out = subprocess.run([sys.executable, "-I", script, "build", str(finding), "--where", "product",
                          "--found-by", "fuzzing", "--rules", str(rules)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "ModuleNotFoundError" not in out.stderr
    rec = json.loads(out.stdout)
    assert rec["project"]["name"] == "known-oob" and rec["project"]["rating"] == "soon"
