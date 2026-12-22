"""Offline tests for qa-protocol with a target container that SPT runs.

First how the end of a target is counted, recorded and reported, driven by hand. Then the session's side of a target
container (commands/qa_protocol_watch.py) against a runner that a thread plays.
"""

from __future__ import annotations

import json
import os
import sys
import types
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol  # noqa: E402
import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_record as qpr  # noqa: E402
import qa_tools  # noqa: E402
from test_qa_protocol_record import CLEAN, Job, failing, frames, records, saved  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX files, locks and signals")

CONTAINER = {**CLEAN, "reason": "container_started_by_spt"}


def an_end(basis="in_flight", first=1, last=1, *, rule="target-died-sigabrt", code=134, start=1, answered=True):
    return qpf.checked_end({
        "rule_id": rule, "exit_code": code, "basis": basis, "first_case": first, "last_case": last,
        "last_name": f"kv:[kv.key:{last}]", "cases_since_start": last, "clean_start": "clean", "start": start,
        "answered": answered})


class Held(Job):
    """A job whose target SPT runs in a container."""

    def __init__(self, base, name, **more):
        super().__init__(base, name, start=CONTAINER, **more)
        # boofuzz's own logger hands a failure to every logger that it has.
        self.session._fuzz_data_logger = types.SimpleNamespace(log_fail=self.tracker.log_fail)

    def dies_in_case(self, **more):
        """The target gets a case, gives no answer and ends."""
        index = self.case(close=False)
        self.tracker.target_ended(an_end("in_flight", index, index, **more))
        return index

    def reset(self, why="target_died"):
        self.store.next_segment(why, CONTAINER)


# --------------------------------------------------------------------------------------------------
# Counting the end of a target.
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("code, oom, rule, words", [
    (134, False, "target-died-sigabrt", "the target died: SIGABRT"),
    (139, True, "target-died-sigsegv", "the target died: SIGSEGV"),
    (137, True, "target-died-out-of-memory", "the target ran out of memory and was killed"),
    (137, False, "target-died-sigkill", "the target died: SIGKILL"),
    (143, False, "target-died-sigterm", "the target died: SIGTERM"),
    (3, False, "target-died-exit-3", "the target died: exit code 3"),
    (255, False, "target-died-exit-255", "the target died: exit code 255"),
    (0, False, "target-exited", "the target ended by itself with exit code 0"),
])
def test_each_exit_has_its_rule_and_its_words(code, oom, rule, words):
    assert (qpf.end_rule(code, oom), qpf.end_words(rule)) == (rule, words)
    end = an_end(rule=rule, code=code)
    # What boofuzz's database holds is enough to name the rule again.
    assert qpf.classify(qpf.end_text(end), ()) == (rule, words)


def test_a_text_that_only_looks_like_an_end_is_not_one():
    assert qpf.classify("target-died-sigsegv: the target died: SIGSEGV, it said", ()) == (qpf.UNNAMED_RULE, qpf.UNNAMED_CHECK)


@pytest.mark.parametrize("damage", [
    {"rule_id": "target-died-<b>"}, {"rule_id": 3}, {"basis": "guess"}, {"start": -1}, {"first_case": "1"}, {"exit_code": "0"},
    {"last_name": None}, {"answered": 1}, {"clean_start": "yes"}, {"cases_since_start": True},
])
def test_a_malformed_end_is_refused(damage):
    with pytest.raises(ValueError, match="end of a target is malformed"):
        qpf.checked_end({**an_end(), **damage})
    groups = qpf.FailureGroups("kv")
    groups.add(qpf.end_text(an_end()), 1, 1, "kv:[kv.key:1]", None, an_end())
    exported = groups.export()
    exported["groups"][0]["example_cases"][0]["end"] = {**an_end(), **damage}
    with pytest.raises(ValueError):
        qpf.checked_groups(exported, 1)


def report(tmp_path, counts):
    """The findings of a job, checked against the schema and turned into SARIF."""
    findings = qpf.build_findings(qpf.checked_groups(counts["failure_groups"], counts["failure_count"]), "kv")
    rules = json.loads((ROOT / "schemas/tool-result.schema.json").read_text(encoding="utf-8"))
    result = {"schema_version": "1.0.0", "tool": "protocol-fuzzing", "findings": findings}
    assert list(Draft7Validator(rules).iter_errors(result)) == []
    sarif = qa_protocol._sarif_writer()["tool_result_to_sarif"](result)["runs"][0]["results"]
    assert [item["message"]["text"] for item in sarif] == [item["message"] for item in findings]
    return findings


def test_one_unanswered_case_is_named_like_a_failed_check(tmp_path):
    job = Held(tmp_path, "a", resume=False)
    job.case()
    index = job.dies_in_case()
    job.tracker.close_test_case()
    job.reset()
    job.case()
    counts, _copied = job.end()
    assert (counts["failure_count"], counts["failing_case_ids"], failing(counts)) == (1, ["case-0002"], [index])
    finding, = report(tmp_path, counts)
    assert (finding["rule_id"], finding["severity"], finding["confidence"]) == ("target-died-sigabrt", "high", "medium")
    assert finding["fields"] == ["kv.key"] and "This case is the likely cause" in finding["message"]
    assert finding["attribution"] == {"exit_code": 134, "basis": "in_flight", "first_case": 2, "last_case": 2,
                                      "cases_since_start": 2, "clean_start": "clean", "start": 1, "answered": True}
    first, second = saved(tmp_path)["segments"]
    assert first["ended"]["reason"] == "target_died" and first["failures"] == 1 and second["failures"] == 0
    ends = [frame for frame in records(tmp_path) if frame.kind == qpr.TARGET_END]
    assert len(ends) == 1 and ends[0].info()["rule_id"] == "target-died-sigabrt" and ends[0].case == 2
    assert qpr.describe_frame(ends[0], "", False)["kind"] == "target-end"
    evidence = finding["evidence"]
    copied = [frame for frame in frames(job.out / evidence["file"].removeprefix("raw/"))[0]]
    assert [frame.body() for frame in copied if frame.kind == qpr.SEND and frame.case == 2] == [b"SET a"]


def test_a_check_and_the_end_in_one_case_are_one_failing_case_with_two_checks(tmp_path):
    job = Held(tmp_path, "a", resume=False)
    index = job.case(["bad reply: x"], close=False)
    job.tracker.target_ended(an_end("in_flight", index, index))
    job.tracker.close_test_case()
    counts, _copied = job.end()
    assert (counts["failure_count"], counts["failure_groups"]["failed_checks"]) == (1, 2)
    assert {item["rule_id"] for item in report(tmp_path, counts)} == {"check-bad-reply", "target-died-sigabrt"}


def test_an_end_that_names_no_case_points_to_the_last_case_and_counts_each_time(tmp_path):
    job = Held(tmp_path, "a", resume=False)
    for start in (1, 2):
        last = [job.case() for _ in range(3)][-1]
        # Seen at the connect of the next case, which sent nothing yet and goes on with the new target.
        index = job.index
        job.dead(tries=2)
        assert job.tracker.target_unreachable
        job.tracker.target_ended(an_end("later", last - 2, last, start=start))
        assert not job.tracker.target_unreachable
        job.reset()
        job.wire.error = None
        job.conn.open()
        job.conn.send(b"SET b")
        job.tracker.log_send(b"SET b")
        job.tracker.close_test_case()
        job.index = index + 1
    counts, _copied = job.end()
    assert (counts["test_case_count"], counts["failure_count"], failing(counts)) == (8, 2, [3, 7])
    assert [case["target_end"] for case in counts["failing_cases"]] == ["later", "later"]
    finding, = report(tmp_path, counts)
    assert finding["occurrences"] == 2 and finding["fields"] == [] and "logical_locations" not in finding
    assert finding["confidence"] == "high" and "no case can be named" in finding["message"]
    assert finding["evidence"]["segment"] == 1 and finding["evidence"]["sequence"] == "complete"
    assert saved(tmp_path)["last_case_index"] == 8
    # The case that saw it ran: it is not one of the failing cases, and it is not run again.
    ended = [frame.info() for frame in records(tmp_path) if frame.kind == qpr.CASE_END and frame.case == 4]
    assert [(item["verdict"], item["counted"]) for item in ended] == [("continued", False), ("pass", True)]


def test_several_unanswered_cases_name_where_the_silence_began(tmp_path):
    job = Held(tmp_path, "a", resume=False)
    for _ in range(5):
        job.case()
    job.case(close=False)
    job.tracker.target_ended(an_end("silent", 4, 6))
    job.tracker.close_test_case()
    counts, _copied = job.end()
    finding, = report(tmp_path, counts)
    assert "The last answers came before case-0004" in finding["message"] and "up to case-0006" in finding["message"]
    assert finding["fields"] == [] and counts["failing_cases"][0]["target_end"] == "silent"


def test_a_target_that_no_longer_answers_is_a_weaker_finding(tmp_path):
    job = Held(tmp_path, "a", resume=False)
    job.case()
    job.tracker.target_ended(an_end("later", 1, 1, rule=qpf.NOT_ANSWERING_RULE, code=None))
    finding, = report(tmp_path, job.end()[0])
    assert (finding["severity"], finding["confidence"], finding["title"]) == ("medium", "low", "The target no longer answered")


def test_a_target_that_never_answered_says_so(tmp_path):
    job = Held(tmp_path, "a", resume=False)
    job.dies_in_case(answered=False)
    job.tracker.close_test_case()
    assert "had not answered since it started" in report(tmp_path, job.end()[0])[0]["message"]


def test_the_end_of_a_target_that_got_no_case_has_no_records(tmp_path):
    job = Held(tmp_path, "a", resume=False)
    job.case()
    job.reset("schedule")
    job.tracker.target_ended(an_end("later", 1, 1))
    counts, _copied = job.end()
    assert counts["failure_count"] == 1 and "evidence" not in counts["failing_cases"][0]
    assert "raw/boofuzz-results" in report(tmp_path, counts)[0]["message"]


def test_boofuzz_gives_up_a_field_only_for_ends_that_name_it(tmp_path):
    job, seen = Held(tmp_path, "a", resume=False), []
    job.session._fuzz_data_logger.log_fail = lambda text: (seen.append(text), job.tracker.log_fail(text))
    job.dies_in_case()
    job.tracker.close_test_case()
    job.reset()
    job.case()
    job.tracker.target_ended(an_end("later", 2, 2, start=2))
    assert seen == ["target-died-sigabrt: the target died: SIGABRT"] and job.tracker.failures == 2


# --------------------------------------------------------------------------------------------------
# A job that is killed around the end of a target.
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("basis", qpf.END_BASES)
@pytest.mark.parametrize("closed", [False, True])
def test_a_killed_job_hands_on_the_end_of_its_target_once(tmp_path, basis, closed):
    job = Held(tmp_path, "a", resume=False)
    for _ in range(3):
        job.case()
    index = job.case(close=False)
    end = an_end(basis, 3 if basis == "silent" else 1 if basis == "later" else index, index)
    job.tracker.target_ended(end)
    live = json.loads(json.dumps(job.tracker.state_facts()))
    if closed:
        job.tracker.close_test_case()
        job.reset()
    job.kill()
    # Whatever is only in the records after the last checkpoint must be read back to the same counts.
    again = Held(tmp_path, "b")
    block, = again.state.carried
    assert (block["failure_count"], failing(block), block["target_lost"]) == (1, [index], None)
    assert block["failure_groups"]["failed_checks"] == 1
    mine, theirs = live["failure_groups"]["groups"][0], block["failure_groups"]["groups"][0]
    assert [mine[name] for name in ("key", "rule_id", "fields")] == [theirs[name] for name in ("key", "rule_id", "fields")]
    assert theirs["example_cases"][0]["end"] == end
    again.case()
    counts, _copied = again.end()
    findings = qpf.carried_findings([block], "kv")
    assert findings[0]["id"].endswith("-from-killed-job") and counts["failure_count"] == 0
    assert "That job's raw/target/" in findings[0]["message"]


def test_a_job_killed_after_an_end_at_a_connect_runs_that_case_again(tmp_path):
    job = Held(tmp_path, "a", resume=False)
    for _ in range(3):
        job.case()
    job.dead(tries=2)
    job.tracker.target_ended(an_end("later", 1, 3))
    job.kill()
    again = Held(tmp_path, "b")
    block, = again.state.carried
    assert (block["test_case_count"], block["failure_count"], failing(block)) == (3, 1, [3])
    assert block["target_lost"] is None and again.index == 4
    again.end()


def test_a_damaged_end_record_stops_a_resume(tmp_path, monkeypatch):
    job = Held(tmp_path, "a", resume=False)
    job.case()
    monkeypatch.setattr(qpr, "_json_body", lambda **fields: b'{"rule_id":"x"}')
    job.store.target_end(an_end("later"))
    monkeypatch.undo()
    job.kill()
    with pytest.raises(qa_tools.QAToolError, match="end of a target is malformed") as caught:
        Held(tmp_path, "b")
    assert caught.value.code == "STATE_CORRUPT"


def test_a_job_without_a_container_writes_the_same_state_as_before(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    job.case(["bad reply: x"])
    facts = job.tracker.state_facts()
    assert set(facts) == {"last_case_index", "approximate", "opened", "counted", "test_case_count", "failure_count",
                          "failure_groups", "failing_cases", "case_keys", "target_lost"}
    assert set(facts["failing_cases"][0]) == {"id", "name", "evidence"}
    assert set(facts["failure_groups"]["groups"][0]["example_cases"][0]) == {"id", "index", "name", "evidence"}
    job.end()
