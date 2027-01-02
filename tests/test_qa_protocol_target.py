"""Offline tests for qa-protocol with a target container that SPT runs.

First how the end of a target is counted, recorded and reported, driven by hand. Then the session's side of a target
container (commands/qa_protocol_watch.py) against a runner that a thread plays.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import shutil
import socket
import sys
import threading
import time
import types
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol  # noqa: E402
import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_handshake as handshake  # noqa: E402
import qa_protocol_record as qpr  # noqa: E402
import qa_protocol_target as qpt  # noqa: E402
import qa_protocol_transport as qpx  # noqa: E402
import qa_protocol_watch as qpw  # noqa: E402
import qa_tools  # noqa: E402
from test_qa_protocol_record import CLEAN, Job, failing, frames, parts, records, saved  # noqa: E402
from test_qa_protocol_session import _run, fake_child  # noqa: E402, F401

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX files, locks and signals")

CONTAINER = {**CLEAN, "reason": "container_started_by_spt"}
LISTENS = qpw.listens


def an_end(basis="in_flight", first=1, last=1, *, rule="target-died-sigabrt", code=134, start=1, answered=True):
    if basis == "since_check":
        return qpf.checked_end({**an_end("later", first, last, start=start), "basis": basis, "rule_id": "target-state-changed-flag", "exit_code": None,
                                "untouched": "kept", "untouched_seconds": 2.0, "age_seconds": 2.0, "also": []})
    if basis == "by_memory":
        return qpf.checked_end({**an_end("later", first, last, start=start), "basis": basis, "rule_id": qpf.MEMORY_RULE, "exit_code": None,
                                "untouched": "kept", "untouched_seconds": 2.0, "age_seconds": 2.0, "used_mb": 3, "reserved_mb": 3000,
                                "limit_mb": 1024, "grew_seconds": 0.004, "same_field": True, "normal_tried": True})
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
    assert finding["fields"] == ["kv.key"] and "The cause is this case or an earlier one" in finding["message"]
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
    assert finding["confidence"] == "high" and (
        "The traffic does not show the cause, so no case can be named. This start of the target got 3 cases, case-0001 to case-0003.") in finding["message"]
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
    end = an_end(basis, {"silent": 3, "since_check": 3, "by_memory": 3, "later": 1}.get(basis, index), index)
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


# --------------------------------------------------------------------------------------------------
# The watch in the session child, without a container: the client is played by hand.
# --------------------------------------------------------------------------------------------------


class Client:
    """What TargetClient tells the watch, set by the test."""

    def __init__(self, *, transport=qpx.TCP, **settings):
        self.transport = transport
        self.settings = {"reset_seconds": 0, "ready_seconds": 60, "stop_seconds": 10, "silence_seconds": 0, **settings}
        self.number, self.exit, self.previous, self.asked, self.gone = 1, None, None, [], False
        self.start_seconds = 0.0
        self.wire = None
        self.times, self.off = [], []
        # An end that the host command learns of only when it asks the engine.
        self.unnoticed = None

    def check_end(self, cancelled):
        self.exit = self.exit or self.unnoticed

    def note_time(self, kind, start, index, ago=0.0):
        self.times.append((kind, start, index, ago))

    def dies(self, code=134, oom=False):
        self.exit = {"start": self.number, "exit_code": code, "oom": oom, "by_itself": True}
        if self.wire is not None:
            self.wire.error = ConnectionRefusedError(errno.ECONNREFUSED, "refused")

    def state(self):
        return {"start": self.number, "state": "exited" if self.exit else "running", "end": self.exit,
                "container": {"start_state": "clean", "settings": self.settings, "signals": {"off": self.off}}}

    def check_runner(self):
        if self.gone:
            raise qa_tools.QAToolError("TARGET_RUNNER_GONE", "gone")

    def start(self, why, port, *, cancelled=None):
        self.asked.append(why)
        self.previous = self.exit or {"start": self.number, "exit_code": 137, "oom": False, "by_itself": False}
        self.number, self.exit, self.wire.error = self.number + 1, None, None
        Clock.now += self.start_seconds
        return {**CONTAINER, "container_start": self.number}


class Clock:
    now = 1000.0


class Watched(Held):
    """A job whose session has a watch, and a stand-in for the steps of boofuzz 0.4.2's Session, in the same order."""

    def __init__(self, base, name, client=None, *, watch=True, **more):
        super().__init__(base, name, **more)
        self.client = client or Client()
        self.client.wire = self.wire
        self.stopping, self.failed, self.pauses, self.listening = False, False, 0, None
        session = self.session

        def log_fail(text):
            self.failed = True
            self.tracker.log_fail(text)

        def pause(_target):
            self.pauses += 1
            Clock.now += 0.5

        session._fuzz_data_logger = types.SimpleNamespace(log_fail=log_fail)
        session._fuzz_current_case, session.transmit_fuzz = self._run_case, self._transmit
        session.transmit_normal = lambda: None
        session._check_for_passively_detected_failures = lambda target, failure_already_detected=False: self._checks()
        session._restart_target = pause
        if watch:
            self.watch = qpw.TargetWatch(self.client, self.tracker, session, self.store, 9, lambda: self.stopping)
            self.watch.install()

    def fuzz(self, reply=b"OK\r\n", *, during=None, fails=(), before=None, values=None):
        """Run one case. during: called when the case's message was sent. before: called when the case is open.
        values: the changed fields with the numbers of their values."""
        self.wire.reply, self._during, self._fails, self._before = reply, during, fails, before
        index, self.index = self.index, self.index + 1
        self.session.total_mutant_index = index
        values = values or {"kv.key": index}
        self.session._fuzz_current_case(types.SimpleNamespace(
            index=index, mutations={name: types.SimpleNamespace(index=number) for name, number in values.items()}))
        return index

    def _run_case(self, context):
        self.failed = False
        changed = ", ".join(f"{name}:{mutation.index}" for name, mutation in context.mutations.items())
        self.tracker.open_test_case("", f"kv:[{changed}]", context.index)
        if self._before:
            self._before()
        try:
            while True:
                try:
                    self.conn.open()
                    break
                except ConnectionRefusedError:
                    if self.stopping:
                        raise
                    self.tracker.log_info(qa_protocol.DEFAULT_CONN_RETRY_TEXT)
                    self.session._restart_target(None)
            self.session.transmit_fuzz()
            self.session._check_for_passively_detected_failures(target=None)
        finally:
            if self.failed:
                self.session._restart_target(None)
            self.tracker.close_test_case()

    def _transmit(self):
        self.conn.send(b"SET a")
        self.tracker.log_send(b"SET a")
        if self._during:
            self._during()
        try:
            self.tracker.log_recv(self.conn.recv(100))
        except ConnectionRefusedError:
            pass

    def _checks(self):
        for text in self._fails:
            self.session._fuzz_data_logger.log_fail(text)

    def ends(self):
        """(basis, first case, last case, start) of each end that was counted, in order."""
        found = [frame.info() for frame in records(self.dir.parent) if frame.kind == qpr.TARGET_END]
        return [(end["basis"], end["first_case"], end["last_case"], end["start"]) for end in found]

    def segments(self):
        return [(segment["ended"] or {}).get("reason") for segment in self.store.doc["segments"]]


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """The watch's own time, so that no test waits."""
    Clock.now = 1000.0

    def sleep(seconds):
        Clock.now += seconds

    monkeypatch.setattr(qpw, "time", types.SimpleNamespace(monotonic=lambda: Clock.now, sleep=sleep))
    monkeypatch.setattr(qpw, "listens", lambda port: False)


def test_a_case_that_ends_the_target_is_named_and_the_next_case_has_a_new_one(tmp_path):
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    job.fuzz(b"", during=job.client.dies)
    assert job.client.asked == []
    job.fuzz()
    assert (job.ends(), job.client.asked, job.segments()) == ([("in_flight", 2, 2, 1)], ["target_died"], ["target_died", None])
    counts, _copied = job.end()
    assert (counts["test_case_count"], counts["failure_count"], job.pauses) == (3, 1, 0)
    assert report(tmp_path, counts)[0]["fields"] == ["kv.key"]


def test_an_end_after_the_answer_is_found_at_the_next_connect_and_that_case_goes_on(tmp_path):
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    job.fuzz()
    job.client.dies()
    assert job.fuzz() == 3
    job.fuzz()
    assert (job.ends(), job.client.asked) == ([("later", 1, 2, 1)], ["target_died"])
    sent = [(frame.case, frame.body()) for frame in records(tmp_path) if frame.kind == qpr.SEND]
    assert [case for case, _body in sent] == [1, 2, 3, 4]
    counts, _copied = job.end()
    assert (counts["test_case_count"], counts["failure_count"], failing(counts), counts["target_lost"]) == (4, 1, [2], None)


def test_one_unanswered_case_that_is_over_is_not_named(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    job.fuzz(b"")
    job.client.dies()
    job.fuzz()
    assert job.ends() == [("silent", 2, 2, 1)]


def test_a_listener_that_outlives_its_connection_does_not_hide_the_case(tmp_path, monkeypatch):
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    gone = {"at": 0.0}
    monkeypatch.setattr(qpw, "listens", lambda port: Clock.now < gone["at"])

    def dies():
        job.client.dies()
        gone["at"] = Clock.now + 0.01

    job.fuzz(b"", during=dies)
    assert job.ends() == [("in_flight", 2, 2, 1)]


def test_a_target_that_leaves_many_cases_without_an_answer_costs_little(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", Client(silence_seconds=0), resume=False)
    job.fuzz()
    began = Clock.now
    for _ in range(300):
        job.fuzz(b"")
    assert Clock.now - began <= qpw.LISTENER_GONE_BUDGET + qpw.LISTENER_GONE_SECONDS and job.ends() == []


def test_a_silence_over_several_cases_says_where_it_began(tmp_path, monkeypatch):
    here = {"listens": True}
    monkeypatch.setattr(qpw, "listens", lambda port: here["listens"])
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    job.fuzz(b"")
    job.fuzz(b"")
    here["listens"] = False
    job.fuzz(b"", during=job.client.dies)
    assert job.ends() == [("silent", 2, 4, 1)] and job.client.asked == []
    job.fuzz()
    assert job.client.asked == ["target_died"]
    # boofuzz must not give up the field of a case that is not named.
    assert not job.failed and job.end()[0]["failure_count"] == 1


def test_without_any_answer_only_the_open_case_can_be_meant(tmp_path, monkeypatch):
    here = {"listens": True}
    monkeypatch.setattr(qpw, "listens", lambda port: here["listens"])
    job = Watched(tmp_path, "a", resume=False)
    for _ in range(3):
        job.fuzz(b"")
    here["listens"] = False
    job.fuzz(b"", during=job.client.dies)
    job.fuzz(b"")
    job.client.dies()
    job.fuzz(b"")
    assert job.ends() == [("in_flight", 4, 4, 1), ("later", 5, 5, 2)]


def test_a_failed_check_on_a_target_that_lives_is_no_reason_for_a_reset(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", resume=False)
    for _ in range(4):
        job.fuzz(fails=["bad reply: x"])
    assert (job.client.asked, job.ends(), job.segments(), job.pauses) == ([], [], [None], 4)


def test_a_listener_that_is_gone_is_not_yet_an_end(tmp_path):
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    before = Clock.now
    job.fuzz(b"")
    assert job.ends() == [] and 5 <= Clock.now - before < 6


def test_a_target_that_refuses_connections_for_long_is_replaced(tmp_path):
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    job.wire.error = ConnectionRefusedError(errno.ECONNREFUSED, "refused")
    before = Clock.now
    job.fuzz()
    assert 10 <= Clock.now - before < 13 and job.ends() == [("later", 1, 1, 1)]
    assert job.client.asked == ["not_answering"] and job.segments() == ["not_answering", None]
    assert job.end()[0]["failure_groups"]["groups"][0]["rule_id"] == qpf.NOT_ANSWERING_RULE


@pytest.mark.parametrize("refuses", [True, False])
def test_a_silent_target_that_had_ended_is_counted_as_an_end(tmp_path, monkeypatch, refuses):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", Client(silence_seconds=30), resume=False)
    job.fuzz()
    job.client.unnoticed = {"start": 1, "exit_code": 134, "oom": False, "by_itself": True}
    if refuses:
        job.wire.error = ConnectionRefusedError(errno.ECONNREFUSED, "refused")
    else:
        _silence(job, 12, 40)
    job.fuzz()
    assert job.client.asked == ["target_died"]
    assert job.end()[0]["failure_groups"]["groups"][0]["rule_id"] == "target-died-sigabrt"


def test_a_hang_is_counted_also_when_the_engine_does_not_answer(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", Client(silence_seconds=30), resume=False)

    def _fails(*_args):
        raise qa_tools.QAToolError("TARGET_RESET_FAILED", "the engine is gone")
    job.client.check_end = _fails
    job.fuzz()
    with pytest.raises(qa_tools.QAToolError, match="the engine is gone"):
        _silence(job, 12, 40)
    assert [group["rule_id"] for group in job.end()[0]["failure_groups"]["groups"]] == [qpf.NOT_ANSWERING_RULE]


def _silence(job, cases, seconds):
    for _ in range(cases):
        Clock.now += seconds / cases
        job.fuzz(b"")


@pytest.mark.parametrize("setting, cases, seconds, answered, replaced", [
    (30, 12, 40, True, True),
    (30, 9, 40, True, False),  # too few cases
    (30, 40, 20, True, False),  # too short
    (30, 12, 40, False, False),  # it never answered, so its silence says nothing
    (0, 12, 400, True, False),
])
def test_the_silence_rule(tmp_path, monkeypatch, setting, cases, seconds, answered, replaced):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", Client(silence_seconds=setting), resume=False)
    job.fuzz(b"OK" if answered else b"")
    _silence(job, cases, seconds)
    job.fuzz()
    assert job.client.asked == (["not_answering"] if replaced else [])
    if replaced:
        (basis, first, last, _start), = job.ends()
        assert basis == "silent" and first == 2 and 10 <= last <= cases + 1


def test_a_second_target_that_hangs_before_its_first_answer_is_replaced_too(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", Client(silence_seconds=30), resume=False)
    job.fuzz()
    _silence(job, 12, 40)
    _silence(job, 24, 80)
    assert job.client.asked == ["not_answering"] * 3
    first, second, _third = job.ends()
    assert first == ("silent", 2, 11, 1) and second[0] == "later" and second[3] == 2  # its own silence names no case
    assert report(tmp_path, job.end()[0])[0]["occurrences"] == 3


@pytest.mark.parametrize("setting, start_seconds, every", [(None, 0.4, 600), (None, 60, 1200), (100, 60, 100), (0, 1, None)])
def test_the_planned_reset(tmp_path, monkeypatch, setting, start_seconds, every):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    client = Client(reset_seconds=setting)
    client.start_seconds = start_seconds
    job = Watched(tmp_path, "a", client, resume=False)
    job.fuzz()
    Clock.now += 5000
    job.fuzz()
    assert client.asked == (["schedule"] if every else [])
    if every:
        job.fuzz()
        Clock.now += every - 1
        job.fuzz()
        assert client.asked == ["schedule"]
        Clock.now += 1
        job.fuzz()
        assert client.asked == ["schedule"] * 2 and job.segments() == ["schedule", "schedule", None]
    assert job.ends() == [] and job.end()[0]["failure_count"] == 0


def test_no_reset_is_planned_for_a_target_that_got_no_case(tmp_path):
    job = Watched(tmp_path, "a", Client(reset_seconds=100), resume=False)
    Clock.now += 5000
    job.fuzz()
    assert job.client.asked == []


def test_a_target_that_ends_just_before_a_planned_reset_is_still_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", Client(reset_seconds=100), resume=False)
    job.fuzz()
    job.client.dies(139)
    Clock.now += 200
    job.fuzz()
    assert job.ends() == [("later", 1, 1, 1)] and job.segments() == ["schedule", None]
    end, = [frame for frame in records(tmp_path) if frame.kind == qpr.TARGET_END]
    first = [frame.kind for frame in frames(parts(tmp_path)[0])[0]]
    assert end.info()["rule_id"] == "target-died-sigsegv" and qpr.TARGET_END in first
    assert job.end()[0]["failure_count"] == 1


def test_after_a_stop_the_end_is_counted_and_nothing_is_started(tmp_path):
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()

    def dies_at_the_stop():
        job.client.dies()
        job.stopping = True

    job.fuzz(b"", during=dies_at_the_stop)
    assert (job.ends(), job.client.asked) == ([("in_flight", 2, 2, 1)], [])
    assert job.end()[0]["target_lost"] is None


def test_a_target_that_keeps_ending_before_it_gets_a_case_stops_the_session(tmp_path):
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    start = job.client.start

    def dead_again(why, port):
        got = start(why, port)
        job.client.dies(3)
        return got

    job.client.start = dead_again
    job.client.dies()
    with pytest.raises(qa_tools.QAToolError, match="3 times in a row") as caught:
        job.fuzz()
    assert caught.value.code == "TARGET_START_FAILED" and job.client.asked == ["target_died"] * 3
    assert [end[0] for end in job.ends()] == ["later"] * 4
    counts, _copied = job.end("error")
    assert counts["failure_count"] == 4
    assert "No case was sent since this start" in report(tmp_path, counts)[1]["message"]


def test_a_host_command_that_is_gone_ends_the_session_within_a_second(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()
    job.client.gone = True
    Clock.now += 1.1
    with pytest.raises(qa_tools.QAToolError) as caught:
        job.fuzz()
    assert caught.value.code == "TARGET_RUNNER_GONE"


@pytest.mark.parametrize("at_a_connect", [False, True])
def test_a_forced_stop_inside_a_reset_leaves_whole_records(tmp_path, at_a_connect):
    job = Watched(tmp_path, "a", resume=False)
    job.fuzz()

    def interrupted(why, port):
        raise KeyboardInterrupt

    job.client.start = interrupted
    if at_a_connect:
        job.client.dies()
    else:
        job.fuzz(b"", during=job.client.dies)
    with pytest.raises(KeyboardInterrupt):
        job.fuzz()
    assert len(job.ends()) == 1
    counts, _copied = job.end("cancelled")
    assert counts["failure_count"] == 1 and counts["target_lost"] is None
    assert saved(tmp_path)["last_case_index"] == (1 if at_a_connect else 2)
    again = Watched(tmp_path, "b")
    assert again.index == (2 if at_a_connect else 3)
    again.end()


def test_the_times_of_the_cases_are_noted_once_a_second_and_at_an_end(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", Client(silence_seconds=30), resume=False)
    for _ in range(5):
        Clock.now += 0.4
        job.fuzz()
    assert [entry[:3] for entry in job.client.times] == [("case", 1, 1), ("case", 1, 4)]
    job.client.times.clear()
    _silence(job, 12, 60)
    ends = [entry for entry in job.client.times if entry[0] == "answer"]
    # The answer is as old as the silence, and the last case before the end is there too.
    assert len(ends) == 1 and ends[0][1] == 1 and ends[0][3] >= 30
    assert job.client.times[job.client.times.index(ends[0]) - 1][:3] == ("case", 1, ends[0][2])


def test_a_connection_that_is_kept_is_opened_again_after_a_reset(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "listens", lambda port: True)
    job = Watched(tmp_path, "a", Client(reset_seconds=1), resume=False)
    steps = []
    job.session._reuse_target_connection = True
    job.session.targets[0].close = lambda: steps.append("close")
    job.session.targets[0].open = lambda: steps.append("open")
    job.fuzz()
    Clock.now += 2
    job.fuzz()
    assert steps == ["close", "open"]


# --------------------------------------------------------------------------------------------------
# The files between the fuzzer and the host command.
# --------------------------------------------------------------------------------------------------


class Host:
    """The host command, played by a thread: one real listener for each start of the target."""

    def __init__(self, base, port, *, ends=(), **settings):
        self.dir = base / "target"
        for name in (handshake.RUNNER_DIR, handshake.FUZZER_DIR):
            (self.dir / name).mkdir(parents=True)
        self.runner = self.dir / handshake.RUNNER_DIR
        self.lock = handshake.take_lock(self.runner / handshake.LOCK_NAME)
        self.port, self.ends = port, list(ends)
        # How the target ends when SPT stops it: None is a normal end.
        self.last_end, self.answers, self.asked, self.looks = None, True, [], []
        self.container = {
            "image": "app:1", "image_id": "sha256:" + "1" * 64, "options_sha256": "2" * 64, "start_state": "clean", "kept_data": [],
            "starts": 0, "ends": {}, "signals_sha256": "3" * 64, "signals": {"off": [], "log_lines": 0, "sources": {}, "threads": None},
            "settings": {"reset_seconds": None, "ready_seconds": 2, "stop_seconds": 1, "silence_seconds": 30, "memory_mb": 0, **settings}}
        self.now = {"version": handshake.VERSION, "state": "waiting", "answered": 0, "start": 0, "end": None, "error_code": "", "error": ""}
        self.put()
        self.listener, self.running = None, True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def put(self, **changes):
        self.now.update(changes)
        qa_tools.write_json_atomic(self.runner / handshake.STATE_NAME, {**self.now, "container": self.container})

    def _serve(self):
        while self.running:
            request = handshake.read_request(self.dir / handshake.FUZZER_DIR / handshake.REQUEST_NAME)
            if self.answers and request is not None and request["n"] > self.now["answered"]:
                self._answer(request)
            time.sleep(0.005)

    def _answer(self, request):
        if request["want"] == "look":
            self.looks.append(request["why"])
            self.put(answered=request["n"])
            return
        self.asked.append(request["why"])
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        if request["want"] == "stop":
            code = self.last_end
            self.put(state="stopped", answered=request["n"], end={
                "start": self.now["start"], "exit_code": code or 143, "oom": False, "by_itself": code is not None})
            return
        self.now["start"] += 1
        self.container["starts"] = self.now["start"]
        code = self.ends.pop(0) if self.ends else None
        if code is not None:
            self.put(state="exited", answered=request["n"], end={
                "start": self.now["start"], "exit_code": code, "oom": False, "by_itself": True, "note": "no such file"})
            return
        self.listener = socket.create_server(("127.0.0.1", self.port))
        self.put(state="running", answered=request["n"])

    def close(self):
        self.running = False
        self.thread.join()
        if self.listener is not None:
            self.listener.close()
        if self.lock is not None:
            os.close(self.lock)


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(qpw, "time", time)
    made, places = [], []

    def make(**more):
        # The port stays taken, so nobody else gets it while the target is down. A connection to it is refused, and only
        # a listener that also sets SO_REUSEADDR, as create_server does, can share it.
        held = socket.socket()
        held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        held.bind(("127.0.0.1", 0))
        places.append(held)
        made.append(Host(tmp_path, held.getsockname()[1], **more))
        return made[-1]

    yield make
    for one in made:
        one.close()
    for held in places:
        held.close()


def test_a_start_says_when_the_port_answered_and_which_start_it_was(host):
    one = host()
    client = qpw.TargetClient(one.dir)
    start = client.start("first_start", one.port, tries=1)
    assert (start["state"], start["reason"], start["container_start"]) == ("clean", "container_started_by_spt", 1)
    assert start["probes"] == [{"purpose": "ready", "at": start["at"]}]
    one.container.update(start_state="unknown", kept_data=["bind at /data"])
    assert client.start("target_died", one.port)["reason"] == "container_with_kept_data"
    assert client.stop() == {"start": 2, "exit_code": 143, "oom": False, "by_itself": False}
    assert one.asked == ["first_start", "target_died", "session_ended"] and client.summary()["stop"] == "confirmed"


def test_a_confirmed_stop_says_nothing_of_the_next_target(host):
    one = host()
    client = qpw.TargetClient(one.dir)
    client.start("replay", one.port)
    client.stop()
    assert client.stopped == "confirmed"
    assert client.start("replay", one.port, cancelled=lambda: len(one.asked) > 2) is None or client.stopped == ""
    assert client.stopped == ""


def test_a_log_file_is_read_once_the_target_is_ready(host):
    one = host(ends=[None, 1, None])
    client = qpw.TargetClient(one.dir)
    client.start("first_start", one.port, tries=1)
    assert one.looks == []
    one.container["signals"]["file"] = True
    client.start("target_died", one.port)
    assert one.asked == ["first_start", "target_died", "start_failed"] and one.looks == ["target_died"]


def test_the_fuzzer_waits_longer_than_the_host_command_reads():
    signals = qpt.qa_protocol_signals
    reads = signals.LOOK_SECONDS + signals.END_SECONDS
    assert qpw.STOP_MARGIN_SECONDS >= reads + 10 and qpt.CANCEL_MARGIN_SECONDS >= qpw.STOP_MARGIN_SECONDS + 10


def test_the_time_of_a_case_is_from_before_its_send(tmp_path):
    job = Watched(tmp_path, "a")

    def slow(data):
        Clock.now += 3
        return len(data)

    job.wire.accepts = slow
    job.fuzz()
    assert job.client.times == [("case", 1, 1, 3.0)]


def test_a_target_that_does_not_start_is_tried_once_at_first_and_three_times_later(host):
    one = host(ends=[127, None, 1, 1, 1, 1, None])
    client = qpw.TargetClient(one.dir)
    with pytest.raises(qa_tools.QAToolError, match=r"exit code 127 before port \d+ answered \(no such file\)") as caught:
        client.start("first_start", one.port, tries=1)
    assert caught.value.code == "TARGET_START_FAILED" and one.asked == ["first_start"]
    client.start("first_start", one.port, tries=1)
    one.container["kept_data"] = ["volume at /data"]
    with pytest.raises(qa_tools.QAToolError, match="in 3 tries.*reset does not touch: volume at /data"):
        client.start("target_died", one.port)
    assert one.asked[2:] == ["target_died", "start_failed", "start_failed"]
    assert client.start("schedule", one.port)["container_start"] == 7


def test_a_target_that_never_listens_is_given_up_after_its_limit(host, monkeypatch):
    one = host(ready_seconds=1)
    # A port that is taken but does not listen. Another program can listen at one that is only free.
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", 0))
        began = time.monotonic()
        with pytest.raises(qa_tools.QAToolError, match="did not answer within 1 s"):
            qpw.TargetClient(one.dir).start("first_start", silent.getsockname()[1], tries=1)
        assert 0.9 < time.monotonic() - began < 5


def test_a_server_that_an_empty_connection_ends_is_named_as_that(host):
    one = host()
    client = qpw.TargetClient(one.dir)
    accept = threading.Thread(target=lambda: (_wait(lambda: one.listener), one.listener.accept(), one.put(
        state="exited", end={"start": 1, "exit_code": 139, "oom": False, "by_itself": True})))
    accept.start()
    with pytest.raises(qa_tools.QAToolError, match="exit code 139 after a connection without data"):
        client.start("first_start", one.port, tries=1)
    accept.join()


def test_a_host_command_that_fails_while_the_port_is_awaited_is_named_as_that(host):
    one = host()
    client = qpw.TargetClient(one.dir)
    state = client._ask("reset", "first_start", 10, lambda: False)
    one.put(state="failed", error_code="TARGET_NETWORK_GONE", error="the network is gone")
    with pytest.raises(qa_tools.QAToolError, match="the network is gone") as caught:
        client._wait_for_port(state, one.port, 0, lambda: False)
    assert caught.value.code == "TARGET_NETWORK_GONE"


def _wait(check, seconds=10):
    deadline = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < deadline
        time.sleep(0.01)


def test_a_host_command_that_dies_or_hangs_or_fails_ends_the_wait(host, monkeypatch):
    one = host()
    client = qpw.TargetClient(one.dir)
    one.answers = False
    monkeypatch.setattr(qpw, "RESET_LIMIT_SECONDS", 0.2)
    with pytest.raises(qa_tools.QAToolError, match="did not answer within 0.2 s") as caught:
        client.start("first_start", one.port)
    assert caught.value.code == "TARGET_RESET_FAILED"
    assert client.start("first_start", one.port, cancelled=lambda: True) is None
    one.put(state="failed", error_code="TARGET_NETWORK_GONE", error="the network is gone")
    with pytest.raises(qa_tools.QAToolError, match="the network is gone") as caught:
        client.start("target_died", one.port)
    assert caught.value.code == "TARGET_NETWORK_GONE"
    one.put(state="running", error_code="", error="")
    monkeypatch.setattr(qpw, "RESET_LIMIT_SECONDS", 300)
    os.close(one.lock)
    one.lock = None
    with pytest.raises(qa_tools.QAToolError) as caught:
        client.start("target_died", one.port)
    assert caught.value.code == "TARGET_RUNNER_GONE"
    assert client.stop() is None and client.stopped == "not_confirmed"


GOOD_REQUEST = {"version": handshake.VERSION, "n": 3, "want": "reset", "why": "schedule"}


@pytest.mark.parametrize("damage", [
    {"version": handshake.VERSION - 1}, {"n": 0}, {"n": "3"}, {"n": True}, {"want": "rm"}, {"why": "please"}, {"more": 1}, {"why": None}])
def test_a_malformed_request_is_refused(tmp_path, damage):
    path = tmp_path / "request.json"
    assert handshake.read_request(path) is None
    handshake.write_request(path, 3, "reset", "schedule")
    assert handshake.read_request(path) == GOOD_REQUEST
    path.write_text(json.dumps({**GOOD_REQUEST, **damage}), encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        handshake.read_request(path)


@pytest.mark.parametrize("kind", ["long", "list", "text", "symlink", "directory", "fifo"])
def test_a_request_that_is_no_small_json_file_is_refused(tmp_path, kind):
    path, other = tmp_path / "request.json", tmp_path / "other"
    if kind == "symlink":
        handshake.write_request(other, 1, "stop", "session_ended")
        path.symlink_to(other)
    elif kind == "directory":
        path.mkdir()
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        path.write_text({"long": json.dumps(GOOD_REQUEST) + " " * 5000, "list": "[1]", "text": "{"}[kind], encoding="utf-8")
    with pytest.raises((ValueError, OSError)):
        handshake.read_request(path)


@pytest.mark.parametrize("change", [
    {"state": "fine"}, {"answered": -1}, {"start": "1"}, {"error": None}, {"end": {}}, {"container": None},
    {"end": {"start": 1, "exit_code": None, "oom": False, "by_itself": True}},
    {"end": {"start": 1, "exit_code": 0, "oom": 0, "by_itself": True}},
])
def test_a_malformed_state_is_refused(host, change):
    one = host()
    path = one.runner / handshake.STATE_NAME
    good = handshake.read_state(path)
    one.answers = False
    path.write_text(json.dumps({**good, **change}), encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        handshake.read_state(path)
    settings = {**good["container"], "settings": {**good["container"]["settings"], "ready_seconds": 0}}
    path.write_text(json.dumps({**good, "container": settings}), encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        handshake.read_state(path)


def test_another_version_of_the_host_command_is_named(host):
    one = host()
    one.put(version=handshake.VERSION + 1)
    with pytest.raises(qa_tools.QAToolError, match="run the host command from the SPT of the image") as caught:
        qpw.TargetClient(one.dir).state()
    assert caught.value.code == "TARGET_HANDSHAKE_VERSION"


def test_a_listener_is_seen_without_a_connection():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        server.settimeout(0.05)
        assert LISTENS(port)
        with pytest.raises(TimeoutError):
            server.accept()
    assert not LISTENS(port)


@pytest.mark.parametrize("files, listening", [
    ({"tcp": "0A"}, True), ({"tcp": "01"}, False), ({"tcp": "01", "tcp6": "0A"}, True), ({"tcp": "01", "tcp6": "01"}, False),
    ({"tcp6": "01"}, True), ({}, True),
])
def test_a_kernel_without_ipv6_does_not_hide_a_dead_listener(tmp_path, monkeypatch, files, listening):
    # Only a missing tcp6 says something: IPv6 is off. Without tcp, nobody can tell.
    for name, state in files.items():
        (tmp_path / name).write_text(f"  sl  local_address rem_address   st\n   0: 0100007F:2328 00000000:0000 {state} 0\n", encoding="ascii")
    monkeypatch.setattr(qpw, "PROC_NET", tmp_path)
    assert LISTENS(9000) is listening


# --------------------------------------------------------------------------------------------------
# The run command, around a fake session child.
# --------------------------------------------------------------------------------------------------


def _job(tmp_path, monkeypatch, one, *extra):
    return _run(tmp_path, monkeypatch, ["--target-container", str(one.dir), "--port", str(one.port), *extra])


def test_the_run_command_starts_the_target_and_stops_it_after_the_session(tmp_path, monkeypatch, fake_child, host):
    one = host()
    fake_child.behavior = "clean"
    rc, job, camp, beats = _job(tmp_path, monkeypatch, one)
    assert rc == 0 and one.asked == ["first_start", "session_ended"]
    assert fake_child.calls[0]["target_container"] == one.dir
    assert camp["target_container"] == job["target_container"] and job["target_container"]["stop"] == "confirmed"
    assert beats[-1]["target_state"] == "stopped" and beats[-1]["target_starts"] == 1 and beats[-1]["target_deaths"] == 0
    raw = tmp_path / "art-0/results/protocol-fuzzing/raw/target"
    assert sorted(path.name for path in raw.iterdir()) == ["target.json"]
    listed = {entry["path"] for entry in json.loads((tmp_path / "art-0/manifest.json").read_bytes())["artifacts"]}
    assert "results/protocol-fuzzing/raw/target/target.json" in listed
    assert (raw / "target.json").stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("behavior, cases, code", [("clean", 3, 0), ("error", 0, 1)])
def test_a_crash_during_the_stop_is_a_finding_unless_no_case_ran(tmp_path, monkeypatch, fake_child, host, behavior, cases, code):
    one = host()
    one.last_end = 139
    fake_child.behavior = behavior
    seen = {"start": 1, "first_case": 1, "last_case": 3, "last_name": "kv:[kv.key:3]", "cases_since_start": 3,
            "clean_start": "clean", "answered": True}
    read = qa_protocol._read_summary
    monkeypatch.setattr(qa_protocol, "_read_summary", lambda path: {**read(path), "target_seen": seen, "ended_start": 0})
    rc, _job_report, camp, _beats = _job(tmp_path, monkeypatch, one)
    result = json.loads((tmp_path / "art-0/results/protocol-fuzzing/tool-result.json").read_bytes())
    assert rc == code and [f["rule_id"] for f in result["findings"]] == (["target-died-sigsegv"] if cases else [])
    if cases:
        assert result["findings"][0]["attribution"]["basis"] == "later" and "case-0001" in result["findings"][0]["message"]
        assert camp["failure_count"] == camp["failed_check_count"] == 1 and camp["failing_case_ids"] == ["case-0003"]


def test_a_crash_that_the_session_counted_is_not_counted_again(tmp_path, monkeypatch, fake_child, host):
    one = host()
    one.last_end = 139
    read = qa_protocol._read_summary
    monkeypatch.setattr(qa_protocol, "_read_summary", lambda path: {**read(path), "target_seen": {"start": 1}, "ended_start": 1})
    rc, _report, camp, _beats = _job(tmp_path, monkeypatch, one)
    assert rc == 0 and camp["failure_count"] == 1


def test_a_target_that_does_not_start_ends_the_job_with_its_facts(tmp_path, monkeypatch, fake_child, host):
    one = host(ends=[3])
    (one.runner / "log-000001.txt").write_text("bad configuration\n", encoding="utf-8")
    rc, job, _camp, beats = _job(tmp_path, monkeypatch, one)
    assert rc == 1 and job["error_code"] == "TARGET_START_FAILED" == beats[-1]["error_code"] and fake_child.calls == []
    assert one.asked == ["first_start", "session_ended"] and job["target_container"]["starts"] == 1
    kept = tmp_path / "art-0/results/protocol-fuzzing/raw/target/log-000001.txt"
    assert kept.read_text(encoding="utf-8") == "bad configuration\n"


def test_the_target_belongs_to_the_identity_of_a_campaign(tmp_path, monkeypatch, fake_child, host):
    one = host()
    (tmp_path / "state").mkdir()
    resume = ["--state-dir", str(tmp_path / "state"), "--resume"]
    assert _job(tmp_path, monkeypatch, one, *resume)[0] == 0
    one.now["state"] = "waiting"
    one.container["image_id"] = "sha256:" + "3" * 64
    one.put()
    rc, job, _camp, _beats = _job(tmp_path, monkeypatch, one, *resume)
    assert rc == 1 and "target_image" in job["message"]
    one.container.update(image_id="sha256:" + "1" * 64, options_sha256="4" * 64)
    one.put()
    rc, job, _camp, _beats = _job(tmp_path, monkeypatch, one, *resume)
    assert rc == 1 and "target_options" in job["message"]
    one.container.update(options_sha256="2" * 64, signals_sha256="4" * 64)
    one.put()
    rc, job, _camp, _beats = _job(tmp_path, monkeypatch, one, *resume)
    assert rc == 1 and "target_signals" in job["message"]


def _signals(one, *marks, start=1, cases=(1, 3), at=100, more=None, stop_at=""):
    """What the host command and the watch write of a start whose cases began in second 90 of the epoch."""
    def when(second):
        return f"1970-01-01T00:{second // 60:02d}:{second % 60:02d}.000000000Z"

    counts = dict(more or {})
    for name in marks:
        counts[name] = counts.get(name, 0) + 1
    entry = {"start": start, "counts": counts, "sources": {}, "threads": None,
             "marks": [{"name": name, "source": "output", "since": when(at), "at": when(at), "line": 1} for name in marks]}
    (one.runner / handshake.SIGNALS_NAME).write_text(json.dumps(entry) + "\n", encoding="utf-8")
    (one.runner / qpf.marked_name(start)).write_text("SECRET of the target\n", encoding="utf-8")
    end = {"event": "end", "start": start, "why": "session_ended", "by_itself": False, "ended_at": "", "stop_at": stop_at, "start_state": "clean"}
    (one.runner / handshake.STARTS_NAME).write_text(json.dumps(end) + "\n", encoding="utf-8")
    (one.dir / handshake.FUZZER_DIR / handshake.TIMES_NAME).write_text(
        f"case 90.000000 {start} {cases[0]}\ncase 120.000000 {start} {cases[1]}\n", encoding="ascii")


def test_a_line_in_the_log_of_a_target_that_lives_is_a_finding_and_no_failure(tmp_path, monkeypatch, fake_child, host):
    one = host()
    fake_child.behavior = "clean"
    _signals(one, "lock-error", "word-fatal", more={"heap-corruption": 2})
    rc, job, camp, _beats = _job(tmp_path, monkeypatch, one)
    base = tmp_path / "art-0"
    result = json.loads((base / "results/protocol-fuzzing/tool-result.json").read_bytes())
    # The start's facts that were only counted make no finding of their own, but the counts are in the record.
    assert rc == 0 and [f["rule_id"] for f in result["findings"]] == ["target-log-lock-error", "target-log-word-fatal"]
    assert camp["failure_count"] == camp["failed_check_count"] == 0 and camp["failing_case_ids"] == []
    assert job["target_container"]["signals"]["lines"] == {
        "lock-error": {"counted": 1}, "word-fatal": {"counted": 1}, "heap-corruption": {"counted": 2}}
    # The text of the log is nowhere but in the raw evidence.
    raw = base / "results/protocol-fuzzing/raw/target"
    holds = [path for path in base.rglob("*") if path.is_file() and b"SECRET of the target" in path.read_bytes()]
    assert holds == [raw / qpf.marked_name(1)]
    assert {handshake.SIGNALS_NAME, handshake.TIMES_NAME, handshake.STARTS_NAME} <= {path.name for path in raw.iterdir()}


def test_a_word_that_a_campaign_logs_often_is_routine_over_two_jobs(tmp_path, monkeypatch, fake_child, host):
    one = host()
    fake_child.behavior = "clean"
    (tmp_path / "state").mkdir()
    resume = ["--state-dir", str(tmp_path / "state"), "--resume"]
    for number, rules in enumerate((["target-log-word-fatal"], [])):
        one.now.update(state="waiting", start=0)
        one.put()
        _signals(one, "word-fatal", "word-fatal", cases=(3 * number + 1, 3 * number + 3))
        rc, job, _camp, _beats = _job(tmp_path, monkeypatch, one, *resume)
        result = json.loads((tmp_path / f"art-{number}/results/protocol-fuzzing/tool-result.json").read_bytes())
        assert rc == 0 and [f["rule_id"] for f in result["findings"] if "carried_from" not in f] == rules, job["message"]
    assert json.loads((tmp_path / "state/protocol-state.json").read_bytes())["log_words"] == {"word-fatal": 4}


HANGS = {"values": [], "fields": [{"field": "kv.key", "values": [1, 2, 3], "answers": 0, "hangs": 3, "given_up": True, "cases_skipped": 7,
                                   "first_case": 1}]}


@pytest.mark.parametrize("skipped, code", [(3, 0), (0, 1)])
def test_a_job_whose_cases_are_all_skipped_is_a_success(tmp_path, monkeypatch, fake_child, host, skipped, code):
    one = host()
    fake_child.behavior = "clean"
    (tmp_path / "state").mkdir()
    read = qa_protocol._read_summary
    monkeypatch.setattr(qa_protocol, "_read_summary", lambda path: {
        **read(path), "test_case_count": 0, "cases_skipped": skipped, "hangs": HANGS})
    rc, job, camp, beats = _job(tmp_path, monkeypatch, one, "--state-dir", str(tmp_path / "state"))
    assert rc == code and (job.get("error_code") == "ZERO_TEST_CASES") == bool(code)
    if skipped:
        given = [{"field": "kv.key", "value": None, "hangs": 3, "cases_skipped": 7, "first_case": 1}]
        assert camp["given_up"] == given and camp["cases_skipped"] == beats[-1]["cases_skipped"] == 3 and "3 cases skipped" in job["message"]
        assert json.loads((tmp_path / "state/protocol-state.json").read_bytes())["hangs"] == HANGS
        schema = json.loads((ROOT / "schemas/protocol-campaign.schema.json").read_text(encoding="utf-8"))
        assert list(Draft7Validator(schema).iter_errors(camp)) == []


def test_a_job_that_runs_all_values_says_that_none_is_given_up(tmp_path, monkeypatch, fake_child, host):
    one = host()
    one.container["signals"]["off"] = ["hang-skip"]
    one.put()
    fake_child.behavior = "clean"
    (tmp_path / "state").mkdir()
    read = qa_protocol._read_summary
    monkeypatch.setattr(qa_protocol, "_read_summary", lambda path: {**read(path), "hangs": HANGS})
    rc, _job_report, camp, _beats = _job(tmp_path, monkeypatch, one, "--state-dir", str(tmp_path / "state"))
    assert rc == 0 and camp["given_up"] == []
    assert json.loads((tmp_path / "state/protocol-state.json").read_bytes())["hangs"] == HANGS


def test_a_text_before_an_end_that_no_finding_tells_of_is_one_of_its_own(tmp_path, monkeypatch, fake_child, host):
    one = host()
    fake_child.behavior = "clean"
    _signals(one, "assertion-failed", at=115)
    end = {"event": "end", "start": 1, "why": "target_died", "by_itself": True, "ended_at": "1970-01-01T00:02:00Z", "stop_at": "", "start_state": "clean"}
    (one.runner / handshake.STARTS_NAME).write_text(json.dumps(end) + "\n", encoding="utf-8")
    rc, _job_report, _camp, _beats = _job(tmp_path, monkeypatch, one)
    result = json.loads((tmp_path / "art-0/results/protocol-fuzzing/tool-result.json").read_bytes())
    assert rc == 0 and [finding["rule_id"] for finding in result["findings"]] == ["target-log-assertion-failed"]


@pytest.mark.parametrize("name", [handshake.SIGNALS_NAME, handshake.STARTS_NAME])
def test_malformed_signals_end_the_job_with_an_error_that_names_them(tmp_path, monkeypatch, fake_child, host, name):
    one = host()
    fake_child.behavior = "clean"
    _signals(one, "lock-error")
    (one.runner / name).write_text('{"start": "x"}\n', encoding="utf-8")
    rc, job, _camp, _beats = _job(tmp_path, monkeypatch, one)
    assert rc == 1 and job["error_code"] == "TARGET_SIGNALS_INVALID" and one.asked == ["first_start", "session_ended"]


@pytest.mark.parametrize("extra", [["--host", "127.0.0.2"], ["--port", "0"], ["--target-script", "x.py"], ["--allow-non-loopback"]])
def test_options_that_name_another_target_are_refused(tmp_path, monkeypatch, fake_child, host, extra):
    one = host()
    rc, job, _camp, _beats = _job(tmp_path, monkeypatch, one, *extra)
    assert rc == 1 and job["error_code"] == "TARGET_OPTION_CONFLICT" and extra[0] in job["message"] and one.asked == []


def test_without_a_target_container_nothing_is_added(tmp_path, monkeypatch, fake_child):
    (tmp_path / "state").mkdir()
    rc, job, camp, beats = _run(tmp_path, monkeypatch, ["--state-dir", str(tmp_path / "state")])
    assert rc == 0 and fake_child.calls[0]["target_container"] is None
    texts = [json.dumps(item) for item in (job, camp, beats, json.loads((tmp_path / "state/protocol-state.json").read_bytes()))]
    assert not [text for text in texts if "target_container" in text or "target_image" in text or "target_starts" in text
                or "cases_skipped" in text or "given_up" in text or "hangs" in text]
    assert not (tmp_path / "art-0/results/protocol-fuzzing/raw/target").exists()


def test_the_image_holds_the_fuzzers_side_and_not_the_host_command():
    recipe = (ROOT / "images/qa-protocol/Dockerfile").read_text(encoding="utf-8")
    copied = {word.removeprefix("commands/") for line in recipe.splitlines() if line.startswith("COPY ") for word in line.split()[1:-1]}
    assert {"qa_protocol_handshake.py", "qa_protocol_hangs.py", "qa_protocol_memory.py", "qa_protocol_replay.py", "qa_protocol_state.py", "qa_protocol_watch.py"} <= copied and not [name for name in copied if "protocol_target" in name]


def test_the_campaign_needs_no_folder_and_a_replay_no_job(tmp_path, monkeypatch):
    """The fuzzer sees only what is mounted, and SPT knows where the script is."""

    def seen(*words, workspace=None):
        known = argparse.Namespace(command="run", workspace=workspace)
        return qpt.with_campaign(known, list(words)), known.workspace

    here, other = tmp_path / "here", tmp_path / "other"
    for folder in (here / "scripts", other):
        folder.mkdir(parents=True)
        (folder / "campaign.py").write_text("")
    monkeypatch.chdir(here)
    assert seen("--campaign", "scripts/campaign.py", "--port", "9") == (["--campaign", "scripts/campaign.py", "--port", "9"], here)
    assert seen("--port", "9", "--campaign=scripts/campaign.py") == (["--port", "9", "--campaign", "scripts/campaign.py"], here)
    assert seen("--campaign", str(other / "campaign.py")) == seen("--campaign", "../other/campaign.py") == (["--campaign", "campaign.py"], other)
    # What the image has, what is nowhere, and a folder that was given stay as they are.
    for words, workspace in ((["--campaign", "/opt/spt/examples/x.py"], None), (["--campaign", "no.py"], None), (["--campaign"], None), (["--campaign", "scripts/campaign.py"], other)):
        assert seen(*words, workspace=workspace) == (words, workspace)

    sys.path.insert(0, str(ROOT / "scripts"))
    import run_record
    monkeypatch.setattr(run_record, "results", lambda: tmp_path / "results")
    jobs = tmp_path / "results/here"
    # A campaign puts its job where a replay from the same folder looks, wherever its script is.
    assert qpt.new_folder(argparse.Namespace(command="run", workspace=other)) == jobs / "protocol-1"
    for name, findings in (("protocol-2", 1), ("protocol-10", 2), ("protocol-11", 0), ("protocol-2-replay", 5)):
        (jobs / name).mkdir(parents=True)
        (jobs / name / "job-report.json").write_text(json.dumps({"schema": "spt.answer/1", "data_schema": "spt.protocol-fuzzing/1", "status": "ok", "gaps": [], "next": None, "error": None, "data": {
            "job": {"id": "a", "tool": "t", "stage": "s", "state": "finished", "started_at": "", "seconds": 1, "exit_code": 0, "message": ""}, "campaign": {"finding_count": findings}}}))
    (jobs / "protocol-12").mkdir()   # One that was killed.
    assert qpt.newest_job() == jobs / "protocol-10"
    shutil.rmtree(jobs / "protocol-10")
    shutil.rmtree(jobs / "protocol-2")
    with pytest.raises(qa_tools.QAToolError, match="--from-job"):
        qpt.newest_job()
