"""Offline tests for the state checks of qa-protocol (commands/qa_protocol_state.py).

The targets are small servers of this process that keep a value. The cases of the campaign are driven by hand, as in
test_qa_protocol_target.py. Most tests are about what must not be taken for damage.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import re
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

import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_memory as qpm  # noqa: E402
import qa_protocol_record as qpr  # noqa: E402
import qa_protocol_replay as qprp  # noqa: E402
import qa_protocol_state as qps  # noqa: E402
import qa_protocol_watch as qpw  # noqa: E402
import qa_tools  # noqa: E402
from test_qa_protocol_record import records  # noqa: E402
from test_qa_protocol_replay import world  # noqa: E402, F401
from test_qa_protocol_session import HOOK_SCRIPT, FakeSession, _child, fake_boofuzz  # noqa: E402, F401
from test_qa_protocol_target import Client, Clock, Watched, clock, report  # noqa: E402, F401

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX files, locks and signals")

FLAG = {"name": "flag", "setup": [b"SET ready\n"], "ask": [b"GET\n"], "expect": b"ready", "every": 1}


class Target:
    """A server that keeps one value. answer: what it says to GET, when it is not the value."""

    def __init__(self):
        self.kept, self.answer, self.asked, self.at_start, self.down = b"none", None, 0, lambda target: None, False
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def restart(self):
        self.kept, self.answer = b"none", None
        self.at_start(self)

    def accept(self):
        while not self.down:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        with conn, contextlib.suppress(OSError):
            while line := conn.recv(4096):
                if line.startswith(b"SET "):
                    self.kept = line[4:].strip()
                    conn.sendall(b"OK\n")
                elif line.startswith(b"GET"):
                    self.asked += 1
                    said = self.answer(self) if self.answer is not None else self.kept
                    if said is None:
                        return  # it closes the connection without an answer
                    conn.sendall(said + b"\n")

    def close(self):
        self.down = True
        self.sock.close()


class Starts(Client):
    """The host command's side: each start gives an empty server."""

    def __init__(self, target, *, state="clean", **settings):
        super().__init__(**settings)
        self.target, self.clean = target, state

    def state(self):
        said = super().state()
        said["container"]["start_state"] = self.clean
        return said

    def start(self, why, port, *, cancelled=None):
        if cancelled is not None and cancelled():
            return None
        self.target.restart()
        return {**super().start(why, port), "state": self.clean}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    for name, value in (("PAUSES", (0.01, 0.02)), ("CLOCK_SECONDS", 0.02), ("QUIET_SECONDS", 0.05), ("CONTROL_SECONDS", 0.3)):
        monkeypatch.setattr(qps, name, value)
    monkeypatch.setattr(qprp, "ANSWER_SECONDS", 0.3)


@pytest.fixture
def target():
    made = Target()
    yield made
    made.close()


class Checked(Watched):
    """A job whose session has state checks."""

    def __init__(self, base, target, *checks, normal=(), begin=True, seconds=9.0, **more):
        super().__init__(base, "a", Starts(target, **more), watch=False, resume=False)
        self.checks = qps.Checks(qps.checked(list(checks or (FLAG,))), target.port, 0.3, self.store, self.out)
        self.watch = qpw.TargetWatch(self.client, self.tracker, self.session, self.store, target.port, lambda: self.stopping, self.checks)
        self.watch.install()
        if begin:
            self.watch.begin(iter(normal), seconds)

    def facts(self, name="flag"):
        return self.checks.facts[name]


def notes(job):
    path = job.out / qps.ANSWERS_NAME
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


# --------------------------------------------------------------------------------------------------
# Damage.
# --------------------------------------------------------------------------------------------------


def test_a_changed_answer_is_a_finding_with_the_cases_since_the_last_right_one(tmp_path, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 3})
    for _ in range(4):
        job.fuzz()
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))  # case 5. Asked after 3 and after 6
    for _ in range(3):
        job.fuzz()
    assert job.ends() == [("since_check", 4, 6, 1)] and job.client.asked == ["state_changed"] and job.segments() == ["state_changed", None]
    assert target.kept == b"ready" and job.facts()["found"] == 1
    job.watch.finish(False)
    counts, _ = job.end()
    finding, = report(tmp_path, counts)
    assert (finding["rule_id"], finding["severity"], finding["confidence"], finding["fields"]) == ("target-state-changed-flag", "medium", "medium", [])
    assert "likely one of the cases case-0004 to case-0006" in finding["message"] and "SPT replaced it" in finding["message"]
    assert "broken" not in json.dumps(finding) and "broken" not in job.log.getvalue()
    (note,) = notes(job)
    assert (note["result"], bytes.fromhex(note["expected"][0]), bytes.fromhex(note["got"][0])) == ("kept", b"ready\n", b"broken\n")


def test_with_one_case_since_the_last_right_answer_the_field_is_named(tmp_path, target):
    job = Checked(tmp_path, target)
    job.fuzz()
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.fuzz()
    counts, _ = job.end()
    finding, = report(tmp_path, counts)
    assert finding["fields"] == ["kv.key"] and (finding["attribution"]["first_case"], finding["attribution"]["last_case"]) == (2, 2)


def test_no_answer_is_a_finding_of_its_own(tmp_path, target):
    job = Checked(tmp_path, target)
    job.fuzz(during=lambda: setattr(target, "answer", lambda _: None))
    job.fuzz()
    counts, _ = job.end()
    assert [item["rule_id"] for item in report(tmp_path, counts)] == ["target-state-silent-flag"]


def test_the_cases_after_the_last_time_are_asked_for_at_the_end(tmp_path, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 100})
    job.fuzz()
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    assert job.ends() == []
    job.watch.finish(False)
    assert job.ends() == [("since_check", 1, 2, 1)]


def test_a_failed_case_and_a_scheduled_replacement_are_reasons_to_ask(tmp_path, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 100}, reset_seconds=50)
    asked = target.asked
    job.fuzz(fails=["bad reply"])
    job.fuzz()
    assert target.asked == asked + 1
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    Clock.now += 60
    job.fuzz()
    assert job.ends() == [("since_check", 2, 3, 1)] and job.client.asked == ["state_changed"]


def test_a_target_that_is_replaced_for_its_memory_is_asked_first(tmp_path, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 100})
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.watch.memory = types.SimpleNamespace(window=0.25, new_target=lambda start: None, ready=lambda stop: None, age=lambda: 9.0, current=lambda: True)
    job.watch._compare_jump(qpm.Jump(0, 3 << 20, 1.0, 1.1, 1.0, ((1, "kv:[kv.key:1]"),)))
    assert job.ends() == [("since_check", 1, 1, 1), ("by_memory", 1, 1, 1)] and job.client.asked == ["memory_jump"] and target.kept == b"ready"


def test_all_wrong_checks_are_one_finding(tmp_path, target):
    job = Checked(tmp_path, target, FLAG, {**FLAG, "name": "other"})
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.fuzz()
    counts, _ = job.end()
    finding, = report(tmp_path, counts)
    assert finding["attribution"]["also"] == ["other"] and "state checks were wrong too: other" in finding["message"]


def test_a_stopped_session_reports_the_damage_without_a_comparison(tmp_path, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 100})
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.stopping = True
    job.watch.finish(True)
    counts, _ = job.end()
    finding, = report(tmp_path, counts)
    assert finding["confidence"] == "low" and "not compared with a new target" in finding["message"] and "SPT replaced it" not in finding["message"]
    assert job.client.asked == []


def test_a_control_that_was_watched_for_less_time_lowers_the_confidence(tmp_path, target):
    job = Checked(tmp_path, target)
    Clock.now += 500
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.fuzz()
    counts, _ = job.end()
    finding, = report(tmp_path, counts)
    assert finding["confidence"] == "low" and finding["attribution"]["age_seconds"] >= 500


def test_a_known_answer_lets_a_hang_of_the_first_case_be_seen(tmp_path, target):
    job = Checked(tmp_path, target, silence_seconds=30)

    def hang():
        target.answer = lambda _: None

    for _ in range(12):
        job.fuzz(reply=b"", during=hang)
        Clock.now += 5
    job.fuzz(reply=b"")
    assert [end[0] for end in job.ends()] == ["silent"] and job.client.asked == ["not_answering"] and job.facts()["found"] == 0


# --------------------------------------------------------------------------------------------------
# What is no damage.
# --------------------------------------------------------------------------------------------------


def test_a_target_that_leaves_wrong_messages_without_an_answer_does_not_hang(tmp_path, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 1000}, silence_seconds=30)
    for _ in range(40):
        job.fuzz(reply=b"")
        Clock.now += 5
    assert job.ends() == [] and job.client.asked == []


def test_an_answer_that_is_right_when_asked_again_is_only_counted(tmp_path, target):
    job = Checked(tmp_path, target)
    left = [b"busy", None]
    job.fuzz(during=lambda: setattr(target, "answer", lambda server: left.pop() if left else server.kept))
    job.fuzz()
    assert job.ends() == [] and job.facts()["recovered"] == 1 and job.client.asked == []


def test_a_target_that_ended_is_no_damaged_one(tmp_path, target):
    job = Checked(tmp_path, target)

    def dies():
        target.answer = lambda _: None
        job.client.unnoticed = {"start": 1, "exit_code": 134, "oom": False, "by_itself": True}  # the engine says it late

    job.fuzz(during=dies)
    job.fuzz()
    counts, _ = job.end()
    assert [item["rule_id"] for item in report(tmp_path, counts)] == ["target-died-sigabrt"] and job.facts()["found"] == 0


def test_a_target_that_takes_no_connection_is_no_damaged_one(tmp_path, target):
    job = Checked(tmp_path, target)
    job.fuzz()
    job.checks._port = 1  # nothing listens there
    job.fuzz()
    job.fuzz()
    assert job.ends() == [] and job.client.asked == []


def test_an_answer_that_changes_without_any_case_gives_the_check_up(tmp_path, target):
    def ages(server):
        threading.Timer(0.15, lambda: setattr(server, "answer", lambda _: b"expired")).start()

    job = Checked(tmp_path, target)
    target.at_start = ages
    Clock.now += 100
    job.fuzz(during=lambda: setattr(target, "answer", lambda _: b"expired"))
    for _ in range(3):
        job.fuzz()
    assert job.ends() == [] and "without any case changed its answer too" in job.facts()["given_up"]
    assert [note["result"] for note in notes(job)] == ["by_itself"] and job.client.asked == ["state_changed"]


@pytest.mark.parametrize("expect", [b"", b"ready"])
@pytest.mark.parametrize("state, found", [("clean", 0), ("unknown", 1)])
def test_a_new_target_with_the_same_wrong_answer(tmp_path, target, state, found, expect):
    job = Checked(tmp_path, target, {**FLAG, "expect": expect}, state=state)
    target.at_start = lambda server: setattr(server, "answer", lambda _: b"broken")
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.fuzz()
    counts, _ = job.end()
    findings = report(tmp_path, counts)
    assert len(findings) == found == job.facts()["found"] and bool(job.facts()["given_up"]) == (state == "clean" or bool(expect))
    if findings:
        assert findings[0]["confidence"] == "low" and "data that a reset does not touch" in findings[0]["message"]


def test_a_new_target_with_a_third_answer_is_no_comparison(tmp_path, target):
    job = Checked(tmp_path, target)
    target.at_start = lambda server: setattr(server, "answer", lambda _: b"starting")
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.fuzz()
    counts, _ = job.end()
    finding, = report(tmp_path, counts)
    assert finding["attribution"]["untouched"] == "not_compared" and finding["confidence"] == "low"


def test_the_time_that_a_new_target_was_watched_counts_for_its_age(tmp_path, target, monkeypatch):
    """Else its state could run out by itself, and look like damage by a case."""
    job = Checked(tmp_path, target)
    whole = job.checks.untouched

    def slow(*args):
        Clock.now += 60
        return whole(*args)

    monkeypatch.setattr(job.checks, "untouched", slow)
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.fuzz()
    assert job.ends() and job.watch._since <= Clock.now - 60


def test_a_silent_check_is_damage_when_another_check_has_an_answer(tmp_path, target):
    """Also in a campaign whose cases get no answer, and when only the silent one was due."""
    job = Checked(tmp_path, target, {**FLAG, "name": "other", "setup": [], "ask": [b"SET x\n"], "expect": b"OK", "every": 1000},
                  {**FLAG, "setup": [], "expect": b""}, silence_seconds=30)
    job.fuzz(reply=b"", during=lambda: setattr(target, "answer", lambda _: None))
    job.fuzz(reply=b"")
    counts, _ = job.end()
    assert [item["rule_id"] for item in report(tmp_path, counts)] == ["target-state-silent-flag"]


def test_a_target_lives_when_any_check_has_an_answer(tmp_path, target):
    job = Checked(tmp_path, target, {**FLAG, "name": "other", "setup": [], "ask": [b"SET x\n"], "expect": b"OK"}, {**FLAG, "setup": [], "expect": b""})
    target.answer = lambda _: None
    assert job.checks.alive() and not job.checks.alive(without=["other"])


def test_cases_before_a_right_answer_are_not_blamed_for_a_later_hang(tmp_path, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 3})
    for _ in range(7):
        job.fuzz(reply=b"")
    assert [index for index, _, _ in job.watch._silent] == [7] and job.watch._answered_case is None


def test_a_setup_whose_first_answer_is_late_is_still_sent_to_its_end(tmp_path, target):
    check, = qps.checked([{**FLAG, "setup": [b"HELLO\n", b"SET ready\n"]}])
    stored, answer = qps.baseline(check, target.port, 0.1, setup=(b"welcome\n", b"OK\n"), known=(b"ready\n",))
    assert (stored, answer) == ((b"", b"OK\n"), (b"ready\n",))


def test_a_new_target_with_another_start_value_is_no_damage(tmp_path, target):
    """An answer that differs from start to start, such as an ID made at the start."""
    numbers = iter(range(100))
    target.at_start = lambda server: setattr(server, "answer", lambda _, number=next(numbers): b"id %d" % number)
    job = Checked(tmp_path, target, {**FLAG, "expect": b""}, reset_seconds=50)
    for _ in range(4):
        job.fuzz()
        Clock.now += 60
    assert job.ends() == [] and job.client.asked == ["schedule"] * 3 and job.facts()["starts_differ"] == 3


@pytest.mark.parametrize("bad", [1, 3])
def test_a_check_that_new_targets_do_not_answer_waits_for_the_next_one(tmp_path, target, bad):
    job, starts = Checked(tmp_path, target, reset_seconds=50), itertools.count(1)
    target.at_start = lambda server: setattr(server, "answer", (lambda _: None) if next(starts) <= bad else None)
    for _ in range(5):
        job.fuzz()
        Clock.now += 60
    assert job.ends() == [] and job.facts()["bad_starts"] == bad and ("gives no answer" in job.facts()["given_up"]) == (bad == 3)
    assert job.checks.active() == ([] if bad == 3 else ["flag"])


def test_cases_that_all_stay_silent_are_a_hang_also_when_a_check_has_answers(tmp_path, target):
    """A lock that only writers take: the known-good read still works."""
    job = Checked(tmp_path, target, silence_seconds=30)
    job.fuzz()
    for _ in range(13):
        job.fuzz(reply=b"")
        Clock.now += 5
    assert job.ends() == [("silent", 2, 11, 1)] and job.client.asked == ["not_answering"]


@pytest.mark.parametrize("scheduled", [True, False])
def test_a_hang_just_before_the_target_goes_is_not_lost(tmp_path, target, scheduled):
    job = Checked(tmp_path, target, {**FLAG, "every": 100}, silence_seconds=30, reset_seconds=50)
    job.fuzz()
    job.fuzz(reply=b"", during=lambda: setattr(target, "answer", lambda _: None))
    if scheduled:
        Clock.now += 60
        job.fuzz()
    else:
        job.watch.finish(False)
    counts, _ = job.end()
    assert [item["rule_id"] for item in report(tmp_path, counts)] == [qpf.NOT_ANSWERING_RULE]


@pytest.mark.parametrize("scheduled", [True, False])
def test_a_target_that_was_busy_when_it_was_asked_does_not_hang(tmp_path, target, scheduled):
    job = Checked(tmp_path, target, silence_seconds=30, reset_seconds=50)
    job.fuzz()
    job.fuzz(reply=b"", during=lambda: setattr(target, "answer", lambda _: None))
    job.fuzz(reply=b"")
    assert job.watch._mute
    target.answer = None
    if scheduled:
        Clock.now += 60
        job.fuzz()
    else:
        job.watch.finish(False)
    assert job.ends() == [] and job.client.asked == ["schedule"] * scheduled


def test_a_stop_while_a_damaged_target_is_replaced_adds_no_hang(tmp_path, monkeypatch, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 100})
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))

    def stopped(*_args, **_more):
        job.stopping = True

    monkeypatch.setattr(job.client, "start", stopped)
    job.watch.finish(False)
    counts, _ = job.end()
    assert [item["rule_id"] for item in report(tmp_path, counts)] == ["target-state-changed-flag"]


def test_a_right_answer_narrows_what_can_have_ended_the_target(tmp_path, target):
    """The server answers no wrong message, and only the state check shows that it still ran before case 5."""
    job = Checked(tmp_path, target)
    job.fuzz()
    for _ in range(3):
        job.fuzz(reply=b"")
    job.fuzz(reply=b"", during=job.client.dies)
    job.fuzz()
    assert job.ends() == [("in_flight", 5, 5, 1)]


def test_the_time_for_the_checks_is_no_silence(tmp_path, monkeypatch, target):
    job = Checked(tmp_path, target, silence_seconds=100, reset_seconds=1000)
    job.fuzz()
    fresh, ask = job.checks.fresh, job.checks.ask

    def slow(whole):
        def _slow(*args, **more):
            Clock.now += 40
            return whole(*args, **more)
        return _slow

    monkeypatch.setattr(job.checks, "fresh", slow(fresh))
    monkeypatch.setattr(job.checks, "ask", slow(ask))
    job.client.dies()
    for _ in range(14):  # each waits 5 s for its answer
        job.fuzz(reply=b"")
    assert "not_answering" not in job.client.asked


@pytest.mark.parametrize("every", [1, 1000])
@pytest.mark.parametrize("whole", [True, False])
def test_an_answered_case_is_a_suspect_unless_the_checks_went_silent_only_after_it(tmp_path, monkeypatch, target, whole, every):
    job, blamed = Checked(tmp_path, target, {**FLAG, "every": every}, silence_seconds=30), []
    monkeypatch.setattr(qpw.qa_protocol_hangs, "stuck_case", lambda silent, *_: silent[0][0])
    monkeypatch.setattr(job.watch.hangs, "blame", lambda _case, _values, before: blamed.append(before))
    job.fuzz(fails=["bad reply"])  # so it is followed by the check, however seldom that is due
    job.fuzz(reply=b"", during=lambda: setattr(target, "answer", (lambda _: None) if whole else None))
    for _ in range(12):
        job.fuzz(reply=b"")
    assert [before and before[0] for before in blamed] == [None if whole else 1]


def test_connections_of_spt_are_no_cases_but_show_that_none_is_closed(tmp_path, monkeypatch, target):
    job = Checked(tmp_path, target)
    blamed = []
    monkeypatch.setattr(job.watch.hangs, "blame", lambda case, *_: blamed.append(case))
    monkeypatch.setattr(job.watch, "_client_port", lambda: 7)
    monkeypatch.setattr(qps, "OWN_PORTS", {7, 101, 102, 103})
    job.watch._sending = True
    job.watch.sent()  # this case got the port of an old request
    assert qps.OWN_PORTS == {101, 102, 103}
    job.watch._silent = [(1, "a", 7), (2, "a", 8)]
    for still_open, mute in (([7, 8, 101, 102, 103], True), ([7, 101, 102], True), ([*range(201, 206), 101], True), ([7, 8, 101, 102, 103], False)):
        job.watch._mute = mute
        monkeypatch.setattr(qpw.qa_protocol_hangs, "open_connections", lambda *_args, ports=still_open: ports)
        job.watch._blame()
    # Too few in the second. In the third the target closed no connection of earlier cases either. In the last the checks have
    # answers, so their open connections are no sign of a hang.
    assert blamed == [1]
    # With one check, one connection from before the last answer can be closed late, by a target that closed another one (50).
    # A port that was given again is a new one.
    monkeypatch.setattr(qpw.qa_protocol_hangs, "open_connections", lambda *_args: [7, 8, 99, 100, 101, 102, 103])
    job.watch._mute = True
    for old, count in (({50, 100, 101, 102}, 2), ({100}, 2), ({50, 99, 100}, 2)):
        job.watch._old_ports = old
        job.watch._blame()
        assert len(blamed) == count
    job.watch._proved_alive()
    assert job.watch._old_ports == {50, 99, 100, 101, 102, 103} and not qps.OWN_PORTS


def test_the_ports_of_an_earlier_target_are_forgotten(tmp_path, target):
    job = Checked(tmp_path, target)
    job.fuzz()
    job.watch._old_ports.add(-1)
    job.client.dies()
    job.fuzz()
    assert job.watch._old_ports and -1 not in job.watch._old_ports | qps.OWN_PORTS


def test_a_cleared_case_is_no_suspect_also_when_the_engine_does_not_answer(tmp_path, monkeypatch, target):
    job, blamed = Checked(tmp_path, target, silence_seconds=30), []
    monkeypatch.setattr(qpw.qa_protocol_hangs, "stuck_case", lambda silent, *_: silent[0][0])
    monkeypatch.setattr(job.watch.hangs, "blame", lambda _case, _values, before: blamed.append(before))

    def gone(_cancelled):
        if job.watch._silent_cases >= qpw.SILENT_CASES:
            raise qa_tools.QAToolError("TARGET_RUNNER_GONE", "gone")

    monkeypatch.setattr(job.client, "check_end", gone)
    job.fuzz()
    with pytest.raises(qa_tools.QAToolError):
        for _ in range(14):
            job.fuzz(reply=b"", during=lambda: setattr(target, "answer", lambda _: None))
    assert blamed == [None]


def test_an_end_that_a_later_check_of_the_round_showed_keeps_its_cases(tmp_path, monkeypatch, target):
    job = Checked(tmp_path, target, FLAG, {**FLAG, "name": "other"})
    for _ in range(3):
        job.fuzz()
    job.fuzz(reply=b"")

    def ask(*_args, **_more):
        job.client.dies()
        return True, {"other": (qps.NOT_REACHED, None)}

    monkeypatch.setattr(job.checks, "ask", ask)
    job.fuzz()
    assert [end[:3] for end in job.ends()] == [("silent", 4, 4)]


def test_the_time_of_the_last_answer_stays_the_real_one(tmp_path, monkeypatch, target):
    job = Checked(tmp_path, target, silence_seconds=100)
    job.fuzz()
    last, ask = job.watch._last_byte, job.checks.ask

    def slow(*args, **more):
        Clock.now += 40
        return ask(*args, **more)

    monkeypatch.setattr(job.checks, "ask", slow)
    for _ in range(3):
        job.fuzz(reply=b"")
    assert job.watch._last_byte == last and job.watch._asking == 120


@pytest.mark.parametrize("stopped", [True, False])
@pytest.mark.parametrize("damaged_later", [True, False])
def test_a_stop_leaves_no_time_to_call_a_busy_target_hung(tmp_path, target, stopped, damaged_later):
    job = Checked(tmp_path, target, silence_seconds=30)
    job.fuzz()
    job.fuzz(reply=b"", during=lambda: setattr(target, "answer", lambda _: None))
    job.fuzz(reply=b"")
    assert job.watch._mute
    if damaged_later:
        target.answer, target.kept = None, b"broken"
    job.stopping = True
    job.watch.finish(stopped)
    counts, _ = job.end()
    assert [item["rule_id"] for item in report(tmp_path, counts)] == ["target-state-changed-flag"] * (stopped and damaged_later)


def test_damage_is_counted_once_when_a_stop_comes_before_the_new_target(tmp_path, monkeypatch, target):
    job = Checked(tmp_path, target)
    job.fuzz()
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))

    def stopped(*_args, **_more):
        job.stopping = True

    monkeypatch.setattr(job.client, "start", stopped)
    job.fuzz()  # the case still runs, and has an answer
    job.watch.finish(True)
    assert job.ends() == [("since_check", 2, 2, 1)]


@pytest.mark.parametrize("error", [KeyboardInterrupt, None])
def test_a_stop_while_a_suspect_is_looked_at_keeps_the_hang_and_the_suspect(tmp_path, monkeypatch, target, error):
    job, blamed = Checked(tmp_path, target, {**FLAG, "every": 1000}, silence_seconds=30), []
    monkeypatch.setattr(qpw.qa_protocol_hangs, "stuck_case", lambda silent, *_: silent[0][0])
    monkeypatch.setattr(job.watch.hangs, "blame", lambda _case, _values, before: blamed.append(before[0]))

    def stopped(*_args, **_more):
        job.stopping = True
        if error is not None:
            raise error
        return False

    monkeypatch.setattr(job.checks, "alive", stopped)
    job.fuzz(fails=["bad reply"])
    with contextlib.suppress(KeyboardInterrupt):
        while not job.stopping:
            job.fuzz(reply=b"")
    assert [end[0] for end in job.ends()] == ["silent"] and blamed == [1]


def test_a_stop_while_the_target_is_asked_for_a_sign_of_life_is_no_hang(tmp_path, monkeypatch, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 1000}, silence_seconds=30)
    whole = job.checks.alive

    def stopped(*args, **more):
        job.stopping = True
        return whole(*args, **more)

    monkeypatch.setattr(job.checks, "alive", stopped)
    for _ in range(12):
        job.fuzz(reply=b"")
        if job.stopping:
            break
    assert job.stopping and job.ends() == []


@pytest.mark.parametrize("last, result", [((qps.NOT_REACHED, None, 3), "not_compared"), ((qps.NO_ANSWER, (b"",), 1), "not_compared"),
                                          ((qps.NO_ANSWER, (b"",), 3), "by_itself"), ((qps.SAME, (b"ready\n",), 1), "kept")])
def test_a_new_target_that_ends_or_was_not_asked_often_enough_proves_nothing(tmp_path, monkeypatch, target, last, result):
    checks = qps.Checks(qps.checked([FLAG]), target.port, 0.3, None, tmp_path)
    checks.known["flag"] = (b"ready\n",)
    monkeypatch.setattr(qps, "differs", lambda *_args, **_more: last)
    assert checks.untouched("flag", qps.CHANGED, (b"broken\n",), 0.1, lambda: False, None)[0] == result


def test_several_wrong_checks_share_one_wait(tmp_path, target):
    names = [f"c{number}" for number in range(8)]
    checks = qps.Checks(qps.checked([{**FLAG, "name": name} for name in names]), target.port, 0.3, None, tmp_path)
    checks.first(iter(()))
    checks.fresh()
    began = time.monotonic()
    assert {checks.untouched(name, qps.CHANGED, (b"broken\n",), 100, lambda: False, None)[0] for name in names} == {"kept"}
    assert time.monotonic() - began < 8 * qps.CONTROL_SECONDS / 2


def test_a_message_that_is_known_to_have_no_answer_is_kept_apart_from_the_next(tmp_path):
    """This server takes what comes in one piece for one message."""
    server, seen = socket.create_server(("127.0.0.1", 0)), []

    def serve():
        for _ in range(2):
            conn, _ = server.accept()
            with conn:
                while data := conn.recv(100):
                    seen.append(data)
                    if data == b"GET\n":
                        conn.sendall(b"ready\n")

    threading.Thread(target=serve, daemon=True).start()
    check, = qps.checked([{"name": "a", "ask": [b"HELLO\n", b"GET\n"]}])
    known = qps.exchange(check, check.ask, server.getsockname()[1], 0.3)
    assert known == (b"", b"ready\n") == qps.exchange(check, check.ask, server.getsockname()[1], 0.3, known) and seen == [b"HELLO\n", b"GET\n"] * 2
    server.close()


def test_the_last_time_ends_in_time_also_when_no_connection_is_taken(tmp_path, monkeypatch, target):
    waits = []

    def full(_transport, _host, _port, seconds, **_more):
        waits.append(seconds)
        time.sleep(seconds)
        raise TimeoutError

    checks = qps.Checks(qps.checked([FLAG]), target.port, 5.0, None, tmp_path)
    checks.known["flag"] = (b"ready\n",)
    monkeypatch.setattr(qps.Transport, "connect", full)
    monkeypatch.setattr(qps, "LAST_SECONDS", 0.3)
    began = time.monotonic()
    assert checks.ask(["flag"], lambda: True, last=True) == (False, {}) and time.monotonic() - began < 0.6 and len(waits) == 1


# --------------------------------------------------------------------------------------------------
# Checks that cannot be used.
# --------------------------------------------------------------------------------------------------


def _counter(target):
    numbers = iter(range(1000))
    return lambda _: b"ready since %d" % next(numbers)


def test_a_counter_in_the_answer_is_refused_until_it_is_ignored(tmp_path, target):
    target.answer = _counter(target)
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    with pytest.raises(qa_tools.QAToolError, match="does not give the same answer twice.*in ignore") as refused:
        Checked(tmp_path / "one", target)
    assert refused.value.code == "STATE_CHECK_UNUSABLE"
    job = Checked(tmp_path / "two", target, {**FLAG, "ignore": [rb"since \d+"]})
    job.fuzz()
    job.fuzz()
    assert job.ends() == [] and job.facts()["asked"] == 1


def test_an_answer_without_what_is_expected_is_refused(tmp_path, target):
    with pytest.raises(qa_tools.QAToolError, match="does not have what expect says"):
        Checked(tmp_path, target, {**FLAG, "setup": []})


def test_a_message_of_the_campaign_that_changes_the_answer_is_refused(tmp_path, target):
    with pytest.raises(qa_tools.QAToolError, match="own message login->store changes the answer"):
        Checked(tmp_path, target, normal=[("login", lambda: None), ("login->store", lambda: setattr(target, "kept", b"other"))])


def test_a_message_of_the_campaign_that_ends_the_target_is_told_as_that(tmp_path, target):
    def dies():
        target.answer = lambda _: None
        job.client.unnoticed = {"start": 1, "exit_code": 139, "oom": False, "by_itself": True}

    job = Checked(tmp_path, target, begin=False)
    with pytest.raises(qa_tools.QAToolError, match="SIGSEGV, before the first case.*own message login") as ended:
        job.watch.begin(iter([("login", dies)]), 9.0)
    assert ended.value.code == "TARGET_ENDED_EARLY"


def test_the_messages_before_the_first_case_have_a_limit_and_the_rest_is_counted(tmp_path, target):
    tried = []

    def send():
        tried.append(1)
        threading.Event().wait(0.1)

    job = Checked(tmp_path, target, normal=[(str(number), send) for number in range(50)], seconds=0.3)
    assert 1 <= len(tried) <= 4 and job.checks.messages_untried == 50 - len(tried)


def test_endlessly_many_messages_end_soon(tmp_path, monkeypatch, target):
    monkeypatch.setattr(qps, "MAX_NORMAL", 5)
    job = Checked(tmp_path, target, normal=((str(number), lambda: None) for number in itertools.count()))
    assert job.checks.messages_untried == qps.MAX_UNTRIED


def test_a_stopped_session_does_not_wait_for_the_other_checks(tmp_path, monkeypatch, target):
    job = Checked(tmp_path, target, {**FLAG, "every": 100}, {**FLAG, "name": "other", "every": 100})
    monkeypatch.setattr(job.checks, "alive", lambda *_args, **_more: pytest.fail("there is no time for this"))
    monkeypatch.setattr(job.checks, "ask", lambda *_args, **_more: (False, {"flag": (qps.NO_ANSWER, (b"",))}))
    job.fuzz(reply=b"", during=lambda: setattr(target, "answer", lambda _: None))
    job.stopping = True
    job.watch.finish(True)
    assert job.ends() == []


@pytest.mark.parametrize("raw, words", [
    ({}, "must be a list"), ([1], "must be a dict with a name"), ([{**FLAG, "name": "Bad Name"}], "with a name"),
    ([{**FLAG, "name": "x" * 41}], "with a name"), ([{**FLAG, "ask": []}], "ask must be a list of 1"), ([{**FLAG, "ask": b"GET"}], "ask must be"),
    ([{**FLAG, "ask": ["GET"]}], "ask must be"), ([{**FLAG, "setup": [b""]}], "setup must be"), ([{**FLAG, "expect": "ready"}], "expect must be"),
    ([{**FLAG, "ignore": [b"("]}], "bad regular expression"), ([{**FLAG, "ignore": b"x"}], "ignore must be"), ([{**FLAG, "every": -1}], "every must be"),
    ([{**FLAG, "every": True}], "every must be"), ([{**FLAG, "evry": 1}], "unknown keys"), ([FLAG, FLAG], "same name"), ([FLAG] * 21, "at most 20"),
])
def test_malformed_checks_are_refused(raw, words):
    with pytest.raises(ValueError, match=re.escape(words)):
        qps.checked(raw)


def test_checks_are_read_back_as_they_were(tmp_path):
    checks = qps.checked([{**FLAG, "ignore": [rb"\d+"]}, {"name": "b", "ask": [b"\x00\xff"]}])
    path = tmp_path / qps.CHECKS_NAME
    qps.write_checks(path, checks, 5.0)
    assert qps.read_checks(path) == (checks, 5.0) and qps.checked(None) == []


@pytest.mark.parametrize("text", [
    "{", "3", "[]", '{"checks":[]}', '{"answer_seconds":-1,"checks":[]}', '{"answer_seconds":1e999,"checks":[]}', '{"answer_seconds":2,"checks":[{"name":"a"}]}',
    '{"answer_seconds":2,"checks":[{"name":"a","every":0,"expect":"zz","setup":[],"ask":["00"],"ignore":[]}]}', "[" * 100_000])
def test_a_damaged_file_of_checks_is_refused(tmp_path, text):
    path = tmp_path / qps.CHECKS_NAME
    path.write_text(text)
    with pytest.raises(ValueError):
        qps.read_checks(path)


# --------------------------------------------------------------------------------------------------
# When to ask, and what is recorded.
# --------------------------------------------------------------------------------------------------


def test_without_every_the_time_decides_and_fifty_cases_are_the_most(tmp_path, monkeypatch, target):
    checks = qps.Checks(qps.checked([{**FLAG, "every": 0}]), target.port, 0.3, None, tmp_path)
    checks.sent((1, "a"))
    assert checks.due() == ["flag"]
    checks._spent = 1e9
    assert checks.due() == [] and checks.due(True) == ["flag"]
    for index in range(2, 51):
        checks.sent((index, "a"))
    assert checks.due() == ["flag"] and checks.since("flag") == (1, "a")


def test_a_check_that_keeps_finding_damage_is_asked_less_often(tmp_path, target):
    checks = qps.Checks(qps.checked([FLAG]), target.port, 0.3, None, tmp_path)
    needed = []
    for _ in range(6):
        checks._cases["flag"], cases = 0, 0
        while not checks.due():
            checks.sent((1, "a"))
            cases += 1
        needed.append(cases)
        checks.found("flag")
    assert needed == [1, 1, 1, 2, 4, 8]


def test_the_requests_are_recorded_as_probes_and_are_no_case(tmp_path, target):
    job = Checked(tmp_path, target)
    Clock.now += 1
    job.fuzz(during=lambda: setattr(target, "kept", b"broken"))
    job.fuzz()
    counts, _ = job.end()
    probes = [frame for frame in records(tmp_path) if frame.kind == qpr.SEND and frame.traffic == qpr.PROBE]
    # Before the first case: SET, GET, GET. After case 1 three times GET. The new target: SET, GET, and GET after its wait.
    assert [frame.body() for frame in probes] == [b"SET ready\n"] + [b"GET\n"] * 5 + [b"SET ready\n"] + [b"GET\n"] * 2
    assert counts["test_case_count"] == 2 and [frame.case for frame in probes[:3]] == [0, 0, 0]


def test_a_new_target_whose_requests_come_from_a_tape_keeps_the_order_of_connections():
    class Store:
        traffic, said = qpr.FUZZ, []

        def opened(self, *args):
            self.said.append(("opened", self.traffic, args))
            return 7

        def sent(self, *args):
            self.said.append(("sent", self.traffic, args))

    tape, store = qps.Tape(), Store()
    conn = tape.opened("TCP")
    tape.sent(conn, b"x")
    tape.play(store)
    assert store.said == [("opened", qpr.PROBE, ("TCP",)), ("sent", qpr.PROBE, (7, b"x"))] and store.traffic == qpr.FUZZ


def test_the_facts_match_the_schema_and_a_person_can_read_them():
    schema = json.loads((ROOT / "schemas/protocol-campaign.schema.json").read_text(encoding="utf-8"))["properties"]["state_checks"]
    item = {"asked": 3, "found": 1, "recovered": 0, "starts_differ": 2, "bad_starts": 1, "given_up": ""}
    facts = {"active": True, "messages_untried": 4, "checks": {"flag": item, "old": {**item, "given_up": "it ages", "starts_differ": 0, "bad_starts": 0}}}
    assert list(Draft7Validator(schema).iter_errors(facts)) == [] and qps.checked_facts(facts) == facts and qps.checked_facts(None) is None
    assert qps.notes(facts) == [
        "state check flag: asked 3 times, found damage 1 times", "state check old: given up after 3 times, because it ages",
        "state check flag: 2 new targets gave another answer than the one before them. Data that a reset does not touch can be damaged",
        "state check flag: 1 new targets gave no usable answer to it, and it was not asked of them",
        "state checks: 4 of the campaign's own messages were not tried before the first case. If one of them changes an answer, a "
        "finding of a state check can be wrong"]
    assert "need a target in its own container" in qps.notes({"active": False, "messages_untried": 0, "checks": {}})[0] and qps.notes(None) == []
    for damaged in ({**facts, "active": 1}, {**facts, "messages_untried": -1}, {**facts, "checks": {"flag": {**item, "asked": -1}}},
                    {**facts, "checks": {"<b>": item}}, []):
        with pytest.raises(ValueError):
            qps.checked_facts(damaged)


@pytest.mark.parametrize("damage", [{"untouched": "maybe"}, {"also": ["<b>"]}, {"age_seconds": None}, {"basis": "later"}, {"rule_id": "target-exited"}])
def test_a_malformed_damage_is_refused(damage):
    end = {"rule_id": "target-state-changed-flag", "exit_code": None, "basis": "since_check", "first_case": 1, "last_case": 2, "last_name": "a",
           "cases_since_start": 2, "clean_start": "clean", "start": 1, "answered": True, "untouched": "kept", "untouched_seconds": 1.0,
           "age_seconds": 1.0, "also": []}
    assert qpf.checked_end(end) == end
    with pytest.raises(ValueError):
        qpf.checked_end({**end, **damage})


# --------------------------------------------------------------------------------------------------
# Replays. These servers answer "OK" to all but what act says.
# --------------------------------------------------------------------------------------------------

READY, SPOILT = b"ready\r\n", b"none\r\n"


def keeper(spoils, needs=(), silent=False):
    """A server that loses its value at a word, when it got the others before."""
    def _act(server, line):
        got = server.lines
        if line == "GET":
            spoilt = spoils in got and all(word in got[:got.index(spoils)] for word in needs)
            return (b"" if silent else SPOILT) if spoilt or "AGED" in got or "SET ready" not in got else READY
        return None
    return _act


def damaged(world, *messages, first, last, rule="target-state-changed-flag", checks=(FLAG,), seconds=0.3):  # noqa: F811
    world.job.part(*((message, b"OK\r\n") for message in messages)).finding(rule, last, first=first, basis="since_check")
    folder = world.job.path / "results/protocol-fuzzing/raw/boofuzz-results"
    folder.mkdir()
    qps.write_checks(folder / qps.CHECKS_NAME, qps.checked(list(checks)), seconds)


def valid(said):
    schema = json.loads((ROOT / "schemas/protocol-replay.schema.json").read_text(encoding="utf-8"))["properties"]["results"]["items"]
    assert list(Draft7Validator(schema).iter_errors(said)) == []


@pytest.mark.parametrize("silent", [False, True])
def test_a_replay_brings_the_damage_back_and_names_its_case(world, silent):  # noqa: F811
    damaged(world, b"A\n", b"B\n", b"SPOIL\n", b"C\n", first=2, last=4, rule=f"target-state-{'silent' if silent else 'changed'}-flag")
    (said,) = world.replay(keeper("SPOIL", silent=silent), attempts=2)
    valid(said)
    assert (said["verdict"], said["needs"], said["reproduced"]) == ("reproduced", "case", 2) and said["damaged_by"] == {"index": 3, "name": "m"}
    # Two attempts, a target without the traffic, and one that is asked after each case.
    assert world.client.starts == 4 and world.server.starts[2] == ["SET ready", "GET", "GET"]
    assert "after case 3 m" in qprp.confirmed(world.job.findings[0], said, "job")["message"]


def test_a_replay_sends_all_that_led_to_the_damage_when_the_cases_alone_do_not_do_it(world):  # noqa: F811
    damaged(world, b"ARM\n", b"B\n", b"SPOIL\n", first=3, last=3)
    (said,) = world.replay(keeper("SPOIL", ["ARM"]), attempts=1)
    assert (said["verdict"], said["needs"], said["damaged_by"]) == ("reproduced", "sequence", {"index": 3, "name": "m"})


@pytest.mark.parametrize("probes", [True, False])
def test_late_damage_is_the_work_of_the_last_case_and_not_of_a_request_of_spt(world, probes):  # noqa: F811
    damaged(world, b"A\n", b"SPOIL\n", first=1, last=2)
    job = world.job
    if probes:  # SPT's requests between two cases have no case number
        first = job.seq + 1
        job.conn += 1
        data = job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}')
        data += job.frame(qpr.SEND, b"GET\n", traffic=qpr.PROBE, transferred=4, requested=4)
        data += job.frame(qpr.RECV, SPOILT, traffic=qpr.PROBE, transferred=len(SPOILT), requested=100)
        data += job.frame(qpr.CLOSE, b"{}")
        job.add(data, first, 2, 2)
        job.findings[0]["evidence"]["records"] = [job.ranges[2][0], job.seq]
    act = keeper("LATE")

    def late(server, line):
        if line == "SPOIL":
            threading.Timer(0.3, server.lines.append, ["LATE"]).start()
        return act(server, line)

    (said,) = world.replay(late, attempts=1, settle_seconds=0.6)
    assert said["verdict"] == "reproduced" and said["damaged_by"] == {"index": 2, "name": "m"}


def test_a_replay_against_a_sound_target_does_not_bring_it_back(world):  # noqa: F811
    damaged(world, b"SPOIL\n", first=1, last=1)
    (said,) = world.replay(keeper("never"), attempts=1)
    valid(said)
    assert said["verdict"] == "not_reproduced" and "damaged_by" not in said


def test_a_target_that_changes_the_answer_by_itself_is_no_reproduction(world):  # noqa: F811
    damaged(world, b"SPOIL\n", first=1, last=1)

    def ages(client):
        client.server.at_start = lambda server: threading.Timer(0.5, server.lines.append, ["AGED"]).start()

    (said,) = world.replay(keeper("SPOIL"), attempts=1, setup=ages, settle_seconds=0.8)
    assert said["verdict"] == "not_replayable" and "does not keep its answer" in said["reason"]


def test_a_target_that_ends_or_gives_the_other_wrong_answer_is_a_change(world):  # noqa: F811
    damaged(world, b"SPOIL\n", first=1, last=1)
    assert world.replay(keeper("SPOIL", silent=True), attempts=1)[0]["verdict"] == "changed"
    act = keeper("never")
    assert world.replay(lambda server, line: server.die() if line == "SPOIL" else act(server, line), attempts=1)[0]["verdict"] == "changed"


@pytest.mark.parametrize("checks", [(), ({**FLAG, "name": "other"},)])
def test_a_finding_whose_check_is_not_kept_is_not_replayable(world, checks):  # noqa: F811
    damaged(world, b"SPOIL\n", first=1, last=1, checks=checks)
    (said,) = world.replay(keeper("SPOIL"))
    assert said["verdict"] == "not_replayable" and "did not keep the state check" in said["reason"] and not world.client.starts


def test_a_target_that_does_not_answer_the_check_when_it_is_new_is_not_replayable(world):  # noqa: F811
    damaged(world, b"SPOIL\n", first=1, last=1)
    (said,) = world.replay(lambda server, line: b"" if line == "GET" else None)
    assert said["verdict"] == "not_replayable" and "cannot be asked" in said["reason"]


def test_a_slow_target_gets_as_long_as_in_the_campaign(world):  # noqa: F811
    damaged(world, b"SPOIL\n", first=1, last=1, seconds=3.0)
    act = keeper("SPOIL")

    def slow(server, line):
        threading.Event().wait(0.6)
        return act(server, line)

    assert world.replay(slow, attempts=1)[0]["verdict"] == "reproduced"


@pytest.mark.parametrize("error", [qprp.NotReplayableError("busy"), OSError("gone"), qa_tools.QAToolError("TARGET_START_FAILED", "no start")])
def test_an_error_while_the_case_is_looked_for_keeps_the_verdict(world, monkeypatch, error):  # noqa: F811
    damaged(world, b"SPOIL\n", first=1, last=1)

    def fails(*_args):
        raise error

    monkeypatch.setattr(qprp.Replay, "_first_wrong_answer", fails)
    (said,) = world.replay(keeper("SPOIL"), attempts=1)
    valid(said)
    assert (said["verdict"], said["damaged_by"], said["reason"]) == ("reproduced", None, "")


def test_requests_of_spt_within_a_case_are_no_part_of_it(world):  # noqa: F811
    """A target that was replaced while a case was open got the setup and the question then."""
    job = world.job.part((b"PING\n", b"OK\r\n"))
    first, begin = job.seq + 1, job.seq + 1
    job.conn += 1
    data = job.frame(qpr.CASE_BEGIN, b'{"name":"m"}', case=2)
    for kind, body, traffic in ((qpr.OPEN, b'{"connection":"TCPSocketConnection"}', 0), (qpr.SEND, b"GET\n", qpr.PROBE),
                                (qpr.RECV, b"at 10:00\r\n", qpr.PROBE), (qpr.CLOSE, b"{}", 0)):
        data += job.frame(kind, body, case=2, traffic=traffic, transferred=len(body), requested=len(body))
    job.conn += 1
    data += job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=2)
    data += job.frame(qpr.SEND, b"MUTE\n", case=2, traffic=qpr.FUZZ, transferred=5, requested=5)
    data += job.frame(qpr.RECV, b"", case=2, traffic=qpr.FUZZ, requested=100, elapsed_us=50_000)
    data += job.frame(qpr.CLOSE, b"{}", case=2)
    job.ranges[2] = [begin, job.seq]
    job.add(data, first, 2, 2).finding("check-no-reply", 2)
    (said,) = world.replay(lambda server, line: {"MUTE": b"", "GET": b"at 11:00\r\n"}.get(line), attempts=1)
    # The answer to GET differs and does not count. The silence was compared with a target that still answers.
    assert said["verdict"] == "reproduced" and world.client.starts == 2


# --------------------------------------------------------------------------------------------------
# The session.
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("more, code", [
    ("STATE_CHECKS = [{'name': 'a'}]", "CAMPAIGN_OPTION_INVALID"),
    ("STATE_CHECKS = [{'name': 'a', 'ask': [b'x']}]\nSESSION_OPTIONS = {'reuse_target_connection': True}", "CAMPAIGN_OPTION_INVALID"),
])
def test_a_session_refuses_checks_that_it_cannot_use(tmp_path, fake_boofuzz, more, code):  # noqa: F811
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT + more)
    assert rc == 1 and summary["error_code"] == code


def test_a_session_without_a_target_container_says_that_it_did_not_ask(tmp_path, fake_boofuzz):  # noqa: F811
    FakeSession.plan = ["ok"]
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT + "STATE_CHECKS = [{'name': 'a', 'ask': [b'x']}]")
    assert rc == 0 and summary["state_checks"] == {"active": False, "messages_untried": 0, "checks": {}}
