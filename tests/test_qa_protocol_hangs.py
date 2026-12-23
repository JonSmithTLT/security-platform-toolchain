"""Offline tests for values that hang the target: who is blamed, and what a campaign goes on without."""

from __future__ import annotations

import itertools
import json
import socket
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_hangs as qph  # noqa: E402
import qa_protocol_record as qpr  # noqa: E402
import qa_protocol_watch as qpw  # noqa: E402
from test_qa_protocol_target import Client, Clock, Watched, clock  # noqa: E402, F401

OUTER, INNER = "kv.verb", "kv.arg"


class Server(Client):
    """A target that gets stuck. hangs(values, number of the request) is "" or "hang" or "answer" (and then hang)."""

    def __init__(self, hangs, *, closes=False, keeps=0, **settings):
        super().__init__(silence_seconds=30, **settings)
        self.hangs, self.closes, self.keeps = hangs, closes, keeps
        self.requests, self.stuck, self.open = 0, False, []

    def start(self, why, port):
        self.stuck, self.open = False, []
        return super().start(why, port)

    def request(self, port, values):
        """(whether the case is answered). A stuck target leaves each connection open."""
        self.requests += 1
        said = "" if self.stuck else self.hangs(values, self.requests)
        answered = not self.stuck and said in ("", "answer")
        self.stuck = self.stuck or bool(said)
        if self.stuck and not answered and not self.closes:
            self.open.append(port)
        return answered


class Campaign(Watched):
    """Drives the watch over all cases of a message with two fields, as boofuzz orders them."""

    def __init__(self, base, name, server, monkeypatch, *, outer=4, inner=40, **more):
        super().__init__(base, name, server, **more)
        self.server, self.ran = server, []
        depth_one = [*({OUTER: number} for number in range(1, outer + 1)), *({INNER: number} for number in range(1, inner + 1))]
        both = ({OUTER: one, INNER: two} for one, two in itertools.product(range(1, outer + 1), range(1, inner + 1)))
        self.all = [*depth_one, *both]
        monkeypatch.setattr(qpw, "listens", lambda port: True)
        monkeypatch.setattr(qpw.qa_protocol_hangs, "open_connections", lambda port, proc: server.open + [1] * server.keeps)

    def go(self, last=None):
        while self.index <= (last or len(self.all)):
            values = self.all[self.index - 1]
            port = 20_000 + self.index
            self.wire._sock = types.SimpleNamespace(getsockname=lambda port=port: ("127.0.0.1", port), type=None)

            def during(values=values, port=port):
                self.ran.append(values)
                if self.server.request(port, values):
                    self.wire.reply = b"OK\r\n"
                else:
                    Clock.now += 2

            self.fuzz(b"", during=during, values=values)
        return self

    @property
    def given(self):
        return {(item["field"], item["value"]) for item in qph.given_up(self.watch.hangs.export())}


def when(**bad):
    return lambda values, _count: "hang" if any(values.get(f"kv.{name}") == number for name, number in bad.items()) else ""


def test_two_values_that_hang_the_target_are_given_up_and_nothing_else(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(when(verb=2, arg=5)), monkeypatch).go()
    assert job.given == {(OUTER, 2), (INNER, 5)} and len(job.client.asked) == 4
    left_out = [values for values in job.all if values not in job.ran]
    assert left_out and all(values.get(OUTER) == 2 or values.get(INNER) == 5 for values in left_out)
    assert job.watch.cases_skipped == len(left_out) == sum(item["cases_skipped"] for item in qph.given_up(job.watch.hangs.export()))
    # The case numbers stay exact, and the skipped cases are done.
    counts, state = job.end()[0], job.state.doc
    assert counts["test_case_count"] == len(job.ran) and state["last_case_index"] == len(job.all) and state["case_numbers"] == "exact"


@pytest.mark.parametrize("bad", [{OUTER: 2}, {INNER: 5}])
def test_a_server_that_answers_and_hangs_then_is_understood(tmp_path, monkeypatch, bad):
    (field, number), = bad.items()
    job = Campaign(tmp_path, "a", Server(lambda values, _n: "answer" if values.get(field) == number else ""), monkeypatch).go()
    assert (field, number) in job.given and len(job.client.asked) <= 4
    # The case after it is where it got stuck, so that one's value can go too. The report names it.
    assert len(job.given) <= 2


def test_a_field_with_only_bad_values_is_given_up(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(lambda values, _n: "hang" if INNER in values else ""), monkeypatch, inner=200).go()
    assert (INNER, None) in job.given and len(job.client.asked) <= qph.FIELD_VALUES and all(field == INNER for field, _ in job.given)


@pytest.mark.parametrize("bad, lost", [
    ((5, 6), 1), ((5, 7), 0), ((5, 20), 0), ((5, 21), 0), ((5, 20, 21), 0), ((1, 16, 31), 0), ((5, 20, 35, 50), 0), (range(5, 31), 1), (range(5, 45), 1)])
def test_values_that_are_neighbours_or_a_silence_apart_take_no_good_ones_with_them(tmp_path, monkeypatch, bad, lost):
    job = Campaign(tmp_path, "a", Server(lambda values, _n: "hang" if values.get(INNER) in bad else ""), monkeypatch, outer=12, inner=100).go()
    # The value just before two bad ones looks like one that is answered and hangs the target then.
    assert len([value for field, value in job.given if field != INNER or value not in bad]) <= lost
    assert (INNER, None) not in job.given and len(job.client.asked) <= 2 * len(bad)
    good = [values for values in job.all if values.get(INNER) not in (*bad, 4)]
    assert [values for values in good if values not in job.ran and values != {INNER: values.get(INNER)}] == []


@pytest.mark.parametrize("apart", [8, 10, 15, 16, 20])
def test_bad_values_at_equal_distances_do_not_look_like_a_field_with_only_bad_ones(tmp_path, monkeypatch, apart):
    bad = range(4, 257, apart)
    job = Campaign(tmp_path, "a", Server(lambda values, _n: "hang" if values.get(INNER) in bad else ""), monkeypatch, inner=256).go()
    assert (INNER, None) not in job.given


def test_a_scheduled_reset_does_not_hide_a_hang_that_is_noticed_later(tmp_path, monkeypatch):
    server = Server(lambda values, _n: "hang" if values.get(INNER) in range(5, 65) else "")
    server.settings["reset_seconds"] = 31
    job = Campaign(tmp_path, "a", server, monkeypatch, inner=100).go(last=104)
    waited = [why for why in job.client.asked if why == "schedule"]
    assert job.client.asked.count("not_answering") >= 3 and len(waited) <= 2, job.client.asked


@pytest.mark.parametrize("size", [12, 60, 120])
def test_two_fields_that_hang_the_target_only_together_cost_no_more_with_more_values(tmp_path, monkeypatch, size):
    job = Campaign(tmp_path, "a", Server(lambda values, _n: "hang" if len(values) == 2 else ""), monkeypatch, outer=size, inner=size).go()
    assert len(job.client.asked) <= 2 * qph.FIELD_MOST and len(job.ran) + job.watch.cases_skipped == len(job.all)


def test_only_bad_values_with_few_answers_between_them_speak_against_a_field():
    def given(answers, *other):
        rule = qph.HangRule()
        for number in range(1, qph.FIELD_VALUES + 1):
            rule.blame(number, [("kv.arg", number), *other], None)
            for _ in range(answers):
                rule.answered([("kv.arg", 100)])
        return [item["given_up"] for item in rule.export()["fields"] if item["field"] == "kv.arg"]

    assert given(qph.FIELD_ANSWERS - 1) == [True] and given(qph.FIELD_ANSWERS) == [False]
    # A first hang in a case with another changed field can be the fault of that one.
    assert given(0, ("kv.verb", 1)) == []


def test_a_value_that_was_given_up_is_no_good_one_anymore():
    rule = qph.HangRule()
    rule.clear([("kv.arg", number) for number in range(1, 9)])
    for number in range(1, 7):
        for _ in range(qph.HANGS):
            rule.blame(number, [("kv.arg", number)], None)
    assert [item["given_up"] for item in rule.export()["fields"]] == [True] and rule.export()["good"] == [["kv.arg", 7], ["kv.arg", 8]]


def test_neighbours_of_the_outer_field_go_alone(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(lambda values, _n: "hang" if values.get(OUTER) in (2, 3) else ""), monkeypatch, outer=6).go()
    assert job.given == {(OUTER, 2), (OUTER, 3)}


def test_two_good_values_that_hang_the_target_together_are_blamed_both():
    rule = qph.HangRule()
    rule.clear([("kv.verb", 2), ("kv.arg", 5)])
    rule.blame(9, [("kv.verb", 2), ("kv.arg", 5)], (8, [("kv.arg", 5)]))
    assert [(item["field"], item["hangs"]) for item in rule.export()["values"]] == [("kv.verb", 1), ("kv.arg", 1)]
    # But not when the case before had a value that nobody knows.
    rule = qph.HangRule()
    rule.clear([("kv.verb", 2), ("kv.arg", 5)])
    rule.blame(9, [("kv.verb", 2), ("kv.arg", 5)], (8, [("kv.arg", 4)]))
    assert [(item["field"], item["value"]) for item in rule.export()["values"]] == [("kv.arg", 4)]


def test_the_good_values_are_kept_for_the_next_job_and_do_not_grow_without_end(monkeypatch):
    monkeypatch.setattr(qph, "MAX_GOOD", 3)
    rule = qph.HangRule()
    for number in (1, 2, 3, 1, 4):
        rule.clear([("kv.arg", number)])
    doc = json.loads(json.dumps(rule.export()))
    assert doc["good"] == [["kv.arg", 3], ["kv.arg", 1], ["kv.arg", 4]] and qph.HangRule(qph.checked(doc)).export() == doc
    for good in (1, [1], [["kv.arg"]], [["kv.arg", -1]], [[1, 1]]):
        with pytest.raises(ValueError, match="good"):
            qph.checked({**doc, "good": good})


def test_an_answer_after_a_silence_does_not_clear_the_case_before_it(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(lambda _values, _n: ""), monkeypatch)
    job.fuzz(values={INNER: 1})
    job.fuzz(b"", values={INNER: 2})
    job.fuzz(values={INNER: 3})
    assert job.watch.hangs.export()["good"] == []
    job.fuzz(values={INNER: 4})
    assert job.watch.hangs.export()["good"] == [[INNER, 3]]


def test_the_case_before_is_blamed_only_when_nothing_came_between(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(lambda _values, _n: ""), monkeypatch)
    blamed = []
    monkeypatch.setattr(job.watch.hangs, "blame", lambda *args: blamed.append(args))
    job.watch._answered_case, job.watch._silent = (4, "kv:[kv.arg:4]"), [(number, f"kv:[kv.arg:{number}]", number) for number in range(5, 15)]
    for first in (5, 6):  # the first case since the answer closed its connection, or did not
        monkeypatch.setattr(qpw.qa_protocol_hangs, "open_connections", lambda _port, _proc, first=first: list(range(first, 15)))
        job.watch._blame()
    assert blamed == [(5, [(INNER, 5)], (4, [(INNER, 4)])), (6, [(INNER, 6)], None)]


def test_a_last_case_that_sent_nothing_leaves_the_skipped_ones_done(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(lambda _values, _n: ""), monkeypatch)
    job.fuzz(values={INNER: 1})
    job.tracker.open_test_case("", "kv:[kv.arg:2]", 2)
    job.tracker.close_test_case()
    job.watch.cases_skipped = 1
    job.tracker.skip_case(3)
    assert job.tracker.finished_counts(job.session) == (1, 3)


def test_hangs_that_no_value_explains_skip_nothing(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(lambda _values, count: "" if count % 40 else "hang"), monkeypatch, outer=6, inner=60).go()
    assert len(job.client.asked) >= 5 and job.given == set() and job.watch.cases_skipped == 0


def test_a_long_field_survives_a_target_that_hangs_now_and_then(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(lambda _values, count: "" if count % 25 else "hang"), monkeypatch, outer=1, inner=300)
    job.go(last=301)
    assert len(job.client.asked) >= 5 and job.given == set()


@pytest.mark.parametrize("server", [{"closes": True}, {"keeps": 500}])
def test_without_a_clear_sign_nobody_is_blamed(tmp_path, monkeypatch, server):
    # A server that gives no answer to wrong messages closes them. One that never closes says nothing either.
    job = Campaign(tmp_path, "a", Server(when(arg=5), **server), monkeypatch).go()
    assert len(job.client.asked) >= 3 and job.watch.hangs.export()["values"] == [] and len(job.ran) == len(job.all)


def test_a_first_hang_skips_nothing_and_an_answer_forgives_it(tmp_path, monkeypatch):
    once = Server(lambda values, count: "hang" if count == 9 else "")
    job = Campaign(tmp_path, "a", once, monkeypatch).go()
    assert job.client.asked == ["not_answering"] and job.watch.cases_skipped == 0
    assert job.watch.hangs.export()["values"] == []


def test_the_option_turns_it_off(tmp_path, monkeypatch):
    server = Server(when(verb=2))
    server.off = ["hang-skip"]
    job = Campaign(tmp_path, "a", server, monkeypatch).go()
    assert job.watch.hangs is None and len(job.ran) == len(job.all) and job.watch.cases_skipped == 0


@pytest.mark.parametrize("killed", [False, True])
def test_the_next_job_goes_on_with_what_was_given_up(tmp_path, monkeypatch, killed):
    job = Campaign(tmp_path, "a", Server(when(verb=2)), monkeypatch)
    job.go(last=105)
    assert job.given == {(OUTER, 2)}
    if killed:
        job.store._op(job.store._checkpoint)
        job.kill()
    else:
        job.end()
    again = Campaign(tmp_path, "b", Server(when(verb=2)), monkeypatch)
    again.go()
    assert again.given == {(OUTER, 2)} and again.client.asked == [] and not [values for values in again.ran if values.get(OUTER) == 2]
    again.end()


def test_a_window_of_skipped_cases_is_done(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(when(verb=2)), monkeypatch)
    job.go(last=105)
    job.end()
    again = Campaign(tmp_path, "b", Server(when(verb=2)), monkeypatch)
    first = again.index
    assert all(values.get(OUTER) == 2 for values in again.all[first - 1:first + 4])
    again.go(last=first + 4)
    assert again.ran == [] and again.tracker.finished_counts(again.session) == (0, first + 4) and again.watch.cases_skipped == 5
    again.end()
    assert again.state.doc["last_case_index"] == first + 4


def test_old_hangs_that_led_to_nothing_are_forgotten():
    rule = qph.HangRule()
    for number in range(qph.MAX_OPEN_ENTRIES + 50):
        rule.blame(number, [(f"m.f{number}", 1), (f"m.g{number}", 1)], None)
    entries = rule.export()["values"]
    assert len(entries) == qph.MAX_OPEN_ENTRIES and entries[-1]["first_case"] == qph.MAX_OPEN_ENTRIES + 49


def _rule():
    rule = qph.HangRule()
    for case in (3, 9):
        rule.blame(case, [("kv.verb", 2), ("kv.arg", case)], (case - 1, [("kv.arg", case - 1)]))
    return rule


def test_the_document_comes_back_as_it_was_and_is_checked():
    doc = json.loads(json.dumps(_rule().export()))
    assert qph.HangRule(qph.checked(doc)).export() == doc
    for damage in ({"values": None}, {"fields": [{}]}, {"values": [{**doc["values"][0], "hangs": -1}]},
                   {"values": [{**doc["values"][0], "value": "2"}]}, {"values": [{**doc["values"][0], "given_up": 1}]}):
        with pytest.raises(ValueError):
            qph.checked({**doc, **damage})
    with pytest.raises(ValueError):
        qph.checked([])


def test_the_state_of_a_campaign_checks_it_too(tmp_path, monkeypatch):
    job = Campaign(tmp_path, "a", Server(when(verb=2)), monkeypatch)
    job.go(last=20)
    job.end()
    doc = job.state.doc
    qpr.check_state(doc)
    with pytest.raises(ValueError, match="hang"):
        qpr.check_state({**doc, "hangs": {"values": [], "fields": [1]}})


def test_the_finding_says_what_was_given_up():
    given = qph.given_up(_rule().export())
    assert given == [{"field": "kv.verb", "value": 2, "hangs": 2, "cases_skipped": 0, "first_case": 3}]
    findings = [{"rule_id": "target-died-sigabrt", "message": "a."}, {"rule_id": qpf.NOT_ANSWERING_RULE, "message": "b.", "carried_from": {}},
                {"rule_id": qpf.NOT_ANSWERING_RULE, "message": "c."}]
    qph.explain(findings, given)
    assert [item["message"] for item in findings] == [
        "a.", "b.", "c. SPT gave up value 2 of kv.verb after 2 hangs, and skipped 0 cases."]
    qph.explain(findings[2:], given * 7)
    assert findings[2]["message"].endswith("; and 2 more, see given_up.")


def test_the_names_of_cases_give_their_values():
    assert qpf.changed_values("set->get:[get.key:4, get.end:0]") == [("get.key", 4), ("get.end", 0)]
    assert qpf.changed_values("get:[a, b:c:12]") == [("a, b:c", 12)]
    for name in ("", "get", "get:[]", "get:[key]", "get:[key:1"):
        assert qpf.changed_values(name) == []


def test_a_connection_that_only_the_client_closed_is_found():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port, clients = server.getsockname()[1], []
        for _ in range(3):
            client = socket.create_connection(("127.0.0.1", port))
            clients.append(client.getsockname()[1])
            client.close()
        alive = socket.create_connection(("127.0.0.1", port))
        accepted = [server.accept()[0] for _ in range(1)]  # taken by the server or still waiting: both count
        assert sorted(qph.open_connections(port, Path("/proc/net"))) == sorted(clients)
        accepted[0].close()
        assert sorted(qph.open_connections(port, Path("/proc/net"))) == sorted(clients[1:])
        alive.close()
    assert qph.open_connections(port, Path("/nowhere")) == []


def test_the_first_case_whose_connection_is_open_is_blamed():
    silent = [(number, 100 + number) for number in range(10, 20)]
    ports = [port for _, port in silent]
    assert qph.stuck_case(silent, ports) == 10 and qph.stuck_case(silent, ports[3:]) == 13
    assert qph.stuck_case(silent, ports[6:]) is None and qph.stuck_case(silent, ports + [1] * 11) is None
    assert qph.stuck_case(silent, [1, 2, 3, 4, 5]) is None and qph.stuck_case([], []) is None
