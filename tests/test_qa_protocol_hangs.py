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
    job = Campaign(tmp_path, "a", Server(lambda values, _n: "hang" if INNER in values else ""), monkeypatch).go()
    assert (INNER, None) in job.given and len(job.client.asked) <= 5 and all(field == INNER for field, _ in job.given)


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
    assert len(job.client.asked) >= 3 and not job.watch.hangs.active and len(job.ran) == len(job.all)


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
