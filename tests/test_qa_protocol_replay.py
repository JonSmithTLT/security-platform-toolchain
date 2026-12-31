"""Offline tests for the replay of qa-protocol findings: recorded traffic, sent to small servers of this process."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import jobs
import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol  # noqa: E402
import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_handshake as handshake  # noqa: E402
import qa_protocol_record as qpr  # noqa: E402
import qa_protocol_replay as qprp  # noqa: E402
import qa_protocol_target as qpt  # noqa: E402
import qa_tools  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX files and signals")

SIGNALS = "s" * 64


class Server:
    """A target: each start of it answers "OK" to a line, and does what act says of a word."""

    def __init__(self, act=lambda server, line: None):
        self.act, self.lines, self.ended, self.log, self.hung = act, [], None, [], False
        # What each start got. at_start: what happens to a new one before any traffic.
        self.starts, self.at_start = [], lambda server: None
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        self.down = False
        threading.Thread(target=self.accept, daemon=True).start()

    def restart(self):
        """The next start: nothing of the last one is left."""
        self.lines, self.ended, self.log, self.hung = [], None, [], False
        self.starts.append(self.lines)
        self.at_start(self)

    def accept(self):
        while not self.down:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)
            threading.Thread(target=self.serve, args=(conn, self.lines), daemon=True).start()

    def serve(self, conn, lines):
        with conn, contextlib.suppress(OSError):
            while data := conn.recv(4096):
                if lines is not self.lines or self.ended:
                    return
                lines.append(data.decode().strip())
                answer = self.act(self, lines[-1])
                if self.ended:
                    return
                if not self.hung and answer != b"":
                    conn.sendall(answer or b"OK\r\n")

    def die(self, code=134):
        self.ended = code


class Client:
    """The place of qa_protocol_watch.TargetClient, with a server of this process as the target."""

    def __init__(self, server, runner):
        self.server, self.runner, self.starts, self.stopped, self.asked = server, runner, 0, "", False
        self.late = False  # the engine says only when it is asked that a target ended
        self.signals_sha256, self.stop_code, self.unread, self.logged = SIGNALS, None, "", True
        self.stops_badly = False  # stop_code also for a start without traffic
        runner.mkdir(exist_ok=True)

    def state(self):
        ended = self.server.ended is not None and not self.late
        return {"start": self.starts, "state": "exited" if ended else "running", "container": {
            "image_id": "sha256:1", "options_sha256": "o", "signals_sha256": self.signals_sha256}}

    def start(self, why, port, *, cancelled):
        assert why == "replay" and port == self.server.port
        if cancelled():
            return None
        self.asked, self.stopped = True, ""
        self.starts += 1
        self.server.restart()
        return {"container_start": self.starts, "state": "clean"}

    def stop(self):
        self.stopped = "confirmed"
        now = time.time()
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now % 1 * 1000):03d}Z"
        with (self.runner / handshake.STARTS_NAME).open("a") as lines:
            lines.write(json.dumps({"event": "end", "start": self.starts, "stop_at": stamp}) + "\n")
        if self.logged:
            marks = [{"name": name, "source": "output", "line": 1, "since": when, "at": when} for name, when in self.server.log]
            counts = {name: sum(name == other for other, _ in self.server.log) for name, _ in self.server.log}
            with (self.runner / handshake.SIGNALS_NAME).open("a") as lines:
                lines.write(json.dumps({"start": self.starts, "marks": marks, "counts": counts, "threads": None,
                                        "sources": {"output": {"unread": self.unread, "gaps": []}}}) + "\n")
        code = self.stop_code if self.server.ended is None and (self.server.lines or self.stops_badly) else self.server.ended
        return {"start": self.starts, "by_itself": code is not None, "exit_code": code or 0, "oom": False}

    def check_runner(self):
        pass

    def check_end(self, cancelled):
        self.late = False

    def progress(self):
        return {"target_state": "running"}

    def summary(self):
        return {"stop": self.stopped or "not_asked"}

    def copy_evidence(self, directory):
        directory.mkdir()
        return ""


class Job:
    """A finished job: cases of messages with their recorded answers, in one part for each two cases."""

    def __init__(self, path, port=9000):
        self.path, self.port, self.raw = path, port, path / "results/protocol-fuzzing/raw/segments"
        (self.raw / "seg-000001").mkdir(parents=True)
        self.findings, self.parts, self.seq, self.conn, self.ranges = [], [], 0, 0, {}

    def frame(self, kind, body=b"", **fields):
        self.seq += 1
        return qpr.encode_frame(kind, self.seq, body, conn=self.conn, **fields)

    def part(self, *cases, first_case=1):
        """cases: (message, recorded outcome), where the outcome is an answer, None for silence or an OSError."""
        first, data = self.seq + 1, b""
        for number, (message, answer) in enumerate(cases, first_case):
            self.conn += 1
            begin = self.seq + 1
            data += self.frame(qpr.CASE_BEGIN, b'{"name":"m"}', case=number)
            data += self.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=number)
            data += self.frame(qpr.SEND, message, case=number, traffic=qpr.FUZZ, transferred=len(message), requested=len(message))
            if isinstance(answer, OSError):
                data += self.frame(qpr.IO_ERROR, b'{"operation":"recv","error":"ConnectionResetError","errno":104}\n', case=number, requested=100)
            else:
                data += self.frame(qpr.RECV, answer or b"", case=number, transferred=len(answer or b""), requested=10000, elapsed_us=50_000)
            data += self.frame(qpr.CLOSE, b"{}", case=number)
            self.ranges[number] = [begin, self.seq]
        return self.add(data, first, first_case, first_case + len(cases) - 1)

    def add(self, data, first, first_case, last_case):
        name = f"seg-000001/part-{len(self.parts) + 1:06d}.spr"
        (self.raw / name).write_bytes(data)
        self.parts.append({"n": len(self.parts) + 1, "first": first, "last": self.seq, "first_case": first_case, "last_case": last_case,
                           "sha256": hashlib.sha256(data).hexdigest(), "file": name})
        return self

    def change(self, number, **fields):
        """Change the send records of a part, as if they had been written so."""
        path = self.raw / self.parts[number - 1]["file"]
        data = b"".join(qpr.encode_again(frame._replace(**fields) if frame.kind == qpr.SEND else frame) for frame in qpr.read_frames(path))
        path.write_bytes(data)
        self.parts[number - 1]["sha256"] = hashlib.sha256(data).hexdigest()

    def finding(self, rule, case, first=None, basis="in_flight", **more):
        ref = {"segment": 1, "part": 1, "offset": 0, "records": self.ranges[case], "sequence_from": 1, "sequence": "complete", "clean_start": "clean",
               "gaps": 0, "file": "raw/segments/cases.spr", "file_omitted": "", "file_sha256": "a" * 64}
        self.findings.append({
            "id": f"failure-{len(self.findings)}", "title": "T", "severity": "high", "rule_id": rule, "message": "m", "evidence": ref,
            "attribution": {"basis": basis, "first_case": first or case, "last_case": case, "start": 1},
            "partial_fingerprints": {qpf.FINGERPRINT_NAME: f"{len(self.findings):064x}"}, **more})
        return self

    def write(self):
        copies = self.raw / "cases.spr"
        index = {"files": [*({"file": part["file"], "sha256": part["sha256"]} for part in self.parts),
                           *([{"file": copies.name, "sha256": hashlib.sha256(copies.read_bytes()).hexdigest()}] if copies.exists() else [])],
                 "segments": [{"id": 1, "start": {"container_start": 1}, "parts": self.parts}]}
        (self.raw / "index.json").write_text(json.dumps(index))
        (self.path / "results/protocol-fuzzing/tool-result.json").write_text(json.dumps({"target": "demo", "findings": self.findings}))
        (self.path / "job-report.json").write_text(json.dumps({
            "job_id": "found", "campaign": {"protocol": "demo", "target_port": self.port},
            "target_container": {"image_id": "sha256:1", "options_sha256": "o", "signals_sha256": SIGNALS}}))
        return self


@pytest.fixture
def world(tmp_path):
    """What a test needs to replay: replay(act, job, ...) gives the verdicts."""
    servers = []

    class World:
        job = Job(tmp_path / "job")
        client = None

        def replay(self, act, *, state_dir=None, stopping=lambda: False, setup=lambda client: None, **options):
            self.server = Server(act)
            servers.append(self.server)
            self.client = Client(self.server, tmp_path / "runner")
            setup(self.client)
            raw = tmp_path / "raw"
            raw.mkdir(exist_ok=True)
            args = argparse.Namespace(**{"attempts": 3, "settle_seconds": 0.1, "pace": "fast", "port": self.server.port, **options})
            self.job.write()
            source = qprp.SourceJob(self.job.path, state_dir)
            tried = qprp.Replay(self.client, source, args, tmp_path / "runner", raw, stopping)
            return [tried.finding(item) for item in source.findings]

    yield World()
    for server in servers:
        server.down = True
        server.sock.close()


def crash_on(word, needs=()):
    def _act(server, line):
        if line == word and all(other in server.lines for other in needs):
            server.die()
    return _act


# --------------------------------------------------------------------------------------------------
# Verdicts.
# --------------------------------------------------------------------------------------------------


def outcomes(said):
    return [(item["scope"], item["outcome"]) for item in said["attempts"]]


def test_a_crash_by_one_message_needs_only_its_case(world):
    world.job.part((b"PING\n", b"OK\r\n"), (b"ABORT\n", None)).finding("target-died-sigabrt", 2)
    (said,) = world.replay(crash_on("ABORT"))
    assert (said["verdict"], said["needs"], said["reproduced"], said["of"]) == ("reproduced", "case", 3, 3)
    # The fourth target shows what one does without traffic.
    assert world.server.starts == [["ABORT"]] * 3 + [[]] and world.client.starts == 4
    assert {item["ended"] for item in said["attempts"]} == {"target-died-sigabrt"}


def test_a_crash_that_needs_an_earlier_message_needs_the_sequence(world):
    world.job.part((b"ARM\n", b"OK\r\n"), (b"PING\n", b"OK\r\n")).part((b"FIRE\n", None), first_case=3).finding("target-died-sigabrt", 3)
    (said,) = world.replay(crash_on("FIRE", ["ARM"]))
    assert (said["verdict"], said["needs"], said["reproduced"], said["of"]) == ("reproduced", "sequence", 3, 3)
    assert outcomes(said) == [("case", "not_reproduced")] + [("sequence", "reproduced")] * 3
    assert world.server.starts == [["FIRE"]] + [["ARM", "PING", "FIRE"]] * 3 + [[]]


def test_a_target_without_the_bug_is_not_reproduced(world):
    world.job.part((b"PING\n", b"OK\r\n"), (b"ABORT\n", None)).finding("target-died-sigabrt", 2)
    (said,) = world.replay(lambda server, line: None)
    assert (said["verdict"], said["needs"], said["reproduced"], said["of"], said["reason"]) == ("not_reproduced", "", 0, 3, "")
    assert outcomes(said) == [("case", "not_reproduced")] + [("sequence", "not_reproduced")] * 3


def test_another_end_is_a_change_and_no_reproduction(world):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    (said,) = world.replay(lambda server, line: server.die(139))
    assert said["verdict"] == "changed" and said["attempts"][0]["ended"] == "target-died-sigsegv" and said["reproduced"] == 0
    assert said["reason"] == "in 3 of 3 attempts the target died: SIGSEGV"


def test_a_crash_that_comes_only_sometimes_is_flaky(world):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    (said,) = world.replay(lambda server, line: server.die() if world.client.starts != 2 else None)
    assert (said["verdict"], said["reproduced"], said["of"]) == ("flaky", 2, 3)


def test_a_late_crash_is_waited_for(world):
    world.job.part((b"PING\n", b"OK\r\n"), (b"LATE\n", b"OK\r\n")).finding("target-died-sigabrt", 2, basis="later")

    def _late(server, line):
        if line == "LATE":
            threading.Timer(0.15, server.die).start()
    assert world.replay(_late, settle_seconds=2.0, attempts=1)[0]["verdict"] == "reproduced"


def test_a_crash_at_the_stop_counts(world):
    world.job.part((b"PING\n", b"OK\r\n")).finding("target-died-sigabrt", 1, basis="later")
    (said,) = world.replay(lambda server, line: None, setup=lambda client: setattr(client, "stop_code", 134))
    assert said["verdict"] == "reproduced"


def hang_on(word):
    def _act(server, line):
        server.hung = server.hung or line == word
    return _act


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(qprp, "ANSWER_SECONDS", 0.2)


def test_a_hang_is_told_by_a_message_that_had_an_answer(world, quick):
    world.job.part((b"PING\n", b"OK\r\n"), (b"HANG\n", None), (b"NEXT\n", None)).finding(qpf.NOT_ANSWERING_RULE, 3, first=2, basis="silent")
    (said,) = world.replay(hang_on("HANG"), attempts=1)
    # The silence began at HANG, so that is part of the case.
    assert (said["verdict"], said["needs"]) == ("reproduced", "case")
    assert world.server.starts == [["HANG", "NEXT"] + ["PING"] * qprp.KNOWN_GOOD_TRIES, ["PING"]]


def test_a_target_that_is_only_silent_does_not_hang(world, quick):
    world.job.part((b"PING\n", b"OK\r\n"), (b"MUTE\n", None)).finding(qpf.NOT_ANSWERING_RULE, 2, basis="silent")
    (said,) = world.replay(lambda server, line: b"" if line == "MUTE" else None, attempts=1)
    assert said["verdict"] == "not_reproduced"


def test_a_hang_without_any_answer_cannot_be_judged(world):
    world.job.part((b"HANG\n", None)).finding(qpf.NOT_ANSWERING_RULE, 1)
    (said,) = world.replay(hang_on("HANG"))
    assert said["verdict"] == "not_replayable" and "no recorded message" in said["reason"] and not world.client.starts


def log_line(name, ago=0.0):
    def _act(server, line):
        if line == "LOCK":
            when = time.time() - ago
            server.log.append((name, time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(when)) + f".{int(when % 1 * 1e6):06d}Z"))
    return _act


def log_job(job):
    job.part((b"PING\n", b"OK\r\n"), (b"LOCK\n", b"OK\r\n"), (b"PING\n", b"OK\r\n")).finding("target-log-lock-error", 2, basis="by_time")
    job.findings[0]["attribution"].update(first_case=2, last_case=3)
    del job.findings[0]["evidence"]


def test_a_line_of_the_log_is_reproduced_by_its_name(world):
    log_job(world.job)
    (said,) = world.replay(log_line("lock-error"), attempts=1)
    assert (said["verdict"], said["needs"]) == ("reproduced", "case") and said["attempts"][0]["target_log"] == ["lock-error"]
    assert world.server.starts == [["LOCK", "PING"], []]


@pytest.mark.parametrize("act", [log_line("word-fatal"), log_line("lock-error", ago=60)])
def test_another_line_or_one_from_before_the_traffic_is_none(world, act):
    log_job(world.job)
    assert world.replay(act, attempts=1)[0]["verdict"] == "not_reproduced"


def test_other_options_for_the_log_could_hide_a_line(world):
    log_job(world.job)
    (said,) = world.replay(log_line("lock-error"), setup=lambda client: setattr(client, "signals_sha256", "x"))
    assert said["verdict"] == "not_replayable" and "--target-log-text" in said["reason"]


def test_a_failed_check_is_judged_by_its_answers(world, tmp_path):
    world.job.part((b"GET\n", b"ERR secret-1\r\n")).finding("check-internal-error", 1)
    (said,) = world.replay(lambda server, line: b"ERR secret-1\r\n")
    assert (said["verdict"], said["attempts"][0]["answers"]) == ("reproduced", "same") and not (tmp_path / "raw/answers.jsonl").exists()
    (said,) = world.replay(lambda server, line: b"ERR secret-2\r\n")
    assert (said["verdict"], said["attempts"][0]["answers"]) == ("changed", "different")
    assert said["reason"] == "in 3 of 3 attempts the target gave another answer than in the campaign"
    # The answers are in raw/, and nowhere else.
    kept = json.loads((tmp_path / "raw/answers.jsonl").read_text().splitlines()[0])
    assert [bytes.fromhex(kept[side][0]["hex"]) for side in ("campaign", "replay")] == [b"ERR secret-1\r\n", b"ERR secret-2\r\n"]
    assert "secret" not in json.dumps(said)


def test_a_reset_connection_is_compared_as_such(world):
    def _reset(server, line):
        server.conns[-1].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
        server.conns[-1].close()
    world.job.part((b"PING\n", b"OK\r\n"), (b"RST\n", ConnectionResetError())).finding("boofuzz-connection-reset", 2)
    assert world.replay(lambda server, line: _reset(server, line) if line == "RST" else None, attempts=1)[0]["verdict"] == "reproduced"
    assert world.replay(lambda server, line: None, attempts=1)[0]["verdict"] == "changed"


# --------------------------------------------------------------------------------------------------
# What only looks like the failure.
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("rule, setup", [
    ("target-died-sigabrt", lambda client: vars(client).update(stop_code=134, stops_badly=True)),
    ("target-log-lock-error", lambda client: setattr(client.server, "at_start", lambda server: log_line("lock-error", ago=-0.05)(server, "LOCK"))),
])
def test_a_target_that_does_it_without_traffic_proves_nothing(world, rule, setup):
    if "log" in rule:
        log_job(world.job)
    else:
        world.job.part((b"PING\n", b"OK\r\n")).finding(rule, 1, basis="later")
    (said,) = world.replay(lambda server, line: None, setup=setup, attempts=1, settle_seconds=0.2)
    assert said["verdict"] == "not_replayable" and "without" not in said["needs"] and "no traffic does the same" in said["reason"]


def _after(seconds, act):
    """What a new target does by itself after this time, while it is still the same start."""
    def _start(server):
        lines = server.lines
        timer = threading.Timer(seconds, lambda: server.lines is lines and act(server))
        timer.daemon = True
        timer.start()
    return lambda client: setattr(client.server, "at_start", _start)


@pytest.mark.parametrize("rule, act", [
    ("target-died-sigabrt", lambda server: server.die()),
    ("target-log-lock-error", lambda server: log_line("lock-error", ago=0)(server, "LOCK")),
    (qpf.NOT_ANSWERING_RULE, lambda server: setattr(server, "mute", True)),
])
def test_a_target_that_does_it_by_itself_later_than_the_settle_time(world, quick, rule, act):
    basis = {"target-died-sigabrt": "later", "target-log-lock-error": "by_time"}.get(rule, "silent")
    world.job.part(*[(b"P\n", b"OK\r\n")] * 40).finding(rule, 40, basis=basis)

    def _slow(server, line):
        time.sleep(0.02)
        return b"" if getattr(server, "mute", False) else None

    def _setup(client):
        _after(0.5, act)(client)
        start = client.server.at_start
        client.server.at_start = lambda server: (setattr(server, "mute", False), start(server))
    (said,) = world.replay(_slow, setup=_setup, attempts=2, settle_seconds=0.2)
    assert said["verdict"] == "not_replayable" and said["reproduced"], said


def test_a_control_that_was_too_short_for_the_next_finding_is_made_again(world):
    world.job.part(*[(b"P\n", b"OK\r\n")] * 40, (b"ABORT\n", None)).finding("target-died-sigabrt", 41).finding("target-died-sigabrt", 40, basis="later")

    def _act(server, line):
        time.sleep(0.045)
        if line == "ABORT":
            server.die()
    # The second finding's target ends by itself, but later than the first control of the first finding lasts.
    first, second = world.replay(_act, setup=_after(1.4, lambda server: server.die()), attempts=1)
    assert (first["verdict"], first["needs"], second["verdict"]) == ("reproduced", "case", "not_replayable")


def test_an_end_before_the_last_silent_case_is_the_same_end(world):
    world.job.part((b"PING\n", b"OK\r\n"), (b"KILL\n", None), (b"X\n", None), (b"Y\n", None)).finding("target-died-sigabrt", 4, basis="silent")
    world.job.findings[0]["attribution"]["first_case"] = 2

    def _kill(server, line):
        if line == "KILL":
            threading.Timer(0.03, server.die).start()
        return None if line == "PING" else b""
    (said,) = world.replay(_kill)
    assert (said["verdict"], said["needs"], said["reproduced"]) == ("reproduced", "case", 3)


def test_a_late_end_can_come_before_the_case_that_was_last_then(world):
    world.job.part((b"LATE\n", b"OK\r\n"), *[(b"P\n", b"OK\r\n")] * 40).finding("target-died-sigabrt", 41, basis="later")

    def _late(server, line):
        if line == "LATE":
            threading.Timer(0.3, server.die).start()
        time.sleep(0.012)
    (said,) = world.replay(_late, settle_seconds=0.3)
    assert (said["verdict"], said["needs"]) == ("reproduced", "sequence")


def test_a_message_that_could_not_be_sent_is_no_negative(world):
    job = world.job
    job.conn = 1
    data = job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=1)
    for case, (message, answer) in enumerate(((b"NONCE\n", b"OK\r\n"), (b"P\n", b"OK\r\n"), (b"P\n", b"OK\r\n"), (b"ABORT\n", b"")), 1):
        begin = job.seq + 1
        data += job.frame(qpr.SEND, message, case=case, transferred=len(message), requested=len(message))
        data += job.frame(qpr.RECV, answer, case=case, transferred=len(answer), requested=100, elapsed_us=50_000)
        job.ranges[case] = [begin, job.seq]
    job.add(data, 1, 1, 4).finding("target-died-sigabrt", 4)

    def _refuse(server, line):
        if line == "NONCE":  # it is of an earlier session
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            return b""
        return None
    (said,) = world.replay(_refuse, attempts=1)
    assert said["verdict"] == "changed" and "had closed the connection before" in said["reason"] and said["attempts"][-1]["messages_not_sent"]


def _on_one_connection(job, *cases):
    """Each case is a list of (message, answer), and has a part file of its own. An answer of None was not waited for, and
    a number was a connection that the target had closed after so many seconds."""
    job.conn = 1
    for case, messages in enumerate(cases, 1):
        begin = job.seq + 1
        data = job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=1) if case == 1 else b""
        for message, answer in messages:
            data += job.frame(qpr.SEND, message, case=case, transferred=len(message), requested=len(message))
            if answer is not None:
                closed = isinstance(answer, float)
                data += job.frame(qpr.RECV, b"" if closed else answer, case=case, transferred=0 if closed else len(answer), requested=100,
                                  elapsed_us=int(answer * 1e6) if closed else 60_000)
        job.ranges[case] = [begin, job.seq]
        job.add(data, begin, case, case)
    return job.finding("target-died-sigabrt", len(cases))


def test_a_case_that_needs_a_login_says_nothing_alone(world):
    _on_one_connection(world.job, [(b"LOGIN\n", b"OK\r\n")], [(b"B\n", b"OK\r\n"), (b"C\n", b"OK\r\n"), (b"D\n", b"OK\r\n")])

    def _login(server, line):
        if "LOGIN" not in server.lines:
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            return b""
        return None
    (said,) = world.replay(_login)
    assert said["attempts"][0]["messages_not_sent"] and (said["verdict"], said["of"], said["reason"]) == ("not_reproduced", 3, "")


@pytest.mark.parametrize("reply", [b"", b"NO\r\n"])
def test_the_first_message_after_a_close_did_not_arrive(world, reply):
    _on_one_connection(world.job, [(b"NONCE\n", b"OK\r\n")], [(b"ABORT\n", b"")])

    def _refuse(server, line):
        if line == "NONCE":
            server.conns[-1].sendall(reply)
            time.sleep(0.01)
            server.conns[-1].shutdown(socket.SHUT_RDWR)
        return b""
    (said,) = world.replay(_refuse, attempts=1)
    assert said["verdict"] == "changed" and "before 1 of the messages were sent" in said["reason"]


@pytest.mark.parametrize("first, reply", [(None, [b"NO\r\n"]), (b"OK\r\n", [b"NOPE", b" bye\r\n"])])
def test_a_close_behind_unread_bytes_is_seen(world, first, reply):
    _on_one_connection(world.job, [(b"NONCE\n", first)], [(b"WAIT\n", b"")], [(b"ABORT\n", b"")])

    def _refuse(server, line):
        if line.startswith("NONCE"):  # the next message can come with it
            for piece in reply:
                server.conns[-1].sendall(piece)
                time.sleep(0.02)
            server.conns[-1].shutdown(socket.SHUT_RDWR)
        return b""
    (said,) = world.replay(_refuse, attempts=1)
    assert said["verdict"] == "changed" and said["attempts"][-1]["messages_not_sent"]


def test_a_lost_message_before_the_case_is_said(world):
    _on_one_connection(world.job, [(b"PING\n", b"OK\r\n")], [(b"BAD\n", 0.0003), (b"MORE\n", None)])
    world.job.findings.clear()
    world.job.part((b"FIRE\n", None), first_case=3).finding("target-died-sigabrt", 3)

    def _fixed(server, line):
        if line == "BAD":
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            return b""
        return None
    (said,) = world.replay(_fixed, attempts=1)
    # The records do not say whether it was lost in the campaign too.
    assert said["verdict"] == "not_reproduced" and "before 1 of the messages were sent" in said["reason"]


@pytest.mark.parametrize("last", ["reset", b"", "after a guess"])
def test_a_case_that_did_not_arrive_is_never_a_silent_negative(world, last):
    job = world.job
    lead = [(b"NONCE\n", b"" if last == "after a guess" else b"OK\r\n")], [(b"LOGIN\n", b"OK\r\n")]
    _on_one_connection(job, *lead, [(b"ABORT\n", None if last == "reset" else b"")])
    if last == "reset":  # as a crash is often recorded
        begin = job.seq + 1
        job.add(job.frame(qpr.IO_ERROR, b'{"operation":"recv","type":"ConnectionResetError"}', case=3), begin, 3, 3)
        job.ranges[3][1] = job.seq
        job.findings.clear()
        job.finding("target-died-sigabrt", 3)

    def _refuse(server, line):
        if line == "NONCE":
            server.conns[-1].shutdown(socket.SHUT_RDWR)
        return b""
    (said,) = world.replay(_refuse, attempts=1)
    assert said["verdict"] == "changed" and "before 2 of the messages were sent" in said["reason"]


def _add_to_case(job, data):
    """More records for the last case."""
    case = max(job.ranges)
    job.add(data, job.ranges[case][1] + 1, case, case)
    job.ranges[case][1] = job.seq
    job.findings[-1]["evidence"]["records"] = job.ranges[case]


@pytest.mark.parametrize("more", ["", "close", "message"])
def test_a_close_is_seen_also_after_all_waits(world, more):
    job = world.job
    _on_one_connection(job, [(b"PING\n", b"OK\r\n")], [*[(b"P\n", b"OK 1\r\n")] * 25, (b"LAST\n", b"OK 1\r\n"), (b"ABORT\n", None if more == "message" else b"")])
    if more == "close":
        _add_to_case(job, job.frame(qpr.CLOSE, b"{}", case=2))
    if more == "message":
        _add_to_case(job, job.frame(qpr.SEND, b"MORE\n", case=2, transferred=5, requested=5) + job.frame(qpr.RECV, b"", case=2, requested=100, elapsed_us=60_000))

    def _refuse(server, line):
        if line == "LAST":
            server.conns[-1].sendall(b"NO 1\r\n")
            time.sleep(0.005)
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            return b""
        return b"OK 2\r\n" if line == "P" else None
    (said,) = world.replay(_refuse, attempts=1)
    assert said["verdict"] == "changed" and "of the messages were sent" in said["reason"] and said["attempts"][-1]["messages_not_sent"]


def test_a_check_whose_case_did_not_arrive_is_no_reproduction(world):
    _on_one_connection(world.job, [(b"PING\n", b"OK\r\n")], [(b"LOGIN\n", b"OK\r\n")], [(b"QUERY\n", b"")])
    world.job.findings.clear()
    world.job.finding("boofuzz-no-reply", 3)

    def _refuse(server, line):
        if line == "LOGIN":
            server.conns[-1].sendall(b"NO\r\n")
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            return b""
        return None
    (said,) = world.replay(_refuse, attempts=1)
    assert said["verdict"] == "changed" and "before 1 of the messages were sent" in said["reason"]


@pytest.mark.parametrize("rule", ["target-died-sigabrt", "boofuzz-no-reply"])
@pytest.mark.parametrize("seconds", [0, 0.01])
def test_a_close_after_the_same_answer_is_seen(world, rule, seconds):
    _on_one_connection(world.job, [(b"PING\n", b"OK\r\n")], [(b"HEAD\n", b"OK\r\n"), (b"BAD\n", b"")])
    world.job.findings.clear()
    world.job.finding(rule, 2)

    def _closes(server, line):
        if line == "HEAD":
            server.conns[-1].sendall(b"OK\r\n")
            time.sleep(seconds)
            server.conns[-1].shutdown(socket.SHUT_RDWR)
        return b"" if line in ("HEAD", "BAD") else None
    (said,) = world.replay(_closes, attempts=2)
    assert said["verdict"] == "changed" and "of the messages were sent" in said["reason"]


@pytest.mark.parametrize("rule", ["target-died-sigabrt", "boofuzz-no-reply"])
@pytest.mark.parametrize("same", [19, 20, 26])
def test_a_close_after_many_same_answers_is_seen(world, rule, same):
    _on_one_connection(world.job, [(b"PING\n", b"OK\r\n")], [*[(b"P\n", b"OK\r\n")] * same, (b"LAST\n", b"OK\r\n"), (b"BAD\n", b"")])
    world.job.findings.clear()
    world.job.finding(rule, 2)

    def _closes(server, line):
        if line == "LAST":
            server.conns[-1].sendall(b"OK\r\n")
            time.sleep(0.005)
            server.conns[-1].shutdown(socket.SHUT_RDWR)
        return b"" if line in ("LAST", "BAD") else None
    (said,) = world.replay(_closes, attempts=1)
    assert said["verdict"] == "changed" and "of the messages were sent" in said["reason"]


@pytest.mark.parametrize("pace", ["fast", "recorded"])
def test_messages_sent_without_a_read_between_them_stay_together(world, pace):
    _on_one_connection(world.job, [(b"PING\n", b"OK\r\n")], [(b"A\n", None), (b"B\n", None)])
    came = [0.0]

    def _needs_both_at_once(server, line):  # they can come as one piece
        before, came[0] = came[0], time.monotonic()
        if "B" in line and ("A" in line or came[0] - before < 0.03):
            server.die()
        return None if line == "PING" else b""
    (said,) = world.replay(_needs_both_at_once, attempts=2, pace=pace)
    assert said["verdict"] == "reproduced"


@pytest.mark.parametrize("last", [None, b""])
@pytest.mark.parametrize("answer", [[b"NO\r\n"], [b"NOPE", b" bye\r\n"]])
def test_a_close_after_another_answer_late_in_a_long_case_is_seen(world, answer, last):
    _on_one_connection(world.job, [(b"PING\n", b"OK\r\n")], [*[(b"P\n", b"OK\r\n")] * 25, (b"LAST\n", b"OK\r\n"), (b"BAD\n", last)])

    def _closes(server, line):
        if line.startswith("LAST"):
            for piece in answer:
                server.conns[-1].sendall(piece)
                time.sleep(0.005)
            server.conns[-1].shutdown(socket.SHUT_RDWR)
        return None if line in ("P", "PING") else b""
    (said,) = world.replay(_closes, attempts=1)
    assert said["verdict"] == "changed" and "of the messages were sent" in said["reason"]


@pytest.mark.parametrize("rule, verdict", [("target-died-sigabrt", "not_reproduced"), ("boofuzz-no-reply", "reproduced")])
def test_a_close_in_reply_to_the_last_message_is_no_loss(world, rule, verdict):
    _on_one_connection(world.job, [(b"PING\n", b"OK\r\n")], [*[(b"P\n", b"OK\r\n")] * 25, (b"BAD\n", b"")])
    world.job.findings.clear()
    world.job.finding(rule, 2)

    def _closes(server, line):
        if line == "BAD":
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            return b""
        return None
    (said,) = world.replay(_closes, attempts=1)
    assert said["verdict"] == verdict and said["attempts"][-1]["messages_not_sent"] == 0


def test_the_waits_for_a_close_do_not_shorten_a_recorded_pause(world):
    job = world.job
    _on_one_connection(job, [(b"PING\n", b"OK\r\n")], [(b"P\n", b"OK\r\n"), (b"ARM\n", None)])
    time.sleep(0.15)
    _add_to_case(job, job.frame(qpr.SEND, b"FIRE\n", case=2, transferred=5, requested=5) + job.frame(qpr.RECV, b"", case=2, requested=100, elapsed_us=60_000))
    armed = [0.0]

    def _needs_the_pause(server, line):
        if line == "ARM":
            armed[0] = time.monotonic()
        if line == "FIRE" and time.monotonic() - armed[0] > 0.12:
            server.die()
        return None if line in ("P", "PING") else b""
    (said,) = world.replay(_needs_the_pause, attempts=2, pace="recorded")
    assert said["verdict"] == "reproduced"


def _own_connections(job, *cases):
    """Each case is a list of (message, answer) on a connection of its own."""
    begin, data = job.seq + 1, b""
    for case, messages in enumerate(cases, 1):
        job.conn += 1
        first = job.seq + 1
        data += job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=case)
        for message, answer in messages:
            data += job.frame(qpr.SEND, message, case=case, transferred=len(message), requested=len(message))
            data += job.frame(qpr.RECV, answer, case=case, transferred=len(answer), requested=100, elapsed_us=300)
        data += job.frame(qpr.CLOSE, b"{}", case=case)
        job.ranges[case] = [first, job.seq]
    job.add(data, begin, 1, len(cases))


def test_the_waits_do_not_slow_a_finding_of_many_cases(world):
    _own_connections(world.job, *[[(b"LOGIN\n", b"OK\r\n"), (b"X\n", b"OK\r\n")]] * 200)
    world.job.finding("target-log-lock-error", 200, first=1, basis="by_time")
    del world.job.findings[0]["evidence"]
    (said,) = world.replay(lambda server, line: None, attempts=1)
    assert said["verdict"] == "not_reproduced" and said["attempts"][-1]["seconds"] < 5  # with a wait in each case more than 10


def test_a_close_in_an_earlier_case_of_a_silence_is_said(world):
    _own_connections(world.job, [(b"PING\n", b"OK\r\n")], [(b"LOGIN\n", b"OK\r\n"), (b"HANG\n", b"")], [(b"NEXT\n", b"")])
    world.job.finding(qpf.NOT_ANSWERING_RULE, 3, first=2, basis="silent")

    def _closes(server, line):
        if line == "LOGIN":
            server.conns[-1].sendall(b"OK\r\n")
            time.sleep(0.005)
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            return b""
        return None
    (said,) = world.replay(_closes, attempts=1)
    assert said["verdict"] in ("changed", "not_reproduced") and "of the messages were sent" in said["reason"]


def test_a_crash_without_the_lost_case_is_no_reproduction(world):
    _on_one_connection(world.job, [(b"NONCE\n", b"OK\r\n")], [(b"ABORT\n", b"")])

    def _dies_later(server, line):
        if line == "NONCE":
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            threading.Timer(0.2, server.die).start()
        return b""
    (said,) = world.replay(_dies_later, attempts=1, settle_seconds=0.5)
    assert said["verdict"] == "changed" and said["attempts"][-1]["ended"] == "target-died-sigabrt"


def test_a_send_that_failed_in_the_campaign_too_is_said(world):
    job = world.job
    _on_one_connection(job, [(b"PING\n", b"OK\r\n")], [(b"HEAD\n", b"OK\r\n")])
    _add_to_case(job, job.frame(qpr.IO_ERROR, b'{"operation":"send","error":"BrokenPipeError","errno":32}\nABORT\n', case=2, requested=6))

    def _refuse(server, line):
        if line == "HEAD":
            server.conns[-1].sendall(b"NO\r\n", socket.MSG_MORE)  # it leaves together with the close
            server.conns[-1].shutdown(socket.SHUT_RDWR)
            return b""
        return None
    (said,) = world.replay(_refuse, attempts=1)
    assert said["verdict"] == "not_reproduced" and "before 1 of the messages were sent" in said["reason"]


def test_other_answers_do_not_slow_a_long_case(world):
    _on_one_connection(world.job, [(b"PING\n", b"OK\r\n")], [(b"P\n", b"OK 1\r\n")] * 300)
    began = time.monotonic()
    world.replay(lambda server, line: b"OK 2\r\n" if line == "P" else None, attempts=1)
    assert time.monotonic() - began < 8  # at 50 ms for each message it would be more than 30


@pytest.mark.parametrize("order", [1, -1])
def test_a_control_that_failed_after_more_time_is_none_for_a_quicker_hang(world, quick, order):
    world.job.part((b"PING\n", b"OK\r\n"), *[(b"P\n", b"OK\r\n")] * 20, (b"HANG\n", None), (b"HANG\n", None))
    world.job.finding(qpf.NOT_ANSWERING_RULE, 23, basis="silent").finding(qpf.NOT_ANSWERING_RULE, 22, basis="silent")
    world.job.findings = world.job.findings[::order]

    def _mute(server, line):
        time.sleep(0.01)
        return b""
    said = world.replay(_mute, attempts=1)
    assert [item["verdict"] for item in said] == ["not_replayable"] * 2


def test_records_that_vanish_during_the_last_attempt_leave_no_negative(world):
    _on_one_connection(world.job, [(b"A\n", b"OK\r\n")], [(b"ARM\n", b"OK\r\n")], [(b"FIRE\n", b"")])

    def _act(server, line):
        if line == "A":
            (world.job.raw / "seg-000001/part-000002.spr").unlink(missing_ok=True)
        if line == "FIRE" and "ARM" in server.lines:
            server.die()
        return b"" if line == "FIRE" else None
    (said,) = world.replay(_act, attempts=1)
    assert said["verdict"] == "not_run" and "could not be read to the end" in said["reason"]


@pytest.mark.parametrize("order", [1, -1])
def test_a_long_control_says_nothing_of_a_quick_crash(world, order):
    world.job.part(*[(b"P\n", b"OK\r\n")] * 40, (b"SLOW\n", None)).finding("target-died-sigabrt", 41)
    world.job.part((b"ABORT\n", None), first_case=42).finding("target-died-sigabrt", 42)
    world.job.findings = world.job.findings[::order]

    def _act(server, line):
        time.sleep(0.045)
        if line == "ABORT" or (line == "SLOW" and len(server.lines) > 5):
            server.die()
    said = world.replay(_act, setup=_after(2.3, lambda server: server.die()), attempts=1)
    assert [item["verdict"] for item in said][::order] == ["not_replayable", "reproduced"]


def test_a_check_that_now_gets_no_answer_is_not_said_to_get_another_one(world):
    world.job.part((b"GET\n", b"ERR\r\n")).finding("check-x", 1)
    (said,) = world.replay(lambda server, line: b"", attempts=1)
    assert (said["verdict"], said["reason"]) == ("changed", "in 1 of 1 attempts the target did not answer as it did in the campaign")


def test_a_flaky_check_claims_no_control(world):
    world.job.part((b"GET\n", b"ERR\r\n")).finding("check-x", 1)
    (said,) = world.replay(lambda server, line: b"ERR\r\n" if world.client.starts != 2 else None)
    assert (said["verdict"], said["reason"], world.client.starts) == (
        "flaky", "in 1 of 3 attempts the target gave another answer than in the campaign", 3)


def test_one_control_with_an_unreadable_log_is_made_again(world):
    log_job(world.job)

    def _once(client):
        client.server.at_start = lambda server: setattr(client, "unread", "hiccup" if len(server.starts) == 2 else "")
    (said,) = world.replay(log_line("lock-error"), setup=_once, attempts=1)
    assert said["verdict"] == "reproduced" and world.client.starts == 3


def test_a_crash_that_the_engine_tells_late_is_no_hang(world, quick):
    world.job.part((b"PING\n", b"OK\r\n"), (b"HANG\n", None)).finding(qpf.NOT_ANSWERING_RULE, 2, basis="silent")
    (said,) = world.replay(lambda server, line: server.die(139) if line == "HANG" else None, setup=lambda client: setattr(client, "late", True), attempts=1)
    assert said["verdict"] == "changed" and said["attempts"][0]["ended"] == "target-died-sigsegv"


def test_a_flaky_finding_gets_as_many_controls_as_attempts(world):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)

    def _sometimes(server, line):
        if len(server.starts) != 2:
            server.die()
    (said,) = world.replay(_sometimes)
    assert (said["verdict"], said["reproduced"], world.client.starts) == ("flaky", 2, 6)
    assert "3 targets without this traffic" in said["reason"] and "no proof" in said["reason"]


def test_a_control_without_a_readable_log_compares_nothing(world):
    log_job(world.job)

    def _unread(client):
        client.server.at_start = lambda server: setattr(client, "unread", "docker logs hung" if len(server.starts) > 1 else "")
    (said,) = world.replay(log_line("lock-error"), setup=_unread, attempts=1)
    assert said["verdict"] == "not_replayable" and "nothing to compare with: docker logs hung" in said["reason"]


def test_a_copy_of_the_case_that_vanishes_ends_the_finding(world):
    job = world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    part = job.raw / "seg-000001/part-000001.spr"
    (job.raw / "cases.spr").write_bytes(qpr.encode_frame(qpr.FILE_HEADER, 0, b'{"segment":1}') + part.read_bytes())
    part.unlink()

    def _delete(server, line):
        (job.raw / "cases.spr").unlink(missing_ok=True)
        server.die()
    (said,) = world.replay(_delete)
    assert said["verdict"] == "not_run" and "could not be read to the end" in said["reason"]


def test_a_target_that_dies_before_it_got_the_case_is_no_reproduction(world):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    (said,) = world.replay(lambda server, line: None, setup=lambda client: setattr(client.server, "at_start", lambda server: server.die()))
    assert said["verdict"] == "changed" and {item["messages_sent"] for item in said["attempts"]} == {0}


def test_the_same_signal_before_the_case_is_another_failure(world):
    world.job.part((b"A\n", b"OK\r\n"), (b"B\n", b"OK\r\n"), (b"FIRE\n", None)).finding("target-died-sigabrt", 3)

    def _early(server, line):
        if line == "A":
            server.die()
            time.sleep(0.15)
    assert world.replay(_early, attempts=1)[0]["verdict"] == "changed"


def test_a_control_that_could_not_run_leaves_no_verdict(world):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    (said,) = world.replay(crash_on("ABORT"), stopping=lambda: world.client.starts == 3 and world.client.stopped == "confirmed")
    assert (said["verdict"], said["reproduced"], said["needs"]) == ("not_run", 3, "") and "may do this by itself" in said["reason"]


def test_a_check_needs_its_case_to_be_played_to_the_end(world):
    world.job.part((b"A\n", b"OK\r\n"), (b"B\n", b"OK\r\n"), (b"GET\n", b"ERR\r\n")).finding("check-x", 3)

    def _crash(server, line):
        if line == "A":
            server.die(139)
            time.sleep(0.15)
    (said,) = world.replay(_crash)
    # The case alone has another answer, and in the sequence the target is gone before it.
    assert said["verdict"] == "changed" and [item["answers"] for item in said["attempts"]] == ["different"] + ["not_compared"] * 3
    assert "in 3 of 3 attempts the target died: SIGSEGV" in said["reason"]
    assert said["reason"].endswith("; with the failing case alone, the target gave another answer than in the campaign")


def test_a_check_against_a_closed_port_is_no_reproduction(world):
    world.job.part((b"GET\n", b"ERR\r\n")).finding("check-x", 1)

    def _close(client):
        client.server.sock.shutdown(socket.SHUT_RDWR)
        client.server.sock.close()
    (said,) = world.replay(lambda server, line: None, setup=_close, attempts=1)
    assert said["verdict"] == "changed" and said["attempts"][0]["answers"] == "not_compared"


def test_a_check_without_a_recorded_answer_cannot_be_judged(world):
    job = world.job
    job.conn = 1
    data = job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=1) + job.frame(qpr.SEND, b"X\n", case=1, transferred=2, requested=2)
    job.ranges[1] = [1, 2]
    job.add(data, 1, 1, 1).finding("check-x", 1)
    (said,) = world.replay(lambda server, line: None)
    assert said["verdict"] == "not_replayable" and "no recorded answer" in said["reason"]


def test_a_stop_in_the_middle_of_an_attempt_drops_it(world):
    world.job.part((b"A\n", b"OK\r\n"), (b"B\n", b"OK\r\n"), (b"GET\n", b"ERR\r\n")).finding("check-x", 3)
    (said,) = world.replay(lambda server, line: None, stopping=lambda: world.client.starts == 2 and "A" in world.server.lines)
    assert said["verdict"] == "not_run" and [item["scope"] for item in said["attempts"]] == ["case"]


@pytest.mark.parametrize("rule, message", [(qpf.NOT_ANSWERING_RULE, b"HANG\n"), ("boofuzz-no-reply", b"MUTE\n")])
def test_a_target_that_never_answers_is_no_reproduction_of_a_silence(world, quick, rule, message):
    world.job.part((b"PING\n", b"OK\r\n"), (message, None)).finding(rule, 2, basis="silent" if "answering" in rule else "in_flight")
    (said,) = world.replay(lambda server, line: b"", attempts=2)
    assert said["verdict"] == "not_replayable" and "its silence says nothing" in said["reason"]


def test_a_slow_target_gets_more_time_than_the_campaign_needed(world):
    job = world.job
    job.conn = 1
    data = b""
    for case, (message, answer) in enumerate(((b"PING\n", b"OK\r\n"), (b"MUTE\n", b"")), 1):
        begin = job.seq + 1
        data += job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=case)
        data += job.frame(qpr.SEND, message, case=case, transferred=len(message), requested=len(message))
        data += job.frame(qpr.RECV, answer, case=case, transferred=len(answer), requested=100, elapsed_us=1_000_000 if answer else 50_000)
        job.ranges[case] = [begin, job.seq]
        job.conn += 1
    job.add(data, 1, 1, 2).finding(qpf.NOT_ANSWERING_RULE, 2, basis="silent")

    def _slow(server, line):
        time.sleep(2.2 if line == "PING" else 0)
        return b"" if line == "MUTE" else None
    assert world.replay(_slow, attempts=1)[0]["verdict"] == "not_reproduced"


def test_a_server_of_one_connection_is_asked_after_the_case_has_closed(world, quick, monkeypatch):
    job = world.job
    job.conn = 1
    data = job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=1)
    for case, (message, answer) in enumerate(((b"PING\n", b"OK\r\n"), (b"MUTE\n", b"")), 1):
        begin = job.seq + 1
        data += job.frame(qpr.SEND, message, case=case, transferred=len(message), requested=len(message))
        data += job.frame(qpr.RECV, answer, case=case, transferred=len(answer), requested=100, elapsed_us=50_000)
        job.ranges[case] = [begin, job.seq]
    job.add(data, 1, 1, 2).finding(qpf.NOT_ANSWERING_RULE, 2, basis="silent")
    one, serve = threading.Lock(), Server.serve

    def _serve(self, conn, lines):
        with one:
            serve(self, conn, lines)
    monkeypatch.setattr(Server, "serve", _serve)
    assert world.replay(lambda server, line: b"" if line == "MUTE" else None, attempts=1)[0]["verdict"] == "not_reproduced"


def test_a_log_that_was_not_read_is_no_negative(world):
    log_job(world.job)
    for setup in (lambda client: setattr(client, "unread", "the driver keeps no log"), lambda client: setattr(client, "logged", False)):
        (said,) = world.replay(lambda server, line: None, setup=setup, attempts=1)
        assert said["verdict"] == "not_replayable" and "could not be read in full" in said["reason"]


@pytest.mark.parametrize("answer", [[b"HEL", b"LO"], [b"HELLO"]])
@pytest.mark.parametrize("sent", [[b"HE", b"LLO"], [b"HELLO"]])
def test_the_pieces_of_an_answer_do_not_matter(world, answer, sent):
    job = world.job
    job.conn = 1
    data = job.frame(qpr.OPEN, b'{"connection":"TCPSocketConnection"}', case=1) + job.frame(qpr.SEND, b"X\n", case=1, transferred=2, requested=2)
    data += b"".join(job.frame(qpr.RECV, piece, case=1, transferred=len(piece), requested=1000) for piece in answer)
    job.ranges[1] = [1, job.seq]
    job.add(data, 1, 1, 1).finding("check-x", 1)

    def _pieces(server, line):
        for piece in sent[:-1]:
            server.conns[-1].sendall(piece)
            time.sleep(0.2)
        return sent[-1]
    (said,) = world.replay(_pieces, attempts=1)
    assert (said["verdict"], said["attempts"][0]["answers"]) == ("reproduced", "same")
    assert world.replay(lambda server, line: b"HELLO!", attempts=1)[0]["verdict"] == "changed"


# --------------------------------------------------------------------------------------------------
# The records.
# --------------------------------------------------------------------------------------------------


def test_records_that_are_gone_are_said_and_found_in_the_state_directory(world, tmp_path):
    job = world.job.part((b"ARM\n", b"OK\r\n"), (b"PING\n", b"OK\r\n")).part((b"FIRE\n", None), first_case=3).finding("target-died-sigabrt", 3)
    moved = tmp_path / "state/segments/seg-000001/part-000001.spr"
    moved.parent.mkdir(parents=True)
    (job.raw / "seg-000001/part-000001.spr").rename(moved)
    (said,) = world.replay(crash_on("FIRE", ["ARM"]))
    assert said["verdict"] == "not_reproduced" and said["sequence"] == "incomplete" and "can be missing" in said["reason"]
    (said,) = world.replay(crash_on("FIRE", ["ARM"]), state_dir=tmp_path / "state")
    assert (said["verdict"], said["needs"], said["sequence"]) == ("reproduced", "sequence", "complete")
    # A file that is not the one of the job is not sent.
    moved.write_bytes(moved.read_bytes().replace(b"ARM", b"RAM"))
    assert world.replay(crash_on("FIRE", ["ARM"]), state_dir=tmp_path / "state")[0]["sequence"] == "incomplete"


def test_a_case_that_is_only_in_the_copies_is_played_from_there(world):
    job = world.job.part((b"ARM\n", b"OK\r\n")).part((b"ABORT\n", None), first_case=2).finding("target-died-sigabrt", 2)
    part = job.raw / "seg-000001/part-000002.spr"
    copy = qpr.encode_frame(qpr.FILE_HEADER, 1, b'{"segment":2}') + (job.raw / "seg-000001/part-000001.spr").read_bytes()
    copy += qpr.encode_frame(qpr.FILE_HEADER, 1, b'{"segment":1}') + part.read_bytes()
    (job.raw / "cases.spr").write_bytes(copy)
    part.unlink()
    (said,) = world.replay(crash_on("ABORT"))
    assert (said["verdict"], said["needs"], said["sequence"]) == ("reproduced", "case", "incomplete") and world.server.starts[0] == ["ABORT"]


@pytest.mark.parametrize("change, reason", [
    (lambda item: item.pop("evidence"), "no traffic records"),
    (lambda item: item.update(rule_id=qpf.THREADS_GONE_RULE), "thread count"),
    (lambda item: item.update(rule_id=qpf.BEYOND_LIMIT_RULE), "names no case"),
    (lambda item: item["evidence"].update(segment="1"), "malformed"),
    (lambda item: item["evidence"].update(segment=7), "not in the job's directory"),
])
def test_what_cannot_be_replayed_says_why(world, change, reason):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    change(world.job.findings[0])
    (said,) = world.replay(crash_on("ABORT"))
    assert said["verdict"] == "not_replayable" and reason in said["reason"] and not world.client.starts


def test_a_message_that_was_cut_is_not_sent(world):
    job = world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    job.change(1, flags=qpr.FLAG_TRUNCATED)
    (said,) = world.replay(crash_on("ABORT"))
    assert said["verdict"] == "not_replayable" and "in full" in said["reason"]


def test_a_message_before_the_case_that_was_cut_is_said(world):
    world.job.part((b"ARM\n", b"OK\r\n")).part((b"FIRE\n", None), first_case=2).finding("target-died-sigabrt", 2)
    world.job.change(1, flags=qpr.FLAG_TRUNCATED, stored=b"AR")
    (said,) = world.replay(crash_on("FIRE", ["ARM"]), attempts=1)
    assert (said["verdict"], said["sequence"]) == ("not_reproduced", "incomplete") and "can be missing" in said["reason"]


def test_all_records_before_the_case_can_be_gone(world):
    job = world.job.part((b"ARM\n", b"OK\r\n")).part((b"FIRE\n", None), first_case=2).finding("target-died-sigabrt", 2)
    (job.raw / "seg-000001/part-000001.spr").unlink()
    (said,) = world.replay(crash_on("FIRE", ["ARM"]), attempts=1)
    assert (said["verdict"], said["sequence"]) == ("not_reproduced", "incomplete") and "can be missing" in said["reason"]


def test_a_line_of_the_log_needs_the_records_of_all_its_cases(world):
    job = world.job.part((b"PING\n", b"OK\r\n")).part((b"LOCK\n", b"OK\r\n"), first_case=2).finding("target-log-lock-error", 1, basis="by_time")
    job.findings[0]["attribution"].update(first_case=1, last_case=2)
    del job.findings[0]["evidence"]
    (job.raw / "seg-000001/part-000002.spr").unlink()
    (said,) = world.replay(log_line("lock-error"))
    assert said["verdict"] == "not_replayable" and "--from-state-dir" in said["reason"]


def test_a_part_that_is_a_symlink_is_missing(world, tmp_path):
    job = world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    path = job.raw / "seg-000001/part-000001.spr"
    path.rename(tmp_path / "elsewhere")
    path.symlink_to(tmp_path / "elsewhere")
    assert world.replay(crash_on("ABORT"))[0]["verdict"] == "not_replayable" and not world.client.starts


def test_another_kind_of_connection_is_refused(world):
    job = world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    path = job.raw / "seg-000001/part-000001.spr"
    data = b"".join(qpr.encode_again(frame._replace(stored=b'{"connection":"UDPSocketConnection"}') if frame.kind == qpr.OPEN else frame)
                    for frame in qpr.read_frames(path))
    path.write_bytes(data)
    job.parts[0]["sha256"] = hashlib.sha256(data).hexdigest()
    assert "not a TCP one" in world.replay(crash_on("ABORT"))[0]["reason"]


def test_the_recorded_pace_keeps_the_pauses(world, monkeypatch):
    clock = iter(range(0, 10**12, 60_000_000))
    monkeypatch.setattr(qpr.time, "monotonic_ns", lambda: next(clock))
    world.job.part((b"PING\n", b"OK\r\n"), (b"ABORT\n", None)).finding("target-died-sigabrt", 2, first=1, basis="silent")
    took = {pace: world.replay(crash_on("ABORT"), pace=pace, attempts=1)[0]["attempts"][0]["seconds"] for pace in ("fast", "recorded")}
    # From the first open to the last send are six records.
    assert took["recorded"] >= 0.3 > took["fast"]


def test_no_time_left_is_no_verdict(world):
    world.job.part((b"ARM\n", b"OK\r\n"), (b"FIRE\n", None)).finding("target-died-sigabrt", 2)
    (said,) = world.replay(crash_on("FIRE", ["ARM"]), stopping=lambda: True)
    assert said["verdict"] == "not_run" and not said["attempts"]
    # The case alone was tried. That does not say that the sequence would not bring it back.
    (said,) = world.replay(crash_on("FIRE", ["ARM"]), stopping=lambda: world.client.starts == 1 and world.client.stopped == "confirmed")
    assert said["verdict"] == "not_run" and "all that led to the case" in said["reason"] and len(said["attempts"]) == 1


def test_fewer_attempts_than_wanted_are_said(world):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    def once():
        return world.client.starts == 1 and world.client.stopped == "confirmed"
    (said,) = world.replay(lambda server, line: None, stopping=once)
    assert said["verdict"] == "not_run" and "after 1 of 3 attempts" in said["reason"]


# --------------------------------------------------------------------------------------------------
# The job, and the host command.
# --------------------------------------------------------------------------------------------------


def run_job(world, tmp_path, monkeypatch, act, *words):
    server = Server(act)
    world.job.port = server.port
    world.job.write()
    out = tmp_path / "out"
    out.mkdir()
    client = Client(server, tmp_path / "target-runner")
    (tmp_path / "meet").mkdir()
    (tmp_path / "target-runner").rename(tmp_path / "meet/runner")
    client.runner = tmp_path / "meet/runner"
    monkeypatch.setattr(qprp.watch, "TargetClient", lambda _directory, _transport: client)
    monkeypatch.setenv("JOB_ID", "again")
    try:
        code = qa_protocol.main(["replay", "--from-job", str(world.job.path), "--target-container", str(tmp_path / "meet"), "--port", str(server.port),
                                 "--protocol", "demo", "--artifacts-dir", str(out), "--heartbeat-file", str(tmp_path / "beats"),
                                 "--settle-seconds", "0.1", *words])
    finally:
        server.down = True
        server.sock.close()
    return code, out, jobs.beats(tmp_path / "beats")


def test_the_summary_needs_no_title_of_a_finding():
    item = {"id": "a", "verdict": "reproduced", "reproduced": 3, "of": 3, "needs": "case", "reason": None}
    result = {"source_job_id": "found", "same_image": True, "same_options": True, "stop_reason": "completed", "budget_reached": False,
              "duration_seconds": 1.0, "results": [item]}
    assert "| reproduced | 3 of 3    |         | case  | a       |" in qprp._markdown(result, [{"id": "a"}, {}])


def test_a_replay_whose_target_cannot_be_read_at_its_end_leaves_a_report_and_no_sarif_file(world, tmp_path, monkeypatch, capfd):
    def fault(*_words):
        raise KeyError("a fault")

    world.job.part((b"PING\n", b"OK\r\n"), (b"ABORT\n", None), (b"BYE\n", b"OK\r\n"))
    world.job.finding("target-died-sigabrt", 2, first_case={"id": "case-0002", "index": 2, "name": "m", "evidence": {}})
    monkeypatch.setattr(Client, "copy_evidence", fault)
    code, out, beats = run_job(world, tmp_path, monkeypatch, crash_on("ABORT"))
    told, base = jobs.told(capfd.readouterr().out), out / "results/protocol-fuzzing"
    assert code == 1 and told == jobs.told(out / "job-report.json") and told["error"]["code"] == beats[-1]["error_code"] == "INTERNAL_ERROR"
    assert told["data"]["replay"]["verdicts"]["reproduced"] == 1 and not list((base / "normalized").glob("*.sarif"))
    assert json.loads((base / "tool-result.json").read_bytes())["status"] == "error"


def test_a_job_reports_what_came_back(world, tmp_path, monkeypatch, capsys):
    world.job.part((b"PING\n", b"OK\r\n"), (b"ABORT\n", None), (b"BYE\n", b"OK\r\n"))
    world.job.finding("target-died-sigabrt", 2, first_case={"id": "case-0002", "index": 2, "name": "m", "evidence": {}}).finding("target-exited", 3)
    code, out, beats = run_job(world, tmp_path, monkeypatch, crash_on("ABORT"))
    base = out / "results/protocol-fuzzing"
    result = json.loads((base / "normalized/protocol-replay.json").read_bytes())
    Draft7Validator(json.loads((ROOT / "schemas/protocol-replay.schema.json").read_bytes())).validate(result)
    assert code == 0 and result["same_image"] and result["same_options"] and result["source_job_id"] == "found"
    said = capsys.readouterr()
    assert said.err.startswith("Replaying 2 findings of job found, up to 3 times each. Ctrl+C ends it early")
    assert said.err.endswith("\n" + (base / "reports/protocol-summary.md").read_text(encoding="utf-8") + "\n")
    assert jobs.report(said.out)["status"] == "success"
    rows = [[cell.strip() for cell in line.split("|")[1:3]] for line in said.err.splitlines() if line.startswith("| ")]
    assert rows[2] == ["reproduced", "3 of 3"] and rows[3][0] == "changed"
    # The sequence of the second has the crash of the first, so its target ended in another way.
    assert [item["verdict"] for item in result["results"]] == ["reproduced", "changed"]
    tool = json.loads((base / "tool-result.json").read_bytes())
    Draft7Validator(json.loads((ROOT / "schemas/tool-result.schema.json").read_bytes())).validate(tool)
    (finding,) = tool["findings"]
    assert finding["confidence"] == "high" and "3 of 3 attempts" in finding["message"] and tool["summary"]["total"] == 1
    assert finding["partial_fingerprints"] == world.job.findings[0]["partial_fingerprints"] and finding["first_case"]["index"] == 2
    sarif = json.loads((base / "normalized/protocol-fuzzing.sarif").read_bytes())
    assert [item["ruleId"] for item in sarif["runs"][0]["results"]] == ["target-died-sigabrt"]
    report = jobs.report(out / "job-report.json")
    assert report["status"] == "success" and "1 reproduced, 1 changed" in report["message"] and (out / "manifest.json").is_file()
    assert beats[-1]["state"] == "completed" and beats[-1]["replay_reproduced"] == 1 and sum(beat["state"] != "running" for beat in beats) == 1


@pytest.mark.parametrize("words, code", [(["--finding", "failure-9"], "REPLAY_FINDING_UNKNOWN"), (["--attempts", "0"], "BAD_REPLAY_OPTION")])
def test_a_wrong_option_ends_the_job_with_an_error(world, tmp_path, monkeypatch, words, code):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    status, out, beats = run_job(world, tmp_path, monkeypatch, crash_on("ABORT"), *words)
    report = jobs.report(out / "job-report.json")
    assert (status, report["status"], report["error_code"], beats[-1]["state"]) == (1, "error", code, "error")
    assert not (out / "results/protocol-fuzzing/normalized/protocol-fuzzing.sarif").exists()


def test_records_that_vanish_cost_one_finding_and_not_the_job(world, tmp_path, monkeypatch):
    job = world.job.part((b"A\n", b"OK\r\n")).part((b"B\n", None), first_case=2).part((b"ABORT\n", None), first_case=3)
    job.finding("target-died-sigabrt", 2).finding("target-died-sigabrt", 3)
    path = job.raw / "seg-000001/part-000002.spr"

    def _delete(server, line):
        if line == "B":
            path.unlink(missing_ok=True)
        if line in ("B", "ABORT"):
            server.die()
    code, out, _ = run_job(world, tmp_path, monkeypatch, _delete)
    result = json.loads((out / "results/protocol-fuzzing/normalized/protocol-replay.json").read_bytes())
    assert code == 0 and [item["verdict"] for item in result["results"]] == ["not_run", "reproduced"]
    assert "could not be read to the end" in result["results"][0]["reason"]


def test_a_target_that_starts_no_more_keeps_the_verdicts_until_then(world, tmp_path, monkeypatch):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1).finding("target-died-sigabrt", 1)
    start = Client.start

    def _start(self, *args, **kwargs):
        if self.starts == 5:  # three attempts, the control and one more attempt
            raise qa_tools.QAToolError("TARGET_START_FAILED", "no")
        return start(self, *args, **kwargs)
    monkeypatch.setattr(Client, "start", _start)
    code, out, beats = run_job(world, tmp_path, monkeypatch, crash_on("ABORT"))
    base = out / "results/protocol-fuzzing"
    result, report = json.loads((base / "normalized/protocol-replay.json").read_bytes()), jobs.report(out / "job-report.json")
    assert (code, report["error_code"], beats[-1]["state"]) == (1, "TARGET_START_FAILED", "error")
    assert [(item["verdict"], item["of"]) for item in result["results"]] == [("reproduced", 3), ("not_run", 1)]
    assert "may do this by itself" in result["results"][1]["reason"]
    assert json.loads((base / "tool-result.json").read_bytes())["status"] == "error" and not (base / "normalized/protocol-fuzzing.sarif").exists()


@pytest.mark.parametrize("change", [{"attribution": "x"}, {"partial_fingerprints": "x"}, {"attribution": {"first_case": "1"}},
                                    {"fields": json.loads("[" * 900 + "]" * 900)}])
def test_a_malformed_finding_is_an_error_with_a_report(world, tmp_path, monkeypatch, change):
    world.job.part((b"A\n", None)).finding("target-exited", 1)
    world.job.findings[0].update(change)
    code, out, _ = run_job(world, tmp_path, monkeypatch, lambda server, line: None)
    assert code == 1 and jobs.report(out / "job-report.json")["error_code"] == "REPLAY_SOURCE_INVALID"


def test_a_report_that_is_nested_too_deeply_is_refused(world, tmp_path, monkeypatch):
    world.job.part((b"A\n", None)).finding("target-exited", 1)
    write = Job.write

    def _write(self):
        write(self)
        for name in ("results/protocol-fuzzing/tool-result.json", "job-report.json"):
            (self.path / name).write_text("[" * 200_000 + "]" * 200_000)
        return self
    monkeypatch.setattr(Job, "write", _write)
    code, out, _ = run_job(world, tmp_path, monkeypatch, lambda server, line: None)
    assert code == 1 and jobs.report(out / "job-report.json")["error_code"] == "REPLAY_SOURCE_INVALID"
    with pytest.raises(qa_tools.QAToolError, match="nested too deeply"):
        qpt._replay_words(host_args(world.job), [])


def test_a_finding_is_named_by_its_id_or_its_fingerprint(world):
    world.job.part((b"A\n", None)).finding("target-exited", 1).finding("target-died-sigabrt", 1)
    items = world.job.findings
    assert qprp.chosen(items, []) == items and qprp.chosen(items, ["failure-1", f"{1:064x}"]) == [items[1]]


def host_args(job, **more):
    return argparse.Namespace(from_job=job.path, from_state_dir=None, **more)


def test_the_host_takes_the_port_and_the_protocol_from_the_job(world, tmp_path):
    world.job.port = 9123
    world.job.write()
    assert qpt._replay_words(host_args(world.job), ["--attempts", "5"]) == ["--port", "9123", "--protocol=demo", "--attempts", "5"]
    with pytest.raises(qa_tools.QAToolError, match="sets --target-container itself"):
        qpt._replay_words(host_args(world.job), ["--target-container", "/x"])
    for words in (["--port", "1"], ["--port=1"], ["--protocol=x"]):
        with pytest.raises(qa_tools.QAToolError, match="takes --port"):
            qpt._replay_words(host_args(world.job), words)
    (world.job.path / "job-report.json").write_text('{"campaign": {"protocol": "x", "target_port": 1}}')
    with pytest.raises(qa_tools.QAToolError, match="container of its own"):
        qpt._replay_words(host_args(world.job), [])
    (world.job.path / "job-report.json").write_text('{"job_id": "x"}')
    with pytest.raises(qa_tools.QAToolError, match="ended well") as caught:
        qpt._replay_words(host_args(world.job), [])
    assert caught.value.code == "REPLAY_SOURCE_INVALID"
