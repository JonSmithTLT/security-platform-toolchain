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
        self.signals_sha256, self.stop_code = SIGNALS, None
        runner.mkdir(exist_ok=True)

    def state(self):
        ended = self.server.ended is not None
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
        if self.server.log:
            marks = [{"name": name, "source": "output", "line": 1, "since": when, "at": when} for name, when in self.server.log]
            counts = {name: sum(name == other for other, _ in self.server.log) for name, _ in self.server.log}
            with (self.runner / handshake.SIGNALS_NAME).open("a") as lines:
                lines.write(json.dumps({"start": self.starts, "marks": marks, "counts": counts, "threads": None}) + "\n")
        code = self.stop_code if self.server.ended is None else self.server.ended
        return {"start": self.starts, "by_itself": code is not None, "exit_code": code or 0, "oom": False}

    def check_runner(self):
        pass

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
            data += self.frame(qpr.OPEN, b'{"connection":"tcp"}', case=number)
            data += self.frame(qpr.SEND, message, case=number, traffic=qpr.FUZZ, transferred=len(message), requested=len(message))
            if isinstance(answer, OSError):
                data += self.frame(qpr.IO_ERROR, b'{"operation":"recv","error":"ConnectionResetError","errno":104}\n', case=number, requested=100)
            else:
                data += self.frame(qpr.RECV, answer or b"", case=number, transferred=len(answer or b""), requested=10000, elapsed_us=50_000)
            data += self.frame(qpr.CLOSE, b"{}", case=number)
            self.ranges[number] = [begin, self.seq]
        name = f"seg-000001/part-{len(self.parts) + 1:06d}.spr"
        (self.raw / name).write_bytes(data)
        self.parts.append({"n": len(self.parts) + 1, "first": first, "last": self.seq, "sha256": hashlib.sha256(data).hexdigest(), "file": name})
        return self

    def finding(self, rule, case, first=None, basis="in_flight", **more):
        ref = {"segment": 1, "part": 1, "offset": 0, "records": self.ranges[case], "sequence_from": 1, "sequence": "complete", "clean_start": "clean",
               "gaps": 0, "file": "raw/segments/cases.spr", "file_omitted": "", "file_sha256": "a" * 64}
        self.findings.append({
            "id": f"failure-{len(self.findings)}", "title": "T", "severity": "high", "rule_id": rule, "message": "m", "evidence": ref,
            "attribution": {"basis": basis, "first_case": first or case, "last_case": case, "start": 1},
            "partial_fingerprints": {qpf.FINGERPRINT_NAME: f"{len(self.findings):064x}"}, **more})
        return self

    def write(self):
        index = {"files": [{"file": part["file"], "sha256": part["sha256"]} for part in self.parts],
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
    assert world.server.lines == ["ABORT"] and world.client.starts == 3
    assert {item["ended"] for item in said["attempts"]} == {"target-died-sigabrt"}


def test_a_crash_that_needs_an_earlier_message_needs_the_sequence(world):
    world.job.part((b"ARM\n", b"OK\r\n"), (b"PING\n", b"OK\r\n")).part((b"FIRE\n", None), first_case=3).finding("target-died-sigabrt", 3)
    (said,) = world.replay(crash_on("FIRE", ["ARM"]))
    assert (said["verdict"], said["needs"], said["reproduced"], said["of"]) == ("reproduced", "sequence", 3, 3)
    assert outcomes(said) == [("case", "not_reproduced")] + [("sequence", "reproduced")] * 3
    assert world.server.lines == ["ARM", "PING", "FIRE"]


def test_a_target_without_the_bug_is_not_reproduced(world):
    world.job.part((b"PING\n", b"OK\r\n"), (b"ABORT\n", None)).finding("target-died-sigabrt", 2)
    (said,) = world.replay(lambda server, line: None)
    assert (said["verdict"], said["needs"], said["reproduced"], said["of"], said["reason"]) == ("not_reproduced", "", 0, 3, "")
    assert outcomes(said) == [("case", "not_reproduced")] + [("sequence", "not_reproduced")] * 3


def test_another_end_is_a_change_and_no_reproduction(world):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    (said,) = world.replay(lambda server, line: server.die(139))
    assert said["verdict"] == "changed" and said["attempts"][0]["ended"] == "target-died-sigsegv" and said["reproduced"] == 0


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
    assert world.server.lines == ["HANG", "NEXT"] + ["PING"] * qprp.KNOWN_GOOD_TRIES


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
    assert world.server.lines == ["LOCK", "PING"]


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
    # The answers are in raw/, and nowhere else.
    kept = json.loads((tmp_path / "raw/answers.jsonl").read_text().splitlines()[0])
    assert [bytes.fromhex(kept[side][0]["hex"]) for side in ("campaign", "replay")] == [b"ERR secret-1\r\n", b"ERR secret-2\r\n"]
    assert "secret" not in json.dumps(said)


def test_a_reset_connection_is_compared_as_such(world):
    def _reset(server, line):
        server.conns[-1].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
        server.conns[-1].close()
    world.job.part((b"RST\n", ConnectionResetError())).finding("boofuzz-connection-reset", 1)
    assert world.replay(_reset, attempts=1)[0]["verdict"] == "reproduced"
    assert world.replay(lambda server, line: None, attempts=1)[0]["verdict"] == "changed"


# --------------------------------------------------------------------------------------------------
# The records.
# --------------------------------------------------------------------------------------------------


def test_records_that_are_gone_are_said_and_found_in_the_state_directory(world, tmp_path):
    job = world.job.part((b"ARM\n", b"OK\r\n"), (b"PING\n", b"OK\r\n")).part((b"FIRE\n", None), first_case=3).finding("target-died-sigabrt", 3)
    moved = tmp_path / "state/segments/seg-000001/part-000001.spr"
    moved.parent.mkdir(parents=True)
    (job.raw / "seg-000001/part-000001.spr").rename(moved)
    (said,) = world.replay(crash_on("FIRE", ["ARM"]))
    assert said["verdict"] == "not_reproduced" and said["sequence"] == "incomplete"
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
    assert (said["verdict"], said["needs"], said["sequence"]) == ("reproduced", "case", "incomplete") and world.server.lines == ["ABORT"]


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
    data = b"".join(qpr.encode_again(frame._replace(flags=qpr.FLAG_TRUNCATED if frame.kind == qpr.SEND else 0))
                    for frame in qpr.read_frames(job.raw / "seg-000001/part-000001.spr"))
    (job.raw / "seg-000001/part-000001.spr").write_bytes(data)
    job.parts[0]["sha256"] = hashlib.sha256(data).hexdigest()
    (said,) = world.replay(crash_on("ABORT"))
    assert said["verdict"] == "not_replayable" and "in full" in said["reason"]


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
    monkeypatch.setattr(qprp.watch, "TargetClient", lambda _directory: client)
    monkeypatch.setenv("JOB_ID", "again")
    try:
        code = qa_protocol.main(["replay", "--from-job", str(world.job.path), "--target-container", str(tmp_path / "meet"), "--port", str(server.port),
                                 "--protocol", "demo", "--artifacts-dir", str(out), "--heartbeat-file", str(tmp_path / "beats"),
                                 "--settle-seconds", "0.1", *words])
    finally:
        server.down = True
        server.sock.close()
    return code, out, [json.loads(line) for line in (tmp_path / "beats").read_text().splitlines()]


def test_a_job_reports_what_came_back(world, tmp_path, monkeypatch):
    world.job.part((b"PING\n", b"OK\r\n"), (b"ABORT\n", None), (b"BYE\n", b"OK\r\n"))
    world.job.finding("target-died-sigabrt", 2, first_case={"id": "case-0002", "index": 2, "name": "m", "evidence": {}}).finding("target-exited", 3)
    code, out, beats = run_job(world, tmp_path, monkeypatch, crash_on("ABORT"))
    base = out / "results/protocol-fuzzing"
    result = json.loads((base / "normalized/protocol-replay.json").read_bytes())
    Draft7Validator(json.loads((ROOT / "schemas/protocol-replay.schema.json").read_bytes())).validate(result)
    assert code == 0 and result["same_image"] and result["same_options"] and result["source_job_id"] == "found"
    # The sequence of the second has the crash of the first, so its target ended in another way.
    assert [item["verdict"] for item in result["results"]] == ["reproduced", "changed"]
    tool = json.loads((base / "tool-result.json").read_bytes())
    Draft7Validator(json.loads((ROOT / "schemas/tool-result.schema.json").read_bytes())).validate(tool)
    (finding,) = tool["findings"]
    assert finding["confidence"] == "high" and "3 of 3 attempts" in finding["message"] and tool["summary"]["total"] == 1
    assert finding["partial_fingerprints"] == world.job.findings[0]["partial_fingerprints"] and finding["first_case"]["index"] == 2
    sarif = json.loads((base / "normalized/protocol-fuzzing.sarif").read_bytes())
    assert [item["ruleId"] for item in sarif["runs"][0]["results"]] == ["target-died-sigabrt"]
    report = json.loads((out / "job-report.json").read_bytes())
    Draft7Validator(json.loads((ROOT / "schemas/job-report.schema.json").read_bytes())).validate(report)
    assert report["status"] == "success" and "1 reproduced, 1 changed" in report["message"] and (out / "manifest.json").is_file()
    assert beats[-1]["state"] == "completed" and beats[-1]["replay_reproduced"] == 1 and sum(beat["state"] != "running" for beat in beats) == 1


@pytest.mark.parametrize("words, code", [(["--finding", "failure-9"], "REPLAY_FINDING_UNKNOWN"), (["--attempts", "0"], "BAD_REPLAY_OPTION")])
def test_a_wrong_option_ends_the_job_with_an_error(world, tmp_path, monkeypatch, words, code):
    world.job.part((b"ABORT\n", None)).finding("target-died-sigabrt", 1)
    status, out, beats = run_job(world, tmp_path, monkeypatch, crash_on("ABORT"), *words)
    report = json.loads((out / "job-report.json").read_bytes())
    assert (status, report["status"], report["error_code"], beats[-1]["state"]) == (1, "error", code, "error")
    assert not (out / "results/protocol-fuzzing/normalized/protocol-fuzzing.sarif").exists()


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
    with pytest.raises(qa_tools.QAToolError, match="takes --port"):
        qpt._replay_words(host_args(world.job), ["--port", "1"])
    (world.job.path / "job-report.json").write_text('{"job_id": "x"}')
    with pytest.raises(qa_tools.QAToolError, match="ended well") as caught:
        qpt._replay_words(host_args(world.job), [])
    assert caught.value.code == "REPLAY_SOURCE_INVALID"
