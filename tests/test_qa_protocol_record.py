"""Offline tests for qa-protocol's traffic records and campaign state (commands/qa_protocol_record.py).

A small stand-in for boofuzz's session drives the real case logger, connection wrapper and store. The tests
at the end run the whole command in real processes against a real socket, with a fake boofuzz, and kill it.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
import random
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import textwrap
import threading
import time
import types
from pathlib import Path

import jobs
import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol  # noqa: E402
import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_record as qpr  # noqa: E402
import qa_tools  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX files, locks and signals")

IDENTITY = {
    "protocol": "kv", "mode": "fault", "script_sha256": "ab" * 32, "boofuzz_version": "0.4.2", "python": "3.11",
    "transport": "tcp", "host": "127.0.0.1", "port": 0, "numbering": 1,
}
LITERALS = ("bad reply: ", "no reply")
CLEAN = {"state": "clean", "reason": "started_by_spt", "port": 9, "at": "", "target_sha256": "",
         "probes": [{"purpose": "ready", "at": "2026-01-01T00:00:00+00:00"}]}
EXTERNAL = {"state": "unknown", "reason": "external_target", "port": 9, "at": "", "target_sha256": "", "probes": []}


class Wire:
    """A connection in memory with boofuzz's four methods."""

    def __init__(self):
        self.reply = b"OK\r\n"
        self.accepts = None
        self.error: BaseException | None = None
        self.closed = 0

    def open(self):
        if self.error is not None:
            raise self.error

    def close(self):
        self.closed += 1

    def send(self, data):
        if self.error is not None:
            raise self.error
        return len(data) if self.accepts is None else self.accepts(data)

    def recv(self, max_bytes):
        if self.error is not None:
            raise self.error
        return self.reply

    @property
    def info(self):
        return "in memory"


class Job:
    """One job of a campaign, driven by hand: what the run command and the session child do, in one process."""

    def __init__(self, base, name, *, resume=True, start=CLEAN, recording=True, stateful=True, max_bytes=1 << 30,
                 artifact_max_bytes=1 << 30, identity=IDENTITY, run=True):
        (base / "state").mkdir(exist_ok=True)
        self.out = base / f"out-{name}"
        self.out.mkdir()
        self.dir = base / "state"
        self.state = qpr.CampaignState(
            state_dir=self.dir if stateful else None, work_dir=self.out, artifact_dir=self.out / "segments",
            recording=recording, max_bytes=max_bytes, artifact_max_bytes=artifact_max_bytes, job_id=name)
        try:
            self.state.acquire()
            self.state.load(identity, resume=resume)
            self.state.recover(qpf.FailureGroups("kv", LITERALS, self.state.doc["known_failures"]))
            if not run:
                return
            self.state.check_room(external=start is EXTERNAL)
            self.index = self.state.doc["last_case_index"] + 1
            self.state.begin()
            self.state.plan(self.out / "plan.json", start)
            self.store = qpr.store_from_plan(self.out / "plan.json")
            self.log = io.StringIO()
            self.wire = Wire()
            self.tracker = qa_protocol._CaseTracker(
                self.log, None, self.index, qpf.FailureGroups("kv", LITERALS, self.state.doc["known_failures"]), self.store)
            self.session = types.SimpleNamespace(
                total_mutant_index=0, targets=[types.SimpleNamespace(_target_connection=self.wire)])
            self.tracker.session = self.session
            self.store.facts = self.tracker.state_facts
            self.store.begin()
        except BaseException:
            self.state.release()
            raise

    @property
    def conn(self):
        return self.session.targets[0]._target_connection

    def case(self, fails=(), *, data=b"SET a", close=True, skip_to=None):
        index, self.index = self.index, self.index + 1
        self.session.total_mutant_index = index
        self.tracker.open_test_case("", f"kv:[kv.key:{index}]", index)
        self.conn.open()
        self.conn.send(data)
        self.tracker.log_send(data)
        self.conn.recv(100)
        for text in fails:
            self.tracker.log_fail(text)
        self.conn.close()
        if skip_to is not None:
            self.session.total_mutant_index, self.index = skip_to - 1, skip_to
        if close:
            self.tracker.close_test_case()
        return index

    def dead(self, tries=3):
        """The next case finds no target: boofuzz tries to connect again until it gives up."""
        index = self.index
        self.session.total_mutant_index = index
        self.tracker.open_test_case("", f"kv:[kv.key:{index}]", index)
        self.wire.error = ConnectionRefusedError(errno.ECONNREFUSED, "refused")
        for _ in range(tries):
            with pytest.raises(ConnectionRefusedError):
                self.conn.open()
            self.tracker.log_info(qa_protocol.DEFAULT_CONN_RETRY_TEXT)

    def kill(self):
        """What SIGKILL leaves: files as they are, and no lock."""
        if self.store._fd >= 0:
            os.close(self.store._fd)
        self.state.release()

    def summary(self):
        cases, last = self.tracker.finished_counts(self.session)
        return {"test_case_count": cases, "failure_count": self.tracker.failures, "last_case_index": last,
                "failing_case_ids": self.tracker.failing_ids, "failing_cases": self.tracker.failing_cases,
                "failure_groups": json.loads(json.dumps(self.tracker.groups.export())),
                "target_lost": self.tracker.target_lost}

    def end(self, stop_reason="completed"):
        if self.tracker.target_unreachable:
            self.tracker.lose_target()
        self.store.finish()
        self.state.after_session(not self.store.error, qpf.FailureGroups("kv", LITERALS))
        counts = json.loads(json.dumps(self.summary()))
        self.state.ended(stop_reason, counts, run_count=self.state.doc["run_count"] + 1, last_job_id=self.state.job_id,
                         exhausted=False)
        refs = qa_protocol._evidence_refs([counts, *self.state.carried])
        copied = self.state.export_evidence(refs)
        if stop_reason != "error":
            self.state.reported()
        self.state.release()
        return counts, copied


def frames(path, start=0):
    report = qpr.ReadReport()
    return list(qpr.read_frames(path, start, report)), report


def parts(base):
    return sorted((base / "state/segments").glob("seg-*/part-*.spr"))


def records(base):
    return [frame for path in parts(base) for frame in frames(path)[0]]


def saved(base):
    return json.loads((base / "state/protocol-state.json").read_text())


def failing(block):
    return [int(case["id"].removeprefix("case-")) for case in block["failing_cases"]]


# --------------------------------------------------------------------------------------------------
# The format.
# --------------------------------------------------------------------------------------------------


def test_a_frame_reads_back_with_every_field(tmp_path):
    big = os.urandom(1 << 20)
    text = b"GET " + b"A" * 5000
    path = tmp_path / "x.spr"
    path.write_bytes(
        qpr.encode_frame(qpr.SEND, 7, b"\x00\xff raw", traffic=qpr.FUZZ, flags=qpr.FLAG_UNKNOWN, case=1 << 40, conn=3,
                         transferred=2, requested=6, elapsed_us=12)
        + qpr.encode_frame(qpr.RECV, 8, text) + qpr.encode_frame(qpr.RECV, 9, big))
    (one, two, three), report = frames(path)
    assert (one.kind, one.traffic, one.flags, one.seq, one.case, one.conn) == (qpr.SEND, qpr.FUZZ, 4, 7, 1 << 40, 3)
    assert (one.transferred, one.requested, one.elapsed_us, one.body()) == (2, 6, 12, b"\x00\xff raw")
    assert abs(one.utc_ns - time.time_ns()) < 60 * 10**9
    # Compressed only when that is smaller.
    assert two.flags & qpr.FLAG_ZLIB and two.size < 200 and two.body() == text
    assert not three.flags & qpr.FLAG_ZLIB and three.body() == big
    assert (report.torn_bytes, report.damaged_records, report.size) == (0, 0, path.stat().st_size)
    assert [qpr.encode_again(frame) for frame in (one, two, three)] == [
        path.read_bytes()[frame.offset:frame.offset + frame.size] for frame in (one, two, three)]


def test_a_huge_message_is_cut_and_marked(tmp_path, monkeypatch):
    monkeypatch.setattr(qpr, "MESSAGE_BYTES", 1000)
    job = Job(tmp_path, "a", resume=False)
    job.case(data=bytes(range(256)) * 20)
    job.end()
    sent, = [frame for frame in records(tmp_path) if frame.kind == qpr.SEND]
    assert sent.flags & qpr.FLAG_TRUNCATED and len(sent.body()) == 1000
    assert (sent.transferred, sent.requested) == (5120, 5120) and job.store.counts["messages_truncated"] == 1


def test_a_torn_last_record_is_reported_at_every_length(tmp_path):
    whole = [qpr.encode_frame(qpr.SEND, seq, b"data %d" % seq) for seq in (1, 2, 3)]
    path = tmp_path / "x.spr"
    for cut in range(len(whole[2])):
        path.write_bytes(b"".join(whole[:2]) + whole[2][:cut])
        found, report = frames(path)
        assert [frame.seq for frame in found] == [1, 2] and report.torn_bytes == cut and report.damaged_records == 0
    path.write_bytes(b"")
    assert frames(path)[0] == []


def test_damage_in_the_middle_is_counted_and_reading_goes_on(tmp_path):
    whole = [qpr.encode_frame(qpr.SEND, seq, b"data %d SPR1" % seq) for seq in range(1, 6)]
    data = bytearray(b"".join(whole))
    data[len(whole[0]) + 70] ^= 1
    data[len(whole[0]) + len(whole[1]) + 5] ^= 1
    path = tmp_path / "x.spr"
    path.write_bytes(data)
    found, report = frames(path)
    assert [frame.seq for frame in found] == [1, 4, 5]
    assert report.damaged_records == 2 and report.damaged_bytes == len(whole[1]) + len(whole[2]) and report.torn_bytes == 0


def test_a_compressed_body_that_grows_too_large_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "x.spr"
    path.write_bytes(qpr.encode_frame(qpr.SEND, 1, b"A" * 100_000))
    monkeypatch.setattr(qpr, "MESSAGE_BYTES", 50_000)
    frame, = frames(path)[0]
    with pytest.raises(ValueError, match="larger than any message"):
        frame.body()


def test_the_records_command_shows_bytes_only_when_asked(tmp_path, capsys):
    job = Job(tmp_path, "a", resume=False)
    job.case(["bad reply: secret-text"], data=b"secret-bytes")
    job.case()
    job.end()
    path, = parts(tmp_path)
    assert qa_protocol.main(["records", "--file", str(path)]) == 0
    plain = capsys.readouterr().out
    lines = [json.loads(line) for line in plain.splitlines()]
    assert lines[0]["kind"] == "file-header" and lines[-1]["summary"]["records"] == len(lines) - 1
    assert "secret" not in plain and b"secret".hex() not in plain
    assert qa_protocol.main(["records", "--file", str(path), "--case", "1", "--hex"]) == 0
    shown = capsys.readouterr().out
    assert b"secret-bytes".hex() in shown and "bad reply: secret-text" in shown
    assert {line.get("case") for line in map(json.loads, shown.splitlines()[:-1])} == {1}
    other = tmp_path / "other"
    other.write_bytes(b"not records")
    assert qa_protocol.main(["records", "--file", str(other)]) == 1 and "does not start with" in capsys.readouterr().err
    (tmp_path / "link").symlink_to(path)
    assert qa_protocol.main(["records", "--file", str(tmp_path / "link")]) == 1


# --------------------------------------------------------------------------------------------------
# The connection.
# --------------------------------------------------------------------------------------------------


class SocketWire:
    """boofuzz's own way to send: TCP send() may take less than it is given, and UDP sends are cut."""

    def __init__(self, sock, limit=None):
        self._sock, self._limit = sock, limit

    def open(self):
        pass

    def close(self):
        self._sock.close()

    def send(self, data):
        return self._sock.send(data[:self._limit])

    def recv(self, max_bytes):
        return self._sock.recv(max_bytes)


def _traffic(base, *kinds):
    return [frame for frame in records(base) if frame.kind in (kinds or (qpr.SEND, qpr.RECV, qpr.IO_ERROR))]


def test_a_partial_send_records_only_what_the_socket_took(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    ours, theirs = socket.socketpair()
    ours.setblocking(False)
    job.session.targets[0]._target_connection = SocketWire(ours)
    data = os.urandom(8 << 20)
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    count = job.conn.send(data)
    assert 0 < count < len(data)
    received = b""
    while len(received) < count:
        received += theirs.recv(1 << 20)
    job.kill()
    sent, = _traffic(tmp_path)
    assert sent.body() == received == data[:count]
    assert (sent.transferred, sent.requested) == (count, len(data)) and job.store.counts["sends_partial"] == 1
    theirs.close()
    ours.close()


def test_a_udp_message_that_is_too_long_records_the_part_that_was_sent(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    ours, theirs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    theirs.bind(("127.0.0.1", 0))
    ours.connect(theirs.getsockname())
    job.session.targets[0]._target_connection = SocketWire(ours, 65_507)
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    job.conn.open()
    job.conn.send(data=os.urandom(70_000))
    job.kill()
    sent, = _traffic(tmp_path)
    assert sent.body() == theirs.recv(1 << 17) and (sent.transferred, sent.requested) == (65_507, 70_000)
    opened, = _traffic(tmp_path, qpr.OPEN)[-1:]
    assert opened.info()["local"] is True  # opening a UDP socket is nothing that the target sees
    ours.close()
    theirs.close()


def test_a_send_without_a_count_has_an_unknown_outcome(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    for answer in (None, 99, True):
        job.wire.accepts = lambda _data, answer=answer: answer
        job.case(data=b"abc")
    job.kill()
    for sent in _traffic(tmp_path, qpr.SEND):
        assert sent.flags & qpr.FLAG_UNKNOWN and (sent.body(), sent.transferred, sent.requested) == (b"abc", 0, 3)
    assert job.store.counts["outcomes_unknown"] == 3


def test_errors_pass_through_unchanged_with_the_attempted_bytes_recorded(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    job.conn.open()
    job.wire.error = error = ConnectionResetError(errno.ECONNRESET, "secret-reason")
    for call in (lambda: job.conn.send(data=b"abc"), lambda: job.conn.recv(max_bytes=5)):
        with pytest.raises(ConnectionResetError) as caught:
            call()
        assert caught.value is error
    job.kill()
    sent, received = _traffic(tmp_path)
    assert sent.info() == {"operation": "send", "error": "ConnectionResetError", "errno": errno.ECONNRESET}
    assert sent.body().endswith(b"\nabc") and (sent.transferred, sent.requested) == (0, 3)
    assert received.info()["operation"] == "recv" and received.requested == 5
    assert b"secret-reason" not in b"".join(path.read_bytes() for path in parts(tmp_path))


def test_the_wrapper_is_the_connection_for_everything_else(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    job.case()
    assert isinstance(job.conn, qpr.RecordingConnection) and job.conn.info == "in memory"
    job.conn.reply = b"other"
    assert job.wire.reply == b"other" and job.store.connection_class == "Wire"
    # A script replaces the connection: the next case records the new one.
    job.session.targets[0]._target_connection = Wire()
    job.case(data=b"through the new one")
    assert isinstance(job.conn, qpr.RecordingConnection)
    job.kill()
    assert _traffic(tmp_path, qpr.SEND)[-1].body() == b"through the new one"


def test_repeated_failed_opens_are_folded_and_counted(tmp_path, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(qpr.time, "monotonic", lambda: clock[0])
    job = Job(tmp_path, "a", resume=False)
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    job.wire.error = ConnectionRefusedError(errno.ECONNREFUSED, "refused")
    for _ in range(1000):
        clock[0] += 0.5
        with pytest.raises(ConnectionRefusedError):
            job.conn.open()
    job.wire.error = None
    job.conn.open()
    job.kill()
    failed = _traffic(tmp_path, qpr.OPEN_FAILED)
    assert sum(frame.info()["repeated"] for frame in failed) == 1000 and 40 < len(failed) < 70
    assert {frame.info()["error"] for frame in failed} == {"ConnectionRefusedError"}


def test_a_close_is_recorded_once(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    job.case()
    job.conn.close()
    job.conn.close()
    job.end()
    mine = [frame for frame in _traffic(tmp_path, qpr.OPEN, qpr.CLOSE) if frame.traffic != qpr.PROBE]
    assert [frame.kind for frame in mine] == [qpr.OPEN, qpr.CLOSE] and job.wire.closed == 3


def test_a_stop_between_a_call_and_its_record_leaves_an_unknown_outcome(tmp_path):
    job = Job(tmp_path, "a", resume=False)

    def _stopped(_data):
        raise KeyboardInterrupt

    job.wire.accepts = _stopped
    with pytest.raises(KeyboardInterrupt):
        job.case(data=b"maybe sent")
    job.tracker.force_stop()
    job.tracker.end_case()
    job.store.finish()
    job.kill()
    sent, = _traffic(tmp_path, qpr.SEND)
    assert sent.flags & qpr.FLAG_UNKNOWN and sent.body() == b"maybe sent"
    ended, = _traffic(tmp_path, qpr.CASE_END)
    assert ended.flags & qpr.FLAG_INTERRUPTED and ended.info() == {"verdict": "interrupted", "next": 1, "counted": False}


def test_the_store_is_busy_exactly_while_it_writes(tmp_path, monkeypatch):
    job = Job(tmp_path, "a", resume=False)
    seen = []
    real = os.write

    def _write(fd, data):
        if fd == job.store._fd:
            seen.append(job.tracker.busy)
        return real(fd, data)

    monkeypatch.setattr(qpr.os, "write", _write)
    job.case(["no reply"])
    monkeypatch.undo()
    job.kill()
    assert len(seen) == 7 and all(seen) and job.tracker.busy is False and job.store.busy == 0


def test_every_record_says_whose_traffic_it_is(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    session = job.session
    session.transmit_normal = lambda: job.conn.send(b"prep")
    session.transmit_fuzz = lambda: job.conn.send(b"fuzz")
    qpr.label_traffic(session, job.store)
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    job.conn.open()
    session.transmit_normal()
    session.transmit_fuzz()
    job.conn.send(b"callback")
    worker = threading.Thread(target=lambda: job.conn.send(b"thread"))
    worker.start()
    worker.join()
    job.kill()
    assert [(frame.body(), frame.traffic) for frame in _traffic(tmp_path)] == [
        (b"prep", qpr.PREP), (b"fuzz", qpr.FUZZ), (b"callback", qpr.CALLBACK), (b"thread", qpr.CALLBACK)]
    names = [qpr.describe_frame(frame, "", False)["traffic"] for frame in _traffic(tmp_path)]
    assert names == ["fuzz", "fuzz", "probe", "probe"]
    probes = [frame for frame in records(tmp_path) if frame.traffic == qpr.PROBE]
    assert [frame.kind for frame in probes] == [qpr.OPEN, qpr.CLOSE] and probes[0].info()["purpose"] == "ready"


# --------------------------------------------------------------------------------------------------
# Kill and resume.
# --------------------------------------------------------------------------------------------------


def test_a_resume_after_a_normal_end_carries_nothing(tmp_path):
    job = Job(tmp_path, "a", resume=False)
    for fails in ([], ["no reply"], []):
        job.case(fails)
    counts, _copied = job.end()
    assert counts["last_case_index"] == 3 and counts["failure_count"] == 1
    later = Job(tmp_path, "b")
    assert later.state.carried == [] and later.index == 4
    later.case()
    later.end()
    segments = saved(tmp_path)["segments"]
    # SPT started the target twice: two segments, each with a clean start.
    assert [(s["id"], s["start"]["state"], s["ended"]["reason"]) for s in segments] == [
        (1, "clean", "job_end"), (2, "clean", "job_end")]


def test_files_are_for_the_owner_only(tmp_path):
    old = os.umask(0)
    try:
        job = Job(tmp_path, "a", resume=False)
        job.case(["no reply"])
        job.end()
    finally:
        os.umask(old)
    assert (tmp_path / "state/segments/cases-000001.spr").is_file()
    for root in (tmp_path / "state/segments", tmp_path / "out-a/segments"):
        for path in [root, *root.rglob("*")]:
            if path.name != "index.json":
                assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600), path
    assert stat.S_IMODE((tmp_path / "state/protocol-state.json").stat().st_mode) == 0o600


def _truth(state_dir):
    """What the records of a snapshot say, read without the recovery code."""
    failed, checks, opened, open_case, after = [], set(), 0, None, 1
    for path in sorted((state_dir / "segments").glob("seg-*/part-*.spr")) if (state_dir / "segments").is_dir() else []:
        for frame in frames(path)[0]:
            if frame.kind == qpr.CASE_BEGIN and not frame.flags & qpr.FLAG_CONTINUED:
                opened, open_case = opened + 1, frame.case
            elif frame.kind == qpr.FAIL:
                checks.add((frame.case, frame.text().split(":")[0]))
                if frame.case not in failed:
                    failed.append(frame.case)
            elif frame.kind == qpr.CASE_END and not frame.flags & qpr.FLAG_CONTINUED:
                after, open_case = max(after, frame.info()["next"]), None
    if open_case is not None and open_case in failed:
        after, open_case = open_case + 1, None
    return failed, len(checks), opened - (open_case is not None), after


@pytest.mark.parametrize("torn", [0, 1, 40])
@pytest.mark.parametrize("checkpoint_seconds", [0.0, 3600.0])
def test_a_kill_after_any_record_loses_nothing_that_was_recorded(tmp_path, monkeypatch, torn, checkpoint_seconds):
    """A copy of the state directory after every write is what a kill at that moment leaves."""
    monkeypatch.setattr(qpr, "MAX_PART_BYTES", 1500)
    monkeypatch.setattr(qpr, "CHECKPOINT_SECONDS", checkpoint_seconds)
    monkeypatch.setattr(qpr, "FAILURE_CHECKPOINT_SECONDS", checkpoint_seconds)
    base = tmp_path / "live"
    base.mkdir()
    job = Job(base, "a", resume=False)
    shots: list[Path] = []

    def _shot():
        copy = tmp_path / f"shot-{len(shots)}"
        shutil.copytree(base / "state", copy / "state")
        shots.append(copy)

    real_frame, real_replace = job.store._frame, qpr.replace_json

    def _frame(*args, **kwargs):
        seq = real_frame(*args, **kwargs)
        _shot()
        return seq

    def _replace(*args):
        real_replace(*args)
        _shot()

    monkeypatch.setattr(job.store, "_frame", _frame)
    monkeypatch.setattr(qpr, "replace_json", _replace)
    job.case()
    job.case(["no reply", "bad reply: 1", "no reply"])
    job.case(["bad reply: 2"], skip_to=9)
    for _ in range(4):
        job.case()
    # The target is restarted inside a failed case, which then goes on.
    job.case(["no reply"], close=False)
    job.store.next_segment("test", CLEAN)
    job.conn.open()
    job.conn.send(b"after the restart")
    job.tracker.log_fail("bad reply: 3")
    job.tracker.close_test_case()
    job.case()
    job.store.finish()
    monkeypatch.undo()
    job.kill()
    assert len(shots) > 80 and len(list(base.rglob("*.spr"))) > 3
    for shot in shots:
        newest = max((shot / "state/segments").glob("seg-*/part-*.spr"))
        if torn and newest.stat().st_size > torn:
            os.truncate(newest, newest.stat().st_size - torn)
        failed, checks, cases, after = _truth(shot / "state")
        later = Job(shot, "b", run=False)
        later.state.release()
        block, = later.state.carried
        # A checkpoint can know more than a torn part: it was written after the records.
        same = failing(block) == failed and block["failure_groups"]["failed_checks"] == checks
        assert same or (torn and set(failed) < set(failing(block))) or (torn and set(failed) == set(failing(block)))
        assert later.state.doc["last_case_index"] + 1 == after or torn
        assert block["test_case_count"] == cases or torn
        assert block["reason"] == "killed" and block["job_id"] == "a"
        doc = later.state.doc
        qpr.check_state({**doc, "last_stop_reason": "error"})
        assert all("copy_file" in ref for ref in _promises_hold(shot, doc, torn)) or torn
        for case in block["failing_cases"]:
            where = case["evidence"]
            assert where["clean_start"] == "clean" and where["records"][0] >= where["sequence_from"]
            path = qpr.part_path(shot / "state/segments", where["segment"], where["part"])
            begin = frames(path, where["offset"])[0]
            if begin:
                assert begin[0].kind == qpr.CASE_BEGIN and begin[0].seq == where["records"][0]


def test_a_torn_tail_stays_and_a_new_part_continues_the_segment(tmp_path):
    job = Job(tmp_path, "a", resume=False, start=EXTERNAL)
    job.case()
    job.case(["no reply"])
    job.case(close=False)
    job.kill()
    path, = parts(tmp_path)
    os.truncate(path, path.stat().st_size - 5)
    size = path.stat().st_size
    later = Job(tmp_path, "b", start=EXTERNAL)
    block, = later.state.carried
    assert block["torn_bytes"] > 0 and block["tail_uncertain"] is True and block["failure_count"] == 1
    assert later.index == 3  # the case in flight runs again
    later.case()
    later.end()
    assert path.stat().st_size == size and len(parts(tmp_path)) == 2
    segment, = saved(tmp_path)["segments"]
    assert segment["torn_bytes"] == block["torn_bytes"] and segment["tail_uncertain"] == 1
    seqs = [frame.seq for frame in records(tmp_path)]
    assert seqs == list(range(1, len(seqs) + 1))  # the numbers go on after the last whole record


def test_an_external_target_keeps_its_segment_over_jobs_with_a_gap(tmp_path):
    for name in ("a", "b"):
        job = Job(tmp_path, name, start=EXTERNAL)
        job.case(["no reply"] if name == "b" else [])
        counts, _copied = job.end()
    segment, = saved(tmp_path)["segments"]
    assert segment["ended"] is None and segment["start"] == EXTERNAL and len(segment["parts"]) == 2
    gap, = [frame.info() for frame in records(tmp_path) if frame.kind == qpr.GAP]
    assert gap["reason"] == "between_jobs" and 0 <= gap["seconds"] < 60
    evidence = counts["failing_cases"][0]["evidence"]
    assert (evidence["clean_start"], evidence["gaps"], evidence["sequence"], evidence["sequence_from"]) == (
        "unknown", 1, "complete", 1)
    # Connection numbers go on too.
    assert [frame.conn for frame in records(tmp_path) if frame.kind == qpr.OPEN] == [1, 2]


def test_an_unrecorded_job_leaves_a_gap_and_an_incomplete_sequence(tmp_path):
    first = Job(tmp_path, "a", start=EXTERNAL)
    first.case()
    first.end()
    silent = Job(tmp_path, "b", start=EXTERNAL, recording=False)
    silent.case(["no reply"])
    counts, _copied = silent.end()
    assert "evidence" not in counts["failing_cases"][0] and silent.store.counts["records"] == 0
    later = Job(tmp_path, "c", start=EXTERNAL)
    assert later.index == 3
    later.case(["no reply"])
    counts, _copied = later.end()
    assert counts["failing_cases"][0]["evidence"]["sequence"] == "window"
    gap, = [frame.info() for frame in records(tmp_path) if frame.kind == qpr.GAP]
    assert gap == {"reason": "not_recorded", "jobs": 1}


def test_a_second_killed_job_is_reported_with_the_first(tmp_path):
    for name in ("a", "b"):
        job = Job(tmp_path, name)
        job.case(["no reply"])
        job.case()
        job.kill()
    third = Job(tmp_path, "c")
    third.case()
    third.end()
    assert [(block["job_id"], failing(block)) for block in third.state.carried] == [("a", [1]), ("b", [3])]
    findings = qpf.carried_findings(third.state.carried, "kv")
    # One failure for one key: a repeat in the second job has the same fingerprint and another ID.
    assert len({f["id"] for f in findings}) == len(findings) == 2
    assert all(f["carried_from"]["reason"] == "killed" and "killed before it could report" in f["message"] for f in findings)
    assert saved(tmp_path)["unreported"] == [] and Job(tmp_path, "d", run=False).state.carried == []


def test_a_failed_job_is_reported_by_the_next_one_that_ends_well(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    job.end("error")
    again = Job(tmp_path, "b")
    assert again.index == 2 and [block["reason"] for block in again.state.carried] == ["error"]
    again.end("error")
    last = Job(tmp_path, "c")
    findings = qpf.carried_findings(last.state.carried, "kv")
    assert [f["id"].rpartition("-from-")[2] for f in findings] == ["failed-job"]
    last.end()
    assert saved(tmp_path)["unreported"] == []


def test_unreported_jobs_are_capped_and_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(qpr, "MAX_UNREPORTED_JOBS", 2)
    for n in range(4):
        job = Job(tmp_path, f"j{n}")
        job.case(["no reply"])
        job.end("error")
    state = saved(tmp_path)
    assert [block["job_id"] for block in state["unreported"]] == ["j2", "j3"]
    assert state["unreported_dropped"] == {"jobs": 2, "failing_cases": 2}


def test_a_multi_field_case_after_a_kill_belongs_to_the_killed_jobs_finding(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    job.kill()
    later = Job(tmp_path, "b")
    later.tracker.open_test_case("", "kv:[kv.a:0, kv.key:1]", 2)
    later.tracker.log_fail("no reply")
    group, = later.tracker.groups.export()["groups"]
    later.kill()
    assert group["key"] == later.state.carried[0]["failure_groups"]["groups"][0]["key"] and group["fields"] == ["kv.key"]


# --------------------------------------------------------------------------------------------------
# Segments.
# --------------------------------------------------------------------------------------------------


def test_next_segment_inside_a_failed_case_keeps_the_failure_in_the_old_segment(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"], close=False)
    job.conn.open()
    job.store.next_segment("reset", CLEAN)
    job.conn.close()  # boofuzz's late close of a connection that went with the old target
    job.tracker.close_test_case()
    job.case()
    job.end()
    first, second = saved(tmp_path)["segments"]
    assert (first["failures"], first["ended"]["reason"], second["failures"]) == (1, "reset", 0)
    old, new = (frames(path)[0] for path in parts(tmp_path))
    closed = [frame for frame in old if frame.kind == qpr.CLOSE][-1]
    assert closed.info() == {"implied_by": "segment_end"}
    ended, = [frame for frame in old if frame.kind == qpr.CASE_END]
    assert ended.info() == {"verdict": "continued", "next": 2, "counted": True} and ended.flags & qpr.FLAG_CONTINUED
    # The failed case sent nothing more: the new segment starts with the next one.
    assert [frame.case for frame in new if frame.kind == qpr.CASE_BEGIN] == [2]
    assert old[-1].kind == qpr.PART_END and new[0].info()["segment"] == 2 and new[1].info()["state"] == "clean"


def test_next_segment_while_the_connect_is_retried_continues_the_case(tmp_path):
    job = Job(tmp_path, "a")
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    job.wire.error = ConnectionRefusedError(errno.ECONNREFUSED, "refused")
    for _ in range(3):
        with pytest.raises(ConnectionRefusedError):
            job.conn.open()
    job.store.next_segment("reset", CLEAN)
    job.wire.error = None
    job.conn.open()
    job.conn.send(b"now")
    job.tracker.log_send(b"now")
    job.tracker.log_fail("no reply")
    job.tracker.close_test_case()
    counts, _copied = job.end()
    old, new = (frames(path)[0] for path in parts(tmp_path))
    assert sum(frame.info()["repeated"] for frame in old if frame.kind == qpr.OPEN_FAILED) == 3
    begin, = [frame for frame in new if frame.kind == qpr.CASE_BEGIN]
    assert begin.flags & qpr.FLAG_CONTINUED and begin.info() == {"name": "kv:[kv.key:1]"}
    assert counts["failing_cases"][0]["evidence"]["segment"] == 2


@pytest.mark.parametrize(
    ("changes", "state", "reason"),
    [
        ({}, "clean", "started_by_spt"),
        ({"was_open": True}, "unknown", "port_already_open"),
        ({"exited": True}, "unknown", "exited_before_ready"),
        ({"script": None}, "unknown", "external_target"),
    ],
)
def test_a_start_is_clean_only_when_every_condition_holds(tmp_path, changes, state, reason):
    script = tmp_path / "t.py"
    script.write_text("x")
    start = qa_protocol._target_start(changes.pop("script", script), 9, ready_at="now", **changes)
    assert (start["state"], start["reason"]) == (state, reason)


# --------------------------------------------------------------------------------------------------
# A target that dies.
# --------------------------------------------------------------------------------------------------


def _loss(lost, index):
    """The reference of a lost target, whose last case is index, after a look at what it refers to."""
    assert lost["last_case"]["index"] == index and lost["last_case"]["name"] == f"kv:[kv.key:{index}]"
    return lost["last_case"]["evidence"]


def test_the_last_case_that_reached_a_dead_target_is_kept_like_a_failing_one(tmp_path):
    job = Job(tmp_path, "a")
    for _ in range(5):
        job.case()
    job.dead()
    counts, copied = job.end()
    lost = counts["target_lost"]
    evidence = _loss(lost, 5)
    assert lost["connect_retries"] == 3 and counts["failure_count"] == 0 and counts["test_case_count"] == 5
    assert (evidence["sequence"], evidence["clean_start"], evidence["file"]) == ("complete", "clean", "raw/segments/cases.spr")
    assert copied["failing_cases_without_records"] == 0 and not any(name in evidence for name in qpf.COPY_KEYS)
    found = [(frame.kind, frame.case) for frame in frames(tmp_path / "out-a/segments/cases.spr")[0]]
    # What it sent, and the failed connects that show that the target was gone.
    assert (qpr.SEND, 5) in found and (qpr.OPEN_FAILED, 6) in found and (qpr.SEND, 4) not in found
    segment, = saved(tmp_path)["segments"]
    assert segment["failures"] == 1 and segment["last_sent"]["index"] == 5


@pytest.mark.parametrize("checkpoint_seconds", [0.0, 3600.0])
def test_a_kill_at_any_record_after_the_target_died_keeps_the_finding(tmp_path, monkeypatch, checkpoint_seconds):
    monkeypatch.setattr(qpr, "CHECKPOINT_SECONDS", checkpoint_seconds)
    base = tmp_path / "live"
    base.mkdir()
    job = Job(base, "a")
    for _ in range(3):
        job.case()
    shots = []

    def _frame(*args, **kwargs):
        seq = real_frame(*args, **kwargs)
        copy = tmp_path / f"shot-{len(shots)}"
        shutil.copytree(base / "state", copy / "state")
        shots.append((copy, (args[0], gone[0])))
        return seq

    real_frame, gone = job.store._frame, [True]
    monkeypatch.setattr(job.store, "_frame", _frame)
    job.dead(2)
    # The target is back before boofuzz gives up, so this case did reach it.
    job.wire.error, gone[0] = None, False
    job.conn.open()
    job.conn.send(b"back")
    job.tracker.log_send(b"back")
    job.conn.close()
    job.tracker.close_test_case()
    job.index += 1
    gone[0] = True
    job.dead(4)
    job.tracker.end_case()
    job.tracker.lose_target()
    job.store.finish()
    monkeypatch.undo()
    job.kill()
    seen = set()
    for shot, (kind, is_gone) in shots:
        # The last failed connects are written when the next one succeeds.
        is_gone = kind == qpr.OPEN_FAILED or (is_gone and kind != qpr.CASE_BEGIN)
        later = Job(shot, "b", run=False)
        later.state.release()
        block, = later.state.carried
        lost = block["target_lost"]
        assert (lost is not None) == is_gone, (shot, kind, lost)
        if lost is not None:
            index = 3 if block["test_case_count"] == 3 else 4
            seen.add(index)
            evidence = _loss(lost, index)
            assert evidence["sequence"] == "complete" and "copy_file" in evidence and lost["connect_retries"] >= 1
            assert _promises_hold(shot, later.state.doc) == [evidence]
            finding, = qpf.carried_findings(later.state.carried, "kv")
            assert finding["id"] == "target-unreachable-from-killed-job" and finding["evidence"] == evidence
            assert f"case-{index:04d}" in finding["message"] and "that job ended" in finding["message"]
            # The same problem as when the job itself reports it.
            assert finding["partial_fingerprints"] == qpf.unreachable_finding("kv", "x", 1)["partial_fingerprints"]
    assert seen == {3, 4}


def _once_and_whole(path, refs):
    """No record is in the file twice, and each reference reads back whole."""
    found, report = frames(path)
    # A copy starts with the header of its part, so a header can be there for more than one case.
    seqs = [frame.seq for frame in found if frame.kind != qpr.FILE_HEADER]
    assert len(seqs) == len(set(seqs)) and report.damaged_records == 0
    for ref in refs:
        first, last = ref["records"]
        assert ref["file"] and set(range(first, last + 1)) <= {frame.seq for frame in found}, ref


@pytest.mark.parametrize("stateful", [True, False])
@pytest.mark.parametrize("killed", [True, False])
def test_a_case_that_fails_a_check_and_kills_the_target_is_copied_once(tmp_path, stateful, killed):
    if killed and not stateful:
        pytest.skip("a job without a state directory has no next one")
    job = Job(tmp_path, "a", stateful=stateful)
    job.case(["no reply"])
    job.case()
    job.case(["no reply"])
    job.dead()
    name = "a"
    if killed:
        job.store._checkpoint()
        job.kill()
        later = Job(tmp_path, "b")
        assert len(_promises_hold(tmp_path, later.store.doc)) == 5
        later.end()
        block, = later.state.carried
        name, failed, lost = "b", block["failing_cases"], block["target_lost"]
    else:
        counts, copied = job.end()
        failed, lost = counts["failing_cases"], counts["target_lost"]
        assert copied["failing_cases_without_records"] == 0
    evidence = _loss(lost, 3)
    assert failed[1]["evidence"]["records"][0] == evidence["records"][0]
    assert failed[1]["evidence"]["records"][1] < evidence["records"][1]
    _once_and_whole(tmp_path / f"out-{name}/segments/cases.spr", [*(case["evidence"] for case in failed), evidence])
    assert not list((tmp_path / f"out-{name}/segments").glob("cases-*.spr"))


def test_the_longer_range_of_a_case_that_does_not_fit_leaves_the_shorter_one(tmp_path):
    job = Job(tmp_path, "a", artifact_max_bytes=1200)
    job.case(["no reply"])
    job.dead(1)
    for number in range(40):
        job.wire.error = ConnectionRefusedError(errno.ECONNREFUSED, f"refused {number}")
        with pytest.raises(ConnectionRefusedError):
            job.conn.open()
    counts, copied = job.end()
    failed, lost = counts["failing_cases"][0]["evidence"], counts["target_lost"]["last_case"]["evidence"]
    assert lost["file_omitted"] == "artifact_limit" and copied["failing_cases_without_records"] == 1
    _once_and_whole(tmp_path / "out-a/segments/cases.spr", [failed])


def test_a_dead_target_that_only_a_failed_job_saw_is_reported_by_the_next(tmp_path):
    job = Job(tmp_path, "a", start=EXTERNAL)
    job.case()
    job.end()
    job = Job(tmp_path, "b", start=EXTERNAL)
    job.dead()
    counts, _copied = job.end("error")
    assert counts["test_case_count"] == counts["failure_count"] == 0
    # A refused resume must name it, or the campaign is given up without it.
    with pytest.raises(qa_tools.QAToolError) as caught:
        Job(tmp_path, "c", resume=False)
    assert caught.value.code == "STATE_EXISTS" and "empty --state-dir" not in str(caught.value)
    later = Job(tmp_path, "d", run=False)
    assert "0 failing cases and 1 lost target of earlier jobs (b)" in later.state.waiting_note()
    later.state.release()
    block, = later.state.carried
    assert block["job_id"] == "b" and _loss(block["target_lost"], 1)


def test_making_room_for_the_last_case_of_a_dead_target_shortens_what_led_to_it(tmp_path, small):
    job = Job(tmp_path, "a", start=EXTERNAL, **small)
    for _ in range(60):
        job.case()
    job.dead()
    before = job.store.doc["retention"]["parts_dropped"]
    # Its copy fits only when a part goes, and what led to it is all that can go.
    job.store._max_bytes = qpr.stored_bytes(job.store.doc)
    job.end("error")
    doc = saved(tmp_path)
    ref, = _promises_hold(tmp_path, doc)
    assert doc["retention"]["parts_dropped"] > before and ref["sequence"] == "window" and "copy_file" in ref


def _levels_from_a_middle_part(tmp_path, small):
    job = Job(tmp_path, "a", start=EXTERNAL, **small)
    for _ in range(60):
        job.case()
    job.store._checkpoint()
    segment, = job.store.doc["segments"]
    middle = segment["parts"][2]
    segment["last_sent"] = {"index": 1, "name": "x", "first": middle["first"], "part": middle["n"], "offset": 1}
    return job, segment, qpr._part_levels(job.store.doc, 1, segment["last_record"])


def test_the_case_that_sent_data_last_is_needed_like_a_first_failure(tmp_path, small):
    job, segment, levels = _levels_from_a_middle_part(tmp_path, small)
    found = [levels[segment["id"], part["n"]] for part in segment["parts"]]
    assert len(found) > 4 and found == [qpr.BEHIND] * 2 + [qpr.FIRST_LAST] * (len(found) - 3) + [qpr.KEPT]
    job.kill()


def test_a_short_disk_takes_all_that_it_needs_or_nothing(tmp_path, small):
    job, segment, _levels = _levels_from_a_middle_part(tmp_path, small)
    doc, floor, may_go = job.store.doc, 10**6, sum(part["bytes"] for part in segment["parts"][:2])
    numbers = [(segment["id"], part["n"]) for part in segment["parts"]]

    def room(free):
        return qpr.make_room(doc, 1 << 30, 0, free=free, floor=floor, keep_from=segment["last_record"])

    # The rest is what a finding needs most: it is no use to drop the two when the disk stays too full.
    assert room(floor - may_go - 1) == ("free_space", [])
    assert [(segment["id"], part["n"]) for part in segment["parts"]] == numbers
    assert room(floor - may_go) == ("", numbers[:2])
    job.kill()


def test_a_copy_that_the_state_does_not_know_is_cut_off(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    job.store._checkpoint()
    job.kill()
    path = tmp_path / "state/segments/cases-000001.spr"
    known = path.stat().st_size
    path.write_bytes(path.read_bytes() + b"half a case")
    later = Job(tmp_path, "b")
    assert path.stat().st_size == known and len(_promises_hold(tmp_path, later.store.doc)) == 2
    later.end()
    _fits(tmp_path, 1 << 30)


def test_a_target_that_stays_dead_adds_nothing_to_the_failure_of_an_earlier_job(tmp_path):
    job = Job(tmp_path, "a", start=EXTERNAL)
    job.case(["no reply"])
    job.end("error")
    job = Job(tmp_path, "b", start=EXTERNAL)
    job.dead()
    counts, _copied = job.end()
    failed = job.state.carried[0]["failing_cases"][0]["evidence"]
    _once_and_whole(tmp_path / "out-b/segments/cases.spr", [failed, _loss(counts["target_lost"], 1)])


def test_a_killed_job_counts_the_failed_connects_that_its_checkpoint_knows(tmp_path):
    job = Job(tmp_path, "a")
    job.case()
    job.dead(500)
    job.store._checkpoint()
    job.kill()
    # The records only have the first one so far.
    assert [frame.info()["repeated"] for frame in _traffic(tmp_path, qpr.OPEN_FAILED)] == [1]
    later = Job(tmp_path, "b", run=False)
    later.state.release()
    assert later.state.carried[0]["target_lost"]["connect_retries"] == 500


def test_failed_connects_before_and_after_the_last_checkpoint_add_up(tmp_path):
    job = Job(tmp_path, "a")
    job.case()
    job.dead(500)
    job.store._write_fold()
    job.store._checkpoint()
    for _ in range(300):
        with pytest.raises(ConnectionRefusedError):
            job.conn.open()
    job.store._write_fold()
    job.kill()
    later = Job(tmp_path, "b", run=False)
    later.state.release()
    assert later.state.carried[0]["target_lost"]["connect_retries"] == 800


def test_a_job_without_records_still_says_that_its_target_died(tmp_path):
    job = Job(tmp_path, "a", recording=False)
    job.case()
    job.case()
    job.dead()
    job.store._checkpoint()
    job.kill()
    later = Job(tmp_path, "b", run=False)
    later.state.release()
    lost = later.state.carried[0]["target_lost"]
    assert lost == {"connect_retries": 3, "last_case": {"index": 2, "name": "kv:[kv.key:2]"}}


def test_what_led_to_a_dead_target_outlasts_what_nothing_needs(tmp_path, small):
    job = Job(tmp_path, "a", start=EXTERNAL, **small)
    for _ in range(300):
        job.case()
    job.dead()
    counts, copied = job.end("error")
    evidence = _loss(counts["target_lost"], 300)
    assert evidence["sequence"] == "window" and evidence["records"][0] - evidence["sequence_from"] > 40
    assert copied["failing_cases_without_records"] == 0 and saved(tmp_path)["retention"]["parts_dropped"] > 0
    # The target stays dead: the next jobs of the chain add nothing, and take nothing away.
    for name in ("b", "c", "d"):
        job = Job(tmp_path, name, start=EXTERNAL, **small)
        job.dead()
        counts, _copied = job.end("error")
        assert counts["test_case_count"] == 0 and _loss(counts["target_lost"], 300)["file"]
        assert [block["job_id"] for block in saved(tmp_path)["unreported"]] == ["a"]
        kept, = _promises_hold(tmp_path, saved(tmp_path))
        assert kept["sequence"] == "window" and kept["records"][0] - kept["sequence_from"] > 40
    # Once it is reported, the target is back.
    job = Job(tmp_path, "e", start=EXTERNAL, **small)
    assert [block["job_id"] for block in job.state.carried] == ["a"]
    job.case()
    counts, _copied = job.end()
    assert counts["target_lost"] is None and saved(tmp_path)["unreported"] == []


def test_a_target_that_never_took_a_connection_leaves_no_campaign_behind(tmp_path):
    job = Job(tmp_path, "a")
    job.dead()
    counts, _copied = job.end("error")
    assert counts["target_lost"] == {"connect_retries": 3, "last_case": None} and saved(tmp_path)["unreported"] == []
    assert not qpr.found_something(counts)


@pytest.mark.parametrize("value", [
    1, {}, {"connect_retries": -1, "last_case": None}, {"connect_retries": 1}, {"connect_retries": 1, "last_case": {}},
    {"connect_retries": 1, "last_case": {"index": 1, "name": "x", "evidence": {}}},
])
def test_a_malformed_lost_target_is_refused(value):
    with pytest.raises(ValueError):
        qpf.checked_target_lost(value)


# --------------------------------------------------------------------------------------------------
# Limits and retention.
# --------------------------------------------------------------------------------------------------


def _promises_hold(base, doc, torn=False):
    """What every reference that waits for a report says is there, is there. Returns the references."""
    refs = [ref for ref, _is_first in qpr._failing_refs(doc)]
    kept = {}
    for path in parts(base):
        segment = int(path.parent.name[4:])
        kept.setdefault(segment, set()).update(frame.seq for frame in frames(path)[0])
    for ref in refs:
        first, last = ref["records"]
        assert (ref["sequence"] == "case_only") == (ref["sequence_from"] == first), ref
        assert ref["sequence"] != "complete" or ref["sequence_from"] == 1, ref
        assert set(range(ref["sequence_from"], first)) <= kept.get(ref["segment"], set()), ref
        copy = qpr.case_from_copy(base / "state/segments", ref) if "copy_file" in ref else None
        if copy is None:
            assert set(range(first, last + 1)) <= kept[ref["segment"]], ref
            continue
        assert copy.problem == "", ref
        segment = next((item for item in doc["segments"] if item["id"] == ref["segment"]), None)
        whole = qpr.case_from_parts(base / "state/segments", segment, ref, 1 << 30)
        assert whole.problem == "missing" or whole == copy or (torn and whole.problem == "damaged")
    return refs


@pytest.fixture
def small(monkeypatch):
    """Parts of 2,000 bytes, in a limit of 16 of them."""
    monkeypatch.setattr(qpr, "MAX_PART_BYTES", 2000)
    monkeypatch.setattr(qpr, "WINDOW_BYTES", 4000)
    return {"max_bytes": 32_000}


def _fits(base, limit):
    doc = saved(base)
    on_disk = {path: path.stat().st_size for path in (base / "state/segments").rglob("*.spr")}
    assert sum(on_disk.values()) == qpr.stored_bytes(doc) <= limit
    for segment in doc["segments"]:
        for part in segment["parts"]:
            path = qpr.part_path(base / "state/segments", segment["id"], part["n"])
            assert hashlib.sha256(path.read_bytes()).hexdigest() == part["sha256"]
    return doc


def test_a_part_rotates_between_cases_and_reads_alone(tmp_path, small):
    job = Job(tmp_path, "a", **small)
    for _ in range(12):
        job.case()
    job.end()
    assert len(parts(tmp_path)) > 2
    for number, path in enumerate(parts(tmp_path), 1):
        found, report = frames(path)
        assert found[0].kind == qpr.FILE_HEADER and found[-1].kind == qpr.PART_END and report.torn_bytes == 0
        header = found[0].info()
        assert (header["part"], header["job_id"], header["identity"]) == (number, "a", IDENTITY)
        # A new part starts with a new case, so that every case's name is in its part.
        kinds = [frame.kind for frame in found if frame.case]
        assert kinds[0] == qpr.CASE_BEGIN and kinds[-1] == qpr.CASE_END


def test_a_long_case_rotates_inside_and_is_named_again(tmp_path, small):
    job = Job(tmp_path, "a", **small)
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    job.conn.open()
    for _ in range(20):
        job.conn.send(os.urandom(200))
    job.tracker.log_send(b"")
    job.tracker.log_fail("no reply")
    job.tracker.close_test_case()
    counts, copied = job.end()
    begins = [frame.flags for frame in records(tmp_path) if frame.kind == qpr.CASE_BEGIN]
    assert begins[0] == 0 and len(begins) > 1 and set(begins[1:]) == {qpr.FLAG_CONTINUED}
    # The copy of the case holds all of it, over several parts.
    case, = counts["failing_cases"]
    found, report = frames(tmp_path / "out-a/segments/cases.spr")
    assert len([frame for frame in found if frame.kind == qpr.SEND]) == 20 and report.damaged_records == 0
    assert case["evidence"]["file"] == "raw/segments/cases.spr" and copied["failing_cases_without_records"] == 0


def test_the_oldest_parts_that_no_failure_needs_go_first_and_are_counted(tmp_path, small):
    job = Job(tmp_path, "a", **small)
    for _ in range(150):
        job.case()
    job.case(["no reply"])
    counts, _copied = job.end()
    doc = _fits(tmp_path, 32_000)
    segment, = doc["segments"]
    dropped = segment["dropped"]
    assert dropped["parts"] == doc["retention"]["parts_dropped"] > 5 and doc["retention"]["segments_dropped"] == 0
    # The kept records and the dropped ranges are all that was ever written.
    assert dropped["ranges"] == [[1, dropped["records"]]] and segment["parts"][0]["first"] == dropped["records"] + 1
    assert dropped["records"] + sum(p["last"] - p["first"] + 1 for p in segment["parts"]) == segment["last_record"]
    evidence = counts["failing_cases"][0]["evidence"]
    assert evidence["sequence"] == "window" and evidence["sequence_from"] < evidence["records"][0]


def test_clean_segments_go_before_anything_of_the_current_one(tmp_path, small):
    for name in ("a", "b"):
        job = Job(tmp_path, name, **small)
        for _ in range(25):
            job.case()
        job.end()
    job = Job(tmp_path, "c", **small)
    for _ in range(30):
        job.case()
    job.end()
    doc = _fits(tmp_path, 32_000)
    # The oldest clean segment first, and nothing of the current one while a clean one is left.
    assert doc["retention"]["segments_dropped"] >= 1 and doc["segments"][0]["id"] >= 2
    assert doc["segments"][-1]["id"] == 3 and doc["segments"][-1]["dropped"]["parts"] == 0


def test_a_segment_with_a_failure_outlives_many_clean_ones(tmp_path, monkeypatch):
    monkeypatch.setattr(qpr, "MAX_CLEAN_SEGMENTS", 3)
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    for _ in range(10):
        job.store.next_segment("reset", CLEAN)
        job.case()
    job.end()
    doc = saved(tmp_path)
    assert [s["id"] for s in doc["segments"]] == [1, 9, 10, 11] and doc["retention"]["segments_dropped"] == 7


def test_a_failure_keeps_its_whole_sequence_when_that_fits(tmp_path, small):
    job = Job(tmp_path, "a", **small)
    for _ in range(12):
        job.case()
    job.case(["no reply"])
    counts_early = json.loads(json.dumps(job.summary()))
    for _ in range(150):
        job.case()
    job.end()
    evidence = counts_early["failing_cases"][0]["evidence"]
    assert (evidence["sequence"], evidence["sequence_from"]) == ("complete", 1)
    doc = _fits(tmp_path, 32_000)
    segment, = doc["segments"]
    kept = [part for part in segment["parts"] if part["first"] <= evidence["records"][1]]
    assert kept[0]["first"] == 1 and kept[-1]["last"] >= evidence["records"][1] and segment["dropped"]["parts"] > 0


def test_failures_far_apart_neither_fill_the_limit_nor_cost_a_new_finding_its_lead_up(tmp_path, small):
    job = Job(tmp_path, "a", **small)
    for number in range(1, 501):
        # One finding again and again, and a new one now and then.
        fails = ["no reply"] if number % 45 == 0 else ["bad reply: x"] if number in (120, 480) else []
        job.case(fails)
        if number == 480:
            job.store._checkpoint()
            newest = json.loads(json.dumps(saved(tmp_path)))
    counts, copied = job.end()
    assert (job.store.stop, job.store.error, counts["test_case_count"]) == ("", "", 500)
    doc = _fits(tmp_path, 32_000)
    assert doc["retention"]["records_dropped"] > 2000 and copied["failing_cases_without_records"] == 0
    # A case whose lead-up is gone from the state too is not one that was left out of the copies.
    assert "case_only" in {case["evidence"]["sequence"] for case in counts["failing_cases"]}
    assert copied["sequences_not_copied"] == 0
    # Every failing case is there, and a new one also has what led to it, late in the campaign.
    assert all(case["evidence"]["file"] for case in counts["failing_cases"]) and len(counts["failing_cases"]) == 13
    evidence = {case["id"]: case["evidence"] for case in newest["job"]["failing_cases"]}["case-0480"]
    assert evidence["sequence"] == "window" and evidence["records"][0] - evidence["sequence_from"] > 40


def test_what_a_reference_promises_is_kept_all_the_way(tmp_path, small):
    small["max_bytes"] = 60_000
    for name in ("a", "b", "c"):
        job = Job(tmp_path, name, start=EXTERNAL, **small)
        for number in range(1, 100):
            job.case(["no reply"] * (number % 9 == 0) + ["bad reply: x"] * (number == 70))
            if number % 33 == 0:
                job.store._checkpoint()
                assert _promises_hold(tmp_path, saved(tmp_path))
        job.kill()
    # Three killed jobs wait for a report. The first cases of their findings kept more than the repeats.
    last = Job(tmp_path, "d", start=EXTERNAL, **small)
    assert len(last.state.carried) == 3 and len(_promises_hold(tmp_path, last.store.doc)) > 40
    firsts = [ref["sequence"] for ref, is_first in qpr._failing_refs(last.store.doc) if is_first]
    assert firsts[-2:] == ["window", "window"]
    _counts, copied = last.end()
    assert copied["failing_cases_without_records"] == 0


def test_only_the_failing_cases_themselves_can_end_the_campaign(tmp_path, small, monkeypatch):
    monkeypatch.setattr(qa_protocol, "_request_session_stop", lambda session, _start: setattr(session, "stopped", True))
    job = Job(tmp_path, "a", **small)
    for _ in range(300):
        job.case(["no reply"])
        if getattr(job.session, "stopped", False):
            break
    job.store._checkpoint()
    doc = saved(tmp_path)
    assert job.store.stop == "limit" and job.store.error == "" and 20 < job.index < 100
    # All that is left besides the copies is the part being written and what the case in flight can need.
    assert doc["case_files"][0]["bytes"] > 32_000 * 0.55 and doc["case_files"][0]["cases"] >= job.index - 2
    counts, copied = job.end()
    assert copied["failing_cases_without_records"] == 0 and len(counts["failing_cases"]) == job.index - 1
    # They are in the artifacts now, so the campaign can go on.
    later = Job(tmp_path, "b", **small)
    assert later.index == job.index and later.store.stop == ""
    for _ in range(30):
        later.case()
    later.end()
    assert later.store.stop == "" and _fits(tmp_path, 32_000)["retention"]["case_files_dropped"] == 1


def test_failing_cases_that_no_report_has_refuse_a_resume_that_has_no_room_for_records(tmp_path, small, monkeypatch):
    monkeypatch.setattr(qa_protocol, "_request_session_stop", lambda session, _start: setattr(session, "stopped", True))
    job = Job(tmp_path, "a", **small)
    with pytest.raises(qa_tools.QAToolError) as caught:
        for number in range(5):
            while not getattr(job.session, "stopped", False):
                job.case(["no reply"])
            job.end("error")
            before = (tmp_path / "state/protocol-state.json").read_bytes()
            job = Job(tmp_path, f"b{number}", **small)
    assert caught.value.code == "RECORD_LIMIT" and (tmp_path / "state/protocol-state.json").read_bytes() == before
    more = Job(tmp_path, "c", max_bytes=64_000)
    assert more.index == job.index and sum(map(failing, more.state.carried), []) == list(range(1, job.index))
    assert _promises_hold(tmp_path, more.store.doc)
    more.kill()


def test_what_led_to_a_failure_goes_once_it_is_reported(tmp_path, small):
    job = Job(tmp_path, "a", start=EXTERNAL, **small)
    for number in range(60):
        job.case(["no reply"] if number == 55 else [])
    job.end()
    before, = saved(tmp_path)["segments"]
    job = Job(tmp_path, "b", start=EXTERNAL, **small)
    for number in range(200):
        job.case()
    assert job.store.stop == ""
    job.end()
    after, = _fits(tmp_path, 32_000)["segments"]
    assert after["parts"][0]["n"] > before["parts"][-1]["n"] and saved(tmp_path)["retention"]["case_files_dropped"] == 0


def test_a_clean_segment_goes_part_by_part(tmp_path, small):
    job = Job(tmp_path, "a", **small)
    for _ in range(60):
        job.case()
    job.end()
    before, = saved(tmp_path)["segments"]
    job = Job(tmp_path, "b", **small)
    for _ in range(12):
        job.case()
    job.end()
    first, second = _fits(tmp_path, 32_000)["segments"]
    # Only as much as the second one needed.
    assert first["id"] == before["id"] and 0 < first["dropped"]["parts"] < len(before["parts"]) - 3
    assert first["dropped"]["ranges"] == [[1, first["parts"][0]["first"] - 1]] and second["dropped"]["parts"] == 0


def test_a_case_without_its_lead_up_no_longer_needs_its_part(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    job.store.next_segment("reset", CLEAN)
    doc = json.loads(json.dumps(job.store.doc))
    job.kill()
    assert qpr._part_levels(doc, 1000, 0)[1, 1] == qpr.FIRST_LAST
    for ref, _is_first in qpr._failing_refs(doc):
        ref.update(sequence="case_only", sequence_from=ref["records"][0])
    assert qpr._part_levels(doc, 1000, 0)[1, 1] == qpr.REPORTED
    for ref, _is_first in qpr._failing_refs(doc):
        del ref["copy_file"], ref["copy_offset"], ref["copy_bytes"]
    assert qpr._part_levels(doc, 1000, 0)[1, 1] == qpr.KEPT


def test_segments_with_failures_go_too_when_there_are_too_many(tmp_path, monkeypatch):
    monkeypatch.setattr(qpr, "MAX_SEGMENTS", 5)
    job = Job(tmp_path, "a")
    for number in range(1, 13):
        # Segment 3 has the only failure of its kind, and segment 7 none.
        job.case(["bad reply: x"] if number == 3 else ["no reply"] if number != 7 else [])
        job.store.next_segment("reset", CLEAN)
    counts, copied = job.end()
    doc = saved(tmp_path)
    assert [segment["id"] for segment in doc["segments"]][:2] == [1, 3] and len(doc["segments"]) == 5
    assert doc["retention"]["segments_dropped"] == 8 and copied["failing_cases_without_records"] == 0
    assert {case["evidence"]["sequence"] for case in counts["failing_cases"]} == {"complete", "case_only"}


def test_a_case_that_is_too_large_to_have_twice_keeps_its_parts(tmp_path, small):
    job = Job(tmp_path, "a", **small)
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    job.conn.open()
    for _ in range(12):
        job.conn.send(os.urandom(300))
    job.tracker.log_send(b"")
    job.tracker.log_fail("no reply")
    job.tracker.close_test_case()
    job.index = 2
    for _ in range(300):
        job.case()
    assert job.store.stop == "" and _promises_hold(tmp_path, saved(tmp_path))
    counts, _copied = job.end()
    evidence = counts["failing_cases"][0]["evidence"]
    assert evidence["file"] and "copy_file" not in evidence
    found = frames(tmp_path / "out-a/segments/cases.spr")[0]
    assert len([frame for frame in found if frame.kind == qpr.SEND]) == 12


def test_a_copy_that_the_disk_does_not_take_is_no_loss(tmp_path, monkeypatch):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    _full_disk(monkeypatch, "/segments/cases-000001.spr", 100)
    job.case(["no reply"])
    monkeypatch.undo()
    job.case(["no reply"])
    job.store._checkpoint()
    refs = _promises_hold(tmp_path, saved(tmp_path))
    assert ["copy_file" in ref for ref in refs[-3:]] == [True, False, True] and job.store.error == ""
    counts, _copied = job.end()
    assert all(case["evidence"]["file"] for case in counts["failing_cases"])


@pytest.mark.parametrize("damage", ["gone", "short", "changed"])
def test_a_damaged_copy_is_read_from_the_parts(tmp_path, damage):
    job = Job(tmp_path, "a")
    for _ in range(3):
        job.case(["no reply"])
    job.kill()
    path = tmp_path / "state/segments/cases-000001.spr"
    data = path.read_bytes()
    if damage == "gone":
        path.unlink()
    else:
        path.write_bytes(data[:len(data) // 2] if damage == "short" else data[:-5] + b"wrong")
    later = Job(tmp_path, "b")
    block, = later.state.carried
    assert failing(block) == [1, 2, 3]
    later.case(["no reply"])
    _counts, copied = later.end()
    assert copied["failing_cases_without_records"] == 0
    found, report = frames(tmp_path / "out-b/segments/cases.spr")
    assert report.damaged_records == 0 and len([frame for frame in found if frame.kind == qpr.FAIL]) == 4
def test_failing_cases_that_no_list_names_do_not_fill_the_limit(tmp_path, small, monkeypatch):
    monkeypatch.setattr(qa_protocol, "MAX_FAILING_IDS", 12)
    job = Job(tmp_path, "a", **small)
    for _ in range(300):
        job.case(["no reply"])
    counts, _copied = job.end()
    assert job.store.stop == "" and counts["failure_count"] == 300 and len(counts["failing_cases"]) == 12
    assert _fits(tmp_path, 32_000)["retention"]["records_dropped"] > 500


def test_a_job_without_a_state_directory_goes_on_when_its_records_are_full(tmp_path, small):
    job = Job(tmp_path, "a", stateful=False, artifact_max_bytes=40_000)
    for _ in range(200):
        job.case(["no reply"])
    counts, copied = job.end()
    assert (job.store.stop, job.store.full, job.store.error) == ("", "limit", "")
    assert counts["test_case_count"] == counts["failure_count"] == 200 and job.store.counts["records_lost"] > 100
    with_records = [case for case in counts["failing_cases"] if "evidence" in case]
    assert 10 < len(with_records) < 200 and with_records[0]["id"] == "case-0001"
    root = tmp_path / "out-a/segments"
    assert sum(path.stat().st_size for path in root.rglob("*.spr")) <= 40_000 and copied["index_file"]
    assert not (tmp_path / "out-a/recording-state.json").exists()
    # The copies that the job made as it ran are its cases.spr now.
    assert [path.name for path in root.glob("*.spr")] == ["cases.spr"]
    found = {(frame.case, frame.kind) for frame in frames(root / "cases.spr")[0]}
    assert all((int(case["id"][5:]), qpr.FAIL) in found for case in with_records)
    assert all(hashlib.sha256((root / "cases.spr").read_bytes()).hexdigest() == case["evidence"]["file_sha256"]
               for case in with_records)


def test_a_write_error_stops_the_campaign_but_never_reaches_boofuzz(tmp_path, monkeypatch):
    monkeypatch.setattr(qa_protocol, "_request_session_stop", lambda session, _start: setattr(session, "stopped", True))
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    real = os.write
    left = [100]

    def _full(fd, data):
        if fd != job.store._fd:
            return real(fd, data)
        if not left[0]:
            raise OSError(errno.ENOSPC, "No space left on device")
        count, left[0] = real(fd, data[:left[0]]), 0
        return count

    monkeypatch.setattr(qpr.os, "write", _full)
    job.case(["no reply"])
    monkeypatch.undo()
    assert job.session.stopped and job.store.stop == "write_failed" and job.store.error.startswith("OSError: No space")
    path, = parts(tmp_path)
    assert frames(path)[1].torn_bytes == 0  # the half-written record is cut off again
    job.end("error")
    later = Job(tmp_path, "b", run=False)
    later.state.release()
    assert failing(later.state.carried[0]) == [1, 2] and later.state.doc["last_case_index"] == 2


def test_low_disk_space_drops_what_may_go_and_then_stops(tmp_path, small, monkeypatch):
    monkeypatch.setattr(qpr, "CHECKPOINT_SECONDS", 0.0)
    disk = [40_000]
    monkeypatch.setattr(
        qpr, "_free_space", lambda _path, _least=0: (disk[0] - sum(path.stat().st_size for path in parts(tmp_path)), 5000))
    job = Job(tmp_path, "a", **small)
    for _ in range(30):
        job.case()
    assert job.store.stop == "" and job.store.doc["retention"]["parts_dropped"] == 0
    disk[0] = 5000 + sum(path.stat().st_size for path in parts(tmp_path)) - 1000
    job.case()
    assert job.store.stop == "" and job.store.doc["retention"]["parts_dropped"] >= 1
    disk[0] = 0
    job.case()
    assert job.store.stop == "free_space" and job.store.doc["retention"]["parts_dropped"] >= 1
    job.end()
    with pytest.raises(qa_tools.QAToolError) as caught:
        Job(tmp_path, "b", **small)
    assert caught.value.code == "RECORD_NO_SPACE"


def _small_disk(monkeypatch, base, size, floor):
    def _free(_path, _least=0):
        return size - sum(path.stat().st_size for path in (base / "state").rglob("*") if path.is_file()), floor

    monkeypatch.setattr(qpr, "_free_space", _free)


@pytest.mark.parametrize("start", [CLEAN, EXTERNAL])
def test_a_clean_chain_goes_on_forever_on_a_disk_smaller_than_the_limit(tmp_path, small, monkeypatch, start):
    _small_disk(monkeypatch, tmp_path, 26_000, 4000)
    for number in range(4):
        job = Job(tmp_path, f"j{number}", start=start, **small)
        for count in range(60):
            job.case()
            if count % 10 == 0:
                job.store._checkpoint()
        assert (job.store.stop, job.store.error) == ("", "")
        counts, _copied = job.end()
        assert counts["test_case_count"] == 60
    assert saved(tmp_path)["retention"]["parts_dropped"] > 20


def test_a_disk_that_others_fill_costs_no_finding_what_led_to_it(tmp_path, small, monkeypatch):
    monkeypatch.setattr(qa_protocol, "_request_session_stop", lambda session, _start: setattr(session, "stopped", True))
    job = Job(tmp_path, "a", **small)
    for number in range(80):
        job.case(["no reply"] if number == 70 else [])
    before, = [ref for ref, is_first in qpr._failing_refs(job.store.doc) if is_first]
    assert before["sequence"] == "window"
    _small_disk(monkeypatch, tmp_path, 0, 4000)
    job.store._checkpoint()
    assert job.store.stop == "free_space"
    # Nothing that could go would have been enough, so nothing went.
    assert _promises_hold(tmp_path, saved(tmp_path))[0]["sequence_from"] == before["sequence_from"]
    counts, _copied = job.end()
    assert counts["failing_cases"][0]["evidence"]["sequence"] == "window"


def test_the_free_space_floor_fits_a_small_file_system(tmp_path, monkeypatch):
    for blocks, floor in ((1 << 40, qpr.FREE_FLOOR_BYTES), (64 << 20, (64 << 20) // 20)):
        info = types.SimpleNamespace(f_bavail=7, f_frsize=1, f_blocks=blocks)
        monkeypatch.setattr(qpr.os, "statvfs", lambda _path, info=info: info)
        assert qpr._free_space(tmp_path) == (7, floor)
    # Next to a job's own reports there is always this much left.
    assert qpr._free_space(tmp_path, qpr.ARTIFACT_FREE_FLOOR_BYTES) == (7, 16 << 20)


# --------------------------------------------------------------------------------------------------
# Files that are missing, short or not SPT's.
# --------------------------------------------------------------------------------------------------


def _three_parts(tmp_path, small):
    job = Job(tmp_path, "a", start=EXTERNAL, **small)
    for _ in range(20):
        job.case()
    job.end()
    assert len(parts(tmp_path)) >= 3


def test_missing_and_short_parts_are_counted_and_make_sequences_incomplete(tmp_path, small):
    _three_parts(tmp_path, small)
    first, second = parts(tmp_path)[:2]
    first.unlink()
    os.truncate(second, 100)
    later = Job(tmp_path, "b", start=EXTERNAL, **small)
    later.case(["no reply"])
    counts, _copied = later.end()
    segment, = saved(tmp_path)["segments"]
    assert (segment["missing_parts"], segment["short_parts"]) == (1, 1)
    evidence = counts["failing_cases"][0]["evidence"]
    assert evidence["sequence"] == "window" and evidence["gaps"] == 3


def test_a_part_whose_drop_was_cut_short_is_deleted(tmp_path, small):
    _three_parts(tmp_path, small)
    path = tmp_path / "state/protocol-state.json"
    doc = json.loads(path.read_text())
    del doc["segments"][0]["parts"][0]
    path.write_text(json.dumps(doc))
    gone = parts(tmp_path)[0]
    Job(tmp_path, "b", run=False).state.release()
    assert not gone.exists() and len(parts(tmp_path)) == len(doc["segments"][0]["parts"])


@pytest.mark.parametrize("name", ["seg-000001/part-000099.spr", "seg-000009/part-000001.spr"])
def test_a_part_that_no_state_names_is_refused(tmp_path, name):
    job = Job(tmp_path, "a", start=EXTERNAL)
    job.case()
    job.end()
    strange = tmp_path / "state/segments" / name
    strange.parent.mkdir(exist_ok=True)
    strange.write_bytes(b"mine")
    with pytest.raises(qa_tools.QAToolError) as caught:
        Job(tmp_path, "b")
    assert caught.value.code == "STATE_UNVERIFIED" and strange.read_bytes() == b"mine"


def test_files_that_are_not_spts_are_left_alone(tmp_path):
    (tmp_path / "state/segments/notes").mkdir(parents=True)
    mine = [tmp_path / "state/notes.txt", tmp_path / "state/segments/readme", tmp_path / "state/segments/notes/x.spr"]
    for path in mine:
        path.write_text("mine")
    left = tmp_path / "state/.protocol-state.json.abc123.tmp"
    job = Job(tmp_path, "a")
    job.case()
    job.end()
    left.write_text("{")
    Job(tmp_path, "b", run=False).state.release()
    assert [path.read_text() for path in mine] == ["mine"] * 3 and not left.exists()


@pytest.mark.parametrize("what", ["segments", "segments/seg-000001", "segments/seg-000001/part-000001.spr",
                                  "protocol-state.json", "protocol-state.lock"])
def test_symlinks_are_refused(tmp_path, what):
    job = Job(tmp_path, "a", start=EXTERNAL)
    job.case()
    job.end()
    path = tmp_path / "state" / what
    moved = tmp_path / "moved"
    path.rename(moved)
    path.symlink_to(moved)
    with pytest.raises(qa_tools.QAToolError) as caught:
        Job(tmp_path, "b", start=EXTERNAL)
    assert caught.value.code == "SYMLINK_REJECTED"


# --------------------------------------------------------------------------------------------------
# The state file.
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(IDENTITY))
def test_a_resume_with_another_identity_is_refused_and_says_what_differs(tmp_path, name):
    job = Job(tmp_path, "a")
    job.case()
    job.end()
    other = {**IDENTITY, name: 8080 if isinstance(IDENTITY[name], int) else "other"}
    with pytest.raises(qa_tools.QAToolError, match=f"{name} was {IDENTITY[name]!r} and is now {other[name]!r}") as caught:
        Job(tmp_path, "b", identity=other)
    assert caught.value.code == "RESUME_MISMATCH"


OLD_STATE = {
    "schema_version": "1.0.0", "protocol": "kv", "mode": "fault", "script_sha256": "ab" * 32, "last_case_index": 40,
    "run_count": 2, "last_job_id": "old", "last_stop_reason": "completed", "exhausted": False, "updated_at": "",
}


def _old_state(tmp_path, **changes):
    (tmp_path / "state").mkdir(exist_ok=True)
    data = {key: value for key, value in {**OLD_STATE, **changes}.items() if value is not None}
    (tmp_path / "state/protocol-state.json").write_text(json.dumps(data))


@pytest.mark.parametrize(("start", "level", "clean"), [(EXTERNAL, "window", "unknown"), (CLEAN, "complete", "clean")])
def test_a_state_from_before_the_records_is_taken_over(tmp_path, start, level, clean):
    _old_state(tmp_path, known_failures=["cd" * 32], known_failures_dropped=3)
    job = Job(tmp_path, "a", start=start)
    assert job.state.upgraded and job.index == 41 and job.state.carried == []
    job.case(["no reply"])
    counts, _copied = job.end()
    evidence = counts["failing_cases"][0]["evidence"]
    # An external target was reached by messages that no record has. A target that SPT started was not.
    assert (evidence["sequence"], evidence["clean_start"]) == (level, clean)
    gaps = [frame.info() for frame in records(tmp_path) if frame.kind == qpr.GAP]
    assert gaps == ([{"reason": "not_recorded", "jobs": 2}] if start is EXTERNAL else [])
    doc = saved(tmp_path)
    assert (doc["state_version"], doc["run_count"], doc["known_failures"], doc["known_failures_dropped"]) == (
        qpr.STATE_VERSION, 3, ["cd" * 32], 3)
    assert Job(tmp_path, "b", run=False).state.upgraded is False


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"script_sha256": None}, "STATE_UNVERIFIED"),
        ({"mode": None}, "STATE_UNVERIFIED"),
        ({"script_sha256": "cd" * 32}, "RESUME_MISMATCH"),
        ({"script_sha256": None, "mode": "clean"}, "RESUME_MISMATCH"),
        ({"last_case_index": "x"}, "STATE_CORRUPT"),
        ({"last_case_index": -1}, "STATE_CORRUPT"),
        ({"known_failures": ["x"]}, "STATE_CORRUPT"),
        ({"state_version": 3}, "STATE_VERSION_UNSUPPORTED"),
        ({"state_version": "2"}, "STATE_CORRUPT"),
        ({"state_version": 2}, "STATE_CORRUPT"),
    ],
)
def test_a_state_that_cannot_be_trusted_is_refused(tmp_path, changes, code):
    _old_state(tmp_path, **changes)
    with pytest.raises(qa_tools.QAToolError) as caught:
        Job(tmp_path, "a")
    assert caught.value.code == code


@pytest.mark.parametrize("old", [False, True])
def test_records_without_a_state_that_knows_them_are_refused(tmp_path, old):
    job = Job(tmp_path, "a", start=EXTERNAL)
    job.case()
    job.end()
    (tmp_path / "state/protocol-state.json").unlink()
    if old:
        _old_state(tmp_path)
    with pytest.raises(qa_tools.QAToolError) as caught:
        Job(tmp_path, "b")
    assert caught.value.code == "STATE_UNVERIFIED" and len(parts(tmp_path)) == 1


@pytest.mark.parametrize("text", ["", "{", "[]", "\xff"])
def test_an_unreadable_state_is_refused(tmp_path, text):
    (tmp_path / "state").mkdir()
    (tmp_path / "state/protocol-state.json").write_bytes(text.encode("latin-1"))
    with pytest.raises(qa_tools.QAToolError) as caught:
        Job(tmp_path, "a")
    assert caught.value.code == "STATE_CORRUPT"


def test_random_damage_to_a_state_never_passes_unseen_or_escapes_as_another_error(tmp_path):
    job = Job(tmp_path, "a", start=EXTERNAL)
    job.case(["no reply"])
    job.case()
    job.kill()
    path = tmp_path / "state/protocol-state.json"
    good = path.read_text()
    chooser = random.Random(7)

    def _spots(node, at=()):
        for key, value in node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ():
            yield (*at, key)
            yield from _spots(value, (*at, key))

    spots = list(_spots(json.loads(good)))
    for number, spot in enumerate(spots):
        doc = json.loads(good)
        node = doc
        for key in spot[:-1]:
            node = node[key]
        node[spot[-1]] = chooser.choice([None, -1, "x", [], {}, 1.5])
        path.write_text(json.dumps(doc))
        try:
            Job(tmp_path, f"n{number}", start=EXTERNAL, run=False).state.release()
        except qa_tools.QAToolError as exc:
            assert exc.code in ("STATE_CORRUPT", "STATE_UNVERIFIED", "RESUME_MISMATCH", "STATE_VERSION_UNSUPPORTED")


def test_a_second_job_is_refused_while_the_first_uses_the_state(tmp_path):
    job = Job(tmp_path, "a")
    with pytest.raises(qa_tools.QAToolError) as caught:
        Job(tmp_path, "b")
    assert caught.value.code == "STATE_BUSY" and job.state.lock == "held"
    job.case()
    job.end()
    Job(tmp_path, "c").kill()


def test_a_file_system_without_locks_is_said_not_hidden(tmp_path, monkeypatch):
    import fcntl

    def _none(_fd, _how):
        raise OSError(errno.ENOLCK, "no locks")

    monkeypatch.setattr(fcntl, "flock", _none)
    job = Job(tmp_path, "a")
    assert job.state.lock == "unavailable" and job.state.lock_fd is None
    job.kill()


def _directory_sync(monkeypatch, code):
    """fsync of a directory answers with this error."""
    real = os.fsync

    def _fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(code, os.strerror(code))
        real(fd)

    monkeypatch.setattr(qpr.os, "fsync", _fsync)


@pytest.mark.parametrize("code", [errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS])
def test_a_file_system_that_cannot_sync_a_directory_is_good_enough(tmp_path, monkeypatch, code):
    _directory_sync(monkeypatch, code)
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    counts, _copied = job.end()
    assert job.store.error == "" and counts["failing_cases"][0]["evidence"]["file"]
    assert saved(tmp_path)["last_stop_reason"] == "completed"


def test_a_state_that_was_written_but_not_synced_is_still_closed(tmp_path, monkeypatch):
    job = Job(tmp_path, "a")
    job.case()
    job.end()
    with monkeypatch.context() as patch:
        _directory_sync(patch, errno.EIO)
        with pytest.raises(OSError, match="Input/output error"):
            Job(tmp_path, "b")
    # The file is in place and says that a job runs: the next one would call it killed.
    assert saved(tmp_path)["last_stop_reason"] == "running"
    state = qpr.CampaignState(state_dir=tmp_path / "state", work_dir=tmp_path, artifact_dir=tmp_path / "x", recording=True,
                              max_bytes=1 << 30, artifact_max_bytes=1 << 30, job_id="c")
    state.load(IDENTITY, resume=True)
    state.recover(qpf.FailureGroups("kv", LITERALS))
    with monkeypatch.context() as patch:
        _directory_sync(patch, errno.EIO)
        with pytest.raises(OSError, match="Input/output error"):
            state.begin()
    qa_protocol._close_state_after_an_error({"message": ""}, state, None, [], False)
    assert saved(tmp_path)["last_stop_reason"] == "error" and saved(tmp_path)["job"] is None


def test_a_late_error_marks_only_the_job_that_had_it(tmp_path):
    for _ in range(2):
        # A job that runs again under its old ID.
        job = Job(tmp_path, "same")
        job.case(["no reply"])
        if job.state.carried:
            break
        job.kill()
        (tmp_path / "out-same").rename(tmp_path / "out-first")
    job.store.finish()
    job.state.after_session(True, qpf.FailureGroups("kv", LITERALS))
    job.state.ended("completed", json.loads(json.dumps(job.summary())))
    job.state.failed_late()
    job.state.release()
    assert [(block["job_id"], block["reason"]) for block in saved(tmp_path)["unreported"]] == [
        ("same", "killed"), ("same", "error")]


# --------------------------------------------------------------------------------------------------
# The copies in the job's artifacts.
# --------------------------------------------------------------------------------------------------


def test_the_copies_stand_on_their_own(tmp_path, small):
    job = Job(tmp_path, "a", **small)
    for number in range(30):
        job.case(["bad reply: x"] if number in (3, 20) else [], data=b"message %d" % number)
    counts, copied = job.end()
    root = tmp_path / "out-a/segments"
    index = json.loads((root / "index.json").read_text())
    shutil.rmtree(tmp_path / "state")
    for entry in index["files"]:
        data = (root / entry["file"]).read_bytes()
        assert (len(data), hashlib.sha256(data).hexdigest()) == (entry["bytes"], entry["sha256"])
    found, report = frames(root / "cases.spr")
    assert (report.torn_bytes, report.damaged_records) == (0, 0)
    for case, number in zip(counts["failing_cases"], (3, 20), strict=True):
        evidence = case["evidence"]
        first, last = evidence["records"]
        mine = [frame for frame in found if first <= frame.seq <= last]
        assert [frame.seq for frame in mine] == list(range(first, last + 1))
        assert [frame.body() for frame in mine if frame.kind == qpr.SEND] == [b"message %d" % number]
        assert evidence["file_sha256"] == hashlib.sha256((root / "cases.spr").read_bytes()).hexdigest()
    # Every record from the start of the target to the last failure is there too.
    whole = [frame.seq for path in sorted(root.glob("seg-*/*.spr")) for frame in frames(path)[0]]
    assert whole[0] == 1 and whole == list(range(1, len(whole) + 1)) and whole[-1] >= last
    assert [item["copied_from"] for item in index["failures"]] == [1, 1] and copied["sequences_not_copied"] == 0


def test_the_artifact_limit_keeps_cases_first_and_says_what_is_missing(tmp_path, small):
    job = Job(tmp_path, "a", artifact_max_bytes=7000, **small)
    for number in range(40):
        job.case(["bad reply: x"] if number == 35 else [])
    counts, copied = job.end()
    root = tmp_path / "out-a/segments"
    index = json.loads((root / "index.json").read_text())
    assert sum(path.stat().st_size for path in root.rglob("*.spr")) <= 7000 and (root / "cases.spr").is_file()
    failure, = index["failures"]
    assert failure["sequence_from"] < failure["copied_from"] <= failure["records"][0] and copied["sequences_not_copied"] == 1
    assert counts["failing_cases"][0]["evidence"]["file"]


def test_a_case_that_cannot_be_copied_says_why(tmp_path):
    job = Job(tmp_path, "a", artifact_max_bytes=100)
    job.case(["no reply"])
    counts, copied = job.end()
    assert copied["cases_file"] == "" and copied["failing_cases_without_records"] == 1
    # The references of a job are the ones its findings use.
    finding, = qpf.build_findings(counts["failure_groups"], "kv")
    assert finding["evidence"]["file"] == "" and finding["evidence"]["file_omitted"] == "artifact_limit"
    assert "are not in this job's artifacts (artifact_limit)" in finding["message"]
    assert qpf.evidence_error(finding["evidence"]) == ""


def _full_disk(monkeypatch, name, room):
    """The disk takes room more bytes for files of this name, and then no more."""
    real, left = os.write, [room]

    def _write(fd, data):
        if not os.readlink(f"/proc/self/fd/{fd}").endswith(name):
            return real(fd, data)
        if not left[0]:
            raise OSError(errno.ENOSPC, "No space left on device")
        count = real(fd, bytes(data)[:left[0]])
        left[0] -= count
        return count

    monkeypatch.setattr(qpr.os, "write", _write)


def test_a_full_disk_while_copying_keeps_whole_cases_and_is_no_error(tmp_path, monkeypatch):
    job = Job(tmp_path, "a")
    for _ in range(6):
        job.case(["no reply"], data=os.urandom(1000))
    _full_disk(monkeypatch, "out-a/segments/cases.spr", 5000)
    counts, copied = job.end()
    monkeypatch.undo()
    root = tmp_path / "out-a/segments"
    evidence = [case["evidence"] for case in counts["failing_cases"]]
    assert [item["file_omitted"] for item in evidence] == [""] * 3 + ["no_space"] * 3
    found, report = frames(root / "cases.spr")
    assert (report.torn_bytes, report.damaged_records) == (0, 0) and found[-1].seq == evidence[2]["records"][1]
    assert {item["file_sha256"] for item in evidence[:3]} == {hashlib.sha256((root / "cases.spr").read_bytes()).hexdigest()}
    index = json.loads((root / "index.json").read_text())
    assert (copied["copy_cut"], copied["copy_cut_reason"], index["copy_cut_reason"]) == (True, "no_space", "no_space")
    assert copied["failing_cases_without_records"] == 3
    # The campaign keeps them: the state has every record.
    assert len(_traffic(tmp_path, qpr.SEND)) == 6 and saved(tmp_path)["last_stop_reason"] == "completed"


def test_a_full_disk_leaves_no_half_copied_part_and_no_half_written_index(tmp_path, monkeypatch):
    job = Job(tmp_path, "a")
    job.case(["no reply"])

    def _no_index(path, _data):
        path.write_text("{")
        raise OSError(errno.EIO, "Input/output error")

    _full_disk(monkeypatch, "out-a/segments/seg-000001/part-000001.spr", 200)
    monkeypatch.setattr(qpr.qa_tools, "write_json", _no_index)
    counts, copied = job.end()
    monkeypatch.undo()
    assert (copied["index_file"], copied["copy_cut_reason"], copied["sequences_not_copied"]) == ("", "no_space", 1)
    assert [path.name for path in (tmp_path / "out-a/segments").rglob("*") if path.is_file()] == ["cases.spr"]
    assert counts["failing_cases"][0]["evidence"]["file"]


def test_the_copies_leave_room_for_the_reports(tmp_path, monkeypatch):
    job = Job(tmp_path, "a")
    for _ in range(3):
        job.case(["no reply"], data=os.urandom(1000))
    job.store.finish()
    job.state.after_session(True, qpf.FailureGroups("kv", LITERALS))
    counts = json.loads(json.dumps(job.summary()))
    info = types.SimpleNamespace(f_bavail=100_000, f_frsize=1, f_blocks=1 << 30)
    monkeypatch.setattr(qpr.os, "statvfs", lambda _path: info)
    copied = job.state.export_evidence(qa_protocol._evidence_refs([counts]), reserve=97_000)
    monkeypatch.undo()
    job.state.release()
    assert [case["evidence"]["file_omitted"] for case in counts["failing_cases"]] == ["", "no_space", "no_space"]
    assert sum(path.stat().st_size for path in (tmp_path / "out-a/segments").rglob("*.spr")) <= 3000
    assert (copied["copy_cut_reason"], copied["sequences_not_copied"], bool(copied["index_file"])) == ("no_space", 3, True)
    small, large = (qa_protocol._report_reserve([{"failing_cases": [{"id": "x"}] * n}]) for n in (0, 1000))
    assert small >= 1 << 20 and large - small >= 8 * 1000 * len('{"id": "x"}')


def test_copying_ends_at_the_deadline(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    job.store.finish()
    job.state.after_session(True, qpf.FailureGroups("kv", LITERALS))
    counts = json.loads(json.dumps(job.summary()))
    copied = job.state.export_evidence(qa_protocol._evidence_refs([counts]), deadline=time.monotonic() - 1)
    job.state.release()
    assert (copied["copy_cut"], copied["copy_cut_reason"]) == (True, "stopped")
    assert counts["failing_cases"][0]["evidence"]["file_omitted"] == "copy_cut"


def test_a_damaged_case_is_not_passed_off_as_whole(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    job.store.finish()
    path, = parts(tmp_path)
    sent, = _traffic(tmp_path, qpr.SEND)
    # In the part and in the copy of the case.
    for file in (path, tmp_path / "state/segments/cases-000001.spr"):
        data = bytearray(file.read_bytes())
        data[data.index(sent.body()[:5])] ^= 1
        file.write_bytes(data)
    job.state.after_session(True, qpf.FailureGroups("kv", LITERALS))
    counts = json.loads(json.dumps(job.summary()))
    job.state.export_evidence(qa_protocol._evidence_refs([counts]))
    job.state.release()
    assert counts["failing_cases"][0]["evidence"]["file_omitted"] == "damaged"


# --------------------------------------------------------------------------------------------------
# The logs.
# --------------------------------------------------------------------------------------------------


def _raise_inside(text):
    raise ValueError(text)


def test_an_error_line_shows_the_place_and_never_the_text():
    import traceback

    try:
        _raise_inside('secret-1\n  File "secret-2.py", line 9\nsecret-3: x')
    except ValueError:
        trace = traceback.format_exc()
    shown = qa_protocol._error_place("A custom post_send callback function raised an uncought error.\n" + trace)
    assert shown.startswith("A custom post_send callback function raised an uncought error. (ValueError at test_qa_protocol_record.py:")
    assert "secret" not in shown
    assert qa_protocol._error_place(f"Unexpected exception! {trace}").startswith("Unexpected exception! (ValueError at ")
    assert qa_protocol._error_place("secret words") == "error text withheld"
    assert qa_protocol._error_place("Restarting the target failed, exiting.") == "Restarting the target failed"


def test_failure_and_error_lines_name_the_check_and_the_record(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["bad reply: secret-1", "secret-2"], close=False)
    job.tracker.log_error("secret-3")
    job.kill()
    lines = job.log.getvalue().splitlines()
    found = {frame.seq: frame.text() for frame in records(tmp_path) if frame.kind in (qpr.FAIL, qpr.ERROR)}
    assert list(found.values()) == ["bad reply: secret-1", "secret-2", "secret-3"]
    one, two, three = found
    assert lines == [
        f"case 1 FAIL: bad reply (record {one}) [kv:[kv.key:1]]",
        f"case 1 FAIL: {qpf.UNNAMED_CHECK} (record {two}) [kv:[kv.key:1]]",
        f"case 1 ERROR: error text withheld (record {three}) [kv:[kv.key:1]]",
    ]


# --------------------------------------------------------------------------------------------------
# The whole command in real processes, with a fake boofuzz on a real socket.
# --------------------------------------------------------------------------------------------------

MINI_BOOFUZZ = r'''
"""Enough of boofuzz 0.4.2 to run cases against a real target: the same calls in the same order."""
import socket, sqlite3, time

class IFuzzLoggerBackend: pass
class exception:
    class BoofuzzTargetConnectionFailedError(Exception): pass

class TCPSocketConnection:
    def __init__(self, host, port, send_timeout=2.0, recv_timeout=2.0):
        self.host, self.port, self.timeout, self._sock = host, port, recv_timeout, None
    def open(self):
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except ConnectionRefusedError as exc:
            raise exception.BoofuzzTargetConnectionFailedError(str(exc))
    def close(self):
        if self._sock is not None:
            self._sock.close()
    def send(self, data):
        return self._sock.send(data)
    def recv(self, max_bytes):
        try:
            return self._sock.recv(max_bytes)
        except (socket.timeout, ConnectionResetError):
            return b""

class Target:
    def __init__(self, connection):
        self._target_connection = connection
    def open(self):
        self._target_connection.open()
    def close(self):
        self._target_connection.close()
    def send(self, data):
        n = self._target_connection.send(data=data)
        self.log.log_send(data[:n])
        return n
    def recv(self, max_bytes=10000):
        data = self._target_connection.recv(max_bytes=max_bytes)
        self.log.log_recv(data)
        return data

class Session:
    def __init__(self, target, fuzz_loggers, db_filename, index_start, index_end, sleep_time, **_rest):
        self.targets, self.log = [target], fuzz_loggers[0]
        target.log = self.log
        self._index_start, self._index_end, self.sleep_time = index_start, index_end, sleep_time
        self.edges, self.callbacks, self.total_mutant_index, self.restart_timeout = [], [], 0, None
        sqlite3.connect(db_filename).close()
    def connect(self, message):
        self.edges.append(message)
    def register_post_test_case_callback(self, callback):
        self.callbacks.append(callback)
    def transmit_fuzz(self, sock, node, edge, callback_data, mutation_context):
        self.targets[0].send(node % self.total_mutant_index)
        self.last_recv = self.targets[0].recv()
    def _open_connection_keep_trying(self, target):
        started = time.time()
        while True:
            try:
                return target.open()
            except exception.BoofuzzTargetConnectionFailedError:
                if self.restart_timeout and time.time() > started + self.restart_timeout:
                    raise
                self.log.log_info("Cannot connect to target; retrying. Note: the target may be down")
                time.sleep(0.05)
    def _fuzz_current_case(self, index):
        self.log.open_test_case(f"{index}", name=f"kv:[kv.key:{index}]", index=index)
        self._open_connection_keep_trying(self.targets[0])
        self.transmit_fuzz(None, self.edges[0], None, None, None)
        self.targets[0].close()
        for callback in self.callbacks:
            callback(target=self.targets[0], fuzz_data_logger=self.log, session=self, sock=None)
        time.sleep(self.sleep_time)
        self.log.close_test_case()
    def fuzz(self):
        try:
            for index in range(1, 1001):
                self.total_mutant_index = index
                if index < self._index_start:
                    continue
                self._fuzz_current_case(index)
                if self._index_end is not None and index >= self._index_end:
                    break
        except KeyboardInterrupt:
            self.log.log_error("SIGINT received ... exiting")
        except exception.BoofuzzTargetConnectionFailedError:
            pass  # as boofuzz does
        finally:
            self.log.close_test()
'''

LAUNCH = r'''
import sys
sys.path[:0] = [{commands!r}, {fake!r}]
import qa_protocol
real = qa_protocol._session_child_command
qa_protocol._session_child_command = lambda **k: [sys.executable, "-B", {launch!r}, *real(**k)[4:]]
sys.exit(qa_protocol.main(sys.argv[1:]))
'''

TARGET = r'''
import socketserver, sys
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline()
        if line:
            number = int(line.split()[1])
            self.wfile.write(b"ERR INTERNAL secret-reply\r\n" if number % 10 == 3 else b"OK\r\n")
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
Server(("127.0.0.1", int(sys.argv[sys.argv.index("--port") + 1])), Handler).serve_forever()
'''

CAMPAIGN = r'''
SESSION_OPTIONS = {"sleep_time": 0.01}

def check(target, fuzz_data_logger, session, sock):
    if session.last_recv.startswith(b"ERR"):
        fuzz_data_logger.log_fail(f"internal error reply: {session.last_recv!r}")

def define_campaign(session, ctx):
    session.connect(b"SET %d secret-request\r\n")
    session.register_post_test_case_callback(check)
'''


class Command:
    def __init__(self, base):
        self.base = base
        (base / "fake/boofuzz").mkdir(parents=True)
        (base / "fake/boofuzz/__init__.py").write_text(MINI_BOOFUZZ)
        (base / "state").mkdir()
        self.launch = base / "launch.py"
        self.launch.write_text(LAUNCH.format(commands=str(ROOT / "commands"), fake=str(base / "fake"), launch=str(self.launch)))
        (base / "campaign.py").write_text(textwrap.dedent(CAMPAIGN))
        (base / "target.py").write_text(TARGET)

    def start(self, name, *flags, target=True, terminal=None):
        def own_terminal():  # Ctrl+C there reaches the job and all that it starts in the same session
            import fcntl
            import termios
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        (self.base / name).mkdir()
        return subprocess.Popen(
            [sys.executable, "-B", str(self.launch), "run", "--artifacts-dir", str(self.base / name), "--workspace",
             str(self.base), "--campaign", "campaign.py", *(["--target-script", "target.py"] if target else []),
             "--protocol", "kv", "--heartbeat-file", str(self.base / f"{name}.jsonl"), "--heartbeat-interval", "0.5",
             "--timeout", "60", *flags],
            env={**os.environ, "JOB_ID": name}, stdin=terminal,
            **({"stdout": subprocess.PIPE, "stderr": subprocess.PIPE} if terminal is None else {
                "stdout": terminal, "stderr": terminal, "start_new_session": True, "preexec_fn": own_terminal}))

    def run(self, name, *flags, **more):
        proc = self.start(name, *flags, **more)
        proc.communicate(timeout=90)
        return proc.returncode, *self.results(name)

    def results(self, name):
        base = self.base / name / "results/protocol-fuzzing"
        camp = base / "normalized/protocol-campaign.json"
        return (jobs.report(self.base / name / "job-report.json"),
                json.loads((base / "tool-result.json").read_text()),
                json.loads(camp.read_text()) if camp.is_file() else {})

    def check_schemas(self, name):
        """The results fit their schemas, and the SARIF file has the references of the findings."""
        base = self.base / name / "results/protocol-fuzzing"
        for schema, path in (("protocol-campaign", "normalized/protocol-campaign.json"), ("tool-result", "tool-result.json")):
            rules = json.loads((ROOT / f"schemas/{schema}.schema.json").read_text(encoding="utf-8"))
            assert list(Draft7Validator(rules).iter_errors(json.loads((base / path).read_text()))) == []
        findings = json.loads((base / "tool-result.json").read_text())["findings"]
        sarif = json.loads((base / "normalized" / qa_protocol.SARIF_NAME).read_text())["runs"][0]["results"]
        for finding, result in zip(findings, sarif, strict=True):
            for key in ("evidence", "carried_from"):
                assert result["properties"].get(key) == finding.get(key)

    def wait_for(self, holds):
        path = self.base / "state/protocol-state.json"
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if path.is_file():
                job = json.loads(path.read_text())["job"]
                if job is not None and holds(job):
                    return
            time.sleep(0.02)
        raise AssertionError("no such checkpoint")

    def wait_for_failures(self, count):
        self.wait_for(lambda job: job["failure_count"] >= count)

    def deadly_target(self, number, reply=""):
        """A target that one case kills, without a reply that a check would call wrong, or after this one."""
        answer = f"                self.wfile.write({reply.encode()!r})\n" if reply else ""
        crash = f"            if number == {number}:\n{answer}                os.kill(os.getpid(), 9)\n"
        text = TARGET.replace("import socketserver, sys", "import os, socketserver, sys")
        (self.base / "target.py").write_text(text.replace("            self.wfile", crash + "            self.wfile"))

    def child_of(self, proc):
        for entry in Path("/proc").iterdir():
            try:
                fields = (entry / "stat").read_text().rpartition(")")[2].split()
                if entry.name.isdigit() and int(fields[1]) == proc.pid and b"session-child" in (entry / "cmdline").read_bytes():
                    return int(entry.name)
            except (OSError, ValueError, IndexError):
                continue
        raise AssertionError("no session child")


@pytest.fixture
def command(tmp_path):
    return Command(tmp_path)


def test_a_killed_job_is_resumed_with_its_failures_and_their_bytes(command):
    state = ["--state-dir", str(command.base / "state"), "--resume", "--max-cases"]
    proc = command.start("a", *state, "0")
    command.wait_for_failures(2)
    child = command.child_of(proc)
    os.kill(child, signal.SIGKILL)
    proc.kill()
    proc.communicate()
    assert not (command.base / "a/manifest.json").exists()
    assert json.loads((command.base / "state/protocol-state.json").read_text())["last_stop_reason"] == "running"
    path = max((command.base / "state/segments").glob("seg-*/*.spr"))
    os.truncate(path, path.stat().st_size - 5)
    rc, report, result, camp = command.run("b", *state, "20")
    assert rc == 0 and report["status"] == "success" and "1 earlier job(s)" in report["message"]
    command.check_schemas("b")
    carried, = camp["carried_over"]
    assert carried["job_id"] == "a" and carried["torn_bytes"] > 0 and carried["failure_count"] >= 2
    assert camp["index_start"] in (carried["test_case_count"], carried["test_case_count"] + 1)
    assert camp["last_case_index"] == camp["index_start"] + 19 and camp["failure_count"] == 2
    own, theirs = result["findings"]
    assert theirs["id"] == own["id"] + "-from-killed-job" and theirs["carried_from"] == {"job_id": "a", "reason": "killed"}
    assert own["partial_fingerprints"] == theirs["partial_fingerprints"]
    assert (own["occurrences"], theirs["occurrences"]) == (2, carried["failure_count"])
    evidence = theirs["evidence"]
    assert (evidence["clean_start"], evidence["sequence"], evidence["sequence_from"]) == ("clean", "complete", 1)
    copy = command.base / "b/results/protocol-fuzzing" / evidence["file"]
    assert hashlib.sha256(copy.read_bytes()).hexdigest() == evidence["file_sha256"]
    case = [frame for frame in frames(copy)[0] if frame.case == 3]
    assert [(frame.kind, frame.body()) for frame in case if frame.kind in (qpr.SEND, qpr.RECV)] == [
        (qpr.SEND, b"SET 3 secret-request\r\n"), (qpr.RECV, b"ERR INTERNAL secret-reply\r\n")]
    assert {frame.traffic for frame in case if frame.kind == qpr.SEND} == {qpr.FUZZ}


def _unreachable(command, name, result, finding_id, index, sequence="complete"):
    finding, = [item for item in result["findings"] if item["rule_id"] == qpf.UNREACHABLE_RULE]
    evidence = finding["evidence"]
    assert finding["id"] == finding_id and finding["last_case"]["evidence"] == evidence
    assert finding["last_case"]["id"] == f"case-{index:04d}" and finding["last_case"]["name"] == f"kv:[kv.key:{index}]"
    assert (evidence["clean_start"], evidence["sequence"], evidence["sequence_from"]) == ("clean", sequence, 1)
    copy = command.base / name / "results/protocol-fuzzing" / evidence["file"]
    assert hashlib.sha256(copy.read_bytes()).hexdigest() == evidence["file_sha256"]
    found, (first, last) = frames(copy)[0], evidence["records"]
    mine = [frame for frame in found if first <= frame.seq <= last]
    assert [frame.body() for frame in mine if frame.kind == qpr.SEND] == [b"SET %d secret-request\r\n" % index]
    assert any(frame.kind == qpr.OPEN_FAILED for frame in mine) and mine[0].case == index
    # What led to it is there too: every message since the target started.
    parts_copied = sorted((copy.parent / f"seg-{evidence['segment']:06d}").glob("part-*.spr"))
    sent = [frame.case for path in parts_copied for frame in frames(path)[0] if frame.kind == qpr.SEND]
    assert sent[-1] == index and sent == list(range(sent[0], index + 1))
    return finding


def test_a_target_that_dies_is_found_with_everything_that_led_to_it(command):
    command.deadly_target(9)
    rc, report, result, camp = command.run("a", "--state-dir", str(command.base / "state"), "--max-cases", "0", "--timeout", "3")
    assert rc == 0 and report["target_unreachable"] is camp["target_unreachable"] is True and camp["exhausted"] is False
    # Without the start of the target and the reports.
    assert 1 < camp["fuzzing_seconds"] < camp["duration_seconds"]
    command.check_schemas("a")
    finding = _unreachable(command, "a", result, qpf.UNREACHABLE_RULE, 9)
    assert camp["last_case_index"] == 9 and camp["connect_retries"] > 5 and "secret" not in json.dumps(result)
    assert finding["evidence"]["file"] in finding["message"]
    # The campaign goes on after the case that killed the target.
    (command.base / "target.py").write_text(TARGET)
    rc, _report, result, camp = command.run("b", "--state-dir", str(command.base / "state"), "--resume", "--max-cases", "5")
    assert rc == 0 and camp["index_start"] == 10 and camp["carried_over"] == []
    assert qpf.UNREACHABLE_RULE not in [item["rule_id"] for item in result["findings"]]


@pytest.mark.parametrize("state", [True, False])
def test_a_case_with_a_wrong_reply_that_also_kills_the_target_is_in_both_findings(command, state):
    command.deadly_target(9, "ERR INTERNAL secret-last\r\n")
    flags = ["--state-dir", str(command.base / "state")] if state else []
    rc, _report, result, camp = command.run("a", *flags, "--max-cases", "0", "--timeout", "3")
    assert rc == 0 and camp["failure_count"] == 2 and camp["recording"]["failing_cases_without_records"] == 0
    command.check_schemas("a")
    _unreachable(command, "a", result, qpf.UNREACHABLE_RULE, 9)
    copy = command.base / "a/results/protocol-fuzzing/raw/segments/cases.spr"
    _once_and_whole(copy, [case["evidence"] for case in camp["failing_cases"]])


def test_a_job_that_is_killed_after_its_target_died_does_not_lose_that(command):
    command.deadly_target(9)
    state = ["--state-dir", str(command.base / "state")]
    proc = command.start("a", *state, "--max-cases", "0")
    command.wait_for(lambda job: job["target_lost"] is not None)
    os.kill(command.child_of(proc), signal.SIGKILL)
    proc.kill()
    proc.communicate()
    (command.base / "target.py").write_text(TARGET)
    rc, report, _result, _camp = command.run("b", *state)
    assert rc == 1 and "; 1 failing cases and 1 lost target of earlier jobs (a) are still unreported" in report["message"]
    rc, report, result, camp = command.run("c", *state, "--resume", "--max-cases", "2")
    assert rc == 0 and report["target_unreachable"] is camp["target_unreachable"] is False
    assert "this job also reports their 1 failing cases and 1 lost target" in report["message"]
    command.check_schemas("c")
    finding = _unreachable(command, "c", result, f"{qpf.UNREACHABLE_RULE}-from-killed-job", 9)
    assert finding["carried_from"] == {"job_id": "a", "reason": "killed"} and "127.0.0.1:" in finding["message"]
    carried, = camp["carried_over"]
    assert (carried["target_unreachable"], carried["failure_count"], carried["finding_count"]) == (True, 1, 2)
    assert camp["index_start"] == 10


def test_a_session_that_is_killed_while_its_target_is_dead_reports_that_itself(command):
    command.deadly_target(9)
    proc = command.start("a", "--state-dir", str(command.base / "state"), "--max-cases", "0")
    command.wait_for(lambda job: job["target_lost"] is not None)
    os.kill(command.child_of(proc), signal.SIGKILL)
    proc.communicate(timeout=30)
    report, result, _camp = command.results("a")
    assert proc.returncode == 1 and report["error_code"] == "BOOFUZZ_FAILED"
    _unreachable(command, "a", result, qpf.UNREACHABLE_RULE, 9)


def test_no_target_data_reaches_the_results_or_the_logs(command):
    rc, _report, result, camp = command.run("a", "--state-dir", str(command.base / "state"), "--max-cases", "15")
    assert rc == 0 and result["findings"] and camp["recording"]["records"] > 60
    kept = 0
    for path in [*(command.base / "a").rglob("*"), command.base / "a.jsonl", command.base / "state/protocol-state.json"]:
        if path.is_file():
            if path.suffix == ".spr":
                kept += b"secret-" in path.read_bytes()
            elif path.name != "boofuzz.db":
                assert b"secret-" not in path.read_bytes() and b"secret-".hex().encode() not in path.read_bytes(), path
    assert kept
    for beat in jobs.beats(command.base / "a.jsonl")[-1:]:
        assert (beat["state"], beat["segment"], beat["last_case_index"]) == ("completed", 1, 15) and beat["record_bytes"] > 0


def test_a_session_whose_run_command_died_stops_and_keeps_the_state_until_then(command):
    state = ["--state-dir", str(command.base / "state"), "--resume", "--max-cases"]
    proc = command.start("a", *state, "0")
    command.wait_for_failures(1)
    child = command.child_of(proc)
    os.kill(child, signal.SIGSTOP)
    try:
        proc.kill()
        proc.communicate()
        rc, report, _result, _camp = command.run("b", *state, "5")
        assert rc == 1 and report["error_code"] == "STATE_BUSY"
    finally:
        os.kill(child, signal.SIGCONT)
    deadline = time.monotonic() + 15
    while Path(f"/proc/{child}").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    # The kernel told it to stop when its parent died, so its last checkpoint is complete.
    rc, _report, _result, camp = command.run("c", *state, "5")
    carried, = camp["carried_over"]
    assert rc == 0 and (carried["reason"], carried["torn_bytes"], carried["tail_uncertain"]) == ("killed", 0, False)
    # It did not run to the end of its 1,000 cases first.
    assert camp["index_start"] < 500


def test_a_session_that_is_killed_alone_reports_from_its_records(command):
    state = ["--state-dir", str(command.base / "state"), "--resume", "--max-cases"]
    proc = command.start("a", *state, "0")
    command.wait_for_failures(1)
    os.kill(command.child_of(proc), signal.SIGKILL)
    proc.communicate(timeout=30)
    report, result, camp = command.results("a")
    assert proc.returncode == 1 and report["error_code"] == "BOOFUZZ_FAILED" and camp == {}
    finding, = result["findings"]
    assert finding["check"] == "internal error reply" and finding["evidence"]["file"]
    rc, _report, result, camp = command.run("b", *state, "3")
    assert rc == 0 and [f["carried_from"]["reason"] for f in result["findings"] if "carried_from" in f] == ["error"]
    assert [f["id"].endswith("-from-failed-job") for f in result["findings"]][-1]


def test_a_state_that_a_session_left_broken_is_not_written_over(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    job.kill()
    path = tmp_path / "state/protocol-state.json"
    path.write_text("{")
    with pytest.raises(qa_tools.QAToolError) as caught:
        job.state.after_session(True, qpf.FailureGroups("kv", LITERALS))
    assert caught.value.code == "STATE_CORRUPT"
    report = {"message": "x"}
    qa_protocol._close_state_after_an_error(report, job.state, None, [], False)
    assert path.read_text() == "{" and report == {"message": "x"}


def test_sarif_takes_references_to_records_and_no_other_evidence(tmp_path):
    job = Job(tmp_path, "a")
    job.case(["no reply"])
    counts, _copied = job.end()
    whole = counts["failing_cases"][0]["evidence"]
    to_sarif = qa_protocol._sarif_writer()["tool_result_to_sarif"]
    values = [whole, {"records": [1, 2]}, {**whole, "text": "secret", "sequence": {"text": "secret"}, "gaps": "secret"},
              {"text": "secret"}, "secret", {"records": "secret"}, {"records": ["secret", 2]}, {"records": [1, 2, 3]}]
    findings = [{"id": "a", "title": "a", "severity": "low", "evidence": value} for value in values]
    results = to_sarif({"tool": "t", "findings": findings})["runs"][0]["results"]
    assert [result["properties"].get("evidence") for result in results] == [
        whole, {"records": [1, 2]}, {name: value for name, value in whole.items() if name not in ("sequence", "gaps")},
        None, None, None, None, None]


def test_an_external_target_is_never_called_clean(command):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = subprocess.Popen([sys.executable, str(command.base / "target.py"), "--port", str(port)])
    try:
        assert qa_protocol._wait_for_port("127.0.0.1", port) == ""
        flags = ["--state-dir", str(command.base / "state"), "--resume", "--port", str(port), "--max-cases", "5"]
        assert command.run("a", *flags, target=False)[0] == 0
        rc, _report, _result, camp = command.run("b", *flags, target=False)
        assert rc == 0 and camp["recording"]["start"] == {"state": "unknown", "reason": "external_target"}
        assert (camp["recording"]["segments"], camp["index_start"]) == (1, 6)
        # SPT starts a target on a port that is taken: its own process is not the one that answers.
        rc, _report, _result, camp = command.run("c", "--port", str(port), "--max-cases", "3")
        assert camp["recording"]["start"] == {"state": "unknown", "reason": "port_already_open"}
    finally:
        server.kill()
        server.wait()


def test_a_job_with_records_off_works_as_before(command):
    rc, _report, result, camp = command.run("a", "--record", "off", "--max-cases", "5")
    assert rc == 0 and camp["recording"]["enabled"] is False and camp["recording"]["records"] == 0
    command.check_schemas("a")
    assert "evidence" not in result["findings"][0] and not (command.base / "a/results/protocol-fuzzing/raw/segments").exists()


def test_every_refused_resume_names_the_failures_that_no_job_reported(command):
    state = ["--state-dir", str(command.base / "state")]
    proc = command.start("a", *state, "--max-cases", "0")
    command.wait_for_failures(2)
    os.kill(command.child_of(proc), signal.SIGKILL)
    proc.kill()
    proc.communicate()
    for name, code, *flags in (("b", "RESUME_MISMATCH", "--resume", "--mode", "clean"), ("c", "STATE_EXISTS")):
        rc, report, _result, _camp = command.run(name, *state, *flags)
        assert rc == 1 and report["error_code"] == code
        found = re.search(r"; ([0-9]+) failing cases of earlier jobs \(a\) are still unreported in (.+?);", report["message"])
        assert int(found[1]) >= 2 and found[2] == str(command.base / "state")
        assert "what the killed job a recorded last is not read yet; to report them, resume the" in report["message"]
    # A job that ends in an error leaves them unreported too, and a job that ends well says nothing of the kind.
    script = command.base / "campaign.py"
    good = script.read_text()
    flags = [*state, "--resume", "--max-cases", "5"]
    (command.base / "target.py").rename(command.base / "away.py")
    (command.base / "target.py").write_text("raise SystemExit(1)")
    rc, report, _result, _camp = command.run("d", *flags)
    assert rc == 1 and report["error_code"] == "TARGET_START_FAILED"
    assert "failing cases of earlier jobs (a) are still unreported" in report["message"] and "recorded last" not in report["message"]
    (command.base / "away.py").rename(command.base / "target.py")
    assert script.read_text() == good
    rc, report, _result, camp = command.run("e", *flags)
    assert rc == 0 and "unreported" not in report["message"] and [item["job_id"] for item in camp["carried_over"]] == ["a"]
    log = (command.base / "e/logs/protocol-fuzzing.log").read_text()
    assert f"job a (killed) has {camp['carried_over'][0]['failure_count']} failing cases that no job has reported yet" in log


def test_the_record_that_an_error_points_to_outlives_the_discarded_campaign(command):
    script = command.base / "campaign.py"
    script.write_text(script.read_text().replace("SET %d secret-request", "no number in secret-request"))
    rc, report, _result, _camp = command.run("a", "--state-dir", str(command.base / "state"), "--max-cases", "3")
    assert rc == 1 and report["error_code"] == "BOOFUZZ_ERROR" and "secret" not in json.dumps(report)
    number = int(re.search(r"record ([0-9]+) of the traffic records has its message", report["message"])[1])
    assert [path.name for path in (command.base / "state").iterdir()] == ["protocol-state.lock"]
    path, = (command.base / "a/results/protocol-fuzzing/raw/segments").rglob("part-*.spr")
    error, = [frame for frame in frames(path)[0] if frame.seq == number]
    assert error.kind == qpr.ERROR and error.text().startswith("TypeError: ")


def test_a_campaign_that_fails_before_its_first_case_can_start_again(command):
    script = command.base / "campaign.py"
    good = script.read_text()
    script.write_text("raise ValueError('typo')\n")
    flags = ["--state-dir", str(command.base / "state"), "--max-cases", "3"]
    rc, report, _result, _camp = command.run("a", *flags)
    assert rc == 1 and report["error_code"] == "CAMPAIGN_SCRIPT_ERROR"
    assert [path.name for path in (command.base / "state").iterdir()] == ["protocol-state.lock"]
    script.write_text(good)
    assert command.run("b", *flags)[0] == 0


def _press_ctrl_c(command, name, ready, after=0.0, close=False):
    """Run a campaign in a terminal of its own, and press Ctrl+C there this many seconds after the file ready exists.
    close: close the terminal instead."""
    import pty
    ours, theirs = pty.openpty()
    seen = bytearray()
    try:
        proc = command.start(name, terminal=theirs)
        started, pressed = time.monotonic(), False
        while proc.poll() is None:
            assert time.monotonic() - started < 60, bytes(seen[-500:])
            if select.select([ours], [], [], 0.01)[0]:
                seen += os.read(ours, 65536)
            if not pressed and ready.exists():
                time.sleep(after)
                if close:
                    break
                os.write(ours, b"\x03")
                pressed = True
        if close:
            os.close(ours)
            return proc.wait(timeout=30)
        assert pressed and proc.returncode in (0, 1), bytes(seen[-500:])
    finally:
        with contextlib.suppress(OSError):  # it can be closed already
            os.close(ours)
        os.close(theirs)
    return command.results(name)[1:]


def test_ctrl_c_in_a_terminal_does_not_end_the_target_before_the_fuzzer(command):
    # The terminal sends the signal to every program in it. The cases that came after it found no target.
    told, ready = command.base / "told", command.base / "ready"
    text = TARGET.replace("import socketserver, sys", "import os, pathlib, signal, socketserver, sys").replace(
        "            number = int(line.split()[1])\n", f"            number = int(line.split()[1])\n            number == 20 and pathlib.Path({str(ready)!r}).touch()\n")
    (command.base / "target.py").write_text(text.replace(
        "\nServer(", f"\nsignal.signal(signal.SIGINT, lambda *_: (pathlib.Path({str(told)!r}).touch(), os._exit(0)))\nServer(", 1))
    result, camp = _press_ctrl_c(command, "stopped", ready)
    assert not [item for item in result["findings"] if item["rule_id"] == qpf.UNREACHABLE_RULE] and camp["target_unreachable"] is False
    assert not told.exists() and camp["cancelled"] is True and 20 <= camp["test_case_count"] < 1000


def test_a_closed_terminal_leaves_no_target_running(command):
    pid = command.base / "pid"
    text = TARGET.replace("import socketserver, sys", "import os, pathlib, socketserver, sys")
    (command.base / "target.py").write_text(text.replace("\nServer(", f"\npathlib.Path({str(pid)!r}).write_text(str(os.getpid()))\nServer(", 1))
    _press_ctrl_c(command, "closed", pid, after=1, close=True)
    target, deadline = Path(f"/proc/{pid.read_text()}/stat"), time.monotonic() + 10

    def running():
        try:
            return target.read_text().rpartition(")")[2].split()[0] != "Z"
        except (FileNotFoundError, ProcessLookupError):  # The second when it ends while this reads.
            return False

    while running():
        assert time.monotonic() < deadline, "the target is still running"
        time.sleep(0.05)


def test_a_target_that_a_case_kills_just_before_ctrl_c_is_still_reported(command):
    ready = command.base / "ready"
    command.deadly_target(25)
    target = command.base / "target.py"
    target.write_text(target.read_text().replace("os.kill(", f"open({str(ready)!r}, 'w').close(); os.kill("))
    result, camp = _press_ctrl_c(command, "died", ready, after=0.5)
    assert camp["cancelled"] is True and camp["target_unreachable"] is True and camp["test_case_count"] == 25
    _unreachable(command, "died", result, qpf.UNREACHABLE_RULE, 25)
