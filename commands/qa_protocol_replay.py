"""Replays findings of a qa-protocol job against new targets, for commands/qa_protocol.py.

Each attempt gets a target of its own from the host command, sends the recorded bytes again and compares what the target
does with what the finding says. First comes the failing case alone. Only when that does not bring the failure back, all
that this target had got before it is sent too. The bytes come from the traffic records, never from the campaign script.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import signal
import socket
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import qa_protocol_findings as findings_of
import qa_protocol_handshake as handshake
import qa_protocol_record as record
import qa_protocol_watch as watch
import qa_tools

RESULT_NAME = "protocol-replay.json"
ATTEMPTS_RANGE, SETTLE_RANGE, TIMEOUT_LIMIT = (1, 50), (0.0, 600.0), 72 * 3600
MAX_JSON_BYTES = 256 << 20
CONNECT_SECONDS = 2.0
# How long an answer may take that came in the campaign, and how long after its first bytes the rest may take.
ANSWER_SECONDS, REST_SECONDS = 2.0, 0.1
# On top of what the campaign waited for an answer that did not come.
SILENCE_MARGIN_SECONDS = 0.05
# After a refused connect: how long the engine may take to say that the target ended.
END_AFTER_REFUSAL_SECONDS = 1.0
# How often a target that seems to hang gets a message that an earlier target answered.
KNOWN_GOOD_TRIES = 3
KNOWN_GOOD_BYTES = 1 << 20
KEPT_ANSWER_BYTES = 4096
POLL_SECONDS = 0.02

VERDICTS = ("reproduced", "flaky", "changed", "not_reproduced", "not_replayable", "not_run")
_END_RE = re.compile(r"target-(?:died-[a-z0-9-]{1,40}|exited)")
_THREAD_RULES = (findings_of.THREADS_GONE_RULE, findings_of.THREADS_GROWING_RULE)
# Nothing of a job is trusted: these are the kinds of records that are sent again.
_PLAYED = {record.OPEN, record.CLOSE, record.SEND, record.RECV, record.IO_ERROR}


class NotReplayableError(Exception):
    """Why a finding cannot be replayed at all."""


def _read_json(path: Path) -> dict[str, Any]:
    with os.fdopen(record.open_regular(path), "rb") as handle:
        data = handle.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES:
        raise ValueError(f"{path.name} is too large")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


class SourceJob:
    """The job whose findings are replayed: its report, its findings and its traffic records."""

    def __init__(self, job_dir: Path, state_dir: Path | None) -> None:
        self._raw = job_dir / "results/protocol-fuzzing/raw/segments"
        self._state = state_dir / record.SEGMENTS_NAME if state_dir is not None else None
        try:
            report = _read_json(job_dir / "job-report.json")
            result = _read_json(job_dir / "results/protocol-fuzzing/tool-result.json")
            self.job_id = str(report["job_id"])
            target = report.get("target_container")
            self.target: dict[str, Any] = target if isinstance(target, dict) else {}
            campaign = report.get("campaign")
            self.protocol = str(campaign["protocol"]) if isinstance(campaign, dict) else str(result["target"])
            self.findings = [item for item in result["findings"] if isinstance(item, dict)]
            index = _read_json(self._raw / record.INDEX_NAME) if (self._raw / record.INDEX_NAME).exists() else {}
            self._segments = {item["id"]: item for item in index.get("segments", [])}
            self._hashes = {item["file"]: item["sha256"] for item in index.get("files", [])}
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise qa_tools.QAToolError("REPLAY_SOURCE_INVALID", f"--from-job is not the directory of a finished qa-protocol job: "
                                       f"{type(exc).__name__}: {exc}") from exc
        self._checked: dict[Path, bool] = {}

    def segment_of_start(self, start: Any) -> int:
        """The segment of this job's start of the target. Earlier jobs of a campaign counted their starts from 1 too."""
        found = [number for number, item in self._segments.items() if item.get("start", {}).get("container_start") == start]
        if not found:
            raise NotReplayableError("the job has no traffic records of that start of the target")
        return max(found)

    def _intact(self, path: Path, sha256: str) -> bool:
        if path not in self._checked:
            self._checked[path] = path.is_file() and (not sha256 or qa_tools.hash_regular_file(path) == sha256)
        return self._checked[path]

    def _parts(self, segment: int) -> Iterator[tuple[dict[str, Any], Path | None]]:
        for part in self._segments.get(segment, {}).get("parts", []):
            relative = f"seg-{segment:06d}/part-{part['n']:06d}.spr"
            places = [(self._raw / relative, self._hashes.get(relative, ""))]
            if self._state is not None:
                places.append((self._state / relative, part.get("sha256", "")))
            yield part, next((path for path, sha256 in places if self._intact(path, sha256)), None)

    def missing(self, segment: int, first: int, last: int) -> bool:
        """Whether a record of this range is in no file. Files that changed since the job count as missing."""
        need = first
        for part, path in self._parts(segment):
            if part["last"] < need or part["first"] > last:
                continue
            if path is None or part["first"] > need:
                return True
            need = part["last"] + 1
        return need <= last

    def frames(self, segment: int, first: int, last: int) -> Iterator[record.Frame]:
        """The records of this range, as far as there are any."""
        for part, path in self._parts(segment):
            if path is not None and part["last"] >= first and part["first"] <= last:
                yield from (frame for frame in record.read_frames(path) if first <= frame.seq <= last)

    def case_copy(self, segment: int, first: int, last: int) -> Iterator[record.Frame]:
        """The records of one failing case from the job's file with only those."""
        path = self._raw / record.CASES_NAME
        if not self._intact(path, self._hashes.get(record.CASES_NAME, "")):
            return
        now = 0
        for frame in record.read_frames(path):
            if frame.kind == record.FILE_HEADER:
                now = int(frame.info().get("segment", 0))
            elif now == segment and first <= frame.seq <= last:
                yield frame

    def last_record(self, segment: int) -> int:
        return max((part["last"] for part, _ in self._parts(segment)), default=0)


class Plan:
    """What is sent for one finding: the case alone, and all that led to it."""

    def __init__(self, source: SourceJob, finding: dict[str, Any]) -> None:
        self._source = source
        self.rule = str(finding.get("rule_id", ""))
        if self.rule in _THREAD_RULES:
            raise NotReplayableError("a changed thread count shows only after minutes of traffic")
        if self.rule == findings_of.BEYOND_LIMIT_RULE:
            raise NotReplayableError("it stands for many failures and names no case")
        end = finding.get("attribution") or {}
        self.basis = str(end.get("basis", ""))
        ref = finding.get("evidence")
        if ref is not None:
            problem = findings_of.evidence_error(ref)
            if problem:
                raise NotReplayableError(f"its reference to the traffic records is malformed: {problem}")
            self.segment, (self.first, self.last) = ref["segment"], ref["records"]
            self.begin, self.sequence, self.gaps = ref["sequence_from"], ref["sequence"], ref["gaps"]
        elif self.rule.startswith(findings_of.LOG_RULE) and end:
            # Such a finding failed no check, so it names cases by their time and not by their records.
            self.segment = source.segment_of_start(end.get("start"))
            seqs = [frame.seq for frame in source.frames(self.segment, 0, 1 << 62)
                    if end["first_case"] <= frame.case <= end["last_case"]]
            if not seqs:
                raise NotReplayableError("the traffic records of its cases are not in the job's directory. If the campaign had a "
                                         "state directory, name it with --from-state-dir")
            self.first, self.last, self.begin, self.gaps = seqs[0], seqs[-1], 1, 0
            self.sequence = "complete"
        else:
            raise NotReplayableError("the job has no traffic records of it")
        self.case_first = self.first
        if self.basis == "silent":
            # Which of the unanswered cases hung the target is not known, so all of them are the case.
            silent = (frame.seq for frame in source.frames(self.segment, self.begin, self.last) if frame.case >= end["first_case"])
            self.case_first = min(next(silent, self.first), self.first)
        self.whole = not source.missing(self.segment, self.begin, self.last)
        if not any(frame.kind == record.SEND for frame in self.frames("case")):
            raise NotReplayableError("the records of its case are not in the job's directory, or it sent nothing")
        if any(frame.flags & (record.FLAG_TRUNCATED | record.FLAG_UNKNOWN) for frame in self.frames("case") if frame.kind == record.SEND):
            raise NotReplayableError("a message of its case was not recorded in full")
        self.known_good = self._known_good()
        if self.rule == findings_of.NOT_ANSWERING_RULE and not self.known_good:
            raise NotReplayableError("no recorded message of that target had an answer, so a hang could not be told from silence")
        # Whether there is anything to send besides the case.
        self.more = any(frame.kind == record.SEND for frame in source.frames(self.segment, self.begin, self.case_first - 1))

    def frames(self, scope: str) -> Iterator[record.Frame]:
        first = self.case_first if scope == "case" else self.begin
        if scope == "case" and self._source.missing(self.segment, first, self.last):
            return self._source.case_copy(self.segment, self.first, self.last)
        return self._source.frames(self.segment, first, self.last)

    def _known_good(self) -> list[record.Frame]:
        """The first case that had an answer, to ask a target whether it still answers."""
        kept: list[record.Frame] = []
        case, size, answered = 0, 0, False
        for frame in self._source.frames(self.segment, self.begin, self.case_first - 1):
            if frame.case != case:
                if answered and size <= KNOWN_GOOD_BYTES:
                    return kept
                kept, case, size, answered = [], frame.case, 0, False
            if frame.kind in _PLAYED and size <= KNOWN_GOOD_BYTES:
                kept.append(frame)
                size += frame.size
            answered = answered or (frame.kind == record.RECV and frame.transferred > 0)
        return kept if answered and size <= KNOWN_GOOD_BYTES else []


class Player:
    """Sends recorded traffic to one target and notes what comes back."""

    def __init__(self, port: int, ended: Callable[[], bool], stopping: Callable[[], bool], *, recorded_pace: bool = False) -> None:
        self._port, self._ended, self._stopping, self._paced = port, ended, stopping, recorded_pace
        self._sockets: dict[int, socket.socket] = {}
        self.sent = 0
        self.unreachable = self.stopped = False
        # Of the records in the compared range: what the campaign saw and what the replay saw.
        self.before: list[tuple[str, bytes]] = []
        self.now: list[tuple[str, bytes]] = []

    def close(self) -> None:
        for sock in self._sockets.values():
            with contextlib.suppress(OSError):
                sock.close()
        self._sockets.clear()

    def play(self, frames: Iterator[record.Frame], first: int = 0) -> None:
        """Play the records in order. From record number first on, answers are compared. Ends early when the target ended."""
        began, base, look = time.monotonic(), 0, 0.0
        for frame in frames:
            if frame.kind not in _PLAYED:
                continue
            base = base or frame.mono_ns
            while self._paced and not self._stopping():
                wait = (frame.mono_ns - base) / 1e9 - (time.monotonic() - began)
                if wait <= 0:
                    break
                time.sleep(min(wait, 0.2))
            now = time.monotonic()
            if self._stopping():
                self.stopped = True
                return
            if now >= look:
                look = now + 0.1
                if self._ended():
                    return
            if not self._step(frame, frame.seq >= first):
                return

    def _step(self, frame: record.Frame, compare: bool) -> bool:
        """Play one record. False when the target takes no more connections."""
        if frame.kind == record.OPEN:
            try:
                self._sockets[frame.conn] = socket.create_connection((watch.HOST, self._port), timeout=CONNECT_SECONDS)
            except OSError:
                deadline = time.monotonic() + END_AFTER_REFUSAL_SECONDS
                while not self._ended() and time.monotonic() < deadline:
                    time.sleep(POLL_SECONDS)
                self.unreachable = True
                return False
            return True
        sock = self._sockets.get(frame.conn)
        if sock is None:  # it was opened before the first record that is played
            if frame.kind != record.SEND or not self._step(frame._replace(kind=record.OPEN), False):
                return frame.kind != record.SEND
            sock = self._sockets[frame.conn]
        if frame.kind == record.CLOSE:
            self._sockets.pop(frame.conn).close()
            return True
        reading = frame.kind == record.RECV or (frame.kind == record.IO_ERROR and frame.info().get("operation") == "recv")
        failed = frame.kind == record.IO_ERROR
        if failed:
            said = (f"{frame.info().get('operation')}-error", b"")
        else:
            said = ("answer", frame.body()) if frame.transferred else ("silence", b"")
        if not reading:
            body = frame.body().partition(b"\n")[2] if failed else frame.body()
            try:
                sock.settimeout(CONNECT_SECONDS)
                sock.sendall(body)
                self.sent += 1
                got = ("sent", b"")
            except OSError:
                got = ("send-error", b"")
            if compare and (failed or got[0] != "sent"):
                self.before.append(said if failed else ("sent", b""))
                self.now.append(got)
            return True
        got = self._receive(sock, frame, failed)
        if compare:
            self.before.append(said)
            self.now.append(got)
        return True

    def _receive(self, sock: socket.socket, frame: record.Frame, failed: bool) -> tuple[str, bytes]:
        expected = 0 if failed else frame.transferred
        limit = ANSWER_SECONDS if expected or failed else frame.elapsed_us / 1e6 + SILENCE_MARGIN_SECONDS
        most = max(1, min(frame.requested or 65536, record.MESSAGE_BYTES))
        data, deadline = b"", time.monotonic() + limit
        while len(data) < max(1, expected) and len(data) < most:
            left = min(deadline - time.monotonic(), 0.2)
            if left <= 0 or self._stopping():
                break
            sock.settimeout(left)
            try:
                chunk = sock.recv(most - len(data))
            except TimeoutError:
                continue
            except OSError:
                return ("answer", data) if data else ("recv-error", b"")
            if not chunk:
                break
            data += chunk
            deadline = time.monotonic() + REST_SECONDS
        return ("answer", data) if data else ("silence", b"")

    def answers(self, known_good: list[record.Frame]) -> bool:
        """Whether the target still answers a message that one like it answered before."""
        for _ in range(KNOWN_GOOD_TRIES):
            probe = Player(self._port, self._ended, self._stopping)
            try:
                probe.play(iter(known_good))
                if any(kind == "answer" for kind, _ in probe.now):
                    return True
            finally:
                probe.close()
        return False


class Replay:
    """All attempts of one job."""

    def __init__(self, client: watch.TargetClient, source: SourceJob, args: Any, runner_dir: Path, raw: Path, stopping: Callable[[], bool]) -> None:
        self._client, self._source, self._args, self._runner, self._raw = client, source, args, runner_dir, raw
        self._stopping = stopping
        self.attempts = 0

    def finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        """The verdict on one finding, with its attempts."""
        prints = finding.get("partial_fingerprints") or {}
        said: dict[str, Any] = {"id": str(finding.get("id", "")), "rule_id": str(finding.get("rule_id", "")),
                                "fingerprint": str(prints.get(findings_of.FINGERPRINT_NAME, "")), "verdict": "not_run", "needs": "",
                                "reproduced": 0, "of": 0, "reason": "", "sequence": "", "gaps": 0, "attempts": []}
        try:
            plan = Plan(self._source, finding)
            self._same_log_options(plan)
        except NotReplayableError as exc:
            return {**said, "verdict": "not_replayable", "reason": str(exc)}
        except (ValueError, KeyError, TypeError, OSError) as exc:
            return {**said, "verdict": "not_replayable", "reason": f"its records cannot be read: {type(exc).__name__}"}
        said.update(sequence=plan.sequence if plan.whole else "incomplete", gaps=plan.gaps)
        done: list[dict[str, Any]] = said["attempts"]
        for scope in ("case", "sequence") if plan.more else ("case",):
            tried = 0
            while tried < self._args.attempts:
                if self._stopping():
                    break
                attempt = self._attempt(plan, scope)
                if attempt is None:
                    break
                done.append(attempt)
                tried += 1
                # One look at the case alone. More of it is only worth its time once it has worked.
                if scope == "case" and plan.more and tried == 1 and attempt["outcome"] != "reproduced":
                    break
            if any(item["outcome"] == "reproduced" for item in done if item["scope"] == scope):
                break
        return self._verdict(said, plan)

    def _verdict(self, said: dict[str, Any], plan: Plan) -> dict[str, Any]:
        done = said["attempts"]
        if not done:
            return {**said, "reason": "the time was up or the job was stopped"}
        scope = done[-1]["scope"]
        outcomes = [item["outcome"] for item in done if item["scope"] == scope]
        good = outcomes.count("reproduced")
        said.update(reproduced=good, of=len(outcomes))
        if good:
            said.update(verdict="reproduced" if good == len(outcomes) else "flaky", needs=scope)
        elif scope == "case" and plan.more:
            # Only the short try was made. That says nothing about the whole sequence.
            said.update(verdict="not_run", reason="the time was up before all that led to the case was sent")
        else:
            said["verdict"] = "changed" if any(item["outcome"] == "changed" for item in done) else "not_reproduced"
            if plan.more and (not plan.whole or plan.sequence != "complete" or plan.gaps):
                said["reason"] = "not all that led to the case is in the records, so a part of the cause can be missing"
        return said

    def _same_log_options(self, plan: Plan) -> None:
        if plan.rule.startswith(findings_of.LOG_RULE) and (
                self._client.state()["container"]["signals_sha256"] != self._source.target.get("signals_sha256")):
            raise NotReplayableError("the options about the target's log are not those of the job: give the same --target-log-file, "
                                     "--target-log-text and --target-signal-off")

    def _attempt(self, plan: Plan, scope: str) -> dict[str, Any] | None:
        """One new target, the traffic, and what came of it. None when stopped before there was a result."""
        start = self._client.start("replay", self._args.port, cancelled=self._stopping)
        if start is None:
            return None
        number = start["container_start"]

        def _ended() -> bool:
            state = self._client.state()
            return state["start"] == number and state["state"] == "exited"

        began, clock = time.time(), time.monotonic()
        player = Player(self._args.port, _ended, self._stopping, recorded_pace=self._args.pace == "recorded")
        silent = False
        try:
            player.play(plan.frames(scope), plan.first)
            if plan.rule == findings_of.NOT_ANSWERING_RULE and not _ended() and not self._stopping():
                silent = not player.answers(plan.known_good) and not _ended()
            elif plan.rule == findings_of.UNREACHABLE_RULE:
                player.unreachable = player.unreachable or not self._connects()
            # A late crash, or a line of the log that comes later. The connections stay open, as they were.
            deadline = time.monotonic() + self._args.settle_seconds
            while not silent and not _ended() and time.monotonic() < deadline and not self._stopping():
                time.sleep(POLL_SECONDS)
        finally:
            player.close()
        seconds = round(time.monotonic() - clock, 3)
        stopped = self._stopping()
        end = self._client.stop()
        if self._client.stopped != "confirmed":
            self._client.check_runner()
            raise qa_tools.QAToolError("TARGET_RESET_FAILED", "The host command did not confirm that a target was stopped")
        ended = end is not None and end["by_itself"]
        rule = watch.end_of(end)[0] if ended and end is not None else ""
        names = self._log_names(number, began)
        if player.before != player.now:
            self._keep_answers(player, number)
        outcome = self._outcome(plan, player, rule, silent, names)
        if stopped and outcome != "reproduced":
            return None
        self.attempts += 1
        return {"scope": scope, "start": number, "clean_start": start["state"], "outcome": outcome, "ended": rule,
                "exit_code": end["exit_code"] if ended and end is not None else None, "messages_sent": player.sent,
                "answers": "same" if player.before == player.now else "different", "target_log": names, "seconds": seconds}

    def _connects(self) -> bool:
        try:
            socket.create_connection((watch.HOST, self._args.port), timeout=CONNECT_SECONDS).close()
        except OSError:
            return False
        return True

    def _outcome(self, plan: Plan, player: Player, rule: str, silent: bool, names: list[str]) -> str:
        """Whether the finding came back. changed: something else went wrong, or a check's case had another answer."""
        if plan.rule == findings_of.UNREACHABLE_RULE:
            good = player.unreachable or bool(rule)
        elif plan.rule == findings_of.NOT_ANSWERING_RULE:
            good = silent
        elif _END_RE.fullmatch(plan.rule):
            good = rule == plan.rule
        elif plan.rule.startswith(findings_of.LOG_RULE):
            good = plan.rule.removeprefix(findings_of.LOG_RULE) in names
        else:
            # A check of the script cannot run without its session. The same answers would fail it again.
            good = player.before == player.now
            return "reproduced" if good else "changed"
        return "reproduced" if good else "changed" if rule or silent else "not_reproduced"

    def _log_names(self, start: int, began: float) -> list[str]:
        """What the target's log had after the first record was sent and before SPT stopped it."""
        stops = [item.get("stop_at") for item in handshake.read_lines(self._runner / handshake.STARTS_NAME)
                 if item.get("event") == "end" and item.get("start") == start]
        stop = findings_of.seconds_of(stops[-1]) if stops and stops[-1] else float("inf")
        return sorted({mark["name"] for item in handshake.read_lines(self._runner / handshake.SIGNALS_NAME) if item.get("start") == start
                       for mark in findings_of.checked_signals(item)["marks"] if began <= findings_of.seconds_of(mark["at"]) <= stop})

    def _keep_answers(self, player: Player, start: int) -> None:
        """Both answers, in raw/ because they hold what was exchanged."""
        def _said(items: list[tuple[str, bytes]]) -> list[dict[str, Any]]:
            return [{"kind": kind, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "hex": data[:KEPT_ANSWER_BYTES].hex()}
                    for kind, data in items]

        with (self._raw / "answers.jsonl").open("a", encoding="ascii") as lines:
            lines.write(json.dumps({"start": start, "campaign": _said(player.before), "replay": _said(player.now)}) + "\n")


def chosen(findings: list[dict[str, Any]], wanted: list[str]) -> list[dict[str, Any]]:
    """The findings with these IDs or fingerprints, all of them when none is named."""
    if not wanted:
        return findings
    found = []
    for name in wanted:
        same = [item for item in findings if name in (item.get("id"), (item.get("partial_fingerprints") or {}).get(findings_of.FINGERPRINT_NAME))]
        if not same:
            raise qa_tools.QAToolError("REPLAY_FINDING_UNKNOWN", f"The job has no finding {findings_of.plain_text(name, 100)!r}")
        found += [item for item in same if item not in found]
    return found


def confirmed(finding: dict[str, Any], said: dict[str, Any], job_id: str) -> dict[str, Any]:
    """The finding as this job reports it, once a replay brought it back. The fingerprint stays the same."""
    kept = ("id", "title", "severity", "rule_id", "check", "message_path", "fields", "partial_fingerprints", "logical_locations")
    again = said["verdict"] == "reproduced"
    what = "its case alone" if said["needs"] == "case" else "all that the target got before it, and its case"
    check = not said["rule_id"].startswith("target-")
    return {
        **{name: finding[name] for name in kept if name in finding}, "confidence": "high" if again and not check else "medium",
        "message": f"{finding.get('title', '')}. Found by job {findings_of.plain_text(job_id, 200)} and replayed against new targets: it came back "
        f"in {said['reproduced']} of {said['of']} attempts with {what}."
        + (" The target gave the same answers as in the campaign. The campaign script's own check did not run again." if check else ""),
        **({"first_case": {name: finding["first_case"].get(name) for name in ("id", "index", "name")}} if "first_case" in finding else {}),
        "occurrences": said["reproduced"], "replay": {name: value for name, value in said.items() if name != "attempts"},
    }


def validate(args: Any) -> None:
    for name, low, high in (("attempts", *ATTEMPTS_RANGE), ("settle_seconds", *SETTLE_RANGE), ("timeout", 1, TIMEOUT_LIMIT), ("port", 1, 65535),
                            ("heartbeat_interval", 0.5, 3600)):
        if not low <= getattr(args, name) <= high:
            raise qa_tools.QAToolError("BAD_REPLAY_OPTION", f"--{name.replace('_', '-')} must be between {low} and {high}")
    if args.heartbeat_file is not None and args.heartbeat_file.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink heartbeat file: {args.heartbeat_file}")


def _markdown(result: dict[str, Any]) -> str:
    lines = ["# Protocol Replay Summary", "", f"- Findings of job: {findings_of.plain_text(result['source_job_id'], 200)}",
             f"- Same target image: {result['same_image']}", f"- Same target options: {result['same_options']}",
             f"- Stop reason: {result['stop_reason']}" + (" (time budget reached)" if result["budget_reached"] else ""), ""]
    for item in result["results"]:
        lines.append(f"- {findings_of.plain_text(item['id'], 200)}: {item['verdict']}"
                     + (f", {item['reproduced']} of {item['of']}" if item["of"] else "") + (f", needs {item['needs']}" if item["needs"] else "")
                     + (f" ({item['reason']})" if item["reason"] else ""))
    return "\n".join([*lines, ""])


def run(args: Any, beats: Any, sarif_writer: Callable[[], dict[str, Any]]) -> int:
    """The replay subcommand: one job directory like that of a campaign, with a verdict on each finding."""
    artifacts = args.artifacts_dir.resolve()
    if not artifacts.is_dir() or any(artifacts.iterdir()):
        raise ValueError("mount a fresh empty output directory at ARTIFACTS_DIR")
    base = artifacts / "results/protocol-fuzzing"
    raw, normalized = base / "raw", base / "normalized"
    for directory in (raw, normalized, base / "reports"):
        directory.mkdir(parents=True)
    common = {"schema_version": qa_tools.SCHEMA_VERSION, "tool": "protocol-fuzzing", "stage": "protocol-replay"}
    report: dict[str, Any] = {**common, "job_id": args.job_id, "timestamp": qa_tools.utc_now(), "status": "error", "exit_code": 1}
    tool_result: dict[str, Any] = {**common, "target": args.protocol, "findings": [], "status": "error",
                                   "summary": {name: 0 for name in ("total", "critical", "high", "medium", "low", "info")}}
    cancel = threading.Event()
    before = {number: signal.signal(number, lambda _signum, _frame: cancel.set()) for number in (signal.SIGTERM, signal.SIGINT)}
    client = watch.TargetClient(args.target_container)
    deadline, next_beat = beats.started + args.timeout, 0.0
    results: list[dict[str, Any]] = []

    def _counts() -> dict[str, int]:
        return {f"replay_{name}": sum(item["verdict"] == name for item in results) for name in VERDICTS if name != "not_run"}

    def _stopping() -> bool:
        nonlocal next_beat
        now = time.monotonic()
        if now >= next_beat:
            next_beat = now + args.heartbeat_interval
            beats.emit("running", findings_done=len(results), **_counts(), **client.progress())
        return cancel.is_set() or now >= deadline

    final: dict[str, Any] = {}
    try:
        try:
            validate(args)
            writer = sarif_writer()
            source = SourceJob(args.from_job, args.from_state_dir)
            todo = chosen(source.findings, args.finding)
            if not todo:
                raise qa_tools.QAToolError("REPLAY_NO_FINDINGS", f"Job {findings_of.plain_text(source.job_id, 200)} has no finding to replay")
            replay = Replay(client, source, args, args.target_container / handshake.RUNNER_DIR, raw, _stopping)
            for finding in todo:
                results.append(replay.finding(finding))
            target = client.state()["container"]
            stop = "cancelled" if cancel.is_set() else "completed"
            result = {
                "schema_version": qa_tools.SCHEMA_VERSION, "job_id": args.job_id, "source_job_id": source.job_id, "protocol": source.protocol,
                "target_port": args.port, "attempts_wanted": args.attempts, "settle_seconds": args.settle_seconds, "pace": args.pace,
                # Not reproduced on another image can mean that the bug is fixed there.
                "same_image": target["image_id"] == source.target.get("image_id"),
                "same_options": target["options_sha256"] == source.target.get("options_sha256"),
                "attempt_count": replay.attempts, "verdicts": {name: sum(item["verdict"] == name for item in results) for name in VERDICTS},
                "stop_reason": stop, "budget_reached": not cancel.is_set() and any(item["verdict"] == "not_run" for item in results),
                "duration_seconds": round(time.monotonic() - beats.started, 3), "results": results,
            }
            found = [confirmed(finding, said, source.job_id) for finding, said in zip(todo, results, strict=True)
                     if said["verdict"] in ("reproduced", "flaky")]
            tool_result.update(findings=found, summary=writer["summarize"](found), status="success")
            qa_tools.write_json(normalized / RESULT_NAME, result)
            (base / "reports/protocol-summary.md").write_text(_markdown(result), encoding="utf-8")
            qa_tools.write_json_atomic(normalized / "protocol-fuzzing.sarif", writer["tool_result_to_sarif"](tool_result))
            told = ", ".join(f"{count} {name}" for name, count in result["verdicts"].items() if count)
            report.update(status="success", exit_code=0, replay={name: value for name, value in result.items() if name != "results"},
                          cancelled=cancel.is_set(), stop_reason=stop, message=f"protocol replay {stop} ({len(results)} findings: {told})")
            final = {"state": stop, "budget_reached": result["budget_reached"]}
        except qa_tools.QAToolError as exc:
            report.update(error_code=exc.code, message=str(exc))
        except (ValueError, OSError, KeyError, TypeError) as exc:
            report.update(message=f"{type(exc).__name__}: {exc}")
        if client.asked and client.stopped != "confirmed":
            client.stop()
        problem = client.copy_evidence(raw / "target")
        report["target_container"] = client.summary()
        if problem:
            report["message"] += f"; raw/target/ is not complete ({problem})"
        if report["status"] != "success":
            tool_result.update(findings=[], status="error", summary={name: 0 for name in tool_result["summary"]})
            final = {"state": "error", "error_code": report.get("error_code", ""), "message": report["message"][:300]}
        beats.final(final.pop("state"), findings_done=len(results), **_counts(), **client.progress(), **final)
        report["duration_seconds"] = int(time.monotonic() - beats.started)
        qa_tools.write_json(base / "tool-result.json", tool_result)
        qa_tools.write_json(artifacts / "job-report.json", report)
        qa_tools.emit_manifest(artifacts, args.job_id)
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
    print(json.dumps(report))
    return int(report["exit_code"])
