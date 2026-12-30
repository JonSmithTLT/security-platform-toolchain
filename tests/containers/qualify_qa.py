#!/usr/bin/env python3
"""Verify supplied local Rocky Linux 8 qa-native and qa-protocol images offline."""

from __future__ import annotations

import argparse
import concurrent.futures
import fcntl
import hashlib
import difflib
import itertools
import json
import os
import pty
import re
import select
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import termios
import time
import uuid
import zlib
from collections.abc import Callable, Sequence
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import jobs as job_files  # noqa: E402  (checks each report and heartbeat against the promised form)

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_NATIVE = ROOT / "examples/qa/native"

# The planted-bug campaign target (examples/qa/native/campaign_bugs.h). For each key:
# - "libfuzzer": what triage names in the clang libFuzzer (ASan + UBSan) build, as (sanitizer, crash_type);
# - "plain": what the plain AFL++ build does: "crash", "hang", or None (silent without a sanitizer);
# - "gcc": what triage names, from replay's output, in the GCC 8.5 + ASan build made with afl-gcc-fast
#   (GCC_FUZZ_FLAGS), or None if that build has no such bug (the hang is not built into the harness).
#   ABR is ("asan", "ABRT") because replay runs targets with ASan's handle_abort=1.
PLANTED_BUGS: dict[bytes, dict] = {
    b"HOF": {"libfuzzer": ("asan", "heap-buffer-overflow"), "plain": None, "gcc": ("asan", "heap-buffer-overflow")},
    b"UAF": {"libfuzzer": ("asan", "heap-use-after-free"), "plain": None, "gcc": ("asan", "heap-use-after-free")},
    b"SBO": {"libfuzzer": ("asan", "stack-buffer-overflow"), "plain": None, "gcc": ("asan", "stack-buffer-overflow")},
    b"DFR": {"libfuzzer": ("asan", "double-free"), "plain": "crash", "gcc": ("asan", "double-free")},
    b"NUL": {"libfuzzer": ("asan", "SEGV"), "plain": "crash", "gcc": ("asan", "SEGV")},
    b"DIV": {"libfuzzer": ("asan", "FPE"), "plain": "crash", "gcc": ("asan", "FPE")},
    b"ABR": {"libfuzzer": ("libfuzzer", "deadly-signal"), "plain": "crash", "gcc": ("asan", "ABRT")},
    b"LOP": {"libfuzzer": None, "plain": "hang", "gcc": None},
}
PLANTED_SOURCES = ("campaign_bugs.h", "campaign_libfuzzer.c", "campaign_file.c")
# The function in campaign_bugs.h that each planted bug fires from: triage's gdb backtrace must name it.
PLANTED_FUNCTIONS = {
    b"HOF": "spt_heap_overflow",
    b"UAF": "spt_use_after_free",
    b"SBO": "spt_stack_overflow",
    b"DFR": "spt_double_free",
    b"NUL": "spt_null_write",
    b"DIV": "spt_divide_by_zero",
    b"ABR": "spt_abort",
}
# qa-native's gdb: gcc-toolset-16's, linked into /usr/local/bin.
GDB_MAJOR = "17."
# AFL++ must find at least this many of the plain build's crashing bugs from the benign seeds.
# On the Docker lab host (~3k execs/s) every campaign that ran its full time found 1-3 of the 4 in
# 30 s and 2-4 in 60 s. The floor is 1, and 60 s leaves room for slower CI runners; the summary and
# the log record which were found.
PLANTED_AFL_MIN_CRASH_KEYS = 1
PLANTED_AFL_SECONDS = 60
# AFL++ on the GCC build with the libFuzzer-style harness (persistent mode); see qualify_planted_gcc.
PLANTED_GCC_MIN_CRASH_KEYS = 3
PLANTED_GCC_SECONDS = 30
# The flags docs/tasks/qa-rocky8.md recommends. GCC deletes a plain store through a pointer it can prove
# is NULL, even at -O1. The planted store is volatile, so NUL fires without the last flag and does not test it.
GCC_FUZZ_FLAGS = ["-g", "-O1", "-fno-delete-null-pointer-checks"]
# Bugs only a sanitizer sees: the GCC campaign must find at least one, or ASan is not doing its job.
SANITIZER_ONLY_KEYS = {b"HOF", b"UAF", b"SBO"}


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise SystemExit(f"QA qualification failed: {reason}")


SLOW_TARGET = '''#!/usr/bin/env python3
"""Benign loopback target that answers each line after a short delay."""
import argparse
import signal
import socketserver
import sys
import time

RUNNING = True


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.readline(4096):
            time.sleep(0.5)
            self.wfile.write(b"PONG\\r\\n")
            self.wfile.flush()


def _stop(_signum, _frame):
    global RUNNING
    RUNNING = False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, _stop)
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer((args.host, args.port), Handler) as server:
        server.daemon_threads = True
        server.timeout = 0.2
        while RUNNING:
            server.handle_request()
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''

# Answers 40 connections (one OK line per request line), then exits: the target dies mid-campaign.
DYING_TARGET = '''#!/usr/bin/env python3
"""Benign loopback target that serves 40 connections and then exits."""
import argparse
import socket
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(16)
    for _ in range(40):
        conn, _peer = server.accept()
        with conn:
            conn.settimeout(2.0)
            try:
                while conn.recv(4096):
                    conn.sendall(b"OK\\r\\n")
            except OSError:
                pass
    server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''

NO_HOOK_CAMPAIGN = '''"""A campaign script without define_campaign: qa-protocol refuses it."""
from boofuzz import s_initialize

s_initialize("unused")
'''

# The target of the checks with a target container: threads, state for all connections, no SO_REUSEADDR.
CONTAINER_TARGET = '''#!/usr/bin/env python3
"""Loopback target that ends in the way that a message names."""
import mmap
import os
import signal
import socket
import ssl
import sys
import threading
import time

LOCK = threading.Lock()
WORKERS = []
ARMED = []
KEPT = {}


def take(mib):
    """Memory like that of malloc. It counts as used once something is written to it."""
    return mmap.mmap(-1, mib << 20, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)


def swell():
    KEPT["swollen"] = take(3000)


def say(text):
    if os.environ.get("MODE") == "file":
        with open("/tmp/srv.log", "a") as file:
            file.write(text + "\\n")
    else:
        print(text, flush=True)


class Datagrams:
    """A UDP socket in the place of a connection."""

    def __init__(self, sock):
        self.sock = sock

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.sock.close()

    def recv(self, size):
        line, self.peer = self.sock.recvfrom(size)
        return line

    def sendall(self, line):
        self.sock.sendto(line, self.peer)


def serve_tls(context, conn):
    try:
        serve(context.wrap_socket(conn, server_side=True))
    except OSError:
        pass


def serve(conn):
    with conn:
        while line := conn.recv(4096):
            with LOCK:
                if "stalled" in KEPT:
                    continue  # it reads on, but the part that does the work is stuck
                if line.startswith(b"ABORT") and os.environ.get("MODE") != "fixed":
                    os.abort()
                if line.startswith(b"ARM"):
                    ARMED.append(1)
                if line.startswith(b"FIRE") and ARMED and os.environ.get("MODE") != "fixed":
                    os.abort()
                if line.startswith(b"EXIT"):
                    os._exit(0)
                if line.startswith(b"LATE"):
                    threading.Timer(0.1, os.abort).start()
                if line.startswith(b"HANG") and os.environ.get("MODE") != "lazy":
                    time.sleep(3600)
                if line.startswith(b"MUTE") or os.environ.get("MODE") == "mute":
                    continue
                if line.startswith(b"LOCK"):
                    say("srv: pthread_mutex_lock: Resource deadlock avoided")
                if line.startswith(b"NOISE"):
                    print(("x" * 99 + "\\n") * 100000, flush=True)
                if line.startswith(b"ASSERT"):
                    say("srv: serve: Assertion `length < 99' failed.")
                    os.abort()
                if line.startswith(b"ROTATE"):
                    os.rename("/tmp/srv.log", "/tmp/srv.log.1")
                    say("log was rotated")
                if line.startswith(b"WORKER") and WORKERS:
                    os.kill(WORKERS.pop(), signal.SIGSEGV)
                if line.startswith(b"SET "):
                    KEPT[line.split()[1]] = line.split()[2]
                if line.startswith(b"SPOIL") and os.environ.get("MODE") != "fixed":
                    KEPT.clear()  # damage that no answer to this message shows
                if line.startswith(b"RESERVE") or os.environ.get("MODE") == "hungry":
                    take(3000).close()  # asked for, never used and given back at once
                if line.startswith(b"FILL"):
                    KEPT["full"] = take(400)
                    for _ in range(400):
                        KEPT["full"].write(b"x" * (1 << 20))
                if line.startswith(b"LEAK"):
                    KEPT[f"leak {len(KEPT)}"] = leak = take(8)
                    leak.write(b"x" * (8 << 20))
                if line.startswith(b"JAM"):
                    KEPT["jammed"] = True
                if line.startswith(b"STALL"):
                    KEPT["stalled"] = True
                    continue
                if line.startswith(b"GET "):
                    if "jammed" not in KEPT:
                        conn.sendall(KEPT.get(line.split()[1], b"none") + b"\\r\\n")
                    continue
            if os.environ.get("MODE") == "lazy":
                time.sleep(1.2)
            conn.sendall(b"OK\\r\\n")


def main():
    mode = os.environ.get("MODE", "")
    if mode == "bad":
        sys.exit("bad configuration")
    if mode == "slow":
        time.sleep(3)
    if mode == "dies":
        threading.Timer(2.5, os.abort).start()  # later than the settle time of the replays
    if mode == "ages":
        threading.Timer(4, KEPT.clear).start()  # its state changes without any message
    if mode == "swells":
        threading.Timer(4, swell).start()  # it takes the memory without any message
    if mode == "worker":
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)  # a worker that is gone leaves no zombie
        worker = os.fork()
        if not worker:
            signal.pause()
        WORKERS.append(worker)
    signal.signal(signal.SIGTERM, signal.SIG_IGN if mode == "deaf" else lambda *_: os.abort() if mode == "clumsy" else os._exit(0))
    if os.path.isdir("/data"):
        with open("/data/starts", "a") as file:
            file.write("start\\n")
    net = os.environ.get("NET", "tcp")
    server = socket.socket(type=socket.SOCK_DGRAM if net == "udp" else socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 9000))
    if net == "udp":
        print("listening", flush=True)
        if mode == "never":
            signal.pause()  # nothing is read
        serve(Datagrams(server))
    server.listen(64)
    print("listening", flush=True)
    if net == "tls":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain("/ws/cert.pem", "/ws/key.pem")
        while mode == "single":  # while it hangs, not even a handshake works
            serve_tls(context, server.accept()[0])
        while True:
            threading.Thread(target=serve_tls, args=(context, server.accept()[0]), daemon=True).start()
    while True:
        threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()


main()
'''

IMAGE_PROTOCOL_EXAMPLES = "/opt/spt/examples/qa/protocol"


def _heartbeats(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return job_files.beats(path)


def _protocol_findings(out: Path, record: dict) -> list[dict]:
    """The findings of a protocol job, after checking that the record, the summary and the SARIF file agree."""
    base = out / "results/protocol-fuzzing"
    result = json.loads((base / "tool-result.json").read_bytes())
    findings = result["findings"]
    require(result["summary"]["total"] == record["finding_count"] == len(findings),
            f"{out.name}: summary {result['summary']} and finding_count {record['finding_count']} "
            f"for {len(findings)} findings")
    # No finding limit is reached here, so the occurrences account for every failed check. The findings of an
    # earlier job that was killed are listed too, but they are not in this job's counts.
    # A sign of damage in a target that lives failed no check.
    counted = sum(f["occurrences"] for f in findings if f["rule_id"] != "target-unreachable" and "carried_from" not in f
                  and not f["rule_id"].startswith(("target-log-", "target-threads-")))
    require(counted == record["failed_check_count"] >= record["failure_count"],
            f"{out.name}: findings count {counted} failed checks, the record {record['failed_check_count']}")
    sarif = json.loads((base / "normalized" / record["sarif_file"]).read_bytes())
    results = sarif["runs"][0]["results"]
    require(sarif["version"] == "2.1.0" and [r["properties"]["sptFindingId"] for r in results] == [f["id"] for f in findings],
            f"{out.name}: the SARIF results are not the findings")
    for finding, item in zip(findings, results, strict=True):
        require(item["ruleId"] == finding["rule_id"] and item["occurrenceCount"] == finding["occurrences"]
                and item["message"]["text"] == finding["message"]
                and item["partialFingerprints"] == finding["partial_fingerprints"]
                and all(item["properties"].get(key) == finding.get(key) for key in ("evidence", "carried_from")),
                f"{out.name}: SARIF result {item} does not match its finding")
    return findings


def _planted_protocol_bug(findings: list[dict], name: str) -> dict:
    """The one finding of stateful_target.py's planted bug: a SET whose value holds "%"."""
    found = [f for f in findings if f["rule_id"] == "check-internal-error-reply"]
    require(len(found) == 1, f"{name}: expected one planted-bug finding, got {findings}")
    bug = found[0]
    places = [place["kind"] for place in bug["logical_locations"]]
    require(bug["message_path"] == "set" and len(bug["fields"]) == 1 and bug["fields"][0].startswith("set.")
            and places == ["message", "field"], f"{name}: the planted bug is in the wrong place: {bug}")
    # The reply check logs the reply. That text stays in raw/.
    require("ERR INTERNAL" not in json.dumps(findings), f"{name}: a finding quotes what the target sent")
    return bug


SPR_OPEN_FAILED, SPR_SEND, SPR_RECV = 7, 9, 10
SPR_TARGET_END = 16


def _read_spr(path: Path) -> list[dict]:
    """The records of a qa-protocol traffic file. Written from the format's description, not with SPT's reader."""
    data, at, found = path.read_bytes(), 0, []
    while at < len(data):
        magic, length, crc = struct.unpack_from("<4sII", data, at)
        body = data[at + 64:at + 64 + length]
        require(magic == b"SPR1" and len(body) == length and zlib.crc32(data[at + 12:at + 64 + length]) == crc,
                f"{path.name}: damaged record at byte {at}")
        kind, traffic, flags, seq, case, conn, transferred, requested = struct.unpack_from("<BBHQQIII", data, at + 12)
        found.append({"kind": kind, "traffic": traffic, "seq": seq, "case": case, "connection": conn,
                      "transferred": transferred, "requested": requested,
                      "body": zlib.decompress(body) if flags & 1 else body})
        at += 64 + length
    return found


def _records_of(out: Path, finding: dict, name: str) -> list[dict]:
    """The records that a finding refers to, whole and in the job's artifacts, with all that led to them."""
    evidence, base = finding.get("evidence", {}), out / "results/protocol-fuzzing"
    require(evidence.get("clean_start") == "clean" and evidence["sequence"] == "complete" and evidence["sequence_from"] == 1,
            f"{name}: the sequence of {finding['id']} is not complete from a clean start: {evidence}")
    copy = base / evidence["file"]
    require(evidence["file"] and hashlib.sha256(copy.read_bytes()).hexdigest() == evidence["file_sha256"],
            f"{name}: the evidence file does not match its SHA-256: {evidence}")
    first, last = evidence["records"]
    records: dict[int, dict] = {}
    for item in _read_spr(copy):
        # A target can die between two cases. The end then refers to the case before the failing one and to all that
        # followed, so the failing case is in the file twice, with the same records.
        if first <= item["seq"] <= last:
            require(records.setdefault(item["seq"], item) == item, f"{name}: two records {item['seq']}: {evidence}")
    case = [records[seq] for seq in sorted(records)]
    require([item["seq"] for item in case] == list(range(first, last + 1)), f"{name}: records are missing: {evidence}")
    index = json.loads((base / "raw/segments/index.json").read_bytes())
    for entry in index["files"]:
        path = base / "raw/segments" / entry["file"]
        require(path.stat().st_size == entry["bytes"] and hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"],
                f"{name}: {entry['file']} does not match index.json")
    # The whole sequence that led to the case is there too.
    parts = sorted((base / "raw/segments").glob(f"seg-{evidence['segment']:06d}/part-*.spr"))
    seqs = [item["seq"] for path in parts[:-1] for item in _read_spr(path)]
    require(parts and seqs == list(range(1, len(seqs) + 1)), f"{name}: the parts before the failure are not whole")
    return case


def _planted_bug_records(out: Path, bug: dict, name: str) -> None:
    """The finding's first case, in the job's artifacts: a SET with "%", and the error reply to it."""
    case = _records_of(out, bug, name)
    sent = b"".join(item["body"] for item in case if item["kind"] == SPR_SEND)
    received = b"".join(item["body"] for item in case if item["kind"] == SPR_RECV)
    require(sent.startswith(b"SET ") and b"%" in sent and received.startswith(b"ERR INTERNAL"),
            f"{name}: the records of the first failing case are not the planted bug's")


def _dead_target_records(out: Path, findings: list[dict], finding_id: str, name: str) -> dict:
    """The one finding of a target that stopped accepting: the last case that reached it, and the failed connects."""
    gone = [f for f in findings if f["rule_id"] == "target-unreachable"]
    require(len(gone) == 1 and gone[0]["id"] == finding_id and ":[" in gone[0].get("last_case", {}).get("name", ""),
            f"{name}: no {finding_id} finding that names the last case: {gone}")
    case = _records_of(out, gone[0], name)
    sent = {item["case"] for item in case if item["kind"] == SPR_SEND}
    require(sent == {gone[0]["last_case"]["index"]} and any(item["kind"] == SPR_OPEN_FAILED for item in case),
            f"{name}: the records are not those of the last case that reached the target: {gone[0]['last_case']}, {sent}")
    return gone[0]


def _kill_protocol_job(engine: str, image: str, out_root: Path, name: str, mounts: list[str], args: list[str],
                       state_file: Path, ready: Callable[[dict], bool]) -> tuple[str, dict]:
    """SIGKILL to a job's whole container a second after its state says that it is ready. Nothing gets to clean up."""
    job_id = f"qa-{name}-{uuid.uuid4().hex[:10]}"
    out = out_root / name
    out.mkdir(mode=0o700)
    print(f"Checking {name}", flush=True)
    cmd = _base_cmd(engine, image, [*mounts, "-v", f"{out}:/artifacts:rw,Z", "--name", job_id], job_id)
    proc = subprocess.Popen([*cmd, *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        deadline, seen = time.monotonic() + 60, False
        while not seen and time.monotonic() < deadline and proc.poll() is None:
            if state_file.is_file():
                job = json.loads(state_file.read_bytes()).get("job")
                seen = job is not None and job["job_id"] == job_id and ready(job)
            time.sleep(0.1)
        time.sleep(1)
        killed = subprocess.run([engine, "kill", "--signal", "KILL", job_id], stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=30)
        _, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    require(seen and killed.returncode == 0,
            f"{name}: ready before the kill: {seen}; {killed.stderr!r} {err.decode('utf-8', 'replace')[:400]}")
    left = json.loads(state_file.read_bytes())
    require(left["last_stop_reason"] == "running" and not (out / "manifest.json").exists(),
            f"{name}: the job was not killed while it ran: {left['last_stop_reason']}")
    return job_id, left


def verify_artifacts(out: Path, job_id: str) -> None:
    manifest = json.loads((out / "manifest.json").read_bytes())
    require(manifest["job_id"] == job_id, f"wrong manifest job_id in {out}")
    entries = {entry["path"]: entry for entry in manifest["artifacts"]}
    require(len(entries) == len(manifest["artifacts"]), "duplicate manifest path")
    files = {p.relative_to(out).as_posix(): p for p in out.rglob("*") if p.is_file()}
    require(set(entries) == files.keys() - {"manifest.json"}, f"manifest mismatch in {out}")
    for name, path in files.items():
        info = path.stat()
        require(
            (info.st_uid, info.st_gid) == (os.getuid(), os.getgid()) and os.access(path, os.R_OK | os.W_OK),
            f"{name} is not owned and writable by recipient",
        )
        if name in entries:
            require(
                info.st_size == entries[name]["size_bytes"]
                and hashlib.sha256(path.read_bytes()).hexdigest() == entries[name]["sha256"],
                f"wrong size or sha256 for {name}",
            )


def _base_cmd(engine: str, image: str, mounts: list[str], job_id: str | None = None) -> list[str]:
    identity = (
        ["--userns=keep-id:uid=1001,gid=1001"]
        if engine == "podman"
        else ["--user", f"{os.getuid()}:{os.getgid()}"]
    )
    cmd = [
        engine,
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        *identity,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs",
        "/tmp:rw,exec,nosuid,nodev,size=512m",
        *mounts,
    ]
    if job_id:
        cmd.extend(["-e", f"JOB_ID={job_id}"])
    cmd.append(image)
    return cmd


def _job_evidence(out: Path) -> str:
    """What a job's own outputs say about how it ended, for a failure message."""
    parts = []
    report_path = out / "job-report.json"
    if report_path.is_file():
        try:
            report = job_files.report(report_path)
            parts.append(f"report: status={report.get('status')} message={report.get('message')!r}")
        except Exception as exc:  # noqa: BLE001 - a wrong report must not hide what failed
            parts.append(f"report: unreadable job-report.json ({str(exc)[:300]})")
    campaign_path = out / "results/fuzzing/normalized/fuzz-campaign.json"
    if campaign_path.is_file():
        try:
            parts.append(_campaign_facts(out, json.loads(campaign_path.read_bytes())))
        except ValueError:
            parts.append("unreadable fuzz-campaign.json")
    else:
        logs = sorted((out / "logs").glob("*.log")) if (out / "logs").is_dir() else []
        for log in logs[:2]:
            lines = log.read_text(encoding="utf-8", errors="replace").strip().splitlines()[-8:]
            parts.append(f"{log.name} tail:\n" + "\n".join(lines))
    return ("; " + "; ".join(parts)) if parts else ""


def _run_case(
    name: str,
    engine: str,
    image: str,
    output_root: Path,
    extra_mounts: list[str],
    args: list[str],
    *,
    expect_exit: int,
    timeout: int = 120,
) -> tuple[Path, dict, subprocess.CompletedProcess]:
    job_id = f"qa-{name}-{uuid.uuid4().hex[:10]}"
    out = output_root / name
    out.mkdir(mode=0o700)
    print(f"Checking {name}", flush=True)
    cmd = _base_cmd(engine, image, [*extra_mounts, "-v", f"{out}:/artifacts:rw,Z"], job_id) + args
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    require(
        proc.returncode == expect_exit,
        f"{name} exited {proc.returncode}, expected {expect_exit}; stderr={proc.stderr.decode('utf-8', 'replace')[:400]}"
        + _job_evidence(out),
    )
    report = job_files.report(out / "job-report.json")
    require(report["job_id"] == job_id, f"{name} job_id mismatch")
    require(report["exit_code"] == expect_exit, f"{name} report exit_code mismatch")
    verify_artifacts(out, job_id)
    return out, report, proc


def _last_heartbeat(out: Path) -> dict:
    return job_files.beat(out / "heartbeat.json")


def screen(shown: str) -> str:
    """What a window shows after the output of a dashboard, which writes only what changed."""
    rows: dict[int, dict[int, str]] = {}
    row = column = 1
    for place, clear, letter in re.findall(r"\x1b\[(\d+;\d+)H|\x1b\[(2J)|\x1b\[[0-9;?]*[A-Za-z]|([^\x1b])", shown.rpartition("\x1b[?1049h")[2]):
        if place:
            row, column = map(int, place.split(";"))
        elif clear:
            rows = {}
        elif letter:
            rows.setdefault(row, {})[column] = letter
            column += 1
    return "\n".join("".join(rows.get(row, {}).get(column, " ") for column in range(1, max(rows.get(row, {0: ""})) + 1)).rstrip()
                     for row in range(1, max(rows, default=0) + 1))


def _dashboard(name: str, engine: str, image: str, out_root: Path, args: list[str], *, stop_after: float, mounts: Sequence[str] = ()) -> tuple[dict[str, str], str, str, dict]:
    """Run a campaign in a terminal as a person would, and press Ctrl+C. Returns the last numbers of the dashboard, its
    last picture, what the terminal has after it, and the last heartbeat."""
    job_id = f"qa-{name}-{uuid.uuid4().hex[:10]}"
    out = out_root / name
    out.mkdir(mode=0o700)
    print(f"Checking {name}", flush=True)
    cmd = _base_cmd(engine, image, ["-it", *mounts, "-v", f"{out}:/artifacts:rw,Z"], job_id) + args
    ours, theirs = pty.openpty()
    # Too low for the large digits, so that each number is there as text.
    fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 20, 110, 0, 0))
    before = termios.tcgetattr(theirs)
    proc = subprocess.Popen(cmd, stdin=theirs, stdout=theirs, stderr=theirs, start_new_session=True,
                            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0), env={**os.environ, "TERM": "xterm-256color"})
    shown, started, stopped, stop_at = b"", time.monotonic(), False, float("inf")
    try:
        while proc.poll() is None or select.select([ours], [], [], 0.2)[0]:
            if select.select([ours], [], [], 0.2)[0]:
                shown += os.read(ours, 65536)
            if stop_at == float("inf") and b"\x1b[?1049h" in shown:
                stop_at = time.monotonic() + stop_after
            if not stopped and time.monotonic() >= stop_at:
                stopped = True
                os.write(ours, b"\x03")
            require(time.monotonic() - started < 120, f"{name} does not end: {shown[-500:]!r}")
        require(termios.tcgetattr(theirs) == before, f"{name} left the terminal changed")
    finally:
        proc.kill()
        proc.wait()
        os.close(ours)
        os.close(theirs)
    text = shown.decode("utf-8", "replace")
    require(proc.returncode == 0 and text.count("\x1b[?1049h") == text.count("\x1b[?1049l") == 1, f"{name} exited {proc.returncode}: {text[-800:]}")
    dashboard, _, after = text.partition("\x1b[?1049l")
    # Docker keeps all of it for as long as the container is there.
    require(len(dashboard) < 40_000 + 2_000 * stop_after, f"{name} wrote {len(dashboard)} characters")
    last = screen(dashboard)
    numbers = dict(re.findall(r"([A-Z][a-z]+(?: [a-z]+){0,2}) {2,}(\S+)", last))
    verify_artifacts(out, job_id)
    after = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", after).replace("\r", "")
    return numbers, last, after, _last_heartbeat(out)


def _drawn_replay(engine: str, image: str, out_root: Path, ws: Path, args: list[str]) -> dict:
    """Replay inputs in a terminal, and compare what a person sees with the report of the job."""
    job_id, out = f"qa-drawn-replay-{uuid.uuid4().hex[:10]}", out_root / "drawn-replay"
    out.mkdir(mode=0o700)
    print("Checking drawn-replay", flush=True)
    ours, theirs = pty.openpty()
    fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 100, 0, 0))
    proc = subprocess.Popen(_base_cmd(engine, image, ["-it", "-v", f"{ws}:/workspace:ro,Z", "-v", f"{out}:/artifacts:rw,Z"], job_id) + args,
                            stdin=theirs, stdout=theirs, stderr=theirs, env={**os.environ, "TERM": "xterm-256color"})
    shown, began = b"", time.monotonic()
    try:
        while proc.poll() is None or select.select([ours], [], [], 0.2)[0]:
            if select.select([ours], [], [], 0.2)[0]:
                shown += os.read(ours, 65536)
            require(time.monotonic() - began < 120, f"drawn-replay does not end: {shown[-500:]!r}")
    finally:
        proc.kill()
        proc.wait()
        os.close(ours)
        os.close(theirs)
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", shown.decode("utf-8", "replace")).replace("\r", "")
    counts = job_files.report(out / "job-report.json")["replay"]
    crashed, total = counts["reproduced_count"], counts["case_count"]
    require(crashed > 0 and f"{crashed} OF {total} INPUT{'S' * (total != 1)} CRASHED" in text and "What went wrong" in text
            and "# Replay Summary" not in text and '"data_schema"' not in text, f"the result is not {counts}: {text[-1500:]}")
    verify_artifacts(out, job_id)
    return counts


# Runs a job in a terminal that is full and that nobody reads, and stops it after some seconds. It ends the job when its last
# file is there. This has to be in the container, because a docker client would take some text itself.
NOBODY_READS = """
import fcntl, os, pty, signal, struct, subprocess, sys, termios, time
ours, theirs = pty.openpty()
fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 42, 130, 0, 0))
os.set_blocking(theirs, False)
for _ in range(5):  # the kernel moves it on a moment later, and then there is room again
    try:
        while True:
            os.write(theirs, b".")
    except BlockingIOError:
        time.sleep(0.05)
os.set_blocking(theirs, True)
job = subprocess.Popen(sys.argv[2:], stdin=theirs, stdout=theirs, stderr=theirs, start_new_session=True,
                       preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0), env={**os.environ, "TERM": "xterm-256color"})
stop_at, stopped, waits = time.monotonic() + float(sys.argv[1]), False, False
while job.poll() is None and time.monotonic() < stop_at + 40 and not waits:
    if not stopped and time.monotonic() >= stop_at:
        stopped = True
        job.send_signal(signal.SIGTERM)
    time.sleep(0.1)
    waits = os.path.exists("/artifacts/manifest.json")
time.sleep(1)
waits = waits and job.poll() is None
job.kill()
sys.exit(0 if waits else 3)
"""


def _nobody_reads(name: str, engine: str, image: str, out_root: Path, args: list[str]) -> dict:
    """A campaign whose terminal takes no more text, as on a computer that sleeps, still writes its results after a stop."""
    entry = json.loads(subprocess.run([engine, "image", "inspect", "--format", "{{json .Config.Entrypoint}}", image],
                                      capture_output=True, check=True).stdout)
    out, _rep, _ = _run_case(name, engine, image, out_root, ["--entrypoint", entry[0]], [
        "-I", "-c", NOBODY_READS, "8", *entry, *args], expect_exit=0)
    beat = _last_heartbeat(out)
    require(beat["finished"] is True and beat["state"] != "error" and beat.get("exec_count", beat.get("test_case_count", 0)) > 0, f"{name}: {beat}")
    return beat


def _check_shown(name: str, numbers: dict[str, str], beat: dict, fields: dict[str, str]) -> dict[str, list[int]]:
    """Whether the dashboard ended with numbers of the campaign, which can have grown since it was drawn."""
    pairs = {title: [int(numbers.get(title, "-1").replace(",", "")), beat[field]] for title, field in fields.items()}
    require(all(1 <= seen <= real for seen, real in pairs.values()), f"{name} showed {numbers} for {beat}")
    return pairs


SECOND_NAME = "registry.example.com/security"  # what `spt images --name` can give


def _run_printed_replay(engine: str, image: str, out: Path, said: str) -> dict:
    """Run the replay command at the end of a job as a person would, with only the names replaced that it says to replace."""
    command = said.partition("\n## Replay the crashes\n")[2].partition("\nmkdir -p ")[2]
    require(bool(command), f"no replay command in: {said[-800:]}")
    command, _, note = ("mkdir -p " + command.strip()).partition("\n\n")
    known = "FOLDER_AT_" not in command
    require(known != ("FOLDER_AT_ARTIFACTS" in note), f"the note does not fit the command: {command}\n{note}")
    # Not a name to replace for a user: the check has an image of its own, another engine and no terminal.
    standard = f"{SECOND_NAME}/spt-qa-native:latest"
    require(command.count(standard) == 1 and command.count("docker run --rm -t ") == 1, f"another command than expected: {command}")
    command = command.replace("FOLDER_AT_ARTIFACTS", str(out)).replace(standard, image).replace("docker run --rm -t ", f"{engine} run --rm ")
    if engine == "podman":
        command = command.replace('--user "$(id -u):$(id -g)"', "--userns=keep-id:uid=1001,gid=1001")
    proc = subprocess.run(["bash", "-c", command], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    # 1: the input still crashes.
    require(proc.returncode == 1, f"the printed replay exited {proc.returncode}: {command}\n{proc.stderr[-800:]}")
    replayed = out.with_name(out.name + "-replay")
    require(_last_heartbeat(replayed)["finished"] is True, "the replay left no last heartbeat")
    counts = job_files.report(replayed / "job-report.json")["replay"]
    require("| libfuzzer_target.c:17 |" in proc.stderr and "- Crashed again: 1\n" in proc.stderr, f"another replay result: {proc.stderr[-800:]}")
    return {"host_folders_known": known, "replay": counts}


def qualify_native(engine: str, image: str, work: Path, summary: dict) -> None:
    print(f"=== Qualifying qa-native ({image}) ===", flush=True)
    doc = subprocess.run(
        _base_cmd(engine, image, []) + ["doctor"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=True,
    )
    doc_data = job_files.told(doc.stdout.decode())["data"]
    require(doc_data["os"].startswith("Rocky Linux 8."), "qa-native not Rocky Linux 8")
    require(doc_data["engines"]["libfuzzer"]["status"] == "first-class", "libfuzzer missing")
    require(doc_data["engines"]["afl"]["status"] == "first-class", "afl missing")
    require(doc_data["engines"]["honggfuzz"]["status"] == "deferred", "honggfuzz should be deferred")
    require(
        all(doc_data["tools"].get(tool) for tool in ("afl-gcc-fast", "afl-g++-fast")),
        f"AFL++ GCC plugin compilers missing: {doc_data['tools']}",
    )
    gdb_words = doc_data["gdb_version"].split()
    require(
        doc_data["tools"]["gdb"] and doc_data["gdb_version"].startswith("GNU gdb ")
        and bool(gdb_words) and gdb_words[-1].startswith(GDB_MAJOR),
        f"qa-native gdb is not gdb {GDB_MAJOR}x: {doc_data['tools']['gdb']!r} {doc_data['gdb_version']!r}",
    )
    summary["native_doctor"] = {
        "os": doc_data["os"],
        "python": doc_data["python"],
        "afl_version": doc_data["afl_version"],
        "gdb_version": doc_data["gdb_version"],
        "rpm_count": doc_data["rpm_count"],
    }

    ws = work / "ws-native"
    ws.mkdir(mode=0o755)
    for name in ("libfuzzer_target.c", "afl_target.c"):
        (ws / name).write_bytes((EXAMPLES_NATIVE / name).read_bytes())
    seeds_dir = ws / "seeds"
    seeds_dir.mkdir(mode=0o755)
    (seeds_dir / "s1").write_bytes(b"BU\n")
    (seeds_dir / "s2").write_bytes(b"Ahello\n")

    cases_dir = ws / "cases"
    cases_dir.mkdir(mode=0o755)
    (cases_dir / "01-ok").write_bytes(b"OK\n")
    (cases_dir / "02-crash").write_bytes(b"CRASH\n")
    (cases_dir / "03-hang").write_bytes(b"HANG\n")

    fix1 = ws / "fix1"
    fix2 = ws / "fix2"
    fix1.mkdir(mode=0o755)
    fix2.mkdir(mode=0o755)
    (fix1 / "a1").write_bytes(b"A1\n")
    (fix1 / "dup").write_bytes(b"A1\n")
    (fix1 / "b1").write_bytes(b"B1\n")
    (fix2 / "c1").write_bytes(b"C1\n")
    (fix2 / "dup2").write_bytes(b"B1\n")

    empty_dir = ws / "empty"
    empty_dir.mkdir(mode=0o755)

    # Precompile afl_target inside the image to simulate a P6 native-rocky8 artifact for replay/cmin.
    bin_dir = ws / "bin"
    bin_dir.mkdir(mode=0o700)
    compile_cmd = [
        engine,
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        *(["--userns=keep-id:uid=1001,gid=1001"] if engine == "podman" else ["--user", f"{os.getuid()}:{os.getgid()}"]),
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs",
        "/tmp:rw,exec,nosuid,nodev,size=256m",
        "-v",
        f"{ws}:/workspace:ro,Z",
        "-v",
        f"{bin_dir}:/out:rw,Z",
        "--entrypoint",
        "afl-clang-fast",
        image,
        "-O1",
        "/workspace/afl_target.c",
        "-o",
        "/out/afl_target",
    ]
    subprocess.run(compile_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=True)
    require((bin_dir / "afl_target").is_file(), "failed to build afl_target")

    # Save a malformed log and a real libFuzzer crash log.
    malformed = ws / "malformed.log"
    malformed.write_bytes(b"bad\x00log\x00data")

    mounts = ["-v", f"{ws}:/workspace:ro,Z"]
    out_root = work / "out-native"
    out_root.mkdir(mode=0o700)

    # 1. libFuzzer campaign (finds deterministic ASan bug on "BUG")
    lf_out, lf_rep, _ = _run_case(
        "fuzz-libfuzzer",
        engine,
        image,
        out_root,
        mounts,
        ["fuzz", "--engine", "libfuzzer", "--build-source", "libfuzzer_target.c", "--corpus", "seeds", "--timeout", "15"],
        expect_exit=0,
    )
    lf_camp = json.loads((lf_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require(lf_camp["exec_count"] > 0, "libFuzzer executed 0 units")
    require(lf_camp["crash_count"] >= 1, "libFuzzer did not trigger benign BUG crash")
    require(lf_camp["stop_reason"] == "crash_found", f"unexpected stop_reason {lf_camp['stop_reason']}")
    summary["fuzz_libfuzzer"] = {
        "exec_count": lf_camp["exec_count"],
        "crash_count": lf_camp["crash_count"],
        "stop_reason": lf_camp["stop_reason"],
    }

    # 2. AFL++ bounded campaign
    afl_out, _afl_rep, _ = _run_case(
        "fuzz-afl",
        engine,
        image,
        out_root,
        mounts,
        ["fuzz", "--engine", "afl", "--target", "bin/afl_target", "--corpus", "seeds", "--timeout", "6"],
        expect_exit=0,
    )
    afl_camp = json.loads((afl_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require(afl_camp["exec_count"] > 0, "AFL++ executed 0 units")
    # AFL++ printed several status lines a second. If it words them in another way one day, all of them stay.
    afl_log = (afl_out / "results/fuzzing/raw/afl.log").read_text(errors="replace")
    require(afl_log.startswith("[SPT: AFL++ repeats its status line"), "afl.log was not made shorter")
    require(1 <= afl_log.count("Fuzzing test case #") <= 3 and "Entering queue cycle" in afl_log, "wrong lines in afl.log")
    summary["fuzz_afl"] = {
        "exec_count": afl_camp["exec_count"],
        "crash_count": afl_camp["crash_count"],
        "stop_reason": afl_camp["stop_reason"],
    }

    # 3. Deferred engine control (honggfuzz)
    _hf_out, hf_rep, _ = _run_case(
        "fuzz-honggfuzz-deferred",
        engine,
        image,
        out_root,
        mounts,
        ["fuzz", "--engine", "honggfuzz", "--target", "bin/afl_target", "--allow-default-seed"],
        expect_exit=2,
    )
    require(hf_rep.get("error_code") == "ENGINE_DEFERRED", "honggfuzz should return ENGINE_DEFERRED")

    # 4. triage-log on real libFuzzer ASan crash log
    triage_in = ws / "asan.log"
    triage_in.write_bytes((lf_out / "results/fuzzing/raw/libfuzzer.log").read_bytes())
    tr_out, _tr_rep, _ = _run_case(
        "triage-asan",
        engine,
        image,
        out_root,
        mounts,
        ["triage-log", "--log", "asan.log"],
        expect_exit=0,
    )
    triage_data = json.loads((tr_out / "results/crash-triage/normalized/crash-triage.json").read_bytes())
    require(triage_data["parse_status"] == "parsed", "expected parsed ASan log")
    require(triage_data["sanitizer"] == "asan", "expected sanitizer=asan")
    require(triage_data["reproduction"]["status"] == "not_attempted", "expected explicit not_attempted repro")
    summary["triage_asan"] = {
        "sanitizer": triage_data["sanitizer"],
        "crash_type": triage_data["crash_type"],
        "reproduction_status": triage_data["reproduction"]["status"],
    }

    # 5. triage-log malformed log
    mal_out, _mal_rep, _ = _run_case(
        "triage-malformed",
        engine,
        image,
        out_root,
        mounts,
        ["triage-log", "--log", "malformed.log"],
        expect_exit=1,
    )
    mal_data = json.loads((mal_out / "results/crash-triage/normalized/crash-triage.json").read_bytes())
    require(mal_data["parse_status"] == "malformed", "expected malformed parse_status")

    # 6. triage-log with real reproduction (SIGABRT on CRASH)
    repro_log = ws / "sigabrt.log"
    repro_log.write_text("AddressSanitizer:DEADLYSIGNAL SIGABRT\n", encoding="utf-8")
    rep_out, _rep_rep, _ = _run_case(
        "triage-repro",
        engine,
        image,
        out_root,
        mounts,
        ["triage-log", "--log", "sigabrt.log", "--binary", "bin/afl_target", "--input", "cases/02-crash", "--require-repro"],
        expect_exit=0,
    )
    rep_data = json.loads((rep_out / "results/crash-triage/normalized/crash-triage.json").read_bytes())
    require(rep_data["reproduction"]["status"] == "reproduced", "expected reproduced status")
    require(
        (rep_data["debugger"]["status"], rep_data["debugger"]["signal"]) == ("captured", "SIGABRT"),
        f"expected a gdb backtrace at SIGABRT: {rep_data['debugger']}",
    )

    # 7. replay mixed (ok=fixed, crash=still_repro, hang=timeout)
    rpl_out, _rpl_rep, _ = _run_case(
        "replay-mixed",
        engine,
        image,
        out_root,
        mounts,
        ["replay", "--target", "bin/afl_target", "--cases", "cases", "--timeout", "2"],
        expect_exit=1,
    )
    rpl_data = json.loads((rpl_out / "results/replay-runner/normalized/replay-result.json").read_bytes())
    require(rpl_data["status"] == "mixed", f"expected mixed replay, got {rpl_data['status']}")
    require(rpl_data["case_count"] == 3, "expected 3 replay entries")
    require(rpl_data["not_reproduced_count"] == 1 and rpl_data["reproduced_count"] == 1 and rpl_data["timeout_count"] == 1, "bad replay counts")
    summary["replay_mixed"] = {k: rpl_data[k] for k in ("status", "case_count", "not_reproduced_count", "reproduced_count", "timeout_count")}
    summary["replay_drawn"] = _drawn_replay(engine, image, out_root, ws, ["replay", "--target", "bin/afl_target", "--cases", "cases", "--timeout", "2"])

    # A build with AddressSanitizer also says where the input hangs: in sleep(), which main() called.
    _compile_in_image(engine, image, ws, bin_dir, "clang", ["-g", "-O1", "-fsanitize=address", "/workspace/afl_target.c"], "afl_target_asan")
    hang_out, _rep, _ = _run_case(
        "replay-hang-place", engine, image, out_root, mounts,
        ["replay", "--target", "bin/afl_target_asan", "--cases", "cases", "--timeout", "2"], expect_exit=1)
    (hang,) = [item for item in json.loads((hang_out / "results/replay-runner/tool-result.json").read_bytes())["findings"]
               if item["rule_id"] == "replay-timeout"]
    hang_line = 1 + (ws / "afl_target.c").read_text(encoding="utf-8").splitlines().index("        sleep(5);")
    require(hang["location"]["line_start"] == hang_line and "main" in [name["name"] for name in hang["logical_locations"]]
            and "## Where they were at the time limit" in (hang_out / "results/replay-runner/reports/replay-summary.md").read_text(encoding="utf-8"),
            f"replay: the place of a hang: {hang}")

    # 8. replay zero-case rejection
    z_out, _z_rep, _ = _run_case(
        "replay-empty",
        engine,
        image,
        out_root,
        mounts,
        ["replay", "--target", "bin/afl_target", "--cases", "empty"],
        expect_exit=2,
    )
    z_data = json.loads((z_out / "results/replay-runner/normalized/replay-result.json").read_bytes())
    require(z_data["reason"] == "no_cases_found", "expected no_cases_found")

    # 9. fixtures deduplicate
    dd_out, _dd_rep, _ = _run_case(
        "fixtures-dedupe",
        engine,
        image,
        out_root,
        mounts,
        ["fixtures", "--mode", "deduplicate", "--input", "fix1", "--input", "fix2"],
        expect_exit=0,
    )
    dd_data = json.loads((dd_out / "results/corpus-tools/normalized/corpus-summary.json").read_bytes())
    require(dd_data["input_file_count"] == 5 and dd_data["output_file_count"] == 3 and dd_data["duplicate_count"] == 2, "bad dedupe counts")
    require(dd_data["inputs_immutable"] is True, "inputs_immutable must be true")
    summary["fixtures_dedupe"] = {
        k: dd_data[k] for k in ("input_file_count", "output_file_count", "duplicate_count", "inputs_immutable")
    }

    # 10. fixtures minimise (afl-cmin)
    cm_out, _cm_rep, _ = _run_case(
        "fixtures-minimise",
        engine,
        image,
        out_root,
        mounts,
        ["fixtures", "--mode", "minimise", "--input", "fix1", "--input", "fix2", "--target", "bin/afl_target"],
        expect_exit=0,
    )
    cm_data = json.loads((cm_out / "results/corpus-tools/normalized/corpus-summary.json").read_bytes())
    require(cm_data["output_file_count"] >= 1 and cm_data["output_file_count"] <= 3, "unexpected afl-cmin count")
    summary["fixtures_minimise"] = {
        "input_file_count": cm_data["input_file_count"],
        "output_file_count": cm_data["output_file_count"],
    }

    # 14. AFL++ persistent --state-dir / --resume + live JSONL heartbeat
    afl_state = work / "afl-state-dir"
    afl_state.mkdir(mode=0o700)
    hb_path = afl_state / "heartbeat.jsonl"
    state_mounts = [*mounts, "-v", f"{afl_state}:/state:rw,Z"]
    r1_out, _r1_rep, _ = _run_case(
        "fuzz-afl-state-run1",
        engine,
        image,
        out_root,
        state_mounts,
        [
            "fuzz", "--engine", "afl", "--target", "bin/afl_target",
            "--corpus", "seeds", "--timeout", "4", "--cores", "1",
            "--state-dir", "/state", "--resume",
            "--heartbeat-file", "/state/heartbeat.jsonl", "--heartbeat-interval", "1",
        ],
        expect_exit=0,
    )
    r1_camp = json.loads((r1_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require(r1_camp["resumed"] is False, "expected first state-dir run to have resumed=False")
    r2_out, _r2_rep, r2_proc = _run_case(
        "fuzz-afl-resume-run2",
        engine,
        image,
        out_root,
        state_mounts,
        [
            "fuzz", "--engine", "afl", "--target", "bin/afl_target",
            "--corpus", "seeds", "--timeout", "8", "--cores", "1",
            "--state-dir", "/state", "--resume",
            "--heartbeat-file", "/state/heartbeat.jsonl", "--heartbeat-interval", "1",
        ],
        expect_exit=0,
    )
    r2_camp = json.loads((r2_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require(r2_camp["resumed"] is True, "expected second state-dir run to have resumed=True")
    # The resumed run must start from the first run's corpus and continue its execution count
    # (AFL++ restores execs_done from fuzzer_stats, so a resumed job's exec_count is cumulative).
    require(
        r2_camp["seed_count_in"] >= r1_camp["seed_count_out"] > 0,
        f"resumed AFL++ run started from {r2_camp['seed_count_in']} entries, run 1 ended with {r1_camp['seed_count_out']}",
    )
    require(
        r2_camp["exec_count"] > r1_camp["exec_count"] > 0,
        f"resumed AFL++ exec_count {r2_camp['exec_count']} did not continue run 1's {r1_camp['exec_count']}",
    )
    state_meta = json.loads((afl_state / "campaign-state.json").read_bytes())
    require(state_meta["run_count"] == 2, f"expected run_count=2, got {state_meta['run_count']}")
    hb_lines = job_files.beats(hb_path)
    require(len(hb_lines) >= 2, f"expected >=2 heartbeat lines, got {len(hb_lines)}")
    # The table of a run, and heartbeat.json for a program that watches it, have AFL++'s own numbers.
    last = _last_heartbeat(r2_out)
    stats = dict(re.findall(r"^(\w+) +: (.*)$", (r2_out / "results/fuzzing/raw/afl-out/default/fuzzer_stats").read_text(), re.MULTILINE))
    require(last["finished"] is True and last["exec_count"] == int(stats["execs_done"]) and last["planned_seconds"] == 8
            and last["edges_found"] == r2_camp["engine_details"]["edges_found"] == int(stats["edges_found"]) > 0
            and last["corpus_count"] == int(stats["corpus_count"]) > 0, f"heartbeat.json {last} against {stats}")
    require(all(line["finished"] is (line is hb_lines[-1] or line["state"] not in ("starting", "checking_seeds", "running"))
                for line in hb_lines), f"finished in {hb_lines}")
    header = re.search(rb"^  Time +Runs +Runs/s +Crashes +Hangs +Edges +Inputs +New input$", r2_proc.stderr, re.MULTILINE)
    require(header is not None, f"no table in {r2_proc.stderr!r}")
    summary["fuzz_afl_resume"] = {
        "run_count": state_meta["run_count"],
        "run2_resumed": r2_camp["resumed"],
        "heartbeat_events": len(hb_lines),
        "exec_count": [r1_camp["exec_count"], r2_camp["exec_count"]],
        "seed_count_in": [r1_camp["seed_count_in"], r2_camp["seed_count_in"]],
        "seed_count_out": [r1_camp["seed_count_out"], r2_camp["seed_count_out"]],
    }

    # In a terminal, a campaign has a dashboard, and its summary comes after that.
    numbers, _shown, after, beat = _dashboard("fuzz-dashboard", engine, image, out_root, [
        "fuzz", "--engine", "afl", "--allow-default-seed", "--build-source", "/opt/spt/examples/qa/native/campaign_file.c"], stop_after=12)
    require(beat["state"] in ("cancelled", "crash_found", "hang_found") and re.search(r"\d (?:CRASH(?:ES)?|DIFFERENT BUGS?) FOUND|NO CRASH FOUND|DID NOT FINISH", after)
            and "Stopped by Ctrl+C" in after and "# Fuzz Summary" not in after, f"no summary: {after}")
    require(int(numbers["Runs"].replace(",", "")) > beat["exec_count"] // 2, f"the dashboard was late: {numbers} for {beat}")
    summary["fuzz_dashboard"] = _check_shown("fuzz-dashboard", numbers, beat, {
        "Runs": "exec_count", "Edges reached": "edges_found", "Inputs kept": "corpus_count"})

    beat = _nobody_reads("fuzz-nobody-reads", engine, image, out_root, [
        "fuzz", "--engine", "afl", "--allow-default-seed", "--build-source", "/opt/spt/examples/qa/native/campaign_file.c"])
    summary["fuzz_nobody_reads"] = {"state": beat["state"], "exec_count": beat["exec_count"]}

    # 14a. A run with a crash ends with the command that replays it, and that command works as printed.
    found_out, _found_rep, found_proc = _run_case(
        "fuzz-then-replay", engine, image, out_root, ["-e", f"SPT_IMAGES={SECOND_NAME}"],
        ["fuzz", "--engine", "libfuzzer", "--allow-default-seed", "--timeout", "60", "--stop-at-crash",
         "--build-source", "/opt/spt/examples/qa/native/libfuzzer_target.c"],
        expect_exit=0,
    )
    summary["printed_replay"] = _run_printed_replay(engine, image, found_out, found_proc.stderr.decode("utf-8", "replace"))

    # 14b. Reusing a state directory without --resume is refused instead of mixing campaigns
    _reuse_out, reuse_rep, _ = _run_case(
        "fuzz-afl-state-reuse-refused",
        engine,
        image,
        out_root,
        state_mounts,
        ["fuzz", "--engine", "afl", "--target", "bin/afl_target", "--corpus", "seeds", "--timeout", "4",
         "--state-dir", "/state"],
        expect_exit=1,
    )
    require(reuse_rep.get("error_code") == "STATE_EXISTS", f"expected STATE_EXISTS, got {reuse_rep.get('error_code')}")
    after_meta = json.loads((afl_state / "campaign-state.json").read_bytes())
    require(after_meta["run_count"] == 2, "refused reuse must leave campaign-state.json unchanged")

    # 15. Graceful SIGTERM cancellation flushes valid partial artifacts and manifest
    sig_job = f"qa-fuzz-sigterm-{uuid.uuid4().hex[:10]}"
    sig_out = out_root / "fuzz-afl-sigterm"
    sig_out.mkdir(mode=0o700)
    cname = f"spt-sigterm-{uuid.uuid4().hex[:8]}"
    print("Checking fuzz-afl-sigterm", flush=True)
    sig_cmd = _base_cmd(engine, image, [*mounts, "-v", f"{sig_out}:/artifacts:rw,Z"], sig_job)
    # Insert --name right after "run"
    sig_cmd.insert(2, f"--name={cname}")
    sig_cmd.extend(["fuzz", "--engine", "afl", "--target", "bin/afl_target", "--corpus", "seeds", "--timeout", "60"])
    proc = subprocess.Popen(sig_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Wait until the container actually starts writing its log before sending SIGTERM.
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline and not (sig_out / "logs/fuzzing.log").is_file():
        if proc.poll() is not None:
            break
        time.sleep(0.25)
    time.sleep(1.5)
    subprocess.run([engine, "kill", "--signal", "TERM", cname], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _stdout, stderr = proc.communicate(timeout=20)
    require(proc.returncode == 0, f"fuzz-afl-sigterm exited {proc.returncode}; stderr={stderr.decode('utf-8', 'replace')[:400]}")
    sig_report = job_files.report(sig_out / "job-report.json")
    sig_camp = json.loads((sig_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    # A finding saved before the stop keeps its own stop reason; "cancelled" still records the early stop.
    require(
        sig_report["cancelled"] is True and sig_camp["cancelled"] is True
        and sig_camp["stop_reason"] in {"cancelled", "crash_found", "hang_found"},
        f"expected a cancelled campaign, got cancelled={sig_camp['cancelled']} stop_reason={sig_camp['stop_reason']}",
    )
    verify_artifacts(sig_out, sig_job)
    summary["fuzz_afl_sigterm"] = {
        "cancelled": sig_camp["cancelled"],
        "stop_reason": sig_camp["stop_reason"],
        "exec_count": sig_camp["exec_count"],
    }

    qualify_planted(engine, image, ws, bin_dir, out_root, summary)
    qualify_gdb(engine, image, ws, bin_dir, summary)
    qualify_planted_gcc(engine, image, ws, bin_dir, out_root, summary)
    qualify_change(engine, image, ws, bin_dir, out_root, summary)


def _compile_in_image(
    engine: str, image: str, ws: Path, bin_dir: Path, compiler: str, args: list[str], output: str,
    env: dict[str, str] | None = None,
) -> None:
    identity = ["--userns=keep-id:uid=1001,gid=1001"] if engine == "podman" else ["--user", f"{os.getuid()}:{os.getgid()}"]
    env_args = [arg for key, value in (env or {}).items() for arg in ("-e", f"{key}={value}")]
    cmd = [
        engine, "run", "--rm", "--pull=never", "--network=none", "--read-only", *identity,
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=256m",
        "-v", f"{ws}:/workspace:ro,Z", "-v", f"{bin_dir}:/out:rw,Z",
        *env_args, "--entrypoint", compiler, image, *args, "-o", f"/out/{output}",
    ]
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    require(
        proc.returncode == 0 and (bin_dir / output).is_file(),
        f"failed to build {output}: {proc.stderr.decode('utf-8', 'replace')[-400:]}",
    )


def _campaign_facts(out: Path, campaign: dict) -> str:
    """Say how a fuzz campaign ended, for a failure message: a campaign that found nothing often stopped early."""
    log = out / "logs" / "fuzzing.log"
    tail = log.read_text(encoding="utf-8", errors="replace").strip().splitlines()[-12:] if log.is_file() else []
    return (
        f"stop_reason={campaign.get('stop_reason')} duration={campaign.get('duration_seconds')}s "
        f"execs={campaign.get('exec_count')}; log tail:\n" + "\n".join(tail)
    )


def _finding_keys(out: Path) -> dict[str, list[bytes]]:
    """Group a fuzz job's saved findings by kind ("crash" or "hang") and planted key."""
    found: dict[str, list[bytes]] = {"crash": [], "hang": []}
    for kind, folder in (("crash", "crashes"), ("hang", "hangs")):
        for item in sorted((out / "results/fuzzing/evidence" / folder).glob("*")):
            found[kind].append(item.read_bytes()[:3])
    return found


def require_cores(out: Path, campaign: dict, builds: list[str], name: str) -> None:
    """The result of a campaign on several cores is that of its processes together."""
    workers = campaign["workers"]
    require([worker["build"] for worker in workers] == builds and campaign["cores"] == len(builds)
            and all(worker["exec_count"] > 100 for worker in workers), f"{name}: the processes are {workers}")
    require(campaign["exec_count"] == sum(worker["exec_count"] for worker in workers), f"{name}: the runs are not the sum: {campaign}")
    raw = out / "results/fuzzing/raw/afl-out"
    saved = {kind: [path.read_bytes() for path in raw.glob(f"*/*{folder}/id:*")] for kind, folder in (("crash", "crashes"), ("hang", "hangs"))}
    require(campaign["crash_count"] + campaign["hang_count"] + campaign["duplicate_count"] == sum(map(len, saved.values())),
            f"{name}: {campaign['crash_count']} crashes, {campaign['hang_count']} hangs and {campaign['duplicate_count']} left out "
            f"are not the {sum(map(len, saved.values()))} saved inputs")
    # Nothing that a process found is lost: each planted bug of any process is in the result.
    kept = _finding_keys(out)
    require(all({data[:3] for data in saved[kind]} == set(kept[kind]) for kind in saved), f"{name}: kept {kept} of {saved}")
    # AFL++ never says why an input crashes. Those that SPT could not explain by running them again are a gap, and only they.
    unknown = [item for item in json.loads((out / "results/fuzzing/tool-result.json").read_text(encoding="utf-8"))["findings"] if item["rule_id"] == "afl-crash"]
    gaps = {gap["code"]: gap.get("count") for gap in job_files.told(out / "job-report.json")["gaps"]}
    require(gaps.get("CRASHES_NOT_EXPLAINED", 0) == len(unknown) == campaign["crashes_without_cause"],
            f"{name}: {len(unknown)} crashes without a cause, but the gaps {gaps}")


def _queue_digests(out: Path) -> dict[str, str]:
    """Each input of each AFL++ process, with the SHA-256 of what it holds."""
    return {f"{item.parent.parent.name}/{item.name}": hashlib.sha256(item.read_bytes()).hexdigest() for item in out.glob("*/queue/id:*")}


# Eight bytes that a fuzzer does not guess, then one byte whose bits each take a way of their own. It ignores the rest.
SHARED_INPUTS_TARGET = """\
#include <stdio.h>
#include <string.h>
volatile int ways;
int main(int argc, char **argv) {
    unsigned char data[4096];
    unsigned long long word;
    FILE *file = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (!file || fread(data, 1, sizeof data, file) < 9) return 0;
    memcpy(&word, data, 8);
    if (word != 0x9d3ab1c477e25f08ULL) return 0;
    if (data[8] & 1) ways += 1;
    if (data[8] & 2) ways += 2;
    if (data[8] & 4) ways += 3;
    if (data[8] & 8) ways += 4;
    if (data[8] & 16) ways += 5;
    if (data[8] & 32) ways += 6;
    return 0;
}
"""


# With -DLARGE, 1,200 pieces of code that no input reaches, because no fuzzer finds the sum that the first check wants.
GUARDED_TARGET = r"""
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
static int handle(const uint8_t *d, size_t n) {
  int r = 0;
  if (n > 2 && d[0] == 'A') r = 1;
  if (n > 5 && d[1] < 40) r += 2;
#ifdef LARGE
  if (n < 16) return r;
  uint64_t a = 0, b = 0;
  for (int i = 0; i < 8; i++) a = a << 8 | d[i], b = b << 8 | d[i + 8];
  a ^= 0x2545f4914f6cdd1du;  // without it, zeros would do
  for (int i = 0; i < 4; i++) a = (a ^ a >> 31) * 0x9e3779b97f4a7c15u, b = (b ^ b >> 29) * 0xbf58476d1ce4e5b9u;
  if ((a ^ b) >> 16) return r;
#define ONE(k) case k: r += d[n / 2] > 7 ? r ^ k : k; break;
#define TEN(k) ONE(k) ONE(k + 1) ONE(k + 2) ONE(k + 3) ONE(k + 4) ONE(k + 5) ONE(k + 6) ONE(k + 7) ONE(k + 8) ONE(k + 9)
#define ALL(k) TEN(k) TEN(k + 10) TEN(k + 20) TEN(k + 30) TEN(k + 40) TEN(k + 50) TEN(k + 60) TEN(k + 70) TEN(k + 80) TEN(k + 90)
  switch (d[n - 1] | (d[n - 2] & 3) << 8) { ALL(0) ALL(100) ALL(200) ALL(300) }
#endif
  return r;
}
#ifdef LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { volatile int r = handle(d, n); (void)r; return 0; }
#else
int main(int argc, char **argv) {
  static uint8_t d[4096];
  FILE *f = argc > 1 ? fopen(argv[1], "rb") : NULL;
  if (!f) return 1;
  size_t n = fread(d, 1, sizeof d, f);
  fclose(f);
  return handle(d, n) & 1;
}
#endif
"""


def qualify_few_edges(engine: str, image: str, ws: Path, bin_dir: Path, out_root: Path, summary: dict) -> None:
    """A campaign says that it gets nowhere if a large program rejects every input. Of a tiny program it says nothing."""
    (ws / "guarded.c").write_text(GUARDED_TARGET, encoding="utf-8")
    mounts = ["-v", f"{ws}:/workspace:ro,Z"]
    builds = {"gcc": ("afl-gcc-fast", ["-O1", "-fsanitize=address"], "afl"), "gcc-plain": ("afl-gcc-fast", ["-O0"], "afl"),
              "clang": ("afl-clang-fast", ["-O1"], "afl"), "libfuzzer": ("clang", ["-O1", "-fsanitize=fuzzer", "-DLIBFUZZER"], "libfuzzer")}

    def campaign(build: str, size: str) -> dict:
        compiler, options, fuzzer = builds[build]
        name = f"few-edges-{build}-{size}"
        _compile_in_image(engine, image, ws, bin_dir, compiler, [*options, *(["-DLARGE"] if size == "large" else []), "/workspace/guarded.c"], name)
        out, _, _ = _run_case(name, engine, image, out_root, mounts,
                              ["fuzz", "--engine", fuzzer, "--target", f"bin/{name}", "--corpus", "seeds", "--cores", "1",
                               "--max-runs", "12000", "--timeout", "300"], expect_exit=0, timeout=330)  # by runs, because a slow machine needs longer for them
        record = json.loads((out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
        text = (out / "results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8")
        said, beat, large = record["engine_details"], _last_heartbeat(out), size == "large"
        about = f"{name}: {record['exec_count']} runs, {said}"
        require(beat["few_edges"] is large, about)
        require(1 <= said["edges_found"] < 50 and (said["edges_total"] > 400 if large else said["edges_total"] < 50), about)
        require("runs blind" not in text, about)
        require(("almost nowhere" in text) is large and any("almost nowhere" in item for item in record["limitations"]) is large, about)
        return {"runs": record["exec_count"], "edges": [said["edges_found"], said["edges_total"]]}

    asked = [(build, size) for size in ("large", "tiny") for build in builds]
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        summary["few_edges"] = {"-".join(case): result for case, result in zip(asked, pool.map(lambda case: campaign(*case), asked))}
    *_, after, _beat = _dashboard("few-edges-dashboard", engine, image, out_root, [
        "fuzz", "--engine", "afl", "--target", "bin/few-edges-clang-large", "--corpus", "seeds", "--max-runs", "12000"], stop_after=60, mounts=mounts)
    require("almost nowhere" in after, f"few edges: {after[-1500:]}")


def qualify_shared_inputs(engine: str, image: str, ws: Path, bin_dir: Path, out_root: Path, summary: dict) -> None:
    """Inputs that several AFL++ processes have are stored once, and none writes into one, also with -N, which writes in place.

    core-03 is the one that shortens inputs. Between two jobs all get the same inputs with an end that the target ignores.
    A second name for each file shows what it holds later, whether AFL++ replaced the file or wrote into it."""
    (ws / "shared_inputs.c").write_text(SHARED_INPUTS_TARGET, encoding="utf-8")
    _compile_in_image(engine, image, ws, bin_dir, "afl-clang-fast", ["-O0", "/workspace/shared_inputs.c"], "shared_inputs")
    work = ws.parent / "shared-inputs-state"
    work.mkdir(mode=0o700)
    state = work / "afl-state"
    mounts = ["-v", f"{ws}:/workspace:ro,Z", "-v", f"{work}:/state:rw,Z"]
    base = ["fuzz", "--engine", "afl", "--target", "bin/shared_inputs", "--corpus", "seeds", "--state-dir", "/state", "--resume", "--cores", "3"]
    _run_case("shared-inputs-first", engine, image, out_root, mounts, [*base, "--timeout", "4"], expect_exit=0)
    shortened = {}
    for number, options in enumerate(([], ["--engine-arg=-N"])):
        added = {f"id:{900 + 100 * number + item:06d},src:000000,time:1,execs:1,op:havoc,rep:1":
                 0x9D3AB1C477E25F08.to_bytes(8, "little") + bytes([32 * number + item]) + b"." * 3000 for item in range(20)}
        folders = [item.parent for item in state.glob("*/queue")]
        names = work / f"names-{number}"
        for folder in folders:
            for name, data in added.items():
                (folder / "queue" / name).write_bytes(data)
            (folder / "fastresume.bin").unlink(missing_ok=True)  # it goes by place in the queue
        # What a job does at its end.
        code = "import sys; sys.path.insert(0, '/opt/spt/commands'); import fuzz_cores; from pathlib import Path; print(fuzz_cores.share_inputs(Path('/state/afl-state')))"
        freed = subprocess.run([*_base_cmd(engine, image, [*mounts, "--entrypoint=/usr/bin/python3.12"], "qa-share"), "-I", "-c", code],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        require(freed.returncode == 0 and int(freed.stdout) >= 2 * 20 * 3009, f"shared inputs: {freed.stdout!r} {freed.stderr[-500:]!r}")
        require(all((folder / "queue" / name).stat().st_nlink == 3 for folder in folders for name in added), "shared inputs: some have copies")
        for folder in folders:
            (names / folder.name / "queue").mkdir(parents=True)
            for item in folder.glob("queue/id:*"):
                os.link(item, names / folder.name / "queue" / item.name)
        before = _queue_digests(names)
        _run_case(f"shared-inputs-{'in-place' if options else 'replaced'}", engine, image, out_root, mounts,
                  [*base, "--timeout", "8", *options], expect_exit=0)
        after = _queue_digests(state)
        shortened["in place" if options else "replaced"] = sum(after.get(f"core-03/{name}") != before[f"core-03/{name}"] for name in added)
        require(_queue_digests(names) == before, f"shared inputs: with {options}, AFL++ wrote into an input that several processes share")
        require(all(after.get(f"default/{name}") == before[f"default/{name}"] for name in added), f"shared inputs: default lost some with {options}")
    require(all(shortened.values()), f"shared inputs: core-03 shortened none, so this shows nothing: {shortened}")
    summary["shared_inputs"] = {"shortened_by_one_process": shortened}


def qualify_cores(engine: str, image: str, out_root: Path, mounts: list[str], work: Path, summary: dict) -> None:
    """AFL++ and libFuzzer on several cores: one result, a process that dies, and a resume with another number of cores."""
    state = work / "cores-state"
    state.mkdir(mode=0o700)
    base = ["fuzz", "--engine", "afl", "--target", "bin/campaign_plain", "--corpus", "planted/seeds", "--state-dir", "/state", "--resume"]
    state_mounts = [*mounts, "-v", f"{state}:/state:rw,Z"]

    # 1. Three processes. The main one is killed after 14 seconds, and goes on with what it had.
    out, name = out_root / "cores-killed-process", f"qa-cores-{uuid.uuid4().hex[:10]}"
    out.mkdir(mode=0o700)
    print("Checking cores-killed-process", flush=True)
    cmd = [*_base_cmd(engine, image, [f"--name={name}", *state_mounts, "-v", f"{out}:/artifacts:rw,Z"], name),
           *base, "--cores", "3", "--timeout", "30"]
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    main_stats = state / "afl-state/default/fuzzer_stats"
    deadline = time.monotonic() + 30
    while not main_stats.is_file() and proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.2)
    time.sleep(14)
    killed = subprocess.run(
        [engine, "exec", name, "/bin/bash", "-c",
         "for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline 2>/dev/null | grep -q '^[^ ]*afl-fuzz .* -M default ' && kill -9 ${p#/proc/}; done; true"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    _stdout, stderr = proc.communicate(timeout=90)
    require(proc.returncode == 0, f"cores: exit {proc.returncode}, {killed.stderr!r}: {stderr.decode('utf-8', 'replace')[-800:]}")
    verify_artifacts(out, name)
    first = json.loads((out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require_cores(out, first, ["target"] * 3, "cores")
    require([worker["restart_count"] for worker in first["workers"]] == [1, 0, 0] and "started again" in " ".join(first["limitations"]),
            f"cores: the killed process: {first['workers']} {first['limitations']}")
    last = _last_heartbeat(out)
    require(last["cores"] == 3 and [worker["name"] for worker in last["workers"]] == ["default", "core-02", "core-03"]
            and last["exec_count"] == first["exec_count"], f"cores: heartbeat.json {last}")
    require(any(item.stat().st_nlink > 1 for item in state.glob("afl-state/default/queue/id:*")), "cores: no input is stored once")

    # 2. The campaign goes on with the limits of its container: two CPUs, and all of them, because they are its share.
    second_out, _rep, _ = _run_case("cores-container-limit", engine, image, out_root, [*state_mounts, "--cpus=2"],
                                    [*base, "--timeout", "8"], expect_exit=0)
    second = json.loads((second_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require_cores(second_out, second, ["target"] * 2, "cores: --cpus=2")
    require(second["cores_usable"] == 2 and second["resumed"] is True and second["seed_count_in"] >= first["seed_count_out"] > 1,
            f"cores: --cpus=2 gave {second['cores']} of {second['cores_usable']}, from {second['seed_count_in']} inputs")
    total = json.loads((state / "campaign-state.json").read_bytes())["total_exec_count"]
    require(total >= first["exec_count"] + second["workers"][1]["exec_count"] - first["workers"][1]["exec_count"],
            f"cores: {total} runs in all, after {first['exec_count']}")
    # 3. Memory for one process only.
    small_out, _rep, _ = _run_case("cores-little-memory", engine, image, out_root, [*mounts, "--memory=180m", "--memory-swap=180m"],
                                   ["fuzz", "--engine", "afl", "--target", "bin/campaign_plain", "--corpus", "planted/seeds",
                                    "--cores", "2", "--timeout", "5"], expect_exit=0)
    small = json.loads((small_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require(small["cores"] == 1 and "Memory for 1 fuzzing process:" in " ".join(small["limitations"]) and small["exec_count"] > 100,
            f"cores: --memory=180m gave {small['cores']} cores, {small['limitations']}")

    # 4. With --stop-at-crash, the first libFuzzer process that finds a bug ends them all. The number of cores comes from spt.toml.
    project = work / "cores-project"
    project.mkdir(mode=0o755)
    (project / "spt.toml").write_text("[fuzz]\ncores = 2\n", encoding="utf-8")
    lf_out, _rep, _ = _run_case("cores-libfuzzer", engine, image, out_root, ["-v", f"{project}:/workspace:ro,Z"],
                                ["fuzz", "--engine", "libfuzzer", "--allow-default-seed", "--timeout", "60", "--stop-at-crash",
                                 "--build-source", "/opt/spt/examples/qa/native/libfuzzer_target.c"], expect_exit=0)
    lf = json.loads((lf_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    finding = json.loads((lf_out / "results/fuzzing/tool-result.json").read_bytes())["findings"]
    require(lf["cores"] == 2 and lf["cores_asked"] == "2" and lf["crash_count"] >= 1 and not lf["limitations"] and lf["engine_seconds"] < 60
            and [item["location"]["line_start"] for item in finding if "location" in item] == [17],
            f"cores: libFuzzer {lf['workers']} {lf['limitations']} {finding}")

    # 5. Without it they go on, also when an input of the corpus crashes. Each bug is there once, with its own log.
    bad_seeds = work / "ws-native/planted/one-bad-seed"
    bad_seeds.mkdir(mode=0o755)
    (bad_seeds / "good").write_bytes(b"hello\n")
    (bad_seeds / "bad").write_bytes(b"NUL\n")
    (work / "ws-native/planted/words.dict").write_bytes(b"".join(b'"%s"\n' % key for key in PLANTED_BUGS))
    on_out, _rep, _ = _run_case(
        "cores-libfuzzer-goes-on", engine, image, out_root, mounts,
        ["fuzz", "--engine", "libfuzzer", "--build-source", "campaign_libfuzzer.c", "--corpus", "planted/one-bad-seed", "--timeout", "30",
         "--cores", "2", "--dictionary", "planted/words.dict", "--input-timeout", "5", "--engine-arg=-max_len=64"], expect_exit=0, timeout=240)
    on = json.loads((on_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    listed = json.loads((on_out / "results/fuzzing/normalized/crashes.json").read_bytes())["crashes"]
    found = _finding_keys(on_out)["crash"]
    visible = sorted(key for key, bug in PLANTED_BUGS.items() if bug["libfuzzer"] is not None)
    # Usually all seven. A slow machine may need longer than this for the last ones.
    require(b"NUL" in found and len(found) >= 4 and set(found) <= set(visible) and len(set(found)) == len(found)
            and len({item["crash_key"]["value"] for item in listed}) == len(found),
            f"cores: libFuzzer went on and found {found}, not most of {visible}, each once")
    require(on["duplicate_count"] > 0 and not on["ended_early"] and on["engine_seconds"] >= 29
            and any("Inputs of the corpus that crash the target or take too long: 1" in text for text in on["limitations"]),
            f"cores: libFuzzer went on: {on['duplicate_count']} {on['engine_seconds']} {on['limitations']}")
    logs = [on_out / "results/fuzzing/raw" / name for name in ("libfuzzer.log", *(f"libfuzzer-crash-{n}.log" for n in range(2, len(found) + 1)))]
    require(all(log.read_bytes().count(b"ERROR: ") == 1 for log in logs), "cores: a crash log is not about one crash")
    kept = _kill_libfuzzer(engine, image, out_root / "killed-libfuzzer", mounts)
    summary["cores"] = {
        "exec_count": [first["exec_count"], second["exec_count"]], "crash_keys": sorted({k.decode() for k in _finding_keys(out)["crash"]}),
        "duplicate_count": first["duplicate_count"], "total_exec_count": total, "kept_after_kill": kept,
    }


def _kill_libfuzzer(engine: str, image: str, out: Path, mounts: list[str]) -> int:
    """Kill a campaign without a state directory. The inputs that it learned must stay, and a new one can use them."""
    print("Checking killed-libfuzzer", flush=True)
    out.mkdir(mode=0o700)
    name = f"qa-killed-{uuid.uuid4().hex[:10]}"
    command = _base_cmd(engine, image, ["--name", name, *mounts, "-v", f"{out}:/artifacts:rw,Z"], name)
    job = subprocess.Popen([*command, "fuzz", "--engine", "libfuzzer", "--build-source", "campaign_libfuzzer.c",
                            "--corpus", "planted/one-bad-seed", "--timeout", "120", "--cores", "1"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seeds = out / "results/fuzzing/evidence/seeds"
    try:
        end = time.monotonic() + 90
        while time.monotonic() < end and job.poll() is None and not (seeds.is_dir() and len(list(seeds.iterdir())) > 3):
            time.sleep(0.5)
        require(job.poll() is None, "killed-libfuzzer: the campaign ended by itself")
    finally:
        subprocess.run([engine, "kill", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        job.wait(timeout=60)
    learned = {path.read_bytes() for path in seeds.iterdir()} - {b"hello\n", b"NUL\n"}
    require(len(learned) >= 2 and not (out / "results/fuzzing/normalized/fuzz-campaign.json").exists(),
            f"killed-libfuzzer: {len(learned)} learned inputs are left")
    again, _rep, _ = _run_case("killed-libfuzzer-goes-on", engine, image, out.parent, [*mounts, "-v", f"{seeds}:/learned:ro,Z"],
                               ["fuzz", "--engine", "libfuzzer", "--build-source", "campaign_libfuzzer.c", "--corpus", "/learned",
                                "--timeout", "5", "--cores", "1"], expect_exit=0)
    count = json.loads((again / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())["seed_count_in"]
    require(count == len(list(seeds.iterdir())), f"killed-libfuzzer: the next campaign started with {count} inputs")
    return len(learned)


def _require_gdb_names(tri: dict, key: bytes, build: str) -> None:
    """triage-log's gdb backtrace of a reproduced planted crash must name the function that fired it."""
    debugger = tri["debugger"]
    function = PLANTED_FUNCTIONS[key]
    require(
        debugger["status"] == "captured" and any(f" {function} (" in frame for frame in debugger["frames"]),
        f"gdb on the {build} build of {key!r}: status={debugger['status']} detail={debugger['detail']!r} "
        f"frames={debugger['frames'][:12]}",
    )


def qualify_gdb(engine: str, image: str, ws: Path, bin_dir: Path, summary: dict) -> None:
    """Run gdb from PATH, as the caller and with the job's restrictions, on the planted NULL write."""
    _compile_in_image(engine, image, ws, bin_dir, "clang", ["-g", "-O0", "/workspace/campaign_file.c"], "campaign_gdb")
    keys = ws / "planted" / "gdb"
    keys.mkdir(mode=0o755, parents=True)
    (keys / "nul").write_bytes(b"NUL\n")
    require(bin_dir == ws / "bin", f"unexpected binary directory {bin_dir}")
    cmd = _base_cmd(engine, image, ["-v", f"{ws}:/workspace:ro,Z", "--entrypoint", "gdb"])
    cmd += ["-nx", "-batch", "-ex", "set disable-randomization off", "-ex", "run", "-ex", "bt",
            "--args", "/workspace/bin/campaign_gdb", "/workspace/planted/gdb/nul"]
    print("Checking gdb on the planted NULL write", flush=True)
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    output = proc.stdout.decode("utf-8", "replace")
    lines = output.splitlines()
    stop = [line for line in lines if " received signal " in line and not line.startswith(" ")]
    frames = [line for line in lines if line.startswith("#0 ")]
    require(
        len(stop) == 1 and stop[0].endswith(" received signal SIGSEGV, Segmentation fault.")
        and len(frames) == 1 and " spt_null_write () at " in frames[0] and "campaign_bugs.h:" in frames[0],
        f"gdb did not stop in spt_null_write: {output[-1200:]}",
    )
    summary["gdb_planted"] = {"signal": "SIGSEGV", "top_frame": frames[0].split(" at ")[-1].rsplit("/", 1)[-1]}


def qualify_planted(engine: str, image: str, ws: Path, bin_dir: Path, out_root: Path, summary: dict) -> None:
    """Run real campaigns against planted bugs: find, triage, reproduce, replay, and replay against a fix."""
    for name in PLANTED_SOURCES:
        (ws / name).write_bytes((EXAMPLES_NATIVE / name).read_bytes())
    planted = ws / "planted"
    planted.mkdir(mode=0o755)
    seeds = planted / "seeds"
    seeds.mkdir(mode=0o755)
    (seeds / "s1").write_bytes(b"AAAA\n")
    (seeds / "s2").write_bytes(b"hello\n")
    _compile_in_image(engine, image, ws, bin_dir, "afl-clang-fast", ["-O1", "/workspace/campaign_file.c"], "campaign_plain")
    _compile_in_image(engine, image, ws, bin_dir, "afl-clang-fast", ["-O1", "-DSPT_FIXED", "/workspace/campaign_file.c"], "campaign_fixed")
    _compile_in_image(
        engine, image, ws, bin_dir, "clang",
        ["-g", "-O1", "-fsanitize=fuzzer,address,undefined", "/workspace/campaign_libfuzzer.c"], "campaign_lf",
    )
    mounts = ["-v", f"{ws}:/workspace:ro,Z"]
    report: dict = {"libfuzzer_per_bug": {}}

    # P1. Each sanitizer-visible bug: libFuzzer saves exactly that input, triage names the
    # bug class, and the saved input reproduces against the binary.
    for key, bug in PLANTED_BUGS.items():
        if bug["libfuzzer"] is None:
            continue
        label = key.decode().lower()
        key_dir = planted / "keys" / label
        key_dir.mkdir(mode=0o755, parents=True)
        (key_dir / "trigger").write_bytes(key + b"\n")
        lf_out, _rep, _ = _run_case(
            f"planted-libfuzzer-{label}", engine, image, out_root, mounts,
            ["fuzz", "--engine", "libfuzzer", "--target", "bin/campaign_lf", "--corpus", f"planted/keys/{label}", "--timeout", "20", "--stop-at-crash"],
            expect_exit=0,
        )
        camp = json.loads((lf_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
        found = _finding_keys(lf_out)
        require(
            camp["stop_reason"] == "crash_found" and found == {"crash": [key], "hang": []},
            f"libFuzzer on {key!r}: stop_reason={camp['stop_reason']} findings={found}",
        )
        tri_dir = planted / "triage" / label
        tri_dir.mkdir(mode=0o755, parents=True)
        (tri_dir / "crash.log").write_bytes((lf_out / "results/fuzzing/raw/libfuzzer.log").read_bytes())
        crash_file = next((lf_out / "results/fuzzing/evidence/crashes").iterdir())
        (tri_dir / "crash.input").write_bytes(crash_file.read_bytes())
        tr_out, _rep, _ = _run_case(
            f"planted-triage-{label}", engine, image, out_root, mounts,
            [
                "triage-log", "--log", f"planted/triage/{label}/crash.log", "--binary", "bin/campaign_lf",
                "--input", f"planted/triage/{label}/crash.input", "--require-repro",
            ],
            expect_exit=0,
        )
        tri = json.loads((tr_out / "results/crash-triage/normalized/crash-triage.json").read_bytes())
        named = (tri["sanitizer"], tri["crash_type"])
        require(named == bug["libfuzzer"], f"triage named {key!r} as {named}, expected {bug['libfuzzer']}")
        require(tri["reproduction"]["status"] == "reproduced", f"{key!r} did not reproduce: {tri['reproduction']}")
        _require_gdb_names(tri, key, "libFuzzer")
        report["libfuzzer_per_bug"][key.decode()] = "/".join(named)

    # P2. libFuzzer finds a planted bug on its own from benign seeds (built with --build-source).
    # On one core, because two processes can find two bugs at the same moment, and what follows compares one crash.
    disc_out, _rep, _ = _run_case(
        "planted-libfuzzer-discovery", engine, image, out_root, mounts,
        ["fuzz", "--engine", "libfuzzer", "--build-source", "campaign_libfuzzer.c", "--corpus", "planted/seeds",
         "--timeout", "60", "--cores", "1", "--stop-at-crash"],
        expect_exit=0, timeout=240,
    )
    disc = json.loads((disc_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    disc_found = _finding_keys(disc_out)
    sanitizer_keys = {k for k, b in PLANTED_BUGS.items() if b["libfuzzer"] is not None}
    require(
        disc["stop_reason"] == "crash_found" and len(disc_found["crash"]) == 1 and disc_found["crash"][0] in sanitizer_keys,
        f"libFuzzer discovery: stop_reason={disc['stop_reason']} findings={disc_found}",
    )
    # This log has libFuzzer's status lines. Its crash key must be the one of the replay log, which has none.
    found_in = ["-v", f"{disc_out}:/workspace:ro,Z"]
    again_out, _rep, _ = _run_case(
        "planted-libfuzzer-discovery-replay", engine, image, out_root, found_in,
        ["replay", "--target", "results/fuzzing/evidence/target/libfuzzer_target",
         "--cases", "results/fuzzing/evidence/crashes", "--timeout", "10",
         "--baseline", "results/fuzzing/normalized/crashes.json"],
        expect_exit=1,
    )
    (again,) = json.loads((again_out / "results/replay-runner/normalized/replay-result.json").read_bytes())["results"]
    require(again["comparison"] == "same", f"libFuzzer discovery: its replay is {again['comparison']}: {again['comparison_reason']}")
    crash_keys_seen = []
    for label, mount, log in (
        ("campaign", found_in, "results/fuzzing/raw/libfuzzer.log"),
        ("replay", ["-v", f"{again_out}:/workspace:ro,Z"], "results/replay-runner/raw/case-0001.stderr.log"),
    ):
        tr_out, _rep, _ = _run_case(
            f"planted-libfuzzer-discovery-triage-{label}", engine, image, out_root, mount,
            ["triage-log", "--log", log], expect_exit=0,
        )
        crash_keys_seen.append(
            json.loads((tr_out / "results/crash-triage/normalized/crash-triage.json").read_bytes())["crash_key"]
        )
    require(b"\tINITED" in (disc_out / "results/fuzzing/raw/libfuzzer.log").read_bytes(), "the libFuzzer discovery log has no status lines")
    require(
        crash_keys_seen[0]["value"] is not None and crash_keys_seen[0] == crash_keys_seen[1],
        f"libFuzzer discovery: the campaign and its replay have other crash keys: {crash_keys_seen}",
    )
    # Both jobs report the crash as one finding, also in SARIF.
    for out, tool in ((disc_out, "fuzzing"), (again_out, "replay-runner")):
        rows = json.loads((out / f"results/{tool}/normalized/{tool}.sarif").read_bytes())["runs"][0]["results"]
        require(
            [row["partialFingerprints"] for row in rows] == [{"sptCrashKey/v1": crash_keys_seen[0]["value"]}],
            f"{out.name}: the SARIF results are not the one crash: {rows}",
        )
    report["libfuzzer_discovery"] = {
        "found": disc_found["crash"][0].decode(), "exec_count": disc["exec_count"], "crash_key": crash_keys_seen[0]["value"],
    }

    # P3. AFL++ finds the plain build's crashing bugs from benign seeds, and reports nothing else.
    afl_out, _rep, _ = _run_case(
        "planted-afl-discovery", engine, image, out_root, mounts,
        ["fuzz", "--engine", "afl", "--target", "bin/campaign_plain", "--corpus", "planted/seeds", "--timeout", str(PLANTED_AFL_SECONDS)],
        expect_exit=0, timeout=PLANTED_AFL_SECONDS + 120,
    )
    afl = json.loads((afl_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require(not afl["ended_early"], "AFL++ (plain build) ended before its time budget; " + _campaign_facts(afl_out, afl))
    afl_found = _finding_keys(afl_out)
    plain_crash_keys = {k for k, b in PLANTED_BUGS.items() if b["plain"] == "crash"}
    require(set(afl_found["crash"]) <= plain_crash_keys, f"AFL++ saved unexpected crashes: {afl_found['crash']}")
    # Hangs are recorded, not required: a loaded runner can time out on any input.
    crash_keys = sorted(set(afl_found["crash"]))
    require(
        len(crash_keys) >= PLANTED_AFL_MIN_CRASH_KEYS,
        f"AFL++ found {len(crash_keys)} of {len(plain_crash_keys)} planted crashes in {PLANTED_AFL_SECONDS}s: {crash_keys}; "
        + _campaign_facts(afl_out, afl),
    )
    require(afl["crash_count"] == len(afl_found["crash"]), "AFL++ crash_count does not match its saved crashes")
    report["afl_discovery"] = {
        "crash_keys": [k.decode() for k in crash_keys],
        "crash_files": len(afl_found["crash"]),
        "hang_keys": sorted({k.decode("latin-1") for k in afl_found["hang"]}),
        "exec_count": afl["exec_count"],
        "missed_without_sanitizer": sorted(k.decode() for k, b in PLANTED_BUGS.items() if b["plain"] is None),
    }

    # P4. Every AFL++ crash replays against the plain build, and none against the fixed build.
    replay_dir = planted / "afl-crashes"
    replay_dir.mkdir(mode=0o755)
    for item in sorted((afl_out / "results/fuzzing/evidence/crashes").iterdir()):
        if item.name.startswith("crash-"):
            (replay_dir / item.name).write_bytes(item.read_bytes())
    for label, binary, expect_exit, field in (
        ("plain", "bin/campaign_plain", 1, "reproduced_count"),
        ("fixed", "bin/campaign_fixed", 0, "not_reproduced_count"),
    ):
        rp_out, _rep, _ = _run_case(
            f"planted-replay-{label}", engine, image, out_root, mounts,
            ["replay", "--target", binary, "--cases", "planted/afl-crashes", "--timeout", "5"],
            expect_exit=expect_exit,
        )
        rp = json.loads((rp_out / "results/replay-runner/normalized/replay-result.json").read_bytes())
        require(
            rp["case_count"] == len(afl_found["crash"]) and rp[field] == rp["case_count"],
            f"replay against {label} build: {rp['case_count']} cases, {field}={rp[field]}",
        )

    # P4b. The same on several cores.
    qualify_cores(engine, image, out_root, mounts, ws.parent, summary)
    qualify_few_edges(engine, image, ws, bin_dir, out_root, summary)
    qualify_shared_inputs(engine, image, ws, bin_dir, out_root, summary)

    # P5. A resumed libFuzzer campaign continues from the saved corpus (patched build, so it never stops early).
    _compile_in_image(
        engine, image, ws, bin_dir, "clang",
        ["-g", "-O1", "-DSPT_FIXED", "-fsanitize=fuzzer,address,undefined", "/workspace/campaign_libfuzzer.c"], "campaign_lf_fixed",
    )
    lf_state = ws.parent / "lf-state-dir"
    lf_state.mkdir(mode=0o700)
    lf_state_mounts = [*mounts, "-v", f"{lf_state}:/state:rw,Z"]
    lf_runs = []
    for run in (1, 2):
        lf_run_out, _rep, _ = _run_case(
            f"planted-libfuzzer-resume-run{run}", engine, image, out_root, lf_state_mounts,
            [
                "fuzz", "--engine", "libfuzzer", "--target", "bin/campaign_lf_fixed", "--corpus", "planted/seeds",
                "--timeout", "5", "--state-dir", "/state", *(["--resume"] if run == 2 else []),
            ],
            expect_exit=0,
        )
        lf_runs.append(json.loads((lf_run_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes()))
    lf1, lf2 = lf_runs
    require(lf1["resumed"] is False and lf2["resumed"] is True, "expected a fresh then a resumed libFuzzer run")
    require(lf1["crash_count"] == 0 and lf2["crash_count"] == 0, "the patched libFuzzer build crashed")
    require(
        lf2["seed_count_in"] >= lf1["seed_count_out"] > len(list(seeds.iterdir())),
        f"resumed libFuzzer run started from {lf2['seed_count_in']} entries, run 1 ended with {lf1['seed_count_out']}",
    )
    report["libfuzzer_resume"] = {
        "seed_count_in": [lf1["seed_count_in"], lf2["seed_count_in"]],
        "seed_count_out": [lf1["seed_count_out"], lf2["seed_count_out"]],
        "exec_count": [lf1["exec_count"], lf2["exec_count"]],
    }

    # P6. --build-source compiles again in every job, and a resumed job must get the same binary back.
    (ws / "campaign_resume.c").write_bytes(b'#define SPT_FIXED 1\n#include "campaign_libfuzzer.c"\n')
    report["build_source_resume"] = {}
    for fuzzer, source, corpus in (
        ("libfuzzer", "campaign_resume.c", "planted/seeds"),
        ("afl", "afl_target.c", "seeds"),
    ):
        built_state = ws.parent / f"built-{fuzzer}-state-dir"
        built_state.mkdir(mode=0o700)
        built = []
        for run in (1, 2):
            built_out, _rep, _ = _run_case(
                f"planted-build-source-{fuzzer}-resume-run{run}", engine, image, out_root,
                [*mounts, "-v", f"{built_state}:/state:rw,Z"],
                [
                    "fuzz", "--engine", fuzzer, "--build-source", source, "--corpus", corpus,
                    "--timeout", "4", "--state-dir", "/state", *(["--resume"] if run == 2 else []),
                ],
                expect_exit=0,
            )
            built.append(json.loads((built_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes()))
        first, second = built
        require(
            first["resumed"] is False and second["resumed"] is True and first["target_sha256"] == second["target_sha256"],
            f"{fuzzer} --build-source did not resume its own campaign: resumed={[c['resumed'] for c in built]} "
            f"target_sha256={[c['target_sha256'] for c in built]}",
        )
        require(
            second["seed_count_in"] >= first["seed_count_out"] > 0,
            f"resumed {fuzzer} run started from {second['seed_count_in']} entries, run 1 ended with {first['seed_count_out']}",
        )
        report["build_source_resume"][fuzzer] = {
            "target_sha256": first["target_sha256"],
            "seed_count_in": [c["seed_count_in"] for c in built],
            "seed_count_out": [c["seed_count_out"] for c in built],
        }

    # P7. The code under test is in a shared library. A rebuilt library is another campaign, which can start from the
    # inputs of the first one.
    (ws / "shared_lib.c").write_bytes(
        b"int shared(const unsigned char *d, unsigned long n) {\n"
        b"  if (n > 2 && d[0] == 'a' && d[1] == 'b') return SPT_VALUE;\n  return 0;\n}\n")
    (ws / "shared_main.c").write_bytes(
        b"#include <stdio.h>\n#include <string.h>\nint shared(const unsigned char *, unsigned long);\n"
        b"int main(int argc, char **argv) {\n  unsigned char data[64];\n"
        b"  if (argc != 3 || strcmp(argv[1], \"--read\")) return 2;\n"
        b"  FILE *file = fopen(argv[2], \"rb\");\n  if (!file) return 2;\n"
        b"  unsigned long size = fread(data, 1, sizeof data, file);\n  fclose(file);\n"
        b"  return shared(data, size);\n}\n")

    def build_library(value: int) -> None:
        _compile_in_image(
            engine, image, ws, bin_dir, "afl-clang-fast",
            ["-O1", "-shared", "-fPIC", "-Wl,-soname,libshared.so", f"-DSPT_VALUE={value}", "/workspace/shared_lib.c"], "libshared.so",
        )

    build_library(1)
    _compile_in_image(
        engine, image, ws, bin_dir, "afl-clang-fast",
        ["-O1", "/workspace/shared_main.c", "/workspace/bin/libshared.so", "-Wl,-rpath,$ORIGIN"], "shared_target",
    )
    states = [ws.parent / name for name in ("shared-state-dir", "shared-state-dir-2")]
    for folder in states:
        folder.mkdir(mode=0o700)

    def shared_job(label: str, expect_exit: int, state: Path, *options: str) -> tuple[Path, dict]:
        job_out, job_report, _ = _run_case(
            f"planted-shared-library-{label}", engine, image, out_root,
            [*mounts, "-v", f"{state}:/state:rw,Z",
             *(["-v", f"{states[0]}:/earlier:ro,Z"] if state is states[1] else [])],
            ["fuzz", "--engine", "afl", "--target", "bin/shared_target", "--target-arg=--read", "--timeout", "4",
             "--state-dir", "/state", *options],
            expect_exit=expect_exit,
        )
        return job_out, job_report

    corpus = ["--corpus", "planted/seeds"]
    _out, first_job = shared_job("first", 0, states[0], *corpus)
    libraries = first_job["campaign"]["target_libraries"]
    require("libshared.so" in libraries and any(name.startswith("libc.so") for name in libraries),
            f"the campaign did not record its shared libraries: {libraries}")
    _out, same = shared_job("resume", 0, states[0], "--resume")
    require(same["campaign"]["resumed"] is True, "an unchanged shared library did not resume")
    build_library(2)
    _out, refused = shared_job("changed", 1, states[0], "--resume")
    require(refused.get("error_code") == "RESUME_MISMATCH" and "libshared.so changed" in refused["message"],
            f"a changed shared library was not refused: {refused.get('error_code')} {refused.get('message')}")
    _out, fresh = shared_job("new-campaign", 0, states[1], "--from-campaign", "/earlier")
    seeded = fresh["campaign"]["from_campaign"]
    require(fresh["campaign"]["resumed"] is False and seeded["used_count"] == seeded["input_count"] > 0
            and fresh["campaign"]["target_libraries"]["libshared.so"] != libraries["libshared.so"],
            f"the new campaign did not start from the earlier inputs: {seeded}")
    report["shared_library"] = {"refused": refused["error_code"], "inputs_reused": seeded["used_count"]}
    summary["planted_bugs"] = report
    print(f"planted-bug results: {json.dumps(report, sort_keys=True)}", flush=True)



def qualify_planted_gcc(engine: str, image: str, ws: Path, bin_dir: Path, out_root: Path, summary: dict) -> None:
    """AFL++'s GCC plugin with GCC's ASan, for code that only builds with GCC.

    Fuzz the libFuzzer-style harness built with afl-gcc-fast -fsanitize=fuzzer (AFL++'s driver, persistent
    mode) and replay every crash against the GCC ASan file build and its patched copy. Then replay each
    GCC-visible bug from its own key and triage it from the output replay captured, so every expected
    name is checked on every run. Runs after qualify_planted, which writes the sources.
    """
    mounts = ["-v", f"{ws}:/workspace:ro,Z"]
    asan = {"AFL_USE_ASAN": "1"}
    _compile_in_image(
        engine, image, ws, bin_dir, "afl-gcc-fast", [*GCC_FUZZ_FLAGS, "-fsanitize=fuzzer", "/workspace/campaign_libfuzzer.c"],
        "gcc_driver", asan,
    )
    _compile_in_image(engine, image, ws, bin_dir, "afl-gcc-fast", [*GCC_FUZZ_FLAGS, "/workspace/campaign_file.c"], "gcc_asan", asan)
    _compile_in_image(
        engine, image, ws, bin_dir, "afl-gcc-fast", [*GCC_FUZZ_FLAGS, "-DSPT_FIXED", "/workspace/campaign_file.c"], "gcc_fixed", asan,
    )
    gcc_crash_keys = {k for k, b in PLANTED_BUGS.items() if b["gcc"] is not None}

    # G1. AFL++ finds GCC-visible bugs from benign seeds and saves no crash outside them.
    g_out, _rep, _ = _run_case(
        "planted-gcc-afl-discovery", engine, image, out_root, mounts,
        ["fuzz", "--engine", "afl", "--target", "bin/gcc_driver", "--corpus", "planted/seeds", "--timeout", str(PLANTED_GCC_SECONDS)],
        expect_exit=0, timeout=PLANTED_GCC_SECONDS + 120,
    )
    g_camp = json.loads((g_out / "results/fuzzing/normalized/fuzz-campaign.json").read_bytes())
    require(not g_camp["ended_early"], "AFL++ (GCC build) ended before its time budget; " + _campaign_facts(g_out, g_camp))
    g_found = _finding_keys(g_out)
    require(set(g_found["crash"]) <= gcc_crash_keys, f"AFL++ (GCC) saved unexpected crashes: {g_found['crash']}")
    g_keys = sorted(set(g_found["crash"]))
    require(
        len(g_keys) >= PLANTED_GCC_MIN_CRASH_KEYS,
        f"AFL++ (GCC) found {len(g_keys)} of {len(gcc_crash_keys)} planted crashes in {PLANTED_GCC_SECONDS}s: {g_keys}; "
        + _campaign_facts(g_out, g_camp),
    )
    require(set(g_keys) & SANITIZER_ONLY_KEYS, f"AFL++ (GCC) found no ASan-only bug ({sorted(SANITIZER_ONLY_KEYS)}): {g_keys}")
    require(g_camp["crash_count"] == len(g_found["crash"]), "AFL++ (GCC) crash_count does not match its saved crashes")

    # G2. Every crash replays against the GCC ASan build, and none against the patched build.
    cases_dir = ws / "planted" / "gcc-crashes"
    cases_dir.mkdir(mode=0o755)
    for item in sorted((g_out / "results/fuzzing/evidence/crashes").iterdir()):
        if item.name.startswith("crash-"):
            (cases_dir / item.name).write_bytes(item.read_bytes())
    replays = {}
    for label, binary, expect_exit, field in (
        ("asan", "bin/gcc_asan", 1, "reproduced_count"),
        ("fixed", "bin/gcc_fixed", 0, "not_reproduced_count"),
    ):
        rp_out, _rep, _ = _run_case(
            f"planted-gcc-replay-{label}", engine, image, out_root, mounts,
            ["replay", "--target", binary, "--cases", "planted/gcc-crashes", "--timeout", "5"],
            expect_exit=expect_exit,
        )
        rp = json.loads((rp_out / "results/replay-runner/normalized/replay-result.json").read_bytes())
        require(
            rp["case_count"] == len(g_found["crash"]) and rp[field] == rp["case_count"],
            f"replay against the GCC {label} build: {rp['case_count']} cases, {field}={rp[field]}",
        )
        replays[label] = rp

    # G3. Every GCC-visible bug, from its own key rather than whatever the campaign found:
    # replay reproduces it, and triage names it from the output replay captured.
    keys_dir = ws / "planted" / "gcc-keys"
    keys_dir.mkdir(mode=0o755)
    for key in sorted(gcc_crash_keys):
        (keys_dir / key.decode().lower()).write_bytes(key + b"\n")
    k_out, _rep, _ = _run_case(
        "planted-gcc-replay-keys", engine, image, out_root, mounts,
        ["replay", "--target", "bin/gcc_asan", "--cases", "planted/gcc-keys", "--timeout", "5"],
        expect_exit=1,
    )
    k_rp = json.loads((k_out / "results/replay-runner/normalized/replay-result.json").read_bytes())
    require(
        k_rp["case_count"] == len(gcc_crash_keys) and k_rp["reproduced_count"] == k_rp["case_count"],
        f"replay of each GCC key: {k_rp['case_count']} cases, reproduced={k_rp['reproduced_count']}",
    )
    named: dict[str, str] = {}
    for entry in k_rp["results"]:
        label = Path(entry["input"]).name
        key = label.upper().encode()
        tri_dir = ws / "planted" / "gcc-triage" / label
        tri_dir.mkdir(mode=0o755, parents=True)
        (tri_dir / "crash.log").write_text(entry["stderr"], encoding="utf-8")
        (tri_dir / "crash.input").write_bytes(key + b"\n")
        tr_out, _rep, _ = _run_case(
            f"planted-gcc-triage-{label}", engine, image, out_root, mounts,
            [
                "triage-log", "--log", f"planted/gcc-triage/{label}/crash.log", "--binary", "bin/gcc_asan",
                "--input", f"planted/gcc-triage/{label}/crash.input", "--require-repro",
            ],
            expect_exit=0,
        )
        tri = json.loads((tr_out / "results/crash-triage/normalized/crash-triage.json").read_bytes())
        got = (tri["sanitizer"], tri["crash_type"])
        require(got == PLANTED_BUGS[key]["gcc"], f"triage named GCC {key!r} as {got}, expected {PLANTED_BUGS[key]['gcc']}")
        require(tri["reproduction"]["status"] == "reproduced", f"GCC {key!r} did not reproduce: {tri['reproduction']}")
        _require_gdb_names(tri, key, "GCC")
        named[key.decode()] = "/".join(got)
    require(sorted(named) == sorted(k.decode() for k in gcc_crash_keys), f"GCC triage covered {sorted(named)}")

    report = {
        "crash_keys": [k.decode() for k in g_keys],
        "crash_files": len(g_found["crash"]),
        "hang_keys": sorted({k.decode("latin-1") for k in g_found["hang"]}),
        "exec_count": g_camp["exec_count"],
        "triage": named,
    }
    summary["planted_bugs_gcc"] = report
    print(f"planted-bug GCC results: {json.dumps(report, sort_keys=True)}", flush=True)


# Three bugs, by the first letter of the input: "f" writes past a row and reads the same place later, "r" reads past
# one and then writes there, and "n" reads a freed row. FIXED repairs the first, and moves the second to another place.
CHANGE_SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define ALONE __attribute__((noinline))
static volatile int sink;
#ifdef FIXED
enum { SPARE = 8 };
#else
enum { SPARE = 0 };
#endif
ALONE void fill_row(volatile char *row) {
    row[8] = 1;
}
ALONE void show_row(volatile char *row) {
    sink = row[9];
}
ALONE void peek_row(volatile char *row) {
    sink = row[8];
}
ALONE void poke_row(volatile char *row) {
    row[9] = 2;
}
ALONE void read_past_end(volatile char *row) {
    sink = row[8];
}
ALONE void use_old_row(volatile char *row) {
    free((void *)row); sink = row[1];
}
int main(int argc, char **argv) {
    char line[16] = "";
    FILE *file = argc > 1 ? fopen(argv[1], "r") : NULL;
    if (!file || !fgets(line, sizeof line, file)) return 2;
#ifdef REFUSES
    return 3;
#endif
    volatile char *row = malloc(8 + (line[0] == 'f' ? SPARE : 0));
    memset((void *)row, 0, 8);
    printf("[ RUN      ] Row.%s", line);
    fflush(stdout);
    if (line[0] == 'f') { fill_row(row); show_row(row); }
    if (line[0] == 'r' && SPARE) read_past_end(row);
    if (line[0] == 'r' && !SPARE) { peek_row(row); poke_row(row); }
    if (line[0] == 'n') use_old_row(row);
    if (line[0] == 'z')
        sink = 5;
    return 0;
}
"""


def qualify_change(engine: str, image: str, ws: Path, bin_dir: Path, out_root: Path, summary: dict) -> None:
    """What a replay says after a change to the program, and what it sees after the first error of an input."""
    mounts = ["-v", f"{ws}:/workspace:ro,Z"]
    (ws / "change.c").write_text(CHANGE_SOURCE, encoding="utf-8")
    cases = ws / "change-cases"
    cases.mkdir(mode=0o755)
    for name, text in (("f1", "fills"), ("f2", "fills again"), ("n1", "names"), ("r1", "reads")):
        (cases / name).write_text(text + "\n", encoding="utf-8")
    (ws / "change-good").write_text("good\n", encoding="utf-8")
    # The same file with another body for two functions, and the diffs that go with it and with -DFIXED.
    changed = CHANGE_SOURCE.replace("row[8] = 1;", "row[0] = 1;").replace("sink = row[9];", "sink = row[1];")
    (ws / "change2.c").write_text(changed, encoding="utf-8")
    diffs = {"lines": changed, "elsewhere": CHANGE_SOURCE.replace("free((void *)row); sink", "free((void *)row);  sink"),
             "constant": CHANGE_SOURCE.replace("SPARE = 8 }", "SPARE = 8  }"), "branch": CHANGE_SOURCE.replace("sink = 5;", "sink =  5;"),
             "later": CHANGE_SOURCE.replace("row[9] = 2;", "row[9] =  2;")}
    for name, text in diffs.items():
        file = "change2.c" if name == "lines" else "change.c"
        diffs[name] = "".join(difflib.unified_diff(CHANGE_SOURCE.splitlines(True), text.splitlines(True), f"a/{file}", f"b/{file}"))
    diffs["lines"] += "--- a/notes.md\n+++ b/notes.md\n@@ -1 +1 @@\n-old\n+new\n"
    diffs["not-built"] = diffs["lines"] + "--- a/src/not_built.c\n+++ b/src/not_built.c\n@@ -4 +4 @@\n-old();\n+new();\n"
    for name, text in diffs.items():
        (ws / f"change-{name}.diff").write_text(text, encoding="utf-8")
    flags = ["-g", "-O1", "-fno-omit-frame-pointer", "-fsanitize=address", "/workspace/change.c"]
    goes_on = [*flags, "-fsanitize-recover=address"]
    for compiler in ("gcc", "clang"):
        for output, args in (("old", goes_on), ("stops", flags), ("new", [*goes_on, "-DFIXED"]), ("refuses", [*goes_on, "-DREFUSES"]),
                             ("plain", [*goes_on, "-DFIXED", "-O0"])):
            _compile_in_image(engine, image, ws, bin_dir, compiler, args, f"change_{output}_{compiler}")
        _compile_in_image(engine, image, ws, bin_dir, compiler, [*goes_on[:-2], "/workspace/change2.c", goes_on[-1]], f"change_lines_{compiler}")

    def replay(name: str, target: str, *options: str, expect_exit: int = 1) -> tuple[Path, dict, dict]:
        out, report, _ = _run_case(name, engine, image, out_root, mounts, ["replay", "--target", f"bin/{target}", "--cases", "change-cases", *options],
                                   expect_exit=expect_exit)
        path = out / "results/replay-runner/normalized/replay-result.json"
        return out, report, json.loads(path.read_bytes()) if path.is_file() else {}

    def top(report: dict) -> str:
        return report["crash_key"]["stacks"][0][0]

    for compiler in ("gcc", "clang"):
        # The errors after the first one, in order, with what each one follows from.
        old_out, _report, old = replay(f"change-{compiler}-old", f"change_old_{compiler}", "--keep-going")
        rows = {row["input"]: row for row in old["results"]}
        seen = {name: [(top(item), item["access"], (item["probably_follows"] or {}).get("why")) for item in row["reports"]] for name, row in rows.items()}
        fills = [("fill_row", "write", None), ("show_row", "read", "same_block")]
        require(seen == {"f1": fills, "f2": fills, "n1": [("use_old_row", "read", None)],
                         "r1": [("peek_row", "read", None), ("poke_row", "write", "same_block")]}, f"{compiler}: errors in order: {seen}")
        require(rows["r1"]["reports"][0]["also_writes"] and not rows["n1"]["reports"][0]["also_writes"], f"{compiler}: the write after the read is lost")
        require(old["past_first_error"]["went_on_count"] == 3, f"{compiler}: {old['past_first_error']}")
        _out, _report, stops = replay(f"change-{compiler}-stops", f"change_stops_{compiler}", "--keep-going")
        require(stops["past_first_error"]["went_on_count"] == 0 and stops["past_first_error"]["ended_at_first_count"] == 4
                and "-fsanitize-recover=address" in stops["past_first_error"]["message"], f"{compiler}: a build that ends: {stops['past_first_error']}")

        # A log of tests that ran side by side: each line has the number of its test, as `ctest -V` prints it.
        logs = [[f"{number}: {line}" for line in (rows[name]["stdout"] + rows[name]["stderr"]).splitlines()] for number, name in ((1, "f1"), (2, "r1"))]
        mixed = [line for pair in itertools.zip_longest(*logs) for line in pair if line is not None]
        (ws / f"change-{compiler}.log").write_text("\n".join(mixed) + "\n", encoding="utf-8")
        tri_out, _report, _ = _run_case(f"change-{compiler}-log", engine, image, out_root, mounts, ["triage-log", "--log", f"change-{compiler}.log"], expect_exit=0)
        events = json.loads((tri_out / "results/crash-triage/normalized/crash-triage.json").read_bytes())["events"]
        found = {top(item): (item["seen"][0]["test"], (item["probably_follows"] or {}).get("why")) for item in events}
        require(found == {"fill_row": ("1 / Row.fills", None), "show_row": ("1 / Row.fills", "same_block"),
                          "peek_row": ("2 / Row.reads", None), "poke_row": ("2 / Row.reads", "same_block")}, f"{compiler}: a log of two tests: {found}")

        # The change repairs one bug, leaves one, and moves one.
        shutil.copyfile(old_out / "results/replay-runner/normalized/replay-result.json", ws / f"change-{compiler}.json")
        given = ["--baseline", f"change-{compiler}.json", "--control", "change-good"]
        _out, report, new = replay(f"change-{compiler}-new", f"change_new_{compiler}", *given)
        bugs = {bug["name"].split(" in ")[1].split(",")[0]: (bug["number"], bug["verdict"], bug["input_count"]) for bug in new["fix_check"]["bugs"]}
        require(bugs == {"fill_row": (1, "stopped", 2), "peek_row": (2, "elsewhere", 1), "use_old_row": (3, "still", 1)}, f"{compiler}: after the change: {bugs}")
        require("Bug 1 no longer crashes with these inputs. Bug 3 still crashes. Bug 2 crashes in another place now." in report["message"], report["message"])
        require({row["input"]: row["runs"] for row in new["results"]} == {"f1": 3, "f2": 3, "n1": 1, "r1": 1}, f"{compiler}: runs of each input")

        # Whether the changed lines ran. This change touches two functions that only the first bug calls.
        first = CHANGE_SOURCE.splitlines().index("    row[8] = 1;") + 1
        both = [f"/workspace/change2.c:{first}", f"/workspace/change2.c:{first + 3}"]
        for name, others, count, missing in (("lines", "did_not_run", 2, []), ("not-built", "not_known", 3, ["src/not_built.c"])):
            _out, _report, new = replay(f"change-{compiler}-{name}", f"change_lines_{compiler}", *given, "--change", f"change-{name}.diff")
            said = {bug["name"].split(" in ")[1].split(",")[0]: (bug["verdict"], bug["changed_lines"]["answer"], [sorted(item["ran"]) for item in bug["changed_lines"]["inputs"]])
                    for bug in new["fix_check"]["bugs"]}
            require(said == {"fill_row": ("stopped", "ran", [both, both]), "peek_row": ("still", others, [[]]), "use_old_row": ("still", others, [[]])},
                    f"{compiler}: {name}: whether the changed lines ran: {said}")
            change = new["fix_check"]["change"]
            require((change["line_count"], change["files_not_in_build"], change["other_files"]) == (count, missing, ["notes.md"]), f"{compiler}: the change: {change}")
            require(any("Bugs 2 and 3 still crash, and the changed lines did not run" in text for text in new["fix_check"]["warnings"]) == (name == "lines"),
                    f"{compiler}: {new['fix_check']['warnings']}")
        # The build differs by a compiler option. A diff that does not show it is not what stopped the bug, and a constant has no code of its own.
        # The last change is on a branch that is not taken, in a function that runs. Only a build that GCC did not optimize can prove that.
        for name, build, expected in (("elsewhere", "new", "did_not_run"), ("constant", "new", "not_known"), ("branch", "new", "not_known"),
                                      ("branch", "plain", "did_not_run" if compiler == "gcc" else "not_known")):
            _out, _report, new = replay(f"change-{compiler}-{name}-{build}", f"change_{build}_{compiler}", *given, "--change", f"change-{name}.diff")
            bug = new["fix_check"]["bugs"][0]
            require((bug["verdict"], bug["changed_lines"]["answer"]) == ("stopped", expected), f"{compiler}: {name}: {bug}")
            require(any("Something else stopped it" in text for text in new["fix_check"]["warnings"]) == (expected == "did_not_run"), f"{compiler}: {new['fix_check']['warnings']}")
        # A changed line that runs only after the first error of an input: whether it ran depends on whether the program goes on.
        for options, expected in (([], "did_not_run"), (["--keep-going"], "ran")):
            _out, _report, new = replay(f"change-{compiler}-later-{expected}", f"change_old_{compiler}", *given, *options, "--change", "change-later.diff")
            bug = new["fix_check"]["bugs"][1]
            require((bug["verdict"], bug["changed_lines"]["answer"]) == ("still", expected), f"{compiler}: a change after the first error, {options}: {bug}")
        _out, report, _new = replay(f"change-{compiler}-refuses", f"change_refuses_{compiler}", *given)
        require(report["error_code"] == "CONTROL_FAILED", f"{compiler}: a program that refuses every file: {report}")
    summary["change"] = {"compilers": ["gcc", "clang"], "bugs": 3}


def qualify_protocol(engine: str, image: str, work: Path, summary: dict) -> None:
    print(f"=== Qualifying qa-protocol ({image}) ===", flush=True)
    doc = subprocess.run(
        _base_cmd(engine, image, []) + ["doctor"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=True,
    )
    doc_data = job_files.told(doc.stdout.decode())["data"]
    require(doc_data["os"].startswith("Rocky Linux 8."), "qa-protocol not Rocky Linux 8")
    require(doc_data["boofuzz_version"] == "0.4.2", f"unexpected boofuzz version {doc_data['boofuzz_version']}")
    summary["protocol_doctor"] = {
        "os": doc_data["os"],
        "python": doc_data["python"],
        "boofuzz_version": doc_data["boofuzz_version"],
        "scapy_version": doc_data["scapy_version"],
        "rpm_count": doc_data["rpm_count"],
    }

    out_root = work / "out-protocol"
    out_root.mkdir(mode=0o700)

    # 11. Real Boofuzz fault campaign + graceful unprivileged pcap check
    pf_out, _pf_rep, _ = _run_case(
        "protocol-boofuzz-fault",
        engine,
        image,
        out_root,
        [],
        ["run", "--builtin-benign", "--mode", "fault", "--max-cases", "8", "--pcap"],
        expect_exit=0,
    )
    pf_data = json.loads((pf_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(pf_data["test_case_count"] > 0, "boofuzz ran 0 test cases")
    require(pf_data["failure_count"] >= 1, "boofuzz fault mode recorded 0 failures")
    require(_protocol_findings(pf_out, pf_data), "boofuzz fault mode reported no finding")
    require(pf_data["pcap_status"] in {"unavailable_unprivileged", "captured"}, f"unexpected pcap_status {pf_data['pcap_status']}")
    summary["protocol_fault"] = {
        "boofuzz_version": pf_data["boofuzz_version"],
        "test_case_count": pf_data["test_case_count"],
        "failure_count": pf_data["failure_count"],
        "pcap_status": pf_data["pcap_status"],
    }

    # 12. Real Boofuzz clean campaign
    pc_out, _pc_rep, _ = _run_case(
        "protocol-boofuzz-clean",
        engine,
        image,
        out_root,
        [],
        ["run", "--builtin-benign", "--mode", "clean", "--max-cases", "4"],
        expect_exit=0,
    )
    pc_data = json.loads((pc_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(pc_data["test_case_count"] > 0, "clean boofuzz ran 0 test cases")
    require(pc_data["failure_count"] == 0, f"clean boofuzz expected 0 failures, got {pc_data['failure_count']}")
    require(_protocol_findings(pc_out, pc_data) == [], "clean boofuzz reported findings")

    # 13. Non-loopback host guardrail
    _nl_out, nl_rep, _ = _run_case(
        "protocol-non-loopback",
        engine,
        image,
        out_root,
        [],
        ["run", "--host", "10.0.0.1", "--port", "9001", "--builtin-benign"],
        expect_exit=1,
    )
    require(nl_rep.get("error_code") == "LOCAL_TARGET_ONLY", "expected LOCAL_TARGET_ONLY guardrail")

    # 16. Boofuzz persistent --state-dir / --resume + heartbeat JSONL
    proto_state = work / "proto-state-dir"
    proto_state.mkdir(mode=0o700)
    proto_hb = proto_state / "proto-hb.jsonl"
    pstate_mounts = ["-v", f"{proto_state}:/state:rw,Z"]
    p1_out, _p1_rep, _ = _run_case(
        "protocol-resume-run1",
        engine,
        image,
        out_root,
        pstate_mounts,
        [
            "run", "--builtin-benign", "--mode", "fault", "--max-cases", "2",
            "--state-dir", "/state", "--resume",
            "--heartbeat-file", "/state/proto-hb.jsonl", "--heartbeat-interval", "1",
        ],
        expect_exit=0,
    )
    p1_camp = json.loads((p1_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(p1_camp["resumed"] is False and p1_camp["index_start"] == 1, "expected fresh protocol run1")
    require(p1_camp["test_case_count"] == 2, f"expected 2 cases in run1, got {p1_camp['test_case_count']}")
    p2_out, _p2_rep, p2_proc = _run_case(
        "protocol-resume-run2",
        engine,
        image,
        out_root,
        pstate_mounts,
        [
            "run", "--builtin-benign", "--mode", "fault", "--max-cases", "2",
            "--state-dir", "/state", "--resume",
            "--heartbeat-file", "/state/proto-hb.jsonl", "--heartbeat-interval", "1",
        ],
        expect_exit=0,
    )
    p2_camp = json.loads((p2_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(p2_camp["resumed"] is True and p2_camp["index_start"] == 3, f"expected resumed index_start=3, got {p2_camp['index_start']}")
    require(p2_camp["test_case_count"] == 2, f"expected 2 cases in run2, got {p2_camp['test_case_count']}")
    pstate_meta = json.loads((proto_state / "protocol-state.json").read_bytes())
    require(pstate_meta["run_count"] == 2, f"expected protocol run_count=2, got {pstate_meta['run_count']}")
    phb_lines = job_files.beats(proto_hb)
    require(len(phb_lines) >= 2, f"expected >=2 protocol heartbeat lines, got {len(phb_lines)}")
    last = _last_heartbeat(p2_out)
    require(last["finished"] is True and last["test_case_count"] == 2 and last["state"] == phb_lines[-1]["state"], f"heartbeat.json {last}")
    require(f"The fuzzer is boofuzz {p2_camp['boofuzz_version']}, ".encode() in p2_proc.stderr, "the job does not say what the fuzzer is")
    # The same for a protocol.
    numbers, shown, after, beat = _dashboard("protocol-dashboard", engine, image, out_root, [
        "run", "--campaign", "/opt/spt/examples/qa/protocol/campaign_template.py",
        "--target-script", "/opt/spt/examples/qa/protocol/stateful_target.py"], stop_after=3)
    require("New problem: internal error reply, when set.String3 was changed" in shown, "the dashboard does not name the planted bug")
    require(beat["state"] == "cancelled" and re.search(r"\d FINDINGS? ", after) and "internal error reply" in after
            and "# Protocol" not in after, f"no summary: {after}")
    summary["protocol_dashboard"] = _check_shown("protocol-dashboard", numbers, beat, {
        "Test cases": "test_case_count", "Problems": "problem_count"})
    beat = _nobody_reads("protocol-nobody-reads", engine, image, out_root, [
        "run", "--campaign", "/opt/spt/examples/qa/protocol/campaign_template.py",
        "--target-script", "/opt/spt/examples/qa/protocol/stateful_target.py"])
    summary["protocol_nobody_reads"] = {"state": beat["state"], "test_case_count": beat["test_case_count"]}
    summary["protocol_resume"] = {
        "run_count": pstate_meta["run_count"],
        "run2_index_start": p2_camp["index_start"],
        "run2_resumed": p2_camp["resumed"],
        "heartbeat_events": len(phb_lines),
    }

    # 17. SIGTERM stops Boofuzz at a case boundary and the campaign still flushes.
    # A slow benign target keeps the campaign running until the signal arrives.
    slow_ws = work / "proto-slow-ws"
    slow_ws.mkdir(mode=0o700)
    (slow_ws / "slow_target.py").write_bytes(SLOW_TARGET.encode("utf-8"))
    slow_hb_dir = work / "proto-sigterm-hb"
    slow_hb_dir.mkdir(mode=0o700)
    psig_job = f"qa-protocol-sigterm-{uuid.uuid4().hex[:10]}"
    psig_out = out_root / "protocol-boofuzz-sigterm"
    psig_out.mkdir(mode=0o700)
    pcname = f"spt-psigterm-{uuid.uuid4().hex[:8]}"
    print("Checking protocol-boofuzz-sigterm", flush=True)
    psig_cmd = _base_cmd(
        engine,
        image,
        [
            "-v", f"{slow_ws}:/workspace:ro,Z",
            "-v", f"{slow_hb_dir}:/hb:rw,Z",
            "-v", f"{psig_out}:/artifacts:rw,Z",
        ],
        psig_job,
    )
    psig_cmd.insert(2, f"--name={pcname}")
    psig_cmd.extend([
        "run", "--builtin-benign", "--target-script", "slow_target.py", "--mode", "fault",
        "--max-cases", "500", "--timeout", "300",
        "--heartbeat-file", "/hb/hb.jsonl", "--heartbeat-interval", "0.5",
    ])
    pproc = subprocess.Popen(psig_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    slow_hb = slow_hb_dir / "hb.jsonl"
    deadline = time.monotonic() + 60.0
    started_cases = 0
    while time.monotonic() < deadline and pproc.poll() is None and started_cases < 1:
        if slow_hb.is_file():
            for line in slow_hb.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    started_cases = max(started_cases, int(job_files.beat(line).get("test_case_count", 0)))
        time.sleep(0.25)
    require(started_cases >= 1, "protocol SIGTERM case never observed a running test case")
    subprocess.run([engine, "kill", "--signal", "TERM", pcname], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _pout, perr = pproc.communicate(timeout=30)
    require(pproc.returncode == 0, f"protocol-boofuzz-sigterm exited {pproc.returncode}; stderr={perr.decode('utf-8', 'replace')[:400]}")
    psig_report = job_files.report(psig_out / "job-report.json")
    psig_camp = json.loads((psig_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(psig_report["cancelled"] is True and psig_camp["stop_reason"] == "cancelled", f"expected cancelled, got {psig_camp['stop_reason']}")
    require(0 < psig_camp["test_case_count"] < 500, f"expected a partial campaign, got {psig_camp['test_case_count']} cases")
    summaries = list(psig_out.rglob("campaign-summary.json"))
    require(len(summaries) == 1, "Boofuzz did not write campaign-summary.json, so it was killed rather than stopped")
    require(json.loads(summaries[0].read_bytes()).get("stopped_early") is True, "Boofuzz summary does not record the early stop")
    verify_artifacts(psig_out, psig_job)
    summary["protocol_sigterm"] = {
        "test_case_count": psig_camp["test_case_count"],
        "stop_reason": psig_camp["stop_reason"],
    }

    qualify_protocol_template(engine, image, work, out_root, summary)
    if engine == "docker":
        qualify_protocol_target(image, work, out_root, summary)
    else:
        print("Not checked with this engine: a target container that SPT runs. It needs Docker.", flush=True)


def qualify_protocol_template(engine: str, image: str, work: Path, out_root: Path, summary: dict) -> None:
    """The campaign template, run by SPT's own Session against the stateful stand-in server in the image."""
    template = f"{IMAGE_PROTOCOL_EXAMPLES}/campaign_template.py"
    stand_in = f"{IMAGE_PROTOCOL_EXAMPLES}/stateful_target.py"
    hb_dir = work / "proto-template-hb"
    hb_dir.mkdir(mode=0o700)
    hb_mount = ["-v", f"{hb_dir}:/hb:rw,Z"]
    ws = work / "proto-template-ws"
    ws.mkdir(mode=0o700)
    ws_mount = ["-v", f"{ws}:/workspace:ro,Z"]
    (ws / "dying_target.py").write_bytes(DYING_TARGET.encode("utf-8"))
    (ws / "no_hook.py").write_bytes(NO_HOOK_CAMPAIGN.encode("utf-8"))
    # The template's whole case space takes a few seconds on a fast host. A copy paced at most 50 cases
    # a second, as an operator would adapt the template, outlasts the budget and the SIGTERM check on any host.
    template_text = (ROOT / "examples/qa/protocol/campaign_template.py").read_text(encoding="utf-8")
    anchor = '"receive_data_after_fuzz": True,'
    require(anchor in template_text, "campaign_template.py no longer sets receive_data_after_fuzz")
    paced = template_text.replace(anchor, anchor + '\n    "sleep_time": 0.02,', 1)
    (ws / "paced_campaign.py").write_bytes(paced.encode("utf-8"))
    # A script whose cases outlast every stop grace: 20 seconds of sleep_time after each case.
    slow = template_text.replace(anchor, anchor + '\n    "sleep_time": 20,', 1)
    (ws / "slow_campaign.py").write_bytes(slow.encode("utf-8"))

    # 18. With no case limit, the campaign runs to its time budget, which is its planned end.
    bud_out, _bud_rep, _ = _run_case(
        "protocol-template-budget",
        engine,
        image,
        out_root,
        [*ws_mount, *hb_mount],
        [
            "run", "--campaign", "paced_campaign.py", "--target-script", stand_in, "--max-cases", "0",
            "--timeout", "12", "--db-pass-cases", "50",
            "--heartbeat-file", "/hb/budget.jsonl", "--heartbeat-interval", "1",
        ],
        expect_exit=0,
    )
    bud = json.loads((bud_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(bud["stop_reason"] == "completed" and bud["budget_reached"] is True,
            f"template budget run: stop_reason={bud['stop_reason']} budget_reached={bud.get('budget_reached')}")
    require(bud["test_case_count"] > 0 and bud["failure_count"] >= 1,
            f"template budget run: {bud['test_case_count']} cases, {bud['failure_count']} failures")
    require(bud["db_file"] == "run-boofuzz.db" and bud["exhausted"] is False,
            f"template budget run: db_file={bud['db_file']!r} exhausted={bud['exhausted']}")
    require(len(bud["failing_cases"]) == len(bud["failing_case_ids"])
            and all(":[" in item["name"] for item in bud["failing_cases"]),
            f"template budget run: failing_cases {bud['failing_cases'][:3]}")
    bud_hb = _heartbeats(hb_dir / "budget.jsonl")
    require(bud_hb and bud_hb[0]["state"] == "starting", "template budget run: no starting heartbeat")
    require(bud_hb[-1]["state"] == "completed" and bud_hb[-1].get("budget_reached") is True,
            f"template budget run: final heartbeat {bud_hb[-1] if bud_hb else None}")
    bud_bug = _planted_protocol_bug(_protocol_findings(bud_out, bud), "template budget run")
    summary["protocol_template_budget"] = {
        "test_case_count": bud["test_case_count"],
        "failure_count": bud["failure_count"],
        "finding_count": bud["finding_count"],
        "last_case_index": bud["last_case_index"],
        "duration_seconds": bud["duration_seconds"],
    }

    # 19. SIGTERM in the middle of the template campaign: SPT's session stops after the case in flight.
    tsig_job = f"qa-protocol-template-sigterm-{uuid.uuid4().hex[:10]}"
    tsig_out = out_root / "protocol-template-sigterm"
    tsig_out.mkdir(mode=0o700)
    tname = f"spt-ptsigterm-{uuid.uuid4().hex[:8]}"
    print("Checking protocol-template-sigterm", flush=True)
    tsig_cmd = _base_cmd(engine, image, [*ws_mount, *hb_mount, "-v", f"{tsig_out}:/artifacts:rw,Z"], tsig_job)
    tsig_cmd.insert(2, f"--name={tname}")
    tsig_cmd.extend([
        "run", "--campaign", "paced_campaign.py", "--target-script", stand_in, "--max-cases", "0", "--timeout", "300",
        "--heartbeat-file", "/hb/sigterm.jsonl", "--heartbeat-interval", "0.5",
    ])
    tproc = subprocess.Popen(tsig_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 60.0
    seen = 0
    while time.monotonic() < deadline and tproc.poll() is None and seen < 20:
        for beat in _heartbeats(hb_dir / "sigterm.jsonl"):
            seen = max(seen, int(beat.get("test_case_count", 0)))
        time.sleep(0.25)
    require(seen >= 20, f"template SIGTERM case saw only {seen} cases before the stop")
    subprocess.run([engine, "kill", "--signal", "TERM", tname], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _tout, terr = tproc.communicate(timeout=30)
    require(tproc.returncode == 0,
            f"protocol-template-sigterm exited {tproc.returncode}; stderr={terr.decode('utf-8', 'replace')[:400]}")
    tsig = json.loads((tsig_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(tsig["stop_reason"] == "cancelled" and tsig["budget_reached"] is False,
            f"template SIGTERM: stop_reason={tsig['stop_reason']}")
    require(tsig["test_case_count"] >= seen, f"template SIGTERM: {tsig['test_case_count']} cases, saw {seen}")
    tsum = json.loads((tsig_out / "results/protocol-fuzzing/raw/boofuzz-results/campaign-summary.json").read_bytes())
    require(tsum["stopped_early"] is True and tsum["status"] == "ok", f"template SIGTERM summary: {tsum}")
    require(_heartbeats(hb_dir / "sigterm.jsonl")[-1]["state"] == "cancelled", "template SIGTERM: no final heartbeat")
    verify_artifacts(tsig_out, tsig_job)
    summary["protocol_template_sigterm"] = {"test_case_count": tsig["test_case_count"]}

    # 20. A target that dies mid-campaign: at the budget the session still stops in time, and the record
    # says the target no longer accepted connections (there is no liveness check yet).
    die_out, die_rep, _ = _run_case(
        "protocol-template-dead-target",
        engine,
        image,
        out_root,
        [*ws_mount, *hb_mount],
        ["run", "--campaign", template, "--target-script", "dying_target.py", "--max-cases", "0", "--timeout", "10",
         "--heartbeat-file", "/hb/dead.jsonl"],
        expect_exit=0,
    )
    die = json.loads((die_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(die["stop_reason"] == "completed" and die["budget_reached"] is True and die["test_case_count"] > 0,
            f"dead-target run: {die['stop_reason']}, {die['test_case_count']} cases")
    require(die["duration_seconds"] < 10 + 8, f"dead-target run took {die['duration_seconds']}s")
    require(die["target_unreachable"] is True and 0 < die["connect_retries"] < 1000,
            f"dead-target run: target_unreachable={die['target_unreachable']} retries={die['connect_retries']}")
    # The next failed connect must end the run at the stop. A forced stop, or thousands of retries, means
    # the session kept retrying until it was interrupted.
    require(die["forced_stop"] is False, "dead-target run: the stop had to be forced while the target was down")
    require(_heartbeats(hb_dir / "dead.jsonl")[-1].get("target_unreachable") is True,
            "dead-target run: the final heartbeat does not report the unreachable target")
    require(die_rep.get("target_unreachable") is True and "target unreachable" in die_rep.get("message", ""),
            f"dead-target run: the job report does not say the target was unreachable: {die_rep.get('message')}")
    _dead_target_records(die_out, _protocol_findings(die_out, die), "target-unreachable", "dead-target run")
    summary["protocol_template_dead_target"] = {"test_case_count": die["test_case_count"],
                                                "duration_seconds": die["duration_seconds"],
                                                "connect_retries": die["connect_retries"]}

    # 21. A case that outlasts the stop grace (20 s of sleep_time) at the end of the budget: the session
    # child interrupts it and still writes its summary, so the budget end is not a kill.
    slow_out, _slow_rep, _ = _run_case(
        "protocol-slow-budget",
        engine,
        image,
        out_root,
        [*ws_mount, *hb_mount],
        ["run", "--campaign", "slow_campaign.py", "--target-script", stand_in, "--max-cases", "0", "--timeout", "8",
         "--heartbeat-file", "/hb/slow-budget.jsonl"],
        expect_exit=0,
    )
    slow_rec = json.loads((slow_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    slow_sum = json.loads((slow_out / "results/protocol-fuzzing/raw/boofuzz-results/campaign-summary.json").read_bytes())
    require(slow_rec["stop_reason"] == "completed" and slow_rec["budget_reached"] is True
            and slow_rec["forced_stop"] is True and slow_rec["test_case_count"] >= 1,
            f"slow budget run: {slow_rec}")
    require(slow_sum["stopped_early"] is True and slow_sum["status"] == "ok", f"slow budget summary: {slow_sum}")
    require(slow_rec["duration_seconds"] < 8 + 8, f"slow budget run took {slow_rec['duration_seconds']}s")
    summary["protocol_slow_budget"] = {"test_case_count": slow_rec["test_case_count"],
                                       "duration_seconds": slow_rec["duration_seconds"]}

    # 22. SIGTERM while such a case is in flight: the job still ends as cancelled with SPT's summary.
    ssig_job = f"qa-protocol-slow-sigterm-{uuid.uuid4().hex[:10]}"
    ssig_out = out_root / "protocol-slow-sigterm"
    ssig_out.mkdir(mode=0o700)
    sname = f"spt-pslowterm-{uuid.uuid4().hex[:8]}"
    print("Checking protocol-slow-sigterm", flush=True)
    ssig_cmd = _base_cmd(engine, image, [*ws_mount, *hb_mount, "-v", f"{ssig_out}:/artifacts:rw,Z"], ssig_job)
    ssig_cmd.insert(2, f"--name={sname}")
    ssig_cmd.extend([
        "run", "--campaign", "slow_campaign.py", "--target-script", stand_in, "--max-cases", "0", "--timeout", "300",
        "--heartbeat-file", "/hb/slow-sigterm.jsonl", "--heartbeat-interval", "0.5",
    ])
    sproc = subprocess.Popen(ssig_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Wait until the session child has started fuzzing, not only until the job is running.
    slow_log = ssig_out / "results/protocol-fuzzing/raw/boofuzz.log"
    deadline = time.monotonic() + 60.0
    fuzzing = False
    while time.monotonic() < deadline and sproc.poll() is None and not fuzzing:
        try:
            fuzzing = "--- fuzzing from case" in slow_log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        time.sleep(0.25)
    require(fuzzing, "slow SIGTERM: the session child never started fuzzing")
    time.sleep(2.0)  # the first case has sent its messages and is in its 20 s sleep
    stop_sent = time.monotonic()
    subprocess.run([engine, "kill", "--signal", "TERM", sname], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _sout, serr = sproc.communicate(timeout=30)
    stop_seconds = round(time.monotonic() - stop_sent, 2)
    require(sproc.returncode == 0,
            f"protocol-slow-sigterm exited {sproc.returncode}; stderr={serr.decode('utf-8', 'replace')[:400]}")
    ssig = json.loads((ssig_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    ssum_path = ssig_out / "results/protocol-fuzzing/raw/boofuzz-results/campaign-summary.json"
    require(ssum_path.is_file(), "slow SIGTERM: the session child was killed before it wrote its summary")
    ssum = json.loads(ssum_path.read_bytes())
    require(ssig["stop_reason"] == "cancelled" and ssum["stopped_early"] is True and ssum["forced_stop"] is True,
            f"slow SIGTERM: stop_reason={ssig['stop_reason']} summary={ssum}")
    require(ssig["test_case_count"] >= 1, f"slow SIGTERM: {ssig['test_case_count']} cases")
    require(_heartbeats(hb_dir / "slow-sigterm.jsonl")[-1]["state"] == "cancelled", "slow SIGTERM: no final heartbeat")
    verify_artifacts(ssig_out, ssig_job)
    summary["protocol_slow_sigterm"] = {"test_case_count": ssig["test_case_count"], "stop_seconds": stop_seconds}

    # 23. A script without define_campaign is refused, with a final heartbeat that names the error.
    _nh_out, nh_rep, _ = _run_case(
        "protocol-no-hook",
        engine,
        image,
        out_root,
        [*ws_mount, *hb_mount],
        ["run", "--campaign", "no_hook.py", "--target-script", stand_in,
         "--heartbeat-file", "/hb/nohook.jsonl"],
        expect_exit=1,
    )
    require(nh_rep.get("error_code") == "CAMPAIGN_HOOK_MISSING", f"expected CAMPAIGN_HOOK_MISSING, got {nh_rep}")
    nh_hb = _heartbeats(hb_dir / "nohook.jsonl")
    require(nh_hb and nh_hb[-1]["state"] == "error" and nh_hb[-1].get("error_code") == "CAMPAIGN_HOOK_MISSING",
            "no-hook run: final heartbeat does not name the error")

    # 24. A chain of resumed jobs past the end of the campaign: the template runs out of cases, and each
    # later --resume ends as completed with 0 cases and exhausted: true, not as an error.
    ex_state = work / "proto-exhausted-state"
    ex_state.mkdir(mode=0o700)
    ex_mounts = [*hb_mount, "-v", f"{ex_state}:/state:rw,Z"]
    ex_args = ["run", "--campaign", template, "--target-script", stand_in, "--max-cases", "0", "--timeout", "150",
               "--state-dir", "/state", "--resume", "--db-pass-cases", "50"]
    ex_out, _ex_rep, _ = _run_case("protocol-template-exhausted", engine, image, out_root, ex_mounts,
                                   [*ex_args, "--heartbeat-file", "/hb/exhausted-1.jsonl"], expect_exit=0, timeout=240)
    ex1 = json.loads((ex_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(ex1["stop_reason"] == "completed" and ex1["exhausted"] is True and ex1["budget_reached"] is False,
            f"exhausted run 1: stop_reason={ex1['stop_reason']} exhausted={ex1['exhausted']} "
            f"budget_reached={ex1['budget_reached']}")
    ex_state_1 = json.loads((ex_state / "protocol-state.json").read_bytes())
    require(ex_state_1.get("exhausted") is True, f"exhausted run 1: state {ex_state_1}")
    # The planted bug fails in several cases, some with a second changed field: one finding, the same one
    # (by fingerprint) as in the budget run, which ran another script file and fewer cases.
    ex_bug = _planted_protocol_bug(_protocol_findings(ex_out, ex1), "exhausted run 1")
    require(ex_bug["occurrences"] >= 2 and ex_bug["partial_fingerprints"] == bud_bug["partial_fingerprints"],
            f"exhausted run 1: planted-bug finding {ex_bug}, budget run {bud_bug}")
    chain = []
    for run in (2, 3):
        run_out, run_rep, _ = _run_case(f"protocol-template-exhausted-resume{run}", engine, image, out_root, ex_mounts,
                                        [*ex_args, "--heartbeat-file", f"/hb/exhausted-{run}.jsonl"], expect_exit=0)
        rec = json.loads((run_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
        require(run_rep["status"] == "success" and rec["stop_reason"] == "completed" and rec["resumed"] is True
                and rec["exhausted"] is True and rec["test_case_count"] == 0,
                f"exhausted resume {run}: {run_rep.get('message')} record={rec}")
        require(rec["last_case_index"] == ex1["last_case_index"],
                f"exhausted resume {run}: last_case_index {rec['last_case_index']} != {ex1['last_case_index']}")
        final = _heartbeats(hb_dir / f"exhausted-{run}.jsonl")[-1]
        require(final["state"] == "completed" and final.get("exhausted") is True,
                f"exhausted resume {run}: final heartbeat {final}")
        chain.append(rec["test_case_count"])
    summary["protocol_template_exhausted"] = {"test_case_count": ex1["test_case_count"],
                                              "last_case_index": ex1["last_case_index"],
                                              "duration_seconds": ex1["duration_seconds"],
                                              "resume_case_counts": chain}

    # 25. The first job of a chain sees the planted bug with one changed field, the second only with two:
    # both report it as the same finding.
    pair_state = work / "proto-pair-state"
    pair_state.mkdir(mode=0o700)
    pair_mounts = ["-v", f"{pair_state}:/state:rw,Z"]
    pair_bugs = []
    for run, max_cases in ((1, "2000"), (2, "0")):
        run_out, _run_rep, _ = _run_case(
            f"protocol-template-chain{run}", engine, image, out_root, pair_mounts,
            ["run", "--campaign", template, "--target-script", stand_in, "--max-cases", max_cases, "--timeout", "150",
             "--state-dir", "/state", "--resume", "--db-pass-cases", "50"], expect_exit=0, timeout=240)
        rec = json.loads((run_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
        require(rec["resumed"] is (run == 2), f"chain run {run}: resumed={rec['resumed']}")
        pair_bugs.append(_planted_protocol_bug(_protocol_findings(run_out, rec), f"chain run {run}"))
    one, two = pair_bugs
    require(one["cases_with_other_fields"] == 0 and two["cases_with_other_fields"] == two["occurrences"],
            f"chain: the second job did not see the bug with several changed fields only: {one} {two}")
    require(one["partial_fingerprints"] == two["partial_fingerprints"],
            f"chain: the planted bug changed its fingerprint: {one} {two}")
    summary["protocol_template_chain"] = {"occurrences": [bug["occurrences"] for bug in pair_bugs]}
    qualify_protocol_records(engine, image, work, out_root, ws_mount, stand_in, summary)
    qualify_protocol_record_overhead(engine, image, out_root, ws, ws_mount, stand_in, template_text, summary)


def qualify_protocol_records(engine: str, image: str, work: Path, out_root: Path, ws_mount: list[str], stand_in: str,
                             summary: dict) -> None:
    """Kill a campaign, damage the end of its records, and resume it."""
    state = work / "proto-kill-state"
    state.mkdir(mode=0o700)
    mounts = [*ws_mount, "-v", f"{state}:/state:rw,Z"]
    base_args = ["run", "--campaign", "paced_campaign.py", "--target-script", stand_in, "--timeout", "60",
                 "--state-dir", "/state", "--resume"]
    state_file = state / "protocol-state.json"

    # 26. SIGKILL to the whole container once the state names a failure.
    name, left = _kill_protocol_job(engine, image, out_root, "protocol-kill", mounts, [*base_args, "--max-cases", "0"],
                                    state_file, lambda job: job["failure_count"] >= 1)
    failures = left["job"]["failure_count"]

    # 27. The last record is cut short. The resume reports what the killed job found, and goes on after it.
    newest = max((state / "segments").glob("seg-*/part-*.spr"))
    os.truncate(newest, newest.stat().st_size - 5)
    res_out, res_rep, _ = _run_case("protocol-kill-resume", engine, image, out_root, mounts,
                                    [*base_args, "--max-cases", "100"], expect_exit=0)
    res = json.loads((res_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    findings = _protocol_findings(res_out, res)
    require(len(res["carried_over"]) == 1, f"kill resume: carried_over {res['carried_over']}")
    carried = res["carried_over"][0]
    require(carried["job_id"] == name and carried["reason"] == "killed" and carried["torn_bytes"] > 0
            and carried["failure_count"] >= failures, f"kill resume: {carried}, {failures} failures seen before the kill")
    require(res["resumed"] is True and res["index_start"] >= left["last_case_index"] and res["test_case_count"] == 100,
            f"kill resume: index_start {res['index_start']}, the last checkpoint {left['last_case_index']}")
    require("earlier job(s)" in res_rep["message"], f"kill resume: message {res_rep['message']!r}")
    theirs = [f for f in findings if f.get("carried_from") == {"job_id": name, "reason": "killed"}]
    bug = _planted_protocol_bug(theirs, "kill resume")
    require(bug["id"].endswith("-from-killed-job"), f"kill resume: finding ID {bug['id']}")

    # 28. The bytes of the failing case are in this job's own artifacts, from a clean start on.
    _planted_bug_records(res_out, bug, "kill resume")
    require(b"ERR INTERNAL" not in (res_out / "logs/protocol-fuzzing.log").read_bytes(),
            "kill resume: the job log quotes what the target sent")
    after = json.loads(state_file.read_bytes())
    require(after["last_stop_reason"] == "completed" and after["unreported"] == [] and after["run_count"] == 1,
            f"kill resume: state {after['last_stop_reason']} {after['unreported']} {after['run_count']}")

    # 29. Another campaign's state is refused. A state from before the traffic records is taken over.
    _bad_out, bad_rep, _ = _run_case("protocol-other-identity", engine, image, out_root, mounts,
                                     [*base_args, "--max-cases", "5", "--mode", "clean"], expect_exit=1)
    require(bad_rep.get("error_code") == "RESUME_MISMATCH" and "mode was 'fault' and is now 'clean'" in bad_rep["message"],
            f"other identity: {bad_rep.get('error_code')} {bad_rep['message']!r}")
    require(json.loads(state_file.read_bytes()) == after, "other identity: the refused job changed the state")
    old_state = work / "proto-old-state"
    old_state.mkdir(mode=0o700)
    kept = ("schema_version", "protocol", "mode", "script_sha256", "last_case_index", "run_count", "last_job_id",
            "last_stop_reason", "exhausted", "known_failures", "known_failures_dropped", "updated_at")
    (old_state / "protocol-state.json").write_text(json.dumps({key: after[key] for key in kept}), encoding="utf-8")
    old_out, _old_rep, _ = _run_case("protocol-old-state", engine, image, out_root,
                                     [*ws_mount, "-v", f"{old_state}:/state:rw,Z"],
                                     [*base_args, "--max-cases", "5"], expect_exit=0)
    old = json.loads((old_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    require(old["state_upgraded"] is True and old["index_start"] == after["last_case_index"] + 1,
            f"old state: upgraded={old['state_upgraded']} index_start={old['index_start']}")

    # 30. A job that is killed after its target stopped accepting: the next one, whose target is well, reports it.
    dead_state = work / "proto-dead-state"
    dead_state.mkdir(mode=0o700)
    dead_mounts = [*ws_mount, "-v", f"{dead_state}:/state:rw,Z"]
    dead_args = ["run", "--campaign", "paced_campaign.py", "--timeout", "60", "--state-dir", "/state", "--resume"]
    dead_name, _left = _kill_protocol_job(
        engine, image, out_root, "protocol-dead-kill", dead_mounts,
        [*dead_args, "--target-script", "dying_target.py", "--max-cases", "0"], dead_state / "protocol-state.json",
        lambda job: job["target_lost"] is not None)
    well_out, _well_rep, _ = _run_case("protocol-dead-resume", engine, image, out_root, dead_mounts,
                                       [*dead_args, "--target-script", stand_in, "--max-cases", "5"], expect_exit=0)
    well = json.loads((well_out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
    gone = _dead_target_records(well_out, _protocol_findings(well_out, well), "target-unreachable-from-killed-job",
                                "dead-target resume")
    require(gone["carried_from"] == {"job_id": dead_name, "reason": "killed"} and well["target_unreachable"] is False
            and [item["target_unreachable"] for item in well["carried_over"]] == [True],
            f"dead-target resume: {gone['carried_from']}, {well['carried_over']}")
    require(well["index_start"] == gone["last_case"]["index"] + 1,
            f"dead-target resume: starts at {well['index_start']} after case {gone['last_case']['index']}")
    summary["protocol_records"] = {"carried_failures": carried["failure_count"], "torn_bytes": carried["torn_bytes"],
                                   "resumed_at": res["index_start"], "state_lock": res["state_lock"],
                                   "dead_target_case": gone["last_case"]["index"]}


def qualify_protocol_record_overhead(engine: str, image: str, out_root: Path, ws: Path, ws_mount: list[str], stand_in: str,
                                     template_text: str, summary: dict) -> None:
    """31. What recording costs on the stand-in target. Reported, not a condition: a shared host is too noisy.

    Timed in the session, around the cases alone: the start of the container and the reports would drown it.
    """
    check = "    session.register_post_test_case_callback(check_reply)\n"
    require(check in template_text, "campaign_template.py no longer registers check_reply")
    # Without the check no case fails, so boofuzz neither pauses nor skips.
    (ws / "fast_campaign.py").write_bytes(template_text.replace(check, "", 1).encode("utf-8"))
    seconds: dict[str, list[float]] = {"on": [], "off": []}
    cases = written = 0
    for run in range(1, 4):
        for record in ("on", "off") if run % 2 else ("off", "on"):
            out, _rep, _ = _run_case(
                f"protocol-record-{record}{run}", engine, image, out_root, ws_mount,
                ["run", "--campaign", "fast_campaign.py", "--target-script", stand_in, "--max-cases", "6000",
                 "--timeout", "150", "--db-pass-cases", "50", "--record", record], expect_exit=0, timeout=240)
            rec = json.loads((out / "results/protocol-fuzzing/normalized/protocol-campaign.json").read_bytes())
            require(rec["test_case_count"] == 6000 and rec["failure_count"] == 0
                    and (rec["recording"]["records"] > 6000) is (record == "on"),
                    f"record {record}: {rec['test_case_count']} cases, {rec['recording']}")
            cases = rec["test_case_count"]
            written = max(written, rec["recording"]["bytes"])
            seconds[record].append(rec["fuzzing_seconds"])
    on, off = (statistics.median(seconds[record]) for record in ("on", "off"))
    summary["protocol_record_overhead"] = {
        "cases": cases, "seconds_on": seconds["on"], "seconds_off": seconds["off"],
        "cases_per_second_on": round(cases / on, 1), "cases_per_second_off": round(cases / off, 1),
        "microseconds_per_case": round((on - off) / cases * 1e6, 1), "bytes_per_case": round(written / cases, 1),
    }


TARGET_LABEL = "spt.qa-target.job"


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=True).stdout.strip()


class _TargetJobs:
    """Jobs with a target container, started with the host command as a person would start them."""

    def __init__(self, image: str, work: Path, out_root: Path) -> None:
        self.image, self.out_root, self.ws = image, out_root, work / "proto-target-ws"
        self.ids: list[str] = []
        # The engine itself says what it makes. It keeps only its last events, so this has to run all the time.
        self._said = work / "proto-target-events"
        with self._said.open("wb") as said:
            self.events = subprocess.Popen(
                ["docker", "events", "--filter", "type=container", "--filter", "type=volume", "--filter", "event=create", "--filter",
                 "event=mount", "--format", "{{json .}}"], stdin=subprocess.DEVNULL, stdout=said)
        self.ws.mkdir(mode=0o700)
        (self.ws / "target.py").write_bytes(CONTAINER_TARGET.encode("utf-8"))
        # The key of the TLS targets is made for this run and deleted with it.
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=target", "-keyout", str(self.ws / "key.pem"),
                        "-out", str(self.ws / "cert.pem")], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)

    def line(self, *options: str) -> list[str]:
        return ["docker", "run", "-d", "--restart", "always", "-p", "9000:9000", "-v", f"{self.ws}:/ws:ro", "-v", "/scratch",
                "-u", f"{os.getuid()}:{os.getgid()}", *options, "--entrypoint", "/opt/spt/venv/bin/python", self.image, "-u", "/ws/target.py"]

    def campaign(self, name: str, messages: list[list[str]], pause: float = 0, recv_timeout: float = 2,
                 checks: list[dict] | None = None) -> str:
        """A campaign that sends the named lines, one for each case."""
        (self.ws / f"{name}.py").write_bytes(f"""from boofuzz import s_get, s_group, s_initialize, s_static
SESSION_OPTIONS = {{"receive_data_after_fuzz": True, "sleep_time": {pause}}}
CONNECTION_OPTIONS = {{"send_timeout": 2.0, "recv_timeout": {recv_timeout}}}
STATE_CHECKS = {checks or []!r}


def define_campaign(session, ctx):
    for number, lines in enumerate({messages!r}, 1):
        s_initialize(f"m{{number}}")
        s_group("line", values=["", *lines])  # boofuzz does not send the first value as a case
        s_static("\\r\\n")
        session.connect(s_get(f"m{{number}}"))
""".encode())
        return f"{name}.py"

    def start(self, name: str, campaign: str, *options: str, line: list[str] | None = None) -> tuple[subprocess.Popen, Path]:
        return self._start(name, ["run", "--workspace", str(self.ws), "--campaign", campaign, "--port", "9000", "--max-cases", "0",
                                  "--timeout", "60", *options], line)

    def replay(self, name: str, source: tuple[subprocess.Popen, Path], *options: str, line: list[str] | None = None) -> tuple[subprocess.Popen, Path]:
        """Replay the findings of a job that has ended."""
        return self._start(name, ["replay", "--from-job", str(source[1]), "--settle-seconds", "2", *options], line)

    def _start(self, name: str, command: list[str], line: list[str] | None) -> tuple[subprocess.Popen, Path]:
        print(f"Checking {name}", flush=True)
        out, job_id = self.out_root / name, f"qa-{name}-{uuid.uuid4().hex[:10]}"  # the host command makes the directory
        self.ids.append(job_id)
        words = [sys.executable, str(ROOT / "commands/qa_protocol_target.py"), *command, "--fuzzer-image", self.image, "--artifacts-dir", str(out),
                 "--", *(line or self.line())]
        proc = subprocess.Popen(words, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=self.ws,
                                env={**os.environ, "JOB_ID": job_id})
        return proc, out

    def end(self, started: tuple[subprocess.Popen, Path], expect_exit: int = 0) -> tuple[dict, dict, list[dict]]:
        """(job report, target_container, findings) of a job, after the checks that hold for each."""
        proc, out = started
        said = proc.communicate(timeout=240)[0].decode("utf-8", "replace")
        require(proc.returncode == expect_exit, f"{out.name} exited {proc.returncode}, expected {expect_exit}: {said[-600:]}" + _job_evidence(out))
        report = job_files.report(out / "job-report.json")
        verify_artifacts(out, report["job_id"])
        require(_last_heartbeat(out)["finished"] is True, f"{out.name}: heartbeat.json does not end")
        # A run with findings, and only that, ends with the command that replays them.
        found = proc.args[2] == "run" and report["status"] == "success" and report["campaign"]["finding_count"] > 0
        require((f"--from-job {out} " in said) == found, f"{out.name}: replay command, with findings {found}: {said[-800:]}")
        require(not out.with_name(out.name + ".target").exists(), f"{out.name}: the private directory is left")
        record = out / "results/protocol-fuzzing/normalized/protocol-campaign.json"
        if record.is_file():
            findings = _protocol_findings(out, json.loads(record.read_bytes()))
        else:
            findings = json.loads((out / "results/protocol-fuzzing/tool-result.json").read_bytes())["findings"]
        return report, report["target_container"], findings

    def nothing_left(self, *kept: str) -> int:
        """Nothing that the engine made for these jobs is still there. Returns how many containers it made."""
        events = [json.loads(line) for line in self._said.read_text(encoding="utf-8").splitlines()]
        actors = {kind: [item["Actor"] for item in events if (item["Type"], item["Action"]) == kind]
                  for kind in (("container", "create"), ("volume", "mount"))}
        made = {item["ID"]: item["Attributes"]["name"] for item in actors["container", "create"]
                if item["Attributes"].get(TARGET_LABEL) in self.ids}
        volumes = {item["ID"] for item in actors["volume", "mount"] if item["Attributes"]["container"] in made} - set(kept)
        left = [name for ident, name in made.items() if ident in _docker("ps", "-aq", "--no-trunc").split()]
        left += sorted(volumes & set(_docker("volume", "ls", "-q").split()))
        left += [name for name in _docker("network", "ls", "--format", "{{.Name}}").split() if name.startswith("spt-qa-")]
        require(bool(made) and bool(volumes) and left == [], f"left of {len(made)} containers and {len(volumes)} volumes: {left}")
        return len(made)


def _crash_records(out: Path, findings: list[dict], start: str = "clean") -> int:
    """Each crash in the records: the message that caused it is the last one of a segment that is there from its start."""
    folder = out / "results/protocol-fuzzing/raw/segments"
    for finding in findings:
        evidence, index = finding["evidence"], finding["first_case"]["index"]
        segment = [item for path in sorted((folder / f"seg-{evidence['segment']:06d}").glob("part-*.spr")) for item in _read_spr(path)]
        sent = [(item["case"], item["body"]) for item in segment if item["kind"] == SPR_SEND]
        first, last = evidence["records"]
        require(evidence["clean_start"] == start and evidence["sequence"] == "complete" and evidence["sequence_from"] == 1
                and [item["seq"] for item in segment] == list(range(1, len(segment) + 1)), f"{out.name}: not whole: {evidence}")
        require(finding["rule_id"] == "target-died-sigabrt" and finding["attribution"]["basis"] == "in_flight"
                and sent[-1] == (index, b"ABORT\r\n") and [body for _, body in sent].count(b"ABORT\r\n") == 1
                and SPR_TARGET_END in {item["kind"] for item in segment[first - 1:last]},
                f"{out.name}: {finding['id']} is not the crash: {finding['attribution']}, {sent[-3:]}")
        copy = [item["body"] for item in _read_spr(folder / "cases.spr") if item["kind"] == SPR_SEND and item["case"] == index]
        require(copy == [b"ABORT\r\n"], f"{out.name}: cases.spr does not have case {index}")
    return len(findings)


def qualify_protocol_target(image: str, work: Path, out_root: Path, summary: dict) -> None:
    """The target in a container of its own, which the host command starts and replaces."""
    jobs = _TargetJobs(image, work, out_root)
    own = uuid.uuid4().hex[:10]
    # What another job on this engine could have. None of it may change.
    others = [_docker("run", "-d", "--name", f"qa-other-{own}", "-v", f"qa-other-{own}:/data", "--entrypoint", "sleep", image, "infinity")]
    _docker("network", "create", f"qa-other-{own}")
    (work / "proto-target-data").mkdir(mode=0o700)
    try:
        before = _docker("inspect", "--format", "{{.Id}} {{.State.StartedAt}} {{.State.Running}}", *others)
        _target_checks(jobs, work, own, summary)
        with concurrent.futures.ThreadPoolExecutor(2) as both:
            summary["protocol_target"]["transports"] = list(both.map(lambda net: _transport_checks(jobs, net), ("udp", "tls")))
        require(_docker("inspect", "--format", "{{.Id}} {{.State.StartedAt}} {{.State.Running}}", *others) == before, "another container changed")
        require(f"qa-other-{own}" in _docker("volume", "ls", "-q").split()
                and f"qa-other-{own}" in _docker("network", "ls", "--format", "{{.Name}}").split(), "a volume or network of another job is gone")
        summary["protocol_target"]["containers"] = jobs.nothing_left(f"qa-named-{own}")
    finally:
        jobs.events.terminate()
        jobs.events.wait()
        subprocess.run(["docker", "rm", "-f", "-v", *others, f"qa-copy-{own}"], capture_output=True, timeout=120, check=False)
        subprocess.run(["docker", "image", "rm", f"qa-copy-{own}"], capture_output=True, timeout=120, check=False)
        subprocess.run(["docker", "volume", "rm", f"qa-other-{own}", f"qa-named-{own}"], capture_output=True, timeout=120, check=False)
        subprocess.run(["docker", "network", "rm", f"qa-other-{own}"], capture_output=True, timeout=120, check=False)


def _transport_checks(jobs: _TargetJobs, net: str) -> dict:
    """36. The same over UDP and inside TLS: ends, hangs, values that are given up, and replays against new targets."""
    def line(mode: str = "") -> list[str]:
        # No core dumps, as in 32.
        return jobs.line("-e", f"NET={net}", "-e", f"MODE={mode}", "--ulimit", "core=1")

    def start(name: str, campaign: str, *options: str, target: list[str] | None = None) -> tuple[subprocess.Popen, Path]:
        return jobs.start(f"protocol-{net}-{name}", campaign, "--transport", net, *options, line=target or line())

    hang = jobs.campaign("hang", [["PING"] + ["HANG"] * 30], recv_timeout=0.3)
    other = "tcp" if net == "udp" else "udp"
    running = {
        "crash": start("crash", jobs.campaign("crash-three", [["PING", "ABORT", "PONG"]] * 3)),
        "again": start("again", jobs.campaign("again", [["PING", "ABORT", "PING"], ["ARM", "PING", "FIRE", "PING"]])),
        "hang": start("hang", hang, "--target-silence-seconds", "3"),
        "verbs": start("verbs", "verbs.py", "--target-silence-seconds", "3"),
        # A target that speaks something else is refused, and the message says what may be meant.
        "wrong": start("wrong", hang, "--target-ready-seconds", "3", target=jobs.line("-e", f"NET={other}")),
    }
    flag = {"name": "stored-flag", "setup": [b"SET flag ready\r\n"], "ask": [b"GET flag\r\n"], "expect": b"ready"}
    states = {"spoil": ("target-state-changed-stored-flag", 11, 15)}
    running["spoil"] = start("spoil", jobs.campaign("spoil-soon", [["PING"] * 10 + ["SPOIL"] + ["PING"] * 9], checks=[{**flag, "every": 5}]))
    if net == "udp":
        # It reads on and says nothing any more. Only a known-good request tells that from a server that drops wrong messages.
        states["stall"] = ("target-state-silent-stored-flag", 2, 2)
        running["stall"] = start("stall", jobs.campaign("stall", [["PING", "STALL", "PING"]], recv_timeout=0.3, checks=[{**flag, "every": 1}]))
        # Healthy, but silent for longer than a hang needs: over UDP that is no failure. Nor is a target that never answers.
        running["mute"] = start("mute", jobs.campaign("mute", [["PING"] + ["MUTE"] * 20], recv_timeout=0.3), "--target-silence-seconds", "3")
        running["silent"] = start("silent", jobs.campaign("silent", [["PING"] * 21], recv_timeout=0.3), "--target-silence-seconds", "3", target=line("mute"))
    else:
        # Each of up to four hangs costs about 20 seconds here, because every handshake has to run out of time.
        running["single"] = start("single", "verbs.py", "--target-silence-seconds", "3", "--timeout", "150", target=line("single"))
    ended = {name: jobs.end(started, 1 if name == "wrong" else 0) for name, started in running.items()}

    def rules(name: str) -> list[tuple[str, str]]:
        return sorted((finding["rule_id"], finding["attribution"]["basis"]) for finding in ended[name][2])

    report, target, findings = ended["crash"]
    require(report["campaign"]["transport"] == net and report["campaign"]["test_case_count"] == 9 and target["starts"] == 4 and len(findings) == 3
            and _crash_records(running["crash"][1], findings) == 3, f"{net} crash: {findings}, {target}")
    report, target, findings = ended["hang"]
    require(rules("hang") == [("target-not-answering", "silent")] and target["resets"].get("not_answering", 0) >= 2
            and findings[0]["attribution"].get("unread_after", False) == (net == "udp"), f"{net} hang: {findings}, {target}")
    # A server that can no longer finish a handshake gets fewer connections until it is replaced, so it can take a hang more to be sure.
    for name, most in (("verbs", 2),) if net == "udp" else (("verbs", 2), ("single", 4)):
        report, target, findings = ended[name]
        (given,), (finding,), hangs = report["campaign"]["given_up"], findings, target["starts"] - 1
        require((given["field"], given["value"]) == ("cmd.verb", 1) and 2 <= given["hangs"] <= hangs <= most and report["campaign"]["exhausted"]
                and finding["rule_id"] == "target-not-answering" and finding["occurrences"] == hangs, f"{net} {name}: {given}, {finding}, {target}")
    report, target, _ = ended["wrong"]
    require(report["error_code"] == "TARGET_START_FAILED" and "--transport" in report["message"] and target["starts"] == 1, f"{net} wrong: {report['message']}")
    for name, (rule, first, last) in states.items():
        _report, target, findings = ended[name]
        require([(item["rule_id"], item["attribution"]["first_case"], item["attribution"]["last_case"]) for item in findings] == [(rule, first, last)]
                and target["resets"] == {"state_changed": 1}, f"{net} {name}: {findings}, {target}")
    for name in ("mute", "silent") if net == "udp" else ():
        report, target, findings = ended[name]
        require(findings == [] and target["starts"] == 1 and report["campaign"]["failure_count"] == 0, f"{net} {name}: {findings}, {target}")

    require(len(ended["again"][2]) == 2, f"{net} again: not two findings")
    one = ["--attempts", "1"]
    # Of the last ones, some have no such bug any more, and some do by themselves what the finding says.
    replays = {
        "again": ("again", "", [], [("target-died-sigabrt", "reproduced", "case", 3), ("target-died-sigabrt", "reproduced", "sequence", 3)]),
        "fixed": ("again", "fixed", one, [("target-died-sigabrt", "not_reproduced", "", 0)] * 2),
        "dies": ("again", "dies", one, [("target-died-sigabrt", "not_replayable", "", 1)] * 2),
        "spoil": ("spoil", "", one, [("target-state-changed-stored-flag", "reproduced", "case", 1)]),
        "hang": ("hang", "", one, [("target-not-answering", "reproduced", "case", 1)]),
        "lazy": ("hang", "lazy", one, [("target-not-answering", "not_reproduced", "", 0)]),
        # UDP: this one hangs too, and needs no answer to show it.
        "mute": ("hang", "mute", one, [("target-not-answering", "reproduced", "case", 1) if net == "udp" else ("target-not-answering", "not_replayable", "", 1)]),
    }
    if net == "udp":
        replays["stall"] = ("stall", "", one, [("target-state-silent-stored-flag", "reproduced", "case", 1)])
        replays["never"] = ("hang", "never", one, [("target-not-answering", "not_replayable", "", 1)])
    else:
        replays["single"] = ("single", "single", one, [("target-not-answering", "reproduced", "case", 1)])
    started = {name: jobs.replay(f"protocol-{net}-replay-{name}", running[source], *options, line=line(mode)) for name, (source, mode, options, _) in replays.items()}
    for name, job in started.items():
        _report, target, findings = jobs.end(job)
        result = json.loads((job[1] / "results/protocol-fuzzing/normalized/protocol-replay.json").read_bytes())
        verdicts = [(item["rule_id"], item["verdict"], item["needs"], item["reproduced"]) for item in result["results"]]
        require(verdicts == replays[name][3] and result["transport"] == net and target["starts"] == result["attempt_count"] + result["control_count"],
                f"{net} replay {name}: {result}, {target}")
    return {"transport": net, "jobs": len(running), "replays": len(replays)}
def _state_checks(jobs: _TargetJobs) -> None:
    """Damage that no answer to a case shows, found by state checks, and what must not be taken for it."""
    flag = {"name": "stored-flag", "setup": [b"SET flag ready\r\n"], "ask": [b"GET flag\r\n"], "expect": b"ready"}
    spoil = jobs.campaign("spoil", [["PING"] * 20 + ["SPOIL"] + ["PING"] * 30], checks=[{**flag, "every": 10}])
    own = jobs.campaign("own", [["SET flag other", "PING"]], checks=[flag])
    text = (jobs.ws / own).read_text(encoding="utf-8")
    (jobs.ws / own).write_text(text.replace('values=["", *lines]', "values=lines"), encoding="utf-8")
    running = {
        "spoil": jobs.start("protocol-target-state-spoil", spoil),
        "jam": jobs.start("protocol-target-state-jam", jobs.campaign("jam", [["PING", "JAM", "PING"]], checks=[{**flag, "every": 1}])),
        # The same campaign, against a target without the bug.
        "sound": jobs.start("protocol-target-state-sound", spoil, line=jobs.line("-e", "MODE=fixed")),
        # This one loses its state after some seconds, with or without cases.
        "ages": jobs.start("protocol-target-state-ages", jobs.campaign("ages", [["PING"] * 60], pause=0.1, checks=[flag]), line=jobs.line("-e", "MODE=ages")),
        # The campaign's own message, with nothing in it fuzzed, changes what the check asks for.
        "own": jobs.start("protocol-target-state-own", own),
    }
    ended = {name: jobs.end(started, 1 if name == "own" else 0) for name, started in running.items()}
    for name, rule, first, last in (("spoil", "target-state-changed-stored-flag", 21, 30), ("jam", "target-state-silent-stored-flag", 2, 2)):
        report, target, findings = ended[name]
        require([(item["rule_id"], item["confidence"], item["attribution"]["basis"], item["attribution"]["first_case"], item["attribution"]["last_case"])
                 for item in findings] == [(rule, "medium", "since_check", first, last)] and target["resets"] == {"state_changed": 1}
                and target["ends"] == {} and report["campaign"]["exhausted"] and report["campaign"]["state_checks"]["checks"]["stored-flag"]["found"] == 1,
                f"state {name}: {findings}, {target}, {report['campaign'].get('state_checks')}")
    for name in ("sound", "ages"):
        report, target, findings = ended[name]
        facts = report["campaign"]["state_checks"]["checks"]["stored-flag"]
        require(findings == [] and facts["asked"] >= 1 and facts["found"] == 0 and bool(facts["given_up"]) == (name == "ages"),
                f"state {name}: {findings}, {facts}, {target}")
    require(ended["own"][0]["error_code"] == "STATE_CHECK_UNUSABLE" and "own message" in ended["own"][0]["message"], f"state own: {ended['own'][0]}")
    replays = {
        "spoil": (jobs.replay("protocol-target-replay-spoil", running["spoil"]), ("reproduced", "case", 3)),
        "jam": (jobs.replay("protocol-target-replay-jam", running["jam"], "--attempts", "1"), ("reproduced", "case", 1)),
        "fixed": (jobs.replay("protocol-target-replay-unspoilt", running["spoil"], "--attempts", "1", line=jobs.line("-e", "MODE=fixed")),
                  ("not_reproduced", "", 0)),
    }
    for name, (started, expected) in replays.items():
        jobs.end(started)
        (item,) = json.loads((started[1] / "results/protocol-fuzzing/normalized/protocol-replay.json").read_bytes())["results"]
        by = item.get("damaged_by") or {}
        require((item["verdict"], item["needs"], item["reproduced"]) == expected and by.get("index") == {"spoil": 21, "jam": 2}.get(name), f"replay {name}: {item}")


def _memory_checks(jobs: _TargetJobs) -> None:
    """One message that makes the target take a lot of memory, and growth that is no finding."""
    # Without a pause, a busy machine runs ten cases between two readings of the memory, and SPT then names all ten.
    reserve = jobs.campaign("reserve", [["PING"] * 20 + ["RESERVE"] + ["PING"] * 20, ["PONG"] * 5], pause=0.02)
    fill = jobs.campaign("fill", [["PING"] * 20 + ["FILL"] + ["PING"] * 20 + ["FILL", "PING"]], pause=0.02)
    running = {
        "reserve": jobs.start("protocol-target-memory-reserve", reserve),
        "fill": jobs.start("protocol-target-memory-fill", fill),
        "off": jobs.start("protocol-target-memory-off", reserve, "--target-memory-mb", "0"),
        "raised": jobs.start("protocol-target-memory-raised", reserve, "--target-memory-mb", "4000"),
        # Every message needs a lot of memory, also one with nothing in it fuzzed.
        "hungry": jobs.start("protocol-target-memory-hungry", reserve, line=jobs.line("-e", "MODE=hungry")),
        # The memory grows after some seconds, with or without cases.
        "swells": jobs.start("protocol-target-memory-swells", jobs.campaign("swells", [["PING"] * 60], pause=0.1), line=jobs.line("-e", "MODE=swells")),
        # 480 MiB in all, but little with each message.
        "leak": jobs.start("protocol-target-memory-leak", jobs.campaign("leak", [["LEAK"] * 60], pause=0.1)),
    }
    ended = {name: jobs.end(started) for name, started in running.items()}
    for name, cases, used, reserved in (("reserve", [21], 0, 3000), ("fill", [21, 42], 400, 400)):
        report, target, findings = ended[name]
        found = [(item, item["attribution"]) for item in findings]
        # Cases that ran within the same few milliseconds can be named too.
        # For a new thread glibc maps 128 MiB for a moment and keeps half of it. When the surplus goes away between the same
        # two readings, the memory asked for looks 64 MiB smaller, because only the highest total is known.
        least = reserved - 66
        require(sum(item["occurrences"] for item in findings) == len(cases)
                and all((item["rule_id"], item["severity"], item["cwe"], end["basis"], end["untouched"])
                        == ("target-huge-allocation", "high", ["CWE-789"], "by_memory", "kept")
                        and end["first_case"] <= cases[0] <= end["last_case"] <= end["first_case"] + 5
                        and used - 100 <= end["used_mb"] < used + 50 and least <= end["reserved_mb"] < reserved + 200 for item, end in found)
                and target["resets"] == {"memory_jump": len(cases)} and target["ends"] == {} and report["campaign"]["exhausted"]
                and report["campaign"]["target_memory"]["jumps"] == len(cases) and target["memory"]["starts_unread"] == 0
                and target["memory"]["most_reserved_mb"] >= least, f"memory {name}: {findings}, {target}, {report['campaign'].get('target_memory')}")
    # SPT sends the campaign's own messages in between. boofuzz must go on with the right one.
    segments = running["reserve"][1] / "results/protocol-fuzzing/raw/segments"
    bodies = {item["case"]: item["body"] for path in sorted(segments.glob("seg-*/part-*.spr")) for item in _read_spr(path)
              if item["kind"] == SPR_SEND and item["case"]}
    require([bodies.get(number) for number in range(1, 47)] == [b"PING\r\n"] * 20 + [b"RESERVE\r\n"] + [b"PING\r\n"] * 20 + [b"PONG\r\n"] * 5,
            f"memory reserve: not the cases of the campaign: {bodies}")
    for name, quiet in (("off", None), ("raised", {}), ("hungry", {"like_normal": 1}), ("swells", {"by_itself": 1}), ("leak", {})):
        report, target, findings = ended[name]
        facts = report["campaign"].get("target_memory")
        require(findings == [] and (facts is None) == (quiet is None) and (facts is None or all(
            (facts[key] >= 1) == (key in quiet) for key in ("jumps", "by_itself", "like_normal"))), f"memory {name}: {findings}, {facts}, {target}")
    replays = {
        "reserve": (jobs.replay("protocol-target-replay-reserve", running["reserve"]), ("reproduced", "case", 3), 21),
        "fill": (jobs.replay("protocol-target-replay-fill", running["fill"], "--attempts", "1"), ("reproduced", "case", 1), 21),
        "gone": (jobs.replay("protocol-target-replay-raised", running["reserve"], "--attempts", "1", "--target-memory-mb", "0"), ("not_replayable", "", 0), None),
    }
    for name, (started, expected, case) in replays.items():
        jobs.end(started)
        for item in json.loads((started[1] / "results/protocol-fuzzing/normalized/protocol-replay.json").read_bytes())["results"]:
            require((item["verdict"], item["needs"], item["reproduced"]) == expected and (item.get("damaged_by") or {}).get("index") == case,
                    f"replay {name}: {item}")


def _target_checks(jobs: _TargetJobs, work: Path, own: str, summary: dict) -> None:
    # For step 35, which takes longest: a target whose worker process dies after more than a minute.
    worker = jobs.start("protocol-target-worker", jobs.campaign("worker", [["PING"] * 150 + ["WORKER"] + ["PING"] * 150], pause=0.5),
                        "--timeout", "240", line=jobs.line("-e", "MODE=worker"))

    # 32. The target crashes 30 times. The campaign goes on each time, and the records have the cause. With docker run,
    # then with Compose, whose service also has a named volume and is never started on its own. No core dumps, as below,
    # and time for a busy host: 30 new targets once took more than a minute.
    crash = jobs.campaign("crash", [["PING", "ABORT", "PONG"]] * 30)
    service = {"image": jobs.image, "entrypoint": ["/opt/spt/venv/bin/python", "-u", "/ws/target.py"], "restart": "always", "ulimits": {"core": 1},
               "user": f"{os.getuid()}:{os.getgid()}", "ports": ["9000:9000"], "depends_on": ["db"],
               "volumes": [f"{jobs.ws}:/ws:ro", "/scratch", "named:/named"]}
    (jobs.ws / "compose.yaml").write_text(json.dumps({
        "services": {"app": service, "db": {"image": jobs.image}}, "volumes": {"named": {"name": f"qa-named-{own}"}}}), encoding="utf-8")
    seen: dict[str, dict] = {}
    for name, line, start in (("run", jobs.line("--ulimit", "core=1"), "clean"), ("compose", ["docker", "compose", "-f", "compose.yaml", "up", "-d", "app"], "unknown")):
        started = jobs.start(f"protocol-target-{name}", crash, "--timeout", "200", line=line)
        report, target, findings = jobs.end(started)
        campaign = report["campaign"]
        require(campaign["test_case_count"] == 90 and campaign["exhausted"] and campaign["failure_count"] == len(findings) == 30
                and target["ends"] == {"target-died-sigabrt": 30} and target["starts"] == campaign["recording"]["segments"] == 31
                and target["resets"] == {"target_died": 30} and target["stop"] == "confirmed" and not campaign["target_unreachable"],
                f"{name}: {campaign['test_case_count']} cases, {len(findings)} findings, {target}")
        kept, not_started = ([], []) if start == "clean" else (["volume at /named"], ["db"])
        require(target["start_state"] == start and _crash_records(started[1], findings, start) == 30 and target["kept_data"] == kept
                and target["services_not_started"] == not_started, f"{name}: {target}")
        seen[name] = {"reset_seconds_mean_of_30": round(target["reset_seconds_total"] / 30, 3), "reset_seconds_max": target["reset_seconds_max"]}

    # 33. At the same time: a slow start, a bad start, ends that no message explains, and how a target can stop.
    ping = jobs.campaign("ping", [["PING"] * 40], pause=0.1)
    running = {
        "slow": jobs.start("protocol-target-slow", ping, "--target-reset-seconds", "1", line=jobs.line("-e", "MODE=slow")),
        "bad": jobs.start("protocol-target-bad", ping, line=jobs.line("-e", "MODE=bad")),
        # No core dump: while a host program reads one, the port still answers and the next case looks like the cause.
        # The limit is 1 because the kernel ignores 0 when a program takes the dump.
        "ends": jobs.start("protocol-target-ends", jobs.campaign("ends", [["PING", "LATE", "PING", "EXIT", "PING"]], pause=1),
                           line=jobs.line("--ulimit", "core=1")),
        "deaf": jobs.start("protocol-target-deaf", ping, "--target-stop-seconds", "1", line=jobs.line("-e", "MODE=deaf")),
        "clumsy": jobs.start("protocol-target-clumsy", ping, line=jobs.line("-e", "MODE=clumsy")),
        "data": jobs.start("protocol-target-data", ping, "--target-reset-seconds", "1", line=jobs.line("-v", f"{work}/proto-target-data:/data")),
        # A target that hangs, and a healthy one that never answers some messages: the same from outside.
        # The next values hang the new target before its first answer.
        "hang": jobs.start("protocol-target-hang", jobs.campaign("hang", [["PING"] + ["HANG"] * 30], recv_timeout=0.3),
                           "--target-silence-seconds", "3"),
        "mute": jobs.start("protocol-target-mute", jobs.campaign("mute", [["PING"] + ["MUTE"] * 20], recv_timeout=0.3),
                           "--target-silence-seconds", "0"),
        "paths": jobs.start("protocol-target-paths", ping, line=jobs.line("--security-opt", "systempaths=unconfined")),
        "proc": jobs.start("protocol-target-proc", ping, line=jobs.line("-v", "/proc:/host:ro")),
    }
    ended = {name: jobs.end(started, 1 if name in ("bad", "proc") else 0) for name, started in running.items()}

    def rules(name: str) -> list[tuple[str, str]]:
        return sorted((finding["rule_id"], finding.get("attribution", {}).get("basis", "")) for finding in ended[name][2])

    report, target, _ = ended["slow"]
    require(target["resets"].get("schedule", 0) >= 1 and target["ends"] == {} and report["campaign"]["test_case_count"] == 40
            and rules("slow") == [], f"slow start: {target}, {rules('slow')}")
    report, target, _ = ended["bad"]
    kept = running["bad"][1] / "results/protocol-fuzzing/raw/target/log-000001.txt"
    require(report["error_code"] == "TARGET_START_FAILED" and "exit code 1" in report["message"] and target["starts"] == 1
            and "bad configuration" in kept.read_text(encoding="utf-8"), f"bad start: {report['message']}")
    require(rules("ends") == [("target-died-sigabrt", "later"), ("target-exited", "in_flight")] and ended["ends"][1]["starts"] == 3
            and ended["ends"][0]["campaign"]["test_case_count"] == 5 and all("fields" not in f or not f["fields"] for f in ended["ends"][2]
                                                                             if f["attribution"]["basis"] == "later"), f"ends: {ended['ends'][2]}")
    require(rules("deaf") == [] and ended["deaf"][1]["ends"] == {}, f"a target that ignores SIGTERM: {rules('deaf')}")
    require(rules("clumsy") == [("target-died-sigabrt", "later")], f"a target that crashes at its stop: {rules('clumsy')}")
    _, target, _ = ended["data"]
    starts = (work / "proto-target-data/starts").read_text(encoding="utf-8").count("start")
    require(target["start_state"] == "unknown" and target["kept_data"] == ["bind at /data"] and starts == target["starts"] >= 2,
            f"kept data: {target}, {starts} starts in the file")
    count = ended["hang"][1]["resets"].get("not_answering", 0)
    logs = [path.read_text(encoding="utf-8") for path in (running["hang"][1] / "results/protocol-fuzzing/raw/target").glob("log-*.txt")]
    require(rules("hang") == [("target-not-answering", "silent")] and count >= 2 and logs == ["listening\n"] * (count + 1),
            f"hang: {rules('hang')}, {ended['hang'][1]}, {logs}")
    index = json.loads((running["hang"][1] / "results/protocol-fuzzing/raw/segments/index.json").read_bytes())
    segments = [(segment["id"], segment["start"]["state"], segment["start"]["reason"]) for segment in index["segments"]]
    require(segments == [(number, "clean", "container_started_by_spt") for number in range(1, ended["hang"][1]["starts"] + 1)]
            and len(segments) == count + 1, f"hang: {ended['hang'][1]['starts']} starts, segments {segments}")
    require(rules("mute") == [] and ended["mute"][1]["starts"] == 1, f"the silence rule is off: {rules('mute')}")
    require(ended["paths"][1]["start_state"] == "unknown" and ended["paths"][1]["kept_data"] == ["/proc/sys"], f"systempaths: {ended['paths'][1]}")
    report, target, _ = ended["proc"]
    require(report["error_code"] == "TARGET_REFUSED" and "/host" in report["message"] and target["starts"] == 0, f"/proc: {report['message']}")

    # Damage that the target survives, and an assertion that ends it after 10 MB of output, are read from its log.
    signals = {
        "lock": jobs.start("protocol-target-lock", jobs.campaign("lock", [["PING", "LOCK", "PING"]])),
        # Replayed below: a message that crashes the target alone, and one that needs an earlier message.
        "again": jobs.start("protocol-target-again", jobs.campaign("again", [["PING", "ABORT", "PING"], ["ARM", "PING", "FIRE", "PING"]])),
        "assert": jobs.start("protocol-target-assert", jobs.campaign("assert", [["PING", "NOISE", "ASSERT", "PING"]])),
        # The file is read every few seconds: the first line has to be read before the file is rotated.
        "file": jobs.start("protocol-target-file", jobs.campaign("file", [["PING", "LOCK"] + ["PING"] * 40 + ["ROTATE", "LOCK", "PING"]], pause=0.5),
                           "--target-log-file", "/tmp/srv.log", line=jobs.line("-e", "MODE=file")),
    }
    # A verb that hangs the target with each argument: after two hangs the campaign goes on without it.
    (jobs.ws / "verbs.py").write_text("""from boofuzz import s_get, s_group, s_initialize, s_static
SESSION_OPTIONS = {"receive_data_after_fuzz": True}
CONNECTION_OPTIONS = {"send_timeout": 2.0, "recv_timeout": 0.3}


def define_campaign(session, ctx):
    s_initialize("cmd")
    s_group("verb", values=["PING", "PONG", "HANG", "PUNG"])
    s_static(" ")
    s_group("arg", values=[f"a{number}" for number in range(40)])
    s_static("\\r\\n")
    session.connect(s_get("cmd"))
""", encoding="utf-8")
    verbs = jobs.start("protocol-target-verbs", "verbs.py", "--target-silence-seconds", "3")
    again = signals.pop("again")
    for name, started in signals.items():
        report, target, findings = jobs.end(started)
        facts, (finding,) = target["signals"], findings
        found = finding if name != "assert" else {**finding, "target_log": finding["target_log_at_end"][0]}
        marked = (started[1] / "results/protocol-fuzzing" / found["target_log"]["file"]).read_text(encoding="utf-8").splitlines()
        line = marked[found["target_log"]["line"] - 1]
        first, last = finding["attribution"]["first_case"], finding["attribution"]["last_case"]
        if name == "assert":
            require((finding["rule_id"], finding["attribution"]["basis"], first) == ("target-died-sigabrt", "in_flight", 3)
                    and line == "srv: serve: Assertion `length < 99' failed." and facts["lines"] == {"assertion-failed": {"at_end": 1}}
                    and facts["sources"]["output"]["bytes"] > 10_000_000 and target["starts"] == 2, f"assert: {finding}, {facts}")
        else:
            count = 1 if name == "lock" else 2
            require((finding["rule_id"], finding["attribution"]["basis"]) == ("target-log-lock-error", "by_time") and first <= 2 <= last
                    and line == "srv: pthread_mutex_lock: Resource deadlock avoided" and facts["lines"] == {"lock-error": {"counted": count}}
                    and report["campaign"]["failure_count"] == 0 and target["starts"] == 1, f"{name}: {finding}, {facts}")
        require(all(source["unread"] == "" and source["gaps"] == (kind == "file") for kind, source in facts["sources"].items())
                and set(facts["sources"]) == ({"output", "file"} if name == "file" else {"output"})
                and facts["threads"]["unread"] == "" and facts["threads"]["highest"] >= 2, f"{name}: {facts}")

    report, target, findings = jobs.end(verbs)
    campaign, (finding,) = report["campaign"], findings
    (given,) = campaign["given_up"]
    require(finding["rule_id"] == "target-not-answering" and finding["occurrences"] == 2 and target["starts"] == 3 and campaign["exhausted"]
            and (given["field"], given["hangs"]) == ("cmd.verb", 2) and 0 < given["cases_skipped"] == campaign["cases_skipped"] < 40
            and campaign["test_case_count"] + campaign["cases_skipped"] == campaign["last_case_index"]
            and "SPT gave up value" in finding["message"], f"verbs: {campaign['given_up']}, {findings}, {target}")

    # Replays, each attempt against a target of its own. The last two targets have no such bugs any more.
    require(len(jobs.end(again)[2]) == 2, "again: not two findings")
    replays = {
        "again": (jobs.replay("protocol-target-replay-again", again), [("target-died-sigabrt", "reproduced", "case", 3), ("target-died-sigabrt", "reproduced", "sequence", 3)]),
        "late": (jobs.replay("protocol-target-replay-late", running["ends"], line=jobs.line("--ulimit", "core=1")),
                 [("target-died-sigabrt", "reproduced", "case", 3), ("target-exited", "reproduced", "case", 3)]),
        "lock": (jobs.replay("protocol-target-replay-lock", signals["lock"]), [("target-log-lock-error", "reproduced", "case", 3)]),
        "hang": (jobs.replay("protocol-target-replay-hang", running["hang"], "--attempts", "1"), [("target-not-answering", "reproduced", "case", 1)]),
        "fixed": (jobs.replay("protocol-target-replay-fixed", again, line=jobs.line("-e", "MODE=fixed")),
                  [("target-died-sigabrt", "not_reproduced", "", 0)] * 2),
        # Targets that do by themselves what the finding says, or whose log cannot be read.
        "mute": (jobs.replay("protocol-target-replay-mute", running["hang"], "--attempts", "1", line=jobs.line("-e", "MODE=mute")),
                 [("target-not-answering", "not_replayable", "", 1)]),
        "lazy": (jobs.replay("protocol-target-replay-lazy", running["hang"], "--attempts", "1", line=jobs.line("-e", "MODE=lazy")),
                 [("target-not-answering", "not_reproduced", "", 0)]),
        "dies": (jobs.replay("protocol-target-replay-dies", again, "--attempts", "1", line=jobs.line("-e", "MODE=dies", "--ulimit", "core=1")),
                 [("target-died-sigabrt", "not_replayable", "", 1)] * 2),
        "nolog": (jobs.replay("protocol-target-replay-nolog", signals["lock"], "--attempts", "1", line=jobs.line("--log-driver", "none")),
                  [("target-log-lock-error", "not_replayable", "", 0)]),
    }
    for name, (started, expected) in replays.items():
        report, target, findings = jobs.end(started)
        result = json.loads((started[1] / "results/protocol-fuzzing/normalized/protocol-replay.json").read_bytes())
        verdicts = [(item["rule_id"], item["verdict"], item["needs"], item["reproduced"]) for item in result["results"]]
        require(verdicts == expected and target["starts"] == result["attempt_count"] + result["control_count"] and target["stop"] == "confirmed"
                and result["same_image"] and result["same_options"] == (name in ("again", "late", "lock", "hang"))
                and len(findings) == sum(item[1] == "reproduced" for item in expected), f"replay {name}: {result}, {target}")

    _state_checks(jobs)
    _memory_checks(jobs)

    # 34. SIGKILL to the fuzzer's container, then to the host command, while another job goes on. The next job starts at
    # once. It reports what the first had found, lets the second's fuzzer write its report, and removes what the second
    # left, but nothing of the live one, and not a copy that a person made of the second's target.
    state = work / "proto-target-state"
    state.mkdir(mode=0o700)
    resume = ["--state-dir", str(state), "--resume"]
    long = jobs.campaign("long", [["PING", "ABORT"], ["PING"] * 2000], pause=0.05)
    live = jobs.start("protocol-target-live", jobs.campaign("live", [["PING"] * 2000], pause=0.05))

    def wait_for(job: str, cases: int, role: str = "fuzzer") -> str:
        """The ID of the job's container with this role, once its session ran that many cases."""
        progress = jobs.out_root / job / "results/protocol-fuzzing/raw/boofuzz-results/progress.json"
        deadline = time.monotonic() + 60
        while not progress.is_file() or json.loads(progress.read_bytes())["test_case_count"] < cases:
            require(time.monotonic() < deadline, f"{job}: no {cases} cases")
            time.sleep(0.05)
        job_id = next(item for item in jobs.ids if item.startswith(f"qa-{job}-"))
        return _docker("ps", "-q", "--filter", f"label={TARGET_LABEL}={job_id}", "--filter", f"label=spt.qa-target.role={role}")

    first = jobs.start("protocol-target-fuzzer-killed", long, *resume)
    _docker("kill", wait_for("protocol-target-fuzzer-killed", 30))
    report, target, _ = jobs.end(first, 1)
    require(report["error_code"] == "FUZZER_DIED" and target["ends"] == {"target-died-sigabrt": 1}, f"killed fuzzer: {report['message']}")
    second = jobs.start("protocol-target-command-killed", long)
    _docker("commit", wait_for("protocol-target-command-killed", 30, "target"), f"qa-copy-{own}")  # which copies the labels
    _docker("run", "-d", "--name", f"qa-copy-{own}", "--entrypoint", "sleep", f"qa-copy-{own}", "infinity")
    second[0].kill()
    second[0].communicate(timeout=30)
    report, _, findings = jobs.end(jobs.start("protocol-target-resumed", long, *resume, "--max-cases", "50"))
    theirs = [f for f in findings if f.get("carried_from", {}).get("reason") == "killed"]
    require(len(findings) == 1 and _crash_records(jobs.out_root / "protocol-target-resumed", theirs) == 1, f"resume after a killed fuzzer: {findings}")
    left = _docker("ps", "-a", "--filter", f"label={TARGET_LABEL}={jobs.ids[-2]}", "--format", "{{.Names}} {{.State}}")
    require(left == f"qa-copy-{own} running", f"left of the killed command: {left}")
    _docker("rm", "-f", "-v", f"qa-copy-{own}")
    report = job_files.report(second[1] / "job-report.json")
    findings = json.loads((second[1] / "results/protocol-fuzzing/tool-result.json").read_bytes())["findings"]
    require(report["target_container"]["stop"] == "not_confirmed" and [f["rule_id"] for f in findings] == ["target-died-sigabrt"],
            f"killed command: {report['message']}, {findings}")
    require(live[0].poll() is None and wait_for("protocol-target-live", 1) != "", "the live job was disturbed")
    # Its session ends by the stop, as with docker stop.
    live[0].terminate()
    report, target, findings = jobs.end(live)
    require(report["campaign"]["cancelled"] and target["starts"] == 1 and target["ends"] == {} and findings == [], f"live job: {target}")

    # 35. The target went on without its worker, and only the number of its processes says so.
    report, target, findings = jobs.end(worker)
    require([finding["rule_id"] for finding in findings] == ["target-threads-gone"] and report["campaign"]["failure_count"] == 0
            and findings[0]["target_threads"]["steady"] == findings[0]["target_threads"]["lowest"] + 1 and target["starts"] == 1,
            f"worker: {findings}, {target}")

    # 36. The options that SPT knows are Docker's. A name that only this Docker has is refused, so it is only listed.
    sys.path.insert(0, str(ROOT / "commands"))
    import qa_protocol_target_line as target_line  # noqa: PLC0415

    options = re.findall(r"^\s+(?:-(\w), |    )--([a-z0-9-]+)( [a-z]\S*)?", _docker("run", "--help"), re.M)
    known = target_line.NO_VALUE | target_line.WITH_VALUE
    wrong = [name for short, name, value in options if name in known and (bool(value) != (name in target_line.WITH_VALUE)
                                                                         or (short and target_line.SHORT.get(short) != name))]
    require(len(options) > 90 and wrong == [], f"docker run --help: {len(options)} options, taken wrongly: {wrong}")
    summary["protocol_target"] = {**seen, "engine": target["engine"], "options_unknown_to_spt": sorted({name for _, name, _ in options} - known)}


def _make_writable_and_retry(_func, path, _exc_info) -> None:
    """rmtree error handler: make the entry and its parent writable, then remove it (any failing call)."""
    try:
        os.chmod(os.path.dirname(path) or ".", 0o700)
        if os.path.isdir(path) and not os.path.islink(path):
            os.chmod(path, 0o700)
    except OSError:
        pass
    # One retry: if it fails again, the real error (naming the path) is raised.
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.unlink(path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Qualify Rocky Linux 8 qa-native and qa-protocol images offline.")
    parser.add_argument("--engine", choices=["docker", "podman"], default="docker")
    parser.add_argument("--native-image", default=None)
    parser.add_argument("--protocol-image", default=None)
    parser.add_argument("--summary-out", type=Path, default=None)
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="An empty or new directory for the qualification's workspaces and job outputs, kept afterwards. "
        "By default a temporary directory is used, removed after a pass and kept after a failure.",
    )
    args = parser.parse_args()
    if not args.native_image and not args.protocol_image:
        parser.error("provide --native-image and/or --protocol-image")

    if args.work_dir is not None:
        args.work_dir.mkdir(parents=True, exist_ok=True)
        if any(args.work_dir.iterdir()):
            parser.error(f"--work-dir {args.work_dir} is not empty")
        work = args.work_dir.resolve()
    else:
        work = Path(tempfile.mkdtemp(prefix="spt-qa-qualify-"))
    os.chmod(work, 0o755)
    summary: dict = {"engine": args.engine}
    try:
        if args.native_image:
            qualify_native(args.engine, args.native_image, work, summary)
        if args.protocol_image:
            qualify_protocol(args.engine, args.protocol_image, work, summary)
    except BaseException:
        # Every job's artifacts and logs are under work: keep them, so a failure can be diagnosed.
        print(f"QA qualification evidence kept in {work}", file=sys.stderr, flush=True)
        raise
    if args.work_dir is None:
        shutil.rmtree(work, onerror=_make_writable_and_retry)
    if args.summary_out:
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("ALL QA QUALIFICATION CHECKS PASSED", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
