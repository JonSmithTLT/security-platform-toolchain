"""Offline tests for commands/qa_protocol_target.py, the host command that runs a campaign's target container.

A small program stands in for the Docker CLI. It keeps its containers as files, and it runs a short script of the test
as the fuzzer's container, which speaks to the host command with SPT's own client.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import signal
import stat
import subprocess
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

import qa_protocol_handshake as handshake  # noqa: E402
import qa_protocol_target as qpt  # noqa: E402
import qa_protocol_target_line as target_line  # noqa: E402
import qa_tools  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX files, locks and signals")

FUZZER, APP, APP_ID = "spt/qa-protocol:1", "example/app:1", "sha256:" + "a" * 64
VOLUME = "f" * 64

DOCKER = r'''
import csv, json, os, re, secrets, shutil, signal, subprocess, sys, time
from pathlib import Path
COMMANDS, HOME = sys.argv[1], Path(sys.argv[2])
sys.path.insert(0, COMMANDS)
import qa_protocol_target_line as line
args, C, V = sys.argv[3:], HOME / "containers", HOME / "volumes"
plan = json.loads((HOME / "plan.json").read_text())

def fail(text, code=1):
    print(text, file=sys.stderr)
    sys.exit(code)

def merged(a, b):
    return {**a, **{k: merged(a.get(k) or {}, v) if isinstance(v, dict) else v for k, v in b.items()}}

def containers():
    for path in C.iterdir():
        try:
            yield path, json.loads((path / "facts.json").read_text())
        except FileNotFoundError:
            pass  # another call has just removed it

def discard(ident):
    os.rename(C / ident, HOME / f"gone-{ident}")
    shutil.rmtree(HOME / f"gone-{ident}")

def facts(name):
    for path, found in containers():
        if name in (path.name, found["Name"][1:]):
            state = {"Running": (path / "started").exists(), "ExitCode": 0, "OOMKilled": False, "FinishedAt": "", "Error": ""}
            if (path / "exit").exists():
                state.update(json.loads((path / "exit").read_text()), Running=False)
            state["OOMKilled"] = state["OOMKilled"] or plan.get("child_oom", False)
            return {**found, "State": state}
    return None

def ended(name, code, **more):
    path = C / facts(name)["Id"]
    if not (path / "exit").exists():
        (path / "new").write_text(json.dumps({"ExitCode": code, **more}))
        os.rename(path / "new", path / "exit")

def make(options, image, command):
    made, labels, mounts, binds = {"Name": "x"}, {}, [], []
    for name, value in options:
        if name == "label":
            labels.__setitem__(*value.split("=", 1))
        elif name == "volume":
            parts = value.split(":")
            binds += [value] if len(parts) > 1 else []
            parts = parts if len(parts) > 1 else [secrets.token_hex(32), *parts]
            mounts.append({"Type": "bind", "Source": parts[0], "Destination": parts[1], "RW": parts[-1] != "ro"})
            if not parts[0].startswith("/"):
                mounts[-1].update(Type="volume", Name=parts[0], Source="/volumes/" + parts[0])
                (V / parts[0]).touch()
        elif name == "mount":
            fields = {part.partition("=")[0]: part.partition("=")[2] for part in next(csv.reader([value]))}
            mounts.append({"Type": "bind", "Source": fields["source"], "Destination": fields["target"], "RW": "readonly" not in fields})
        else:
            made[name] = value
    ident = secrets.token_hex(32)
    found = {"Id": ident, "Name": "/" + made.get("name", ident), "Image": image, "Command": command, "Mounts": mounts,
             "Config": {"Labels": labels, "Env": [v for n, v in options if n == "env"], "Healthcheck": {"Test": ["NONE"]}},
             "HostConfig": {"NetworkMode": made.get("network", ""), "PidMode": "", "UsernsMode": "", "IpcMode": "private",
                            "RestartPolicy": {"Name": made.get("restart", "no")}, "AutoRemove": False, "Init": "init" in made,
                            "Privileged": False, "VolumesFrom": None, "CapAdd": None, "Devices": None, "Binds": binds,
                            "ReadonlyPaths": ["/proc/sys"]}}
    if labels.get("spt.qa-target.role") == "target":
        found = merged(found, plan.get("target", {}))
    (HOME / ident).mkdir()
    (HOME / ident / "facts.json").write_text(json.dumps(found))
    os.rename(HOME / ident, C / ident)
    return ident

def create(words):
    options = []
    while words and words[0].startswith("-"):
        name, equals, value = words.pop(0).lstrip("-").partition("=")
        options.append((name, value if equals else "true" if name in line.NO_VALUE else words.pop(0)))
    made = make(options, words[0], words[1:])
    if any(value == "spt.qa-target.role=target" for _name, value in options):
        time.sleep(plan.get("slow_create", 0))
    print(made)

if args[0] == "_play":
    path = C / args[1]
    private = next(m["Source"] for m in facts(args[1])["Mounts"] if m["Destination"] == "/target/runner")
    out = next(m["Source"] for m in facts(args[1])["Mounts"] if m["Destination"] == "/artifacts")
    proc = subprocess.Popen([sys.executable, str(HOME / "play.py"), str(Path(private).parent), out, str(HOME)],
                            stdout=(HOME / "play.log").open("ab"), stderr=subprocess.STDOUT)
    (path / "pid").write_text(str(proc.pid))
    code = proc.wait()
    ended(args[1], code if code >= 0 else 128 - code, OOMKilled=(HOME / "fuzzer-oom").exists())
    sys.exit(0)

with (HOME / "calls.jsonl").open("a") as calls:
    calls.write(json.dumps(args) + "\n")
key = " ".join(args[:2])
if (HOME / "away.json").exists() and args[0] != "wait":  # {"first": the command that is the first to fail, "calls": how many do}
    away = json.loads((HOME / "away.json").read_text())
    if away["first"] in ("", args[0]):
        if away["calls"] == 1:
            (HOME / "away.json").unlink()
        else:
            (HOME / "away.json").write_text(json.dumps({"first": "", "calls": away["calls"] - 1}))
        if args[1:2] == ["inspect"]:
            print("[]")
        fail("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?")
for name, (code, text) in plan.get("fail", {}).items():
    if key.startswith(name):
        fail(text, code)
if args[0] == "context":
    print(plan["address"])
elif args[0] in ("version", "info"):
    print(json.dumps(plan[args[0]]))
elif key == "image inspect":
    ident = plan["images"].get(args[-1])
    print(ident) if ident else fail("No such image")
elif key == "container inspect" and "--format" in args:
    print(plan.get("pid", 0))
elif key == "container inspect":
    found = [facts(name) for name in args[2:]]
    print(json.dumps([item for item in found if item]))
    sys.exit(0 if all(found) else 1)
elif key == "volume inspect":
    print(json.dumps([{"Name": args[2], "Options": plan.get("volumes", {}).get(args[2])}]))
elif key == "volume ls":
    print("\n".join(path.name for path in V.iterdir()))
elif key == "volume rm":
    for name in args[2:]:
        fail("volume is in use") if "volumes" in plan.get("stuck", []) else (V / name).unlink()
elif args[0] == "ps":
    key, equals, value = args[-1].removeprefix("label=").partition("=")
    labels = {path.name: found["Config"]["Labels"] for path, found in containers()}
    print("\n".join(name for name, has in labels.items() if "--filter" not in args or (key in has and (not equals or has[key] == value))))
elif args[0] == "create":
    create(args[1:])
elif args[0] == "start":
    found = facts(args[1])
    role = found["Config"]["Labels"]["spt.qa-target.role"]
    if role == "target" and plan.get("start_error"):
        ended(args[1], 127, Error=plan["start_error"])
        fail(plan["start_error"])
    (C / found["Id"] / "started").touch()
    if role == "fuzzer":
        subprocess.Popen([sys.executable, __file__, COMMANDS, str(HOME), "_play", found["Id"]], start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
elif args[0] == "wait":
    broken = HOME / "break-waits"
    while facts(args[1]) and not (C / args[1] / "exit").exists():
        if broken.exists():
            sys.exit(1)
        time.sleep(0.01)
    time.sleep(plan.get("wait_lag", 0))
elif args[0] == "logs" and "-f" in args:
    # A line is [time, text]; without a time it is written at once. The stream ends with the container.
    since = args[args.index("--since") + 1] if "--since" in args else ""
    for text in plan.get("output", "output\n").splitlines():
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{time.time_ns() % 10**9:09d}Z"
        sys.stdout.write(f"{stamp} {text}\n" if not since else "")
    sys.stdout.flush()
    while facts(args[-1]) and not (C / args[-1] / "exit").exists():
        time.sleep(0.01)
elif args[0] == "cp":
    fail("Could not find the file in container")
elif args[0] == "logs":
    if "--follow" in args and plan.get("no_follow"):
        fail("the connection is gone")
    while plan.get("said_late") and not (HOME / "say").exists():
        time.sleep(0.01)
    sys.stderr.write(plan.get("said", ""))
    sys.stderr.flush()
    sys.stdout.write(plan.get("output", "output\n"))
elif args[0] == "stop" and (C / args[-1] / "pid").exists():
    os.kill(int((C / args[-1] / "pid").read_text()), signal.SIGTERM)
    while not (C / args[-1] / "exit").exists():
        time.sleep(0.01)
elif args[0] == "stop":
    ended(args[-1], plan.get("stop_exit", 143), OOMKilled=plan.get("stop_oom", False))
elif args[0] == "kill" and facts(args[-1])["Config"]["Labels"].get("spt.qa-target.role") == "target":
    ended(args[-1], 137)
elif args[0] == "kill":
    pid = C / args[-1] / "pid"
    while not pid.exists():
        time.sleep(0.01)
    os.kill(int(pid.read_text()), signal.SIGTERM if "TERM" in args else signal.SIGKILL)
elif args[0] == "rm":
    found = facts(args[-1])
    if found and found["Config"]["Labels"].get("spt.qa-target.role") not in plan.get("stuck", []):
        for mount in found["Mounts"] if "-v" in args and "volumes" not in plan.get("stuck", []) else []:
            if mount["Type"] == "volume" and not any(bind.startswith(mount["Name"] + ":") for bind in found["HostConfig"]["Binds"]):
                (V / mount["Name"]).unlink()
        discard(found["Id"])
elif args[0] == "compose":
    rest = args[1:]
    if "config" in rest:
        print(json.dumps(plan["compose"]))
    else:
        file = json.loads(Path(rest[rest.index("--file") + 1]).read_text())
        (name, spec), = file["services"].items()
        if "up" in rest:
            (HOME / "compose-used.json").write_text(json.dumps(file))
            make([*(("label", f"{k}={v}".replace("$$", "$")) for k, v in spec["labels"].items()), ("network", spec["network_mode"]),
                  ("name", spec["container_name"]), *([("init", "")] if spec["init"] else []), ("restart", spec["restart"])], spec["image"], [])
        elif "ps" in rest:
            print(facts(spec["container_name"])["Id"])
        else:
            discard(facts(spec["container_name"])["Id"])
else:
    fail(f"fake docker: {args}")
'''

PLAY = '''
import json, os, signal, sys, time
from pathlib import Path
sys.path.insert(0, {commands!r})
import job_answers, qa_protocol_handshake as handshake, qa_protocol_watch as watch, qa_tools
PRIVATE, OUT, HOME = map(Path, sys.argv[1:])
client = watch.TargetClient(PRIVATE)

def ask(want, why="schedule"):
    return client._ask(want, why, 20, lambda: False)

def target():
    for path in (HOME / "containers").iterdir():
        labels = json.loads((path / "facts.json").read_text())["Config"]["Labels"]
        if (labels.get("spt.qa-target.job"), labels.get("spt.qa-target.role")) == ("unit-job", ROLE):
            return path

ROLE = "target"

def die(code, oom=False):
    path = target()
    (path / "new").write_text(json.dumps({{"ExitCode": code, "OOMKilled": oom}}))
    os.rename(path / "new", path / "exit")

def until(state):
    deadline = time.monotonic() + 20
    while client.state()["state"] != state:
        assert time.monotonic() < deadline, client.state()
        time.sleep(0.005)
    return client.state()

def lose_the_engine(first="", calls=0):
    (HOME / "new").write_text(json.dumps({{"first": first, "calls": calls}}))
    os.rename(HOME / "new", HOME / "away.json")

def report(**more):
    client.copy_evidence(OUT / "target")
    facts = {{"tool": "protocol-fuzzing", "stage": "protocol-fuzzing", "job_id": "unit-job", "timestamp": "", "status": "success", "exit_code": 0}}
    (OUT / "job-report.json").write_text(json.dumps(job_answers.of({{
        **facts, "campaign": {{"protocol": "demo", "target_port": 9000, "test_case_count": 1, "failure_count": 0, "finding_count": 0, "stop_reason": "completed"}},
        "cancelled": False, "stop_reason": "completed", "target_unreachable": False, "target_container": client.summary(), **more}})))
    (OUT / "manifest.json").write_text("{{}}")

{body}
'''


class Bench:
    """A fake engine, a job directory and what the test's fuzzer does."""

    def __init__(self, base, monkeypatch):
        self.base, self.home, self.out = base, base / "docker", base / "job"
        (self.home / "containers").mkdir(parents=True)
        (self.home / "volumes").mkdir()
        self.out.mkdir()
        self.private = base / "job.target"
        self.plan = {
            "address": "unix:///var/run/docker.sock", "images": {APP: APP_ID},
            "version": {"Version": "26.1.3", "Components": [{"Name": "Engine"}]},
            "info": {"KernelVersion": "6", "CgroupVersion": "2", "SecurityOptions": ["name=seccomp,profile=builtin"]},
        }
        (base / "bin").mkdir()
        (self.home / "docker.py").write_text(DOCKER, encoding="utf-8")
        shim = base / "bin/docker"
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{self.home}/docker.py" "{ROOT}/commands" "{self.home}" "$@"\n', encoding="utf-8")
        shim.chmod(0o700)
        monkeypatch.setenv("PATH", f"{base / 'bin'}:{os.environ['PATH']}")
        monkeypatch.setenv("JOB_ID", "unit-job")
        self.save()
        (self.home / "calls.jsonl").touch()

    def save(self, **plan):
        self.plan.update(plan)
        (self.home / "plan.json").write_text(json.dumps(self.plan), encoding="utf-8")

    def words(self, *options, line=None):
        return ["run", "--fuzzer-image", FUZZER, "--artifacts-dir", str(self.out), "--port", "9000", *options, "--",
                *(line or ["docker", "run", "-d", APP])]

    def run(self, play, *options, line=None):
        (self.home / "play.py").write_text(PLAY.format(commands=str(ROOT / "commands"), body=play), encoding="utf-8")
        return qpt.main(self.words(*options, line=line))

    def calls(self, *start):
        found = [json.loads(text) for text in (self.home / "calls.jsonl").read_text(encoding="utf-8").splitlines()]
        return [call for call in found if call[:len(start)] == list(start)]

    def left(self):
        return sorted(json.loads((path / "facts.json").read_text())["Name"][1:] for path in (self.home / "containers").iterdir())

    def events(self, directory=None):
        lines = ((directory or self.out / "target") / "starts.jsonl").read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    def report(self):
        return jobs.report(self.out / "job-report.json")

    def facts(self):
        """What the report says of the target's container."""
        return self.report()["target_container"]

    def make(self, name, role, lock, *, job="other", labelled=True):
        """A container that another command made."""
        labels = {"spt.qa-target.job": job, "spt.qa-target.role": role, "spt.qa-target.lock": str(lock)} if labelled else {}
        words = [word for key, value in labels.items() for word in ("--label", f"{key}={value}")]
        ident = qpt.docker("create", "--name", name, *words, FUZZER)
        (self.home / "containers" / ident / "started").touch()
        return ident


@pytest.fixture
def bench(tmp_path, monkeypatch):
    before = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
    for number in before:
        signal.signal(number, signal.SIG_DFL)  # a shell's & starts pytest with SIGINT ignored
    old_mask = os.umask(0o022)
    watching, started = [], qpt.qa_protocol_signals.Signals.started
    monkeypatch.setattr(qpt.qa_protocol_signals.Signals, "started", lambda self: (watching.append(self), started(self))[1])
    yield Bench(tmp_path, monkeypatch)
    followers = [thread for thread in threading.enumerate() if "Signals" in getattr(getattr(thread, "_target", None), "__qualname__", "")]
    shutil.rmtree(tmp_path / "docker/containers")  # ends every stand-in that still waits for one
    for signals in watching:
        signals.finish()  # else one that a job left would go on starting docker during later tests
        assert not any(thread.is_alive() for thread in signals._threads)
    os.umask(old_mask)
    for number, handler in before.items():
        signal.signal(number, handler)
    assert followers == []  # one that goes on would call the docker of the next test


GO_ON = '''
assert ask("reset", "first_start")["start"] == 1
die(134)
assert until("exited")["end"] == {"start": 1, "by_itself": True, "exit_code": 134, "oom": False, "ended_at": ""}
assert ask("reset", "target_died")["start"] == 2
assert ask("reset")["start"] == 3
state = ask("stop", "session_ended")
assert (state["state"], state["end"]["exit_code"], state["end"]["by_itself"]) == ("stopped", 143, False)
report()
'''


def test_a_job_goes_on_after_a_crash_and_leaves_nothing(bench, capfd):
    assert bench.run(GO_ON) == 0, (bench.home / "play.log").read_text()
    assert bench.left() == [] and not bench.private.exists()
    facts = bench.facts()
    assert (facts["starts"], facts["ends"], facts["resets"]) == (3, {"target-died-sigabrt": 1}, {"target_died": 1, "schedule": 1})
    assert facts["image_id"] == APP_ID and facts["start_state"] == "clean" and facts["reset_seconds_total"] >= facts["reset_seconds_max"] > 0
    ends = [event for event in bench.events() if event["event"] == "end"]
    assert [(end["start"], end["by_itself"], end["why"], end["log"]) for end in ends] == [
        (1, True, "target_died", "log-000001.txt"), (2, False, "schedule", ""), (3, False, "session_ended", "log-000003.txt")]
    assert (bench.out / "target/log-000001.txt").read_text() == "output\n"
    # The fuzzer's own output is shown.
    assert jobs.told(capfd.readouterr().out) == jobs.told(bench.out / "job-report.json")


def test_a_folder_that_nobody_can_read_does_not_cost_the_fuzzer_its_report(bench):
    play = GO_ON.replace("report()", """report(finding_count=1)
(OUT / "manifest.json").unlink()
(OUT / "closed").mkdir(mode=0)
qa_tools.emit_manifest(OUT, "unit-job")
(OUT.parent / "before").write_bytes((OUT / "job-report.json").read_bytes())
""")
    try:
        assert bench.run(play) == 0, (bench.home / "play.log").read_text()
    finally:
        (bench.out / "closed").chmod(0o700)
    assert (bench.out / "job-report.json").read_bytes() == (bench.base / "before").read_bytes()
    assert [row["path"] for row in json.loads((bench.out / "manifest.json").read_bytes())["artifacts"] if row["role"] == "job-report"] == ["job-report.json"]


def test_the_private_folder_goes_also_on_a_network_drive(bench, monkeypatch):
    """There, a deleted file that is still open keeps a name, so its folder could not be deleted."""
    seen, rmtree, OUTPUTS = [], shutil.rmtree, (qpt.FUZZER_OUTPUT, qpt.FUZZER_RESULT)

    def remove(path, *args, **options):
        if Path(path) == bench.private:
            seen.extend(stat.S_IMODE(one.stat().st_mode) for one in (path, *sorted(path.iterdir())) if one.name not in OUTPUTS)
            assert all(not stat.S_IMODE((path / name).stat().st_mode) & 0o077 for name in OUTPUTS if (path / name).exists())
            opened = [os.readlink(f"/proc/self/fd/{name}") for name in os.listdir("/proc/self/fd") if os.path.exists(f"/proc/self/fd/{name}")]
            seen.extend(name for name in opened if name.startswith(str(path)))
        rmtree(path, *args, **options)

    monkeypatch.setattr(qpt.shutil, "rmtree", remove)
    os.umask(0)   # A share can give new files wide rights, whatever main() sets.
    assert bench.run(GO_ON) == 0, (bench.home / "play.log").read_text()
    # The engine gets through to what it mounts, also without the rights of the owner.
    assert seen == [0o711, 0o700, 0o700] and not bench.private.exists()


def test_the_log_and_the_threads_of_each_start_are_read_to_their_end(bench):
    bench.save(output="listening\nsrv: Resource deadlock avoided\nerror: bad request\nmy text\n")
    assert bench.run(GO_ON, "--target-log-text", "mine=my text", "--target-signal-off", "threads") == 0, (bench.home / "play.log").read_text()
    found = [json.loads(line) for line in (bench.out / "target/signals.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [item["start"] for item in found] == [1, 2, 3] and all(item["counts"] == {"lock-error": 1, "mine": 1} for item in found)
    assert "Resource deadlock avoided" in (bench.out / "target/log-000002-marked.txt").read_text(encoding="utf-8")
    facts = bench.facts()["signals"]
    assert facts["off"] == ["threads"] and facts["log_lines"] == 6 and facts["threads"] is None
    assert facts["sources"]["output"]["starts_read"] == 3 and facts["sources"]["output"]["unread"] == ""
    # A target that SPT ends for a reset says when, so that what it writes then is told from the rest.
    ends = [event for event in bench.events() if event["event"] == "end"]
    assert [bool(end["stop_at"]) for end in ends] == [False, True, True] and {end["start_state"] for end in ends} == {"clean"}
    assert bench.left() == []


def test_the_log_file_is_read_when_the_target_is_ready_and_just_before_each_stop(bench, monkeypatch):
    monkeypatch.setattr(qpt.qa_protocol_signals, "FIRST_FILE_SECONDS", 3600)
    bench.save(output="fatal\n")
    made, real = [], qpt.qa_protocol_signals.Signals
    monkeypatch.setattr(qpt.qa_protocol_signals, "Signals", lambda *args: made.append(args) or real(*args))
    play = '''
ask("reset", "first_start")
assert ask("look", "first_start")["state"] == "running"
ask("reset")
ask("stop", "session_ended")
report()
'''
    assert bench.run(play, "--target-log-file", "/log", "--target-signal-off", "threads") == 0, (bench.home / "play.log").read_text()
    first, second = (args[1] for args in made)
    calls = [call[0] for call in bench.calls() if call[0] in ("cp", "start", "kill", "stop") and call[-1] != "-" or call[0] == "cp"]
    calls = calls[calls.index("cp"):]
    # Before the start, when ready, before the reset's kill, and the rest. Then the same without a look for "ready".
    assert calls == ["cp", "start", "cp", "cp", "kill", "cp", "cp", "start", "cp", "stop", "cp"], calls
    assert first != second and made[0][3] == qpt.qa_protocol_signals.WORD_BYTES > made[1][3]
    assert bench.facts()["signals"]["file"] is True


def test_the_log_file_is_read_when_the_target_after_a_hang_is_ready(bench, monkeypatch):
    monkeypatch.setattr(qpt.qa_protocol_signals, "FIRST_FILE_SECONDS", 3600)
    play = '''
ask("reset", "first_start")
client.check_end(lambda: False)
ask("reset", "not_answering")
ask("look", "not_answering")
ask("stop", "session_ended")
report()
'''
    assert bench.run(play, "--target-log-file", "/log", "--target-signal-off", "threads") == 0, (bench.home / "play.log").read_text()
    calls = [call[0] for call in bench.calls() if call[0] in ("cp", "start", "kill", "stop") and call[-1] != "-" or call[0] == "cp"]
    # The question whether the first still runs does not read its file.
    assert calls[calls.index("cp"):] == ["cp", "start", "cp", "kill", "cp", "cp", "start", "cp", "cp", "stop", "cp"], calls


def test_a_target_with_nothing_to_tell_gets_no_line(bench):
    assert bench.run(GO_ON) == 0 and not (bench.out / "target/signals.jsonl").exists()
    # The stand-in has no process whose threads could be counted. That is said, and it is no error.
    facts = bench.facts()["signals"]
    assert facts["threads"]["starts_unread"] == 3 and facts["threads"]["unread"] and facts["log_lines"] == 0


def test_wrong_signal_options_are_refused_before_anything_runs(bench, capsys):
    with pytest.raises(SystemExit):
        bench.run("", "--target-signal-off", "nothing")
    assert "unknown name nothing" in capsys.readouterr().err and bench.calls() == []


def test_the_facts_match_the_schema_of_the_campaign_record(bench):
    schema = json.loads((ROOT / "schemas/protocol-campaign.schema.json").read_text(encoding="utf-8"))
    part = Draft7Validator({**schema["definitions"]["TargetContainer"], "additionalProperties": False})
    assert bench.run(GO_ON) == 0 and list(part.iter_errors(bench.facts())) == []
    facts = bench.facts()
    subprocess.run(["rm", "-rf", *map(str, bench.out.iterdir())], check=True)
    assert bench.run('ask("reset", "first_start")\nos.kill(os.getpid(), 9)\n') == 1
    assert list(part.iter_errors(bench.report()["target_container"])) == [] and bench.report()["target_container"]["stop"] == "confirmed"
    known = schema["definitions"]["TargetContainer"]["properties"]
    assert set(facts) | {"error"} == set(known) and set(known["resets"]["propertyNames"]["enum"]) == {
        why for why in handshake.WHY if why != "session_ended"}
    assert list(part.iter_errors({**facts, "resets": {"please": 1}})) and list(part.iter_errors({"stop": "maybe"}))


def test_what_the_three_containers_are_made_of(bench, tmp_path):
    (tmp_path / "state").mkdir()
    bench.run(GO_ON, "--state-dir", str(tmp_path / "state"), "--resume", "--heartbeat-file", str(tmp_path / "hb"), "--max-cases", "7")
    holder, *targets, fuzzer = sorted(bench.calls("create"), key=lambda call: ("spt.qa-target.role=fuzzer" in call) - (
        "spt.qa-target.role=holder" in call))
    assert holder[-4:] == ["--entrypoint", "sleep", FUZZER, "infinity"] and holder[holder.index("--network") + 1] == "none"
    assert "net.ipv4.tcp_max_tw_buckets=0" in holder and "net.ipv4.ip_local_reserved_ports=9000" in holder and "--init" in holder
    assert len(targets) == 4  # the trial and three starts, each by the image's ID
    for call in (*targets, fuzzer):
        assert call[call.index("--network") + 1].startswith("container:")
    for call in targets:
        assert call[-1] == APP_ID and {"--init", "--no-healthcheck"} <= set(call)
    assert all(call[call.index("--pull") + 1] == "never" for call in (holder, *targets, fuzzer))
    assert fuzzer[fuzzer.index(FUZZER) + 1:] == [
        "run", "--target-container", "/target", "--port", "9000", "--resume", "--max-cases", "7",
        "--state-dir", "/state", "--heartbeat-file", "/heartbeat.jsonl"]
    assert f'"source={bench.private}/runner",type=bind,target=/target/runner,readonly' in fuzzer
    assert f'"source={tmp_path}/hb",type=bind,target=/heartbeat.jsonl' in fuzzer
    assert {"--init", "--cap-drop", "--read-only", f"{os.getuid()}:{os.getgid()}"} <= set(fuzzer[:fuzzer.index(FUZZER)])
    # The fuzzer, then the target, then the holder.
    roles = {ident: role for role, ident in (("fuzzer", bench.calls("logs")[-1][-1]),)}
    removed = [call[-1] for call in bench.calls("rm")]
    assert removed.index(next(iter(roles))) == len(removed) - 2


def test_a_heartbeat_file_in_the_job_directory_is_made_by_the_fuzzer(bench):
    play = "assert list(OUT.iterdir()) == []\n" + GO_ON
    assert bench.run(play, "--heartbeat-file", str(bench.out / "logs/hb")) == 0, (bench.home / "play.log").read_text()
    call, = [call for call in bench.calls("create") if "spt.qa-target.role=fuzzer" in call]
    assert call[-2:] == ["--heartbeat-file", "/artifacts/logs/hb"] and "heartbeat.jsonl" not in " ".join(call)


def test_a_path_with_commas_and_quotes_is_mounted_as_it_is(bench, tmp_path):
    state = tmp_path / 'my "state",readonly'
    state.mkdir()
    assert bench.run(GO_ON, "--state-dir", str(state)) == 0
    mount, = [call[at + 1] for call in bench.calls("create") for at, word in enumerate(call) if word == "--mount" and "/state" in call[at + 1][-8:]]
    assert next(csv.reader([mount])) == [f"source={state}", "type=bind", "target=/state"]


def test_the_end_of_a_target_during_its_stop(bench):
    play = 'ask("reset", "first_start")\nstate = ask("stop", "session_ended")\nreport()\n'
    for exit_code, plan, by_itself in ((143, {}, False), (0, {}, False), (137, {}, False), (134, {}, True), (143, {"Config": {"StopSignal": "SIGQUIT"}}, True),
                                       (131, {"Config": {"StopSignal": "3"}}, False), (131, {"Config": {"StopSignal": "QUIT"}}, False)):
        bench.save(stop_exit=exit_code, target=plan)
        assert bench.run(play) == 0
        assert bench.facts()["ends"] == ({qpt.qa_protocol_findings.end_rule(exit_code, False): 1} if by_itself else {}), (exit_code, plan)
        subprocess.run(["rm", "-rf", *map(str, bench.out.iterdir())], check=True)
    bench.save(stop_exit=137, stop_oom=True, target={})
    assert bench.run(play) == 0 and bench.facts()["ends"] == {"target-died-out-of-memory": 1}


@pytest.mark.parametrize("exit_code, ends", [(0, {}), (143, {}), (137, {}), (139, {"target-died-sigsegv": 1})])
def test_a_child_that_ran_out_of_memory_is_not_the_end_of_the_target(bench, exit_code, ends):
    bench.save(stop_exit=exit_code, child_oom=True)  # the engine's mark stays for the life of the container
    assert bench.run('ask("reset", "first_start")\nask("stop", "session_ended")\nreport()\n') == 0 and bench.facts()["ends"] == ends


def test_an_end_that_the_engine_tells_late_is_known_before_a_silence_is_a_hang(bench):
    bench.save(wait_lag=2)
    play = '''
ask("reset", "first_start")
client.check_end(lambda: False)
assert client.state()["state"] == "running"
die(134)
time.sleep(0.2)
assert client.state()["state"] == "running"
client.check_end(lambda: False)
end = client.state()["end"]
assert client.state()["state"] == "exited" and (end["start"], end["exit_code"], end["by_itself"]) == (1, 134, True), end
client.check_end(lambda: False)
ask("reset", "target_died")
ask("stop", "session_ended")
report()
'''
    assert bench.run(play) == 0, (bench.home / "play.log").read_text()
    assert bench.facts()["ends"] == {"target-died-sigabrt": 1} and [end["by_itself"] for end in bench.events() if end["event"] == "end"] == [True, False]


def test_the_output_of_a_target_that_hung_is_kept(bench):
    play = 'ask("reset", "first_start")\nask("reset", "not_answering")\nask("reset", "start_failed")\nask("stop", "session_ended")\nreport()\n'
    assert bench.run(play) == 0 and bench.facts()["ends"] == {}
    ends = [(end["start"], end["by_itself"], end["why"], end["log"]) for end in bench.events() if end["event"] == "end"]
    assert ends == [(1, False, "not_answering", "log-000001.txt"), (2, False, "start_failed", "log-000002.txt"), (3, False, "session_ended", "log-000003.txt")]
    assert (bench.out / "target/log-000001.txt").read_text() == "output\n"


def test_an_end_is_written_once_also_when_the_next_target_is_refused(bench):
    play = '''
ask("reset", "first_start")
die(134)
until("exited")
plan = json.loads((HOME / "plan.json").read_text())
(HOME / "plan.json").write_text(json.dumps({**plan, "target": {"HostConfig": {"Privileged": True}}}))
try:
    ask("reset", "target_died")
except qa_tools.QAToolError as exc:
    assert exc.code == "TARGET_REFUSED", exc
    report()
'''
    assert bench.run(play) == 0, (bench.home / "play.log").read_text()
    events = [(event["event"], event["start"]) for event in bench.events(bench.private / "runner")]
    assert events == [("start", 1), ("end", 1)] and bench.left() == []


def test_a_target_that_died_unnoticed_before_a_planned_reset_did_so_by_itself(bench):
    # Whichever comes first, the wait or the request: the end is the target's own, and counted once.
    play = 'for n in range(6):\n    ask("reset")\n    die(139)\nask("stop", "session_ended")\nreport()\n'
    assert bench.run(play) == 0
    ends = [event for event in bench.events(bench.out / "target") if event["event"] == "end"]
    assert len(ends) == 6 and all(end["by_itself"] and end["exit_code"] == 139 for end in ends)
    assert bench.facts()["ends"] == {"target-died-sigsegv": 6}


def test_a_program_that_the_engine_cannot_run_is_an_end_with_a_reason(bench):
    bench.save(start_error="exec: no such file")
    assert bench.run('state = ask("reset", "first_start")\nstate = until("exited")\nassert state["end"]["exit_code"] == 127\n'
                     'assert state["end"]["note"] == "exec: no such file"\nask("stop", "session_ended")\nreport()\n') == 0


def test_the_output_that_is_kept_is_bounded(bench, monkeypatch):
    monkeypatch.setattr(qpt, "LOG_BYTES", 100)
    monkeypatch.setattr(qpt, "MAX_LOGS", 2)
    bench.save(output="x" * 100_000 + "end\n")
    assert bench.run('for n in range(4):\n    ask("reset")\n    die(3)\n    until("exited")\nask("stop", "session_ended")\nreport()\n') == 0
    logs = sorted((bench.out / "target").glob("log-*"))
    assert [path.stat().st_size for path in logs] == [100, 100] and logs[0].read_text().endswith("xend\n")
    assert bench.facts()["logs_not_kept"] == 2 and [event["log"] for event in bench.events() if event["event"] == "end"][2] == "not kept"


# ---- something dies or hangs ----


@pytest.mark.parametrize("oom", [False, True])
def test_a_fuzzer_that_dies_gets_its_report_from_the_host_command(bench, oom, tmp_path):
    if oom:
        (bench.home / "fuzzer-oom").touch()
    (tmp_path / "state").mkdir()
    code = bench.run('ask("reset", "first_start")\ndie(134)\nuntil("exited")\nask("reset")\nos.kill(os.getpid(), 9)\n',
                     "--heartbeat-file", str(tmp_path / "hb"), "--state-dir", str(tmp_path / "state"), "--resume")
    report = bench.report()
    assert code == 1 and report["error_code"] == "FUZZER_DIED" and ("out of memory" if oom else "exit code 137") in report["message"]
    assert "ended by itself: 1." in report["message"] and "--resume" in report["message"]
    assert report["target_container"]["starts"] == 2 and bench.left() == [] and not bench.private.exists()
    listed = {entry["path"] for entry in json.loads((bench.out / "manifest.json").read_bytes())["artifacts"]}
    assert {"job-report.json", "results/protocol-fuzzing/tool-result.json", "results/protocol-fuzzing/raw/target/starts.jsonl",
            "results/protocol-fuzzing/raw/target/log-000001.txt", "results/protocol-fuzzing/raw/target/log-000002.txt"} <= listed
    beat = jobs.beats(tmp_path / "hb")[-1]
    assert (beat["state"], beat["error_code"], beat["target_deaths"]) == ("error", "FUZZER_DIED", 1)


def test_a_replay_whose_fuzzer_died_has_one_stage_in_both_files(bench, monkeypatch):
    real = qpt.Runner.report

    def of_a_replay(runner, error):
        runner.fuzzer.command = "replay"
        real(runner, error)

    monkeypatch.setattr(qpt.Runner, "report", of_a_replay)
    assert bench.run('ask("reset", "first_start")\nos.kill(os.getpid(), 9)\n') == 1
    result = json.loads((bench.out / "results/protocol-fuzzing/tool-result.json").read_bytes())
    assert bench.report()["stage"] == result["stage"] == "protocol-replay"


STOP_ON_TERM = '''
stopped = []
signal.signal(signal.SIGTERM, lambda *_: stopped.append(1))
ask("reset", "first_start")
(HOME / "ready").touch()
while not stopped:
    time.sleep(0.005)
'''


def _signal_when_ready(bench, number=signal.SIGTERM):
    def _send():
        while not (bench.home / "ready").exists():
            time.sleep(0.01)
        os.kill(os.getpid(), number)
        os.kill(os.getpid(), number)

    thread = threading.Thread(target=_send)
    thread.start()
    return thread


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_a_stop_goes_to_the_fuzzer_once_and_its_requests_are_still_answered(bench, number):
    sender = _signal_when_ready(bench, number)
    assert bench.run(STOP_ON_TERM + 'assert ask("stop", "session_ended")["state"] == "stopped"\nreport()\n') == 0
    sender.join()
    assert len(bench.calls("kill")) == 1 and bench.left() == []


def test_a_fuzzer_that_ignores_the_stop_is_killed(bench, monkeypatch):
    monkeypatch.setattr(qpt, "CANCEL_MARGIN_SECONDS", 0.3)
    sender = _signal_when_ready(bench)
    assert bench.run(STOP_ON_TERM + "time.sleep(60)\n", "--target-stop-seconds", "0") == 1
    sender.join()
    assert bench.report()["error_code"] == "FUZZER_STUCK" and "of the stop" in bench.report()["message"] and bench.left() == []


def test_a_fuzzer_that_outlives_its_budget_by_far_is_killed(bench, monkeypatch):
    monkeypatch.setattr(qpt, "STUCK_MARGIN_SECONDS", -0.5)
    assert bench.run("time.sleep(60)\n", "--timeout", "1", "--target-ready-seconds", "1") == 1
    assert bench.report()["error_code"] == "FUZZER_STUCK" and "time budget" in bench.report()["message"]


@pytest.mark.parametrize("dies", [False, True])
def test_without_the_holder_no_target_starts(bench, dies, capfd):
    play = '''
ask("reset", "first_start")
ROLE = "holder"
die(137)
state = until("failed")
assert state["error_code"] == "TARGET_NETWORK_GONE"
try:
    ask("reset")
except qa_tools.QAToolError as exc:
    assert exc.code == "TARGET_NETWORK_GONE"
    report()
''' + ('ROLE = "target"\ndie(139)\n' if dies else "")
    assert bench.run(play) == 0, (bench.home / "play.log").read_text()
    assert bench.left() == [] and str(bench.private) in capfd.readouterr().err
    # What is known of the last target came after the report.
    assert [(event["event"], event.get("by_itself"), event.get("log")) for event in bench.events(bench.private / "runner")] == [
        ("start", None, None), ("end", dies, "log-000001.txt")]
    state = handshake.read_state(bench.private / "runner/target.json")
    assert state["state"] == "failed" and state["container"]["ends"] == ({"target-died-sigsegv": 1} if dies else {})


@pytest.mark.parametrize("plan, code", [
    ({"stuck": ["volumes"]}, "TARGET_RESET_FAILED"), ({"stuck": ["target"]}, "TARGET_RESET_FAILED"),
])
def test_a_reset_that_is_not_complete_starts_no_target(bench, monkeypatch, plan, code, capfd):
    monkeypatch.setattr(qpt, "REMOVE_SECONDS", 1)
    (bench.home / "late-plan.json").write_text(json.dumps({**bench.plan, **plan}))
    play = f'''
(HOME / "plan.json").write_text((HOME / "late-plan.json").read_text())
ask("reset", "first_start")
try:
    ask("reset")
except qa_tools.QAToolError as exc:
    assert exc.code == {code!r}, exc
    report()
'''
    result = bench.run(play, line=["docker", "run", "-v", "/scratch", APP])
    assert bench.facts()["starts"] == 1, (bench.home / "play.log").read_text()
    if plan["stuck"] == ["target"]:
        assert result == 1 and [name.rsplit("-", 1)[1] for name in bench.left()] == ["target"]
        assert "are left" in capfd.readouterr().err and (bench.private / "runner/starts.jsonl").is_file()


def test_a_target_that_something_else_removes_leaves_no_volume(bench):
    play = '''
import subprocess
ask("reset", "first_start")
subprocess.run(["docker", "rm", "-f", target().name], check=True)  # without -v
assert "removed by something else" in until("exited")["end"]["note"]
ask("reset", "target_died")
ask("stop", "session_ended")
report()
'''
    assert bench.run(play, line=["docker", "run", "-v", "/scratch", "-v", "data:/data", APP]) == 0, (bench.home / "play.log").read_text()
    assert bench.facts()["ends"] == {"target-died-sigkill": 1} and [path.name for path in (bench.home / "volumes").iterdir()] == ["data"]


def test_a_volume_that_the_line_names_is_the_users_whatever_its_name(bench):
    assert bench.run(GO_ON, line=["docker", "run", "-v", f"{VOLUME}:/data", APP]) == 0, (bench.home / "play.log").read_text()
    assert bench.facts()["starts"] == 3 and bench.facts()["kept_data"] == ["volume at /data"]
    assert [path.name for path in (bench.home / "volumes").iterdir()] == [VOLUME] and bench.calls("volume", "rm") == []


def test_a_malformed_request_ends_the_job(bench):
    play = '''
ask("reset", "first_start")
(PRIVATE / "fuzzer/request.json").write_text('{"version": 1, "n": 9, "want": "rm -rf /", "why": "schedule"}')
assert until("failed")["error_code"] == "TARGET_REQUEST_INVALID"
report()
'''
    assert bench.run(play) == 0 and bench.facts()["starts"] == 1 and bench.left() == []


@pytest.mark.parametrize("away", [False, True])
def test_a_wait_that_breaks_is_not_an_end(bench, monkeypatch, capfd, away):
    for stream in (sys.stdout, sys.stderr):
        monkeypatch.setattr(stream, "isatty", lambda: True)
    bench.save(output="the report\n", said="the summary\n")
    play = f'''
ask("reset", "first_start")
if {away}:  # as when the engine restarts and the containers live on
    lose_the_engine()
(HOME / "break-waits").touch()
time.sleep(0.5)
(HOME / "break-waits").unlink()
(HOME / "away.json").unlink(missing_ok=True)
time.sleep(0.6)
assert client.state()["state"] == "running"
die(3)
until("exited")
ask("stop", "session_ended")
report()
'''
    assert bench.run(play) == 0, (bench.home / "play.log").read_text()
    assert bench.facts()["ends"] == {"target-died-exit-3": 1}
    said = capfd.readouterr().out  # the words of the fuzzer may have been lost with the connection, so they come again
    assert "the summary" in said and "the report" in said


@pytest.mark.parametrize("first, calls, said", [("rm", 2, "docker ps failed"), ("container", 1, "gave no facts")])
def test_what_the_engine_does_not_answer_is_neither_an_end_nor_a_removal(bench, first, calls, said):
    play = f'''
ask("reset", "first_start")
lose_the_engine({first!r}, {calls})
try:
    ask("reset")
except qa_tools.QAToolError as exc:
    assert exc.code == "TARGET_RESET_FAILED" and {said!r} in str(exc), exc
    report()
'''
    # Without signals and the memory, whose own calls would take the failures that are planned here.
    assert bench.run(play, "--target-signal-off", "log", "--target-signal-off", "threads", "--target-memory-mb",
                     "0") == 0, (bench.home / "play.log").read_text()
    assert bench.facts()["starts"] == 1 and bench.facts()["ends"] == {} and bench.left() == []


def test_without_the_engine_nothing_is_written_beside_a_fuzzer_that_may_live(bench, monkeypatch, capfd):
    monkeypatch.setattr(qpt, "AWAY_SECONDS", 0.5)
    play = '''
ask("reset", "first_start")
lose_the_engine()
(HOME / "break-waits").touch()
while not (HOME / "ended").exists():
    time.sleep(0.01)
report()
'''
    assert bench.run(play) == 1 and list(bench.out.iterdir()) == [] and (bench.private / "runner/starts.jsonl").is_file()
    said = capfd.readouterr().err
    assert "Cannot connect to the Docker daemon" in said and "are left" in said and str(bench.private) in said
    (bench.home / "ended").touch()
    deadline = time.monotonic() + 30
    while not list((bench.home / "containers").glob("*/exit")):  # the fuzzer's: the engine has the others still
        assert time.monotonic() < deadline
        time.sleep(0.01)
    assert bench.facts()["starts"] == 1


def test_an_engine_that_fails_while_the_signals_are_read_leaves_no_follower(bench, monkeypatch):
    def _away(self, signals, start, why):
        raise qpt.EngineError("ENGINE_FAILED", "away")
    monkeypatch.setattr(qpt.Runner, "_read_signals", _away)
    # The bench fails the test when a thread is left.
    assert bench.run('ask("reset", "first_start")\nask("stop", "session_ended")\nreport()\n') == 1


def test_a_stop_before_the_fuzzer_runs_starts_nothing_more(bench, monkeypatch):
    start = qpt.Runner.start_holder
    monkeypatch.setattr(qpt.Runner, "start_holder", lambda self: (start(self), self.cancel(signal.SIGTERM, None)))
    assert bench.run("") == 1 and bench.report()["error_code"] == "CANCELLED"
    assert bench.left() == [] and len(bench.calls("start")) == 1


def test_a_signal_that_is_ignored_stays_ignored(bench):
    signal.signal(signal.SIGHUP, signal.SIG_IGN)  # as nohup does
    assert bench.run('os.kill(os.getppid(), 0)\nask("reset", "first_start")\nask("stop", "session_ended")\nreport()\n') == 0
    assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN and callable(signal.getsignal(signal.SIGTERM))


def test_a_reader_that_does_not_read_holds_no_container(bench):
    much = GO_ON.replace("report()", "report(long='x' * 200_000)")
    (bench.home / "play.py").write_text(PLAY.format(commands=str(ROOT / "commands"), body=much), encoding="utf-8")
    proc = subprocess.Popen([sys.executable, str(ROOT / "commands/qa_protocol_target.py"), *bench.words()], stdout=subprocess.PIPE)
    deadline = time.monotonic() + 30
    while not (bench.out / "manifest.json").exists() or list((bench.home / "containers").iterdir()):
        assert time.monotonic() < deadline, bench.left()
        time.sleep(0.02)
    assert proc.poll() is None  # it still wants to print
    assert len(proc.communicate(timeout=10)[0]) > 200_000 and proc.returncode == 0


@pytest.mark.parametrize("errors_shown", [True, False])
def test_a_terminal_does_not_get_the_line_for_a_program(bench, monkeypatch, capfd, errors_shown):
    bench.save(output="the report\n", said="the summary\n")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: errors_shown)
    assert bench.run(GO_ON) == 0
    said = capfd.readouterr()
    # With 2> FILE the summary is not on the terminal, so the report is.
    assert said.out == ("" if errors_shown else "the report\n") and said.err.count("the summary") == 1


@pytest.mark.parametrize("no_follow", [False, True])
def test_the_words_of_the_fuzzer_come_while_it_works_and_its_result_at_the_end(bench, capfd, no_follow):
    bench.save(output="the report\n", said="  0:05 of 1:00  7 test cases\n", no_follow=no_follow)
    assert bench.run(GO_ON) == 0
    said = capfd.readouterr()
    # First why there is no dashboard, as every job says it.
    assert said.err.startswith("No dashboard: ") and said.err.partition("\n")[2].startswith("Starting the target once, to see that it answers.\n")
    # If they could not be followed, all of them come at the end. A program gets its line alone in any case.
    assert said.err.count("7 test cases") == 1 and said.err.count("the report") == no_follow
    assert jobs.told(said.out) == jobs.told(bench.out / "job-report.json")


def test_the_answer_is_an_error_when_this_command_failed_after_the_fuzzers_report(bench, monkeypatch, capfd):
    monkeypatch.setattr(qpt, "REMOVE_SECONDS", 1)
    (bench.home / "late-plan.json").write_text(json.dumps({**bench.plan, "stuck": ["fuzzer"]}))
    assert bench.run(GO_ON + '(HOME / "plan.json").write_text((HOME / "late-plan.json").read_text())\n') == 1
    told = jobs.told(capfd.readouterr().out)
    assert told["error"]["code"] == "CONTAINERS_LEFT" and told["data"]["campaign"]["test_case_count"] == 1
    assert told["data"]["job"]["exit_code"] == 1


def test_a_fuzzer_that_was_killed_after_its_report_is_an_error(bench, capfd):
    assert bench.run(GO_ON + "os.kill(os.getpid(), 9)\n") == 137
    said = capfd.readouterr()
    told = jobs.told(said.out)
    assert (told["error"]["code"], told["data"]["job"]["exit_code"], told["data"]["campaign"]["test_case_count"]) == ("FUZZER_DIED", 137, 1)
    assert "FUZZER_DIED: " in said.err


def test_the_report_of_an_older_fuzzer_is_told_in_the_new_form(bench, capfd):
    assert bench.run(GO_ON + 'import job_answers, json\npath = OUT / "job-report.json"\n'
                     'old = job_answers.report_of(json.loads(path.read_text()))\ndel old["gaps"]\npath.write_text(json.dumps(old))\n') == 0
    told = jobs.told(capfd.readouterr().out)
    assert (told["status"], [gap["code"] for gap in told["gaps"]], told["data"]["campaign"]["test_case_count"]) == ("partial", ["GAPS_NOT_KNOWN"], 1)


def test_a_report_that_is_none_gives_a_program_an_error(bench, capfd):
    assert bench.run(GO_ON + '(OUT / "job-report.json").write_text("[]")\n') == 1
    assert jobs.told(capfd.readouterr().out)["error"]["code"] == "REPORT_UNREADABLE"


@pytest.mark.parametrize("play, code", [(GO_ON, 0), ('ask("reset", "first_start")\nos.kill(os.getpid(), 9)\n', 1)])
def test_a_reader_that_is_gone_changes_nothing(bench, play, code):
    (bench.home / "play.py").write_text(PLAY.format(commands=str(ROOT / "commands"), body=play), encoding="utf-8")
    read, write = os.pipe()
    os.close(read)
    done = subprocess.run([sys.executable, str(ROOT / "commands/qa_protocol_target.py"), *bench.words()], stdout=write, stderr=write, check=False)
    os.close(write)
    assert done.returncode == code and (bench.out / "manifest.json").is_file() and (bench.report()["error_code"] if code else bench.facts()["starts"])
    assert bench.left() == [] and not bench.private.exists()


@pytest.mark.parametrize("place", ["results", "results/protocol-fuzzing", "results/protocol-fuzzing/raw", "results/protocol-fuzzing/raw/target",
                                   "manifest.json", "job-report.json"])
def test_a_symlink_that_a_dead_fuzzer_left_is_not_followed(bench, tmp_path, capfd, place):
    users = tmp_path / "users"
    for name in ("target", "raw/target", "protocol-fuzzing/raw/target"):
        (users / name).mkdir(parents=True)
        (users / name / "precious.txt").touch()
    before = sorted(users.rglob("*"))
    play = f'''
ask("reset", "first_start")
(OUT / {place!r}).parent.mkdir(parents=True, exist_ok=True)
(OUT / {place!r}).symlink_to({str(users)!r})
os.kill(os.getpid(), 9)
'''
    assert bench.run(play, "--heartbeat-file", str(tmp_path / "hb")) == 1
    said = capfd.readouterr().err
    assert sorted(users.rglob("*")) == before and "FUZZER_DIED" in said and "Refusing symlink" in said and str(bench.private) in said
    assert jobs.beats(tmp_path / "hb")[-1]["error_code"] == "FUZZER_DIED" and bench.left() == []


@pytest.mark.parametrize("place", ["job", "state", "relative", "linked"])
def test_the_heartbeat_does_not_go_through_a_symlink_that_the_fuzzer_can_make(bench, tmp_path, monkeypatch, place):
    (tmp_path / "users").mkdir()
    (tmp_path / "link").symlink_to(tmp_path)
    monkeypatch.chdir(tmp_path)
    way = {"relative": Path(), "linked": tmp_path / "link"}.get(place, tmp_path)
    place = "job" if place == "job" else "state"
    (tmp_path / "state/logs").mkdir(parents=True)
    play = f'''
import shutil
ask("reset", "first_start")
shutil.rmtree({str(tmp_path / place / "logs")!r}, ignore_errors=True)
Path({str(tmp_path / place / "logs")!r}).symlink_to({str(tmp_path / "users")!r})
os.kill(os.getpid(), 9)
'''
    assert bench.run(play, "--state-dir", str(way / "state"), "--heartbeat-file", str(way / place / "logs/hb")) == 1
    assert list((tmp_path / "users").iterdir()) == [] and bench.report()["error_code"] == "FUZZER_DIED"


def test_a_stop_that_fails_loses_no_output_and_no_end(bench, capfd):
    bench.save(fail={"stop": [1, "the engine is busy"]})
    assert bench.run('ask("reset", "first_start")\nask("stop", "session_ended")\nreport()\n') == 0
    assert bench.left() == [] and [event["event"] for event in bench.events()] == ["start", "end"]
    assert (bench.out / "target/log-000001.txt").read_text() == "output\n" and "are left" not in capfd.readouterr().err


def test_a_target_that_outlives_the_fuzzers_report_is_not_forgotten(bench, capfd):
    assert bench.run('ask("reset", "first_start")\nreport()\n') == 0
    assert bench.left() == [] and str(bench.private) in capfd.readouterr().err
    assert [event["event"] for event in bench.events(bench.private / "runner")] == ["start", "end"]


def test_an_error_of_the_host_command_does_not_replace_the_fuzzers_report(bench, monkeypatch, capfd):
    serve = qpt.Runner.serve

    def _then_fails(self):
        serve(self)
        raise qpt.EngineError("DOCKER_TIMEOUT", "docker inspect did not end")

    monkeypatch.setattr(qpt.Runner, "serve", _then_fails)
    assert bench.run(GO_ON) == 1
    assert bench.facts()["starts"] == 3 and "docker inspect did not end" in capfd.readouterr().err and bench.left() == []


def test_a_host_command_that_fails_lets_the_fuzzer_report_first(bench, monkeypatch, capfd):
    answer = qpt.Runner.answer

    def _then_the_disk_is_full(self, request):
        answer(self, request)
        while not (bench.home / "ready").exists():
            time.sleep(0.01)
        raise OSError("no space left")

    monkeypatch.setattr(qpt.Runner, "answer", _then_the_disk_is_full)
    assert bench.run(STOP_ON_TERM + "time.sleep(0.3)\nreport()\n") == 1
    assert bench.facts()["starts"] == 1 and "TARGET_RUNNER_FAILED: OSError: no space left" in capfd.readouterr().err and bench.left() == []


def test_an_engine_that_answers_strangely_leaves_nothing(bench, monkeypatch):
    monkeypatch.setattr(qpt, "check_target", lambda *_: {}["Init"])
    assert bench.run("") == 1 and bench.report()["error_code"] == "TARGET_RUNNER_FAILED" and "KeyError" in bench.report()["message"]
    assert bench.left() == []


def test_a_container_that_a_given_up_call_still_made_goes_too(bench, monkeypatch):
    monkeypatch.setattr(qpt, "START_SECONDS", 1)
    bench.save(slow_create=3)
    assert bench.run("") == 1 and bench.report()["error_code"] == "DOCKER_TIMEOUT" and bench.left() == []


# ---- refused before anything runs ----


def test_a_target_that_reaches_the_socket_never_starts_and_the_fuzzer_neither(bench, tmp_path, capfd):
    (tmp_path / "link").symlink_to("/var/run")
    assert bench.run("", line=["docker", "run", "-v", f"{tmp_path}/link:/x:ro", APP]) == 1
    assert "TARGET_REFUSED" in capfd.readouterr().err or bench.report()["error_code"] == "TARGET_REFUSED"
    assert "the mount at /x reaches the engine's socket" in bench.report()["message"]
    assert bench.left() == [] and not bench.private.exists() and len(bench.calls("start")) == 1  # the holder


def test_a_workspace_that_reaches_the_socket_is_refused_too(bench):
    assert bench.run("", "--workspace", "/var/run") == 1
    assert bench.report()["error_code"] == "FUZZER_REFUSED" and bench.left() == [] and len(bench.calls("start")) == 1


def _only_a_file(bench):
    bench.out.rmdir()
    bench.out.touch()


def _a_link_to_nothing(bench):
    bench.out.rmdir()
    bench.out.symlink_to(bench.base / "nowhere")


def _no_parent(bench):
    bench.out = bench.base / "nowhere/job"


@pytest.mark.parametrize("prepare, code", [
    (lambda bench: (bench.out / "old").touch(), "ARTIFACTS_NOT_EMPTY"), (_only_a_file, "ARTIFACTS_NOT_EMPTY"), (_a_link_to_nothing, "ARTIFACTS_NOT_EMPTY"),
    (_no_parent, "ARTIFACTS_PARENT_MISSING"), (lambda bench: bench.private.mkdir(), "PRIVATE_DIR_EXISTS"),
    (lambda bench: (bench.out.rmdir(), bench.private.mkdir()), "PRIVATE_DIR_EXISTS"),
])
def test_nothing_is_written_to_a_directory_that_can_be_another_jobs(bench, tmp_path, capfd, prepare, code):
    prepare(bench)
    def there():
        return sorted(path for name in ("job*", "job*/*", "nowhere*") for path in bench.base.glob(name))

    kept = there()
    assert bench.run("", "--heartbeat-file", str(tmp_path / "hb")) == 1 and f"qa-protocol: {code}: " in capfd.readouterr().err
    assert bench.calls() == [] and there() == kept and not (tmp_path / "hb").exists()


def test_a_job_directory_that_does_not_exist_is_made(bench):
    bench.out.rmdir()
    assert bench.run("report()\n") == 0
    assert stat.S_IMODE(bench.out.stat().st_mode) == 0o700 and (bench.out / "manifest.json").is_file() and not bench.private.exists()


def test_a_job_directory_that_appears_meanwhile_is_not_taken(bench, monkeypatch, capfd):
    bench.out.rmdir()
    make = Path.mkdir

    def _mkdir(path, *args, **kwargs):
        make(path, *args, **kwargs)
        if path == bench.private:
            make(bench.out)

    monkeypatch.setattr(Path, "mkdir", _mkdir)
    assert bench.run("") == 1 and "qa-protocol: ARTIFACTS_NOT_EMPTY: " in capfd.readouterr().err
    assert bench.calls() == [] and list(bench.out.iterdir()) == [] and not bench.private.exists()


@pytest.mark.parametrize("prepare, code", [
    (lambda bench: bench.save(images={}), "TARGET_IMAGE_MISSING"),
    (lambda bench: bench.save(address="tcp://10.0.0.1:2375"), "ENGINE_NOT_LOCAL"),
    (lambda bench: bench.save(info={"SecurityOptions": ["name=rootless"]}), "ENGINE_NOT_TESTED"),
    (lambda bench: bench.save(fail={"version": [1, "Cannot connect to the Docker daemon"]}), "DOCKER_FAILED"),
])
def test_what_is_refused_before_the_first_container(bench, tmp_path, capfd, prepare, code):
    prepare(bench)
    assert bench.run("", "--heartbeat-file", str(tmp_path / "hb")) == 1
    assert bench.calls("create") == [] and f"qa-protocol: {code}: " in capfd.readouterr().err
    _refused(bench, code)
    beat, = jobs.beats(tmp_path / "hb")
    assert (beat["state"], beat["error_code"], beat["job_id"]) == ("error", code, "unit-job")


def _refused(bench, code):
    report = bench.report()
    assert (report["status"], report["error_code"], report["exit_code"], report["job_id"]) == ("error", code, 1, "unit-job")
    assert "target_container" not in report and "No finding" not in report["message"]
    assert (bench.out / "manifest.json").is_file() and (bench.out / "results/protocol-fuzzing/tool-result.json").is_file()
    assert not bench.private.exists() and bench.left() == []


@pytest.mark.parametrize("extra, code", [
    (["--host", "10.0.0.1"], "LOCAL_TARGET_ONLY"), (["--builtin-benign"], "TARGET_OPTION_CONFLICT"), (["--resume"], "RESUME_REQUIRES_STATE_DIR"),
    (["--state-dir", "/nowhere/state"], "STATE_DIR_INVALID"),
    (["--state-dir", "/nowhere", "--resume"], "STATE_DIR_INVALID"), (["--target-container", "/x"], "TARGET_OPTION_CONFLICT"),
    (["--max-cases", "-1"], "BAD_MAX_CASES"), (["--pcap"], "TARGET_OPTION_CONFLICT"), (["--require-pcap"], "TARGET_OPTION_CONFLICT"),
])
def test_the_fuzzers_options_are_checked_first(bench, extra, code):
    assert bench.run("", *extra) == 1 and bench.calls() == []
    _refused(bench, code)


def test_a_line_that_is_refused_and_a_heartbeat_file_that_is_a_symlink_get_a_report_too(bench, tmp_path):
    assert bench.run("", line=["docker", "run", "--privileged", APP]) == 1 and bench.calls() == []
    _refused(bench, "TARGET_LINE_REFUSED")
    subprocess.run(["rm", "-rf", *map(str, bench.out.iterdir())], check=True)
    (tmp_path / "hb").symlink_to(tmp_path / "elsewhere")
    assert bench.run("", "--heartbeat-file", str(tmp_path / "hb")) == 1 and not (tmp_path / "elsewhere").exists()
    _refused(bench, "SYMLINK_REJECTED")


@pytest.mark.parametrize("option", ["--target-ready-seconds=0", "--target-reset-seconds=-1", "--target-stop-seconds=-1", "--no-such-option",
                                    "--fuzzer-image=--privileged"])
def test_option_values_that_make_no_sense_are_a_usage_error(bench, option):
    with pytest.raises(SystemExit) as caught:
        bench.run("", option)
    assert caught.value.code == 2 and bench.calls() == []


COMPONENTS = [{"Name": "Engine"}]


@pytest.mark.parametrize("server, options, untested", [
    ({"Components": COMPONENTS}, [], []),
    ({"Components": [{"Name": "Podman Engine"}]}, [], ["not Docker Engine (Podman?)"]),
    ({}, [], ["not Docker Engine (Podman?)"]),
    ({"Components": COMPONENTS}, ["name=rootless"], ["rootless mode"]),
    ({"Components": COMPONENTS}, ["name=selinux"], ["SELinux"]),
])
def test_an_engine_that_was_not_tested_needs_one_option(bench, monkeypatch, server, options, untested):
    monkeypatch.setattr(qpt, "Path", lambda name: bench.base / "no-selinux" if "selinux" in str(name) else Path(name))
    bench.save(version={"Version": "1", **server}, info={"SecurityOptions": options})
    if untested:
        with pytest.raises(qpt.EngineError, match="--allow-untested-engine") as caught:
            qpt.check_engine(False)
        assert caught.value.code == "ENGINE_NOT_TESTED"
    assert qpt.check_engine(True)["untested"] == untested


def _facts(**changes):
    facts = {
        "Image": APP_ID, "Mounts": [], "Config": {"Labels": {"a": "b"}, "Healthcheck": None},
        "HostConfig": {"NetworkMode": "container:h", "PidMode": "", "UsernsMode": "", "IpcMode": "private", "AutoRemove": False,
                       "RestartPolicy": {"Name": "no"}, "Init": True, "Privileged": False, "VolumesFrom": None}}
    for name, value in changes.items():
        part = facts["HostConfig"] if name in facts["HostConfig"] else facts["Config"] if name in facts["Config"] else facts
        part[name] = value
    return facts


@pytest.mark.parametrize("change, what", [
    ({}, None), ({"NetworkMode": "bridge"}, "network"), ({"PidMode": "host"}, "PID"), ({"UsernsMode": "host"}, "user namespace"),
    ({"IpcMode": "container:x"}, "IPC"), ({"IpcMode": "host"}, "IPC"), ({"RestartPolicy": {"Name": "always"}}, "restart"),
    ({"AutoRemove": True}, "removal"), ({"Init": False}, "init"), ({"Init": None}, "init"), ({"Privileged": True}, "privileged"),
    ({"VolumesFrom": ["x"]}, "volumes"), ({"Image": "sha256:other"}, "image"), ({"Healthcheck": {"Test": ["CMD", "x"]}}, "health"),
    ({"Labels": {"a": "c"}}, "labels"), ({"Labels": None}, "labels"),
])
def test_the_created_container_is_what_counts(change, what):
    wrong = qpt.check_target(_facts(**change), "h", APP_ID, {"a": "b"}, ("/var/run/docker.sock",))
    assert (wrong == []) if what is None else (len(wrong) == 1 and what in wrong[0])


def test_every_way_to_the_socket_is_found(bench, tmp_path):
    place = tmp_path / "run"
    place.mkdir()
    (place / "docker.sock").touch()
    (tmp_path / "link").symlink_to(place)
    (tmp_path / "other").symlink_to(place / "docker.sock")
    (place / "near").mkdir()
    sockets = (str(tmp_path / "link/docker.sock"),)
    bench.save(volumes={"named": {"device": str(place), "o": "bind"}, "plain": None})

    def wrong(kind, source):
        name = {"Name": source} if kind == "volume" else {}
        return qpt.check_mounts({"Mounts": [{"Type": kind, "Source": source, "Destination": "/x", "RW": True, **name}]}, sockets)

    for source in (place / "docker.sock", place, tmp_path, "/", tmp_path / "link", tmp_path / "other", "/proc", "/proc/1/root", "/proc/../proc"):
        assert wrong("bind", str(source)), source
    assert wrong("volume", "named")
    for source in (place / "near", "/usr", tmp_path / "missing", tmp_path / "missing/x"):
        assert not wrong("bind", str(source)), source
    assert not wrong("volume", "plain")


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root can look everywhere")
def test_a_path_that_only_the_engine_can_follow_is_refused(bench, tmp_path):
    (tmp_path / "closed").mkdir()
    (tmp_path / "closed/run").symlink_to("/run")
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    bench.save(volumes={"named": {"device": str(tmp_path / "closed/run"), "o": "bind"}})
    (tmp_path / "closed").chmod(0)
    try:
        for mount in ({"Type": "bind", "Source": str(tmp_path / "closed/run")}, {"Type": "volume", "Name": "named"},
                      {"Type": "bind", "Source": str(tmp_path / "loop")}):
            found = qpt.check_mounts({"Mounts": [{**mount, "Destination": "/x", "RW": False}]}, qpt.ENGINE_SOCKETS)
            assert len(found) == 1 and "the mount at /x leads where this user cannot look" in found[0], mount
    finally:
        (tmp_path / "closed").chmod(0o700)


def test_a_target_cannot_write_to_the_directories_of_its_job(bench, tmp_path):
    (tmp_path / "state").mkdir()
    for source, mode, code in ((tmp_path, "", 1), (tmp_path / "job", "", 1), (tmp_path / "job.target", "", 1), (tmp_path / "state", "", 1),
                               (tmp_path, ":ro", 0)):
        line = ["docker", "run", "-v", f"{source}:/x{mode}", APP]
        assert bench.run(GO_ON, "--state-dir", str(tmp_path / "state"), line=line) == code, (source, mode)
        assert not code or (bench.report()["error_code"], "the mount at /x lets it write" in bench.report()["message"]) == ("TARGET_REFUSED", True)
        subprocess.run(["rm", "-rf", *map(str, bench.out.iterdir())], check=True)


def test_what_can_outlive_a_target():
    def kept(*mounts, **host):
        return qpt.kept_data({"Mounts": list(mounts), "HostConfig": {"Binds": ["db:/db"], "ReadonlyPaths": ["/proc/sys"], **host}})

    assert kept({"Type": "bind", "Destination": "/etc/app", "RW": False}, {"Type": "tmpfs", "Destination": "/t", "RW": True},
                {"Type": "volume", "Name": VOLUME, "Destination": "/scratch", "RW": True}, CapAdd=["SYS_PTRACE"]) == []
    assert kept({"Type": "bind", "Destination": "/data", "RW": True}, {"Type": "volume", "Name": "db", "Destination": "/db", "RW": True},
                Devices=[{"PathInContainer": "/dev/sdx"}], CapAdd=["CAP_NET_ADMIN", "all"], DeviceCgroupRules=["c 1:3 rwm"]) == [
        "bind at /data", "capability ALL", "capability NET_ADMIN", "device /dev/sdx", "devices c 1:3 rwm", "volume at /db"]
    assert kept(ReadonlyPaths=[]) == kept(ReadonlyPaths=None) == ["/proc/sys"]
    # Compose names its volumes in another place.
    volumes = [{"Type": "volume", "Name": name, "Destination": f"/{name[0]}", "RW": True} for name in (VOLUME, "db")]
    assert kept(*volumes, Binds=None, Mounts=[{"Type": "volume", "Source": "db", "Target": "/d"}, {"Type": "volume", "Target": "/f"}]) == ["volume at /d"]


def test_a_start_with_kept_data_is_not_called_clean(bench, tmp_path):
    (tmp_path / "data").mkdir()
    assert bench.run('ask("reset", "first_start")\nask("stop", "session_ended")\nreport()\n',
                     line=["docker", "run", "-v", f"{tmp_path}/data:/data", APP]) == 0
    assert bench.facts()["start_state"] == "unknown" and bench.facts()["kept_data"] == ["bind at /data"] and (tmp_path / "data").is_dir()


def test_the_identity_has_options_and_environment_but_not_the_holder(bench):
    def key(*line):
        assert bench.run('ask("reset", "first_start")\nask("stop", "session_ended")\nreport()\n', line=["docker", "run", *line]) == 0
        found = bench.facts()["options_sha256"]
        subprocess.run(["rm", "-rf", *map(str, bench.out.iterdir())], check=True)
        return found

    assert key("-e", "A=1", APP) == key("--name", "x", "--env=A=1", APP)
    assert len({key("-e", "A=1", APP), key("-e", "A=2", APP), key("-e", "A=1", APP, "-x"), key("-e", "A=1", "-h", "x", APP)}) == 4


# ---- what a killed command left ----


OWN = {"dead": "spt-qa-dead0000-", "live": "spt-qa-11110000-", "lost": "spt-qa-10570000-"}
USERS = ["users-copy", "users-image", "users-own"]
LIVE = [OWN["live"] + role for role in ("fuzzer", "holder", "target")]


def _dead_and_live(bench):
    dirs = {}
    for name in ("dead", "live"):
        dirs[name] = bench.base / name / "runner"
        dirs[name].mkdir(parents=True)
        fd = handshake.take_lock(dirs[name] / "lock")
        if name == "dead":
            os.close(fd)
        else:
            bench.lock = fd
        for role in ("holder", "target", "fuzzer"):
            bench.make(OWN[name] + role, role, dirs[name] / "lock")
    bench.make(OWN["lost"] + "target", "target", bench.base / "gone/runner/lock", job="lost")
    bench.make("users-own", "", "", labelled=False)
    # What docker commit makes of a target has its labels. An image can have any label.
    bench.make("users-copy", "target", dirs["dead"] / "lock")
    bench.make("users-image", "sidecar", dirs["dead"] / "lock")
    return dirs


def test_cleanup_removes_only_what_a_dead_command_left(bench, capfd):
    dirs = _dead_and_live(bench)
    assert qpt.main(["cleanup"]) == 1  # something is left that it does not dare to remove
    assert bench.left() == [OWN["lost"] + "target", *LIVE, *USERS]
    out = capfd.readouterr().out
    assert OWN["lost"] + "target" in out and "cleanup --job lost" in out and "users-" not in out
    assert [event["role"] for event in bench.events(dirs["dead"])] == ["fuzzer", "target", "holder"]
    assert (dirs["dead"] / "log-left-target.txt").read_text() == "output\n" and [path.name for path in dirs["live"].iterdir()] == ["lock"]
    assert qpt.main(["cleanup", "--job", "other"]) == 1 and OWN["lost"] + "target" in bench.left()
    assert qpt.main(["cleanup", "--job", "lost"]) == 0
    assert bench.left() == [*LIVE, *USERS]
    os.close(bench.lock)


def test_a_new_job_cleans_up_first_and_leaves_a_live_one_alone(bench):
    _dead_and_live(bench)
    assert bench.run(GO_ON) == 0
    assert bench.left() == [OWN["lost"] + "target", *LIVE, *USERS]
    os.close(bench.lock)


def test_a_copy_of_the_target_is_not_removed_at_the_end_of_the_job(bench):
    play = '''
import subprocess
ask("reset", "first_start")
labels = json.loads((target() / "facts.json").read_text())["Config"]["Labels"]
words = [word for name, value in labels.items() for word in ("--label", f"{name}={value}")]
subprocess.run(["docker", "create", "--name", "users-copy", *words, "copy:1"], check=True)
ask("stop", "session_ended")
report()
'''
    assert bench.run(play) == 0 and bench.left() == ["users-copy"]


def test_a_container_that_cannot_be_removed_does_not_stop_the_others(bench, monkeypatch, capfd):
    monkeypatch.setattr(qpt, "REMOVE_SECONDS", 0.2)
    _dead_and_live(bench)
    os.close(bench.lock)
    bench.save(stuck=["target"])
    assert qpt.main(["cleanup"]) == 1
    assert bench.left() == [OWN["lost"] + "target", OWN["live"] + "target", OWN["dead"] + "target", *USERS]
    assert "does not remove" in capfd.readouterr().out


def test_a_command_that_is_killed_is_cleaned_up_after_once_the_fuzzer_has_reported(bench):
    play = PLAY.format(commands=str(ROOT / "commands"), body=STOP_ON_TERM + "time.sleep(0.5)\nreport()\n")
    (bench.home / "play.py").write_text(play, encoding="utf-8")
    proc = subprocess.Popen([sys.executable, str(ROOT / "commands/qa_protocol_target.py"), *bench.words()],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while not (bench.home / "ready").exists():
        assert proc.poll() is None
        time.sleep(0.01)
    proc.kill()
    proc.wait()
    assert len(bench.left()) == 3
    assert qpt.main(["cleanup"]) == 0 and bench.left() == [] and bench.facts()["starts"] == 1
    # What it knew of its target is still there, and the next job says so instead of writing over it.
    assert [event["event"] for event in bench.events(bench.private / "runner")] == ["start"] + ["removed_after_a_kill"] * 3
    assert bench.run("") == 1


# --------------------------------------------------------------------------------------------------
# The line that starts the target today.
# --------------------------------------------------------------------------------------------------


def _images(*args, **_more):
    return APP_ID if args[:2] == ("image", "inspect") else ""


def _line(*words):
    line = target_line.read(["docker", "run", *words], _images)
    kept = [option for option in line._options if not option.startswith("--log-")]
    return kept, line.dropped, line.holder_options, [line.image, *line._command]


def test_a_docker_run_line_is_split_as_docker_does():
    kept, dropped, moved, command = _line(
        "-dit", "--name", "app", "--restart=always", "-p9000:9000", "-p=9001:9001", "-e", "MODE=a b", "-eX=$HOME", "-v", "/c:/etc/app:ro",
        "--cap-add", "SYS_PTRACE", "--read-only", "--ulimit", "core=-1", "--net", "bridge", "-h", "app1", "--add-host=db:10.0.0.9",
        "--sysctl", "net.core.somaxconn=9", "--sysctl=kernel.shmmax=1", "--init=false", "--health-cmd", "true", APP, "-p", "80", "--rm")
    assert kept == ["--interactive=true", "--tty=true", "--env=MODE=a b", "--env=X=$HOME", "--volume=/c:/etc/app:ro", "--cap-add=SYS_PTRACE",
                    "--read-only=true", "--ulimit=core=-1", "--sysctl=kernel.shmmax=1"]
    assert dropped == ["--detach", "--name", "--restart", "--publish", "--network", "--init", "--health-cmd"]
    assert moved == ["--hostname=app1", "--add-host=db:10.0.0.9", "--sysctl", "net.core.somaxconn=9"]
    assert command == [APP, "-p", "80", "--rm"]


def test_every_option_of_docker_run_has_one_place():
    assert not target_line.NO_VALUE & target_line.WITH_VALUE and len(target_line.NO_VALUE) == 14
    known = target_line.NO_VALUE | target_line.WITH_VALUE
    assert target_line.DROPPED | target_line.MOVED | target_line.REFUSED <= known and set(target_line.SHORT.values()) <= known
    for name in sorted(known):
        words = [f"--{name}"] if name in target_line.NO_VALUE else [f"--{name}", "v"]
        if name in target_line.REFUSED | {"network"}:
            with pytest.raises(qa_tools.QAToolError, match=f"--{name} is not possible"):
                _line(*words, APP)
            continue
        kept, dropped, moved, command = _line(*words, APP)
        places = [f"--{name}" in " ".join(kept) or name.startswith("log-"), dropped == [f"--{name}"], moved == [f"--{name}=v"]]
        assert places.count(True) == 1 and command == [APP], name


@pytest.mark.parametrize("words, what", [
    (["--use-api-socket", APP], "--use-api-socket is unknown"), (["-dz", APP], "-dz is unknown"), (["--network", "host", APP], "--network"),
    (["--net=app-net", APP], "--network"), (["--ipc=host", APP], "--ipc"), (["--ipc", "container:x", APP], "--ipc"),
    (["--label", "spt.qa-target.job=x", APP], "SPT's own"), (["--sysctl", "net.ipv4.tcp_max_tw_buckets=5", APP], "SPT sets"),
    (["-e", "=s3cret", APP], r"--env has no name$"), (["-d"], "no image"), ([], "no image"), (["-e"], "--env has no value"), (["-d", "--", "-x"], None),
])
def test_what_a_docker_run_line_cannot_have(words, what):
    if what is None:
        assert _line(*words)[3] == ["-x"]
        return
    with pytest.raises(qa_tools.QAToolError, match=what) as caught:
        _line(*words)
    assert caught.value.code == "TARGET_LINE_REFUSED"


def test_all_refusals_come_at_once_and_quote_no_value():
    with pytest.raises(qa_tools.QAToolError) as caught:
        _line("--privileged", "--pid=host", "--link", "secret-db", "--nope=secret", APP)
    text = str(caught.value)
    assert all(name in text for name in ("--privileged", "--pid", "--link", "--nope")) and "secret" not in text


def test_logs_are_limited_unless_the_line_says_how():
    limited = target_line.read(["docker", "run", APP], _images)._options
    assert limited == ["--log-driver=json-file", "--log-opt=max-size=16m", "--log-opt=max-file=2"]
    assert target_line.read(["docker", "container", "run", "--log-driver", "local", APP], _images)._options == ["--log-driver=local"]


@pytest.mark.parametrize("words", [[], ["podman", "run", APP], ["docker", "start", "app"], ["sh", "-c", "docker run x"], ["docker"]])
def test_other_lines_are_refused(words):
    with pytest.raises(qa_tools.QAToolError, match="docker run"):
        target_line.read(words, _images)


COMPOSE = {
    "name": "shop",
    "services": {"app": {
        "image": APP, "container_name": "shop-app", "depends_on": {"db": {"condition": "service_started"}}, "restart": "always",
        "ports": [{"target": 9000}], "networks": {"back": None}, "hostname": "app1", "extra_hosts": ["db.local=10.0.0.9"],
        "environment": {"PRICE": "a$$b"}, "healthcheck": {"test": ["CMD", "true"]}, "labels": {"team": "x"},
        "volumes": [{"type": "volume", "source": "data", "target": "/data"}], "deploy": {"restart_policy": {"condition": "any"}},
        "sysctls": {"net.core.somaxconn": "9", "kernel.shmmax": "1"}, "build": {"context": "."}, "command": None}},
    "networks": {"back": {}}, "volumes": {"data": {"name": "shop_data"}}}


def _compose(tmp_path, spec=None, words=("up", "-d", "app"), **config):
    said = json.dumps({**COMPOSE, **config, "services": {"app": {**COMPOSE["services"]["app"], **(spec or {})}}})
    line = target_line.read(["docker", "compose", "-f", "c.yaml", "--profile=x", *words],
                            lambda *args, **more: said if "config" in args else _images(*args) or "id")
    line.prepare(tmp_path, "spt-qa-1")
    return line


def test_a_compose_service_becomes_a_file_of_its_own(tmp_path):
    line = _compose(tmp_path)
    assert line.create(APP_ID, "h", {"spt.qa-target.lock": "/a$b"}, 5) == "id"
    file = json.loads((tmp_path / "compose.json").read_text(encoding="utf-8"))
    assert file["name"] == "spt-qa-1" and file["volumes"] == {"data": {"name": "shop_data"}} and "networks" not in file
    spec = file["services"]["app"]
    assert spec == {
        "image": APP_ID, "container_name": "spt-qa-1-target", "restart": "no", "init": True, "pull_policy": "never", "stop_grace_period": "0s",
        "healthcheck": {"disable": True}, "network_mode": "container:h", "environment": {"PRICE": "a$$b"}, "deploy": {}, "command": None,
        "labels": {"team": "x", "spt.qa-target.lock": "/a$$b"}, "volumes": COMPOSE["services"]["app"]["volumes"],
        "sysctls": {"kernel.shmmax": "1"}, "logging": {"driver": "json-file", "options": {"max-size": "16m", "max-file": "2"}}}
    assert line.not_started == ["db"] and set(line.dropped) == {"container_name", "depends_on", "healthcheck", "networks", "ports", "restart"}
    assert line.holder_options == ["--sysctl", "net.core.somaxconn=9", "--hostname=app1", "--add-host=db.local:10.0.0.9"]
    assert _compose(tmp_path).identity() == line.identity() != _compose(tmp_path, {"environment": {"PRICE": "1"}}).identity()
    assert _compose(tmp_path, volumes={"data": {"name": "another"}}).identity() != line.identity()
    assert (tmp_path / "compose.json").stat().st_mode & 0o077 == 0


def test_an_image_name_that_is_an_option_is_refused(tmp_path):
    line = target_line.read(["docker", "run", "--", "--help"], _images)
    for take_over in (lambda: line.prepare(tmp_path, "spt-qa-1"), lambda: _compose(tmp_path, {"image": "--help"})):
        with pytest.raises(qa_tools.QAToolError, match="image name") as caught:
            take_over()
        assert caught.value.code == "TARGET_LINE_REFUSED"


def test_a_service_that_is_only_built_has_the_image_name_of_its_project(tmp_path):
    assert _compose(tmp_path, {"image": None}).image == "shop-app"


@pytest.mark.parametrize("spec", [
    {"privileged": True}, {"pid": "host"}, {"ipc": "service:db"}, {"ipc": "host"}, {"network_mode": "host"}, {"network_mode": "service:db"},
    {"userns_mode": "host"}, {"volumes_from": ["db"]}, {"links": ["db"]}, {"scale": 2}, {"deploy": {"replicas": 3}}, {"provider": {"type": "x"}},
    {"post_start": [{"command": "x"}]}, {"labels": {"spt.x": "1"}}, {"sysctls": {"net.ipv4.ip_local_reserved_ports": "1"}},
])
def test_what_a_compose_service_cannot_have(tmp_path, spec):
    with pytest.raises(qa_tools.QAToolError) as caught:
        _compose(tmp_path, spec)
    assert caught.value.code == "TARGET_LINE_REFUSED"


@pytest.mark.parametrize("words", [("up", "-d"), ("up", "app", "db"), ("start", "app"), ("up", "--build", "app"), ("up", "--scale", "app=2", "app"),
                                   ("--parallel", "3", "up", "app"), ("-f",)])
def test_what_a_compose_line_cannot_have(tmp_path, words):
    with pytest.raises(qa_tools.QAToolError) as caught:
        _compose(tmp_path, words=words)
    assert caught.value.code == "TARGET_LINE_REFUSED"


def test_a_job_with_compose(bench):
    bench.save(compose=COMPOSE)
    assert bench.run(GO_ON, line=["docker", "compose", "-f", "compose.yaml", "up", "-d", "app"]) == 0, (bench.home / "play.log").read_text()
    facts = bench.facts()
    assert facts["started_with"] == "docker compose" and facts["services_not_started"] == ["db"] and facts["starts"] == 3
    assert bench.left() == [] and len([call for call in bench.calls("compose") if "up" in call]) == 4
    used = json.loads((bench.home / "compose-used.json").read_text())["services"]["app"]["labels"]
    assert used["spt.qa-target.role"] == "target"


@pytest.mark.parametrize("form", ["job_answers.beat", "dict"], ids=["of today", "of 1.0"])
def test_a_dashboard_has_the_numbers_and_the_summary_comes_after_it(bench, monkeypatch, capfd, form):
    import live_screen

    monkeypatch.setattr(qa_tools, "campaign_progress", live_screen.LiveProgress)
    monkeypatch.setattr(live_screen, "in_front", lambda: True)
    monkeypatch.setattr(live_screen.termios, "tcgetattr", lambda _: (_ for _ in ()).throw(OSError))
    monkeypatch.setenv("TERM", "xterm")
    table = "  Time          Cases  Cases/s\n  0:05 of 1:00    480       96\n"
    bench.save(output="the report\n", said=table + "A line \x1b[2J of the fuzzer\n# The summary\n", said_late=True)
    beat = {"timestamp": "2026-01-01T00:00:00Z", "state": "running", "elapsed_seconds": 5.0, "test_case_count": 480, "failure_count": 0}
    play = f'''
beats = HOME.parent / "job/heartbeat.json"
qa_tools.write_json_atomic(beats, {form}({beat!r}))
time.sleep(1.6)
qa_tools.write_json_atomic(beats, {form}({({**beat, "state": "completed"})!r}))
(HOME / "say").touch()
'''
    assert bench.run(play + GO_ON) == 0, (bench.home / "play.log").read_text()
    shown = capfd.readouterr().err
    before, _, rest = shown.partition("\x1b[?1049h")
    dashboard, _, after = rest.partition("\x1b[?1049l")
    assert "RUNNING" in dashboard and f"{APP}, port 9000" in dashboard and qa_tools.dashboard is None
    assert "# The summary" in after and "A line ?[2J of" in after and "0:05 of" not in shown


@pytest.fixture
def started(monkeypatch):
    """What main() would start, without an engine."""
    calls = []
    monkeypatch.setattr(qpt, "run", lambda args, words, line: calls.append((args, words)) or 0)
    return calls


def test_the_settings_of_the_project_reach_the_target_and_the_fuzzer(tmp_path, started, capsys):
    (tmp_path / "spt.toml").write_text(
        '[protocol]\ntimeout = "3d"\nrecord = "off"\n[protocol-target]\ntarget-ready-seconds = "5m"\ntarget-memory-mb = 2048\n')
    common = ["run", "--fuzzer-image", "x", "--artifacts-dir", str(tmp_path / "out")]
    workspace = ["--workspace", str(tmp_path)]
    assert qpt.main([*common, *workspace, "--target-memory-mb", "7", "--port", "9", "--record", "on", "--", "docker", "run", "y"]) == 0
    args, words = started.pop()
    assert (args.target_ready_seconds, args.target_memory_mb) == (300, 7)
    assert words == ["--settings=none", "--timeout=3d", "--record=off", "--port", "9", "--record", "on"]
    parsed = qpt.qa_protocol.parser_and_settings()[0].parse_args(["run", *words])
    assert (parsed.timeout, parsed.record) == (259200, "on")
    said = capsys.readouterr().err
    assert "target-ready-seconds 5m. The command line replaces target-memory-mb." in said
    assert "timeout 3d. The command line replaces record." in said
    # Without --workspace there is no project, and an image from before the settings gets no new option.
    assert qpt.main([*common, "--port", "9", "--", "docker", "run", "y"]) == 0
    args, words = started.pop()
    assert args.target_ready_seconds == 60 and words == ["--port", "9"]
    # The fuzzer sees the folder too, and must not take the file from there.
    assert qpt.main([*common, *workspace, "--settings", "none", "--port", "9", "--", "docker", "run", "y"]) == 0
    args, words = started.pop()
    assert args.target_ready_seconds == 60 and words == ["--settings=none", "--port", "9"]


def test_a_file_in_another_workspace_of_the_host_does_not_count(tmp_path, monkeypatch):
    (tmp_path / "spt.toml").write_text('[protocol]\ntimeout = "1h"\n')
    monkeypatch.setenv("WORKSPACE", str(tmp_path))
    monkeypatch.setenv("JOB_ID", "j1")

    class Seen(Exception):
        pass

    def runner(args, fuzzer, words):
        raise Seen(fuzzer.timeout, words)

    monkeypatch.setattr(qpt, "Runner", runner)
    with pytest.raises(Seen) as seen:
        qpt.main(["run", "--fuzzer-image", "x", "--artifacts-dir", str(tmp_path / "out"), "--port", "9", "--", "docker", "run", "y"])
    assert seen.value.args == (0, ["--port", "9"])


def test_a_replay_takes_the_settings_that_it_is_given(tmp_path, started, capsys):
    path = tmp_path / "spt.toml"
    path.write_text('[protocol]\ntimeout = "3d"\n[protocol-replay]\nattempts = 9\ntimeout = "2h"\n')
    common = ["replay", "--from-job", str(tmp_path), "--fuzzer-image", "x", "--artifacts-dir", str(tmp_path / "out")]
    assert qpt.main([*common, "--settings", str(path), "--attempts", "4", "--", "docker", "run", "y"]) == 0
    args, words = started.pop()
    assert words == ["--attempts=9", "--timeout=2h", "--attempts", "4"]
    seen = ["--port", "9", "--protocol", "p", "--from-job", "x", "--target-container", "y"]
    parsed = qpt.qa_protocol.parser_and_settings()[0].parse_args(["replay", *seen, *words])
    assert (parsed.attempts, parsed.timeout) == (4, 7200)
    assert "attempts 9" not in (said := capsys.readouterr().err) and "timeout 2h. The command line replaces attempts." in said
    for extra in ([], ["--settings", "none"]):
        assert qpt.main([*common, *extra, "--", "docker", "run", "y"]) == 0 and started.pop()[1] == []
    with pytest.raises(SystemExit) as stopped:
        qpt.main([*common, "--settings", str(tmp_path / "gone.toml"), "--", "docker", "run", "y"])
    assert stopped.value.code == 2 and started == [] and "there is no settings file" in capsys.readouterr().err


def test_a_mistake_in_the_settings_starts_no_target(tmp_path, started, capsys):
    (tmp_path / "spt.toml").write_text('[protocol]\ntimeuot = "3d"\n')
    with pytest.raises(SystemExit) as stopped:
        qpt.main(["run", "--fuzzer-image", "x", "--artifacts-dir", str(tmp_path / "out"), "--workspace", str(tmp_path), "--", "docker"])
    assert stopped.value.code == 2 and started == [] and "Did you mean timeout?" in capsys.readouterr().err
