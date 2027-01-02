"""Fuzzing on several cores: how many, what each does, and one result. The engines are small fakes here.
tests/containers/qualify_qa.py checks the real ones."""

from __future__ import annotations

import errno
import fcntl
import functools
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import jobs
import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "commands"))

import cores  # noqa: E402
import crash_report  # noqa: E402
import engine_options  # noqa: E402
import fuzz_cores  # noqa: E402
import job_answers  # noqa: E402
import qa_native  # noqa: E402
import qa_tools  # noqa: E402

GB = 1 << 30


def write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A machine with 8 CPUs, 16 GB of memory, 10 of them free, and no limit for this container."""
    monkeypatch.setattr(cores, "CGROUP", tmp_path / "cgroup")
    monkeypatch.setattr(cores, "PROC", tmp_path / "proc")
    monkeypatch.setattr(os, "cpu_count", lambda: 8)
    monkeypatch.setattr(os, "sched_getaffinity", lambda _pid: set(range(8)), raising=False)
    write(tmp_path, {"proc/meminfo": f"MemTotal: {16 << 20} kB\nMemFree: 1 kB\nMemAvailable: {10 << 20} kB\n",
                     "proc/self/cgroup": "0::/\n"})
    return tmp_path


def test_without_a_limit_the_default_is_half_of_the_machine(machine):
    assert fuzz_cores.usable_cpus() == (8, 8)
    half = fuzz_cores.plan("half", 100 << 20)
    assert (half.cores, half.short) == (4, "")
    assert half.text.startswith("It uses 4 of 8 CPU cores, with one fuzzing process on each. --cores all")
    advice = "If you also use this machine, --cores half keeps it usable."
    assert advice not in half.text
    whole = fuzz_cores.plan("all", 100 << 20)
    assert whole.cores == 8 and advice in whole.text and advice in fuzz_cores.plan("5", 100 << 20).text
    assert fuzz_cores.plan("3", 100 << 20).cores == 3
    more = fuzz_cores.plan("12", 100 << 20)
    assert (more.cores, more.short) == (8, "12 cores were wanted, and this job may use 8.")


LIMITS = {
    "version 2": {
        "cgroup/cpu.max": "250000 100000\n", "cgroup/memory.max": f"{4 * GB}\n", "cgroup/memory.current": f"{2 * GB}\n",
        "cgroup/memory.stat": f"anon 5\ninactive_file {GB}\n", "cgroup/memory.events": "low 0\noom 3\noom_kill 2\n",
    },
    "version 1": {
        "proc/self/cgroup": "4:memory:/docker/abc\n3:cpu,cpuacct:/docker/abc\n",
        "cgroup/cpu/cpu.cfs_quota_us": "250000\n", "cgroup/cpu/cpu.cfs_period_us": "100000\n",
        "cgroup/memory/memory.limit_in_bytes": f"{4 * GB}\n", "cgroup/memory/memory.usage_in_bytes": f"{2 * GB}\n",
        "cgroup/memory/memory.stat": f"inactive_file 7\ntotal_inactive_file {GB}\n",
        "cgroup/memory/memory.oom_control": "oom_kill_disable 0\nunder_oom 0\noom_kill 2\n",
    },
    "version 2, limited by its parent": {
        "proc/self/cgroup": "0::/slice/job\n", "cgroup/slice/job/cpu.max": "max 100000\n", "cgroup/slice/cpu.max": "250000 100000\n",
        "cgroup/slice/job/memory.max": "max\n", "cgroup/slice/job/memory.current": "5\n",
        "cgroup/slice/memory.max": f"{4 * GB}\n", "cgroup/slice/memory.current": f"{GB}\n",
        "cgroup/slice/job/memory.events": "oom_kill 2\n",
    },
}


@pytest.mark.parametrize("files", LIMITS.values(), ids=LIMITS)
def test_the_limits_of_a_container_count(machine, files):
    write(machine, files)
    assert fuzz_cores.usable_cpus() == (2, 8)
    assert fuzz_cores.memory() == {"limit": 4 * GB, "used": GB, "free": 3 * GB}
    assert fuzz_cores.killed_for_memory() == 2
    # Such a container already has its share, so the default is all of it.
    plan = fuzz_cores.plan("half", GB)
    assert (plan.cores, plan.free_bytes) == (2, 3 * GB)
    assert "It uses 2 of 2 CPU cores that this container may use" in plan.text


def test_a_limit_without_a_number_is_none(machine):
    write(machine, {"cgroup/cpu.max": "max 100000\n", "cgroup/memory.max": "max\n", "cgroup/memory.current": f"{GB}\n",
                    "cgroup/cpu/cpu.cfs_quota_us": "-1\n", "cgroup/cpu/cpu.cfs_period_us": "100000\n"})
    assert fuzz_cores.usable_cpus() == (8, 8)
    assert fuzz_cores.memory() == {"used": GB, "free": 10 * GB}
    assert fuzz_cores.killed_for_memory() is None


def test_the_faster_builds_need_less_memory(machine):
    plan = fuzz_cores.plan("all", 4 * GB, GB)
    assert plan.cores == 7 and plan.short.startswith("Memory for 7 fuzzing processes: the first needs about 4.0 GB and each other one 1.0 GB, and 10.0 GB")
    assert fuzz_cores.plan("all", 4 * GB, GB // 2).cores == 8
    assert fuzz_cores.plan("all", 11 * GB, GB).cores == 1


def test_less_than_one_cpu_and_too_little_memory_still_leave_one_process(machine):
    plan = fuzz_cores.plan("all", 4 * GB)
    assert plan.cores == 2 and plan.short == "Memory for 2 fuzzing processes: each needs about 4.0 GB, and 10.0 GB is free. 8 were wanted."
    plan = fuzz_cores.plan("4", 11 * GB)
    assert plan.cores == 1 and plan.short.startswith("Memory for not even one fuzzing process")
    write(machine, {"cgroup/cpu.max": "50000 100000\n"})
    assert fuzz_cores.usable_cpus() == (1, 8) and fuzz_cores.plan("half", 0).cores == 1


@pytest.mark.parametrize("cores", ["0", "-1", "1025", "2.5", "", "ALL", "10000"])
def test_what_is_no_number_of_cores(cores):
    with pytest.raises(qa_tools.QAToolError) as error:
        fuzz_cores.check_cores(cores)
    assert error.value.code == "BAD_CORES"


@pytest.mark.parametrize(("line", "options", "cores"), [
    ("", [], "half"), ("cores = 6", [], "6"), ('cores = "all"', [], "all"), ("cores = 6", ["--cores", "2"], "2")])
def test_the_number_of_cores_can_come_from_the_settings_file(tmp_path, monkeypatch, line, options, cores):
    monkeypatch.setenv("JOB_ID", "job")
    (tmp_path / "spt.toml").write_text(f"[fuzz]\n{line}\n")
    assert qa_native._parse_args(["fuzz", "--engine", "afl", "--workspace", str(tmp_path), *options]).cores == cores


def test_the_memory_of_a_target_is_measured(tmp_path):
    seeds = [tmp_path / "small", tmp_path / "large"]
    for size, seed in enumerate(seeds, 1):
        seed.write_bytes(b"x" * size)
    program = "import sys,time; n=len(open(sys.argv[1]).read()); b=bytearray(n*40000000); time.sleep(n==1 and 30)"
    began = time.monotonic()
    took = fuzz_cores.target_bytes(lambda name: [sys.executable, "-c", program, name], seeds, {}, tmp_path / "work")
    # The small one never ends by itself. Linux counts at least the memory of the program that starts another one.
    assert 80_000_000 <= took < max(160_000_000, 1024 * resource.getrusage(resource.RUSAGE_SELF).ru_maxrss + 20_000_000) and time.monotonic() - began < 8


def test_each_process_has_its_own_job():
    jobs = [fuzz_cores.afl_job(number) for number in range(64)]
    assert jobs[0][1:] == ([], {})  # -M goes its own way
    assert len({(tuple(options), tuple(env)) for _, options, env in jobs[1:16]}) >= 14
    assert jobs[1][1] == ["-p", "fast", "-P", "explore"]
    share = [sum(test(options, env) for _, options, env in jobs[1:]) / 63 for test in (
        lambda _o, env: "AFL_DISABLE_TRIM" in env, lambda o, _e: "explore" in o[2:], lambda o, _e: "exploit" in o[2:], lambda o, _e: "-Z" in o)]
    assert share == pytest.approx([0.6, 0.4, 0.2, 0.1], abs=0.03)
    # The target, usually with a sanitizer, on the first. CMPLOG on two at most.
    assert [fuzz_cores.build_for(n, ("plain", "cmplog")) for n in range(10)] == [
        "", "cmplog", "plain", "plain", "plain", "plain", "plain", "plain", "cmplog", "plain"]
    assert [fuzz_cores.build_for(n, ("cmplog",)) for n in range(4)] == ["", "cmplog", "", ""]
    assert [fuzz_cores.build_for(n, ()) for n in range(4)] == ["", "", "", ""]
    assert fuzz_cores.afl_job(1, "cmplog")[1][-2:] == ["-c", "0"]
    assert fuzz_cores.afl_job(8, "cmplog")[1][-4:] == ["-c", "0", "-l", "2AT"]


def workers_of(tmp_path, *scripts):
    return [fuzz_cores.Worker(fuzz_cores.name_of(number), "", ["/bin/bash", "-c", script], {"PATH": "/usr/bin:/bin"}, tmp_path,
                              tmp_path / f"{number}.log") for number, script in enumerate(scripts)]


FOREVER = "trap 'exit 0' TERM; while :; do sleep 0.05; done"
RUN = {"cancel_event": None, "heartbeat": None, "heartbeat_interval": 1.0, "grace_seconds": 1.0}


def test_one_process_ends_and_the_others_go_on(tmp_path):
    workers = workers_of(tmp_path, "exit 7", FOREVER, "trap '' TERM; while :; do sleep 0.05; done")
    began = time.monotonic()
    assert fuzz_cores.run(workers, timeout=1.5, **RUN) == (True, False)
    assert 1.5 <= time.monotonic() - began < 5
    assert [(w.exit_code, w.by_itself, w.killed) for w in workers] == [(7, True, False), (0, False, False), (-9, False, True)]


def test_a_log_is_made_shorter_each_time_that_it_has_grown(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_cores, "THIN_LOG_BYTES", 100)
    workers = workers_of(tmp_path, "head -c 150 /dev/zero; sleep 1.5; head -c 50 /dev/zero; sleep 1.5; head -c 60 /dev/zero; sleep 9",
                         "echo short; sleep 9")
    seen = []

    def thin(log):
        seen.append((log.name, log.stat().st_size))
        os.truncate(log, 10)

    fuzz_cores.run(workers, timeout=5, thin_log=thin, **RUN)
    # From 10 bytes on, 50 more are not enough, and 110 are.
    assert seen == [("0.log", 150), ("0.log", 120)]


def test_a_log_that_lost_its_start_is_made_shorter_again(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_cores, "THIN_LOG_BYTES", 100)
    monkeypatch.setattr(qa_tools, "KEPT_LOG_BYTES", 50)
    monkeypatch.setattr(qa_tools, "MAX_TARGET_LOG_BYTES", 1000)
    seen = []
    workers = workers_of(tmp_path, "head -c 1200 /dev/zero; sleep 1.5; head -c 400 /dev/zero; sleep 9")
    fuzz_cores.run(workers, timeout=3.5, thin_log=lambda log: seen.append(log.stat().st_size), **RUN)
    kept = 50 + len(qa_tools.LOG_TRIMMED) + 1
    assert seen == [1200, kept + 400]


def test_a_log_is_made_shorter_before_its_start_is_left_out(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_cores, "THIN_LOG_BYTES", 100)
    monkeypatch.setattr(qa_tools, "KEPT_LOG_BYTES", 50)
    monkeypatch.setattr(qa_tools, "MAX_TARGET_LOG_BYTES", 1000)
    workers = workers_of(tmp_path, "head -c 700 /dev/zero; sleep 1.5; head -c 400 /dev/zero; sleep 9")
    # 700 bytes would have to double first, and at 1,000 the start goes.
    fuzz_cores.run(workers, timeout=3.5, thin_log=lambda log: os.truncate(log, 700), **RUN)
    assert workers[0].log.read_bytes() == bytes(700)


def test_a_process_that_ended_is_started_again_if_that_helps(tmp_path):
    mark = tmp_path / "mark"
    workers = workers_of(tmp_path, f"echo run; [ -e {mark} ] || {{ touch {mark}; exit 3; }}; {FOREVER}", "exit 4")
    fuzz_cores.run(workers, timeout=3.5, start_again=lambda w: w is workers[0], **RUN)
    assert [(w.exit_code, w.by_itself, w.ends, w.starts) for w in workers] == [(0, False, ["exit code 3"], 2), (4, True, [], 1)]
    assert workers[0].log.read_text() == f"run\n\n{fuzz_cores.AGAIN}\nrun\n"

    worker = fuzz_cores.Worker("core-02", "", ["afl-fuzz", "-i", "seeds", "-o", "out"], {}, tmp_path, tmp_path / "log")
    assert fuzz_cores.go_on_afl(worker, tmp_path, fuzzing_started=True)
    assert not fuzz_cores.go_on_afl(worker, tmp_path, fuzzing_started=False)
    assert worker.command == ["afl-fuzz", "-i", "-", "-o", "out"] and worker.env == {"AFL_AUTORESUME": "1"}


def test_new_starts_wait_longer_each_time_but_never_stop(tmp_path):
    (worker,) = workers_of(tmp_path, "")
    waits = []
    for ran in (5, 5, 5, *[5] * 20, 700, 5):
        worker.began = time.monotonic() - ran
        fuzz_cores._start_later(worker)
        waits.append(round(worker.retry_at - time.monotonic()))
    assert waits[:3] == [2, 4, 8] and waits[22:] == [600, 0, 2]


def test_a_process_that_cannot_start_now_starts_later(tmp_path, monkeypatch):
    start, refused = fuzz_cores._start, []

    def without_memory(worker):
        if worker.name == "core-02" and not refused:
            refused.append(worker)
            raise OSError(12, "Cannot allocate memory")
        start(worker)

    monkeypatch.setattr(fuzz_cores, "_start", without_memory)
    workers = workers_of(tmp_path, FOREVER, f"echo here; {FOREVER}")
    assert fuzz_cores.run(workers, timeout=3.5, **RUN) == (True, False)
    assert refused and [(w.exit_code, w.failure) for w in workers] == [(0, ""), (0, "")] and workers[1].log.read_text() == "here\n"


def test_nothing_that_a_process_started_stays(tmp_path):
    # Like a target of AFL++: in a session of its own, so the process group of the engine does not have it.
    child = f"setsid bash -c 'echo $$ > {tmp_path}/$0; exec sleep 300' "
    workers = workers_of(tmp_path, child + "a & sleep 0.5; exit 1", child + "b & " + FOREVER)
    fuzz_cores.run(workers, timeout=1.5, **RUN)
    for name in "ab":
        pid = int((tmp_path / name).read_text())
        stat = Path(f"/proc/{pid}/stat")
        assert not stat.exists() or stat.read_text().rpartition(")")[2].split()[0] == "Z"


def test_all_end_with_the_one_that_found_a_bug_or_with_the_job(tmp_path):
    workers = workers_of(tmp_path, FOREVER, "sleep 0.3; exit 77")
    assert fuzz_cores.run(workers, timeout=20, end_all=lambda w: w.exit_code != 0, **RUN) == (False, False)
    assert [w.exit_code for w in workers] == [0, 77]

    workers, stop = workers_of(tmp_path, FOREVER, FOREVER, FOREVER), threading.Event()
    beats = []
    threading.Timer(0.6, stop.set).start()
    assert fuzz_cores.run(workers, timeout=20, **{**RUN, "cancel_event": stop, "heartbeat": beats.append,
                                                  "heartbeat_interval": 0.2}) == (False, True)
    assert [w.exit_code for w in workers] == [0, 0, 0] and len(beats) >= 2


def test_an_error_in_the_job_leaves_no_process_behind(tmp_path):
    workers = workers_of(tmp_path, FOREVER, FOREVER)

    def broken():
        raise RuntimeError

    with pytest.raises(RuntimeError):
        fuzz_cores.run(workers, timeout=20, main_ready=broken, **RUN)
    assert workers[0].exit_code is not None and workers[1].proc is None


def test_the_others_wait_for_the_main_process(tmp_path):
    ready = tmp_path / "ready"
    workers = workers_of(tmp_path, f"sleep 0.5; touch {ready}; {FOREVER}", f"test -e {ready} && echo there; {FOREVER}")
    fuzz_cores.run(workers, timeout=1.5, main_ready=ready.exists, **RUN)
    assert workers[1].log.read_text() == "there\n"


def test_the_cpu_time_of_a_process_has_that_of_its_targets(tmp_path):
    workers, meter, seen = workers_of(tmp_path, "bash -c 'while :; do :; done' & " + FOREVER, "exec sleep 9"), fuzz_cores.Meter(2), []
    fuzz_cores.run(workers, timeout=1.4, **{**RUN, "heartbeat_interval": 1.0, "heartbeat": lambda _t: seen.append(
        (meter.read(workers), *(w.cpu_percent for w in workers)))})
    whole, busy, idle = seen[0]
    # The machine is at least as busy as the job.
    assert whole["machine_cores"] == os.cpu_count() and 100 >= whole["machine_cpu_percent"] > 80 * busy / 100 / os.cpu_count()
    assert busy > 25 and idle < 10 and whole["cpu_percent"] == pytest.approx((busy + idle) / 2, abs=0.2)


def test_the_load_of_the_machine_is_read_from_the_kernel(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_cores, "PROC", tmp_path)

    def write_stat(user, idle, stolen):
        (tmp_path / "stat").write_text(f"cpu  {user} 0 100 {idle} 50 0 0 {stolen} 7 0\ncpu0 1 2\ncpu1 1 2\nintr 5\n")
    write_stat(1000, 1000, 0)
    meter = fuzz_cores.Meter(2)
    write_stat(1300, 1080, 20)  # 300 busy, 80 idle and 20 taken by another virtual machine
    fields = meter.read([])
    assert (fields["machine_cpu_percent"], fields["machine_cores"]) == (75.0, 2)
    (tmp_path / "stat").write_text("cpu")
    assert "machine_cpu_percent" not in meter.read([]) and "machine_cpu_percent" not in fuzz_cores.Meter(2).read([])


def test_the_edges_of_all_processes_are_counted_once(tmp_path):
    # 255: never reached. A map can be shorter than another.
    assert fuzz_cores._edges_seen([bytes([254, 255, 255, 255]), bytes([0, 255, 127]), bytes([255] * 4)]) == 2
    # Edges of different builds are never put together.
    workers = workers_of(tmp_path, "", "", "")
    numbers = fuzz_cores.AflNumbers(tmp_path / "out", workers)
    for worker, build, edges in zip(workers, ("", "plain", "plain"), ([0, 255, 255, 255, 255], [255, 0, 0, 255, 255], [255, 255, 0, 0, 255])):
        worker.build = build
        write(tmp_path, {f"out/{worker.name}/fuzzer_stats": "execs_done : 1\nedges_found : 1\n"})
        (tmp_path / "out" / worker.name / "fuzz_bitmap").write_bytes(bytes(edges))
    assert numbers.read()[1]["edges_found"] == 3


def test_a_campaign_whose_processes_all_ended_has_no_speed(tmp_path):
    workers = workers_of(tmp_path, "", "")
    numbers = fuzz_cores.AflNumbers(tmp_path / "out", workers)
    for worker in workers:
        write(tmp_path, {f"out/{worker.name}/fuzzer_stats": "execs_done : 500\nexecs_ps_last_min : 50.00\n"})
    speeds = []
    for running in ((True, True), (False, True), (False, False)):
        for worker, runs in zip(workers, running):
            worker.proc = object() if runs else None  # only asked whether there is one
        speeds.append(numbers.read()[1]["execs_per_second"])
    assert speeds == [100.0, 50.0, 0]
    assert numbers.read(last=True)[1]["execs_per_second"] == 100.0  # what the summary gives


def test_a_resumed_job_counts_only_its_own(tmp_path):
    def stats(runs, crashes, at, start=2000, speed="0.02"):
        write(tmp_path, {"out/default/fuzzer_stats": f"start_time : {start}\nlast_update : {at}\nexecs_done : {runs}\n"
                                                     f"execs_per_sec : {speed}\nexecs_ps_last_min : 0.00\n"
                                                     f"saved_crashes : {crashes}\nsaved_hangs : 4\n"})

    workers = workers_of(tmp_path, "")
    workers[0].name = "default"
    stats(9_000_000, 577, 1000, start=1)
    late = fuzz_cores.AflNumbers(tmp_path / "out", workers)
    numbers = fuzz_cores.AflNumbers(tmp_path / "out", workers)
    # AFL++ says a speed of nearly 0 here, because it tries its kept inputs again.
    for runs, crashes, at, speed in ((9_000_000, 577, 2000, None), (9_005_700, 577, 2010, 570.0), (9_011_400, 579, 2020, 570.0)):
        stats(runs, crashes, at)
        counts, details = numbers.read()
        assert (counts["exec_count"], numbers.job_runs()) == (runs, runs - 9_000_000)
        assert (workers[0].facts["crash_count"], workers[0].facts["hang_count"]) == (crashes - 577, 0)
        assert details.get("execs_per_second") == speed
    stats(9_100_000, 579, 2100, speed="333.0")  # after a minute its own number is good, also if this is the first look
    assert numbers.read()[1]["execs_per_second"] == late.read(last=True)[1]["execs_per_second"] == 333.0
    stats(9_100_500, 579, 2210, start=2200, speed="4900.0")  # the process died and was started again
    assert "execs_per_second" not in numbers.read()[1]  # nobody saw from what count it went on
    stats(9_101_000, 579, 2220, start=2200, speed="4900.0")
    assert (numbers.read()[1]["execs_per_second"], numbers.job_runs()) == (50.0, 101_000)
    # A process without earlier runs has AFL++'s own number.
    stats(50, 1, 2310, start=2300, speed="5.0")
    fresh = fuzz_cores.AflNumbers(tmp_path / "other", workers)
    write(tmp_path, {"other/default/fuzzer_stats": (tmp_path / "out/default/fuzzer_stats").read_text()})
    assert fresh.read()[1]["execs_per_second"] == 5.0
    numbers.read()
    assert (workers[0].facts["crash_count"], numbers.job_runs()) == (1, 50)


@pytest.mark.parametrize("value", ["x", None, [1], -5, True])
def test_a_state_with_a_count_that_is_none_is_refused(campaign, tmp_path, value):
    state = tmp_path / "state"
    write(state, {"campaign-state.json": json.dumps({"engine": "afl", "total_crash_count": value})})
    with pytest.raises(qa_tools.QAToolError) as refused:
        campaign("a", "1", state_dir=state, resume=True)
    assert refused.value.code == "STATE_CORRUPT"


# --- A whole campaign with fake engines ---

# Each process keeps two inputs of its own and a copy of the other's, and two crashes: one that all find, one of its own.
FAKE_AFL = """#!/bin/bash
out=""; name=default; prev=""
for a in "$@"; do
    [ "$prev" = -o ] && out="$a"
    [ "$prev" = -M ] || [ "$prev" = -S ] && name="$a"
    prev="$a"
done
d="$out/$name"
printf '%s\\n' "$@" > "$out/args-$name"
mkdir -p "$d/queue" "$d/crashes" "$d/hangs"
[ "$name" = default ] && touch "$d/is_main_node"
printf seed > "$d/queue/id:000000,time:0,execs:0,orig:seed0"
printf "own-$name" > "$d/queue/id:000001,src:000000,time:1,execs:1,op:havoc,rep:1,+cov"
printf other > "$d/queue/id:000002,sync:other,src:000001,+cov"
printf common > "$d/crashes/id:000000,sig:06,src:000000,time:1,execs:1,op:havoc,rep:1"
printf "bug-$name" > "$d/crashes/id:000001,sig:06,src:000000,time:1,execs:1,op:havoc,rep:1"
echo '[*] Entering queue cycle 1'
for i in 1 2 3 4; do echo "[*] Fuzzing test case #$i (3 total, state: in progress, run_time=0:00:00:0$i, cvg=1.00%)..."; done
runs=1000; [ "$2" = - ] && runs=$((1000 + $(sed -n 's/^execs_done : //p' "$d/fuzzer_stats")))
end() { printf "execs_done : $runs"'\\nexecs_per_sec : 50.0\\nsaved_crashes : 2\\nsaved_hangs : 0\\ncorpus_count : 3\\nedges_found : 9\\n' > "$d/fuzzer_stats"; }
end
case "$name" in "$DIES") exit 5;; esac
trap 'end; exit 0' TERM
while :; do sleep 0.05; done
"""
# The map of an input has an edge for each letter. The bug of core-03 reaches nothing that is new.
FAKE_SHOWMAP = """#!/bin/bash
for a in "$@"; do [ "$prev" = -o ] && map="$a"; prev="$a"; done
case "$(cat "$prev")" in
    common) printf '1:1\\n2:1\\n' > "$map";;
    bug-core-03) printf '2:7\\n' > "$map";;
    bug-default) printf '1:1\\n3:1\\n' > "$map";;
    huge*) printf '5:1\\n' > "$map";;
    late*) [[ "$*" = *"-t 1000 "* ]] && { printf '6:1\\n' > "$map"; exit 1; }; printf '6:1\\n7:1\\n' > "$map";;
    slow*) printf '8:1\\n' > "$map"; exit 1;;
    *) printf '4:1\\n' > "$map"; exit 0;;
esac
exit 2
"""


@pytest.fixture
def campaign(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, text in (("afl-fuzz", FAKE_AFL), ("afl-showmap", FAKE_SHOWMAP), ("target", "#!/bin/sh\n")):
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    monkeypatch.setattr(os, "cpu_count", lambda: 8)
    monkeypatch.setattr(fuzz_cores, "usable_cpus", lambda: (8, 8))
    monkeypatch.setattr(fuzz_cores, "memory", lambda: {"used": GB, "limit": 8 * GB, "free": 7 * GB})
    monkeypatch.setattr(qa_tools, "clean_env", lambda home, more=None, _old=qa_tools.clean_env: {
        **_old(home, more), "PATH": os.environ["PATH"], "DIES": os.environ.get("DIES", "")})
    monkeypatch.setenv("DIES", "none")

    def start(name, cores, *, engine="afl", target=bindir / "target", seconds=4, **more):
        out = tmp_path / name
        with (tmp_path / f"{name}.log").open("w", encoding="utf-8") as log:
            found, status = qa_tools.run_fuzz_native(
                engine, target_path=target, build_source=None, timeout_seconds=seconds,
                raw_dir=out / "raw", evidence_dir=out / "evidence", normalized_dir=out / "normalized",
                report_dir=out / "report", log_stream=log, job_id=name, cores=cores,
                heartbeat_file=out / "heartbeats.jsonl", heartbeat_interval=1.0,
                **{"corpus_dir": None, "allow_default_seed": True, "max_runs": None, **more})
        schema = json.loads((ROOT / "schemas/fuzz-campaign.schema.json").read_text(encoding="utf-8"))
        Draft7Validator(schema).validate(found)
        crashes = sorted(path.read_text() for path in (out / "evidence/crashes").iterdir())
        return found, crashes, out

    return start


def test_several_processes_give_one_result(campaign):
    found, crashes, out = campaign("job", "3")
    assert (found["cores"], found["cores_asked"], found["cores_usable"]) == (3, "3", 8)
    assert (found["exec_count"], found["engine_details"]["execs_per_second"]) == (3000, 150.0)
    # Two of the three "common" are copies, and core-03 found nothing new. core-02's did not crash again, so it is kept.
    assert crashes == ["bug-core-02", "bug-default", "common"]
    assert (found["crash_count"], found["duplicate_count"], found["limitations"]) == (3, 3, [])
    # Who reads the raw folder gets the same crashes.
    assert sorted(path.read_text() for path in (out / "raw/afl-out").glob("*/crashes/id*")) == crashes
    assert len(list((out / "raw/afl-out").glob("*/left-out-crashes/id*"))) == 3
    # The seed once, one input of each, and no copies.
    kept = sorted(path.read_text() for path in (out / "evidence/seeds").iterdir())
    assert kept == ["own-core-02", "own-core-03", "own-default", "seed"]
    for name in ("afl", "afl-core-02", "afl-core-03"):
        assert re.findall(r"#(\d)", (out / f"raw/{name}.log").read_text()) == ["1", "4"]  # the first of the minute and the last
    assert found["seed_count_out"] == len(kept)
    assert [(w["name"], w["exec_count"], w["ended_early"]) for w in found["workers"]] == [
        ("default", 1000, False), ("core-02", 1000, False), ("core-03", 1000, False)]
    listed = json.loads((out / "normalized/crashes.json").read_text())["crashes"]
    assert {item["found_by"] for item in listed} <= {"default", "core-02", "core-03"} and len(listed) == 3

    beats = jobs.beats(out / "heartbeats.jsonl")
    assert (beats[-1]["cores"], beats[-1]["exec_count"], beats[-1]["crash_count"]) == (3, 3000, 3)
    running = next(beat for beat in beats if beat.get("exec_count"))
    assert running["memory_limit_bytes"] == 8 * GB and running["memory_bytes"] == GB
    assert [w["state"] for w in running["workers"]] == ["running"] * 3 and running["workers"][1]["job"].startswith("schedule fast")

    args = {name: (out / f"raw/afl-out/args-{name}").read_text().split("\n") for name in ("default", "core-02", "core-03")}
    assert "-M" in args["default"] and all(args[name][args[name].index("-S") + 1] == name for name in ("core-02", "core-03"))
    assert "CPU cores: 3 of 8" in (out / "report/fuzz-summary.md").read_text()


def test_one_core_starts_afl_as_before(campaign):
    found, crashes, out = campaign("job", "1", seconds=2)
    args = (out / "raw/afl-out/args-default").read_text().split("\n")
    assert not {"-M", "-S", "-p"} & set(args)
    assert (found["cores"], found["duplicate_count"], crashes) == (1, 0, ["bug-default", "common"])


def test_the_campaign_goes_on_without_a_process_that_died(campaign, monkeypatch):
    monkeypatch.setenv("DIES", "default")
    found, crashes, out = campaign("job", "3")
    # The one that died was started again and counts on: 2,000 of its runs and 1,000 of each other one.
    assert found["exec_count"] == 4000 and "bug-default" in crashes and not found["ended_early"]
    # It was started again each time, after a longer wait, but always died.
    assert [w["ended_early"] for w in found["workers"]] == [True, False, False]
    assert [w["restart_count"] > 0 for w in found["workers"]] == [True, False, False]
    limit = found["limitations"][0]
    assert "and was started again" in found["limitations"][1]
    assert limit.startswith("The process default ended by itself after ") and "(exit code 5), and the others went on" in limit
    assert limit in (out / "report/fuzz-summary.md").read_text()
    # With its mark, no other process would take the place of the main one.
    assert not (out / "raw/afl-out/default/is_main_node").exists()


def test_a_campaign_goes_on_with_another_number_of_cores(campaign, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    before = 0
    for name, asked, total, seeds in (("a", "1", 1000, 2), ("b", "3", 4000, 4), ("c", "2", 6000, 4), ("d", "1", 7000, 4)):
        found, crashes, out = campaign(name, asked, seconds=3, state_dir=state, resume=True)
        saved = json.loads((state / "campaign-state.json").read_text())
        assert (found["cores"], saved["total_exec_count"], found["resumed"]) == (int(asked), total, name != "a")
        assert len({path.read_text() for path in (out / "evidence/seeds").iterdir()}) == seeds
        args = (state / "afl-state/args-default").read_text().split("\n")
        assert (args[1] == "-") == (name != "a")
        # On one core after several it is still a main process, so it takes what the others left.
        assert ("-M" in args) == (name != "a")
        # Both the state and the summary know what the earlier jobs saved.
        summary = (out / "report/fuzz-summary.md").read_text()
        # The speed next to the runs is their average. The 50 of each fake process is its speed at the end.
        average = qa_tools.rate_text(int(asked) * 1000 / found["engine_seconds"])
        assert f"- Executions: {int(asked) * 1000:,} ({average} per second)\n" in summary
        assert (f"- Earlier jobs of this campaign: {total - int(asked) * 1000:,} executions, {before} crashes and 0 hangs\n"
                in summary) == (name != "a")
        before += found["crash_count"]
        assert saved["total_crash_count"] == before > 0
        # Numbers of a process that took no part are not in the result.
        assert len(list((out / "raw/afl-out").glob("*/fuzzer_stats"))) == int(asked)
    # The one that was new in the second job started from what the first one knew.
    assert Path((state / "afl-state/args-core-03").read_text().split("\n")[1]).name == "resumed-corpus"


INPUTS = {f"id:{number:06d},src:000000,time:{number},execs:{number},op:havoc,rep:1": f"input {number}" for number in range(6)}


def moved_queue(folder, point):
    """What AFL++ leaves when it is killed as it goes on: queue renamed, some or all inputs linked back, some of _resume deleted."""
    old, queue = folder / "_resume", folder / "queue"
    write(queue, INPUTS)
    write(queue / ".state/deterministic_done", {next(iter(INPUTS)): ""})
    (folder / "fastresume.bin").write_text("by place in the queue")
    queue.rename(old)
    if point == "renamed":
        return
    queue.mkdir()
    linked = list(INPUTS)[:{"made": 0, "some linked": 3, "copy cut short": 3}.get(point, 6)]
    for name in linked:
        os.link(old / name, queue / name)
    if point == "copy cut short":
        (queue / linked[-1]).unlink()
        (queue / linked[-1]).write_text("inp")
    if point == "half deleted":
        shutil.rmtree(old / ".state")
        for name in linked[:4]:
            (old / name).unlink()


def after(point):
    """All inputs, and next to a copy that was cut short the whole one."""
    cut = list(INPUTS)[2]
    return {**INPUTS, cut: "inp", f"{cut},other-1": INPUTS[cut]} if point == "copy cut short" else INPUTS


def contents(queue):
    return {item.name: item.read_text() for item in queue.iterdir() if item.is_file()}


POINTS = ["renamed", "made", "some linked", "copy cut short", "all linked", "half deleted"]


@pytest.mark.parametrize("point", POINTS)
def test_inputs_come_back_after_a_kill_while_afl_moved_them(tmp_path, monkeypatch, point):
    moved_queue(tmp_path / "once", point)
    assert fuzz_cores.bring_back_inputs(tmp_path / "once")
    assert contents(tmp_path / "once/queue") == after(point)
    assert (tmp_path / "once/queue/.state/deterministic_done" / next(iter(INPUTS))).exists() == (point != "half deleted")
    assert sorted(path.name for path in (tmp_path / "once").iterdir()) == ["queue"]
    assert not fuzz_cores.bring_back_inputs(tmp_path / "once")

    # A second kill at any step of that. The next job does the rest.
    steps = [(owner, name, getattr(owner, name)) for owner, name in (
        (Path, "rename"), (Path, "replace"), (Path, "mkdir"), (os, "unlink"), (os, "rmdir"))]
    for allowed in range(100):
        folder, left = tmp_path / f"twice-{allowed}", [allowed]
        moved_queue(folder, point)

        def step(*args, _do, **more):
            if not left[0]:
                raise KeyboardInterrupt
            left[0] -= 1
            return _do(*args, **more)

        with monkeypatch.context() as patch:
            for owner, name, do in steps:
                patch.setattr(owner, name, functools.partialmethod(step, _do=do) if owner is Path else functools.partial(step, _do=do))
            try:
                fuzz_cores.bring_back_inputs(folder)
                break
            except KeyboardInterrupt:
                pass
        fuzz_cores.bring_back_inputs(folder)
        assert contents(folder / "queue") == after(point) and not (folder / "_resume").exists()
    assert allowed > 2


def test_inputs_of_both_folders_stay(tmp_path):
    # An older SPT began again with the seeds and left _resume. Both have grown, and a name can be there twice.
    long = "id:000004,orig:" + "x" * 240
    write(tmp_path / "_resume", {long: "old and long"})
    write(tmp_path / "queue", {long: "old"})
    write(tmp_path / "_resume", {"id:000000,orig:seed": "seed", "id:000001,src:000000": "old", "id:000002,src:000000": "only old"})
    write(tmp_path / "queue", {"id:000000,orig:seed": "seed", "id:000001,src:000000": "new", "id:000003,src:000000": "only new"})
    assert fuzz_cores.bring_back_inputs(tmp_path)
    assert contents(tmp_path / "queue") == {
        "id:000000,orig:seed": "seed", "id:000001,src:000000": "new", "id:000001,src:000000,other-1": "old",
        "id:000002,src:000000": "only old", "id:000003,src:000000": "only new", long: "old", long[:200] + ",other-1": "old and long"}


@pytest.mark.parametrize("cores", ["1", "3"])
@pytest.mark.parametrize("point", ["renamed", "some linked", "half deleted"])
def test_a_campaign_goes_on_after_a_kill_while_afl_moved_its_inputs(campaign, tmp_path, cores, point):
    state = tmp_path / "state"
    state.mkdir()
    campaign("a", cores, seconds=2, state_dir=state, resume=True)
    folders = [path for path in (state / "afl-state").iterdir() if path.is_dir()]
    assert len(folders) == int(cores)
    for folder in folders:
        moved_queue(folder, point)
    # A new campaign that takes the inputs of this one finds them too.
    assert {path.read_text() for path in qa_tools._campaign_inputs(state)[1]} >= set(INPUTS.values())
    found, _, out = campaign("b", cores, seconds=2, state_dir=state, resume=True)
    assert found["resumed"] and "began again" not in " ".join(found["limitations"]) and found["seed_count_in"] >= 6
    for folder in folders:
        assert (state / f"afl-state/args-{folder.name}").read_text().split("\n")[1] == "-"
        assert INPUTS.items() <= contents(folder / "queue").items() and not (folder / "_resume").exists()
    assert "They are back" in (tmp_path / "b.log").read_text()


def test_a_campaign_does_not_begin_again_without_a_word(campaign, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    campaign("a", "2", seconds=2, state_dir=state, resume=True)
    main, second = state / "afl-state/default", state / "afl-state/core-02"

    # Another job still runs AFL++ there, or the files can't be moved: nothing starts, and all stays where it is.
    moved_queue(main, "some linked")
    (state / "afl-state/args-default").unlink()
    lock = os.open(main, os.O_RDONLY)
    fcntl.flock(lock, fcntl.LOCK_EX)
    with pytest.raises(qa_tools.QAToolError) as refused:
        campaign("b", "2", seconds=2, state_dir=state, resume=True)
    os.close(lock)
    assert refused.value.code == "STATE_NOT_RECOVERED" and str(main / "_resume") in str(refused.value)
    assert INPUTS.items() <= contents(main / "_resume").items() and not (state / "afl-state/args-default").exists()

    # Without inputs of the main process, it goes on from those of another one.
    shutil.rmtree(main / "_resume")
    shutil.rmtree(main / "queue")
    found, _, _ = campaign("c", "2", seconds=2, state_dir=state, resume=True)
    assert found["resumed"] and Path((state / "afl-state/args-default").read_text().split("\n")[1]).name == "resumed-corpus"

    # Without any, it says that it begins again.
    for folder in (main, second):
        shutil.rmtree(folder / "queue")
    found, _, out = campaign("d", "2", seconds=2, state_dir=state, resume=True)
    said = [text for text in found["limitations"] if "began again with the seeds" in text]
    assert not found["resumed"] and len(said) == 1 and said[0] in (out / "report/fuzz-summary.md").read_text()


def test_a_process_that_died_as_it_went_on_keeps_its_inputs(tmp_path):
    worker = fuzz_cores.Worker("default", "", ["afl-fuzz", "-i", "seeds"], {}, tmp_path, tmp_path / "log")
    moved_queue(tmp_path / "default", "half deleted")
    assert fuzz_cores.go_on_afl(worker, tmp_path / "default", fuzzing_started=True)
    assert contents(tmp_path / "default/queue") == INPUTS and worker.command[2] == "-"
    moved_queue(tmp_path / "other", "half deleted")
    (tmp_path / "other/queue").rename(tmp_path / "elsewhere")
    (tmp_path / "other/queue").symlink_to(tmp_path / "elsewhere")
    assert not fuzz_cores.go_on_afl(worker, tmp_path / "other", fuzzing_started=True)
    assert "could not be brought back" in worker.failure


def test_a_killed_job_leaves_its_crashes_to_the_next(campaign, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    campaign("a", "2", seconds=3, state_dir=state, resume=True)
    folder = state / "afl-state/core-02"
    assert not list((state / "afl-state").glob("*/crashes/id*"))  # reported, so set aside
    # A second job: AFL++ was started again in it and renamed its folder. Then the whole job was killed.
    write(folder, {"crashes.2026-12-25-01:02:03/id:000009,sig:11,x": "bug-before-restart", "crashes/id:000010,sig:11,x": "bug-after"})
    saved = json.loads((state / "campaign-state.json").read_text())
    (state / "campaign-state.json").write_text(json.dumps({**saved, "last_stop_reason": "running"}))
    found, crashes, out = campaign("c", "1", seconds=3, state_dir=state, resume=True)
    assert {"bug-before-restart", "bug-after"} <= set(crashes)
    before, summary = saved["total_crash_count"], (out / "report/fuzz-summary.md").read_text()
    assert (f" executions, {before} crashes and 0 hangs reported. Killed jobs saved 2 crashes and 0 hangs more. They are part "
            "of this job's result\n") in summary
    now = json.loads((state / "campaign-state.json").read_text())["total_crash_count"]
    assert now == before + found["crash_count"]  # each one is counted once
    _, crashes, out = campaign("d", "2", seconds=3, state_dir=state, resume=True)
    assert not {"bug-before-restart", "bug-after"} & set(crashes)
    assert f" executions, {now} crashes and 0 hangs\n" in (out / "report/fuzz-summary.md").read_text()


def test_other_builds_get_the_other_cores(campaign, tmp_path):
    builds = {}
    for name in ("plain", "cmplog"):
        (tmp_path / name).mkdir()
        builds[name] = tmp_path / name / "target", tmp_path / name
        builds[name][0].write_text(f"#!/bin/sh\n# {name}\n")
        builds[name][0].chmod(0o755)
    state = tmp_path / "state"
    state.mkdir()
    found, _, _ = campaign("a", "3", variants=builds, state_dir=state, resume=True)
    assert [w["build"] for w in found["workers"]] == ["target", "cmplog", "plain"]
    args = {name: (state / f"afl-state/args-{name}").read_text().split("\n") for name in ("default", "core-02", "core-03")}
    assert str(builds["cmplog"][0]) in args["core-02"] and "-c" in args["core-02"]
    assert str(builds["plain"][0]) in args["core-03"] and "-c" not in args["core-03"]
    builds["plain"][0].write_text("#!/bin/sh\n# other\n")
    with pytest.raises(qa_tools.QAToolError) as error:
        campaign("b", "3", variants=builds, state_dir=state, resume=True)
    assert error.value.code == "RESUME_MISMATCH" and "its plain build" in str(error.value)


PLACES_TARGET = """#!/bin/bash
fail() {
    printf '==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\\n    #0 0x1 in %s /src/a.c:%s:1\\n    #1 0x2 in main /src/a.c:20:1\\nSUMMARY: AddressSanitizer: SEGV\\n' "$@" >&2
    kill -ABRT $$
}
case "$(cat "$1")" in common|bug-default) fail read_name 5;; bug-core-02) fail read_size 7;; bug-core-03) fail read_more 9;; esac
"""


def test_each_crash_of_afl_has_its_cause_and_none_in_another_place_is_left_out(campaign, tmp_path):
    (tmp_path / "bin/target").write_text(PLACES_TARGET)
    findings = []
    found, crashes, out = campaign("job", "3", findings=findings)
    # core-03's reaches no code that is new, so AFL++'s rule leaves it out. But it crashes in a place of its own.
    assert crashes == ["bug-core-02", "bug-core-03", "bug-default", "common"]
    assert (found["crash_count"], found["duplicate_count"], found["limitations"]) == (4, 2, [])
    assert sorted(path.read_text() for path in (out / "raw/afl-out").glob("*/left-out-crashes/id*")) == ["common", "common"]
    assert sorted((item["rule_id"], item["location"]["line_start"]) for item in findings) == [("crash-bad-access", line) for line in (5, 5, 7, 9)]
    listed = json.loads((out / "normalized/crashes.json").read_text())["crashes"]
    assert [item["run_again"] for item in listed] == ["crash"] * 4 and len({item["crash_key"]["value"] for item in listed}) == 3
    summary = (out / "report/fuzz-summary.md").read_text()
    assert "## Different bugs: 3\n" in summary and "Not listed here" not in summary and "| 2     | bad-access | a.c:5 " in summary
    logs = sorted(path.name for path in (out / "raw").glob("crash-*.log"))
    assert logs == sorted(f"crash-{item['sha256'][:16]}.log" for item in listed)  # none of the repeats
    assert {item["evidence"]["file"] for item in findings} == {f"raw/{name}" for name in logs}


def test_the_crashes_of_one_process_have_their_cause_too(campaign, tmp_path):
    (tmp_path / "bin/target").write_text(PLACES_TARGET.replace("common|", ""))  # that one does not come back
    found, crashes, out = campaign("job", "1", findings=[])
    assert crashes == ["bug-default", "common"] and found["crash_count"] == 2
    summary = (out / "report/fuzz-summary.md").read_text()
    assert "## Different bugs: 1, maybe more\n" in summary and "Not listed here: 1 of the saved crashes" in summary


def test_a_crash_that_there_was_no_time_to_look_at_is_said(campaign, tmp_path, monkeypatch):
    (tmp_path / "bin/target").write_text(PLACES_TARGET.replace("fail() {", "fail() {\n    sleep 30"))
    monkeypatch.setattr(fuzz_cores, "CAUSE_SECONDS", 0.5)
    began = time.monotonic()
    found, crashes, out = campaign("job", "3", findings=[])
    assert time.monotonic() - began < 15 and crashes == ["bug-core-02", "bug-default", "common"]
    # "common" is there three times, but it is one input, and it is kept.
    assert [text.partition(" of the crashes")[0] for text in found["limitations"]] == ["SPT could not run 1"]
    assert "Different bugs" not in (out / "report/fuzz-summary.md").read_text() and not list((out / "raw").glob("crash-*.log"))


def test_one_bug_saved_as_a_crash_and_as_a_hang_says_both(campaign, tmp_path):
    # The first one listed is the crash. Its finding would not say that AFL++ also saw a hang.
    (tmp_path / "bin/target").write_text(HUGE_TARGET.replace("huge*)", "common|huge*)"))
    (tmp_path / "bin/afl-fuzz").write_text(FAKE_AFL.replace(
        "end\ncase", '[ "$name" = core-02 ] && printf huge-1 > "$d/hangs/id:000000,src:1"\nend\ncase', 1))
    findings = []
    campaign("job", "3", findings=findings)
    huge = [item for item in crash_report.job_findings(findings) if item["rule_id"] == "crash-huge-allocation"]
    assert [item["occurrences"] for item in huge] == [2] and "saved it as a hang" in huge[0]["message"]


def test_causes_are_looked_for_while_the_campaign_runs(tmp_path):
    for name, text in (("quick", "quick"), ("same", "quick"), ("slow", "slow"), ("later", "later")):
        (tmp_path / name).write_text(text)
    ran = []

    def run(item, digest, waiting):
        ran.append(item.name)
        while item.name == "slow" and ran.count("slow") == 1:
            time.sleep(0.05)
            waiting()
        return {"crash_key": {"value": item.name}}

    causes = fuzz_cores.Causes(run, lambda digest: None)
    later, quick = (qa_tools.hash_regular_file(tmp_path / name) for name in ("later", "quick"))
    # The kept one goes first. One that was not compared yet has to wait, and a hang is not looked at.
    causes.watch(lambda: [(tmp_path / "later", "crash"), (tmp_path / "slow", "crash"), (tmp_path / "quick", "crash"), (tmp_path / "same", "crash"),
                          (tmp_path / "slow", "hang")], lambda digest: None if digest == later else digest == quick)
    wait_until = time.monotonic() + 20
    while len(ran) < 2 and time.monotonic() < wait_until:
        time.sleep(0.05)
    assert ran == ["quick", "slow"]
    began = time.monotonic()
    causes.end_watch()
    assert time.monotonic() - began < 1 and len(causes.reports) == 1
    # What was stopped runs again at the end, and the rest too.
    assert causes.look_at_rest([(tmp_path / name, True) for name in ("quick", "slow", "later")], 2, lambda: False, lambda: None) == 0
    assert sorted(ran) == ["later", "quick", "slow", "slow"] and len(causes.reports) == 3


def test_an_input_is_put_back_only_for_a_place_that_no_kept_one_has(tmp_path):
    causes = fuzz_cores.Causes(lambda item, digest, waiting: {"crash_key": {"value": item.read_text()[:1]}}, lambda digest: None)
    items = {name: tmp_path / name for name in ("a1", "a2", "b1", "b2", "c1", "")}
    items.pop("")
    for name, item in items.items():
        item.write_text(name)
        causes.look_at(item, kept=name == "a1")
    digests = {name: qa_tools.hash_regular_file(item) for name, item in items.items()}
    assert causes.new_places({digests["a1"]}, ()) == [digests["b1"], digests["c1"]]
    assert causes.new_places({digests["a1"]}, {"c"}) == [digests["b1"]]  # a hang crashes there


def test_a_stop_at_the_end_of_a_job_ends_the_search_soon(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_cores, "CAUSE_SECONDS_STOPPED", 0.3)
    (tmp_path / "a").write_text("a")

    def run(item, digest, waiting):
        while True:
            time.sleep(0.05)
            waiting()

    began, ticks = time.monotonic(), []
    causes = fuzz_cores.Causes(run, lambda digest: None)
    assert causes.look_at_rest([(tmp_path / "a", False)], 1, lambda: time.monotonic() - began > 0.5, lambda: ticks.append(1)) == 1
    assert 0.5 < time.monotonic() - began < 3 and ticks


def test_a_crash_that_took_too_long_runs_again_at_the_end(campaign, tmp_path, monkeypatch):
    # The first run of each input finds a busy machine. The one of core-03 is left out as a repeat, and has a place of its own.
    monkeypatch.setattr(qa_tools, "HANG_CAUSE_SECONDS", 1)
    target = tmp_path / "bin/target"
    target.write_text(PLACES_TARGET.replace(
        "fail() {", f'fail() {{\n    seen={tmp_path}/seen-$(md5sum < "$input" | cut -c1-32)\n    [ -e "$seen" ] || {{ touch "$seen"; sleep 5; }}'
    ).replace("#!/bin/bash\n", '#!/bin/bash\ninput=$1\n', 1))
    found, crashes, _ = campaign("job", "3", seconds=14, findings=(findings := []))
    assert crashes == ["bug-core-02", "bug-core-03", "bug-default", "common"] and found["limitations"] == []
    assert not [item for item in findings if item["rule_id"] == "afl-crash"]


def test_a_repeat_at_the_place_of_a_hang_stays_out(campaign, tmp_path):
    (tmp_path / "bin/target").write_text(PLACES_TARGET.replace("bug-core-03)", "bug-core-03|huge*)"))
    (tmp_path / "bin/afl-fuzz").write_text(FAKE_AFL.replace(
        "end\ncase", '[ "$name" = core-02 ] && printf huge-1 > "$d/hangs/id:000000,src:1"\nend\ncase', 1))
    _, crashes, _ = campaign("job", "3", findings=[])
    assert crashes == ["bug-core-02", "bug-default", "common", "huge-1"]


def test_a_large_report_of_a_repeat_leaves_no_log(campaign, tmp_path):
    # Its report is so large that the reader writes a second file.
    (tmp_path / "bin/target").write_text(PLACES_TARGET.replace("bug-core-02)", "bug-core-02|bug-core-03)").replace("fail() {", "fail() {\n    head -c 19000000 /dev/zero | tr '\\0' x | fold -w 100 >&2"))
    findings = []
    _, _, out = campaign("job", "3", findings=findings)
    needed = {item["evidence"]["file"] for item in findings}
    assert needed and {f"raw/{log.name}".replace("-read.log", ".log") for log in (out / "raw").glob("crash-*.log")} == {name.replace("-read.log", ".log") for name in needed}


def test_a_slow_target_makes_no_count_wrong(campaign, tmp_path):
    # The comparison is quick, and the search for causes is not. 20 of the crashes of each process are the same.
    (tmp_path / "bin/target").write_text(PLACES_TARGET.replace("fail() {", "fail() {\n    sleep 2").replace("common|", "common|many*|"))
    (tmp_path / "bin/afl-showmap").write_text(FAKE_SHOWMAP.replace("    huge*)", "    many*) printf '2:1\\n' > \"$map\";;\n    huge*)"))
    (tmp_path / "bin/afl-fuzz").write_text(FAKE_AFL.replace(
        "echo '[*] Entering", 'for i in $(seq 20); do printf "many-$name-$i" > "$d/crashes/id:$((i+100)),sig:06"; done\necho \'[*] Entering', 1))
    stop = threading.Event()
    threading.Timer(9, stop.set).start()
    found, crashes, out = campaign("job", "3", seconds=60, findings=[], cancel_event=stop)
    assert crashes == ["bug-core-02", "bug-default", "common"] and (found["crash_count"], found["duplicate_count"]) == (3, 63)
    assert found["duration_seconds"] - 9 < 10  # with a stop, that must fit into 15 seconds
    assert ["compared" in text for text in found["limitations"]] == [False] and "left out as repeats" in found["limitations"][0]


def test_a_huge_request_that_crashes_is_said_while_the_campaign_runs(campaign, tmp_path):
    target = tmp_path / "bin/target"
    target.write_text(HUGE_TARGET.replace("huge*)", "common) ask 1600000000 read_size 5; ;; huge*)").replace("ask() {", "ask() {\n    sleep 98.76 &"))
    _, _, out = campaign("job", "3", seconds=6, findings=[])
    beats = [json.loads(line)["data"] for line in (out / "heartbeats.jsonl").read_text().splitlines()]
    asked = [(beat["elapsed_seconds"], beat["huge_requests"]) for beat in beats if beat.get("huge_requests")]
    assert asked and asked[0][0] < 5.5 and [(one["saved_as"], one["requested_bytes"]) for one in asked[-1][1]] == [("crash", 1600000000)]
    assert subprocess.run(["pgrep", "-x", "-f", "sleep 98.76"], stdout=subprocess.PIPE, check=False).stdout == b""  # none is left running


def test_a_stopped_job_looks_for_causes_only_for_a_moment(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_cores, "CAUSE_SECONDS_STOPPED", 0.3)
    items, ran, forgotten = [tmp_path / name for name in "abcdef"], [], []
    for item in items:
        item.write_text(item.name)

    def run(item, digest, waiting):
        ran.append(item.name)
        if item.name in "ab":
            return {"crash_key": {"value": "one place"}}
        while True:
            time.sleep(0.05)
            waiting()

    causes = fuzz_cores.Causes(run, forgotten.append)
    assert causes.look_at_rest([(item, item.name == "b") for item in items], 1, lambda: True, lambda: None) == 4
    assert ran == ["b", "a", "c"] and set(causes.reports) == {qa_tools.hash_regular_file(items[1])}  # the kept one first, and its report
    assert len(forgotten) == 2 and causes.new_places(set(causes.reports), ()) == []


HUGE_TARGET = """#!/bin/bash
ask() {
    printf '==1==SPT: huge allocation of %s bytes, the limit is 1073741824 bytes\\n    #0 0x1 in %s /src/a.c:%s:1\\n    #1 0x2 in main /src/a.c:20:1\\n' "$@" >&2
    kill -ABRT $$
}
case "$(cat "$1")" in huge*) ask 1600000000 read_size 5;; late*) ask 1700000000 read_more 9;; esac
"""
HANGS = {"id:000005,src:1": "common", "id:000000,src:1": "huge-1", "id:000001,src:1": "late-1", "id:000002,src:1": "slow-1", "id:000003,src:1": "huge-2", "id:000004,src:1": "slow-2"}


@pytest.mark.parametrize("keeps_state", [False, True])
def test_a_hang_that_crashes_the_target_itself_is_a_crash(campaign, tmp_path, monkeypatch, keeps_state):
    # A build without the sanitizer has no memory limit, so a huge request took as long as a hang there.
    saves = "".join(f"printf '{text}' > \"$d/hangs/{name}\"\n" for name, text in HANGS.items())
    (tmp_path / "bin/afl-fuzz").write_text(FAKE_AFL.replace("end\ncase", f'[ "$name" = core-02 ] && {{ {saves} }}\nend\ncase', 1))
    (tmp_path / "bin/target").write_text(HUGE_TARGET)
    state = tmp_path / "state"
    state.mkdir()
    findings = []
    found, crashes, out = campaign("job", "2", seconds=6, findings=findings, **({"state_dir": state, "resume": True} if keeps_state else {}))
    hangs = sorted(path.read_text() for path in (out / "evidence/hangs").iterdir())
    # One of the two huge ones, because they crash in the same place, and the one that crashes only after the time of a hang.
    assert [text for text in crashes if "-1" in text or "-2" in text] == ["huge-1", "late-1"] and hangs == ["slow-1"]
    assert (found["crash_count"], found["hang_count"]) == (len(crashes), 1)
    listed = json.loads((out / "normalized/crashes.json").read_text())["crashes"]
    assert sorted(Path(item["path"]).name.split("-")[0] for item in listed) == ["crash"] * len(crashes) + ["hang"]
    # What AFL++ said stays beside what the target does, and its files stay where they are.
    engine = {"kind": "hang", "process": "core-02", "build": "target"}
    views = {Path(item["path"]).read_text(): item for item in listed}
    assert {text: (views[text]["kind"], views[text]["engine_report"], views[text]["run_again"]) for text in ("huge-1", "late-1", "slow-1")} == {
        "huge-1": ("crash", engine, "crash"), "late-1": ("crash", engine, "crash"), "slow-1": ("hang", engine, "hang")}
    # Two processes saved the same input, one as a crash and one as a hang.
    assert (views["common"]["kind"], views["common"]["engine_report"], views["common"]["run_again"]) == ("crash", engine, "crash")
    assert views["bug-default"]["engine_report"]["kind"] == views["bug-default"]["run_again"] == "crash"
    assert views["huge-1"]["crash_key"]["kind"] == "huge-allocation" and views["common"]["crash_key"] is None
    assert sorted(path.read_text() for path in (out / "raw/afl-out/core-02/hangs").iterdir()) == ["huge-1", "late-1", "slow-1"]
    huge = [item for item in findings if item["rule_id"] == "crash-huge-allocation"]
    assert sorted((item["location"]["line_start"], item["raw"]["requested_bytes"]) for item in huge) == [(5, 1600000000), (9, 1700000000)]
    for item in huge:
        assert "AFL++ saved it as a hang, because it took longer than the time limit (process core-02)." in item["message"]
        assert item["message"].endswith("the target itself crashed.") and "SPT: huge" in (out / item["evidence"]["file"]).read_text()
    assert len(list((out / "raw").glob("hang-that-crashes-*"))) == 2  # none of the repeat
    # Whoever watches the job knows it while it runs.
    beats = jobs.beats(out / "heartbeats.jsonl")
    running = [beat for beat in beats if beat["state"] == "running" and beat.get("huge_request_count") == 2]
    places = [(item["place"], item["requested_bytes"], item["functions"], item["saved_as"]) for item in beats[-1]["huge_requests"]]
    assert running and places == [("a.c:5", 1600000000, ["read_size"], "hang"), ("a.c:9", 1700000000, ["read_more"], "hang")]
    summary = (out / "report/fuzz-summary.md").read_text()
    assert "- 3 of the crashes: AFL++ saved a hang, because the input took longer than the time limit of AFL++. The target itself crashes with it\n" in summary and "| Huge memory request, 1." in summary
    # The count was right while it ran, too.
    assert {beat["hang_count"] for beat in beats if "hang_count" in beat} <= {0, 1}


def test_a_crash_that_the_target_does_not_repeat_stays_one_and_is_said(campaign):
    findings = []
    _, crashes, out = campaign("job", "2", findings=findings)
    listed = {Path(item["path"]).read_text(): item for item in json.loads((out / "normalized/crashes.json").read_text())["crashes"]}
    assert crashes == ["bug-core-02", "bug-default", "common"]
    assert {text: (item["kind"], item["run_again"]) for text, item in listed.items()} == {
        "bug-core-02": ("crash", "ended"), "bug-default": ("crash", "crash"), "common": ("crash", "crash")}
    assert [item["message"].endswith("the target itself ended in time and did not crash.") for item in findings].count(True) == 1
    assert "- 1 of the crashes: did not happen again when SPT ran the input once more. Such" in (out / "report/fuzz-summary.md").read_text()


def test_the_summary_says_what_it_means_that_a_hang_did_not_come_back(tmp_path):
    (tmp_path / "crashes.json").write_text(json.dumps({"crashes": [
        {"engine_report": {"kind": kind}, "run_again": again} for kind, again in (("hang", "ended"), ("hang", "ended"), ("crash", "hang"), ("hang", "hang"))]}))
    crash, hang = qa_tools._views_lines(tmp_path / "crashes.json")
    assert crash.startswith("- 1 of the crashes: not seen again. When SPT ran the input once more,") and crash.endswith("It still counts")
    assert hang.startswith("- 2 of the hangs: did not happen again when SPT ran the input once more.") and hang.endswith("so it still counts")


def test_a_hang_that_is_a_crash_ends_the_campaign_if_asked(campaign, tmp_path):
    (tmp_path / "bin/afl-fuzz").write_text(
        FAKE_AFL.replace('printf common > "$d/crashes', 'printf common > "$d/x').replace('printf "bug-$name" > "$d/crashes', 'printf huge > "$d/hangs')
        .replace('"$d/xes/', '"$d/'))
    found, crashes, _ = campaign("job", "2", seconds=30, stop_at_crash=True)
    assert crashes == ["huge"] and found["engine_seconds"] < 20 and found["stop_reason"] == "crash_found"


def looked_at(tmp_path, monkeypatch, cases, **more):
    """What Distinct says of inputs, with a target whose answer is in the input: a limit from which it crashes, and its edges."""
    (tmp_path / "afl-showmap").write_text("""#!/bin/bash
while [ $# -gt 0 ]; do case "$1" in -t) limit=$2;; -o) map=$2;; esac; last=$1; shift; done
read -r crashes ends edges < "$last"
for edge in $edges; do echo "$edge:1"; done > "$map"
[ "$limit" -ge "$crashes" ] && exit 2
[ "$limit" -ge "$ends" ] && { sleep "$(( ends / 1000 )).$(( ends % 1000 ))"; exit 0; }
exit 1
""")
    (tmp_path / "afl-showmap").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    distinct = fuzz_cores.Distinct(lambda name: [name], {"PATH": os.environ["PATH"]}, tmp_path / "work", **more)
    items = []
    for number, (kind, text) in enumerate(cases):
        items.append((tmp_path / f"{number}", kind))
        items[-1][0].write_text(text + "\n")
        os.utime(items[-1][0], (number, number))
    return distinct, items


NEVER = "99999999"


def test_no_crash_is_lost_when_processes_take_the_same_input_for_different_things(tmp_path, monkeypatch):
    distinct, items = looked_at(tmp_path, monkeypatch, [("hang", f"100 {NEVER} 5"), ("crash", f"100 {NEVER} 5"), ("hang", f"100 {NEVER} 5")])
    for order in (items, items[::-1]):
        distinct.verdicts.clear()
        for edges in distinct.edges.values():
            edges.clear()
        for item, kind in order:  # as the campaign sees them, one after the other
            distinct.look_at(item, kind)
        assert distinct.counts() == {"crash_count": 1, "hang_count": 0}
        kept, left_out = distinct.split(items)
        assert [kind for _, kind in kept] == ["crash"] and left_out == 2


def test_the_cause_of_a_hang_is_known_whatever_is_looked_at_first(tmp_path, monkeypatch):
    distinct, items = looked_at(tmp_path, monkeypatch, [("crash", f"100 {NEVER} 5"), ("hang", f"100 {NEVER} 5"), ("hang", f"100 {NEVER} 7")])
    distinct.explain = lambda item, digest: {"crash_key": {"value": "place"}}
    kept, left_out = distinct.split(items)
    assert [item.name for item, _ in kept] == ["0"] and left_out == 2 and len(distinct.reports) == 2  # all in one place

    # A crash that did not come back stays what AFL++ said, also if another process saved a hang.
    distinct, items = looked_at(tmp_path, monkeypatch, [("crash", f"{NEVER} 0 5"), ("hang", f"{NEVER} 0 5")], explain=pytest.fail)
    assert distinct.split(items) == ([items[0]], 1) and set(distinct.run_again.values()) == {"ended"}

    # No time is left for a report at the end of the job.
    distinct, items = looked_at(tmp_path, monkeypatch, [("crash", f"100 {NEVER} 5"), ("hang", f"100 {NEVER} 5")], explain=pytest.fail)
    assert [distinct.look_at(*items[0]), distinct.look_at(*items[1], compare=False)] == [("crash", True), ("crash", False)]

    # A process took it for a crash after another one had saved a hang, which it is here. The crash keeps its own answer.
    distinct, items = looked_at(tmp_path, monkeypatch, [("hang", f"{NEVER} {NEVER} 5"), ("crash", f"{NEVER} 0 5")], explain=lambda item, digest: None)
    assert [distinct.look_at(*item) for item in items] == [("hang", True), ("crash", True)]

    def full(item, digest):
        raise OSError("no space left")

    distinct, items = looked_at(tmp_path, monkeypatch, [("hang", f"100 {NEVER} 5")], explain=full)
    assert distinct.look_at(*items[0]) == ("crash", True) and distinct.split(items)[0] == [(items[0][0], "crash")]


def test_a_hang_is_left_out_only_after_it_had_time_to_crash(tmp_path, monkeypatch):
    # The second one hangs in the same place as the first after a second. After five it crashes. The third is only slow.
    distinct, items = looked_at(tmp_path, monkeypatch, [
        ("hang", f"{NEVER} {NEVER} 6 8"), ("hang", f"4000 {NEVER} 6"), ("hang", f"{NEVER} 2000 6"), ("crash", f"100 {NEVER} 5 9"),
        ("hang", f"100 {NEVER} 5")])
    kept, left_out = distinct.split(items)
    # The last one crashes on a part of the way of another crash. It can be a huge request, so it is not taken for a copy.
    assert [(int(item.name), kind) for item, kind in kept] == [(3, "crash"), (1, "crash"), (4, "crash"), (0, "hang")]
    assert (left_out, distinct.hangs_not_run) == (1, 0)
    # At the end of a job there is less time. What still hangs then is said.
    monkeypatch.setattr(fuzz_cores, "DISTINCT_SECONDS", 0.5)
    hurried, _ = looked_at(tmp_path, monkeypatch, [])
    assert hurried.look_at(items[1][0], "hang", hurry=True) == ("hang", True) and hurried.hangs_not_run == 1
    assert hurried.look_at(items[4][0], "hang", hurry=True) == ("crash", True) and hurried.hangs_not_run == 1


def test_it_is_known_how_long_a_hang_took_when_it_ran_again(tmp_path, monkeypatch):
    # One never ends, one ends after two seconds, and one was slow only once.
    distinct, items = looked_at(tmp_path, monkeypatch, [
        ("hang", f"{NEVER} {NEVER} 5"), ("hang", f"{NEVER} 2000 6"), ("hang", f"{NEVER} 0 7"), ("crash", f"{NEVER} 2000 8"), ("hang", f"100 {NEVER} 9")])
    distinct.split(items)
    hashes = [qa_tools.hash_regular_file(item) for item, _ in items]
    assert list(distinct.times) == hashes[:3] and distinct.times[hashes[0]] == {"waited_seconds": 5}
    assert 2 < distinct.times[hashes[1]]["took_seconds"] < 4 and distinct.times[hashes[2]]["took_seconds"] < 1
    assert [distinct.run_again[digest, "hang"] for digest in hashes[:3]] == ["hang", "hang", "ended"]

    # With another limit of AFL++.
    for allowed, ends, again in ((8, NEVER, "hang"), (3, 1100, "ended"), (0.2, 500, "hang")):
        distinct, items = looked_at(tmp_path, monkeypatch, [("hang", f"{NEVER} {ends} 5")], allowed_seconds=allowed)
        distinct.split(items)
        assert list(distinct.run_again.values()) == [again] and (distinct.times[qa_tools.hash_regular_file(items[0][0])] == {"waited_seconds": 8}) == (allowed == 8)


def test_a_crash_that_waits_for_its_core_dump_is_no_hang(tmp_path, monkeypatch):
    # The target is still there when the time is over, but its report is written. Two of them crash in one place.
    asked = []

    def explain(item, digest):
        asked.append(item.name)
        return {"crash_key": {"value": "place"}} if item.name in "01" else None

    monkeypatch.setattr(fuzz_cores, "collects_core_dumps", lambda: True)
    distinct, items = looked_at(tmp_path, monkeypatch, [("hang", f"{NEVER} {NEVER} {edge}") for edge in (5, 6, 7)], explain=explain)
    monkeypatch.setitem(distinct.limit_ms, "crash", 1500)
    kept, left_out = distinct.split(items)
    assert ([(item.name, kind) for item, kind in kept], left_out, distinct.hangs_not_run) == ([("0", "crash"), ("2", "hang")], 1, 0)
    assert list(distinct.run_again.values()) == ["crash", "crash", "hang"] and asked == ["0", "1", "2"]  # each once

    # No time for it at the end of a job. No need for it if the host collects no core dumps.
    for ending, collects in ((True, True), (False, False)):
        monkeypatch.setattr(fuzz_cores, "collects_core_dumps", lambda: collects)
        distinct, items = looked_at(tmp_path, monkeypatch, [("hang", f"{NEVER} {NEVER} 5")], explain=lambda item, digest: 1 / 0)
        monkeypatch.setitem(distinct.limit_ms, "crash", 1500)
        if ending:
            distinct.end_watch()
        assert distinct.look_at(*items[0]) == ("hang", True)


@pytest.mark.parametrize("pattern, env, waits", [
    ("|/usr/lib/systemd/systemd-coredump %P", {}, True), ("core", {}, False), (None, {}, False),
    ("|/usr/lib/systemd/systemd-coredump %P", {"AFL_ALLOW_CORES": "1"}, False),
])
def test_a_crash_waits_only_where_the_host_collects_its_core_dump(tmp_path, monkeypatch, pattern, env, waits):
    monkeypatch.setattr(fuzz_cores, "CORE_PATTERN", tmp_path / "core_pattern")
    if pattern is not None:
        (tmp_path / "core_pattern").write_text(pattern + "\n")
    assert fuzz_cores.Distinct(lambda name: [name], env, tmp_path / "work").waits_for_dumps == waits


@pytest.mark.parametrize("env, given", [({}, []), ({"AFL_ALLOW_CORES": "1"}, ["-c"])])
def test_afl_showmap_leaves_the_core_limit_alone_if_afl_fuzz_does(tmp_path, monkeypatch, env, given):
    # With its own limit of 0, a host that collects core dumps still gets one, and the crash takes as long as that.
    distinct, items = looked_at(tmp_path, monkeypatch, [("crash", f"100 {NEVER} 5")])
    distinct.env |= env
    real, commands = subprocess.run, []
    monkeypatch.setattr(subprocess, "run", lambda command, **more: commands.append(command) or real(command, **more))
    assert distinct.look_at(*items[0]) == ("crash", True)
    assert [word for word in commands[0][:commands[0].index("--")] if word == "-c"] == given


def test_a_hang_that_could_not_be_run_again_is_said(tmp_path, monkeypatch):
    (tmp_path / "afl-showmap").write_text("#!/bin/sh\nexit 1\n")  # it fails, without a map
    (tmp_path / "afl-showmap").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    (tmp_path / "input").write_text("x")
    for limit in (20.0, -1.0):
        monkeypatch.setattr(fuzz_cores, "DISTINCT_SECONDS", limit)
        distinct = fuzz_cores.Distinct(lambda name: [name], {"PATH": os.environ["PATH"]}, tmp_path / "work")
        assert distinct.split([(tmp_path / "input", "hang")]) == ([(tmp_path / "input", "hang")], 0)
        assert distinct.hangs_not_run == 1


FAKE_LIBFUZZER = """#!/bin/bash
for a in "$@"; do case "$a" in -artifact_prefix=*) prefix="${a#*=}";; esac; done
end() { printf '#500\\tDONE   cov: %s ft: 5 corp: 2/9b exec/s: 100 rss: 30Mb\\nstat::number_of_executed_units: 500\\n' "$1"; exit "$2"; }
trap 'end 7 0' USR1
case "$PWD" in
    */core-02) sleep 1.2; printf BUG > "${prefix}crash-0123"; echo '==1==ERROR: AddressSanitizer: SEGV on unknown address'; end 9 77;;
    */core-03) echo 'parse.c:3:4: runtime error: signed integer overflow: 1 + 2';;
esac
while :; do sleep 0.05; done
"""


def test_the_first_crash_ends_all_libfuzzer_processes_if_asked(campaign, tmp_path):
    target = tmp_path / "bin/lf"
    target.write_text(FAKE_LIBFUZZER)
    target.chmod(0o755)
    found, crashes, out = campaign("job", "3", engine="libfuzzer", target=target, seconds=30, stop_at_crash=True)
    assert (found["crash_count"], crashes, found["exit_code"], found["engine_seconds"] < 10) == (1, ["BUG"], 77, True)
    assert (found["exec_count"], found["engine_details"]["edges_found"]) == (1500, 9)
    assert [w["exit_code"] for w in found["workers"]] == [0, 77, 0] and found["limitations"] == []
    assert "SEGV" in (out / "raw/libfuzzer.log").read_text()  # always the log of the crash
    assert [w["log"] for w in found["workers"]] == ["raw/libfuzzer-default.log", "raw/libfuzzer.log", "raw/libfuzzer-core-03.log"]
    # What a process that did not end the campaign reported is there too, with its log.
    assert [error["log"] for error in found["runtime_errors"]] == ["libfuzzer-core-03.log"]


def test_an_input_that_was_not_compared_is_kept_and_said(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_cores, "DISTINCT_SECONDS", -1.0)
    items = []
    for number, text in enumerate(("a", "b", "a")):
        (tmp_path / str(number)).write_text(text)
        items.append((tmp_path / str(number), "crash"))
    distinct = fuzz_cores.Distinct(lambda name: [name], {}, tmp_path / "work")
    kept, left_out = distinct.split(items)
    assert ([item.read_text() for item, _ in kept], left_out, distinct.not_compared) == (["a", "b"], 1, 2)


FAKE_LIBFUZZER_CRASHES = """#!/bin/bash
for a in "$@"; do case "$a" in -artifact_prefix=*) prefix="${a#*=}";; esac; done
name=${PWD##*/}
end() { printf 'stat::number_of_executed_units: 500\\n'; exit "$1"; }
trap 'end 0' USR1
printf '#100\\tpulse  cov: 7 ft: 5 corp: 2/9b exec/s: 100 rss: 30Mb\\n'
crash() {
    printf "$2" > "${prefix}crash-$1"
    printf '==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\\n    #0 0x1 in %s /src/%s.c:5:1\\nSUMMARY: AddressSanitizer: SEGV\\n' "$3" "$3"
    end 77
}
trap 'crash 0000 INPUT-B bug_b' USR1
case "$name" in
    default) sleep 1; crash ffff INPUT-A bug_a;;
    core-03) sleep 1; crash 1111 INPUT-A2 bug_a;;
esac
while :; do sleep 0.05; done
"""


def test_each_libfuzzer_crash_goes_with_its_own_report(campaign, tmp_path):
    target = tmp_path / "bin/lf"
    target.write_text(FAKE_LIBFUZZER_CRASHES)
    target.chmod(0o755)
    findings = []
    # core-02 crashes in another bug while it is asked to end, and core-03 in the same as the first.
    found, crashes, out = campaign("job", "3", engine="libfuzzer", target=target, seconds=30, stop_at_crash=True, findings=findings)
    assert crashes in (["INPUT-A", "INPUT-B"], ["INPUT-A2", "INPUT-B"]) and (found["crash_count"], found["duplicate_count"]) == (2, 1)
    said = {item["logical_locations"][0]["name"]: item["message"] for item in findings}
    assert len(findings) == 2 and set(said) == {"bug_a", "bug_b"}
    assert "Left out as repeats: 1 saved. The first 10 of each crash are in raw/libfuzzer-out/left-out" in (out / "report/fuzz-summary.md").read_text()
    listed = json.loads((out / "normalized/crashes.json").read_text())["crashes"]
    for bug, inputs in (("bug_a", ("INPUT-A", "INPUT-A2")), ("bug_b", ("INPUT-B",))):
        (item,) = [item for item in listed if f"evidence/crashes/{Path(item['path']).name}" in said[bug]]
        assert Path(item["path"]).read_text() in inputs and item["crash_key"]["value"]
        log = said[bug].partition(" of raw/")[2].split(".log")[0] + ".log"
        assert f"in {bug} " in (out / "raw" / log).read_text()


def test_a_libfuzzer_process_that_dies_without_a_bug_ends_nothing(campaign, tmp_path):
    target = tmp_path / "bin/lf"
    target.write_text(FAKE_LIBFUZZER.replace("sleep 1.2;", f'if [ ! -e {tmp_path}/died ]; then touch {tmp_path}/died; printf "#40\\tpulse  x\\n"; '
                                             "sleep 0.5; kill -9 $$; fi; while :; do sleep 0.05; done;"))
    target.chmod(0o755)
    found, crashes, _ = campaign("job", "2", engine="libfuzzer", target=target, seconds=5)
    assert (crashes, found["stop_reason"], found["ended_early"]) == ([], "completed", False)
    assert [w["exec_count"] for w in found["workers"]] == [500, 540] and found["exec_count"] == 1040  # 40 before it died
    assert [w["restart_count"] for w in found["workers"]] == [0, 1]
    assert found["limitations"] == ["The process core-02 ended by itself 1 time (SIGKILL) and was started again 1 time. raw/libfuzzer-core-02.log is its log."]


def test_a_process_that_waits_for_its_new_start_counts_once(campaign, tmp_path):
    target = tmp_path / "bin/lf"
    target.write_text("""#!/bin/bash
trap 'printf "stat::number_of_executed_units: 500\\n"; exit 0' USR1
case "$PWD" in */core-02) printf '#40\\tpulse  x\\n'; sleep 0.3; kill -9 $$;; esac
while :; do sleep 0.05; done
""")
    target.chmod(0o755)
    # It dies at about 0.5 and 3 seconds, and the third start would be at about 7.
    found, _, out = campaign("job", "2", engine="libfuzzer", target=target, seconds=6)
    assert [w["exec_count"] for w in found["workers"]] == [500, 80] and found["exec_count"] == 580
    assert [w["restart_count"] for w in found["workers"]] == [0, 1]
    assert "ended by itself 2 times (SIGKILL) and was started again 1 time." in "".join(found["limitations"])
    beats = [beat["exec_count"] for beat in jobs.beats(out / "heartbeats.jsonl")]
    assert max(beats) == 580


@pytest.mark.parametrize(("dies", "left"), [("*/core-02", 100), ("*", 0)])
def test_a_libfuzzer_process_that_waits_has_no_speed(campaign, tmp_path, dies, left):
    target = tmp_path / "bin/lf"
    target.write_text(f"""#!/bin/bash
trap 'exit 0' USR1
printf '#40\\tpulse  cov: 5 ft: 6 corp: 3/9b lim: 4 exec/s: 100 rss: 30Mb\\n'
case "$PWD" in {dies}) sleep 1.5; kill -9 $$;; esac
while :; do sleep 0.05; done
""")
    target.chmod(0o755)
    _, _, out = campaign("job", "2", engine="libfuzzer", target=target, seconds=3)
    speeds = {tuple(worker["state"] for worker in beat["workers"]): beat["execs_per_second"] for beat in jobs.beats(
        out / "heartbeats.jsonl") if beat["state"] == "running" and "execs_per_second" in beat}
    assert speeds["running", "running"] == 200
    assert speeds["running" if left else "ended", "ended"] == left


def test_a_crash_that_only_another_process_saved_names_its_input(campaign, tmp_path):
    target = tmp_path / "bin/lf"
    # Two processes find bug_a, and the first can't save its input.
    target.write_text(FAKE_LIBFUZZER_CRASHES.replace("sleep 1; crash ffff", "prefix=/none/; sleep 1; crash ffff").replace("core-03)", "none)")
                      .replace("INPUT-B bug_b", "INPUT-B bug_a"))
    target.chmod(0o755)
    findings = []
    found, crashes, _ = campaign("job", "2", engine="libfuzzer", target=target, seconds=30, stop_at_crash=True, findings=findings)
    assert (crashes, found["crash_count"], found["duplicate_count"], len(findings)) == (["INPUT-B"], 1, 0, 1)
    assert "crash-0000" in findings[0]["message"]


def test_a_runtime_error_that_several_processes_report_counts_once(tmp_path):
    def log(name, *errors):
        path = tmp_path / name
        path.write_text("".join(
            f"p.c:{line}:4: runtime error: signed integer overflow: {text} cannot be represented in type 'int'\n"
            f"    #0 0x1 in parse /src/p.c:{line}:4\n\n" for line, text in errors))
        return path

    import crash_report
    for bare in (False, True):
        first, second = log("a.log", (3, "1 + 2")), log("b.log", (9, "5 + 6"), (3, "7 + 8"))
        if bare:  # no stack, so no crash key
            for path in (first, second):
                path.write_text("".join(line for line in path.read_text().splitlines(True) if "#0" not in line))
        report = crash_report.read_report(first)
        assert qa_tools._add_survived_errors(report, crash_report.read_report(second))
        # Two places in one function are two errors, and other numbers at one place are the same one.
        assert [(event["source_location"].removeprefix("/src/"), event["occurrences"]) for event in report["events"]] == [("p.c:3:4", 2), ("p.c:9:4", 1)]


def test_races_that_meet_in_the_same_library_function_stay_two(tmp_path):
    import crash_report
    logs = []
    for name in ("fa", "fb"):
        logs.append(tmp_path / f"{name}.log")
        logs[-1].write_text(f"""==================
WARNING: ThreadSanitizer: data race (pid=1)
  Write of size 8 at 0x7b0400000010 by thread T1:
    #0 memcpy /src/tsan_interceptors.inc:5:1 (t+0x1)
    #1 {name} /src/{name}.c:7:3 (t+0x2)

  Previous write of size 8 at 0x7b0400000010 by main thread:
    #0 main /src/main.c:9:3 (t+0x3)

SUMMARY: ThreadSanitizer: data race /src/{name}.c:7:3 in {name}
==================
""")
    report = crash_report.read_report(logs[0])
    assert [qa_tools._add_survived_errors(report, crash_report.read_report(log)) for log in (logs[1], logs[0])] == [True, False]
    assert [event["occurrences"] for event in report["events"]] == [2, 1]


def test_only_quick_ends_give_a_campaign_up(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_cores, "HOPELESS", 2)
    monkeypatch.setattr(fuzz_cores, "_start_later", (lambda old: lambda worker: (old(worker), setattr(worker, "retry_at", time.monotonic() + 0.5)))(fuzz_cores._start_later))
    for quick, given_up in ((60.0, True), (0.1, False)):
        monkeypatch.setattr(fuzz_cores, "QUICK_END", quick)
        timed_out, _ = fuzz_cores.run(workers_of(tmp_path, "sleep 0.3; exit 3"), timeout=4, start_again=lambda _: True, **RUN)
        assert timed_out is not given_up


def test_a_report_without_a_saved_input_takes_no_other_one(campaign, tmp_path):
    target = tmp_path / "bin/lf"
    target.write_text(FAKE_LIBFUZZER_CRASHES.replace("sleep 1; crash ffff", "prefix=/none/; sleep 1; crash ffff").replace("core-03)", "none)"))
    target.chmod(0o755)
    findings = []
    found, crashes, _ = campaign("job", "2", engine="libfuzzer", target=target, seconds=30, stop_at_crash=True, findings=findings)
    said = {item["logical_locations"][0]["name"]: item["message"] for item in findings}
    assert crashes == ["INPUT-B"] and "The input is" not in said["bug_a"] and "crash-0000" in said["bug_b"]


def test_a_job_of_an_older_version_that_is_interrupted_brings_nothing_back(campaign, tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    campaign("a", "1", seconds=2, state_dir=state, resume=True)
    folder = state / "afl-state/default"
    write(folder, {"crashes/id:000007,sig:06,x": "reported-last", "crashes.2026-12-01-01:02:03/id:000007,sig:06,x": "reported-before"})
    file = state / "campaign-state.json"
    file.write_text(json.dumps({name: value for name, value in json.loads(file.read_text()).items() if name != "reported_findings_set_aside"}))
    with monkeypatch.context() as patch:
        patch.setattr(fuzz_cores, "plan", lambda *_: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            campaign("b", "1", state_dir=state, resume=True)
    assert json.loads(file.read_text())["last_stop_reason"] == "running"
    _, crashes, out = campaign("c", "1", seconds=2, state_dir=state, resume=True)
    assert crashes == ["bug-default", "common"]


# Each run of a process ends with the next bug of its list: a seed that crashes, then the bugs a, b, a, c.
FAKE_LIBFUZZER_GOES_ON = """#!/bin/bash
corpus="$1"; for a in "$@"; do case "$a" in -artifact_prefix=*) prefix="${a#*=}";; esac; done
end() { printf 'stat::number_of_executed_units: %s\\n' "$1"; exit "$2"; }
trap 'end 50 0' USR1
crash() {
    printf "$2" > "${prefix}crash-$1"
    printf '==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\\n    #0 0x1 in %s /src/%s.c:5:1\\nSUMMARY: AddressSanitizer: SEGV\\n' "$3" "$3"
    end 100 77
}
if [ -z "$prefix" ]; then  # the check of the memory, or of one input
    for file; do :; done; grep -qs BAD-SEED "$file" && exit 77; exit 0
fi
echo "$@" >> ARGS/args
if grep -qs BAD-SEED "$corpus"/*; then crash 9999 BAD-SEED bug_seed; fi
case "$PWD" in */core-02) printf '#2\\tINITED cov: 7\\n'; while :; do sleep 0.05; done;; esac
[ -n "$ALWAYS" ] && crash 0 "" bug_before_input
printf '#2\\tINITED cov: 7\\n'
for i in $(seq 1500); do echo "#$i	NEW    cov: 7 ft: 5 corp: 2/9b lim: 4 exec/s: 0 rss: 30Mb L: 3/4 MS: 1 ChangeByte-"; done
echo "/src/p.c:3:4: runtime error: signed integer overflow: 1 + 2 cannot be represented in type 'int'"
echo x >> ARGS/runs
case $(wc -l < ARGS/runs) in
    1) crash 1111 A1 bug_a;;  2) crash 2222 B1 bug_b;;  3) crash 3333 A2 bug_a;;  4) crash 4444 C1 bug_c;;
esac
while :; do sleep 0.05; done
"""


def goes_on(tmp_path, always=""):
    target = tmp_path / "bin/lf"
    target.write_text(FAKE_LIBFUZZER_GOES_ON.replace("ARGS", str(tmp_path)).replace("$ALWAYS", always))
    target.chmod(0o755)
    return target


@pytest.mark.parametrize("cores", ["1", "2"])
def test_libfuzzer_goes_on_after_a_crash(campaign, tmp_path, cores):
    target, seeds, findings = goes_on(tmp_path), tmp_path / "seeds", []
    write(seeds, {"good": "GOOD", "bad": "BAD-SEED"})
    found, crashes, out = campaign("job", cores, engine="libfuzzer", target=target, seconds=5, corpus_dir=seeds, allow_default_seed=False,
                                   findings=findings)
    assert crashes == ["A1", "B1", "BAD-SEED", "C1"] and found["crash_count"] == 4
    assert (found["stop_reason"], found["ended_early"], found["engine_seconds"] >= 5) == ("crash_found", False, True)
    # Each bug has the log of its own run, and the first is always in libfuzzer.log.
    said = {item["logical_locations"][0]["name"]: item["message"] for item in findings if "bug_" in str(item.get("logical_locations"))}
    assert set(said) == {"bug_seed", "bug_a", "bug_b", "bug_c"}
    for bug, file in (("bug_seed", "9999"), ("bug_a", "1111"), ("bug_b", "2222"), ("bug_c", "4444")):
        assert f"crash-{file}" in said[bug]
        log = "libfuzzer.log" if bug == "bug_seed" else f"libfuzzer-crash-{['bug_a', 'bug_b', 'bug_c'].index(bug) + 2}.log"
        assert log in said[bug] and bug in (out / "raw" / log).read_text()
    # The second bug_a, and the bad seed again if both processes started with it.
    assert found["duplicate_count"] >= 1 and [p.read_text() for p in (out / "raw/libfuzzer-out/left-out").iterdir() if p.name == "crash-3333"] == ["A2"]
    # 5 or more runs that end with a crash, 100 each, and one of 50 for each process that was stopped.
    crashed = found["crash_count"] + found["duplicate_count"]
    assert found["exec_count"] == crashed * 100 + int(cores) * 50
    # The good seed is still there, and nobody restarts "after it ended by itself".
    assert {path.read_text() for path in (out / "evidence/seeds").iterdir()} == {"GOOD"}
    # Not in /tmp: a rename from the results can't go there if they are a mount.
    assert [path.read_text() for path in (out / "raw/libfuzzer-crashing").iterdir()] == ["BAD-SEED"]
    assert [w["restart_count"] for w in found["workers"]] == [0] * int(cores)
    assert found["limitations"] == ["Inputs of the corpus that crash the target or take too long: 1. Fuzzing went on without them."]
    # Five runs of the first process met the same error. It is listed once.
    assert [(error["source_location"], error["occurrences"]) for error in found["runtime_errors"]] == [("/src/p.c:3:4", 5)]
    assert sorted(path.read_text() for path in seeds.iterdir()) == ["BAD-SEED", "GOOD"]  # the person's own folder stays as it is


@pytest.mark.parametrize("with_state", [False, True])
def test_a_killed_libfuzzer_campaign_leaves_what_it_learned(campaign, tmp_path, monkeypatch, with_state):
    seeds, state = tmp_path / "seeds", tmp_path / "state"
    write(seeds, {"good": "GOOD"})
    state.mkdir()

    def killed(workers, **_):
        """libFuzzer writes a new input to its first folder, and then nothing of the job runs any more."""
        write(Path(workers[0].command[1]), {"new": "LEARNED"})
        raise KeyboardInterrupt

    monkeypatch.setattr(fuzz_cores, "run", killed)
    with pytest.raises(KeyboardInterrupt):
        campaign("job", "1", engine="libfuzzer", target=goes_on(tmp_path), corpus_dir=seeds, allow_default_seed=False,
                 **({"state_dir": state} if with_state else {}))
    kept = state / "libfuzzer-corpus" if with_state else tmp_path / "job/evidence/seeds"
    assert sorted(path.read_text() for path in kept.iterdir()) == ["GOOD", "LEARNED"]
    assert [path.read_text() for path in seeds.iterdir()] == ["GOOD"]  # the person's own folder stays as it is


def test_the_inputs_of_another_job_in_the_results_are_not_used(campaign, tmp_path):
    seeds = tmp_path / "seeds"
    write(seeds, {"good": "GOOD"})
    write(tmp_path / "job/evidence/seeds", {"old": "BAD-SEED"})
    found, crashes, _ = campaign("job", "1", engine="libfuzzer", target=goes_on(tmp_path), seconds=3, corpus_dir=seeds,
                                 allow_default_seed=False)
    assert "BAD-SEED" not in crashes and found["seed_count_in"] == 1


def test_a_bad_seed_is_reported_once_by_a_campaign_with_a_state(campaign, tmp_path):
    target, seeds, state = goes_on(tmp_path), tmp_path / "seeds", tmp_path / "state"
    write(seeds, {"good": "GOOD", "bad": "BAD-SEED"})
    state.mkdir()
    more = {"engine": "libfuzzer", "target": target, "corpus_dir": seeds, "state_dir": state, "resume": True, "seconds": 3}
    _, crashes, _ = campaign("a", "1", **more)
    assert "BAD-SEED" in crashes and [item.read_text() for item in (state / "libfuzzer-crashing").iterdir()] == ["BAD-SEED"]
    known = json.loads((state / "campaign-state.json").read_text())
    _, crashes, out = campaign("b", "1", **more)
    assert "BAD-SEED" not in crashes
    assert (f"- Earlier jobs of this campaign: {known['total_exec_count']:,} executions, {known['total_crash_count']} crashes and "
            in (out / "report/fuzz-summary.md").read_text())
    # The state of an older SPT does not have the crashes, so nothing is said of them.
    known = json.loads((state / "campaign-state.json").read_text())
    older = {key: value for key, value in known.items() if key not in ("total_crash_count", "total_hang_count")}
    (state / "campaign-state.json").write_text(json.dumps(older))
    _, _, out = campaign("c", "1", **more)
    assert f"- Earlier jobs of this campaign: {known['total_exec_count']:,} executions\n" in (out / "report/fuzz-summary.md").read_text()
    assert "total_crash_count" not in json.loads((state / "campaign-state.json").read_text())
    assert "BAD-SEED" in [item.read_text() for item in qa_tools._campaign_inputs(state)[1]]  # for a new build


def test_a_crash_that_was_reported_does_not_stop_the_next_job(campaign, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    found, crashes, _ = campaign("a", "2", seconds=20, state_dir=state, resume=True, stop_at_crash=True)
    assert crashes and found["engine_seconds"] < 15 and (found["stop_reason"], found["ended_early"]) == ("crash_found", False)


def test_a_target_that_always_crashes_ends_the_campaign(campaign, tmp_path):
    found, _, _ = campaign("job", "1", engine="libfuzzer", target=goes_on(tmp_path, "yes"), seconds=30)
    assert (found["crash_count"], found["ended_early"], found["engine_seconds"] < 10) == (1, True, True)
    assert "could not go on after a crash" in found["limitations"][-1]


def test_a_run_limit_counts_all_runs_of_a_process(campaign, tmp_path):
    found, crashes, _ = campaign("job", "1", engine="libfuzzer", target=goes_on(tmp_path), seconds=30, max_runs=250)
    limits = [next(arg for arg in line.split() if arg.startswith("-runs=")) for line in (tmp_path / "args").read_text().splitlines()]
    assert limits == ["-runs=250", "-runs=150", "-runs=50"] and crashes == ["A1", "B1"] and found["exec_count"] == 300


def test_a_run_limit_that_ends_in_a_round_with_a_few_inputs_counts_it_once(campaign, tmp_path):
    target, seeds = tmp_path / "bin/lf", tmp_path / "seeds"
    write(seeds, {f"seed-{number}": str(number) for number in range(600)})
    target.write_text(f"""#!/bin/bash
for a in "$@"; do case "$a" in -artifact_prefix=*) prefix="${{a#*=}}";; -runs=*) runs="${{a#*=}}";; esac; done
[ -z "$prefix" ] && exit 0
printf '#2\\tINITED cov: 7\\n'
if [ ! -e {tmp_path}/crashed ]; then
    touch {tmp_path}/crashed; printf BUG > "${{prefix}}crash-1"
    echo '==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0'; echo '    #0 0x1 in bug /src/bug.c:5:1'
    echo 'stat::number_of_executed_units: 100'; exit 77
fi
echo "stat::number_of_executed_units: $runs"
""")
    target.chmod(0o755)
    found, crashes, _ = campaign("job", "1", engine="libfuzzer", target=target, seconds=30, max_runs=250, corpus_dir=seeds, allow_default_seed=False)
    assert crashes == ["BUG"] and found["exec_count"] == 250


def test_a_process_that_crashes_goes_on_with_a_few_of_many_inputs(tmp_path):
    shared = tmp_path / "shared"
    write(shared, {f"input-{number}": str(number) for number in range(1000)})
    corpus = fuzz_cores.Corpus(shared, tmp_path / 'aside')
    crashing, other = workers_of(tmp_path, "true", "true")
    for number, worker in enumerate((crashing, other)):
        worker.cwd = tmp_path / f"home-{number}"
        worker.cwd.mkdir()
        worker.command = ["target", str(shared), "-max_total_time=0", "-runs=70", "-x=1"]
        corpus.prepare(worker)

    def features(worker, name, *numbers):
        (worker.cwd / "features" / name).write_bytes(b"".join(number.to_bytes(4, "little") for number in numbers))

    features(crashing, "input-1", 1, 2)
    features(other, "input-2", 3)
    corpus.collect(crashing, [crashing, other])
    crashing.began = time.monotonic() - 60  # so it can go on with a few for ten minutes
    crashing.command = [arg.replace("70", "30") for arg in crashing.command]  # what is left of the runs
    assert corpus.next_round(crashing)
    home, args = crashing.cwd, crashing.command
    assert corpus.part(crashing) and not corpus.part(other) and args[1] == str(home / "round")
    assert {"-runs=30", "-x=1", "-max_total_time=60", "-reload=0", f"-features_dir={home}/features"} <= set(args) and "-max_total_time=0" not in args
    listed = (home / "round-inputs").read_text().split(",")
    assert len(set(listed)) == 100 and all(item.startswith("/") and Path(item).is_file() for item in listed)

    # What the round found: something new, something that the other process has, and a second input for the new thing.
    write(home / "round", {"new": "n", "old": "o", "new-too": "longer"})
    features(crashing, "new", 9)
    features(crashing, "old", 2, 4)
    features(crashing, "new-too", 9)
    features(other, "found-later", 4)
    corpus.collect(crashing, [crashing, other])
    assert {item.name for item in shared.iterdir() if not item.name.startswith("input-")} == {"new"}
    assert not list((home / "round").iterdir()) and not list((home / "features").iterdir())

    # It goes on with others of them until its time with a few is over. Then it takes all again.
    corpus.few_until[crashing.name] = time.monotonic() + 30.5
    assert corpus.next_round(crashing) and corpus.part(crashing) and "-max_total_time=30" in crashing.command
    assert (home / "round-inputs").read_text().split(",") != listed
    corpus.few_until[crashing.name] = time.monotonic()
    assert corpus.next_round(crashing) and not corpus.part(crashing)
    assert "-max_total_time=0" in crashing.command and "-runs=30" in crashing.command
    assert not [arg for arg in crashing.command if arg.startswith(("-seed_inputs", "-reload"))]

    # After hours with all of them, the time with a few is ten times what they take: 1,001 inputs at 100 a second.
    crashing.began, crashing.facts = time.monotonic() - 36000, {"execs_per_second": 100}
    assert corpus.next_round(crashing) and 95 < corpus.few_until[crashing.name] - time.monotonic() < 101


def test_a_target_that_ends_before_it_fuzzes_gets_fewer_inputs_each_time(tmp_path):
    shared = tmp_path / "shared"
    write(shared, {f"input-{number}{',' * (number == 0)}": str(number) for number in range(5)})
    corpus = fuzz_cores.Corpus(shared, tmp_path / "aside")
    (worker,) = workers_of(tmp_path, "true")
    # What follows -ignore_remaining_args=1 is the target's own, also if it looks the same.
    worker.command = ["target", str(shared), "-max_total_time=0", "-runs=9", "-ignore_remaining_args=1", "-runs=1", "-max_total_time=1"]
    corpus.prepare(worker)
    counts = []
    for worker.unready in range(1, 5):
        if not corpus.next_round(worker):
            counts.append(False)
            continue
        counts.append(sum(name.startswith(f"{tmp_path}/all/input-") for name in (tmp_path / "round-inputs").read_text().split(",")))
        assert (f"-seed_inputs=@{tmp_path}/round-inputs" in worker.command) == (counts[-1] > 0)
        fuzz_cores.set_runs(worker, 7)
        assert worker.command[-3:] == ["-ignore_remaining_args=1", "-runs=1", "-max_total_time=1"] and "-runs=7" in worker.command
    assert counts[0] in (1, 2) and counts[1] in (0, 1) and counts[2:] == [0, False]  # one name can't be in a list


def test_only_an_input_that_crashes_alone_is_set_aside(tmp_path):
    shared, aside, saved = tmp_path / "shared", tmp_path / "aside", tmp_path / "saved"
    write(shared, {"good": "GOOD", "bad": "BAD", "bad-too": "BAD", "long": "BADLY", "other": "BAT"})
    saved.write_text("BAD")
    corpus = fuzz_cores.Corpus(shared, aside)
    assert not corpus.set_aside(saved, longest=100, alone=lambda file: False) and not aside.exists()
    assert corpus.set_aside(saved, longest=100, alone=lambda file: file == saved)
    assert {item.name for item in aside.iterdir()} == {"bad", "bad-too"}
    assert corpus.set_aside(saved, longest=100, alone=lambda file: False)  # another process that began with it
    saved.write_text("BADL")
    assert corpus.set_aside(saved, longest=4, alone=lambda file: True)  # -max_len=4: libFuzzer read no more of it
    assert {item.name for item in shared.iterdir()} == {"good", "other"}
    saved.write_text("")
    assert not corpus.set_aside(saved, longest=100, alone=lambda file: True)


@pytest.mark.parametrize(("log", "fuzzed"), [
    ("#2\tINITED cov: 7\n" + "noise\n" * 50000, True),
    ("INFO: seed corpus\n#256\tpulse  cov: 7\n", False),  # it can come while the first inputs run
    ("the target's own text#2\tINITED cov: 7\n", True),  # it ended no line
    ("", False),
    (f"#2\tINITED cov: 7\n{fuzz_cores.AGAIN}\n#1\tpulse\n", False),
    (qa_tools.LOG_TRIMMED.decode() + "noise\n", True),
])
def test_whether_a_process_got_to_fuzzing(tmp_path, log, fuzzed):
    (tmp_path / "log").write_text(log)
    assert qa_tools.libfuzzer_fuzzed(tmp_path / "log", fuzz_cores.AGAIN) is fuzzed


def test_many_repeats_and_hangs_do_not_fill_the_disk(tmp_path):
    def read(log):
        kind = log.read_text()
        events = [] if kind == "hang" else [{"index": 1, "kind": "abort", "fatal": True}]
        return {"log": log.name, "main_event": 1, "events": events, "crash_key": {"value": None if kind == "hang" else kind}}

    (tmp_path / "own").mkdir()
    crashes = fuzz_cores.Crashes(tmp_path, tmp_path, read, lambda first, other, stays: False)
    (worker,) = workers_of(tmp_path, "true")
    for number in range(50):
        for kind, name in (("crash", "crash"), ("hang", "timeout")):
            worker.log.write_text("bug" if kind == "crash" else "hang")
            write(tmp_path / "own", {f"{name}-{number}": f"{kind} {number}"})
            crashes.take(worker, [(tmp_path / f"own/{name}-{number}", kind)])
    assert (crashes.count("crash"), crashes.count("hang"), crashes.duplicate_count, crashes.unkeyed) == (1, 10, 89, 40)
    assert len(list((tmp_path / "left-out").iterdir())) == 20 and len(list(tmp_path.glob("*.log"))) == 11
    assert worker.facts == {"crash_count": 50, "hang_count": 50}
    for _ in range(50):  # on a full disk nothing is saved
        worker.log.write_text("hang")
        crashes.take(worker, [])
    assert len(crashes.found) == 21 and len(list(tmp_path.glob("*.log"))) == 21


def test_the_largest_huge_request_counts_also_when_its_crash_is_a_repeat(tmp_path):
    (tmp_path / "own").mkdir()
    reports = [crash_report.parse_log(
        f"==1==SPT: huge allocation of {size} bytes, the limit is 1073741824 bytes\n    #0 0x1 in ask /src/p.c:6:1\n".encode()) for size in (3 << 29, 1 << 63, 2 << 30)]
    waiting = iter(reports)
    crashes = fuzz_cores.Crashes(tmp_path, tmp_path, lambda log: {**next(waiting), "log": log.name}, lambda first, other, stays: False)
    (worker,) = workers_of(tmp_path, "true")
    for number in range(3):
        worker.log.write_text("x")
        write(tmp_path / "own", {f"crash-{number}": str(number)})
        crashes.take(worker, [(tmp_path / f"own/crash-{number}", "crash")])
    # The first process's request is listed. AFL++'s are all given, so the largest of them needs no help.
    for fields in (qa_tools.huge_request_fields([(crashes.found[0]["report"], "crash")], crashes.most_requested),
                   qa_tools.huge_request_fields((report, "hang") for report in reports)):
        assert (fields["huge_request_count"], fields["huge_request_max_bytes"], fields["huge_requests"][0]["requested_bytes"]) == (1, 1 << 63, 3 << 29)


def test_a_chatty_target_does_not_fill_the_result(tmp_path):
    """Of the log of another crash only the part that was read stays, and of a repeated one nothing, also in the report."""
    def read(log):
        kind = log.read_text()[0]
        part = log.with_name(f"{log.stem}-read.log")
        part.write_text(f"{kind}, a part")
        return {"log": part.name, "main_event": 1, "events": [{"index": 1, "kind": "abort", "fatal": True}], "crash_key": {"value": kind}, "limitation": f"{log.name} was too long",
                "searched": False, "frames": []}

    (tmp_path / "own").mkdir()
    noted = []
    crashes = fuzz_cores.Crashes(tmp_path, tmp_path, read, lambda first, other, stays: noted.append((other["log"], stays)))
    (worker,) = workers_of(tmp_path, "true")
    for number, kind in enumerate("ABBAAB"):
        worker.log.write_text(kind * 1000)
        write(tmp_path / "own", {f"crash-{number}": str(number)})
        crashes.take(worker, [(tmp_path / f"own/crash-{number}", "crash")])
    assert {path.name: path.stat().st_size for path in tmp_path.glob("*.log")} == {
        "libfuzzer-crash-1.log": 1000, "libfuzzer-crash-1-read.log": 9, "libfuzzer-crash-2.log": 9}
    assert [stays for _, stays in noted] == [True, False, False, False, False] and noted[0][0] == "libfuzzer-crash-2.log"

    empty = {"events": [], "frames": [], "searched": True, "limitation": "", "events_distinct": 0}
    first = dict(empty)
    qa_tools._add_survived_errors(first, read(tmp_path / "libfuzzer-crash-1.log") | {"events": []}, False)
    assert first["limitation"] == "the log of a repeated crash was not searched to its end"
    first = empty | {"searched": False}
    for stays in (False, False, True):
        assert not qa_tools._add_survived_errors(first, read(tmp_path / "libfuzzer-crash-1.log") | {"events": []}, stays)
    assert first["limitation"] == "libfuzzer-crash-1-read.log: libfuzzer-crash-1.log was too long" and not first["searched"]


def test_a_mistyped_option_of_libfuzzer_is_refused(tmp_path):
    program = tmp_path / "target"
    program.write_text("#!/bin/sh\necho 'the target says hello'; printf ' runs   \\t-1\\tRuns\\n max_len\\t0\\tLongest\\n' >&2\n")
    program.chmod(0o755)
    engine_options.EngineOptions(args=["-max_len=9"]).check_names(str(program), {}, tmp_path)
    with pytest.raises(qa_tools.QAToolError, match="no option -max_length. Did you mean -max_len"):
        engine_options.EngineOptions(args=["-max_length=9"]).check_names(str(program), {}, tmp_path)
    program.write_text("#!/bin/sh\nexit 1\n")  # it can't say
    engine_options.EngineOptions(args=["-max_length=9"]).check_names(str(program), {}, tmp_path)


# --- What a person tells the engine ---


@pytest.mark.parametrize(("engine", "options", "code"), [
    ("afl", {"args": ["-o", "elsewhere"]}, "BAD_ENGINE_ARG"),
    ("afl", {"args": ["-Zoelsewhere"]}, "BAD_ENGINE_ARG"),  # two in one
    ("afl", {"args": ["-t", "50"]}, "BAD_ENGINE_ARG"),
    ("afl", {"args": ["--", "/bin/sh"]}, "BAD_ENGINE_ARG"),
    ("afl", {"args": ["-J"]}, "BAD_ENGINE_ARG"),
    ("afl", {"env": ["LD_PRELOAD=x"]}, "BAD_ENGINE_ENV"),
    ("afl", {"env": ["AFL_TARGET_ENV=x"]}, "BAD_ENGINE_ENV"),
    ("afl", {"input_seconds": -1.0}, "BAD_INPUT_TIMEOUT"),
    ("afl", {"input_seconds": float("nan")}, "BAD_INPUT_TIMEOUT"),
    ("afl", {"dictionaries": [Path("/no/such/file")]}, "DICTIONARY_MISSING"),
    ("libfuzzer", {"args": ["-artifact_prefix=/tmp/"]}, "BAD_ENGINE_ARG"),
    ("libfuzzer", {"args": ["-fork=4"]}, "BAD_ENGINE_ARG"),
    ("libfuzzer", {"args": ["-seed=7"]}, "BAD_ENGINE_ARG"),  # it would find the same crash after each start
    ("afl", {"args": ["--"]}, "BAD_ENGINE_ARG"),
    ("afl", {"env": ["AFL_SHA1_FILENAMES=1"]}, "BAD_ENGINE_ENV"),  # the crashes would have other names
    ("libfuzzer", {"args": ["/another/corpus"]}, "BAD_ENGINE_ARG"),
    ("libfuzzer", {"env": ["AFL_FAST_CAL=1"]}, "BAD_ENGINE_ENV"),
])
def test_what_would_break_a_campaign_is_refused(engine, options, code):
    with pytest.raises(qa_tools.QAToolError) as error:
        engine_options.EngineOptions(**options).check(engine)
    assert error.value.code == code


@pytest.mark.parametrize(("engine", "options", "seconds"), [
    ("afl", {}, 1), ("afl", {"input_seconds": 0.2}, 0.2), ("afl", {"input_seconds": 3.5}, 3.5),
    ("afl", {"env": ["AFL_HANG_TMOUT=300"]}, 0.3), ("afl", {"env": ["AFL_HANG_TMOUT=9000"]}, 1),  # an input to begin with still gets a second
    ("libfuzzer", {}, 1200), ("libfuzzer", {"input_seconds": 3.5}, 4),
])
def test_it_is_known_how_long_an_input_may_take(engine, options, seconds):
    asked = engine_options.EngineOptions(**options)
    asked.check(engine)
    assert asked.allowed_seconds == asked.record()["allowed_seconds"] == seconds


def test_the_engine_gets_what_the_person_says(campaign, tmp_path):
    write(tmp_path, {"one.dict": 'a="<a>"', "two.dict": 'b="<b>"\n'})
    dictionaries = [tmp_path / "one.dict", tmp_path / "two.dict"]
    state = tmp_path / "state"
    state.mkdir()
    options = engine_options.EngineOptions(dictionaries, 1.5, ["-g", "4", "-Z"], ["AFL_FAST_CAL=1"])
    found, _, _ = campaign("a", "2", seconds=3, state_dir=state, resume=True, options=options)
    for name in ("default", "core-02"):
        args = (state / f"afl-state/args-{name}").read_text().split("\n")
        own = args[:args.index("--")]
        assert own[own.index("-t") + 1] == "1500" and own[-3:] == ["-g", "4", "-Z"] and "-x" in own
    assert [item["name"] for item in found["engine_options"]["dictionaries"]] == ["one.dict", "two.dict"]
    assert found["engine_options"]["input_timeout_seconds"] == 1.5 and found["engine_options"]["engine_env"] == ["AFL_FAST_CAL=1"]

    folder = tmp_path / "prepared"
    folder.mkdir()
    options = engine_options.EngineOptions(dictionaries, 1.5, ["-max_len=9"])
    options.check("libfuzzer")
    before = options.record()
    for file in dictionaries:  # what the person does with their files later changes nothing
        file.unlink()
    options.prepare(folder)
    assert options.record() == before and options.longest == 9
    assert options.libfuzzer() == [f"-dict={folder}/dictionary", "-timeout=2", "-max_len=9"]
    assert (folder / "dictionary").read_text() == 'a="<a>"\nb="<b>"\n\n'


def test_a_limit_of_runs_is_for_this_job_alone(campaign, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    campaign("a", "1", state_dir=state, resume=True)
    found, _, out = campaign("b", "1", state_dir=state, resume=True, max_runs=1500)
    beats = [json.loads(line)["data"] for line in (out / "heartbeats.jsonl").read_text().splitlines()]
    counted = [beat for beat in beats if beat.get("job_exec_count") and beat["progress"]]
    assert found["planned_runs"] == 1500 and counted and beats[-1]["job_exec_count"]
    for beat in counted:
        assert beat["job_exec_count"] < beat["exec_count"]
        assert (beat["progress"]["done"], beat["progress"]["total"]) == (min(beat["job_exec_count"], 1500), 1500)


def test_a_stopped_campaign_with_only_a_limit_of_runs_was_stopped_early(campaign):
    cancel = threading.Event()
    timer = threading.Timer(1.5, cancel.set)
    timer.start()
    found, _, _ = campaign("job", "1", seconds=0, max_runs=10**9, cancel_event=cancel)
    timer.join()
    assert found["cancelled"] and [gap["code"] for gap in job_answers.fuzzing_gaps(found)][:1] == ["STOPPED_EARLY"]


def queues(out):
    """What the queue of each process holds."""
    return {folder.name: contents(folder / "queue") for folder in fuzz_cores.folders(out)}


def shared_campaign(out):
    """Three processes. Two inputs are equal under other names, one has the same size as another and other content."""
    write(out / "default/queue", {"id:000000,orig:a": "aaaa" * 2000, "id:000001,src:000000": "bbbb" * 2000, "README.txt": "aaaa" * 2000})
    write(out / "core-02/queue", {"id:000000,orig:a": "aaaa" * 2000, "id:000001,sync:default,src:000001": "bbbb" * 2000})
    write(out / "core-03/queue", {"id:000000,orig:a": "aaaa" * 2000, "id:000001,src:000000": "cccc" * 2000, "id:000002,src:000000": ""})
    write(out / "core-03/crashes", {"id:000000,sig:06": "aaaa" * 2000})
    return queues(out)


def test_equal_inputs_are_stored_once(tmp_path):
    before = shared_campaign(tmp_path)
    assert fuzz_cores.share_inputs(tmp_path) == 3 * 8000
    assert queues(tmp_path) == before
    assert (tmp_path / "default/queue/id:000000,orig:a").stat().st_nlink == 3
    assert (tmp_path / "default/queue/id:000001,src:000000").samefile(tmp_path / "core-02/queue/id:000001,sync:default,src:000001")
    for alone in ("core-03/queue/id:000001,src:000000", "core-03/crashes/id:000000,sig:06", "default/queue/README.txt"):
        assert (tmp_path / alone).stat().st_nlink == 1
    assert fuzz_cores.share_inputs(tmp_path) == 0
    assert not list(tmp_path.glob("*/.spt*"))

    # A file that had several names already counts when the last of them is gone.
    write(tmp_path / "core-04/queue", {"id:000000,orig:a": "aaaa" * 2000})
    os.link(tmp_path / "core-04/queue/id:000000,orig:a", tmp_path / "core-04/queue/id:000001,src:000000")
    assert fuzz_cores.share_inputs(tmp_path) == 8000
    shutil.rmtree(tmp_path / "core-04")

    # A process whose AFL++ writes in place gets its own files, and the others keep theirs.
    lock = os.open(tmp_path / "core-02", os.O_RDONLY)
    fcntl.flock(lock, fcntl.LOCK_EX)
    with pytest.raises(qa_tools.QAToolError, match="Another job uses"):
        fuzz_cores.own_inputs(tmp_path / "core-02")
    os.close(lock)
    fuzz_cores.own_inputs(tmp_path / "core-02")
    assert queues(tmp_path) == before and not list(tmp_path.glob("*/.spt*"))
    (tmp_path / "core-02/queue/id:000000,orig:a").write_text("changed")
    assert queues(tmp_path) == {**before, "core-02": {**before["core-02"], "id:000000,orig:a": "changed"}}


def test_inputs_stay_as_they_are_where_they_cannot_be_shared(tmp_path, monkeypatch):
    before = shared_campaign(tmp_path)
    links = lambda: [item.stat().st_nlink for item in tmp_path.glob("*/queue/*")]  # noqa: E731

    # AFL++ of another job runs in one of the folders.
    lock = os.open(tmp_path / "core-03", os.O_RDONLY)
    fcntl.flock(lock, fcntl.LOCK_EX)
    assert fuzz_cores.share_inputs(tmp_path) == 0 and set(links()) == {1}
    os.close(lock)

    # No links on this file system.
    def refuse(*_args):
        raise PermissionError(1, "Operation not permitted")

    with monkeypatch.context() as patch:
        patch.setattr(fuzz_cores.os, "link", refuse)
        assert fuzz_cores.share_inputs(tmp_path) == 0 and set(links()) == {1}
    assert fuzz_cores.share_inputs(tmp_path, lambda: True) == 0 and set(links()) == {1}

    # A queue that is a link to another folder is not followed.
    (tmp_path / "core-02/queue").rename(tmp_path / "elsewhere")
    (tmp_path / "core-02/queue").symlink_to(tmp_path / "elsewhere")
    fuzz_cores.share_inputs(tmp_path)
    assert all(item.stat().st_nlink == 1 for item in (tmp_path / "elsewhere").iterdir())
    assert contents(tmp_path / "elsewhere") == before["core-02"]


def test_a_file_with_all_the_names_it_can_have(tmp_path, monkeypatch):
    for number in range(5):
        write(tmp_path / f"core-0{number}/queue", {"id:000000,orig:a": "same"})
    before, link = queues(tmp_path), os.link

    def limited(source, target):
        if os.stat(source).st_nlink == 2:
            raise OSError(errno.EMLINK, "Too many links")
        link(source, target)

    monkeypatch.setattr(fuzz_cores.os, "link", limited)
    fuzz_cores.share_inputs(tmp_path)
    assert queues(tmp_path) == before
    assert sorted(item.stat().st_nlink for item in tmp_path.glob("*/queue/*")) == [1, 2, 2, 2, 2]


@pytest.mark.parametrize("step", ["link", "replace"])
def test_a_kill_while_inputs_are_shared_loses_none(tmp_path, monkeypatch, step):
    class Killed(BaseException):
        pass

    def killed(*_args):
        raise Killed

    before = shared_campaign(tmp_path)
    with monkeypatch.context() as patch:
        if step == "link":
            patch.setattr(fuzz_cores.os, "link", killed)
        else:
            patch.setattr(Path, "replace", killed)
        patch.setattr(Path, "unlink", lambda *_args, **_options: None)  # nobody tidies up after a kill
        with pytest.raises(Killed):
            fuzz_cores.share_inputs(tmp_path)
    assert queues(tmp_path) == before
    assert len(list(tmp_path.glob("*/.spt-spare"))) == (step == "replace")
    assert fuzz_cores.share_inputs(tmp_path) == 3 * 8000
    assert queues(tmp_path) == before and not list(tmp_path.glob("*/.spt-spare"))


@pytest.mark.parametrize(("args", "env", "own"), [
    (["-p", "fast"], ["AFL_DISABLE_TRIM=1"], False), (["-N"], [], True), (["-DN"], [], True),
    ([], ["AFL_CUSTOM_MUTATOR_LIBRARY=/workspace/mutator.so"], True), ([], ["AFL_PYTHON_MODULE=mutator"], True),
])
def test_only_a_job_that_can_write_in_place_gets_its_own_inputs(campaign, tmp_path, args, env, own):
    state = tmp_path / "state"
    state.mkdir()
    campaign("a", "2", seconds=2, state_dir=state, resume=True)
    out = state / "afl-state"
    for folder in fuzz_cores.folders(out):
        write(folder / "queue", INPUTS)
    fuzz_cores.share_inputs(out)
    shared = [out / "default/queue" / name for name in INPUTS]
    assert all(item.stat().st_nlink == 2 for item in shared)
    campaign("b", "2", seconds=2, state_dir=state, resume=True, options=engine_options.EngineOptions(args=args, env=env))
    assert {item.stat().st_nlink for item in shared} == ({1} if own else {2})
    assert all(item.read_text() == INPUTS[item.name] for item in shared)


def test_sharing_inputs_never_costs_the_job_its_result(tmp_path, monkeypatch, capsys):
    before = shared_campaign(tmp_path)
    cancelled = threading.Event()
    for name, fault in (("folders", OSError("gone")), ("share_inputs", MemoryError())):
        def fail(*_args, _fault=fault):
            raise _fault

        with monkeypatch.context() as patch:
            patch.setattr(fuzz_cores, name, fail)
            qa_native._share_inputs(tmp_path, cancelled)
        assert "keeps its copies" in capsys.readouterr().err

    # A signal ends it, and after one there is only a little time.
    def signalled(out, stop):
        assert not stop()
        cancelled.set()
        assert stop()
        return 0

    with monkeypatch.context() as patch:
        patch.setattr(fuzz_cores, "share_inputs", signalled)
        qa_native._share_inputs(tmp_path, cancelled)
    monkeypatch.setattr(qa_native, "SHARE_SECONDS_STOPPED", -1)
    qa_native._share_inputs(tmp_path, cancelled)
    assert all(item.stat().st_nlink == 1 for item in tmp_path.glob("*/queue/*"))
    monkeypatch.setattr(qa_native, "SHARE_SECONDS_STOPPED", 60)
    qa_native._share_inputs(tmp_path, cancelled)
    assert (tmp_path / "default/queue/id:000000,orig:a").stat().st_nlink == 3 and queues(tmp_path) == before
