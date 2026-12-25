"""Fuzzing on several cores: how many, what each does, and one result. The engines are small fakes here.
tests/containers/qualify_qa.py checks the real ones."""

from __future__ import annotations

import json
import os
import resource
import sys
import threading
import time
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "commands"))

import cores  # noqa: E402
import fuzz_cores  # noqa: E402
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
    assert fuzz_cores.plan("all", 100 << 20).cores == 8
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
    assert busy > 25 and idle < 10 and whole["cpu_percent"] == pytest.approx((busy + idle) / 2, abs=0.2)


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
end() { printf 'execs_done : 1000\\nexecs_per_sec : 50.0\\nsaved_crashes : 2\\nsaved_hangs : 0\\ncorpus_count : 3\\nedges_found : 9\\n' > "$d/fuzzer_stats"; }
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
                engine, target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True, timeout_seconds=seconds,
                max_runs=None, raw_dir=out / "raw", evidence_dir=out / "evidence", normalized_dir=out / "normalized",
                report_dir=out / "report", log_stream=log, job_id=name, cores=cores,
                heartbeat_file=out / "heartbeats.jsonl", heartbeat_interval=1.0, **more)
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
    assert found["seed_count_out"] == len(kept)
    assert [(w["name"], w["exec_count"], w["ended_early"]) for w in found["workers"]] == [
        ("default", 1000, False), ("core-02", 1000, False), ("core-03", 1000, False)]
    listed = json.loads((out / "normalized/crashes.json").read_text())["crashes"]
    assert {item["found_by"] for item in listed} <= {"default", "core-02", "core-03"} and len(listed) == 3

    beats = [json.loads(line) for line in (out / "heartbeats.jsonl").read_text().splitlines()]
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
    assert found["exec_count"] == 3000 and "bug-default" in crashes and not found["ended_early"]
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
    for name, asked, total, seeds in (("a", "1", 1000, 2), ("b", "3", 3000, 4), ("c", "2", 3000, 4), ("d", "1", 3000, 4)):
        found, crashes, out = campaign(name, asked, seconds=3, state_dir=state, resume=True)
        saved = json.loads((state / "campaign-state.json").read_text())
        assert (found["cores"], saved["total_exec_count"], found["resumed"]) == (int(asked), total, name != "a")
        assert len({path.read_text() for path in (out / "evidence/seeds").iterdir()}) == seeds
        args = (state / "afl-state/args-default").read_text().split("\n")
        assert (args[1] == "-") == (name != "a")
        # On one core after several it is still a main process, so it takes what the others left.
        assert ("-M" in args) == (name != "a")
        # Numbers of a process that took no part are not in the result.
        assert len(list((out / "raw/afl-out").glob("*/fuzzer_stats"))) == int(asked)
    # The one that was new in the second job started from what the first one knew.
    assert Path((state / "afl-state/args-core-03").read_text().split("\n")[1]).name == "resumed-corpus"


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
    _, crashes, _ = campaign("c", "1", seconds=3, state_dir=state, resume=True)
    assert {"bug-before-restart", "bug-after"} <= set(crashes)
    _, crashes, _ = campaign("d", "2", seconds=3, state_dir=state, resume=True)
    assert not {"bug-before-restart", "bug-after"} & set(crashes)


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


def test_the_first_crash_ends_all_libfuzzer_processes(campaign, tmp_path):
    target = tmp_path / "bin/lf"
    target.write_text(FAKE_LIBFUZZER)
    target.chmod(0o755)
    found, crashes, out = campaign("job", "3", engine="libfuzzer", target=target, seconds=30)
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
    found, crashes, out = campaign("job", "3", engine="libfuzzer", target=target, seconds=30, findings=findings)
    assert crashes in (["INPUT-A", "INPUT-B"], ["INPUT-A2", "INPUT-B"]) and (found["crash_count"], found["duplicate_count"]) == (2, 1)
    said = {item["logical_locations"][0]["name"]: item["message"] for item in findings}
    assert len(findings) == 2 and set(said) == {"bug_a", "bug_b"}
    assert "Left out as repeats: 1 saved. They crash like" in (out / "report/fuzz-summary.md").read_text()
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
    beats = [json.loads(line)["exec_count"] for line in (out / "heartbeats.jsonl").read_text().splitlines()]
    assert max(beats) == 580


def test_a_crash_that_only_another_process_saved_names_its_input(campaign, tmp_path):
    target = tmp_path / "bin/lf"
    # Two processes find bug_a, and the first can't save its input.
    target.write_text(FAKE_LIBFUZZER_CRASHES.replace("sleep 1; crash ffff", "prefix=/none/; sleep 1; crash ffff").replace("core-03)", "none)")
                      .replace("INPUT-B bug_b", "INPUT-B bug_a"))
    target.chmod(0o755)
    findings = []
    found, crashes, _ = campaign("job", "2", engine="libfuzzer", target=target, seconds=30, findings=findings)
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
        qa_tools._add_worker_reports(report, [second], None, None)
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
    qa_tools._add_worker_reports(report, logs[1:] + logs[:1], None, None)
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
    found, crashes, _ = campaign("job", "2", engine="libfuzzer", target=target, seconds=30, findings=findings)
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
