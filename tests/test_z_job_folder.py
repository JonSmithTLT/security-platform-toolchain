"""A job needs no new name and no new folder: what an earlier job left goes to earlier/1, and nothing gets lost."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "commands"))
import job_answers
import job_folder
import qa_native

ROOT = Path(__file__).resolve().parents[1]
REPORT = {"schema": "spt.answer/1", "data_schema": "spt.native-job/1", "data": {"job": {"id": "a"}}}


@pytest.fixture(autouse=True)
def let_go():
    yield
    while job_folder.HELD:
        os.close(job_folder.HELD.pop())


@pytest.fixture
def out(tmp_path):
    folder = tmp_path / "out"
    folder.mkdir()
    return folder


def job(folder, report=REPORT, text="first", tool="native-ci"):
    """What a job leaves."""
    (folder / "logs").mkdir()
    (folder / f"logs/{tool}.log").write_text(text)
    (folder / f"results/{tool}/raw").mkdir(parents=True)
    (folder / f"results/{tool}/raw/data").write_text(text)
    if report:
        (folder / "job-report.json").write_text(json.dumps(report))
        (folder / "manifest.json").write_text("{}")


def files(folder):
    return {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def beat(folder, state, age=0.0):
    path = folder / "heartbeat.json"
    path.write_text(json.dumps({"schema": "spt.answer/1", "data": {"state": state, "job_id": "a", "tool": "fuzzing"}}))
    os.utime(path, (time.time() - age,) * 2)


def test_a_job_killed_while_it_wrote_its_manifest_does_not_stop_the_next(out):
    job(out)
    (out / "manifest.json").rename(out / "manifest.json.partial")
    before = files(out)
    place = job_folder.take(out, lambda text: None)
    assert place == out / "earlier/1" and files(place) == before and os.listdir(out) == ["earlier"]


def test_the_results_of_each_job_stay_as_they_were(out):
    said, before = [], []
    for number, text in enumerate(("first", "second", "third"), 1):
        place = job_folder.take(out, said.append)
        while job_folder.HELD:
            os.close(job_folder.HELD.pop())
        assert place == (out / f"earlier/{number - 1}" if number > 1 else None)
        assert [path.name for path in out.iterdir()] == (["earlier"] if number > 1 else [])
        job(out, text=text)
        before.append({name: data for name, data in files(out).items() if not name.startswith("earlier/")})
    assert files(out / "earlier/1") == before[0] and files(out / "earlier/2") == before[1]
    assert said == [f"The results of the job before are now in {out}/earlier/{number}." for number in (1, 2)]


@pytest.mark.parametrize("report", [
    REPORT, {"schema_version": "1.0.0", "tool": "native-ci", "job_id": "x", "status": "success"}], ids=["2.0", "1.0"])
def test_a_report_of_each_version_is_known(out, report):
    job(out, report, tool="a-scan")
    assert job_folder.take(out, print) == out / "earlier/1"


def test_a_job_that_was_killed_leaves_no_report(out):
    job(out, None)
    assert job_folder.take(out, print) == out / "earlier/1"


@pytest.mark.parametrize("make, name", [
    (lambda out: (out / "notes.txt").write_text("mine"), "notes.txt"),
    (lambda out: (job(out), (out / "notes.txt").write_text("mine")), "notes.txt"),
    (lambda out: (out / "results/mine").mkdir(parents=True), "results"),
    (lambda out: (out / "logs").mkdir() or (out / "logs/app.log").write_text("mine"), "logs"),
    (lambda out: (out / "job-report.json").write_text('{"jobs": 4}'), "job-report.json"),
    (lambda out: (out / "heartbeat.json").write_text("60"), "heartbeat.json"),
    (lambda out: (job(out), (out / "sbom").symlink_to(out.parent)), "sbom"),
    (lambda out: (out / "earlier").symlink_to(out.parent), "earlier"),
])
def test_what_spt_did_not_make_stays(out, make, name):
    make(out)
    before = files(out)
    with pytest.raises(ValueError, match=f"no SPT job made: {name}"):
        job_folder.take(out, print)
    assert files(out) == before


def test_no_folder(tmp_path):
    with pytest.raises(ValueError, match="there is no output folder"):
        job_folder.take(tmp_path / "none")


@pytest.fixture(autouse=True)
def short_look(monkeypatch):
    monkeypatch.setattr(job_folder, "WATCH_SECONDS", 0.2)


def test_a_job_that_works_keeps_the_others_out(out):
    program = "import sys; sys.path.insert(0, sys.argv[1]); import job_folder; job_folder.take(sys.argv[2]); print('in', flush=True); sys.stdin.read()"
    with subprocess.Popen([sys.executable, "-c", program, ROOT / "commands", out], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as other:
        assert other.stdout.readline() == "in\n"
        job(out, None)
        before = files(out)
        with pytest.raises(ValueError, match="another job is still writing"):
            job_folder.take(out, print)
        assert files(out) == before
        # Killed, so that it cannot tidy up. Nobody has to wait or delete anything after that.
        other.kill()
        other.wait()
    assert job_folder.take(out, print) == out / "earlier/1"


@pytest.mark.parametrize("beats, busy", [(True, True), (False, False)])
def test_a_job_of_an_older_image_has_no_lock(out, monkeypatch, beats, busy):
    job(out, None, tool="fuzzing")
    beat(out, "running", age=3)
    monkeypatch.setattr(job_folder, "WATCH_SECONDS", 1)
    monkeypatch.setattr(job_folder.time, "sleep", lambda _: beat(out, "running") if beats else None)
    if busy:
        with pytest.raises(ValueError, match="may still be writing"):
            job_folder.take(out, print)
        assert (out / "logs/fuzzing.log").is_file() and not (out / "earlier").exists()
    else:
        assert job_folder.take(out, print) == out / "earlier/1"


@pytest.mark.parametrize(("locks", "every", "age", "busy"), [
    (True, 3600, 70, False), (True, 5, 70, False),   # It would have the lock.
    (False, 3600, 70, True), (False, 3600, 3 * 3600 + 60, False), (False, 5, 70, False)])
def test_a_job_that_says_how_often_it_writes(out, monkeypatch, locks, every, age, busy):
    if not locks:
        monkeypatch.setattr("fcntl.flock", lambda *_: (_ for _ in ()).throw(OSError(9, "Bad file descriptor")))
    monkeypatch.setattr(job_folder, "WATCH_SECONDS", 10)
    monkeypatch.setattr(job_folder.time, "sleep", lambda _: pytest.fail("it waits"))
    job(out, None, tool="fuzzing")
    beat(out, "running", age=age)
    path = out / "heartbeat.json"
    told, when = json.loads(path.read_text()), path.stat()
    told.setdefault("data", {})["interval_seconds"] = every
    path.write_text(json.dumps(told))
    os.utime(path, ns=(when.st_atime_ns, when.st_mtime_ns))
    if busy:
        with pytest.raises(ValueError, match="may still be writing"):
            job_folder.take(out, print)
    else:
        assert job_folder.take(out, print) == out / "earlier/1"


def test_every_state_of_a_running_job_is_known(out):
    assert job_folder.GOING >= set(job_answers.RUNNING_STATES)


@pytest.mark.parametrize("state", ["checking_seeds", "running"])
def test_a_lock_that_only_one_machine_sees(out, monkeypatch, state):
    """The lock is free here, and the heartbeat says that the job works."""
    job(out, None, tool="fuzzing")
    beat(out, state)
    monkeypatch.setattr(job_folder.time, "sleep", lambda _: beat(out, state))
    with pytest.raises(ValueError, match="may still be writing"):
        job_folder.take(out, print)


def test_a_build_of_an_older_image_that_still_writes(out, monkeypatch):
    job(out, None)
    log = next((out / "logs").iterdir())
    monkeypatch.setattr(job_folder.time, "sleep", lambda _: log.write_text(log.read_text() + "more"))
    with pytest.raises(ValueError, match="may still be writing"):
        job_folder.take(out, print)


def test_an_old_heartbeat_needs_no_look(out, monkeypatch):
    job(out, None, tool="fuzzing")
    beat(out, "running", age=3600)
    monkeypatch.setattr(job_folder.time, "sleep", lambda _: pytest.fail("it waits"))
    assert job_folder.take(out, print) == out / "earlier/1"


def test_a_drive_without_locks(out, monkeypatch):
    monkeypatch.setattr("fcntl.flock", lambda *_: (_ for _ in ()).throw(OSError(9, "Bad file descriptor")))
    job(out)
    assert job_folder.take(out, print) == out / "earlier/1"
    job(out, None)
    with pytest.raises(ValueError, match="may still be writing"):
        job_folder.take(out, print)


@pytest.mark.parametrize("stop_after", range(5))
def test_a_stop_in_the_middle_does_not_split_a_result(out, monkeypatch, stop_after):
    job(out)
    before, rename, count = files(out), os.rename, iter(range(100))

    class Killed(BaseException):
        pass

    def killed(*args):
        if next(count) == stop_after:
            raise Killed
        rename(*args)

    monkeypatch.setattr(job_folder.os, "rename", killed)
    if stop_after < 5:  # The report, the manifest, results, logs, and the name of their folder.
        with pytest.raises(Killed):
            job_folder.take(out, print)
        monkeypatch.setattr(job_folder.os, "rename", rename)
        assert not (out / "job-report.json").exists() or stop_after == 0
    job_folder.take(out, print)
    assert {name: data for name, data in files(out).items()} == {f"earlier/1/{name}": data for name, data in before.items()}


def test_results_that_cannot_be_moved_stay_together(out, monkeypatch):
    job(out)
    before, rename = files(out), os.rename

    def refuse(source, target):
        if source == out / "results":
            raise PermissionError(13, "Permission denied")
        rename(source, target)

    monkeypatch.setattr(job_folder.os, "rename", refuse)
    with pytest.raises(ValueError, match="cannot be moved aside"):
        job_folder.take(out, print)
    assert files(out) == before


def test_what_the_job_reads_is_not_moved_away(out):
    job(out)
    before = files(out)
    with pytest.raises(ValueError, match="in its own output folder"):
        job_folder.take(out, print, reads=[None, out / "results/native-ci"])
    assert files(out) == before


def test_the_file_of_the_job_for_its_heartbeats_stays(out):
    job(out)
    (out / "beats.jsonl").write_text("{}\n")
    assert job_folder.take(out, print, own=[None, out / "beats.jsonl"]) == out / "earlier/1"
    assert (out / "beats.jsonl").is_file()


def test_the_name_of_a_job(monkeypatch):
    monkeypatch.setenv("JOB_ID", " mine ")
    assert job_folder.job_id() == "mine"
    monkeypatch.delenv("JOB_ID")
    first, second = job_folder.job_id(), job_folder.job_id()
    assert first != second and first.startswith("job-20")
    assert qa_native._parse_args(["replay", "--target", "/bin/true", "--cases", "/x"]).job_id.startswith("job-20")


def test_the_list_of_files_has_only_those_of_this_job(out):
    job(out)
    job_folder.take(out, print)
    job(out, text="second")
    subprocess.run([sys.executable, ROOT / "common/emit-artifact-manifest.py", "--artifacts-dir", out], check=True, capture_output=True)
    listed = [entry["path"] for entry in json.loads((out / "manifest.json").read_text())["artifacts"]]
    assert "results/native-ci/raw/data" in listed and not [path for path in listed if path.startswith("earlier")]


def test_the_paths_that_a_job_reads(tmp_path):
    args = SimpleNamespace(artifacts_dir=tmp_path, target=tmp_path / "a", cases=[tmp_path / "b"], timeout=3, state_dir=tmp_path)
    assert job_folder.read_by(args) == [tmp_path / "a", tmp_path / "b"]


@pytest.fixture
def bench(tmp_path):
    """A host command for a target in a container, before its first container."""
    import qa_protocol_target as target

    runner = target.Runner.__new__(target.Runner)
    runner.args = SimpleNamespace(artifacts_dir=tmp_path / "job")
    runner.sources, runner.artifacts, runner.private = {}, tmp_path / "job", tmp_path / "job.target"
    runner.artifacts.mkdir()
    return runner


def test_the_host_command_makes_room_and_lets_the_fuzzer_in(bench):
    job(bench.artifacts, tool="protocol-fuzzing")
    bench.take_directory()
    assert [path.name for path in bench.artifacts.iterdir()] == ["earlier"] and bench.private.is_dir()
    # The fuzzer in its container takes the same folder.
    assert job_folder.take(bench.artifacts, print) is None


def test_what_a_killed_host_command_knew_is_put_away(bench, monkeypatch):
    import qa_protocol_handshake as handshake
    import qa_protocol_target as target

    lock = bench.private / handshake.RUNNER_DIR / handshake.LOCK_NAME
    lock.parent.mkdir(parents=True)
    (lock.parent / "compose.json").write_text("known")
    held = handshake.take_lock(lock)
    monkeypatch.setattr(target, "cleanup", list)
    with pytest.raises(target.qa_tools.QAToolError, match="another command uses it"):
        bench.take_directory()
    os.close(held)
    monkeypatch.setattr(target, "cleanup", lambda: [f"spt-qa-1-target: {lock}: no answer"])
    with pytest.raises(target.qa_tools.QAToolError, match="cannot be removed"):
        bench.take_directory()
    monkeypatch.setattr(target, "cleanup", list)
    bench.take_directory()
    assert (bench.private.with_name("job.target-1") / handshake.RUNNER_DIR / "compose.json").read_text() == "known"
    assert bench.private.is_dir() and not any(bench.private.iterdir())
