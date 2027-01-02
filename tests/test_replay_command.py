"""The replay commands that end the summary of a fuzzing job."""

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol_target  # noqa: E402
import replay_command  # noqa: E402

HOSTNAME = "125 105 {device} {folder}/6bd685c0b9c4/hostname /etc/hostname rw,relatime - ext4 /dev/vda rw\n"
# From a real container.
MOUNTS = ("105 74 0:43 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A\n"
          "107 105 0:51 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
          "123 105 254:0 {job} /artifacts rw,relatime - ext4 /dev/vda rw,discard\n"
          "124 105 254:0 /home/me/tiff /workspace ro,relatime - ext4 /dev/vda rw,discard\n")


def _lines(job="/home/me/tiff/fuzz/n1", device="254:0", folder="/var/lib/docker/containers", **options):
    mounts = MOUNTS.format(job=job) + HOSTNAME.format(device=device, folder=folder)
    words = {"job_id": "n1", "artifacts": Path("/artifacts"), "target": Path("/workspace/pkg/bin/app"), "package": None,
             "target_args": ["-D"], "max_allocation_mb": None, "mounts": replay_command.read_mounts(mounts), **options}
    return replay_command.lines(**words)


def _command(lines):
    """The words of the command, as a shell reads them."""
    block = lines[lines.index("```bash") + 1:lines.index("```")]
    return shlex.split(block[0]), shlex.split("\n".join(block[1:]).replace("\\\n", " "))


def test_the_command_has_the_folders_of_the_host():
    lines = _lines(package=Path("/workspace/pkg"))
    made, run = _command(lines)
    assert made == ["mkdir", "-p", "/home/me/tiff/fuzz/n1-replay"]
    assert run == [
        "docker", "run", "--rm", "-t", "--network", "none", "--user", "$(id -u):$(id -g)", "-e", "JOB_ID=n1-replay",
        "-v", "/home/me/tiff:/workspace:ro", "-v", "/home/me/tiff/fuzz/n1:/fuzzed:ro",
        "-v", "/home/me/tiff/fuzz/n1-replay:/artifacts", replay_command.image("qa-native"), "replay", "--package", "/workspace/pkg",
        "--target-arg=-D", "--settings=none", "--cases", "/fuzzed/results/fuzzing/evidence/crashes"]
    assert lines[-1] == "```" and "FOLDER_AT" not in "\n".join(lines)


def test_a_target_that_the_job_compiled_comes_from_its_output():
    _made, run = _command(_lines(target=Path("/artifacts/results/fuzzing/evidence/target/app"), target_args=[], max_allocation_mb=64, timeout="2m"))
    assert run[run.index("replay") + 1:] == [
        "--target", "/fuzzed/results/fuzzing/evidence/target/app", "--max-allocation-mb=64", "--timeout=2m",
        "--cases", "/fuzzed/results/fuzzing/evidence/crashes"]
    assert not any(word.endswith(":/workspace:ro") for word in run)


def test_names_with_spaces_and_quotes_stay_one_word():
    _made, run = _command(_lines(job="/home/me/my\\040runs/it's", target=Path("/workspace/a b"), target_args=["--x=$HOME y"]))
    assert "/home/me/my runs/it's:/fuzzed:ro" in run and "/workspace/a b" in run and "--target-arg=--x=$HOME y" in run


@pytest.mark.parametrize("where", [
    {"device": "8:1"},  # the engine is on another file system, so these paths can be below any folder of the host
    {"folder": "/data/docker/containers"},  # the same: this is not where the engine keeps it, so it can be a part of the path
])
def test_an_unknown_folder_is_a_name_to_replace(where):
    lines = _lines(**where)
    _made, run = _command(lines)
    assert "FOLDER_AT_WORKSPACE:/workspace:ro" in run and "FOLDER_AT_ARTIFACTS-replay:/artifacts" in run
    assert "/home/me" not in "\n".join(lines)
    assert lines[-1] == ("Replace FOLDER_AT_WORKSPACE with the full path of the folder that you mounted at /workspace and "
                         "FOLDER_AT_ARTIFACTS with the full path of the folder that you mounted at /artifacts. "
                         "This container can't see it. To have it filled in next time, start the job with "
                         '-e HOST_WORKSPACE="FOLDER" and -e HOST_ARTIFACTS="FOLDER".')


def test_the_person_who_starts_the_job_can_name_the_folders(monkeypatch):
    monkeypatch.setenv("HOST_WORKSPACE", "/scratch/me/tiff")
    monkeypatch.setenv("HOST_ARTIFACTS", "/scratch/me/out 1")
    lines = _lines(device="8:1")
    made, run = _command(lines)
    assert "/scratch/me/tiff:/workspace:ro" in run and "/scratch/me/out 1:/fuzzed:ro" in run and made[-1] == "/scratch/me/out 1-replay"
    assert "FOLDER_AT" not in "\n".join(lines)


def test_a_job_of_spt_run_has_its_own_short_command(monkeypatch):
    monkeypatch.setenv("SPT_REPLAY", "cd '/my code' && spt run replay fuzz 3")
    lines = _lines(device="8:1")
    assert lines[lines.index("```bash") + 1:] == ["cd '/my code' && spt run replay fuzz 3", "```"]


def test_a_job_that_found_only_hangs_says_how_to_replay_those(monkeypatch):
    lines = _lines(hangs=True)
    assert lines[1] == "## Replay the hangs" and "says where the program is when their time is over" in lines[3] and "different bugs" not in lines[3]
    assert _command(lines)[1][-2:] == ["--cases", "/fuzzed/results/fuzzing/evidence/hangs"]
    monkeypatch.setenv("SPT_REPLAY", "spt run replay fuzz 3")
    lines = _lines(hangs=True)
    assert lines[1] == "## Replay the hangs" and lines[3] == "This builds the program from the source of now, runs them again, and says where the program is when their time is over:"
    # A slow program is as slow as it was, also if it ends within the time of the replay.
    lines = _lines(hangs=True, slow_after=0.5)
    assert lines[3] == "This builds the program from the source of now, runs them again, and says which still take longer than 0.5 seconds, and where the program is then:"
    monkeypatch.delenv("SPT_REPLAY")
    lines = _lines(hangs=True, slow_after=1.0, timeout="2m")
    assert lines[3].startswith("This runs them again, and says which still take longer than 1 second, and where") and "--settings=none --timeout=2m --slow-after=1 " in " ".join(_command(lines)[1])


def test_a_folder_that_a_mount_cannot_take_is_not_printed():
    _made, run = _command(_lines(job="/home/me/a:b"))
    assert "FOLDER_AT_ARTIFACTS:/fuzzed:ro" in run and "/home/me/tiff:/workspace:ro" in run


def test_a_name_that_is_no_utf_8_does_not_break_the_summary():
    _made, run = _command(_lines(job="/home/j\udcfcrgen/out"))
    assert "FOLDER_AT_ARTIFACTS:/fuzzed:ro" in run
    assert _lines(target_args=["\udcfc"]) == []


def test_without_a_mounted_output_folder_there_is_no_command():
    assert _lines(artifacts=Path("/tmp/out")) == [] and _lines(mounts=[]) == []


# ---------------------------------------------------------------------------
# A protocol campaign with a target container
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("line, shown, hidden", [
    (["-e", "PASSWORD=a b", "broker", "-c", "x=1"], ["-e", "PASSWORD=VALUE", "broker", "-c", "x=1"], True),
    (["--env=KEY=s", "broker"], ["--env=KEY=VALUE", "broker"], True),
    (["--env", "KEY=s", "-ie", "B=t", "broker"], ["--env", "KEY=VALUE", "-ie", "B=VALUE", "broker"], True),
    (["-ePASSWORD=x", "-e=TOKEN=abc", "-itePIN=1", "broker"], ["-ePASSWORD=VALUE", "-e=TOKEN=VALUE", "-itePIN=VALUE", "broker"], True),
    (["-veA=/b:/c", "-pe=1", "broker"], ["-veA=/b:/c", "-pe=1", "broker"], False),  # the values of -v and -p
    (["-e", "HOME", "-v", "/a=b:/c", "broker"], ["-e", "HOME", "-v", "/a=b:/c", "broker"], False),
])
def test_the_values_of_variables_are_not_printed(line, shown, hidden):
    assert qa_protocol_target.without_values(line) == (shown, hidden)


def _args(tmp_path, **options):
    return argparse.Namespace(**{**qa_protocol_target.TARGET_DEFAULTS, "fuzzer_image": "spt/fuzzer:1", "artifacts_dir": tmp_path / "my run",
                                 "state_dir": None, "settings_path": None, **options})


def test_a_protocol_replay_names_the_settings_of_the_run(tmp_path):
    text = qa_protocol_target.replay_text(_args(tmp_path, settings_path=tmp_path / "spt.toml"), "m1", ["broker:2"])
    assert f"--settings {tmp_path / 'spt.toml'}" in text


def test_a_protocol_replay_has_the_options_of_the_run(tmp_path):
    text = qa_protocol_target.replay_text(_args(tmp_path), "m1", ["-v", "/x y:/z", "broker:2", "-p", "1883"])
    job = str(tmp_path / "my run")
    assert shlex.split(text.replace("\\\n", " ")) == [
        "JOB_ID=m1-replay", sys.executable, str(ROOT / "commands/qa_protocol_target.py"), "replay", "--fuzzer-image", "spt/fuzzer:1",
        "--from-job", job, "--artifacts-dir", f"{job}-replay", "--", "-v", "/x y:/z", "broker:2", "-p", "1883"]
    text = qa_protocol_target.replay_text(
        _args(tmp_path, state_dir=tmp_path / "state", target_memory_mb=0, target_log_text=["bad", "worse one"], allow_untested_engine=True),
        "m1", ["-e", "PIN=4711", "broker"])
    command, note = text.split("\n\n")
    words = shlex.split(command.replace("\\\n", " "))
    assert words[words.index("--from-state-dir") + 1] == str(tmp_path / "state") and "--allow-untested-engine" in words
    assert {"--target-memory-mb=0", "--target-log-text=bad", "--target-log-text=worse one"} <= set(words)
    assert "4711" not in text and note.startswith("Replace each VALUE")
