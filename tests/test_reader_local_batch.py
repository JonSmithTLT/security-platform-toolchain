"""Exercise local batch analyze and run-script without a real JDK or Ghidra install."""

import hashlib
import json
import signal
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from commands.ghidra_reader import batch, local_batch


DATA = b"local batch binary fixture"
SHA = hashlib.sha256(DATA).hexdigest()
RECORD = f"sample\n{SHA}\nx86\n3\nfalse\n".encode()


def _make_args(tmp_path, **overrides):
    binary = tmp_path / "sample"
    if not binary.exists():
        binary.write_bytes(DATA)
    defaults = {
        "task": "analyze",
        "file": binary,
        "output": tmp_path / "out",
        "max_file_mib": 128,
        "timeout_seconds": 300,
        "max_cpu": 2,
        "no_analysis": False,
        "project_dir": None,
        "project_name": "spt-local",
        "scratch_dir": tmp_path,
        "job_id": "test-job-1",
        "script_dir": None,
        "post_script": None,
        "script_arg": [],
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


@pytest.fixture
def fake_headless(tmp_path, monkeypatch):
    for var in ("GHIDRA_SERVER_HOST", "GHIDRA_SERVER_PORT", "GHIDRA_SERVER_USER",
                "GHIDRA_SERVER_PASSWORD", "SPT_GHIDRA_CONFIG", "SPT_GHIDRA_SERVER_CONFIG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("UNRELATED_SECRET", "do-not-leak")
    state = SimpleNamespace(calls=[], staged_scripts={}, record=RECORD, child=MagicMock(), returncode=0,
                            log=b"headless log line\n")
    state.child.__enter__.return_value = state.child
    state.child.wait.side_effect = lambda timeout: state.returncode
    state.child.pid = 4321

    real_popen = subprocess.Popen

    def launch(command, **options):
        if command[0] != local_batch.ANALYZE_HEADLESS:
            return real_popen(command, **options)
        state.calls.append((command, options))
        assert options["start_new_session"] is True
        assert not any(k.startswith("GHIDRA_SERVER_") for k in options["env"])
        assert "UNRELATED_SECRET" not in options["env"]
        assert options["stdin"] == subprocess.DEVNULL
        assert options["stderr"] == subprocess.STDOUT
        options["stdout"].write(state.log)
        options["stdout"].flush()
        script_path = Path(command[command.index("-scriptPath") + 1])
        for entry in script_path.iterdir():
            if entry.is_file():
                state.staged_scripts[entry.name] = entry.read_bytes()
        report = Path(command[command.index(batch.SCRIPT.name) + 1])
        if state.record is not None:
            report.write_bytes(state.record)
        return state.child

    monkeypatch.setattr(local_batch.subprocess, "Popen", launch)
    return state


def test_analyze_emits_schema_valid_artifacts(tmp_path, fake_headless):
    args = _make_args(tmp_path)
    result = local_batch.execute(args)
    assert result["export_mode"] == "analyze"
    assert result["project_state"] == "fresh_headless_analysis"
    assert result["program"] == {
        "name": "sample", "sha256": SHA, "processor": "x86",
        "function_count": 3, "analysis": "enabled", "analysis_timed_out": False,
    }
    command, _ = fake_headless.calls[0]
    assert "-noanalysis" not in command
    assert "-deleteProject" in command
    scripts = [command[index + 1] for index, word in enumerate(command) if word == "-postScript"]
    assert scripts == ["SptFindFunctions.java", batch.SCRIPT.name]
    assert command[command.index("-analysisTimeoutPerFile") + 1] == "300"
    assert command[command.index("-max-cpu") + 1] == "2"

    for rel in result["output_files"].values():
        assert (args.output / rel).is_file()
    export = json.loads((args.output / "normalized/ghidra-export.json").read_text(encoding="utf-8"))
    assert export["target_mode"] == "local_binary"
    assert export["program"]["sha256"] == SHA
    assert export["post_script"] is None
    job_report = json.loads((args.output / "job-report.json").read_text(encoding="utf-8"))
    assert job_report["job_id"] == "test-job-1"
    assert job_report["status"] == "success"
    manifest = json.loads((args.output / "artifact-manifest.json").read_text(encoding="utf-8"))
    manifest_paths = {entry["path"] for entry in manifest["artifacts"]}
    assert "tool-result.json" in manifest_paths
    assert "job-report.json" in manifest_paths
    assert "raw/analyzeHeadless.log" in manifest_paths


def test_analyze_reports_analysis_cut_by_the_time_limit(tmp_path, fake_headless):
    # Ghidra stops analysis at the limit, runs the post-script and exits 0.
    fake_headless.record = RECORD.replace(b"false", b"true")
    args = _make_args(tmp_path)
    result = local_batch.execute(args)
    assert result["program"]["analysis"] == "enabled" and result["program"]["analysis_timed_out"] is True
    export = json.loads((args.output / "normalized/ghidra-export.json").read_text(encoding="utf-8"))
    assert export["program"]["analysis_timed_out"] is True
    summary = (args.output / "reports/ghidra-export-summary.md").read_text(encoding="utf-8")
    assert "- Analysis timed out: yes, partial analysis" in summary
    job_report = json.loads((args.output / "job-report.json").read_text(encoding="utf-8"))
    assert job_report["analysis_timed_out"] is True


def test_analyze_no_analysis_and_persistent_project(tmp_path, fake_headless):
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    args = _make_args(tmp_path, no_analysis=True, project_dir=project_dir, project_name="my-proj")
    result = local_batch.execute(args)
    assert result["program"]["analysis"] == "disabled"
    assert result["project_state"] == "persistent_local_project"
    command, _ = fake_headless.calls[0]
    assert "-noanalysis" in command
    assert "-deleteProject" not in command
    assert command[1] == str(project_dir.resolve())
    assert command[2] == "my-proj"


@pytest.mark.parametrize("script_name", ["Probe.java", "probe_helper.py"])
def test_run_script_allowlisted_and_hashed(tmp_path, fake_headless, script_name):
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    script_file = script_dir / script_name
    script_file.write_text("// benign\n", encoding="utf-8")
    expected_sha = hashlib.sha256(script_file.read_bytes()).hexdigest()
    args = _make_args(
        tmp_path,
        task="run-script",
        script_dir=script_dir,
        post_script=script_name,
        script_arg=["arg1", "arg2"],
    )
    result = local_batch.execute(args)
    assert result["export_mode"] == "run-script"
    assert result["post_script"] == script_name
    assert result["script_sha256"] == expected_sha
    command, _ = fake_headless.calls[0]
    assert command[-4:] == ["-postScript", script_name, "arg1", "arg2"]
    script_path = Path(command[command.index("-scriptPath") + 1])
    assert script_path != script_dir.resolve()
    assert fake_headless.staged_scripts[script_name] == script_file.read_bytes()


@pytest.mark.parametrize("line,fails", [
    (b"ERROR REPORT SCRIPT ERROR:  (HeadlessAnalyzer) java.lang.IllegalStateException: boom", True),
    (b"ERROR REPORT SCRIPT ERROR: Probe.java : The class could not be found.", True),
    # What a script prints itself has its name in front.
    (b"INFO  Probe.java> ERROR REPORT SCRIPT ERROR: quoted (GhidraScript)", False),
])
def test_a_failed_script_is_not_a_success(tmp_path, fake_headless, line, fails):
    """Ghidra exits 0 for a script that throws, does not compile or cannot be loaded."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "Probe.java").write_text("// benign\n", encoding="utf-8")
    fake_headless.log = b"INFO  before\n" + line + b"\nINFO  after\n"
    args = _make_args(tmp_path, task="run-script", script_dir=tmp_path / "scripts", post_script="Probe.java",
                      script_arg=[])
    if not fails:
        assert local_batch.execute(args)["post_script"] == "Probe.java"
        return
    with pytest.raises(batch.BatchError, match="script failed; see raw/analyzeHeadless.log"):
        local_batch.execute(args)
    assert (args.output / "raw/analyzeHeadless.log").read_bytes() == fake_headless.log
    assert not (args.output / "tool-result.json").exists()


@pytest.mark.parametrize("bad_script", [
    "../escape.java", "sub/Probe.java", "bad.sh", "missing.java", ".java", "SptDescribe.java",
])
def test_run_script_rejects_disallowed_scripts(tmp_path, fake_headless, bad_script):
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    if bad_script in (".java", "SptDescribe.java"):
        (script_dir / bad_script).write_text("// bad\n", encoding="utf-8")
    args = _make_args(tmp_path, task="run-script", script_dir=script_dir, post_script=bad_script)
    with pytest.raises(batch.BatchError):
        local_batch.execute(args)
    assert not fake_headless.calls


def test_run_script_rejects_flag_injection_script_arg(tmp_path, fake_headless):
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    (script_dir / "Probe.java").write_text("// benign\n", encoding="utf-8")
    args = _make_args(
        tmp_path,
        task="run-script",
        script_dir=script_dir,
        post_script="Probe.java",
        script_arg=["-connect", "shared:13100/repo"],
    )
    with pytest.raises(batch.BatchError, match="must not start with '-'"):
        local_batch.execute(args)
    assert not fake_headless.calls


def test_run_script_rejects_symlink_escape(tmp_path, fake_headless):
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    outside = tmp_path / "Outside.java"
    outside.write_text("// outside\n", encoding="utf-8")
    (script_dir / "Link.java").symlink_to(outside)
    args = _make_args(tmp_path, task="run-script", script_dir=script_dir, post_script="Link.java")
    with pytest.raises(batch.BatchError, match="non-symlink"):
        local_batch.execute(args)
    assert not fake_headless.calls


def test_analyze_failure_and_timeout(tmp_path, fake_headless, monkeypatch):
    fake_headless.returncode = 2
    with pytest.raises(batch.BatchError, match="failed"):
        local_batch.execute(_make_args(tmp_path))

    stopped = []
    monkeypatch.setattr(local_batch.os, "killpg", lambda pid, sig: stopped.append((pid, sig)))
    fake_headless.child.wait.side_effect = subprocess.TimeoutExpired("analyzeHeadless", 330)
    with pytest.raises(batch.BatchError, match="timed out"):
        local_batch.execute(_make_args(tmp_path))
    assert stopped == [(4321, signal.SIGKILL)]


def test_analyze_rejects_bad_metadata_and_limits(tmp_path, fake_headless):
    fake_headless.record = b"wrong\n"
    with pytest.raises(batch.BatchError):
        local_batch.execute(_make_args(tmp_path))
    with pytest.raises(batch.BatchError, match="max-file-mib"):
        local_batch.execute(_make_args(tmp_path, max_file_mib=0))
    with pytest.raises(batch.BatchError, match="timeout-seconds"):
        local_batch.execute(_make_args(tmp_path, timeout_seconds=5))
    with pytest.raises(batch.BatchError, match="max-cpu"):
        local_batch.execute(_make_args(tmp_path, max_cpu=99))
