"""Exercise local batch analyze and run-script without a real JDK or Ghidra install."""

import hashlib
import json
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import answers
import jobs
import jsonschema
import pytest

from commands.ghidra_reader import __main__ as cli, batch, local_batch, verbose_export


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
        "heap_mb": None,
        "cores": "2",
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
                            analysis="analyzed false\n", configs={}, log=b"headless log line\n")
    state.child.__enter__.return_value = state.child
    state.child.wait.side_effect = lambda timeout: state.returncode
    state.child.pid = 4321
    state.child.returncode = None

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
        for index, word in enumerate(command):
            if word == verbose_export.SCRIPT.name:
                config = dict(line.split("=", 1) for line in Path(command[index + 1]).read_text().splitlines())
                state.configs[config["mode"]] = config
                if config["mode"] == "analysis" and state.analysis is not None:
                    Path(config["status"]).write_text(state.analysis)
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
        "analysis_cut_by": None,
    }
    command, options = fake_headless.calls[0]
    # SPT's script runs the analysis, and at the end once more over what the other scripts changed.
    assert "-noanalysis" in command and "-analysisTimeoutPerFile" not in command
    assert options["env"]["GHIDRA_HEADLESS_MAXMEM"] == f"{local_batch.default_heap_mb()}M"
    assert "-deleteProject" in command
    scripts = [command[index + 1] for index, word in enumerate(command) if word == "-postScript"]
    assert scripts == ["SptVerboseExport.java", "SptFindFunctions.java", "SptRepairSwitches.java", batch.SCRIPT.name,
                       "SptVerboseExport.java"]
    assert list(fake_headless.configs) == ["analysis", "changes"] and fake_headless.configs["analysis"]["next"] == "script"
    assert fake_headless.configs["analysis"]["limit_ms"] == "300000" and fake_headless.configs["changes"]["limit_ms"] == "0"
    assert command[command.index("-max-cpu") + 1] == "2"

    for rel in result["output_files"].values():
        assert (args.output / rel).is_file()
    export = json.loads((args.output / "normalized/ghidra-export.json").read_text(encoding="utf-8"))
    assert export["target_mode"] == "local_binary"
    assert export["program"]["sha256"] == SHA
    assert export["post_script"] is None
    job_report = jobs.report(args.output / "job-report.json")
    assert job_report["job_id"] == "test-job-1" and isinstance(job_report["duration_seconds"], int)
    assert job_report["status"] == "success"
    manifest = json.loads((args.output / "artifact-manifest.json").read_text(encoding="utf-8"))
    manifest_paths = {entry["path"] for entry in manifest["artifacts"]}
    assert "tool-result.json" in manifest_paths
    assert "job-report.json" in manifest_paths
    assert "raw/analyzeHeadless.log" in manifest_paths


@pytest.mark.parametrize("drawn", [False, True])
def test_analyze_says_what_its_list_of_files_lacks(tmp_path, fake_headless, monkeypatch, capfd, drawn):
    args = _make_args(tmp_path)
    args.output.mkdir()
    (args.output / "link").symlink_to("/nowhere")
    results = []
    execute = local_batch.execute

    def run(asked):
        result = execute(asked)
        monkeypatch.setattr(verbose_export, "SCREEN", SimpleNamespace(succeeded=results.append) if drawn else None)
        return result

    monkeypatch.setattr(local_batch, "execute", run)
    monkeypatch.setattr(sys, "argv", ["reader", "analyze", str(args.file), "--output", str(args.output), "--scratch-dir", str(tmp_path)])
    assert cli.main() == 0
    said = capfd.readouterr()
    assert said.err.count('[WARN] Not in the manifest, because it is a link: "link"\n') == 1
    assert results if drawn else answers.check(json.loads(said.out))["status"] in ("ok", "partial")


def test_analyze_reports_analysis_cut_by_the_time_limit(tmp_path, fake_headless):
    fake_headless.analysis = "analyzed true\n"
    args = _make_args(tmp_path)
    result = local_batch.execute(args)
    assert result["program"]["analysis"] == "enabled" and result["program"]["analysis_timed_out"] is True
    assert result["program"]["analysis_cut_by"] == "time"
    export = json.loads((args.output / "normalized/ghidra-export.json").read_text(encoding="utf-8"))
    assert export["program"]["analysis_timed_out"] is True
    summary = (args.output / "reports/ghidra-export-summary.md").read_text(encoding="utf-8")
    assert "- Analysis timed out: yes, partial analysis" in summary
    job_report = jobs.report(args.output / "job-report.json")
    assert job_report["analysis_timed_out"] is True and "ANALYSIS_CUT" in [gap["code"] for gap in job_report["gaps"]]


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


def _failing(tmp_path, fake_headless, reason="script failed", **options):
    (tmp_path / "scripts").mkdir(exist_ok=True)
    (tmp_path / "scripts/Probe.java").write_text("// benign\n", encoding="utf-8")
    fake_headless.log = options.pop("log", b"") + b"ERROR REPORT SCRIPT ERROR: Probe.java : boom\n"

    def wait(timeout=None):
        project = Path(fake_headless.calls[-1][0][1])
        (project / "spt-local.rep").mkdir(exist_ok=True)
        (project / "spt-local.rep/analysis").write_text(f"run {len(fake_headless.calls)}")
        (project / "spt-local.lock").write_text("")
        return 0

    fake_headless.child.wait.side_effect = wait
    args = _make_args(tmp_path, task="run-script", script_dir=tmp_path / "scripts", post_script="Probe.java", **options)
    with pytest.raises(batch.BatchError, match=reason) as failed:
        local_batch.execute(args)
    return str(failed.value), args.output / "kept-project"


def test_a_failed_script_does_not_cost_the_analysis(tmp_path, fake_headless):
    message, kept = _failing(tmp_path, fake_headless)
    assert "is kept in kept-project" in message and "-deleteProject" not in fake_headless.calls[0][0]
    assert [str(path.relative_to(kept)) for path in sorted(kept.rglob("*"))] == ["spt-local.rep", "spt-local.rep/analysis"]
    # The next one replaces it, and nothing half written stays.
    _failing(tmp_path, fake_headless)
    assert (kept / "spt-local.rep/analysis").read_text() == "run 2" and not (kept.parent / "kept-project.partial").exists()


@pytest.mark.parametrize("options", [{"no_analysis": True}, {"log": b"INFO  REPORT: Save failed for: /sample\n"}])
def test_only_a_saved_analysis_is_kept(tmp_path, fake_headless, options):
    message, kept = _failing(tmp_path, fake_headless, **options)
    assert "kept" not in message and not kept.exists()


def test_a_copy_that_fails_does_not_hide_the_reason(tmp_path, fake_headless, monkeypatch):
    def full(*_args, **_options):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(local_batch.shutil, "copytree", full)
    message, kept = _failing(tmp_path, fake_headless)
    assert "script failed" in message and "could not be kept" in message and not kept.exists()


def test_a_link_in_place_of_the_kept_project_is_not_followed(tmp_path, fake_headless):
    (tmp_path / "out").mkdir()
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "out/kept-project").symlink_to(tmp_path / "elsewhere")
    message, _ = _failing(tmp_path, fake_headless)
    assert "script failed" in message and "could not be kept" in message and not list((tmp_path / "elsewhere").iterdir())


def test_a_program_that_was_only_partly_analyzed_is_called_so(tmp_path, fake_headless):
    message, kept = _failing(tmp_path, fake_headless, log=b"ERROR Analysis timed out at 10 seconds. Processing not completed\n")
    assert "partly analyzed program, cut by --timeout, is kept" in message and kept.is_dir()


def test_a_known_reason_does_not_hide_that_the_project_was_kept(tmp_path, fake_headless):
    message, kept = _failing(tmp_path, fake_headless, reason="ran out of its", log=b"java.lang.OutOfMemoryError: Java heap space\n")
    assert "higher --heap-mb. The analyzed program is kept in kept-project" in message and kept.is_dir()


def test_a_kept_project_is_no_result_of_the_next_job(tmp_path, fake_headless):
    _message, kept = _failing(tmp_path, fake_headless)
    fake_headless.log = b"fine\n"
    local_batch.execute(_make_args(tmp_path, task="run-script", script_dir=tmp_path / "scripts", post_script="Probe.java"))
    listed = [entry["path"] for entry in json.loads((kept.parent / "artifact-manifest.json").read_text())["artifacts"]]
    assert kept.is_dir() and "raw/analyzeHeadless.log" in listed and not [path for path in listed if path.startswith("kept-project")]


def test_a_program_that_the_project_already_has_is_named(tmp_path, fake_headless):
    project = tmp_path / "proj"
    project.mkdir()
    fake_headless.log, fake_headless.record = b"INFO  Found conflicting program file in project: /sample (HeadlessAnalyzer)\n", None
    with pytest.raises(batch.BatchError, match="already has a program sample, and Ghidra did not touch it"):
        local_batch.execute(_make_args(tmp_path, project_dir=project))


@pytest.mark.parametrize("bad_script", [
    "../escape.java", "sub/Probe.java", "bad.sh", "missing.java", ".java", "SptDescribe.java", "SptSwitchProof.java",
])
def test_run_script_rejects_disallowed_scripts(tmp_path, fake_headless, bad_script):
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    if bad_script in (".java", "SptDescribe.java", "SptSwitchProof.java"):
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
    now = [0.0]
    monkeypatch.setattr(verbose_export.time, "monotonic", lambda: now[0])

    def wait(timeout=None):
        if timeout is None:
            return -9
        now[0] += timeout
        raise subprocess.TimeoutExpired("analyzeHeadless", timeout)

    fake_headless.child.wait.side_effect = wait
    with pytest.raises(batch.BatchError, match="timed out"):
        local_batch.execute(_make_args(tmp_path))
    # The hour after the limit is for the scripts and for saving.
    assert set(stopped) == {(4321, signal.SIGKILL)} and 3900 < now[0] < 4000


def test_analyze_rejects_bad_metadata_and_limits(tmp_path, fake_headless):
    fake_headless.record = b"wrong\n"
    with pytest.raises(batch.BatchError):
        local_batch.execute(_make_args(tmp_path))
    with pytest.raises(batch.BatchError, match="max-file-mib"):
        local_batch.execute(_make_args(tmp_path, max_file_mib=-1))
    with pytest.raises(batch.BatchError, match="--timeout"):
        local_batch.execute(_make_args(tmp_path, timeout_seconds=5))


@pytest.mark.parametrize("digest,known", [("ab" * 32, "ab" * 32), ("unknown", None)])
def test_a_program_that_ghidra_packed_keeps_the_digest_of_its_binary(tmp_path, fake_headless, digest, known):
    file = tmp_path / "other.name.gzf"
    file.write_bytes(DATA)
    fake_headless.record = f"sample\n{digest}\nx86\n3\nfalse\n".encode()
    args = _make_args(tmp_path, file=file)
    program = local_batch.execute(args)["program"]
    assert program["name"] == "sample" and program["sha256"] == known
    assert program["packed"] == {"name": "other.name.gzf", "sha256": SHA}
    assert json.loads((args.output / "normalized/ghidra-export.json").read_text(encoding="utf-8"))["program"] == program
    schema = json.loads((Path(__file__).parents[1] / "schemas/answers/spt.program-analysis.1.json").read_text(encoding="utf-8"))
    jsonschema.validate(program, schema["properties"]["program"])
    fake_headless.record = b" \nunknown\nx86\n3\nfalse\n"
    with pytest.raises(batch.BatchError, match="metadata"):
        local_batch.execute(args)


def test_an_analysis_cut_for_lack_of_memory_is_kept_and_told(tmp_path, fake_headless):
    fake_headless.analysis = "analyzed memory\n"
    args = _make_args(tmp_path, heap_mb=3000)
    program = local_batch.execute(args)["program"]
    assert program["analysis_timed_out"] is True and program["analysis_cut_by"] == "memory"
    assert "cut for lack of memory" in (args.output / "reports/ghidra-export-summary.md").read_text(encoding="utf-8")
    assert fake_headless.calls[0][1]["env"]["GHIDRA_HEADLESS_MAXMEM"] == "3000M"


def test_an_analysis_that_did_not_end_is_a_failure(tmp_path, fake_headless):
    fake_headless.analysis = None
    with pytest.raises(batch.BatchError, match="did not finish"):
        local_batch.execute(_make_args(tmp_path))


def test_no_time_limit_waits_for_as_long_as_ghidra_works(tmp_path, fake_headless, monkeypatch):
    now = [0.0]
    monkeypatch.setattr(verbose_export.time, "monotonic", lambda: now[0])

    def wait(timeout):
        now[0] += 86400
        if now[0] < 60 * 86400:
            raise subprocess.TimeoutExpired("analyzeHeadless", timeout)
        return 0

    fake_headless.child.wait.side_effect = wait
    assert local_batch.execute(_make_args(tmp_path, timeout_seconds=0))["program"]["analysis_cut_by"] is None
    assert fake_headless.configs["analysis"]["limit_ms"] == "0"


@pytest.mark.parametrize("terminal", [True, False])
def test_analyze_says_what_it_does_while_it_works(tmp_path, fake_headless, monkeypatch, capfd, terminal):
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.setattr("sys.stderr.isatty", lambda: terminal)
    waits = []

    def wait(timeout):
        waits.append(timeout)
        if len(waits) > 3:
            return 0
        step = Path(fake_headless.configs["analysis"]["step"])
        step.write_text(json.dumps({"step": "analyze", "task": "Stack", "done": 30 * len(waits), "total": 100, "functions": 7}))
        raise subprocess.TimeoutExpired("analyzeHeadless", timeout)

    fake_headless.child.wait.side_effect = wait
    if terminal:
        monkeypatch.setattr(verbose_export.Screen, "SECONDS", 0)
    args = _make_args(tmp_path, heap_mb=3000, timeout_seconds=0)
    local_batch.execute(args)
    out, err = capfd.readouterr()
    lines = err.splitlines()
    assert out == "" and not (args.output / "heartbeat.json").exists()
    if terminal:
        assert lines.pop(0).startswith("It uses ")
        assert lines[0] == ("Ghidra reads sample and analyzes it, with up to 3000 MiB of memory (--heap-mb). A large program can "
                            "take hours or days. There is no time limit. To stop, press Ctrl+C. That loses the work.")
        assert lines[1] == "  0:00  analysis step Stack (30%), 7 functions found so far"
    else:
        steps = [answers.check(json.loads(line))["data"]["progress"] for line in lines]
        assert [step["percent"] for step in steps] == [None, 30, 60, 90]
        assert {(step["part"], step["parts"], step["part_limit_seconds"]) for step in steps} == {(1, 1, None)}


def test_run_script_leaves_the_analysis_to_ghidras_launcher(tmp_path, fake_headless):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/Probe.java").write_text("// probe\n")
    fake_headless.record = RECORD.replace(b"false", b"true")
    args = _make_args(tmp_path, task="run-script", script_dir=tmp_path / "scripts", post_script="Probe.java")
    assert local_batch.execute(args)["program"]["analysis_cut_by"] == "time"
    command, _ = fake_headless.calls[0]
    assert "-noanalysis" not in command and command[command.index("-analysisTimeoutPerFile") + 1] == "300"
    assert command[command.index("-preScript") + 1] == "SptVerboseExport.java" and list(fake_headless.configs) == ["watch"]
    assert fake_headless.configs["watch"]["analyze"] == "true"
    local_batch.execute(_make_args(tmp_path, task="run-script", script_dir=tmp_path / "scripts", post_script="Probe.java",
                                   timeout_seconds=0))
    assert "-analysisTimeoutPerFile" not in fake_headless.calls[1][0]


def test_a_project_that_was_not_saved_matters_only_if_someone_keeps_it(tmp_path, fake_headless):
    fake_headless.log = b"INFO  REPORT: Save failed for: /sample (HeadlessAnalyzer)\n"
    assert local_batch.execute(_make_args(tmp_path))["project_state"] == "fresh_headless_analysis"
    assert "project" not in fake_headless.configs["changes"]
    project = tmp_path / "proj"
    project.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(batch.BatchError, match="could not save the program"):
        local_batch.execute(_make_args(other, project_dir=project))
    assert fake_headless.configs["changes"]["project"] == str(project.resolve())


def test_a_failed_job_leaves_no_result_of_an_earlier_one(tmp_path, fake_headless):
    args = _make_args(tmp_path)
    result = local_batch.execute(args)
    results = {name for name in result["output_files"].values() if not name.startswith("raw/")}
    assert results == set(local_batch.RESULTS)
    # A wrong path costs nothing.
    with pytest.raises(batch.BatchError):
        local_batch.execute(SimpleNamespace(**{**vars(args), "file": tmp_path / "gone"}))
    assert [name for name in results if not (args.output / name).exists()] == []
    fake_headless.returncode = 1
    with pytest.raises(batch.BatchError):
        local_batch.execute(args)
    assert [name for name in results if (args.output / name).exists()] == []


@pytest.mark.parametrize(("name", "staged"), [("sample", "sample"), ("a:b", "a:b"), ("lib+c 1.GZF", "lib+c 1.gzf"),
                                             ("a:b{1}.gzf", "a_b_1_.gzf"), ("caf\u00e9\u540d.gzf", "caf__.gzf"),
                                             ("x" * 150 + ".gzf", "x" * 60 + ".gzf")])
def test_a_packed_file_gets_a_name_that_ghidra_takes(name, staged):
    assert batch.staged_name(name) == staged
    assert batch.program_name(name) == staged.removesuffix(".gzf")
