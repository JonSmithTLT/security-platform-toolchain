"""Fast Native task contracts. scripts/qualify_native.py checks the actual image."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands import native_ci as runner


PASS = '<testsuite tests="1"><testcase name="sample" status="run"/></testsuite>'
FAIL = '<testsuite tests="1"><testcase name="sample" status="fail"><failure/></testcase></testsuite>'
SKIP = '<testsuite tests="1"><testcase name="sample" status="notrun"><skipped/></testcase></testsuite>'


@pytest.fixture
def project(tmp_path, monkeypatch):
    workspace = tmp_path / "my source"
    workspace.mkdir()
    (workspace / "CMakePresets.json").write_text("{}")
    rpms = tmp_path / "rpms"
    rpms.write_text("fixture")
    monkeypatch.setattr(runner, "WORKSPACE", workspace)
    monkeypatch.setattr(runner, "RPM_LIST", rpms)
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1001)
    monkeypatch.setattr(runner.platform, "freedesktop_os_release", lambda: {
        "ID": "rocky", "VERSION_ID": "8.10", "PRETTY_NAME": "Rocky Linux 8.10",
    })
    monkeypatch.setenv("JOB_ID", "native-example")
    out = tmp_path / "my reports"
    out.mkdir()
    return out


def test_read_only_sources_stay_read_only(project, tmp_path):
    nested = runner.WORKSPACE / "nested"
    nested.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (nested / "link").symlink_to(outside, target_is_directory=True)
    source = tmp_path / "staged"
    protected = (runner.WORKSPACE, nested, outside)
    try:
        for path in protected:
            path.chmod(0o555)
        runner.stage_project(source)
        for path in (source, source / "nested"):
            assert path.stat().st_mode & 0o777 == 0o700
            (path / "build").mkdir()
        assert (source / "nested/link").is_symlink()
        assert all(path.stat().st_mode & 0o777 == 0o555 for path in protected)
    finally:
        for path in protected:
            path.chmod(0o700)


@pytest.mark.parametrize("control,expected_status,expected_stage,expected_code", [
    ("pass", "success", "test", 0),
    ("configure", "failure", "configure", 3),
    ("build", "failure", "build", 4),
    ("generator", "error", "configure", 1),
    ("child_failed", "failure", "test", 8),
    ("failed_xml", "failure", "test", 1),
    ("skip", "error", "test", 1),
    ("empty", "error", "test", 1),
    ("absent", "error", "test", 1),
    ("malformed", "error", "test", 1),
    ("mismatch", "error", "test", 1),
    ("stale", "error", "prepare", 1),
])
def test_job_preserves_actual_outcome(project, monkeypatch, capfd, control,
                                      expected_status, expected_stage, expected_code):
    if control == "stale":
        (runner.WORKSPACE / "CMakeCache.txt").touch()
    before = sorted(runner.WORKSPACE.iterdir())
    real_run = subprocess.run
    stages = []

    def tool(command, **kwargs):
        if command[0] == sys.executable:
            return real_run(command, **kwargs)  # Use the real artifact writer.
        source = kwargs["cwd"]
        assert source != runner.WORKSPACE and (source / "CMakePresets.json").is_file()
        stage = ["configure", "build", "test"][len(stages)]
        stages.append(stage)
        code = 0
        if stage == "configure":
            assert command == ["cmake", "--preset", "project default"]
            code = 3 if control == "configure" else 0
            generator = "Unix Makefiles" if control == "generator" else "Ninja"
            (source / "CMakeCache.txt").write_text(
                f"CMAKE_GENERATOR:INTERNAL={generator}\nCMAKE_HOME_DIRECTORY:INTERNAL={source}\n"
            )
            (source / "build.ninja").touch()
        elif stage == "build":
            assert command[:4] == ["cmake", "--build", "--preset", "build-only"]
            code = 4 if control == "build" else 0
        else:
            assert command[:3] == ["ctest", "--preset", "check"]
            assert "--no-tests=error" in command
            path = Path(command[command.index("--output-junit") + 1])
            code = 8 if control == "child_failed" else 0
            if control != "absent":
                path.write_text({
                    "failed_xml": FAIL, "skip": SKIP, "empty": '<testsuite tests="0"/>',
                    "malformed": "<testsuite>",
                }.get(control, PASS))
        return subprocess.CompletedProcess(command, code)

    monkeypatch.setattr(runner.subprocess, "run", tool)
    args = runner.parse_args([
        "project default", "--build-preset", "build-only", "--test-preset", "check",
        "--expect-tests", "2" if control == "mismatch" else "1", "--revision", "sample-42",
    ])
    assert runner.run(args, project) == expected_code
    report = json.loads(capfd.readouterr().out)
    for name, filename in [
        ("job-report", "job-report.json"),
        ("tool-result", "results/native-ci/tool-result.json"),
        ("artifact-manifest", "manifest.json"),
    ]:
        data = json.loads((project / filename).read_bytes())
        schema = json.loads((runner.ROOT / "schemas" / f"{name}.schema.json").read_bytes())
        Draft7Validator(schema).validate(data)
        if name == "job-report":
            assert data == report
    assert (report["status"], report["stage"], report["exit_code"]) == (
        expected_status, expected_stage, expected_code,
    )
    assert (stages or ["prepare"])[-1] == expected_stage
    assert report["metadata"]["declared_revision"] == "sample-42"
    assert sorted(runner.WORKSPACE.iterdir()) == before


@pytest.mark.parametrize("inconsistent", [
    PASS.replace('tests="1"', 'tests="2"'),
    PASS.replace('tests="1"', 'tests="1" failures="1"'),
    PASS.replace('status="run"', 'status="unknown"'),
    PASS.replace('name="sample"', 'name=""'),
])
def test_inconsistent_test_evidence_cannot_pass(tmp_path, inconsistent):
    xml = tmp_path / "ctest.xml"
    xml.write_text(inconsistent)
    with pytest.raises(ValueError):
        runner.junit(xml)


def test_no_overwrite_and_no_root(project, monkeypatch):
    args = runner.parse_args(["debug"])
    prior = project / "job-report.json"
    prior.write_text("previous")
    with pytest.raises(ValueError, match="fresh empty"):
        runner.run(args, project)
    assert prior.read_text() == "previous"
    monkeypatch.setattr(runner.os, "geteuid", lambda: 0)
    with pytest.raises(ValueError, match="non-root"):
        runner.run(args, project)


def test_wrong_platform(project, monkeypatch):
    monkeypatch.setattr(runner.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu"})
    assert runner.run(runner.parse_args(["debug"]), project) == 1
    report = json.loads((project / "job-report.json").read_bytes())
    assert report["stage"] == "prepare" and report["status"] == "error"


def test_reject_invalid_options_before_running(monkeypatch):
    monkeypatch.delenv("JOB_ID", raising=False)
    with pytest.raises(SystemExit, match="2"):
        runner.parse_args(["debug"])
    monkeypatch.setenv("JOB_ID", "native")
    for argv in (["debug", "--expect-tests", "0"], ["--", "--list-presets"], [""]):
        with pytest.raises(SystemExit, match="2"):
            runner.parse_args(argv)
