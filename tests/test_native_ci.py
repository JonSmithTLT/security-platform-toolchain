"""Fast Native task contracts. tests/containers/qualify_native.py checks the actual image."""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import jobs as job_files
import pytest
from jsonschema import Draft7Validator

from commands import native_ci as runner
from commands.native_ci import native_tools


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


@pytest.mark.parametrize("control,expected_error,expected_stage,expected_code", [
    ("pass", None, "test", 0),
    ("configure", "CONFIGURE_FAILED", "configure", 3),
    ("build", "BUILD_FAILED", "build", 4),
    ("generator", "CONFIGURE_FAILED", "configure", 1),
    ("child_failed", "TEST_RUN_FAILED", "test", 8),
    ("failed_xml", "TESTS_FAILED", "test", 1),
    ("skip", "NO_TESTS_RAN", "test", 1),
    ("empty", "NO_TESTS_RAN", "test", 1),
    ("absent", "TEST_RUN_FAILED", "test", 1),
    ("malformed", "TEST_RUN_FAILED", "test", 1),
    ("mismatch", "TEST_COUNT_WRONG", "test", 1),
    ("stale", "PREPARATION_FAILED", "prepare", 1),
])
def test_job_preserves_actual_outcome(project, monkeypatch, capfd, control,
                                      expected_error, expected_stage, expected_code):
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

    monkeypatch.setattr(native_tools, "run_step", lambda command, **kwargs: tool(command, **kwargs).returncode)
    args = runner.parse_args([
        "project default", "--build-preset", "build-only", "--test-preset", "check",
        "--expect-tests", "2" if control == "mismatch" else "1", "--revision", "sample-42",
    ])
    assert runner.run(args, project) == expected_code
    report = job_files.report(capfd.readouterr().out)
    for name, filename in [
        ("job-report", "job-report.json"),
        ("tool-result", "results/native-ci/tool-result.json"),
        ("artifact-manifest", "manifest.json"),
    ]:
        if name == "job-report":
            assert job_files.report(project / filename) == report
            continue
        data = json.loads((project / filename).read_bytes())
        schema = json.loads((runner.ROOT / "schemas" / f"{name}.schema.json").read_bytes())
        Draft7Validator(schema).validate(data)
    assert (report.get("error_code"), report["stage"], report["exit_code"]) == (
        expected_error, expected_stage, expected_code,
    )
    assert (stages or ["prepare"])[-1] == expected_stage
    assert report["metadata"]["declared_revision"] == "sample-42"
    assert sorted(runner.WORKSPACE.iterdir()) == before


@pytest.mark.parametrize("screen", [False, True])
def test_a_person_sees_what_the_list_of_files_lacks(project, monkeypatch, capfd, screen):
    (runner.WORKSPACE / "CMakeCache.txt").touch()  # so that the job ends at once
    real = runner.write_json

    def write(path, data):
        real(path, data)
        if path.name == "job-report.json":
            (path.parent / "logs/link").symlink_to("/nowhere")

    monkeypatch.setattr(runner, "write_json", write)
    monkeypatch.setattr(runner.native_screen, "wanted", lambda: screen)
    assert runner.run(runner.parse_args(["project default", "--revision", "sample-42"]), project) == 1
    said = capfd.readouterr()
    assert said.err.count('[WARN] Not in the manifest, because it is a link: "logs/link"\n') == 1
    assert ("[INFO]" in said.err) is not screen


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


def test_the_project_sets_its_own_number_of_build_jobs(tmp_path):
    """In the file itself, through inherits, or in a file that it includes. The first parent with a number wins."""
    (tmp_path / "cmake").mkdir()
    (tmp_path / "cmake/more.json").write_text(json.dumps({"buildPresets": [{"name": "far", "jobs": 7}]}))
    (tmp_path / "CMakePresets.json").write_text("// CMake reads /* comments\n/* and */" + json.dumps({"note": "a // b", "include": ["cmake/more.json"], "buildPresets": [
        {"name": "own", "jobs": 12, "inherits": "far"}, {"name": "child", "inherits": ["plain", "own", "far"]},
        {"name": "plain", "configurePreset": "x"}, {"name": "outside", "inherits": "far"}, {"name": "serial", "jobs": 1}]}))
    (tmp_path / "CMakeUserPresets.json").write_text(json.dumps({"buildPresets": [{"name": "mine", "inherits": "own"}]}))
    found = {name: runner.preset_jobs(tmp_path, name) for name in ("own", "child", "plain", "outside", "serial", "mine", "gone")}
    (tmp_path / "CMakeUserPresets.json").write_bytes(b'{"buildPresets": [{"name": "odd", "jobs": -3, "displayName": "\xe9\t"}]}')
    assert runner.preset_jobs(tmp_path, "odd") is None
    (tmp_path / "CMakeUserPresets.json").write_text('{"buildPresets": [3]}')
    with pytest.raises(runner.PresetsUnreadable):
        runner.preset_jobs(tmp_path, "own")
    assert found == {"own": 12, "child": 12, "plain": None, "outside": 7, "serial": 1, "mine": 12, "gone": None}


@pytest.mark.parametrize("options, settings, preset, expected, jobs", [
    ([], "", {}, ["--parallel", "5"], 5), ([], "", {"jobs": 12}, ["--parallel", "12"], 12),
    (["--cores", "3"], "", {"jobs": 12}, ["--parallel", "3"], 3), ([], "cores = 2", {"jobs": 12}, ["--parallel", "2"], 2),
    (["--cores", "3"], "cores = 2", {"jobs": 12}, ["--parallel", "3"], 3), ([], 'cores = "all"', {"jobs": 12}, ["--parallel", "5"], 5),
])
def test_the_build_uses_the_cores_unless_the_preset_says_otherwise(project, monkeypatch, options, settings, preset, expected, jobs):
    (runner.WORKSPACE / "CMakePresets.json").write_text(json.dumps({"buildPresets": [{"name": "debug", **preset}]}))
    (runner.WORKSPACE / "spt.toml").write_text(f"[native]\n{settings}\n")
    monkeypatch.setattr(native_tools, "usable_jobs", lambda wanted: 5 if wanted == "all" else int(wanted))
    seen = []

    def step(command, *, cwd, **_options):
        if "--build" in command:
            seen.append(command[4:])
            return 1
        (cwd / "CMakeCache.txt").write_text(f"CMAKE_GENERATOR:INTERNAL=Ninja\nCMAKE_HOME_DIRECTORY:INTERNAL={cwd}\n")
        (cwd / "build.ninja").touch()
        return 0

    monkeypatch.setattr(native_tools, "run_step", step)
    runner.run(runner.parse_args(["debug", *options]), project)
    assert seen == [expected]
    assert job_files.report(project / "job-report.json")["build_jobs"] == jobs


@pytest.mark.parametrize("cores", ["0", "-1", "many", "1.5", ""])
def test_a_wrong_number_of_cores_is_refused(monkeypatch, capsys, cores):
    monkeypatch.setenv("JOB_ID", "cores")
    with pytest.raises(SystemExit):
        runner.parse_args(["analyze-source", f"--cores={cores}"])
    assert "all, half or a number" in capsys.readouterr().err


def test_no_overwrite_and_no_root(project, monkeypatch):
    args = runner.parse_args(["debug"])
    prior = project / "job-report.json"
    prior.write_text("previous")
    with pytest.raises(ValueError, match="no SPT job made"):
        runner.run(args, project)
    assert prior.read_text() == "previous"
    monkeypatch.setattr(runner.os, "geteuid", lambda: 0)
    with pytest.raises(ValueError, match="non-root"):
        runner.run(args, project)


def test_wrong_platform(project, monkeypatch):
    monkeypatch.setattr(runner.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu"})
    assert runner.run(runner.parse_args(["debug"]), project) == 1
    report = job_files.report(project / "job-report.json")
    assert report["stage"] == "prepare" and report["status"] == "error"


def test_reject_invalid_options_before_running(monkeypatch):
    monkeypatch.delenv("JOB_ID", raising=False)
    assert runner.parse_args(["debug"]).job_id.startswith("job-")
    for argv in (["debug", "--expect-tests", "0"], ["--", "--list-presets"], [""]):
        with pytest.raises(SystemExit, match="2"):
            runner.parse_args(argv)


ROOTFUL, REMAPPED = "0 0 4294967295", "0 100000 65536"
ROOTLESS = "0 1500 1\n1 100000 65536"
KEEP_ID = "0 1 1500\n1500 0 1\n1501 1501 64036"  # Seen from Podman's own namespace, where 0 is the caller.


@pytest.mark.parametrize("uid_map,expected", [
    (ROOTFUL, False), (REMAPPED, False), (ROOTLESS, True), ("         0       1000          1\n", True),
    (KEEP_ID, False), ("", False),
])
def test_uid_zero_is_the_caller_only_in_a_rootless_container(uid_map, expected):
    assert runner.zero_is_caller(uid_map) is expected


@pytest.fixture
def mounted(tmp_path, monkeypatch):
    """A project on its own mount, as in a container."""
    monkeypatch.setattr(runner, "mount_id", lambda path: f"mnt_id: {path}")
    return tmp_path


@pytest.mark.parametrize("euid,uid_map,fix", [
    (54321, ROOTFUL, None), (1500, KEEP_ID, None), (0, ROOTLESS, None), (1000, REMAPPED, None),
    (0, ROOTFUL, "running as root"), (0, REMAPPED, "running as root"), (0, KEEP_ID, "running as root"),
    (1500, ROOTLESS, "--userns=keep-id"), (1001, ROOTLESS, "--user 0:0"),
])
def test_build_files_must_belong_to_the_caller(mounted, euid, uid_map, fix):
    problem = runner.build_problem(["make"], mounted, euid, uid_map)
    assert problem is None if fix is None else fix in problem and "\n" not in problem


def test_build_needs_a_command_and_a_writable_mounted_project(mounted, monkeypatch):
    for nothing in ([], [""]):
        assert "no command given" in runner.build_problem(nothing, mounted, 1500, ROOTFUL)
    assert "-v " in runner.build_problem(["make"], runner.ROOT, 1500, ROOTFUL)
    real = os.access
    for closed, fix in ((mounted, "without :ro"), ("/tmp", "--tmpfs /tmp")):
        monkeypatch.setattr(runner.os, "access", lambda path, mode: path != closed and real(path, mode))
        assert fix in runner.build_problem(["make"], mounted, 1500, ROOTFUL)
    # Where /proc does not name the mount, the check cannot refuse anything.
    monkeypatch.setattr(runner.os, "access", real)
    monkeypatch.setattr(runner, "mount_id", lambda path: None)
    assert runner.build_problem(["make"], mounted, 1500, ROOTFUL) is None


def test_build_environment(tmp_path, monkeypatch):
    for name in ("USER", "LOGNAME"):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "new/home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr("pwd.getpwuid", lambda uid: {}[uid])
    uid = os.geteuid()
    env = runner.build_environment(uid)
    assert home.is_dir() and (env["HOME"], env["USER"], env["LOGNAME"]) == (str(home), f"uid{uid}", f"uid{uid}")
    monkeypatch.setenv("USER", "dev")
    for unusable in ("", "relative", str(tmp_path / "file/home")):
        (tmp_path / "file").touch()
        monkeypatch.setenv("HOME", unusable)
        env = runner.build_environment(uid)
        try:
            assert env["HOME"].startswith("/tmp/home-") and Path(env["HOME"]).is_dir()
            assert env["USER"] == env["LOGNAME"] == "dev"
        finally:
            shutil.rmtree(env["HOME"])
    # /tmp/spt on a shared /tmp can belong to somebody else.
    home.chmod(0o777)
    assert runner.usable_home(str(home), uid)
    if uid:  # A directory of root is accepted, so this needs a home of somebody else.
        assert not runner.usable_home(str(home), uid + 1)


def test_loads_without_the_account_module():
    """Windows has no pwd module. A developer there can still run the tests that need no Linux."""
    code = "import sys; sys.modules['pwd'] = None; from commands import native_ci"
    subprocess.run([sys.executable, "-c", code], cwd=runner.ROOT, check=True, timeout=30)


def test_only_two_dashes_select_build_mode(monkeypatch, capsys):
    commands = []
    monkeypatch.setattr(runner, "run_build", lambda command: commands.append(command) or 37)
    monkeypatch.setenv("JOB_ID", "native")
    assert runner.main(["build", "--", "make", "--", "all"]) == 37
    assert runner.main(["build", "--"]) == 37
    assert commands == [["make", "--", "all"], []]
    for argv in (["build"], ["build", "--expect-tests", "2"]):
        args = runner.parse_args(argv)
        assert (args.mode, args.preset) == ("preset", "build")
    with pytest.raises(SystemExit, match="2"):
        runner.main(["build", "make"])
    assert "build -- ./build.sh" in capsys.readouterr().err and len(commands) == 2


@pytest.mark.parametrize("argv", [["cmake", "--build", "out"], ["./build.sh", "release"], []])
def test_a_command_without_build_shows_build_mode(monkeypatch, capsys, argv):
    monkeypatch.delenv("JOB_ID", raising=False)
    with pytest.raises(SystemExit, match="2"):
        runner.main(argv)
    assert "build -- COMMAND" in capsys.readouterr().err


def test_a_command_that_looks_like_a_preset_says_what_to_put_in_front(project, monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "_check_rocky8", lambda *_: None)
    monkeypatch.setattr(runner, "WORKSPACE", tmp_path / "none")
    assert runner.run(runner.parse_args(["invoke"]), project) == 1
    report = job_files.report(project / "job-report.json")
    assert report["error_code"] == "PRESETS_MISSING" and "build -- in front to run 'invoke' as a command" in report["message"]


def run_build_mode(project, *command, **kwargs):
    """Run the real entry point, with the checks that need a container switched off."""
    code = ("import sys; from commands import native_ci as runner; runner.build_problem = lambda *a: None; "
            "sys.exit(runner.main(sys.argv[1:]))")
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("LC_") and k != "LANG"},
           "PYTHONPATH": str(runner.ROOT), "HOME": str(project / "home")}
    return subprocess.run([sys.executable, "-c", code, "build", "--", *command],
                          cwd=project, env=env, capture_output=True, text=True, timeout=30, **kwargs)


def test_build_replaces_the_process(tmp_path):
    assert run_build_mode(tmp_path, "sh", "-c", "exit 37").returncode == 37
    assert run_build_mode(tmp_path, "sh", "-c", "kill -TERM $$").returncode == -signal.SIGTERM
    # Python ignores two signals, sets LC_CTYPE for itself and the preset runner narrows the umask. None of it may leak.
    for number in (signal.SIGPIPE, signal.SIGXFSZ):
        assert run_build_mode(tmp_path, "sh", "-c", f"kill -{int(number)} $$").returncode == -number
    shown = run_build_mode(tmp_path, "sh", "-c", 'echo "locale=${LC_CTYPE-none}"; touch made', umask=0o022)
    assert shown.stdout == "locale=none\n"
    assert (tmp_path / "made").stat().st_mode & 0o777 == 0o644


def test_build_reports_a_command_that_cannot_start(tmp_path):
    (tmp_path / "plain").touch()
    for command, code in (("no-such-command", 127), ("./plain", 126)):
        run = run_build_mode(tmp_path, command)
        assert run.returncode == code and "cannot run" in run.stderr and len(run.stderr.splitlines()) == 1


def test_the_steps_say_how_far_they_are(tmp_path, capfd):
    log = tmp_path / "tool.log"
    log.write_text("[9/9] an earlier step\n", encoding="utf-8")
    with native_tools.Steps() as says:
        says.begin("Step 1 of 2: build.", log)
        with log.open("a", encoding="utf-8") as stream:
            stream.write("[1/32] a.o\n[12/32] b.o\nwarning: [99/99] is not at the start\n")
        time.sleep(6.5)
        says.begin("Reading.", log)
        says.at(3, 1200, "object files")
    captured = capfd.readouterr()
    assert captured.err == "Step 1 of 2: build.\n  0:05  12 of 32\nReading.\n" and captured.out == ""


@pytest.mark.parametrize("line, count", [
    (b" 2/14 Test  #2: decode ......   Passed    0.01 sec\n", "2 of 14"),
    (b"10/14 Test #10: encode ......***Failed    0.01 sec\n", "10 of 14"),
    (b"37/120 files checked 30% done\n", "37 of 120"),
    (b"[4/200] Processing file /workspace/a.c.\n", "4 of 200"),
    (b"Checking a.c ...\n", ""),
])
def test_the_count_of_each_tool_is_understood(tmp_path, line, count):
    output = tmp_path / "output"
    says = native_tools.Steps()
    says.begin("Step", output)
    output.write_bytes(line)
    assert says._count() == count


def test_a_person_gets_the_result_in_words_and_a_program_the_report(project, monkeypatch, capfd):
    monkeypatch.setattr(runner, "execute", lambda args, raw, log, report, result, says: report.update(
        status="failure", stage="test", exit_code=8, message="CTest reported failed tests",
        tests={"passed": 1203, "failed": 2, "skipped": 0, "executed": 1205}))
    assert runner.run(runner.parse_args(["debug"]), project) == 8
    said = capfd.readouterr()
    assert job_files.report(said.out)["exit_code"] == 8 and len(said.out.splitlines()) == 1
    assert "\nFailure after 0:00: CTest reported failed tests\n  Tests: 1,203 passed, 2 failed, 0 skipped\n" in said.err


@pytest.mark.parametrize("start", [["analyze-source"], ["debug", "--with-analysis"]])
def test_analysis_timeout_option(monkeypatch, capsys, start):
    monkeypatch.setenv("JOB_ID", "limits")
    assert runner.parse_args(start).analysis_timeout == 0
    assert runner.parse_args([*start, "--analysis-timeout", "7200"]).analysis_timeout == 7200
    with pytest.raises(SystemExit):
        runner.parse_args([*start, "--analysis-timeout", "-1"])
    assert "--analysis-timeout must be 0 (no limit) or more" in capsys.readouterr().err


def test_a_failed_analysis_keeps_its_findings_in_the_reports(project, monkeypatch):
    summary = {"completeness": "partial", "cppcheck_findings": 1, "clang_tidy_files": 2, "clang_tidy_diagnostics": 3}
    findings = [{"id": "cppcheck-a-1", "title": "a", "severity": "high"}]

    def late(*_args, **kwargs):
        assert kwargs["timeout"] == 90
        raise native_tools.AnalysisFailedError("too late", summary, findings)

    monkeypatch.setattr(native_tools, "run_source_analysis", late)
    assert runner.run(runner.parse_args(["analyze-source", "--analysis-timeout", "90"]), project) == 1
    report = job_files.report(project / "job-report.json")
    result = json.loads((project / "results/native-ci/tool-result.json").read_text())
    assert (report["status"], report["message"], report["completeness"]) == ("error", "too late", "partial")
    assert report["analysis"] == result["analysis"] == summary
    assert result["findings"] == findings
    assert "cppcheck: 1 findings, clang-tidy: 3" in runner.summary_text(report)
    for status, text in (("timeout", "clang-tidy finished no file"), ("skipped_missing_compile_commands", "clang-tidy did not run")):
        summary.update(clang_tidy_files=0, clang_tidy=status)
        assert text in runner.summary_text({**report, "analysis": summary})


@pytest.mark.parametrize("number, code", [(signal.SIGINT, 130), (signal.SIGTERM, 143)])
def test_a_stopped_analysis_writes_its_reports_with_what_it_found(project, tmp_path, monkeypatch, number, code):
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "cppcheck").write_text(f"""#!{sys.executable}
import sys
out = next(a for a in sys.argv if a.startswith("--output-file=")).partition("=")[2]
open(out, "w").write('<results version="2"><errors><error id="a" severity="error" msg="m"/></errors></results>')
""")
    # The second file hangs, and the job is asked to end then.
    (tools / "clang-tidy").write_text(f"""#!{sys.executable}
import os, sys, time
if sys.argv[-1].endswith("two.c"):
    os.kill(os.getppid(), {int(number)})
    time.sleep(60)
print(sys.argv[-1] + ":1:1: warning: w [x]")
""")
    for tool in tools.iterdir():
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    for name in ("one.c", "two.c"):
        (runner.WORKSPACE / name).write_text("int a;\n")
    (runner.WORKSPACE / "compile_commands.json").write_text(
        json.dumps([{"directory": str(runner.WORKSPACE), "file": name, "command": "cc -c"} for name in ("one.c", "two.c")]))
    before = signal.getsignal(number)
    began = time.monotonic()
    assert runner.run(runner.parse_args(["analyze-source", "--cores", "1"]), project) == code
    assert time.monotonic() - began < 30 and signal.getsignal(number) is before
    report = job_files.report(project / "job-report.json")
    result = json.loads((project / "results/native-ci/tool-result.json").read_text())
    assert (report["status"], report["exit_code"], report["completeness"]) == ("error", code, "partial")
    assert "asked to end, which stopped clang-tidy after 1 of 2 files" in report["message"]
    assert (report["analysis"]["clang_tidy"], report["analysis"]["clang_tidy_diagnostics"]) == ("stopped", 1)
    assert [item["rule_id"] for item in result["findings"]] == ["a"] and (project / "manifest.json").is_file()


def test_a_stopped_build_says_in_which_step(project, monkeypatch):
    def stopped(_args, _raw, _log, report, *_):
        report["stage"] = "build"
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(30)

    monkeypatch.setattr(runner, "execute", stopped)
    assert runner.run(runner.parse_args(["debug"]), project) == 143
    report = job_files.report(project / "job-report.json")
    assert (report["status"], report["message"]) == ("error", "the job was asked to end in the step build")
