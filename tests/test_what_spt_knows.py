"""Commands that are started without a value that SPT knows take the right one and say which. With the value they answer as before."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "commands"), str(ROOT / "scripts")]

import finding_store  # noqa: E402
import fuzz_package  # noqa: E402
import qa_native  # noqa: E402
import qa_protocol_target  # noqa: E402
import qa_tools  # noqa: E402
import spt_settings  # noqa: E402

import find_fix  # noqa: E402
import run_record  # noqa: E402

from commands.ghidra_reader import config, service, snapshot, verbose_export  # noqa: E402

from containers import source_sample as sample  # noqa: E402

CALLS = {"source_search": ["--query", "meter_report"], "source_trace": ["--function", "meter_report@src/meter.c"], "source_history": ["--text", "meter_report"]}


@pytest.fixture
def results(tmp_path, monkeypatch):
    monkeypatch.setattr(run_record, "results", lambda: tmp_path / "spt-data/results")
    return tmp_path / "spt-data/results"


@pytest.mark.parametrize("name", CALLS)
def test_a_source_command_reads_what_is_checked_out_where_it_starts(tmp_path, name):
    first, second = sample.history(tmp_path)
    repo = tmp_path / "original"

    def ask(folder, *more):
        done = subprocess.run([sys.executable, "-m", f"commands.{name}", *CALLS[name], *more], capture_output=True, text=True, cwd=folder,
                              env={**os.environ, "PYTHONPATH": str(ROOT), "GIT_DIR": str(tmp_path / "absent")})
        return json.loads(done.stdout), done.stderr
    short, said = ask(repo / "src")
    assert short["status"] in ("ok", "partial") and said == f"Reading original in {repo}, as it is in commit {second}.\n"
    whole, said = ask(tmp_path, "--repo", str(repo), "--repository", "original", "--commit", second)
    assert whole == short and not said
    # One that is given is taken, and the others are found.
    older, said = ask(repo, "--commit", first)
    assert first in said and second not in json.dumps(older)
    gone, _ = ask(tmp_path)
    assert gone["status"] == "error" and gone["error"]["code"] == "REPOSITORY_UNAVAILABLE"


def test_a_repository_without_a_commit_says_so(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    done = subprocess.run([sys.executable, "-m", "commands.source_search", "--query", "a"], capture_output=True, text=True, cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert json.loads(done.stdout)["error"]["code"] == "COMMIT_UNAVAILABLE"


@pytest.mark.parametrize("more, who", [([], "jo"), (["--who", "a team"], "a team")])
def test_a_finding_is_stored_by_the_user_of_this_machine(tmp_path, monkeypatch, capsys, more, who):
    for name in ("LOGNAME", "USER", "LNAME", "USERNAME"):
        monkeypatch.setenv(name, "jo")
    seen = []
    monkeypatch.setattr(finding_store, "_run", lambda args: seen.append(args.who) or 0)
    assert finding_store.main(["put", "db", "record.json", *more]) == 0 and finding_store.main(["merge", "db", "a", "--into", "b", *more]) == 0
    assert seen == [who] * 2 and ("Stored as jo" in capsys.readouterr().err) is not bool(more)


def test_a_user_without_a_name_is_a_number(monkeypatch):
    def nobody():
        raise KeyError("getpwuid(): uid not found: 54321")
    monkeypatch.setattr(finding_store.getpass, "getuser", nobody)
    assert finding_store._user() == f"user {os.getuid()}"


def test_a_package_gets_a_name_that_is_free(tmp_path, monkeypatch, capsys):
    made = []

    def create(target, output, *_):
        made.append(str(output))
        output.mkdir()
        (output / fuzz_package.MANIFEST).touch()
        return {"target": "bin/app", "instrumentation": "none", "compilers": [], "sanitizers": [], "files": []}
    monkeypatch.setattr(fuzz_package, "create", create)
    monkeypatch.chdir(tmp_path)
    for more in ([], [], ["--output", str(tmp_path / "mine")]):
        assert fuzz_package.main(["--target", "build/app", *more]) == 0
    assert made == ["app-package", "app-package-2", str(tmp_path / "mine")] and "app-package-2: bin/app" in capsys.readouterr().out


@pytest.mark.parametrize("words, built, engine", [
    (["--target", "app"], b"__AFL_SHM_ID", "afl"), (["--target", "app"], b"ERROR: libFuzzer", "libfuzzer"), (["--build-source", "app.c"], b"", "libfuzzer"),
    (["--target", "app", "--engine", "libfuzzer"], b"__AFL_SHM_ID", "libfuzzer"), (["--target", "app"], b"nothing", None)])
def test_a_campaign_takes_the_engine_that_its_program_was_built_for(tmp_path, monkeypatch, capfd, words, built, engine):
    (tmp_path / "app").write_bytes(built)
    monkeypatch.setattr(fuzz_package, "elf_sections", lambda *_: {})
    (tmp_path / "out").mkdir()
    monkeypatch.chdir(tmp_path)
    seen = []

    def run(name, **_):
        seen.append(name)
        raise qa_tools.QAToolError("STOP", "far enough")
    monkeypatch.setattr(qa_tools, "run_fuzz_native", run)
    assert qa_native.main(["fuzz", *words, "--workspace", str(tmp_path), "--artifacts-dir", str(tmp_path / "out")]) == 1
    said = "".join(capfd.readouterr())
    assert seen == [engine] * bool(engine)
    assert ("was built for" in said or "is built for" in said) is ("--engine" not in words and engine is not None)
    assert ("was not built for a fuzzer" in said) is (engine is None)


def test_a_protocol_job_finds_its_image_and_a_new_folder(tmp_path, results, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(qa_protocol_target, "run", lambda args, words, line: calls.append((args.fuzzer_image, args.artifacts_dir)) or 0)
    (tmp_path / "pump").mkdir()
    monkeypatch.chdir(tmp_path / "pump")
    line = ["--port", "9", "--", "docker", "run", "x"]
    image = "registry.internal/security-platform/spt-qa-protocol:latest"
    assert qa_protocol_target.main(["run", *line]) == 0
    first = results / "pump/protocol-1"
    assert calls.pop() == (image, first) and f"The results go to {first}" in capsys.readouterr().err
    first.with_name("protocol-1.target").mkdir()   # A job that was killed.
    assert qa_protocol_target.main(["run", *line]) == 0 and calls.pop()[1] == results / "pump/protocol-2"
    first.mkdir()
    for taken in ("", "-2"):
        assert qa_protocol_target.main(["replay", "--from-job", str(first), *line[2:]]) == 0
        folder = calls.pop()[1]
        assert folder == first.with_name(f"protocol-1-replay{taken}")
        folder.mkdir()
    capsys.readouterr()
    assert qa_protocol_target.main(["run", "--fuzzer-image", "mine", "--artifacts-dir", "out", *line]) == 0
    assert calls == [("mine", Path("out"))] and "The results go to" not in capsys.readouterr().err


def test_the_search_for_a_fix_goes_on_in_the_same_folder(tmp_path, results):
    (tmp_path / "crashes").mkdir()
    (tmp_path / "crashes/one").write_text("1")

    def folder(*more):
        args = find_fix.arguments(["--repo", str(tmp_path), "--cases", str(tmp_path / "crashes"), "--bad", "v1", "--build", "b", *more])
        return find_fix.own_folder(args)
    first = folder()
    assert first == folder() and first.parent == results / run_record.place_of(tmp_path) and re.fullmatch(r"find-fix-[0-9a-f]{8}", first.name)
    assert folder("--bad", "v2") != first
    (tmp_path / "crashes/two").write_text("2")
    assert folder() != first


def test_an_export_is_named_after_its_program(capfd):
    parser = argparse.ArgumentParser()
    section = verbose_export.arguments(parser.add_subparsers(dest="task"))

    def output(*argv):
        args = spt_settings.parse(parser, ["export-verbose", *argv], {"export-verbose": section}, folder=verbose_export.settings_folder, command="task")
        return str(args.output), capfd.readouterr().err
    for words, name in ((["/sample/pump"], "pump"), (["--repository", "r", "--path", "/v1/pump"], "pump"), (["--local-project", "/p/mine"], "mine")):
        assert output(*words) == (f"/artifacts/{name}", f"The export is in /artifacts/{name}.\n")
    assert output("/sample/pump", "--output", "/artifacts/x") == ("/artifacts/x", "")


@pytest.mark.parametrize("path, name", [("/v1/pump", "pump"), ("/v1/.my pump", "my-pump")])
def test_a_listing_is_named_after_its_program(tmp_path, monkeypatch, capsys, path, name):
    monkeypatch.setattr(snapshot, "ROOT", tmp_path)
    (tmp_path / name).mkdir()
    with pytest.raises(config.ReaderError, match="TARGET_EXISTS"):   # An older one is never written over.
        service.execute(tmp_path, argparse.Namespace(task="export", output=None, path=path))
    assert capsys.readouterr().err == f"The listing goes to {tmp_path / name}\n"
