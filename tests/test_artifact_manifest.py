"""The manifest gives a file the same type in every image and on every host."""

import json
import mimetypes
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys

from jsonschema import Draft7Validator
import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "common/emit-artifact-manifest.py"
EXPECTED = {
    "app.js": "text/javascript", "app.mjs": "text/javascript", "notes.md": "text/markdown",
    "notes.markdown": "text/markdown", "notes.rst": "text/x-rst", "report.json": "application/json",
    "findings.sarif": "application/octet-stream", "data": "application/octet-stream",
}


def test_types_do_not_depend_on_the_host_or_the_python_release(tmp_path, monkeypatch):
    # A host's mime.types file changes the shared table.
    mimetypes.init()
    for suffix in (".js", ".md", ".rst", ".sarif"):
        mimetypes.add_type("text/x-host", suffix)
    assert mimetypes.guess_type("findings.sarif")[0] == "text/x-host"
    for name in EXPECTED:
        (tmp_path / name).write_text("sample\n")
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--artifacts-dir", str(tmp_path), "--job-id", "job-01"])
    try:
        runpy.run_path(str(SCRIPT), run_name="__main__")
    except SystemExit as done:
        assert done.code == 0
    finally:
        mimetypes.init()
    rows = json.loads((tmp_path / "manifest.json").read_text())["artifacts"]
    assert {row["path"]: row["mime_type"] for row in rows} == EXPECTED


def test_an_empty_job_id_is_an_unknown_one(tmp_path):
    subprocess.run([sys.executable, SCRIPT, "--artifacts-dir", tmp_path], env={**os.environ, "JOB_ID": ""},
                   check=True, capture_output=True, timeout=20)
    assert json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))["job_id"] == "unknown"


def listed(folder, *words):
    done = subprocess.run([sys.executable, "-I", SCRIPT, "--artifacts-dir", folder, "--job-id", "job-01", *words],
                          check=True, capture_output=True, text=True, timeout=20)
    return json.loads((folder / "manifest.json").read_text(encoding="utf-8"))["artifacts"], done


def put(folder, *names):
    for name in names:
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text("sample\n")


# Ends like a kill in the middle of the write: the kernel stops the program when its file gets longer than this.
CUT = """
import resource, runpy, signal, sys
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_FSIZE, (200, 200))
signal.signal(signal.SIGXFSZ, signal.SIG_DFL if sys.argv[1] == "kill" else signal.SIG_IGN)
sys.argv = sys.argv[2:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def cut(how, folder):
    return subprocess.run([sys.executable, "-c", CUT, how, SCRIPT, "--artifacts-dir", folder], capture_output=True, timeout=20).returncode


@pytest.mark.parametrize("before", [None, "the whole manifest of before\n"])
def test_a_kill_or_a_full_disk_leaves_no_half_manifest(tmp_path, before):
    put(tmp_path, "results/a/raw/one", "logs/a.log")
    manifest = tmp_path / "manifest.json"
    if before:
        manifest.write_text(before)
    assert cut("kill", tmp_path) == -signal.SIGXFSZ
    assert (manifest.read_text() if manifest.exists() else None) == before
    # What the kill left is not a file of the job, and does not stop the next start.
    rows, _ = listed(tmp_path)
    assert {row["path"] for row in rows} == {"results/a/raw/one", "logs/a.log"}
    assert sorted(path.name for path in tmp_path.iterdir()) == ["logs", "manifest.json", "results"]
    whole = manifest.read_bytes()
    assert cut("full", tmp_path) == 1
    assert manifest.read_bytes() == whole and not (tmp_path / "manifest.json.partial").exists()


def test_a_folder_of_a_killed_check_is_known_without_a_report(tmp_path):
    put(tmp_path, "sbom/results/sbom/raw/sbom.json", "sbom/logs/sbom.log", "sbom/sbom/sbom.json")
    rows, _ = listed(tmp_path)
    assert {row["path"]: (row["role"], row.get("tool")) for row in rows} == {
        "sbom/results/sbom/raw/sbom.json": ("raw-output", "sbom"), "sbom/logs/sbom.log": ("log", "sbom"), "sbom/sbom/sbom.json": ("sbom", None)}


def test_a_folder_that_only_looks_like_one_of_a_job_keeps_its_roles(tmp_path):
    put(tmp_path, "sbom/sbom.json", "raw/logs/a.log", "results/logs/raw/a", "results/results/evidence/b", "results/job-report.json", "logs/job-report.json")
    rows, _ = listed(tmp_path)
    assert {row["path"]: (row["role"], row.get("tool")) for row in rows} == {
        "sbom/sbom.json": ("sbom", None), "raw/logs/a.log": ("other", None), "results/logs/raw/a": ("raw-output", "logs"),
        "results/results/evidence/b": ("evidence", "results"), "results/job-report.json": ("other", "job-report.json"),
        "logs/job-report.json": ("log", "job-report")}


def test_a_name_cannot_write_lines_of_its_own_into_the_log(tmp_path):
    (tmp_path / "a\n[INFO] all is well").symlink_to("/nowhere")
    _, done = listed(tmp_path)
    assert done.stderr == '[WARN] Not in the manifest, because it is a link: "a\\n[INFO] all is well"\n'


def test_a_link_to_the_partial_file_is_not_written_through(tmp_path):
    folder, other = tmp_path / "out", tmp_path / "other"
    put(tmp_path, "out/data", "other")
    (folder / "manifest.json.partial").symlink_to(other)
    rows, _ = listed(folder)
    assert [row["path"] for row in rows] == ["data"] and other.read_text() == "sample\n"


def test_what_is_left_out_can_be_asked_for_as_gaps_before_the_report_is_written(tmp_path):
    def asked():
        done = subprocess.run([sys.executable, "-I", SCRIPT, "--artifacts-dir", tmp_path, "--gaps"], check=True, capture_output=True,
                              timeout=20, env={**os.environ, "LC_ALL": "C"})
        assert done.stderr == b"" and not (tmp_path / "manifest.json").exists()
        return json.loads(done.stdout.decode("utf-8"))

    put(tmp_path, "secrets/job-report.json", "earlier/1/data")
    (tmp_path / "earlier/1/link").symlink_to("data")
    assert asked() == []
    for number in range(25):
        (tmp_path / f"secrets/link-{number:02}").symlink_to("/nowhere")
    with open(os.fsencode(tmp_path) + b"/broken-\xff", "wb"):
        pass
    links, names = asked()
    assert links == {"code": "LINKS_LEFT_OUT", "count": 25, "at": [f"secrets/link-{number:02}" for number in range(20)],
                     "message": "The manifest does not list these links, because what they lead to can be outside the folder."}
    assert names == {"code": "NAMES_NOT_UTF8", "count": 1, "at": ["broken-\\xff"],
                     "message": "The manifest does not list these files, because their names are not valid UTF-8."}
    told = {"schema": "spt.answer/1", "data_schema": None, "status": "partial", "gaps": [links, names], "next": None, "data": {}, "error": None}
    Draft7Validator(json.loads((SCRIPT.parents[1] / "schemas/answers/spt.answer.1.json").read_bytes())).validate(told)


@pytest.mark.parametrize("words", [[], ["-I"]])
def test_letters_outside_ascii_are_read_right_when_python_expects_only_ascii(tmp_path, words):
    put(tmp_path, "Größe.txt", "倉庫/box.txt")
    with open(os.fsencode(tmp_path) + b"/broken-\xff", "wb"):
        pass
    done = subprocess.run([sys.executable, *words, SCRIPT, "--artifacts-dir", tmp_path], check=True, capture_output=True, timeout=20,
                          env={**os.environ, "LC_ALL": "POSIX", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"})
    rows = json.loads((tmp_path / "manifest.json").read_bytes())["artifacts"]
    assert {row["path"] for row in rows} == {"Größe.txt", "倉庫/box.txt"}
    assert done.stderr == b'[WARN] Not in the manifest, because its name is not valid UTF-8: "broken-\\\\xff"\n'


def test_a_folder_that_cannot_be_read_stops_the_list(tmp_path):
    put(tmp_path, "results/a/raw/closed/data", "earlier/1/data")
    closed = tmp_path / "results/a/raw/closed"
    closed.chmod(0)
    (tmp_path / "earlier").chmod(0)
    try:
        if os.access(closed, os.R_OK):
            pytest.skip("root can read every folder")
        for words in ([], ["--gaps"]):
            done = subprocess.run([sys.executable, SCRIPT, "--artifacts-dir", tmp_path, *words], capture_output=True, text=True, timeout=20)
            assert done.returncode == 1 and "raw/closed" in done.stderr and not done.stdout
        assert not (tmp_path / "manifest.json").exists()
        closed.chmod(0o700)
        assert {row["path"] for row in listed(tmp_path)[0]} == {"results/a/raw/closed/data"}
    finally:
        closed.chmod(0o700)
        (tmp_path / "earlier").chmod(0o700)


@pytest.mark.parametrize("to", ["pipe", "file"])
def test_a_link_like_dev_stdout_is_written_through_and_stays(tmp_path, to):
    put(tmp_path, "out/data")
    (tmp_path / "stdout").symlink_to("/proc/self/fd/1")
    with open(tmp_path / "printed", "w+b") as printed:
        done = subprocess.run([sys.executable, SCRIPT, "--artifacts-dir", tmp_path / "out", "--output", tmp_path / "stdout"],
                              check=True, timeout=20, stdout=subprocess.PIPE if to == "pipe" else printed)
        text = done.stdout if to == "pipe" else (tmp_path / "printed").read_bytes()
    assert [row["path"] for row in json.loads(text)["artifacts"]] == ["data"] and (tmp_path / "stdout").is_symlink()
    assert sorted(path.name for path in tmp_path.iterdir()) == ["out", "printed", "stdout"]


def test_a_folder_that_is_not_there_gets_an_empty_list(tmp_path):
    assert listed(tmp_path / "new")[0] == []
