"""The list of a job's files is whole, holds nothing from elsewhere, and is there only when it is finished.

The right answers are written out here. They don't come from the program.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys

from jsonschema import Draft7Validator
import pytest


ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "common/emit-artifact-manifest.py"
SCHEMA = json.loads((ROOT / "schemas/artifact-manifest.schema.json").read_text(encoding="utf-8"))

# What each check of the scanners image leaves in its folder: the role and the tool in a list of that folder alone.
CHECKS = {
    "secrets": {
        "job-report.json": ("job-report", None),
        "logs/secrets.log": ("log", "secrets"),
        "results/secrets/not-scanned.jsonl": ("other", "secrets"),
        "results/secrets/raw/gitleaks.json": ("raw-output", "secrets"),
    },
    "sbom": {  # The folder has the name of a folder in it
        "job-report.json": ("job-report", None),
        "logs/sbom.log": ("log", "sbom"),
        "results/sbom/not-scanned.jsonl": ("other", "sbom"),
        "results/sbom/raw/sbom.cyclonedx.json": ("raw-output", "sbom"),
        "results/sbom/tool-result.json": ("tool-result", "sbom"),
        "sbom/sbom.cyclonedx.json": ("sbom", None),
    },
    "osv-scanner": {
        "job-report.json": ("job-report", None),
        "logs/osv-scanner.log": ("log", "osv-scanner"),
        "results/osv-scanner/raw/osv-scanner.json": ("raw-output", "osv-scanner"),
        "results/osv-scanner/tool-result.json": ("tool-result", "osv-scanner"),
    },
    "image-scanner": {
        "job-report.json": ("job-report", None),
        "logs/image-scanner.log": ("log", "image-scanner"),
        "results/image-scanner/raw/grype-db-status.json": ("raw-output", "image-scanner"),
        "results/image-scanner/raw/grype.json": ("raw-output", "image-scanner"),
        "results/image-scanner/tool-result.json": ("tool-result", "image-scanner"),
    },
    "text": {
        "job-report.json": ("job-report", None),
        "text.json": ("other", None),
        "text.txt": ("other", None),
    },
}

# Jobs of today. Their lists must not change.
TODAY = {
    "job-report.json": ("job-report", None),
    "heartbeat.json": ("other", None),
    "logs/native.log": ("log", "native"),
    "logs/build/step-1.log": ("log", "build"),
    "results/fuzz/tool-result.json": ("tool-result", "fuzz"),
    "results/fuzz/normalized/fuzz-campaign.json": ("other", "fuzz"),
    "results/fuzz/raw/afl/main/fuzzer_stats": ("raw-output", "fuzz"),
    "results/fuzz/evidence/crash-1/job-report.json": ("evidence", "fuzz"),
    "results/fuzz/evidence/crash-1/logs/run.log": ("evidence", "fuzz"),
    "results/fuzz/reports/job-report.json": ("other", "fuzz"),
    "results/fuzz/reports/logs/run.log": ("other", "fuzz"),
    "sbom/sbom.cyclonedx.json": ("sbom", None),
    # The Ghidra reader has one tool, and its files are at the top.
    "normalized/ghidra-export.json": ("other", None),
    "raw/functions.jsonl": ("other", None),
    "reports/summary.md": ("other", None),
    "tool-result.json": ("tool-result", None),
    # An export
    "evidence/source.bin": ("other", None),
    "records/000001.jsonl": ("other", None),
    "spt-export.json": ("other", None),
}


def plant(folder, names):
    for name in names:
        file = folder / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f"{folder.name}: {name}\n", encoding="utf-8")


def start(folder, *words, isolated=True, **env):
    """Run the program as an image does, and return what it printed, which has to be UTF-8."""
    done = subprocess.run([sys.executable, *(["-I"] if isolated else []), "-B", PROGRAM, "--artifacts-dir", folder, "--job-id", "job-01", *words],
                          env={**os.environ, **env}, capture_output=True, timeout=60)
    printed = (done.stdout + done.stderr).decode("utf-8")
    assert done.returncode == 0, printed
    return printed


def refuse(word):
    raise AssertionError(f"{word} is no JSON")


def read(file):
    """Read a list as strictly as JSON allows, and compare each size and checksum with the file."""
    told = json.loads(file.read_bytes().decode("utf-8"), parse_constant=refuse)
    json.dumps(told, ensure_ascii=False).encode("utf-8")  # Half a character is no text for a strict reader
    Draft7Validator(SCHEMA).validate(told)
    assert told["schema_version"] == "1.0.0"
    rows = {row["path"]: row for row in told["artifacts"]}
    assert len(rows) == len(told["artifacts"]), "a file is listed twice"
    for path, row in rows.items():
        content = (file.parent / path).read_bytes()
        assert (row["size_bytes"], row["sha256"]) == (len(content), hashlib.sha256(content).hexdigest()), path
    return rows


def kinds(rows):
    return {path: (row["role"], row.get("tool")) for path, row in rows.items()}


@pytest.fixture
def out(tmp_path):
    folder = tmp_path / "out"
    folder.mkdir()
    return folder


# ---- Links

@pytest.fixture
def linked(tmp_path, out):
    outside = tmp_path / "elsewhere"
    plant(outside, ["private.txt", "deep/private.txt"])
    plant(out, ["job-report.json", "results/fuzz/raw/real.txt"])
    links = {
        "link-to-file-outside.txt": outside / "private.txt",
        "results/fuzz/raw/link-to-folder-outside": outside,
        "link-to-file-inside.txt": out / "results/fuzz/raw/real.txt",
        "link-to-folder-inside": Path("results"),
        "link-to-nothing": outside / "gone",
        "link-to-itself": out,
    }
    for name, target in links.items():
        (out / name).symlink_to(target)
    return links


def test_a_link_is_not_followed(out, linked):
    start(out)
    assert set(read(out / "manifest.json")) == {"job-report.json", "results/fuzz/raw/real.txt"}


def test_each_link_is_named(out, linked):
    printed = start(out)
    assert [name for name in linked if name not in printed] == []


def test_the_folder_itself_may_be_reached_by_a_link(tmp_path, out):
    plant(out, ["job-report.json", "logs/native.log"])
    (tmp_path / "door").symlink_to(out)
    printed = start(tmp_path / "door")
    assert set(read(out / "manifest.json")) == {"job-report.json", "logs/native.log"}
    assert "native.log" not in printed


# ---- Names

GOOD_NAMES = ["Größe 1.txt", "倉庫/box.txt", 'a "quoted" \\ name.txt', "two\nlines.txt", "-n", "box 📦.txt"]


@pytest.fixture
def named(out):
    plant(out, ["job-report.json", *GOOD_NAMES])
    for name in (b"broken-\xff-file.txt", b"results/broken-\xe9-folder/inside.txt", b"cut-\xe5\x80.txt"):
        file = os.path.join(os.fsencode(out), name)
        os.makedirs(os.path.dirname(file), exist_ok=True)
        with open(file, "wb") as handle:
            handle.write(b"kept\n")


def test_a_name_that_is_not_utf8_does_not_break_the_list(out, named):
    start(out)
    assert set(read(out / "manifest.json")) == {"job-report.json", *GOOD_NAMES}


# The images start it with and without -I. Only without it does Python heed the last two, and then read every name as ASCII.
@pytest.mark.parametrize("isolated", [True, False])
@pytest.mark.parametrize("env", [{}, {"LC_ALL": "C", "LANG": "C"}, {"LC_ALL": "POSIX", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}],
                         ids=["as-here", "c", "posix"])
def test_each_name_that_is_not_utf8_is_named(out, named, env, isolated):
    printed = start(out, isolated=isolated, **env)
    assert [part for part in ("broken-", "-file.txt", "-folder", "cut-") if part not in printed] == []
    assert set(read(out / "manifest.json")) == {"job-report.json", *GOOD_NAMES}


# ---- Role and tool

def test_a_check_in_a_folder_of_its_own_keeps_role_and_tool(out):
    plant(out, ["job-report.json"])
    for check, files in CHECKS.items():
        plant(out / check, files)
    start(out)
    expected = {f"{check}/{path}": kind for check, files in CHECKS.items() for path, kind in files.items()}
    assert kinds(read(out / "manifest.json")) == {"job-report.json": ("job-report", None), **expected}


@pytest.mark.parametrize("check", CHECKS)
def test_the_list_of_one_check_alone_stays_as_it_is(out, check):
    plant(out, CHECKS[check])
    start(out)
    assert kinds(read(out / "manifest.json")) == CHECKS[check]


def test_the_lists_of_other_jobs_stay_as_they_are(out):
    plant(out, [*TODAY, "earlier/1/job-report.json", "earlier/1/logs/native.log", "kept-project/big.bin"])
    start(out, "--leave-out", "kept-project")
    assert kinds(read(out / "manifest.json")) == TODAY


# ---- Written whole or not at all

# The kernel ends the program in the middle of the write, at the same byte each time.
KILLED = """
import resource, runpy, signal, sys
signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_FSIZE, (4096, resource.getrlimit(resource.RLIMIT_FSIZE)[1]))
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
MANY = [f"results/fuzz/raw/{number:03}.txt" for number in range(200)]


def killed(folder):
    done = subprocess.run([sys.executable, "-I", "-B", "-c", KILLED, PROGRAM, "--artifacts-dir", folder],
                          capture_output=True, timeout=60)
    assert done.returncode == -signal.SIGXFSZ, done.stderr.decode(errors="replace")


def test_a_start_that_is_killed_leaves_no_list(out):
    plant(out, MANY)
    killed(out)
    assert not (out / "manifest.json").exists()


def test_the_next_start_after_a_kill_lists_exactly_what_is_there(out):
    plant(out, MANY)
    killed(out)
    start(out)
    there = {path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file()}
    assert set(read(out / "manifest.json")) == set(MANY) == there - {"manifest.json"}


def test_a_kill_leaves_an_older_list_whole_or_none(out):
    plant(out, MANY)
    start(out)
    before = (out / "manifest.json").read_bytes()
    killed(out)
    assert not (out / "manifest.json").exists() or (out / "manifest.json").read_bytes() == before


def test_a_list_is_not_written_through_a_link(tmp_path, out):
    plant(tmp_path / "elsewhere", ["private.txt"])
    private = tmp_path / "elsewhere/private.txt"
    before = private.read_bytes()
    plant(out, ["job-report.json"])
    (out / "manifest.json").symlink_to(private)
    start(out)
    assert private.read_bytes() == before
    assert not (out / "manifest.json").is_symlink()
    assert set(read(out / "manifest.json")) == {"job-report.json"}


@pytest.mark.parametrize("mask, mode", [(0o022, 0o644), (0o077, 0o600), (0o002, 0o664)])
def test_who_can_read_the_list_stays_as_it_is(out, mask, mode):
    plant(out, ["job-report.json"])
    before = os.umask(mask)
    try:
        start(out)
    finally:
        os.umask(before)
    assert (out / "manifest.json").stat().st_mode & 0o777 == mode


def test_a_list_can_be_written_to_another_place(tmp_path, out):
    plant(out, ["job-report.json", "logs/native.log"])
    elsewhere = tmp_path / "new/folder/list.json"
    start(out, "--output", elsewhere)
    assert not (out / "manifest.json").exists()
    shutil.copy(elsewhere, out / "manifest.json")
    assert set(read(out / "manifest.json")) == {"job-report.json", "logs/native.log"}
    assert os.listdir(elsewhere.parent) == ["list.json"]
