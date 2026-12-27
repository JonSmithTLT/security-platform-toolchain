"""The manifest gives a file the same type in every image and on every host."""

import json
import mimetypes
import os
from pathlib import Path
import runpy
import subprocess
import sys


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
