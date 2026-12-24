"""Run a pipeline with a stand-in for Docker."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
PIPELINE = """
version: 1
pipeline_id: demo
runtime: {engine: docker, default_network: none, registry: example.invalid, tag: latest}
artifacts_root: results
steps:
  - id: one
    image: demo-image
    command: [run-demo]
    mounts: [{source: results/one, target: /artifacts, mode: rw}]
    required: true
    expected_artifacts: [/artifacts/job-report.json]
"""


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in is a shell script")
def test_images_write_their_results_as_the_caller(tmp_path):
    (tmp_path / "docker").write_text(f"#!/bin/sh\necho \"$*\" >> {tmp_path}/calls\n", encoding="utf-8")
    (tmp_path / "docker").chmod(0o700)
    (tmp_path / "demo.yaml").write_text(PIPELINE, encoding="utf-8")
    subprocess.run([sys.executable, ROOT / "scripts/spt-pipeline.py", "run", tmp_path / "demo.yaml"],
                   env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}, timeout=30)
    (call,) = [line for line in (tmp_path / "calls").read_text(encoding="utf-8").splitlines() if line.startswith("run ")]
    assert f"--user {os.getuid()}:{os.getgid()} " in call and call.endswith("run-demo")
    report = json.loads((tmp_path / "results/pipeline-report.json").read_text(encoding="utf-8"))
    assert [step["id"] for step in report["steps"]] == ["one"]
