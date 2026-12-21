"""Shared fixtures for exercising the installed batch commands on Linux."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
RUN = subprocess.run


@pytest.fixture
def installed(tmp_path):
    """Stage the image commands with only the installed library path relocated."""
    lib = tmp_path / "runtime"
    lib.mkdir()
    shutil.copy(ROOT / "common/logging.sh", lib)
    for program in ("emit-job-report", "emit-artifact-manifest"):
        shutil.copy(ROOT / f"common/{program}.py", lib / program)
        (lib / program).chmod(0o700)
    for image in (
        "eval-runner", "schema-validator", "crash-triage", "result-normalizers",
        "intel-ingest", "rag-indexer", "diff-impact", "dependency-review", "re-lightweight", "secrets",
        "osv-scanner", "image-scanner",
    ):
        directory = ROOT / "images" / image
        for program in directory.glob("*.py"):
            shutil.copy(program, lib)
        for program in directory.glob("*.sh"):
            script = program.read_text(encoding="utf-8").replace("/usr/local/lib/spt/", '"$SPT_LIB"/')
            target = lib / program.stem
            target.write_text(script, encoding="utf-8")
            target.chmod(0o700)

    def run(command, out, job_id, *, cwd=tmp_path, check=True, **env):
        return RUN(
            [str(lib / command)], cwd=cwd, check=check, timeout=20, text=True, capture_output=True,
            env={
                "PATH": os.pathsep.join((str(lib), str(Path(sys.executable).parent), os.defpath)),
                "SPT_LIB": str(lib), "SPT_SCHEMA": str(ROOT / "schemas/job-report.schema.json"),
                "SCHEMAS_DIR": str(ROOT / "schemas"), "JOB_ID": job_id,
                "ARTIFACTS_DIR": str(out), **env,
            },
        )

    return run
