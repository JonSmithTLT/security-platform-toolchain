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
    for file in ("not_scanned.py", "not-scanned.sh"):
        text = (ROOT / "images/scanners" / file).read_text(encoding="utf-8")
        (lib / file).write_text(text.replace("/usr/local/lib/spt/", '"$SPT_LIB"/'), encoding="utf-8")
    for image in (
        "secrets", "osv-scanner", "image-scanner", "sbom",
    ):
        directory = ROOT / "images/scanners" / image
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
                "JOB_ID": job_id, "ARTIFACTS_DIR": str(out), **env,
            },
        )

    return run


@pytest.fixture
def rocky_jq(installed, tmp_path):
    """Put a jq before the host's that reads damaged files as Rocky Linux 8's jq 1.6 does."""
    program = tmp_path / "runtime/jq"
    program.write_text(f"""#!/bin/bash
# jq 1.6 ignores NUL bytes after a document, and prints nothing for a file that holds only white space.
file=${{!#}}
if [ $# -gt 1 ] && [ -f "$file" ]; then
    tr -d '\\000' < "$file" > {tmp_path}/jq-input
    grep -q '[^[:space:]]' {tmp_path}/jq-input || exit 0
    set -- "${{@:1:$#-1}}" {tmp_path}/jq-input
fi
exec {shutil.which("jq")} "$@"
""", encoding="utf-8")
    program.chmod(0o700)
