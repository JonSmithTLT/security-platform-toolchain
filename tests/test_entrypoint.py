"""Check the shared Bash entrypoint without starting a container."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest


COMMON = Path(__file__).resolve().parents[1] / "common"


@pytest.mark.parametrize("logger", ["shared", "fallback"])
def test_entrypoint_preserves_child_contract(tmp_path, logger):
    shutil.copy(COMMON / "entrypoint.sh", tmp_path)
    if logger == "shared":
        shutil.copy(COMMON / "logging.sh", tmp_path)
    elif Path("/usr/local/lib/spt/logging.sh").is_file():
        pytest.skip("Installed SPT logger takes precedence over the fallback")

    artifacts = tmp_path / "job artifacts"
    args = ["argv-marker", "two words", ""]
    child = r"""
printf '%s\n' "$@" > "$ARTIFACTS_DIR/argv"
printf 'child output\n'
exit 23
"""
    result = subprocess.run(
        ["bash", "entrypoint.sh", "bash", "-ec", child, "fixture", *args],
        cwd=tmp_path,
        env={"PATH": os.defpath, "ARTIFACTS_DIR": str(artifacts), "JOB_ID": "fixture-job"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 23, result.stderr
    assert result.stdout == "child output\n"
    assert "fixture-job" in result.stderr
    assert args[0] not in result.stderr
    assert artifacts.is_dir()
    assert (artifacts / "argv").read_text(encoding="utf-8").splitlines() == args


def test_a_command_that_does_not_exist_fails(tmp_path):
    shutil.copy(COMMON / "entrypoint.sh", tmp_path)
    shutil.copy(COMMON / "logging.sh", tmp_path)
    result = subprocess.run(["bash", "entrypoint.sh", "run-secretz"], cwd=tmp_path, capture_output=True, text=True, timeout=10,
                            env={"PATH": os.defpath, "ARTIFACTS_DIR": str(tmp_path / "artifacts")})
    assert result.returncode == 127 and "run-secretz: not found" in result.stderr
