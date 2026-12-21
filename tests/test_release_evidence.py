"""Run the release evidence collector with a stand-in docker and make."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("bash") or not shutil.which("git"),
    reason="runs the collector with Linux bash and git",
)

LABELS = {
    key: "x" for key in (
        "org.opencontainers.image.source",
        "org.opencontainers.image.revision",
        "org.opencontainers.image.version",
        "org.opencontainers.image.created",
        "org.opencontainers.image.licenses",
        "org.security-platform-toolchain.schema-version",
    )
}

# "image inspect" prints an image with every required label. "run" exits with
# the code set for the image it runs, its last argument. Every call is logged.
FAKE_DOCKER = r"""#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_LOG"
if [ "$1 $2" = "image inspect" ]; then
    printf '%s\n' "$FAKE_INSPECT"
    exit 0
fi
for last in "$@"; do :; done
case "$last" in
    */spt-image-scanner:*) exit "${FAKE_GRYPE_RC:-0}" ;;
    */spt-secrets:*) exit "${FAKE_SECRETS_RC:-0}" ;;
    */spt-osv-scanner:*) exit "${FAKE_OSV_RC:-0}" ;;
esac
exit 0
"""

GRYPE = "grype spt-base"
SECRETS = "secret scan repository"
OSV = "osv scan repository"


@pytest.fixture
def collect(tmp_path):
    """Copy the collector into a small git repository and run it there."""
    repo = tmp_path / "repo"
    for path in ("scripts/collect-release-evidence.sh", "common/emit-artifact-manifest.py"):
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, repo / path)
    (repo / "requirements").mkdir()
    (repo / "requirements/base.lock").write_text("requests==2.31.0\n", encoding="utf-8")
    (repo / "osv-db").mkdir()

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(FAKE_DOCKER, encoding="utf-8")
    (bin_dir / "make").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    for program in ("docker", "make"):
        (bin_dir / program).chmod(0o755)
    # The collector runs some steps in a login shell, whose profile may reset PATH.
    home = tmp_path / "home"
    home.mkdir()
    (home / ".profile").write_text(f'PATH="{bin_dir}:$PATH"\nexport PATH\n', encoding="utf-8")

    log = tmp_path / "docker.log"
    base_env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "LC_ALL": "C",
    }
    git = ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    for command in (["init", "-q"], ["add", "scripts", "common", "requirements"], ["commit", "-q", "-m", "fixture"]):
        subprocess.run([*git, *command], cwd=repo, env=base_env, check=True, capture_output=True)

    def run(strict=False, **codes):
        env = dict(
            base_env,
            REGISTRY="registry.test/spt",
            TAG="t1",
            IMAGES="base",
            RELEASE_EVIDENCE_DIR="evidence",
            OSV_DB_DIR="osv-db",
            STRICT_RELEASE_EVIDENCE="1" if strict else "0",
            FAKE_LOG=str(log),
            FAKE_INSPECT=json.dumps([{"Config": {"Labels": LABELS}}]),
            **{f"FAKE_{name.upper()}_RC": str(code) for name, code in codes.items()},
        )
        proc = subprocess.run(["bash", "scripts/collect-release-evidence.sh"], cwd=repo, env=env,
                              capture_output=True, text=True, timeout=120)
        events_file = repo / "evidence/release-evidence-events.jsonl"
        events = [json.loads(line) for line in events_file.read_text(encoding="utf-8").splitlines()]
        return proc, events, log.read_text(encoding="utf-8")

    return run


def by_name(events):
    names = [event["name"] for event in events]
    assert len(names) == len(set(names))
    return {event["name"]: event for event in events}


@pytest.mark.parametrize("code", [0, 10, 20])
def test_scanner_exit_codes_are_recorded(collect, code):
    proc, events, calls = collect(grype=code, secrets=code, osv=code)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    events = by_name(events)
    scans = {GRYPE: "images/spt-base/grype", SECRETS: "repo/secrets", OSV: "repo/osv-scanner"}
    for name, folder in scans.items():
        event = events.pop(name)
        if code == 0:
            assert event["status"] == "success" and "note" not in event
        elif code == 10:
            assert event["status"] == "success"
            assert event["note"] == f"exit_code=10: findings recorded in {folder}/job-report.json"
        else:
            assert event == dict(event, status="failed", note="exit_code=20")
    # Every other step passed, so the scans above are what the codes decided.
    assert all(event["status"] == "success" for event in events.values())
    assert "-e IMAGE_SCAN_TARGET=registry.test/spt/spt-base:t1" in calls
    assert "registry.test/spt/spt-image-scanner:t1\n" in calls


@pytest.mark.parametrize("scanner, name", [("grype", GRYPE), ("secrets", SECRETS), ("osv", OSV)])
def test_strict_mode_stops_with_the_scanner_exit_code(collect, scanner, name):
    proc, events, _ = collect(strict=True, **{scanner: 20})
    assert proc.returncode == 20, proc.stdout + proc.stderr
    assert events[-1] == dict(events[-1], name=name, status="failed", note="exit_code=20")
    assert all(event["status"] == "success" for event in events[:-1])


def test_strict_mode_accepts_findings(collect):
    proc, events, _ = collect(strict=True, grype=10, secrets=10, osv=10)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert all(event["status"] == "success" for event in events)
    assert {GRYPE, SECRETS, OSV} <= set(by_name(events))
