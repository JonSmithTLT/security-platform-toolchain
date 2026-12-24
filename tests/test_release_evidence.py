"""Run the release evidence collector with a stand-in docker and make."""

import json
import os
import re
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
# the code set for the scanner command it runs. Every call is logged.
FAKE_DOCKER = r"""#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_LOG"
if [ "$1 $2" = "image inspect" ]; then
    printf '%s\n' "$FAKE_INSPECT"
    exit 0
fi
case "$*" in
    */spt-scanners:t1\ import-grype-db\ /in) exit "${FAKE_IMPORT_RC:-0}" ;;
    */spt-scanners:t1\ run-sbom) exit "${FAKE_SBOM_RC:-0}" ;;
    */spt-scanners:t1\ run-image-scanner) exit "${FAKE_GRYPE_RC:-0}" ;;
    */spt-scanners:t1\ run-secrets) exit "${FAKE_SECRETS_RC:-0}" ;;
    */spt-scanners:t1\ run-osv-scanner) exit "${FAKE_OSV_RC:-0}" ;;
    *) exit 125 ;;
esac
exit 0
"""

GRYPE = "grype spt-search"
SECRETS = "secret scan repository"
OSV = "osv scan repository"
IMPORT = "grype database import"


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
    (repo / "grype-bundle").mkdir()
    (repo / "grype-bundle/grype-db-manifest.json").write_text("{}", encoding="utf-8")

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

    def run(strict=False, bundle="grype-bundle", **codes):
        env = dict(
            base_env,
            REGISTRY="registry.test/spt",
            TAG="t1",
            IMAGES="search",
            RELEASE_EVIDENCE_DIR="evidence",
            OSV_DB_DIR="osv-db",
            GRYPE_DB_BUNDLE_DIR=bundle,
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
    scans = {GRYPE: "images/spt-search/grype", SECRETS: "repo/secrets", OSV: "repo/osv-scanner"}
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
    assert "-e IMAGE_SCAN_TARGET=registry.test/spt/spt-search:t1" in calls
    # The database is imported once, and the scans mount the same folder.
    imported, = re.findall(r"-v (\S+):/grype-db registry\.test/spt/spt-scanners:t1 import-grype-db /in\n", calls)
    assert calls.count(f"-v {imported}:/grype-db:ro ") == 1
    assert "registry.test/spt/spt-scanners:t1 run-image-scanner\n" in calls


@pytest.mark.parametrize("problem", [{"bundle": "missing"}, {"import": 1}])
def test_no_grype_database_is_a_failure(collect, problem):
    proc, events, calls = collect(**problem)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert by_name(events)[IMPORT]["status"] == "failed"
    assert ("import-grype-db" in calls) == ("import" in problem)
    proc, events, _ = collect(strict=True, **problem)
    assert proc.returncode == 1 and events[-1]["name"] == IMPORT


def test_a_failed_sbom_is_recorded(collect):
    _, events, _ = collect(sbom=20)
    assert by_name(events)["sbom spt-search"]["status"] == "failed"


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
