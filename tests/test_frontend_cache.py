"""Small cache controls with stand-ins for Docker and Podman."""

import fcntl
import os
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
FETCH = Path("data-bundles/fetch/fetch-frontend-npm-cache.sh")
DOCKERFILE = Path("images/frontend-node-toolchain/Dockerfile")
INPUTS = ("package.json", "package-lock.json")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    shutil.copy(ROOT / "Makefile", tmp_path)
    (tmp_path / DOCKERFILE.parent).mkdir(parents=True)
    shutil.copy(ROOT / DOCKERFILE, tmp_path / DOCKERFILE)
    (tmp_path / FETCH.parent).mkdir(parents=True)
    shutil.copy(ROOT / FETCH, tmp_path / FETCH)
    inputs = tmp_path / "requirements/frontend"
    inputs.mkdir(parents=True)
    cache = tmp_path / "data-bundles/sources/frontend-npm/node22"
    (cache / "npm-cache").mkdir(parents=True)
    (cache / "package").mkdir()
    for name in INPUTS:
        (inputs / name).write_text("{}\n")
        shutil.copy(inputs / name, cache / "package")
    (cache / "frontend-npm-manifest.json").write_text("{}\n")
    (cache / "SHA256SUMS").write_text("previous checksums\n")
    docker = tmp_path / "docker"
    docker.write_text(r"""#!/bin/sh
set -eu
if [ "$1" = version ]; then
    echo "${FAKE_CLIENT:-Docker Engine}"
    exit 0
fi
echo "$@" >> calls
if [ "$1" = build ] && [ "${NODE_STAGE:-ok}" != ok ]; then echo "stage failed" >&2; exit 1; fi
case "$*" in "build --quiet --target node "*) echo sha256:node-stage; exit 0;; esac
case "$*" in *:/src:ro*) ;; *) exit 0;; esac
cat > fetch-body
for arg in "$@"; do
    case "$arg" in
        *:/src:*) src=${arg%:/src:*};;
        *:/out:*) out=${arg%:/out:*};;
    esac
done
case "${FETCH_RESULT:-fail}" in
    fail) seq 1 50; echo "fetch diagnostic"; exit 17;;
    *) mkdir "$out/package"; cp "$src"/*.json "$out/package/";;
esac
if [ "$FETCH_RESULT" = changed ]; then echo changed > "$out/package/package-lock.json"; fi
echo "new checksums" > "$out/SHA256SUMS"
""")
    docker.chmod(0o755)
    (tmp_path / "podman").symlink_to(docker)
    monkeypatch.setenv("FRONTEND_ENGINE", "docker")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    return tmp_path


def make(repo, goal):
    return subprocess.run(
        ["make", goal, "DATA_DIR=data-bundles/sources", "REGISTRY_CACHE=0"],
        cwd=repo, capture_output=True, text=True, timeout=15,
    )


@pytest.mark.parametrize("goal", ["frontend-node-toolchain", "frontend-npm-verify"])
def test_matching_inputs_reach_docker(repo, goal):
    result = make(repo, goal)
    assert result.returncode == 0, result.stderr
    expected = "build " if goal == "frontend-node-toolchain" else "--network none"
    assert expected in (repo / "calls").read_text()


def test_make_passes_the_site_repositories_to_the_build(repo, monkeypatch):
    monkeypatch.setenv("SITE_REPOS", "/srv/site repos")
    result = make(repo, "frontend-node-toolchain")
    assert result.returncode == 0, result.stderr
    assert "--build-context site-repos=/srv/site repos " in (repo / "calls").read_text()


def test_node_has_every_language_for_dates_and_numbers():
    # Rocky's nodejs only recommends its language data, and the recipes install no recommended packages.
    assert "\n        nodejs-full-i18n \\\n" in DOCKERFILE.read_text(encoding="utf-8")


@pytest.mark.parametrize("goal", ["frontend-node-toolchain", "frontend-npm-verify"])
@pytest.mark.parametrize("name", INPUTS)
def test_stale_cache_stops_before_docker(repo, goal, name):
    (repo / "requirements/frontend" / name).write_text('{"changed":true}\n')
    result = make(repo, goal)
    assert result.returncode != 0
    assert "frontend-npm-fetch" in result.stderr
    assert not (repo / "calls").exists()


@pytest.mark.parametrize("name", INPUTS)
def test_fetch_requires_both_inputs(repo, name):
    (repo / "requirements/frontend" / name).unlink()
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0
    assert name in result.stderr
    assert not (repo / "calls").exists()


def test_failed_refresh_preserves_previous_output(repo):
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0
    calls = (repo / "calls").read_text().splitlines()
    assert len(calls) == 2 and calls[0].startswith("build --quiet --target node ") and ":/src:ro" in calls[1]
    assert "fetch diagnostic" in result.stderr
    assert "\n11\n" not in result.stderr and "\n12\n" in result.stderr
    body = (repo / "fetch-body").read_text()
    assert "npm ci --ignore-scripts" in body
    assert "npm install" not in body
    parent = repo / "data-bundles/sources/frontend-npm"
    assert list(parent.iterdir()) == [parent / "node22"]
    assert (parent / "node22/SHA256SUMS").read_text() == "previous checksums\n"


@pytest.mark.parametrize(("client", "banner", "keep_id"), [
    ("docker", "Docker Engine", False),
    ("podman", "Podman Engine", True),
    ("docker", "Client: Podman Engine", True),
])
def test_fetch_engine_and_disposable_mounts(repo, monkeypatch, client, banner, keep_id):
    monkeypatch.setenv("FRONTEND_ENGINE", client)
    monkeypatch.setenv("FAKE_CLIENT", banner)
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0
    build, call = (repo / "calls").read_text().splitlines()
    assert ("--userns=keep-id" in call) is keep_id
    assert f"--user {os.getuid()}:{os.getgid()}" in call
    assert "requirements/frontend" not in call
    assert "/inputs:/src:ro,Z" in call and "/new:/out:Z" in call
    # npm runs in the Node stage of the recipe, built from an empty context.
    assert f" -f {repo / DOCKERFILE} " in build and build.endswith("/context") and "site-repos" not in build
    assert " sha256:node-stage bash -s" in call


def test_fetch_builds_the_node_stage_from_site_repositories_when_given(repo, monkeypatch):
    monkeypatch.setenv("SITE_REPOS", "/srv/site repos")
    make(repo, "frontend-npm-fetch")
    assert "--build-context site-repos=/srv/site repos -f " in (repo / "calls").read_text().splitlines()[0]


def test_failed_node_stage_stops_the_fetch_and_keeps_the_cache(repo, monkeypatch):
    monkeypatch.setenv("NODE_STAGE", "broken")
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0 and "could not build the Node stage" in result.stderr
    assert "stage failed" in result.stderr
    assert len((repo / "calls").read_text().splitlines()) == 1
    assert (repo / "data-bundles/sources/frontend-npm/node22/SHA256SUMS").read_text() == "previous checksums\n"


def test_ci_failure_keeps_diagnostics_in_log(repo, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0 and "fetch diagnostic" not in result.stderr
    log = repo / "artifacts/frontend-npm-fetch/frontend-npm-fetch.log"
    assert "fetch diagnostic" in log.read_text()


def test_fetch_rejects_changed_copy(repo, monkeypatch):
    monkeypatch.setenv("FETCH_RESULT", "changed")
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0
    assert "ERROR: fetched package-lock.json" in result.stderr
    cache = repo / "data-bundles/sources/frontend-npm/node22"
    assert (cache / "SHA256SUMS").read_text() == "previous checksums\n"


def test_lock_prevents_concurrent_fetch(repo):
    fd = os.open(repo / "data-bundles/sources/frontend-npm", os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        result = make(repo, "frontend-npm-fetch")
        assert result.returncode != 0 and "cannot lock" in result.stderr
        assert not (repo / "calls").exists()
    finally:
        os.close(fd)


def test_only_old_managed_stages_without_backups_are_pruned(repo):
    parent = repo / "data-bundles/sources/frontend-npm"
    for name in ("orphaned", "unmarked", "rollback", "recently", "personal"):
        stage = parent / f".fetch.{name}"
        (stage / "new").mkdir(parents=True)
        marker = stage / ".spt-fetch"
        if name != "unmarked":
            marker.touch()
            if name != "recently":
                os.utime(marker, (1, 1))
    (parent / ".fetch.rollback/previous").mkdir()
    (parent / ".fetch.personal/notes").touch()
    (parent / ".fetch.softlink").symlink_to(parent / ".fetch.rollback")
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0 and "inspect previous cache" in result.stderr
    assert {p.name for p in parent.glob(".fetch.*")} == {
        ".fetch.unmarked", ".fetch.rollback", ".fetch.recently", ".fetch.personal", ".fetch.softlink"
    }


def test_old_cache_cleanup_failure_warns_after_publication(repo, monkeypatch):
    monkeypatch.setenv("FETCH_RESULT", "success")
    rm = repo / "rm"
    rm.write_text("#!/bin/sh\nexit 1\n")
    rm.chmod(0o755)
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode == 0, result.stderr
    assert "WARNING: could not remove fetch directory" in result.stderr
    cache = repo / "data-bundles/sources/frontend-npm/node22"
    assert (cache / "SHA256SUMS").read_text() == "new checksums\n"


def test_fetch_refuses_to_replace_unrelated_files(repo):
    other = repo / "data-bundles/sources/frontend-npm/node22/notes"
    other.write_text("keep\n")
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0
    assert other.read_text() == "keep\n"
    assert not (repo / "calls").exists()
