"""Small cache controls. The fake Docker client never runs a container."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
FETCH = Path("data-bundles/fetch/fetch-frontend-npm-cache.sh")
INPUTS = ("package.json", "package-lock.json")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    shutil.copy(ROOT / "Makefile", tmp_path)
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
    docker.write_text(
        '#!/bin/sh\necho "$@" >> calls\n'
        'case "$*" in *node:22-bookworm-slim*) cat > fetch-body; exit 17;; esac\n'
    )
    docker.chmod(0o755)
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
    assert len(calls) == 1 and ":/src:ro" in calls[0]
    body = (repo / "fetch-body").read_text()
    assert "npm ci --ignore-scripts" in body
    assert "npm install" not in body
    parent = repo / "data-bundles/sources/frontend-npm"
    assert list(parent.iterdir()) == [parent / "node22"]
    assert (parent / "node22/SHA256SUMS").read_text() == "previous checksums\n"


def test_fetch_refuses_to_replace_unrelated_files(repo):
    other = repo / "data-bundles/sources/frontend-npm/node22/notes"
    other.write_text("keep\n")
    result = make(repo, "frontend-npm-fetch")
    assert result.returncode != 0
    assert other.read_text() == "keep\n"
    assert not (repo / "calls").exists()
