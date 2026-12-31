"""Exercise local browser preflight. Real Chromium needs SPT_RUN_BROWSER=1."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import answers
import pytest


ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "examples/frontend-browser-smoke/run.cjs"
LOCK = ROOT / "requirements/frontend/package-lock.json"
PIN = json.loads(LOCK.read_bytes())["packages"]["node_modules/playwright"]["version"]
LIVE = os.environ.get("SPT_RUN_BROWSER") == "1"


@pytest.fixture
def node():
    executable = shutil.which("node")
    if not executable and not LIVE:
        pytest.skip("Node is needed for browser preflight")
    assert executable, "SPT_RUN_BROWSER requires Node"
    return executable


def invoke(node, *args, env=None, exit_code=1, script=CHECK):
    process = subprocess.run(
        [node, str(script), *args], env=env, cwd=ROOT, capture_output=True,
        text=True, timeout=60, stdin=subprocess.DEVNULL,
    )
    assert process.returncode == exit_code, process.stdout
    response = answers.check(json.loads(process.stdout))
    if exit_code:
        assert response["status"] == "error" and response["data"] is None
        assert response["error"]["message"]
        return response["error"]["code"]
    assert response["status"] == "ok" and response["error"] is None
    return response["data"]


def test_browser_must_be_selected_explicitly(node, tmp_path):
    env = {"PATH": os.defpath}
    assert invoke(node, "--unknown", env=env, exit_code=2) == "INVALID_ARGUMENTS"
    assert invoke(node, env=env) == "MISSING_BROWSER"
    env["SPT_CHROMIUM_PATH"] = str(tmp_path)
    assert invoke(node, env=env) == "MISSING_BROWSER"
    env["SPT_CHROMIUM_PATH"] = node
    assert invoke(node, env=env) == "MISSING_RUNNER"


@pytest.mark.parametrize("different", ["playwright", "playwright-core", "override"])
def test_reject_mismatched_runner_before_loading_code(node, tmp_path, different):
    # Only metadata exists. No browser or npm install is needed to reject these.
    for name in ("playwright", "playwright-core"):
        package = tmp_path / "node_modules" / name
        package.mkdir(parents=True)
        version = "0.0.0" if name == different else PIN
        (package / "package.json").write_text(json.dumps({"version": version}))
    env = {"PATH": os.defpath, "SPT_CHROMIUM_PATH": node, "SPT_PLAYWRIGHT_DIR": str(tmp_path)}
    if different == "override":
        env["SPT_PLAYWRIGHT_VERSION"] = "0.0.0"
    assert invoke(node, env=env) == "RUNNER_MISMATCH"


def test_reject_unstaged_parent_dependency(node, tmp_path):
    root = tmp_path / "selection"
    client = root / "node_modules" / "playwright"
    external = tmp_path / "node_modules" / "playwright-core"
    for package in (client, external):
        package.mkdir(parents=True)
        (package / "package.json").write_text(json.dumps({"version": PIN}))
    (external / "browsers.json").write_text(json.dumps({"browsers": [{"name": "chromium", "browserVersion": "1"}]}))
    (client / "index.js").write_text("console.log('unexpected client import');")
    env = {"PATH": os.defpath, "SPT_CHROMIUM_PATH": node, "SPT_PLAYWRIGHT_DIR": str(root)}
    assert invoke(node, env=env) == "MISSING_RUNNER"


@pytest.mark.skipif(not LIVE, reason="Set SPT_RUN_BROWSER=1 with a staged runner and browser")
def test_real_browser_detects_stale_release(node):
    result = invoke(node, exit_code=0)
    assert result["playwright"] == os.environ.get("SPT_PLAYWRIGHT_VERSION", PIN)
    assert result["chromium"]
    assert result["releases"] == [
        {"id": "compass-18", "text": "Compass 1.8 / build 41"},
        {"id": "gauge-18", "text": "Gauge 1.8 / build 73"},
    ]
    assert invoke(node, "--stale") == "STALE_RELEASE"


@pytest.mark.skipif(not LIVE, reason="Set SPT_RUN_BROWSER=1 with a staged runner and browser")
def test_blank_completed_result_cannot_pass_the_stale_control(node, tmp_path):
    fixture = CHECK.with_name("release.html").read_text(encoding="utf-8")
    marker = "details.dataset.completed = String("
    assert fixture.count(marker) == 1
    blank = 'if (details.dataset.completed === "1") details.textContent = "";'
    script = tmp_path / CHECK.relative_to(ROOT)
    script.parent.mkdir(parents=True)
    shutil.copyfile(CHECK, script)
    lock = tmp_path / LOCK.relative_to(ROOT)
    lock.parent.mkdir(parents=True)
    shutil.copyfile(LOCK, lock)
    script.with_name("release.html").write_text(fixture.replace(marker, blank + "\n      " + marker), encoding="utf-8")
    assert invoke(node, "--stale", script=script) == "INTERACTION_FAILED"


def test_linked_client_checks_its_own_core_version(node, tmp_path):
    modules = tmp_path / "node_modules"
    store = modules / "store" / "node_modules"
    client = store / "playwright"
    for package in (client, store / "playwright-core", modules / "playwright-core"):
        package.mkdir(parents=True)
        version = "0.0.0" if package == store / "playwright-core" else PIN
        (package / "package.json").write_text(json.dumps({"version": version}))
    (modules / "playwright").symlink_to(client, target_is_directory=True)
    env = {"PATH": os.defpath, "SPT_CHROMIUM_PATH": node, "SPT_PLAYWRIGHT_DIR": str(tmp_path)}
    assert invoke(node, env=env) == "RUNNER_MISMATCH"
