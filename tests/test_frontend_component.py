"""Offline component contracts. The separate qualification runs real Docker, npm and Chromium."""

import json
import os
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scripts import frontend_component as frontend
from test_component_setup import invoke
from test_image_config_id import archive


@pytest.fixture(params=["docker", "podman"])
def engine(request, tmp_path, monkeypatch):
    # Keep the two engine identities distinct from archive config digests.
    # Simulate a Podman store that resolves the imported short name only.
    name = request.param
    executable = tmp_path / name
    executable.write_text("""#!/usr/bin/env bash
set -eu
here=${0%/*}
[[ $1 == image ]]
alias="localhost/$TAG"
if [[ ${0##*/} == podman ]]; then alias="$TAG"; fi
case "$2" in
    save)
        if [[ $3 == --output ]]; then
            [[ $5 == "localhost/$TAG" ]]
            cp "$here/source.tar" "$4"
        else
            expected=$LOCAL_ID
            if [[ ${0##*/} == docker ]]; then expected="sha256:$LOCAL_ID"; fi
            [[ $3 == "$expected" ]]
            cat "$here/$TAG"
        fi
        ;;
    ls)
        [[ ${0##*/} == docker && $3 == --all && $4 == --format ]]
        [[ ${LOOKUP_ERROR:-} != storage ]] || exit 1
        printf '%s-other\\n' "$alias"
        if [[ -f "$here/$TAG" ]]; then printf '%s\\n' "$alias"; fi
        ;;
    exists)
        [[ ${0##*/} == podman ]]
        [[ ${LOOKUP_ERROR:-} != storage ]] || exit 125
        [[ $3 == "$alias" && -f "$here/$TAG" ]] || exit 1
        ;;
    inspect)
        [[ ${LOOKUP_ERROR:-} != inspect ]] || exit 1
        [[ $3 == --format && $5 == "$alias" && -f "$here/$TAG" ]] || exit 1
        printf 'sha256:%s\\n' "$LOCAL_ID"
        ;;
    load)
        printf '%s\\n' "$TAG" >> "$here/loads"
        [[ $3 == --input && ! -e "$here/$TAG" ]]
        cp "$4" "$here/$TAG"
        ;;
    *) exit 2 ;;
esac
""")
    executable.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    monkeypatch.setattr(frontend, "PART_BYTES", 4096)
    return name


def test_selection_controls_load_and_checks_existing_content(tmp_path, engine, monkeypatch):
    state = tmp_path / "state"
    launcher = tmp_path / "trusted-spt"

    def send(component, user, version, dep=None):
        (tmp_path / "source.tar").write_bytes(archive(user=user).getvalue())
        monkeypatch.setenv("TAG", f"spt-{component}:{version}")
        delivery = tmp_path / component
        result = frontend.pack(SimpleNamespace(
            engine=engine, component=component, delivery=delivery, version=version, build_version=dep))
        catalog = json.loads((delivery / "catalog.json").read_bytes())
        assert list(catalog["components"]) == [component]
        files = catalog["components"][component]["files"]
        assert len(files["image.tar"]["parts"]) == 3
        assert "docs/tasks/component-setup.md" in files
        if component == frontend.BROWSER:
            assert set(files) == {"LICENSE", frontend.GUIDE, "docs/tasks/component-setup.md", "config.id", "image.tar"}
        return delivery, result

    def select(command, delivery, receipt):
        args = (command, delivery, "--root", state, "--select", delivery.name, "--sha256", receipt["sha256"])
        plan = invoke(*args, launcher=launcher)
        assert list(plan["changes"]) == [delivery.name]
        return invoke(*args, "--apply", plan["plan_sha256"], launcher=launcher)["active"]

    first, node = send(frontend.BUILD, "1100", 3)
    shutil.copyfile(first / "spt", launcher)
    installed = select("init", first, node)
    root = installed[frontend.BUILD]["path"]
    # The transferred receiver must work without importing from the checkout.
    subprocess.run([sys.executable, "-B", "-E", "-s", "scripts/frontend_component.py", "load", "--help"],
                   cwd=root, check=True, capture_output=True, timeout=10)
    args = SimpleNamespace(root=state, launcher=launcher, component=frontend.BUILD, engine=engine)
    monkeypatch.setenv("LOCAL_ID", "1" * 64)
    loaded = frontend.load(args)
    assert loaded["loaded"] and loaded["config_id"] == node["config_id"] and loaded["image_id"] == "1" * 64
    assert loaded["tag"].startswith("localhost/") == (engine == "docker")
    assert frontend.load(args) == {**loaded, "loaded": False}

    # A storage error or failed inspect of an existing tag must never trigger another load.
    loads = tmp_path / "loads"
    assert loads.read_text().splitlines() == [os.environ["TAG"]]
    for failure in ("storage", "inspect"):
        monkeypatch.setenv("LOOKUP_ERROR", failure)
        with pytest.raises(frontend.Failure, match="IMAGE_LOOKUP_FAILED"):
            frontend.load(args)
        assert loads.read_text().splitlines() == [os.environ["TAG"]]
    monkeypatch.delenv("LOOKUP_ERROR")

    first.rename(tmp_path / "detached")
    second, browser = send(frontend.BROWSER, "1101", 1, dep=3)
    assert browser["config_id"] != node["config_id"]
    args.component = frontend.BROWSER
    with pytest.raises(frontend.Failure, match="INACTIVE_COMPONENT"):
        frontend.load(args)
    updated = select("update", second, browser)
    assert installed[frontend.BUILD] == updated[frontend.BUILD]
    monkeypatch.setenv("LOCAL_ID", "2" * 64)
    loaded = frontend.load(args)
    assert loaded["config_id"] == browser["config_id"] and loaded["image_id"] == "2" * 64

    # An existing wrong tag is never overwritten to hide a mismatch.
    wrong = archive(user="1200").getvalue()
    existing = tmp_path / os.environ["TAG"]
    existing.write_bytes(wrong)
    with pytest.raises(frontend.Failure, match="CONFIG_MISMATCH"):
        frontend.load(args)
    assert existing.read_bytes() == wrong

    rollback = ("rollback", "--root", state)
    token = invoke(*rollback, launcher=launcher)["plan_sha256"]
    assert invoke(*rollback, "--apply", token, launcher=launcher)["active"] == installed
    with pytest.raises(frontend.Failure, match="INACTIVE_COMPONENT"):
        frontend.load(args)


@pytest.mark.parametrize("component,dep", [(frontend.BROWSER, None), (frontend.BUILD, 1)])
def test_explicit_build_dependency_only_for_browser(component, dep):
    with pytest.raises(frontend.Failure, match="SET_BUILD_VERSION_FOR_BROWSER_ONLY"):
        frontend.pack(SimpleNamespace(component=component, build_version=dep))
