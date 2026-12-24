"""Fast receiver contract checks. The separate Docker job runs npm, Vite and Chromium."""

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from containers import qualify_frontend as receiver


def test_runner_checks_without_npm_or_chromium():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is needed for the frontend runner checks")
    subprocess.run([node, "--test", Path(__file__).with_suffix(".cjs")], check=True, timeout=20)


def test_only_the_declared_inputs_ship(tmp_path, monkeypatch):
    staged = tmp_path / "source"
    for name in receiver.FILES:
        (staged / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(receiver.SOURCE / name, staged / name)
    for folder in ("node_modules", "dist"):
        (staged / folder).mkdir()
        (staged / folder / "old").write_text("stale")
    monkeypatch.setattr(receiver, "SOURCE", staged)

    def before_run(engine, image, stamp, mounts, cwd, script):
        (source, _, mode), (work, _, write) = mounts
        assert mode == "ro" and write == "rw" and not list(work.iterdir())
        files = {path.relative_to(source).as_posix() for path in source.rglob("*") if path.is_file()}
        assert files == set(receiver.FILES) | set(receiver.DEPS)
        return dict(lock=receiver.sha(source / "package-lock.json"), manifest=receiver.sha(source / "package.json"),
                    install="ok", tests=0, cache_control="ENOTCACHED", builds=["first", "current"])

    monkeypatch.setattr(receiver, "run", before_run)
    output = tmp_path / "sample"
    with pytest.raises(ValueError, match="incomplete_build"):
        receiver.build("docker", {}, output)
    assert list(output.iterdir()) == []


@pytest.mark.parametrize("engine", ["docker", "podman"])
def test_local_id_and_private_mounts(monkeypatch, tmp_path, engine):
    image_id = "a" * 64

    def invoke(args, **options):
        assert args[0] == engine and options["timeout"] and options["capture_output"]
        if args[1] == "image":
            assert args[2:] == ["inspect", "example:1"]
            info = dict(Id="sha256:" + image_id, Architecture="amd64", Os="linux", Size=321)
            return SimpleNamespace(returncode=0, stdout=json.dumps([info]))
        assert args[1] == "run" and args[-2] == image_id
        assert {"--network=none", "--pull=never", "--read-only", "--cap-drop=ALL", "--user",
                f"{tmp_path}:/proof:ro,Z", "1004:1005"} <= set(args)
        assert ("--userns=keep-id" in args) == (engine == "podman")
        return SimpleNamespace(returncode=1, stdout=b'{"failure":"missing_browser"}')

    monkeypatch.setattr(receiver.os, "getuid", lambda: 1004)
    monkeypatch.setattr(receiver.os, "getgid", lambda: 1005)
    monkeypatch.setattr(receiver.subprocess, "run", invoke)
    image = receiver.inspect(engine, "example:1")
    with pytest.raises(ValueError, match="missing_browser"):
        receiver.run(engine, image, "stamp", [(tmp_path, "/proof", "ro")], "/proof", "browser.cjs")


@pytest.mark.parametrize("change", ["same", "modified", "symlink", "different_owner"])
def test_reopen_never_trusts_a_partial_or_changed_build(tmp_path, monkeypatch, change):
    proof = tmp_path / "proof"
    for site in ("current", "first"):
        assets = proof / site / "assets"
        assets.mkdir(parents=True)
        (assets.parent / "index.html").write_text(site)
        (assets / "bundle.js").write_text(site)
        (assets / "bundle.css").write_text("body {}")
    receipt = receiver.inventory(proof)
    if change == "same":
        (proof / "current/index.html").write_text("first")
    if change == "modified":
        (proof / "first/assets/bundle.js").write_text("altered")
    if change == "symlink":
        (proof / "link").symlink_to(proof / "current/index.html")
    if change == "different_owner":
        uid = proof.stat().st_uid
        monkeypatch.setattr(receiver.os, "getuid", lambda: uid + 1)
    monkeypatch.setattr(receiver, "run", lambda *_: pytest.fail("browser should not start"))
    with pytest.raises(ValueError, match="unchanged_build|changed_proof|unexpected_link|check_output_owner"):
        receiver.check_browser("podman", {}, tmp_path, receipt)


def test_views_require_both_builds_and_correct_source_even_when_version_matches():
    receipt = dict(stamp="example", playwright="1.2", expected_chromium="123.4", expected_revision="abc")
    releases = [
        {"id": "compass", "text": "Compass 1.8 / build 41", "citation": "compass/1.8/notes.md · revision 6"},
        {"id": "gauge", "text": "Gauge 1.8 / build 73", "citation": "gauge/1.8/notes.md · revision 9"},
    ]
    views = [
        dict(id="example-" + site, width=width, releases=releases,
             controls=["stale", "blank", "failed"] if site == "current" else [])
        for site, width in (("first", 1280), ("current", 1280), ("current", 375))
    ]
    good = dict(playwright="1.2", chromium="123.4", revision="abc", executable_sha256="d" * 64, views=views)
    receiver.verify_views(good, receipt)
    bad_source = {**releases[1], "citation": releases[0]["citation"]}
    for override in ({"playwright": "1.0"}, {"chromium": "0"}, {"revision": "other"}, {"views": views[:2]}):
        with pytest.raises(ValueError):
            receiver.verify_views(good | override, receipt)
    for fields in ({"id": "example-first"}, {"controls": []}, {"releases": [releases[0], bad_source]}):
        with pytest.raises(ValueError):
            receiver.verify_views(good | {"views": views[:2] + [views[2] | fields]}, receipt)
