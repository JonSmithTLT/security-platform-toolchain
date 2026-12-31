"""What `spt browser-tests` decides before it starts a container. tests/containers/qualify_frontend_tools.py runs it for real."""

import json
import subprocess
from types import SimpleNamespace

import pytest

from scripts import browser_tests, menu


def project(folder, package, lock=None, installed=None):
    (folder / "package.json").write_text(json.dumps(package))
    for name, versions in (("package-lock.json", lock), ("node_modules/.package-lock.json", installed)):
        if versions is not None:
            (folder / name).parent.mkdir(exist_ok=True)
            (folder / name).write_text(json.dumps({"packages": {"": {}, **{f"node_modules/{one}": {"version": version} for one, version in versions.items()}}}))
    return browser_tests.install(folder, package)


def test_it_installs_only_what_is_missing_and_asks_before_it_replaces(tmp_path):
    named = {"devDependencies": {"vite": "^8"}}
    ci, plain = (["npm", word, "--ignore-scripts"] for word in ("ci", "install"))
    for number, (asked, expected) in enumerate((
            (({"scripts": {}},), None),
            ((named,), (plain, False)),
            ((named, {"vite": "8.1.0"}), (ci, False)),
            ((named, {"vite": "8.1.0"}, {"vite": "8.1.0"}), None),
            ((named, {"vite": "8.1.0"}, {"vite": "8.0.0"}), (ci, True)),
            ((named, None, {"vite": "8.0.0"}), None))):
        folder = tmp_path / str(number)
        folder.mkdir()
        assert project(folder, *asked) == expected, asked


@pytest.mark.parametrize(("address", "networks", "expected"), [
    ("http://localhost:3000", None, ["--network", "host"]),
    ("http://127.0.0.1:3000/app", None, ["--network", "host"]),
    ("https://pages.example.test", None, ["--network", "host"]),
    ("http://page:8000", {"shop_default": {"IPAddress": "172.20.0.2"}}, ["--network", "shop_default"]),
    # In Docker's first network no container knows another one by its name.
    ("http://page:8000", {"bridge": {"IPAddress": "172.17.0.2"}}, ["--network", "bridge", "--add-host", "page:172.17.0.2"]),
    # A container that has stopped has a network and no address.
    ("http://page:8000", {"bridge": {"IPAddress": ""}}, ["--network", "host"]),
])
def test_a_page_is_reached_by_the_address_of_the_person(monkeypatch, address, networks, expected):
    monkeypatch.setattr(subprocess, "run", lambda *_, **__: SimpleNamespace(returncode=networks is None, stdout=json.dumps(networks)))
    assert browser_tests.network(address) == expected


@pytest.mark.parametrize("address", ["localhost:3000", "3000", "file:///page.html", "http://"])
def test_what_is_no_address_is_refused(address):
    with pytest.raises(browser_tests.Problem, match="is no address"):
        browser_tests.network(address)


@pytest.mark.parametrize(("files", "is_one"), [
    ({"index.html": ""}, True), ({"playwright.config.ts": ""}, True), ({"package.json": '{"devDependencies": {"vite": "8"}}'}, True),
    ({"package.json": '{"dependencies": {"express": "5"}}'}, False), ({"package.json": "{"}, False), ({"main.c": ""}, False)])
def test_the_menu_offers_it_in_a_web_project_only(tmp_path, monkeypatch, files, is_one):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(menu.first_run, "docker_problem", lambda: None)
    monkeypatch.setattr(menu.first_run, "image_id", lambda _: "sha256:1")
    titles = [item[0] for item in menu.home_items() if not isinstance(item, str)]
    assert ("Run the browser tests of this folder" in titles) is is_one
    monkeypatch.setattr(menu.first_run, "image_id", lambda name: None if "frontend-browser" in name else "sha256:1")
    assert "Run the browser tests of this folder" not in [item[0] for item in menu.home_items() if not isinstance(item, str)]
