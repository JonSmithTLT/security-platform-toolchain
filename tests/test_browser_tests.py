"""What `spt browser-tests` decides before it starts a container. tests/containers/qualify_frontend_tools.py runs it for real."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import answers
import pytest

from scripts import browser_tests, menu


def project(folder, package, lock=None, installed=None, locked_for=None):
    """`lock` and `installed` are versions. The lockfile was written for what package.json asks for now, or for `locked_for`."""
    (folder / "package.json").write_text(json.dumps(package))
    for name, versions in (("package-lock.json", lock), ("node_modules/.package-lock.json", installed)):
        if versions is not None:
            (folder / name).parent.mkdir(exist_ok=True)
            if "/" in name:
                (folder / "node_modules/vite").mkdir()
            (folder / name).write_text(json.dumps({"packages": {"": locked_for or package, **{f"node_modules/{one}": {"version": version} for one, version in versions.items()}}}))
    return browser_tests.install(folder, package)


def test_it_installs_only_what_is_missing_and_asks_before_it_replaces(tmp_path):
    named, more = {"devDependencies": {"vite": "^8"}}, {"devDependencies": {"vite": "^8", "clsx": "*"}}
    ci, plain = ["npm", "ci", "--offline", "--include=dev", "--ignore-scripts"], ["npm", "install", "--include=dev", "--ignore-scripts"]
    for number, (asked, expected) in enumerate((
            (({"scripts": {}},), None),
            ((named,), (plain, [])),
            ((named, {"vite": "8.1.0"}), (ci, [])),
            ((named, {"vite": "8.1.0"}, {"vite": "8.1.0"}), None),
            ((named, {"vite": "8.1.0"}, {"vite": "8.0.0"}), (ci, [("node_modules/vite", "8.1.0", "8.0.0")])),
            # What is only missing is added, and the rest stays.
            ((named, {"vite": "8.1.0", "rolldown": "1.1.0"}, {"vite": "8.1.0"}), (plain, [("node_modules/rolldown", "1.1.0", None)])),
            # package.json asks for more than the lockfile has, or for something else. npm refuses an install from the lockfile alone then.
            ((more, {"vite": "8.1.0"}, None, named), (plain, [])),
            ((named, {"vite": "7.1.0"}, None, {"devDependencies": {"vite": "^7"}}), (plain, [])),
            ((more, {"vite": "8.1.0"}, {"vite": "8.0.0"}, named), (plain, [("node_modules/vite", "8.1.0", "8.0.0")])),
            ((named, None, {"vite": "8.0.0"}), None),
            (({"workspaces": ["a"]},), (plain, [])),
            (({"dependencies": ["x"], "devDependencies": None},), None))):
        folder = tmp_path / str(number)
        folder.mkdir()
        assert project(folder, *asked) == expected, asked


@pytest.mark.parametrize("name", ["package.json", "packages/a/package.json"])
@pytest.mark.parametrize("kind", ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"])
def test_an_install_from_the_lockfile_alone_needs_one_that_has_all(tmp_path, kind, name):
    """npm refuses it also for what a workspace asks for, and for a peer."""
    files = {"package.json": {"workspaces": ["packages/*"], "dependencies": {"b": "*"}}, "packages/a/package.json": {"name": "a", "dependencies": {"c": "*"}}}
    tree(tmp_path, {**files, "package-lock.json": {"packages": {"": files["package.json"], "packages/a": files["packages/a/package.json"]}}})
    assert browser_tests.install(tmp_path, files["package.json"])[0][1] == "ci"
    files[name] = {**files[name], kind: {**files[name].get(kind, {}), "clsx": "^2"}}
    tree(tmp_path, files)
    assert browser_tests.install(tmp_path, files["package.json"])[0][1] == "install"


def test_an_install_from_the_lockfile_alone_needs_one_that_has_each_workspace(tmp_path):
    package = {"workspaces": ["packages/*"], "dependencies": {"b": "*"}}
    tree(tmp_path, {"package.json": package, "package-lock.json": {"packages": {"": package, "packages/a": {"name": "a"}}}, "packages/a/package.json": {"name": "a"}})
    assert browser_tests.install(tmp_path, package)[0][1] == "ci"
    tree(tmp_path, {"packages/new/package.json": {"name": "new"}})
    assert browser_tests.install(tmp_path, package)[0][1] == "install"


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
    ({"package.json": '{"dependencies": {"express": "5"}}'}, False), ({"package.json": "{"}, False), ({"main.c": ""}, False),
    ({"package.json": '{"dependencies": ["x"], "devDependencies": null}'}, False)])
def test_the_menu_offers_it_in_a_web_project_only(tmp_path, monkeypatch, files, is_one):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(menu.first_run, "docker_problem", lambda: None)
    monkeypatch.setattr(menu.first_run, "image_id", lambda _: "sha256:1")
    titles = [item[0] for item in menu.home_items() if not isinstance(item, str)]
    assert ("Build and test the web app" in titles) is is_one
    monkeypatch.setattr(menu.first_run, "image_id", lambda name: None if "frontend" in name else "sha256:1")
    assert "Build and test the web app" not in [item[0] for item in menu.home_items() if not isinstance(item, str)]


def without_docker(monkeypatch, folder, *options, code=0, tree=None, tests=(2, 0), fails=None):
    """The command without Docker: the tests end with `code`, and a step with the word `fails` with 1. `tests` are those that ran and were skipped, and `tree` is what `npm ls` says."""
    ran = []

    def docker(command, **_):
        ran.append(command)
        if "ls" in command:
            return SimpleNamespace(returncode=1, stderr="npm says why", stdout=tree if isinstance(tree, str) else json.dumps({"dependencies": tree or {}}))
        if "test" in command and tests:
            counts = re.search(r'\["([^"]+)"\]\];', (folder / command[command.index("--config") + 1]).read_text())[1]
            Path(counts).with_name("tests.json").write_text(json.dumps(dict(zip(("ran", "skipped"), tests, strict=True))))
        return SimpleNamespace(returncode=0 if command[1] == "image" else 1 if fails in command else code, stdout="")

    monkeypatch.setattr(browser_tests, "subprocess", SimpleNamespace(run=docker))
    monkeypatch.setattr("sys.argv", ["spt", str(folder), *options])
    return browser_tests.main(), ran


def answered(capsys, monkeypatch, folder, code=0, **more):
    ended, ran = without_docker(monkeypatch, folder, "--json", code=code, **more)
    return ended, answers.check(json.loads(capsys.readouterr().out)), ran


OLD = {"devDependencies": {"vite": "^8"}}, {"vite": "8.1.0", "rolldown": "1.1.0"}, {"vite": "8.0.0"}


@pytest.mark.parametrize(("code", "status", "ended"), [(0, "partial", 0), (1, "error", 1), (3, "error", 2)])
def test_a_program_hears_that_other_packages_were_tested(tmp_path, capsys, monkeypatch, code, status, ended):
    """Nobody can be asked, so nothing is replaced. Then the answer must not say that all is well."""
    project(tmp_path, *OLD)
    was, _ = without_docker(monkeypatch, tmp_path, "--json", code=code)
    said = capsys.readouterr()
    answer = answers.check(json.loads(said.out))
    assert (was, answer["status"]) == (ended, status)
    [gap] = answer["gaps"]
    assert (gap["code"], gap["count"], gap["at"]) == ("OTHER_PACKAGES", 2, ["node_modules/vite", "node_modules/rolldown"])
    assert all(text in gap["message"] for text in ("package-lock.json", "vite 8.0.0", "8.1.0", "1 more"))
    assert gap["message"] in said.err


def test_the_packages_of_the_lockfile_leave_no_gap(tmp_path, capsys, monkeypatch):
    project(tmp_path, OLD[0], OLD[1], OLD[1])
    ended, answer, ran = answered(capsys, monkeypatch, tmp_path)
    assert (ended, answer["status"], answer["gaps"]) == (0, "ok", [])
    assert not [command for command in ran if "ci" in command or "install" in command]


def test_a_package_that_npm_did_not_install_is_named(tmp_path):
    _, other = project(tmp_path, OLD[0], {"vite": "8.1.0"}, {})
    message = browser_tests.other_packages("package-lock.json", other, "")["message"]
    assert "vite 8.1.0 is missing" in message and "None" not in message and "more" not in message


@pytest.mark.parametrize(("lock", "asks", "about", "says"), [
    # No lockfile, and an installed package that is older than package.json asks for.
    (None, "^9", {"version": "8.0.0", "invalid": '"^9" from the root project'}, ("package.json", "vite 8.0.0 instead of ^9", "Remove node_modules")),
    (None, "npm:vite@^9", {"version": "8.0.0", "invalid": "x"}, ("vite 8.0.0 instead of npm:vite@^9",)),
    # The lockfile and node_modules agree, and package.json asks for something newer.
    ({"vite": "8.0.0"}, "^9", {"version": "8.0.0", "invalid": "x"}, ("package.json", "vite 8.0.0 instead of ^9", "Remove node_modules and run this again", "changes package-lock.json too")),
])
def test_what_package_json_asks_for_is_compared_too(tmp_path, capsys, monkeypatch, lock, asks, about, says):
    project(tmp_path, {"devDependencies": {"vite": asks}}, lock, lock or {}, {"devDependencies": {"vite": "^8"}})
    ended, answer, _ = answered(capsys, monkeypatch, tmp_path, tree={"vite": about})
    assert (ended, answer["status"]) == (0, "partial")
    [gap] = answer["gaps"]
    assert gap["code"] == "OTHER_PACKAGES" and gap["at"] == ["node_modules/vite"]
    assert all(text in gap["message"] for text in says), gap["message"]


def one_is_missing(folder, lock):
    """Somebody wrote vite into package.json. The lockfile, if there is one, has it already, as after a `git pull`, or lacks it."""
    was, now = {"devDependencies": {"clsx": "*"}}, {"devDependencies": {"clsx": "*", "vite": "^9"}}
    project(folder, now, {"none": None, "lacks it": {"clsx": "2.1.1"}, "has it": {"clsx": "2.1.1", "vite": "9.0.0"}}[lock], {"clsx": "2.1.1"}, now if lock == "has it" else was)
    (folder / "node_modules/vite").rename(folder / "node_modules/clsx")
    return {"clsx": {"version": "2.1.1"}, "vite": {"required": "^9", "missing": True}}


@pytest.mark.parametrize(("lock", "left"), [("none", False), ("lacks it", False), ("has it", False), ("lacks it", True), ("has it", True)])
def test_what_is_only_missing_is_installed_without_a_question(tmp_path, capsys, monkeypatch, lock, left):
    """An install takes nothing away, so there is nothing to ask, and a program gets it too. Nor is a package somebody's own that is `left` from before,
    because the lockfile names it and package.json no longer does."""
    tree = one_is_missing(tmp_path, lock)
    if left:
        tree["zod"] = {"version": "4.0.0", "extraneous": True}
        for file in (tmp_path / "package-lock.json", tmp_path / "node_modules/.package-lock.json"):
            file.write_text(json.dumps({"packages": {**json.loads(file.read_text())["packages"], "node_modules/zod": {"version": "4.0.0"}}}))
    ended, ran = without_docker(monkeypatch, tmp_path, "--json", tree=tree)
    said = capsys.readouterr()
    assert ended == 0 and any(command[-4:] == ["npm", "install", "--include=dev", "--ignore-scripts"] for command in ran)
    assert "OTHER_PACKAGES" not in [gap["code"] for gap in answers.check(json.loads(said.out))["gaps"]]
    assert ("package-lock.json was written for another package.json. npm brings it up to date: vite" in said.err) is (lock == "lacks it")


def nothing_is_added(capsys, monkeypatch, folder, says, **more):
    _, answer, ran = answered(capsys, monkeypatch, folder, **more)
    [gap] = [gap for gap in answer["gaps"] if gap["code"] == "OTHER_PACKAGES"]
    assert "node_modules/vite" in gap["at"] and f"npm could also replace or remove {says}. If nobody needs that: Remove node_modules and run this again" in gap["message"]
    assert not [command for command in ran if "install" in command or "ci" in command]


@pytest.mark.parametrize("more", [
    {"mine": {"version": "1.0.0", "extraneous": True}},                         # npm install --no-save
    {"mine": {"version": "3.0.0", "invalid": '"^4" from the root project'}},
])
@pytest.mark.parametrize("lock", ["none", "lacks it", "has it"])
def test_an_install_that_takes_something_away_is_asked_first(tmp_path, capsys, monkeypatch, lock, more):
    """npm also removes what nobody asks for, and replaces what doesn't fit. A program can't be asked, so it hears what is missing."""
    nothing_is_added(capsys, monkeypatch, tmp_path, "node_modules/mine", tree={**one_is_missing(tmp_path, lock), **more})


@pytest.mark.parametrize(("place", "link"), [("/clsx", True), ("/clsx/node_modules/inner", True), ("/clsx/node_modules/inner", False), ("/@own/inner", False), ("", True)])
@pytest.mark.parametrize("lock", ["none", "lacks it", "has it"])
def test_what_somebody_put_there_by_hand_is_asked_about_although_npm_does_not_name_it(tmp_path, capsys, monkeypatch, lock, place, link):
    """A link fits if package.json takes any version, and npm is asked only for what the project itself needs. An install replaces all of it."""
    said, own, here = one_is_missing(tmp_path, lock), tmp_path / "elsewhere", tmp_path / f"node_modules{place}"
    here.rename(own) if here.exists() else tree(own, {"package.json": {"version": "1.0.0"}})
    here.parent.mkdir(parents=True, exist_ok=True)
    here.symlink_to(own) if link else own.rename(here)
    nothing_is_added(capsys, monkeypatch, tmp_path, f"node_modules{place}", tree=said)


def test_nothing_is_added_where_spt_cannot_say_what_is_installed(tmp_path, capsys, monkeypatch):
    """npm 6 wrote its lockfile without places, and another program leaves no record in node_modules. npm then takes the versions of the lockfile."""
    said, unnamed = one_is_missing(tmp_path, "has it"), "packages that SPT can't name"
    (tmp_path / "node_modules/.package-lock.json").unlink()
    (tmp_path / "package-lock.json").unlink()
    nothing_is_added(capsys, monkeypatch, tmp_path, unnamed, tree=said)
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {"clsx": {"version": "2.1.0"}}}))
    nothing_is_added(capsys, monkeypatch, tmp_path, unnamed, tree=said)


def test_what_npm_installed_itself_is_not_taken_for_somebodys_own(tmp_path):
    """Also deeper down and with an owner's name, a link to a workspace, files beside the packages, and a copy of the folder without npm's record."""
    places = {name: {"version": "1.0.0"} for name in ("node_modules/a", "node_modules/a/node_modules/b", "node_modules/@c/d")}
    tree(tmp_path, {"packages/w/package.json": {}, **{f"{place}/package.json": {} for place in places}, "node_modules/.package-lock.json": {"packages": places},
                    "node_modules/.vite/x.json": {}, "node_modules/.bin/x": {}, "node_modules/x.json": {}})
    (tmp_path / "node_modules/w").symlink_to("../packages/w")
    lock = {"packages": {**places, "node_modules/w": {"resolved": "packages/w", "link": True}}}
    assert browser_tests.in_the_way(tmp_path, lock, {}) == []
    (tmp_path / "node_modules/.package-lock.json").unlink()
    assert browser_tests.in_the_way(tmp_path, lock, {}) == []
    del lock["packages"]["node_modules/w"], lock["packages"]["node_modules/a/node_modules/b"]
    assert browser_tests.in_the_way(tmp_path, lock, {}) == ["node_modules/a/node_modules/b", "node_modules/w"]


def monorepo(folder):
    """A workspace, a folder that only this workspace asks for, and a package that only another package asks for, as npm leaves them. Gives back the lockfile."""
    places = {place: {"version": "1.0.0"} for place in ("packages/a", "lib", "node_modules/b")}
    links = {"node_modules/a": {"resolved": "packages/a", "link": True}, "node_modules/lib": {"resolved": "lib", "link": True}}
    tree(folder, {f"{place}/package.json": about for place, about in places.items()} | {"node_modules/.package-lock.json": {"packages": {**places, **links}}})
    for place, about in links.items():
        (folder / place).symlink_to(f"../{about['resolved']}")
    return {"packages": {**places, **links}}


@pytest.mark.parametrize("place", ["packages/a/node_modules/mine", "lib/node_modules/mine", "node_modules/lib", "node_modules/a", "node_modules/b"])
@pytest.mark.parametrize("link", [True, False])
def test_what_is_somebodys_own_is_found_in_each_folder_that_npm_tidies(tmp_path, place, link):
    """Also a copy in place of a link, a link that leads elsewhere, and another version of a package that npm names to nobody."""
    lock = monorepo(tmp_path)
    assert browser_tests.in_the_way(tmp_path, lock, {}) == []
    here, own = tmp_path / place, tmp_path / "elsewhere"
    here.unlink() if here.is_symlink() else shutil.rmtree(here, ignore_errors=True)
    tree(own if link else here, {"package.json": {"version": "9.9.9"}})
    if link:
        here.parent.mkdir(exist_ok=True)
        here.symlink_to(own)
    assert browser_tests.in_the_way(tmp_path, lock, {}) == [place]
    assert place in browser_tests.in_the_way(tmp_path, {}, {})   # Without a lockfile


@pytest.mark.parametrize("says", ["n\n", "y\n", None])
@pytest.mark.parametrize(("has", "lock", "own"), [
    ("packages/a/node_modules/mine", "", "packages/a/node_modules/mine"), ("packages/new/node_modules/mine", "", "packages/new/node_modules"), ("packages/a/node_modules/mine", "of npm 6", "packages/a/node_modules"),
    ("packages/a/node_modules/mine", None, None), (None, "", None), (None, None, None)])
def test_an_install_with_nothing_at_the_top_asks_for_what_is_in_a_workspace(tmp_path, capsys, monkeypatch, has, lock, own, says):
    """With a lockfile, npm empties their folders too. What it left there itself, as the lockfile has it, is nobody's own. A program is not asked, and hears why nothing was installed."""
    package, theirs = {"workspaces": ["packages/*"], "devDependencies": {"b": "1.0.0"}}, {"version": "2.0.0"}
    locks = {"": {"packages": {"": package, "packages/a": {}, "node_modules/b": {"version": "1.0.0"}, "packages/a/node_modules/b": theirs}}, "of npm 6": {"dependencies": {"b": {"version": "1.0.0"}}}}
    tree(tmp_path, {"package.json": package, "packages/a/package.json": {}, **({"package-lock.json": locks[lock]} if lock in locks else {}), **({"packages/a/node_modules/b/package.json": theirs} if lock == "" else {}),
                    **({"packages/new/package.json": {}, f"{has}/package.json": {}} if has else {})})
    asked = []
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True, readline=lambda: asked.append(" ".join(capsys.readouterr().err.split())) or says))
    monkeypatch.setattr("sys.stderr.isatty", lambda: True, raising=False)
    if says is None:
        _, answer, ran = answered(capsys, monkeypatch, tmp_path)
        assert (answer["error"] or {}).get("code") == ("OWN_PACKAGES" if own else None)
    else:
        _, ran = without_docker(monkeypatch, tmp_path)
    assert len(asked) == bool(own and says) and all(f"could also replace or remove {own}. Go on?" in text for text in asked)
    assert any({"ci", "install"} & set(command) for command in ran) is (not own or says == "y\n")


def test_a_monorepo_whose_own_package_json_names_no_package_gets_what_is_missing_too(tmp_path, capsys, monkeypatch):
    lock, package = monorepo(tmp_path), {"workspaces": ["packages/*"]}
    tree(tmp_path, {"package.json": package, "package-lock.json": {"packages": {"": package, **lock["packages"]}}})
    shutil.rmtree(tmp_path / "node_modules/b")
    (tmp_path / "node_modules/.package-lock.json").write_text(json.dumps({"packages": {name: about for name, about in lock["packages"].items() if name != "node_modules/b"}}))
    _, answer, ran = answered(capsys, monkeypatch, tmp_path)
    assert "OTHER_PACKAGES" not in [gap["code"] for gap in answer["gaps"]] and any("install" in command for command in ran)


@pytest.mark.parametrize("says", ["n\n", "y\n"])
def test_a_person_hears_what_an_install_could_take_away_before_they_answer(tmp_path, capsys, monkeypatch, says):
    said, asked = {**one_is_missing(tmp_path, "lacks it"), "mine": {"version": "1.0.0", "extraneous": True}}, []
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True, readline=lambda: asked.append(capsys.readouterr().err) or says))
    monkeypatch.setattr("sys.stderr.isatty", lambda: True, raising=False)
    _, ran = without_docker(monkeypatch, tmp_path, tree=said)
    assert len(asked) == 1 and "npm could also replace or remove node_modules/mine." in " ".join(asked[0].split())
    assert any("install" in command for command in ran) is (says == "y\n")


def test_a_package_that_the_image_lacks_does_not_stop_the_tests(tmp_path, capsys, monkeypatch):
    """npm leaves node_modules as it was, so the tests run with that, and the answer says what is missing."""
    ended, answer, ran = answered(capsys, monkeypatch, tmp_path, tree=one_is_missing(tmp_path, "none"), fails="install")
    gap = next(gap for gap in answer["gaps"] if gap["code"] == "OTHER_PACKAGES")
    assert (ended, answer["status"]) == (0, "partial") and "vite ^9 is missing" in gap["message"] and "lines above say why" in gap["message"]
    assert "test" in ran[-1]


@pytest.mark.parametrize("step", ["ci", "build"])
def test_a_step_that_fails_names_the_page_with_the_repairs_by_its_whole_path(tmp_path, capsys, monkeypatch, step):
    """The folder of the app is another one than SPT's, and an agent looks for a path there."""
    project(tmp_path, {**OLD[0], "scripts": {"build": "x"}}, {"vite": "8.1.0"}, None if step == "ci" else {"vite": "8.1.0"})
    _, answer, _ = answered(capsys, monkeypatch, tmp_path, code=1)
    page, section = re.search(r"(/\S+\.md), under \"(.+?)\"", answer["error"]["message"]).groups()
    assert answer["error"]["code"] == {"ci": "INSTALL_FAILED", "build": "BUILD_FAILED"}[step] and f"\n## {section}\n" in Path(page).read_text()


@pytest.mark.parametrize(("asks", "about"), [
    ("^8", {"version": "8.0.0"}),
    ("^8", {"version": "8.0.0", "extraneous": True}),
    ("", {"version": "8.0.0"}),
    (">=7 <9 || 9.x", {"version": "8.0.0"}),
])
def test_a_healthy_project_has_no_gap(tmp_path, capsys, monkeypatch, asks, about):
    project(tmp_path, {"devDependencies": {"vite": asks}}, None, {})
    # A peer that somebody left out on purpose, and an optional package for another system.
    tree = {"vite": about, "react": {"required": "*", "missing": True}, "fsevents": {}}
    _, answer, _ = answered(capsys, monkeypatch, tmp_path, tree=tree)
    assert (answer["status"], answer["gaps"]) == ("ok", [])


def tree(folder, files):
    """A project from the texts of its files, each given as an object."""
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(json.dumps(text))


@pytest.mark.parametrize("asks", ["npm:vite@latest", "github:some/vite#main", "file:vite.tgz", "https://pages.example.test/vite.tgz", "latest"])
def test_a_package_of_which_no_file_says_the_right_copy_is_named(tmp_path, capsys, monkeypatch, asks):
    """npm compares these with its own record of the install. That is gone after a copy of the folder, and it never says whether the copy is the newest."""
    project(tmp_path, {"devDependencies": {"vite": asks}}, None, {})
    _, answer, _ = answered(capsys, monkeypatch, tmp_path, tree={"vite": {"version": "8.0.0", "invalid": f'"{asks}" from the root project'}})
    [gap] = answer["gaps"]
    assert (answer["status"], gap["code"], gap["at"]) == ("partial", "PACKAGES_NOT_COMPARED", ["node_modules/vite"])
    assert f"vite comes from {asks}" in gap["message"] and "remove node_modules" in gap["message"]


GIT = "git+ssh://git@pages.example.test/some/a.git#"


@pytest.mark.parametrize(("lock", "now", "differs"), [
    ({"resolved": GIT + "1111"}, {"resolved": GIT + "1111"}, []),
    ({"resolved": GIT + "2222"}, {"resolved": GIT + "1111"}, [("node_modules/a", f"1.0.0 from {GIT}2222 (None)", f"1.0.0 from {GIT}1111 (None)")]),
    ({"resolved": "file:a.tgz", "integrity": "sha512-new"}, {"resolved": "file:a.tgz", "integrity": "sha512-old"}, [("node_modules/a", "1.0.0 from file:a.tgz (sha512-new)", "1.0.0 from file:a.tgz (sha512-old)")]),
    # The same package from a mirror, which names another sum.
    ({"resolved": "https://a.example.test/a", "integrity": "sha512-x"}, {"resolved": "https://b.example.test/a", "integrity": "sha1-y"}, []),
    ({"optional": True, "version": "2.0.0"}, {}, [("node_modules/a", "2.0.0", "1.0.0")]),
    # The same commit by another address, and a sum of two kinds.
    ({"resolved": GIT + "1111", "integrity": "sha512-x"}, {"resolved": "git+https://pages.example.test/some/a.git#1111", "integrity": "sha512-y"}, []),
    ({"integrity": "sha1-a sha512-x"}, {"integrity": "sha512-x"}, []),
])
def test_another_copy_of_the_same_version_is_noticed(tmp_path, lock, now, differs):
    tree(tmp_path, {"package-lock.json": {"packages": {"node_modules/a": {"version": "1.0.0", **lock}}}, "node_modules/a/package.json": {"version": "1.0.0"},
                    "node_modules/.package-lock.json": {"packages": {"node_modules/a": {"version": "1.0.0", **now}}}})
    found = browser_tests.install(tmp_path, {"dependencies": {"a": "x"}})
    assert (found[1] if found else []) == differs


@pytest.mark.parametrize(("itself", "differs"), [("v1.0.0", []), ("1.0.0+build7", []), ("9.9.9", [("node_modules/a", "1.0.0", "9.9.9")])])
def test_a_folder_that_somebody_replaced_is_noticed_although_the_record_of_npm_is_old(tmp_path, itself, differs):
    line = {"packages": {"node_modules/a": {"version": "1.0.0", "resolved": GIT + "1"}}}
    tree(tmp_path, {"package-lock.json": line, "node_modules/.package-lock.json": line, "node_modules/a/package.json": {"version": itself}})
    found = browser_tests.install(tmp_path, {"dependencies": {"a": "x/a"}})
    assert (found[1] if found else []) == differs


@pytest.mark.parametrize("text", [b'\xef\xbb\xbf{"version": "9.9.9"}', b'{"version": "1.0.0", "author": "J\xf6rg"}', b"{"])
def test_an_installed_package_that_cannot_be_read_does_not_stop_the_job(tmp_path, text):
    """npm itself takes the first two. The record of npm says what is there."""
    line = {"packages": {"node_modules/a": {"version": "1.0.0"}}}
    tree(tmp_path, {"package-lock.json": line, "node_modules/.package-lock.json": line, "node_modules/a/package.json": {}})
    (tmp_path / "node_modules/a/package.json").write_bytes(text)
    assert browser_tests.install(tmp_path, {"dependencies": {"a": "1"}}) is None


def test_what_npm_doubts_of_an_address_is_said_also_with_a_lockfile(tmp_path, capsys, monkeypatch):
    package = {"dependencies": {"a": "x/a"}}
    sure(tmp_path, package, {"": package, "node_modules/a": {"version": "1.0.0", "resolved": GIT + "1"}}, "node_modules/a")
    _, answer, _ = answered(capsys, monkeypatch, tmp_path, tree={"a": {"version": "1.0.0", "invalid": "x"}})
    [gap] = answer["gaps"]
    assert (gap["code"], gap["at"]) == ("PACKAGES_NOT_COMPARED", ["node_modules/a"]) and "x/a" in gap["message"]


def sure(tmp_path, package, lock, *installed, record=None, **files):
    """What `not_compared` names. `installed` are the places that are there."""
    tree(tmp_path, {"package.json": package, **{f"{place}/package.json": {"version": "1.0.0"} for place in installed}, **files})
    if lock is not None:
        tree(tmp_path, {"package-lock.json": {"packages": lock}, "node_modules/.package-lock.json": {"packages": lock if record is None else record}})
    return dict(browser_tests.not_compared(tmp_path, package))


def test_a_package_from_git_without_the_record_of_npm_is_named(tmp_path):
    package, lock = {"dependencies": {"a": "x/a"}}, {"": {"dependencies": {"a": "x/a"}}, "node_modules/a": {"version": "1.0.0", "resolved": GIT + "1"}}
    assert not sure(tmp_path, package, lock, "node_modules/a")
    assert f"a comes from {GIT}1" in sure(tmp_path, package, lock, "node_modules/a", record={})["node_modules/a"]


@pytest.mark.parametrize(("about", "is_named"), [
    ({}, True), ({"os": ["linux"]}, True), ({"os": ["!win32"]}, True), ({"libc": ["glibc"]}, True), ({"cpu": "any"}, True),
    ({"os": ["darwin"]}, False), ({"os": ["!linux"]}, False), ({"cpu": ["none"]}, False), ({"libc": ["musl"]}, False),
])
def test_an_optional_package_that_is_missing_is_named_only_if_it_is_for_this_system(tmp_path, about, is_named):
    optional = {"version": "1.0.0", "optional": True}
    lock = {"": {"dependencies": {"a": "1"}}, "node_modules/a": {"version": "1.0.0", "optionalDependencies": {"fast": "1"}},
            # What only a missing package needs is missing as well, and says nothing.
            "node_modules/fast": {**optional, **about, "dependencies": {"inner": "1"}}, "node_modules/inner": optional}
    assert list(sure(tmp_path, {"dependencies": {"a": "1"}}, lock, "node_modules/a")) == (["node_modules/fast"] if is_named else [])


def test_an_optional_package_that_the_lockfile_lacks_is_named(tmp_path):
    package = {"optionalDependencies": {"fast": "^2"}}
    assert "fast ^2" in sure(tmp_path, package, {"": {}, "node_modules/a": {"version": "1"}}, "node_modules/a")["node_modules/fast"]
    assert "package-lock.json has ^1" in sure(tmp_path, package, {"": {"optionalDependencies": {"fast": "^1"}}}, "node_modules/fast")["node_modules/fast"]


@pytest.mark.parametrize("named", [["packages/*"], {"packages": ["./packages/a/"]}])
def test_what_a_workspace_asks_for_beyond_the_lockfile_is_named(tmp_path, named):
    package = {"workspaces": named}
    lock = {"": package, "packages/a": {"version": "1.0.0", "dependencies": {"x": "^1"}}, "node_modules/a": {"link": True, "resolved": "packages/a"}, "node_modules/x": {"version": "1.0.0"}}

    def asks(**wanted):
        return sure(tmp_path, package, lock, "node_modules/x", **{"packages/a/package.json": {"dependencies": wanted}})
    assert not asks(x="^1")
    assert asks(x="^2") == {"node_modules/x": "x ^2 is asked for by packages/a, and package-lock.json has ^1"}
    assert list(asks(x="^1", y="*")) == ["packages/a/node_modules/y"]
    (tmp_path / "package-lock.json").unlink()
    assert "no lockfile says which version" in sure(tmp_path, package, None)["node_modules/x"]


def test_patterns_of_workspaces_that_npm_never_takes_do_not_stop_it(tmp_path):
    assert sure(tmp_path, {"workspaces": ["", "/", "!x", 3, None]}, {}) == {} == sure(tmp_path, {"workspaces": 7}, {})


@pytest.mark.parametrize(("patterns", "places", "unread"), [
    (["packages/*"], ["packages/new", "packages/old"], []),
    (["packages/*", "!packages/old"], ["packages/new"], []),
    (["!packages/old", "packages/*"], ["packages/new", "packages/old"], []),
    (["{apps,packages}/{one,new}"], ["apps/one", "packages/new"], []),
    (["**"], ["apps/one", "packages/new", "packages/old"], []),
    (["apps/*", "packages/**foo"], ["apps/one"], ["packages/**foo"]),
    (["@(apps|packages)/*", "../*"], [], ["@(apps|packages)/*", "../*"]),
])
def test_the_workspaces_are_those_of_npm(tmp_path, patterns, places, unread):
    tree(tmp_path, {f"{place}/package.json": {} for place in ("apps/one", "packages/new", "packages/old", "node_modules/x", "apps/one/node_modules/y")})
    assert browser_tests.workspaces(tmp_path, {"workspaces": patterns}) == (places, unread)


def test_a_pattern_that_spt_cannot_read_is_named(tmp_path):
    assert "packages/**foo" in sure(tmp_path, {"workspaces": ["packages/**foo"]}, {})["package.json"]


def test_an_archive_from_an_address_without_the_record_of_npm_is_named(tmp_path):
    package = {"dependencies": {"a": "https://pages.example.test/a.tgz"}}
    lock = {"": package, "node_modules/a": {"version": "1.0.0", "resolved": "https://pages.example.test/a.tgz"}}
    assert not sure(tmp_path, package, lock, "node_modules/a") and list(sure(tmp_path, package, lock, "node_modules/a", record={})) == ["node_modules/a"]


@pytest.mark.parametrize(("lock", "installed", "differs"), [
    ({"packages/a/node_modules/x": {"version": "2.0.0"}}, {"packages/a/node_modules/x": "2.0.0"}, []),
    ({"packages/a/node_modules/x": {"version": "2.0.0"}}, {"packages/a/node_modules/x": "1.0.0"}, [("packages/a/node_modules/x", "2.0.0", "1.0.0")]),
    ({"node_modules/a": {"link": True, "resolved": "packages/a"}}, {"node_modules/a": "1.0.0"}, []),
    ({"node_modules/a": {"link": True, "resolved": "packages/a"}}, {"node_modules/b": "1.0.0"}, [("node_modules/a", "packages/a", None)]),
    ({"node_modules/fsevents": {"version": "2.0.0", "optional": True}}, {"node_modules/b": "1.0.0"}, []),
    # What npm never writes must not stop the command without an answer.
    ({"node_modules/x": None, "node_modules/b": {"version": "1.0.0"}}, {"node_modules/b": "1.0.0"}, []),
])
@pytest.mark.parametrize("file", ["package-lock.json", "npm-shrinkwrap.json"])
def test_each_place_of_the_lockfile_is_compared(tmp_path, file, lock, installed, differs):
    """Without npm's own record, as after an install with another program."""
    (tmp_path / "node_modules").mkdir()
    (tmp_path / file).write_text(json.dumps({"packages": lock}))
    for place, version in {"node_modules/z": "1.0.0", **installed}.items():
        (tmp_path / place).mkdir(parents=True)
        (tmp_path / place / "package.json").write_text(json.dumps({"version": version}))
    found = browser_tests.install(tmp_path, {"workspaces": ["packages/*"]})
    assert (found[1] if found else []) == differs


@pytest.mark.parametrize("file", ["pnpm-lock.yaml", "yarn.lock", "bun.lock"])
def test_another_package_manager_is_named_and_npm_replaces_nothing(tmp_path, capsys, monkeypatch, file):
    project(tmp_path, OLD[0], None, {})
    (tmp_path / file).write_text("")
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True, readline=lambda: "y\n"))
    monkeypatch.setattr("sys.stderr.isatty", lambda: True, raising=False)
    _, ran = without_docker(monkeypatch, tmp_path, tree={"vite": {"missing": True}})
    said = " ".join(capsys.readouterr().out.split())
    assert f"Install with {re.split('[-.]', file)[0]}, and then" in said and f"can't compare {file}" in said
    assert not [command for command in ran if "install" in command]


@pytest.mark.parametrize("file", ["pnpm-lock.yaml", "yarn.lock", "bun.lock"])
def test_an_install_beside_the_lockfile_of_another_program_is_named(tmp_path, capsys, monkeypatch, file):
    """A fresh checkout. npm doesn't read that file, and a lockfile of its own would hide it from the next run."""
    (tmp_path / "package.json").write_text(json.dumps(OLD[0]))
    (tmp_path / file).write_text("")
    _, answer, ran = answered(capsys, monkeypatch, tmp_path)
    [gap] = answer["gaps"]
    assert (answer["status"], gap["code"]) == ("partial", "PACKAGES_NOT_COMPARED") and f"for the versions of {file}" in gap["message"]
    assert any(command[-5:] == ["npm", "install", "--include=dev", "--ignore-scripts", "--no-package-lock"] for command in ran)


@pytest.mark.parametrize(("lock", "tree", "says"), [
    ({"lockfileVersion": 1, "dependencies": {"vite": {"version": "8.1.0"}}}, {}, "package-lock.json"),
    (None, "npm is broken", "package.json"),
])
def test_what_cannot_be_compared_is_said(tmp_path, capsys, monkeypatch, lock, tree, says):
    project(tmp_path, OLD[0], None, {"vite": "8.0.0"})
    if lock:
        (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    was, _ = without_docker(monkeypatch, tmp_path, "--json", tree=tree)
    said = capsys.readouterr()
    answer = answers.check(json.loads(said.out))
    [gap] = answer["gaps"]
    assert (was, answer["status"], gap["code"]) == (0, "partial", "PACKAGES_NOT_COMPARED")
    assert says in gap["message"] and gap["message"] in said.err


@pytest.mark.parametrize(("tests", "status", "says"), [
    ((1, 5), "ok", None), ((0, 2), "partial", "all 2 were skipped"), ((0, 0), "partial", "no test ran")])
def test_a_run_without_a_test_is_no_pass(tmp_path, capsys, monkeypatch, tests, status, says):
    (tmp_path / "playwright.config.ts").write_text("")
    ended, answer, _ = answered(capsys, monkeypatch, tmp_path, tests=tests)
    assert (ended, answer["status"], answer["data"]["passed"]) == (0, status, status == "ok")
    assert [gap["code"] for gap in answer["gaps"]] == (["NO_TEST_RAN"] if says else [])
    assert not says or says in answer["gaps"][0]["message"]
    without_docker(monkeypatch, tmp_path, tests=tests)
    assert ("The browser tests passed" in capsys.readouterr().out) is not bool(says)


def test_tests_that_cannot_be_counted_are_neither_a_plain_pass_nor_called_none(tmp_path, capsys, monkeypatch):
    """`-- --config own.mjs` takes the place of SPT's settings, and with them of the reporter that counts."""
    (tmp_path / "playwright.config.ts").write_text("")
    _, answer, _ = answered(capsys, monkeypatch, tmp_path, tests=None)
    assert (answer["status"], answer["data"]["passed"], [gap["code"] for gap in answer["gaps"]]) == ("partial", True, ["TESTS_NOT_COUNTED"])
    without_docker(monkeypatch, tmp_path, tests=None)
    said = capsys.readouterr().out
    assert "Playwright ended well" in said and "passed" not in said


def test_a_reporter_of_the_person_keeps_the_count():
    """Playwright takes the reporters on the command line in place of those in the settings."""
    for asked, expected in ((["--reporter", "line"], ["--reporter", "line,json,/c.cjs"]), (["--reporter=dot,json", "a"], ["--reporter=dot,json,/c.cjs", "a"]),
                            (["--project", "firefox"], ["--project", "firefox"]), (["--reporter"], ["--reporter"])):
        assert browser_tests.with_count(asked, "/c.cjs") == expected


def test_each_folder_with_results_is_kept_once(tmp_path):
    def kept(*folders):
        return list(browser_tests.kept_as(tmp_path, {"config": {"projects": [{"outputDir": str(tmp_path / one)} for one in folders]}}).items())
    at = str(tmp_path)
    assert kept("test-results", "test-results") == [(f"{at}/test-results", "screenshots")], "two browsers share it"
    assert kept("out", "out/firefox") == [(f"{at}/out", "screenshots")], "one is in the other"
    assert kept("a b", "a-b", "../c") == [(f"{at}/a b", "screenshots/a-b"), (f"{at}/a-b", "screenshots/a-b-2"), (os.path.normpath(f"{at}/../c"), "screenshots/c")]
    assert [name for _, name in kept("a-b", "a-b-3", "a b")] == ["screenshots/a-b", "screenshots/a-b-3", "screenshots/a-b-3-3"]
    for damaged in ({}, {"config": {"projects": 3}}, {"config": {"projects": [{}]}}):
        assert browser_tests.kept_as(tmp_path, damaged) == {}


def test_a_file_outside_the_project_is_not_named(tmp_path):
    """The tests of the project write this report."""
    (tmp_path / "app").mkdir()
    (tmp_path / "secret").write_text("")
    (tmp_path / "app/link").symlink_to(tmp_path / "secret")
    last = {"errors": [{"message": "no"}], "attachments": [{"path": str(tmp_path / one)} for one in ("secret", "app/link", "app/gone")]}
    report = {"config": {"projects": []}, "suites": [{"file": "a", "specs": [{"line": 1, "title": "t", "tests": [{"projectName": "p", "status": "unexpected", "results": [last]}]}]}]}
    assert browser_tests.outcomes(tmp_path / "app", report, "x")["reasons"] == [{"test": "a:1 t (p)", "reason": "no", "at": None, "files": []}]


def test_a_service_of_docker_compose_is_found_by_its_name(monkeypatch):
    """Compose calls its container shop-backend-1, and only the network knows the service's name."""
    boxes = ["b0c5"]

    def docker(command, **_):
        if "ls" in command:
            assert command[-1] == "label=com.docker.compose.service=backend"
            return SimpleNamespace(returncode=0, stdout="\n".join(boxes))
        return SimpleNamespace(returncode=0, stdout='{"shop_default": {"IPAddress": "172.20.0.2"}}') if command[-1] == "b0c5" else SimpleNamespace(returncode=1, stdout="")
    monkeypatch.setattr(browser_tests, "subprocess", SimpleNamespace(run=docker))
    assert browser_tests.network("http://backend:8000") == ["--network", "shop_default"]
    boxes.append("d1e2")   # Two projects have such a service, so SPT does not guess.
    assert "shop_default" not in browser_tests.network("http://backend:8000")


@pytest.mark.parametrize(("says", "installs"), [("n\n", False), ("\n", False), ("y\n", True)])
def test_a_person_who_says_no_hears_it_beside_the_result(tmp_path, capsys, monkeypatch, says, installs):
    project(tmp_path, *OLD)
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True, readline=lambda: says))
    monkeypatch.setattr("sys.stderr.isatty", lambda: True, raising=False)
    ended, ran = without_docker(monkeypatch, tmp_path)
    said = capsys.readouterr()
    assert ended == 0 and "The browser tests passed" in said.out and "None" not in said.out
    assert any("ci" in command for command in ran) is installs
    assert ("vite 8.0.0" in said.out and "vite 8.0.0" in said.err) is not installs


def test_a_project_cannot_make_it_write_elsewhere(tmp_path, capsys, monkeypatch):
    """A folder from somebody else can have links with any name, and files that look like SPT's."""
    away = tmp_path / "precious"
    away.write_text("precious")
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "index.html").write_text("")
    (folder / ".spt-playwright.config.mjs").symlink_to(away)
    names = iter(["taken", "taken", "free", *map(str, range(20))])
    monkeypatch.setattr(browser_tests.tempfile, "_get_candidate_names", lambda: names)
    (folder / ".spt-playwright-taken.config.mjs").symlink_to(away)
    monkeypatch.setattr(browser_tests.tempfile, "tempdir", str(tmp_path))
    ended, _, ran = answered(capsys, monkeypatch, folder)
    assert ended == 0 and away.read_text() == "precious"
    used = ran[-1][ran[-1].index("--config") + 1]
    assert used.startswith(".spt-playwright-") and "taken" not in used
    assert sorted(path.name for path in folder.iterdir()) == [".spt-playwright-taken.config.mjs", ".spt-playwright.config.mjs", "index.html"]


@pytest.mark.parametrize(("code", "error"), [(1, "TESTS_FAILED"), (3, "OTHER_PLAYWRIGHT"), (125, "DOCKER_FAILED")])
def test_each_end_has_its_name(tmp_path, capsys, monkeypatch, code, error):
    (tmp_path / "playwright.config.ts").write_text("")
    ended, answer, _ = answered(capsys, monkeypatch, tmp_path, code)
    assert answer["error"]["code"] == error and ended == (1 if code == 1 else 2)


def test_a_folder_that_cannot_be_written_gets_an_answer(tmp_path, capsys, monkeypatch):
    (tmp_path / "playwright.config.ts").write_text("")

    def refused(*_, **__):
        raise PermissionError(13, "Permission denied", str(tmp_path / "x"))

    monkeypatch.setattr(browser_tests.tempfile, "NamedTemporaryFile", refused)
    ended, answer, _ = answered(capsys, monkeypatch, tmp_path)
    assert ended == 2 and answer["error"]["code"] == "NOT_POSSIBLE" and "Permission denied" in answer["error"]["message"]


def test_results_that_the_project_names_outside_of_itself_do_not_count(tmp_path):
    """Its own code writes the names of the folders, and `spt run web` copies them."""
    (tmp_path / "app/test-results").mkdir(parents=True)
    (tmp_path / "keys").mkdir()
    (tmp_path / "app/way").symlink_to(tmp_path / "keys")
    for named, there in (("test-results", True), (str(tmp_path / "app/test-results"), True), ("../keys", False), (str(tmp_path / "keys"), False), ("way", False), (f"/{'x' * 300}", False)):
        assert bool(browser_tests.written(tmp_path / "app", named, 0)) == there, named


def test_a_setting_for_one_of_the_two_earlier_images_is_not_ignored_silently(monkeypatch, capsys):
    monkeypatch.delenv("SPT_FRONTEND_IMAGE", raising=False)
    monkeypatch.setenv("SPT_FRONTEND_NODE_IMAGE", "mine/node:1")
    browser_tests.say_old_settings.__wrapped__()
    assert capsys.readouterr().err.startswith("SPT_FRONTEND_NODE_IMAGE has no effect since 2.2.1. SPT_FRONTEND_IMAGE names")
    monkeypatch.setenv("SPT_FRONTEND_IMAGE", "mine/web:1")
    browser_tests.say_old_settings.__wrapped__()
    assert not capsys.readouterr().err


@pytest.mark.parametrize(("settings", "says"), [('server: { proxy: { "/api": "http://127.0.0.1:8000" } }', True), ("plugins: []", False)])
def test_an_app_with_an_api_hears_that_its_browser_tests_do_not_reach_it(tmp_path, capsys, monkeypatch, settings, says):
    project(tmp_path, {})
    (tmp_path / "index.html").write_text("")
    (tmp_path / "vite.config.js").write_text(f"export default {{ {settings} }};")
    without_docker(monkeypatch, tmp_path)
    said = capsys.readouterr()
    assert ("so they reach no API" in said.out + said.err) == says


@pytest.mark.parametrize(("more", "ours"), [(["--reporter=line", "e2e/json.spec.js"], True), (["--reporter", "dot"], True), (["--reporter=json"], False), (["e2e/json.spec.js"], False)])
def test_the_report_goes_to_a_file_unless_the_person_asked_for_it(tmp_path, monkeypatch, more, ours):
    project(tmp_path, {})
    _, ran = without_docker(monkeypatch, tmp_path, "--", *more)
    line = next(one for one in ran if "test" in one and "playwright" in one)
    assert any(word.startswith("PLAYWRIGHT_JSON_OUTPUT_FILE=") for word in line) == ours


def test_a_damaged_report_does_not_hide_the_result(tmp_path):
    def suite(*specs, **more):
        return {"config": {"projects": []}, "suites": [{"file": "a", "specs": list(specs), **more}]}
    last = {"errors": [{"message": "no"}], "attachments": [{"path": str(tmp_path / ("x" * 300))}]}
    deep = {"suites": []}
    for _ in range(3000):
        deep = {"suites": [deep]}
    found = browser_tests.outcomes(tmp_path, suite({"line": 1, "title": "t", "tests": [{"projectName": "p", "status": "unexpected", "results": [last]}]}), "x")
    assert found["failed"] == ["a:1 t (p)"] and found["reasons"][0]["files"] == []
    usual = sys.getrecursionlimit()
    sys.setrecursionlimit(1000)   # What other tests import can have raised it.
    try:
        with pytest.raises(browser_tests.DAMAGED):
            browser_tests.outcomes(tmp_path, suite(**deep), "x")
    finally:
        sys.setrecursionlimit(usual)


def test_what_the_tests_leave_in_place_of_a_report_stops_nothing(tmp_path):
    (tmp_path / "other").write_text('{"config": {}}')
    (tmp_path / "link").symlink_to(tmp_path / "other")
    (tmp_path / "zero").symlink_to("/dev/zero")
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "half").write_text('{"config": {')
    (tmp_path / "list").write_text("[]")
    for name in ("link", "zero", "pipe", "half", "list", "gone"):
        assert browser_tests.left(tmp_path / name) == {}, name
    assert browser_tests.left(tmp_path / "other") == {"config": {}}
