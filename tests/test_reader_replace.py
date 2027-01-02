"""Check what a user's own Ghidra package may look like, and what an image says after the replacement."""

import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

from commands.ghidra_reader import profile, replace, runtime, try_out
from tests import answers


def application(version="12.1.4", least="21", most=""):
    return (f"application.version={version}\napplication.build.date.short=20260921\napplication.java.min={least}\n"
            f"application.java.compiler=21\napplication.java.max={most}\n")


def files(**options):
    return {"Ghidra/application.properties": application(**options), "support/analyzeHeadless": "#!/bin/sh\n",
            "support/launch.sh": "#!/bin/sh\n", "Ghidra/Framework/a.txt": "a", "Ghidra/Features/a.txt": "a",
            "Ghidra/Processors/a.txt": "a", replace.DECOMPILER: "#!/bin/sh\nexit 0\n"}


def package(path, content, top="ghidra_12.1.4_PUBLIC/", separator="/"):
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in content.items():
            entry = zipfile.ZipInfo((top + name).replace("/", separator))
            entry.create_system = 0
            archive.writestr(entry, text)
    return path


@pytest.fixture
def image(tmp_path, monkeypatch):
    """The parts of a finished image that a replacement reads and writes."""
    opt, root = tmp_path / "opt", tmp_path / "opt/spt"
    (opt / "ghidra").mkdir(parents=True)
    (opt / "ghidra/old").touch()
    (opt / "jdk").mkdir()
    (opt / "jdk/release").write_text('JAVA_VERSION="25.0.5.1"\n')
    (opt / "extension.properties").write_text("name=GhidraMCP\nversion=12.2\n")
    root.mkdir()
    (root / "reader").mkdir()
    (root / "reader/profile.json").write_bytes(profile.DEFAULT.read_bytes())
    (root / "reader-build.sha256").write_text("a" * 64 + "\n")
    monkeypatch.setattr(profile, "ROOT", root)
    monkeypatch.setattr(profile, "DEFAULT", root / "reader/profile.json")
    monkeypatch.setattr(runtime, "REPLACED", root / "ghidra-replaced.json")
    return opt


def record():
    return json.loads(runtime.REPLACED.read_text())


@pytest.mark.parametrize(("top", "separator"), [("ghidra_12.1.4_PUBLIC/", "/"), ("", "/"), ("a/b c/", "/"), ("g/", "\\")])
def test_any_folder_name_works_and_programs_can_run(image, tmp_path, top, separator):
    replace.install(package(tmp_path / "mine.zip", files(), top, separator), opt=image)
    assert not (image / "ghidra/old").exists()
    assert (image / "ghidra/support/analyzeHeadless").stat().st_mode & 0o777 == 0o755
    assert (image / "ghidra/Ghidra/Features/a.txt").stat().st_mode & 0o777 == 0o644
    config = profile.load(profile.DEFAULT)
    assert config["ghidra"] == {"version": "12.1.4", "date": "20260921", "sha256": profile.digest(tmp_path / "mine.zip")}
    assert record()["was"] == "12.2" and record()["official_release"] is None
    assert runtime.build_id() != "a" * 64
    assert sorted(path.name for path in image.iterdir()) == ["extension.properties", "ghidra", "jdk", "spt"]


def test_a_tar_a_folder_and_a_zip_in_a_zip(image, tmp_path):
    folder = tmp_path / "unpacked"
    for name, text in files().items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)
    replace.install(folder, opt=image)
    assert record()["sha256"] is None
    with tarfile.open(tmp_path / "mine.tar.gz", "w:gz") as archive:
        archive.add(folder, "ghidra")
    replace.install(tmp_path / "mine.tar.gz", opt=image)
    inner = package(tmp_path / "ghidra_12.1.4_PUBLIC.zip", files())
    with zipfile.ZipFile(tmp_path / "outer.zip", "w") as archive:
        archive.write(inner, "tools/" + inner.name)
    replace.install(tmp_path / "outer.zip", opt=image)
    assert record()["sha256"] == profile.digest(tmp_path / "outer.zip") and record()["was"] == "12.1.4"


def test_a_mismatch_is_a_warning(image, tmp_path):
    content = files(most="21") | {replace.DECOMPILER: "#!/bin/sh\necho \"version \\`GLIBC_2.34' not found\" >&2\nexit 1\n"}
    replace.install(package(tmp_path / "mine.zip", content), opt=image)
    extension, java, server, decompiler = record()["warnings"]
    assert replace.decompiler_problem(tmp_path) == "it is not in the package"
    assert "made for Ghidra 12.2. Whether it works with 12.1.4 was tried" in extension and "Java 21 or older" in java
    assert "ca.crt" in server and "GLIBC_2.34" in decompiler


def test_the_same_release_has_no_warning(image, tmp_path):
    replace.install(package(tmp_path / "mine.zip", files(version="12.2")), opt=image)
    assert record()["warnings"] == []


@pytest.mark.parametrize("without", [False, True])
def test_plugins_stay_unless_left_out(image, tmp_path, without):
    content = files() | {"Ghidra/Extensions/Team/extension.properties": "name=Team\nversion=11.0\n",
                         "Ghidra/Extensions/Team/lib/Team.jar": "x"}
    replace.install(package(tmp_path / "mine.zip", content), without, opt=image)
    assert (image / "ghidra/Ghidra/Extensions/Team").exists() is not without
    assert [plugin["made_for"] for plugin in record()["plugins"]] == ([] if without else ["11.0"])
    assert [plugin["name"] for plugin in record()["left_out"]] == (["Team"] if without else [])
    assert any("Team was made for 11.0, not 12.1.4" in line for line in record()["warnings"]) is not without


@pytest.mark.parametrize(("content", "reason"), [
    (files(least="29"), "needs Java 29, and this image has Java 25"),
    ({"readme.txt": "x"}, "no Ghidra in the package"),
    ({"Ghidra/application.properties": application()}, "not a whole Ghidra"),
    (files() | {f"two/{name}": text for name, text in files().items()}, "more than one Ghidra"),
])
def test_what_cannot_start_stops_and_changes_nothing(image, tmp_path, content, reason):
    with pytest.raises(profile.Incompatible, match=reason):
        replace.install(package(tmp_path / "mine.zip", content), opt=image)
    assert (image / "ghidra/old").exists() and not runtime.REPLACED.exists()


def test_a_cut_file_and_a_path_outside(image, tmp_path):
    whole = package(tmp_path / "mine.zip", files() | {"../../../outside": "x"})
    replace.install(whole, opt=image)
    assert not (tmp_path / "outside").exists() and not (tmp_path.parent / "outside").exists()
    (tmp_path / "cut.zip").write_bytes(whole.read_bytes()[:300])
    with pytest.raises(profile.Incompatible, match="not a whole zip"):
        replace.install(tmp_path / "cut.zip", opt=image)


def test_only_a_replaced_image_takes_another_extension():
    config = profile.load(profile.DEFAULT)
    app = {"application.version": config["ghidra"]["version"], "application.build.date.short": config["ghidra"]["date"],
           "application.java.min": "21", "application.java.compiler": "21"}
    java = config["temurin"]["version"]
    release = {"IMPLEMENTOR_VERSION": "Temurin-" + java, "OS_NAME": "Linux", "OS_ARCH": "x86_64",
               "JAVA_VERSION": java.partition("+")[0]}
    other = {"name": "GhidraMCP", "version": "1.0"}
    with pytest.raises(profile.Incompatible, match="extension targets"):
        profile.java_compatibility(config, app, release, other)
    assert profile.java_compatibility(config, app, release, other, replaced=True) == int(java.split(".")[0])


def test_an_old_release_warns_about_the_field_search(image, tmp_path):
    replace.install(package(tmp_path / "mine.zip", files(version="12.0.4")), opt=image)
    assert any("field_accesses" in line for line in record()["warnings"])


def test_a_decompiler_that_this_machine_cannot_run_is_a_warning(image, tmp_path):
    replace.install(package(tmp_path / "mine.zip", files() | {replace.DECOMPILER: "\x7fELF"}), opt=image)
    assert any("decompiler" in line and "cannot start it" in line for line in record()["warnings"])


def test_a_closed_folder_opens_for_every_user(image, tmp_path):
    folder = tmp_path / "unpacked"
    for name, text in files().items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)
    folder.chmod(0o700)
    replace.install(folder, opt=image)
    assert (image / "ghidra").stat().st_mode & 0o777 == 0o755


def test_a_tar_that_ends_with_a_zip_is_a_tar(image, tmp_path):
    inner = package(tmp_path / "ghidra_12.1.4_PUBLIC.zip", files())
    with tarfile.open(tmp_path / "mine.tar", "w") as archive:
        archive.add(inner, inner.name)
    assert zipfile.is_zipfile(tmp_path / "mine.tar")
    replace.install(tmp_path / "mine.tar", opt=image)
    assert record()["sha256"] == profile.digest(tmp_path / "mine.tar")


@pytest.mark.parametrize(("field", "value", "reason"), [(6, 1, "has a password"), (8, 9, "a compression that Python cannot read")])
def test_a_zip_that_python_cannot_read_says_what_to_do(image, tmp_path, field, value, reason):
    path = package(tmp_path / "mine.zip", files())
    raw = bytearray(path.read_bytes())
    # The same two bytes of the first entry, in front of its data and in the list at the end.
    end = raw.index(b"PK\1\2")
    raw[field:field + 2] = raw[end + field + 2:end + field + 4] = value.to_bytes(2, "little")
    path.write_bytes(raw)
    with pytest.raises(profile.Incompatible, match=reason):
        replace.install(path, opt=image)
    assert (image / "ghidra/old").exists()


@pytest.mark.parametrize(("version", "clean"), [
    ("12.1.4", "12.1.4"), ("12.1.4-our team (3)", "12.1.4-our.team.3"), ("12.1.4+team_7", "12.1.4-team.7"), ("12.2_DEV", "12.2-DEV"),
    ("12.1.4-" + "x" * 80, "12.1.4-" + "x" * 40)])
def test_a_version_with_a_name_of_the_team(image, tmp_path, version, clean):
    replace.install(package(tmp_path / "mine.zip", files(version=version)), opt=image)
    assert profile.load(profile.DEFAULT)["ghidra"]["version"] == clean
    app = profile.properties((image / "ghidra/Ghidra/application.properties").read_bytes())
    assert profile.clean_version(app["application.version"]) == clean
    # Only a replaced image may have such a name.
    if clean != version:
        runtime.REPLACED.unlink()
        with pytest.raises(profile.Incompatible):
            profile.load(profile.DEFAULT)


def test_main_says_why_it_stopped(image, tmp_path, monkeypatch, capsys):
    path = package(tmp_path / "mine.zip", files() | {"Ghidra/application.properties": "application.version=12.1\n"})
    install = replace.install
    monkeypatch.setattr(sys, "argv", ["replace", str(path)])
    monkeypatch.setattr(replace, "install", lambda source, without: install(source, without, opt=image))
    assert replace.main() == 1
    assert "SPT: STOPPED: the package's Ghidra/application.properties has no application.java.min" in capsys.readouterr().out


def test_the_log_shows_errors_of_plugins_only(tmp_path):
    log = tmp_path / "log"
    log.write_text("INFO TeamTools is here\nERROR something else\nERROR Failed to load TeamTools (Loader)\n" * 2)
    assert try_out.complaints(log, ["TeamTools"]) == ["ERROR Failed to load TeamTools (Loader)"]
    assert try_out.complaints(log, []) == try_out.complaints(tmp_path / "none", ["TeamTools"]) == []


def test_a_server_that_hangs_keeps_the_answers_before(tmp_path, monkeypatch):
    async def ask(_, found):
        found["browse"] = None
        raise TimeoutError

    (tmp_path / "project").mkdir()
    (tmp_path / "project/sample.gpr").touch()
    monkeypatch.setattr(try_out, "ask", ask)
    with pytest.raises(try_out.Wrong, match=r"11 of 12 tools: open_program \(no answer\)") as caught:
        try_out.agents(tmp_path)
    assert "browse" not in str(caught.value)


# The host command, with a program in place of Docker that keeps its images in a file.
DOCKER = """#!%s
import json, os, sys, time
from pathlib import Path
home = Path(os.environ["LAB"]); plan = json.loads((home / "plan").read_text()); state = home / "images"
images = json.loads(state.read_text()); words = sys.argv[1:]
with (home / "calls").open("a") as log: log.write(json.dumps(words) + "\\n")
def end(code, text="", error=""):
    state.write_text(json.dumps(images)); print(text, end=""); print(error, end="", file=sys.stderr); sys.exit(code)
if words[:2] == ["image", "inspect"]:
    known = images.get(words[-1]); end(0 if known else 1, "sha256:" + str(known), "" if known else "No such image")
if words[:2] == ["image", "rm"]: end(0 if images.pop(words[-1], None) else 1)
if words[0] == "tag": images[words[2]] = images[words[1]]; end(0)
if words[0] == "rm":
    if "spt-ghidra-check-" in words[-1]: (home / "cleaning").touch(); time.sleep(plan.get("slow_rm", 0))
    end(0)
if words[0] == "ps": end(0, "left-over\\n")
if words[0] == "info": end(0)
if words[:2] == ["volume", "inspect"]: end(0, words[-1]) if "login" in plan else end(1)
if "--entrypoint=/bin/cat" in words: end(0, plan["login"]) if words[-1].endswith("server.json") else end(1)
if words[-1] == "repositories":
    # What is typed or piped for the command itself must not end up here.
    if sys.stdin.read(): end(9)
    (home / "signing").touch(); time.sleep(plan.get("slow_server", 0))
    code = plan.get("refused"); rows = [{"repository": "a"}, {"repository": "b"}]
    if code == "nothing": end(1, error="no memory")
    end(1 if code else 0, json.dumps({"error": {"code": code} if code else None, "data": {"rows": rows}}))
if words[0] == "build":
    if "stalled" in plan: (home / "trying").touch(); time.sleep(20)
    sys.stdin.buffer.read(); without = "WITHOUT_PLUGINS=yes" in words
    reason = plan.get("stop_without" if without else "stop")
    print("#5 RUN", flush=True); (home / "trying").touch(); time.sleep(plan.get("slow_build", 0))
    if reason: end(1, "#7 SPT: STOPPED: " + reason + "\\n")
    images[words[words.index("--tag") + 1]] = ("b" if without else "a") * 64; end(0)
if "test" in words: end(plan.get("test", 0), error=plan.get("test_error", ""))
image = next(images[word] for word in words if word in images); plugins = [{"name": "Team", "made_for": "11.0"}]
if words[-1] == "doctor":
    if "doctor" in plan: end(1, json.dumps({"status": "error", "error": {"message": plan["doctor"]}}))
    kept = plugins if plan.get("plugins") and image[0] == "a" else []
    end(0, json.dumps({"status": "ok", "data": {"ghidra": plan.get("ghidra", "12.1.4"), "replaced": {"was": "12.2", "sha256": "c" * 64,
        "official_release": None, "plugins": kept, "left_out": [] if kept else plugins, "warnings": []}}}))
print("1 of 1: Try", file=sys.stderr, flush=True); (home / "asked").touch(); time.sleep(plan.get("sleep", 0))
good = image[0] not in plan.get("broken", "")
end(0, json.dumps({"status": "ok" if good else "partial", "plugin_errors": [],
                   "parts": [{"part": "import", "text": "Try", "works": good, "problem": None if good else "it broke"}]}))
"""
READER = "registry.internal/security-platform/spt-ghidra-reader"


class Lab:
    def __init__(self, folder):
        self.home = folder
        (folder / "bin").mkdir()
        (folder / "bin/docker").write_text(DOCKER % sys.executable)
        (folder / "bin/docker").chmod(0o755)
        (folder / "images").write_text(json.dumps({f"{READER}:latest": "0" * 64}))
        self.package = folder / "mine.zip"
        self.package.write_bytes(b"x")

    def start(self, *options, ignored=(), **plan):
        def signals():
            # Tests that a shell runs in the background ignore Ctrl+C, and so would the command.
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            for signum in ignored:
                signal.signal(signum, signal.SIG_IGN)

        (self.home / "plan").write_text(json.dumps(plan))
        path = f"{self.home / 'bin'}{os.pathsep}{os.environ['PATH']}"
        return subprocess.Popen(
            [sys.executable, "-B", str(Path(__file__).parents[1] / "scripts/replace_ghidra.py"), "--json", *options,
             str(self.package)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=os.environ | {"LAB": str(self.home), "PATH": path},
            preexec_fn=signals)

    def run(self, *options, **plan):
        with self.start(*options, **plan) as child:
            out, self.said = child.communicate(timeout=60)
        self.images = json.loads((self.home / "images").read_text())
        assert not any("replaced" in name for name in self.images), "a temporary image is left"
        return child.returncode, answers.check(json.loads(out))


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def test_the_command_makes_an_image_and_keeps_the_old_one(lab):
    code, answer = lab.run()
    assert code == 0 and answer["status"] == "ok" and answer["data"]["image"] == f"{READER}:ghidra-12.1.4"
    assert lab.images == {f"{READER}:latest": "0" * 64, f"{READER}:ghidra-12.1.4": "a" * 64}
    assert f"replace-ghidra --use {READER}:ghidra-12.1.4" in lab.said and "replace-ghidra --back" in lab.said


def test_a_ghidra_that_is_too_old_is_not_offered(lab):
    code, _ = lab.run(ghidra="11.4.3", broken="ab", login=LOGIN, refused="CONNECTION_FAILED")
    said = " ".join(lab.said.split())
    assert code == 3 and "Take the zip of Ghidra 12.0.4 instead" in said and "docker tag" not in said
    assert "That can be the reason, and not the server" in said and "Check the name" not in said
    assert f"{READER}:ghidra-11.4.3" in lab.images


@pytest.mark.parametrize(("name", "top", "version"), [("mine.zip", "ghidra_x/", "11.4"), ("mine.zip", "", "9.2.4"), ("mine.tar.gz", "g/", "11.4")])
def test_a_ghidra_that_says_it_is_too_old_is_refused_before_anything_is_made(lab, name, top, version):
    whole = package(lab.home / "whole.zip", files(version=version), top)
    lab.package = lab.home / name
    if name.endswith("zip"):
        whole.rename(lab.package)
    else:
        with tarfile.open(lab.package, "w:gz") as archive:
            entry = tarfile.TarInfo(f"{top}Ghidra/application.properties")
            data = application(version).encode()
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    before = json.loads((lab.home / "images").read_text())
    code, answer = lab.run()
    assert code == 1 and f"Ghidra {version} is too old" in answer["error"]["message"] and "Ghidra 12.0.4" in answer["error"]["message"]
    assert lab.images == before and not [words for words in map(json.loads, (lab.home / "calls").read_text().splitlines()) if words[0] == "build"]


def test_a_second_run_never_reuses_the_name_that_keeps_the_first_image(lab):
    lab.run()
    images = lab.images | {f"{READER}:before-{'0' * 12}": "0" * 64, f"{READER}:latest": "a" * 64}
    (lab.home / "images").write_text(json.dumps(images))
    code, _ = lab.run("--without-plugins")
    assert code == 0
    assert "It is still on this machine" in lab.said and f"docker image rm {'a' * 12}" in lab.said


LOGIN = json.dumps({"id": "team", "host": "ghidra.example", "port": 13100, "username": "reader"})


def test_a_kept_login_is_tried_with_the_new_image(lab):
    code, answer = lab.run(login=LOGIN)
    assert code == 0 and answer["status"] == "ok" and answer["data"]["server"] == {
        "host": "ghidra.example", "port": 13100, "signed_in": True, "repositories": 2, "code": None, "problem": None}
    assert "Sign in to your Ghidra Server ghidra.example. The account sees 2 repositories" in " ".join(lab.said.split())
    calls = [json.loads(line) for line in (lab.home / "calls").read_text().splitlines()]
    tries = [call for call in calls if call[-1] == "repositories"]
    # Once, because a server can lock an account, with the new image, and with a login that it cannot change.
    assert len(tries) == 1 and tries[0][-2] == f"{READER}:ghidra-12.1.4"
    assert tries[0][tries[0].index("--volume") + 1].endswith(":/run/spt:ro")


@pytest.mark.parametrize(("refused", "code", "reason"), [
    ("SERVER_VERSION_UNSUPPORTED", "SERVER_VERSION_UNSUPPORTED", "it connects to servers from 9.0 on"),
    ("LOGIN_REFUSED", "LOGIN_REFUSED", "refused the username or the password"),
    ("CONNECTION_FAILED", "CONNECTION_FAILED", "cannot connect to the server"),
    ("nothing", "READER_FAILED", "no memory")])
def test_a_server_that_refuses_is_told_and_the_image_stays(lab, refused, code, reason):
    found, answer = lab.run(login=LOGIN, refused=refused)
    server = answer["data"]["server"]
    assert found == 3 and answer["status"] == "partial" and not server["signed_in"] and server["code"] == code
    assert [gap["code"] for gap in answer["gaps"]] == ["SERVER_SIGN_IN_FAILED"]
    assert reason in server["problem"] and reason in " ".join(lab.said.split())
    assert lab.images[f"{READER}:ghidra-12.1.4"] == "a" * 64 and "To make it the one" in lab.said


def test_without_a_login_or_when_asked_no_server_is_tried(lab):
    code, answer = lab.run()
    assert code == 0 and answer["data"]["server"] is None and "SPT keeps no login" in lab.said
    code, answer = lab.run("--without-server", login=LOGIN)
    assert code == 0 and answer["data"]["server"] is None and "as you asked" in lab.said
    assert not (lab.home / "signing").exists()


def test_a_login_that_cannot_be_read_is_told(lab):
    code, answer = lab.run(login="{")
    assert code == 3 and answer["data"]["server"]["code"] == "LOGIN_UNREADABLE"
    assert not (lab.home / "signing").exists()


def test_a_second_stop_during_the_sign_in_leaves_no_container(lab):
    with lab.start(login=LOGIN, slow_server=30, slow_rm=5) as child:
        for name in ("signing", "cleaning"):
            end = time.monotonic() + 30
            while not (lab.home / name).exists() and time.monotonic() < end:
                time.sleep(0.05)
            child.send_signal(signal.SIGINT)
        child.communicate(timeout=20)
    calls = [json.loads(line) for line in (lab.home / "calls").read_text().splitlines()]
    assert child.returncode == 130 and ["rm", "--force", "left-over"] in calls


def test_a_stop_during_the_sign_in_keeps_the_new_image(lab):
    with lab.start(login=LOGIN, slow_server=30) as child:
        end = time.monotonic() + 30
        while not (lab.home / "signing").exists() and time.monotonic() < end:
            time.sleep(0.05)
        child.send_signal(signal.SIGTERM)
        out, said = child.communicate(timeout=20)
    assert child.returncode == 130 and json.loads(out)["error"]["code"] == "STOPPED"
    assert f"The new image is there: {READER}:ghidra-12.1.4" in said
    assert json.loads((lab.home / "images").read_text()) == {f"{READER}:latest": "0" * 64, f"{READER}:ghidra-12.1.4": "a" * 64}


@pytest.mark.parametrize(("plan", "code", "left_out", "image"), [
    ({"broken": "a"}, 0, True, "b"),            # it works without the plugins
    ({"broken": "ab"}, 3, False, "a"),          # no better without them
    ({"broken": "a", "stop_without": "no space"}, 3, False, "a"),
])
def test_the_try_without_plugins(lab, plan, code, left_out, image):
    found, answer = lab.run(plugins=True, **plan)
    assert found == code and bool(answer["data"]["left_out"]) is left_out
    assert [gap["code"] for gap in answer["gaps"]] == (["PART_DOES_NOT_WORK"] if code else [])
    assert lab.images[f"{READER}:ghidra-12.1.4"] == image * 64
    assert ("no space" in lab.said) is ("stop_without" in plan)


@pytest.mark.parametrize(("plan", "reason"), [
    ({"stop": "there is no Ghidra in the package"}, "there is no Ghidra in the package"),
    ({"stop": "write /var/lib/docker/x: no space left on device"}, "docker builder prune"),
    ({"doctor": "Ghidra is unreadable"}, "does not start: Ghidra is unreadable"),
    ({"test": 1}, "is from before this command"),
    ({"test": 125, "test_error": "no such runtime"}, "Docker cannot run"),
    ({"test": 125, "test_error": "mkdir /x: no space left on device"}, "docker builder prune"),
])
def test_a_stop_says_why_and_makes_nothing(lab, plan, reason):
    code, answer = lab.run(**plan)
    assert code == 1 and answer["error"]["code"] == "NOT_REPLACED" and reason in answer["error"]["message"]
    assert lab.images == {f"{READER}:latest": "0" * 64}


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize("plan", [{"slow_build": 4}, {"stalled": True}])
def test_a_stop_during_the_build_ends_docker_first(lab, signum, plan):
    # More than a pipe holds, so that sending it waits for Docker.
    lab.package.write_bytes(b"x" * 3_000_000)
    with lab.start(**plan) as child:
        end = time.monotonic() + 30
        while not (lab.home / "trying").exists() and time.monotonic() < end:
            time.sleep(0.05)
        time.sleep(0.3)
        started = time.monotonic()
        child.send_signal(signum)
        out, said = child.communicate(timeout=20)
        assert time.monotonic() - started < 3
    assert child.returncode == 130 and answers.check(json.loads(out))["error"]["code"] == "STOPPED"
    assert "Traceback" not in said and "Exception" not in said
    # The build would have made its image by now.
    time.sleep(max(0, started + 5 - time.monotonic()))
    assert json.loads((lab.home / "images").read_text()) == {f"{READER}:latest": "0" * 64}


def test_nohup_goes_on_when_the_terminal_closes(lab):
    with lab.start(slow_build=1, ignored=[signal.SIGHUP]) as child:
        end = time.monotonic() + 30
        while not (lab.home / "trying").exists() and time.monotonic() < end:
            time.sleep(0.05)
        child.send_signal(signal.SIGHUP)
        child.communicate(timeout=60)
    assert child.returncode == 0


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_stop_in_the_middle_leaves_nothing(lab, signum):
    with lab.start(sleep=30) as child:
        end = time.monotonic() + 30
        while not (lab.home / "asked").exists() and time.monotonic() < end:
            time.sleep(0.05)
        child.send_signal(signum)
        out, _ = child.communicate(timeout=20)
    assert child.returncode == 130 and answers.check(json.loads(out))["error"]["code"] == "STOPPED"
    assert json.loads((lab.home / "images").read_text()) == {f"{READER}:latest": "0" * 64}
    calls = [json.loads(line) for line in (lab.home / "calls").read_text().splitlines()]
    names = [call[call.index("--name") + 1] for call in calls if "--name" in call]
    assert len(names) == 2 and ["rm", "--force", *names] in calls


def test_the_package_reaches_docker_whole(tmp_path):
    from scripts import replace_ghidra
    folder = tmp_path / "ghidra"
    (folder / "a").mkdir(parents=True)
    (folder / "a/b").write_text("content")
    told, stream = [], io.BytesIO()
    replace_ghidra.send(folder, stream, told.append)
    with tarfile.open(fileobj=io.BytesIO(stream.getvalue())) as context:
        assert context.extractfile("package/a/b").read() == b"content"
        assert context.extractfile("Dockerfile").read() == replace_ghidra.RECIPE.read_bytes()
    assert told[-1].endswith("100%")
