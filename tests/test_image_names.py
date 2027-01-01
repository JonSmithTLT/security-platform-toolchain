"""The second name of SPT's images, with the Docker of test_spt_version.py, which keeps its images in a file."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "commands"), str(ROOT / "tests")]

import replay_command  # noqa: E402
from scripts import first_run, spt_version, testing_pack  # noqa: E402
from tests import answers  # noqa: E402
import test_spt_version  # noqa: E402
from test_spt_version import BASE, NEW, OLD, made, port, world  # noqa: E402, F401

linux = pytest.mark.skipif(sys.platform != "linux" or os.getuid() == 0, reason="spt-version needs Linux and an ordinary user")
HUB = "registry.example.com/security"
YOURS = f"{HUB}/spt-"


class Machine:
    def __init__(self, folder, images):
        self.home, self.docker = folder / "home", folder / "docker.json"
        self.home.mkdir()
        (folder / "bin").mkdir()
        (folder / "bin/docker").write_text(test_spt_version.DOCKER)
        (folder / "bin/docker").chmod(0o755)
        self.env = {**os.environ, "HOME": str(self.home), "FAKE_DOCKER": str(self.docker), "PATH": f"{folder / 'bin'}:{os.environ['PATH']}"}
        self.images = images

    @property
    def images(self):
        return json.loads(self.docker.read_text())["images"]

    @images.setter
    def images(self, images):
        self.docker.write_text(json.dumps({"images": images, "stuck": [], "containers": {}}))

    def run(self, *words):
        return subprocess.run([sys.executable, "-I", "-B", ROOT / "scripts/spt", "images", *words], env=self.env, capture_output=True, text=True)


@pytest.fixture
def machine(tmp_path):
    return Machine(tmp_path, {f"{BASE}search:latest": "s1", f"{BASE}search:{OLD}": "s1", f"{BASE}search:mine": "m", "mine/tool:latest": "t"})


@linux
def test_every_image_gets_the_second_name_and_keeps_its_own(machine):
    before = machine.images
    done = machine.run("--name", HUB)
    assert done.returncode == 0, done.stderr
    assert machine.images == before | {f"{YOURS}search:latest": "s1", f"{YOURS}search:{OLD}": "s1"}
    assert HUB in done.stdout and "search" in done.stdout
    assert machine.run("--name", "none").returncode == 0
    assert machine.images == before


@linux
def test_a_program_gets_the_same_as_an_answer(machine):
    def told(*words, code=0):
        done = machine.run(*words, "--json")
        assert done.returncode == code and done.stdout.count("\n") == 1, done
        return answers.check(json.loads(done.stdout))

    before = told()
    assert before["data_schema"] == "spt.images/1" and before["data"]["names"] == [BASE.removesuffix("/spt-")]
    assert sorted(before["data"]["images"]["search"]) == sorted([OLD, "latest", "mine"]) and before["data"]["other_names"] == before["data"]["different"] == []
    assert told("--name", HUB)["data"]["names"] == [BASE.removesuffix("/spt-"), HUB]
    assert told("--name", "A B", code=1)["error"]["code"] == "NOT_POSSIBLE"


@linux
def test_another_second_name_replaces_the_first_one(machine):
    before = machine.images
    machine.run("--name", HUB)
    machine.run("--name", "other.example.com:5000/team")
    added = machine.images.keys() - before.keys()
    assert added == {"other.example.com:5000/team/spt-search:latest", f"other.example.com:5000/team/spt-search:{OLD}"}


@linux
def test_a_new_build_brings_the_second_name_along(machine):
    machine.run("--name", HUB)
    machine.images = machine.images | {f"{BASE}search:latest": "s2", f"{BASE}scanners:latest": "c1"}
    assert machine.run().returncode == 0
    assert machine.images[f"{YOURS}search:latest"] == "s2" and machine.images[f"{YOURS}scanners:latest"] == "c1"
    assert machine.images[f"{YOURS}search:{OLD}"] == "s1"


@linux
def test_images_that_were_pulled_get_the_name_that_the_guides_use(machine):
    machine.images = {f"{YOURS}search:latest": "s1", f"{YOURS}not-of-spt:latest": "n"}
    shown = machine.run().stdout
    assert f"No image here is named {BASE}NAME" in shown and f"images --name {HUB}" in shown
    machine.run("--name", HUB)
    assert machine.images == {f"{YOURS}search:latest": "s1", f"{YOURS}not-of-spt:latest": "n", f"{BASE}search:latest": "s1"}
    # Without the second name, they are still here.
    machine.run("--name", "none")
    assert machine.images[f"{BASE}search:latest"] == "s1"


@linux
def test_another_image_under_the_second_name_is_never_replaced(machine):
    machine.run("--name", HUB)
    pulled = machine.images | {f"{YOURS}search:latest": "pulled"}
    machine.images = pulled
    done = machine.run()
    assert done.returncode == 1 and machine.images == pulled
    assert f"docker tag {YOURS}search:latest {BASE}search:latest" in done.stdout


@linux
def test_an_image_whose_name_was_removed_keeps_its_last_one_and_comes_back_only_when_asked(machine):
    machine.run("--name", HUB)
    left = {name: number for name, number in machine.images.items() if name.startswith(HUB)}
    machine.images = left
    machine.run()
    assert machine.images == left
    machine.run("--name", HUB)
    assert machine.images[f"{BASE}search:latest"] == "s1"
    machine.images = left
    machine.run("--name", "none")
    assert machine.images == left


@linux
@pytest.mark.parametrize("given", [False, True])
def test_a_stop_halfway_does_not_make_an_own_image_a_strange_one(machine, given):
    """Killed just before or just after Docker gave the name."""
    machine.run("--name", HUB)
    machine.images = {name: "s2" if "/spt-search:" in name and name.startswith(BASE) else number for name, number in machine.images.items()}
    docker = Path(machine.env["PATH"].split(":")[0]) / "docker"
    whole = docker.read_text()
    begin = 'elif words[:2] == ["image", "tag"]:\n'
    kill = "    import signal; os.kill(os.getppid(), signal.SIGKILL)\n"
    first, _, rest = whole.partition(begin)
    line, _, rest = rest.partition("    save()\n")
    docker.write_text(first + begin + (line + "    save()\n" + kill if given else kill + "    sys.exit(1)\n") + rest)
    assert machine.run().returncode == -9
    docker.write_text(whole)
    assert ("s2" in [number for name, number in machine.images.items() if name.startswith(HUB)]) is given
    stopped, saved = machine.images, (machine.home / ".config/spt/image-name.json").read_text()
    machine.run("--name", "none")
    assert not any(name.startswith(HUB) and number == "s2" for name, number in machine.images.items())
    machine.images = stopped
    (machine.home / ".config/spt/image-name.json").write_text(saved)
    # The next build takes SPT's name away from the image of that run.
    machine.images = {name: "s3" if number == "s2" and name.startswith(BASE) else number for name, number in machine.images.items()}
    done = machine.run()
    assert done.returncode == 0, done.stdout
    assert {number for name, number in machine.images.items() if name.startswith(HUB)} == {"s3"}


@linux
def test_the_same_name_again_does_not_bring_back_a_retired_latest(machine):
    machine.run("--name", HUB)
    machine.images = {name: number for name, number in machine.images.items() if name != f"{BASE}search:latest"}
    machine.run("--name", HUB)
    assert f"{BASE}search:latest" not in machine.images and f"{YOURS}search:latest" not in machine.images


@linux
def test_a_file_that_cannot_be_read_stops_no_way_back(world):  # noqa: F811
    env = world.home / ".config/spt-mcp/.env"
    assert world.upgrade().returncode == 0
    env.write_text(env.read_text().replace(f"{BASE}search:latest", "mine/tool:latest"))
    state = world.state()
    for box in ("source", "search"):
        state["containers"][box]["image"] = "mine"
    world.write(containers=state["containers"])
    file = world.home / ".config/spt/image-name.json"
    file.write_text("{}")
    file.chmod(0)
    done = world.run("back")
    assert done.returncode == 0 and "not up to date" in done.stdout, done.stdout + done.stderr


@linux
def test_docker_hub_is_named_as_docker_lists_it(machine):
    machine.images = before = machine.images | {"my-group/spt-search:latest": "another"}
    done = machine.run("--name", "docker.io/my-group")
    assert done.returncode == 1 and "two different images" in done.stdout
    assert machine.images == before | {f"my-group/spt-search:{OLD}": "s1"}


@linux
def test_servers_with_the_second_name_do_not_lose_it(machine):
    machine.run("--name", HUB)
    folder = machine.home / ".config/spt-mcp"
    folder.mkdir()
    (folder / "compose.yml").write_text("")
    (folder / ".env").write_text(f"SPT_MCP_IMAGE='{YOURS}search:latest'\n")
    before = machine.images
    done = machine.run("--name", "none")
    assert done.returncode == 1 and "always-running servers" in done.stderr and machine.images == before


@linux
@pytest.mark.parametrize("name", ["Registry.Example.com/x", "a/b:latest", "a/b/", "a b", "$(id)", "", "-x", spt_version.REGISTRY, f"{spt_version.REGISTRY}/spt-x",
                                  "docker.io", "docker.io/library", "library", "a" * 201])
def test_a_name_that_no_image_can_have_changes_nothing(machine, name):
    before = machine.images
    assert machine.run(f"--name={name}").returncode == (0 if name == "" else 1)
    assert machine.images == before and not (machine.home / ".config/spt/image-name.json").exists()


@linux
def test_the_second_name_follows_a_move_and_a_removal(world):  # noqa: F811
    folder = world.home / ".config/spt"
    (folder / "image-name.json").write_text(json.dumps({"name": HUB, "given": {}}))

    def yours():
        return {name.removeprefix(YOURS): number for name, number in world.state()["images"].items() if name.startswith(YOURS)}

    assert world.run("follow").returncode == 0
    old = yours()
    assert old == {name.removeprefix(BASE): number for name, number in world.images.items() if name.startswith(BASE)}
    done = world.upgrade()
    assert done.returncode == 0 and "LOOK AT THIS" not in done.stdout, done.stdout + done.stderr
    world.is_whole(NEW)
    assert yours()["search:latest"] == f"search@{NEW}" and yours()[f"search:{OLD}"] == f"search@{OLD}" and "retired:latest" not in yours()
    assert world.run("back").returncode == 0
    world.is_whole(OLD)
    assert yours()["search:latest"] == f"search@{OLD}" and yours()["retired:latest"] == f"retired@{OLD}"
    assert world.upgrade().returncode == 0
    # A name that somebody gave by hand keeps the space, and it says so.
    world.write(images=world.state()["images"] | {"hand.example.com/spt-build:old": f"build@{OLD}"})
    gone = world.run("remove", OLD)
    assert gone.returncode == 0
    assert "because you also named it hand.example.com/spt-build:old" in gone.stdout and gone.stdout.count("still takes space") == 1
    assert [name for name, number in world.state()["images"].items() if number.endswith(f"@{OLD}")] == ["hand.example.com/spt-build:old"]


@linux
def test_a_server_with_the_second_name_moves_like_any_other(world):  # noqa: F811
    (world.home / ".config/spt/image-name.json").write_text(json.dumps({"name": HUB, "given": {}}))
    world.run("follow")
    env = world.home / ".config/spt-mcp/.env"
    env.write_text(env.read_text().replace(f"{BASE}search", f"{YOURS}search"))
    done = world.upgrade()
    assert done.returncode == 0 and "the servers use your image" not in done.stdout, done.stdout + done.stderr
    world.is_whole(NEW)


@linux
def test_another_image_under_the_second_name_stays_with_the_servers(world):  # noqa: F811
    (world.home / ".config/spt/image-name.json").write_text(json.dumps({"name": HUB, "given": {}}))
    state = world.state()
    for box in ("source", "search"):
        state["containers"][box]["image"] = "own"
    world.write(images=state["images"] | {f"{YOURS}search:latest": "own"}, containers=state["containers"])
    env = world.home / ".config/spt-mcp/.env"
    env.write_text(env.read_text().replace(f"{BASE}search", f"{YOURS}search"))
    done = world.upgrade()
    assert done.returncode == 0 and f"the servers use your image {YOURS}search:latest" in done.stdout, done.stdout + done.stderr
    assert world.state()["containers"]["search"]["image"] == "own"


@linux
def test_a_damaged_file_stops_no_move(world):  # noqa: F811
    (world.home / ".config/spt/image-name.json").write_text("{")
    done = world.upgrade()
    assert done.returncode == 0 and "is damaged" in done.stdout, done.stdout + done.stderr
    world.is_whole(NEW)


def test_printed_commands_take_the_name_only_if_it_is_one(monkeypatch):
    monkeypatch.delenv("SPT_IMAGES", raising=False)
    assert replay_command.image("qa-native") == f"{BASE}qa-native:latest"
    monkeypatch.setenv("SPT_IMAGES", HUB)
    assert replay_command.image("qa-native") == f"{YOURS}qa-native:latest"
    for bad in ("x; rm -rf ~", "$(id)", "a/b\n", "A"):
        monkeypatch.setenv("SPT_IMAGES", bad)
        assert replay_command.image("qa-native") == f"{BASE}qa-native:latest"


def test_the_workspace_shows_the_second_name_of_the_same_image(monkeypatch, tmp_path):
    monkeypatch.setattr(first_run.spt_version, "SECOND", tmp_path / "image-name.json")
    here = {f"{BASE}search:latest": "s", f"{YOURS}search:latest": "s", f"{BASE}scanners:latest": "c", f"{YOURS}scanners:latest": "another"}
    monkeypatch.setattr(first_run, "image_id", here.get)
    text = f"docker run {BASE}search:latest; docker run {BASE}scanners:latest; docker run {BASE}qa-native:latest"
    assert first_run.named(text) == text
    (tmp_path / "image-name.json").write_text(json.dumps({"name": HUB, "given": {}}))
    assert first_run.named(text) == text.replace(f"{BASE}search", f"{YOURS}search")


def test_the_copies_agree():
    assert replay_command.NAME.pattern == spt_version.SECOND_NAME.pattern and replay_command.REGISTRY == spt_version.REGISTRY
    assert set(spt_version.NAMES) == set(testing_pack.IMAGES) | {"node"} | {old for names in testing_pack.OLD_NAMES.values() for old in names}
