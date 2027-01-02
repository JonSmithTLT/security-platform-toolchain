"""Moves between two invented versions of SPT, with real folders, repositories and packs, and a Docker that keeps its images in a file."""

import contextlib
import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import allow_agents, spt_version, testing_pack  # noqa: E402

pytestmark = [pytest.mark.skipif(sys.platform != "linux", reason="SPT runs on Linux"),
              pytest.mark.skipif(os.getuid() == 0, reason="spt-version refuses root")]
BASE = "registry.internal/security-platform/spt-"
OLD, NEW = "1.0.0", "2.0.0-rc.1"
# Two images of the old version that are one in the new one. Only the first is on the machine.
ONE = {"web": ("web-build", "web-browser")}

DOCKER = """#!/usr/bin/env -S python3 -I -S
import fcntl, gzip, hashlib, json, os, sys
path = os.environ["FAKE_DOCKER"]
lock = open(path + ".lock", "a")
fcntl.flock(lock, fcntl.LOCK_EX)
state = json.load(open(path))
words, images = sys.argv[1:], state["images"]
def save():
    open(path + ".new", "w").write(json.dumps(state))
    os.replace(path + ".new", path)
if words[0] == "info":
    print(os.environ.get("DOCKER_FOLDER", "/no/such/folder"))
elif words[:2] == ["image", "ls"]:
    for name, number in images.items():
        print(*name.rsplit(":", 1), number, sep="\\t")
elif words[:2] == ["image", "inspect"]:
    number = images.get(words[-1])
    if not number:
        sys.exit("Error: No such image")
    print("sha256:" + number if "Layers" in words[3] else number)
elif words[:2] == ["image", "tag"]:
    images[words[3]] = images[words[2]] if words[2] in images else next(number for number in images.values() if number == words[2])
    save()
elif words[:2] == ["image", "rm"]:
    assert not any(word.startswith("-") for word in words[2:])
    for name in words[2:]:
        if images[name] in state["stuck"]:
            sys.exit("Error: image is being used")
        del images[name]
    save()
elif words[:2] == ["image", "load"]:
    # Two archives together are two gzip members.
    for line in gzip.decompress(sys.stdin.buffer.read()).decode().splitlines():
        images.update(json.loads(line))
    save()
elif words[:2] == ["container", "ls"]:
    print(*[name for name, box in state["containers"].items() if box["running"] or "--all" in words], sep="\\n")
elif words[:2] == ["container", "inspect"]:
    box = state["containers"][words[-1]]
    if "Health" in words[3]:
        print(box["image"], "/" + words[-1], box["health"])
    elif "working_dir" in words[3]:
        print(state.get("servers_in", ""))
    else:
        print(box["image"], "/" + words[-1], box["project"], sep="\\t")
elif words[0] == "compose":
    ours = [name for name, box in state["containers"].items() if box["project"]]
    if words[-1] == "stop":
        for name in ours:
            state["containers"][name]["running"] = False
        save()
    elif words[-3:] == ["ps", "--all", "--quiet"]:
        print(*ours, sep="\\n")
    else:
        sys.exit(f"unexpected: {words}")
else:
    sys.exit(f"unexpected: {words}")
"""

# What the setup of the servers does, as far as a move can see it.
SETUP = """import argparse, json, os, pathlib, sqlite3, sys
parser = argparse.ArgumentParser()
for name in ("--projects", "--exports", "--documents", "--source-port", "--search-port", "--ghidra-port", "--ghidra-image", "--image"):
    parser.add_argument(name)
parser.add_argument("--ghidra", action="store_true")
parser.add_argument("--no-clients", action="store_true")
args = parser.parse_args()
home, version = pathlib.Path.home(), pathlib.Path("VERSION").read_text()
broken = os.environ.get("BROKEN", "").split(",")
if f"setup {version}" in broken:
    sys.exit("the setup of this version is broken")
path = pathlib.Path(os.environ["FAKE_DOCKER"])
state = json.loads(path.read_text())
base = "registry.internal/security-platform/spt-"
own = {"search": args.image, "ghidra-reader": args.ghidra_image}
if f"slow {version}" in broken:
    import time
    (home / "started").touch()
    time.sleep(3)
for name, image in (("source", "search"), ("search", "search"), ("ghidra", "ghidra-reader"))[:3 if args.ghidra else 2]:
    state["containers"][name] = {"image": "another" if f"image {version}" in broken else state["images"][own[image] or f"{base}{image}:latest"], "project": "spt-mcp-1", "running": True,
                                 "health": "unhealthy" if f"health {version}" in broken else "healthy"}
path.write_text(json.dumps(state))
folder = home / ".config/spt-mcp"
settings = (folder / ".env").read_text()
assert f"SPT_PROJECTS='{args.projects}'" in settings and f"SPT_SOURCE_PORT='{args.source_port}'" in settings
index = folder / "index/index.sqlite"
wanted = int(pathlib.Path("commands/search_index.py").read_text().split("=")[1])
with sqlite3.connect(index) as db:
    here = db.execute("PRAGMA user_version").fetchone()[0]
    assert here <= wanted, "this version cannot read a newer index"
    db.execute(f"PRAGMA user_version = {wanted}")
if args.no_clients:
    sys.exit(0)
(home / "skills").write_text(version)
print("skills and agents: up to date")
if os.environ.get("WRAPPER"):
    print("Claude Code: also here, and not set up: /tools/wrapper. If you start one of these, run this again with --claude /tools/wrapper")
for kind, reason in (("partly", "There is no image."), ("login", "It runs, but gives no right answer.")):
    if f"{kind} {version}" in broken:
        (folder / "not-started.json").write_text(json.dumps({"spt-search": reason}))
        sys.exit(3)
sys.exit(3 if f"client {version}" in broken else 0)
"""
FIRST_RUN = """import os, pathlib
if os.environ.get("CLOSED") and pathlib.Path.home().is_relative_to(os.environ["CLOSED"]):
    raise SystemExit("permission denied")
JOBS = {"one": ("", ["build", "search", "ghidra-reader"], [])}
def example(name):
    (pathlib.Path.home() / "spt-try").mkdir(exist_ok=True)
    version = pathlib.Path("VERSION").read_text()
    pathlib.Path(os.environ["FAKE_DOCKER"] + ".examples").open("a").write(f"{version} {name}\\n")
    return f"example {version} {name}" not in os.environ.get("BROKEN", "").split(",")
"""
# The real program for the note that agents read, in the home folder of the test. The old version has no such note.
ALLOW = f"""import os, pathlib, runpy, sys
assert "--note" == sys.argv[1]
pathlib.Path(os.environ["FAKE_DOCKER"] + ".note").open("a").write(sys.argv[2] + " ")
if "note" in os.environ.get("BROKEN", "").split(","):
    sys.exit("the note could not be changed")
if "slow note" in os.environ.get("BROKEN", "").split(","):
    import time
    time.sleep(30)
sys.path.insert(0, {str(ROOT / "scripts")!r})
import run_guard
run_guard.home = pathlib.Path.home
runpy.run_path({str(ROOT / "scripts/allow_agents.py")!r}, run_name="__main__")
"""


def git(folder, *words):
    return subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@localhost", "-C", str(folder), *map(str, words)], check=True,
                          capture_output=True, text=True).stdout.strip()


def make_pack(folder, version, index, names):
    """A pack as the packer writes it, with small invented contents."""
    code, pack = folder / f"code-{version}", folder / f"pack-{version}"
    for name, text in {"VERSION": version, "commands/search_index.py": f"VERSION = {index}", "mcp-servers/setup.py": SETUP,
                       "scripts/first_run.py": FIRST_RUN, **({"scripts/allow_agents.py": ALLOW} if version == NEW else {})}.items():
        (code / name).parent.mkdir(parents=True, exist_ok=True)
        (code / name).write_text(text)
    git(folder, "init", "-q", "-b", "spt-testing-pack", code)
    git(code, "add", ".")
    git(code, "commit", "-qm", version)
    for name in ("tools", "rebuild"):
        (folder / f"{name}-{version}/{name}").mkdir(parents=True)
        (folder / f"{name}-{version}/{name}/VERSION").write_text(version)
    git(code, "bundle", "create", "-q", folder / f"tools-{version}/tools/spt.bundle", "spt-testing-pack")
    (pack / "images").mkdir(parents=True)
    (pack / "spt-pack.sh").write_bytes((ROOT / testing_pack.RECEIVER).read_bytes())
    (pack / "spt-version").write_bytes((ROOT / testing_pack.VERSIONS).read_bytes())
    (pack / "CONTENTS.md").write_text(f"SPT commit `{git(code, 'rev-parse', 'HEAD')}`, packed now.\n")
    for name in ("tools", "rebuild"):
        testing_pack.save_folder(folder / f"{name}-{version}/{name}", pack / f"other/{name}.tar.gz", 1 << 30)
    rows = []
    for name in names:
        number = f"{name}@{version}"
        with gzip.open(pack / f"images/{name}.tar.gz", "wt") as stream:
            stream.write(json.dumps({f"{BASE}{name}:{version}": number}) + "\n")
        rows.append(f"{name}\t{BASE}{name}:{version}\t{hashlib.sha256(f'sha256:{number}{chr(10)}'.encode()).hexdigest()}\t\t{' '.join(ONE.get(name, ()))}\n")
    (pack / "images.tsv").write_text("".join(rows))
    testing_pack.checksums(pack)
    return pack


SERVED = [None]


class Server(http.server.BaseHTTPRequestHandler):
    """The servers of the machine that was made last. They know what the version in use knows."""

    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        answer = {}
        if asked["method"] == "tools/call" and (SERVED[0].home / "spt/VERSION").read_text() not in SERVED[0].wrong:
            known = {"gather_the_apples": "main.c", "pick_one_pear": "pick_one_pear in orchard"}
            answer = {"found": known.get(asked["params"]["arguments"]["query"])}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(answer).encode())

    def log_message(self, *_):
        pass


@pytest.fixture(scope="module")
def port():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server) as server:
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        yield server.server_port
        server.shutdown()


@pytest.fixture(scope="module")
def made(tmp_path_factory, port):
    """Two packs, and a home folder in which the older one is set up with every kind of thing that a move must keep."""
    folder = tmp_path_factory.mktemp("made")
    # The retired one is only in the old version.
    old = make_pack(folder, OLD, 1, ["build", "search", "ghidra-reader", "retired", "rockylinux", *ONE["web"]])
    new = make_pack(folder, NEW, 2, ["build", "search", "ghidra-reader", "compilers", "scanners", "web"])
    home = folder / "home"
    (home / "spt-pack").mkdir(parents=True)
    git(folder, "clone", "-q", "-b", "spt-testing-pack", folder / f"tools-{OLD}/tools/spt.bundle", home / "spt")
    (home / "spt/my-notes.txt").write_text("mine")
    for name in ("tools", "rebuild"):
        shutil.copytree(folder / f"{name}-{OLD}/{name}", home / "spt-pack" / name)
    (home / "spt-pack/vulnerability-data").mkdir()
    project = folder / "projects/invented"
    project.mkdir(parents=True)
    (project / "main.c").write_text("int gather_the_apples(void) { return 7; }\n")
    (project / "other.c").write_text("int main(void) { return 0; }\n")
    git(project, "init", "-q")
    git(project, "add", ".")
    git(project, "commit", "-qm", "one")
    (home / ".config/spt").mkdir(parents=True)
    (home / ".config/spt/setup.json").write_text(json.dumps({"pack": str(old)}))
    servers = home / ".config/spt-mcp"
    (servers / "index").mkdir(parents=True)
    (servers / "compose.yml").write_text("")
    (servers / "headers.json").write_text("{}")
    (servers / ".env").write_text(
        f"COMPOSE_PROFILES='ghidra'\nSPT_MCP_IMAGE='{BASE}search:latest'\nSPT_GHIDRA_IMAGE='{BASE}ghidra-reader:latest'\n"
        f"SPT_PROJECTS='{folder / 'projects'}'\nSPT_EXPORTS=''\nSPT_SOURCE_PORT='{port}'\nSPT_SEARCH_PORT='{port}'\nSPT_GHIDRA_PORT='1'\n")
    with contextlib.closing(sqlite3.connect(servers / "index/index.sqlite")) as db:
        db.executescript("PRAGMA user_version = 1; CREATE TABLE program (id, name); CREATE TABLE record (program, name);"
                         "INSERT INTO program VALUES (1, 'orchard'); INSERT INTO record VALUES (1, 'pick_one_pear')")
    (home / "skills").write_text(OLD)
    (home / ".claude.json").write_text('{"mcpServers": {"spt-source": {}}}')
    return folder, old, new


class World:
    """One machine. `run` calls the program, and can cut it off at the given place, counted from 0."""

    def __init__(self, folder, made, like=None):
        self.made, self.old, self.new = made
        self.home, self.docker = folder / "home", folder / "docker.json"
        shutil.copytree(like.home if like else self.made / "home", self.home, symlinks=True)
        (folder / "bin").mkdir()
        (folder / "bin/docker").write_text(DOCKER)
        (folder / "bin/docker").chmod(0o755)
        self.images = {f"{BASE}{name}:{tag}": f"{name}@{OLD}" for name in ("build", "search", "ghidra-reader", "retired", "rockylinux", "web-build")
                       for tag in (OLD, "latest")} | {"mine/tool:latest": "mine"}
        server = {"project": "spt-mcp-1", "running": True, "health": "healthy"}
        self.write(images=self.images, stuck=[], containers={
            "source": {"image": f"search@{OLD}", **server}, "search": {"image": f"search@{OLD}", **server},
            "ghidra": {"image": f"ghidra-reader@{OLD}", **server}})
        if like:
            self.write(**like.state())
        self.wrong = set()
        SERVED[0] = self
        self.env = {**os.environ, "HOME": str(self.home), "FAKE_DOCKER": str(self.docker), "PATH": f"{folder / 'bin'}:{os.environ['PATH']}",
                    "PYTHONDONTWRITEBYTECODE": "1"}

    def write(self, **changes):
        state = json.loads(self.docker.read_text()) if self.docker.exists() else {}
        self.docker.write_text(json.dumps(state | changes))

    def state(self):
        return json.loads(self.docker.read_text())

    def run(self, *words, cut=None, how="os._exit(9)", before="", **env):
        """The program as this repository has it. With `cut`, it ends at that place as if the machine had lost its power."""
        code = (f"import os, signal, sys, time\nsys.path.insert(0, {str(ROOT)!r})\nfrom scripts import spt_version\nplaces = []\n"
                f"def reached(place):\n    places.append(place)\n    if {cut!r} in (len(places) - 1, place) and places.count(place) == 1:\n"
                f"        print('CUT', place, flush=True)\n        {how}\n"
                f"spt_version.reached = reached\nspt_version.account_home = lambda: spt_version.Path(os.environ.get('ACCOUNT', '/none'))\n{before}"
                f"code = spt_version.main(sys.argv[1:])\nprint('PLACES', len(places))\nsys.exit(code)")
        return subprocess.run([sys.executable, "-B", "-c", code, *map(str, words)], env=self.env | env, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=120)

    def upgrade(self, **options):
        return self.run("upgrade", "--pack", self.new, "--yes", **options)

    def is_whole(self, version):
        """Everything that a person uses belongs to this version, and what is theirs is still there."""
        other = NEW if version == OLD else OLD
        for path in ("spt/VERSION", "spt-pack/tools/VERSION", "spt-pack/rebuild/VERSION", "skills"):
            assert (self.home / path).read_text() == version, path
        kept = self.home / ".local/share/spt-version" / other
        assert (self.home / "spt/my-notes.txt").exists() == (version == OLD)
        assert version == OLD or (kept / "spt/my-notes.txt").read_text() == "mine"
        assert (self.home / "spt-pack/vulnerability-data").is_dir()
        state = self.state()
        latest = {name.removeprefix(BASE).split(":")[0]: number for name, number in state["images"].items()
                  if name.startswith(BASE) and name.endswith(":latest")}
        names = {OLD: ("build", "search", "ghidra-reader", "retired", "rockylinux", "web-build"), NEW: ("build", "search", "ghidra-reader", "compilers", "web")}
        # In the new version, both earlier names lead to the one image.
        assert latest == {name: f"{name}@{version}" for name in names[version]} | ({old: f"web@{NEW}" for old in ONE["web"]} if version == NEW else {})
        assert {name: number for name, number in self.images.items() if not name.endswith("latest")}.items() <= state["images"].items()
        assert state["images"]["mine/tool:latest"] == "mine"
        assert {box["image"] for box in state["containers"].values()} == {f"search@{version}", f"ghidra-reader@{version}"}
        assert all(box["running"] for box in state["containers"].values())
        assert json.loads((self.home / ".config/spt/setup.json").read_text()) == {"pack": str(self.old if version == OLD else self.new)}
        with contextlib.closing(sqlite3.connect(self.home / ".config/spt-mcp/index/index.sqlite")) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == {OLD: 1, NEW: 2}[version]
            assert db.execute("SELECT name FROM record").fetchall() == [("pick_one_pear",)]
        assert not (self.home / ".local/share/spt-version/pending.json").exists()


@pytest.fixture
def world(tmp_path, made):
    return World(tmp_path, made)


def test_up_and_back_and_up_again(world):
    done = world.upgrade()
    assert done.returncode == 0, done.stdout + done.stderr
    world.is_whole(NEW)
    assert "3 servers are healthy. Right answers to real questions: 2 of 2" in done.stdout
    assert f"Gone      {NEW} has no retired" in done.stdout and "Changes   you changed files" in done.stdout
    assert f"{BASE}scanners:{NEW}" not in world.state()["images"], "a job that was not chosen before was loaded"
    assert Path(f"{world.docker}.examples").read_text() == "".join(f"{NEW} {name}\n" for name in ("build", "ghidra-reader"))
    # Work goes on in the new version, and it stays there.
    (world.home / "spt/later.txt").write_text("later")
    # From here on, the program that was put outside the versions does it.
    command = world.home / ".local/bin/spt-version"
    assert command.read_bytes() == (ROOT / testing_pack.VERSIONS).read_bytes() and os.access(command, os.X_OK)
    back = subprocess.run([sys.executable, "-I", command, "back"], env=world.env, capture_output=True, text=True)
    assert back.returncode == 0, back.stdout + back.stderr
    world.is_whole(OLD)
    assert "began in 2.0" in back.stdout and "real questions: 2" in back.stdout
    again = world.upgrade()
    assert again.returncode == 0 and "Loading" not in again.stdout, again.stdout + again.stderr
    world.is_whole(NEW)
    assert (world.home / "spt/later.txt").read_text() == "later"


@pytest.mark.parametrize("way", ["finish", "back"])
@pytest.mark.parametrize("words", ["upgrade", "back"])
def test_a_power_cut_at_any_place_can_be_finished_or_undone(tmp_path, made, words, way):
    """At every place where something changes, in both directions, and also when the way out is cut off itself."""
    (tmp_path / "first").mkdir()
    first = World(tmp_path / "first", made)
    if words == "back":
        assert first.upgrade().returncode == 0
    command = ("back",) if words == "back" else ("upgrade", "--pack", first.new, "--yes")
    cuts = 0
    while True:
        folder = tmp_path / str(cuts)
        folder.mkdir()
        world = World(folder, made, like=first)
        pending = world.home / ".local/share/spt-version/pending.json"
        cut = world.run(*command, cut=cuts)
        if cut.returncode == 0:
            break
        assert cut.returncode == 9, cut.stdout + cut.stderr
        if pending.exists():
            assert world.run().returncode == 1 and "did not finish" in world.upgrade().stderr
            if cuts % 2:
                assert world.run(way, cut=cuts // 2).returncode in (0, 9)
        if pending.exists():
            done = world.run(way)
            assert done.returncode == 0, f"{cut.stdout}\n{done.stdout}{done.stderr}"
            world.is_whole(NEW if way == "finish" else OLD)
        else:
            # Before the first change or after the last one, or the way out was cut off after it had ended.
            saved = world.home / ".local/share/spt-version/state.json"
            world.is_whole(json.loads(saved.read_text())["active"] if saved.exists() else OLD)
        shutil.rmtree(folder)
        cuts += 1
    assert cuts >= 15


@pytest.mark.parametrize("how", ["raise KeyboardInterrupt", "raise spt_version.Problem('no space left')", "os.kill(os.getpid(), signal.SIGTERM)"])
@pytest.mark.parametrize("place", ["written down", "index copied", "spt aside", "spt in use", "tag of search", "servers started", "checked", "saved"])
def test_a_stop_during_the_move_leads_back_by_itself(world, place, how):
    done = world.upgrade(cut=place, how=how)
    if place == "written down":
        # Nothing had changed yet.
        assert done.returncode in (1, 130) and world.run("back").returncode == 0
    else:
        assert done.returncode == 1 and f"{OLD} is in use again, and it passed its check" in done.stderr, done.stdout + done.stderr
    world.is_whole(OLD)


@pytest.mark.parametrize("broken, reason", [(f"setup {NEW}", "the setup of this version is broken"),
                                            (f"partly {NEW}", "spt-search: There is no image."), (f"health {NEW}", "is not healthy"),
                                            (f"image {NEW}", "does not run the image of 2.0.0-rc.1"),
                                            (f"example {NEW} build", "An example failed")])
def test_a_version_that_does_not_work_is_left_by_itself(world, broken, reason):
    done = world.upgrade(BROKEN=broken)
    assert done.returncode == 1 and reason in done.stdout and f"{OLD} is in use again" in done.stderr, done.stdout + done.stderr
    world.is_whole(OLD)
    # A repaired one gets another chance.
    assert world.upgrade().returncode == 0
    world.is_whole(NEW)


def test_a_server_that_answers_wrong_is_left_by_itself(world):
    world.wrong = {NEW}
    done = world.upgrade()
    assert done.returncode == 1 and "search_source did not find gather_the_apples in main.c" in done.stdout, done.stdout
    world.is_whole(OLD)


def test_a_client_that_is_not_set_up_is_no_reason_to_go_back(world):
    # What an earlier setup said about a server is not about this one.
    (world.home / ".config/spt-mcp/not-started.json").write_text('{"spt-search": "There is no image."}')
    assert world.upgrade(BROKEN=f"client {NEW}").returncode == 0
    world.is_whole(NEW)


def test_a_ghidra_server_that_refuses_the_login_is_no_reason_to_go_back(world):
    assert world.upgrade(BROKEN=f"login {NEW}").returncode == 0
    world.is_whole(NEW)


def test_clients_that_were_left_out_stay_out(world):
    (world.home / ".claude.json").write_text("{}")
    assert world.upgrade().returncode == 0
    assert (world.home / "skills").read_text() == OLD


def test_a_wrong_answer_after_the_way_back_is_not_called_passed(world):
    done = world.upgrade(cut="servers started", how="spt_version.is_right = lambda question: False")
    assert done.returncode == 1 and "but look at the wrong answer above" in done.stderr and "passed its check" not in done.stderr


def test_when_nothing_works_both_versions_are_still_there(world):
    done = world.upgrade(BROKEN=f"setup {NEW},setup {OLD}")
    assert done.returncode == 1 and "Nothing is lost" in done.stderr
    assert world.run("back").returncode == 0
    world.is_whole(OLD)


def test_a_second_ctrl_c_does_not_stop_the_way_back(world):
    done = world.upgrade(cut="spt aside", how="original = spt_version.place; "
                         "spt_version.place = lambda *words: (os.kill(os.getpid(), signal.SIGINT), original(*words)); raise KeyboardInterrupt")
    assert done.returncode == 1 and f"{OLD} is in use again" in done.stderr, done.stdout + done.stderr
    world.is_whole(OLD)


def nothing_changed(world, done, message):
    assert done.returncode == 1 and message in done.stderr, done.stdout + done.stderr
    world.is_whole(OLD)


def test_a_running_job_stops_a_move_before_it_starts(world):
    state = world.state()["containers"]
    world.write(containers=state | {"my-fuzzing": {"image": f"build@{OLD}", "project": "", "running": True, "health": "healthy"}})
    before = world.state()
    done = world.upgrade()
    assert done.returncode == 1 and "These jobs still run: my-fuzzing" in done.stderr and world.state() == before
    # One that has ended, or that has nothing to do with SPT, is no reason.
    world.write(containers=state | {"web": {"image": "mine", "project": "", "running": True, "health": "healthy"},
                                    "ended": {"image": f"build@{OLD}", "project": "", "running": False, "health": "healthy"}})
    assert world.upgrade().returncode == 0


def test_too_little_space_stops_a_move_before_it_starts(world):
    before = world.state()
    code = (f"import sys; sys.path.insert(0, {str(ROOT)!r}); from scripts import spt_version; spt_version.SPARE = 1 << 60; "
            "sys.exit(spt_version.main(sys.argv[1:]))")
    done = subprocess.run([sys.executable, "-B", "-c", code, "upgrade", "--pack", world.new, "--yes"], env=world.env, capture_output=True, text=True)
    nothing_changed(world, done, "There is too little space for your home folder")
    assert world.state() == before


def test_a_damaged_pack_stops_a_move_before_it_starts(world, tmp_path):
    pack = shutil.copytree(world.new, tmp_path / "damaged")
    (pack / "images/build.tar.gz").write_bytes(b"x")
    done = subprocess.run(["bash", pack / "spt-pack.sh", "upgrade", "--yes"], env=world.env, capture_output=True, text=True)
    assert done.returncode == 1 and "DAMAGED  images/build.tar.gz" in done.stdout
    world.is_whole(OLD)
    (pack / "images/build.tar.gz").unlink()
    done = subprocess.run(["bash", pack / "spt-pack.sh", "upgrade", "--yes"], env=world.env, capture_output=True, text=True)
    nothing_changed(world, done, "the pack lacks its files: images/build")


def test_an_image_that_docker_does_not_take_leaves_the_old_version_in_use(world, tmp_path):
    pack = shutil.copytree(world.new, tmp_path / "bad")
    rows = (pack / "images.tsv").read_text().split("\n")
    (pack / "images.tsv").write_text("\n".join(row[:-10] + "00000000\t" if row.startswith("search") else row for row in rows))
    done = world.run("upgrade", "--pack", pack, "--yes")
    nothing_changed(world, done, f"The new images were not loaded. {OLD} is still in use")


@pytest.mark.parametrize("version", [OLD, "0.9.0"])
def test_a_pack_that_is_not_newer_is_refused(world, tmp_path, version):
    pack = shutil.copytree(world.old, tmp_path / "older")
    (pack / "images.tsv").write_text((pack / "images.tsv").read_text().replace(f":{OLD}", f":{version}"))
    done = world.run("upgrade", "--pack", pack, "--yes")
    nothing_changed(world, done, "is already in use" if version == OLD else "0.9.0 is older")


def test_without_a_terminal_it_starts_only_with_yes(world):
    nothing_changed(world, world.run("upgrade", "--pack", world.new), "Give --yes to start")


def test_an_image_of_your_own_is_kept(world):
    own = {**world.images, f"{BASE}ghidra-reader:latest": "own"}
    containers = world.state()["containers"]
    containers["ghidra"]["image"] = "own"
    world.write(images=own, containers=containers)
    done = world.upgrade()
    assert done.returncode == 0 and "Yours     ghidra-reader is an image that you put there yourself" in done.stdout, done.stdout + done.stderr
    world.is_whole(NEW)
    assert world.state()["images"][f"{BASE}ghidra-reader:own-{OLD}"] == "own"
    assert world.run("back").returncode == 0
    assert world.state()["images"][f"{BASE}ghidra-reader:latest"] == "own" and world.state()["containers"]["ghidra"]["image"] == "own"


def test_without_servers_only_folders_and_images_move(world):
    shutil.rmtree(world.home / ".config/spt-mcp")
    world.write(containers={})
    assert world.upgrade().returncode == 0
    assert f"{NEW} search\n" in Path(f"{world.docker}.examples").read_text()
    assert (world.home / "spt/VERSION").read_text() == NEW and world.state()["images"][f"{BASE}build:latest"] == f"build@{NEW}"
    assert not (world.home / ".config/spt-mcp").exists()
    assert world.run("back").returncode == 0
    assert (world.home / "spt/VERSION").read_text() == OLD and world.state()["images"][f"{BASE}build:latest"] == f"build@{OLD}"


@pytest.mark.parametrize("words, typed, asked", [((), "y", "ask "), ((), "n", None), (("--yes",), "", None)])
def test_after_a_move_a_person_is_asked_about_the_note_for_agents(world, words, typed, asked):
    """Who allowed agents to start jobs before has never seen it."""
    person = f"import builtins\nbuiltins.input = lambda question: {typed!r}\nsys.stdin = type('Terminal', (), {{'isatty': lambda self: True}})()\n"
    done = world.run("upgrade", "--pack", world.new, *words, before=person)
    note = Path(f"{world.docker}.note")
    assert done.returncode == 0 and (note.read_text() if note.exists() else None) == asked, done.stdout + done.stderr


def test_the_way_back_takes_out_the_note_for_agents(world):
    """It names a command that the old version does not have."""
    assert world.upgrade().returncode == 0
    mine, record = world.home / ".codex/AGENTS.md", world.home / ".config/spt/agents.json"
    mine.parent.mkdir()
    mine.write_text(f"Mine\n\n{allow_agents.LINES}")
    allowed = {"folder": "/code", "images": {}, "docker": {}, "clients": {"codex": {"file": "/rules", "before": None}}}
    record.write_text(json.dumps(allowed | {"clients": {"codex": {**allowed["clients"]["codex"], "note": str(mine)}}}))
    back = world.run("back")
    assert back.returncode == 0 and f"the earlier version can't do what it says: {mine}" in back.stdout, back.stdout + back.stderr
    assert mine.read_text() == "Mine\n" and json.loads(record.read_text()) == allowed
    world.is_whole(OLD)


def test_the_note_stays_on_a_way_back_to_a_version_that_has_it_too(world):
    assert world.upgrade().returncode == 0
    shutil.copy(world.home / "spt/scripts/allow_agents.py", world.home / ".local/share/spt-version" / OLD / "spt/scripts")
    assert world.run("back").returncode == 0 and not Path(f"{world.docker}.note").exists()


@pytest.mark.parametrize("fault", ["note", "slow note"])
def test_a_note_that_stays_does_not_stop_the_way_back(world, fault):
    assert world.upgrade().returncode == 0
    shorter = "start = spt_version.start\nspt_version.start = lambda command, **more: start(['1' if one == '300' else one for one in command], **more)\n"
    back = world.run("back", before=shorter, BROKEN=fault)
    line = f"python3.12 -I -B {world.home}/.local/share/spt-version/{NEW}/spt/scripts/allow_agents.py --note out"
    assert back.returncode == 0 and "LOOK AT THIS: agents still get the note about SPT" in back.stdout and line in back.stdout, back.stdout + back.stderr
    world.is_whole(OLD)


def test_the_program_that_writes_the_note_is_known():
    assert spt_version.writes_note(ROOT) == ROOT / "scripts/allow_agents.py" and not spt_version.writes_note(ROOT / "docs")


def test_going_back_without_the_old_images_says_what_to_load(world):
    assert world.upgrade().returncode == 0
    state = world.state()
    world.write(images={name: number for name, number in state["images"].items() if number != f"search@{OLD}"})
    done = world.run("back")
    assert done.returncode == 1 and f"Docker no longer has these images of {OLD}: search. Nothing was changed" in done.stderr
    assert "bash spt-pack.sh load search" in done.stderr
    # Its `load` gives the old image the name `latest` too. That must not count as a part of the new version.
    loaded = subprocess.run(["bash", world.old / "spt-pack.sh", "load", "search"], env=world.env, capture_output=True, text=True)
    assert loaded.returncode == 0 and world.state()["images"][f"{BASE}search:latest"] == f"search@{OLD}", loaded.stderr
    assert world.run("back", cut="spt in use").returncode == 9
    assert world.run("finish").returncode == 0
    world.is_whole(NEW)
    assert world.run("back").returncode == 0
    world.is_whole(OLD)


def test_a_folder_that_a_rename_cannot_move_is_refused(world):
    (world.home / "spt").rename(world.home / "elsewhere")
    (world.home / "spt").symlink_to(world.home / "elsewhere")
    done = world.upgrade()
    nothing_changed(world, done, "is a link")


def test_projects_inside_the_repository_are_refused(world):
    settings = world.home / ".config/spt-mcp/.env"
    settings.write_text(settings.read_text().replace(str(world.made / "projects"), str(world.home / "spt")))
    assert "which is inside" in world.upgrade().stderr


def test_a_server_that_fails_already_stops_a_move_before_it_starts(world):
    containers = world.state()["containers"]
    containers["search"]["health"] = "unhealthy"
    world.write(containers=containers)
    before = world.state()["containers"]
    done = world.upgrade()
    # Without one of its options, the setup would forget that setting.
    assert "mcp-servers/setup.py --projects" in done.stderr and "--ghidra --ghidra-image" in done.stderr and "--search-port" in done.stderr
    assert done.returncode == 1 and f"The servers of {OLD} do not work now: The server search is not healthy" in done.stderr
    assert world.state()["containers"] == before and (world.home / "spt/VERSION").read_text() == OLD


def test_servers_whose_repository_or_projects_are_gone_are_not_stopped(world):
    before = world.state()["containers"]
    (world.home / "spt").rename(world.home / "elsewhere")
    done = world.upgrade()
    assert done.returncode == 1 and "nothing could start them again" in done.stderr and world.state()["containers"] == before
    (world.home / "elsewhere").rename(world.home / "spt")
    settings = world.home / ".config/spt-mcp/.env"
    settings.write_text(settings.read_text().replace("SPT_EXPORTS=''", "SPT_EXPORTS='/no/such/exports'"))
    done = world.upgrade()
    assert done.returncode == 1 and "/no/such/exports, which is not there" in done.stderr and world.state()["containers"] == before


def test_a_damaged_index_does_not_stop_a_move(world):
    (world.home / ".config/spt-mcp/index/index.sqlite").write_text("no database")
    code = ("import pathlib; setup = pathlib.Path('mcp-servers/setup.py'); text = setup.read_text(); start = text.index('with sqlite3'); "
            "end = text.index('if args.no_clients'); setup.write_text(text[:start] + text[end:])")
    subprocess.run([sys.executable, "-c", code], cwd=world.home / "spt", check=True)
    done = world.upgrade()
    assert done.returncode == 1 and "file is not a database" in done.stdout and f"{OLD} is in use again" in done.stderr, done.stdout + done.stderr
    assert (world.home / "spt/VERSION").read_text() == OLD and all(box["running"] for box in world.state()["containers"].values())


def test_a_server_image_of_your_own_goes_on(world):
    settings, containers = world.home / ".config/spt-mcp/.env", world.state()["containers"]
    settings.write_text(settings.read_text().replace(f"SPT_MCP_IMAGE='{BASE}search:latest'", "SPT_MCP_IMAGE='mine/tool:latest'"))
    containers["source"]["image"] = containers["search"]["image"] = "mine"
    world.write(containers=containers)
    done = world.upgrade()
    assert done.returncode == 0 and "the servers use your image mine/tool:latest" in done.stdout, done.stdout + done.stderr
    assert world.state()["containers"]["search"]["image"] == "mine"
    # That one answered, so the new image of SPT has to show by itself that it works.
    assert f"{NEW} search\n" in Path(f"{world.docker}.examples").read_text()
    assert world.run("back").returncode == 0 and world.state()["containers"]["search"]["image"] == "mine"


def test_a_question_that_changed_after_a_power_cut_is_not_asked(world, tmp_path):
    projects = shutil.copytree(world.made / "projects", tmp_path / "projects")
    settings = world.home / ".config/spt-mcp/.env"
    settings.write_text(settings.read_text().replace(str(world.made / "projects"), str(projects)))
    assert world.upgrade(cut="servers started").returncode == 9
    git(projects / "invented", "rm", "-q", "main.c")
    git(projects / "invented", "commit", "-qm", "gone")
    (projects / "a-lost+found").mkdir(mode=0)
    done = world.run("finish")
    assert done.returncode == 0 and "real questions: 1 of 1" in done.stdout, done.stdout + done.stderr


def test_a_wrong_answer_on_the_way_back_is_said_and_does_not_hold_anyone(world):
    assert world.upgrade().returncode == 0
    world.wrong = {OLD}
    done = world.run("back")
    assert done.returncode == 0 and "LOOK AT THIS: the servers run, but search_source did not find" in done.stdout
    assert "real questions: 0 of 2" in done.stdout
    world.is_whole(OLD)


def test_what_a_killed_program_started_ends_before_anything_else_begins(world):
    program = subprocess.Popen([sys.executable, "-B", ROOT / testing_pack.VERSIONS, "upgrade", "--pack", world.new, "--yes"],
                               env=world.env | {"BROKEN": f"slow {NEW}"}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    until = time.monotonic() + 30
    while not (world.home / "started").exists() and time.monotonic() < until:
        time.sleep(0.05)
    program.kill()
    program.wait()
    done = world.run("back")
    assert done.returncode == 1 and "something that it started has not ended yet" in done.stderr
    time.sleep(4)
    assert world.run("back").returncode == 0
    world.is_whole(OLD)


def test_a_second_ctrl_c_waits_until_the_first_one_is_done(tmp_path):
    ended = tmp_path / "ended"
    for seconds in (0.5, 1):
        threading.Timer(seconds, os.kill, (os.getpid(), signal.SIGINT)).start()
    with pytest.raises(KeyboardInterrupt):
        spt_version.start(["bash", "-c", f"trap 'sleep 1.5; touch {ended}; exit' TERM; while :; do sleep 0.1; done"])
    assert ended.exists()


@pytest.mark.parametrize("state_is", ["gone", "out of date"])
def test_a_leftover_of_a_move_by_hand_is_not_the_version_in_use(world, tmp_path, state_is):
    """rockylinux has no newer image, so it stays `latest` after `load`."""
    assert world.upgrade().returncode == 0
    world.write(images=world.state()["images"] | {f"{BASE}rockylinux:latest": f"rockylinux@{OLD}"})
    state = world.home / ".local/share/spt-version/state.json"
    if state_is == "gone":
        shutil.rmtree(state.parent)
    else:
        state.write_text(json.dumps(json.loads(state.read_text()) | {"active": OLD, "previous": None}))
    done = world.upgrade()
    assert done.returncode == 1 and f"{NEW} is already in use" in done.stderr, done.stdout + done.stderr
    # The one after that
    next_pack = make_pack(tmp_path, "2.1.0", 2, ["build", "search", "ghidra-reader", "compilers"])
    done = world.run("upgrade", "--pack", next_pack, "--yes")
    assert done.returncode == 0 and f"MOVE FROM {NEW} TO 2.1.0" in done.stdout, done.stdout + done.stderr
    assert world.run("back").returncode == 0
    assert (world.home / "spt/VERSION").read_text() == NEW and world.state()["images"][f"{BASE}build:latest"] == f"build@{NEW}"


def load(world, pack, *names):
    done = subprocess.run(["bash", pack / "spt-pack.sh", "load", *names], env=world.env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_loading_the_old_pack_again_does_not_make_it_the_version_in_use(world, tmp_path):
    """`back` asks for that when Docker has lost the old images."""
    assert world.upgrade().returncode == 0
    load(world, world.old, "build", "search", "ghidra-reader")
    before = world.state()["containers"]
    done = world.upgrade()
    assert done.returncode == 1 and f"{NEW} is already in use. But the name latest of build, ghidra-reader, search is on" in done.stderr.replace(
        "build, search, ghidra-reader", "build, ghidra-reader, search"), done.stdout + done.stderr
    assert world.state()["containers"] == before
    # The same where the only image that kept its name, the one for rebuilding, isn't there
    everything = world.state()["images"]
    world.write(images={name: number for name, number in everything.items() if "compilers" not in name and "rockylinux" not in name})
    done = world.upgrade()
    assert done.returncode == 1 and f"{NEW} is already in use. But the name latest of" in done.stderr, done.stdout + done.stderr
    world.write(images=everything)
    # The advice in the message
    load(world, world.new, "build", "search", "ghidra-reader")
    world.is_whole(NEW)
    load(world, world.old)
    done = world.run("upgrade", "--pack", make_pack(tmp_path, "2.1.0", 2, ["build", "search", "ghidra-reader", "compilers"]), "--yes")
    assert done.returncode == 0 and f"MOVE FROM {NEW} TO 2.1.0" in done.stdout, done.stdout + done.stderr
    assert world.run("back").returncode == 0 and (world.home / "spt/VERSION").read_text() == NEW


def test_images_in_use_that_docker_no_longer_has(world, tmp_path):
    assert world.upgrade().returncode == 0
    world.write(images={name: number for name, number in world.state()["images"].items() if not number.endswith(f"@{NEW}")})
    load(world, world.old)
    before = world.state()["containers"]
    next_pack = make_pack(tmp_path, "2.1.0", 2, ["build", "search", "ghidra-reader", "compilers"])
    for pack in (next_pack, world.new):
        done = world.run("upgrade", "--pack", pack, "--yes")
        assert done.returncode == 1 and "Docker no longer has the images of the version in" in done.stderr, done.stdout + done.stderr
    # Also when the next pack is loaded already
    load(world, next_pack, "--version-only")
    done = world.run("upgrade", "--pack", next_pack, "--yes")
    assert done.returncode == 1 and "Docker no longer has the images of the version in" in done.stderr, done.stdout + done.stderr
    assert world.state()["containers"] == before
    # The advice in the message
    load(world, world.new)
    done = world.run("upgrade", "--pack", next_pack, "--yes")
    assert done.returncode == 0 and f"MOVE FROM {NEW} TO 2.1.0" in done.stdout, done.stdout + done.stderr


def test_the_next_pack_that_was_loaded_first_and_an_old_leftover(world, tmp_path):
    assert world.upgrade().returncode == 0
    world.write(images=world.state()["images"] | {f"{BASE}rockylinux:latest": f"rockylinux@{OLD}"})
    next_pack = make_pack(tmp_path, "2.1.0", 2, ["build", "search", "ghidra-reader", "compilers"])
    load(world, next_pack)
    done = world.run("upgrade", "--pack", next_pack, "--yes")
    assert done.returncode == 0 and f"MOVE FROM {NEW} TO 2.1.0" in done.stdout, done.stdout + done.stderr
    assert world.run("back").returncode == 0 and (world.home / "spt/VERSION").read_text() == NEW


def test_two_folders_for_one_version_stop_a_move_before_it_starts(world, tmp_path):
    """After an upgrade that failed and a move by hand."""
    assert world.upgrade(BROKEN=f"health {NEW}").returncode == 1
    shutil.rmtree(world.home / "spt")
    git(tmp_path, "clone", "-q", "-b", "spt-testing-pack", world.made / f"tools-{NEW}/tools/spt.bundle", world.home / "spt")
    load(world, world.new)
    before = world.state()["containers"]
    done = world.run("upgrade", "--pack", make_pack(tmp_path, "2.1.0", 2, ["build", "search", "ghidra-reader", "compilers"]), "--yes")
    assert done.returncode == 1 and f"{NEW} seems to be in use" in done.stderr and "Nothing was changed" in done.stderr, done.stdout + done.stderr
    assert world.state()["containers"] == before and (world.home / "spt/VERSION").read_text() == NEW


@pytest.mark.parametrize("retired_too", [True, False])
def test_new_images_that_were_loaded_first_are_no_dead_end(world, retired_too):
    """From `load` in the new pack, or from another person who uses the same Docker."""
    assert subprocess.run(["bash", world.new / "spt-pack.sh", "load"], env=world.env, capture_output=True).returncode == 0
    if not retired_too:
        images = world.state()["images"]
        world.write(images={name: number for name, number in images.items() if name not in (f"{BASE}retired:latest", f"{BASE}rockylinux:latest")})
    done = world.upgrade()
    assert done.returncode == 0, done.stdout + done.stderr
    assert (world.home / "spt/VERSION").read_text() == NEW
    assert world.run("back").returncode == 0
    state = world.state()
    assert (world.home / "spt/VERSION").read_text() == OLD and state["containers"]["search"]["image"] == f"search@{OLD}"
    assert state["images"][f"{BASE}build:latest"] == f"build@{OLD}" and f"{BASE}scanners:latest" not in state["images"]


def test_an_own_image_and_an_added_job_of_the_new_version_come_back_with_it(world):
    assert world.upgrade().returncode == 0
    images = world.state()["images"]
    world.write(images=images | {f"{BASE}scanners:{NEW}": f"scanners@{NEW}", f"{BASE}scanners:latest": f"scanners@{NEW}", f"{BASE}build:latest": "own"})
    assert world.run("back").returncode == 0
    assert world.state()["images"][f"{BASE}build:own-{NEW}"] == "own" and f"{BASE}scanners:latest" not in world.state()["images"]
    again = world.upgrade()
    assert again.returncode == 0 and f"build was an image of your own in {NEW}" in again.stdout and "search was" not in again.stdout
    assert world.state()["images"][f"{BASE}scanners:latest"] == f"scanners@{NEW}"


def test_only_one_at_a_time(world):
    script = f"import sys; sys.path.insert(0, {str(ROOT)!r}); from scripts import spt_version\nwith spt_version.alone():\n    print('here', flush=True); sys.stdin.read()"
    with subprocess.Popen([sys.executable, "-c", script], env=world.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as holder:
        assert holder.stdout.readline() == "here\n"
        assert "already at work in another window" in world.upgrade().stderr
        holder.stdin.close()


def test_a_stop_ends_everything_that_a_command_started(tmp_path):
    """A setup that goes on in the background would start the new servers again after the way back."""
    ended = tmp_path / "ended"
    threading.Timer(0.5, os.kill, (os.getpid(), signal.SIGINT)).start()
    with pytest.raises(KeyboardInterrupt):
        spt_version.start(["bash", "-c", f"(sleep 2; touch {ended}) & wait"])
    time.sleep(2)
    assert not ended.exists()


def test_removing_the_old_version_takes_all_of_it_and_nothing_else(world):
    assert world.upgrade().returncode == 0
    before = world.state()
    kept = world.home / ".local/share/spt-version" / OLD
    refused = world.run("remove", NEW)
    assert refused.returncode == 1 and "is in use" in refused.stderr
    done = world.run("remove", OLD)
    assert done.returncode == 0 and "because you changed or added files in it" in done.stdout and "my-notes.txt" in done.stdout
    assert world.state()["images"] == {name: number for name, number in before["images"].items() if not number.endswith(f"@{OLD}")}
    (kept / "spt/my-notes.txt").unlink()
    assert world.run("remove", OLD, cut="renamed").returncode == 9 and not kept.exists()
    assert f".removing-{OLD}" in {path.name for path in kept.parent.iterdir()}
    assert world.run("remove").returncode == 0 and f".removing-{OLD}" not in {path.name for path in kept.parent.iterdir()}
    assert "There is no earlier version" in world.run("back").stderr
    assert (world.home / "spt/VERSION").read_text() == NEW and world.state()["containers"] == before["containers"]


@pytest.mark.parametrize("version, numbers", [("1.0.0", (1, 0, 0, 1 << 30)), ("2.0.0-rc.1", (2, 0, 0, 1)), ("testing-20261201-0123abc", None),
                                              ("mine", None), ("1.0", None)])
def test_versions_sort_with_a_release_after_its_candidates(version, numbers):
    assert spt_version.order(version) == numbers


@pytest.mark.parametrize("change", ["ignored", "detached", "tag", "stash", "hidden", "no git", "tools", "rebuild"])
def test_nothing_that_is_only_in_the_old_folders_is_ever_deleted(world, change):
    spt = world.home / "spt"
    (spt / "my-notes.txt").unlink()
    path = spt / "VERSION"
    if change == "ignored":
        (spt / ".git/info/exclude").write_text("artifacts/\n")
        path = spt / "artifacts/deep/crash-1"
        path.parent.mkdir(parents=True)
        path.write_text("mine")
    elif change in ("detached", "tag"):
        git(spt, "checkout", "-q", "--detach")
        git(spt, "commit", "-q", "--allow-empty", "-m", "mine")
        if change == "tag":
            git(spt, "tag", "mine")
            git(spt, "checkout", "-q", "spt-testing-pack")
    elif change == "stash":
        path.write_text("mine")
        git(spt, "stash", "-q")
    elif change == "hidden":
        git(spt, "config", "status.showUntrackedFiles", "no")
        (spt / "new.txt").write_text("mine")
    elif change == "no git":
        shutil.rmtree(spt / ".git")
    else:
        time.sleep(0.05)
        path = world.home / "spt-pack" / change / "site.repo"
        path.write_text("mine")
    kept = world.home / ".local/share/spt-version" / OLD / path.relative_to(world.home)
    assert world.upgrade().returncode == 0
    done = world.run("remove", OLD)
    assert done.returncode == 0 and "because you changed or added files in it" in done.stdout and kept.exists(), done.stdout


@pytest.mark.parametrize("pack_is_here", [True, False])
def test_an_added_file_with_an_old_date_is_seen_or_the_folder_stays(world, tmp_path, pack_is_here):
    (world.home / "spt/my-notes.txt").unlink()
    added = world.home / "spt-pack/rebuild/site.repo"
    if pack_is_here:
        added.write_text("mine")
        os.utime(added, (1, 1))
    else:
        (world.home / ".config/spt/setup.json").write_text(json.dumps({"pack": str(tmp_path / "gone")}))
    assert world.upgrade().returncode == 0
    done = world.run("remove", OLD)
    assert (world.home / ".local/share/spt-version" / OLD / "spt-pack/rebuild").exists(), done.stdout
    assert ("site.repo" if pack_is_here else "its pack was not here") in done.stdout


def test_folders_without_changes_go(world):
    (world.home / "spt/my-notes.txt").unlink()
    (world.home / "spt/scripts/__pycache__").mkdir()
    (world.home / "spt/scripts/__pycache__/first_run.pyc").write_text("")
    assert world.upgrade().returncode == 0
    done = world.run("remove", OLD)
    assert "removed  its repository and tools" in done.stdout and not (world.home / ".local/share/spt-version" / OLD).exists()


def test_an_image_that_is_the_same_in_both_versions_loses_only_the_old_name(remove):
    done, left = remove({"build:1.0.0": "a", f"build:{NEW}": "a", "build:latest": "a"}, {}, "1.0.0")
    assert done.returncode == 0 and left == {f"build:{NEW}", "build:latest"}, done.stdout


@pytest.fixture
def remove(world):
    """Remove from a machine with these images and containers. Return what it said, and the images that are left."""
    shutil.rmtree(world.home / ".config/spt-mcp")

    def call(images, containers, *arguments):
        base = {(name if "/" in name else BASE + name): number for name, number in images.items()}
        world.write(images=base, containers={name: {"image": number, "project": "", "running": name != "stopped", "health": ""}
                                             for name, number in containers.items()})
        done = world.run("remove", "--pack", world.new, *arguments)
        return done, {name.removeprefix(BASE) for name in world.state()["images"]}

    return call


def test_only_images_of_the_given_version_go(remove):
    others = {"mine/spt-build:1.0.0": "a", "project:1.0.0/x:1.0.0": "p", "build:ghidra-9": "a", "build:1.0.1": "z"}
    new = {f"build:{NEW}": "b", "build:latest": "b", f"compilers:{NEW}": "g", "compilers:latest": "g"}
    done, left = remove({"build:1.0.0": "a", "compilers:1.0.0": "f", **new, **others}, {"job": "g"}, "1.0.0")
    assert done.returncode == 0 and left == {*new, *others}, done.stdout + done.stderr


def test_the_free_space_is_shown_where_docker_keeps_its_images(remove, world):
    world.env["DOCKER_FOLDER"] = "/"
    done, _ = remove({"build:1.0.0": "a"}, {}, "1.0.0")
    assert re.search(r"^Free space for Docker: [\d.]+ GB before, [\d.]+ GB now\.$", done.stdout, re.MULTILINE), done


def test_an_old_image_that_is_still_needed_stays_and_says_why(remove):
    images = {"build:1.0.0": "a", "build:latest": "a", "search:1.0.0": "s", f"search:{NEW}": "t", "search:latest": "t"}
    done, left = remove(images, {"server": "s", "stopped": "s", "other": "t"}, "1.0.0")
    assert done.returncode == 0 and left == set(images)
    assert "kept     build: the guides still use it, because no newer one is loaded\n" in done.stdout
    assert "kept     search: used by the container server stopped\n" in done.stdout


def test_an_image_that_somebody_built_is_not_a_version_of_a_pack(remove):
    images = {"build:mine": "a", "build:ghidra-12.1.4": "g", "build:before-0123abcd": "o", "build:testing-20261201-0123abc": "t",
              "build:latest": "b"}
    done, left = remove(images, {})
    assert re.findall(r"^  (\S+) +kept +1 images$", done.stdout, re.MULTILINE) == ["testing-20261201-0123abc"], done.stdout
    done, left = remove(images, {}, "testing-20261201-0123abc")
    assert done.returncode == 0 and set(images) - left == {"build:testing-20261201-0123abc"}


def test_another_name_of_the_same_image_stays(remove):
    done, left = remove({"build:1.0.0": "a", "build:latest": "b", "mine/tool:1.0.0": "a"}, {}, "1.0.0")
    assert done.returncode == 0 and left == {"build:latest", "mine/tool:1.0.0"}, done.stderr


def test_an_image_that_the_new_version_no_longer_has_goes_with_its_latest(remove):
    done, left = remove({"retired:1.0.0": "r", "retired:latest": "r", "build:latest": "b"}, {}, "1.0.0")
    assert done.returncode == 0 and left == {"build:latest"}


@pytest.mark.parametrize("version, message", [(NEW, "is the version of this pack"), ("latest", "is not the version"),
                                              ("*", "is not the version"), ("mine", "is not the version"), ("1.1.0", "There are no images of 1.1.0")])
def test_only_an_older_version_that_is_here_can_be_removed(remove, version, message):
    images = {"build:1.0.0": "a", f"build:{NEW}": "b", "build:latest": "b"}
    done, left = remove(images, {}, version)
    assert done.returncode == 1 and message in done.stderr and left == set(images)


def test_an_image_with_an_earlier_name_stays_until_the_one_that_replaces_it_is_here(remove):
    old = {"web-build:1.0.0": "n", "web-build:latest": "n"}
    done, left = remove({**old, f"build:{NEW}": "b", "build:latest": "b"}, {}, "1.0.0")
    assert done.returncode == 0 and set(old) <= left and "kept     web-build: the guides still use it" in done.stdout, done.stdout
    here = {f"{name}:{tag}": "w" for name in ("web", *ONE["web"]) for tag in (NEW, "latest")}
    done, left = remove({"web-build:1.0.0": "n", **here}, {}, "1.0.0")
    assert done.returncode == 0 and left == {*here}, done.stdout
    done, _ = remove(here, {})
    assert re.search(r" +1 images$", done.stdout, re.MULTILINE), done.stdout


def test_remove_without_a_version_only_shows_what_is_here(remove):
    images = {"build:1.0.0": "a", "search:1.0.0": "f", f"build:{NEW}": "b", "build:latest": "b"}
    done, left = remove(images, {})
    assert done.returncode == 0 and left == set(images)
    assert re.search(r"^  1\.0\.0 +kept +2 images$", done.stdout, re.MULTILINE)
    assert re.search(r"^  2\.0\.0-rc\.1 +in use +1 images$", done.stdout, re.MULTILINE)


@pytest.mark.parametrize("left", [False, True])
def test_an_index_moves_to_another_disk_whole(tmp_path, monkeypatch, left):
    """SPT's folder can be on another disk than the versions."""
    source, target, rename = tmp_path / "a/index", tmp_path / "b/index", os.rename
    (source / "sub").mkdir(parents=True)
    (source / "sub/part").write_text("new")
    target.parent.mkdir()
    if left:  # by a move that was cut off
        (tmp_path / "b/index.copy").mkdir()
        (tmp_path / "b/index.copy/half").write_text("old")

    def other_disk(one, two):
        if Path(one).parent != Path(two).parent:
            raise OSError(spt_version.errno.EXDEV, "Invalid cross-device link")
        rename(one, two)

    monkeypatch.setattr(spt_version.os, "rename", other_disk)
    spt_version.move_index(source, target)
    assert [str(path.relative_to(tmp_path)) for path in sorted(tmp_path.rglob("*"))] == ["a", "b", "b/index", "b/index/sub", "b/index/sub/part"]
    assert (target / "sub/part").read_text() == "new"


OTHER_DISK = (f"import sys; sys.path.insert(0, {str(ROOT)!r}); from scripts import spt_version as v; real = v.free; "
              "v.device = lambda folder: 'spt-mcp' in str(folder); {} sys.exit(v.main(sys.argv[1:]))")


def index_formats(world):
    """The format of each index, by its place."""
    found = {}
    for path in world.home.rglob("index.sqlite"):
        with contextlib.closing(sqlite3.connect(path)) as db:
            found[str(path.parent.relative_to(world.home))] = db.execute("PRAGMA user_version").fetchone()[0]
    return found


def test_an_index_on_another_disk_stays_there(world):
    """It can be larger than all of the home folder."""
    def run(*words):
        done = subprocess.run([sys.executable, "-B", "-c", OTHER_DISK.format(""), *words], env=world.env, capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout
    live, old, new = ".config/spt-mcp/index", f".config/spt-mcp/index-of-{OLD}", f".config/spt-mcp/index-of-{NEW}"
    run("upgrade", "--pack", str(world.new), "--yes")
    assert index_formats(world) == {live: 2, old: 1}
    run("back")
    assert index_formats(world) == {live: 1, new: 2}
    run("upgrade", "--pack", str(world.new), "--yes")
    assert index_formats(world) == {live: 2, old: 1}
    assert "its search index" in run("remove", OLD) and index_formats(world) == {live: 2}


def test_without_room_for_a_copy_the_way_back_begins_a_new_index(world):
    code = OTHER_DISK.format("v.free = lambda folder: 5 if 'spt-mcp' in str(folder) else real(folder);")

    def run(*words):
        done = subprocess.run([sys.executable, "-B", "-c", code, *words], env=world.env, capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout
    assert "There is no room" in run("upgrade", "--pack", str(world.new), "--yes")
    assert index_formats(world) == {".config/spt-mcp/index": 2}
    assert "makes a new one" in run("back")
    assert index_formats(world) == {".config/spt-mcp/index": 1, f".config/spt-mcp/index-of-{NEW}": 2}


def test_a_client_behind_a_wrapper_is_updated_too(tmp_path, monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(spt_version, "HOME", tmp_path)
    monkeypatch.setattr(spt_version, "SERVERS", tmp_path)
    assert not spt_version.known_to_a_client()
    (tmp_path / "clients.json").write_text('{"claude": "/tools/wrapper"}')
    monkeypatch.setitem(spt_version.ITEMS, "spt", tmp_path / "spt")
    assert not spt_version.known_to_a_client()  # 1.0 is in use again.
    (tmp_path / "spt/mcp-servers").mkdir(parents=True)
    (tmp_path / "spt/mcp-servers/clients.py").touch()
    assert spt_version.known_to_a_client()
    (tmp_path / "clients.json").write_text("{}")
    assert not spt_version.known_to_a_client()


@pytest.fixture
def moved(world, tmp_path):
    """The old version was set up with another HOME, and now the usual one is back. Returns that one."""
    usual = tmp_path / "usual"
    usual.mkdir()
    (usual / ".bashrc").write_text("mine")
    world.write(servers_in=str(world.home / ".config/spt-mcp"))
    return usual


def left_in(home):
    return sorted(str(path.relative_to(home)) for path in home.rglob("*") if not path.is_dir() or path.is_symlink())


def test_a_setup_with_another_home_moves_to_the_usual_one_and_back(world, moved, tmp_path):
    before = sorted(str(path) for path in world.home.rglob("*") if ".git/" not in str(path))
    done = world.upgrade(HOME=str(moved))
    assert done.returncode == 0, done.stderr
    assert str(world.home) in done.stdout and "Right answers to real questions: 2 of 2" in done.stdout
    for path in ("spt", "spt-pack/tools", "spt-pack/rebuild"):
        assert (moved / path / "VERSION").read_text() == NEW and not (moved / path).is_symlink()
        assert (world.home / path / "VERSION").read_text() == OLD
    assert (moved / "skills").read_text() == NEW and (moved / ".config/spt-mcp").resolve() == world.home / ".config/spt-mcp"
    assert (moved / ".config/spt/folder").read_text() == f"{world.home}/spt-data\n"
    assert {box["image"] for box in world.state()["containers"].values()} == {f"search@{NEW}", f"ghidra-reader@{NEW}"}
    done = world.run("back", HOME=str(moved))
    assert done.returncode == 0, done.stderr
    assert {box["image"] for box in world.state()["containers"].values()} == {f"search@{OLD}", f"ghidra-reader@{OLD}"}
    # All of the old home folder is as it was, so its HOME can be used again too.
    assert set(before) <= {str(path) for path in world.home.rglob("*")} and (world.home / "spt/my-notes.txt").read_text() == "mine"
    assert (moved / "spt").resolve() == world.home / "spt" and world.state()["images"][f"{BASE}search:latest"] == f"search@{OLD}"
    # And up again, and the old one goes. Files in the other home folder are not SPT's to delete.
    assert world.upgrade(HOME=str(moved)).returncode == 0
    done = world.run("remove", OLD, HOME=str(moved))
    assert done.returncode == 0 and (world.home / "spt/my-notes.txt").exists(), done.stderr


@pytest.mark.parametrize("words", [["--yes"], []])
def test_a_refused_move_from_another_home_leaves_nothing(world, moved, words):
    if words:
        world.write(containers=world.state()["containers"] | {"job": {"image": f"build@{OLD}", "project": "", "running": True}})
    done = world.run("upgrade", "--pack", world.new, *words, HOME=str(moved))
    assert done.returncode == 1 and ("These jobs still run: job" if words else "Give --yes") in done.stderr
    assert left_in(moved) == [".bashrc", ".local/share/spt-version/lock", ".local/share/spt-version/state.json"]
    assert "home" not in json.loads((moved / ".local/share/spt-version/state.json").read_text())


@pytest.mark.parametrize("place", ["written down", "index placed", "spt aside", "spt in use", "servers started", "saved"])
@pytest.mark.parametrize("way", ["back", "finish"])
def test_a_power_cut_in_a_move_from_another_home(world, moved, place, way):
    assert "CUT" in world.upgrade(cut=place, HOME=str(moved)).stdout
    done = world.run(way, HOME=str(moved))
    assert done.returncode == 0, done.stderr
    version = OLD if way == "back" else NEW
    assert (moved / "spt/VERSION").read_text() == version and (world.home / "spt/VERSION").read_text() == OLD
    assert {box["image"] for box in world.state()["containers"].values()} == {f"search@{version}", f"ghidra-reader@{version}"}


@pytest.mark.parametrize("why", ["no repository", "two versions"])
def test_servers_of_another_home_that_cannot_move_are_named(world, moved, why):
    """It said that the new version is in use, and the servers of the old one went on."""
    (world.home / "spt").rename(world.home / "source") if why == "no repository" else (moved / "spt").mkdir()
    done = world.upgrade(HOME=str(moved))
    assert done.returncode == 1 and f"init --work {world.home}" in done.stderr and "Nothing was changed" in done.stderr
    assert {box["image"] for box in world.state()["containers"].values()} == {f"search@{OLD}", f"ghidra-reader@{OLD}"}


def test_the_examples_run_where_docker_can_open_a_folder(world, moved):
    """The usual home folder refuses Docker. That is why the other one was used."""
    done = world.upgrade(HOME=str(moved), CLOSED=str(moved))
    assert done.returncode == 0, done.stderr
    assert not (world.home / "spt-data/upgrade-check").exists()


def test_another_client_is_named(world, moved):
    assert "spt init --for search --claude /tools/wrapper" in world.upgrade(HOME=str(moved), WRAPPER="1").stdout


def test_a_move_from_another_home_that_was_killed_while_it_prepared(world, moved):
    code = "spt_version.note_files = lambda *_: os._exit(9)\n"
    done = world.run("upgrade", "--pack", world.new, "--yes", HOME=str(moved), before=code)
    assert done.returncode == 9 and (moved / "spt").is_symlink()
    assert (world.home / "spt/VERSION").read_text() == OLD
    done = world.upgrade(HOME=str(moved))
    assert done.returncode == 0, done.stderr
    assert (moved / ".config/spt/folder").exists() and world.run("back", HOME=str(moved)).returncode == 0


def test_back_is_refused_when_the_other_folder_is_gone(world, moved):
    assert world.upgrade(HOME=str(moved)).returncode == 0
    shutil.rmtree(world.home / "spt")
    done = world.run("back", HOME=str(moved))
    assert done.returncode == 1 and "is gone. Nothing was changed" in done.stderr
    assert {box["image"] for box in world.state()["containers"].values()} == {f"search@{NEW}", f"ghidra-reader@{NEW}"}


def test_a_home_for_a_trial_does_not_take_the_real_spt(world, moved):
    (moved.parent / "link").symlink_to(world.home)
    done = world.upgrade(HOME=str(moved), ACCOUNT=str(moved.parent / "link"))
    assert done.returncode == 1 and f"run this with HOME={moved.parent}/link" in done.stderr
    assert not (moved / "spt").exists()


def test_a_folder_that_a_newer_version_changed_stops_the_way_back_first(world, tmp_path):
    assert world.upgrade().returncode == 0
    (tmp_path / "spt-data").mkdir()
    (tmp_path / "spt-data/.spt-folder.json").write_text('{"layout": 2}')
    (world.home / ".config/spt/folder").write_text(f"{tmp_path}/spt-data\n")
    kept = world.home / f".local/share/spt-version/{OLD}/spt/mcp-servers/spt_folder.py"
    kept.write_text("LAYOUT = 1\n")
    done = world.run("back")
    assert done.returncode == 1 and "A newer SPT changed" in done.stderr
    assert all(box["running"] for box in world.state()["containers"].values())
    # A damaged file says nothing.
    for text in ("{", "[]", '{"layout": null}'):
        (tmp_path / "spt-data/.spt-folder.json").write_text(text)
        assert world.run("back").returncode == 0 and world.upgrade().returncode == 0, text


def test_a_link_beside_a_file_does_not_lead_the_writing_elsewhere(tmp_path):
    """The folder can be somebody else's project, with a link of a name that could be expected."""
    (tmp_path / "mine").write_text("mine")
    (tmp_path / "file.new").symlink_to(tmp_path / "mine")
    spt_version.write(tmp_path / "file", "new")
    assert (tmp_path / "file").read_text() == "new" and (tmp_path / "mine").read_text() == "mine" and sorted(path.name for path in tmp_path.iterdir()) == ["file", "file.new", "mine"]
