"""`spt run` with a stand-in for Docker: what it starts, what it refuses and what it says. tests/containers/qualify_runs.py does the jobs for real."""

import contextlib
import http.server
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import answers
import jsonschema
import pytest

from scripts import run

run_jobs, run_record = run.jobs, run.records
live_api, run_guard = run_jobs.live_api, run_jobs.run_guard
browser_tests = run_jobs.browser_tests
ROOT = Path(__file__).resolve().parents[1]
FORM = json.loads((ROOT / "schemas/answers/spt.run.1.json").read_text())
# It notes each call. A container of it does what the test wrote into `acts`, for the first step whose line has the word.
DOCKER = """#!{python}
import json, os, subprocess, sys
place, words = {place!r}, sys.argv[1:]
with open(place + "/calls", "a") as log:
    log.write(json.dumps(words) + "\\n")
acts = json.load(open(place + "/acts"))
if words[:2] == ["image", "inspect"]:
    name = words[-1]
    if acts.get("no image") and acts["no image"] in name:
        sys.exit("Error: No such image: " + name)
    about = {{"Id": "sha256:" + acts.get("id", "f" if "frontend" in name or name.endswith("f" * 64) else "a") * 64, "Config": {{"Labels": {{"org.opencontainers.image.version": "9.9.9"}}, "Entrypoint": ["native_ci.py"]}}}}
    form = words[words.index("--format") + 1] if "--format" in words else ""
    print(json.dumps(next((part for name, part in about["Config"].items() if name in form), about)))
elif words[0] == "ps":
    print("".join(open(place + "/boxes")) if os.path.exists(place + "/boxes") else "")
elif words[0] == "stop":
    os.unlink(place + "/boxes")
elif words[-1] == "--version":
    print("cc 1.0")
elif words[-2] == "bash" and words[-3].startswith(("command -v", "type -P")):   # Whether an image has this program.
    sys.exit(words[-1] in acts.get("lacks", {{}}).get("web" if "f" * 64 in "".join(words) else "build", "").split())
elif words[0] == "run":
    if "-d" in words:
        open(place + "/boxes", "w").write(words[words.index("--label") + 1].partition("=")[2])
    for word, script in acts.items():
        if word in words[-1] or word in words:
            project = [word.split('"')[1].removeprefix("source=") for word in words if word.startswith("type=bind,") and "readonly" not in word]
            sys.exit(subprocess.run(["sh", "-c", script], env={{**os.environ, "IN": (project or [""])[0]}}).returncode)
"""


class Place:
    """A project, SPT's folder and the stand-in."""

    def __init__(self, folder, monkeypatch, capsys):
        self.folder, self.app, self.spt, self.capsys = folder, folder / "app", folder / "spt-data", capsys
        for one in (self.app, self.spt, folder / "bin"):
            one.mkdir()
        (folder / "bin/docker").write_text(textwrap.dedent(DOCKER).format(python=sys.executable, place=str(folder)))
        (folder / "bin/docker").chmod(0o755)
        self.acts()
        monkeypatch.setenv("PATH", f"{folder / 'bin'}:{os.environ['PATH']}")
        monkeypatch.setattr(run_record.spt_folder, "current", lambda: self.spt)
        monkeypatch.chdir(self.app)

    def acts(self, **found):
        (self.folder / "acts").write_text(json.dumps({name.replace("_", " "): text for name, text in found.items()}))

    def calls(self):
        """The containers of jobs that were started, each as its words."""
        found = self.folder / "calls"
        return [words for words in map(json.loads, found.read_text().splitlines()) if words[0] == "run" and "--label" in words] if found.exists() else []

    def ask(self, *words, code=0):
        """What `spt run ... --json` answers, checked against its form."""
        self.capsys.readouterr()
        at = words.index("--") if "--" in words else len(words)
        ended = run.main([*words[:at], "--json", *words[at:]])
        said = self.capsys.readouterr()
        assert ended == code, said
        answer = answers.check(json.loads(said.out))
        for one in [answer["data"]] if "record" in (answer["data"] or {}) else (answer["data"] or {}).get("runs", []):
            if one["record"]:
                jsonschema.validate(one["record"], FORM)
        return answer


@pytest.fixture
def place(tmp_path, monkeypatch, capsys):
    return Place(tmp_path, monkeypatch, capsys)


def checkout(folder):
    for words in (["init", "-q", "-b", "main"], ["add", "-A"], ["-c", "user.name=T", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "one"]):
        subprocess.run(["git", "-C", str(folder), *words], check=True)


# ---------------------------------------------------------------- what a container gets

def test_a_container_gets_no_rights_no_network_and_no_record(place):
    (place.app / "Makefile").write_text("all:\n\ttrue\n")
    for name in (".git", ".claude"):
        (place.app / name).mkdir()
    (place.app / ".mcp.json").write_text("{}")
    place.ask("build")
    words, = place.calls()
    for wanted in ("--cap-drop=ALL", "--security-opt=no-new-privileges", "--pull=never", "--init", "--rm"):
        assert wanted in words
    assert words[words.index("--network") + 1] == "none" and words[words.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
    assert "sha256:" + "a" * 64 in words, "not by its exact ID"
    mounts = [words[at + 1] for at, word in enumerate(words) if word == "--mount"]
    written = [re.search(r'"source=([^"]*)"', one)[1] for one in mounts if not one.endswith(",readonly")]
    output = place.spt / "results/app/build-1/output"
    assert written == [str(place.app), str(output)], "it can write elsewhere"
    assert {re.search(r'"source=([^"]*)"', one)[1] for one in mounts if one.endswith(",readonly")} == {str(place.app / name) for name in (".git", ".claude", ".mcp.json")}


def test_nothing_of_the_caller_or_the_project_runs_on_this_machine(place):
    (place.app / "build.sh").write_text(f"touch {place.folder}/ran\n")
    place.ask("build")
    place.ask("build", "--", f"touch {place.folder}/ran")
    place.ask("build", "--", "touch", f"{place.folder}/ran")
    place.ask("build", "--", f"$(touch {place.folder}/ran); `touch {place.folder}/ran`")
    assert len(place.calls()) == 4 and not (place.folder / "ran").exists()


def test_a_name_with_a_comma_or_a_quote_is_one_mount(place, monkeypatch):
    folder = place.folder / 'a,readonly "b'
    folder.mkdir()
    (folder / "Makefile").write_text("all:\n")
    monkeypatch.chdir(folder)
    place.ask("build")
    assert f'type=bind,"source={str(folder).replace(chr(34), chr(34) * 2)}","target={str(folder).replace(chr(34), chr(34) * 2)}"' in place.calls()[0]


# ---------------------------------------------------------------- build

@pytest.mark.parametrize(("files", "steps"), [
    ({"build.sh": "", "Makefile": "all:\n"}, ["bash ./build.sh"]),
    ({"CMakeLists.txt": ""}, ["cmake --build", "ctest"]),
    ({"Makefile": "all:\ncheck: all\n"}, ["make -j", "make check"]),
    ({"GNUmakefile": "all:\ntest :\n"}, ["make -j", "make test"]),
    ({"Makefile": "all:\n.PHONY: test\n"}, ["make -j"]),
    ({"configure": ""}, ["./configure && make", "make check"])])
def test_it_finds_how_the_project_is_built(place, files, steps):
    for name, text in files.items():
        (place.app / name).write_text(text)
    place.ask("build")
    lines = [words[-1] for words in place.calls()]
    assert len(lines) == len(steps) and all(step in line for step, line in zip(steps, lines)), lines


def test_the_command_is_given_once(place):
    refused = place.ask("build", code=2)
    assert refused["error"]["code"] == "NO_BUILD_COMMAND" and "spt run build -- COMMAND" in refused["error"]["message"]
    assert not (place.spt / "results").exists(), "a run that could not start left a record"
    place.ask("build", "--", "./make.py", "all it")
    place.ask("build")
    assert [words[-1] for words in place.calls()] == ["./make.py 'all it'"] * 2


def test_a_failed_build_is_no_success_and_its_tests_do_not_run(place):
    (place.app / "Makefile").write_text("all:\ntest:\n")
    place.acts(**{"make -j": "echo 'x.c:1: error'; exit 2"})
    answer = place.ask("build", code=1)
    assert (answer["error"]["code"], answer["data"]["state"], answer["data"]["record"]["ended"]["exit_code"]) == ("FAILED", "failed", 2) and len(place.calls()) == 1
    log, = (place.spt / "results/app/build-1/logs").iterdir()
    assert log.read_text() == "x.c:1: error\n"


def test_a_secret_of_the_command_is_in_no_file(place):
    line = "login --password=Lindenblatt9 && API_TOKEN=tok-987654321 make"
    place.acts(login=f"echo '{line}'")
    place.ask("build", "--", line)
    assert place.calls()[0][-1] == line, "the container did not get it"
    for path in (place.spt / "results").rglob("*"):
        assert path.is_dir() or not any(secret in path.read_text() for secret in ("Lindenblatt9", "tok-987654321")), path
    for words in (["build"], ["again", "build", "1"]):
        refused = place.ask(*words, code=2)
        assert refused["error"]["code"] == "SECRET_NEEDED" and "Lindenblatt9" not in str(refused)
    place.ask("again", "build", "1", "--", line)


def test_again_takes_the_image_of_that_run(place):
    (place.app / "Makefile").write_text("all:\n")
    place.ask("build", "--compiler", "gcc16")
    first = json.loads((place.spt / "results/app/build-1/run.json").read_text())
    done = place.ask("again", "build", "1")["data"]["record"]
    assert done["same_as"] == first["id"] and done["options"] == first["options"] and done["images"] == first["images"]
    asked = [words for words in map(json.loads, (place.folder / "calls").read_text().splitlines()) if words[:2] == ["image", "inspect"]]
    assert asked[-1][-1] == first["images"][0]["id"], "it asked for the name, which can be another image now"
    assert place.ask("again", "build", "1", "--compiler", "clang")["data"]["record"]["options"]["compiler"] == "clang"
    place.acts(no_image="sha256:")
    assert place.ask("again", "build", "1", code=2)["error"]["code"] == "IMAGE_GONE"
    place.ask("again", "build", "1", "--new-image")


def test_again_says_that_the_files_are_others(place):
    (place.app / "Makefile").write_text("all:\n")
    checkout(place.app)
    place.ask("build")
    assert place.ask("again", "build", "1")["gaps"] == []
    (place.app / "Makefile").write_text("all: x\n")
    gap, = place.ask("again", "build", "1")["gaps"]
    assert gap["code"] == "SOURCE_CHANGED" and gap["at"] == ["Makefile"]


def test_a_missing_image_says_how_to_get_it(place):
    (place.app / "Makefile").write_text("all:\n")
    place.acts(no_image="native-rocky8")
    refused = place.ask("build", code=2)
    assert refused["error"]["code"] == "NO_IMAGE" and "spt-pack.sh load native-rocky8" in refused["error"]["message"]


def test_the_image_of_the_project_is_taken_without_a_word(place):
    (place.app / "Makefile").write_text("all:\n")
    (place.app / "spt-image.toml").write_text('dnf = ["zlib-devel"]\n')
    refused = place.ask("build", code=2)
    assert refused["error"]["code"] == "OTHER_PROJECT_IMAGE", "the stand-in's image has no label of spt project-image"
    place.acts(no_image="app-build")
    assert "`spt project-image`" in place.ask("build", code=2)["error"]["message"]


@pytest.mark.parametrize(("said", "code", "error"), [
    ("docker: Error response from daemon: invalid mount config: stat /app: permission denied\nRun 'docker run --help' for more information", 126, "invalid mount config"),
    ("docker: executable file not found", 127, "executable file not found"), ("docker: no space left on device", 125, "no space left"),
    ("bash: ./tool: Permission denied", 126, None), ("bash: nasm: command not found", 127, None), ("", 127, None)])
def test_a_container_that_docker_did_not_start_is_no_failed_build(place, said, code, error):
    """Docker ends with 126 or 127 too, as a shell does, so a build was called failed, and a scan short of memory."""
    (place.app / "Makefile").write_text("all:\n")
    act = f"cat >&2 <<'END'\n{said}\nEND\nexit {code}"
    place.acts(**{"make -j": act, "run-secrets": act})
    answer = place.ask("build", code=2 if error else 1)
    assert answer["error"]["code"] == ("DOCKER_FAILED" if error else "FAILED") and (not error or error in answer["error"]["message"] and "--help" not in answer["error"]["message"])
    if error:
        assert place.ask("scan", code=2)["error"]["code"] == "DOCKER_FAILED"


# ---------------------------------------------------------------- how a run ends

@pytest.mark.parametrize(("number", "how", "state"), [("TERM", "stopped", "stopped"), ("INT", "stopped", "stopped"), ("KILL", None, "killed")])
def test_a_run_that_is_ended_says_so(place, number, how, state):
    (place.app / "Makefile").write_text("all:\n")
    place.acts(**{"make -j": "exec sleep 20", "stop": "true"})
    child = subprocess.Popen([sys.executable, str(ROOT / "scripts/run.py"), "build"], env={**os.environ, "HOME": str(place.folder)}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    record = place.folder / "spt-data/results/app/build-1/run.json"
    end = time.monotonic() + 20
    while not (record.exists() and json.loads(record.read_text())["steps"]) and time.monotonic() < end:
        time.sleep(0.05)
    time.sleep(0.3)
    # The stand-in does not end its container by `docker stop`, so this does.
    subprocess.run(["sh", "-c", f"kill -{number} {child.pid}; sleep 0.3; pkill -f 'sleep 20' -g $(ps -o pgid= --ppid {child.pid} | tail -1) 2> /dev/null; true"], check=True)
    child.communicate(timeout=60)
    found = json.loads(record.read_text())["ended"]
    assert (found and found["how"]) == how
    about, = place.ask("list")["data"]["runs"]
    assert about["state"] == state


@pytest.mark.parametrize("nohup", [True, False])
def test_a_terminal_that_closes_ends_a_run_but_not_one_under_nohup(place, nohup):
    (place.app / "Makefile").write_text("all:\n")
    place.acts(**{"make -j": f"touch {place.folder}/began; sleep 2", "stop": "true"})
    child = subprocess.Popen([sys.executable, str(ROOT / "scripts/run.py"), "build"], env={**os.environ, "HOME": str(place.folder)}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN if nohup else signal.SIG_DFL))
    end = time.monotonic() + 20
    while not (place.folder / "began").exists() and time.monotonic() < end:
        time.sleep(0.05)
    child.send_signal(signal.SIGHUP)
    child.communicate(timeout=60)
    about, = place.ask("list")["data"]["runs"]
    assert about["state"] == ("finished" if nohup else "stopped")


# ---------------------------------------------------------------- fuzz

def test_the_copy_for_the_fuzzer_is_built_again_as_a_whole(tmp_path):
    source = tmp_path / "app"
    for name in ("src", ".git", "node_modules", "old/CMakeFiles", "vendor"):
        (source / name).mkdir(parents=True)
    for name, raw in {"src/a.c": b"int a;", "src/a.o": b"\x7fELF0000", "src/b.o": b"\x7fELF0000", "vendor/libx.a": b"!<arch>\nx", "old/CMakeCache.txt": b"", "old/keep": b"", ".git/HEAD": b"", "node_modules/x": b""}.items():
        (source / name).write_bytes(raw)
    (source / "link").symlink_to("/etc/hostname")
    os.mkfifo(source / "pipe")
    run_jobs.copy_source(SimpleNamespace(project=source), tmp_path / "copy")
    found = {str(path.relative_to(tmp_path / "copy")) for path in (tmp_path / "copy").rglob("*") if not path.is_dir() or path.is_symlink()}
    assert found == {"src/a.c", "src/b.o", "vendor/libx.a", "link"}
    assert (tmp_path / "copy/link").is_symlink(), "a link was followed"
    # An old date lets make compile it again with the fuzzer's compiler. One that nothing makes stays as it is.
    assert all((tmp_path / "copy" / name).stat().st_mtime == 1 for name in ("src/b.o", "vendor/libx.a")) and (tmp_path / "copy/src/a.c").stat().st_mtime > 1


@pytest.mark.skipif(os.getuid() == 0, reason="root may read everything")
def test_what_nobody_may_read_is_named_and_not_in_the_copy(tmp_path):
    source, gaps = tmp_path / "app", []
    (source / "old").mkdir(parents=True)
    (source / "src").mkdir()
    for name in ("old/CMakeCache.txt", "src/a.c", "src/key"):
        (source / name).write_text("")
    (source / "old").chmod(0)
    (source / "src/key").chmod(0)
    (source / "gone").symlink_to("nowhere")   # A link is copied as it is.
    try:
        run_jobs.copy_source(SimpleNamespace(project=source, lacks=lambda code, message, **more: gaps.append((code, more))), tmp_path / "copy")
    finally:
        (source / "old").chmod(0o700)
    assert gaps == [("NOT_COPIED", {"count": 2, "at": ["old", "src/key"]})]
    assert sorted(str(path.relative_to(tmp_path / "copy")) for path in (tmp_path / "copy").rglob("*")) == ["gone", "src", "src/a.c"]


# Where a link leads that nobody can follow. Root may look into the closed folder of somebody else, and this stops root in the same way.
CLOSED = "x" * 300


@pytest.mark.parametrize("name", ["data", "src/part.c", "corpus", "tests", ".claude", ".git", "old/CMakeCache.txt"])
def test_a_link_into_a_closed_folder_ends_no_job(place, builds, name):
    """Such as one to the test data of somebody else. Each job asked what is there, and all that a person got was "Permission denied"."""
    if name == ".git":
        shutil.rmtree(place.app / name)
    (place.app / name).parent.mkdir(exist_ok=True)
    (place.app / name).symlink_to(CLOSED)
    for words in (["build"], ["build", "--compiler", "gcc16"], ["fuzz"]):
        builds(*words)
    if name not in (".git", "old/CMakeCache.txt"):   # A copy has neither.
        assert os.readlink(place.spt / "results/app/build-2/tree" / name) == CLOSED


def test_a_link_into_a_closed_folder_among_the_crashes_ends_no_replay(place, campaigns):
    """The program that was fuzzed can write one there."""
    (Path(campaigns("fuzz")["folder"]) / "output/results/fuzzing/evidence/crashes/two").symlink_to(CLOSED)
    assert campaigns("replay")["name"] == "replay 1.1"


class Choice:
    def __init__(self, program=None, picked=None):
        self.options, self.pick, self.say = {"program": program}, lambda _, __: picked, lambda _: None


@pytest.mark.parametrize(("program", "able", "chosen"), [
    (None, ["b/reader"], "b/reader"), ("reader", ["b/reader", "b/writer"], "b/reader"), ("b/reader", ["b/reader", "c/reader"], "b/reader"),
    ("/p/b/reader", ["b/reader", "c/reader"], "b/reader"), ("./reader", ["b/reader"], "b/reader")])
def test_the_program_is_found_by_its_name(program, able, chosen):
    assert run_jobs.choose(Choice(program), able, able, Path("/p")) == chosen


@pytest.mark.parametrize(("program", "able", "made", "code"), [
    (None, ["a", "b"], ["a", "b"], "WHICH_PROGRAM"), ("x", ["a"], ["a"], "WHICH_PROGRAM"), ("out/a", ["b/a"], ["b/a"], "WHICH_PROGRAM"), ("a", ["b/a", "c/a"], ["b/a", "c/a"], "WHICH_PROGRAM"),
    (None, [], ["a"], "NOT_FOR_FUZZER"), (None, [], [], "NOT_FOR_FUZZER")])
def test_without_one_program_a_program_gets_the_choices(program, able, made, code):
    with pytest.raises(run_record.Problem) as refused:
        run_jobs.choose(Choice(program), able, made, Path("/p"))
    assert refused.value.code == code and (code != "WHICH_PROGRAM" or refused.value.details["choices"] == able)
    if code == "WHICH_PROGRAM":
        assert run_jobs.choose(Choice(program, able[0]), able, made, Path("/p")) == able[0]


@pytest.fixture
def campaigns(place, monkeypatch):
    """Campaigns whose program is a text that says how it was built, because the stand-in has no compiler."""
    (place.app / "Makefile").write_text("all:\n")
    checkout(place.app)
    built = []

    def built_by(job, of, folder):
        line = job.options.get("command") or "make"
        built.append(line)
        (folder / "package").mkdir()
        (folder / "package" / run_jobs.fuzz_package.MANIFEST).write_text("{}")
        (folder / "package/app").write_text(f"{job.options['compiler']} {job.options['checks']} {line}")
        job.options["program"] = job.run.data["options"]["program"] = job.options.get("program") or "a/app"
        return folder / "package"
    monkeypatch.setattr(run_jobs, "fuzz_build", built_by)

    def fuzz(*words, **more):
        data = place.ask(*words, **more)["data"]
        folder = Path(data["folder"])
        if (folder / "state").is_dir():
            (folder / "state/campaign-state.json").write_text("{}")
            crash = folder / "output/results/fuzzing/evidence/crashes/one"
            crash.parent.mkdir(parents=True, exist_ok=True)
            crash.write_text("x")
        return data
    fuzz.built, fuzz.program = built, lambda data: (Path(data["folder"]) / "package/app").read_text()
    return fuzz


def test_a_campaign_that_is_done_again_with_a_change_is_built_with_it(place, campaigns):
    first = campaigns("fuzz")
    same = campaigns("again", "fuzz", "1")
    assert campaigns.program(same) == "gcc address make" and len(campaigns.built) == 1 and same["record"]["source"] == first["record"]["source"]
    other = campaigns("again", "fuzz", "1", "--compiler", "gcc16", "--checks", "none", "--", "./other.sh")
    assert campaigns.program(other) == "gcc16 none ./other.sh", "the record says what the program is not"
    # The source changed, and the program of a campaign that is done again is still that one. So today's source is not the one of it.
    (place.app / "Makefile").write_text("all: x\n")
    old = campaigns("again", "fuzz", "1")
    assert old["record"]["source"] == first["record"]["source"] and len(campaigns.built) == 2
    assert campaigns("fuzz")["name"] == "fuzz 5" and len(campaigns.built) == 3, "it went on with the program of an older source"


@pytest.fixture
def builds(place, monkeypatch):
    """Campaigns whose program is really built in a copy of the project, by a stand-in for make that reads config.h, or makes it if there is none, and writes version.h."""
    for name, text in {"Makefile": "all:\n", "reader.c": "int main(void) { return 0; }\n", ".gitignore": "*.h\n*.a\n*.o\n*.mk\nreader\nlog.txt\n", "config.h": "1", "deps/libready.a": "1"}.items():
        (place.app / name).parent.mkdir(exist_ok=True)
        (place.app / name).write_text(text)
    checkout(place.app)
    monkeypatch.setattr(run_jobs, "fuzzable", lambda path: True)
    place.acts(**{"make -j": '[ -e "$IN/config.h" ] || echo made > "$IN/config.h"; install -m 755 /bin/true "$IN/reader"; cat "$IN/config.h" "$IN/local.mk" "$IN"/deps/* >> "$IN/reader" 2> /dev/null; date +%N > "$IN/version.h"; echo made >> "$IN/../../built"',
                  "spt-fuzz-package": """mkdir "$IN/../work/package"; cp "$IN/reader" "$IN/../work/package/app"; echo '{"target": "app", "files": [{"path": "app"}]}' > "$IN/../work/package/fuzz-package.json" """})

    def go(*words):
        place.capsys.readouterr()
        assert run.main(list(words)) == 0
        said = " ".join(" ".join(place.capsys.readouterr()).split())
        newest = max(run_record.every(place.app), key=lambda one: one.data["started"])
        if (newest.folder / "state").is_dir():
            (newest.folder / "state/campaign-state.json").write_text("{}")
            crash = newest.folder / "output/results/fuzzing/evidence/crashes/one"
            crash.parent.mkdir(parents=True, exist_ok=True)
            crash.write_text("x")
        return newest.name, said
    return go


def test_an_edit_of_a_file_that_git_ignores_builds_again(place, builds):
    """A config.h that ./configure wrote is not in Git. After an edit of it, the campaign went on with the old program, and a replay said that the crash is still there."""
    assert builds("fuzz")[0] == "fuzz 1"
    name, said = builds("fuzz")
    assert name == "fuzz 1.2" and "The source is the same, so this goes on with fuzz 1" in said
    # Somebody builds the project itself, and runs something that writes a log.
    for path in ("deps/new.o", "log.txt", "reader"):
        (place.app / path).write_text("other")
    name, said = builds("fuzz")
    assert name == "fuzz 1.3", said
    name, said = builds("replay")
    assert name == "replay 1.1" and "The source is the same, so this takes the program of fuzz 1" in said
    (place.app / "config.h").write_text("2")
    name, said = builds("replay", "fuzz", "1")
    assert name == "replay 1.2" and "What is not as it was in fuzz 1: source (config.h). So this builds the program" in said
    (place.app / "version.h").write_text("other")   # Their own build writes the time in it, as the one for the fuzzer did.
    name, said = builds("fuzz")
    assert name == "fuzz 2" and "What is not as it was in fuzz 1: source (config.h, version.h). So this builds the program, and starts with the inputs that fuzz 1 found" in said
    (place.app / "local.mk").write_text("1")
    (place.app / "deps/libready.a").unlink()
    (place.app / "deps/libextra.a").write_text("1")
    (place.app / "version.h").write_text("3")   # This time it was there when the build began, and the build could have read it.
    name, said = builds("fuzz")
    assert name == "fuzz 3" and "source (deps/libextra.a, deps/libready.a, local.mk and 1 more)" in said
    assert (place.spt / "results/app/built").read_text().count("made") == 3, "one of them built nothing"
    # Two of one program differ in nothing, and two of different ones in this file.
    compared = place.ask("compare", "fuzz", "1", "fuzz", "1.2")["data"]
    assert [row["what"] for row in compared["differences"]] == []
    compared = place.ask("compare", "fuzz", "1", "fuzz", "2")["data"]
    assert [(row["what"], list(row["second"])) for row in compared["differences"] if row["what"] == "edits"] == [("edits", ["config.h", "deps/new.o", "version.h"])]


def test_an_edit_of_a_file_that_only_the_build_made_builds_again(place, builds):
    """A fresh checkout has no config.h yet. So its first edit went unseen, and the next job went on with the old program."""
    config = place.app / "config.h"
    config.unlink()
    assert builds("fuzz")[0] == "fuzz 1"
    config.write_text("made\n")   # As their own build makes it.
    name, said = builds("fuzz")
    assert name == "fuzz 1.2" and "The source is the same, so this goes on with fuzz 1" in said
    for number in (2, 3):
        config.write_text(f"edit {number}")
        name, said = builds("fuzz")
        assert name == f"fuzz {number}" and f"What is not as it was in fuzz {number - 1}: source (config.h). So this builds the program" in said
        assert f"edit {number}" in (place.spt / f"results/app/fuzz-{number}/package/app").read_bytes().decode("latin-1")
    assert builds("fuzz")[0] == "fuzz 3.2"


def test_other_inputs_to_start_with_are_taken(place, campaigns):
    """A campaign that went on left them out without a word, and its record named the folder."""
    (place.app / ".gitignore").write_text("seeds\n")   # So Git knows nothing of a new file there.
    checkout(place.app)
    assert [campaigns("fuzz")["name"] for _ in range(2)] == ["fuzz 1", "fuzz 1.2"]
    seeds, more = place.app / "seeds", place.folder / "more"
    for number, (file, words) in enumerate(((seeds / "one", ()), (seeds / "two", ()), (more / "one", ("--inputs", str(more)))), 2):
        file.parent.mkdir(exist_ok=True)
        file.write_text(str(file))
        found, line = campaigns("fuzz", *words), place.calls()[-1]
        assert found["name"] == f"fuzz {number}" and {"--corpus", "--from-campaign"} <= set(line), "it goes on without them"
        assert [row["path"] for row in found["record"]["inputs"]] == [str(file.parent)]
        assert campaigns("fuzz", *words)["name"] == f"fuzz {number}.2", "the same inputs start another campaign"
    assert campaigns("fuzz")["name"] == "fuzz 4.3", "a campaign with a folder that somebody named needs that name again"
    place.capsys.readouterr()
    assert run.main(["fuzz", "--inputs", str(seeds)]) == 0
    said = " ".join(" ".join(place.capsys.readouterr()).split())
    assert f"Starting with the inputs in {seeds}" in said and f"What is not as it was in fuzz 4: inputs in {seeds}. So this builds the program, and starts with the inputs that fuzz 4 found" in said


def test_what_git_cannot_say_builds_again_too(place, campaigns):
    """Such as a project without Git, or one with a file that this user can't read."""
    shutil.rmtree(place.app / ".git")
    campaigns("fuzz")
    place.capsys.readouterr()
    assert run.main(["fuzz"]) == 0 == run.main(["replay", "fuzz", "1"])
    said = " ".join(" ".join(place.capsys.readouterr()).split())
    assert "What is not as it was in fuzz 1: source, or nobody can say it. So this builds the program, and starts with the inputs that fuzz 1 found" in said
    assert "finished" in said and len(campaigns.built) == 3, said


def test_a_library_of_the_image_is_part_of_what_a_replay_is_built_from(place, campaigns, monkeypatch):
    campaigns("fuzz")
    assert campaigns("replay")["name"] == "replay 1.1" and len(campaigns.built) == 1
    image = run_jobs.build_image
    monkeypatch.setattr(run_jobs, "build_image", lambda project: {**image(project), "id": "sha256:" + "9" * 64})
    assert campaigns("replay")["name"] == "replay 1.2" and len(campaigns.built) == 2, "the crash can be gone with another library"


def test_two_programs_of_one_name_have_their_own_campaigns(place, campaigns):
    campaigns("fuzz", "a/app")
    assert campaigns("fuzz", "b/app")["name"] == "fuzz 2"
    assert campaigns("fuzz", "a/app")["name"] == "fuzz 1.2" and campaigns("fuzz", "app")["name"] == "fuzz 2.2"


def test_what_a_run_lacks_stays_with_it_and_with_its_program(place, campaigns, monkeypatch):
    """The gap was in the one answer that started the run. Who looked the next day read that an input crashes it no more, and not that a file of the build was missing."""
    build = run_jobs.fuzz_build

    def without_a_file(job, of, folder):
        job.lacks("NOT_COPIED", "x.c of --token=hunter2 is not in the copy", count=1, at=["x.c"])
        return build(job, of, folder)
    monkeypatch.setattr(run_jobs, "fuzz_build", without_a_file)
    campaigns("fuzz", "--", "make --token=hunter2")
    assert [gap["code"] for gap in place.ask("show", "fuzz", "1")["gaps"]] == ["NOT_COPIED", "NO_INPUTS"]
    for words, name, others in ((["fuzz"], "fuzz 1.2", []), (["replay"], "replay 1.1", []), (["again", "fuzz", "1"], "fuzz 2", ["NO_INPUTS"])):
        said = place.ask(*words)
        report = Path(said["data"]["folder"]) / "output/results" / ("replay-runner" if name.startswith("replay") else "fuzzing") / "tool-result.json"
        report.parent.mkdir(parents=True)
        report.write_text('{"findings": []}')
        shown = place.ask("show", *name.split())
        assert [gap["code"] for gap in said["gaps"]] == ["NOT_COPIED", *others] and shown["gaps"] == said["gaps"] and shown["status"] == "partial", name
        assert shown["data"]["result"]["text"].endswith(". Files that you can't read were not in the build"), name
    assert campaigns.built == ["make --token=hunter2"], "another build could have all files"
    assert not [path for path in place.spt.rglob(run_record.FILE) if "hunter2" in path.read_text()], "a gap has the secret of the command"
    place.capsys.readouterr()
    run.main(["show", "replay", "1.1"])
    assert "x.c of --token=*** is not in the copy" in " ".join(place.capsys.readouterr().out.split())


def test_what_is_missing_after_the_end_of_a_run_stays_with_it_too(place, monkeypatch):
    (place.app / "build.sh").write_text("")
    place.acts(build="exit 1")
    monkeypatch.setattr(run.repairs, "complete", lambda job: job.lacks("MISSING_IN_IMAGE", "nasm is missing", at=["nasm"]) or False)
    assert [gap["code"] for gap in place.ask("build", code=1)["gaps"]] == [gap["code"] for gap in place.ask("show", "build", "1")["gaps"]] == ["MISSING_IN_IMAGE"]


def test_a_gap_of_a_full_disk_ends_no_job(place, monkeypatch):
    (place.app / "build.sh").write_text("")
    save = run_record.Run.save

    def full(one):
        if one.data["gaps"] and not one.data["ended"]:
            raise OSError(28, "No space left on device")
        save(one)
    monkeypatch.setattr(run_record.Run, "save", full)
    job = run_jobs.Job("build", place.app, {}, say=lambda _: None)
    job.run = run_record.begin("build", place.app, options={"compiler": "gcc"}, images=[], gaps=job.gaps)
    job.lacks("LOG_CUT", "the log is not complete")
    job.run.end("finished", 0)
    assert [gap["code"] for gap in run_record.every(place.app)[0].data["gaps"]] == ["LOG_CUT"]


def test_a_replay_belongs_to_its_campaign(place, campaigns):
    campaigns("fuzz", "--", "./first.sh")
    assert campaigns("replay")["name"] == "replay 1.1"
    campaigns("fuzz", "--new", "--", "./second.sh")
    assert campaigns("again", "replay", "1.1")["name"] == "replay 1.2"
    assert campaigns("replay")["name"] == "replay 2.1" and len(campaigns.built) == 2
    place.ask("build", "--", "./third.sh")
    (place.app / "new.c").write_text("int a;\n")
    campaigns("replay", "fuzz", "1")
    assert campaigns.built[2:] == ["./first.sh"]


def test_a_replay_can_get_the_password_of_the_build_again(place, campaigns, monkeypatch):
    campaigns("fuzz", "--", "./b --password=Lindenblatt9")
    (place.app / "new.c").write_text("int a;\n")
    record = campaigns("replay", "--", "./b --password=Lindenblatt9")["record"]
    assert campaigns.built[-1] == "./b --password=Lindenblatt9" and record["options"]["command"] == "./b --password=***"


def test_a_campaign_that_is_done_again_starts_where_that_one_did(place, campaigns):
    first = campaigns("fuzz")
    (place.app / "new.c").write_text("int a;\n")
    assert campaigns("fuzz")["record"]["goes_on_from"] == first["record"]["id"]
    again = campaigns("again", "fuzz", "2")
    assert again["record"]["goes_on_from"] == first["record"]["id"] and "--from-campaign" in place.calls()[-1]
    run_jobs.shutil.rmtree(first["folder"])
    assert "START_GONE" in [gap["code"] for gap in place.ask("again", "fuzz", "2")["gaps"]]


# ---------------------------------------------------------------- what two runs can do to each other

def test_the_newest_command_that_somebody_gave_builds_for_the_fuzzer(place, campaigns, monkeypatch):
    monkeypatch.setattr(run_jobs, "fuzz_build", lambda *_: pytest.fail("not built"))
    place.ask("build", "--", "./first.sh")
    place.ask("build")
    assert run_jobs.last_command(place.app, ("fuzz", "build"))[0] == "./first.sh"
    (place.app / "a").write_text("")
    with run_record.alone("x"):   # A campaign that took it says so, and a later build then has the newer one.
        run_record.begin("fuzz", place.app, options={"command": "./first.sh", "command_from": "build 1", "compiler": "gcc", "checks": "none"}, images=[])
    place.ask("build", "--", "./second.sh")
    run_record.begin("fuzz", place.app, options={"command": "./first.sh", "command_from": "build 1", "compiler": "gcc", "checks": "none"}, images=[])
    assert run_jobs.last_command(place.app, ("fuzz", "build"))[0] == "./second.sh"
    place.ask("build", "--")
    assert run_jobs.last_command(place.app, ("fuzz", "build"))[0] == ""


def test_a_replay_that_is_done_again_with_another_command_is_built_with_it(place, campaigns):
    campaigns("fuzz")
    campaigns("replay")
    assert campaigns.built == ["make"]
    campaigns("again", "replay", "1.1", "--", "./other.sh")
    assert campaigns.built == ["make", "./other.sh"]
    campaigns("again", "replay", "1.2")
    assert campaigns("again", "replay", "1.1")["record"]["options"]["command"] == "" and len(campaigns.built) == 3


@pytest.mark.parametrize(("kind", "at"), [(3, 64), (3, 90000), (1, 64)])
def test_a_program_is_told_from_a_library_wherever_its_loader_is_named(kind, at):
    """GCC 16's linker puts that text behind the first pages."""
    data = bytearray(100000)
    run_record.struct.pack_into("<Q", data, 32, at)
    run_record.struct.pack_into("<HH", data, 54, 56, 1)
    run_record.struct.pack_into("<I", data, at, kind)
    assert run_jobs.starts(bytes(data)) == (kind == 3)


def test_another_compiler_gets_a_tree_and_the_project_stays_as_it_is(place, monkeypatch):
    """make takes what the first compiler made for up to date. To force it could also run rules that write over files of the person."""
    monkeypatch.setattr(run_record, "program", lambda path: {"sha256": "0" * 64, "build_id": None, "compilers": [], "bytes": 8} if str(path).endswith("/a") else None)
    (place.app / "Makefile").write_text("all:\n")
    (place.app / "x.c").write_text("")
    for name in ("x.o", "theirs.o"):
        (place.app / name).write_bytes(b"\x7fELF0000")
    os.mkfifo(place.app / "pipe")
    # The stand-in works where the project is mounted from.
    place.acts(**{"make -j": 'ls "$IN" > "$IN/seen"; printf "\\177ELF1111" > "$IN/a"; chmod +x "$IN/a"'})
    first = place.ask("build")["data"]["record"]
    assert first["options"]["in_tree"] is False and (place.app / "a").is_file() and not (place.spt / "results/app/build-1/tree").exists()
    before = {path: (path.lstat().st_mtime_ns, path.lstat().st_ino) for path in place.app.rglob("*")}
    other = place.ask("build", "--compiler", "gcc16")
    tree = Path(other["data"]["folder"]) / "tree"
    assert other["data"]["record"]["options"]["in_tree"] and [row["path"] for row in other["data"]["record"]["made"]] == ["a"] and (tree / "a").is_file()
    assert "x.o" not in (tree / "seen").read_text().split() and "theirs.o" in (tree / "seen").read_text().split()
    assert {path: (path.lstat().st_mtime_ns, path.lstat().st_ino) for path in place.app.rglob("*")} == before, "it changed the project"
    place.acts(**{"make -j": "true"})
    assert "NOTHING_BUILT" in [gap["code"] for gap in place.ask("build", "--compiler", "gcc16")["gaps"]]
    (place.app / "old").mkdir()
    (place.app / "old/CMakeCache.txt").write_text("")
    place.acts(**{"--build old": "exit 1"})
    gap = next(gap for gap in place.ask("build", "--compiler", "gcc16", "--", "cmake --build old", code=1)["gaps"] if gap["code"] == "CMAKE_FOLDER")
    assert gap["at"] == ["old"]


def test_parts_of_another_compiler_are_named(place):
    """A marker file lets make take old objects for done. Those that Git keeps belong to the project."""
    (place.app / "Makefile").write_text("all:\n")
    (place.app / ".gitignore").write_text("obj\n")
    (place.app / "x.c").write_text("")
    for name in ("obj/a.o", "x.o", "vendor/libz.a"):
        (place.app / name).parent.mkdir(exist_ok=True)
        (place.app / name).write_bytes(b"\x7fELF0000")
    checkout(place.app)
    subprocess.run(["git", "-C", str(place.app), "rm", "-q", "--cached", "x.o"], check=True)
    hook = place.folder / "hook"
    hook.write_text(f"#!/bin/sh\ntouch {place.folder}/ran\n")
    hook.chmod(0o755)
    subprocess.run(["git", "-C", str(place.app), "config", "core.fsmonitor", str(hook)], check=True)
    place.acts(**{"make -j": 'printf "\\177ELF1111" > "$IN/a"'})
    gaps = {gap["code"]: gap.get("at") for gap in place.ask("build", "--compiler", "gcc16")["gaps"]}
    assert gaps["NOT_BUILT_AGAIN"] == ["obj/a.o"] and "OBJECTS_LEFT_OUT" not in gaps and not (place.folder / "ran").exists()
    place.acts(**{"make -j": "exit 2"})
    gaps = {gap["code"]: gap.get("at") for gap in place.ask("build", "--compiler", "gcc16", code=1)["gaps"]}
    assert gaps["OBJECTS_LEFT_OUT"] == ["x.o"], "the build failed for what SPT left out, and nothing says so"
    said = place.ask("fuzz", code=2)
    assert "OBJECTS_LEFT_OUT" in [gap["code"] for gap in said["gaps"]], "a build for the fuzzer does not say it"


def test_your_own_command_never_builds_with_another_compiler_in_the_project(place):
    (place.app / "Makefile").write_text("all:\n")
    assert place.ask("build", "--compiler", "gcc16", "--", "make; mkdir -p build-spt")["data"]["record"]["options"]["in_tree"]
    (place.app / "build-spt/gcc").mkdir(parents=True)
    place.acts(**{"--build build-spt": "exit 1"})
    for words in (["--", "cmake --build build-spt/gcc"], []):   # Given, and then taken from the run before.
        gaps = place.ask("build", "--compiler", "gcc16", *words, code=1)["gaps"]
        assert [(gap["code"], gap["at"]) for gap in gaps if gap["code"] == "CMAKE_FOLDER"] == [("CMAKE_FOLDER", ["build-spt"])], "nothing says why the folder is missing"


def test_a_copy_that_was_cut_off_does_not_stay(place, monkeypatch):
    (place.app / "x.c").write_text("")
    for error in (KeyboardInterrupt(), OSError(28, "No space left on device")):
        monkeypatch.setattr(run_jobs, "aged", lambda folder, error=error: (_ for _ in ()).throw(error))
        with pytest.raises(type(error)):
            run_jobs.copy_source(SimpleNamespace(project=place.app), place.folder / "copy")
        assert not (place.folder / "copy").exists()


def test_no_folder_is_made_behind_a_link_of_the_project(place, monkeypatch):
    """The second step starts after commands of the project ran, which can put a link into the copy."""
    (place.app / "CMakeLists.txt").write_text("enable_testing()\n")
    spt, out = place.app / "spt-data", place.folder / "out"
    spt.mkdir()
    out.mkdir()
    monkeypatch.setattr(run_record.spt_folder, "current", lambda: spt)
    monkeypatch.setattr(run_jobs, "detected", lambda *_: [("Building", "one"), ("Testing", "two")])
    place.acts(one=f'mv "$IN/spt-data" "$IN/moved"; ln -s {out} "$IN/spt-data"')
    place.ask("build", "--compiler", "gcc16")
    assert not any(out.iterdir())


def test_a_copy_is_removed_as_a_whole_or_it_is_said(tmp_path):
    (tmp_path / "copy/closed/deep").mkdir(parents=True)
    (tmp_path / "copy/closed/deep/x").write_text("")
    (tmp_path / "other").mkdir(mode=0o500)
    (tmp_path / "copy/closed/link").symlink_to(tmp_path / "other")
    for name in ("closed/deep", "closed"):
        (tmp_path / "copy" / name).chmod(0o500)
    assert run_jobs.removed(tmp_path / "copy") and not (tmp_path / "copy").exists() and (tmp_path / "other").stat().st_mode & 0o777 == 0o500


def test_a_folder_of_the_run_inside_the_project_is_made_by_its_owner(tmp_path):
    place = tmp_path / "app/spt-data/results/app/fuzz-1"
    place.mkdir(parents=True)
    assert run_jobs.mounted(place, tmp_path / "app", tmp_path / "copy") == place and (tmp_path / "copy/spt-data/results/app/fuzz-1").is_dir()
    run_jobs.mounted(place, tmp_path / "app", tmp_path / "app")


def test_a_campaign_that_is_done_again_gives_no_command(place, campaigns):
    campaigns("fuzz")
    place.ask("build", "--", "./newer.sh")
    campaigns("again", "fuzz", "1")
    assert run_jobs.last_command(place.app, ("fuzz", "build"))[0] == "./newer.sh"


def test_it_says_if_the_project_took_another_compiler(place, monkeypatch):
    (place.app / "Makefile").write_text("all:\n")
    monkeypatch.setattr(run_jobs, "compiler_line", lambda of, path: "gcc (GCC) 16.2.1")
    made = [{"path": name, "sha256": "0" * 64, "build_id": None, "compilers": one, "bytes": 1} for name, one in (("good", ["GCC: (GNU) 8.5.0", "GCC: (GNU) 16.2.1"]), ("bad", ["GCC: (GNU) 8.5.0"]), ("none", []))]
    monkeypatch.setattr(run_record, "made_since", lambda *_: made)
    gap, = place.ask("build")["gaps"]
    assert gap["code"] == "OTHER_COMPILER" and gap["at"] == ["bad"]


def test_only_one_build_at_a_time(place):
    (place.app / "Makefile").write_text("all:\n")
    place.ask("build")
    with run_record.alone(f"build-{run_record.hashlib.sha256(str(place.app).encode()).hexdigest()[:12]}"):
        refused = place.ask("build", code=2)
    assert (refused["error"]["code"], refused["error"]["retry"]) == ("BUSY", "same") and len(place.ask("list")["data"]["runs"]) == 1
    place.ask("build")


def test_a_stop_before_the_start_is_no_success(place, monkeypatch):
    (place.app / "Makefile").write_text("all:\n")

    def stopped(_):
        raise KeyboardInterrupt
    monkeypatch.setattr(run_record, "source", stopped)
    assert place.ask("build", code=130)["error"]["code"] == "STOPPED"
    assert place.ask("list")["data"]["runs"] == []


def test_a_slip_in_a_command_does_not_stay(place):
    (place.app / "Makefile").write_text("all:\n")
    place.ask("build", "--", "./good.sh")
    place.acts(**{"./bda.sh": "exit 127"})
    place.ask("build", "--", "./bda.sh", code=1)
    place.ask("build")
    assert place.calls()[-1][-1] == "./good.sh"
    for words in (["build", "--"], ["build"]):   # Nothing after it gives the command up.
        place.ask(*words)
        assert place.calls()[-1][-1].startswith("make")


def test_compare_does_not_say_the_same_if_nobody_can_know(place):
    (place.app / "Makefile").write_text("all:\n")
    place.ask("build")
    place.ask("build")
    gap, = place.ask("compare", "build", "1", "2")["gaps"]
    assert gap["code"] == "SOURCE_UNKNOWN"
    place.capsys.readouterr()
    run.main(["compare", "build", "1", "2"])
    assert "same source" not in place.capsys.readouterr().out


def test_an_agent_gets_the_line_that_it_typed_without_its_secret(place, monkeypatch):
    (place.app / "Makefile").write_text("all:\n")
    (place.folder / "bin/docker").write_text("#!/bin/sh\necho permission denied while trying to connect >&2\nexit 1\n")
    monkeypatch.setattr(run_jobs.repairs.first_run, "in_sandbox", lambda: True)
    monkeypatch.setattr(run_jobs.repairs.first_run, "outside", lambda line: f"Type: {line}")
    monkeypatch.setattr(sys, "argv", ["/opt/spt/scripts/run.py", "build", "--json", "--", "make", "PASSWORD=Xq7-planted", "-j 2"])
    error = place.ask("build", "--", "make", code=2)["error"]
    assert error["code"] == "NO_DOCKER" and error["message"] == f"Type: spt run build --json -- make PASSWORD={run_record.HIDDEN} '-j 2'"
    monkeypatch.setattr(sys, "argv", ["/opt/spt/scripts/project_menu.py"])
    assert place.ask("build", "--", "make", code=2)["error"]["message"] == "Type: None"


def test_compare_says_if_nobody_looked_at_what_git_ignores(place):
    """With another config.h it said that both had the same source. Only a build for the fuzzer notes such a file."""
    def both():
        codes = [gap["code"] for gap in place.ask("compare", "build", "1", "2")["gaps"]]
        run.main(["compare", "build", "1", "2"])
        return codes, " ".join(place.capsys.readouterr().out.split())
    (place.app / "Makefile").write_text("all:\n")
    (place.app / ".gitignore").write_text("config.h\n")
    checkout(place.app)
    for _ in range(2):
        place.ask("build")
    codes, text = both()
    assert codes == [] and "Both were done with the same source, image, options and inputs." in text
    (place.app / "config.h").write_text("1")
    codes, text = both()
    assert codes == ["IGNORED_UNKNOWN"] and "the same files of Git, image, options and inputs. Build 1 did not look at the files that Git ignores" in text


def test_git_works_in_a_worktree_and_in_a_submodule(place):
    (place.app / "a").write_text("")
    checkout(place.app)
    git = ["git", "-c", "protocol.file.allow=always", "-c", "user.name=T", "-c", "user.email=t@example.test", "-C"]
    subprocess.run([*git, str(place.app), "worktree", "add", "-q", str(place.folder / "tree")], check=True)
    subprocess.run([*git, str(place.app), "submodule", "add", "-q", str(place.app), "lib"], check=True, capture_output=True)
    assert run_jobs.shared_git(place.folder / "tree") == place.app / ".git" and run_jobs.shared_git(place.app / "lib") == place.app / ".git/modules/lib"
    assert run_jobs.shared_git(place.app) is None
    # A project cannot name just any folder.
    (place.folder / "trap").mkdir()
    (place.folder / "trap/.git").write_text(f"gitdir: {place.app / '.git'}\n")
    assert run_jobs.shared_git(place.folder / "trap") is None


def test_a_full_disk_does_not_hang_a_job(place, monkeypatch):
    (place.app / "Makefile").write_text("all:\n")
    place.acts(**{"make -j": "seq 200000"})
    monkeypatch.setattr(run_jobs, "open", lambda path, *words, **more: open("/dev/full", "w", encoding="utf-8") if str(path).endswith(".log") else open(path, *words, **more), raising=False)
    assert "LOG_CUT" in [gap["code"] for gap in place.ask("build")["gaps"]]


# ---------------------------------------------------------------- scan, export and web

@pytest.mark.parametrize("kind", ["scan", "export"])
def test_ctrl_c_that_reaches_only_the_container_is_a_stop(place, kind):
    """In a terminal the key goes to the program in the container."""
    report = json.dumps({"error": {"code": "STOPPED", "message": "was stopped"}})
    if kind == "scan":
        place.acts(**{"run-secrets": f"echo '{report}' > {place.spt}/results/app/scan-1/output/secrets/job-report.json; exit 20"})
        answer = place.ask("scan", code=130)
    else:
        (place.app / "tool").write_bytes(b"\x7fELF" + bytes(100))
        target = place.spt / "exports/tool" / run_record.checksum(place.app / "tool")[:12]
        place.acts(**{"export-verbose": f"mkdir -p {target}; echo '{report}' > {target}/heartbeat.json; exit 1"})
        answer = place.ask("export", "tool", code=130)
    assert answer["error"]["code"] == "STOPPED" and answer["data"]["state"] == "stopped" and len(place.calls()) == 1
    if kind == "export":   # What the run before left says nothing about this one.
        place.acts(**{"export-verbose": "exit 2"})
        assert place.ask("export", "tool", code=1)["data"]["state"] == "failed"


def test_a_new_export_never_takes_a_name_that_is_there(place):
    program = place.app / "tool"
    program.write_bytes(b"\x7fELF" + bytes(100))
    first = place.spt / "exports/tool" / run_record.checksum(program)[:12]
    (first.parent / f"{first.name}-2").mkdir(parents=True)
    assert place.ask("export", "tool", "--new")["data"]["record"]["results"] == f"{first}-3"
    with run_record.alone(f"export-{first.name}"):
        assert place.ask("export", "tool", "--new", code=2)["error"]["code"] == "BUSY"
    with pytest.raises(SystemExit):
        run.main(["export", "tool", "--time", "20s"])


def test_the_settings_can_be_a_link_in_the_project_and_count_as_an_input(place):
    program = place.app / "tool"
    program.write_bytes(b"\x7fELF" + bytes(100))
    (place.app / "conf").mkdir()
    (place.app / "conf/spt.toml").write_text("[ghidra-export]\ncores = 1\n")
    (place.app / "spt.toml").symlink_to("conf/spt.toml")
    place.ask("export", "tool")
    place.ask("again", "export", "1")
    assert place.ask("compare", "export", "1", "2")["data"]["differences"] == []
    (place.app / "spt.toml").unlink()
    (place.folder / "private").write_text("a = 1\n")
    (place.app / "spt.toml").symlink_to(place.folder / "private")
    assert place.ask("export", "tool", "--new", code=2)["error"]["code"] == "BAD_SETTINGS"



def test_a_scan_without_data_is_not_called_clean(place):
    answer = place.ask("scan", code=20)
    assert answer["status"] == "partial" and [gap["at"] for gap in answer["gaps"] if gap["code"] == "NO_DATA"] == [["libraries"], ["packages"]]
    assert [words[-1] for words in place.calls()] == ["run-secrets", "run-sbom"] and "--init" not in place.calls()[0]


def test_without_a_terminal_the_gap_says_that_the_pack_has_the_data(place, monkeypatch):
    """An agent got only the page that says how to load it, and the pack was there all the time."""
    data = place.folder / "pack" / run.repairs.testing_pack.DATA
    data.parent.mkdir(parents=True)
    data.with_name(f"{data.name}.tar.gz.00").write_text("")
    (place.folder / "pack/spt-pack.sh").write_text("")
    monkeypatch.setattr(run.repairs.first_run, "recall", lambda: {"pack": str(place.folder / "pack")})

    def told():
        return {" in a terminal asks you, and then unpacks it from " in gap["message"] and str(place.folder / "pack") in gap["message"] for gap in place.ask("scan", code=20)["gaps"] if gap["code"] == "NO_DATA"}
    assert told() == {True}
    (place.spt / "vulnerability-data").mkdir()   # Unpacked and not whole: a question would not help.
    assert told() == {False}


def test_the_result_of_a_scan_counts_as_its_screens_do_and_names_what_it_found(place):
    """One secret in a file and in its commit was two, and a lockfile in the list was a package."""
    def secret(file, line, commit=""):
        return {"RuleID": "token", "File": file, "StartLine": line, "Commit": commit}
    shown = {
        "secrets/job-report.json": {"data": {"finding_count": 5}, "error": None},
        "secrets/results/secrets/raw/gitleaks.json": [secret("a.py", 2), secret("a.py", 2, "c1"), secret("a.py", 9, "c0"), secret("old.py", 1, "c1"), secret("old.py", 1, "c0")],
        "package-list/job-report.json": {"data": {"component_count": 3}, "error": None},
        "package-list/sbom/sbom.cyclonedx.json": {"components": [{"type": "library"}, {"type": "application"}, {"type": "file"}]}}
    place.ask("scan", code=20)
    one = run_record.every(place.app)[0]
    for name, data in shown.items():
        (one.output / name).parent.mkdir(parents=True, exist_ok=True)
        (one.output / name).write_text(json.dumps(data))
    for name, rows in [("libraries", ["lodash 4.17.15: slow", "lodash 4.17.15: worse"])]:
        (one.output / name).mkdir(exist_ok=True)
        (one.output / name / "job-report.json").write_text(json.dumps({"data": {"results": {"summary": {"total": len(rows)}, "findings": [{"title": row} for row in rows]}}, "error": None}))
    counts, text = run.of_scan(one)
    assert counts == {"secrets": 2, "libraries": 2, "package-list": 2}
    assert text == "2 possible secrets: a.py:2, old.py in an older commit, 2 vulnerabilities in lockfiles (OSV): lodash 4.17.15, packages not scanned, 2 packages listed"
    (one.output / "secrets/results/secrets/raw/gitleaks.json").write_text("{")
    assert run.of_scan(one)[0]["secrets"] == 5


def test_a_scan_takes_the_data_of_the_folder_that_spt_moved_to(place, monkeypatch):
    """SPT's folder can go to another place before a job. The scan then looked for its data in the old one."""
    old, new = place.spt, place.folder / "disk/spt-data"
    (new / "grype-db").mkdir(parents=True)
    (new / "grype-db/grype-db-manifest.json").write_text(json.dumps({"built": "2026-01-01T00:00:00Z", "archive_sha256": "b" * 64}))
    monkeypatch.setattr(run.repairs, "reach", lambda job, of: setattr(place, "spt", new))
    said = place.ask("scan", code=20)
    assert [row["path"] for row in said["data"]["record"]["data"]] == [str(new / "grype-db")] and str(old) not in json.dumps(said)
    assert [gap["at"] for gap in said["gaps"] if gap["code"] == "NO_DATA"] == [["libraries"]]


@pytest.mark.parametrize(("kind", "message", "said"), [
    ("replay", "These inputs did not finish in time. For more time, set --timeout", "These inputs did not finish in time"),
    ("replay", "The middle is not kept. For more, set --max-output-mb", "The middle is not kept"), ("scan", "Files that this user cannot read. Run with --user as their owner", "Files that this user cannot read"),
    ("fuzz", "It gets nowhere. Give it valid inputs with --corpus, such as those of your tests. Leave out a checksum", "It gets nowhere. Give it valid inputs with --inputs, such as those of your tests. Leave out a checksum"),
    ("fuzz", "It used 2 of 8 cores. --cores all takes more", "It used 2 of 8 cores. --cores all takes more"), ("scan", "See --help", "See --help")])
def test_a_tool_gives_no_advice_that_this_command_can_not_follow(kind, message, said):
    assert run.without_advice(kind, message) == said


def test_a_result_says_what_its_tools_did_not_read(place):
    """Each tool knew of it, and the answer of the run said only how many secrets there are."""
    def part(*gaps):
        report = {"data": {"finding_count": 0, "component_count": 1, "results": {"summary": {"total": 0}, "findings": []}}, "error": None, "gaps": gaps}
        return f"echo {shlex.quote(json.dumps(report))} > $IN/job-report.json"
    closed = {"code": "NOT_READABLE", "message": "Files or folders that this user cannot read. Run with --user as their owner", "count": 2, "at": ["old", "key"]}
    left, whole = {"code": "NOT_OPENED", "message": "Not opened", "count": 1, "at": ["x.whl"]}, {"code": "ARCHIVE_NOT_READ", "message": "Archives that were not read", "count": 1, "at": ["\x1b[2Ja.zip"]}
    place.acts(**{"run-secrets": part(closed, whole), "run-sbom": part(closed, left)})
    asked = place.ask("scan", code=20)
    for answer in (asked, place.ask("show", "scan", "1")):
        assert answer["status"] == "partial" and answer["data"]["result"]["text"].endswith(", 1 package listed. Not all could be read")
        said = {gap["code"]: gap["message"] for gap in answer["gaps"] if gap["code"] != "NO_DATA"}
        assert said == {"NOT_READABLE": "secrets, package-list: Files or folders that this user cannot read (2, such as old)", "ARCHIVE_NOT_READ": "secrets: Archives that were not read (\x1b[2Ja.zip)", "NOT_OPENED": "package-list: Not opened (x.whl)"}
    place.capsys.readouterr()
    run.main(["show", "scan", "1"])
    shown = " ".join(place.capsys.readouterr().out.split())
    assert "Files or folders that this user cannot read (2, such as old)" in shown and "\x1b[2J" not in shown, "the name of a file reached the terminal as it is"
    place.acts(**{"run-sbom": part(left)})
    assert not place.ask("scan", code=20)["data"]["result"]["text"].endswith("read"), "what a scan never opens was taken for a gap of this one"
    for damaged in ('[3, {}, {"code": 1}]', "5", "true", '"text"', '{"code": "X"}', "null"):
        place.acts(**{"run-sbom": f"echo '{{\"gaps\": {damaged}, \"data\": {{}}, \"error\": null}}' > $IN/job-report.json"})
        assert [(gap["code"], gap["at"]) for gap in place.ask("scan", code=20)["gaps"]] == [("NO_DATA", ["libraries"]), ("NO_DATA", ["packages"]), ("NOT_SCANNED", ["secrets"])], f"a damaged report ended it: {damaged}"


@pytest.mark.parametrize(("secrets", "sbom", "code"), [(10, 0, 10), (0, 30, 20), (1, 0, 20)])
def test_the_exit_code_of_a_scan_says_the_most_important(place, secrets, sbom, code):
    place.acts(**{"run-secrets": f"exit {secrets}", "run-sbom": f"exit {sbom}"})
    place.ask("scan", code=code)


def test_the_data_of_a_scan_is_in_its_record(place):
    grype, osv = place.spt / "grype-db", place.spt / "vulnerability-data/osv"
    for folder in (grype, osv / "osv-scanner/npm"):
        folder.mkdir(parents=True)
    (grype / "grype-db-manifest.json").write_text(json.dumps({"built": "2026-01-01T00:00:00Z", "archive_sha256": "b" * 64}))
    (osv / "metadata.json").write_text(json.dumps({"fetched_at": "2026-01-02T00:00:00Z"}))
    (osv / "osv-scanner/npm/all.zip").write_bytes(b"one")
    first = place.ask("scan")["data"]["record"]["data"]
    assert [(row["for"], row["version"]) for row in first] == [("libraries", "2026-01-02T00:00:00Z"), ("packages", "2026-01-01T00:00:00Z")] and first[1]["sha256"] == "b" * 64
    (osv / "osv-scanner/npm/all.zip").write_bytes(b"two")
    place.ask("scan")
    assert [row["what"] for row in place.ask("compare", "scan", "1", "2")["data"]["differences"]] == ["data libraries"]


def test_an_export_that_is_there_is_named_and_one_that_was_stopped_goes_on(place):
    program = place.app / "tool"
    program.write_bytes(b"\x7fELF" + bytes(100))
    target = place.spt / "exports/tool" / run_record.checksum(program)[:12]
    place.acts(**{"export-verbose": f"mkdir -p {target}; exit 1"})
    place.ask("export", "tool", code=1)
    place.acts(**{"export-verbose": f"echo '{{\"state\": \"complete\", \"counts\": {{\"function\": {{\"total\": 2}}}}, \"timeouts\": [], \"errors\": [], \"decompile_errors\": []}}' > {target}/manifest.json"})
    second = place.ask("export", "tool")["data"]
    assert second["name"] == "export 1.2" and "--resume" in place.calls()[-1] and second["result"]["counts"] == {"functions": 2, "missing": 0, "doubts": []}
    # What the export says about itself is in the answer: a count alone looks whole.
    about = json.loads((target / "manifest.json").read_text())
    (target / "manifest.json").write_text(json.dumps({**about, "runs": [{"analysis": {"cut_by": "stop"}}, {"analysis": None}]}))
    (target / "check.json").write_text(json.dumps({"findings": [{"level": "doubts", "text": "1 function stops early."}]}))
    result = place.ask("show", "export", "1.2")["data"]["result"]
    assert result["counts"]["doubts"] == [run.STOPPED, "1 function stops early."] and "1 function stops early." in result["text"]
    count = len(place.calls())
    assert place.ask("export", "tool")["data"]["name"] == "export 1.2" and len(place.calls()) == count, "it exported again"
    third = place.ask("export", "tool", "--new")["data"]
    assert third["name"] == "export 2" and third["record"]["results"] == f"{target}-2"
    program.write_bytes(b"\x7fELF" + bytes(101))
    assert str(target) not in place.ask("export", "tool")["data"]["record"]["results"], "another program got the export of this one"


@pytest.mark.parametrize(("package", "command"), [
    ({"devDependencies": {"vitest": "1"}, "scripts": {"test": "x"}}, "vitest"), ({"scripts": {"test": "node --test"}}, "npm"),
    ({"scripts": {"test": "playwright test"}}, None), ({"scripts": {"test": 'echo "Error: no test specified" && exit 1'}}, None), ({"scripts": ["x"]}, None), ({}, None)])
def test_the_unit_tests_of_a_web_app(package, command):
    found = run_jobs.unit_tests(package)
    assert found is None if command is None else command in found[0]


# ---------------------------------------------------------------- the list, and what is asked

def test_the_list_is_quick_with_a_thousand_runs(place):
    first = run_record.begin("build", place.app, options={"compiler": "gcc", "command": None}, images=[])
    first.end("finished", 0)
    for number in range(2, 1001):
        folder = first.folder.with_name(f"build-{number}")
        (folder / "output").mkdir(parents=True)
        (folder / "run.json").write_text(json.dumps({**first.data, "number": str(number), "id": f"{number:08d}-0000-4000-8000-000000000000", "results": str(folder / "output")}))
    begun = time.monotonic()
    assert run.main(["list", "--json"]) == 0
    seconds = time.monotonic() - begun
    found = json.loads(place.capsys.readouterr().out)["data"]["runs"]
    assert len(found) == 1000 and found[-1]["name"] == "build 1000" and seconds < 5, seconds


def test_a_person_sees_how_far_a_slow_drive_is(place, monkeypatch):
    for _ in range(3):
        run_record.begin("build", place.app, options={"compiler": "gcc", "command": None}, images=[]).end("finished", 0)
    now = iter(range(10 ** 6))
    monkeypatch.setattr(run_record.time, "monotonic", lambda: next(now))   # Each run takes a second.
    monkeypatch.setattr(run_record, "together", lambda look, things, tell=None: [(look(one), tell and tell(number, len(things)))[0] for number, one in enumerate(things, 1)])
    place.capsys.readouterr()
    for person, words in [(False, []), (True, ["--json"])]:
        monkeypatch.setattr(run.sys.stderr, "isatty", lambda person=person: person)
        assert run.main(["list", *words]) == 0 and not place.capsys.readouterr().err, "a script got it"
    assert run.main(["list"]) == 0
    runs, results = place.capsys.readouterr().err.split(f"\r{'':60}\r")[:2]
    assert runs == "\r  2 of 3 runs read" and results == "\r  2 of 3 results read"


def test_the_list_shows_what_is_gone_and_what_is_damaged(place):
    (place.app / "Makefile").write_text("all:\n")
    for _ in range(3):
        place.ask("build")
    results = place.spt / "results/app"
    run_jobs.shutil.rmtree(results / "build-1")
    run_jobs.shutil.rmtree(results / "build-2/output")
    (results / "build-3/run.json").write_text("{")
    found = {one["name"]: one for one in place.ask("list")["data"]["runs"]}
    assert set(found) == {"build 2", "build 3"} and "not in" in found["build 2"]["problem"] and found["build 3"]["state"] == "damaged"
    assert run.main(["list"]) == 0 and "damaged" in place.capsys.readouterr().out
    assert place.ask("show", "build", "3", code=2)["error"]["code"] == "RECORD_UNREADABLE"


@pytest.mark.parametrize("words", [["biuld"], ["build", "--compiler", "tcc"], ["fuzz", "--time", "soon"], ["scan", "extra"], ["build", "--comp", "gcc"], ["export"]])
def test_a_wrong_call_starts_nothing(place, words):
    place.acts(lacks={"web": "biuld", "build": "biuld"})
    try:
        ended = run.main([*words, "--json"])
    except SystemExit as stop:
        ended = stop.code
    answer = answers.check(json.loads(place.capsys.readouterr().out))
    assert ended == (125 if words == ["biuld"] else 2) and answer["error"]["code"] == "INVALID_ARGUMENTS" and not place.calls()


def test_every_word_of_the_overview_is_a_command_and_has_help(capsys):
    named = re.findall(r"^  spt run ([a-z]+)", run.HELP, re.MULTILINE)
    assert set(named) - {"npm"} == set(run.names())
    for name in [*run.names(), "command"]:
        try:
            assert run.main([name, "--help"]) == 0
        except SystemExit as stop:
            assert stop.code == 0
        assert f"spt run {name if name != 'command' else 'YOUR COMMAND'}" in capsys.readouterr().out


def test_a_live_page_goes_on_for_a_program_until_it_is_stopped(place, monkeypatch):
    (place.app / "index.html").write_text("")
    asked = []
    monkeypatch.setattr(run_jobs, "answers_now", lambda address: asked.append(address) or True)
    place.acts(**{"--strictPort": f"printf '\\033[32m  Local:   http://localhost:5173/app/\\n' > {place.spt}/results/app/web-1/output/live.log"})
    about = place.ask("web", "--live")["data"]
    monkeypatch.setattr(run_record, "process", lambda pid=None: {"pid": 2, "started": 1} if pid is None else None)   # The command is gone.
    port = re.search(r"127\.0\.0\.1:(\d+):5173", " ".join(place.calls()[-1]))[1]
    assert about["state"] == "running" and about["result"]["counts"] == {"address": f"http://127.0.0.1:{port}/app/", "stop": f"spt run stop web 1 --project {place.app}"} and asked[0].endswith("/app/")
    asking, page, door = place.calls()
    assert asking[asking.index("--network") + 1] == "none"
    assert page[page.index("--network") + 1] == "none" and "-p" not in page and str(place.app) not in " ".join(door), "the project's code has a network"
    assert place.ask("list")["data"]["runs"][0]["state"] == "running"
    # A second one shows the same page, and the project can be built and tested meanwhile.
    assert place.ask("web", "--live")["data"]["name"] == "web 1" and len(place.calls()) == 3
    assert run_jobs.is_live(run_record.read(place.spt / "results/app/web-1"), place.app)
    place.ask("build", "--", "true")
    done = place.ask("stop")["data"]
    assert (done["name"], done["state"], done["result"]["counts"]) == ("web 1", "finished", {})
    assert place.ask("stop", "web", "1")["data"]["state"] == "finished" and place.ask("stop", code=2)["error"]["code"] == "NOTHING_RUNS"
    # Its record says that it ended, and Docker has a container of it all the same.
    for words in ((), ("web", "1")):
        (place.folder / "boxes").write_text(about["record"]["id"])
        assert place.ask("stop", *words)["data"]["name"] == "web 1" and not (place.folder / "boxes").exists()


@pytest.fixture
def with_api(place, monkeypatch):
    """An app whose settings name the APIs that the test writes, and a home of its own. Gives back a function: the live page's answer and its containers."""
    (place.app / "index.html").write_text("")
    monkeypatch.setenv("HOME", str(place.folder))
    monkeypatch.setattr(run_guard, "home", lambda: place.folder)
    monkeypatch.setattr(run_jobs, "answers_now", lambda address: True)
    monkeypatch.setattr(run_jobs.live_api.browser_tests, "network", lambda address: ["--network", "shop"] if "backend" in address else ["--network", "host"])

    def ask(*named, number=1, person=None):
        monkeypatch.setattr(run_guard, "person", lambda: person is not None)
        picks = []
        made = run_jobs.Job.__init__

        def terminal(self, *given, **more):
            made(self, *given, **more)
            self.pick, self.quiet = (lambda question, _: picks.append(question) or person), person is None
        monkeypatch.setattr(run_jobs.Job, "__init__", terminal)
        before = len(place.calls())
        place.acts(**{"/asked/asked.json": f"echo '{json.dumps(named)}' > {place.spt}/results/app/web-{number}/asked/asked.json",
                      "--strictPort": f"printf '  Local:   http://localhost:5173/\\n' > {place.spt}/results/app/web-{number}/output/live.log"})
        answer = place.ask("web", "--live")
        # The command is gone. Otherwise a stop would end this test.
        monkeypatch.setattr(run_record, "process", lambda pid=None: {"pid": 2, "started": 1} if pid is None else None)
        return answer, place.calls()[before:], picks
    return ask


def test_a_live_page_reaches_the_apis_of_its_settings_once_a_person_said_yes(place, with_api):
    answer, (_, page, *joins, door), picks = with_api("http://localhost:8000", "ws://backend:9000/live", person="Yes")
    assert len(picks) == 1 and "http://localhost:8000 and http://backend:9000" in picks[0], "the person did not see each address"
    assert answer["data"]["record"]["reaches"] == {"joined": ["http://localhost:8000", "http://backend:9000"], "not_joined": []} and not answer["gaps"]
    assert [one[one.index("--network") + 1] for one in (page, *joins)] == ["none", "host", "shop"], "only what joins the page has a network"
    assert not [one for one in (*joins, door) if str(place.app) in " ".join(one)], "the project's code has a network"
    reaches = next(one for one in page if one.startswith("SPT_REACHES="))
    assert json.loads(reaches.partition("=")[2]) == {"localhost:8000": "/door/api-0", "backend:9000": "/door/api-1"}
    place.ask("stop")
    # From now on an agent starts it with them, and nobody is asked.
    answer, calls, picks = with_api("http://localhost:8000", "http://backend:9000", number=2)
    assert len(calls) == 5 and not picks and not answer["gaps"]


@pytest.mark.parametrize("changed", ["http://localhost:8001", "http://127.0.0.1:8000", "https://localhost:8000", "http://elsewhere.example.test:8000"])
def test_an_agent_cannot_add_an_api(place, with_api, changed):
    with_api("http://localhost:8000", person="Yes")
    place.ask("stop")
    # An agent can write into SPT's results folder and into the project, and neither counts.
    record = next(place.spt.glob("results/app/web-1/*.json"))
    told = json.loads(record.read_text())
    told["reaches"] = {"joined": [changed], "not_joined": []}
    record.write_text(json.dumps(told))
    (place.app / ".config/spt").mkdir(parents=True)
    (place.app / ".config/spt/live-apis.json").write_text(json.dumps({str(place.app): [changed]}))
    answer, calls, _ = with_api("http://localhost:8000", changed, number=2)
    assert answer["data"]["record"]["reaches"] == {"joined": ["http://localhost:8000"], "not_joined": [changed]}
    gap, = answer["gaps"]
    assert gap["code"] == "API_NOT_ALLOWED" and changed in gap["message"] and f"spt run web --live --project {place.app}" in gap["message"]
    assert len(calls) == 4 and not [one for one in calls[1:] if changed in " ".join(one)]


def test_the_yes_is_for_one_folder(place, with_api, monkeypatch):
    with_api("http://localhost:8000", person="Yes")
    place.ask("stop")
    assert run_guard.reached() == {str(place.app): ["http://localhost:8000"]}
    place.app.rename(place.folder / "moved")
    place.app.mkdir()
    (place.folder / "moved/index.html").rename(place.app / "index.html")
    monkeypatch.chdir(place.app)
    (place.folder / ".config/spt/live-apis.json").write_text(json.dumps({str(place.folder / "moved"): ["http://localhost:8000"]}))
    answer, calls, _ = with_api("http://localhost:8000", number=2)
    assert [one["code"] for one in answer["gaps"]] == ["API_NOT_ALLOWED"] and len(calls) == 3


def test_a_no_starts_the_page_without_its_api_and_a_person_is_asked_again(place, with_api):
    answer, calls, _ = with_api("http://localhost:8000", person="No")
    assert answer["data"]["state"] == "running" and len(calls) == 3 and run_guard.reached() == {}
    # The same page would only be shown again, so it is ended first.
    answer, calls, picks = with_api("http://localhost:8000", number=2, person="Yes")
    assert answer["data"]["name"] == "web 2" and len(picks) == 1 and len(calls) == 4


def test_settings_that_never_end_leave_the_page_without_an_api(place, with_api, monkeypatch, capsys):
    acts = place.acts
    monkeypatch.setattr(place, "acts", lambda **found: acts(**found | {"/asked/asked.json": "exit 124"}))
    answer, (asking, *rest), picks = with_api("http://localhost:8000", person="Yes")
    assert asking[asking.index("timeout"):][:4] == ["timeout", "-k", "5", "60"] and len(rest) == 2 and not picks
    assert answer["data"]["state"] == "running" and answer["data"]["record"]["reaches"] == {"joined": [], "not_joined": []}
    assert [one["code"] for one in answer["gaps"]] == ["API_NOT_READ"] and "within 60 seconds" in answer["gaps"][0]["message"]


def test_the_code_of_the_project_cannot_write_where_spt_does(place, with_api):
    _, (asking, page, *_), _ = with_api("http://localhost:8000", person="Yes")
    run = place.spt / "results/app/web-1"
    assert (run / "reach.cjs").read_text() == live_api.REACH
    for words in (asking, page):
        written = [re.search(r'"source=([^"]*)"', one)[1] for one in words if one.startswith("type=bind") and not one.endswith(",readonly")]
        assert str(run) not in written and str(run / "reach.cjs") not in written
    assert not [one for one in asking if "door" in one]


def test_what_the_settings_say_is_not_taken_on_trust(tmp_path):
    asked = tmp_path / "asked.json"
    asked.write_text(json.dumps(["http://LOCALHOST:8000/api", "http://localhost:8000", "ws://[::1]:7", "https://api.example.test", "ftp://a:1", "http://-x y:1", "http://a:99999", 5, None]))
    assert live_api.named(asked) == ["http://localhost:8000", "http://[::1]:7", "https://api.example.test:443"]
    assert [live_api.key(one) for one in live_api.named(asked)] == ["localhost:8000", "::1:7", "api.example.test:443"]
    for text in ("{}", "no JSON", "3"):
        asked.write_text(text)
        assert live_api.named(asked) == []
    (tmp_path / "other").write_text('["http://a:1"]')
    asked.unlink()
    asked.symlink_to(tmp_path / "other")
    assert live_api.named(asked) == [], "it follows a link of the project"
    for text in ("[]", "null", '{"a": 1}', "no JSON"):
        (tmp_path / ".config/spt").mkdir(parents=True, exist_ok=True)
        (tmp_path / ".config/spt/live-apis.json").write_text(text)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(run_guard, "home", lambda: tmp_path)
            assert run_guard.reached() == {}


def test_a_live_page_that_does_not_start_says_why(place):
    (place.app / "index.html").write_text("")
    place.acts(**{"--strictPort": f"echo 'Error: no such plugin' > {place.spt}/results/app/web-1/output/live.log; rm {place.folder}/boxes"})
    answer = place.ask("web", "--live", code=2)
    assert answer["error"]["code"] == "NO_LIVE_PAGE" and "no such plugin" in answer["error"]["message"] and answer["data"]["state"] == "failed"
    (place.app / "index.html").unlink()
    (place.app / "playwright.config.js").write_text("")
    assert place.ask("web", "--live", code=2)["error"]["code"] == "NO_PAGE"


def test_a_folder_without_a_web_app_gets_the_line_that_makes_one(place):
    """Somebody starts a new app. The line is for a shell, whatever folder it is in."""
    said = place.ask("web", code=2)["error"]
    assert said["code"] == "NO_WEB_PROJECT" and place.ask("list")["data"]["runs"] == []
    subprocess.run(["bash", "-c", said["message"][said["message"].index("cp -R"):]], cwd="/", check=True)
    assert {"package.json", "index.html", "src", "e2e"} <= {one.name for one in place.app.iterdir()}


def test_the_line_for_a_new_app_is_not_there_if_it_would_overwrite_something(place):
    (place.app / "package.json").write_text('{"dependencies": {"express": "*"}}')
    said = place.ask("web", code=2)["error"]
    assert said["code"] == "NO_WEB_PROJECT" and "cp -R" not in said["message"]


def test_a_project_can_have_a_web_app_in_it(place, monkeypatch):
    (place.app / ".git").mkdir()
    (place.app / "site/src").mkdir(parents=True)
    (place.app / "site/index.html").write_text("")
    monkeypatch.chdir(place.app / "site/src")
    args = run.argparse.Namespace(project=None)
    assert run.project_of(args) == place.app and run.project_of(args, "web") == place.app / "site"
    run_record.begin("web", place.app / "site", options={}, images=[])
    assert [one["name"] for one in place.ask("list")["data"]["runs"]] == ["web 1"]


# ---------------------------------------------------------------- a bug for somebody without SPT

def crashed(place, data, source="reader.c", number="aaaa"):
    """What the fuzzer's image leaves of one bug in a run: the finding, the input, the log and the program."""
    folder = Path(data["folder"])
    job = folder / "output/results/fuzzing"
    log = (f"==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000160 at pc 0x40 bp 0x7f sp 0x7f\nWRITE of size 4 at 0x602000000160 thread T0\n"
           f"    #0 0x4035d6 in level {place.app}/{source}:2\n    #1 0x40359a in parse {place.app}/reader.c:6\n    #2 0x4030bd in main {place.app}/reader.c:9\n").encode()
    (job / "raw").mkdir(parents=True, exist_ok=True)
    (job / f"raw/crash-{number}.log").write_bytes(log)
    sys.path.insert(0, str(ROOT / "commands"))
    import crash_report
    case = f"evidence/crashes/crash-1-{number}"
    (job / case).parent.mkdir(parents=True, exist_ok=True)
    (job / case).write_bytes(number.encode())
    findings = crash_report.log_findings(crash_report.parse_log(log), number, log=f"raw/crash-{number}.log", saved_input=case)
    (job / "normalized").mkdir(exist_ok=True)
    (job / "normalized/crashes.json").write_text(json.dumps({"crashes": [{"path": f"/artifacts/results/fuzzing/{case}", "sha256": number, "kind": "crash"}]}))
    (job / "tool-result.json").write_text(json.dumps({"findings": findings}))
    for name in ("bin/app", "lib/libx.so"):
        (folder / "package" / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / "package" / name).write_text(name)
    (folder / "package/fuzz-package.json").write_text(json.dumps({"target": "bin/app", "built_on": {"glibc": "2.28"}, "files": [{"path": "bin/app"}, {"path": "lib/libx.so"}]}))
    return job


READER = "int level(int *a) {\n    return a[1] = 7;\n}\n\nint parse(int *a) {\n    return level(a);\n}\n\nint main(void) { return parse(0); }\n"


def test_a_ticket_has_all_that_somebody_without_spt_needs(place, campaigns):
    (place.app / "reader.c").write_text(READER)
    checkout(place.app)
    data = campaigns("fuzz")
    subprocess.run(["git", "-C", str(place.app), "remote", "add", "origin", "https://me:Lindenblatt9@git.example.test/team/app.git"], check=True)
    crashed(place, data)
    said = place.ask("ticket")["data"]
    one, = said["tickets"]
    assert (said["run"], one["file"], one["line"]) == ("fuzz 1", "reader.c", 2)
    page = Path(one["page"]).read_text()
    for wanted in ("- Program: app, commit ", "- Source: https://git.example.test/team/app.git\n", "The program wrote 4 bytes at once there.", "- parse (reader.c:6)\n- main (reader.c:9)\n",
                   "> 2      return a[1] = 7;", "> 6      return level(a);", "1 is right here", "spt-qa-native:9.9.9", "glibc 2.28 or newer",
                   "  LD_LIBRARY_PATH=program/lib program/bin/app input/*\n", "See line 1 of log.txt.", "A normal build was not tried", "nobody checked"):
        assert wanted.lower() in page.lower(), wanted
    assert str(place.folder) not in page and "Lindenblatt9" not in page and "evidence/" not in page and "raw/" not in page
    with tarfile.open(one["files"]) as archive:
        assert sorted(archive.getnames()) == ["input/crash", "log.txt", "program/bin/app", "program/fuzz-package.json", "program/lib/libx.so"]
        assert str(place.app).encode() not in archive.extractfile("log.txt").read()
        assert archive.extractfile("input/crash").read() == b"aaaa" and archive.getmember("program/bin/app").mode == 0o755
    # Again it is the same one, and what a person wrote into it stays.
    assert place.ask("ticket", "fuzz", "1")["data"]["tickets"] == [one]
    Path(one["page"]).write_text("mine")
    other, = place.ask("ticket")["data"]["tickets"]
    assert Path(one["page"]).read_text() == "mine" and Path(other["page"]).read_text() == page and sorted(path.name for path in Path(one["page"]).parents[1].iterdir()) == [Path(one["page"]).parent.name, Path(other["page"]).parent.name]


def test_a_ticket_brings_no_file_that_only_the_program_named(place, campaigns):
    """The log and the package come from a container that runs the project's own code, and the ticket goes to other people."""
    (place.app / "reader.c").write_text(READER)
    (place.app / ".env").write_text("x\nkey=Lindenblatt9\n")
    (place.folder / "secret.c").write_text("x\nLindenblatt9\n")
    data = campaigns("fuzz")
    (place.app / ".gitignore").write_text("settings_local.py\n")
    (place.app / "settings_local.py").write_text("x\nkey='Lindenblatt9'\n")
    for source in (".env", "../secret.c", "settings_local.py", "link.c"):
        if source == "link.c":
            (place.app / "link.c").symlink_to(place.folder / "secret.c")
            data = campaigns("fuzz", "--new")
        crashed(place, data, source)
        one, = place.ask("ticket", *data["name"].split())["data"]["tickets"]
        assert "Lindenblatt9" not in Path(one["page"]).read_text() and (one["file"] or "").endswith(source.rpartition("/")[2])
    package = Path(data["folder"]) / "package"
    (package / "bin/app").unlink()
    (package / "bin/app").symlink_to(place.folder / "secret.c")
    assert place.ask("ticket", *data["name"].split(), code=2)["error"]["code"] == "NOT_WRITTEN"
    (package / "bin/app").unlink()
    (package / "bin").rmdir()
    (place.folder / "app-bin").mkdir()
    (place.folder / "app-bin/app").write_text("Lindenblatt9")
    (package / "bin").symlink_to(place.folder / "app-bin")
    assert place.ask("ticket", *data["name"].split(), code=2)["error"]["code"] == "NOT_WRITTEN"
    assert not [path for path in (Path(data["folder"]) / "tickets").iterdir() if path.name.startswith(".")]


def test_a_finding_can_not_name_a_folder_and_a_bad_one_keeps_no_other_out(place, campaigns):
    (place.app / "reader.c").write_text(READER)
    data = campaigns("fuzz")
    job = crashed(place, data)
    good = json.loads((job / "tool-result.json").read_text())["findings"][0]
    victim = place.folder / "victim"
    victim.mkdir()
    (victim / "mine").write_text("x")
    (Path(data["folder"]) / "tickets").mkdir()
    bad = {**good, "partial_fingerprints": {}, "id": f"./{'../' * 12}{str(victim).lstrip('/')}"}
    (job / "tool-result.json").write_text(json.dumps({"findings": ["text", {**good, "partial_fingerprints": "x"}, {**good, "partial_fingerprints": {"a": ["x"]}, "raw_source": []}, bad, {**good, "partial_fingerprints": {"a": "b"}, "evidence": {"file": "raw/none.log"}}, good]}))
    answer = place.ask("ticket")
    assert (victim / "mine").is_file() and len(answer["data"]["tickets"]) == 2 and [gap["code"] for gap in answer["gaps"]] == ["NOT_WRITTEN"]
    assert all(Path(one["page"]).parent.parent == Path(data["folder"]) / "tickets" for one in answer["data"]["tickets"])


def test_a_source_that_changed_is_not_shown_as_that_of_the_crash(place, campaigns):
    (place.app / "reader.c").write_text(READER)
    checkout(place.app)
    data = campaigns("fuzz")
    job = crashed(place, data)
    (place.app / "reader.c").write_text("/* new */\n" + READER)   # An edit in no commit.
    page = Path(place.ask("ticket")["data"]["tickets"][0]["page"]).read_text()
    (job / "tool-result.json").write_text('{"findings": 7}')
    assert place.ask("ticket", code=2)["error"]["code"] == "NO_BUGS"
    assert "return a[1]" not in page and "reader.c:2" in page


@pytest.mark.parametrize("mark", ["--skip-worktree", "--assume-unchanged"])
def test_an_edit_that_git_was_told_to_overlook_is_fuzzed_and_stays_out_of_a_ticket(place, campaigns, mark):
    """Git does not name such an edit, and somebody can have a password in it that nobody else may see."""
    (place.app / "reader.c").write_text(READER)
    checkout(place.app)
    first = campaigns("fuzz")
    subprocess.run(["git", "-C", str(place.app), "update-index", mark, "reader.c"], check=True)
    (place.app / "reader.c").write_text(READER.replace("= 7", '= "Lindenblatt9"[0]'))
    second = campaigns("fuzz")
    assert (first["name"], second["name"], len(campaigns.built)) == ("fuzz 1", "fuzz 2", 2), "it went on with the program without the edit"
    crashed(place, second)
    one, = place.ask("ticket")["data"]["tickets"]
    page = Path(one["page"]).read_text()
    assert (one["file"], one["line"]) == ("reader.c", 2) and "with edits that are in no commit: reader.c\n" in page and "return level(a);" not in page
    assert "Lindenblatt9" not in page


def test_a_ticket_shows_no_edit_that_only_a_size_and_a_time_tell(place, campaigns):
    """What Git keeps of a file with a filter is not what is in it, so nobody can say which of its lines are in no commit."""
    (place.app / "reader.c").write_text(READER)
    (place.app / ".gitattributes").write_text("reader.c filter=seal\n")
    checkout(place.app)
    (place.app / "reader.c").write_text(READER.replace("= 7", '= "Lindenblatt9"[0]'))
    crashed(place, campaigns("fuzz"))
    page = Path(place.ask("ticket")["data"]["tickets"][0]["page"]).read_text()
    assert "Lindenblatt9" not in page and "with edits that are in no commit: reader.c\n" in page


def test_a_campaign_without_a_bug_gets_no_ticket(place, campaigns):
    assert place.ask("ticket", code=2)["error"]["code"] == "NO_BUGS"
    campaigns("fuzz")
    assert place.ask("ticket", "fuzz", "1", code=2)["error"]["code"] == "NO_BUGS"
    place.ask("build")
    assert place.ask("ticket", "build", "1", code=2)["error"]["code"] == "NO_CAMPAIGN"


@pytest.mark.parametrize(("address", "told"), [
    ("https://me:word@git.example.test/a/b.git?token=x#y", "https://git.example.test/a/b.git"), ("ssh://git@git.example.test:22/a.git", "ssh://git.example.test:22/a.git"),
    ("git@git.example.test:a/b.git", "git@git.example.test:a/b.git"), ("/home/me/b.git", None), ("file:///srv/b.git", None), ("me:word@host:a/b", None), ("ghp_abc@host:a/b.git", None), ("C:/Users/me/b", None), ("https://x y/", None), ("ext::sh -c x", None)])
def test_the_address_of_a_repository_has_no_password(address, told):
    assert run.tickets.origin.shown(address) == told


def test_a_bug_that_a_campaign_finds_again_is_not_told_as_new(place, campaigns):
    """After a kill, AFL++ saves crashes again that the campaign had already."""
    (place.app / "reader.c").write_text(READER)
    first = campaigns("fuzz")
    crashed(place, first, number="1")
    again, last = campaigns("fuzz"), campaigns("fuzz")
    crashed(place, again, number="2")
    crashed(place, last, number="3", source="other.c")
    said = [run.of_fuzz(run.records.read(Path(data["folder"]))) for data in (first, again, last)]
    assert [text for _, text in said] == ["1 bug: out-of-bounds in reader.c:2", "nothing new since fuzz 1", "1 bug: out-of-bounds in other.c:2"]
    assert all(len(counts["bugs"]) == 1 for counts, _ in said)


def slow(data, numbers, tool="fuzzing", at=None, **time):
    """What the image leaves of inputs that take too long: one finding for each input, and no report of the target. `time` is what it knows of how long they took."""
    job = Path(data["folder"]) / "output/results" / tool
    rule = "afl-hang" if tool == "fuzzing" else "replay-timeout"
    for name, key in (("normalized/crashes.json", "crashes"), ("tool-result.json", "findings")):
        path = job / name
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = json.loads(path.read_text())[key] if path.exists() else []
        for number in numbers:
            case = job / f"evidence/hangs/hang-1-{number}"
            case.parent.mkdir(parents=True, exist_ok=True)
            case.write_bytes(number.encode())
            rows.append({"path": f"/artifacts/results/fuzzing/evidence/hangs/{case.name}", "sha256": number, "kind": "hang"} if key == "crashes" else
                        {"id": f"slow-{number}", "title": "Program error: An input that takes too long", "rule_id": rule, "severity": "medium", "message": "It did not end.", "raw_source": number,
                         **({"location": {"file": at, "line_start": 4}} if at else {}), **({"input_time": time} if time else {})})
        path.write_text(json.dumps({key: rows}))


def allows(data, seconds):
    """What the image leaves of how long the fuzzer let an input take."""
    path = Path(data["folder"]) / "output/results/fuzzing/normalized/fuzz-campaign.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"engine_options": {"allowed_seconds": seconds}}))


def test_inputs_that_take_too_long_are_counted_apart_from_the_bugs(place, campaigns):
    """One endless loop shows with many inputs. Each was a bug of its own in no file, or nobody was told."""
    (place.app / "reader.c").write_text(READER)
    told = lambda data, of=run.of_fuzz: of(run.records.read(Path(data["folder"])))   # noqa: E731
    first = campaigns("fuzz")
    slow(first, ["1"])
    assert told(first) == ({"bugs": [], "hangs": 1}, "1 input that doesn't end in time")
    slow(first, ["2", "3"])
    assert told(first) == ({"bugs": [], "hangs": 3}, "3 inputs that don't end in time")
    crashed(place, first)
    (Path(first["folder"]) / "output/results/fuzzing/normalized/crashes.json").unlink()
    (Path(first["folder"]) / "output/results/fuzzing/tool-result.json").rename(place.folder / "only-the-crash")
    slow(first, ["1", "2"])
    both = json.loads((Path(first["folder"]) / "output/results/fuzzing/tool-result.json").read_text())["findings"] + json.loads((place.folder / "only-the-crash").read_text())["findings"]
    (Path(first["folder"]) / "output/results/fuzzing/tool-result.json").write_text(json.dumps({"findings": both}))
    assert told(first)[1] == "1 bug: out-of-bounds in reader.c:2, and 2 inputs that don't end in time" and len(told(first)[0]["bugs"]) == 1
    # A campaign that goes on tells only of those that it found itself, and a campaign without any says so.
    more, nothing = campaigns("fuzz"), campaigns("fuzz")
    slow(more, ["2", "4"])   # And AFL++ can say again what the campaign had already.
    slow(nothing, [])
    assert told(more)[1] == "1 more input that doesn't end in time" and told(nothing) == ({"bugs": [], "hangs": 0}, "nothing new since fuzz 1")
    # A replay knows where the program was, because it runs each input with a tool.
    again = campaigns("replay")
    slow(again, ["1", "2"], "replay-runner", "reader.c")
    slow(again, ["3"], "replay-runner", str(place.app / "other.c"))
    assert told(again, run.of_replay)[1] == "3 inputs that don't end in time, in reader.c:4, other.c:4"


def test_a_run_says_how_long_a_slow_input_takes(place, campaigns):
    """One that ends after three seconds was no better than before, and the run said that all end in time: its own limit was 15 seconds, and the fuzzer's was 1."""
    told = lambda data, of: of(run.records.read(Path(data["folder"])))[1]   # noqa: E731
    first, more = campaigns("fuzz"), campaigns("fuzz")
    slow(first, ["1"], allowed_seconds=1.0)
    assert told(first, run.of_fuzz) == "1 input that took longer than 1 second"
    slow(first, ["2"], allowed_seconds=1.0, took_seconds=3.1)
    slow(more, ["3", "4"], allowed_seconds=0.5)   # Somebody changed it in spt.toml.
    assert (told(first, run.of_fuzz), told(more, run.of_fuzz)) == ("2 inputs that took longer than 1 second", "2 more inputs that took longer than 0.5 seconds")
    again = campaigns("replay")
    slow(again, ["1"], "replay-runner", "reader.c", allowed_seconds=1.0, took_seconds=3.1)
    assert told(again, run.of_replay) == "1 input that still takes longer than the 1 second that the fuzzer allows: 3.1 seconds, in reader.c:4"
    slow(again, ["2"], "replay-runner", "reader.c", allowed_seconds=1.0, took_seconds=1.4)
    slow(again, ["3"], "replay-runner", "other.c", allowed_seconds=1.0, waited_seconds=15)
    assert told(again, run.of_replay) == ("2 inputs that still take longer than the 1 second that the fuzzer allows: up to 3.1 seconds, in reader.c:4, "
                                          "and 1 input that doesn't end within 15 seconds, in other.c:4")


@pytest.mark.parametrize(("facts", "names", "text"), [
    ({"slow_after_seconds": 1, "timeout_seconds": 15}, ["crash-1-a", "hang-1-b", "hang-2-c"], "none of 3 inputs crashes it any more, and the 2 that took too long end within 1 second"),
    ({"slow_after_seconds": 2.5, "timeout_seconds": 15}, ["crash-1-a", "hang-1-b"], "none of 2 inputs crashes it any more, and the one that took too long ends within 2.5 seconds"),
    ({"slow_after_seconds": None, "timeout_seconds": 15}, ["hang-1-b"], "none of 1 input crashes it any more, and the one that took too long ends within 15 seconds"),
    ({"slow_after_seconds": 1}, ["crash-1-a"], "none of 1 input crashes it any more"),   # Somebody stopped it before the one that took too long.
    ({}, ["hang-1-b"], "none of 1 input crashes it any more"),   # An older image did not say how long it waited.
])
def test_a_replay_says_within_which_time_an_input_ends_now(place, campaigns, facts, names, text):
    campaigns("fuzz")
    job = Path(campaigns("replay")["folder"]) / "output/results/replay-runner"
    (job / "normalized").mkdir(parents=True)
    (job / "tool-result.json").write_text('{"findings": []}')
    (job / "normalized/replay-result.json").write_text(json.dumps({**facts, "results": [{"input": f"{number:04d}-{name}"} for number, name in enumerate(names, 1)]}))
    assert place.ask("show", "replay")["data"]["result"]["text"] == text


def test_a_replay_allows_an_input_as_long_as_the_fuzzer_did(place, campaigns):
    first, more, killed = (campaigns("fuzz") for _ in range(3))
    slow(first, ["1"])

    def given():
        place.ask("replay")
        words = place.calls()[-1]
        return words[words.index("--slow-after") + 1:][:1] if "--slow-after" in words else None
    assert given() is None   # A campaign of an older SPT doesn't say it.
    allows(first, 1.0)
    assert given() == ["1"]
    allows(more, 0.25)   # Somebody changed it in spt.toml, and that is what the fuzzer allows now.
    allows(killed, 7)
    (Path(killed["folder"]) / "output/results/fuzzing/normalized/fuzz-campaign.json").write_text('{"engine_options": {"all')
    assert given() == ["0.25"]


def test_a_job_that_did_not_fuzz_does_not_say_that_it_found_nothing(place, campaigns):
    """The program survived none of its inputs, the time was over before AFL++ had tried them all, or the job failed before that."""
    for number, (data, said) in enumerate(((campaigns("fuzz"), "no bug found"), (campaigns("fuzz"), "nothing new since fuzz 1"))):
        job = run.records.read(Path(data["folder"]))
        slow(data, [])
        for facts, error, text in (({}, None, said), ({"fuzzed": True}, None, said), ({"fuzzed": False}, None, ""), (None, {"code": "EMPTY_CORPUS"}, "")):
            (job.output / "job-report.json").write_text(json.dumps({"data": facts and {"campaign": facts}, "error": error}))
            assert run.of_fuzz(job) == ({"bugs": [], "hangs": 0}, text)
        slow(data, [str(number)])
        assert "input that doesn't end in time" in run.of_fuzz(job)[1]


def test_a_replay_takes_the_inputs_that_took_too_long_too(place, campaigns):
    (place.app / "reader.c").write_text(READER)
    first, second = campaigns("fuzz"), campaigns("fuzz")
    (Path(first["folder"]) / "output/results/fuzzing/evidence/crashes/one").unlink()   # The campaign's own stand-in for a crash.
    assert place.ask("replay", code=2)["error"]["code"] == "NO_CRASHES"
    slow(first, ["1", "2"])
    crashed(place, second)
    place.acts(replay='mkdir -p "$IN/results/replay-runner"; echo \'{"findings": []}\' > "$IN/results/replay-runner/tool-result.json"')
    said = place.ask("replay")["data"]
    assert [path.name for path in sorted((Path(said["folder"]) / "cases").iterdir())] == ["0001-crash-1-aaaa", "0002-hang-1-1", "0003-hang-1-2"], "one that hangs comes before a crash"
    words = place.calls()[-1]
    assert words[words.index("--max-timeouts") + 1] == "3" and said["result"]["text"] == "none of 3 inputs crashes it any more"
    # 2 says that no input ran to its end. The replay worked, if that is because each took too long.
    for count, state, code in ((3, "finished", 1), (0, "failed", 2)):
        report = json.dumps({"data": {"replay": {"timeout_count": count}}, "gaps": [{"code": "INPUTS_TIMED_OUT", "message": "These inputs did not finish in time", "count": 3}]})
        place.acts(replay=f"echo '{report}' > \"$IN/job-report.json\"; exit 2")
        answer = place.ask("replay", code=code)
        assert (answer["data"]["record"]["ended"]["how"], answer["gaps"]) == (state, []), count


def test_all_inputs_that_take_too_long_are_one_ticket(place, campaigns):
    (place.app / "reader.c").write_text(READER)
    first = campaigns("fuzz")
    slow(first, ["1", "2"], allowed_seconds=1.0)
    later = campaigns("fuzz")
    crashed(place, later)
    (Path(later["folder"]) / "package").rename(place.folder / "package")
    shutil.copytree(place.folder / "package", Path(first["folder"]) / "package", dirs_exist_ok=True)   # The campaign itself has the program.
    bug = json.loads((Path(later["folder"]) / "output/results/fuzzing/tool-result.json").read_text())["findings"]
    slow(later, ["3"])
    assert len(json.loads((Path(later["folder"]) / "output/results/fuzzing/tool-result.json").read_text())["findings"]) == len(bug) + 1
    answer = place.ask("ticket")
    crash, hang = answer["data"]["tickets"]
    assert not answer["gaps"] and (crash["file"], hang["file"]) == ("reader.c", None)
    page = Path(hang["page"]).read_text()
    assert "  replay --package program --cases input --settings none --slow-after 1\n" in page and "longer than 1 second again, so 2 is right here" in page
    assert "It takes longer than 1 second, and may never end." in page and "Where the program was then is not recorded in the report" in page
    with tarfile.open(hang["files"]) as archive:
        assert archive.extractfile("input/slow-input").read() == b"1" and "log.txt" not in archive.getnames()


def test_the_help_word_of_a_build_command_is_its_own(place):
    (place.app / "build.sh").write_text("true\n")
    place.acts()
    place.ask("build")
    before = len(place.calls())
    about = place.ask("again", "build", "1", "--", "ls", "-h")["data"]
    assert len(place.calls()) == before + 1 and about["record"]["options"]["command"] == "ls -h"
    assert run.works("build", ["--", "ls", "-h"]) and not run.works("build", ["--nothing", "--", "ls", "-h"])


def test_a_live_page_that_still_starts_is_not_closed(monkeypatch):
    page = SimpleNamespace(name="web 1", kind="web", problem=None, data={"options": {"live": True}, "ended": None, "project": "p", "steps": []})
    for state, said in (("running", "the live page is starting"), ("killed", "the live page is closed")):
        monkeypatch.setattr(run_record, "state", lambda _, state=state: state)
        assert run.of_web(page) == ({}, said)


def test_a_page_with_a_fault_of_its_own_still_answers():
    """Vite says 500 for a file with a mistake in it, and then the page must not be ended."""
    class Fault(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_error(500)

        def log_message(self, *_):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Fault)
    threading.Thread(target=server.handle_request, daemon=True).start()
    try:
        assert run_jobs.answers_now(f"http://127.0.0.1:{server.server_port}/")
    finally:
        server.server_close()
    assert not run_jobs.answers_now(f"http://127.0.0.1:{server.server_port}/")


def test_a_page_that_misses_one_question_is_not_ended(place, monkeypatch):
    (place.app / "index.html").write_text("")
    answers_of_it = iter([True, False, True])
    monkeypatch.setattr(run_jobs, "answers_now", lambda address: next(answers_of_it))
    monkeypatch.setattr(run_jobs.time, "sleep", lambda seconds: None)
    place.acts(**{"--strictPort": f"printf '  Local:   http://localhost:5173/\\n' > {place.spt}/results/app/web-1/output/live.log"})
    first = place.ask("web", "--live")["data"]
    before = len(place.calls())
    assert place.ask("web", "--live")["data"]["name"] == first["name"] and len(place.calls()) == before


def test_a_web_run_keeps_the_files_of_every_browser_and_says_why_a_test_failed(place, monkeypatch):
    """Each browser has a folder of its own in the settings of this app."""
    results = [place.app / "out/chrome", place.app / "out/fire fox"]
    for one in results:
        one.mkdir(parents=True)
        (one / "page.png").write_text(one.name)

    def test(name, browser, status, **error):
        last = {"attachments": [{"name": "screenshot", "path": str(place.app / "out/fire fox/page.png")}], **({"error": error} if error else {})}
        return {"title": name, "line": 3, "tests": [{"projectName": browser, "status": status, "results": [last]}]}
    report = {"config": {"projects": [{"outputDir": str(one)} for one in results]}, "suites": [{"file": "a.spec.js", "specs": [
        test("loads", "chromium", "expected"), test("loads", "firefox", "skipped"),
        test("counts", "firefox", "unexpected", message="\x1b[31mError: differs\x1b[0m\n\nExpected: 0\nReceived: 138", location={"file": str(place.app / "a.spec.js"), "line": 4}),
        test("long", "firefox", "unexpected", message="y" * 5000)]}]}

    def tested(*_, kept, **__):
        (kept / "browser-tests.json").write_text(json.dumps(report))
        return {"report": None, "results": str(results[0]), "all_results": [str(one) for one in results], "passed": False}, 1
    (place.app / "index.html").write_text("")
    (place.app / "package.json").write_text("{}")
    monkeypatch.setattr(browser_tests, "tested", tested)
    answer = place.ask("web", code=1)
    output = place.spt / "results/app/web-1/output"
    assert sorted(str(one.relative_to(output)) for one in output.rglob("page.png")) == ["screenshots/out-chrome/page.png", "screenshots/out-fire-fox/page.png"]
    for one in results:   # The next run writes over them.
        (one / "page.png").unlink()
    place.ask("show", "web", "1")
    counts = answer["data"]["result"]["counts"]["browser"]
    assert counts["skipped_tests"] == ["a.spec.js:3 loads (firefox)"] and counts["skipped"] == 1
    first, second = counts["reasons"]
    assert first == {"test": "a.spec.js:3 counts (firefox)", "reason": "Error: differs\n\nExpected: 0\nReceived: 138", "at": "a.spec.js:4", "files": [str(output / "screenshots/out-fire-fox/page.png")]}
    assert len(second["reason"]) < 1300 and "Cut after 1000 of 5000 characters" in second["reason"] and str(output / "browser-tests.json") in second["reason"] and second["at"] is None
    for text in (answer["data"]["result"]["text"], place.ask("list")["data"]["runs"][0]["result"]["text"]):
        assert "2 of 3 failed, 1 did not run" in text and "counts (firefox): expected 0, received 138" in text and "Did not run: a.spec.js:3 loads (firefox)" in text


def test_a_link_of_the_browser_tests_leads_spt_nowhere(place, monkeypatch):
    """The tests can write into the output of their run, before SPT copies the results there."""
    results, elsewhere = [place.app / "autostart", place.app / "other"], place.folder / "elsewhere"
    for one in (*results, elsewhere):
        one.mkdir()

    def tested(*_, kept, **__):
        (kept / "browser-tests.json").write_text(json.dumps({"config": {"projects": [{"outputDir": str(one)} for one in results]}, "suites": []}))
        (kept / "screenshots").symlink_to(elsewhere)
        return {"report": None, "results": str(results[0]), "all_results": [str(one) for one in results], "passed": True}, 0
    (place.app / "index.html").write_text("")
    (place.app / "package.json").write_text("{}")
    monkeypatch.setattr(browser_tests, "tested", tested)
    place.ask("web", code=2)
    assert not list(elsewhere.iterdir())


def test_a_damaged_report_of_one_run_does_not_hide_the_others(place):
    run = run_record.begin("web", place.app, options={}, images=[])
    deep = '{"suites": [' * 1500 + "]}" * 1500
    (run.output / "browser-tests.json").write_text('{"config": {"projects": []}, "suites": [{"file": "a", "suites": [' + deep + "]}]}")
    assert [one["name"] for one in place.ask("list")["data"]["runs"]] == ["web 1"]


# ---------------------------------------------------------------- what the reader of the whole change found

@pytest.fixture(params=["person", "agent"])
def who(request, place, monkeypatch):
    if request.param == "agent":
        monkeypatch.setattr(run.run_guard, "guard", run.run_guard.Guard({"folder": str(place.folder), "images": {}, "docker": {}, "clients": {}}, strict=True))
    return place


def test_a_link_in_the_place_of_the_crashes_gives_nothing_from_outside(who, monkeypatch):
    """The program that is fuzzed can write there. A link to ~/.ssh gave its files to the next container."""
    (who.app / "Makefile").write_text("all:\n")
    checkout(who.app)
    (who.folder / "keys").mkdir()
    (who.folder / "keys/id").write_text("PRIVATE")

    def built(job, of, folder):
        (folder / "package").mkdir()
        (folder / "package" / run_jobs.fuzz_package.MANIFEST).write_text("{}")
        job.options["program"] = job.run.data["options"]["program"] = "app"
        return folder / "package"
    monkeypatch.setattr(run_jobs, "fuzz_build", built)
    who.acts(**{"/state": f'cd "$IN/../output" && mkdir -p results/fuzzing/evidence && ln -s {who.folder}/keys results/fuzzing/evidence/crashes'})
    who.ask("fuzz")
    who.acts()
    assert who.ask("replay", "fuzz", "1", code=2)["error"]["code"] == "NO_FILES"
    assert not [path for path in who.spt.rglob("*") if path.is_file() and not path.is_symlink() and "PRIVATE" in path.read_text(errors="replace")]


@pytest.mark.parametrize(("secrets", "code"), [(0, 137), (10, 10)])
def test_a_scan_that_was_killed_is_a_gap(place, secrets, code):
    for folder in ("vulnerability-data/osv/x", "grype-db"):
        (place.spt / folder).mkdir(parents=True)
    (place.spt / "vulnerability-data/osv/x/all.zip").write_text("x")
    (place.spt / "grype-db/grype-db-manifest.json").write_text(json.dumps({"archive_sha256": "a" * 64, "built": "b"}))
    clean = json.dumps({"error": None, "data": {"finding_count": 1, "component_count": 0, "results": {"summary": {"total": 0}, "findings": []}}})
    place.acts(**{"run-image-scanner": "exit 137", "run-secrets": f"echo '{clean}' > $IN/job-report.json; exit {secrets}",
                  "run-osv-scanner": f"echo '{clean}' > $IN/job-report.json", "run-sbom": f"echo '{clean}' > $IN/job-report.json"})
    answer = place.ask("scan", code=code)
    assert answer["status"] == "partial" and [(gap["code"], gap["at"]) for gap in answer["gaps"]] == [("NOT_SCANNED", ["packages"])] and "137" in answer["gaps"][0]["message"]


def test_a_test_that_was_skipped_did_not_pass(place):
    (place.app / "CMakeLists.txt").write_text("x")
    report = ('<testsuite name="Linux" tests="4" failures="1" disabled="0" skipped="2"><testcase name="a" status="run"/><testcase name="b" status="notrun"><skipped message="x"/></testcase>'
              '<testcase name="c" status="notrun"><skipped/></testcase><testcase name="d" status="fail"><failure/></testcase></testsuite>')
    place.acts(ctest=f"echo '{report}' > {place.spt}/results/app/build-1/output/tests.xml; exit 8")
    found = place.ask("build", code=1)["data"]["result"]
    assert found["counts"] == {"tests": 2, "failed": 1, "skipped": 2} and found["text"] == "1 of 2 tests failed: d, 2 did not run"
    one = run_record.every(place.app)[0]
    (one.output / "tests.xml").write_text('<testsuites tests="3" failures="0"><testsuite><testcase classname="x" name="a"/><testcase name="b"><skipped/></testcase><testcase name="c"/></testsuite></testsuites>')
    counts, text = run.of_web(one)
    assert counts["unit"] == {"tests": 2, "failed": [], "skipped": 1} and text == "unit tests: 2 passed, 1 did not run"


DONE = json.dumps({"state": "complete", "counts": {"function": {"total": 2}}, "timeouts": [], "errors": [], "decompile_errors": []})


def export_acts(place, program, more=""):
    target = place.spt / "exports" / program.name / run_record.checksum(program)[:12]
    place.acts(**{"export-verbose": f"mkdir -p {target}; echo '{DONE}' > {target}/manifest.json{more}"})
    return target


def test_an_export_of_another_project_gets_a_run_of_its_own_here(who):
    other = who.folder / "private"
    other.mkdir()
    for folder in (who.app, other):
        (folder / "lib.so").write_bytes(b"\x7fELF" + bytes(100))
    target = export_acts(who, other / "lib.so")
    who.ask("export", str(other / "lib.so"), "--project", str(other))
    for _ in range(2):   # And the second time it is that one.
        found = who.ask("export", "lib.so")["data"]
        assert (found["name"], found["record"]["project"], found["record"]["results"]) == ("export 1", str(who.app), str(target))
    assert len(who.calls()) == 1 and len(run_record.every(who.app)) == 1


def test_an_export_that_was_ended_when_all_was_written_is_complete(place):
    (place.app / "tool").write_bytes(b"\x7fELF" + bytes(100))
    export_acts(place, place.app / "tool", "; exit 137")
    place.ask("export", "tool", code=1)
    answer = place.ask("export", "tool")
    assert answer["status"] == "ok" and answer["data"]["state"] == "finished" and answer["data"]["result"]["counts"]["functions"] == 2
    assert place.ask("export", "tool")["data"]["name"] == answer["data"]["name"] and len(place.calls()) == 1


def test_a_failed_export_says_why_and_nothing_that_a_later_one_did(place):
    """Its line had the count of functions of the next export, and ran a path into the word after it."""
    (place.app / "tool").write_bytes(b"\x7fELF" + bytes(100))
    place.acts(**{"export-verbose": "exit 1"})
    failed = place.ask("export", "tool", code=1)["data"]
    assert failed["problem"] is None, "nothing was there that could be gone"
    record = run_record.read(Path(failed["folder"]))
    record.data["ended"]["message"] = "Docker can't open a folder. This opens it:\n    chmod o+x /srv/build-spt\nOr copy the program."
    record.save()
    export_acts(place, place.app / "tool")
    assert place.ask("export", "tool")["data"]["result"]["counts"]["functions"] == 2
    place.capsys.readouterr()
    run.main(["list"])
    lines = [line for line in place.capsys.readouterr().out.splitlines() if "export 1" in line]
    assert len(lines) == 1 and lines[0].endswith("This opens it: chmod o+x /srv/build-spt Or copy the program.")


def test_a_pack_that_an_agent_can_change_starts_nothing_here(place, monkeypatch):
    pack = place.folder / "pack"
    pack.mkdir()
    (pack / "spt-pack.sh").write_text("")
    first_run, started = run.repairs.first_run, []
    monkeypatch.setattr(first_run, "recall", lambda: {"pack": str(pack)})
    monkeypatch.setattr(first_run, "pack_images", lambda _: ["scanners"])
    monkeypatch.setattr(run.repairs, "shown", lambda line, _, **more: started.append(line))
    place.acts(no_image="scanners")
    place.ask("scan", code=2)
    assert len(started) == 1
    for folder, count in ((place.folder, 1), (place.app.parent / "elsewhere", 2)):
        monkeypatch.setattr(run.run_guard, "guard", run.run_guard.Guard({"folder": str(folder), "images": {}, "docker": {}, "clients": {}}, strict=True))
        monkeypatch.setattr(run.run_guard.guard, "project", lambda _: None)
        job = run_jobs.Job("scan", place.app, {}, say=print)
        run.repairs.image(job, run_jobs.own("scanners"))
        assert len(started) == count and (run.repairs.pack() is None) is (count == 1)
    assert pack in run.run_guard.spt_places()


@pytest.mark.parametrize("written", ["echo '{\"a\": 1}' > $P/tests.json", "echo '{\"html\": [1]}' > $P/places.json", "head -c 200000 /dev/zero | tr '\\0' '[' > $P/tests.json", "mkfifo $P/places.json"])
def test_what_a_web_app_writes_about_its_tests_ends_nothing_with_a_traceback(place, written):
    (place.app / "package.json").write_text('{"name": "x"}')
    (place.app / "index.html").write_text("x")
    find = f"P=$(tail -n 1 {place.folder}/calls | grep -o '/[^\"\\]*spt-browser-tests-[^\"\\]*' | head -n 1); rm -f $P/*.json; "
    place.acts(playwright=find + written)
    assert place.ask("web", code=2)["error"]["code"] == "UNREADABLE"


def test_npm_looks_at_the_packages_without_the_right_to_write(place):
    (place.app / "package.json").write_text('{"name": "x", "dependencies": {"x": "1"}}')
    (place.app / "index.html").write_text("x")
    (place.app / "node_modules/x").mkdir(parents=True)
    (place.app / "node_modules/x/package.json").write_text('{"version": "1.0.0"}')
    with contextlib.suppress(AssertionError):
        place.ask("web")
    words = next(words for words in map(json.loads, (place.folder / "calls").read_text().splitlines()) if words[-4:-2] == ["npm", "ls"] or "ls" in words and "npm" in words)
    assert {"--cap-drop=ALL", "--security-opt=no-new-privileges"} <= set(words) and all(word.endswith(",readonly") for word in words if word.startswith("type=bind,"))
