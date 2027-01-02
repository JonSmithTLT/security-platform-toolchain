"""The record of each run: who has it, what is in it, what differs between two, and what a list of them says.

tests/containers/qualify_runs.py does this with every job in the real images."""

import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest

from scripts import run_record as records

ROOT = Path(__file__).resolve().parents[1]
FORM = json.loads((ROOT / "schemas/answers/spt.run.1.json").read_text())
IMAGE = {"for": "build", "name": "registry.example/spt-native-rocky8:latest", "id": "sha256:" + "a" * 64, "version": "9.9.9", "commit": "abc"}


@pytest.fixture
def place(tmp_path, monkeypatch):
    """SPT's folder and a project, and no Docker that could know a run."""
    (tmp_path / "app").mkdir()
    monkeypatch.setattr(records, "results", lambda: tmp_path / "spt-data/results")
    monkeypatch.setattr(records, "living", set)
    return tmp_path


def begin(place, kind="build", project="app", **facts):
    return records.begin(kind, place / project, options={"command": "make", "compiler": "gcc", "checks": "address", "of": "fuzz 1", "program": "/app/a"}, images=[dict(IMAGE)], **facts)


def right(run):
    jsonschema.validate(json.loads((run.folder / records.FILE).read_text()), FORM)
    return run


def git(folder, *words):
    return subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "-C", str(folder), *words],
                          check=True, capture_output=True, text=True).stdout.strip()


def checkout(folder):
    folder.mkdir(exist_ok=True)
    git(folder, "init", "-q", "-b", "main")
    (folder / "main.c").write_text("int main(void) { return 0; }\n")
    (folder / "gone.c").write_text("int gone;\n")
    git(folder, "add", ".")
    git(folder, "commit", "-qm", "first")
    return git(folder, "rev-parse", "HEAD")


# ---------------------------------------------------------------- one record

def test_the_record_is_there_from_the_start_and_says_how_it_ended(place):
    run = right(begin(place))
    there = records.read(run.folder).data
    assert there["ended"] is None and there["project"] == str(place / "app") and there["images"] == [IMAGE]
    assert there["spt"]["version"] and there["options"]["command"] == "make"
    assert run.folder == place / "spt-data/results/app/build-1" and there["number"] == "1"
    run.end("failed", 2, "make stopped")
    ended = right(run).data["ended"]
    assert (ended["how"], ended["exit_code"], ended["message"]) == ("failed", 2, "make stopped")


def test_numbers_are_short_and_go_up_for_each_kind(place):
    assert [begin(place).name for _ in range(3)] == ["build 1", "build 2", "build 3"]
    assert begin(place, "scan").name == "scan 1"
    # A hole does not give an old number to a new run.
    shutil.rmtree(place / "spt-data/results/app/build-2")
    assert begin(place).name == "build 4"


def test_what_goes_on_lies_in_the_folder_of_the_first(place):
    first = begin(place, "fuzz")
    second = begin(place, "fuzz", on=first)
    third = begin(place, "fuzz", on=second)
    replay = begin(place, "replay", on=third)
    assert [run.name for run in (second, third, replay)] == ["fuzz 1.2", "fuzz 1.3", "replay 1.1"]
    assert {run.folder.parent for run in (second, third, replay)} == {first.folder}
    assert [run.data["goes_on_from"] for run in (first, second, third, replay)] == [None, first.id, second.id, third.id]
    assert begin(place, "fuzz").name == "fuzz 2"
    assert len(records.every()) == 5
    for run in (second, replay):
        right(run)


def test_runs_that_start_at_one_moment_get_their_own_number_and_id(place):
    made, start = [], threading.Barrier(12)

    def one():
        start.wait()
        made.append(begin(place))
    threads = [threading.Thread(target=one) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(int(run.data["number"]) for run in made) == list(range(1, 13))
    assert len({run.id for run in made}) == 12


def test_runs_of_two_machines_can_be_put_together(place, monkeypatch):
    here = [begin(place), begin(place, project="other")]
    monkeypatch.setattr(records, "results", lambda: place / "second-machine")
    there = [begin(place), begin(place, project="other")]
    shutil.copytree(place / "second-machine", place / "spt-data/results/from-there")
    monkeypatch.setattr(records, "results", lambda: place / "spt-data/results")
    # Put together like this, they are not where SPT keeps them, but each record still says all about itself.
    assert len({records.read(path.parent).id for path in (place / "spt-data").rglob(records.FILE)}) == len(here + there) == 4


def test_a_record_is_never_half_written(place):
    """A process that is killed while it writes again and again leaves a whole record each time."""
    code = ("import sys; sys.path[:0] = [sys.argv[1]]\nfrom pathlib import Path\nfrom scripts import run_record as r\n"
            "r.results = lambda: Path(sys.argv[2])\nrun = r.begin('build', Path(sys.argv[3]), options={'command': 'x' * 200000, 'compiler': 'gcc'}, images=[])\n"
            "print(run.folder, flush=True)\nwhile True: run.data['options']['command'] += 'y'; run.save()")
    for _ in range(5):
        with subprocess.Popen([sys.executable, "-c", code, str(ROOT), str(place / "r"), str(place / "app")], stdout=subprocess.PIPE, text=True) as child:
            folder = Path(child.stdout.readline().strip())
            threading.Event().wait(0.05)
            child.kill()
        assert records.read(folder).data["options"]["command"].startswith("x" * 200000)


# ---------------------------------------------------------------- the source

def test_it_names_the_commit_and_each_file_with_edits(place):
    commit = checkout(place / "app")
    clean = right(begin(place)).data["source"]
    assert (clean["commit"], clean["branch"], clean["edits"]) == (commit, "main", [])
    (place / "app/main.c").write_text("int main(void) { return 1; }\n")
    (place / "app/new.c").write_text("int x;\n")
    (place / "app/gone.c").unlink()
    run = right(begin(place))
    edits = {row["path"]: row["sha256"] for row in run.data["source"]["edits"]}
    assert edits == {"gone.c": None, "main.c": records.checksum(place / "app/main.c"), "new.c": records.checksum(place / "app/new.c")}
    assert run.data["source"]["commit"] == commit
    assert records.changed_since(run) == []
    (place / "app/new.c").write_text("int y;\n")
    (place / "app/more.c").write_text("int z;\n")
    assert [what for what in records.changed_since(run)] == ["more.c", "new.c"]
    git(place / "app", "add", ".")
    git(place / "app", "commit", "-qm", "second")
    assert any("commit" in what for what in records.changed_since(run))


def test_a_folder_inside_a_checkout_and_one_without_git(place):
    commit = checkout(place / "app")
    (place / "app/part").mkdir()
    (place / "app/part/x.c").write_text("")
    source = right(begin(place, project="app/part")).data["source"]
    assert source["commit"] == commit and source["repository"] == str(place / "app") and [row["path"] for row in source["edits"]] == ["part/x.c"]
    (place / "plain").mkdir()
    run = right(begin(place, project="plain"))
    assert run.data["source"]["commit"] is None and run.data["source"]["unknown"]
    assert records.changed_since(run) is None


def test_git_starts_no_program_of_the_project(place):
    checkout(place / "app")
    trap = place / "trap.sh"
    trap.write_text(f"#!/bin/sh\ntouch {place}/ran\ncat\n")
    trap.chmod(0o755)
    (place / "app/.gitattributes").write_text("*.c filter=evil diff=evil\n")
    for name, value in (("core.fsmonitor", trap), ("core.hooksPath", place), ("filter.evil.clean", trap), ("filter.evil.process", trap), ("diff.evil.textconv", trap)):
        git(place / "app", "config", name, str(value))
    (place / "ran").unlink(missing_ok=True)
    (place / "app/main.c").write_text("int edited;\n")
    assert right(begin(place)).data["source"]["commit"]
    assert not (place / "ran").exists()


def test_a_file_that_may_hold_a_password_is_named_without_its_checksum(place):
    checkout(place / "app")
    (place / "app/.env").write_text("PIN=1234\n")
    source = right(begin(place)).data["source"]
    assert source["edits"] == [] and [row["path"] for row in source["left_out"]] == [".env"] and "1234" not in json.dumps(source)


def write(folder, **files):
    for name, text in files.items():
        path = folder / name.replace("__", "/").replace("_dot_", ".")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@pytest.fixture(params=["app", "app/part"])
def ignoring(place, request):
    """A project, or a part of a checkout, with files of each kind that Git ignores, and how SPT builds it: in a copy, where the build writes some of them."""
    checkout(place / "app")
    (place / "app/.gitignore").write_text("*\n!*.c\n!.gitignore\n")
    git(place / "app", "add", ".")
    git(place / "app", "commit", "-qm", "all")
    project = place / request.param
    write(project, config_dot_h="1", local_dot_mk="1", version_dot_h="1", notes_dot_log="1", data_dot_xml="1", _dot_env="PIN=1234", _dot_vscode__settings_dot_json="1", _dot_libs__libown_dot_a="1", third__party_dot_h="1", third__ready_dot_a="1",
          third__ready_dot_so_dot_1_dot_2="1", main_dot_o="1", build__CMakeCache_dot_txt="", build__made_dot_h="1", venv__pyvenv_dot_cfg="", venv__site_dot_py="1", node_modules__x__binding_dot_h="1", **{"build-spt__gcc__x_dot_h": "1"}, program="1")
    (project / "key.h").write_text("-----BEGIN PRIVATE KEY-----")
    (project / "link.h").symlink_to("config.h")

    def build(meanwhile=lambda: None):
        run, copy, listed = begin(place, "fuzz", request.param), place / "copy", records.beside_git(project)
        shutil.copytree(project, copy, symlinks=True, ignore=lambda folder, names: {"build", *(name for name in names if stat.S_ISFIFO(os.lstat(Path(folder, name)).st_mode))})   # As SPT does.
        for path in filter(Path.exists, (copy / ".env", copy / "third/ready.a")):   # SPT gives an old date to what a compiler made, and a drive can keep only whole seconds.
            os.utime(path, (1, 1))
        read = records.read_beside_git(project, copy, listed)
        meanwhile()
        write(copy, version_dot_h="2", made_dot_h="1", new_dot_a="1", obj__x_dot_o="1")   # Written again, and three new ones.
        (copy / "local.mk").unlink(missing_ok=True)
        run.data["source"].update(records.noted_beside_git(project, copy, read))
        shutil.rmtree(copy)
        run.save()
        return right(run)
    return SimpleNamespace(project=project, build=build, name=lambda path: str((project / path).relative_to(place / "app")))


def test_a_file_that_git_ignores_and_a_build_reads_is_known(ignoring):
    source = ignoring.build().data["source"]
    read = {row["path"]: row["sha256"] for row in source["ignored"]}
    one = records.hashlib.sha256(b"1").hexdigest()
    # Also those that the build changed or took away after it had read them.
    plain = {ignoring.name(path): one for path in ("config.h", "third/party.h", "third/ready.a", "third/ready.so.1.2", ".libs/libown.a", "version.h", "local.mk")}
    written = dict.fromkeys(map(ignoring.name, ("made.h", "new.a")))
    assert read.items() >= {**plain, **written}.items() and (source["ignored_total"], source["ignored_rest"]) == (len(read), None)
    assert {row["path"]: row["made_sha256"] for row in source["ignored"] if "made_sha256" in row} == {ignoring.name("made.h"): one}
    others = {ignoring.name(path) for path in (".env", "key.h", "link.h")}
    assert read.keys() - plain.keys() - written.keys() == others | ({"part/main.o"} if "part" in ignoring.name("x") else set())
    # A checksum of a short password is the password.
    assert not {records.hashlib.sha256(text).hexdigest() for text in (b"PIN=1234", b"-----BEGIN PRIVATE KEY-----")} & set(read.values())


def test_it_says_which_file_that_git_ignores_has_changed(ignoring, place):
    project, run = ignoring.project, ignoring.build()
    other = begin(place, "fuzz", str(project.relative_to(place)))
    # What another compiler makes in its own way, what no build reads, and a file as the build made it change nothing.
    write(project, made_dot_h="1", notes_dot_log="2", data_dot_xml="2", new_dot_a="2", newer_dot_o="1", obj__x_dot_o="2", obj__y_dot_lo="1", _dot_vscode__settings_dot_json="2", build__made_dot_h="2", venv__site_dot_py="2",
          node_modules__x__binding_dot_h="2", **{"build-spt__gcc__x_dot_h": "2", "compile_commands.json": "[]"})
    os.utime(project / "config.h")   # Written again with the same text.
    assert records.changed_since(run) == [] == records.changed_since(other)
    for path, act in (("config.h", lambda path: path.write_text("2")), ("third/party.h", Path.unlink), ("third/ready.a", Path.unlink), (".env", lambda path: path.write_text("PIN=9876")), ("link.h", lambda path: (path.unlink(), path.symlink_to("other.h"))),
                      ("third/new.h", lambda path: path.write_text("1")), ("local.cmake", lambda path: path.write_text("1")), (".config", lambda path: path.write_text("1")),
                      ("version.h", lambda path: path.write_text("3")), ("local.mk", Path.unlink), ("third/newer.so", lambda path: path.write_text("1"))):
        run = ignoring.build()
        act(project / path)
        assert records.changed_since(run) == [ignoring.name(path)], path
        assert records.changed_since(run, build=False) == [] == records.changed_since(other), path
    (project / "config.h").write_text("3")
    (place / "app/main.c").write_text("int main(void) { return 2; }\n")
    assert records.changed_since(run) == sorted([ignoring.name("third/newer.so"), ignoring.name("config.h"), "main.c"])


def test_an_edit_of_a_file_that_the_build_made_itself_counts(ignoring, place):
    """The config.h of a fresh checkout came from ./configure in the copy. The person ran that too and edited theirs, and the campaign went on with the old program."""
    project, run = ignoring.project, ignoring.build()
    write(project, made_dot_h="1")
    assert records.changed_since(run) == []
    for text in "23":
        write(project, made_dot_h=text)
        assert records.changed_since(run) == [ignoring.name("made.h")]
        # The next build finds it, and then it is as every other one.
        run = ignoring.build()
        assert records.changed_since(run) == []
    (project / "made.h").unlink()
    assert records.changed_since(run) == [ignoring.name("made.h")]
    assert records.changed_since(ignoring.build()) == []


def test_what_no_later_build_would_find_is_no_edit_of_what_one_made(ignoring, place):
    """Else each job would begin a new campaign. The copy has no folder of CMake, so there the build makes a file that is another one than in the project."""
    run = ignoring.build(lambda: write(place / "copy", build__made_dot_h="7"))
    assert ignoring.name("build/made.h") in {row["path"] for row in run.data["source"]["ignored"] if "made_sha256" in row} and records.changed_since(run) == []
    (ignoring.project / "made.h").write_text("2")
    (ignoring.project / "made.h").chmod(0)
    assert os.access(ignoring.project / "made.h", os.R_OK) or records.changed_since(run) == [], "nobody can build with it"


def test_two_builds_for_the_fuzzer_differ_by_what_git_ignores_too(ignoring, place):
    first = ignoring.build()
    (ignoring.project / "config.h").write_text("2")
    second, plain = ignoring.build(), begin(place, "fuzz", str(ignoring.project.relative_to(place)))
    row, = records.differences(first, second)
    assert row["what"] == "edits" and row["first"].keys() == row["second"].keys() == {ignoring.name("config.h")}
    assert records.differences(first, plain) == [], "of the other run nobody knows it"


def test_what_has_another_place_or_kind_in_the_copy_is_no_edit(ignoring):
    """Each job began a new campaign, and named a file that nobody had changed: a link for clangd into the folder of CMake, which no copy has."""
    project = ignoring.project
    (project / "build/compile_flags.json").write_text("[]")
    (project / "flags.json").symlink_to("build/compile_flags.json")
    (project / "out.h").symlink_to("../elsewhere/out.h")
    os.mkfifo(project / "ctl.conf")
    (project / "late.json").symlink_to("build/late.json")
    run = ignoring.build()
    assert records.changed_since(run) == []
    (project / "build/late.json").write_text("[]")
    (project / "build/compile_flags.json").write_text("[1]")
    assert records.changed_since(run) == []
    (project / "flags.json").unlink()
    (project / "flags.json").symlink_to("build/other.json")
    assert records.changed_since(run) == [ignoring.name("flags.json")]


def test_a_library_beside_its_source_is_part_of_the_build(ignoring):
    """A build that makes plugin.a only if it is missing takes the one that is there. SPT said so, and after the person had taken it away it built nothing."""
    project = ignoring.project
    write(project, plugin_dot_a="1", plugin_dot_c="int plugin;", lone_dot_o="1")
    run = ignoring.build()
    assert records.changed_since(run) == []
    (project / "plugin.a").unlink()
    assert records.changed_since(run) == [ignoring.name("plugin.a")]
    assert records.stays_behind("main.o", ["main.o", "main.cc"]) and not any(records.stays_behind(name, [name, "main.c"]) for name in ("main.a", "main.so", "other.o", "main.d"))


def test_of_many_files_that_git_ignores_the_rest_counts_as_one(ignoring, monkeypatch):
    monkeypatch.setattr(records, "MAX_EDITS", 3)
    project, run = ignoring.project, ignoring.build()
    source = run.data["source"]
    assert source["ignored_total"] > 3 == len(source["ignored"]) and source["ignored_rest"] and not [row for row in source["ignored"] if "third" in row["path"] or not row["sha256"]], "those deep down or made by the build came first"
    write(project, obj__y_dot_o="1")
    assert records.changed_since(run) == []
    (project / "config.h").write_text("2")
    assert records.changed_since(run) == [ignoring.name("config.h")]
    (project / "config.h").write_text("1")
    for path in ("third/party.h", "brand/new.h"):
        run = ignoring.build()
        write(project, **{path.replace("/", "__").replace(".", "_dot_"): "2"})
        assert records.changed_since(run) == ["more files than a record names"]
        row, = records.differences(run, ignoring.build())
        assert row["what"] == "edits" and row["first"] != row["second"]
    assert records.changed_since(ignoring.build()) == [] == records.differences(ignoring.build(), ignoring.build())


def test_a_large_library_is_not_read_and_an_edit_while_it_builds_counts(ignoring, monkeypatch):
    """Some projects have libraries of gigabytes beside Git, and each start of a campaign would read them all."""
    library, secret = ignoring.project / "third/ready.a", ignoring.project / ".env"
    library.write_text("12345678")
    monkeypatch.setattr(records.source_version, "MAX_FILE", 5)
    checksum = records.checksum
    monkeypatch.setattr(records, "checksum", lambda path: pytest.fail("read") if path.name == library.name else checksum(path))
    run = ignoring.build()
    assert records.changed_since(run) == []
    library.write_text("87654321")
    assert records.changed_since(run) == [ignoring.name("third/ready.a")]
    for path, text in ((library, "11111111"), (secret, "PIN=1111"), (ignoring.project / "config.h", "3")):
        run = ignoring.build(lambda path=path, text=text: (time.sleep(0.01), path.write_text(text)))
        assert records.changed_since(run) == [ignoring.name(str(path.relative_to(ignoring.project)))], "the program is older than this edit"
        assert records.changed_since(ignoring.build()) == []


def test_what_nobody_could_read_counts_once_somebody_can(ignoring, place):
    """Root of a container is not stopped by this, but the person who builds is."""
    run = ignoring.build()
    run.data["gaps"] = [{"code": "NOT_COPIED", "message": "x", "at": ["closed.xml", "gone.xml"]}, {"code": "LOG_CUT", "message": "x", "at": ["config.h"]}]
    (ignoring.project / "closed.xml").write_text("x")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(records, "unreadable", lambda path: True)
        assert records.changed_since(run) == []
    assert records.changed_since(run) == [ignoring.name("closed.xml")]


# ---------------------------------------------------------------- secrets

P = "planted-9f3"


@pytest.mark.parametrize(("line", "value"), [
    (f"API_TOKEN={P} ./build.sh", P), (f"./build.sh --password {P}", P), (f"./build.sh --db-password={P}", P), (f"make FETCH=https://me:{P}@host.example/x", P),
    (f"curl -H 'Authorization: Bearer {P}' x", P), (f"./build.sh --token '{P}'", P), (f'export SECRET_KEY="{P}" && make', P), (f"curl -u me:{P} https://host.example/x", P),
    # What a password can have in it, and how a shell writes that.
    (f"./b '--password=p;w{P}'", f"p;w{P}"), (f"./b '--password=foo bar{P}'", f"foo bar{P}"), (f"""./b --password "a'b{P}" x""", f"a'b{P}"), (f"PASSWORD=ab\\ cd{P} make", f"ab cd{P}"),
    (f'PASSWORD="a"c{P} make', f"ac{P}"), (f"./b '--password=p&w|{P}'", f"p&w|{P}"), (f"./b --password '{P}'\"'\"'x'", f"{P}'x"),
    # Names with something in front, and the ways of other programs.
    (f"PGPASSWORD={P} psql", P), (f"DBPASSWORD={P} ./b", P), (f"cmake -DPASSWORD={P} .", P), (f"GH_PAT={P} ./b", P), (f"curl -H 'Authorization: token {P}' x", P),
    (f"curl -H 'Authorization: Digest {P}' x", P), (f"make FROM=https://{P}@host.example/x", P), (f"curl -su me:{P} x", P), (f"curl -ume:{P} x", P), (f"curl --user=me:{P} x", P),
    (f"sshpass -p {P} ssh host", P), (f"mysql -u me -p{P} db", P), (f"bash -c 'cd x && API_TOKEN={P} make'", P), (f"""curl -d '{{"password": "{P}"}}' x""", P), (f"./b ghp_{'a1' * 10}", f"ghp_{'a1' * 10}"),
    (f"./b --password \\\n  {P}", P), (f"PASSWORD+={P} make", P), (f'./b --password="$X"{P}', P), (f"curl ftp://{P}@host.example/x", P), (f"./b --auth={P}", P), (f"NPM_AUTH={P} make", P), (f"JWT={P} make", P),
    (f"bash -c 'A_TOKEN=first B_TOKEN={P} make'", P), ("bash -c 'PASSWORD=a9f3 make'", "a9f3"), (f"PASSWORD=$'{P}' make", P), (f"curl 'https://host.example/x?token={P}&a=b'", P), (f"curl -H X-Api-Token:{P} x", P), (f"./b --pin={P}", P), (f"./b --pin {P}", P),
    (f"curl --header=X-Token:{P} x", P), (f"./b --passwd:{P}", P), (f"docker login -u me -p {P}", P), (f"./b --auth {P}", P)])
def test_a_password_in_a_command_stays_out_of_the_record(line, value):
    shown, secrets = records.without_secrets(line)
    assert value not in shown and "9f3" not in shown and records.HIDDEN in shown and records.shlex.split(shown)
    said = records.scrubbed(f"it says {value} here", secrets)
    assert value not in said and "9f3" not in said
    assert records.without_secrets(shown) == (shown, []), "what is hidden already counts as another secret"


@pytest.mark.parametrize("line", ["./build.sh release", "cmake --preset debug && ctest", "make TOKENIZER=fast tokens", "./test.sh --pass-through yes", "make -j8 CC=gcc",
                                  "./b --password=$PASSWORD --token ${TOKEN}", "make FROM=ssh://git@host.example/x", "make -p", "./b --bypass=1 --max-tokens=5 --compat=old", "docker run -u 1000:1000 x",
                                  "echo 'a b' > \"out file\"; ls", "mkdir -p a/b", "PWD_FILE=x ./b --password-file=y", "for a in 1 2; do make A=$a || exit 1; done",
                                  "cmake -DWITH_TOKEN=ON -DTOKEN=int -B b", "SECRET=0 make", "SECRET=1 make", "./configure --enable-secret=no", "PWD=/src OLDPWD=/a make", "./t --gtest_filter=Token:Parser",
                                  "rsync -u host:/a/b c", "grep -r 'password =' src", "./t 'basic functionality test'", "echo 'the bearer certificate'", "./configure --with-auth=pam", "./b --auth basic", "CRYPTO_AUTH=gmac make", "PIN=GPIO4 make"])
def test_an_ordinary_command_stays_as_it_is(line):
    assert records.without_secrets(line) == (line, [])


# ---------------------------------------------------------------- programs

@pytest.fixture(scope="module")
def built(tmp_path_factory):
    folder = tmp_path_factory.mktemp("programs")
    (folder / "a.c").write_text("int main(int n, char **v) { return n - 1; }\n")
    (folder / "b.c").write_text("int main(int n, char **v) { return n + 41; }\n")
    for name in "ab":
        subprocess.run(["gcc", "-g", "-Wl,--build-id", str(folder / f"{name}.c"), "-o", str(folder / name)], check=True)
    subprocess.run(["gcc", "-c", str(folder / "a.c"), "-o", str(folder / "a.o")], check=True)
    return folder


def test_a_copied_program_leads_back_to_its_run(place, built):
    app = place / "app"
    (app / "old").write_bytes((built / "b").read_bytes())
    (app / "old").chmod(0o755)
    before = records.files_in(app)
    for name in ("a", "a.o", "a.c"):
        shutil.copy(built / name, app / name)
    run = begin(place)
    run.data["made"] = records.made_since(app, before)
    run.save()
    made = right(run).data["made"]
    assert [row["path"] for row in made] == ["a"] and len(made[0]["build_id"]) == 40 and any("GCC" in one for one in made[0]["compilers"])
    begin(place)
    shutil.copy(app / "a", place / "renamed.bin")
    subprocess.run(["strip", "-o", str(place / "stripped"), str(app / "a")], check=True)
    assert [(found.id, same) for found, _, same in records.made_by(place / "renamed.bin")] == [(run.id, "sha256")]
    assert [(found.id, same) for found, _, same in records.made_by(place / "stripped")] == [(run.id, "build_id")]
    assert records.made_by(built / "b") == []


def test_a_program_that_was_built_again_counts_as_made(place, built):
    app = place / "app"
    shutil.copy(built / "a", app / "prog")
    before = records.files_in(app)
    shutil.copy(built / "b", app / "prog")
    assert [row["sha256"] for row in records.made_since(app, before)] == [records.checksum(built / "b")]
    assert records.made_since(app, records.files_in(app)) == []


def test_damaged_programs_stop_nothing(place, built):
    whole = (built / "a").read_bytes()
    for number, raw in enumerate((b"\x7fELF", whole[:70], whole[:3000], b"\x7fELF" + b"\xff" * 5000, whole[:40] + b"\xff" * 24 + whole[64:])):
        path = place / "app" / f"bad{number}"
        path.write_bytes(raw)
        path.chmod(0o755)
    before = {}
    assert all(row["build_id"] is None or len(row["build_id"]) == 40 for row in records.made_since(place / "app", before))


# ---------------------------------------------------------------- inputs

def test_the_checksum_of_a_folder_follows_names_and_bytes(tmp_path):
    for name in ("one", "two"):
        (tmp_path / name / "sub").mkdir(parents=True)
        (tmp_path / name / "x").write_bytes(b"1")
        (tmp_path / name / "sub/y").write_bytes(b"2")
    one, two = (records.contents(tmp_path / name) for name in ("one", "two"))
    assert (one["sha256"], one["files"], one["bytes"]) == (two["sha256"], 2, 2)
    (tmp_path / "two/way").symlink_to("x" * 300)   # Nobody can follow this link, as if it led into a closed folder.
    assert records.contents(tmp_path / "two") == two
    (tmp_path / "two/sub/y").rename(tmp_path / "two/sub/z")
    renamed = records.contents(tmp_path / "two")["sha256"]
    (tmp_path / "one/x").write_bytes(b"3")
    assert len({one["sha256"], renamed, records.contents(tmp_path / "one")["sha256"]}) == 3


# ---------------------------------------------------------------- two runs

def pair(place, change):
    """Two records that are the same but for what `change` does to the second."""
    checkout(place / "app")
    facts = {"inputs": [{"path": str(place / "seeds"), "sha256": "1" * 64, "files": 3, "bytes": 9}],
             "data": [{"for": "packages", "version": "2026-01-01", "sha256": "2" * 64}]}
    first, second = (begin(place, **json.loads(json.dumps(facts))) for _ in range(2))
    first.data["compiler"] = second.data["compiler"] = "GCC 8.5"
    change(second.data)
    for run in (first, second):
        run.end("finished", 0)
        right(run)
    return records.differences(first, second)


@pytest.mark.parametrize(("what", "change"), [
    (None, lambda data: None),
    ("compiler", lambda data: data.update(compiler="GCC 16.1")),
    ("inputs", lambda data: data["inputs"][0].update(sha256="3" * 64, files=4)),
    ("option command", lambda data: data["options"].update(command="make fast")),
    ("option checks", lambda data: data["options"].update(checks="none")),
    ("image build", lambda data: data["images"][0].update(id="sha256:" + "b" * 64)),
    ("commit", lambda data: data["source"].update(commit="c" * 40)),
    ("edits", lambda data: data["source"]["edits"].append({"path": "main.c", "sha256": "4" * 64})),
    ("SPT", lambda data: data["spt"].update(version="0.0.1")),
    ("data packages", lambda data: data["data"][0].update(version="2026-02-01", sha256="5" * 64)),
    ("project", lambda data: data.update(project="/elsewhere/app"))])
def test_the_comparison_names_exactly_what_differs(place, what, change):
    assert [row["what"] for row in pair(place, change)] == ([what] if what else [])


# ---------------------------------------------------------------- the list

def states():
    return {run.name: state for run in records.every() for state in [records.state(run)]}


def test_the_list_says_what_is_there_now(place, monkeypatch):
    runs = [begin(place, kind) for kind in ("build", "scan", "export", "fuzz")]
    for run, how in zip(runs, ("finished", "failed", "stopped")):
        run.end(how, 0 if how == "finished" else 1)
    assert states() == {"build 1": "finished", "scan 1": "failed", "export 1": "stopped", "fuzz 1": "running"}
    shutil.rmtree(runs[1].folder)
    runs[0].data["ended"]["how"] = "failed"
    runs[0].save()
    runs[2].data["results"] = str(place / "elsewhere")
    runs[2].save()
    assert states() == {"build 1": "failed", "export 1": "stopped", "fuzz 1": "running"}
    assert [records.results_gone(records.read(run.folder)) for run in (runs[0], runs[2])] == [False, True]


def dead():
    with subprocess.Popen(["true"]) as child:
        pass
    return child.pid


def test_a_run_that_was_killed_is_not_running(place, monkeypatch):
    run = begin(place)
    assert states() == {"build 1": "running"}
    run.data["process"]["pid"] = dead()
    run.save()
    assert states() == {"build 1": "killed"}
    # The container goes on without the command that started it.
    monkeypatch.setattr(records, "living", lambda: {run.id})
    assert states() == {"build 1": "running"}
    # Docker does not answer, so nobody can say it.
    monkeypatch.setattr(records, "living", lambda: None)
    assert states() == {"build 1": "unknown"}


def test_a_number_of_a_process_that_was_given_again_is_another_process(place):
    run = begin(place)
    run.data["process"]["started"] -= 1
    run.save()
    assert states() == {"build 1": "killed"}
    run.data["process"] = {"pid": os.getpid(), "started": records.process()["started"]}
    run.data["machine"]["boot"] = "before the restart"
    run.save()
    assert states() == {"build 1": "killed"}


def test_a_run_of_another_machine_is_not_judged_from_here(place):
    run = begin(place)
    run.data["machine"]["name"], run.data["machine"]["id"] = "elsewhere", "0" * 12
    run.save()
    assert states() == {"build 1": "unknown"}
    run.end("finished", 0)
    assert states() == {"build 1": "finished"}


def test_a_damaged_record_is_shown_and_hides_no_other(place):
    good, bad, newer = begin(place), begin(place), begin(place)
    (bad.folder / records.FILE).write_text('{"schema": "spt.run/1", "id":')
    newer.data["schema"] = "spt.run/2"
    newer.save()
    (place / "spt-data/results/app/fuzz").mkdir()   # of a command of today
    (place / "spt-data/results/app/fuzz/job-report.json").write_text("{}")
    (place / "spt-data/results/loose").write_text("")
    found = {run.name: run for run in records.every()}
    assert set(found) == {"build 1", "build 2", "build 3"} and found["build 1"].id == good.id
    assert found["build 2"].problem and found["build 3"].problem and records.state(found["build 2"]) == "damaged"


@pytest.mark.parametrize("change", [
    {"ended": {"how": "done", "message": None, "exit_code": 0}}, {"ended": {}}, {"machine": {}}, {"source": {}}, {"images": [1]}, {"kind": "party"}, {"made": [{}]}, {"options": None}, {"options": {}}, {"options": {"compiler": "tcc"}},
    {"source": {**{"commit": None, "files": None, "unknown": None, "edits_total": 0, "left_out": []}, "edits": [{"path": 3}]}}])
def test_a_record_that_somebody_changed_stops_nothing(place, change):
    begin(place).end("finished", 0)
    run = begin(place)
    run.data.update(change)
    run.save()
    found = {one.name: one for one in records.every(place / "app")}
    assert set(found) == {"build 1", "build 2"} and "is damaged at" in found["build 2"].problem and records.state(found["build 2"]) == "damaged"


def test_a_damaged_record_belongs_to_the_projects_of_its_folder(place):
    for name in ("my app", "results", "other"):
        (place / name).mkdir()
    (begin(place, project="my app").folder / records.FILE).write_text("{")
    assert [len(records.every(place / name)) for name in ("my app", "results", "other")] == [1, 0, 0]


def test_a_folder_that_cannot_be_read_is_not_left_out_in_silence(place, monkeypatch):
    begin(place)

    def refused(folder):
        raise PermissionError(13, "Permission denied", str(folder))
    monkeypatch.setattr(records, "folders", refused)
    with pytest.raises(records.Problem, match="can't be read"):
        records.every(place / "app")
    assert records.every(place / "other") == []


def test_a_run_that_somebody_removes_meanwhile_hides_no_other(place, monkeypatch):
    runs, read = [begin(place) for _ in range(4)], records.read

    def removed(folder):
        if folder == runs[1].folder:
            shutil.rmtree(folder)
        return read(folder)
    monkeypatch.setattr(records, "read", removed)
    assert [run.name for run in records.every()] == ["build 1", "build 3", "build 4"]


def test_a_slow_drive_is_asked_for_many_runs_at_once(place, monkeypatch):
    """One after the other, a thousand of them took a minute on a network drive, and the menu showed nothing all the time."""
    runs, read, said = [begin(place) for _ in range(16)], records.read, []
    others = threading.Barrier(8)

    def waits_for_the_others(folder):
        others.wait(20)
        return read(folder)
    monkeypatch.setattr(records, "read", waits_for_the_others)
    found = records.every(place / "app", lambda done, of: said.append((done, of)))
    assert [run.name for run in found] == [run.name for run in runs] and said == [(number, 16) for number in range(1, 17)]


def test_a_run_that_ends_while_the_list_is_made_was_not_killed(place):
    run = begin(place)
    listed, = records.every()
    listed.data["process"]["pid"] = dead()
    run.end("finished", 0)
    assert records.state(listed) == "finished"


def test_a_file_name_that_is_no_text_comes_back(place):
    run = begin(place)
    name = os.fsdecode(b"caf\xe9")
    run.data["made"] = [{"path": name, "sha256": "0" * 64, "build_id": None, "compilers": [], "bytes": 1}]
    run.save()
    found, = records.every()
    assert not found.problem and os.fsencode(found.data["made"][0]["path"]) == b"caf\xe9"


def test_an_edit_in_a_submodule_and_in_a_large_file_counts(place, monkeypatch):
    checkout(place / "lib")
    checkout(place / "app")
    git(place / "app", "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(place / "lib"), "lib")
    git(place / "app", "commit", "-qm", "with lib")
    (place / "app/.env").write_text("PIN=1234\n")
    run = right(begin(place))
    assert run.data["source"]["unknown"] is None and records.changed_since(run) == [] and run.data["source"]["files"] == run.data["source"]["commit"]
    (place / "app/lib/main.c").write_text("int main(void) { return 1; }\n")
    later = right(begin(place))
    assert records.changed_since(run) == ["lib/main.c"] and [row["what"] for row in records.differences(run, later)] == ["edits"]
    assert later.data["source"]["edits"][0]["path"] == "lib/main.c" and later.data["source"]["files"] != run.data["source"]["files"]
    # Another commit in it is no deleted file, and two of them are not the same.
    git(place / "app/lib", "commit", "-qam", "second")
    second = right(begin(place))
    git(place / "app/lib", "commit", "-q", "--allow-empty", "-m", "third")
    third = right(begin(place))
    assert second.data["source"]["edits"][0]["path"] == "lib" and second.data["source"]["edits"][0]["sha256"] and [row["what"] for row in records.differences(second, third)] == ["edits"]
    git(place / "app/lib", "reset", "-q", "HEAD~2")
    assert records.changed_since(later) == []
    (place / "app/.env").write_text("PIN=4321\n")
    assert records.changed_since(later) == [".env"]


@pytest.mark.parametrize("mark", ["--skip-worktree", "--assume-unchanged"])
def test_an_edit_that_git_was_told_to_overlook_counts_also_in_a_submodule(place, mark):
    checkout(place / "lib")
    checkout(place / "app")
    git(place / "app", "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(place / "lib"), "lib")
    git(place / "app", "commit", "-qm", "with lib")
    git(place / "app", "update-index", mark, "main.c", "lib")
    git(place / "app/lib", "update-index", mark, "main.c", "gone.c")
    run = right(begin(place))
    assert records.changed_since(run) == [] and run.data["source"]["edits"] == []
    (place / "app/main.c").write_text("int main(void) { return 50; }\n")
    (place / "app/lib/main.c").write_text("int main(void) { return 60; }\n")
    (place / "app/lib/gone.c").unlink()
    edited = right(begin(place))
    assert records.changed_since(run) == sorted(row["path"] for row in edited.data["source"]["edits"]) == ["lib/gone.c", "lib/main.c", "main.c"]
    git(place / "app/lib", "commit", "-q", "--allow-empty", "-m", "second")
    assert records.changed_since(edited) == ["lib"]


def test_a_submodule_in_a_closed_folder_ends_no_run(place):
    checkout(place / "app")
    (place / "app/.gitmodules").write_text("[submodule \"lib\"]\n\tpath = lib\n")
    (place / "app/lib").symlink_to("x" * 300)   # Nobody can look into it, also not root.
    source = right(begin(place)).data["source"]
    assert source["unknown"] is None and [row["path"] for row in source["edits"]] == [".gitmodules", "lib"]


def test_a_checkout_inside_that_git_cannot_read_hides_no_other_edit(place):
    checkout(place / "app")
    (place / "app/main.c").write_text("int main(void) { return 2; }\n")
    git(place / "app", "init", "-q", "n")
    strange = place / "app" / os.fsdecode(b"caf\xe9")
    checkout(strange)
    (place / "app/.gitmodules").write_text("[submodule \"x\"]\n\tpath = .\n")
    source = right(begin(place)).data["source"]
    assert "n is a checkout of its own" in source["unknown"] and source["unknown"].count("checkout of its own") == 2 and source["files"] is None and source["commit"]
    assert "main.c" in [row["path"] for row in source["edits"]]


def test_the_version_is_that_of_the_spt_that_runs(place, monkeypatch):
    version = records.spt_version
    monkeypatch.setattr(version, "DATA", place / "versions")
    monkeypatch.setitem(version.ITEMS, "spt", place / "spt")
    monkeypatch.setattr(version, "state", lambda: {"active": "9.1.0"})
    for root, named in ((place / "spt", "9.1.0"), (place / "versions/9.0.0/spt", "9.0.0"), (place / "elsewhere", "unknown")):
        root.mkdir(parents=True)
        monkeypatch.setattr(records, "ROOT", root)
        assert records.spt()["version"] == named


def test_a_run_is_found_by_what_a_person_types(place):
    runs = [begin(place, "fuzz"), begin(place, "fuzz"), begin(place, "build")]
    going = begin(place, "fuzz", on=runs[0])
    for words, run in ((["fuzz", "2"], runs[1]), (["fuzz-2"], runs[1]), (["fuzz 1.2"], going), ([runs[0].id], runs[0]), ([runs[0].id[:8]], runs[0]), (["build"], runs[2]), (["fuzz"], going)):
        assert records.find(words, place / "app").id == run.id, words
    (place / "other").mkdir()
    begin(place, "fuzz", project="other")
    assert records.find(["fuzz", "1"], place / "other").data["project"] == str(place / "other")
    for words in (["fuzz", "9"], ["scan"], ["../../etc"], [""]):
        with pytest.raises(records.Problem):
            records.find(words, place / "app")


def test_two_projects_of_one_name_keep_their_own_runs(place):
    (place / "b/app").mkdir(parents=True)
    first, second = begin(place), begin(place, project="b/app")
    assert first.folder != second.folder
    assert [run.id for run in records.every(place / "app")] == [first.id] and [run.id for run in records.every(place / "b/app")] == [second.id]


def test_only_the_logs_of_this_build_count(tmp_path):
    """CTest writes over its own log, and a link in its place leads elsewhere."""
    for name in ("new", "old", "link", "node_modules/x"):
        (tmp_path / name / "Testing/Temporary").mkdir(parents=True)
        (tmp_path / name / "Testing/Temporary/LastTest.log").write_text(name)
    os.utime(tmp_path / "old/Testing/Temporary/LastTest.log", (1, 1))
    link = tmp_path / "link/Testing/Temporary/LastTest.log"
    link.unlink()
    link.symlink_to("/etc/passwd")
    assert [path.read_text() for path in records.test_logs(tmp_path, 2 * 10**9)] == ["new"]
