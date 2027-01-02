"""`spt run YOUR COMMAND` with a stand-in for Docker: which image a command gets, what arrives there, what comes back, and what SPT says about it.
tests/containers/qualify_runs.py does it in the real images."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_run_jobs import Place, checkout, place as place

from scripts import run

run_guard = run.run_guard
SCRIPTS = {"dev": "vite", "start": "npm run -s dev", "preview": "npm run build && vite preview", "build": "tsc --noEmit && vite build", "lint": "eslint .", "e2e": "vite preview & playwright test", "watch": "tsc --watch"}
LACKS = {"web": "make cmake gdb lint eslint check.sh fuz sudo", "build": "npm node npx lint eslint check.sh fuz sudo"}


@pytest.fixture
def app(place: Place):
    """A web app in the project. What no image has is as in the real ones."""
    (place.app / "package.json").write_text(json.dumps({"scripts": SCRIPTS, "devDependencies": {"vitest": "*"}}))
    place.acts(lacks=LACKS)
    return place


def script(place, text, name="check.sh"):
    (place.app / name).write_text(text)
    (place.app / name).chmod(0o755)


def given(place, *words, code=0):
    """What the shell of the container got for this command, and the answer."""
    answer = place.ask(*words, code=code) if words[0] in ("again", "web") else own(place, *words, code=code)
    return place.calls()[-1][-1], answer


def own(place, *words, code=0):
    """The answer to a command. SPT's own options stand before it."""
    place.capsys.readouterr()
    assert run.main(["--json", *words]) == code, place.capsys.readouterr()
    return json.loads(place.capsys.readouterr().out)


@pytest.mark.parametrize("words", [["npm", "run", "lint", "--", "--fix"], ["node", "-e", "console.log('it')", "a b", "*", "", "$HOME", "--", "two\nlines", '"', "--json"], ["./my check.sh", "x y"], ["CI=1", "npm", "test"]])
def test_each_argument_arrives_as_it_was_typed(app, words):
    line, _ = given(app, *words)
    # A shell reads the line. With `:;` before it, a value in front of the command is one more argument here.
    assert subprocess.run(["bash", "-c", f"printf '%s\\0' {line}"], capture_output=True, text=True, check=True).stdout.split("\0")[:-1] == words


def test_one_word_is_a_line_for_the_shell(app):
    assert given(app, "npm ci && npm test")[0] == "npm ci && npm test"
    script(app, "", "my check.sh")
    assert given(app, "my check.sh")[0] == "'./my check.sh'", "a file whose name has a space is no line"
    long = "x" * 300   # No file can have such a name.
    assert given(app, f"node -e {long}")[0] == given(app, "node", "-e", long)[0] == f"node -e {long}"
    app.acts(lacks={"web": long, "build": long})
    assert own(app, long, code=125)["error"]["code"] == "INVALID_ARGUMENTS"


@pytest.mark.parametrize("status", [0, 1, 3, 125, 126, 127, 139])
def test_its_exit_status_comes_back(app, status):
    app.acts(**{"check.sh": f"exit {status}"})
    assert run.main(["./check.sh"]) == status
    shown = app.capsys.readouterr()
    assert f"./check.sh ended with {status}" in shown.err and not shown.out, "standard output is for the command"
    about = app.ask("show", "command", "1")["data"]
    assert (about["state"], about["result"]["counts"]) == ("failed" if status else "finished", {"exit_code": status})


def test_a_container_that_does_not_start_is_no_result_of_the_command(app):
    app.acts(**{"check.sh": "echo 'docker: Error response from daemon: no space left on device' >&2; exit 125"})
    error = own(app, "./check.sh", code=125)["error"]
    assert (error["code"], error["message"]) == ("DOCKER_FAILED", "Docker could not start the container: no space left on device")


@pytest.mark.parametrize(("words", "read", "line"), [
    (["npm", "test"], "", "spt run npm test"), (["bash"], "npm test", "spt run 'THE WHOLE LINE, ALSO WHAT COMES BY <<, < OR |'"),
    (["build"], "the next turns of a loop", "spt run build"), (["again", "command", "1"], "the next turns of a loop", "spt run again command 1")])
def test_who_types_the_line_again_outside_of_the_sandbox_gets_the_same(app, monkeypatch, words, read, line):
    """`spt run bash << END` stays in. Typed alone, as `spt run bash`, it would do nothing and end with 0."""
    own(app, "npm", "ci")
    (app.folder / "bin/docker").write_text("#!/bin/sh\necho permission denied >&2\nexit 1\n")
    (app.folder / "text").write_text(read)
    monkeypatch.setattr(run.jobs.repairs.first_run, "in_sandbox", lambda: True)
    monkeypatch.setattr(run.jobs.repairs.first_run, "outside", lambda typed: typed)
    monkeypatch.setattr(sys, "argv", ["/opt/spt/scripts/run.py", *words])
    with open(app.folder / "text" if read else os.devnull, encoding="utf-8") as source:
        monkeypatch.setattr(sys, "stdin", source)
        error = (app.ask(*words, code=2) if words == ["build"] else app.ask(*words, code=125) if words[0] == "again" else own(app, *words, code=125))["error"]
    assert (error["code"], error["message"]) == ("NO_DOCKER", line)


@pytest.mark.parametrize("word", ["timeout", "eslint", "sh", "tsc"])
@pytest.mark.parametrize(("docker", "reason"), [
    ("echo permission denied >&2; exit 1", "may not use Docker"), ("[ $1 = run ] || exec {real} \"$@\"; echo 'docker: Error response from daemon: no space left on device' >&2; exit 125", "could not start the container: no space")])
def test_what_nobody_could_look_up_is_no_missing_program(app, word, docker, reason):
    """`timeout` reads like `ticket`, and `eslint` like `list`."""
    real, before = app.folder / "bin/docker", app.folder / "bin/docker-before"
    real.rename(before)
    real.write_text(f"#!/bin/sh\n{docker.format(real=before)}\n")
    real.chmod(0o755)
    assert run.main([word, "x"]) == 125 and reason in (said := app.capsys.readouterr().err) and "There is no" not in said


@pytest.mark.parametrize(("command", "source", "arrives"), [
    ("node", "file", True), ("bash", "pipe", True), ("./check.sh", "pipe", True), ("npm", "pipe", True), ("bash", "pipe of a loop", False), ("bash", "read already", False)])
def test_a_text_from_a_pipe_or_a_file_reaches_the_program(app, monkeypatch, command, source, arrives):
    """`spt run bash << END` without its text would do nothing and end with 0. In a loop, the text is the lines of the next turns."""
    script(app, "")
    app.acts(**{command: 'cat > "$IN/got"'})
    text, before = app.folder / "text", os.dup(0)
    text.write_text("one\ntwo\n")
    with open(text, "rb") as file, subprocess.Popen(["cat", text], stdout=subprocess.PIPE) as cat:
        os.lseek(file.fileno(), 4 if source == "read already" else 0, os.SEEK_SET)
        os.dup2((cat.stdout if "pipe" in source else file).fileno(), 0)
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(fileno=lambda: 0, isatty=lambda: False))
        if source == "pipe of a loop":   # The shell above reads from it too.
            cat.wait()
            monkeypatch.setattr(os, "getppid", os.getpid)
        try:
            assert run.main([command]) == 0
            if not arrives:   # It stays for who reads it above, and that is said as long as something is left.
                assert os.read(0, 99) == (b"two\n" if source == "read already" else b"one\ntwo\n") and "To give it to the command: cat | spt run" in app.capsys.readouterr().err
                assert run.main([command]) == 0 and "cat | spt run" not in app.capsys.readouterr().err, "in the last turn of a loop, nothing is lost"
        finally:
            os.dup2(before, 0)
            os.close(before)
    assert ((app.app / "got").read_text(), "-i" in app.calls()[-1]) == ("one\ntwo\n" if arrives else "", arrives), "without -i, Docker gives the container nothing"
    if arrives:
        assert app.ask("again", "command", "1", code=125)["error"]["code"] == "INPUT_NEEDED"


@pytest.mark.parametrize(("line", "stays"), [
    ("cat text | RUN", False), ("RUN < text", False), ("cat text | timeout 9 RUN", False), ("timeout 9 RUN < text", False),
    ("cat text | { RUN; true; }", True), ("{ RUN; true; } < text", True), ("cat text | while read -r one; do timeout 9 RUN; cat > /dev/null; done", True)])
def test_what_the_shell_above_reads_too_stays_there(tmp_path, line, stays):
    (tmp_path / "text").write_text("one\ntwo\n")
    ask = f"'{sys.executable}' -B -c 'import os, sys; sys.path.insert(0, sys.argv[1]); import run_jobs; print(run_jobs.shared(os.fstat(0)))' '{Path(run.__file__).parent}'"
    assert subprocess.run(["bash", "-c", line.replace("RUN", ask)], cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60).stdout == f"{stays}\n"


@pytest.mark.parametrize("before", ["", "sleep 0.5;"])
def test_a_text_that_stays_is_never_lost_without_a_word(app, monkeypatch, before):
    """Also if it comes later. `$S run node a.js | timeout 9 $S run node b.js` takes a second until its first letter."""
    before_this = os.dup(0)
    with subprocess.Popen(["bash", "-c", f"{before} echo one"], stdout=subprocess.PIPE) as late:
        os.dup2(late.stdout.fileno(), 0)
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(fileno=lambda: 0, isatty=lambda: False))
        monkeypatch.setattr(os, "getppid", os.getpid)
        try:
            assert run.main(["bash"]) == 0 and "To give it to the command: cat | spt run" in app.capsys.readouterr().err
            assert os.read(0, 9) == b"one\n" and late.wait() == 0
            assert run.main(["bash"]) == 0 and "cat | spt run" not in app.capsys.readouterr().err, "at its end, nothing is lost"
        finally:
            os.dup2(before_this, 0)
            os.close(before_this)


def test_a_closed_standard_output_changes_no_exit_status():
    assert subprocess.run(["bash", "-c", '"$0" -B "$1" --help >&-', sys.executable, run.__file__], capture_output=True, text=True, timeout=60).returncode == 0


def test_a_program_gets_the_bytes_that_the_command_prints(app, tmp_path):
    app.acts(report=r"printf 'one\r\n\377'; echo two >&2")
    with (tmp_path / "out").open("w") as out, (tmp_path / "err").open("w") as err, pytest.MonkeyPatch.context() as patch:
        patch.setattr(sys, "stdout", out)
        patch.setattr(sys, "stderr", err)
        assert run.main(["npm", "run", "report"]) == 0
    assert (tmp_path / "out").read_bytes() == b"one\r\n\xff" and "two" in (tmp_path / "err").read_text() and "one" not in (tmp_path / "err").read_text()
    assert "2>&1" not in app.calls()[0][-2]
    log, = app.spt.glob("results/app/command-1/logs/*.log")
    assert all(word in log.read_text() for word in ("one", "two")), "the two streams can meet in the middle of a line"
    # In one stream, only the container can keep both in their order.
    given(app, "npm", "run", "report")
    assert app.calls()[1][-2].endswith("2>&1")


@pytest.mark.parametrize(("words", "text", "web", "kind"), [
    (["npm", "test"], "", True, "web"), (["npm", "test"], "", False, "web"), (["make", "-j4"], "", False, "build"), (["cmake", "-B", "b"], "", True, "build"), (["gdb", "x"], "", True, "build"),
    (["./check.sh"], "set -e\nnpm ci && npm test\n", False, "web"), (["bash", "check.sh"], "exec npm test\n", False, "web"), (["./check.sh"], "cmake -B b\n", True, "build"), (["./check.sh"], "make\nnpm test\n", True, "web"),
    (["./check.sh"], "echo 'npm test'  # npm test\n", False, "build"), (["--in", "web", "./check.sh"], "make\n", False, "web"), (["web", "--", "./check.sh"], "make\n", False, "web"), (["cd site && npm test"], "", False, "web")])
def test_a_command_gets_the_image_that_has_what_it_calls(place, words, text, web, kind):
    place.acts(lacks=LACKS)
    (place.app / ("package.json" if web else "Makefile")).write_text("{}")
    script(place, text)
    _, answer = given(place, *words)
    call, options = place.calls()[-1], answer["data"]["record"]["options"]
    assert [one["for"] for one in answer["data"]["record"]["images"]] == [options["in"]] == [kind]
    assert ("build" in call) == (kind == "build"), "the image for C and C++ sets up its compilers with this word"
    assert ("npm_config_fetch_retries=0" in call) == (kind == "web"), "npx waits a minute for a registry"
    assert "offline" not in " ".join(call), "`npm audit` would find 0 vulnerabilities without asking anybody"
    assert call[call.index("-w") + 1] == options["folder"] == str(place.app) and call[call.index("--network") + 1] == "none"


@pytest.mark.parametrize(("words", "line"), [(["lint"], "npm run lint"), (["lint", "--fix", "a b"], "npm run lint -- --fix 'a b'"), (["eslint", "."], "npx eslint ."), (["check.sh", "x"], "./check.sh x")])
def test_a_name_that_only_the_project_knows_is_found_there(app, words, line):
    (app.app / "node_modules/.bin").mkdir(parents=True)
    (app.app / "node_modules/.bin/eslint").touch()
    script(app, "npm test\n")
    assert given(app, *words)[0] == line


@pytest.mark.parametrize(("words", "right"), [(["fuz", "reader"], "spt run fuzz reader"), (["lint"], "spt run list"), (["sudo", "make"], "spt run --help"), (["test"], "spt run web"), (["ls"], "spt run list")])
def test_a_word_that_nobody_knows_starts_nothing(app, words, right):
    (app.app / "package.json").write_text("{}")
    (app.app / "index.html").touch()
    assert run.main(words) == (2 if words in (["test"], ["ls"]) else 125)
    assert f"This works: {right}" in (said := app.capsys.readouterr().err) or right == "spt run --help" and said.rstrip().endswith(right)
    assert f"There is no `spt run {words[0]}`" in said
    assert not app.calls() and not app.ask("list")["data"]["runs"]
    assert run.main(["ls", "-l"]) == 0 and app.calls()[-1][-1] == "ls -l", "with more words it is the program"


@pytest.mark.parametrize(("text", "starts"), [
    ("#!/bin/sh\nset -eu\nexec spt run web\n", False), ("cd site && spt run web | tee log\n", False), ("if ! timeout 60 spt run web; then\n", False), ("CI=1 spt \\\n  run web\n", False), ("#!/usr/bin/env bash\nout=$(spt run web)\n", False),
    ("# spt run web\nnpm test\n", True), ("echo 'spt run web'\n", True), ("cat <<'END'\nusage:\n  spt run web\nEND\nnpm test\n", True), ("cat <<END\nhelp\nEND\nspt run web\n", False), ("cat <<'END' | spt run web\n1\nEND\n", False), ("cat spt.toml\n./spt\n", True), ("command -v spt > /dev/null && exec spt run web\nnpm test\n", True), ("#!/usr/bin/env python3\nspt = 1\n", True)])
def test_a_script_that_calls_spt_is_not_started_in_an_image(app, text, starts):
    script(app, text)
    if starts:
        given(app, "./check.sh")
        return
    for words in (["./check.sh"], ["bash", "-e", "check.sh"]):
        error = own(app, *words, code=125)["error"]
        assert error["code"] == "CALLS_SPT" and f"without `spt run`: {' '.join(words)}\n" in error["message"] and " run web" in error["message"].rpartition("the line in it: spt")[2]
    assert not app.calls()


@pytest.mark.parametrize(("line", "starts"), [("npm run dev", False), ("npm run dev -- --host", False), ("npm run preview", False), ("npx vite", False), ("npm ci && npm run dev", False), ("npm start", False), ("CI=1 npx --no-install vite", False), ("npm run dev 2>&1", False), ("npm run dev &", False),
                                             ("npm run build", True), ("npm run e2e", True), ("npm run watch", True), ("npm run dev & sleep 2; npm test", True), ("npm run dev & npx playwright test", True), ("npx vite --version", True), ("npm run dev -- --help", True), ("npx vite --host", False), ("timeout 5 npm run dev", True)])
def test_a_server_that_nobody_can_open_is_not_started(app, line, starts):
    answer = own(app, line, code=0 if starts else 125)
    assert bool(app.calls()) == starts and (starts or answer["error"]["code"] == "NO_ADDRESS" and "spt run web --live" in answer["error"]["message"])


@pytest.mark.parametrize(("said", "gap", "helps"), [
    ("Failed to install browsers\nError: spawn sudo ENOENT", "BROWSERS_ARE_HERE", "Without `playwright install`"), ("sh: line 1: tsc: command not found", "NOT_INSTALLED", "spt run npm install"), ("Error [ERR_MODULE_NOT_FOUND]: Cannot find package", "NOT_INSTALLED", "spt run npm install"), ("npm error code ENOTCACHED", "NOT_INSTALLED", "npm install"), ("npm error code ENOTFOUND", "NOT_INSTALLED", "npm install"),
    ("./check.sh: line 2: spt: command not found", "CALLS_HOST", "without `spt run`"), ("env: 'docker': No such file or directory", "CALLS_HOST", "calls docker"), ("make: cmake: No such file or directory", "OTHER_IMAGE", "`npm test` needs this one. So it has to be two commands"),
    ("No such file or directory: 'cmake'", "OTHER_IMAGE", "two commands"), ("curl: (6) Could not resolve host: example.test", "NO_NETWORK", "no network"), ("npm error code ENOTCACHED", "NO_NETWORK", "no network"),
    ("error: could not lock config file .git/config: Read-only file system", "GIT_IS_KEPT", "spt run npm ci --ignore-scripts"), ("EROFS: read-only file system, open '/app/.git/hooks/pre-commit'", "GIT_IS_KEPT", "`prepare`"),
    ("[UNRESOLVED_IMPORT] Could not resolve './nope.js' in src/main.ts", None, ""), ("{ env: 'test', port: 3000 }", None, ""), ("No such file or directory: 'test'", None, ""), ("AssertionError: expected cmake: not found", None, ""), ("404 page not found", None, ""), ("1 failed", None, ""), ("", None, "")])
def test_a_failure_that_spt_knows_names_what_helps(app, said, gap, helps):
    script(app, "npm test\n")
    if gap != "NOT_INSTALLED" and said:
        (app.app / "node_modules/vitest").mkdir(parents=True)
    (app.folder / "said").write_text(said)
    app.acts(**{"check.sh": f"cat {app.folder}/said; exit 1"}, lacks=LACKS)
    _, answer = given(app, "./check.sh", code=1)
    assert [one["code"] for one in answer["gaps"]] == ([gap] if gap else []) and helps in "".join(one["message"] for one in answer["gaps"])
    assert run.main(["./check.sh"]) == 1 and helps in " ".join(app.capsys.readouterr().err.split()), "a person reads it below the output"


def test_who_has_all_packages_is_not_sent_to_install_them(app, monkeypatch):
    def hint(said="sh: line 1: tsc: command not found"):
        app.acts(npm=f"echo '{said}'; exit 1", lacks=LACKS)
        return [one["code"] for one in own(app, "npm", "test", code=1)["gaps"]]
    part = app.app / "packages/a"
    part.mkdir(parents=True)
    (part / "package.json").write_text('{"dependencies": {"zod": "*"}}')
    checkout(app.app)
    monkeypatch.chdir(part)
    (app.app / "node_modules/.vite").mkdir(parents=True)
    assert hint() == ["NOT_INSTALLED"], "Vite makes this folder also without an install"
    (app.app / "node_modules/zod").mkdir()
    assert hint() == [], "the packages of a workspace lie at its top"
    monkeypatch.chdir(app.app)
    (app.app / "node_modules").rename(app.folder / "away")
    (app.app / "package.json").write_text("{}")
    assert hint("404 page not found") == [], "it names no package"


@pytest.mark.parametrize(("words", "missing", "says"), [
    (["make", "test"], "npm", "npm is in SPT's image for web apps, and `make test` needs this one. So it has to be two commands."),
    (["python3", "a.py"], "cmake", "cmake is in SPT's image for C and C++: spt run --in build python3 a.py")])
def test_no_hint_sends_a_command_back_and_forth(app, words, missing, says):
    app.acts(**{words[0]: f"echo 'sh: line 1: {missing}: command not found'; exit 127"}, lacks=LACKS)
    assert [one["message"] for one in own(app, *words, code=127)["gaps"]] == [says]


def test_a_script_outside_of_the_project_is_named(app):
    script(app, "", "../outside.sh")
    app.acts(**{"outside.sh": "exit 127"})
    assert [one["code"] for one in own(app, "../outside.sh", code=127)["gaps"]] == ["OUTSIDE"]


def test_it_leaves_the_command_of_the_builds_alone(place):
    (place.app / "Makefile").write_text("all:\n")
    given(place, "make", "special")
    assert place.ask("build")["data"]["record"]["options"]["command"] is None
    place.ask("build", "--", "make", "release")
    given(place, "make", "special")
    assert place.ask("build")["data"]["record"]["options"]["command"] == "make release"


def test_again_is_the_same_command_in_the_same_folder_and_image(app, monkeypatch):
    checkout(app.app)
    (app.app / "src").mkdir()
    monkeypatch.chdir(app.app / "src")
    given(app, "--in", "build", "cc -c a.c")
    monkeypatch.chdir(app.app)
    line, answer = given(app, "again", "command", "1")
    call, options = app.calls()[-1], answer["data"]["record"]["options"]
    assert line == "cc -c a.c" and options == {"in": "build", "command": "cc -c a.c", "folder": str(app.app / "src")} and call[call.index("-w") + 1] == options["folder"]
    assert given(app, "again", "command", "1", "--", "cc", "-c", "b.c")[0] == "cc -c b.c"
    given(app, "TOKEN=Lindenblatt9 ./check.sh")
    assert app.ask("again", "command", "4", code=125)["error"]["code"] == "SECRET_NEEDED" and "Lindenblatt9" not in "".join(one.read_text() for one in app.spt.rglob("*") if one.is_file())


def test_the_whole_project_is_there_from_each_folder_in_it(app, monkeypatch):
    (app.app / "src").mkdir()
    monkeypatch.chdir(app.app / "src")
    for _ in range(2):   # First without Git, as npm finds the app itself, and then with it.
        given(app, "npm", "test")
        call = app.calls()[-1]
        assert call[call.index("-w") + 1] == str(app.app / "src") and f'type=bind,"source={app.app}","target={app.app}"' in call
        checkout(app.app) if not (app.app / ".git").exists() else None
    (app.folder / "package.json").write_text("{}")
    monkeypatch.setattr(Path, "home", lambda: app.folder)
    other = app.folder / "other"
    other.mkdir()
    monkeypatch.chdir(other)
    given(app, "npm", "test")
    assert f'type=bind,"source={other}","target={other}"' in app.calls()[-1], "a home folder is no project"


def test_who_asks_for_an_answer_in_a_form_gets_one(app):
    for words in (["--json"], ["--json", "--in", "web"], ["--json", "--in", "other", "npm", "test"], ["--json", "--nope", "npm"], ["fuz", "--json"]):
        app.capsys.readouterr()
        assert run.main(words) == 125 and json.loads(app.capsys.readouterr().out)["status"] == "error" and not app.calls()
    (app.app / "Makefile").write_text("all:\n")
    app.capsys.readouterr()
    assert run.main(["--json", "build"]) == 0 and json.loads(app.capsys.readouterr().out)["data"]["name"] == "build 1", "an option of a job can stand before it"
    assert run.main(["--json", "again", "build", "1"]) == 0 and json.loads(app.capsys.readouterr().out)["data"]["name"] == "build 2"


def test_the_log_is_named_also_if_nobody_reads_the_output(app):
    app.acts(npm="echo one line")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sys, "stdout", None)   # As with `>&-`.
        assert run.main(["npm", "test"]) == 0
    app.capsys.readouterr()
    assert run.main(["show", "command", "1"]) == 0
    log = next(line.split()[1] for line in app.capsys.readouterr().out.splitlines() if line.split()[:1] == ["Log"])
    assert Path(log).read_text() == "one line\n"


def test_a_tested_web_app_says_how_its_own_scripts_run(app, monkeypatch):
    monkeypatch.setattr(run.shutil, "which", lambda name: None)
    assert run.own_scripts(app.app) == "Your own scripts and npm commands run in the same image: spt run npm run lint"
    script(app, "exec spt run web\n", "check-a.sh")
    script(app, "docker run image npm test\nnpm test\n", "check-b.sh")
    script(app, "npm run build\n", "deploy.sh")
    assert run.own_scripts(app.app).endswith("spt run npm run lint")
    (app.app / "scripts").mkdir()
    script(app, "npm test\n", "scripts/ci.sh")
    assert run.own_scripts(app.app) == "ci.sh calls npm, which this machine lacks. In the image it runs like this: spt run ./scripts/ci.sh"
    monkeypatch.chdir(app.app / "scripts")
    assert run.own_scripts(app.app).endswith(": spt run ./ci.sh")
    monkeypatch.chdir(app.folder)
    line = run.own_scripts(app.app).rpartition(": ")[2]
    assert line == f"spt run --project {app.app} ./scripts/ci.sh" and given(app, *line.split()[2:])[0] == "./scripts/ci.sh"
    monkeypatch.setattr(run.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert run.own_scripts(app.app) is None, "npm is on this machine"
