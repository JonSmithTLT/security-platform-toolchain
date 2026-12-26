"""The always-running source search server: its tools over real checkouts, then over real HTTP."""

import asyncio
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands import source_http, source_search
from containers import every_tool, source_sample as sample
from containers.every_tool import lines

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def projects(tmp_path_factory):
    root = tmp_path_factory.mktemp("projects")
    commits = sample.history(root)
    commits.append(sample.large(root / "original"))
    (root / "original").rename(root / "meter")
    shutil.copytree(root / "meter", root / "my project")
    sample.git(root / "meter", "worktree", "add", "-q", "--detach", str(root / "old"), commits[0])
    (root / "empty").mkdir()
    sample.git(root / "empty", "init", "-q")
    (root / "borrowed").mkdir()
    (root / "borrowed" / ".git").write_text("gitdir: /nowhere/else\n")
    (root / "notes").mkdir()
    return root, commits


def test_list_names_every_checkout_or_says_why_not(projects):
    root, (first, second, _) = projects
    reply = source_http.list_repositories(root)
    Draft7Validator.check_schema(source_http.LIST_OUTPUT)
    Draft7Validator(source_http.LIST_OUTPUT).validate(reply)
    assert reply["repositories"] == [
        {"repository": "meter", "commit": second, "branch": "main"},
        {"repository": "old", "commit": first, "branch": None}]
    reasons = {row["folder"]: row["reason"] for row in reply["skipped"]}
    assert reasons.keys() == {"borrowed", "empty", "my project"}
    assert "Rename" in reasons["my project"] and "no commit" in reasons["empty"]
    assert "self-contained" in reasons["borrowed"]


def test_slow_and_dangling_checkouts_are_named_and_do_not_hold_up_the_rest(projects, tmp_path, monkeypatch):
    root, (_, commit, _) = projects
    shutil.copytree(root / "meter", tmp_path / "zz")
    (tmp_path / "away").symlink_to("/nowhere/else")
    # A link that cannot be followed at all, like one into a folder of another user.
    (tmp_path / "loop").symlink_to("loop")
    for number in range(8):
        shutil.copytree(root / "meter", tmp_path / f"slow{number}")
    git = source_http.subprocess.run

    def slow(command, *args, env, **options):
        if "/slow" in env.get("GIT_DIR", ""):
            command = ["sleep", "30"]
        return git(command, *args, env=env, **options)

    monkeypatch.setattr(source_http.subprocess, "run", slow)
    monkeypatch.setattr(source_http, "LIST_SECONDS", 2)
    begin = time.monotonic()
    reply = source_http.list_repositories(tmp_path)
    assert time.monotonic() - begin < 3
    Draft7Validator(source_http.LIST_OUTPUT).validate(reply)
    reasons = {row["folder"]: row["reason"] for row in reply["skipped"]}
    assert "cannot be read" in reasons.pop("away") and "cannot be read" in reasons.pop("loop")
    assert "too long" in reasons["slow0"]
    # Five slow folders use up the time. The rest are named, not lost.
    assert reasons.keys() | {row["repository"] for row in reply["repositories"]} == {
        "zz", *(f"slow{number}" for number in range(8))}

    # One slow folder alone does not use up the time of the next one.
    for number in range(1, 8):
        shutil.rmtree(tmp_path / f"slow{number}")
    assert source_http.list_repositories(tmp_path)["repositories"] == [
        {"repository": "zz", "commit": commit, "branch": "main"}]


@pytest.mark.skipif(os.getuid() == 0, reason="root can follow every link")
def test_a_link_into_a_closed_folder_does_not_hide_the_others(projects, tmp_path):
    shutil.copytree(projects[0] / "meter", tmp_path / "root/meter")
    (tmp_path / "closed").mkdir()
    (tmp_path / "root/link").symlink_to(tmp_path / "closed/inside")
    (tmp_path / "root/other").symlink_to(tmp_path / "closed")
    (tmp_path / "root/notes.txt").write_text("not a folder")
    (tmp_path / "root/lost+found").mkdir(0)
    (tmp_path / "closed").chmod(0)
    try:
        reply = source_http.list_repositories(tmp_path / "root")
    finally:
        (tmp_path / "closed").chmod(0o700)
    assert [row["repository"] for row in reply["repositories"]] == ["meter"]
    assert [row["folder"] for row in reply["skipped"]] == ["link", "lost+found", "other"]
    assert reply["skipped"][1]["reason"] == "It cannot be read."


def test_a_missing_projects_folder_is_an_error_and_not_an_empty_list(tmp_path):
    reply = source_http.list_repositories(tmp_path / "gone")
    Draft7Validator(source_http.LIST_OUTPUT).validate(reply)
    assert reply["status"] == "error" and str(tmp_path) not in str(reply)
    assert source_http.list_repositories(tmp_path)["status"] == "empty"


def test_search_uses_the_commit_checked_out_now(projects, tmp_path):
    root, (first, second, _) = projects
    shutil.copytree(root / "meter", tmp_path / "meter")
    query = {"repository": "meter", "query": "return scale_reading(x);"}
    nothing = True, f"[meter at {second}. No line matches.]"
    assert source_http.search(tmp_path, query) == nothing
    sample.git(tmp_path / "meter", "checkout", "-q", first)
    assert source_http.search(tmp_path, query) == (
        True, f"src/meter.c:11:    return scale_reading(x);\n[meter at {first}. 1 line.]")
    assert source_http.search(tmp_path, dict(query, commit=second)) == nothing
    failed, text = source_http.search(tmp_path, dict(query, commit=second[:12]))
    assert not failed and text.startswith("INVALID_REQUEST: ") and "commit is a full lowercase commit ID" in text
    # The commit of the last line keeps the next page on the same code.
    assert "give the commit from the last line" in source_http.SEARCH_DESCRIPTION
    failed, text = source_http.search(tmp_path, dict(query, commit="0" * 40))
    assert not failed and text.startswith("COMMIT_UNAVAILABLE: The checkout has no such commit. Omit commit")


def test_a_search_without_a_repository(projects, tmp_path):
    root, _ = projects
    fine, text = source_http.search(root, {"query": "meter_report"})
    assert not fine and text == ("REPOSITORY_UNAVAILABLE: Say which repository to search. Repositories here: "
                                 f"{', '.join(source_http.names(root))}.")
    shutil.copytree(root / "meter", tmp_path / "only")
    fine, text = source_http.search(tmp_path, {"query": "meter_report"})
    assert fine and text.startswith("src/decoy.c:2:") and text.count("\n") == 2
    assert not source_http.search(tmp_path / "gone", {"query": "x"})[0]


@pytest.mark.parametrize("arguments, code", [
    (None, "INVALID_REQUEST"),
    ({"repository": "meter"}, "INVALID_REQUEST"),
    ({"repository": "..", "query": "x"}, "INVALID_REQUEST"),
    ({"repository": "../meter", "query": "x"}, "INVALID_REQUEST"),
    ({"repository": "meter/.git", "query": "x"}, "INVALID_REQUEST"),
    ({"repository": "meter\n", "query": "x"}, "INVALID_REQUEST"),
    ({"repository": ["meter"], "query": "x"}, "INVALID_REQUEST"),
    ({"repository": "meter", "query": "x", "commit": None}, "INVALID_REQUEST"),
    ({"repository": "meter", "query": "x", "commit": "HEAD"}, "INVALID_REQUEST"),
    ({"repository": "meter", "query": "x", "commit": "--help"}, "INVALID_REQUEST"),
    ({"repository": "meter", "query": "x", "repo": "/etc"}, "INVALID_REQUEST"),
    ({"repository": "meter", "query": "x", "commit": "a" * 40}, "COMMIT_UNAVAILABLE"),
    ({"repository": "nope", "query": "x"}, "REPOSITORY_UNAVAILABLE"),
    ({"repository": "notes", "query": "x"}, "REPOSITORY_UNAVAILABLE"),
    ({"repository": "borrowed", "query": "x"}, "REPOSITORY_UNAVAILABLE"),
    ({"repository": "empty", "query": "x"}, "COMMIT_UNAVAILABLE"),
])
@pytest.mark.parametrize("tool", ["search_source", "trace_source"])
def test_bad_requests_get_a_stable_code(projects, arguments, code, tool):
    trace = tool == "trace_source"
    if trace and arguments and "query" in arguments:
        arguments = {{"query": "name"}.get(key, key): value for key, value in arguments.items()}
    reply = source_http.search(projects[0], arguments, tool)
    if trace:
        Draft7Validator(source_http.source_mcp.TRACE_OUTPUT).validate(reply)
        assert reply["error"]["code"] == code and reply["result"] is None
    else:
        assert not reply[0] and reply[1].startswith(f"{code}: ")
    assert str(projects[0]) not in str(reply)


def test_a_trace_needs_a_repository(projects):
    for arguments in ({}, {"name": "x"}):
        assert source_http.search(projects[0], arguments, "trace_source")["error"]["code"] == "INVALID_REQUEST"


def test_trace_uses_the_commit_checked_out_now(projects, tmp_path):
    root, (first, second, _) = projects
    shutil.copytree(root / "meter", tmp_path / "meter")
    query = {"repository": "meter", "function": "meter_report@src/meter.c"}
    Draft7Validator.check_schema(source_http.TRACE_INPUT)
    assert Draft7Validator(source_http.TRACE_INPUT).is_valid(query)
    for commit in (second, first):
        sample.git(tmp_path / "meter", "checkout", "-q", commit)
        reply = source_http.search(tmp_path, query, "trace_source")
        Draft7Validator(source_http.source_mcp.TRACE_OUTPUT).validate(reply)
        assert reply["status"] == "ok" and reply["result"]["source"] == {"repository": "meter", "commit": commit}
    # Only the person who runs the server may name a compile database.
    reply = source_http.search(tmp_path, dict(query, compile_commands="/etc/passwd"), "trace_source")
    assert reply["error"]["code"] == "INVALID_REQUEST"
    assert "commit checked out now" in source_http.TRACE_DESCRIPTION and "commit from result" in source_http.TRACE_DESCRIPTION


def test_the_schema_accepts_any_repository_and_commit():
    Draft7Validator.check_schema(source_http.SEARCH_INPUT)
    accepts = Draft7Validator(source_http.SEARCH_INPUT).is_valid
    assert accepts({"repository": "meter", "query": "x"}) and accepts({"repository": "m", "query": ["x"], "commit": "a" * 64})
    assert accepts({"query": "x"}) and not accepts({"repository": "../m", "query": "x"})


def test_every_wait_and_search_fits_in_the_time_a_client_allows():
    longest = max(source_http.LIST_SECONDS, source_http.HEAD_SECONDS + source_http.source_git.SECONDS)
    assert source_http.WAIT + longest < 60 and source_http.STUCK_SECONDS > 2 * longest
    assert source_http.WAIT + source_http.TRACE_WAIT < 60 and source_http.STUCK_SECONDS > source_http.TRACE_WAIT + 10
    assert source_http.MESSAGES.keys() - {"SEARCH_BUSY"} <= source_search.MESSAGES.keys()


def test_the_image_has_every_module_the_server_needs():
    recipe = (ROOT / "images/search/Dockerfile").read_text(encoding="utf-8")
    # A syntax line makes BuildKit fetch a frontend image, which an offline builder cannot.
    assert not any(line.replace(" ", "").lower().startswith("#syntax=") for line in recipe.splitlines())
    copied = set(re.findall(r"commands/((?:ghidra_reader/)?\w+)\.py", recipe))
    needed, new = set(), {"source_http", "search_http"}
    while new:
        name = new.pop()
        needed.add(name)
        text = (ROOT / f"commands/{name}.py").read_text(encoding="utf-8")
        for line in re.findall(r"^from commands import (.+)$", text, re.MULTILINE):
            new |= {item.strip() for item in line.split(",")} - needed
        new |= set(re.findall(r"^from commands\.(\w+) import", text, re.MULTILINE)) - needed - {"ghidra_reader"}
        # An import inside a function is for what the image can do without.
        for line in re.findall(r"^from (?:commands\.ghidra_reader|\.) import (.+)$", text, re.MULTILINE):
            new |= {f"ghidra_reader/{item.strip()}" for item in line.split(",")} - needed
    assert copied == needed


def test_the_image_and_the_checks_use_the_same_packages():
    def pins(path):
        return dict(line.split()[0].split("==", 1) for line in (ROOT / path).read_text(encoding="utf-8").splitlines()
                    if re.match(r"[a-z]", line))

    image, checks = pins("requirements/py312/core-python.lock"), pins(".github/ci/requirements.txt")
    shared = image.keys() & checks.keys()
    assert {"mcp", "starlette", "uvicorn", "pydantic", "anyio", "jsonschema"} <= shared
    drift = {name: (image[name], checks[name]) for name in sorted(shared) if image[name] != checks[name]}
    assert not drift, f"Change the search lock and .github/ci/requirements.txt together: {drift}"


def test_several_clients_over_http(projects, tmp_path):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        pytest.importorskip("mcp")
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    root, (_, commit, _) = projects
    token = tmp_path / "token"
    token.write_text("t" * 43)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen([sys.executable, "-E", "-B", "-m", "commands.source_http", "--root", str(root),
                                "--token-file", str(token), "--port", str(port)], cwd=ROOT,
                               stderr=subprocess.PIPE, text=True)
    query = {"repository": "meter", "query": "meter_report"}

    async def found(session, arguments):
        return lines(await session.call_tool("search_source", arguments))

    async def client(whole=False):
        async with streamablehttp_client(f"http://127.0.0.1:{port}/mcp", headers={
                "Authorization": f"Bearer {'t' * 43}"}) as (rx, tx, _), ClientSession(rx, tx) as session:
            await session.initialize()
            tools = [tool.name for tool in (await session.list_tools()).tools]
            assert tools == ["list_repositories", "search_source", "trace_source", "server_status"]
            listed = await session.call_tool("list_repositories", {})
            assert [row["repository"] for row in listed.structuredContent["repositories"]] == ["meter", "old"]
            traced = await session.call_tool("trace_source", {"repository": "meter", "function": "meter_report@src/meter.c"})
            assert traced.structuredContent["status"] == "ok" and not traced.isError
            if whole:
                await every_tool.large(lambda **arguments: found(session, arguments), projects[1][2])
            bad = await session.call_tool("search_source", {"repository": "nope", "query": "x"})
            assert bad.isError and bad.content[0].text.startswith("REPOSITORY_UNAVAILABLE: ")
            return await asyncio.gather(*[session.call_tool("search_source", query) for _ in range(4)])

    async def main():
        return await asyncio.wait_for(asyncio.gather(client(True), client(), client()), 40)

    try:
        end = time.monotonic() + 20
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                assert process.poll() is None and time.monotonic() < end
                time.sleep(0.05)
        for replies in asyncio.run(main()):
            for reply in replies:
                found, note = lines(reply)
                assert len(found) == 2 and note == f"meter at {commit}. 2 lines."
    finally:
        process.terminate()
        _, errors = process.communicate(timeout=20)
    # One line for each call and nothing about what was asked.
    first, *calls, last = errors.splitlines()
    assert "spt-source starts" in first and "spt-source stops" in last
    assert calls and all(re.search(r" \[INFO \] call \d+ (?:list_repositories|search_source|trace_source) from "
                                   r"python-httpx/[\d.]+ [0-9a-f]{6}: [A-Za-z_]+ in ", line) for line in calls), errors
    assert "meter" not in errors


TRACE = {"repository": "meter", "function": "meter_report@src/meter.c"}


@pytest.fixture
def tracer(projects):
    tracer = source_http.Tracer(projects[0])
    yield tracer
    tracer.close()


def test_a_trace_runs_in_its_own_process_that_can_end(tracer):
    assert tracer(TRACE)["status"] == "ok"
    child = tracer._child
    assert tracer(dict(TRACE, function="none"))["status"] and tracer._child is child
    child.kill()
    child.wait()
    assert tracer(TRACE)["status"] == "ok" and tracer._child is not child
    assert tracer(dict(TRACE, function="x" * 200_000))["error"]["code"] == "INVALID_REQUEST"
    child = tracer._child
    child.stdin.close()
    assert child.wait(5) == 0   # As when the server is gone.


def test_an_answer_that_is_cut_off_does_not_block_the_next_trace(tracer, monkeypatch):
    whole = tracer._command
    tracer._command = ["/bin/sh", "-c", "read line; printf '{\"status\": \"ok'"]
    assert tracer(TRACE)["error"]["code"] == "TRACE_LIMIT"
    tracer._command = whole
    assert tracer(TRACE)["status"] == "ok"


def test_a_late_answer_is_never_about_an_older_commit(projects, tmp_path, monkeypatch):
    root, (first, second, _) = projects
    shutil.copytree(root / "meter", tmp_path / "meter")
    sample.git(tmp_path / "meter", "checkout", "-q", first)
    tracer = source_http.Tracer(tmp_path)
    try:
        assert tracer(TRACE)["status"] == "ok"
        os.kill(tracer._child.pid, signal.SIGSTOP)
        monkeypatch.setattr(source_http, "TRACE_WAIT", 0.2)
        assert tracer(TRACE)["error"]["code"] == "TRACE_NOT_READY"
        os.kill(tracer._child.pid, signal.SIGCONT)
        monkeypatch.setattr(source_http, "TRACE_WAIT", 20)
        with tracer._changed:
            assert tracer._changed.wait_for(lambda: tracer._reply, 20)
        sample.git(tmp_path / "meter", "checkout", "-q", second)
        assert tracer(TRACE)["result"]["source"]["commit"] == second
    finally:
        tracer.close()


def test_a_trace_that_takes_long_goes_on_and_the_next_call_gets_it(tracer, monkeypatch):
    assert tracer(TRACE)["status"] == "ok"
    child = tracer._child
    monkeypatch.setattr(source_http, "TRACE_WAIT", 0.3)
    os.kill(child.pid, signal.SIGSTOP)
    reply = tracer(TRACE)
    Draft7Validator(source_http.source_mcp.TRACE_OUTPUT).validate(reply)
    assert reply["error"]["code"] == "TRACE_NOT_READY"
    assert tracer(dict(TRACE, repository="other"))["error"]["code"] == "TRACE_NOT_READY"
    os.kill(child.pid, signal.SIGCONT)
    monkeypatch.setattr(source_http, "TRACE_WAIT", 20)
    assert tracer(TRACE)["status"] == "ok" and tracer._child is child
    # One that never ends is stopped, and the next one works again.
    os.kill(child.pid, signal.SIGSTOP)
    monkeypatch.setattr(source_http, "TRACE_WAIT", 0.3)
    monkeypatch.setattr(source_http, "TRACE_SECONDS", 0.1)
    assert tracer(TRACE)["error"]["code"] == "TRACE_NOT_READY"
    assert tracer(TRACE)["error"]["code"] == "TRACE_LIMIT"
    monkeypatch.setattr(source_http, "TRACE_WAIT", 20)
    assert tracer(TRACE)["status"] == "ok" and child.wait(5) == -signal.SIGKILL


def test_a_trace_that_stops_reading_for_now_says_where_it_is(projects, monkeypatch):
    # Here the process answers in time, because its own time for one call is up.
    script = (f"import json, sys\nsys.stdin.readline()\nof = {source_http._project(TRACE)}\n"
              "print(json.dumps({'step': ['Reading the C code', 1200, 4000], 'of': of}))\n"
              "print(json.dumps({'status': 'error', 'result': None, 'error': {'code': 'TRACE_NOT_READY', 'message': 'x'}}), flush=True)\n"
              "sys.stdin.readline()\n")
    tracer = source_http.Tracer(projects[0])
    monkeypatch.setattr(tracer, "_command", [sys.executable, "-c", script])
    try:
        reply = tracer(TRACE)
        Draft7Validator(source_http.source_mcp.TRACE_OUTPUT).validate(reply)
        assert reply["error"] == {"code": "TRACE_NOT_READY", "message": source_http.source_trace.MESSAGES["TRACE_NOT_READY"]
                                  + " It is at: Reading the C code: 1,200 of 4,000 (30%)."}
    finally:
        tracer.close()


def test_the_state_shows_what_is_read_between_the_questions(projects, monkeypatch):
    # The first line of a question says what the process does: its answer, and the lines after that.
    script = """
import json, sys, time
from commands import source_http
def say(**message):
    print(json.dumps(message), flush=True)
def asked():
    return source_http._project(json.loads(sys.stdin.readline()))
def not_ready():
    say(status="error", result=None, error={"code": "TRACE_NOT_READY", "message": "x"})
first = asked()
say(step=["Reading the C code", 1, 4], of=first)
not_ready()
time.sleep(0.3)
say(step=["Reading the C code", 3, 4], of=first)
other = asked()
say(step=["Reading the C code", 4, 4], of=first)
time.sleep(0.5)
say(status="ok", result=None, error=None)
say(step=["Matching functions and calls", None, None], of=first)
sys.stdin.readline()
time.sleep(0.6)
not_ready()
say(left=[])
sys.stdin.readline()
say(left=[])
say(step=["Following the code", None, None], of=first)
time.sleep(0.6)
sys.stdin.readline()
"""
    state = source_http.server_state.State("spt-source", "1")
    tracer = source_http.Tracer(projects[0], state)
    tracer._command = [sys.executable, "-c", script]

    def shown(step):
        end = time.monotonic() + 10
        while [work.shown()["step"] for work in state.others] != step and time.monotonic() < end:
            time.sleep(0.01)
        assert [work.shown()["step"] for work in state.others] == step
        return [work.shown()["done"] for work in state.others]

    try:
        assert "1 of 4 (25%)" in tracer(TRACE)["error"]["message"]
        time.sleep(0.6)
        assert shown(["Reading the C code"]) == [3]
        # An answer about another project does not hide that the first one goes on.
        first, = state.others
        reply = []
        asking = threading.Thread(target=lambda: reply.append(tracer(dict(TRACE, repository="old"))))
        asking.start()
        # Until the process comes to the new question, it has nothing to say about it.
        assert shown([source_http.source_trace.WAITS]) == [None]
        asking.join()
        assert reply[0]["status"] == "ok"
        shown(["Matching functions and calls"])
        assert state.others == {first}
        # The process can be done before anybody comes for its answer.
        monkeypatch.setattr(source_http, "TRACE_WAIT", 0.2)
        assert tracer(TRACE)["error"]["code"] == "TRACE_NOT_READY"
        shown([])
        # That it was done before it saw a question says nothing about that question.
        tracer(TRACE)
        shown(["Following the code"])
    finally:
        tracer.close()
    assert not state.others


def test_a_question_that_waits_for_another_project_says_so(projects, monkeypatch):
    other = dict(TRACE, repository="old")
    script = f"""
import json, sys, time
def say(**message):
    print(json.dumps(message), flush=True)
first, other = {source_http._project(TRACE)}, {source_http._project(other)}
say(step=["Reading the C code", 1, 4], of=first)
time.sleep(1)
say(status="error", result=None, error={{"code": "TRACE_NOT_READY", "message": "x"}})
sys.stdin.readline(), sys.stdin.readline()
say(status="error", result=None, error={{"code": "TRACE_NOT_READY", "message": "x"}})
say(left=[other])
time.sleep(0.3)
say(step=["Reading the C code", 2, 4], of=other)
sys.stdin.readline()
time.sleep(9)
"""
    state = source_http.server_state.State("spt-source", "1")
    tracer = source_http.Tracer(projects[0], state)
    tracer._command = [sys.executable, "-c", script]
    try:
        monkeypatch.setattr(source_http, "TRACE_WAIT", 0.5)
        assert tracer(TRACE)["error"]["message"].endswith("It is at: Reading the C code: 1 of 4 (25%).")
        old = tracer._works[source_http._project(TRACE)]
        request = source_http.server_state.Request(1, source_http.server_state.Work("trace_source"))
        token = source_http.server_state.REQUEST.set(request)
        monkeypatch.setattr(source_http, "TRACE_WAIT", 0.2)
        assert tracer(other)["error"]["message"].endswith(f"It is at: {source_http.source_trace.WAITS}.")
        assert request.work.line().startswith("Waiting for trace_source. It is at: Reading the C code: 1 of 4")
        source_http.server_state.REQUEST.reset(token)
        monkeypatch.setattr(source_http, "TRACE_WAIT", 5)
        assert tracer(other)["error"]["code"] == "TRACE_NOT_READY"
        # The first project was finished. A new question about it starts anew, with a new time.
        end = time.monotonic() + 5
        while source_http._project(TRACE) in tracer._works and time.monotonic() < end:
            time.sleep(0.01)
        assert list(tracer._works) == [source_http._project(other)] and state.others == set(tracer._works.values())
        monkeypatch.setattr(source_http, "TRACE_WAIT", 0.1)
        tracer(TRACE)
        assert tracer._works[source_http._project(TRACE)] is not old
    finally:
        tracer.close()


def test_wrong_questions_leave_nothing_behind(projects):
    state = source_http.server_state.State("spt-source", "1")
    tracer = source_http.Tracer(projects[0], state)
    try:
        for number in range(20):
            wrong = dict(TRACE, path=f"none{number}", limit=0)
            assert tracer(wrong)["error"]["code"] == "INVALID_REQUEST"
        end = time.monotonic() + 5
        while tracer._works and time.monotonic() < end:
            time.sleep(0.01)
        assert not tracer._works and not state.others and not tracer._reading
    finally:
        tracer.close()


def test_a_long_trace_says_where_it_is_also_when_nobody_waits(projects, monkeypatch):
    state = source_http.server_state.State("spt-source", "1")
    tracer = source_http.Tracer(projects[0], state)
    state.details = source_http.details(projects[0], tracer)
    steps = (f'import json, sys, time\nof = {source_http._project(TRACE)}\nfor line in sys.stdin:\n for done in (10, 20):\n'
             '  print(json.dumps({"step": ["Reading C files", done, 40], "of": of}), flush=True)\n'
             ' time.sleep(0.6)\n print(json.dumps({"status": "ok"}), flush=True)\n')
    tracer._command = [sys.executable, "-c", steps]
    monkeypatch.setattr(source_http, "TRACE_WAIT", 0.4)
    try:
        reply = tracer(TRACE)
        assert reply["error"]["message"].endswith("It is at: Reading C files: 20 of 40 (50%).")
        health = asyncio.run(state.health())
        assert [(one["tool"], one["state"], one["done"]) for one in health["work"]] == [("trace_source", "running", 20)]
        assert health["details"]["repositories"] and health["details"]["trace_memory_bytes"] > 1 << 20
        with tracer._changed:
            assert tracer._changed.wait_for(lambda: tracer._reply, 10)
        assert not state.others
        tracer.close()
        assert tracer.memory() is None
        # Its own process names its steps too.
        sent = []
        own = source_http._Steps(sent.append)
        own.about("a")
        own.at("Reading", 1, 9), own.at("Reading", 2, 9), own.at("Following")
        own.about("b")
        own.only(["a", "b"]), own.about("a"), own.only(["b"]), own.about("a")
        assert [(one["of"], *one["step"]) for one in sent] == [
            ("a", "Reading", 1, 9), ("a", "Following", None, None), ("a", "Following", None, None)]
    finally:
        tracer.close()


def test_the_health_recovers_after_a_listing_that_failed_or_hung(projects, monkeypatch):
    real, ask = source_http.list_repositories, source_http.details(projects[0], source_http.Tracer(projects[0]))
    release = threading.Event()

    async def main():
        def broken(root):
            raise OSError(5, "gone")
        monkeypatch.setattr(source_http, "list_repositories", broken)
        codes = [(await ask())["problem"]["code"]]
        monkeypatch.setattr(source_http, "list_repositories", lambda root: release.wait(10) and real(root))
        monkeypatch.setattr(source_http, "LOOK_WAIT", 0.05)
        monkeypatch.setattr(source_http, "LIST_SECONDS", 0.01)
        hung = (await ask())["problem"]
        release.set()
        monkeypatch.setattr(source_http, "LOOK_WAIT", 10)
        monkeypatch.setattr(source_http, "LIST_SECONDS", 15)
        return codes, hung["message"], (await ask())["state"]
    codes, hung, state = asyncio.run(main())
    assert codes == ["PROJECTS_UNAVAILABLE"] and "does not answer" in hung and state == "ready"


SLOW = """
import os, signal, sys, time
from commands import source_http
source_http.SLICE = 0.2
source_http.source_trace.SECONDS = 1.5
parts, starts = {}, {}

def error(code):
    return source_http._error(code, source_http.source_trace)

def search(root, arguments, tool):
    name = arguments["repository"]
    if arguments.get("name") == "wrong":
        return error("INVALID_REQUEST")
    if name == "small":
        return {"status": "ok", "result": {"parts": parts, "starts": starts}, "error": None}
    if name == "waits" and "large" in parts and parts["large"] < 8:
        return error("TRACE_NOT_READY")
    time.sleep(source_http.source_trace.SECONDS)
    parts[name] = parts.get(name, 0) + 1
    if parts[name] == 1:
        starts[name] = starts.get(name, 0) + 1
    if parts[name] < 8:
        return error("TRACE_NOT_READY")
    if name == "killed":
        os.kill(os.getpid(), signal.SIGKILL)
    if name == "failed":
        del parts[name]
        return error("TRACE_LIMIT")
    return {"status": "ok", "result": {"parts": parts[name]}, "error": None}

source_http.search = search
source_http.answer_traces(None)
"""


@pytest.fixture
def slow(tmp_path):
    """A tracer whose process needs eight parts for every project but one."""
    made = source_http.Tracer(tmp_path)
    made._command = [sys.executable, "-c", SLOW]

    def ask(name, /, **more):
        reply = made({"repository": name, **more})
        return reply["status"] if reply["error"] is None else reply["error"]["code"]

    made.ask = ask
    yield made
    made.close()


def parts(tracer):
    return tracer({"repository": "small"})["result"]["parts"]


def test_a_large_project_goes_on_between_questions_and_holds_up_no_other(slow):
    assert slow.ask("large") == "TRACE_NOT_READY"
    began = time.monotonic()
    seen = [parts(slow)["large"]]
    assert time.monotonic() - began < 1.4       # it waited for a short part, not for one as long as a question gets
    while seen[-1] < 8 and len(seen) < 200:
        time.sleep(0.1)
        seen.append(parts(slow)["large"])
    # Every question about the small one is answered after one short part of the large one, not when that is finished.
    assert seen[-1] == 8 and max(after - before for before, after in zip(seen, seen[1:])) <= 4 and len(seen) > 2, seen
    assert slow.ask("large") == "ok"


def test_a_wrong_question_does_not_stop_the_work(slow):
    assert slow.ask("large") == "TRACE_NOT_READY" and slow.ask("large", name="wrong") == "INVALID_REQUEST"
    for _ in range(100):
        if parts(slow)["large"] == 8:
            break
        time.sleep(0.1)
    assert parts(slow)["large"] == 8


def test_a_project_that_waits_for_room_lets_the_other_one_finish(slow):
    assert slow.ask("large") == "TRACE_NOT_READY" and slow.ask("waits") == "TRACE_NOT_READY"
    for _ in range(300):
        if parts(slow).get("waits") == 8:
            break
        time.sleep(0.1)
    assert parts(slow) == {"large": 8, "waits": 8}


@pytest.mark.parametrize("between", ["", "before", "after"])
@pytest.mark.parametrize("name", ["failed", "killed"])
def test_a_trace_that_fails_when_nobody_waits_is_not_started_again_without_a_word(slow, name, between):
    assert slow.ask(name) == "TRACE_NOT_READY"
    child = slow._child
    if between == "before":
        assert slow.ask("small") == "ok"
    if name == "killed":
        child.wait(20)
    else:
        time.sleep(4)
    if between == "after":
        assert slow.ask("small") == "ok"
    assert slow.ask(name) == "TRACE_LIMIT"
    assert slow.ask(name) == "TRACE_NOT_READY"      # told once, and then tried again


def test_a_wrong_question_before_the_end_of_the_process_hides_nothing(slow):
    assert slow.ask("killed") == "TRACE_NOT_READY"
    child = slow._child
    assert slow.ask("killed", name="wrong") == "INVALID_REQUEST"
    child.wait(20)
    assert slow.ask("killed") == "TRACE_LIMIT"


def test_a_step_that_never_ends_is_told_to_its_own_project(slow, monkeypatch):
    monkeypatch.setattr(source_http, "TRACE_WAIT", 0.3)
    monkeypatch.setattr(source_http, "TRACE_SECONDS", 0.1)
    assert slow.ask("large") == "TRACE_NOT_READY"
    monkeypatch.setattr(source_http, "TRACE_WAIT", 0.31)
    os.kill(slow._child.pid, signal.SIGSTOP)
    slow.ask("small")               # stops the process, and starts another one
    monkeypatch.setattr(source_http, "TRACE_WAIT", 20)
    assert slow.ask("large") == "TRACE_LIMIT" and slow.ask("small") == "ok"


@pytest.mark.parametrize("between", [False, True])
def test_a_late_error_reaches_the_project_it_is_about(slow, monkeypatch, between):
    slow._command = [sys.executable, "-c", SLOW.replace("< 8", "< 0")]
    monkeypatch.setattr(source_http, "TRACE_WAIT", 0.5)
    assert slow.ask("failed") == "TRACE_NOT_READY"
    monkeypatch.setattr(source_http, "TRACE_WAIT", 20)
    if between:
        assert slow.ask("small") == "ok"
    began = time.monotonic()
    assert slow.ask("failed") == "TRACE_LIMIT"
    # That was the first answer, and the work did not start again for it.
    assert time.monotonic() - began < (1 if between else 2)
    assert slow({"repository": "small"})["result"]["starts"] == {"failed": 1}


def test_two_projects_that_do_not_fit_together_take_turns(tmp_path):
    for name in ("one", "two"):
        root = tmp_path / name
        root.mkdir()
        (root / "a.c").write_text(f"int {name}_x;\nvoid f(void) {{ {name}_x++; }}\n" + " " * 50_000)
        for command in (("init", "-q"), ("add", "-A"), ("commit", "-qm", "one")):
            sample.git(root, *command)
    tracer = source_http.Tracer(tmp_path)
    tracer._command = [sys.executable, "-c", (
        "import sys\nfrom commands import source_http, source_trace\n"
        "source_trace.MAX_BYTES, source_trace.ROOM, source_trace.STAYS, source_trace.SECONDS = 80_000, 100_000, 3, 5\n"
        "source_http.TRACE_SECONDS = 2\n"       # less than the second one waits
        "source_http.answer_traces(sys.argv[1])\n"), str(tmp_path)]

    def ask(name):
        reply = tracer({"repository": name, "name": f"{name}_x"})
        return "ok" if reply["error"] is None else reply["error"]["message"]

    try:
        assert ask("one") == "ok"
        said = ask("two")
        assert "It waits for room in memory: one is in use." in said and "needs about 10 GiB of memory and has 8. " in said
        assert said.endswith("--source-memory-mb.") and "It is at" not in said
        assert ask("one") == "ok"
        # Nobody asks about either for a while. Then the second one is read, and stays until somebody asks for it.
        time.sleep(7)
        assert "two is in use" in ask("one") and ask("two") == "ok"
    finally:
        tracer.close()


def test_projects_that_are_read_at_the_same_time_all_go_on(slow):
    names = ["large", "larger", "largest"]
    for name in names:
        assert slow.ask(name) == "TRACE_NOT_READY"
    seen = parts(slow)
    time.sleep(1.5)
    after = parts(slow)
    assert all(after[name] > seen[name] or after[name] == 8 for name in names), (seen, after)


def test_many_projects_that_wait_do_not_stop_the_one_that_is_read(tmp_path):
    script = """
import time
from commands import source_http, source_trace
source_http.SLICE = 0.1
parts = []
def search(root, arguments, tool):
    name = arguments["repository"]
    if name == "small" or name == "reads" and len(parts) >= 25:
        return {"status": "ok", "result": {"parts": len(parts)}, "error": None}
    source_http.server_state.step("Reading" if name == "reads" else source_trace.WAITS)
    if name == "reads":
        time.sleep(0.1)
        parts.append(1)
    return source_http._error("TRACE_NOT_READY", source_trace)
source_http.search = search
source_http.answer_traces(None)
"""
    tracer = source_http.Tracer(tmp_path)
    tracer._command = [sys.executable, "-c", script]
    try:
        for name in ("reads", *(f"waits{number}" for number in range(source_http.source_trace.MAX_PROJECTS + 3))):
            assert tracer({"repository": name})["error"]["code"] == "TRACE_NOT_READY"
        time.sleep(6)
        assert tracer({"repository": "small"})["result"]["parts"] == 25
    finally:
        tracer.close()


def test_a_project_that_only_waits_is_not_blamed_for_the_end_of_the_process(projects):
    first, second = (source_http._project(dict(TRACE, repository=name)) for name in ("meter", "old"))
    script = f"""
import json, sys, time
for project, step in (({first}, "Reading the C code"), ({second}, "{source_http.source_trace.WAITS}")):
    sys.stdin.readline()
    print(json.dumps(dict(step=[step, None, None], of=project)))
    print(json.dumps(dict(status="error", result=None, error=dict(code="TRACE_NOT_READY", message="x"))), flush=True)
time.sleep(60)
"""
    tracer = source_http.Tracer(projects[0])
    whole, tracer._command = tracer._command, [sys.executable, "-c", script]
    try:
        for name in ("meter", "old"):
            assert tracer(dict(TRACE, repository=name))["error"]["code"] == "TRACE_NOT_READY"
        tracer._command = whole
        tracer._child.kill()
        tracer._child.wait()
        assert (tracer(dict(TRACE, repository="old"))["error"] or {}).get("code") != "TRACE_LIMIT"
        assert tracer(TRACE)["error"]["code"] == "TRACE_LIMIT" and tracer(TRACE)["status"] == "ok"
    finally:
        tracer.close()


def test_a_question_that_nobody_repeats_does_not_wait_for_ever(tmp_path):
    script = """
import sys, time
from commands import source_http
source_http.GIVEN_UP = 2
asked = []
def search(root, arguments, tool):
    if arguments["repository"] == "small":
        return {"status": "ok", "result": {"asked": len(asked)}, "error": None}
    asked.append(1)
    source_http.server_state.step(source_http.source_trace.WAITS)
    return source_http._error("TRACE_NOT_READY", source_http.source_trace)
source_http.search = search
source_http.answer_traces(None)
"""
    tracer = source_http.Tracer(tmp_path)
    tracer._command = [sys.executable, "-c", script]
    try:
        assert tracer({"repository": "large"})["error"]["code"] == "TRACE_NOT_READY"
        time.sleep(5)
        counts = []
        for _ in range(2):
            counts.append(tracer({"repository": "small"})["result"]["asked"])
            time.sleep(2)
        assert counts[0] == counts[1] > 1
    finally:
        tracer.close()


def test_an_old_failure_and_one_about_a_question_are_not_kept(monkeypatch):
    kept, limit = source_http.Failures(), source_http._error("TRACE_LIMIT", source_http.source_trace)
    kept.add("a", limit)
    assert kept.take("b") is None and kept.take("a") is limit and kept.take("a") is None
    kept.add("a", source_http._error("COMMIT_UNAVAILABLE", source_http.source_trace))
    assert kept.take("a") is None
    monkeypatch.setattr(source_http.Failures, "KEPT", 0)
    kept.add("a", limit)
    assert kept.take("a") is None


def test_too_much_code_to_trace_names_directories_here_too(projects, monkeypatch):
    monkeypatch.setattr(source_http.source_trace, "MAX_BYTES", 100)
    error = source_http.search(projects[0], TRACE, source_http.source_mcp.TRACE)["error"]
    assert error["code"] == "TRACE_LIMIT" and "Set path to the directory that matters" in error["message"], error


def test_a_slow_start_of_a_trace_says_to_ask_again(projects, monkeypatch):
    def slow(checkout):
        raise source_http.source_git.SourceError("SEARCH_TIMEOUT")

    monkeypatch.setattr(source_http, "head", slow)
    reply = source_http.search(projects[0], TRACE, "trace_source")
    Draft7Validator(source_http.source_mcp.TRACE_OUTPUT).validate(reply)
    assert reply["error"]["code"] == "TRACE_NOT_READY"


def test_a_long_trace_does_not_hold_up_searches(projects):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        pytest.importorskip("mcp")
    from mcp import types

    release = threading.Event()

    def slow(arguments):
        release.wait(20)
        return source_http.search(projects[0], arguments, "trace_source")

    server = source_http.build(projects[0], source_http.mcp_http.Queue(1, 5, 60), source_http.mcp_http.Queue(1, 5, 60), slow)

    def call(name, **arguments):
        request = types.CallToolRequest(method="tools/call", params=types.CallToolRequestParams(
            name=name, arguments=dict(arguments, repository="meter")))
        return asyncio.create_task(server.request_handlers[types.CallToolRequest](request))

    async def main():
        trace = call("trace_source", function="meter_report@src/meter.c")
        await asyncio.sleep(0.05)
        found = await asyncio.wait_for(call("search_source", query="meter_report"), 10)
        assert not trace.done() and not found.root.isError
        release.set()
        assert (await trace).root.structuredContent["status"] == "ok"

    asyncio.run(main())
