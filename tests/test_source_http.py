"""The always-running source search server: its tools over real checkouts, then over real HTTP."""

import asyncio
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import tracemalloc
import zlib
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands import answer, source_answer, source_git, source_http, source_search
from containers import every_tool, source_sample as sample
from containers.every_tool import lines
from tests import answers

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
    answers.check(source_answer.listed(reply))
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
    answers.check(source_answer.listed(reply))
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
    answers.check(source_answer.listed(reply))
    assert reply["status"] == "error" and str(tmp_path) not in str(reply)
    # A drive that came after the server started looks like an empty folder.
    empty = source_http.list_repositories(tmp_path)
    told = answers.check(source_answer.listed(empty))
    assert (empty["status"], told["status"], [gap["code"] for gap in told["gaps"]]) == ("empty", "unknown", ["PROJECTS_MAY_BE_AWAY"])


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
    assert not failed and text.startswith("INVALID_ARGUMENTS: ") and "commit is a branch, a tag, a commit ID or uncommitted" in text
    # The commit of the last line keeps the next page on the same code.
    assert "give the commit ID from there" in source_http.SEARCH_DESCRIPTION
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
    (None, "INVALID_ARGUMENTS"),
    ({"repository": "meter"}, "INVALID_ARGUMENTS"),
    ({"repository": "..", "query": "x"}, "INVALID_ARGUMENTS"),
    ({"repository": "../meter", "query": "x"}, "INVALID_ARGUMENTS"),
    ({"repository": "meter/.git", "query": "x"}, "INVALID_ARGUMENTS"),
    ({"repository": "meter\n", "query": "x"}, "INVALID_ARGUMENTS"),
    ({"repository": ["meter"], "query": "x"}, "INVALID_ARGUMENTS"),
    ({"repository": "meter", "query": "x", "commit": None}, "INVALID_ARGUMENTS"),
    ({"repository": "meter", "query": "x", "commit": "HEAD"}, "INVALID_ARGUMENTS"),
    ({"repository": "meter", "query": "x", "commit": "--help"}, "INVALID_ARGUMENTS"),
    ({"repository": "meter", "query": "x", "repo": "/etc"}, "INVALID_ARGUMENTS"),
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


@pytest.mark.parametrize("tool, two", [("trace_source", {"name": "x", "at": "src/meter.c:11"}), ("source_history", {"text": "x", "at": "src/meter.c:11"})])
def test_a_question_has_exactly_one_of_three(projects, tool, two):
    for arguments in ({}, two):
        error = source_http.search(projects[0], {"repository": "meter", **arguments}, tool)["error"]
        assert error["code"] == "INVALID_ARGUMENTS" and error["message"].startswith("Give exactly one of ")


def test_a_trace_needs_a_repository(projects):
    for arguments in ({}, {"name": "x"}):
        assert source_http.search(projects[0], arguments, "trace_source")["error"]["code"] == "INVALID_ARGUMENTS"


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
    assert reply["error"]["code"] == "INVALID_ARGUMENTS"
    assert "files as they are now" in source_http.TRACE_DESCRIPTION


def test_the_schema_accepts_any_repository_and_commit():
    Draft7Validator.check_schema(source_http.SEARCH_INPUT)
    accepts = Draft7Validator(source_http.SEARCH_INPUT).is_valid
    assert accepts({"repository": "meter", "query": "x"}) and accepts({"repository": "m", "query": ["x"], "commit": "a" * 64})
    assert accepts({"query": "x"}) and not accepts({"repository": "../m", "query": "x"})


def test_every_wait_and_search_fits_in_the_time_a_client_allows():
    longest = max(source_http.LIST_SECONDS, source_http.HEAD_SECONDS + source_http.source_git.SECONDS)
    assert source_http.WAIT + longest < 60 and source_http.STUCK_SECONDS > 2 * longest
    assert source_http.WAIT + source_http.TRACE_WAIT < 60 and source_http.STUCK_SECONDS > source_http.TRACE_WAIT + 10
    assert source_http.MESSAGES.keys() - {"SEARCH_BUSY", "QUESTION_GIVEN_UP", "STILL_WORKING", "SERVER_RESTARTING"} <= source_search.MESSAGES.keys()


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
        for line in re.findall(r"^(?:except \w+:.*\n    )?from commands import (.+)$", text, re.MULTILINE):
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
            assert tools == ["list_repositories", "search_source", "trace_source", "source_history", "list_changes", "server_status"]
            listed = await session.call_tool("list_repositories", {})
            assert [row["repository"] for row in listed.structuredContent["data"]["repositories"]] == ["meter", "old"]
            traced = await session.call_tool("trace_source", {"repository": "meter", "function": "meter_report@src/meter.c"})
            # The checkout has a file that is no text, so that the trace is not whole.
            assert answers.check(traced.structuredContent)["data"]["function"]["name"] == "meter_report" and not traced.isError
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
                assert len(found) == 2 and note == f"meter at {commit} (main, nothing uncommitted). 2 lines."
    finally:
        process.terminate()
        _, errors = process.communicate(timeout=20)
    # One line for each call and nothing about what was asked.
    first, *calls, last = errors.splitlines()
    assert "spt-source starts" in first and "spt-source stops" in last
    assert calls and all(re.search(r" \[INFO \] call \d+ (?:list_repositories|search_source|trace_source) from "
                                   r"python-httpx/[\d.]+ [0-9a-f]{6}: [A-Za-z_]+ in ", line) for line in calls), errors
    assert "meter" not in errors


def ask(root, name, arguments, trace=None):
    """One call of a program, checked against the promised form."""
    async def main():
        queues = [source_http.mcp_http.Queue(1, 5, 60) for _ in range(2)]
        service = source_http.Service(root, *queues, trace or (lambda given: source_http.search(root, given, "trace_source")))
        status, reply = await service.routes()[f"/v1/{name}"](arguments if isinstance(arguments, bytes) else json.dumps(arguments).encode())
        return status, answers.check(reply)
    try:
        return asyncio.run(main())
    finally:
        # Other tests count what was read.
        source_http.source_trace._projects.clear()


def codes(reply):
    return [gap["code"] for gap in reply["gaps"]]


def test_a_program_gets_the_lines_that_an_agent_gets_as_text(projects, tmp_path):
    root, (first, second, _) = projects
    shutil.copytree(root / "meter", tmp_path / "meter")
    status, reply = ask(tmp_path, "search_source", {"query": "meter_report", "limit": 1})
    assert (status, reply["status"], reply["data"]["total"]) == (200, "partial" if reply["gaps"] else "ok", 2)
    row, = reply["data"]["records"]
    assert (row["path"], row["line"]) == ("src/decoy.c", 2) and source_http.search(tmp_path, {"query": "meter_report"})[1].startswith(
        f"{row['path']}:{row['line']}:{row['text']}")
    # The next page is of the same commit, whatever is checked out now.
    assert reply["next"] == {"query": "meter_report", "limit": 1, "offset": 1, "repository": "meter", "commit": second}
    sample.git(tmp_path / "meter", "checkout", "-q", first)
    _, reply = ask(tmp_path, "search_source", reply["next"])
    assert [(row["path"], row["line"], row["commit"]) for row in reply["data"]["records"]] == [("src/meter.c", 10, second)]
    assert reply["next"] is None
    assert Draft7Validator(source_http.SEARCH_INPUT).is_valid({"query": "x", "repository": "meter", "commit": second, "offset": 1})


def test_a_search_says_what_it_did_not_read(tmp_path, monkeypatch):
    repo = tmp_path / "odd"
    repo.mkdir()
    (repo / "a.c").write_text("hit\n")
    (repo / "link.c").symlink_to("a.c")
    sample.git(repo, "init", "-q")

    def commit():
        sample.git(repo, "add", "--all")
        sample.git(repo, "commit", "-qm", "odd")
    commit()
    # A link hides nothing: its file is there by its own name.
    assert [ask(tmp_path, "search_source", {"query": text})[1]["status"] for text in ("hit", "none")] == ["ok", "empty"]
    # But not if only the link was asked about.
    _, reply = ask(tmp_path, "search_source", {"query": "hit", "path": "link.c"})
    assert (reply["status"], codes(reply), reply["gaps"][0]["count"]) == ("unknown", ["LINKS_NOT_FOLLOWED"], 1)
    (repo / "raw.bin").write_bytes(b"hit\0")
    (repo / "long.c").write_text(f"hit {'x' * 5000}\n")
    commit()
    _, reply = ask(tmp_path, "search_source", {"query": "hit"})
    assert reply["status"] == "partial" and codes(reply) == ["FILES_NOT_READ", "LINES_CUT"]
    assert reply["gaps"][0]["count"] == 1 and "1 binary" in reply["gaps"][0]["message"]
    # Nor does a link hide anything whose file is in the part that was searched.
    (repo / "in").mkdir()
    (repo / "in/a.c").write_text("hit\n")
    (repo / "in/b.c").symlink_to("a.c")
    commit()
    assert ask(tmp_path, "search_source", {"query": "none", "path": "in"})[1]["status"] == "empty"
    (repo / "in/c.c").symlink_to("../a.c")
    (repo / "in/d").symlink_to("..")
    commit()
    _, reply = ask(tmp_path, "search_source", {"query": "none", "path": "in"})
    assert reply["status"] == "unknown" and [(gap["code"], gap["count"]) for gap in reply["gaps"]] == [("LINKS_NOT_FOLLOWED", 2)]
    assert codes(ask(tmp_path, "search_source", {"query": "none"})[1]) == ["FILES_NOT_READ"]
    # A file that is not in the commit was searched under no name.
    for name, target in {"gone": "gone.c", "sibling": "../project/s.c", "root": "/project/s.c", "itself": "itself", "slashes": "//srv/x", "below": "a.c/x", "way": "link.c/../a.c/../gone.c", "annex": ".git/annex/x"}.items():
        (repo / name).symlink_to(target)
        commit()
        _, reply = ask(tmp_path, "search_source", {"query": "none"})
        assert [gap["count"] for gap in reply["gaps"] if gap["code"] == "LINKS_NOT_FOLLOWED"] == [1], name
        (repo / name).unlink()
    # A way through a linked folder ends where the system ends it, and links can lead to each other for ever.
    (repo / "folder").symlink_to("in")
    (repo / "missing").symlink_to("folder/gone.c")
    (repo / "up").symlink_to("folder/../a.c")
    (repo / "one").symlink_to("two")
    (repo / "two").symlink_to("one")
    commit()
    _, reply = ask(tmp_path, "search_source", {"query": "none"})
    assert [gap["count"] for gap in reply["gaps"] if gap["code"] == "LINKS_NOT_FOLLOWED"] == [3]
    for name in ("folder", "missing", "up", "one", "two"):
        (repo / name).unlink()
    # These lead to what was searched: the top, a folder, a way through another link, and a name that is not UTF-8.
    (repo / "top").symlink_to(".")
    (repo / "folder").symlink_to("in")
    (repo / "through").symlink_to("folder/a.c")
    os.symlink("a.c", os.fsencode(repo) + b"/\xff")
    commit()
    assert codes(ask(tmp_path, "search_source", {"query": "none"})[1]) == ["FILES_NOT_READ"]
    # Whoever keeps only the last answer of a chain must not read "there is none" for the whole project.
    _, reply = ask(tmp_path, "search_source", {"query": "none", "path": "long.c"})
    assert reply["status"] == "empty"
    _, reply = ask(tmp_path, "search_source", {"query": "none", "start": "long.c"})
    assert reply["status"] == "unknown" and reply["gaps"][0]["code"] == "BEFORE_START" and reply["gaps"][0]["count"] == 2
    assert ask(tmp_path, "search_source", {"query": "none"})[1]["status"] == "unknown"
    in_order = source_search._in_order
    monkeypatch.setattr(source_search, "PART_FILES", 1)
    monkeypatch.setattr(source_search, "_in_order", lambda *args: [next(iter(in_order(*args))), (1, None)])
    _, reply = ask(tmp_path, "search_source", {"query": "hit"})
    assert codes(reply)[0] == "NOT_REACHED" and reply["next"]["start"] == reply["data"]["coverage"]["not_reached"]["start"] == "in/a.c"
    assert "offset" not in reply["next"]


def test_a_link_that_cannot_be_read_costs_a_gap_and_not_the_search(tmp_path):
    repo = tmp_path / "damaged"
    repo.mkdir()
    (repo / "a.c").write_text("hit\n")
    (repo / "link").symlink_to("a.c")
    (repo / "other").symlink_to("./a.c")
    sample.git(repo, "init", "-q")
    sample.git(repo, "add", "--all")
    sample.git(repo, "commit", "-qm", "damaged")
    blob = sample.git(repo, "rev-parse", "HEAD:link")
    stored = repo / ".git/objects" / blob[:2] / blob[2:]
    stored.chmod(0o600)
    # The size is right and the text is not.
    stored.write_bytes(zlib.compress(b"blob 3\0b.c"))
    for _ in range(2):
        _, reply = ask(tmp_path, "search_source", {"query": "hit", "commit": "HEAD"})
        assert (reply["data"]["total"], codes(reply)) == (1, ["LINKS_NOT_FOLLOWED"])
        assert reply["gaps"][0]["count"] == 1
        stored.unlink(missing_ok=True)


def test_very_deep_folders_of_links_take_no_memory(tmp_path):
    names = [b"%d/%sz.c" % (top, b"d/" * 480) for top in range(3000)]
    links = [(None, name, b"", None) for name in names]
    tracemalloc.start()
    try:
        assert source_git.lost(links, [], [], [], None, time.monotonic() + 60) == 3000
        assert tracemalloc.get_traced_memory()[1] < 20_000_000
    finally:
        tracemalloc.stop()


def test_a_page_with_less_time_than_the_one_before_gives_no_line_twice(tmp_path, monkeypatch):
    repo = tmp_path / "slow"
    repo.mkdir()
    for number in range(6):
        (repo / f"{number}.c").write_text("hit\n" * 3)
    sample.git(repo, "init", "-q")
    sample.git(repo, "add", "--all")
    sample.git(repo, "commit", "-qm", "slow")
    monkeypatch.setattr(source_search, "PART_FILES", 1)
    _, reply = ask(tmp_path, "search_source", {"query": "hit", "limit": 4})
    assert reply["next"]["offset"] == 4
    in_order = source_search._in_order
    with monkeypatch.context() as slow:
        slow.setattr(source_search, "_in_order", lambda *args: [next(iter(in_order(*args))), (1, None)])
        status, late = ask(tmp_path, "search_source", reply["next"])
        assert (status, late["error"]["code"], late["error"]["retry"]) == (504, "SEARCH_TIMEOUT", "same")
    assert ask(tmp_path, "search_source", {"query": "hit", "offset": 99})[1]["error"]["code"] == "INVALID_CURSOR"


def test_a_submodule_that_is_not_here_is_a_gap_of_every_question(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "m.c").write_text("struct s { int n; } g;\nint target(int x) {\n    if (x) return g.n;\n    return 1;\n}\n")
    (root / "sub").mkdir()
    (root / "sub/n.c").write_text("int in_sub(void) { return 1; }\n")
    sample.git(root, "init", "-q")
    sample.git(root, "add", "--all")
    # Links without any objects: one with a name, and one whose name is no UTF-8.
    for name in (b"vendor", b"ven\xff"):
        sample.git(root, "update-index", "--add", "--cacheinfo", b"160000," + b"1" * 40 + b"," + name)
    sample.git(root, "commit", "-qm", "links")
    for question in ({"function": "target"}, {"at": "m.c:3"}, {"name": "g.n", "kinds": "reads"}, {"function": "nope"}, {"name": "nope"}):
        _, reply = ask(tmp_path, "trace_source", {"repository": "root", **question})
        assert reply["status"] in ("partial", "unknown"), question
        assert any(gap["code"] == "NOT_FOLLOWED" and gap.get("at") == ["vendor"] for gap in reply["gaps"]), question
        assert all(not route["complete"] for route in reply["data"].get("paths", ()))
    # A question about one directory says so too.
    _, reply = ask(tmp_path, "trace_source", {"repository": "root", "at": "sub/n.c:1", "path": "sub"})
    assert reply["data"]["paths"][0]["complete"] is False and any("only this directory" in gap["message"].lower() for gap in reply["gaps"])
    _, reply = ask(tmp_path, "search_source", {"query": "none"})
    assert reply["status"] == "unknown" and reply["gaps"] == [answer.gap(
        "SUBMODULES_NOT_READ", "These submodules were not searched. Run git submodule update --init in the checkout.", count=2, at=["vendor"])]


def test_a_question_that_finds_nothing_says_what_was_not_there(tmp_path):
    repo = tmp_path / "small"
    repo.mkdir()
    (repo / "a.c").write_text("int g;\nvoid f(void)\n{\n    g = 1;\n\n}\n")
    (repo / "compile_commands.json").write_text("[]")
    sample.git(repo, "init", "-q")
    sample.git(repo, "add", "a.c")
    sample.git(repo, "commit", "-qm", "small")
    for question, code in (({"name": "nope"}, "NAME_NOT_FOUND"), ({"function": "nope"}, "NAME_NOT_FOUND"), ({"name": "f"}, "NAME_IS_FUNCTION"),
                           ({"at": "a.c:5"}, "NOTHING_ON_LINE"), ({"at": "b.c:1"}, "FILE_NOT_FOUND"), ({"name": "g"}, None)):
        _, reply = ask(tmp_path, "trace_source", {"repository": "small", **question})
        assert reply["status"] == ("unknown" if code else "partial"), question
        assert codes(reply) == [*([code] if code else []), "BUILD_NOT_USED"], question


def test_a_page_ends_where_the_answer_is_full(tmp_path, monkeypatch):
    repo = tmp_path / "wide"
    repo.mkdir()
    (repo / "a.txt").write_text("".join(f"hit {number}\n" for number in range(30)))
    sample.git(repo, "init", "-q")
    sample.git(repo, "add", "--all")
    sample.git(repo, "commit", "-qm", "wide")
    monkeypatch.setattr(source_search, "MAX_RESPONSE", 1500)
    found, asked = [], {"query": "hit"}
    while asked:
        _, reply = ask(tmp_path, "search_source", asked)
        assert reply["data"]["total"] == 30 and 0 < len(reply["data"]["records"]) < 10
        found += [row["text"] for row in reply["data"]["records"]]
        asked = reply["next"]
    assert found == [f"hit {number}" for number in range(30)]


@pytest.mark.parametrize("name, arguments, status, code, retry", [
    ("search_source", b"{", 400, "INVALID_ARGUMENTS", "no"), ("search_source", {"repository": "meter"}, 400, "INVALID_ARGUMENTS", "no"),
    ("search_source", {"repository": "nope", "query": "x"}, 404, "REPOSITORY_UNAVAILABLE", "no"),
    ("search_source", {"repository": "meter", "query": "(", "mode": "regex"}, 400, "INVALID_PATTERN", "no"),
    ("search_source", {"repository": "meter", "query": "x", "path": "none.c"}, 404, "PATH_NOT_FOUND", "no"),
    ("trace_source", {"repository": "meter"}, 400, "INVALID_ARGUMENTS", "no"),
    ("trace_source", {"repository": "meter", "name": "x", "cursor": "10." + "0" * 64}, 400, "INVALID_CURSOR", "restart"),
    *(("trace_source", body, 400, "INVALID_ARGUMENTS", "no") for body in (b"[]", b"{", b"null", b'"x"')),
    *(("list_repositories", body, 400, "INVALID_ARGUMENTS", "no") for body in (b"[]", b"{", b"null")),
    ("list_repositories", {"x": 1}, 400, "INVALID_ARGUMENTS", "no")])
def test_a_program_gets_a_code_for_a_wrong_question(projects, name, arguments, status, code, retry):
    # As on the server, where a trace runs in a process of its own.
    tracer = source_http.Tracer(projects[0])
    try:
        got, reply = ask(projects[0], name, arguments, tracer)
    finally:
        tracer.close()
    assert (got, reply["error"]["code"], reply["error"]["retry"], reply["data"]) == (status, code, retry, None)
    assert str(projects[0]) not in str(reply)


def test_a_program_gets_a_list_and_a_trace(projects, tmp_path):
    root, (_, second, _) = projects
    status, reply = ask(root, "list_repositories", {})
    assert (status, reply["status"], codes(reply), reply["gaps"][0]["count"]) == (200, "partial", ["REPOSITORY_NOT_READABLE"], 3)
    assert codes(ask(tmp_path, "list_repositories", {})[1]) == ["PROJECTS_MAY_BE_AWAY"]
    assert ask(tmp_path / "gone", "list_repositories", {})[0] == 503
    status, reply = ask(root, "trace_source", {"repository": "meter", "function": "meter_report"})
    # Two files have it. That is an answer with choices, and no failure of the server.
    assert (status, reply["error"]["code"], len(reply["data"]["candidates"])) == (200, "NAME_AMBIGUOUS", 2)
    _, reply = ask(root, "trace_source", {"repository": "meter", "function": "meter_report@src/meter.c"})
    assert reply["data"]["source"] == {"repository": "meter", "commit": second, "ref": "refs/heads/main", "uncommitted": 0, "on": second} and reply["data"]["calls"]
    _, reply = ask(root, "trace_source", {"repository": "meter", "name": "nothing_here"})
    assert reply["status"] == "unknown" and reply["gaps"]
    status, reply = ask(root, "trace_source", {"repository": "meter", "name": "x"}, lambda _: {"status": "ok", "result": str(root), "error": None})
    assert (status, reply["error"]["code"]) == (500, "SOURCE_READ_FAILED") and str(root) not in str(reply)


def test_a_long_trace_goes_on_in_next(tmp_path):
    repo = tmp_path / "count"
    repo.mkdir()
    (repo / "a.c").write_text("struct s { int drops; } g;\n" + "".join(f"void f{n}(void) {{ g.drops++; }}\n" for n in range(5)))
    sample.git(repo, "init", "-q")
    sample.git(repo, "add", "--all")
    sample.git(repo, "commit", "-qm", "count")
    found, asked = [], {"repository": "count", "name": "g.drops", "limit": 2}
    while asked:
        _, reply = ask(tmp_path, "trace_source", asked)
        assert reply["status"] == "ok" and reply["data"]["total"] == 5
        found += [site["at"] for site in reply["data"]["sites"]]
        asked = reply["next"]
    assert found == [f"a.c:{line}" for line in range(2, 7)]


def test_what_a_trace_leaves_out_is_a_gap():
    result = {"source": {"repository": "a", "commit": "b" * 40}, "name": "x", "kinds": "changes", "coverage": {"files": 1, "lines": 1, "build": "not used"},
              "sites": [{"kind": "rmw", "also_changes": ["y"], "also_changes_total": 9}], "paths": [{"function": "f", "file": "a.c", "complete": False, "chains": []}],
              "gaps": [{"why": "these lines were not understood", "at": ["a.c:1"], "at_total": 30}, {"why": "2 symbolic links were not followed"}]}
    reply = answers.check(source_answer.traced({"status": "ok", "result": result, "error": None}, {}))
    assert reply["status"] == "partial" and reply["gaps"] == [
        answer.gap("NOT_FOLLOWED", "These lines were not understood.", count=30, at=["a.c:1"]),
        answer.gap("NOT_FOLLOWED", "2 symbolic links were not followed."),
        answer.gap("LISTS_CUT", "These lists end early. The key with _total beside each has its full size.", at=["also_changes"]),
        answer.gap("PATHS_NOT_COMPLETE", "More calls can lead to these functions than paths shows.", count=1, at=["f"])]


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
    assert tracer(dict(TRACE, function="x" * 200_000))["error"]["code"] == "INVALID_ARGUMENTS"
    child = tracer._child
    child.stdin.close()
    assert child.wait(5) == 0   # As when the server is gone.


def test_an_answer_that_is_cut_off_does_not_block_the_next_trace(tracer, monkeypatch):
    whole = tracer._command
    tracer._command = ["/bin/sh", "-c", "read line; printf '{\"status\": \"ok'; kill -9 $$"]
    assert tracer(TRACE)["error"]["code"] == "TRACE_STOPPED"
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
            assert tracer(wrong)["error"]["code"] == "INVALID_ARGUMENTS"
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
        return error("INVALID_ARGUMENTS")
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
    assert slow.ask("large") == "TRACE_NOT_READY" and slow.ask("large", name="wrong") == "INVALID_ARGUMENTS"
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
    assert slow.ask(name) == {"failed": "TRACE_LIMIT", "killed": "TRACE_STOPPED"}[name]
    assert slow.ask(name) == "TRACE_NOT_READY"      # told once, and then tried again


def test_a_stopped_process_says_that_memory_ran_out_and_what_to_do_when_it_happens_again(slow, capsys):
    def stopped():
        assert slow({"repository": "killed"})["error"]["code"] == "TRACE_NOT_READY"
        slow._child.wait(20)
        error = slow({"repository": "killed"})["error"]
        return error | source_answer.failed(source_answer.TRACE, **error)["error"]

    first = stopped()
    assert (first["code"], first["retry"]) == ("TRACE_STOPPED", "same")
    assert "memory" in first["message"] and "send the same call again" in first["message"] and "path" not in first["message"]
    assert [line for line in capsys.readouterr().err.splitlines() if "[ERROR]" in line and "memory" in line]
    assert slow.ask("small") == "ok"                # another project changes nothing about this one
    second = stopped()
    assert (second["code"], second["retry"]) == ("TRACE_LIMIT", "no")
    assert "stopped again" in second["message"] and "Set path" in second["message"] and "--source-memory-mb" in second["message"]


@pytest.mark.parametrize("between, last", [(None, "TRACE_LIMIT"), ("PROGRAM_NOT_FOUND", "TRACE_STOPPED"), ("INVALID_ARGUMENTS", "TRACE_LIMIT")])
def test_two_stops_count_together_only_if_the_project_was_not_read_between_them(tracer, between, last):
    kill = ["/bin/sh", "-c", "read line; kill -9 $$"]
    tracer._command = kill
    assert tracer(TRACE)["error"]["code"] == "TRACE_STOPPED"
    if between:
        reply = json.dumps({"status": "error", "result": None, "error": {"code": between, "message": "x"}})
        tracer._command = ["/bin/sh", "-c", f"read line; echo '{reply}'; read line; kill -9 $$"]
        assert tracer(TRACE)["error"]["code"] == between
    tracer._command = kill
    assert tracer(TRACE)["error"]["code"] == last


def test_two_stops_far_apart_do_not_count_together(tracer, monkeypatch):
    monkeypatch.setattr(source_http, "AGAIN_SECONDS", 0)
    tracer._command = ["/bin/sh", "-c", "read line; kill -9 $$"]
    assert [tracer(TRACE)["error"]["code"] for _ in range(3)] == ["TRACE_STOPPED"] * 3


def test_a_project_beside_another_one_does_not_get_the_blame(slow):
    for _ in range(3):
        assert slow.ask("large") == "TRACE_NOT_READY" and slow.ask("failed") == "TRACE_NOT_READY"
        child = slow._child
        child.kill()
        child.wait()
        assert slow.ask("large") == "TRACE_STOPPED" and slow.ask("failed") == "TRACE_STOPPED"


def test_a_stop_is_told_although_nobody_fetched_the_answer_before_it(slow, monkeypatch, capsys):
    codes = []
    for _ in range(2):
        monkeypatch.setattr(source_http, "TRACE_WAIT", 0.3)
        assert slow.ask("large") == "TRACE_NOT_READY"
        with slow._changed:
            assert slow._changed.wait_for(lambda: slow._reply, 20)
        child = slow._child
        child.kill()
        child.wait()
        monkeypatch.setattr(source_http, "TRACE_WAIT", 20)
        codes.append(slow.ask("large"))
    assert codes == ["TRACE_STOPPED", "TRACE_LIMIT"] and capsys.readouterr().err.count("[ERROR]") == 2


@pytest.mark.parametrize("end, code", [("exit 1", "1"), ("kill -SEGV $$", "-11")])
def test_a_process_that_ends_with_an_error_does_not_blame_the_memory(tracer, capsys, end, code):
    tracer._command = ["/bin/sh", "-c", f"read line; {end}"]
    for _ in range(3):
        assert tracer(TRACE)["error"]["code"] == "SOURCE_READ_FAILED"
    said = capsys.readouterr().err
    assert f"ended with code {code}." in said and "memory" not in said


def test_the_end_of_the_server_does_not_blame_the_memory(slow, capsys):
    threading.Timer(1, slow.close).start()
    reply = slow({"repository": "large"})
    assert reply["error"]["code"] == "TRACE_STOPPED" and "memory" not in reply["error"]["message"]
    time.sleep(1)
    assert "[ERROR]" not in capsys.readouterr().err


def test_a_wrong_question_before_the_end_of_the_process_hides_nothing(slow):
    assert slow.ask("killed") == "TRACE_NOT_READY"
    child = slow._child
    assert slow.ask("killed", name="wrong") == "INVALID_ARGUMENTS"
    child.wait(20)
    assert slow.ask("killed") == "TRACE_STOPPED"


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
        assert (tracer(dict(TRACE, repository="old"))["error"] or {}).get("code") != "TRACE_STOPPED"
        assert tracer(TRACE)["error"]["code"] == "TRACE_STOPPED" and tracer(TRACE)["status"] == "ok"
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

    server = source_http.build(source_http.Service(projects[0], source_http.mcp_http.Queue(1, 5, 60), source_http.mcp_http.Queue(1, 5, 60), slow))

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
