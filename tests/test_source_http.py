"""The always-running source search server: its tools over real checkouts, then over real HTTP."""

import asyncio
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands import source_http, source_search
from scripts import source_sample as sample

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def projects(tmp_path_factory):
    root = tmp_path_factory.mktemp("projects")
    commits = sample.history(root)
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
    root, (first, second) = projects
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


def test_a_missing_projects_folder_is_an_error_and_not_an_empty_list(tmp_path):
    reply = source_http.list_repositories(tmp_path / "gone")
    Draft7Validator(source_http.LIST_OUTPUT).validate(reply)
    assert reply["status"] == "error" and str(tmp_path) not in str(reply)
    assert source_http.list_repositories(tmp_path)["status"] == "empty"


def test_search_uses_the_commit_checked_out_now(projects, tmp_path):
    root, (first, second) = projects
    shutil.copytree(root / "meter", tmp_path / "meter")
    validator = Draft7Validator(source_http.search_output())
    query = {"repository": "meter", "query": "return scale_reading(x);"}
    before = source_http.search(tmp_path, query)
    validator.validate(before)
    assert before["status"] == "empty" and before["result"]["source"]["commit"] == second
    sample.git(tmp_path / "meter", "checkout", "-q", first)
    after = source_http.search(tmp_path, query)
    validator.validate(after)
    row, = after["result"]["records"]
    assert (row["repository"], row["commit"], row["path"], row["line"]) == ("meter", first, "src/meter.c", 11)
    assert source_http.search(tmp_path, dict(query, commit=second))["status"] == "empty"


def test_a_page_never_continues_at_another_commit(projects, tmp_path):
    root, (first, second) = projects
    shutil.copytree(root / "meter", tmp_path / "meter")
    query = {"repository": "meter", "query": "meter_report", "limit": 1}
    page = source_http.search(tmp_path, query)["result"]["page"]
    more = dict(query, cursor=page["next_cursor"])
    assert source_http.search(tmp_path, more)["result"]["page"]["next_cursor"] is None
    sample.git(tmp_path / "meter", "checkout", "-q", first)
    assert source_http.search(tmp_path, more)["error"]["code"] == "INVALID_CURSOR"
    assert source_http.search(tmp_path, dict(more, commit=second))["status"] == "ok"


@pytest.mark.parametrize("arguments, code", [
    (None, "INVALID_REQUEST"),
    ({}, "INVALID_REQUEST"),
    ({"query": "x"}, "INVALID_REQUEST"),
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
def test_bad_requests_get_a_stable_code(projects, arguments, code):
    reply = source_http.search(projects[0], arguments)
    Draft7Validator(source_http.search_output()).validate(reply)
    assert reply["error"]["code"] == code and reply["result"] is None
    assert str(projects[0]) not in str(reply)


def test_schemas_describe_any_repository_and_commit():
    schema = source_http.search_output()
    Draft7Validator.check_schema(schema)
    Draft7Validator.check_schema(source_http.SEARCH_INPUT)
    text = str(schema)
    assert "'const': 'one'" not in text and "0" * 40 not in text and "{40}(?" not in text
    accepts = Draft7Validator(source_http.SEARCH_INPUT).is_valid
    assert accepts({"repository": "meter", "query": "x"}) and accepts({"repository": "m", "query": ["x"], "commit": "a" * 64})
    assert not accepts({"query": "x"}) and not accepts({"repository": "../m", "query": "x"})


def test_every_wait_and_search_fits_in_the_time_a_client_allows():
    assert source_http.WAIT + source_http.source_git.SECONDS < 60
    assert source_http.STUCK_SECONDS > source_http.source_git.SECONDS + 2 * source_http.GIT_SECONDS
    assert source_http.MESSAGES.keys() - {"SEARCH_BUSY"} <= source_search.MESSAGES.keys()


def test_the_image_has_every_module_and_the_same_pins_as_the_checks():
    recipe = (ROOT / "images/mcp-server/Dockerfile").read_text(encoding="utf-8")
    copied = set(re.findall(r"commands/(\w+)\.py", recipe))
    needed, new = set(), {"source_http"}
    while new:
        name = new.pop()
        needed.add(name)
        text = (ROOT / f"commands/{name}.py").read_text(encoding="utf-8")
        for line in re.findall(r"^from commands import (.+)$", text, re.MULTILINE):
            new |= {item.strip() for item in line.split(",")} - needed
        new |= set(re.findall(r"^from commands\.(\w+) import", text, re.MULTILINE)) - needed
    assert copied == needed

    def pins(path):
        return dict(line.split("==", 1) for line in (ROOT / path).read_text(encoding="utf-8").splitlines()
                    if line and not line.startswith("#"))

    image, checks = pins("images/mcp-server/requirements.txt"), pins(".github/ci/requirements.txt")
    assert {"mcp", "uvicorn", "jsonschema"} <= image.keys()
    for name, pin in image.items():
        # A compiled package has two hashes in the checks. The last one is for CPython 3.12.
        version, *digests = checks[name].split()
        assert pin.split() == [version, digests[-1]], name


def test_several_clients_over_http(projects, tmp_path):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        pytest.importorskip("mcp")
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    root, (_, commit) = projects
    token = tmp_path / "token"
    token.write_text("t" * 43)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen([sys.executable, "-E", "-B", "-m", "commands.source_http", "--root", str(root),
                                "--token-file", str(token), "--port", str(port)], cwd=ROOT,
                               stderr=subprocess.PIPE, text=True)
    query = {"repository": "meter", "query": "meter_report"}

    async def client():
        async with streamablehttp_client(f"http://127.0.0.1:{port}/mcp", headers={
                "Authorization": f"Bearer {'t' * 43}"}) as (rx, tx, _), ClientSession(rx, tx) as session:
            await session.initialize()
            tools = [tool.name for tool in (await session.list_tools()).tools]
            assert tools == ["list_repositories", "search_source"]
            listed = await session.call_tool("list_repositories", {})
            assert [row["repository"] for row in listed.structuredContent["repositories"]] == ["meter", "old"]
            bad = await session.call_tool("search_source", {"repository": "nope", "query": "x"})
            assert bad.isError and bad.structuredContent["error"]["code"] == "REPOSITORY_UNAVAILABLE"
            return await asyncio.gather(*[session.call_tool("search_source", query) for _ in range(4)])

    async def main():
        return await asyncio.wait_for(asyncio.gather(*[client() for _ in range(3)]), 40)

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
                body = reply.structuredContent
                assert body["status"] == "ok" and body["result"]["source"]["commit"] == commit
                assert len(body["result"]["records"]) == 2
    finally:
        process.terminate()
        _, errors = process.communicate(timeout=20)
    assert errors == ""
