"""The always-running search server: its tools, its HTTP paths and the process that indexes."""

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands import search_http, search_index, search_jobs
from containers.export_sample import export
from tests.test_search_index import damage

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "t" * 43
PROGRAM = "station@" + "a" * 12
linux = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")


def call(service, name, arguments):
    async def main():
        return await service.call(name, arguments)

    reply = asyncio.run(main())
    Draft7Validator(search_http.OUTPUT).validate(reply)
    return reply


@pytest.fixture
def service(tmp_path):
    export(tmp_path / "exports/station")
    index = tmp_path / "index.sqlite"
    search_jobs.scan(index, tmp_path / "exports")
    search_jobs.work(index, tmp_path / "exports")
    return search_http.Service(index, tmp_path / "exports")


def test_schemas_are_valid_and_name_the_limits():
    for schema in (*search_http.INPUTS.values(), search_http.OUTPUT, search_http.IMPORT_INPUT, search_http.JOB_INPUT):
        Draft7Validator.check_schema(schema)
    assert search_http.INPUTS.keys() == search_http.DESCRIPTIONS.keys() == {"collection_status", "search", "get_evidence"}


@pytest.mark.parametrize("name, arguments, code", [
    ("search", None, "INVALID_ARGUMENTS"), ("search", {}, "INVALID_ARGUMENTS"), ("search", {"query": "x", "path": "/etc"}, "INVALID_ARGUMENTS"),
    ("search", {"query": "x", "limit": 1000}, "INVALID_ARGUMENTS"), ("search", {"query": "->"}, "INVALID_QUERY"),
    ("search", {"query": "x", "collection": "no such"}, "COLLECTION_UNKNOWN"), ("collection_status", {"x": 1}, "INVALID_ARGUMENTS"),
    ("get_evidence", {"evidence": "x"}, "INVALID_ARGUMENTS"), ("get_evidence", {"evidence": PROGRAM + "#" + "0" * 16}, "EVIDENCE_UNKNOWN"),
    ("import", {"export": "../station"}, "EXPORT_UNKNOWN"), ("job", {"job": "0" * 64}, "JOB_UNKNOWN"),
])
def test_wrong_calls_get_a_code_and_no_path(service, tmp_path, name, arguments, code):
    reply = call(service, name, arguments)
    assert reply["error"]["code"] == code and str(tmp_path) not in json.dumps(reply)


def test_an_unexpected_failure_stays_in_the_log(service, monkeypatch, capsys):
    monkeypatch.setattr(search_index, "search", lambda *_, **__: 1 / 0)
    reply = call(service, "search", {"query": "x"})
    assert reply["error"]["code"] == "SEARCH_FAILED" and "division" not in json.dumps(reply)
    assert "ZeroDivisionError" in capsys.readouterr().err


def test_a_search_says_when_a_program_is_not_indexed_yet(service, tmp_path):
    assert call(service, "search", {"query": "sensor"})["result"]["not_indexed_yet"] == 0
    export(tmp_path / "exports/next", sha="b" * 64)
    damage(export(tmp_path / "exports/bad", sha="c" * 64), "part")
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")
    assert call(service, "search", {"query": "sensor"})["result"]["not_indexed_yet"] == 2
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    result = call(service, "collection_status", {})["result"]
    assert [row["collection"] for row in result["collections"]] == [PROGRAM, "station@" + "b" * 12]
    assert [(job["source"], job["error"]["code"]) for job in result["jobs"]] == [("bad", "EXPORT_INVALID")]


@pytest.fixture
def server(tmp_path):
    """The real server with the process that watches it and the one that indexes."""
    pytest.importorskip("mcp")
    (tmp_path / "exports").mkdir()
    (tmp_path / "token").write_text(TOKEN)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen(
        [sys.executable, "-B", "-m", "commands.search_http", "--exports", str(tmp_path / "exports"), "--index",
         str(tmp_path / "index.sqlite"), "--token-file", str(tmp_path / "token"), "--port", str(port)], cwd=ROOT)
    url = f"http://127.0.0.1:{port}"

    def post(path, body=None, token=TOKEN, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body or {}).encode()
        request = urllib.request.Request(url + path, data, {"Authorization": f"Bearer {token}", "Content-Type": kind})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=20) as reply:
                return reply.status, json.loads(reply.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    wait(lambda: post("/v1/status")[0] == 200)
    yield process, url, post
    process.terminate()
    process.wait(20)


def wait(condition, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if found := condition():
                return found
        except OSError:
            pass
        time.sleep(0.2)
    raise AssertionError("Nothing happened in time.")


def children(pid):
    # Linux lists a child under the thread that started it.
    return [int(child) for path in Path(f"/proc/{pid}/task").glob("*/children") for child in path.read_text().split()]


@linux
def test_an_export_that_appears_is_found_by_agents_and_programs(server, tmp_path):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    process, url, post = server
    assert post("/v1/search", {"query": "readSensorValue"})[1]["result"]["hits"] == []
    export(tmp_path / "exports/station")
    status, reply = post("/v1/import", {"export": "station"})
    assert status == 200 and reply["result"]["state"] in ("queued", "running", "done")
    number = reply["result"]["job"]
    wait(lambda: post("/v1/job", {"job": number})[1]["result"]["state"] == "done")

    async def agent():
        async with streamablehttp_client(url + "/mcp", headers={"Authorization": f"Bearer {TOKEN}"}) as (rx, tx, _):
            async with ClientSession(rx, tx) as client:
                await client.initialize()
                names = [tool.name for tool in (await client.list_tools()).tools]
                hit = (await client.call_tool("search", {"query": "readSensorValue"})).structuredContent["result"]["hits"][0]
                record = (await client.call_tool("get_evidence", {"evidence": hit["evidence"]})).structuredContent
                wrong = await client.call_tool("search", {"query": "->"})
                return names, hit, record["result"]["record"], wrong.isError

    names, hit, record, wrong = asyncio.run(agent())
    # An agent cannot start an import.
    assert names == ["collection_status", "search", "get_evidence", "server_status"] and wrong is True
    assert record["address"] == hit["address"] == "00101000"
    assert post("/v1/search", {"query": "readSensorValue"})[1]["result"]["hits"][0].items() >= {**hit, "excerpts": [{"field": "name", "text": "readSensorValue"}, *hit["excerpts"]]}.items()
    # A program gets every field, and an agent what it needs first.
    whole = post("/v1/evidence", {"evidence": hit["evidence"]})[1]["result"]["record"]
    assert whole["entry"] == "00101000" and "entry" not in record and whole["decompiled.c"] == record["decompiled.c"]

    # The process that indexes comes back by itself, and searches work meanwhile.
    service, = children(process.pid)
    indexer, = children(service)
    os.kill(indexer, signal.SIGKILL)
    wait(lambda: post("/v1/status")[1]["result"]["indexing"] is False)
    assert post("/v1/search", {"query": "station_report"})[1]["result"]["hits"]
    wait(lambda: post("/v1/status")[1]["result"]["indexing"] is True)


@linux
def test_http_requests_need_the_token_and_json(server):
    post = server[2]
    assert post("/v1/status", token="x" * 43)[0] == 401
    assert post("/v1/status", kind="text/plain")[0] == 415
    assert post("/v1/search", b"[" * 200_000)[1]["error"]["code"] == "INVALID_ARGUMENTS"
    assert post("/v1/search", {"query": "x", "limit": 1.0})[0] == 200
    assert post("/v1/search", b"{")[0] == 400 and post("/v1/search", b"[]")[0] == 400
    assert post("/v1/search", {"query": "x", "collection": "none"})[0] == 404
    assert post("/v1/search", b'{"query": "' + b"x" * (1 << 20) + b'"}')[0] == 413
    assert post("/v1/other")[0] == 404


@linux
def test_an_import_that_ends_its_process_fails_and_a_deleted_index_is_made_again(tmp_path, monkeypatch):
    """The real loop, with an import that kills its process. The index is new, so no import has succeeded yet."""
    export(tmp_path / "exports/poison", name="poison", created="2026-09-09T00:00:00Z")
    export(tmp_path / "exports/station")
    index = tmp_path / "index.sqlite"
    code = ("import os, sys; from pathlib import Path; from commands import search_index, search_jobs; add = search_index.add\n"
            "def fatal(path, folder, progress): return os._exit(9) if folder.name == 'poison' else add(path, folder, progress)\n"
            "search_index.add = fatal; search_jobs.watch(Path(sys.argv[1]), Path(sys.argv[2]), 0.1)")
    started = []

    class Process(subprocess.Popen):
        def __init__(self, _):
            started.append(self)
            if len(started) == 1:
                self.returncode = 1
                raise BlockingIOError(11, "Resource temporarily unavailable")
            super().__init__([sys.executable, "-B", "-c", code, str(index), str(tmp_path / "exports")], cwd=ROOT)

    def states():
        return {job["source"]: job["state"] for job in search_jobs.jobs(index)}

    monkeypatch.setattr(search_http.subprocess, "Popen", Process)
    monkeypatch.setattr(search_http, "RESTART_SECONDS", 0.1)
    indexer = search_http.Indexer(index, tmp_path / "exports")
    try:
        wait(lambda: states() == {"poison": "failed", "station": "done"})
        assert len(started) == 1 + search_jobs.ATTEMPTS + 1 and indexer.running()
        # The running process notices that the index is gone.
        (tmp_path / "exports/poison/manifest.json").unlink()
        for path in tmp_path.glob("index.sqlite*"):
            path.unlink(missing_ok=True)  # SQLite removes its own two when it closes the index
        wait(lambda: index.exists() and states() == {"station": "done"} and search_index.collections(index))
        assert len(started) == 1 + search_jobs.ATTEMPTS + 1
    finally:
        monkeypatch.setattr(search_http, "RESTART_SECONDS", 1000)
        started[-1].kill()
        started[-1].wait()
