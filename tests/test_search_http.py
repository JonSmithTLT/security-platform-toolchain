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

from commands import answer, program_search, search_http, search_index, search_jobs, server_state
from containers.export_sample import export, function
from tests import answers
from tests.test_search_index import damage

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "t" * 43
PROGRAM = "station@" + "a" * 12
linux = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")


def call(service, name, arguments):
    async def main():
        return await service.call(name, arguments)

    reply = answers.check(asyncio.run(main()))
    Draft7Validator(answer.OUTPUT).validate(reply)
    assert reply["data_schema"] == search_http.KINDS[name]
    return reply


@pytest.fixture
def service(tmp_path):
    export(tmp_path / "exports/station")
    index = tmp_path / "index.sqlite"
    search_jobs.scan(index, tmp_path / "exports")
    search_jobs.work(index, tmp_path / "exports")
    (tmp_path / "looked").touch()   # As the indexing process does when nothing is left to do.
    return search_http.Service(index, tmp_path / "exports")


def test_schemas_are_valid_and_name_the_limits():
    for schema in (*search_http.INPUTS.values(), answer.OUTPUT, search_http.IMPORT_INPUT, search_http.JOB_INPUT):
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
    assert (reply["status"], reply["error"]["code"], reply["data"]) == ("error", code, None) and str(tmp_path) not in json.dumps(reply)


def test_an_unexpected_failure_stays_in_the_log(service, monkeypatch, capsys):
    monkeypatch.setattr(search_index, "search", lambda *_, **__: 1 / 0)
    reply = call(service, "search", {"query": "x"})
    assert reply["error"]["code"] == "SEARCH_FAILED" and "division" not in json.dumps(reply)
    assert "ZeroDivisionError" in capsys.readouterr().err


def test_an_answer_says_what_it_could_not_look_at(service, tmp_path, monkeypatch, capsys):
    def gaps(reply):
        return {gap["code"]: (gap.get("count"), gap.get("at")) for gap in reply["gaps"]}

    assert call(service, "search", {"query": "sensor"})["status"] == "ok"
    assert call(service, "search", {"query": "nothing"})["status"] == "empty"
    export(tmp_path / "exports/next", sha="b" * 64)
    damage(export(tmp_path / "exports/bad", sha="c" * 64), "part")
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")
    reply = call(service, "search", {"query": "sensor"})
    assert (reply["status"], gaps(reply)) == ("partial", {"NOT_INDEXED_YET": (2, None)}) and reply["data"]["hits"]
    # Nothing found is not the same as nothing there.
    assert call(service, "search", {"query": "nothing"})["status"] == "unknown"
    # What the command finds in the index of a server lacks the same.
    assert program_search.main(["--index", str(tmp_path / "index.sqlite"), "search", "nothing"]) == 0
    assert gaps(answers.check(json.loads(capsys.readouterr().out))) == {"NOT_INDEXED_YET": (2, None)}
    # What waits is another program than the one that was asked for.
    assert call(service, "search", {"query": "nothing", "collection": "a" * 12})["status"] == "empty"
    # An import that ends right after the search was not in it.
    find = search_index.search
    monkeypatch.setattr(search_index, "search", lambda *args, **options: (
        find(*args, **options), search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports"))[0])
    assert gaps(call(service, "search", {"query": "nothing"})) == {"NOT_INDEXED_YET": (2, None)}
    assert gaps(call(service, "search", {"query": "nothing"})) == {"IMPORT_FAILED": (1, None)}
    reply = call(service, "collection_status", {})
    assert [row["collection"] for row in reply["data"]["collections"]] == [PROGRAM, "station@" + "b" * 12]
    assert [(job["source"], job["error"]["code"]) for job in reply["data"]["jobs"]] == [("bad", "EXPORT_INVALID")]
    # The samples are not whole exports, and the check of an export says so.
    assert reply["status"] == "partial" and gaps(reply) == {
        "IMPORT_FAILED": (1, ["bad"]), "COLLECTION_NOT_WHOLE": (2, [PROGRAM, "station@" + "b" * 12])}
    (tmp_path / "looked").unlink()
    assert "FIRST_LOOK_RUNNING" in gaps(call(service, "search", {"query": "nothing"})).keys() & gaps(call(service, "collection_status", {})).keys()


def test_next_has_all_arguments_of_the_next_page(service, tmp_path):
    found, asked = [], {"query": "sensor", "kind": "program", "limit": 1}
    whole = [hit["evidence"] for hit in call(service, "search", {**asked, "limit": 50})["data"]["hits"]]
    while asked:
        reply = call(service, "search", asked)
        found += [hit["evidence"] for hit in reply["data"]["hits"]]
        asked = reply["next"]
    assert found == whole and len(found) > 2

    lines = [f"  step({number});" for number in range(9000)]
    export(tmp_path / "exports/long", [function("run", "00100000", "\n".join(lines))], name="long", sha="d" * 64)
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    evidence = call(service, "search", {"query": "run", "kind": "function", "collection": "long"})["data"]["hits"][0]["evidence"]
    asked, read = {"evidence": evidence, "field": "decompiled.c"}, []
    while asked:
        reply = call(service, "get_evidence", asked)
        read, asked = read + reply["data"]["record"]["decompiled.c"], reply["next"]
    assert read == lines


def test_code_that_cannot_be_trusted_is_a_gap_of_its_evidence(service, tmp_path):
    code = [{"address": f"{0x100000 + number:08x}", "bytes": "90", "text": "MOV EAX,EBX"} for number in range(50)]
    export(tmp_path / "exports/blank", [function("blank", "00100000", "void blank(void)\n{\n  return;\n}", disassembly=code,
                                                         is_external=False, thunk_target=None, data_references=[])],
           name="blank", sha="d" * 64)
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    reply = call(service, "search", {"query": "blank", "collection": "blank"})
    hit, = reply["data"]["hits"]
    # The search found everything, and the hit says that its C is of no use.
    assert reply["status"] == "ok" and hit["trust"]["grade"] == "unusable"
    reply = call(service, "get_evidence", {"evidence": hit["evidence"]})
    assert (reply["status"], [gap["code"] for gap in reply["gaps"]]) == ("partial", ["C_UNUSABLE"]) and reply["data"]["trust"]["reasons"] == ["blank"]
    # The instructions are all there.
    assert call(service, "get_evidence", {"evidence": hit["evidence"], "field": "disassembly"})["status"] == "ok"


def test_an_import_says_how_far_it_is_and_why_it_failed(service, tmp_path):
    export(tmp_path / "exports/next", sha="b" * 64)
    reply = call(service, "import", {"export": "next"})
    assert (reply["status"], reply["data"]["state"], reply["data"]["progress"]["percent"]) == ("running", "queued", None)
    wanted = {"job": reply["data"]["job"]}
    seen = []

    def progress(*_):
        seen.append(call(service, "job", wanted))

    add = search_index._add
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(search_index, "_add", lambda *args: progress() or add(*args))
        search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    assert {(reply["status"], reply["data"]["state"], reply["data"]["progress"]["total"]) for reply in seen} == {("running", "running", 5)}
    reply = call(service, "job", wanted)
    assert reply["status"] == "ok" and reply["data"]["result"]["added"] == 5 and "progress" not in reply["data"]
    damage(export(tmp_path / "exports/bad", sha="c" * 64), "part")
    wanted = {"job": call(service, "import", {"export": "bad"})["data"]["job"]}
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    reply = call(service, "job", wanted)
    assert (reply["status"], reply["error"]["code"], reply["data"]["state"]) == ("error", "EXPORT_INVALID", "failed")
    # The question was a good one, so it is no error of HTTP and none of the server's calls.
    http = asyncio.run(service.routes()["/v1/job"](json.dumps(wanted).encode()))
    assert http == (200, reply) and server_state.outcome(http) is None
    http = asyncio.run(service.routes()["/v1/job"](json.dumps({"job": "0" * 64}).encode()))
    assert http[0] == 404 and server_state.outcome(http) == "JOB_UNKNOWN"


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
                return reply.status, answers.check(json.loads(reply.read()))
        except urllib.error.HTTPError as exc:
            return exc.code, answers.check(json.loads(exc.read()))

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
    assert post("/v1/search", {"query": "readSensorValue"})[1]["data"]["hits"] == []
    export(tmp_path / "exports/station")
    status, reply = post("/v1/import", {"export": "station"})
    assert status == 200 and reply["data"]["state"] in ("queued", "running", "done")
    number = reply["data"]["job"]
    wait(lambda: post("/v1/job", {"job": number})[1]["data"]["state"] == "done")

    async def agent():
        async with streamablehttp_client(url + "/mcp", headers={"Authorization": f"Bearer {TOKEN}"}) as (rx, tx, _):
            async with ClientSession(rx, tx) as client:
                await client.initialize()
                names = [tool.name for tool in (await client.list_tools()).tools]
                hit = (await client.call_tool("search", {"query": "readSensorValue"})).structuredContent["data"]["hits"][0]
                record = (await client.call_tool("get_evidence", {"evidence": hit["evidence"]})).structuredContent
                wrong = await client.call_tool("search", {"query": "->"})
                return names, hit, record["data"]["record"], wrong.isError

    names, hit, record, wrong = asyncio.run(agent())
    # An agent cannot start an import.
    assert names == ["collection_status", "search", "get_evidence", "server_status"] and wrong is True
    assert record["address"] == hit["address"] == "00101000"
    assert post("/v1/search", {"query": "readSensorValue"})[1]["data"]["hits"][0].items() >= {**hit, "excerpts": [{"field": "name", "text": "readSensorValue"}, *hit["excerpts"]]}.items()
    # A program gets every field, and an agent what it needs first.
    whole = post("/v1/evidence", {"evidence": hit["evidence"]})[1]["data"]["record"]
    assert whole["entry"] == "00101000" and "entry" not in record and whole["decompiled.c"] == record["decompiled.c"]

    # The process that indexes comes back by itself, and searches work meanwhile.
    service, = children(process.pid)
    indexer, = children(service)
    os.kill(indexer, signal.SIGKILL)
    wait(lambda: post("/v1/status")[1]["data"]["indexing"] is False)
    assert post("/v1/search", {"query": "station_report"})[1]["data"]["hits"]
    wait(lambda: post("/v1/status")[1]["data"]["indexing"] is True)


@linux
def test_http_requests_need_the_token_and_json(server):
    post = server[2]
    def refused(*args, **options):
        status, reply = post(*args, **options)
        return status, reply["error"]["code"], reply["data_schema"]

    assert refused("/v1/status", token="x" * 43) == (401, "WRONG_TOKEN", None)
    assert refused("/v1/status", kind="text/plain") == (415, "NOT_JSON", None)
    assert post("/v1/search", b"[" * 200_000)[1]["error"]["code"] == "INVALID_ARGUMENTS"
    assert post("/v1/search", {"query": "x", "limit": 1.0})[0] == 200
    assert post("/v1/search", b"{")[0] == 400 and post("/v1/search", b"[]")[0] == 400
    assert post("/v1/search", {"query": "x", "collection": "none"})[0] == 404
    assert refused("/v1/search", b'{"query": "' + b"x" * (1 << 20) + b'"}') == (413, "TOO_LONG", None)
    assert refused("/v1/other") == (404, "PATH_UNKNOWN", None)
    assert refused("/v1/health") == (404, "PATH_UNKNOWN", None)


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
