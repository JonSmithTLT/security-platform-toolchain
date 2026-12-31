"""Check the always-running MCP servers in real containers: several clients, every tool with every
argument, a crash, a hang and a Docker restart.

Run as a normal user who may use Docker, on a disposable Linux host, with the mcp package installed. Build the image
first. No step after setup.py starts or restarts a server: that is what this checks.
"""

import argparse
import asyncio
import contextlib
import hashlib
import json
import re
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import httpx  # noqa: E402
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamablehttp_client  # noqa: E402

sys.path.append(str(ROOT / "mcp-servers"))
import live  # noqa: E402
from commands import ghidra_sqlite  # noqa: E402
from containers import every_tool, export_sample  # noqa: E402
from tests import answers  # noqa: E402

CLIENTS, CALLS = 6, 5


def run(*command, **options):
    return subprocess.run(command, check=True, capture_output=True, text=True, **options).stdout.strip()


def state(name):
    return json.loads(run("docker", "inspect", "--format", '{"pid":{{.State.Pid}},"restarts":{{.RestartCount}},'
                          '"started":{{json .State.StartedAt}}}', name))


def children(pid):
    text = Path(f"/proc/{pid}/task/{pid}/children").read_text()
    return [int(child) for child in text.split()]


def signal(pid, name):
    # The process belongs to this user, so no privilege is needed.
    run("kill", f"-{name}", str(pid))


async def search(client, commit, query="meter_report"):
    reply = await client.call_tool("search_source", {"repository": "meter", "query": query})
    found, note = every_tool.lines(reply)
    assert not reply.isError and note.startswith(f"meter at {commit} (main, nothing uncommitted). "), note
    assert [row[:2] for row in found] == [("src/decoy.c", 2), ("src/meter.c", 10)], found
    reply = await client.call_tool("trace_source", {"repository": "meter", "function": "meter_report@src/meter.c"})
    assert reply.structuredContent["status"] == "ok", reply.structuredContent


async def look_up(client):
    """Ask spt-search for the function that the sample export holds, and open it."""
    reply = (await client.call_tool("search", {"query": "readSensorValue"})).structuredContent
    assert reply["status"] in ("ok", "partial") and reply["data"]["hits"], reply
    hit = reply["data"]["hits"][0]
    assert (hit["name"], hit["address"]) == ("readSensorValue", "00101000"), hit
    record = (await client.call_tool("get_evidence", {"evidence": hit["evidence"]})).structuredContent
    assert record["data"]["record"]["address"] == "00101000", record


async def recovered(client, work, name, url, before, limit):
    """Wait for a new container start that answers, then use the client that was open the whole time."""
    begin = time.monotonic()
    health = url.removesuffix("/mcp") + "/healthz"
    async with httpx.AsyncClient(timeout=5) as probe:
        while time.monotonic() - begin < limit:
            with contextlib.suppress(httpx.HTTPError, subprocess.CalledProcessError):
                now = await asyncio.to_thread(state, name)
                if now["started"] != before["started"] and (await probe.get(health)).status_code == 200:
                    seconds = time.monotonic() - begin
                    await work(client)
                    return f"answers again after {seconds:.1f} seconds, also to a client that stayed open"
            await asyncio.sleep(0.5)
    raise SystemExit(f"FAIL: no answer within {limit} seconds. Container: {state(name)}")


async def check(name, url, token, work, everything, restart):
    headers = {"Authorization": f"Bearer {token}"}

    async def session(step):
        async with streamablehttp_client(url, headers=headers) as (rx, tx, _), ClientSession(rx, tx) as client:
            await client.initialize()
            return await step(client)

    print("PASS tools:", await session(everything))

    async def many(client):
        await asyncio.gather(*[work(client) for _ in range(CALLS)])

    begin = time.monotonic()
    await asyncio.gather(*[session(many) for _ in range(CLIENTS)])
    print(f"PASS {CLIENTS} clients at once: {CLIENTS * CALLS} questions, none refused, "
          f"{time.monotonic() - begin:.1f} seconds")

    async def crash(client):
        before = await asyncio.to_thread(state, name)
        watcher, = children(before["pid"])
        server, = children(watcher)
        signal(server, "KILL")
        print("PASS crash:", await recovered(client, work, name, url, before, 60))

    async def hang(client):
        await asyncio.sleep(3)  # Let the watching process see one good answer after the last start.
        before = await asyncio.to_thread(state, name)
        watcher, = children(before["pid"])
        server, = children(watcher)
        signal(server, "STOP")
        print("PASS hang:", await recovered(client, work, name, url, before, 180))

    async def docker(client):
        before = await asyncio.to_thread(state, name)
        await asyncio.to_thread(subprocess.run, restart, check=True)
        print("PASS Docker restart:", await recovered(client, work, name, url, before, 120))

    for step in (crash, hang, *[docker] * bool(restart)):
        await session(step)
    if not restart:
        print("SKIP Docker restart: give --restart-docker to check it")


def one_fails(home, documents, port):
    """A server that cannot start leaves the other one alone, which goes on without a restart."""
    def started(server):
        return live.container(home, server)["State"]["StartedAt"]

    def away():
        subprocess.run(["docker", "compose", "--project-directory", str(home), "rm", "--stop", "--force", "search"], check=True, capture_output=True)

    def again():
        return subprocess.run([sys.executable, str(ROOT / "mcp-servers/setup.py"), "--home", str(home), "--no-clients"], capture_output=True, text=True)

    before = started("spt-source")
    away()
    with socket.create_server(("127.0.0.1", port + 2), reuse_port=False) as other:
        done = again()
        assert done.returncode == 0 and f"http://127.0.0.1:{port + 12}/mcp" in done.stdout and other.getsockname()[1] == port + 2, done
    print("PASS taken port: another program keeps its port, and the server has the next free one")
    away()
    documents.rename(documents.with_name("away"))
    done = again()
    assert done.returncode == 3 and f"spt-search: NOT working: There is no folder {documents}" in done.stderr and f":{port}/mcp" in done.stdout, done
    documents.with_name("away").rename(documents)
    done = again()
    assert done.returncode == 0 and started("spt-source") == before, done
    print("PASS one server fails: it is named with the reason, the other one goes on, and the next setup repairs it")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--port", type=int, default=18801)
    parser.add_argument("--restart-docker", type=shlex.split, help="command that restarts the Docker service")
    args = parser.parse_args()
    # Compose prefers these to the settings file. COMPOSE_PROJECT_NAME would even make the clean-up remove another project.
    for name in [name for name in os.environ if name.startswith(("COMPOSE_", "SPT_"))]:
        del os.environ[name]
    if os.getuid() == 0:
        raise SystemExit("Run as a normal user.")
    work = Path(tempfile.mkdtemp(prefix="spt-mcp-check-", dir=Path.home()))
    home, projects, exports, documents = (work / name for name in ("settings", "projects", "exports", "documents"))
    compose = ["docker", "compose", "--project-directory", str(home)]
    try:
        projects.mkdir()
        exports.mkdir()
        documents.mkdir()
        commits = every_tool.samples(projects, exports, documents)
        run(sys.executable, str(ROOT / "mcp-servers/setup.py"), "--projects", str(projects), "--image", args.image,
            "--home", str(home), "--source-port", str(args.port), "--search-port", str(args.port + 2),
            "--exports", str(exports), "--documents", str(documents), "--no-clients")
        print("PASS setup: the servers are up and healthy")
        token = (home / "token").read_text().strip()
        # The export arrives while the server runs, as a new one will.
        export_sample.export(exports / "station", every_tool.RECORDS)
        address = f"http://127.0.0.1:{args.port + 2}"
        end = time.monotonic() + 60

        async def http(path, body, address=address):
            reply = answers.check(httpx.post(address + path, json=body, headers={"Authorization": f"Bearer {token}"}, trust_env=False).json())
            assert reply["status"] != "error", (path, reply)
            return reply["data"] if path != "/v1/status" else {**reply["data"], "gaps": [gap["code"] for gap in reply["gaps"]]}

        # Until then the server says itself that something is missing.
        while len((found := asyncio.run(http("/v1/status", {})))["collections"]) < 4 or set(found["gaps"]) - {"COLLECTION_NOT_WHOLE", "COLLECTION_IN_DOUBT"}:
            assert time.monotonic() < end, f"the export, a repository or the document was not indexed: {found}"
            time.sleep(1)
        print("PASS index: a new export, a repository and a document are searchable without a command")
        for service, port, ask, everything in (
                ("source", args.port, lambda client: search(client, commits[1]), lambda client: every_tool.source(
                    client, lambda path, body: http(path, body, f"http://127.0.0.1:{args.port}"), commits, f"http://127.0.0.1:{args.port}/v1/health", token)),
                ("search", args.port + 2, look_up, lambda client: every_tool.search(client, http, address + "/v1/health", token))):
            print(f"{service}:")
            name = run(*compose, "ps", "--quiet", service)
            ports = json.loads(run("docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", name))
            assert [entry["HostIp"] for entry in ports["8000/tcp"]] == ["127.0.0.1"], ports
            print("PASS address: published on 127.0.0.1 only")
            # As Claude Code and Codex get there, with the same tools as by the address.
            through, note = live.tools(sys.executable, [str(home / "connect.py"), f"spt-{service}"], f"spt-{service}")
            assert "server_status" in through and len(through) >= 4 and not note, (through, note)
            question = live.QUESTIONS[f"spt-{service}"]
            told = answers.check(json.loads(run(sys.executable, str(home / "connect.py"), f"spt-{service}", question)))
            assert told["status"] in ("ok", "partial") and told["data"], told
            print(f"PASS connect.py: {len(through)} tools and an answered question without a token in the client")
            asyncio.run(check(name, f"http://127.0.0.1:{port}/mcp", token, ask, everything, args.restart_docker))
            # Without a token, and not even HTTP: one line, so that nobody can push the others out.
            for _ in range(100):
                with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                    raw.sendall(b"garbage\r\n\r\n")
                    raw.recv(100)
            log = subprocess.run(["docker", "logs", name], check=True, capture_output=True, text=True)
            log = log.stdout + log.stderr
            # Each call has its line, and nothing that was asked, found or secret is in it.
            assert log.count(" call ") >= CLIENTS * CALLS and ": ok in " in log, log[-2000:]
            leaked = [word for word in (token, "s3cret-argument", "meter_report", "readSensorValue", "station_report") if word in log]
            assert not leaked, f"the log holds {leaked}"
            assert 1 <= log.count("of a library since") < 10, log[-2000:]
            print("PASS log: a line for each call, without arguments, answers or the token")
        shown = run(sys.executable, "-I", str(ROOT / "scripts/spt"), "servers", "--home", str(home))
        assert len(re.findall(r"^\S+ spt-\w+ +ready ", shown, re.MULTILINE)) == 2 and token not in shown, shown
        print("PASS spt servers: both are shown as ready")
        # A later export with only the strings must not take the functions away, and the status names it.
        smaller = export_sample.export(work / "strings", every_tool.RECORDS, created="2027-01-01T00:00:00Z")
        manifest = json.loads((smaller / "manifest.json").read_text())
        manifest.update(kinds=["string"], counts={"string": manifest["counts"]["string"]},
                        parts=[part for part in manifest["parts"] if part["kind"] == "string"])
        (smaller / "manifest.json").write_text(json.dumps(manifest))
        smaller.rename(exports / "strings")
        end = time.monotonic() + 60
        while not (jobs := asyncio.run(http("/v1/status", {}))["jobs"]) or jobs[0]["state"] != "skipped":
            assert time.monotonic() < end, f"the smaller export was not refused: {jobs}"
            time.sleep(1)
        hits = asyncio.run(http("/v1/search", {"query": "readSensorValue", "kind": "function"}))["hits"]
        assert (jobs[0]["error"]["code"], hits[0]["name"]) == ("EXPORT_NARROWER", "readSensorValue"), (jobs, hits)
        print("PASS smaller export: refused by name, and the functions are still found")
        # So must one whose analysis was cut short, with one function less.
        cut = export_sample.export(work / "cut", [row for row in every_tool.RECORDS if row["name"] != "readSensorValue"],
                                   created="2027-01-02T00:00:00Z")
        manifest = json.loads((cut / "manifest.json").read_text())
        manifest["program"]["analysis_timed_out"] = True
        (cut / "manifest.json").write_text(json.dumps(manifest))
        cut.rename(exports / "cut")
        end = time.monotonic() + 60
        while "cut" not in (codes := {job["source"]: (job["error"] or {}).get("code") for job in asyncio.run(http("/v1/status", {}))["jobs"]
                                      if job["state"] == "skipped"}):
            assert time.monotonic() < end, f"the export that was cut short was not refused: {codes}"
            time.sleep(1)
        hits = asyncio.run(http("/v1/search", {"query": "readSensorValue", "kind": "function"}))["hits"]
        assert (codes["cut"], hits[0]["name"]) == ("EXPORT_LESS_ANALYZED", "readSensorValue"), (codes, hits)
        print("PASS export cut short: refused by name, and the functions are still found")
        # A later export that is only its SQLite file takes the place of the first one.
        whole = export_sample.export(work / "file", [{**row, "decompiled": {**row["decompiled"], "c": row["decompiled"]["c"] + "/* later */"}}
                                                     if row["name"] == "readSensorValue" else row for row in every_tool.RECORDS],
                                     created="2027-01-03T00:00:00Z")
        ghidra_sqlite.save(work / "export.sqlite", whole)
        (exports / "file").mkdir()
        (work / "export.sqlite").rename(exports / "file/export.sqlite")
        snapshot = hashlib.sha256((whole / "manifest.json").read_bytes()).hexdigest()
        end = time.monotonic() + 60
        while snapshot not in (held := [entry.get("snapshot") for entry in asyncio.run(http("/v1/status", {}))["collections"]]):
            assert time.monotonic() < end, f"the export in a SQLite file was not indexed: {held}"
            time.sleep(1)
        hit = asyncio.run(http("/v1/search", {"query": "readSensorValue", "kind": "function"}))["hits"][0]
        found = asyncio.run(http("/v1/evidence", {"evidence": hit["evidence"]}))
        assert found["source"]["snapshot"] == snapshot and "/* later */" in json.dumps(found), found
        print("PASS SQLite file alone: indexed, and the evidence names its export")
        one_fails(home, documents, args.port)
    except BaseException:
        subprocess.run([*compose, "logs", "--tail", "40"], check=False)
        raise
    finally:
        down = subprocess.run([*compose, "down", "--volumes"], check=False, capture_output=True, text=True)
        if down.returncode:
            print(f"The servers of {work} are still there: {down.stderr[-1000:]}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)
    assert down.returncode == 0, "the clean-up did not end the servers"
    print("All always-running server checks passed")


if __name__ == "__main__":
    main()
