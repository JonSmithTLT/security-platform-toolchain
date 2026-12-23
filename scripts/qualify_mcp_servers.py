"""Check the always-running MCP servers in real containers: several clients, a crash, a hang and a Docker restart.

Run as a normal user who may use Docker, on a disposable Linux host, with the mcp package installed. Build the image
first. No step after setup.py starts or restarts a server: that is what this checks.
"""

import argparse
import asyncio
import contextlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamablehttp_client  # noqa: E402

from scripts import source_sample  # noqa: E402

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
    body = reply.structuredContent
    assert body["status"] == "ok", body
    assert body["result"]["source"] == {"repository": "meter", "commit": commit}, body
    assert [(row["path"], row["line"]) for row in body["result"]["records"]] == [
        ("src/decoy.c", 2), ("src/meter.c", 10)], body


async def recovered(client, name, url, commit, before, limit):
    """Wait for a new container start that answers, then use the client that was open the whole time."""
    begin = time.monotonic()
    health = url.removesuffix("/mcp") + "/healthz"
    async with httpx.AsyncClient(timeout=5) as probe:
        while time.monotonic() - begin < limit:
            with contextlib.suppress(httpx.HTTPError, subprocess.CalledProcessError):
                now = await asyncio.to_thread(state, name)
                if now["started"] != before["started"] and (await probe.get(health)).status_code == 200:
                    seconds = time.monotonic() - begin
                    await search(client, commit)
                    return f"answers again after {seconds:.1f} seconds, also to a client that stayed open"
            await asyncio.sleep(0.5)
    raise SystemExit(f"FAIL: no answer within {limit} seconds. Container: {state(name)}")


async def check(name, url, token, commit, restart):
    headers = {"Authorization": f"Bearer {token}"}

    async def session(work):
        async with streamablehttp_client(url, headers=headers) as (rx, tx, _), ClientSession(rx, tx) as client:
            await client.initialize()
            return await work(client)

    async def many(client):
        await asyncio.gather(*[search(client, commit) for _ in range(CALLS)])

    begin = time.monotonic()
    await asyncio.gather(*[session(many) for _ in range(CLIENTS)])
    print(f"PASS {CLIENTS} clients at once: {CLIENTS * CALLS} searches, none refused, "
          f"{time.monotonic() - begin:.1f} seconds")

    async def crash(client):
        before = await asyncio.to_thread(state, name)
        watcher, = children(before["pid"])
        server, = children(watcher)
        signal(server, "KILL")
        print("PASS crash:", await recovered(client, name, url, commit, before, 60))

    async def hang(client):
        await asyncio.sleep(3)  # Let the watching process see one good answer after the last start.
        before = await asyncio.to_thread(state, name)
        watcher, = children(before["pid"])
        server, = children(watcher)
        signal(server, "STOP")
        print("PASS hang:", await recovered(client, name, url, commit, before, 180))

    async def docker(client):
        before = await asyncio.to_thread(state, name)
        await asyncio.to_thread(subprocess.run, restart, check=True)
        print("PASS Docker restart:", await recovered(client, name, url, commit, before, 120))

    for step in (crash, hang, *[docker] * bool(restart)):
        await session(step)
    if not restart:
        print("SKIP Docker restart: give --restart-docker to check it")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--port", type=int, default=18801)
    parser.add_argument("--restart-docker", type=shlex.split, help="command that restarts the Docker service")
    args = parser.parse_args()
    if os.getuid() == 0:
        raise SystemExit("Run as a normal user.")
    work = Path(tempfile.mkdtemp(prefix="spt-mcp-check-", dir=Path.home()))
    home, projects = work / "settings", work / "projects"
    compose = ["docker", "compose", "--project-directory", str(home)]
    try:
        projects.mkdir()
        _, commit = source_sample.history(projects)
        (projects / "original").rename(projects / "meter")
        run(sys.executable, str(ROOT / "mcp-servers/setup.py"), "--projects", str(projects), "--image", args.image,
            "--home", str(home), "--source-port", str(args.port), "--no-clients")
        print("PASS setup: the server is up and healthy")
        url = f"http://127.0.0.1:{args.port}/mcp"
        name = run(*compose, "ps", "--quiet", "source")
        ports = json.loads(run("docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", name))
        assert [entry["HostIp"] for entry in ports["8000/tcp"]] == ["127.0.0.1"], ports
        print("PASS address: published on 127.0.0.1 only")
        asyncio.run(check(name, url, (home / "token").read_text().strip(), commit, args.restart_docker))
    except BaseException:
        subprocess.run([*compose, "logs", "--tail", "40"], check=False)
        raise
    finally:
        subprocess.run([*compose, "down", "--volumes"], check=False, capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    print("All always-running server checks passed")


if __name__ == "__main__":
    main()
