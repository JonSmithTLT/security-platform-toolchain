"""The command that shows all always-running servers to a person."""

import http.server
import importlib.util
import json
import socket
import re
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from tests import answers

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "t" * 43


def health(server, **more):
    return answers.check({"schema": "spt.answer/1", "data_schema": "spt.server-health/2", "status": "ok", "gaps": [], "next": None, "error": None, "data": {
            "server": server, "version": "1", "image": None, "state": "ready", "problem": None,
            "time": "2026-12-25T00:00:00Z", "started": "2026-12-22T00:00:00Z", "uptime_seconds": 273_600, "running": 0, "waiting": 0,
            "work": [], "calls": {"ok": 1200, "failed": 3, "codes": {"BUSY": 3}, "refused_requests": 0, "library_messages": 0,
                                  "last": "2026-12-25T00:00:00Z", "last_error": None},
            "resources": {"memory_bytes": 1_288_490_189, "memory_limit_bytes": 8_589_934_592, "killed_for_memory": 0, "open_files": 9, "threads": 3},
            "details": {}, "details_problem": None, **more}})


@pytest.fixture
def servers(tmp_path):
    """Start a server for each reply, and return a function that runs the command on them."""
    running = []

    def show(replies, *options, token=TOKEN):
        settings = {"COMPOSE_PROFILES": "ghidra" if "GHIDRA" in replies else ""}
        for name, reply in replies.items():
            class Handler(http.server.BaseHTTPRequestHandler):
                answer = reply

                def do_GET(self):
                    good = self.path == "/v1/health" and self.headers["Authorization"] == f"Bearer {TOKEN}"
                    data = json.dumps(self.answer).encode() if type(self.answer) is dict else b"x"
                    self.send_response(self.answer if type(self.answer) is int else 200 if good else 401)
                    self.end_headers()
                    self.wfile.write(data)

                def log_message(self, *args): pass
            server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
            running.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            settings[f"SPT_{name}_PORT"] = server.server_port
        (tmp_path / ".env").write_text("".join(f"{key}='{value}'\n" for key, value in settings.items()))
        (tmp_path / "token").write_text(token + "\n")
        done = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/spt"), "servers", "--home", str(tmp_path), *options],
                              capture_output=True, text=True, timeout=60, env={"HOME": str(tmp_path), "PATH": str(tmp_path / "bin")})
        assert TOKEN not in done.stdout + done.stderr
        return done

    yield show
    for server in running:
        server.shutdown()
        server.server_close()


def test_it_says_what_each_server_does(servers):
    replies = {
        "SOURCE": health("spt-source", running=1, details={"repositories": 4, "skipped": 1, "trace_memory_bytes": None}, work=[
            {"tool": "trace_source", "client": "codex/0.180.0 a1b2c3", "state": "running", "seconds": 125.2, "step": "Reading C files",
             "step_seconds": 20, "done": 1200, "total": 4000}]),
        "GHIDRA": health("spt-ghidra", details={
            "ghidra_server": {"signed_in": True, "last_answer_seconds_ago": 12.1, "sessions": 1, "next_try_seconds": None}, "clients": 1,
            "programs": [{"repository": "Weather", "program_path": "/v1/a\x1b[31m\nforged", "revision": 4, "clients": 1}]}),
        "SEARCH": health("spt-search", state="starting", details={
            "queued": 2, "failed": 1, "last_added": "2026-12-24T00:00:00Z", "collections": 5, "indexing": {
                "type": "program", "collection": "fw@1", "step": "Reading the records", "done": 50, "total": 200, "began": "2026-12-24T00:00:00Z",
                "moved_seconds_ago": 130, "interrupted": {"times": 1, "last": "2026-12-23T00:00:00Z"}},
            "last_restart": {"at": "2026-12-23T00:00:00Z", "reason": "5 calls of search did not end", "calls": 5, "tools": ["search"]}, "index_made_again": None,
            "checked_seconds_ago": None, "index_bytes": 5, "free_bytes": 5})}
    done = servers(replies)
    text = done.stdout
    assert done.returncode == 0, done
    assert "trace_source for codex/0.180.0 a1b2c3, 2 min: Reading C files: 1,200 of 4,000 (30%)" in text
    assert "up 3 d 4 h   1 running, 0 waiting   1,200 answered, 3 refused or failed   1.2 GB of 8.0 GB memory" in text
    assert "Signed in to the Ghidra Server, which last answered 12 s ago" in text
    assert ". The first look through all folders is not finished, 2 waiting, 1 FAILED" in text
    assert ("Indexing fw@1: Reading the records, 50 of 200 (25%). It runs since 2026-12-24T00:00:00Z, and has said nothing for 2 min. A restart cut it off 1 time, "
            "the last one at 2026-12-23T00:00:00Z") in text
    assert "It was started again at 2026-12-23T00:00:00Z, because 5 calls of search did not end" in text
    # The name of a program comes from somebody else.
    assert "Open: Weather/v1/a?[31m?forged, revision 4" in text and "\x1b" not in text
    reply = answers.check(json.loads(servers(replies, "--json").stdout))
    assert reply["status"] == "ok" and reply["data"]["servers"]["spt-source"] == replies["SOURCE"]["data"]


def test_it_tries_what_each_client_has(servers, tmp_path):
    """The servers can all be well while a client is locked out."""
    replies = {"SOURCE": health("spt-source"), "SEARCH": health("spt-search")}
    servers(replies)
    codex, claude = tmp_path / ".codex/config.toml", tmp_path / ".claude.json"
    codex.parent.mkdir()
    (tmp_path / "token").write_text(TOKEN)

    def shown(entry, *options):
        """What it says of spt-source in Codex, for an entry of one with the port of the server."""
        def show(replies, *options):
            port = re.search("SPT_SOURCE_PORT='(.*)'", (tmp_path / ".env").read_text())[1]
            codex.write_text("[mcp_servers.spt-source]\n" + entry.replace("PORT", port))
            return subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/spt"), "servers", "--home", str(tmp_path), *options],
                                  capture_output=True, text=True, timeout=60, env={"HOME": str(tmp_path), "PATH": str(tmp_path / "bin")})
        reply = answers.check(json.loads(show(replies, "--json").stdout))
        (one,) = reply["data"]["clients"]
        assert (one["client"], one["file"], one["servers"]["spt-search"]) == ("codex", str(codex), "It has no entry for this server.")
        text = show(replies).stdout
        assert "own entries, run: python3.12" in text and "Codex" in text and TOKEN not in text
        return one["servers"]["spt-source"]

    url = 'url = "http://127.0.0.1:PORT/mcp"\n'
    assert shown(url) == "Its entry has no token."
    assert "another setup" in shown(url + 'http_headers = { Authorization = "Bearer old" }')
    assert shown(url + f'http_headers = {{ Authorization = "Bearer {TOKEN}" }}') is None
    assert shown('url = "http://127.0.0.1:1/mcp"').startswith("Its entry leads to http://127.0.0.1:1/mcp, and the server is at http")
    assert "cannot be started" in shown('command = "/gone"\nargs = ["/x/connect.py", "spt-source"]')
    assert "not one of SPT" in shown('command = "touch"\nargs = ["/tmp/x"]')   # Nothing of somebody else is started.
    codex.unlink()
    # Entries that can lead an agent to a wrong server.
    for name, url, words in (("spt-ghidra", "http://127.0.0.1:8802/mcp", "without that server"), ("my-spt", "http://127.0.0.1:8811/mcp?key=private", "SPT did not write"),
                             ("notes", "http://127.0.0.1:1/mcp", None)):
        codex.write_text(f'[mcp_servers.{name}]\nurl = "{url}"\n')
        text = servers(replies).stdout
        assert (words in text if words else name not in text) and "private" not in text
    codex.unlink()
    claude.write_text(json.dumps({"projects": {"/code/app": {"mcpServers": {"spt-source": {"url": "http://127.0.0.1:1/mcp"}}}}}))
    assert "claude mcp remove --scope local spt-source" in servers(replies).stdout
    claude.write_text("{")
    text = servers(replies).stdout
    assert "cannot be read" in text


@pytest.mark.parametrize("killed, said", [(0, None), (None, None), (1, "Out of memory 1 time since"), (2, "Out of memory 2 times since")])
def test_it_says_when_the_memory_of_a_server_ran_out(servers, killed, said):
    reply = health("spt-search")
    reply["data"]["resources"]["killed_for_memory"] = killed
    done = servers({"SEARCH": reply})
    assert said in done.stdout if said else "Out of memory" not in done.stdout


@pytest.mark.parametrize("reply, code", [
    (404, "OLDER_SERVER"), ({"schema": "spt.server-health/1", "state": "ready"}, "OLDER_SERVER"), (500, "NO_ANSWER"), ({"hello": 1}, "NOT_SPT"), (200, "NOT_RUNNING"),
    (health("spt-search", state="failing", problem={"code": "INDEX_FULL", "message": "Make room."}), "INDEX_FULL: Make room.")])
def test_a_server_that_is_not_well_is_named_with_the_reason(servers, reply, code):
    done = servers({"SOURCE": health("spt-source"), "SEARCH": reply})
    assert done.returncode == 1 and code in done.stdout and "spt-ghidra" not in done.stdout and not done.stderr


def test_a_wrong_token_and_a_missing_setup_say_what_to_do(servers, tmp_path):
    done = servers({"SOURCE": health("spt-source"), "SEARCH": health("spt-search")}, token="other")
    assert done.returncode == 1 and done.stdout.count("WRONG_TOKEN") == 2
    done = servers({}, "--home", str(tmp_path / "none"))
    assert done.returncode == 2 and "setup.py --projects FOLDER sets them up" in done.stderr and not done.stdout
    reply = answers.check(json.loads(servers({}, "--home", str(tmp_path / "none"), "--json").stdout))
    assert (reply["status"], reply["error"]["code"]) == ("error", "NO_SETUP")
    reply = answers.check(json.loads(servers({"SOURCE": health("spt-source"), "SEARCH": 500}, "--json").stdout))
    assert (reply["status"], reply["gaps"][0]["at"], reply["data"]["servers"]["spt-search"]["state"]) == ("partial", ["spt-search"], "down")
    reply = answers.check(json.loads(servers({"SOURCE": 500, "SEARCH": 500}, "--json").stdout))
    assert reply["status"] == "unknown" and reply["gaps"][0]["count"] == 2
    late = health("spt-source", details_problem={"code": "DETAILS_LATE", "message": "Too late."})
    reply = answers.check(json.loads(servers({"SOURCE": late, "SEARCH": health("spt-search")}, "--json").stdout))
    assert reply["status"] == "partial" and reply["gaps"] == [{"code": "DETAILS_LATE", "message": "Too late.", "at": ["spt-source"]}]
    reply = answers.check(json.loads(servers({}, "--json", "--wtch").stdout))
    assert reply["error"]["code"] == "INVALID_ARGUMENTS"


@pytest.mark.parametrize("banner, code", [(b"SSH-2.0-other\r\n", "NOT_SPT"), (b"", "NO_ANSWER"),
                                          (b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{", "NO_ANSWER")])
def test_a_port_that_something_else_has_is_told(servers, tmp_path, banner, code):
    servers({"SOURCE": health("spt-source"), "SEARCH": {"data_schema": "spt.server-health/2", "data": {"state": "ready"}}})
    with socket.create_server(("127.0.0.1", 0)) as other:
        def speak():
            with other.accept()[0] as client:
                client.recv(1000)
                client.sendall(banner)
        threading.Thread(target=speak, daemon=True).start()
        text = (tmp_path / ".env").read_text()
        (tmp_path / ".env").write_text(re.sub("SPT_SOURCE_PORT='.*'", f"SPT_SOURCE_PORT='{other.getsockname()[1]}'", text))
        done = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/spt"), "servers", "--home", str(tmp_path)],
                              capture_output=True, text=True, timeout=60)
    assert done.returncode == 1 and f"{code}: " in done.stdout and "NOT_SPT: " in done.stdout and not done.stderr, done


@pytest.mark.parametrize("reason, code", [(ConnectionResetError(), "NO_ANSWER"), (BrokenPipeError(), "NO_ANSWER"),
                                          (ConnectionRefusedError(), "NOT_RUNNING")])
def test_a_connection_that_breaks_is_a_server_that_can_still_start(monkeypatch, reason, code):
    spec = importlib.util.spec_from_file_location("spt_status", ROOT / "mcp-servers/status.py")
    status = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(status)

    def broken(*_, **__):
        raise urllib.error.URLError(reason)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", broken)
    assert status.ask(1, TOKEN)["problem"]["code"] == code


def test_a_server_that_did_not_start_has_the_reason(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "mcp-servers"))
    import live
    monkeypatch.setattr(live, "container", lambda folder, server: told)
    (tmp_path / live.REASONS).write_text('{"spt-source": "There is no image a:1 on this machine."}')
    for lines, told, reason in (
            ([], None, "There is no image a:1 on this machine."), (None, None, "There is no image a:1 on this machine."),
            ([], {"State": {"Status": "exited", "ExitCode": 128, "Error": "Bind for 127.0.0.1:8801 failed: port is already allocated"}}, live.OTHER_PROGRAM),
            ([], {"State": {"Status": "exited", "ExitCode": 137, "OOMKilled": True}}, "It needed more memory than it may use.")):
        monkeypatch.setattr(live, "containers", lambda *_, **__: lines)
        assert live.reason(tmp_path, "spt-source") == reason
    assert live.reasons(tmp_path / "none") == {} and "Docker does not answer you." not in reason
    monkeypatch.setattr(live, "containers", lambda *_, **__: None)
    assert live.reason(tmp_path, "spt-search").startswith("Docker does not answer you.")
