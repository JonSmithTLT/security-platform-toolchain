"""What `spt` says to somebody without a terminal: a script or an agent that knows nothing else of SPT."""

import base64
import http.server
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from scripts import run as jobs, testing_pack
from tests import answers

ROOT = Path(__file__).resolve().parents[1]
DAILY = ["build", "fuzz", "replay", "scan", "export", "web"]
FULL = ["native-rocky8", "qa-native", "qa-protocol", "ghidra-reader", "search", "scanners", "frontend"]
TOKEN = "t" * 43


@pytest.fixture
def spt(tmp_path):
    """Return a function that runs spt with these images on the machine, or with a Docker that does not answer (None)."""
    (tmp_path / "bin").mkdir()

    def start(*words, images=FULL):
        names = "\n".join(f"{testing_pack.tag(name, 'latest')}" for name in images or [])
        (tmp_path / "bin/docker").write_text(f"#!/bin/sh\ncase $1 in\ninfo) exit {int(images is None)} ;;\nimage) cat <<'END'\n{names}\nEND\n;;\nesac\n")
        (tmp_path / "bin/docker").chmod(0o755)
        return subprocess.run([sys.executable, "-I", "-B", ROOT / "scripts/spt", *words], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              env={"HOME": str(tmp_path), "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "COLUMNS": "120"})
    return start


def data(done):
    assert done.returncode == 0 and not done.stderr, done
    said = answers.check(json.loads(done.stdout))
    assert said["data_schema"] == "spt.start/1"
    return said


def calls(text):
    """The calls on the page, as a reader would copy them: up to the two spaces before what they do."""
    return re.findall(r"^  ((?:spt|python3\.12) \S.*?)(?:  .*)?$", text, re.M)


def test_it_names_a_call_for_each_job_that_works_as_it_is_written(spt):
    done = spt()
    assert done.returncode == 0 and "Not here yet" not in done.stdout, done
    found = calls(done.stdout)
    own = [found.pop(found.index(call)) for call in ("spt run npm test", "spt run ./check.sh")]
    assert [call.split()[2] for call in found if call.startswith("spt run")] == DAILY
    for call in found:
        words = shlex.split(call)
        if words[0] == "spt":
            assert jobs.works(words[2], ["a/program" if word.isupper() else word for word in words[3:]]), call
        else:
            assert subprocess.run([sys.executable, "-B", *words[1:]], cwd=ROOT, capture_output=True, timeout=60).returncode == 0, call
    said = data(spt("--json"))
    assert said["status"] == "ok" and [one["start"] for one in said["data"]["jobs"]] == found
    for one in said["data"]["jobs"]:
        assert one["ready"] and not one["missing"] and one["add"] is None and Path(one["guide"]).is_file()
        if one["where"] == "project":
            assert spt(*one["help"].split()[1:]).stdout.startswith(f"usage: {one['start'].split(' PROGRAM')[0]}")
    for call in own:   # Somebody without npm finds how to run a command of their own: on this page, in both helps and behind a mistake.
        assert call in spt("--help").stdout and call in spt("run", "--help").stdout and f"This works: {call}" in spt(*call.split()[2:]).stderr
    assert "npm" not in spt(images=["scanners", "ghidra-reader"]).stdout
    assert Path(said["data"]["program"]).is_file()


def test_it_says_which_job_is_not_here_and_how_to_get_it(spt):
    here = [name for name in FULL if name not in ("ghidra-reader", "frontend")]
    text = spt(images=here).stdout
    ready, missing = text.split("Not here yet")
    assert "spt run fuzz" in ready and "spt run export" not in ready and "spt run web" not in ready
    assert re.search(r"spt init --for export +adds export", missing) is None
    assert [call for call in calls(missing)] == ["spt init --for ghidra", "spt init --for web"]
    by_job = {one["job"]: one for one in data(spt("--json", images=here))["data"]["jobs"]}
    assert by_job["web"]["missing"] == ["frontend"] and by_job["web"]["ready"] is False
    assert by_job["export"]["add"] == "spt init --for ghidra" and by_job["scan"]["ready"] is True


def test_without_docker_it_says_so_and_claims_nothing_about_the_images(spt):
    text = spt(images=None).stdout
    assert "Docker" in text and "spt run build" in text and "Not here yet" not in text
    said = data(spt("--json", images=None))
    assert said["status"] == "partial" and [gap["code"] for gap in said["gaps"]] == ["DOCKER_NOT_READY"]
    assert {one["ready"] for one in said["data"]["jobs"]} == {None}


def test_a_server_that_stopped_is_named(spt, tmp_path):
    assert "spt init --for search" in spt().stdout and data(spt("--json"))["data"]["servers"] is None

    class Health(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"schema": "spt.answer/1", "data_schema": "spt.server-health/2", "status": "ok", "gaps": [], "next": None, "error": None, "data": {
                "server": "spt-source", "version": "1", "image": None, "state": "ready", "problem": None, "time": "2027-01-01T00:00:00Z",
                "started": "2027-01-01T00:00:00Z", "uptime_seconds": 1, "running": 0, "waiting": 0, "work": [],
                "calls": {"ok": 0, "failed": 0, "codes": {}, "refused_requests": 0, "library_messages": 0, "last": None, "last_error": None},
                "resources": {"memory_bytes": 1, "memory_limit_bytes": 2, "killed_for_memory": 0, "open_files": 1, "threads": 1},
                "details": {}, "details_problem": None}}).encode())

        def log_message(self, *args): pass

    good = http.server.HTTPServer(("127.0.0.1", 0), Health)
    threading.Thread(target=good.serve_forever, daemon=True).start()
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        home = tmp_path / ".config/spt-mcp"
        home.mkdir(parents=True)
        (home / ".env").write_text(f"COMPOSE_PROFILES=''\nSPT_SOURCE_PORT='{good.server_port}'\nSPT_SEARCH_PORT='{free.getsockname()[1]}'\n")
        (home / "token").write_text(TOKEN + "\n")
        try:
            text, said = spt().stdout, data(spt("--json"))
        finally:
            good.shutdown()
            good.server_close()
    assert "  spt-source: works" in text and re.search(r"^  spt-search: (?!ready)\w", text, re.M) and "spt servers says more" in text
    assert {one["name"]: one["state"] == "ready" for one in said["data"]["servers"]} == {"spt-source": True, "spt-search": False}
    assert said["status"] == "partial" and any("spt-search" in json.dumps(gap) for gap in said["gaps"])


def test_a_change_that_was_cut_off_is_put_back(spt, tmp_path):
    """The menu does it for a person. A script has to get a whole SPT too."""
    notes, changed = tmp_path / ".config/spt/unfinished", tmp_path / "changed"
    notes.mkdir(parents=True)
    changed.write_text("half")
    (notes / "1.json").write_text(json.dumps({"title": "Stop those", "version": None, "servers": False, "place": str(tmp_path / ".config/spt-mcp"), "folder": str(tmp_path), "identity": None,
                                              "files": {str(changed): base64.b64encode(b"before").decode()}, "images": {}, "running": {}}))
    said = data(spt("--json"))
    assert said["data"]["put_back"] == ['"Stop those" was cut off in the middle. What was there before is back.'] and changed.read_text() == "before"
    (notes / "2.json").write_text("{")
    assert "CHANGE_CUT_OFF" in [gap["code"] for gap in data(spt("--json"))["gaps"]] and data(spt("--json"))["data"]["put_back"] == []


@pytest.mark.parametrize("words, right", [
    ("sttings", "spt settings"), ("fuz", "spt run fuzz"), ("fuzz --time 10m", "spt run fuzz --time 10m"), ("setup", "spt init"), ("mcp", "spt servers"),
    ("--jsn", "spt --json")])
def test_a_mistyped_command_gets_the_right_one(spt, words, right):
    done = spt(*words.split())
    assert done.returncode == 1 and not done.stdout and words.split()[0] in done.stderr and done.stderr.rstrip().endswith(f"This works: {right}"), done


def test_a_word_that_is_like_none_gets_the_list(spt):
    assert spt("zebra").stderr == "INVALID_ARGUMENTS  There is no `spt zebra`. All commands: spt --help\n"
    said = json.loads(spt("zebra", "--json").stdout)
    assert said["status"] == "error" and said["error"]["code"] == "INVALID_ARGUMENTS"
