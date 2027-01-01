"""The check that no second place for a fact comes in: .github/ci/check_places.py."""

import importlib.util
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_places", ROOT / ".github/ci/check_places.py")
check_places = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_places)

# A small SPT with one of each, and its list.
PROGRAMS = {
    "commands/bugs.py": '''"""Keep bugs, not in old.json."""
import argparse
TABLES = "CREATE TABLE IF NOT EXISTS bug (key TEXT)"
STATE = "state.json"
def main():
    sub = argparse.ArgumentParser().add_subparsers()
    for name in ("get", "history"):
        sub.add_parser(name)
    for other in everything:
        for name in other:
            print(name)
if __name__ == "__main__":
    main()
''',
    "commands/server.py": '''from http.server import BaseHTTPRequestHandler
HEALTH = "/v1/health"
TOOL = "server_status"
def tools(types):
    return types.Tool(name=TOOL)
''',
    "scripts/spt": '''#!/usr/bin/env python3
PROGRAMS = {"servers": ("status.py", "Show them")}
def main(commands):
    for name, help_text in [("init", "Set up")]:
        commands.add_parser(name, help=help_text)
    for name, (_, help_text) in PROGRAMS.items():
        commands.add_parser(name, help=help_text)
''',
}
LIST = '''
[bugs]
fact = "What is known about a bug"
is = "truth"
read_by = "People"
tables = ["commands/bugs.py: bug"]
files = ["commands/bugs.py: state.json"]
commands = ["commands/bugs.py", "commands/bugs.py: get, history"]

[health]
fact = "How a server is"
is = "truth"
read_by = "Sites"
addresses = ["/v1/health, server_status"]

[health-for-people]
fact = "How all servers are"
is = "door"
of = "health"
read_by = "People"
commands = ["scripts/spt: servers, init"]
'''


@pytest.fixture
def spt(tmp_path, monkeypatch, capsys):
    """Run the check on the small SPT, with more or other files, and return its exit status and what it says."""
    def run(more=None, listed=LIST):
        for path, text in {**PROGRAMS, ".github/ci/places.toml": listed, **(more or {})}.items():
            (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / path).write_text(text, encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
        subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
        monkeypatch.setattr(check_places, "ROOT", tmp_path)
        monkeypatch.setattr(check_places.found, "__defaults__", (tmp_path,))
        return check_places.main(), "".join(capsys.readouterr())
    return run


def test_what_is_in_the_list_passes(spt):
    assert spt() == (0, "9 tables, files, commands and addresses have 3 places.\n")


@pytest.mark.parametrize("path, text, said", [
    # A second store.
    ("commands/runs.py", 'db.execute("CREATE TABLE run (id TEXT)")', "new table: commands/runs.py: run"),
    ("commands/runs.sql", "-- CREATE TABLE no (a);\nCREATE VIEW run AS SELECT 1;", "new table: commands/runs.sql: run"),
    ("images/x/keep.py", 'db.execute("CREATE TABLE bug (key TEXT)")', "new table: images/x/keep.py: bug"),
    ("commands/runs.py", 'open("all-runs.sqlite")', "new file: commands/runs.py: all-runs.sqlite"),
    # A second status or state file, also with a name that another program has.
    ("commands/runs.py", 'open(folder / "last-status.json")', "new file: commands/runs.py: last-status.json"),
    ("commands/runs.py", 'NAME = "state.json"', "new file: commands/runs.py: state.json"),
    ("commands/runs.py", 'open(f"{home}/runs-{number}.jsonl")', "new file: commands/runs.py: runs-*.jsonl"),
    ("commands/runs.py", 'open("seen-" + name + ".json")', "new file: commands/runs.py: seen-*.json"),
    ("commands/runs.py", 'path.with_suffix(".json")', "new file: commands/runs.py: *.json"),
    ("images/x/run.sh", 'echo "$job" > "$out/all-runs.json"', "new file: images/x/run.sh: all-runs.json"),
    ("examples/results-site/a.mjs", "fs.writeFileSync(`${home}/runs.json`, all)", "new file: examples/results-site/a.mjs: runs.json"),
    ("images/x/Keep.java", 'String.format("last-runs-%05d.jsonl", n)', "new file: images/x/Keep.java: last-runs-*.jsonl"),
    ("images/x/Dockerfile", "RUN echo ok > /opt/spt/image-status.json", "new file: images/x/Dockerfile: image-status.json"),
    # A second way to ask.
    ("commands/runs.py", 'parser.add_argument("-s", "--status")', "new command: commands/runs.py: --status"),
    ("images/x/run.sh", "case $1 in\n    status|state) all ;;\nesac", "new command: images/x/run.sh: status"),
    ("examples/results-site/a.mjs", 'if (option === "--status") all();', "new command: examples/results-site/a.mjs: --status"),
    ("commands/server.py", PROGRAMS["commands/server.py"] + 'ROUTES = {"/v1/runs": route("runs")}', "new address: /v1/runs  in commands/server.py"),
    ("commands/other.py", 'from commands import mcp_http\nROUTES = {f"/v1/{name}": one(name) for name in ALL}', "new address: commands/other.py: /v1/*"),
    ("scripts/runs.py", 'if __name__ == "__main__":\n    main()', "new command: scripts/runs.py"),
    ("commands/runs.py", 'parser.add_argument("--status-only")', "new command: commands/runs.py: --status-only"),
    ("commands/runs.py", "sub.add_parser(somebody_knows)", "new command: commands/runs.py: *"),
    ("commands/runs.py", 'ALL = [("status", "How it is")]\nfor name, what in ALL:\n    sub.add_parser(name)', "new command: commands/runs.py: status"),
    ("commands/runs.py", 'def command(name, what):\n    sub.add_parser(name)\nfor one in ("status",):\n    command(one, "How")', "new command: commands/runs.py: status"),
    ("commands/runs.py", 'def command(name):\n    sub.add_parser(name)\ncommand(name="status")', "new command: commands/runs.py: *"),
    ("commands/runs.py", 'def command(self, name, what):\n    sub.add_parser(name)\nme.command("status", "How")', "new command: commands/runs.py: status"),
    ("commands/runs.py", 'NAME = "STATE.json"', "new file: commands/runs.py: STATE.json"),
    ("scripts/spt", PROGRAMS["scripts/spt"].replace('"servers": (', '"runs": ("runs.py", "List"), "servers": ('), "new command: scripts/spt: runs"),
    ("commands/server.py", PROGRAMS["commands/server.py"] + 'RUNS = "/v1/runs"', "new address: /v1/runs  in commands/server.py"),
    ("commands/server.py", PROGRAMS["commands/server.py"] + 'ALL = {"list_runs": Tool("All")}', "new address: list_runs  in commands/server.py"),
    ("examples/results-site/b.mjs", 'createServer(); if (path === "/api/runs") all();', "new address: /api/runs  in examples/results-site/b.mjs"),
])
def test_a_planted_second_place_fails(spt, path, text, said):
    status, answer = spt({path: text})
    assert status == 1
    assert [line for line in answer.splitlines() if line.startswith("new ") and line != "new command: images/x/run.sh"] == [said]
    assert "docs/ci.md#one-place-for-each-fact" in answer


@pytest.mark.parametrize("path, text", [
    ("commands/more.py", '"""It reads runs.json."""\ndef one():\n    """And last.sqlite."""'),
    ("commands/more.py", 'print("See https://example.org/runs.json"); get("https://example.org/runs.json")'),
    ("commands/more.py", 'ENDINGS = (".json", ".toml"); print("/v1/runs")'),
    ("commands/more.py", 'print("Write it elsewhere, such as out/runs.json"); print("CREATE TABLE in the last file")'),
    ("commands/more.py", 'parser.add_argument("--progress-seconds")'),
    ("commands/more.py", 'print("STORE.db")'),
    ("commands/more.py", 'CODE = "net.createServer().listen()"; MOUNT = "/last"'),
    ("images/x/More.java", "int last; // as in runs.json"),
    ("images/x/Dockerfile", "COPY runs.json /opt/"),
    ("examples/results-site/a.mjs", 'get("https://example.org/runs.json")'),
    ("commands/more.sh", "# It writes runs.json\nx=1"),
    ("tests/test_more.py", 'open("runs.json")'),
    ("docs/more.py", 'open("runs.json")'),
])
def test_what_keeps_nothing_is_no_place(spt, path, text):
    status, answer = spt({path: text})
    assert [line for line in answer.splitlines() if "runs" in line or "last" in line] == []
    assert status == (1 if path.endswith(".sh") else 0)  # Each shell program is a command.


@pytest.mark.parametrize("old, new, said", [
    ('"commands/bugs.py: bug"', '"commands/bugs.py: bug, run"', "bugs: no program has the table commands/bugs.py: run any more."),
    ('of = "health"\n', "", "health-for-people: `of` must name the place that it is a door of."),
    ('of = "health"', 'of = "elsewhere"', "health-for-people: elsewhere is no place with the truth."),
    ('is = "door"', 'is = "copy"', "health-for-people: `again` must say how the copy is made again."),
    ('read_by = "Sites"\n', "", "health: `read_by` must say who reads it."),
    ('fact = "How a server is"', 'fact = "what is known about a bug"', "health: bugs is the truth for the same fact."),
    ('is = "door"', 'is = "extra"', "health-for-people: `is` must be one of truth, copy, door, work, theirs."),
    ('of = "health"', 'of = "health"\nreason = "x"', "health-for-people: nothing knows the field reason."),
    ('servers, init"]', 'servers, init"]\naddresses = ["server_status"]', "health and health-for-people: server_status can have only one place."),
    ("[health]", '[empty]\nfact = "x"\nis = "work"\n[health]', "empty: it has no table, file, command or address."),
])
def test_a_list_that_says_too_little_fails(spt, old, new, said):
    assert LIST.count(old) == 1
    status, answer = spt(listed=LIST.replace(old, new))
    assert status == 1
    assert said in answer


def test_a_planned_place_waits_for_its_name(spt):
    planned = LIST + '[run]\nfact = "Which runs there were"\nis = "truth"\nread_by = "People"\nplanned = true\n'
    assert spt(listed=planned)[0] == 0
    # It keeps the fact free: nobody else can be its truth.
    second = planned + planned[planned.index("[run]"):].replace("[run]", "[history]")
    assert "history: run is the truth for the same fact." in spt(listed=second)[1]
    named = planned.replace("planned = true", 'files = ["run.json"]').replace('"run.json"', '"commands/run.py: run.json"')
    assert spt({"commands/run.py": 'NAME = "run.json"'}, named)[0] == 0


def test_a_check_that_sees_nothing_is_no_pass(spt):
    assert spt({"commands/server.py": ""})[0] == 2
    assert spt(listed="[bugs\n")[0] == 2
