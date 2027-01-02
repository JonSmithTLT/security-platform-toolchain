"""Ask the source server and the search server every tool that they offer, with every argument that each tool takes.

qualify_mcp_servers.py runs this against the servers in their containers. It fails when a server offers a tool, an
argument or a choice for an argument that no question here uses, so a new one cannot be released untried. The answers
are compared with what the samples below really hold: a good status alone proves nothing.
"""

import asyncio

import httpx

from containers import export_sample, source_sample
from tests import answers

GAUGE = """#define SENSOR_SCALE 8000
struct Station {
    int calibrationOffset;
};
struct stats {
    int lost;
};
struct stats g_stats;
int last_value = 1;

int readSensorValue(int channel)
{
    if (channel > 3)
        g_stats.lost++;
    last_value = channel;
    return channel * SENSOR_SCALE;
}

void station_report(void)
{
    if (readSensorValue(3) < last_value)
        g_stats.lost = 0;
    printf("sensor lost");
}
"""
RESET = """extern int last_value;
void reset(void)
{
    last_value = 0;
}
int resets;
void count_reset(int wanted, int locked)
{
    if (wanted) {
        if (locked) return;
        reset();
    }
    resets++;
}
"""
# An ordinary line of C++ that once kept its whole project out of the index, and then each search failed.
GRID = "struct cell_grid { int find(int a, int b) { int v = cells[{a, b}]; return v; } };\n"
# Two programs that share a file. The viewer is nearer to it, and the station has more files.
PROGRAMS = {
    "programs/shared.c": "int send_level(int level)\n{\n    return level;\n}\n",
    "programs/viewer.c": "int send_level(int level);\nint main(void)\n{\n    return send_level(1);\n}\n",
    "programs/station.c": "int run_station(void);\nint main(void)\n{\n    return run_station();\n}\n",
    "programs/run.c": "int send_level(int level);\nint run_station(void)\n{\n    return send_level(2);\n}\n"}
TYPE = {"name": "int", "path": "/int", "size": 4}
GLOBAL = {"format": export_sample.STATION[0]["format"], "kind": "global", "id": "global:00103000", "name": "g_stats", "status": "complete",
          "address": "00103000", "namespace": "Global", "label": "g_stats", "length": 4, "value": None, "data_type": TYPE, "comments": {}, "references": []}
# The repository meter defines this one twice.
CALLERS = [{"call_site": site, "function": "00101100", "name": "station_report"} for site in ("00101104", "00101110")]
CALLEES = [{"call_site": "00101008", "is_external": False, "is_thunk": False, "name": "read_register", "target": "00101500"}]
RECORDS = [dict(export_sample.STATION[0], callers=CALLERS, callees=CALLEES), *export_sample.STATION[1:], export_sample.function("meter_report", "00101300", "int meter_report(int channel)\n{\n  return channel;\n}"), GLOBAL]
NOTES = "# Notes\n\n`station_report()` prints the last value.\n"
# The second row of the table has its code from the row above.
STATES = ("<html><body>\n<h1>States</h1>\n<table>\n<tr><th>Code</th><th>State</th><th>Meaning</th></tr>\n"
          "<tr><td rowspan=\"2\">0x5a</td><td>warm</td><td>drifting</td></tr>\n<tr>\n<td><p>cold</p></td>\n<td><p>frostbitten</p></td>\n</tr>\n"
          "</table>\n</body></html>\n")


# What the branch topic/louder made of the end of gauge.c, and what nobody committed.
LOUDER = GAUGE.replace("channel * SENSOR_SCALE", "channel * SENSOR_SCALE + 1") + "\nint louder_report(void)\n{\n    return readSensorValue(4);\n}\n"
# A project with a folder for each branch. In one of them lies a file with a password that nobody committed.
VALVE, YARD, PASSWORD = "int valve_open(void)\n{\n    return 1;\n}\n", ["yard/main/valve", "yard/side/valve"], "correct-horse-battery"
DRAFT = "int readSensorValue(int channel);\nint draft_report(void)\n{\n    return readSensorValue(5);\n}\n"


def samples(projects, exports, documents):
    """Write two repositories, a document and an export that belong together. The repository gauge has a branch, and a file that nobody committed.
    Two more are checkouts of one project, in a folder for each branch.

    Return the commits of the repository meter: the two of its history, and a very large one that is not checked out.
    """
    commits = source_sample.history(projects)
    (projects / "original").rename(projects / "meter")
    gauge = projects / "gauge"
    (gauge / "src").mkdir(parents=True)
    (gauge / "src/gauge.c").write_text(GAUGE)
    (gauge / "tools").mkdir()
    (gauge / "tools/reset.c").write_text(RESET)
    (gauge / "src/grid.hpp").write_text(GRID)
    (gauge / "programs").mkdir()
    for name, code in PROGRAMS.items():
        (gauge / name).write_text(code)
    (gauge / "tool.py").write_text("print('sensor lost')  # lostness\nlostness = 1\n")
    (gauge / "logo.bin").write_bytes(b"lost\0lost")
    source_sample.git(gauge, "init", "-q")
    source_sample.git(gauge, "add", "--all")
    source_sample.git(gauge, "commit", "-qm", "gauge")
    source_sample.git(gauge, "branch", "-M", "main")
    source_sample.git(gauge, "switch", "-qc", "topic/louder")
    (gauge / "src/gauge.c").write_text(LOUDER)
    source_sample.git(gauge, "commit", "-qam", "louder")
    source_sample.git(gauge, "switch", "-q", "main")
    (gauge / "src/draft.c").write_text(DRAFT)
    for name in YARD:
        (projects / name).mkdir(parents=True)
        (projects / name / "valve.c").write_text(VALVE)
        source_sample.git(projects / name, "init", "-q")
        source_sample.git(projects / name, "add", "--all")
        source_sample.git(projects / name, "commit", "-qm", "valve")
    (projects / YARD[1] / ".env").write_text(f"KEY={PASSWORD}\n")
    (documents / "notes.md").write_text(NOTES, encoding="utf-8")
    (documents / "states.html").write_text(STATES, encoding="utf-8")
    return [*commits, source_sample.large(projects / "meter")]


def lines(reply):
    """What search_source printed, as (path, line, text), and its last line without the brackets."""
    text, = (part.text for part in reply.content)
    *rows, note = text.split("\n")
    assert reply.structuredContent is None and note[0] + note[-1] == "[]", text
    return [(path, int(line), found) for path, line, found in (row.split(":", 2) for row in rows)], note[1:-1]


def _choices(schema):
    """Every argument of a tool, as (argument, value): the value for a choice, the type where there are several, else None."""
    for name, rule in schema["properties"].items():
        yield name, None
        yield from ((name, value) for value in rule.get("enum", ()))
        yield from ((name, kind["type"]) for kind in rule.get("anyOf", ()))
        if rule.get("type") == "boolean":
            yield name, True


def _used(arguments):
    for name, value in arguments.items():
        yield name, None
        yield name, "array" if isinstance(value, list) else "string" if isinstance(value, str) else value
        if isinstance(value, (str, bool)):
            yield name, value


class Asked:
    """One server, and what it was asked."""

    def __init__(self, client):
        self.client, self.used, self.count, self.refused = client, {}, 0, set()
        self.answer = None   # The whole last answer, if it has the form of all answers.

    async def __call__(self, tool, /, **arguments):
        for _ in range(60):
            reply = await self.client.call_tool(tool, arguments)
            body = reply.structuredContent or {"status": "error" if reply.isError else "ok", "result": reply}
            if reply.isError and "SEARCH_BUSY" in reply.content[0].text:
                body["error"] = {"code": "SEARCH_BUSY"}
            if (body.get("error") or {}).get("code") not in ("TRACE_NOT_READY", "SEARCH_BUSY"):
                break
            await asyncio.sleep(0.5)
        self.answer = answers.check(body) if "data_schema" in body else None
        # The samples are not whole exports, and the repositories have files that nobody reads. Nothing else may be missing.
        assert body["status"] != "error" and (self.answer or body["status"] == "ok"), (tool, arguments, body)
        missing = {gap["code"] for gap in self.answer["gaps"]} if self.answer else set()
        known = {"COLLECTION_NOT_WHOLE", "COLLECTION_IN_DOUBT"} | ({"NOT_FOLLOWED", "PATHS_NOT_COMPLETE"} if tool == "trace_source" and "path" in arguments else set())
        if arguments.get("query") == "gitnexus":   # Only a file that is not read has this word.
            known.add("FILES_NOT_READ")
        if YARD[1] in arguments.values() or tool == "search" and "collection" not in arguments:
            known.add("SECRETS_LEFT_OUT")
        assert missing <= known and PASSWORD not in str(body), (tool, arguments, body)
        self.count += 1
        self.used.setdefault(tool, set()).update(_used(arguments))
        return self.answer["data"] if self.answer else body["result"]

    async def refuses(self, tool, code, /, **arguments):
        """A wrong question must get an error that says what is wrong, and not an empty answer."""
        reply = await self.client.call_tool(tool, arguments)
        code_, _, message = reply.content[0].text.partition(": ")
        body = reply.structuredContent or {"status": "error", "error": {"code": code_, "message": message}}
        assert reply.isError and body["status"] == "error" and body["error"]["code"] == code, (tool, arguments, body)
        assert len(body["error"]["message"]) > 20, body
        self.refused.add(tool)
        return body["error"]

    async def complete(self):
        """Fail for anything that the server offers and that was not asked."""
        tools = (await self.client.list_tools()).tools
        answers.check_forms(tools)
        offered = {tool.name: set(_choices(tool.inputSchema)) for tool in tools}
        missing = [name for name in offered if name not in self.used]
        missing += [(name, *choice) for name in self.used for choice in sorted(offered[name] - self.used[name], key=str)]
        assert not missing, f"no question here uses {missing}"
        self.refused.add("server_status")   # It takes no arguments, and its health comes in any case.
        assert self.refused == set(offered), f"no wrong question for {set(offered) - self.refused}"
        return f"every one of the {len(offered)} tools with every argument, {self.count} questions: {', '.join(offered)}"


async def check_health(ask, name, url, token, details):
    """The health of a server, as its tool and as its address give it, against the calls that were made."""
    before = (await ask.client.call_tool("server_status", {})).structuredContent["data"]["calls"]
    ask.used["server_status"] = set()
    # One call that is refused must show in the numbers, the codes and the last error.
    wrong = "get_evidence" if name == "spt-search" else "search_source"
    code = "INVALID_ARGUMENTS"
    await ask.refuses(wrong, code, nothing="s3cret-argument", **({} if name == "spt-search" else {"repository": "gauge"}))
    async with httpx.AsyncClient(trust_env=False) as web:
        reply = await web.get(url, headers={"Authorization": f"Bearer {token}"})
        assert (await web.get(url)).status_code == 401
        # A call that is no valid MCP. The library would put all of it into the log.
        await web.post(url.replace("/v1/health", "/mcp"), headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}, json={
                "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": wrong, "arguments": "s3cret-argument"}})
    health = answers.check(reply.json())["data"]
    assert (health["server"], health["state"], health["problem"]) == (name, "ready", None), health
    assert health["calls"]["failed"] == before["failed"] + 1 and health["calls"]["ok"] == before["ok"], (before, health)
    assert (health["calls"]["last_error"]["tool"], health["calls"]["last_error"]["code"]) == (wrong, code), health
    assert 1 << 20 < health["resources"]["memory_bytes"] < health["resources"]["memory_limit_bytes"], health
    assert health["image"] and {key: health["details"][key] for key in details} == details, health


async def large_trace(ask, commit):
    """More C code than one core reads for a trace: every file changes the field on another condition."""
    found, asked = [], {"repository": "meter", "commit": commit, "name": "struct tally.seen", "limit": 20}
    while asked:
        told = await ask("trace_source", **asked)
        found += [(row["at"], row["function"], row["code"], [when["text"] for when in row["when"]]) for row in told["sites"]]
        asked = ask.answer["next"]
    assert found == [(f"code/part{number:02}.c:29007", f"part{number}", "tally.seen++;", [f"on > {number}"])
                     for number in range(source_sample.LARGE_CODE)], found


async def large(find, commit):
    """A project with more files and more text than one reader can hold at once. Every line has to be there, in order."""
    code = [(f"code/part{number:02}.c", 29_007) for number in range(source_sample.LARGE_CODE)]
    code += [("code/tally.h", 1), ("code/tally.h", 2)]
    notes = [(f"notes/{number // 1000:02}/{number:05}.txt", 2) for number in range(0, source_sample.LARGE_FILES, 100)]
    where = {"repository": "meter", "commit": commit, "word": True, "limit": 200}
    for mode in ("literal", "regex"):
        found, offset = [], 0
        while True:
            rows, note = await find(**where, query="tally" if mode == "literal" else "tal+y", mode=mode, offset=offset)
            assert rows and "NOT COMPLETE" not in note, note
            found += [row[:2] for row in rows if not row[2].startswith("#include")]
            offset += len(rows)
            if "offset" not in note:
                break
        assert found == code + notes, (mode, len(found), found[:5])
        # Going on from a file gives that file and all after it.
        rows, note = await find(**where, query="tally", mode=mode, start=notes[-7][0])
        assert [row[:2] for row in rows] == notes[-7:] and f"Only from {notes[-7][0]} on. 7 lines." in note, note
        rows, note = await find(**where, query="tally", mode=mode, path="notes/20")
        assert [row[:2] for row in rows] == notes[-10:] and note == f"meter at {commit}. 10 lines.", note


async def source(client, http, commits, url, token):
    """`http` sends a JSON body to a path of the server and returns the answer."""
    ask = Asked(client)
    await check_health(ask, "spt-source", url, token, {"repositories": 4})
    listed = await ask("list_repositories")
    assert [row["repository"] for row in listed["repositories"]] == ["gauge", "meter", *YARD], listed
    assert listed["repositories"][1]["commit"] == commits[1], listed

    async def find(**arguments):
        return lines(await ask("search_source", **arguments))

    async def places(**arguments):
        return [row[:2] for row in (await find(**arguments))[0]]

    gauge, both = {"repository": "gauge"}, [("src/decoy.c", 2), ("src/meter.c", 10)]
    assert await places(repository="meter", query="meter_report", mode="literal") == both
    # The older commit calls the other function.
    for commit, line in zip(commits, ("    return scale_reading(x);", "    return offset_reading(x);")):
        found, note = await find(repository="meter", query="return .*_reading", mode="regex", commit=commit)
        assert [row[2] for row in found] == [line] and note == f"meter at {commit}. 1 line.", (found, note)
        found = await ask("trace_source", repository="meter", function="meter_report@src/meter.c", commit=commit)
        assert [row["text"] for row in found["returns"]] == [line.split(maxsplit=1)[1].rstrip(";")], found
    assert await places(repository="meter", query="meter_[a-z]+\\(int", mode="regex") == both
    assert await places(repository="meter", query="METER_REPORT", ignore_case=True, path="src/meter.c") == both[1:]
    assert await places(**gauge, query="lost", word=True, limit=20) == [("src/gauge.c", 6), ("src/gauge.c", 14), ("src/gauge.c", 22),
                                                             ("src/gauge.c", 23), ("tool.py", 1)]
    assert await places(**gauge, query=["last_value", "SENSOR_SCALE 8000"], limit=10) == [
        ("src/gauge.c", 1), ("src/gauge.c", 9), ("src/gauge.c", 15), ("src/gauge.c", 21),
        ("tools/reset.c", 1), ("tools/reset.c", 4)]
    _, note = await find(**gauge, query="lost", limit=2)
    assert "Lines 1 to 2 of 6." in note and "offset 2." in note, note
    assert await places(**gauge, query="lost", limit=2, offset=2) == [("src/gauge.c", 22), ("src/gauge.c", 23)]
    found, note = await find(**gauge, query="lost|SENSOR")
    assert found == [] and "No line matches." in note and "Use mode regex" in note, note
    assert note.endswith("Files not searched: 1 binary."), note
    await large(find, commits[2])
    await large_trace(ask, commits[2])

    async def trace(**arguments):
        # What is committed, without the draft that calls one of these functions too.
        return await ask("trace_source", **gauge, **{"commit": "HEAD", **arguments})

    def told(site):
        return site["at"], site["function"], site["kind"], site["code"], [(row["text"], row["line"]) for row in site.get("when", ())]

    more = ("src/gauge.c:14", "readSensorValue", "rmw", "g_stats.lost++;", [("channel > 3", 13)])
    none = ("src/gauge.c:22", "station_report", "write", "g_stats.lost = 0;", [("readSensorValue(3) < last_value", 21)])
    leads = [{"function": "station_report", "file": "src/gauge.c", "calls_at": "src/gauge.c:21"},
             {"function": "readSensorValue", "file": "src/gauge.c"}]
    for name in ("g_stats.lost", "struct stats.lost"):
        for kinds in ("changes", "all"):
            found = await trace(name=name, kinds=kinds)
            assert [told(site) for site in found["sites"]] == [more, none], found
            assert found["counts"] == {"changes": 2, "reads": 0, "not_sure": 0}, found
            assert found["paths"][0]["chains"] == [leads], found
    write, read, reset = "src/gauge.c:15", "src/gauge.c:21", "tools/reset.c:4"
    for options, wanted in (({}, [write, reset]), ({"kinds": "changes"}, [write, reset]), ({"kinds": "reads"}, [read]),
                            ({"kinds": "all"}, [write, read, reset]), ({"path": "src"}, [write]), ({"path": "tools"}, [reset])):
        found = await trace(name="last_value", **options)
        assert [site["at"] for site in found["sites"]] == wanted, (options, found)
    assert told((await trace(name="last_value", path="src"))["sites"][0]) == (
        write, "readSensorValue", "write", "last_value = channel;", [])
    for name in ("readSensorValue", "readSensorValue@src/gauge.c"):
        found = await trace(function=name)
        assert (found["function"]["line"], found["function"]["end"]) == (11, 17), found
        assert found["callers"] == [{"at": "src/gauge.c:21", "arguments": ["3"], "function": "station_report"}], found
        assert [row["text"] for row in found["returns"]] == ["channel * SENSOR_SCALE"], found
    station, viewer = ["main", "run_station", "send_level"], ["main", "send_level"]
    for options, wanted in (({}, [station, viewer]), ({"program": "programs/station.c"}, [station]), ({"program": "programs/viewer.c"}, [viewer])):
        path, = (await trace(function="send_level", **options))["paths"]
        assert [[step["function"] for step in chain] for chain in path["chains"]] == wanted, (options, path)
        assert path["programs"] == ["programs/station.c", "programs/viewer.c"], path
    found = await trace(at="src/gauge.c:14")
    assert [told(point) for point in found["points"]] == [more], found
    channel, = found["points"][0]["when"][0]["reads"]
    assert (channel["name"], channel["passed_by"]) == ("channel", [{"at": "src/gauge.c:21", "text": "3"}]), found
    # An exit inside another statement is no condition of the line, but it has to be told.
    leaves = [{"text": "wanted", "line": 9, "exits": [{"line": 10, "when": ["locked"]}]}]
    for found in ((await trace(name="resets"))["sites"], (await trace(at="tools/reset.c:13"))["points"]):
        assert [(told(site), site.get("may_exit")) for site in found] == [
            (("tools/reset.c:13", "count_reset", "rmw", "resets++;", []), leaves)], found
    # The second commit changed one line of meter.c, and its message is the name of the new function.
    meter, line = {"repository": "meter", "commit": commits[1]}, {"removed": ["    return scale_reading(x);"], "added": ["    return offset_reading(x);"]}
    for asked in ({"at": "src/meter.c:11"}, {"change": commits[1][:10], "path": "src/meter.c"}):
        change, = (await ask("source_history", **meter, **asked))["changes"]
        assert (change["commit"], change["parents"]) == (commits[1], [commits[0]]), change
        assert [{key: hunk[key] for key in line} for hunk in change["hunks"] if hunk["new_line"] == 11] == [line], change
    history = await ask("source_history", **meter, text="scale_reading(x)", path="src/meter.c", limit=1)
    following = ask.answer["next"]
    first = await ask("source_history", **following)
    assert [change["commit"] for change in history["changes"] + first["changes"]] == [commits[1], commits[0]], (history, first)
    past = following
    # A branch by its name, and the files as they are now. Each answer says which one it read, and no other one shows in it.
    assert {row["branch"] for row in listed["repositories"][0]["branches"]} == {"main", "topic/louder"}, listed
    main = listed["repositories"][0]["commit"]
    for commit, name, place, text in (("topic/louder", "louder_report", ("src/gauge.c", 26), "(topic/louder)"),
                                      ("uncommitted", "draft_report", ("src/draft.c", 2), f"main, with 1 uncommitted file on {main[:12]}")):
        found, note = await find(**gauge, query="[a-z]+_report\\(void", mode="regex", commit=commit)
        assert [row[:2] for row in found] == sorted([place, ("src/gauge.c", 19)]) and text in note, (found, note)
        found = await trace(function="readSensorValue@src/gauge.c", commit=commit)
        assert sorted(row["function"] for row in found["callers"]) == sorted([name, "station_report"]), found
    # An agent that was told nothing gets the files in front of it.
    found, note = await find(**gauge, query="draft_report")
    assert [row[:2] for row in found] == [("src/draft.c", 2)] and "main, with 1 uncommitted file" in note, note
    found = await ask("trace_source", **gauge, function="readSensorValue@src/gauge.c")
    assert (sorted(row["function"] for row in found["callers"]), found["source"]["uncommitted"]) == (["draft_report", "station_report"], 1), found
    found = await ask("source_history", **gauge, at="src/gauge.c:28", commit="topic/louder")
    assert [change["title"] for change in found["changes"]] == ["louder"] and found["source"]["ref"] == "refs/heads/topic/louder", found
    told_ = lambda part: (part["change"], part["name"], part["at"], [caller["function"] for caller in part["callers"]])  # noqa: E731
    changed, added = ("changed", "readSensorValue", "src/gauge.c:11", ["louder_report", "station_report"]), ("added", "louder_report", "src/gauge.c:26", [])
    for options in ({"commit": "topic/louder"}, {"commit": "topic/louder", "base": "main", "path": "src/gauge.c", "limit": 1}):
        found = await ask("list_changes", **gauge, **options)
        assert found["base"]["commit"] == main and [row["path"] for row in found["files"]] == ["src/gauge.c"], found
        assert sorted((*told_(part)[:3], sorted(told_(part)[3])) for part in found["parts"]) == [added, changed], found
        assert ("+    return channel * SENSOR_SCALE + 1;" in found.get("diff", "")) == ("path" in options), found
    found = await ask("list_changes", **gauge)
    assert (found["source"]["uncommitted"], found["source"]["on"], [told_(part) for part in found["parts"]]) == (
        1, main, [("added", "draft_report", "src/draft.c:2", [])]), found
    found = await ask("list_changes", **gauge, commit="uncommitted", base="topic/louder", limit=1, skip=1)
    assert found["files"] == [] and found["files_total"] == 1, found
    # A checkout in folders of its project has their names in its own. What looks like a password stays where it is, and the answer says so.
    found, note = await find(repository=YARD[1], query="valve_open|KEY", mode="regex")
    assert [row[:2] for row in found] == [("valve.c", 1)] and note.startswith(YARD[1]) and "1 left out that may hold a password or key" in note, note
    found = await ask("list_changes", repository=YARD[1])
    assert found["files"] == [] and [(gap["code"], gap["at"]) for gap in ask.answer["gaps"]] == [("SECRETS_LEFT_OUT", [".env"])], ask.answer
    page = await trace(name="g_stats.lost", limit=1)
    following = ask.answer["next"]
    assert following["commit"] == page["source"]["commit"], following
    after = await ask("trace_source", **following)
    assert [told(site) for site in page["sites"] + after["sites"]] == [more, none], after

    await ask.refuses("list_repositories", "INVALID_ARGUMENTS", folder="gauge")
    await ask.refuses("search_source", "REPOSITORY_UNAVAILABLE", repository="other", query="lost")
    await ask.refuses("search_source", "INVALID_ARGUMENTS", **gauge, query="lost", limit=0)
    await ask.refuses("search_source", "COMMIT_UNAVAILABLE", **gauge, query="lost", commit="0" * 40)
    await ask.refuses("trace_source", "INVALID_ARGUMENTS", **gauge)
    await ask.refuses("trace_source", "INVALID_ARGUMENTS", **gauge, name="g_stats.lost", at="src/gauge.c:14")
    await ask.refuses("trace_source", "PROGRAM_NOT_FOUND", **gauge, function="send_level", program="programs/run.c")
    await ask.refuses("source_history", "LINE_NOT_FOUND", **gauge, at="src/gauge.c:9000")
    await ask.refuses("list_changes", "COMMIT_UNAVAILABLE", **gauge, base="topic/quieter")
    await ask.refuses("source_history", "CHANGE_NOT_FOUND", **gauge, change="0" * 40)
    done = await ask.complete()

    # The same questions without MCP, as a site sends them.
    assert await http("/v1/list_repositories", {}) == listed
    assert await http("/v1/trace_source", following) == after
    assert await http("/v1/source_history", past) == first
    rows, where = [], {**gauge, "query": "lost", "limit": 4, "commit": after["source"]["commit"]}
    for offset in (0, 4):
        page = await http("/v1/search_source", {**where, "offset": offset})
        assert page["total"] == 6 and page["source"] == after["source"] and page["coverage"]["skipped"]["binary"] == 1, page
        rows += [(row["path"], row["line"], row["text"]) for row in page["records"]]
    assert rows == (await find(**gauge, query="lost"))[0], rows
    return done + ", and the four HTTP paths"


async def search(client, http, url, token):
    """`http` sends a JSON body to a path of the server and returns the answer."""
    ask = Asked(client)
    await check_health(ask, "spt-search", url, token, {"collections": 6, "failed": 0, "queued": 0, "indexing": None})
    status = await ask("collection_status")
    names = {row["type"]: row["collection"] for row in status["collections"] if row["collection"] not in YARD}
    assert len(status["collections"]) == 6 and not status["jobs"], status
    lacks = {gap["code"]: set(gap["at"]) for gap in ask.answer["gaps"]}
    assert lacks == {"COLLECTION_NOT_WHOLE": {names["program"]}, "COLLECTION_IN_DOUBT": {"gauge", "meter"}}, ask.answer

    async def hits(query, **arguments):
        return (await ask("search", query=query, **arguments))["hits"]

    async def first(query, **arguments):
        found = await hits(query, **arguments)
        assert found, (query, arguments)
        return found[0]["kind"], found[0]["name"]

    # What several checkouts of one project have in the same place is one hit.
    found, gaps = await hits("valve_open"), ask.answer["gaps"]
    assert [sorted((hit["collection"], *hit["also_in"])) for hit in found] == [YARD], found
    assert [f"{YARD[1]}/.env"] in [gap["at"] for gap in gaps if gap["code"] == "SECRETS_LEFT_OUT"], gaps
    assert [hit["collection"] for hit in await hits("valve_open", collection=YARD[1])] == YARD[1:]
    function, report = ("function", "readSensorValue"), ("function", "station_report")
    # Every way to name a function: its name, words of it, the start of it, its address in both spellings, an address inside.
    for query in ("readSensorValue", "sensor value", "readSens*", "0x00101000", "0x101000", "00101000", "0x101010"):
        assert await first(query, collection=names["program"], kind="function") == function, query
    # Each field finds the words that stand there, and another field does not.
    for field, query, name, other in (
            ("name", "readSensorValue", "readSensorValue", "comment"), ("signature", "int channel", "readSensorValue", "comment"),
            ("comment", "probe fails", "station_report", "code"), ("string", '"sensor lost"', "station_report", "name"),
            ("number", "0x1f40", "readSensorValue", "name"), ("number", "8000", "readSensorValue", "string"),
            ("code", "adc", "readSensorValue", "number")):
        assert name in {hit["name"] for hit in await hits(query, field=field, kind="function")}, (field, query)
        assert not [hit for hit in await hits(query, field=other, kind="function")], (other, query)
    assert {hit["name"] for hit in await hits("readSensorValue", field="name", kind="function")} == {"readSensorValue"}
    # Only the decompiled code says void.
    assert await hits('"void station_report"', kind="function") and not await hits('"void station_report"', kind="function", field="signature")
    # Each kind gives nothing else, although the same words are elsewhere too.
    groups = {"program": {"function", "data_type", "string", "global"}, "document": {"document"},
              "source": {"source_function", "source_type", "source_variable", "source_macro", "source_text"}}
    for kind, query, name in (
            ("program", "sensor", None), ("source", "sensor", None), ("function", "readSensorValue", "readSensorValue"),
            ("data_type", "Station", "Station"), ("string", '"sensor lost"', None), ("global", "g_stats", "g_stats"),
            ("source_function", "station_report", "station_report"), ("source_type", "Station", "Station"),
            ("source_variable", "last_value", "last_value"), ("source_macro", "SENSOR_SCALE", "SENSOR_SCALE"),
            ("source_text", '"sensor lost"', None), ("document", "station_report", "Notes")):
        found, wanted = await hits(query, kind=kind, limit=50), groups.get(kind, {kind})
        assert found and {hit["kind"] for hit in found} <= wanted and name in (None, found[0]["name"]), (kind, found)
        assert {hit["kind"] for hit in await hits(query, limit=50)} - wanted, f"{query} is only in {kind}"
    for collection in names.values():
        found = await hits("report", collection=collection)
        assert found and {hit["collection"] for hit in found} == {collection}, found
    page = await ask("search", query="sensor", limit=1)
    assert ask.answer["status"] == "partial" and ask.answer["next"].keys() == {"query", "limit", "cursor"}, ask.answer
    after = await ask("search", **ask.answer["next"])
    assert after["hits"][0]["evidence"] != page["hits"][0]["evidence"], after

    assert await first("cell_grid") == ("source_type", "cell_grid")
    row, = await hits("frostbitten")
    assert row["name"] == "States" and [(line["line"], line["text"].strip()) for line in row["excerpts"]] == [(6, "| 0x5a | cold | frostbitten")], row

    assert not await hits("nowhereatall") and ask.answer["status"] == "unknown", ask.answer
    for collection in ("documents/", "gauge"):   # gauge has a file that is not read, but it lacks the word.
        assert not await hits("nowhereatall", collection=collection) and ask.answer["status"] == "empty", ask.answer
    # Only a file that is not read has the word, and the answer names it.
    page = await ask("search", query="gitnexus", collection="meter")
    assert not page["hits"] and page["files_not_read"]["files"] == ["meter/.gitignore"], page
    assert [gap["code"] for gap in ask.answer["gaps"]] == ["FILES_NOT_READ"] and ask.answer["status"] == "unknown", ask.answer

    # A branch and the files as they are now, without the other ones. A reference to a record keeps its version.
    for commit, name, place in (("topic/louder", "louder_report", ("src/gauge.c", 26)), ("uncommitted", "draft_report", ("src/draft.c", 2))):
        # Without commit it is the files as they are now, whether somebody knows about that or not.
        assert bool(await hits(name, kind="source_function")) == (commit == "uncommitted"), name
        found = await ask("search", query="report", kind="source_function", collection="gauge", commit=commit, limit=50)
        assert {(hit["name"], hit["path"], hit["line"]) for hit in found["hits"]} == {(name, *place), ("station_report", "src/gauge.c", 19)}, found
        version, = {hit["commit"] for hit in found["hits"]}
        told, = found["versions"]
        assert told["commit"] == version and (told["ref"], told.get("uncommitted")) == (
            ("refs/heads/topic/louder", None) if commit != "uncommitted" else ("refs/heads/main", 1)), found
        reference, = [hit["evidence"] for hit in found["hits"] if hit["name"] == name]
        opened = await ask("get_evidence", evidence=reference)
        assert f"@{version}#" in reference and opened["record"]["text"][0] == f"int {name}(void)", opened

    async def links(query, kind):
        """The links of a record, first as search shows them and then in full."""
        hit, = [hit for hit in await hits(query, kind=kind) if hit["name"] == query or kind == "document"][:1]
        record = (await ask("get_evidence", evidence=hit["evidence"]))["record"]
        # An agent opens the evidence for the reasons. Programs get them with the hit.
        assert all(link.keys() == {"evidence", "kind", "name", "where", "certainty"} for link in hit["links"]), hit
        assert hit["excerpts"] and not [row for row in hit["excerpts"] if row["text"] == hit["name"]], hit
        assert hit["links_total"] == len(record["links"]) == record.get("links_total", 0), (hit, record)
        assert all(link["because"] for link in record["links"]), record
        return {(link["kind"], link["where"], link["certainty"]) for link in record["links"]}, record

    document, both = ("document", "notes.md:3", "likely"), "strong"
    found, report_record = await links("station_report", "function")
    assert found == {("source_function", "src/gauge.c:19", both), document}, report_record
    assert report_record["address"] == "00101100" and report_record["strings"] == ["sensor lost"], report_record
    assert report_record["comments"] == {"function": "Prints a warning when the probe fails."}, report_record
    found, record = await links("station_report", "source_function")
    assert found == {("function", "00101100", both), document}, record
    assert (record["first"], record["last"], record["text"][2]) == (19, 24, "    if (readSensorValue(3) < last_value)"), record
    found, record = await links("prints the last value", "document")
    assert found == {("function", "00101100", "likely"), ("source_function", "src/gauge.c:19", "likely")}, record
    # Only the name agrees.
    found, record = await links("readSensorValue", "function")
    assert found == {("source_function", "src/gauge.c:11", "likely")}, record
    # The short answer has a name for each function, and the field has every call.
    assert (record["callers"], record["callees"]) == (["station_report 00101100 (2 times)"], ["read_register 00101500"]), record
    evidence = (await hits("readSensorValue", kind="function"))[0]["evidence"]
    for field, rows in (("callers", CALLERS), ("callees", CALLEES)):
        assert (await ask("get_evidence", evidence=evidence, field=field))["record"] == {field: rows}, field
    left = (await ask("get_evidence", evidence=evidence))["omitted"]
    assert {"constants", "disassembly", "parameters"} <= left.keys() and not left.keys() & record.keys(), left
    # Two definitions fit.
    found, record = await links("meter_report", "function")
    assert found == {("source_function", "src/decoy.c:2", "possible"), ("source_function", "src/meter.c:10", "possible")}, record
    found, record = await links("Station", "data_type")
    assert found == {("source_type", "src/gauge.c:2", "strong")}, record
    evidence = (await hits("station_report", kind="function"))[0]["evidence"]
    for field, offset in (("disassembly", 0), ("decompiled.c", 3)):
        part = await ask("get_evidence", evidence=evidence, field=field, offset=offset)
        assert list(part["record"]) == [field], part
    assert part["record"]["decompiled.c"] == ['  printf("sensor lost");', '}'], part

    await ask.refuses("collection_status", "INVALID_ARGUMENTS", collection="gauge")
    await ask.refuses("search", "COLLECTION_UNKNOWN", query="sensor", collection="other")
    await ask.refuses("search", "INVALID_ARGUMENTS", query="sensor", kind="functions")
    await ask.refuses("search", "VERSION_UNKNOWN", query="sensor", collection="gauge", commit="topic/quieter")
    await ask.refuses("get_evidence", "EVIDENCE_UNKNOWN", evidence=evidence[:-16] + "0" * 16)
    wrong = await ask.refuses("get_evidence", "FIELD_UNKNOWN", evidence=evidence, field="code")
    assert "decompiled.c" in wrong["choices"], wrong
    done = await ask.complete()

    # The same questions without MCP, as a dashboard sends them.
    assert (await http("/v1/status", {}))["collections"]
    hit, = (await http("/v1/search", {"query": "readSensorValue", "limit": 1}))["hits"]
    assert (hit["name"], hit["revision"], hit["excerpts"][0]) == (
        "readSensorValue", None, {"field": "name", "text": "readSensorValue"}), hit
    assert {"collection", "because"} <= hit["links"][0].keys(), hit
    assert (await http("/v1/evidence", {"evidence": evidence}))["record"]["strings"][0]["value"] == "sensor lost"
    job = await http("/v1/import", {"export": "station"})
    assert (await http("/v1/job", {"job": job["job"]}))["state"] in ("queued", "running", "done")
    return done + ", and the five HTTP paths"
