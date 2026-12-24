"""Ask the source server and the search server every tool that they offer, with every argument that each tool takes.

qualify_mcp_servers.py runs this against the servers in their containers. It fails when a server offers a tool, an
argument or a choice for an argument that no question here uses, so a new one cannot be released untried. The answers
are compared with what the samples below really hold: a good status alone proves nothing.
"""

import asyncio
import json

from scripts import export_sample, source_sample

GAUGE = """#define SENSOR_SCALE 8000
struct Station {
    int calibrationOffset;
};
struct stats {
    int lost;
};
struct stats g_stats;
static int last_value = 1;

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
TYPE = {"name": "int", "path": "/int", "size": 4}
GLOBAL = {"format": export_sample.STATION[0]["format"], "kind": "global", "id": "global:00103000", "name": "g_stats", "status": "complete",
          "address": "00103000", "namespace": "Global", "label": "g_stats", "length": 4, "value": None, "data_type": TYPE, "comments": {}, "references": []}
# The repository meter defines this one twice.
RECORDS = [*export_sample.STATION, export_sample.function("meter_report", "00101300"), GLOBAL]
NOTES = "# Notes\n\n`station_report()` prints the last value.\n"


def samples(projects, exports, documents):
    """Write two repositories, a document and an export that belong together. Return the commit of the repository meter."""
    _, commit = source_sample.history(projects)
    (projects / "original").rename(projects / "meter")
    gauge = projects / "gauge"
    (gauge / "src").mkdir(parents=True)
    (gauge / "src/gauge.c").write_text(GAUGE)
    (gauge / "tool.py").write_text("print('sensor lost')\n")
    source_sample.git(gauge, "init", "-q")
    source_sample.git(gauge, "add", "--all")
    source_sample.git(gauge, "commit", "-qm", "gauge")
    (documents / "notes.md").write_text(NOTES, encoding="utf-8")
    return commit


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

    async def __call__(self, tool, /, **arguments):
        for _ in range(60):
            body = (await self.client.call_tool(tool, arguments)).structuredContent
            if (body.get("error") or {}).get("code") not in ("TRACE_NOT_READY", "SEARCH_BUSY"):
                break
            await asyncio.sleep(0.5)
        assert body["status"] == "ok", (tool, arguments, body)
        self.count += 1
        self.used.setdefault(tool, set()).update(_used(arguments))
        return body.get("result", body)

    async def refuses(self, tool, code, /, **arguments):
        """A wrong question must get an error that says what is wrong, and not an empty answer."""
        reply = await self.client.call_tool(tool, arguments)
        body = reply.structuredContent
        assert reply.isError and body["status"] == "error" and body["error"]["code"] == code, (tool, arguments, body)
        assert len(body["error"]["message"]) > 20, body
        self.refused.add(tool)

    async def complete(self):
        """Fail for anything that the server offers and that was not asked."""
        offered = {tool.name: set(_choices(tool.inputSchema)) for tool in (await self.client.list_tools()).tools}
        missing = [name for name in offered if name not in self.used]
        missing += [(name, *choice) for name in self.used for choice in sorted(offered[name] - self.used[name], key=str)]
        assert not missing, f"no question here uses {missing}"
        assert self.refused == set(offered), f"no wrong question for {set(offered) - self.refused}"
        return f"every one of the {len(offered)} tools with every argument, {self.count} questions: {', '.join(offered)}"


async def source(client, commit):
    ask = Asked(client)
    listed = await ask("list_repositories")
    assert [row["repository"] for row in listed["repositories"]] == ["gauge", "meter"], listed
    assert listed["repositories"][1]["commit"] == commit, listed

    async def lines(**arguments):
        return [(row["path"], row["line"]) for row in (await ask("search_source", **arguments))["records"]]

    gauge, both = {"repository": "gauge"}, [("src/decoy.c", 2), ("src/meter.c", 10)]
    assert await lines(repository="meter", query="meter_report", commit=commit, mode="literal") == both
    assert await lines(repository="meter", query="meter_[a-z]+\\(int", mode="regex") == both
    assert await lines(repository="meter", query="METER_REPORT", ignore_case=True, path="src/meter.c") == both[1:]
    assert await lines(**gauge, query="lost", word=True) == [("src/gauge.c", 6), ("src/gauge.c", 14), ("src/gauge.c", 22),
                                                             ("src/gauge.c", 23), ("tool.py", 1)]
    assert await lines(**gauge, query=["last_value", "SENSOR_SCALE 8000"]) == [
        ("src/gauge.c", 1), ("src/gauge.c", 9), ("src/gauge.c", 15), ("src/gauge.c", 21)]
    first = await ask("search_source", **gauge, query="lost", limit=2)
    again = dict(gauge, query="lost", limit=2, commit=first["source"]["commit"], cursor=first["page"]["next_cursor"])
    assert await lines(**again) == [("src/gauge.c", 22), ("src/gauge.c", 23)]

    async def trace(**arguments):
        return await ask("trace_source", **gauge, **arguments)

    def told(site):
        return site["at"], site["function"], site["kind"], site["code"], [(row["text"], row["line"]) for row in site.get("when", ())]

    more = ("src/gauge.c:14", "readSensorValue", "rmw", "g_stats.lost++;", [("channel > 3", 13)])
    none = ("src/gauge.c:22", "station_report", "write", "g_stats.lost = 0;", [("readSensorValue(3) < last_value", 21)])
    leads = [{"function": "station_report", "file": "src/gauge.c", "calls_at": "src/gauge.c:21"},
             {"function": "readSensorValue", "file": "src/gauge.c"}]
    for name in ("g_stats.lost", "struct stats.lost"):
        for kinds in ("changes", "all"):
            found = await trace(name=name, kinds=kinds)
            assert [told(site) for site in found["sites"]] == [more, none] and not found["gaps"], found
            assert found["counts"] == {"changes": 2, "reads": 0, "not_sure": 0}, found
            assert found["paths"][0]["chains"] == [leads], found
    found = await trace(name="last_value", kinds="reads")
    assert [site["at"] for site in found["sites"]] == ["src/gauge.c:21"] and found["initializers"] == ["src/gauge.c:9"], found
    found = await trace(name="last_value", path="src")
    assert [told(site) for site in found["sites"]] == [("src/gauge.c:15", "readSensorValue", "write", "last_value = channel;", [])], found
    for name in ("readSensorValue", "readSensorValue@src/gauge.c"):
        found = await trace(function=name)
        assert (found["function"]["line"], found["function"]["end"]) == (11, 17), found
        assert found["callers"] == [{"at": "src/gauge.c:21", "arguments": ["3"], "function": "station_report"}], found
        assert [row["text"] for row in found["returns"]] == ["channel * SENSOR_SCALE"], found
    found = await trace(at="src/gauge.c:14")
    assert [told(point) for point in found["points"]] == [more], found
    channel, = found["points"][0]["when"][0]["reads"]
    assert (channel["name"], channel["passed_by"]) == ("channel", [{"at": "src/gauge.c:21", "text": "3"}]), found
    page = await trace(name="g_stats.lost", limit=1)
    after = await trace(name="g_stats.lost", limit=1, commit=page["source"]["commit"], cursor=page["page"]["next_cursor"])
    assert [told(site) for site in page["sites"] + after["sites"]] == [more, none], after

    await ask.refuses("list_repositories", "INVALID_REQUEST", folder="gauge")
    await ask.refuses("search_source", "REPOSITORY_UNAVAILABLE", repository="other", query="lost")
    await ask.refuses("search_source", "INVALID_REQUEST", **gauge, query="lost", limit=0)
    await ask.refuses("search_source", "COMMIT_UNAVAILABLE", **gauge, query="lost", commit="0" * 40)
    await ask.refuses("trace_source", "INVALID_REQUEST", **gauge)
    await ask.refuses("trace_source", "INVALID_REQUEST", **gauge, name="g_stats.lost", at="src/gauge.c:14")
    return await ask.complete()


async def search(client, http):
    """`http` sends a JSON body to a path of the server and returns the answer."""
    ask = Asked(client)
    status = await ask("collection_status")
    names = {row["type"]: row["collection"] for row in status["collections"]}
    assert len(status["collections"]) == 4 and not status["jobs"], status

    async def hits(query, **arguments):
        return (await ask("search", query=query, **arguments))["hits"]

    async def first(query, **arguments):
        found = await hits(query, **arguments)
        assert found, (query, arguments)
        return found[0]["kind"], found[0]["name"]

    function, report = ("function", "readSensorValue"), ("function", "station_report")
    # Every way to name a function: its name, words of it, the start of it, its address in both spellings, an address inside.
    for query in ("readSensorValue", "sensor value", "readSens*", "0x00101000", "0x101000", "00101000", "0x101010"):
        assert await first(query, collection=names["program"], kind="function") == function, query
    assert await first("0x1f40", field="number", kind="program") == function
    assert await first("8000", field="number", kind="program") == function
    assert await first("readSensorValue", field="name") == function
    assert await first("int readSensorValue", field="signature") == function
    assert await first("probe fails", field="comment") == report
    assert await first('"sensor lost"', field="string", kind="function") == report
    assert (await first("adc", field="code"))[1] == "readSensorValue"
    for kind, query, name in (
            ("source", "readSensorValue", "readSensorValue"), ("data_type", "Station", "Station"), ("string", "sensor lost", None),
            ("global", "g_stats", "g_stats"), ("source_function", "station_report", "station_report"), ("source_type", "Station", "Station"),
            ("source_variable", "last_value", "last_value"), ("source_macro", "SENSOR_SCALE", "SENSOR_SCALE"),
            ("source_text", "sensor lost", None), ("document", "prints the last value", "Notes")):
        found = await first(query, kind=kind)
        assert found[0] == kind or kind == "source", found
        assert name in (None, found[1]), found
    page = await ask("search", query="sensor", limit=1)
    after = await ask("search", query="sensor", limit=1, cursor=page["next_cursor"])
    assert after["hits"][0]["evidence"] != page["hits"][0]["evidence"], after

    async def links(query, kind):
        """The links of a record, first as search shows them and then in full."""
        hit, = [hit for hit in await hits(query, kind=kind) if hit["name"] == query or kind == "document"][:1]
        record = (await ask("get_evidence", evidence=hit["evidence"]))["record"]
        assert hit["links_total"] == len(record["links"]), (hit, record)
        assert all(link["because"] for link in record["links"]), record
        return {(link["kind"], link["where"], link["certainty"]) for link in record["links"]}, record

    document, both = ("document", "notes.md:1", "likely"), "strong"
    found, report_record = await links("station_report", "function")
    assert found == {("source_function", "src/gauge.c:19", both), document}, report_record
    assert report_record["entry"] == "00101100" and report_record["strings"][0]["value"] == "sensor lost", report_record
    found, record = await links("station_report", "source_function")
    assert found == {("function", "00101100", both), document}, record
    assert (record["first"], record["last"], record["text"][2]) == (19, 24, "    if (readSensorValue(3) < last_value)"), record
    found, record = await links("prints the last value", "document")
    assert found == {("function", "00101100", "likely"), ("source_function", "src/gauge.c:19", "likely")}, record
    # Only the name agrees.
    found, record = await links("readSensorValue", "function")
    assert found == {("source_function", "src/gauge.c:11", "likely")}, record
    # Two definitions fit.
    found, record = await links("meter_report", "function")
    assert found == {("source_function", "src/decoy.c:2", "possible"), ("source_function", "src/meter.c:10", "possible")}, record
    found, record = await links("Station", "data_type")
    assert found == {("source_type", "src/gauge.c:2", "strong")}, record
    evidence = (await hits("station_report", kind="function"))[0]["evidence"]
    part = await ask("get_evidence", evidence=evidence, field="disassembly", offset=0)
    assert part["record"]["disassembly"] == report_record["disassembly"], part

    await ask.refuses("collection_status", "INVALID_ARGUMENTS", collection="gauge")
    await ask.refuses("search", "COLLECTION_UNKNOWN", query="sensor", collection="other")
    await ask.refuses("search", "INVALID_ARGUMENTS", query="sensor", kind="functions")
    await ask.refuses("get_evidence", "EVIDENCE_UNKNOWN", evidence=evidence[:-16] + "0" * 16)
    await ask.refuses("get_evidence", "FIELD_UNKNOWN", evidence=evidence, field="code")
    done = await ask.complete()

    # The same questions without MCP, as a dashboard sends them.
    assert (await http("/v1/status", {}))["collections"]
    assert (await http("/v1/search", {"query": "readSensorValue", "limit": 1}))["hits"][0]["name"] == "readSensorValue"
    assert (await http("/v1/evidence", {"evidence": evidence}))["record"]["name"] == "station_report"
    job = await http("/v1/import", {"export": "station"})
    assert (await http("/v1/job", {"job": job["job"]}))["state"] in ("queued", "running", "done")
    return done + ", and the five HTTP paths"
