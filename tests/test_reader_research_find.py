"""program_info, find_function and at_address, and the ids that they share with the verbose export.

The recorded replies come from two fixtures of this repository, read through the pinned bridge: the trace-bench
programs relayd and libvault.so, and tests/fixtures/reader-overlay. Unlike the normal build of the trace bench,
relayd is position-independent here: gcc -O2 without -g, with -fPIE -pie, and -fPIC for the libraries. The export
ids come from a real `export-verbose` run on the same analysis. Made programs stand in for what the fixtures lack.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path
from posixpath import basename
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import research, research_find, research_routes, responses, service
from commands.ghidra_reader.session import Reader
from test_reader_research import running
from test_reader_research_limits import Bench, block, elsewhere, function, no_endless_call, reasons  # noqa: F401


RECORDED = json.loads((Path(__file__).parent / "fixtures/reader-find-replies.json").read_bytes())
# What addr2line names for each frame of the recorded trace. It gives the split part a name of its own.
ADDR2LINE = {0: "crash_report", 2: "compact_move.cold", 3: "vault_compact", 4: "vault_reserve", 5: "vault_put",
             6: "ingest_one", 7: "ingest_batch", 8: "scenario_compact", 9: "main", 12: "_start"}
REVISION = {"token": "17:a1:3", "epoch": "a1", "modification_number": 3, "saved_time": 17, "unsaved_changes": False,
            "decompiled": False}
LEVELS = ("brief", "standard", "full")


def recorded(name):
    """One program with the replies recorded from it."""
    replies = RECORDED["programs"][name]
    return SimpleNamespace(metadata=replies["metadata"], segments=replies["segments"], functions=replies["functions"],
                           imports=replies["imports"], exports=replies.get("exports", []),
                           strings=replies.get("matches"), data_items=replies.get("data_items"),
                           types=replies.get("data_types"), details=replies["details"].get, calls=replies["calls"].get)


def made(functions=(), *, base=0x100000, size=0x100, imports=(), exports=(), segments=None, calls=None,
         language="x86:LE:64:default", bits=64):
    """One made program. Each function has `size` bytes. `calls` has the addresses of 5-byte calls by entry."""
    functions, calls = list(functions), calls or {}

    def details(address):
        place = int(address, 16)
        for row in functions:
            start = int(row["address"], 16)
            if start <= place < start + row.get("size", size) and "address_space" not in row:
                return {"name": row["name"], "size": size, "address": row["address"], "revision": REVISION,
                        "signature": f"void {row['name']}(void)", **row.get("more", {})}
        return {"error": f"Function not found: '{address}' (no function at or containing that address, or by name)"}

    def scan(entry):
        rows = [{"address": {"address": f"{place:08x}"}, "mnemonic": "CALL", "operands": "0x00101000", "length": 5,
                 "bytes": "e800000000"} for place in calls.get(int(entry, 16), ())]
        return {"matches": rows, "match_count": len(rows), "instructions_scanned": 9, "truncated": False,
                "scope": "function:f", "mnemonic_filter": "CALL", "operand_filter": "",
                "resolved_function": {"name": "f", "address": entry[2:]}}

    return SimpleNamespace(
        metadata={"base_address": f"{base:08x}", "address_size_bits": bits, "architecture": language.partition(":")[0],
                  "compiler": "gcc", "language": language, "endian": "little", "memory_blocks": 2,
                  "total_memory_size": 9, "symbol_count": 9},
        segments=segments or [block(".text", base + 0x1000, 0x10000), block(".comment", 0, 0x40, readable=False)],
        functions=functions, details=details, calls=scan, exports=[
            {"name": name, "address": f"{place:08x}"} for name, place in exports],
        imports=[{"name": name, "address": f"EXTERNAL:{number:08x}", **(
            {"original_imported_name": linker} if linker else {})}
            for number, (name, linker) in enumerate((item if type(item) is tuple else (item, None)
                                                     for item in imports), 1)])


class Shelf(Bench):
    """Programs that each have their own lists. One can be slow, and one can fail on a route."""

    def __init__(self, **programs):
        super().__init__()
        self.programs = {f"/v2/{name.replace('_so', '.so')}": program for name, program in programs.items()}
        self.slow, self.broken = {}, {}

    # What the default tools ask.
    def server_repository_file(self, repo, path):
        return {"name": basename(path), "path": path, "type": "Program", "version": 4}

    def list_project_files(self, folder):
        return {"project_name": "Weather", "current_folder": folder, "files": [
            {"path": path, "content_type": "Program", "is_versioned": True, "is_checked_out": False,
             "is_checked_out_exclusive": False, "version": 4, "latest_version": 4} for path in self.programs]}

    def count(self, path):
        program = self.programs[path]
        return len(program.functions) + len(program.imports)

    def open_program(self, path, auto_analyze):
        return {**super().open_program(path, auto_analyze), "function_count": self.count(path)}

    def list_open_programs(self):
        reply = super().list_open_programs()
        return {**reply, "programs": [{**row, "function_count": self.count(row["path"])} for row in reply["programs"]]}

    def get_metadata(self, program):
        return {"program_name": basename(program), "function_count": self.count(program)}

    def list_program_items(self, program, kind, offset, limit):
        return self.paged("items", self.programs[program].imports, program, offset, limit, kind=kind)

    def find_functions(self, program, limit, offset, sort_by):
        return self.paged("functions", self.programs[program].functions, program, offset, limit)

    # What the research routes answer.
    async def read(self, route, /, **kw):
        try:
            return await super().read(route, **kw)
        finally:
            self.now += self.slow.get((kw["program"], route), 0)

    def answer(self, program, route):
        return self.broken.get((program, route))

    def answer_get_metadata(self, program):
        facts = self.programs[program].metadata
        return self.answer(program, "get_metadata") or {
            **facts, "program_name": basename(program), "function_count": self.count(program)}

    def answer_find_functions(self, program, offset, limit, sort_by):
        rows = [{key: value for key, value in row.items() if key not in ("size", "more")}
                for row in self.programs[program].functions]
        return self.answer(program, "find_functions") or self.paged("functions", rows, program, offset, limit)

    def answer_list_program_items(self, program, kind, offset, limit):
        return self.answer(program, kind) or self.paged(
            "items", getattr(self.programs[program], kind), program, offset, limit, kind=kind)

    def answer_get_functions(self, program, functions, fields, include_call_context, include_disasm):
        found = {address: self.programs[program].details(address) for address in functions.split(",")}
        return self.answer(program, "get_functions") or {
            "program": basename(program), "functions": found, "requested": len(found),
            "count": sum("error" not in row for row in found.values())}

    def answer_search_instructions(self, program, mnemonic, function, limit):
        assert mnemonic == "CALL"
        return self.answer(program, "search_instructions") or {
            **self.programs[program].calls(function), "program": basename(program)}


def shelf(monkeypatch, **programs):
    lab = Shelf(**programs)
    monkeypatch.setattr(research, "clock", lab.clock)
    return lab


async def opened(reader, lab):
    """Open every program and return its handle by file name."""
    handles = {}
    for path in lab.programs:
        result = await reader.dispatch("open_program", {"repository": "Weather", "program_path": path, "revision": 4})
        assert result["status"] == "ok", result
        handles[basename(path)] = result["records"][0]["program_id"]
    return handles


async def ask(reader, tool, **arguments):
    result = await reader.dispatch(tool, arguments)
    assert result["status"] == "ok", result
    # The strict schema was checked before. The small one that tools/list shows must hold too.
    assert responses._Validator(research.output_schema()).is_valid(result)
    return result["records"][0]


async def pages(reader, tool, **arguments):
    """Follow each offered call as it stands, until there is none."""
    found = []
    while arguments is not None:
        found.append(await ask(reader, tool, **arguments))
        assert len(found) < 100
        more = found[-1].get("more")
        assert more is None or more["next"]["tool"] == tool
        arguments = more and more["next"]["arguments"]
    return found


def names(record, key="name"):
    return [(row["program"], row.get(key)) for row in record["rows"]]


def sent(lab, route):
    return [kw for name, kw in lab.sent if name == route]


# What a client sees of the three tools.

def test_the_tools_say_how_to_choose_and_fill_them():
    tools = {tool["name"]: tool for tool in service.listing(Reader(None, "example", research=True))}
    assert list(research.TOOLS) == ["program_info", "find_function", "at_address"]
    assert "contains and prefix ignore case, exact does not" in tools["find_function"]["description"]
    assert "search run, not A::run" in tools["find_function"]["description"]
    for name in research.TOOLS:
        properties = tools[name]["inputSchema"]["properties"]
        # A default in the schema is the one that the tool uses, and each level is explained.
        assert properties["detail"]["enum"] == list(LEVELS)
        assert all(level in tools[name]["description"] for level in LEVELS[:2])
    frame = tools["at_address"]["inputSchema"]["properties"]["frames"]
    assert frame["maxItems"] == 64 and set(frame["items"]["properties"]) == {"module", "offset", "address", "kind"}


def test_the_written_defaults_are_the_used_ones(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        arguments = {"program_info": {"program_id": handles["a"]},
                     "find_function": {"program_ids": [handles["a"]], "query": "run"},
                     "at_address": {"frames": [{"offset": "1000"}], "modules": [{"name": "a", "program_id": handles["a"]}]}}
        for tool, given in arguments.items():
            schema = research.input_schema(tool)["properties"]
            defaults = {key: value["default"] for key, value in schema.items() if "default" in value}
            short, long = await ask(reader, tool, **given), await ask(reader, tool, **given, **defaults)
            assert {**short, "query": None} == {**long, "query": None}
            assert short["query"] == given
    running(work, shelf(monkeypatch, a=made([function("run", 0x101000)])))


# program_info.

def test_program_info_describes_a_real_program_at_each_level(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        records = {level: await ask(reader, "program_info", program_id=handles["relayd"], detail=level)
                   for level in LEVELS}
        for level, record in records.items():
            row, = record["rows"]
            assert row["image_base"] == "00100000" and row["language"] == "x86:LE:64:default" and row["compiler"] == "gcc"
            assert row["listed_function_count"] == 77 and row["import_count"] == 29
            assert row["limits"] == {"open_programs": 4, "call_seconds": 20, "page_bytes": 24576, "heap_mb": 2048}
            assert record["unknown"] == [{"fact": "imports", "reason": "library_not_open", "program": "relayd"}]
            own, other = record["searched"]
            assert (own["imports"], own["imports_found"], other) == (29, 4, {"program": "libvault.so", "exports": 13})
            assert ".comment" in own["not_loaded"] and "EXTERNAL" in own["not_loaded"]
            assert own.get("left_out") == {"brief": {"segments": 28, "imports": 29}, "standard": {"imports": 25},
                                           "full": None}[level]
        brief, standard, full = (records[level]["rows"][0] for level in LEVELS)
        assert brief.items() <= standard.items() and standard == full and "segments" not in brief
        text, = [part for part in standard["segments"] if part["name"] == ".text"]
        assert text["access"] == "r-x" and text["size"] == int(text["end"], 16) - int(text["start"], 16) + 1
        assert not {part["name"] for part in standard["segments"]} & {".comment", "EXTERNAL"}
        found = [{"program": "relayd", "name": name, "to_program": "libvault.so", "to_address": address}
                 for name, address in (("vault_close", "00101470"), ("vault_open", "001013e0"),
                                       ("vault_put", "001014a0"), ("vault_commit", "00101650"))]
        assert records["brief"]["imports"] == [] and records["standard"]["imports"] == found
        assert records["full"]["imports"][:4] == found and len(records["full"]["imports"]) == 29
        assert {"program": "relayd", "name": "strlen"} in records["full"]["imports"][4:]
    running(work, shelf(monkeypatch, relayd=recorded("relayd"), libvault_so=recorded("libvault.so")))


def test_an_import_is_matched_by_the_name_that_the_linker_uses(monkeypatch):
    """Upstream also lists a C++ function by its short name. The C function read is not that one."""
    async def work(reader, lab):
        handles = await opened(reader, lab)
        record = await ask(reader, "program_info", program_id=handles["app"], detail="full")
        assert record["imports"] == [
            {"program": "app", "name": "grow", "to_program": "cxx", "to_address": "00101200"},
            {"program": "app", "name": "plain", "to_program": "cxx", "to_address": "00101300"},
            {"program": "app", "name": "read"}]
    running(work, shelf(monkeypatch, app=made(imports=["read", ("grow", "_ZN5Arena4growEv"), "plain"]), cxx=made(exports=[
        ("read", 0x101100), ("_ZNSi4readEPcl", 0x101100), ("grow", 0x101200), ("_ZN5Arena4growEv", 0x101200),
        ("plain", 0x101300)])))


def test_an_import_that_several_programs_define_gives_all_of_them(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        record = await ask(reader, "program_info", program_id=handles["app"])
        assert [(row["name"], row["to_program"], row.get("to_address")) for row in record["imports"]] == [
            ("open", "one", "00101100"), ("open", "two", "00101200"), ("shade", "two", None)]
        # The place of shade is in two loaded blocks, so upstream's bare address does not say which one it is.
        assert record["unknown"] == [
            {"fact": "to_address", "reason": "ambiguous_space", "subject": "shade", "program": "two"},
            {"fact": "imports", "reason": "ambiguous_name", "subject": "open", "program": "app"}]
        assert record["searched"][0]["imports_found"] == 2
    overlay = [block(".text", 0x101000, 0x1000), block(".low", 0x200000, 0x100), block(".high", 0x200000, 0x100)]
    running(work, shelf(monkeypatch, app=made(imports=["open", "shade"]), one=made(exports=[("open", 0x101100)]),
                        two=made(exports=[("open", 0x101200), ("shade", 0x200010)], segments=overlay)))


def test_a_long_list_of_imports_and_segments_is_paged(monkeypatch):
    imports = [f"import_with_a_rather_long_name_{number}" for number in range(700)]
    segments = [block(f".text.part_{number}", 0x101000 + 16 * number, 16) for number in range(400)]

    async def work(reader, lab):
        handles = await opened(reader, lab)
        found = await pages(reader, "program_info", program_id=handles["app"], detail="full")
        assert len(found) > 2 and [row["name"] for page in found for row in page["imports"]] == imports
        assert [part["name"] for page in found for part in page["rows"][0]["segments"]] == [
            part["name"] for part in segments]
        assert all(len(json.dumps(page)) < 30000 and page["rows"][0]["image_base"] == "00100000" for page in found)
        assert {page["more"]["total"] for page in found[:-1]} == {1100}
    running(work, shelf(monkeypatch, app=made(imports=imports, segments=segments)))


def test_program_info_that_starts_late_says_so_and_goes_on(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        lab.slow["/v2/app", "get_metadata"] = 21
        first, second = await pages(reader, "program_info", program_id=handles["app"])
        # The counts come from open_program, so they are there in any case.
        assert first["rows"][0]["import_count"] == 1 and first["rows"][0]["segments"] == []
        assert ("items", "time_budget") in [(gap["fact"], gap["reason"]) for gap in first["unknown"]]
        assert first["more"]["total"] is None and "cursor" not in first["more"]["next"]["arguments"]
        assert second["rows"][0]["image_base"] == "00100000" and len(second["rows"][0]["segments"]) == 1
    running(work, shelf(monkeypatch, app=made(imports=["open"])))


# find_function.

GREEN = made([function("Run", 0x101000, xref_count=2), function("run_all", 0x101100, xref_count=9, tags=["hot"]),
              function("prerun", 0x101200, xref_count=5, is_thunk=True), function("other", 0x101300)],
             imports=["run_later", "exit"])
BLUE = made([function("run", 0x101000, xref_count=7, more={"plate_comment": "Starts it."})])


@pytest.mark.parametrize("mode, query, expected", [
    ("exact", "run", [("blue", "run")]),
    ("exact", "Run", [("green", "Run")]),
    ("prefix", "RUN", [("green", "Run"), ("green", "run_all"), ("green", "run_later"), ("blue", "run")]),
    ("contains", "ruN", [("green", "Run"), ("green", "run_all"), ("green", "prerun"), ("green", "run_later"),
                         ("blue", "run")]),
    ("contains", "un_", [("green", "run_all"), ("green", "run_later")]),
    ("prefix", "un_", []),
])
def test_exact_follows_the_case_and_the_other_modes_do_not(mode, query, expected, monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        record = await ask(reader, "find_function", program_ids=list(handles.values()), query=query, mode=mode)
        assert names(record) == expected and record["unknown"] == [] and "more" not in record
        assert record["answer"] == ("found" if expected else "none")
        assert [(item["program"], item["functions"], item["imports"], item["matches"]) for item in record["searched"]] == [
            ("green", 4, 2, sum(program == "green" for program, _ in expected)),
            ("blue", 1, 0, sum(program == "blue" for program, _ in expected))]
        # Upstream never sees the text, so it cannot read it as an address or a pattern.
        assert query not in json.dumps([kw for route, kw in lab.sent])
    running(work, shelf(monkeypatch, green=GREEN, blue=BLUE))


def test_matches_are_sorted_by_address_or_by_references_across_programs(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        for order in (("green", "blue"), ("blue", "green")):
            ids = [handles[name] for name in order]
            record = await ask(reader, "find_function", program_ids=ids, query="run")
            assert [program for program, _ in names(record)] == sorted((p for p, _ in names(record)), key=order.index)
            record = await ask(reader, "find_function", program_ids=ids, query="run", sort="references")
            assert names(record) == [("green", "run_all"), ("blue", "run"), ("green", "prerun"), ("green", "Run"),
                                     ("green", "run_later")]
            assert [row.get("references") for row in record["rows"]] == [9, 7, 5, 2, None]
    running(work, shelf(monkeypatch, green=GREEN, blue=BLUE))


def test_each_level_of_find_function_shows_the_same_facts_and_counts_the_rest(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        records = [await ask(reader, "find_function", program_ids=list(handles.values()), query="run", detail=level)
                   for level in LEVELS]
        for less, more in zip(records, records[1:]):
            assert all(a.items() <= b.items() for a, b in zip(less["rows"], more["rows"], strict=True))
        brief, standard, full = (record["rows"] for record in records)
        assert brief[0] == {"program": "green", "id": "function:00101000", "name": "Run", "references": 2}
        assert brief[2]["is_thunk"] is True and brief[3] == {
            "program": "green", "id": "function:EXTERNAL:00000001", "name": "run_later", "is_external": True}
        assert standard[1]["signature"] == "void run_all(void)" and "tags" not in standard[1]
        assert full[1] == {**standard[1], "plate_comment": None, "tags": ["hot"]}
        assert full[4]["plate_comment"] == "Starts it." and full[3] == brief[3]
        assert [[item.get("left_out") for item in record["searched"]] for record in records] == [
            [{"signature": 3, "plate_comment": 3, "tags": 3}, {"signature": 1, "plate_comment": 1, "tags": 1}],
            [{"plate_comment": 3, "tags": 3}, {"plate_comment": 1, "tags": 1}], [None, None]]
        # An import has no code here, so it has no signature either.
        assert [reasons({"records": [record]}) for record in records] == [
            [], [("signature", "external_library")], [("signature", "external_library")]]
        # The facts of one function are read once.
        assert len(sent(lab, "get_functions")) == 2
    running(work, shelf(monkeypatch, green=GREEN, blue=BLUE))


def test_every_match_is_reached_and_its_facts_are_read_together(monkeypatch):
    many = made([function(f"step_{number}", 0x101000 + 16 * number, xref_count=number % 7, size=16)
                 for number in range(130)])

    async def work(reader, lab):
        handles = await opened(reader, lab)
        for sort in ("address", "references"):
            found = await pages(reader, "find_function", program_ids=[handles["many"]], query="step", sort=sort,
                                detail="full")
            rows = [row for page in found for row in page["rows"]]
            assert len(found) == 3 and len({row["id"] for row in rows}) == 130
            assert all(row["signature"] == f"void {row['name']}(void)" for row in rows)
            if sort == "references":
                assert [row["references"] for row in rows] == sorted((n % 7 for n in range(130)), reverse=True)
        # Twenty at once is upstream's limit. Every page asks for its own next rows.
        sizes = [kw["functions"].count(",") + 1 for kw in sent(lab, "get_functions")]
        assert max(sizes) == 20 and sum(sizes) == 130 and len(sizes) <= 9
    running(work, shelf(monkeypatch, many=many))


BROKEN = "Corrupted BufferMgr state"


@pytest.mark.parametrize("route", ["find_functions", "segments", "imports"])
def test_a_program_that_fails_does_not_hide_the_others(route, monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        del handles["third"]
        lab.broken["/v2/green", route] = BROKEN
        checks = len(sent(lab, "get_change_token"))
        record = await ask(reader, "find_function", program_ids=list(handles.values()), query="run", detail="standard")
        assert names(record) == [("blue", "run")] and record["answer"] == "found"
        assert record["rows"][0]["signature"] == "void run(void)"
        assert record["unknown"] == [{"fact": "program", "reason": "upstream_error", "program": "green"}]
        assert record["searched"][0] == {"program": "green", "functions": 0, "imports": 0, "matches": 0}
        # Each program is checked before its first read. The third one was not read, but it is checked too.
        assert len(sent(lab, "get_change_token")) == checks + 2 + 3
        # Nothing of the failure is kept.
        lab.broken.clear()
        record = await ask(reader, "find_function", program_ids=list(handles.values()), query="run")
        assert record["unknown"] == [] and len(record["rows"]) == 5

    running(work, shelf(monkeypatch, green=GREEN, blue=BLUE, third=made()))


def test_a_list_that_did_not_fit_together_is_read_again_from_its_start(monkeypatch):
    monkeypatch.setattr(research, "FUNCTION_PAGE", 2)

    async def work(reader, lab):
        handles = await opened(reader, lab)
        plain = lab.answer_find_functions

        def unsure(**kw):
            """The first page of green gives another total than the second one."""
            wrong = {"total": 9} if kw["program"] == "/v2/green" and kw["offset"] == 0 else {}
            return {**plain(**kw), **wrong}
        lab.answer_find_functions = unsure
        record = await ask(reader, "find_function", program_ids=list(handles.values()), query="run")
        assert names(record) == [("blue", "run")]
        assert record["unknown"] == [{"fact": "program", "reason": "upstream_error", "program": "green"}]
        lab.answer_find_functions = plain
        record = await ask(reader, "find_function", program_ids=list(handles.values()), query="run")
        assert record["unknown"] == [] and len(record["rows"]) == 5
    running(work, shelf(monkeypatch, green=GREEN, blue=BLUE))


def test_a_hidden_failure_ends_the_session_if_another_program_changed(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        lab.broken["/v2/green", "find_functions"] = BROKEN
        lab.tokens["/v2/third"] = "b2"
        result = await reader.dispatch("find_function", {"program_ids": [handles["green"], handles["blue"]], "query": "x"})
        assert result["error"] == {"code": "UNSAFE_WORKING_COPY", "session": "ended"}
    running(work, shelf(monkeypatch, green=GREEN, blue=BLUE, third=made()))


def test_an_error_that_leaves_the_session_in_doubt_is_not_hidden(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)

        def late(**kw):
            raise TimeoutError
        monkeypatch.setattr(lab, "answer_find_functions", late)
        result = await reader.dispatch("find_function", {"program_ids": list(handles.values()), "query": "run"})
        assert result["error"]["code"] == "TIMEOUT" and result["error"]["session"] == "ended"
    running(work, shelf(monkeypatch, green=GREEN, blue=BLUE))


def test_a_program_whose_details_fail_keeps_its_rows_and_the_next_page(monkeypatch):
    many = made([function(f"step_{number}", 0x101000 + 16 * number, size=16) for number in range(60)])

    async def work(reader, lab):
        handles = await opened(reader, lab)
        lab.broken["/v2/many", "get_functions"] = BROKEN
        first = await ask(reader, "find_function", program_ids=list(handles.values()), query="step", detail="standard",
                          mode="prefix")
        assert len(first["rows"]) == 50 and not any("signature" in row for row in first["rows"])
        assert ("program", "upstream_error") in reasons({"records": [first]})
        # One failed read is enough to know. The other rows do not try again.
        assert len(sent(lab, "get_functions")) == 1
        lab.broken.clear()
        second = await ask(reader, "find_function", **first["more"]["next"]["arguments"])
        assert len(second["rows"]) == 10 and all("signature" in row for row in second["rows"])
    running(work, shelf(monkeypatch, many=many, blue=BLUE))


def test_a_slow_program_leaves_the_answer_of_the_others_and_a_next_call(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        lab.slow["/v2/green", "segments"] = lab.slow["/v2/green", "list_program_items"] = 21
        first, *_, last = await pages(reader, "find_function", program_ids=list(handles.values()), query="run")
        # The shorter list was read first, although it is named last.
        assert names(first) == [("blue", "run")]
        assert first["unknown"] == [{"fact": "functions", "reason": "time_budget", "program": "green"}]
        assert first["more"]["total"] is None and "cursor" not in first["more"]["next"]["arguments"]
        assert len(last["rows"]) == 5 and last["unknown"] == []
    running(work, shelf(monkeypatch, green=GREEN, blue=BLUE))


def test_a_signature_that_came_too_late_is_read_by_the_next_call(monkeypatch):
    many = made([function(f"step_{number}", 0x101000 + 16 * number, size=16) for number in range(30)])

    async def work(reader, lab):
        handles = await opened(reader, lab)
        lab.slow["/v2/many", "find_functions"] = 21
        first, second = await pages(reader, "find_function", program_ids=[handles["many"]], query="step", detail="standard")
        assert len(first["rows"]) == len(second["rows"]) == 30
        assert not any("signature" in row for row in first["rows"]) and all("signature" in row for row in second["rows"])
        assert {gap["reason"] for gap in first["unknown"]} == {"time_budget"} and second["unknown"] == []
    running(work, shelf(monkeypatch, many=many))


def test_a_name_with_its_class_is_never_answered_with_none(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        record = await ask(reader, "find_function", program_ids=[handles["blue"]], query="Engine::run", mode="exact")
        assert record["answer"] == "unknown" and record["rows"] == []
        assert record["unknown"] == [
            {"fact": "namespace", "reason": "not_reported_by_bridge", "subject": "Engine::run"}]
    running(work, shelf(monkeypatch, blue=BLUE))


def test_a_name_with_hidden_text_is_found_as_an_earlier_answer_showed_it(monkeypatch):
    hidden = made([function("pay\u202eload", 0x101000)])

    async def work(reader, lab):
        handles = await opened(reader, lab)
        for query in ("pay\u202eload", r"pay\u{202e}load"):
            record = await ask(reader, "find_function", program_ids=[handles["hidden"]], query=query, mode="exact")
            row, = record["rows"]
            assert row["name"] == r"pay\u{202e}load" and row["untrusted_text"] is True
    running(work, shelf(monkeypatch, hidden=hidden))


def test_a_function_in_another_address_space_has_no_id(monkeypatch):
    """gate_low and gate_high of the recorded overlay program share one address."""
    async def work(reader, lab):
        handles = await opened(reader, lab)
        record = await ask(reader, "find_function", program_ids=[handles["gate"]], query="gate_", detail="full")
        plain, high, low = record["rows"]
        assert plain["id"] == "function:00401050" and plain["signature"] == "int __stdcall gate_plain(gate_t * gate)"
        assert high["id"] == "function:10000000" and high["name"] == "gate_high"
        assert low == {"program": "gate", "name": "gate_low", "address": ".gate_low::10000000", "references": 2, "tags": []}
        assert record["unknown"] == [
            {"fact": fact, "reason": "ambiguous_space", "subject": ".gate_low::10000000", "program": "gate"}
            for fact in ("id", "signature")]
        # A process that stops there may run either of the two.
        record = await ask(reader, "at_address", frames=[{"address": "0x10000004"}],
                           modules=[{"name": "gate", "program_id": handles["gate"]}])
        assert record["answer"] == "unknown" and record["unknown"] == [
            {"fact": "function", "reason": "ambiguous_space", "subject": "frame 0", "program": "gate"}]
    running(work, shelf(monkeypatch, gate=recorded("gate")))


@pytest.mark.parametrize("change", [{"program_ids": []}, {"program_ids": ["x"] * 2}, {"query": ""}, {"mode": "regex"},
                                    {"detail": "all"}, {"sort": "name"}, {"query": "a", "cursor": "0"}, {"text": "a"}])
def test_bad_input_of_find_function_is_refused(change, monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        result = await reader.dispatch("find_function", {"program_ids": [handles["blue"]], "query": "a", **change})
        assert result["error"] == {"code": "INVALID_ARGUMENT", "session": "open"}
        result = await reader.dispatch("find_function", {"program_ids": [handles["blue"], "gone"], "query": "a"})
        assert result["error"] == {"code": "UNKNOWN_PROGRAM", "session": "open"}
    running(work, shelf(monkeypatch, blue=BLUE))


# at_address.

def recorded_trace():
    """The frames as the crashed process printed them, such as: #2 0x75f146af51e0 libvault.so+0x11e0 (load base 0x75f146af4000)"""
    for line in RECORDED["trace"]:
        number, address, place, _, _, base = line.split()
        module, offset = place.split("+")
        yield int(number[1:]), address, module, offset, base.rstrip(")")


@pytest.mark.parametrize("form", ["offset", "address", "both", "no module"])
def test_a_real_trace_gives_the_functions_that_addr2line_names(form, monkeypatch):
    trace = list(recorded_trace())
    bases = {module: base for _, _, module, _, base in trace}
    # The programs moved: neither ran where Ghidra shows it.
    assert all(int(base, 16) > 0x10000000000 for base in bases.values())

    async def work(reader, lab):
        handles = await opened(reader, lab)
        frames = [{**({"module": module} if form != "no module" else {}),
                   **({"offset": offset} if form in ("offset", "both") else {}),
                   **({"address": address} if form != "offset" else {})} for _, address, module, offset, _ in trace]
        modules = [{"name": name, "program_id": handle, **({"load_base": bases[name]} if form != "offset" else {})}
                   for name, handle in handles.items()]
        record = await ask(reader, "at_address", frames=frames, modules=modules)
        rows = {row["frame"]: row for row in record["rows"]}
        assert {number: row["name"] for number, row in rows.items()} == {
            # Ghidra joined the part to its function.
            number: name.removesuffix(".cold") for number, name in ADDR2LINE.items()}
        assert [row["frame"] for row in record["rows"]] == sorted(rows)
        # The frame below the signal handler is where the fault was. A call ends at each of the others.
        assert {number for number, row in rows.items() if row["kind"] == "fault"} == {2}
        assert rows[2]["offset"] == "-0x530" and "call" not in rows[2]
        assert rows[3]["call"] == {"address": "0010180d", "instruction": "CALL 0x00101710"}
        assert rows[3]["id"] == "function:001017b0" and rows[3]["offset"] == "0x62" and rows[3]["address"] == "00101812"
        libc = [f"frame {number}" + (" libc.so.6" if form != "no module" else "") for number in (1, 10, 11)]
        reason = "outside_program" if form == "no module" else "library_not_open"
        assert record["unknown"] == [{"fact": "function", "reason": reason, "subject": subject} for subject in libc]
        assert [(item["program"], item["frames"], item["found"], item["image_base"]) for item in record["searched"]] == [
            ("relayd", 6, 6, "00100000"), ("libvault.so", 4, 4, "00100000")]
        brief = await ask(reader, "at_address", frames=frames, modules=modules, detail="brief")
        assert all(a.items() <= b.items() and not a.keys() & {"signature", "call"}
                   for a, b in zip(brief["rows"], record["rows"], strict=True))
        assert [item["left_out"] for item in brief["searched"]] == [{"signature": 6, "call": 6}, {"signature": 4, "call": 3}]
    running(work, shelf(monkeypatch, relayd=recorded("relayd"), libvault_so=recorded("libvault.so")))


MOVED = made([function("run", 0x101000), function("stop", 0x101100)], calls={0x101000: [0x101010, 0x1010fb]})
FIXED = made([function("main", 0x401000)], base=0x400000, calls={0x401000: [0x401010]})


@pytest.mark.parametrize("program, module, frame, expected", [
    # A position-independent program can be anywhere, so its bare address says nothing.
    ("moved", {}, {"address": "0x101015"}, "needs_load_base"),
    ("moved", {"load_base": "0x100000"}, {"address": "0x101015"}, "00101015"),
    ("moved", {"load_base": "7f0000000000"}, {"address": "7F0000001015"}, "00101015"),
    ("moved", {"load_base": "0x7f0000000000"}, {"address": "0x7e0000001015"}, "outside_program"),
    ("moved", {}, {"offset": "0x1015"}, "00101015"),
    ("moved", {}, {"offset": "0x101015"}, "outside_program"),
    # A program with an address of its own runs there.
    ("fixed", {}, {"address": "0x401015"}, "00401015"),
    ("fixed", {}, {"address": "0x7f0000001015"}, "needs_load_base"),
    # Some traces give the whole address of such a program as its offset.
    ("fixed", {}, {"offset": "0x1015"}, "00401015"),
    ("fixed", {}, {"offset": "0x401015"}, "00401015"),
    # The two do not agree, and both are in the program.
    ("fixed", {"load_base": "0x400000"}, {"address": "0x401015", "offset": "0x1020"}, "needs_load_base"),
    ("fixed", {}, {}, "not_searched"),
    ("fixed", {}, {"module": "libc.so.6", "offset": "0x1015"}, "library_not_open"),
    ("fixed", {}, {"module": "/opt/app/fixed", "offset": "0x1015"}, "00401015"),
])
def test_where_a_frame_lies_or_why_that_is_not_known(program, module, frame, expected, monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        record = await ask(reader, "at_address", frames=[frame, {"module": program, "offset": "0x1010"}],
                           modules=[{"name": program, "program_id": handles[program], **module}])
        # The good frame is always there.
        assert record["rows"][-1]["frame"] == 1 and record["rows"][-1]["offset"] == "0x10"
        if expected.endswith("1015"):
            assert record["rows"][0]["address"] == expected and record["unknown"] == []
            assert record["rows"][0]["kind"] == "return" and record["rows"][0]["call"]["address"] == expected[:-1] + "0"
        else:
            gap, = record["unknown"]
            assert gap["reason"] == expected and gap["subject"].startswith("frame 0") and gap["fact"] == "function"
    running(work, shelf(monkeypatch, moved=MOVED, fixed=FIXED))


@pytest.mark.parametrize("frame, expected", [
    # A call that never returns can be the last instruction. The address after it is the next function.
    ({}, {"name": "run", "kind": "return", "offset": "0x100", "other": "stop", "call": "001010fb"}),
    ({"kind": "return"}, {"name": "run", "kind": "return", "offset": "0x100", "call": "001010fb"}),
    ({"kind": "fault"}, {"name": "stop", "kind": "fault", "offset": "0x0"}),
    # No call ends here, so the code at this address was running.
    ({"offset": "0x1200"}, {"name": "last", "kind": "fault", "offset": "0x0", "other": "stop"}),
    ({"offset": "0x1250"}, {"name": "last", "kind": "fault", "offset": "0x50"}),
    # The caller says that a call returned here, but there is none. The file or the load base may be wrong.
    ({"offset": "0x1250", "kind": "return"}, {"name": "last", "kind": "return", "offset": "0x50", "call": None}),
])
def test_a_return_address_belongs_to_the_call_before_it(frame, expected, monkeypatch):
    program = made([function("run", 0x101000), function("stop", 0x101100), function("last", 0x101200)],
                   calls={0x101000: [0x1010fb]})

    async def work(reader, lab):
        handles = await opened(reader, lab)
        # It is not frame 0, so without a call before it only the evidence can tell.
        record = await ask(reader, "at_address", frames=[{"offset": "0x1010"}, {"offset": "0x1100", **frame}],
                           modules=[{"name": "app", "program_id": handles["app"]}])
        row = record["rows"][1]
        shown = {key: row[key] for key in ("name", "kind", "offset")}
        if "call" in row:
            shown["call"] = row["call"] and row["call"]["address"]
        if "other" in row:
            shown["other"] = row["other"]["name"]
        assert shown == expected and record["unknown"] == []
    running(work, shelf(monkeypatch, app=program))


def test_another_processor_has_no_call_check_and_the_position_decides(monkeypatch):
    program = made([function("run", 0x11000), function("stop", 0x11100)], base=0x10000, language="ARM:LE:32:v8", bits=32)

    async def work(reader, lab):
        handles = await opened(reader, lab)
        modules = [{"name": "app", "program_id": handles["app"], "load_base": "0x76000000"}]
        record = await ask(reader, "at_address", frames=[{"address": "0x76001100"}] * 2, modules=modules)
        assert [(row["name"], row["other"]["name"]) for row in record["rows"]] == [("stop", "run"), ("run", "stop")]
        assert not any(row.keys() & {"kind", "call"} for row in record["rows"])
        assert record["unknown"] == [{"fact": "call", "reason": "not_searched", "program": "app"}]
        assert sent(lab, "search_instructions") == []
        # A program of 32 bits without an address of its own has another place in Ghidra.
        modules[0].pop("load_base")
        record = await ask(reader, "at_address", frames=[{"address": "0x11004"}], modules=modules)
        assert reasons({"records": [record]}) == [("function", "needs_load_base")]
    running(work, shelf(monkeypatch, app=program))


def test_a_return_address_can_be_the_first_one_after_a_block(monkeypatch):
    program = made([function("stop", 0x101f00)], segments=[block(".text", 0x101000, 0x1000)], calls={0x101f00: [0x101ffb]})

    async def work(reader, lab):
        handles = await opened(reader, lab)
        record = await ask(reader, "at_address", modules=[{"name": "app", "program_id": handles["app"]}],
                           frames=[{"offset": "0x2000"}, {"offset": "0x2000", "kind": "fault"}])
        row, = record["rows"]
        assert (row["name"], row["offset"], row["kind"], row["call"]["address"]) == ("stop", "0x100", "return", "00101ffb")
        assert record["unknown"] == [
            {"fact": "function", "reason": "outside_program", "subject": "frame 1", "program": "app"}]
    running(work, shelf(monkeypatch, app=program))


def test_a_given_kind_shows_no_other_reading(monkeypatch):
    program = made([function("run", 0x101000), function("stop", 0x101100)], calls={0x101000: [0x1010fb]})

    async def work(reader, lab):
        handles = await opened(reader, lab)
        # The first frame looks up both places.
        record = await ask(reader, "at_address", modules=[{"name": "app", "program_id": handles["app"]}], frames=[
            {"offset": "0x1100", **kind} for kind in ({}, {"kind": "return"}, {"kind": "fault"})])
        assert [(row["name"], row.get("other", {}).get("name")) for row in record["rows"]] == [
            ("run", "stop"), ("run", None), ("stop", None)]
    running(work, shelf(monkeypatch, app=program))


@pytest.mark.parametrize("name, parents, expected, gaps", [
    ("parse.cold", ["parse"], "parse", []),
    ("parse.part.0", ["parse"], "parse", []),
    ("parse.constprop.0.isra.3", ["parse"], "parse", []),
    # The nearest function that exists.
    ("parse.part.0.cold", ["parse", "parse.part.0"], "parse.part.0", []),
    ("parse.isra.1", [], None, []),
    ("parse.isra.1", ["parse", "parse"], None, [("part_of", "ambiguous_name")]),
    ("parse.partial", ["parse"], None, []),
])
def test_a_part_of_a_function_names_the_whole(name, parents, expected, gaps, monkeypatch):
    rows = [function(parent, 0x101100 + 0x100 * number) for number, parent in enumerate(parents)]
    # The stub of a call through the linker has the name too. It is not the function.
    program = made([function(name, 0x101000), *rows, function("parse", 0x101900, is_thunk=True)])

    async def work(reader, lab):
        handles = await opened(reader, lab)
        record = await ask(reader, "at_address", frames=[{"offset": "0x1004", "kind": "fault"}],
                           modules=[{"name": "app", "program_id": handles["app"]}], detail="brief")
        row, = record["rows"]
        assert row["name"] == name and reasons({"records": [record]}) == gaps
        assert row.get("part_of") == (expected and {
            "id": f"function:{0x101100 + 0x100 * parents.index(expected):08x}", "name": expected, "method": "name_suffix"})
    running(work, shelf(monkeypatch, app=program))


def test_a_program_that_fails_loses_only_its_own_frames(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        modules = [{"name": name, "program_id": handle} for name, handle in handles.items()]
        frames = [{"module": "moved", "offset": "0x1015"}, {"module": "fixed", "offset": "0x1015"}]
        lab.broken["/v2/moved", "get_functions"] = BROKEN
        record = await ask(reader, "at_address", frames=frames, modules=modules)
        assert [row["name"] for row in record["rows"]] == ["main"]
        assert record["unknown"] == [
            {"fact": "program", "reason": "upstream_error", "program": "moved"},
            {"fact": "function", "reason": "upstream_error", "subject": "frame 0", "program": "moved", "address": "0x101015"}]
        # Without its image base and segments no frame of the program has a place.
        lab.broken = {("/v2/moved", "segments"): BROKEN}
        await reader.dispatch("close_program", {"program_id": handles["moved"]})
        handles.update(await opened_again(reader, "moved"))
        modules = [{"name": name, "program_id": handle} for name, handle in handles.items()]
        record = await ask(reader, "at_address", frames=frames, modules=modules)
        assert [row["name"] for row in record["rows"]] == ["main"] and ("function", "not_read") in reasons(
            {"records": [record]})
        # A function without the check of its calls is still the right function.
        lab.broken = {("/v2/fixed", "search_instructions"): BROKEN}
        reader.kept[handles["fixed"]].pop("calls")
        record = await ask(reader, "at_address", frames=frames[1:], modules=modules)
        row, = record["rows"]
        assert row["name"] == "main" and "call" not in row and ("call", "upstream_error") in reasons({"records": [record]})
    running(work, shelf(monkeypatch, moved=MOVED, fixed=FIXED))


async def opened_again(reader, name):
    result = await reader.dispatch("open_program", {"repository": "Weather", "program_path": f"/v2/{name}", "revision": 4})
    return {name: result["records"][0]["program_id"]}


def test_a_trace_that_takes_too_long_goes_on_in_the_next_call(monkeypatch):
    program = made([function(f"step_{number}", 0x101000 + 0x100 * number) for number in range(12)],
                   calls={0x101000 + 0x100 * number: [0x101010 + 0x100 * number] for number in range(12)})

    async def work(reader, lab):
        handles = await opened(reader, lab)
        lab.slow["/v2/app", "search_instructions"] = 4
        found = await pages(reader, "at_address", modules=[{"name": "app", "program_id": handles["app"]}], frames=[
            {"offset": hex(0x1015 + 0x100 * number)} for number in range(12)])
        assert len(found) == 3 and all(len(record["rows"]) == 12 for record in found)
        assert [sum("call" in row for row in record["rows"]) for record in found] == [5, 10, 12]
        assert found[-1]["unknown"] == [] and {gap["reason"] for gap in found[0]["unknown"]} == {"time_budget"}
        # No scan is made twice.
        assert len(sent(lab, "search_instructions")) == 12
    running(work, shelf(monkeypatch, app=program))


def test_a_long_trace_with_long_names_is_paged(monkeypatch):
    program = made([function("n" * 400 + str(number), 0x101000 + 0x100 * number) for number in range(64)])

    async def work(reader, lab):
        handles = await opened(reader, lab)
        frames = [{"offset": hex(0x1015 + 0x100 * number), "kind": "return"} for number in range(64)]
        modules = [{"name": "app", "program_id": handles["app"]}]
        found = await pages(reader, "at_address", modules=modules, frames=frames)
        assert len(found) > 1 and [row["frame"] for record in found for row in record["rows"]] == list(range(64))
        assert len(sent(lab, "search_instructions")) == 64
        result = await reader.dispatch("at_address", {"modules": modules, "frames": frames + frames[:1]})
        assert result["error"]["code"] == "INVALID_ARGUMENT"
        # Two modules with one file name could not be told apart.
        result = await reader.dispatch("at_address", {"modules": modules + [{**modules[0], "name": "/x/app"}],
                                                      "frames": frames})
        assert result["error"]["code"] == "INVALID_ARGUMENT"
    running(work, shelf(monkeypatch, app=program))


def test_a_frame_without_a_module_can_be_in_two_programs(monkeypatch):
    async def work(reader, lab):
        handles = await opened(reader, lab)
        modules = [{"name": name, "program_id": handle} for name, handle in handles.items()]
        record = await ask(reader, "at_address", frames=[{"address": "0x401015"}], modules=modules)
        assert record["unknown"] == [{"fact": "function", "reason": "ambiguous_name", "subject": "frame 0"}]
        assert record["answer"] == "unknown" and [item["frames"] for item in record["searched"]] == [0, 0]
    running(work, shelf(monkeypatch, one=FIXED, two=FIXED))


# The ids of the live reader and of the verbose export.

def test_the_reader_gives_the_ids_of_the_export_and_no_other():
    """Every function, import, global, string and type of the recorded program, against a real export of it."""
    replies = RECORDED["programs"]["gate"]
    exported = {kind: set(ids) for kind, ids in RECORDED["export"].items()}
    assert {kind: len(ids) for kind, ids in exported.items()} == {
        kind: len(RECORDED["export"][kind]) for kind in ("data_type", "function", "global", "string")}

    def rows(route, key, **arguments):
        reply = {"program": "gate", key: replies[arguments.get("kind", key)], "offset": 0, "limit": 20000, **(
            {"kind": arguments["kind"]} if "kind" in arguments else {})}
        reply["total"] = len(reply[key])
        if route != "search_strings":
            reply["count"] = reply["total"]
        asked = {"program": "/gate", "offset": 0, "limit": 20000, **arguments}
        assert research_routes.allowed(route, asked)
        text = [SimpleNamespace(type="text", text=json.dumps(reply))]
        return research_routes.decode(route, asked, SimpleNamespace(
            isError=False, structuredContent=None, content=text)).value["rows"]

    imports = rows("list_program_items", "items", kind="imports")
    blocks = research.Blocks(rows("list_program_items", "items", kind="segments"), len(imports))
    functions = research.Functions(rows("find_functions", "functions", sort_by="address"), blocks)
    strings = rows("search_strings", "matches", search_term=".*", min_length=1)
    items = rows("list_program_items", "items", kind="data_items")
    call = research.Call(None, "example", {"h": {"program_path": "/gate"}}, {"h": {"blocks": blocks}}, None,
                         research.Past(), 0)

    def ids(kind, found):
        given = [call.identity("h", kind, row) for row in found]
        assert len({known["id"] for known in given if known}) == sum(map(bool, given))
        return {known["id"] for known in given if known}

    given = defaultdict(set)
    given["function"] = ids("function", functions.rows) | ids("function", imports)
    given["string"] = ids("string", strings)
    # Upstream lists strings and other data together. In the default space an address tells them apart.
    text = {row["address"] for row in strings if "address_space" not in row}
    given["global"] = ids("global", [row for row in items if row["address"] not in text or not blocks.default_space(row)])
    given["data_type"] = ids("data_type", rows("find_data_types", "data_types"))

    # No id is wrong, and each default-space object of the export has its id.
    left = {kind: exported[kind] - given[kind] for kind in exported}
    assert given["string"] <= exported["string"] and given["global"] <= exported["global"]
    assert given["function"] <= exported["function"]
    assert {i for i in left["string"] | left["global"] if "::" not in i} == {"global:10010000"}
    # The two tables share this address, so upstream's bare address does not say which one it is.
    assert "global:.rows_low::10010000" in left["global"]
    # The export also has the placeholders of the imports, and gate_low in its own space.
    assert left["function"] == {"function:10011000", "function:10011008", "function:.gate_low::10000000"}
    # The export has only the types that a program can define.
    assert left["data_type"] == set() and {
        row["kind"] for row in replies["data_types"] if "data_type:" + row["path"] not in exported["data_type"]} == {
        "primitive", "pointer", "array"}
    # Each object without an id is named, one of them outside the default space and in a block that is not loaded.
    subjects = {gap["subject"] for gap in call.unknown}
    assert {gap["reason"] for gap in call.unknown} == {"ambiguous_space"}
    assert {".comment::00000000", ".gate_low::10000000"} <= subjects


def test_the_tools_use_no_route_that_is_not_pinned():
    asked = Counter()

    class Spy(Shelf):
        async def read(self, route, /, **kw):
            asked[route] += 1
            return await super().read(route, **kw)

    async def work(reader, lab):
        handles = await opened(reader, lab)
        await ask(reader, "program_info", program_id=handles["app"])
        await ask(reader, "find_function", program_ids=[handles["app"]], query="r", detail="full")
        await ask(reader, "at_address", frames=[{"offset": "0x1015"}], modules=[{"name": "a", "program_id": handles["app"]}])
    running(work, Spy(app=MOVED))
    assert set(asked) == {"get_change_token", "get_metadata", "list_program_items", "find_functions", "get_functions",
                          "search_instructions"} <= set(research_routes.ROUTES)
    assert research_find.TOOLS.items() <= research.TOOLS.items()
