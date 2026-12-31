"""The answers of the Ghidra tools in the one form, and their HTTP paths. conftest.py checks the form of every other result too."""

import json
import re
from pathlib import Path

import pytest

import answers as forms

from commands.ghidra_reader import answers, job_answers, research, responses, routes, shared
from test_reader_shared import running

TOOLS = [*routes.available(True), *research.TOOLS]
SOURCE = {"server": "example", "repository": "Weather", "program_path": "/v1/a", "revision": 4}
FOLDER = Path(__file__).resolve().parents[1] / "commands/ghidra_reader"


def found(**more):
    """What find_function says about one program."""
    name = {"program": "a", "program_id": "h", **SOURCE}
    record = {"query": {"program_ids": ["h"], "query": "x"}, "basis": "live", "answer": "found", "programs": [name],
              "rows": [{"program": "a", "id": "function:1000", "name": "x"}],
              "searched": [{"program": "a", "functions": 3, "imports": 1, "exports": 0, "matches": 1}], "unknown": [], **more}
    result = {"schema": "spt.tool-result/2", "tool": "find_function", "kind": "function", "status": "ok", "source": SOURCE,
              "records": [record], "page": None, "error": None}
    research.validate_result("find_function", result)
    return forms.check(answers.told("find_function", record["query"], result))


@pytest.mark.parametrize("tool", TOOLS)
def test_the_file_with_the_form_of_each_tool_is_that_of_the_code(tool):
    # To write the file again: json.dumps(answers.schema(tool), indent=2) and a line feed.
    assert forms.schema(answers.name(tool)) == answers.schema(tool)


def test_every_reason_and_error_has_words():
    assert set(answers.WHY) == set(research.REASONS)
    assert all(re.fullmatch(r"[A-Z].*\.", text) for text in [*answers.WHY.values(), *answers.MESSAGES.values()])
    text = "".join(path.read_text(encoding="utf-8") for path in FOLDER.glob("*.py")
                   if path.stem in ("session", "definitions", "saved", "shared", "research", "research_find", "research_read",
                                    "research_data", "research_fields", "routes", "transport", "config", "local_project", "service"))
    codes = set(re.findall(r'(?:ReaderError|_Refused|_fail|error=|, )\(?"([A-Z]+(?:_[A-Z]+)+)"\)', text))
    assert {"INVALID_ARGUMENTS", "CURSOR_STALE", "REVISION_MISMATCH"} <= codes
    # What Ghidra's bridge says inside never leaves the reader.
    assert codes - {"TOOL_ERROR"} <= responses.MESSAGES.keys() | answers.MESSAGES.keys() | job_answers.MESSAGES.keys()
    assert not responses.MESSAGES.keys() & answers.MESSAGES.keys()


def test_a_long_list_of_what_is_not_known_is_cut_and_counted():
    unknown = [{"fact": "values", "reason": "ambiguous_name", "subject": f"name {at}", "program": "a"} for at in range(3000)]
    reply = found(unknown=[*unknown, {"fact": "function", "reason": "upstream_error"}])
    assert reply["gaps"][0]["count"] == 3000 and len(reply["gaps"][0]["at"]) == 20
    # Another reason keeps its places, however many the first one has.
    assert reply["data"]["unknown"] == [*unknown[:100], {"fact": "function", "reason": "upstream_error"}]
    assert reply["data"]["unknown_total"] == 3001 and len(json.dumps(reply)) < 20_000
    # One entry can stand for many places.
    more = {"fact": "functions", "reason": "no_function_at_address", "program": "a"}
    gap, = found(unknown=[{**more, "address": "0x10"}, {**more, "subject": "2,000 more places", "count": 2000}])["gaps"]
    assert gap["count"] == 2001 and gap["at"] == ["a 0x10", "a 2,000 more places"]


def test_a_list_that_was_cut_says_how_to_get_the_rest():
    text = "".join(path.read_text(encoding="utf-8") for path in FOLDER.glob("research_*.py"))
    # What is left is the first text of each call: the name of its list.
    text = re.sub(r'\["\w+"\]|"\w+" not in', "", text)
    facts = set(re.findall(r'call\.(?:shortened|first)\([^"]*"(\w\w+)"', text)) | {"callers", "callees", "members", "globals"}
    assert facts == answers.REST.keys()
    gap, = found(unknown=[{"fact": "callers", "reason": "list_shortened", "program": "a", "subject": "main: 10 of 25"}])["gaps"]
    assert gap == {"code": "LIST_SHORTENED", "count": 1, "at": ["a main: 10 of 25"],
                   "message": "Not complete: callers. Only the first are in the list. Ask with detail full for all."}


def test_an_answer_leaves_out_only_what_repeats_the_question():
    reply = found()
    assert reply["status"] == "ok" and reply["next"] is None and reply["gaps"] == []
    assert reply["data"].keys() == {"programs", "rows", "searched"}
    assert reply["data"]["rows"] == [{"program": "a", "id": "function:1000", "name": "x"}]


def test_what_is_not_known_becomes_a_gap_with_its_places():
    unknown = [{"fact": "signature", "reason": "timed_out", "address": f"0x{at:x}", "program": "a"} for at in range(30)]
    reply = found(unknown=[*unknown, {"fact": "function", "reason": "upstream_error"}])
    assert reply["status"] == "partial"
    first, second = reply["gaps"]
    assert first["code"] == "TIMED_OUT" and first["count"] == 30 and first["at"] == [f"a 0x{at:x}" for at in range(20)]
    assert first["message"] == "Not complete: signature. Ghidra's decompiler ran out of time."
    assert second == {"code": "UPSTREAM_ERROR", "message": "Not complete: function. Ghidra reported a failure."}
    # This one item stands for many places, so it has no count.
    many = {"fact": "accesses", "reason": "base_type_unclear", "subject": "35 accesses through pointers", "program": "a"}
    gap, = found(unknown=[many])["gaps"]
    assert gap["at"] == ["a 35 accesses through pointers"] and "count" not in gap
    # So does a whole program. Bytes that were searched for are one place, although they begin with digits.
    gap, = found(unknown=[{"fact": "exports", "reason": "library_not_open", "program": "a"}])["gaps"]
    assert gap["at"] == ["a"] and "count" not in gap
    assert found(unknown=[{"fact": "functions", "reason": "not_searched", "subject": "90 90 c3"}])["gaps"][0]["count"] == 1
    # A place that is known stays, also beside one that is not.
    gap, = found(unknown=[unknown[0], {"fact": "signature", "reason": "timed_out"}])["gaps"]
    assert gap["at"] == ["a 0x0"] and "count" not in gap
    # The gaps name 20 places. The others are in the data.
    assert reply["data"]["unknown"][:30] == unknown and "unknown" not in found(unknown=unknown[:20])["data"]
    marked = {"fact": "function", "reason": "not_searched", "subject": "a\\u{202e}b", "untrusted_text": True}
    assert found(unknown=[marked])["gaps"][0]["untrusted_text"] is True
    # Nothing found, and a place where it did not look: not "there is none".
    nothing = {"answer": "unknown", "rows": [], "unknown": unknown}
    assert found(**nothing)["status"] == "unknown"
    assert found(answer="none", rows=[])["status"] == "empty"


def test_the_next_page_has_all_arguments():
    following = {"program_ids": ["h"], "query": "x", "cursor": "1." + "a" * 16}
    more = {"total": 5, "returned": 1, "next": {"tool": "find_function", "arguments": following}}
    reply = found(more=more)
    assert reply["status"] == "ok" and reply["next"] == following
    assert (reply["data"]["total"], reply["data"]["returned"]) == (5, 1)
    left = {"program_ids": ["h"], "query": "x"}
    reply = found(answer="unknown", unfinished=True, rows=[], unknown=[{"fact": "function", "reason": "time_budget"}],
                  more={"total": None, "returned": 0, "next": {"tool": "find_function", "arguments": left}})
    assert reply["status"] == "unknown" and reply["next"] == left and reply["gaps"][0]["code"] == "TIME_BUDGET"
    # This next begins with the first row again, which the caller has to know.
    assert reply["data"]["unfinished"] is True and "unfinished" not in found(more=more)["data"]


def test_a_name_that_is_not_there_is_never_nobody_uses_it():
    def asked(answer, *absent):
        names = [{"program": name, "program_id": name, **SOURCE} for name in "ab"[:len(absent)]]
        record = {"query": {"program_ids": ["a"], "functions": ["f", "nope"]}, "basis": "live", "answer": answer, "programs": names, "rows": [],
                  "searched": [{"program": name["program"], "functions": 1, **({"not_found": found} if found else {})}
                               for name, found in zip(names, absent)], "candidates": [], "unknown": []}
        if answer == "found":
            record["rows"] = [{"program": "a", "id": "function:1000", "name": "f"}]
        result = {"schema": "spt.tool-result/2", "tool": "calls", "status": "ok", "source": SOURCE, "records": [record], "page": None, "error": None}
        reply = answers.told("calls", record["query"], result)
        return reply["status"], reply["gaps"]
    status, (gap,) = asked("found", ["nope"])
    assert status == "partial" and (gap["code"], gap["count"], gap["at"]) == ("NOT_FOUND", 1, ["nope"])
    assert asked("none", ["nope"])[0] == "unknown"
    # The other open programs do not say anything about the name.
    assert asked("none", ["nope"], []) == ("unknown", [{**gap, "count": 1}])


def test_an_answer_that_cannot_be_told_is_an_error_in_the_same_form(monkeypatch, capfd):
    monkeypatch.setattr(answers, "_gaps", lambda unknown: {}["boom"])
    reply = found()
    assert (reply["error"]["code"], reply["error"]["retry"]) == ("INCONSISTENT_RESULT", "same")
    assert "KeyError" in capfd.readouterr().err


def test_every_error_of_the_server_has_its_http_status():
    # The caller can change something about these. Every other code is a failure on this side, or a thing that is not there.
    wrong = {"INVALID_ARGUMENTS", "NOT_A_PROGRAM", "REVISION_MISMATCH", "PROGRAM_RENAMED", "PROGRAM_MISMATCH", "UNSUPPORTED_ADDRESS_SPACE",
             "DUPLICATE_NAME", "PROGRAM_LIMIT", "OTHER_REPOSITORY", "CURSOR_STALE", "UNKNOWN_TOOL", "NAME_MISMATCH", "TYPE_MATCH_LIMIT",
             "AMBIGUOUS_TYPE", "UNSUPPORTED_TYPE", "UNSUPPORTED_LAYOUT"}
    commands = {"CANCELLED", "INVALID_DESTINATION", "TARGET_EXISTS", "OUTPUT_UNWRITABLE"}
    assert shared.HTTP.keys() | wrong | commands == responses.MESSAGES.keys() | answers.MESSAGES.keys()
    assert not shared.HTTP.keys() & (wrong | commands)


def listed(tool, rows, asked, **more):
    return forms.check(answers.told(tool, asked, responses.response(tool, rows, **more)))


def test_a_list_of_functions_goes_on_where_it_ended():
    row = {"address": "1000", "name": "main", "is_thunk": False, "is_external": False, "signature": None, "plate_comment": None}
    asked = {"program_id": "h", "offset": 0, "limit": 1}
    counts = {"function_count": 3, "import_count": 1}
    reply = listed("functions", [row], asked, source=SOURCE, page={"offset": 0, "limit": 1, "total": 2, "next_offset": 1, **counts})
    assert reply["next"] == {**asked, "offset": 1} and reply["status"] == "ok"
    assert reply["data"] == {"source": SOURCE, "rows": [row], "total": 2, **counts}
    # Behind the last one there are no rows, but the program is not empty.
    end = {"offset": 9, "limit": 1, "total": 2, "next_offset": None, **counts}
    assert listed("functions", [], {**asked, "offset": 9}, source=SOURCE, page=end)["status"] == "ok"
    none = {"offset": 0, "limit": 1, "total": 0, "next_offset": None, "function_count": 0, "import_count": 0}
    assert listed("functions", [], asked, source=SOURCE, page=none)["status"] == "empty"


def test_a_list_that_ghidra_cut_short_is_partial():
    reply = listed("repositories", [{"repository": "Weather"}], {}, truncated=True)
    assert reply["status"] == "partial" and reply["gaps"] == [{"code": "UPSTREAM_CAP", "message": "Ghidra cut this list short."}]
    assert listed("repositories", [], {}, truncated=True)["status"] == "unknown"
    assert listed("programs", [], {})["status"] == "empty"


def test_a_layout_says_what_ghidra_did_not_report():
    union = {"name": "Value", "type_path": "/Value", "size": 8, "alignment": None, "fields": [], "field_total": None,
             "fields_complete": False, "type_kind": "union", "unknown": [{"fact": "members", "reason": "not_reported_by_bridge"},
                                                                       {"fact": "alignment", "reason": "not_read"}]}
    reply = listed("struct_layout", [union], {"program_id": "h", "name": "Value"}, source=SOURCE)
    assert reply["status"] == "partial" and [gap["code"] for gap in reply["gaps"]] == ["NOT_REPORTED_BY_BRIDGE", "NOT_READ"]
    assert "unknown" not in reply["data"]["rows"][0]
    nested = {"kind": "unknown", "type_path": None, "children": None, "next": None, "reason": "lookup_budget"}
    struct = {"name": "Big", "type_path": "/Big", "size": 8, "alignment": 4, "field_total": 300, "fields_complete": False,
              "fields": [{"name": "inner", "offset": 0, "type": "Inner", "size": 8, "nested": nested}]}
    struct["fields"] += [{"name": f"f{at}", "offset": 8 + at, "type": "char", "size": 1} for at in range(255)]
    struct["size"] = 400
    cursor = "256." + "a" * 16
    asked = {"program_id": "h", "name": "Big", "nested": True}
    reply = listed("struct_layout", [struct], asked, source=SOURCE, page={"offset": 0, "returned": 256, "total": 300, "next_cursor": cursor})
    assert reply["next"] == {**asked, "cursor": cursor} and reply["data"]["total"] == 300
    assert [(gap["code"], gap["at"]) for gap in reply["gaps"]] == [("LOOKUP_BUDGET", ["inner"])]
    # A member whose type fits several was not followed either.
    del nested["reason"]
    nested["kind"] = "ambiguous"
    _, gaps, _, _ = answers._listed({"tool": "struct_layout", "status": "ok", "source": SOURCE, "records": [struct], "page": None}, asked)
    assert [(gap["code"], gap["at"]) for gap in gaps] == [("AMBIGUOUS_NAME", ["inner"])]


@pytest.mark.parametrize("code, retry", [("BUSY", "same"), ("CURSOR_STALE", "restart"), ("INVALID_ARGUMENTS", "no")])
def test_an_error_says_what_helps_and_keeps_its_details(code, retry):
    error = {"code": code, "reason": "timeout_exception", "session": "open", "argument": "query"}
    reply = forms.check(answers.failed("find_function", error))
    assert reply["error"] == {**error, "message": responses.MESSAGES[code], "retry": retry}
    assert reply["data"] is None and reply["data_schema"] == "spt.ghidra-find-function/1"


def test_the_same_call_does_not_help_after_the_session_has_ended():
    assert [answers.failed("functions", {"code": "TIMEOUT", "session": session})["error"]["retry"]
            for session in ("open", "ended")] == ["same", "restart"]


def test_a_tool_that_does_not_exist_has_no_form_of_data():
    reply = forms.check(answers.failed(None, {"code": "UNKNOWN_TOOL"}))
    assert reply["data_schema"] is None and reply["error"]["message"]


def test_a_program_that_speaks_no_mcp_gets_the_same_answers():
    async def work(room):
        paths = shared.http_paths(room.shared)
        assert paths.keys() == {f"/v1/{tool}" for tool in room.shared.tools}

        async def ask(tool, body):
            status, reply = await paths[f"/v1/{tool}"](body if type(body) is bytes else json.dumps(body).encode())
            return status, forms.check(reply)

        status, reply = await ask("repositories", b"")
        assert (status, reply["data"]["rows"]) == (200, [{"repository": "Other"}, {"repository": "Weather"}])
        program = {"repository": "Weather", "program_path": "/v1/a", "revision": 4}
        status, reply = await ask("open_program", program)
        assert status == 200 and reply["data"]["source"] == {"server": "example", **program}
        handle = reply["data"]["rows"][0]["program_id"]
        status, reply = await ask("programs", {})
        assert [row["program_id"] for row in reply["data"]["rows"]] == [handle]
        for body in (b"[]", b"5", b"{", {"offset": 0}):
            status, reply = await ask("functions", body)
            assert (status, reply["error"]["code"], reply["data_schema"]) == (400, "INVALID_ARGUMENTS", "spt.ghidra-functions/1")
        status, reply = await ask("functions", {"program_id": "0" * 32, "offset": 0, "limit": 5})
        assert (status, reply["error"]["code"], reply["error"]["retry"]) == (404, "UNKNOWN_PROGRAM", "restart")
        assert (await ask("open_program", {**program, "revision": 3}))[0] == 400
        room.shared.reader, room.shared.code = None, "LOGIN_REFUSED"
        status, reply = await ask("programs", {})
        assert (status, reply["error"]["code"], reply["error"]["retry"]) == (503, "LOGIN_REFUSED", "no")
    running(work)
