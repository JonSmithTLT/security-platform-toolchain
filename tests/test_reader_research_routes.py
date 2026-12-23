"""The decoders and startup checks of the research routes, on replies recorded from the pinned bridge.

The samples come from the trace-bench program relayd, and that of the program
options from a small program of a local project. A test that needs a
case the program does not give changes a sample and says so.
"""

import asyncio
import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from commands.ghidra_reader import research_routes, transport, wire
from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.research_routes import ROUTES, Reply


SAMPLES = json.loads((Path(__file__).parent / "fixtures/reader-research-replies.json").read_bytes())
P = "/relayd"
WHOLE = SAMPLES["whole"]["arguments"]["functions"]
REFUSED = (wire.ProtocolError, ReaderError)


def block(text, **kw):
    return SimpleNamespace(**{"isError": False, "structuredContent": None,
                              "content": [SimpleNamespace(type="text", text=text)], **kw})


def reply(name):
    return copy.deepcopy(SAMPLES[name]["reply"])


def decode(name, value=None, **arguments):
    """Decode a sample, or a changed copy of it, against its own request."""
    row = SAMPLES[name]
    return research_routes.decode(row["route"], {**row["arguments"], **arguments},
                                  block(json.dumps(row["reply"] if value is None else value)))


def failed(name, text):
    """Decode a failed call. The bridge puts its own words before upstream's."""
    row = SAMPLES[name]
    return research_routes.decode(row["route"], row["arguments"],
                                  block(f"Error executing tool {row['route']}: {text}", isError=True))


def changed(name, **keys):
    return {**reply(name), **keys}


def nodes(value):
    yield value
    for item in value.values() if type(value) is dict else value if type(value) is list else ():
        yield from nodes(item)


def test_the_samples_cover_every_route_in_an_allowed_shape():
    assert {row["route"] for row in SAMPLES.values()} == set(ROUTES)
    for name, row in SAMPLES.items():
        assert research_routes.allowed(row["route"], row["arguments"]), name
        decode(name)


@pytest.mark.parametrize("name", SAMPLES)
def test_an_unexpected_key_or_error_anywhere_fails_closed(name):
    for number, node in enumerate(nodes(reply(name))):
        value = reply(name)
        here = list(nodes(value))[number]
        if type(here) is dict:
            here["looks_new"] = True
        elif type(here) is list:
            here.append({"error": "upstream text"})
        else:
            continue
        with pytest.raises(REFUSED):
            decode(name, value)


@pytest.mark.parametrize("name", SAMPLES)
def test_an_error_in_the_place_of_any_value_fails_closed(name):
    def walk(value, whole):
        for key in list(value) if type(value) is dict else range(len(value)):
            if type(value[key]) is dict and value[key].keys() == {"error"}:
                continue
            kept, value[key] = value[key], {"error": "upstream text"}
            with pytest.raises(REFUSED):
                decode(name, whole)
            value[key] = kept
            if type(kept) in (dict, list):
                walk(kept, whole)

    value = reply(name)
    walk(value, value)


@pytest.mark.parametrize("name", [name for name in SAMPLES if type(SAMPLES[name]["reply"]) is dict])
def test_a_missing_top_level_key_fails_closed(name):
    for key in SAMPLES[name]["reply"].keys() - {"executable_path"}:
        value = reply(name)
        del value[key]
        with pytest.raises(REFUSED):
            decode(name, value)


@pytest.mark.parametrize("name", [name for name in SAMPLES if "program" in SAMPLES[name]["reply"]])
def test_an_answer_about_another_program_is_a_program_mismatch(name):
    with pytest.raises(ReaderError, match="PROGRAM_MISMATCH"):
        decode(name, changed(name, program="libvault.so"))


# Functions.

def test_a_bad_address_in_a_batch_loses_only_itself():
    value, unknown = decode("batch")
    assert list(value["functions"]) == ["0x400d60"] and value["functions"]["0x400d60"]["name"] == "report_reject"
    # Upstream answers for the function that contains an address. That is not a function at this address.
    assert list(value["containing"]) == ["0x400d69"] and value["containing"]["0x400d69"]["address"] == "00400d60"
    assert unknown == [{"fact": "function", "reason": "no_function_at_address", "address": "0xdeadbeef"}]
    other = reply("batch")
    other["functions"]["0xdeadbeef"] = {"error": "Function name is ambiguous: canary"}
    value, unknown = decode("batch", other)
    assert unknown[0]["reason"] == "lookup_failed" and "canary" not in json.dumps([value, unknown])


def test_a_function_in_another_address_space_is_not_the_one_asked_for():
    value = reply("batch")
    value["functions"]["0x400d60"].update(address_space="ov", address_full="ov::00400d60")
    value, _ = decode("batch", value)
    assert value["functions"] == {} and list(value["containing"]) == ["0x400d60", "0x400d69"]


def test_a_dropped_batch_item_is_named():
    value = reply("batch")
    del value["functions"]["0x400d60"]
    value.update(count=1, requested=2)
    with pytest.raises(wire.ProtocolError, match="INCOMPLETE_BATCH"):
        decode("batch", value)
    # Upstream says only that it dropped something.
    value.update(truncated=True, max_functions=20)
    found, unknown = decode("batch", value)
    assert found["functions"] == {} and unknown[0] == {
        "fact": "function", "reason": "upstream_cap", "address": "0x400d60"}


@pytest.mark.parametrize("change,reason", [
    ({"decompile_failed": True, "decompile_error": "Exception while decompiling 00400d60: process: timeout"},
     "timed_out"),
    ({"decompile_failed": True, "decompile_error": "timed out"}, "timed_out"),
    ({"decompile_failed": True, "decompile_error": "Low-level Error: canary"}, "decompile_failed"),
    # Upstream leaves out a null, so a decompile can give no C without any mark.
    ({}, "decompile_failed"), ({"decompiled_code": ""}, "decompile_failed"),
])
def test_a_failed_decompile_never_looks_like_empty_c(change, reason):
    value = reply("whole")
    bundle = value["functions"][WHOLE]
    del bundle["decompiled_code"]
    bundle.update(change)
    marked = "decompile_failed" in change
    bundle["revision"]["decompiled"] = not marked
    found, unknown = decode("whole", value)
    # Without a decompile, upstream lists other variables as the locals, or none.
    assert unknown == [{"fact": fact, "reason": reason, "address": WHOLE}
                       for fact in ("decompiled_code", *(["locals"] if marked else []))]
    # The other fields stay. The missing one is absent, not empty, and upstream's text is dropped.
    found = found["functions"][WHOLE]
    assert "decompiled_code" not in found and found["callers"] and "canary" not in json.dumps([found, unknown])
    assert ("locals" in found) is not marked
    if marked:
        bundle["decompiled_code"] = "int main(void);"
        for done in (False, True):
            bundle["revision"]["decompiled"] = done
            with pytest.raises(wire.ProtocolError):
                decode("whole", value)


def test_c_without_a_finished_decompile_is_refused():
    value = reply("whole")
    value["functions"][WHOLE]["revision"]["decompiled"] = False
    with pytest.raises(wire.ProtocolError):
        decode("whole", value)


@pytest.mark.parametrize("marks", [
    {"variant_enumeration_failed": True},
    {"variant_ambiguous": True, "variant_candidates": ["v8", "Cortex"], "variant_notice": "canary"}])
def test_c_that_may_be_for_another_processor_variant_is_named(marks):
    value = reply("small")
    address, bundle = next(iter(value["functions"].items()))
    bundle.update(marks)
    found, unknown = decode("small", value)
    assert unknown == [{"fact": "variant", "reason": "not_reported_by_bridge", "address": address}]
    found = found["functions"][address]
    assert found["decompiled_code"] and found["variant"] and "canary" not in json.dumps(found)
    assert found.get("variant_candidates") == marks.get("variant_candidates")


def test_cut_fields_are_named_and_counted():
    value = reply("whole")
    bundle = value["functions"][WHOLE]
    bundle.update(truncation={"decompiled_code": True, "callers": True, "xrefs": True},
                  decompiled_code_note="truncated", caller_count=51)
    found, unknown = decode("whole", value)
    assert sorted(gap["fact"] for gap in unknown) == ["callers", "decompiled_code", "xrefs"]
    assert {gap["reason"] for gap in unknown} == {"upstream_cap"}
    found = found["functions"][WHOLE]
    assert found["decompiled_code"] and found["caller_count"] == 51
    assert not {"truncation", "decompiled_code_note", "revision"} & set(found)
    # The count and the mark must agree.
    for change in ({"truncation": {"decompiled_code": True}}, {"caller_count": len(bundle["callers"])},
                   {"truncation": {"callers": True, "disassembly": True}}):
        kept = copy.deepcopy(value)
        kept["functions"][WHOLE].update(change)
        with pytest.raises(wire.ProtocolError):
            decode("whole", kept)


def test_a_field_that_upstream_left_out_never_reads_as_empty():
    value = reply("whole")
    del value["functions"][WHOLE]["callees"]
    with pytest.raises(wire.ProtocolError):
        decode("whole", value)
    # A missing plate comment means that there is none, so it is null and not a gap.
    value, unknown = decode("small")
    assert next(iter(value["functions"].values()))["plate_comment"] is None and unknown == []


def test_unsaved_changes_in_a_function_reply_end_the_session():
    value = reply("batch")
    value["functions"]["0x400d60"]["revision"]["unsaved_changes"] = True
    with pytest.raises(ReaderError, match="UNSAFE_WORKING_COPY"):
        decode("batch", value)


@pytest.mark.parametrize("name,argument", [
    ("disassembly", "function"), ("pcode", "function"), ("text", "address"), ("calls", "function")])
def test_an_answer_about_the_containing_function_is_refused(name, argument):
    start = int(SAMPLES[name]["arguments"][argument], 16)
    with pytest.raises(wire.ProtocolError, match="IDENTITY_MISMATCH"):
        decode(name, **{argument: f"0x{start + 4:x}"})


def test_an_answer_with_two_different_entries_is_refused():
    for name in ("disassembly", "pcode"):
        with pytest.raises(wire.ProtocolError, match="IDENTITY_MISMATCH"):
            decode(name, changed(name, address="004002f4"))


@pytest.mark.parametrize("change,reason", [
    ({"basic_blocks_error": "canary"}, "upstream_error"), ({"basic_blocks": []}, "not_reported_by_bridge")])
def test_p_code_that_is_not_complete_is_left_out(change, reason):
    value, unknown = decode("pcode", changed("pcode", **change))
    # Some of the blocks would look like all of them.
    assert value == {"name": "FUN_004002f0"}
    assert unknown == [{"fact": "basic_blocks", "reason": reason, "address": "0x4002f0"}]


def test_a_listing_that_is_empty_or_a_guess_says_so():
    gap = {"fact": "body", "reason": "not_reported_by_bridge", "address": "0x4002f0"}
    for change in ({"body_degenerate": True}, {"bounded_by": "next_function"}, {"warning": "canary"}):
        value, unknown = decode("text", changed("text", **change))
        assert len(value["instructions"]) == 2 and unknown == [gap]
    # An import placeholder has no instructions. Both routes to them must say so.
    assert decode("text", changed("text", instructions=[], count=0)).unknown == [gap]
    value, unknown = decode("disassembly", changed("disassembly", disassembly=[]))
    assert value["disassembly"] == [] and unknown == [{**gap, "fact": "disassembly"}]
    assert decode("text").unknown == decode("disassembly").unknown == []


# References.

def test_references_are_parsed_and_checked():
    value, unknown = decode("references")
    assert unknown == [] and len(value["rows"]) == 3 < value["total"]
    assert value["rows"][0] == {"from_address": "Entry Point", "type": "EXTERNAL"}
    value, _ = decode("references_of_many")
    assert list(value) == ["0x400d60", "0x4006b0", "0xdeadbeef"] and value["0xdeadbeef"] == []
    value, _ = decode("targets")
    assert value["rows"][1] == {"to_address": "00406038", "type": "COMPUTED_CALL_TERMINATOR",
                                "to_function": "frame_decode"}
    # A name can hold any text. The type at the end and the address at the start still count.
    odd = "To Stack[-0x10] to data a [b] to function c [READ]"
    value, _ = decode("targets", changed("targets", references=[odd, "To .got::00001000 [DATA]"]))
    assert value["rows"] == [{"to_address": "Stack[-0x10]", "type": "READ", "to_data": "a [b] to function c"},
                             {"to_address": ".got::00001000", "type": "DATA"}]
    with pytest.raises(wire.ProtocolError):
        decode("targets", changed("targets", references=["No references", "To 00001000 [DATA]"]))


# Searches.

def test_a_search_that_stopped_at_its_limit_says_so():
    value, unknown = decode("calls")
    assert len(value["matches"]) == 1 and value["matches"][0]["address"] == "00400cf3"
    assert unknown == [{"fact": "matches", "reason": "upstream_cap", "address": "0x400cd0", "subject": "CALL"}]
    value, unknown = decode("operands")
    assert value["matches"] and unknown == []
    # A scope without instructions was not searched.
    empty = changed("calls", matches=[], match_count=0, instructions_scanned=0, truncated=False)
    assert decode("calls", empty).unknown == [
        {"fact": "matches", "reason": "not_searched", "address": "0x400cd0", "subject": "CALL"}]
    assert decode("calls", {**empty, "instructions_scanned": 9}).unknown == []
    # Upstream could not read the bytes of one instruction.
    broken = reply("operands")
    broken["matches"][0]["bytes"] = ""
    assert decode("operands", broken).unknown[0]["reason"] == "lookup_failed"


@pytest.mark.parametrize("change", [
    {"scope": "program"}, {"scope": "function:other"}, {"mnemonic_filter": ""}, {"operand_filter": "0x2e"}])
def test_a_search_of_something_else_is_refused(change):
    with pytest.raises(wire.ProtocolError, match="IDENTITY_MISMATCH"):
        decode("calls", changed("calls", **change))


def test_matches_that_cannot_be_right_are_refused():
    first, second = reply("operands")["matches"][:2]
    good = changed("operands", matches=[first, second], match_count=2, instructions_scanned=2)
    decode("operands", good)
    for change, arguments, code in (
            ({"truncated": True}, {}, "COUNTER_MISMATCH"), ({"match_count": 3}, {}, "COUNTER_MISMATCH"),
            ({}, {"limit": 1}, "COUNTER_MISMATCH"), ({"instructions_scanned": 1}, {}, "COUNTER_MISMATCH"),
            ({"matches": [first, first]}, {}, "DUPLICATE_ADDRESS"),
            ({"matches": [first, {**second, "operands": "EAX, 0x2f"}]}, {}, "IDENTITY_MISMATCH")):
        with pytest.raises(wire.ProtocolError, match=code):
            decode("operands", {**good, **change}, **arguments)
    # The same number in another address space is another place.
    other = {**second, "address": {"address": first["address"]["address"], "address_full": "ov::" + first["address"][
        "address"], "address_space": "ov"}}
    assert len(decode("operands", {**good, "matches": [first, other]}).value["matches"]) == 2
    # Upstream compares in any case, but always the whole mnemonic.
    call, = reply("calls")["matches"]
    decode("calls", changed("calls", matches=[{**call, "mnemonic": "call"}]))
    with pytest.raises(wire.ProtocolError, match="IDENTITY_MISMATCH"):
        decode("calls", changed("calls", matches=[{**call, "mnemonic": "CALLF"}]))


def test_byte_matches_have_no_program_and_say_things_in_rows():
    assert decode("no_bytes") == ({"matches": []}, [])
    value, unknown = decode("bytes")
    assert value["matches"] and unknown == []
    full = [{"address": f"{i:06x}"} for i in range(1000)]
    for rows in (full, [*full, {"note": "Limited to 1000 matches"}]):
        value, unknown = decode("bytes", rows)
        assert len(value["matches"]) == 1000
        assert unknown == [{"fact": "matches", "reason": "upstream_cap", "subject": "7d2840"}]
    for rows in ([], [*full[:3], {"note": "Limited to 1000 matches"}], [{"note": "something new"}],
                 [*full[:3], {"note": "No matches found"}], {"error": "canary"}):
        with pytest.raises(wire.ProtocolError):
            decode("bytes", rows)


def test_a_short_page_is_refused():
    for name, key in (("strings", "matches"), ("imports", "items"), ("functions", "functions"),
                      ("types", "data_types"), ("references", "references")):
        value = reply(name)
        value[key].pop()
        if "count" in value:
            value["count"] -= 1
        with pytest.raises(wire.ProtocolError, match="INCOMPLETE_PAGE"):
            decode(name, value)
        with pytest.raises(wire.ProtocolError, match="INCOMPLETE_PAGE"):
            decode(name, offset=7)
        if "count" in value:
            with pytest.raises(wire.ProtocolError, match="INCOMPLETE_PAGE"):
                decode(name, changed(name, count=reply(name)["count"] + 1))
    value = reply("functions")
    value["functions"].reverse()
    with pytest.raises(wire.ProtocolError, match="ADDRESS_ORDER"):
        decode("functions", value)


def test_a_page_of_another_kind_is_refused():
    with pytest.raises(wire.ProtocolError):
        decode("exports", changed("exports", kind="imports"))
    value = reply("types")
    value["data_types"][0]["kind"] = "union"
    with pytest.raises(wire.ProtocolError):
        decode("types", value)


# Types.

def test_type_users_that_ran_out_of_time_are_not_all_users():
    value, unknown = decode("users")
    assert unknown == [] and value["total"] == len(value["functions"]) > 1
    # Upstream sets the two marks apart: out of time, and still truncated false.
    late, unknown = decode("users", changed("users", timed_out=True))
    assert late == value and unknown == [{"fact": "functions", "reason": "timed_out", "subject": "relay_ctx"}]
    # Two searches that were both cut must not look like one.
    field = decode("field_users", changed("field_users", timed_out=True))
    assert field.unknown == [{**unknown[0], "subject": "relay_ctx.rejected"}]
    # The order changes from call to call. The answer does not.
    rows = reply("users")["functions"]
    assert decode("users", changed("users", functions=rows[::-1])) == decode("users")
    # A row can then still be null.
    missing = changed("users", timed_out=True, functions=[*rows[1:], None])
    assert len(decode("users", missing).value["functions"]) == len(rows) - 1
    with pytest.raises(wire.ProtocolError):
        decode("users", {**missing, "timed_out": False})
    many = changed("users", truncated=True, total_functions=600)
    assert decode("users", many).unknown == [{**unknown[0], "reason": "upstream_cap"}]
    with pytest.raises(wire.ProtocolError, match="DUPLICATE_ADDRESS"):
        decode("users", changed("users", functions=[*rows[1:], rows[1]]))
    for change in ({"truncated": True}, {"total_functions": 600}, {"timeout_seconds": 40}, {"type_name": "RELAY_CTX"}):
        with pytest.raises(wire.ProtocolError):
            decode("users", changed("users", **change))
    with pytest.raises(wire.ProtocolError):
        decode("field_users", changed("field_users", field="accepted"))


@pytest.mark.parametrize("name,argument", [
    ("enum", "enum_name"), ("type_size", "type_name"), ("layout", "struct_name"), ("users", "type_name")])
def test_a_type_whose_name_differs_only_in_case_is_refused(name, argument):
    asked = SAMPLES[name]["arguments"][argument]
    with pytest.raises(wire.ProtocolError, match="IDENTITY_MISMATCH"):
        decode(name, **{argument: asked.swapcase()})


def test_type_details_that_disagree_are_refused():
    with pytest.raises(wire.ProtocolError, match="IDENTITY_MISMATCH"):
        decode("type_size", changed("type_size", path="/DWARF/relayd.h/other"))
    value = reply("enum")
    value["values"][1]["hex"] = "0x2"
    with pytest.raises(wire.ProtocolError):
        decode("enum", value)


# Memory, metadata and the token.

def test_a_short_memory_read_is_noticed():
    value, unknown = decode("memory")
    assert value == bytes.fromhex("7d28400000000000b006400000000000") and unknown == []
    value, unknown = decode("short_memory")
    assert len(value) == 7 and unknown == [{"fact": "data", "reason": "not_read", "address": "0x4002e7"}]
    for change in ({"length": 64}, {"hex": "00" * 7}, {"address": "004002e1"}):
        with pytest.raises(wire.ProtocolError):
            decode("short_memory", changed("short_memory", **change))
    with pytest.raises(wire.ProtocolError):
        decode("memory", length=8)


def test_metadata_does_not_pass_on_the_import_path():
    value, _ = decode("metadata", changed("metadata", executable_path="/private/place"))
    assert "/private/place" not in json.dumps(value) and value["function_count"] > 0
    with pytest.raises(ReaderError, match="PROGRAM_MISMATCH"):
        decode("metadata", changed("metadata", program_name="other"))


def test_the_token_of_a_versioned_file():
    value, _ = decode("token")
    assert value == {"token": reply("token")["token"]}
    value, _ = decode("token", changed("token", file_version=4))
    assert value["file_version"] == 4
    with pytest.raises(ReaderError, match="UNSAFE_WORKING_COPY"):
        decode("token", changed("token", unsaved_changes=True))


@pytest.mark.parametrize("part", [{"modification_number": 9}, {"epoch": "0"}, {"saved_time": 1}, {"token": "x"}])
def test_a_token_that_does_not_match_its_parts_is_refused(part):
    with pytest.raises(wire.ProtocolError):
        decode("token", changed("token", **part))


# One item that upstream refuses.

NO_FUNCTION = "Function not found: '{}' (no function at or containing that address, and no function has that name)"
GAVE_UP = ("No complete response for GET /{}: timed out. The request may still be running in Ghidra and was not "
           "retried.")


@pytest.mark.parametrize("name,text,gap", [
    ("pcode", "Decompilation failed for canary: Exception while decompiling 004002f0: process: timeout",
     {"fact": "basic_blocks", "reason": "timed_out", "address": "0x4002f0"}),
    ("pcode", "Decompilation failed for canary: timed out",
     {"fact": "basic_blocks", "reason": "timed_out", "address": "0x4002f0"}),
    ("pcode", "Decompilation failed for canary: Low-level Error: Bad instruction\n at r0x004002f0",
     {"fact": "basic_blocks", "reason": "decompile_failed", "address": "0x4002f0"}),
    ("pcode", "No HighFunction available for canary",
     {"fact": "basic_blocks", "reason": "decompile_failed", "address": "0x4002f0"}),
    ("pcode", NO_FUNCTION.format("0x4002f0"),
     {"fact": "basic_blocks", "reason": "no_function_at_address", "address": "0x4002f0"}),
    ("disassembly", NO_FUNCTION.format("0x4002f0"),
     {"fact": "function", "reason": "no_function_at_address", "address": "0x4002f0"}),
    ("text", NO_FUNCTION.format("0x4002f0"),
     {"fact": "instructions", "reason": "no_function_at_address", "address": "0x4002f0"}),
    ("calls", NO_FUNCTION.format("0x400cd0"),
     {"fact": "matches", "reason": "no_function_at_address", "address": "0x400cd0", "subject": "CALL"}),
    ("memory", "read memory failed: Unable to read bytes at ram:00402b70",
     {"fact": "data", "reason": "not_read", "address": "0x402b70"}),
    ("field_users", "Data type not found: relay_ctx",
     {"fact": "functions", "reason": "lookup_failed", "subject": "relay_ctx.rejected"}),
    ("type_size", "Data type not found: relay_ctx",
     {"fact": "size", "reason": "lookup_failed", "subject": "relay_ctx"}),
    ("layout", "Structure not found: relay_ctx",
     {"fact": "fields", "reason": "lookup_failed", "subject": "relay_ctx"}),
    ("layout", "Data type 'relay_ctx' is not a structure",
     {"fact": "fields", "reason": "lookup_failed", "subject": "relay_ctx"}),
    ("enum", "Enumeration not found: Elf_SectionHeaderType",
     {"fact": "values", "reason": "lookup_failed", "subject": "Elf_SectionHeaderType"}),
    ("enum", "Data type 'Elf_SectionHeaderType' is not an enumeration",
     {"fact": "values", "reason": "lookup_failed", "subject": "Elf_SectionHeaderType"}),
])
def test_an_item_that_upstream_refuses_is_a_gap_with_a_reason(name, text, gap):
    assert failed(name, text) == Reply(None, [gap])


@pytest.mark.parametrize("name,text", [
    # Another item than the one asked for, and a refusal that belongs to another route.
    ("pcode", NO_FUNCTION.format("0x4002f4")), ("memory", "read memory failed: Unable to read bytes at ram:00402b71"),
    ("layout", "Structure not found: other"), ("memory", "Data type not found: relay_ctx"),
    ("text", "Decompilation failed for main: timed out"),
    # Failures that are not about one item.
    ("operands", "search_instructions failed: java.io.IOException: No space left on device"),
    ("functions", "Error in /find_functions: java.io.EOFException: Buffer index too large (8191 > 8189)"),
    ("text", "Program not found: /relayd Available programs: canary"),
    ("text", "Function name 'canary' is ambiguous: it matches 2 functions (00100380, 00100680)."),
    # Close to what the bridge says when it gives up, but not its words.
    ("pcode", GAVE_UP.format("get_function_pcode?function=0x4002f0") + " Try again."),
    ("pcode", GAVE_UP.format("get_function_pcode").replace("GET", "POST")),
    ("pcode", "Request aborted before send for GET /get_function_pcode. The request may still be running in Ghidra "
              "and was not retried."),
    ("token", GAVE_UP.format("get_change_token?program=%2Frelayd")),
    ("token", NO_FUNCTION.format("0x4002f0")), ("pcode", "Decompilation failed for " + "a" * 10000), ("pcode", ""),
])
def test_every_other_failed_call_raises_without_its_text(name, text):
    with pytest.raises(wire.ProtocolError, match="^TOOL_ERROR$") as failure:
        failed(name, text)
    assert failure.value.reason == "mcp_tool_error" and failure.value.value is None


@pytest.mark.parametrize("name", [name for name in SAMPLES if name != "token"])
def test_the_bridge_giving_up_is_a_gap_on_every_route(name):
    """The words are recorded from the pinned bridge. The request in them is made up."""
    route, arguments = SAMPLES[name]["route"], SAMPLES[name]["arguments"]
    query = route + "?program=%2Frelayd"
    reply = failed(name, GAVE_UP.format(query))
    gap, = reply.unknown
    assert reply.value is None and (gap["fact"], gap["reason"]) == (ROUTES[route].fact, "bridge_gave_up")
    assert gap.get("address") == arguments.get("function", arguments.get("address"))
    # The request of a batch of 8,000 addresses is far longer than any other error text.
    assert failed(name, GAVE_UP.format(query + "&addresses=" + "0x400d60%2C" * 8000)) == reply


def test_a_refusal_counts_only_in_the_words_of_the_bridge():
    row = SAMPLES["layout"]
    for result in (block("Structure not found: relay_ctx", isError=True),
                   block("Error executing tool get_type_size: Structure not found: relay_ctx", isError=True),
                   block("", isError=True, content=[]), block("", isError=True, content=[SimpleNamespace(type="image")])):
        with pytest.raises(wire.ProtocolError, match="TOOL_ERROR"):
            research_routes.decode(row["route"], row["arguments"], result)


def test_a_reply_that_is_too_large_is_a_gap():
    large = block('"' + "a" * wire._MAX_BYTES + '"')
    for name, gap in (("pcode", {"fact": "basic_blocks", "address": "0x4002f0"}),
                      ("operands", {"fact": "matches", "subject": "0x2e"}),
                      ("data_items", {"fact": "items", "subject": "data_items"}), ("batch", {"fact": "function"})):
        row = SAMPLES[name]
        assert research_routes.decode(row["route"], row["arguments"], large) == Reply(
            None, [{**gap, "reason": "response_too_large"}])
    # Every route says what is then missing. Without the change token no answer can be used.
    assert {name for name, route in ROUTES.items() if route.fact is None} == {"get_change_token"}


# The reply as a whole.

@pytest.mark.parametrize("result,code", [
    (block("{}", isError=True), "TOOL_ERROR"), (block("{}", isError=None), "TOOL_ERROR"),
    (block("{}", content=[]), "INVALID_CONTENT"), (block("{}", structuredContent={}), "INVALID_CONTENT"),
    (block("{}", content=[SimpleNamespace(type="text", text="{}")] * 2), "INVALID_CONTENT"),
    (block("{}", content=[SimpleNamespace(type="image", text="{}")]), "INVALID_CONTENT"),
    (block('{"error": "canary"}'), "UPSTREAM_ERROR"), (block('{"success": false}'), "UPSTREAM_ERROR"),
    (block('{"a": 1, "a": 2}'), "DUPLICATE_KEY"), (block('{"a": NaN}'), "INVALID_JSON"),
    (block('{"a": "\\ud800"}'), "INVALID_JSON"), (block("nothing"), "INVALID_JSON"),
    (block("[" * 100000), "INVALID_JSON"), (block('"' + "a" * wire._MAX_BYTES + '"'), "RESPONSE_TOO_LARGE"),
])
def test_a_reply_that_is_not_one_good_value_is_refused(result, code):
    with pytest.raises(wire.ProtocolError, match=code) as failure:
        research_routes.decode("get_change_token", {"program": P}, result)
    assert "canary" not in str(failure.value)


# What may be sent.

@pytest.mark.parametrize("route,arguments", [
    # Without fields, upstream also decompiles. With include_disasm off, it drops disassembly without a word.
    ("get_functions", {"functions": "0x400d60"}),
    ("get_functions", {"functions": "0x400d60", "fields": "disassembly", "include_call_context": False,
                       "include_disasm": False}),
    ("get_functions", {"functions": "0x400d60", "fields": "refs", "include_call_context": False,
                       "include_disasm": False}),
    ("get_functions", {"functions": ",".join(hex(i) for i in range(21)), "fields": "signature",
                       "include_call_context": False, "include_disasm": False}),
    ("get_functions", {"functions": "0x1", "fields": "signature", "include_call_context": 0, "include_disasm": False}),
    # Without the decompiler's view, upstream lists other variables, and often none.
    ("get_functions", {"functions": "0x1", "fields": "signature,locals", "include_call_context": False,
                       "include_disasm": False}),
    # A name could be read as an address, as with add or dead.
    ("disassemble_function", {"address": "dead"}), ("get_function_pcode", {"function": "main", "granularity": "basic"}),
    ("get_function_pcode", {"function": "0x1", "granularity": "high"}),
    # The bridge drops an empty argument, which would widen the search to the whole program.
    ("search_instructions", {"mnemonic": "CALL", "function": "", "limit": 5}),
    ("search_instructions", {"operand_pattern": "0x2e", "limit": 50001}),
    ("search_strings", {"search_term": "(a+)+", "min_length": 1, "offset": 0, "limit": 5}),
    ("search_byte_patterns", {"pattern": "e10"}), ("search_byte_patterns", {"pattern": ""}),
    ("list_program_items", {"kind": "equates", "offset": 0, "limit": 5}),
    ("list_program_items", {"kind": "exports", "offset": 0, "limit": 0}),
    ("find_type_users", {"type_name": "a", "timeout_seconds": 40}),
    ("find_type_users", {"type_name": "a", "timeout_seconds": 20, "field": ""}),
    ("read_memory", {"address": "0x1", "length": 4097}), ("read_memory", {"address": "0x1", "length": True}),
    ("find_functions", {"offset": 0, "limit": 5, "sort_by": "name"}),
    ("get_xrefs_to", {"addresses": "0x1,0x1"}), ("get_change_token", {"dry_run": False}),
    ("decompile_function", {"address": "0x1"}), ("rename_function", {"old_name": "a", "new_name": "b"}),
])
def test_other_routes_and_shapes_are_refused_before_sending(route, arguments):
    assert not research_routes.allowed(route, {"program": P, **arguments})
    client = AsyncMock()
    with pytest.raises(ReaderError, match="BRIDGE_INCOMPATIBLE"):
        asyncio.run(transport.Upstream(client, None, research=True).read(route, program=P, **arguments))
    client.call_tool.assert_not_awaited()


def test_a_program_must_be_a_full_path_and_the_routes_need_the_flag():
    for arguments in ({}, {"program": ""}, {"program": "relayd"}):
        assert not research_routes.allowed("get_change_token", arguments)
    row, client = SAMPLES["token"], AsyncMock()
    client.call_tool.return_value = block(json.dumps(row["reply"]))
    with pytest.raises(ReaderError, match="BRIDGE_INCOMPATIBLE"):
        asyncio.run(transport.Upstream(client, None).read("get_change_token", program=P))
    client.call_tool.assert_not_awaited()
    value = asyncio.run(transport.Upstream(client, None, research=True).read("get_change_token", program=P))
    client.call_tool.assert_awaited_once_with("get_change_token", arguments={"program": P})
    assert value == decode("token")


# Startup.

def advertise(monkeypatch):
    """Advertise every route. The digests of these small made-up schemas replace the pinned ones."""
    tools = {}
    for name in {**transport.ROUTES, **transport.DATA_ROUTES, **ROUTES}:
        schema = {"type": "object", "properties": {
            key: {"type": "string", "default": ""} for key in {**transport.ROUTES, **transport.DATA_ROUTES}.get(name, ())}}
        tools[name] = SimpleNamespace(name=name, inputSchema=schema, annotations=SimpleNamespace(
            readOnlyHint=True, destructiveHint=False))
        if name in ROUTES:
            digest = hashlib.sha256(json.dumps(schema, sort_keys=True).encode()).hexdigest()
            monkeypatch.setitem(ROUTES, name, ROUTES[name]._replace(digest=digest))
    return tools


def discover(tools, **options):
    client = AsyncMock()
    client.list_tools.return_value = SimpleNamespace(tools=list(tools.values()), nextCursor=None)
    asyncio.run(transport.Upstream(client, None, **options).discover())


@pytest.mark.parametrize("name", ROUTES)
@pytest.mark.parametrize("fault", [
    "label", "destructive", "no_annotations", "dry_run", "default", "missing", "unpinned"])
def test_startup_stops_if_a_research_route_changed(name, fault, monkeypatch):
    tools = advertise(monkeypatch)
    discover(tools, research=True)
    tool = tools[name]
    if fault == "label":
        tool.annotations.readOnlyHint = False
    elif fault == "destructive":
        tool.annotations.destructiveHint = True
    elif fault == "no_annotations":
        tool.annotations = None
    elif fault == "dry_run":
        tool.inputSchema["properties"]["dry_run"] = {"type": "boolean", "default": True}
        digest = hashlib.sha256(json.dumps(tool.inputSchema, sort_keys=True).encode()).hexdigest()
        # Refused by name, so also after a careless update of the digest.
        monkeypatch.setitem(ROUTES, name, ROUTES[name]._replace(digest=digest))
    elif fault == "default":
        tool.inputSchema["properties"]["looks_new"] = {"type": "integer", "default": 32}
    elif fault == "missing":
        del tools[name]
    else:
        monkeypatch.setitem(ROUTES, name, ROUTES[name]._replace(digest="0" * 64))
    with pytest.raises(ReaderError, match="BRIDGE_INCOMPATIBLE"):
        discover(tools, research=True)
    # A default session that does not use this route starts as before.
    if fault != "missing" or name not in transport.ROUTES:
        discover(tools)
    if fault != "missing" or name not in {**transport.ROUTES, **transport.DATA_ROUTES}:
        discover(tools, with_data=True)


def test_a_pinned_digest_is_the_one_of_the_recorded_schema():
    text = ("Target program: its project path (/folder/name) or a name unique in the project; it is opened on first "
            "use. Omit it only when exactly one program is open.")
    schema = {"type": "object", "title": "get_change_tokenArguments", "properties": {
        "program": {"type": "string", "title": "Program", "default": "", "description": text}}}
    tool = SimpleNamespace(name="get_change_token", inputSchema=schema,
                           annotations=SimpleNamespace(readOnlyHint=True, destructiveHint=False))
    assert research_routes.pinned(tool)
    schema["properties"]["program"]["default"] = "/other"
    assert not research_routes.pinned(tool)


