"""Exercise the protocol boundary using synthetic metadata and no running server."""

import json
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import wire


def result(obj=None, *texts, error=False):
    return SimpleNamespace(
        structuredContent=obj, isError=error,
        content=[SimpleNamespace(type="text", text=text) for text in texts],
    )


def test_one_logical_object():
    data = {"name": "alpha", "flags": [True, False]}
    text = '{"flags":[true,false], "name":"alpha"}'
    for response in (result(data), result(None, text), result(data, text)):
        assert wire.decode_result(response) == data


@pytest.mark.parametrize("response", [
    result(), result([]), result(None, "[]"), result(None, '"{}"'), result(None, "not JSON"),
    result(None, "{}", "{}"), result({}, "extra"), result({"x": 1}, '{"x":true}'),
    result({"x": 1.0}, '{"x":1}'), result(None, '{"a":{"b":1,"b":1}}'),
    result(None, '{"n":NaN}'), result(None, '{"n":1e999}'), result({"n": float("inf")}),
    result({"x": (1,)}), result({1: "x"}), result({"success": 1}), result({"truncated": 0}),
    result({"rows": [{"error": "failed"}]}), result({"truncation": {"omitted": 1}}),
    result({"status": "error"}), result({"result": "{}"}), result({}, None),
])
def test_invalid_or_conflicting_content(response):
    with pytest.raises(wire.ProtocolError):
        wire.decode_result(response)


@pytest.mark.parametrize("marks,code,reason", [
    ({"truncated": True}, "TRUNCATED_RESULT", "upstream_truncated"),
    ({"truncation": {"omitted": 2}}, "TRUNCATED_RESULT", "upstream_truncated"),
    ({"status": " Partial "}, "UPSTREAM_ERROR", "provider_status"),
    ({"status": "incomplete", "truncated": True}, "UPSTREAM_ERROR", "provider_status"),
])
def test_top_level_cut_keeps_its_code_and_hands_back_the_rest(marks, code, reason):
    body = {"rows": [{"name": "alpha"}], "count": 1}
    text = json.dumps({**body, **marks})
    for response in (result({**body, **marks}), result(None, text), result({**body, **marks}, text)):
        with pytest.raises(wire.ProtocolError) as exc:
            wire.decode_result(response)
        assert (str(exc.value), exc.value.reason) == (code, reason)
        assert exc.value.cut and exc.value.value == body


@pytest.mark.parametrize("response", [
    result({"truncated": True, "error": "x"}), result({"truncated": True, "rows": [{"truncated": True}]}),
    result({"status": "partial", "isError": True}), result({"rows": [{"truncated": True}]}),
    result({"status": "error"}), result({"truncated": True}, '{"truncated":true,"x":1}'),
])
def test_other_marks_win_over_a_cut(response):
    with pytest.raises(wire.ProtocolError) as exc:
        wire.decode_result(response)
    assert not exc.value.cut


def test_tool_failure_wins_without_echoing_diagnostics():
    response = result({"ok": True}, "diagnostic" * 1000, error=True)
    with pytest.raises(wire.ProtocolError) as exc:
        wire.decode_result(response)
    assert str(exc.value) == "TOOL_ERROR"


def test_reject_non_text_block_even_with_structured_data():
    response = result({}, "{}")
    response.content[0].type = "image"
    with pytest.raises(wire.ProtocolError):
        wire.decode_result(response)


def test_response_limit_counts_encoded_bytes(monkeypatch):
    monkeypatch.setattr(wire, "_MAX_BYTES", 10)
    for response in (result({"x": "éé"}), result(None, '{"x":"éé"}')):
        with pytest.raises(wire.ProtocolError, match="RESPONSE_TOO_LARGE"):
            wire.decode_result(response)


def row(address):
    return {"address": address, "name": "alpha", "is_external": False, "is_thunk": False}


def page(*addresses):
    return {"offset": 0, "total": 2, "limit": 2, "count": 2,
            "functions": [row(a) for a in addresses]}


@pytest.mark.parametrize(("offset", "addresses"), [
    (0, ["f", "10"]), (2, ["11"]), (3, []), (4, []),
])
def test_numeric_order_short_final_page_and_exhaustion(offset, addresses):
    request = {"offset": offset, "limit": 2, "total": 3}
    reply = {**page(*addresses), **request, "count": len(addresses)}
    assert wire.function_page(reply, **request) == reply["functions"]


@pytest.mark.parametrize("changes", [
    {"offset": False}, {"offset": 1}, {"limit": 1}, {"total": 3}, {"count": 1}, {"status": " PARTIAL "},
    {"count": 2.0}, {"limit": 2.0}, {"total": 2.0},
    {"functions": [row("f")]}, {"functions": [row("f"), row("0F")]},
    {"functions": [row("10"), row("f")]}, {"functions": [row("f"), row("ram:10")]},
    {"functions": [row("f"), {**row("10"), "is_thunk": 0}]}, {"truncated": True},
])
def test_drift_and_malformed_pages(changes):
    with pytest.raises(wire.ProtocolError):
        wire.function_page({**page("f", "10"), **changes}, offset=0, limit=2, total=2)


@pytest.mark.parametrize("changes", [{"offset": False}, {"limit": 0}, {"limit": 21}, {"total": -1}])
def test_bad_page_request(changes):
    request = {"offset": 0, "limit": 2, "total": 2}
    with pytest.raises(wire.ProtocolError):
        wire.function_page(page("f", "10"), **{**request, **changes})


def batch(addresses):
    return {
        "count": len(addresses), "requested": len(addresses),
        "functions": {a: {"name": "alpha", "address": a, "entry_point": a} for a in reversed(addresses)},
    }


def test_missing_entry_point_is_not_inferred_from_the_request():
    reply = batch(["a"])
    del reply["functions"]["a"]["entry_point"]
    with pytest.raises(wire.ProtocolError):
        wire.function_details(reply, ["a"])


def test_restore_original_order_at_batch_limit():
    addresses = [f"{i:04x}" for i in range(20)]
    reply = batch(addresses)
    assert [r["address"] for r in wire.function_details(reply, addresses)] == addresses
    with pytest.raises(wire.ProtocolError):
        wire.function_details(reply, addresses + ["ffff"])


@pytest.mark.parametrize("changes", [
    {"requested": True}, {"count": True}, {"truncated": True}, {"requested": 2},
    {"functions": {}}, {"functions": {"a": {}, "b": {}}}, {"functions": [row("a")]},
])
def test_counts_and_keys_must_match_the_request(changes):
    with pytest.raises(wire.ProtocolError):
        wire.function_details({**batch(["a"]), **changes}, ["a"])


@pytest.mark.parametrize("changes", [
    {"name": " "}, {"address": "a"}, {"entry_point": "a"},
    {"signature": {}}, {"plate_comment": []}, {"status": "ERROR"}, {"status": "TrUncAtEd"},
    {"truncated": True}, {"error": "unavailable"}, {"success": False},
])
def test_bad_detail_invalidates_whole_batch(changes):
    reply = batch(["a", "b"])
    reply["functions"]["b"].update(changes)
    with pytest.raises(wire.ProtocolError):
        wire.function_details(reply, ["a", "b"])


def test_complete_looking_rows_cannot_hide_a_failure():
    reply = batch(["a"])
    reply["functions"]["a"]["status"] = " ERROR "
    with pytest.raises(wire.ProtocolError, match="UPSTREAM_ERROR"):
        wire.decode_result(result(reply))


@pytest.mark.parametrize("addresses", [[], ["a", "a"], ["a", "0A"]])
def test_empty_or_duplicate_requests(addresses):
    with pytest.raises(wire.ProtocolError):
        wire.function_details(batch(addresses), addresses)
