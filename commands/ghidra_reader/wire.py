"""Read-only function inventory responses from Bethington Ghidra MCP 7.1.0."""

import json
import re


# The list of all data of a program with 600,000 items takes 57 MB. It comes at once, because Ghidra makes the whole list
# again for each part. A list that is larger than this comes in parts.
_MAX_BYTES = 128 * 1024 * 1024


_CUT_STATUS = {"partial", "incomplete", "truncated"}
_CUT_KEYS = ("truncated", "truncation")


class ProtocolError(ValueError):
    """The response cannot be used as evidence. Messages contain only fixed codes."""

    def __init__(self, *args, reason=None, value=None):
        super().__init__(*args)
        self.reason = reason
        # Set only for a reply that is valid apart from a top-level mark saying it
        # was cut short. The value has the marks removed. It is never complete.
        self.value = value
        # True if the bridge only stopped waiting, so that the work can still go on in Ghidra.
        self.unfinished = False

    @property
    def cut(self):
        return self.value is not None


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ProtocolError("DUPLICATE_KEY")
    return obj


def _check_object(obj):
    if type(obj) is not dict:
        raise ProtocolError("EXPECTED_OBJECT")
    status = obj.get("status", "")
    if type(status) is str and status.strip().casefold() == "timeout":
        raise ProtocolError("UPSTREAM_ERROR", reason="provider_timeout")
    if obj.get("error") is not None or obj.get("success", True) is not True:
        error = ProtocolError("UPSTREAM_ERROR")
        error.unfinished = _UNFINISHED in str(obj.get("error"))
        raise error
    if obj.get("isError", False) is not False or obj.get("errors"):
        raise ProtocolError("UPSTREAM_ERROR")
    if type(status) is not str:
        raise ProtocolError("UPSTREAM_ERROR", reason="invalid_response")
    if status.strip().casefold() in {
        "error", "failure", "failed", "partial", "incomplete", "cancelled", "canceled", "truncated",
    }:
        raise ProtocolError("UPSTREAM_ERROR", reason="provider_status")
    if obj.get("truncated", False) is not False or obj.get("truncation"):
        raise ProtocolError("TRUNCATED_RESULT")


def _check_tree(value, *, nested=False):
    # json.dumps otherwise accepts non-JSON input such as tuples and numeric keys.
    if type(value) is dict:
        try:
            _check_object(value)
        except ProtocolError as exc:
            # A mark inside a row cannot be fixed by asking for fewer rows.
            if nested and str(exc) in ("UPSTREAM_ERROR", "TRUNCATED_RESULT"):
                raise ProtocolError(str(exc), reason="nested_marker") from None
            raise
        for key, item in value.items():
            if type(key) is not str:
                raise ProtocolError("INVALID_JSON")
            _check_tree(item, nested=True)
    elif type(value) is list:
        for item in value:
            _check_tree(item, nested=True)
    elif value is not None and type(value) not in (str, int, float, bool):
        raise ProtocolError("INVALID_JSON")


def _bounded(text):
    if len(text) > _MAX_BYTES or len(text.encode("utf-8")) > _MAX_BYTES:
        raise ProtocolError("RESPONSE_TOO_LARGE")
    return text


def _top_cut(obj):
    """Return the error for a reply marked at its top level as cut short, else None."""
    status = obj.get("status", "")
    if type(status) is str and status.strip().casefold() in _CUT_STATUS:
        # Same code and reason as before. Only the attached value is new.
        return ProtocolError("UPSTREAM_ERROR", reason="provider_status")
    if obj.get("truncated", False) is not False or obj.get("truncation"):
        return ProtocolError("TRUNCATED_RESULT", reason="upstream_truncated")
    return None


def _canonical(obj):
    """Return the canonical text, a top-level cut error or None, and the checked body."""
    if type(obj) is not dict:
        raise ProtocolError("EXPECTED_OBJECT")
    if obj.keys() == {"result"} and type(obj["result"]) is str:
        raise ProtocolError("STRING_WRAPPER")
    cut = _top_cut(obj)
    body = obj
    if cut is not None:
        body = {key: value for key, value in obj.items() if key not in _CUT_KEYS}
        if cut.reason == "provider_status":
            del body["status"]
    # Any other mark, at the top or in a row, wins over the cut.
    _check_tree(body)
    text = _bounded(json.dumps(
        obj, sort_keys=True, allow_nan=False, ensure_ascii=False, separators=(",", ":")
    ))
    return text, cut, body


# How the bridge ends its message when it stops waiting for Ghidra.
_UNFINISHED = " in Ghidra and was not retried."


def _accepted(result):
    """Refuse a call that the bridge marks as failed, or that has no such mark at all."""
    flag = getattr(result, "isError", None)
    if flag is not False:
        error = ProtocolError("TOOL_ERROR", reason="mcp_tool_error" if flag is True else "invalid_envelope")
        error.unfinished = _UNFINISHED in error_text(result)
        raise error


def decode_result(result) -> dict:
    """Accept one object, with at most one equivalent legacy text block.

    A reply marked at its top level as cut short raises a ProtocolError
    whose value holds the rest of the reply. Callers that cannot use part
    of a reply let it propagate, as before.
    """
    _accepted(result)
    blocks = getattr(result, "content", None)
    structured = getattr(result, "structuredContent", None)
    if type(blocks) is not list or len(blocks) > 1 or (not blocks and structured is None):
        raise ProtocolError("INVALID_CONTENT")

    try:
        if not blocks:
            _, cut, body = _canonical(structured)
        else:
            block = blocks[0]
            text = getattr(block, "text", None)
            if getattr(block, "type", None) != "text" or type(text) is not str:
                raise ProtocolError("INVALID_CONTENT")
            decoded = json.loads(_bounded(text), object_pairs_hook=_unique_object)
            representation, cut, body = _canonical(decoded)
            if structured is not None:
                # Ordinary Python equality equates 1, 1.0 and True.
                other, cut, body = _canonical(structured)
                if other != representation:
                    raise ProtocolError("CONFLICTING_CONTENT")
    except ProtocolError:
        raise
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise ProtocolError("INVALID_JSON") from None
    if cut is not None:
        cut.value = body
        raise cut
    return body


def _finite(_):
    raise ProtocolError("INVALID_JSON")


def decode_value(result):
    """Return the JSON value of one reply, for a caller that checks every key itself.

    The value can be a list, and it can hold errors inside rows and marks
    that say it was cut short. The research decoders name each of those. A
    mark that says the whole call failed is refused here, as above. The
    pinned bridge sends one text block and no structured content.
    """
    _accepted(result)
    blocks = getattr(result, "content", None)
    if type(blocks) is not list or len(blocks) != 1 or getattr(result, "structuredContent", None) is not None:
        raise ProtocolError("INVALID_CONTENT")
    text = getattr(blocks[0], "text", None)
    if getattr(blocks[0], "type", None) != "text" or type(text) is not str:
        raise ProtocolError("INVALID_CONTENT")
    try:
        value = json.loads(_bounded(text), object_pairs_hook=_unique_object, parse_constant=_finite)
        # An escaped lone surrogate parses, but no client could be sent it.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except ProtocolError:
        raise
    except (ValueError, RecursionError):
        raise ProtocolError("INVALID_JSON") from None
    if type(value) is dict:
        _check_object({key: item for key, item in value.items() if key not in _CUT_KEYS})
    return value


def error_text(result):
    """Return the text of a failed call, to compare it with known texts, or "". Never pass it on."""
    blocks = getattr(result, "content", None)
    if getattr(result, "isError", None) is not True or type(blocks) is not list or len(blocks) != 1:
        return ""
    text = getattr(blocks[0], "text", None)
    return text if type(text) is str else ""


def _check_counts(response, **expected):
    _check_object(response)
    for field, count in expected.items():
        if type(response.get(field)) is not int or response[field] != count:
            raise ProtocolError("COUNTER_MISMATCH")


def _address(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-fA-F]+", value):
        raise ProtocolError("INVALID_ADDRESS")
    return int(value, 16)


def _function(row):
    _check_object(row)
    if type(row.get("name")) is not str or not row["name"].strip():
        raise ProtocolError("INVALID_NAME")
    return _address(row.get("address"))


def function_page(response, *, offset: int, limit: int, total: int) -> list[dict]:
    """Validate one address-sorted find_functions page against a known total."""
    if any(type(n) is not int for n in (offset, limit, total)):
        raise ProtocolError("INVALID_PAGE_REQUEST")
    if offset < 0 or not 1 <= limit <= 20 or total < 0:
        raise ProtocolError("INVALID_PAGE_REQUEST")
    size = min(limit, max(total - offset, 0))
    _check_counts(response, offset=offset, limit=limit, total=total, count=size)
    rows = response.get("functions")
    if type(rows) is not list or len(rows) != size:
        raise ProtocolError("INCOMPLETE_PAGE")
    previous = -1
    for row in rows:
        address = _function(row)
        if address <= previous:
            raise ProtocolError("ADDRESS_ORDER")
        if type(row.get("is_external")) is not bool or type(row.get("is_thunk")) is not bool:
            raise ProtocolError("INVALID_FLAGS")
        previous = address
    return rows


def function_details(response, addresses: list[str]) -> list[dict]:
    """Check get_functions against the original batch and restore request order."""
    if type(addresses) is not list or not 1 <= len(addresses) <= 20:
        raise ProtocolError("INVALID_BATCH_SIZE")
    size = len(addresses)
    if len({_address(address) for address in addresses}) != size:
        raise ProtocolError("DUPLICATE_ADDRESS")
    _check_counts(response, requested=size, count=size)
    items = response.get("functions")
    if type(items) is not dict or items.keys() != set(addresses):
        raise ProtocolError("INCOMPLETE_BATCH")
    rows = []
    for address in addresses:
        row = items[address]
        _function(row)
        if row["address"] != address or row.get("entry_point") != address:
            raise ProtocolError("IDENTITY_MISMATCH")
        for key in ("signature", "plate_comment"):
            if row.get(key) is not None and type(row[key]) is not str:
                raise ProtocolError("INVALID_DETAIL")
        rows.append(row)
    return rows
