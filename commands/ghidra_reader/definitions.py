"""Optional reads of saved listing entries and unambiguous C structure and union layouts."""

import hashlib
import json
import re
from posixpath import basename

from . import saved, wire
from .config import ReaderError, require
from .responses import FIELD_PAGE, response, shorten


TYPE_PAGE = 100
TYPE_MATCHES = 10000
# Upstream calls that nested member lookups may add to one struct_layout reply.
NESTED_CALLS = 64
_UPSTREAM_FIELD = {"name", "offset", "size", "type"}
# A member type label such as Inner, Inner[4] or Inner[2][3]. Pointers and bitfields never match.
_MEMBER = re.compile(r"([A-Za-z_][A-Za-z_0-9]{0,127})(?:\[[0-9]+\])*")
# Ghidra names a bitfield type <base>:<declared bits>, for example uint:3.
_BITS = re.compile(r"(?<!:):(0|[1-9][0-9]{0,2})\Z")


class _Spent(Exception):
    """The nested lookups of this reply used their upstream calls."""


class _Budget:
    def __init__(self, calls):
        self.left = calls

    def need(self, calls):
        if calls > self.left:
            raise _Spent

    def spend(self):
        self.need(1)
        self.left -= 1


def _page(reply, key, path, offset, limit):
    require(reply["program"] == basename(path), "PROGRAM_MISMATCH")
    rows, total = reply[key], reply["total"]
    require(type(total) is int and 0 <= total <= 2147483647
            and type(rows) is list and all(type(row) is dict for row in rows)
            and saved.count(reply["offset"], offset) and saved.count(reply["limit"], limit)
            and saved.count(reply["count"], len(rows)) and len(rows) == min(limit, max(0, total - offset)))
    return rows, total


async def listing(client, source, previous, offset, limit, *, local=False):
    """Validate one bounded page against the address cursors from the previous page.

    Each block keeps one cursor: the highest address read in it. A cursor is
    keyed by a fixed-size digest of the block name, so a chain can cross any
    number of blocks. A chain that restarts at another offset starts afresh.
    """
    path = source["program_path"]
    page = await client.call("list_program_items", program=path, kind="data_items", offset=offset, limit=limit)
    rows, total = _page(page, "items", path, offset, limit)
    require(page["kind"] == "data_items")
    if previous is not None:
        require(previous[0] == total)
    end = offset + len(rows)
    result = response("defined_data", [shorten(row, "block", "label", "type") for row in rows], source=source, page={
        "offset": offset, "limit": limit, "returned": len(rows), "total": total,
        "next_offset": end if end < total else None,
    }, local=local)
    # Update the cursors in place, so a page costs only its own rows. If the
    # page fails, put back the few cursors it touched.
    cursors = previous[2] if previous is not None and previous[1] == offset else {}
    undo = {}
    try:
        for row in rows:
            key = hashlib.blake2b(row["block"].encode("utf-8", "surrogatepass"), digest_size=16).digest()
            address = int(row["address"], 16)
            require(address > cursors.get(key, -1))
            undo.setdefault(key, cursors.get(key))
            cursors[key] = address
    except BaseException:
        for key, address in undo.items():
            if address is None:
                del cursors[key]
            else:
                cursors[key] = address
        raise
    return result, (total, end, cursors)


async def _candidates(client, path, name, kind="", budget=None):
    """Page the whole name search and keep every case-folded exact match of the kind, or of any kind."""
    found, offset, total = [], 0, None
    # A nested lookup must be able to finish one search within one reply's budget.
    bound = TYPE_MATCHES if budget is None else min(TYPE_MATCHES, NESTED_CALLS * TYPE_PAGE)
    while total is None or offset < total:
        if budget is not None:
            budget.spend()
        reply = await client.call("find_data_types", program=path, pattern=name, kind=kind,
                                  offset=offset, limit=TYPE_PAGE)
        rows, count = _page(reply, "data_types", path, offset, TYPE_PAGE)
        # The search is a substring match. Bound the number of calls before paging.
        require(count <= bound, "TYPE_MATCH_LIMIT")
        require(total in (None, count))
        if total is None and budget is not None:
            # Stop before paging a search that cannot finish in what is left.
            budget.need(-(-count // TYPE_PAGE) - 1)
        total = count
        require(all(type(row["name"]) is str and row["name"].strip() for row in rows))
        found += [row for row in rows if row["name"].casefold() == name.casefold()]
        offset += len(rows)
    return found


async def _search(client, path, cache, name, kind="", budget=None):
    # A handle reads one saved revision, so a completed search stays valid.
    key = ("search", name) if not kind else ("search", name, kind)
    if key not in cache:
        cache[key] = await _candidates(client, path, name, kind, budget)
    return cache[key]


def _type_path(match, name):
    category = match["category"]
    require(type(category) is str and category.startswith("/") and (category == "/" or not category.endswith("/"))
            and match["path"] == category.rstrip("/") + "/" + name)
    return match["path"]


async def _structure(client, path, name, size):
    data = await client.call("get_struct_layout", program=path, struct_name=name)
    require(data["program"] == basename(path), "PROGRAM_MISMATCH")
    require(data["name"] == name and saved.count(size, data["size"]) and type(data["fields"]) is list)
    return data


def _members(fields, size):
    """Name, check and group the upstream members. Keep the upstream key order of ordinary rows."""
    rows, previous = [], 0
    for field in fields:
        require(type(field) is dict and field.keys() <= _UPSTREAM_FIELD and {"offset", "size", "type"} <= field.keys())
        offset, width = field["offset"], field["size"]
        require(type(offset) is int and type(width) is int and previous <= offset and 0 <= width
                and offset + width <= size)
        previous = offset
        rows.append(dict(field))
    # Ghidra omits or blanks the name of an unnamed member. It keeps real names unique.
    blank = [row.get("name") is None or (type(row["name"]) is str and not row["name"].strip()) for row in rows]
    used = [row["name"] for row, unnamed in zip(rows, blank) if not unnamed]
    require(len(used) == len(set(used)))
    used = set(used)
    for row in (row for row, unnamed in zip(rows, blank) if unnamed):
        stem = name = f"field_0x{row['offset']:x}"
        number = 0
        while name in used:
            number += 1
            name = f"{stem}_{number}"
        used.add(name)
        row["name"] = name
        row["unnamed"] = True
    # Members that start together or share bytes (bitfields, overlays, zero-size
    # members) are alternative views of one byte range.
    group, start, end = [], 0, 0
    for row in rows + [None]:
        if row is not None and group and (row["offset"] < end or row["offset"] == start):
            group.append(row)
            end = max(end, row["offset"] + row["size"])
            continue
        for member in group:
            if len(group) > 1:
                member["view"] = {"offset": start, "size": end - start, "members": len(group)}
            # The width is in the type label. The bridge does not send the bit position.
            found = _BITS.search(member["type"]) if type(member["type"]) is str else None
            width = int(found.group(1)) if found else None
            if width is not None and width > 8 * member["size"]:
                width = None
            if len(group) > 1 or width is not None:
                member["bit_offset"], member["bit_size"] = None, width
        if row is not None:
            group, start, end = [row], row["offset"], row["offset"] + row["size"]
    return rows


def _unknown(reason):
    return {"kind": "unknown", "type_path": None, "children": None, "reason": reason}


async def _typedef(client, path, cache, name, budget):
    """A typedef may name a structure. The bridge does not report its target, so only say it is one."""
    try:
        found = [row for row in await _search(client, path, cache, name, "typedef", budget) if row["name"] == name]
    except ReaderError as exc:
        if str(exc) != "TYPE_MATCH_LIMIT":
            raise
        return None
    if not found:
        return None
    type_path = _type_path(found[0], name) if len(found) == 1 else None
    return {"kind": "typedef", "type_path": type_path, "children": None, "reason": "target_not_reported"}


async def _resolve(client, path, cache, name, budget):
    """Describe a member's type if it is a structure, union or typedef."""
    try:
        # Built-in names are common and match many types. Search structures and
        # unions first; only an exact hit needs the search of every kind.
        if not [row for kind in ("struct", "union")
                for row in await _search(client, path, cache, name, kind, budget) if row["name"] == name]:
            return await _typedef(client, path, cache, name, budget)
        found = await _search(client, path, cache, name, budget=budget)
    except ReaderError as exc:
        if str(exc) != "TYPE_MATCH_LIMIT":
            raise
        return _unknown("match_limit")
    if len(found) > 1:
        return {"kind": "ambiguous", "type_path": None, "children": None}
    require(found and found[0]["name"] == name and found[0]["kind"] in ("struct", "union"))
    match, = found
    type_path = _type_path(match, name)
    if match["kind"] == "union":
        return {"kind": "union", "type_path": type_path, "children": None}
    budget.spend()
    data = await _structure(client, path, name, match["size"])
    return {"kind": "struct", "type_path": type_path, "children": len(data["fields"])}


def _failed(exc):
    """An error in one answered reply about a member type: the errors that keep the session elsewhere.

    Timeouts, lost connections and identity errors are not. They still end the session.
    """
    if isinstance(exc, wire.ProtocolError):
        return exc.reason != "provider_timeout"
    if isinstance(exc, ReaderError):
        return str(exc) == "INCONSISTENT_RESULT"
    return isinstance(exc, (ValueError, KeyError, IndexError, TypeError, AttributeError))


async def _nested(client, path, cache, program_id, rows):
    annotated, budget, waiting = [], _Budget(NESTED_CALLS), set()
    for row in rows:
        member = _MEMBER.fullmatch(row["type"]) if type(row["type"]) is str else None
        if member is None:
            annotated.append(row)
            continue
        name = member.group(1)
        info = cache.get(("member", name), False)
        if info is False and name in waiting:
            info = _unknown("lookup_budget")
        elif info is False:
            try:
                info = cache["member", name] = await _resolve(client, path, cache, name, budget)
            except _Spent:
                # Not cached: the same call again continues where this one stopped.
                waiting.add(name)
                info = _unknown("lookup_budget")
            except Exception as exc:
                if not _failed(exc):
                    raise
                info = cache["member", name] = _unknown("lookup_failed")
        if info is None:
            annotated.append(row)
            continue
        call = None
        if info["kind"] in ("struct", "union"):
            call = {"tool": "struct_layout", "arguments": {"program_id": program_id, "name": name}}
        annotated.append({**row, "nested": {**info, "next": call}})
    return annotated


def _digest(record):
    text = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


async def layout(client, source, name, *, program_id, cache, cursor=None, nested=False, local=False):
    # The upstream layout route only accepts a short name. Never use a first
    # match when the type inventory could contain another exact definition.
    path = source["program_path"]
    candidates = await _search(client, path, cache, name)
    if not candidates:
        return response("struct_layout", [], source=source, local=local)
    require(len(candidates) == 1, "AMBIGUOUS_TYPE")
    match, = candidates
    require(match["name"] == name and match["kind"] in ("struct", "union"), "UNSUPPORTED_TYPE")
    type_path = _type_path(match, name)
    if match["kind"] == "union":
        # The bridge lays out structures only. Say what is missing instead of refusing.
        # Its type-size route reports alignment, but this reader does not call it.
        record = {"name": name, "size": match["size"], "alignment": None, "fields": [], "type_path": type_path,
                  "type_kind": "union", "unknown": [{"fact": "members", "reason": "not_reported_by_bridge"},
                                                    {"fact": "alignment", "reason": "not_read"}]}
    else:
        data = await _structure(client, path, name, match["size"])
        record = {key: data[key] for key in ("name", "size", "alignment")}
        record.update(fields=_members(data["fields"], data["size"]), type_path=type_path)
    rows = record["fields"]
    stamp = _digest(record)
    start = 0
    if cursor is not None:
        position, _, check = cursor.partition(".")
        require(check == stamp, "CURSOR_STALE")
        start = int(position)
        require(start < len(rows), "INVALID_ARGUMENTS")
    chosen = rows[start:start + FIELD_PAGE]
    if nested:
        # The budget counts upstream calls, so use the client below the splitter:
        # a cut nested reply is a failed lookup, not many smaller calls.
        chosen = await _nested(client.client, path, cache, program_id, chosen)
    chosen = [shorten(row, "type") for row in chosen]
    page = None
    if cursor is not None or len(rows) > FIELD_PAGE:
        end = start + len(chosen)
        page = {"offset": start, "returned": len(chosen), "total": len(rows),
                "next_cursor": f"{end}.{stamp}" if end < len(rows) else None}
    # The record itself says whether it holds the whole layout, so a caller that
    # ignores page cannot read one page as the whole structure. Union members are unknown.
    union = record.get("type_kind") == "union"
    return response("struct_layout", [{**record, "fields": chosen, "field_total": None if union else len(rows),
                                       "fields_complete": not union and len(chosen) == len(rows)}],
                    source=source, page=page, local=local)
