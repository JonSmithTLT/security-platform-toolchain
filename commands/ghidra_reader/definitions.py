"""Optional reads of saved listing entries and unambiguous C structure layouts."""

import hashlib
from posixpath import basename

from . import saved
from .config import require
from .responses import response


def _page(reply, key, path, offset, limit):
    require(reply["program"] == basename(path), "PROGRAM_MISMATCH")
    rows, total = reply[key], reply["total"]
    require(type(total) is int and 0 <= total <= 2147483647
            and type(rows) is list and all(type(row) is dict for row in rows)
            and saved.count(reply["offset"], offset) and saved.count(reply["limit"], limit)
            and saved.count(reply["count"], len(rows)) and len(rows) == min(limit, max(0, total - offset)))
    return rows, total


async def listing(client, source, previous, offset, limit):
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
    result = response("defined_data", rows, source=source, page={
        "offset": offset, "limit": limit, "returned": len(rows), "total": total,
        "next_offset": end if end < total else None,
    })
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


async def layout(client, source, name):
    # The upstream layout route only accepts a short name. Never use a first
    # match when the type inventory could contain another exact definition.
    path = source["program_path"]
    page = await client.call("find_data_types", program=path, pattern=name, offset=0, limit=100)
    rows, total = _page(page, "data_types", path, 0, 100)
    require(total == len(rows), "TYPE_MATCH_LIMIT")
    require(all(type(row["name"]) is str and row["name"].strip() for row in rows))
    candidates = [row for row in rows if row["name"].casefold() == name.casefold()]
    if not candidates:
        return response("struct_layout", [], source=source)
    require(len(candidates) == 1, "AMBIGUOUS_TYPE")
    match, = candidates
    require(match["name"] == name and match["kind"] == "struct", "UNSUPPORTED_TYPE")
    category = match["category"]
    require(type(category) is str and category.startswith("/") and (category == "/" or not category.endswith("/"))
            and match["path"] == category.rstrip("/") + "/" + name)
    data = await client.call("get_struct_layout", program=path, struct_name=name)
    require(data["program"] == basename(path), "PROGRAM_MISMATCH")
    require(data["name"] == name and saved.count(match["size"], data["size"]))
    require(type(data["fields"]) is list and 1 <= len(data["fields"]) <= 256, "UNSUPPORTED_LAYOUT")
    record = {key: data[key] for key in ("name", "size", "alignment", "fields")}
    return response("struct_layout", [{**record, "type_path": match["path"]}], source=source)
