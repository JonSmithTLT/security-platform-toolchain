"""Ask again in smaller pieces when the bridge cuts a reply short or it is too large."""

from contextlib import contextmanager
from contextvars import ContextVar

from . import wire


# Upstream routes paged by offset and limit, and the key that holds their rows.
PAGED = {"find_functions": "functions", "list_program_items": "items", "find_data_types": "data_types"}
# The bridge answers at most 20 addresses per get_functions call.
BATCH = 20
# True while the call in flight can still be asked again in smaller pieces.
_splittable = ContextVar("rebatch_splittable", default=False)
# True while the caller can use a list that upstream cut short as it is.
_keepable = ContextVar("rebatch_keepable", default=False)


def _smaller_helps(exc):
    return isinstance(exc, wire.ProtocolError) and (exc.cut or str(exc) == "RESPONSE_TOO_LARGE")


def will_split(exc):
    """True if the splitter will ask again in smaller pieces after this error.

    Such an error is not a failure of the read. The progress journal and the
    diagnostic report use this to keep it out of their failure records.
    """
    return _splittable.get() and _smaller_helps(exc)


@contextmanager
def keeping():
    """Mark a call whose reply, if cut short, the caller uses as an incomplete list."""
    token = _keepable.set(True)
    try:
        yield
    finally:
        _keepable.reset(token)


def will_keep(exc):
    """True if the caller will use this cut reply as an incomplete list.

    The caller can still fail on it later, for example when a name it
    needs is missing from the list. Only then is it a failure.
    """
    return _keepable.get() and isinstance(exc, wire.ProtocolError) and exc.cut


def _int(value, expected):
    return type(value) is int and value == expected


def _require(condition):
    if not condition:
        raise wire.ProtocolError("INCOMPLETE_PAGE")


class Smaller:
    """Wrap an upstream client. The caller still gets one complete reply per request.

    A paged route is asked again in pieces of 20 rows or fewer, halving down
    to one row. A get_functions batch is split in halves down to one address.
    The pieces are checked against each other before they are joined. A cut
    reply that cannot be split further raises its original error.
    """

    def __init__(self, client):
        self.client = client

    def project_url(self, repository):
        return self.client.project_url(repository)

    async def call(self, tool, /, **arguments):
        if tool in PAGED:
            return await self._page(tool, arguments)
        if tool == "get_functions":
            return await self._batch(arguments)
        return await self.client.call(tool, **arguments)

    async def _ask(self, tool, arguments, splittable):
        token = _splittable.set(splittable)
        try:
            return await self.client.call(tool, **arguments)
        finally:
            _splittable.reset(token)

    async def _page(self, tool, arguments):
        start, limit = arguments["offset"], arguments["limit"]
        splittable = type(limit) is int and type(start) is int and limit >= 2
        try:
            return await self._ask(tool, arguments, splittable)
        except wire.ProtocolError as exc:
            if not (splittable and _smaller_helps(exc)):
                raise
        size = BATCH if limit > BATCH else limit // 2
        key, rows, first = PAGED[tool], [], None
        for offset in range(start, start + limit, size):
            part = min(size, start + limit - offset)
            reply = await self._page(tool, {**arguments, "offset": offset, "limit": part})
            first = first or reply
            items, total = reply.get(key), first.get("total")
            _require(type(items) is list and type(total) is int and _int(reply.get("total"), total)
                     and reply.get("program") == first.get("program") and reply.get("kind") == first.get("kind")
                     and _int(reply.get("offset"), offset) and _int(reply.get("limit"), part)
                     and _int(reply.get("count"), len(items)) and len(items) == min(part, max(0, total - offset)))
            rows.extend(items)
            if offset + part >= total:
                break
        return {**first, key: rows, "offset": start, "limit": limit, "count": len(rows)}

    async def _batch(self, arguments):
        listed = arguments["functions"]
        addresses = listed.split(",") if type(listed) is str else []
        splittable = len(addresses) >= 2
        try:
            return await self._ask("get_functions", arguments, splittable)
        except wire.ProtocolError as exc:
            if not (splittable and _smaller_helps(exc)):
                raise
        half = len(addresses) // 2
        merged, first = {}, None
        for part in (addresses[:half], addresses[half:]):
            reply = await self._batch({**arguments, "functions": ",".join(part)})
            first = first or reply
            items = reply.get("functions")
            _require(type(items) is dict and items.keys() == set(part) and not merged.keys() & items.keys()
                     and _int(reply.get("requested"), len(part)) and _int(reply.get("count"), len(part))
                     and reply.get("program") == first.get("program"))
            merged.update(items)
        return {**first, "functions": merged, "requested": len(addresses), "count": len(merged)}
