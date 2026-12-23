"""Field helpers for qa-protocol campaign scripts: boundary values, tried first, by default.

A campaign script describes a protocol with boofuzz blocks. boofuzz's own libraries already carry the extreme
values that matter (0, min, max and off-by-ones for integers; empty and very long for strings), but two things
stop a plain script from using them well:

- A length-prefixed field built as ``s_size`` + ``s_string`` always renders the *true* length of its content, so
  it can never send a genuinely empty field, an oversized length, or a length/content mismatch. Those are the
  shapes that break real parsers (an empty MQTT topic is CVE-2021-34432), so a plain fuzzed string misses them.
- boofuzz is depth-first and does not guarantee the extremes come first.

These helpers give a campaign two length-aware, extremes-first primitives -- :class:`BoundedText` and
:class:`BoundedInt` -- reached through ``ctx`` (``ctx.text(...)`` / ``ctx.integer(...)``) so the script stays a
single file that imports only boofuzz and the standard library. Each primitive renders its own bytes, so it can
emit the extremes a ``s_size`` pair cannot, and it yields them before its ordinary fuzz values. SPT also uses the
marker these primitives carry to run every field's extremes first across the whole campaign (the boundary first
pass) and to warn about a length-prefixed field written without the helper.

The module imports only boofuzz and the standard library, so a campaign may import it too if it is on the path;
the normal route is ``ctx``.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Iterator

# boofuzz is imported at module load, but this module is also imported where boofuzz is absent or stubbed (the
# offline tests launch qa_protocol against a minimal fake boofuzz). The classes below subclass Fuzzable, so it
# must resolve to *something* at class-definition time; the rest of the symbols are only touched by install() and
# unhelpered_length_prefixes(), which run under a real boofuzz. Fall back to harmless placeholders otherwise.
try:
    from boofuzz import blocks
    from boofuzz.blocks import Size
    from boofuzz.fuzzable import Fuzzable
    from boofuzz.primitives import String
except Exception:  # pragma: no cover - only the offline fakes lack these
    blocks = None  # type: ignore[assignment]
    Fuzzable = object  # type: ignore[assignment,misc]

    class _Unavailable:  # a type nothing is an instance of, so isinstance checks simply find nothing
        pass

    Size = String = _Unavailable  # type: ignore[assignment,misc]

# The marker SPT looks for. A primitive that carries it is length-aware and lists its own extreme values, so the
# boundary first pass asks it which of its mutations are the extremes instead of guessing.
BOUNDED_ATTR = "spt_bounded"

# How many non-UTF-8 / format-string boundary values every text field tries.
_TEXT_BOUNDARIES = (
    b"",                      # empty: the field is absent (CVE-2021-34432 for an MQTT topic)
    b"\x00",                  # a single NUL
    b"\xff\xfe\xff\xfe",      # not valid UTF-8
    b"%n%n%n%n",              # a format string
    b"/" * 256,               # a long path-like value, still inside a 1-byte length's reach when wrapped
)


def _to_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", "surrogatepass")
    raise TypeError(f"expected str or bytes, got {type(value).__name__}")


class BoundedText(Fuzzable):
    """A length-prefixed text field that renders its own ``length_bytes``-byte big/little-endian length.

    It yields, extremes first: an empty field; the longest content the length can describe; an oversized length
    with short content (a mismatch / huge positive length); a truncated length (says N, sends nothing); a few
    non-text boundary values; then boofuzz's ordinary string library (each capped to the length's reach and given
    its true length), so the field is still fuzzed broadly. ``encode`` is the identity: the mutations are the
    whole field, prefix included.
    """

    def __init__(self, name: str, valid: Any = b"", *, length_bytes: int = 2, endian: str = ">",
                 deep: bool = True, fuzzable: bool = True) -> None:
        self.length_bytes = length_bytes
        self.endian = endian
        self.valid = _to_bytes(valid)
        self.deep = deep
        self.max_content = (1 << (8 * length_bytes)) - 1
        super().__init__(name=name, default_value=self._framed(self.valid), fuzzable=fuzzable)

    def _len(self, n: int) -> bytes:
        return n.to_bytes(self.length_bytes, "big" if self.endian == ">" else "little")

    def _framed(self, content: bytes) -> bytes:
        content = content[: self.max_content]
        return self._len(len(content)) + content

    def _extremes(self) -> Iterator[bytes]:
        yield self._len(0)                                   # empty
        yield self._framed(b"A" * self.max_content)          # longest content the length can hold
        yield self._len(self.max_content) + b"AAAA"          # length says max, content is tiny (mismatch)
        yield self._len(8)                                   # length says 8, no content (truncated)
        for boundary in _TEXT_BOUNDARIES:
            yield self._framed(boundary)

    def _library(self) -> Iterator[bytes]:
        if not self.deep:
            return
        seen: set[bytes] = set()
        for value in String(name="_spt_tmp", default_value="").mutations(""):
            if callable(value):
                continue
            raw = _to_bytes(value)[: self.max_content]
            if raw in seen:
                continue
            seen.add(raw)
            yield self._framed(raw)

    def mutations(self, default_value: Any) -> Iterator[bytes]:  # noqa: ARG002 - framework signature
        yield from self._extremes()
        yield from self._library()

    def num_mutations(self, default_value: Any = None) -> int:  # noqa: ARG002
        return sum(1 for _ in self.mutations(None))

    def extreme_count(self) -> int:
        """How many leading mutations are the boundary values (used by the first pass)."""
        return sum(1 for _ in self._extremes())


setattr(BoundedText, BOUNDED_ATTR, True)


class BoundedInt(Fuzzable):
    """A fixed-width integer field that yields extremes first: 0, 1, max, max-1, min, min+1 (and -1 when signed),
    then a small ordinary set. ``width`` is in bytes; ``signed`` and ``endian`` say how it is packed. ``encode`` is
    the identity: the mutations are the packed bytes."""

    def __init__(self, name: str, width: int, valid: int = 0, *, signed: bool = False, endian: str = ">",
                 fuzzable: bool = True) -> None:
        self.width = width
        self.signed = signed
        self.endian = endian
        self.valid = valid
        super().__init__(name=name, default_value=self._pack(valid), fuzzable=fuzzable)

    def _pack(self, value: int) -> bytes:
        bits = 8 * self.width
        if self.signed:
            lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
        else:
            lo, hi = 0, (1 << bits) - 1
        value = max(lo, min(hi, value))
        return value.to_bytes(self.width, "big" if self.endian == ">" else "little", signed=self.signed)

    def _values(self) -> Iterator[int]:
        bits = 8 * self.width
        if self.signed:
            lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
            order = [0, 1, -1, hi, hi - 1, lo, lo + 1]
        else:
            lo, hi = 0, (1 << bits) - 1
            order = [0, 1, hi, hi - 1, hi // 2, lo + 1]
        seen: set[int] = set()
        for value in order:
            if value not in seen:
                seen.add(value)
                yield value

    def mutations(self, default_value: Any) -> Iterator[bytes]:  # noqa: ARG002
        for value in self._values():
            yield self._pack(value)

    def num_mutations(self, default_value: Any = None) -> int:  # noqa: ARG002
        return sum(1 for _ in self._values())

    def extreme_count(self) -> int:
        return self.num_mutations()


setattr(BoundedInt, BOUNDED_ATTR, True)


def install(ctx: Any) -> None:
    """Attach the field helpers to a campaign ctx. Called by SPT before ``define_campaign``."""

    def text(name: str, valid: Any = b"", *, length_bytes: int = 2, endian: str = ">", deep: bool = True,
             fuzzable: bool = True) -> BoundedText:
        field = BoundedText(name, valid, length_bytes=length_bytes, endian=endian, deep=deep, fuzzable=fuzzable)
        blocks.CURRENT.push(field)
        return field

    def integer(name: str, width: int, valid: int = 0, *, signed: bool = False, endian: str = ">",
                fuzzable: bool = True) -> BoundedInt:
        field = BoundedInt(name, width, valid, signed=signed, endian=endian, fuzzable=fuzzable)
        blocks.CURRENT.push(field)
        return field

    ctx.text = text
    ctx.integer = integer


def is_bounded(element: Any) -> bool:
    return bool(getattr(element, BOUNDED_ATTR, False))


def bounded_fields(session: Any) -> list[Any]:
    """Every length-aware helper field in the campaign, in a stable walk order."""
    found: list[Any] = []
    for node in _requests(session):
        for element in node.walk():
            if is_bounded(element):
                found.append(element)
    return found


def unhelpered_length_prefixes(session: Any) -> list[str]:
    """Names of plain ``s_size``+``s_string`` length-prefixed fields (a Size whose target block holds a String),
    so SPT can warn that they will not get the length extremes the helper gives. Best effort: it only sees the
    idiom it can recognise."""
    names: list[str] = []
    for node in _requests(session):
        elements = list(_every_element(node.stack))
        blocks_by_name = {getattr(b, "name", None): b for b in elements if hasattr(b, "stack")}
        for element in elements:
            if isinstance(element, Size) and not is_bounded(element):
                target = blocks_by_name.get(getattr(element, "block_name", None))
                if target is not None and any(isinstance(inner, String) for inner in _every_element(target.stack)):
                    names.append(getattr(element, "block_name", "") or getattr(element, "name", "") or "<field>")
    return names


def _every_element(stack: Iterable[Any]) -> Iterator[Any]:
    """Yield every element in a boofuzz stack, blocks included (boofuzz's Request.walk yields only leaves)."""
    for item in stack or []:
        yield item
        inner = getattr(item, "stack", None)
        if inner:
            yield from _every_element(inner)


def _requests(session: Any) -> Iterable[Any]:
    nodes = getattr(session, "nodes", {}) or {}
    for node in nodes.values():
        if hasattr(node, "walk"):
            yield node
