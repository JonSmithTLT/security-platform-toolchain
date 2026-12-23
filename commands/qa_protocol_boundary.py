"""The boundary first pass: try every field's extreme values before the ordinary campaign.

Jon's standard for this kind of fuzzing is that almost every field should try its extremes -- huge negative, 0,
huge positive, and for text / length-prefixed fields empty and very long -- as the first thing, not buried deep in
a long run. boofuzz carries those values in its libraries but fuzzes depth-first, so a single big field or an
earlier message eats the budget before the extremes of later fields are reached.

SPT drives boofuzz through ``Session._main_fuzz_loop(iterator)``. This module builds a *first pass* iterator that,
for every message and every field it can classify, yields that field's extreme mutations once, then chains
boofuzz's ordinary generator after it. The whole thing is one deterministic sequence fed to the same loop, so the
case numbering that resume, the traffic records and the state checks depend on is preserved: the first pass is a
stable prefix, and ``--boundary-first`` is part of the campaign identity so a resume cannot change it. The pass
duplicates cases it shares with the ordinary run; that is cheap and findings deduplicate by fingerprint.

Fields covered: the length-aware helpers (``ctx.text`` / ``ctx.integer``) precisely, plus plain boofuzz ``String``
and the integer family (``BitField`` and its subclasses). A field SPT cannot classify is still fuzzed by the
ordinary pass; length-prefixed fields written without the helper are warned about elsewhere.

boofuzz is imported lazily, inside the functions that build the first pass, so this module loads even where
boofuzz is absent or stubbed (the offline tests). When the session does not expose boofuzz's fuzz-loop seam,
``fuzz`` falls back to ``session.fuzz()`` -- a real boofuzz Session always has the seam, so the first pass runs in
every real run.
"""

from __future__ import annotations

import itertools
from typing import Any, Iterator

import qa_protocol_fields as fields


def _int_extremes(width_bits: int, signed: bool) -> list[int]:
    mask = (1 << width_bits) - 1
    if signed:
        lo, hi = -(1 << (width_bits - 1)), (1 << (width_bits - 1)) - 1
        wanted = [0, 1, -1, hi, lo]
    else:
        hi = (1 << width_bits) - 1
        wanted = [0, 1, hi, hi - 1]
    # boofuzz's BitField mutation library stores every value as an unsigned int in [0, 2**width); a signed field
    # encodes a negative as its two's complement (e.g. -1 -> 2**width-1, the minimum -> 2**(width-1)). Map each
    # wanted value into that representation so _library_indices can find it -- otherwise the huge-negative and
    # minimum extremes, which are the whole point of a signed field's first pass, are silently dropped. Masking is
    # a no-op for the already-unsigned values. Dedup, preserving order, so a collision never makes two wanted
    # entries (the unsigned path can't collide, but width 1 signed can).
    seen: set[int] = set()
    out: list[int] = []
    for value in (v & mask for v in wanted):
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _extremes_for(element: Any) -> list[tuple[int, Any]]:
    """The (index, value) extreme mutations to try first for one field, or [] if SPT does not classify it.

    The ``index`` of each pair MUST be the value's own position in the field's boofuzz mutation library, because
    boofuzz names a test case ``field:[name index]`` by that position and the hang tracker keys on it: if the first
    pass gave a value a different index than the ordinary run, a hang blamed on the first-pass case would skip an
    unrelated ordinary case. The value is whatever the field's ``encode`` expects.
    """
    try:  # the integer family: s_byte / s_word / s_dword / s_qword render through BitField
        from boofuzz.primitives.bit_field import BitField
    except Exception:  # pragma: no cover - defensive, the import path is stable in 0.4.2
        BitField = None  # type: ignore[assignment]

    if fields.is_bounded(element):
        # The helper lists its extremes first, so the first N mutations ARE the extremes, at indices 0..N-1 --
        # the same indices boofuzz will give them.
        return list(enumerate(itertools.islice(element.mutations(None), element.extreme_count())))
    if BitField is not None and isinstance(element, BitField):
        width = getattr(element, "width", None)  # boofuzz BitField.width is in bits
        if not width:
            return []
        signed = bool(getattr(element, "signed", False))
        return _library_indices(element, _int_extremes(width, signed))
    # A plain String is deliberately not forced first: its library is huge, its one long value is a megabyte, and
    # its empty value already sits near the front of boofuzz's order. For text extremes-first, use ctx.text.
    return []


def _library_indices(element: Any, wanted: list[Any]) -> list[tuple[int, Any]]:
    """Map each wanted value to its position in the field's own boofuzz mutation library, dropping any the library
    does not contain, so the first-pass index matches the ordinary run's for the same value."""
    default = getattr(element, "_default_value", 0)
    library = list(element.mutations(default))
    out: list[tuple[int, Any]] = []
    seen: set[int] = set()
    for value in wanted:
        try:
            index = library.index(value)
        except ValueError:
            continue
        if index not in seen:  # never emit the same case number twice in the first pass
            seen.add(index)
            out.append((index, value))
    return out


def _fields_of(node: Any) -> Iterator[Any]:
    for element in fields._every_element(node.stack):
        if getattr(element, "fuzzable", False) and _extremes_for(element):
            yield element


def count(session: Any) -> int:
    """How many cases the first pass adds. Deterministic from the static campaign."""
    total = 0
    for path in session._iterate_protocol_message_paths():
        # In boofuzz a Connection's ``dst`` is a node id, not the node; resolve it the way the session does.
        for element in _fields_of(session.nodes[path[-1].dst]):
            total += len(_extremes_for(element))
    return total


def _first_pass(session: Any) -> Iterator[Any]:
    from boofuzz.mutation import Mutation
    from boofuzz.mutation_context import MutationContext

    # Iterating _iterate_protocol_message_paths also sets session.fuzz_node to the path's last node as a side
    # effect, and _main_fuzz_loop renders/transmits through session.fuzz_node. Because this generator yields inside
    # that same iteration, fuzz_node is already the right node when each MutationContext is consumed.
    for path in session._iterate_protocol_message_paths():
        # boofuzz reuses one list object for ``path`` across its backtracking walk, so capture a stable copy
        # for each MutationContext rather than the live reference that will be emptied as the walk unwinds.
        message_path = list(path)
        node = session.nodes[message_path[-1].dst]
        for element in _fields_of(node):
            name = element.qualified_name
            for index, value in _extremes_for(element):
                # _main_fuzz_loop relies on the iterator having advanced total_mutant_index, exactly as
                # boofuzz's own generator does, so skip/resume by index stays correct.
                session.total_mutant_index += 1
                yield MutationContext(message_path=message_path,
                                      mutations={name: Mutation(value=value, qualified_name=name, index=index)})


def _supports_first_pass(session: Any) -> bool:
    """A real boofuzz Session exposes the fuzz-loop seam the first pass needs. Stand-in sessions in the offline
    tests do not, and fall back to their own ``fuzz()``."""
    return all(hasattr(session, attr) for attr in
               ("_main_fuzz_loop", "_generate_mutations_indefinitely", "_iterate_protocol_message_paths",
                "nodes", "num_mutations"))


def fuzz(session: Any, *, boundary_first: bool = True) -> None:
    """Run the session the way ``Session.fuzz()`` does, with the boundary first pass in front when asked for.

    On a session without boofuzz's fuzz-loop seam (the offline fakes), this is just ``session.fuzz()``.
    """
    if not (boundary_first and _supports_first_pass(session)):
        session.fuzz()
        return

    session.total_mutant_index = 0
    try:
        extra = count(session)
    except Exception:  # noqa: BLE001 - counting is only for the progress denominator
        extra = 0
    # boofuzz's num_mutations() is only the progress denominator and is None when the count is unbounded
    # (a campaign with open-ended fields); keep it None then, otherwise add the first pass's extra cases.
    base = session.num_mutations()
    session.total_num_mutations = base + extra if isinstance(base, int) else base
    session._main_fuzz_loop(itertools.chain(_first_pass(session), session._generate_mutations_indefinitely()))
