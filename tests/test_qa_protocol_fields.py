"""Tests for the boundary-value field helpers (qa_protocol_fields) and the boundary first pass
(qa_protocol_boundary).

These need the real boofuzz, which is installed in the protocol image but not where the offline suite
runs, so they skip when boofuzz is missing. tests/containers/qualify_qa.py runs an equivalent check inside the
built image, so the behaviour is covered in CI even though this file skips there.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("boofuzz")

from boofuzz import Session, s_block, s_get, s_initialize, s_size, s_static, s_string  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol_boundary as boundary  # noqa: E402
import qa_protocol_fields as fields  # noqa: E402

from boofuzz import blocks  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_boofuzz_globals():
    # s_initialize registers requests in a module-global registry; clear it so reused names do not collide.
    blocks.REQUESTS.clear()
    blocks.CURRENT = None
    yield
    blocks.REQUESTS.clear()
    blocks.CURRENT = None


class _DummyTarget:
    def open(self):  # pragma: no cover - never opened in these tests
        pass

    def close(self):  # pragma: no cover
        pass


def _install_ctx():
    class Ctx:
        pass

    ctx = Ctx()
    fields.install(ctx)
    return ctx


def _render(session, mc):
    return session.nodes[mc.message_path[-1].dst].render(mc)


# --------------------------------------------------------------------------------------------------
# BoundedText
# --------------------------------------------------------------------------------------------------


def test_bounded_text_tries_the_length_extremes_first():
    field = fields.BoundedText("topic", b"spt/data", length_bytes=2)
    extremes = list(field.mutations(None))[: field.extreme_count()]

    # Empty field is first: a two-byte length of zero and no content.
    assert extremes[0] == b"\x00\x00"
    # The longest content the length can describe.
    assert extremes[1] == (65535).to_bytes(2, "big") + b"A" * 65535
    # An oversized length with tiny content: a length/content mismatch a real parser may trust.
    assert extremes[2] == (65535).to_bytes(2, "big") + b"AAAA"
    # A truncated field: the length says 8 but no content follows.
    assert extremes[3] == (8).to_bytes(2, "big")


def test_bounded_text_default_value_frames_the_valid_content():
    field = fields.BoundedText("topic", b"spt/data", length_bytes=2)
    # The unfuzzed field renders as a two-byte length then the valid content.
    assert field.render() == (len(b"spt/data")).to_bytes(2, "big") + b"spt/data"


def test_bounded_text_library_lengths_match_their_content():
    field = fields.BoundedText("topic", b"x", length_bytes=2)
    for raw in field.mutations(None):
        declared = int.from_bytes(raw[:2], "big")
        content = raw[2:]
        # Every mutation but the deliberate extremes (empty / oversized / truncated) has a matching length.
        if declared == len(content):
            assert declared <= field.max_content


def test_bounded_text_num_mutations_matches_the_sequence():
    field = fields.BoundedText("topic", b"x", length_bytes=2)
    assert field.num_mutations() == sum(1 for _ in field.mutations(None))
    assert fields.is_bounded(field)


# --------------------------------------------------------------------------------------------------
# BoundedInt
# --------------------------------------------------------------------------------------------------


def test_bounded_int_unsigned_tries_zero_and_max_first():
    field = fields.BoundedInt("flags", width=1)
    values = [int.from_bytes(v, "big") for v in field.mutations(None)]
    assert values[:4] == [0, 1, 255, 254]
    assert fields.is_bounded(field)


def test_bounded_int_signed_includes_zero_min_and_minus_one_early():
    field = fields.BoundedInt("delta", width=2, signed=True)
    values = [int.from_bytes(v, "big", signed=True) for v in field.mutations(None)]
    assert values[0] == 0
    assert -1 in values[:4]
    assert 32767 in values and -32768 in values


# --------------------------------------------------------------------------------------------------
# The warning for a plain s_size + s_string length prefix
# --------------------------------------------------------------------------------------------------


def test_warns_about_a_plain_size_plus_string_length_prefix():
    _install_ctx()
    session = Session()
    session.targets = [_DummyTarget()]
    s_initialize("plain")
    s_static(b"\x01")
    s_size("body", length=2, endian=">", fuzzable=True)
    with s_block("body"):
        s_string("name", name="name")
    session.connect(s_get("plain"))

    assert "body" in fields.unhelpered_length_prefixes(session)


def test_no_warning_when_the_helper_is_used():
    ctx = _install_ctx()
    session = Session()
    session.targets = [_DummyTarget()]
    s_initialize("helped")
    s_static(b"\x01")
    ctx.text("name", b"item", length_bytes=2)
    session.connect(s_get("helped"))

    assert fields.unhelpered_length_prefixes(session) == []


# --------------------------------------------------------------------------------------------------
# The boundary first pass
# --------------------------------------------------------------------------------------------------


def _publish_campaign():
    ctx = _install_ctx()
    s_initialize("hello")
    s_static(b"\x10\x15\x00\x04MQTT\x05\x02\x00<\x00\x00\x08spt-fuzz")
    s_initialize("publish")
    s_static(b"\x30")
    with s_block("rest"):
        ctx.text("topic", b"spt/data", length_bytes=2)
        s_string("payload", name="payload")
    session = Session()
    session.targets = [_DummyTarget()]
    session.connect(s_get("hello"))
    session.connect(s_get("hello"), s_get("publish"))
    return session


def test_first_pass_puts_the_empty_topic_publish_first_among_publish_cases():
    session = _publish_campaign()
    publish = [
        _render(session, mc)
        for mc in boundary._first_pass(session)
        if session.nodes[mc.message_path[-1].dst].name == "publish"
    ]
    assert publish, "the publish message should contribute boundary cases"
    # 0x30 header, then a two-byte topic length of zero: the empty topic that is CVE-2021-34432.
    assert publish[0][:1] == b"\x30"
    assert publish[0][1:3] == b"\x00\x00"


def test_first_pass_is_deterministic():
    session = _publish_campaign()
    first = [_render(session, mc) for mc in boundary._first_pass(session)]
    again = [_render(session, mc) for mc in boundary._first_pass(session)]
    assert first == again


def test_first_pass_advances_total_mutant_index_once_per_case():
    session = _publish_campaign()
    session.total_mutant_index = 0
    emitted = sum(1 for _ in boundary._first_pass(session))
    assert emitted == session.total_mutant_index == boundary.count(session)


def test_count_is_stable_across_calls():
    session = _publish_campaign()
    assert boundary.count(session) == boundary.count(session)


# --------------------------------------------------------------------------------------------------
# Review fixes: content cap, cached counts, plain-field index namespace
# --------------------------------------------------------------------------------------------------


def test_bounded_text_caps_materialised_content_for_a_large_length_prefix():
    # A 4-byte length prefix must not allocate ~4 GiB: the content we send is capped, while the oversized-length
    # mismatch case still *declares* the full range the prefix can hold.
    field = fields.BoundedText("data", b"x", length_bytes=4)
    extremes = list(field.mutations(None))[: field.extreme_count()]
    longest = extremes[1]
    assert len(longest) - 4 <= fields._CONTENT_CAP  # content (minus the 4-byte prefix) is capped
    mismatch = extremes[2]
    assert int.from_bytes(mismatch[:4], "big") == field.max_content == (1 << 32) - 1
    assert len(mismatch) - 4 < 16  # declares the max length but sends only a few bytes


def test_bounded_text_num_mutations_is_cached():
    field = fields.BoundedText("t", b"x", length_bytes=2)
    first = field.num_mutations()
    assert field._num_cache == first
    assert field.num_mutations() == first
    assert field.extreme_count() == fields.BoundedText._EXTREME_COUNT


def test_bounded_rejects_a_bad_endian():
    with pytest.raises(ValueError):
        fields.BoundedText("t", b"x", endian="big")
    with pytest.raises(ValueError):
        fields.BoundedInt("n", 2, endian="!")


def test_plain_integer_first_pass_indices_match_boofuzz_library_order():
    from boofuzz.primitives.bit_field import BitField

    field = BitField(name="w", width=16, default_value=0)
    library = list(field.mutations(0))
    pairs = boundary._extremes_for(field)
    assert pairs, "a plain integer field should contribute boundary cases"
    for index, value in pairs:
        assert library[index] == value, f"first-pass index {index} must name value {value} in boofuzz's library"
    # 0 and the maximum must be among the extremes tried first.
    values = [v for _, v in pairs]
    assert 0 in values and 65535 in values


def test_plain_string_is_not_forced_first():
    from boofuzz.primitives import String

    assert boundary._extremes_for(String(name="s", default_value="x")) == []


def test_signed_integer_gets_its_negative_and_minimum_forced_first():
    # The first pass tries "huge negative, 0, huge positive in every field". boofuzz stores a signed field's
    # negatives as two's complement in its unsigned library, so the first pass must map to that representation or
    # the negative extremes vanish.
    from boofuzz.primitives.bit_field import BitField

    field = BitField(name="n", width=8, signed=True, default_value=0)
    library = list(field.mutations(0))
    pairs = boundary._extremes_for(field)
    for index, value in pairs:
        assert library[index] == value, "first-pass index must name the value in boofuzz's own library"
    values = {v for _, v in pairs}
    # -1 -> 0xFF, the minimum (-128) -> 0x80, plus 0, 1 and the positive max (127).
    assert {0, 1, 127, 128, 255} <= values
    # No case number is emitted twice.
    indices = [i for i, _ in pairs]
    assert len(indices) == len(set(indices))
