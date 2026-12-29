"""The frames of a buoy for spt-qa-protocol, as a person at the invented company would write them from SPT's template."""

import struct

from boofuzz import s_block, s_checksum, s_get, s_initialize, s_size, s_static, s_string

SESSION_OPTIONS = {"receive_data_after_fuzz": True}
CONNECTION_OPTIONS = {"send_timeout": 2.0, "recv_timeout": 2.0}
STATE_CHECKS = []


def brine(data):
    """The company's own checksum. A frame with a wrong one is dropped at the door."""
    total = 0x7D
    for byte in data:
        total = (total * 31 + byte) & 0xFFFFFFFF
    return struct.pack(">I", total)


def define_campaign(session, ctx):
    s_initialize("note")
    s_static(b"TDW2\x02")
    ctx.integer("kind", 1, 7)
    s_size("body", length=2, endian=">", fuzzable=False)
    s_checksum("body", algorithm=brine, length=4, fuzzable=False)
    with s_block("body"):
        s_string("calm sea", name="text")
    session.connect(s_get("note"))
