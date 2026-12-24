"""A qa-protocol campaign for a made-up binary protocol. It shows the parts that valid messages usually need.

A frame is: magic "SP", one byte for the kind, two bytes for the length of the body, the body, and a CRC-32 of all
that. HELLO gets a session number, which every later message must repeat.
"""

from __future__ import annotations

import struct
import zlib

from boofuzz import ProtocolSessionReference, s_block, s_get, s_initialize, s_static

CONNECTION_OPTIONS = {"send_timeout": 1.0, "recv_timeout": 1.0}
HELLO, PUT, ERROR = 1, 2, 0x7F


def frame(kind: int, body: bytes) -> bytes:
    head = b"SP" + struct.pack(">BH", kind, len(body) & 0xFFFF) + body
    return head + struct.pack(">I", zlib.crc32(head))


def take_session(target, fuzz_data_logger, session, test_case_context, **_kwargs):
    """Runs after the normal HELLO and before PUT is sent. Keeps the number that this connection got."""
    reply = session.last_recv or b""
    if len(reply) >= 9 and reply[2] == HELLO:
        test_case_context.session_variables["session"] = reply[5:9]


def check_reply(target, fuzz_data_logger, session, **_kwargs):
    reply = session.last_recv or b""
    if reply and reply[:2] != b"SP":
        fuzz_data_logger.log_fail(f"reply is not a frame: {reply[:40]!r}")


def define_campaign(session, ctx) -> None:
    # The encoder makes the length and the CRC after a field was changed, so a case passes the first checks.
    # The exception is a body over 65,535 bytes, which the length cannot say: the longest texts of put.name.
    s_initialize("hello")
    with s_block("hello-frame", encoder=lambda body: frame(HELLO, body)):
        ctx.text("client", b"spt", length_bytes=1, deep=False)  # only the extremes, so that PUT comes soon

    s_initialize("put")
    with s_block("put-frame", encoder=lambda body: frame(PUT, body)):
        s_static(ProtocolSessionReference("session", default_value=b"\0\0\0\0"), name="session")
        ctx.text("name", b"item", length_bytes=2)
        ctx.integer("count", width=4, valid=1)

    session.connect(s_get("hello"))
    session.connect(s_get("hello"), s_get("put"), callback=take_session)
    session.register_post_test_case_callback(check_reply)
