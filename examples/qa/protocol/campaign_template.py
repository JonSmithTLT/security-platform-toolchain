"""Template for a qa-protocol campaign script. Copy it, then replace the messages with your protocol's.

The script only describes the protocol. qa-protocol builds the boofuzz Session (connection, results
database, loggers, case limits, time budget and stop handling) and then calls define_campaign once.
Do not create a Session, Target or connection here, and do not call session.fuzz().

Run it against the stand-in server next to this file. In the protocol image both are in
/opt/spt/examples/qa/protocol (relative paths are taken from /workspace):

    JOB_ID=demo qa_protocol.py run --campaign /opt/spt/examples/qa/protocol/campaign_template.py \
        --target-script /opt/spt/examples/qa/protocol/stateful_target.py --max-cases 0 --timeout 60

The script is loaded from its own file: keep it in one file, with imports from boofuzz and the
standard library only.

The same command works for UDP with --transport udp. For TLS, give the target a certificate; see
docs/tasks/qa-rocky8.md.

Boundary values, first, in every field. qa-protocol tries each field's extremes -- 0, the minimum and
the maximum (with their off-by-ones), and for text an empty field and a very long one -- before the
ordinary fuzzing, by default (--boundary-first on). For plain integer and string fields boofuzz already
carries those values and SPT simply runs them first.

A length-prefixed field (a two-byte length then that many bytes, as in MQTT) is the exception: built the
usual boofuzz way with s_size + s_string the length always matches the content, so the field can never
be sent empty, oversized, or with a length that disagrees with the content -- and those are exactly the
shapes that break real parsers (an empty MQTT topic is CVE-2021-34432). For a length-prefixed field use
ctx.text(...) instead, which renders its own length and emits those extremes first. ctx.integer(...) is
the matching helper for a fixed-width integer. SPT warns (CAMPAIGN WARNING) if it sees a plain s_size +
s_string length prefix, because that field will miss its length extremes.
"""

from __future__ import annotations

from boofuzz import s_delim, s_get, s_group, s_initialize, s_static, s_string

# Optional. Session settings this script may change; any other key is refused (CAMPAIGN_OPTION_INVALID).
# Allowed: receive_data_after_each_request, receive_data_after_fuzz, check_data_received_each_request,
# ignore_connection_reset, ignore_connection_aborted, ignore_connection_issues_when_sending_fuzz_data,
# reuse_target_connection, sleep_time, restart_sleep_time, crash_threshold_request, crash_threshold_element.
SESSION_OPTIONS = {
    "receive_data_after_fuzz": True,
}

# Optional. Socket timeouts in seconds (above 0, at most 30). A stop waits up to 3 s for the case in
# flight and then interrupts it, and an interrupted case is run again on resume: keep them short.
CONNECTION_OPTIONS = {
    "send_timeout": 2.0,
    "recv_timeout": 2.0,
}

# Optional. State checks: known-good requests that show whether the target's state is still right, also when
# every case had a good answer. Only used when SPT runs the target in its own container
# (qa_protocol_target.py). setup is sent once to each new target, ask again and again between cases. The answer
# must stay the one that the same target gave before it got a case. Choose something that the messages of this
# campaign do not change, such as a key of its own. More keys, all optional: "expect" (bytes that the right
# answer has), "ignore" (regular expressions for parts that may differ, such as a time) and "every" (cases
# between two asks).
STATE_CHECKS = [
    {
        "name": "stored-value",
        "setup": [b"SET spt-check ready\r\n"],
        "ask": [b"GET spt-check\r\n"],
        "expect": b"VALUE ready",
    },
]


def check_reply(target, fuzz_data_logger, session, **_kwargs) -> None:
    """Runs after each case. Call fuzz_data_logger.log_fail(...) to record a failure.

    Start its text with fixed words, written inside the call: they name the check in the findings. What
    follows them may quote the target. It stays in raw/ and is not copied into the findings or the logs.

    Return values are ignored. An exception raised here is logged as an error, not a failure.
    """
    _ = target
    reply = getattr(session, "last_recv", b"") or b""
    if reply.startswith(b"ERR INTERNAL"):
        fuzz_data_logger.log_fail(f"internal error reply: {reply[:80]!r}")


def check_silence(target, fuzz_data_logger, session, **_kwargs) -> None:
    """Runs after each case, except over UDP: there a server may drop a message, and a datagram can be lost."""
    _ = target
    if not getattr(session, "last_recv", b""):
        fuzz_data_logger.log_fail("no reply")


def define_campaign(session, ctx) -> None:
    """Add the messages and the order they are sent in.

    ctx.host, ctx.port and ctx.transport ("tcp", "udp" or "tls") name the target, ctx.protocol is --protocol and
    ctx.mode is --mode.

    For a length-prefixed field use ctx.text(name, valid, length_bytes=2, endian=">"); for a fixed-width integer
    use ctx.integer(name, width, valid, signed=False, endian=">"). Both try their extremes first, and the text
    helper sends the empty / oversized / mismatched lengths a plain s_size + s_string field never can.
    """
    # SET <key> <value>: the key comes from a short list, the value is fuzzed.
    s_initialize("set")
    s_static("SET ")
    s_group("key", values=["alpha", "beta", "gamma"])
    s_delim(" ", fuzzable=False)
    s_string("value", fuzzable=True)
    s_static("\r\n")

    # GET <key>: the key is fuzzed.
    s_initialize("get")
    s_static("GET ")
    s_string("alpha", fuzzable=True)
    s_static("\r\n")

    # PUT: how a *binary, length-prefixed* message is built, with the helpers. A two-byte length then the
    # name, then a one-byte flags field. ctx.text fuzzes the length prefix with empty, oversized and
    # mismatched lengths (which a plain s_size + s_string never sends, and SPT would warn about), and
    # ctx.integer tries 0, 1 and the max first. The stand-in server next to this template speaks a line
    # protocol, so this binary message is defined but not connected; for your own protocol, connect it like
    # the others with session.connect(s_get("put")).
    s_initialize("put")
    s_static(b"\x01")                       # a fixed opcode
    ctx.text("name", b"item", length_bytes=2)   # two-byte big-endian length, then the name
    ctx.integer("flags", width=1)               # one unsigned byte: tries 0, 1, 255, 254 first

    # Order: every case starts with a new connection. A message reached through others is sent after
    # them, unfuzzed first, so GET cases run after a normal SET on the same connection.
    session.connect(s_get("set"))
    session.connect(s_get("set"), s_get("get"))
    session.register_post_test_case_callback(check_reply)
    if ctx.transport != "udp":
        session.register_post_test_case_callback(check_silence)
