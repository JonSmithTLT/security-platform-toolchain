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

    # Order: every case starts with a new connection. A message reached through others is sent after
    # them, unfuzzed first, so GET cases run after a normal SET on the same connection.
    session.connect(s_get("set"))
    session.connect(s_get("set"), s_get("get"))
    session.register_post_test_case_callback(check_reply)
    if ctx.transport != "udp":
        session.register_post_test_case_callback(check_silence)
