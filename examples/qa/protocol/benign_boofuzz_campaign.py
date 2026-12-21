"""Built-in benign campaign for the line-protocol target in benign_tcp_target.py.

qa-protocol builds the boofuzz Session and calls define_campaign(session, ctx); see
campaign_template.py for the hook contract. ctx.mode is "fault" or "clean" (qa-protocol --mode).
"""

from __future__ import annotations

from boofuzz import s_delim, s_get, s_group, s_initialize, s_static, s_string


def _check_reply(target, fuzz_data_logger, session, **_kwargs) -> None:
    _ = target
    last_recv = getattr(session, "last_recv", b"") or b""
    if b"ERR FAULT" in last_recv:
        fuzz_data_logger.log_fail("target returned ERR FAULT")
    elif not last_recv:
        fuzz_data_logger.log_fail("target closed connection without reply")


def define_campaign(session, ctx) -> None:
    if ctx.mode == "clean":
        s_initialize("spt_line_clean")
        s_group("cmd", values=["PING", "ECHO"])
        s_delim(" ", fuzzable=False)
        s_string("hello", fuzzable=False)
        s_static("\r\n")
        session.connect(s_get("spt_line_clean"))
    else:
        s_initialize("spt_line_fault")
        s_group("cmd", values=["FAULT", "PING", "ECHO"])
        s_delim(" ", fuzzable=False)
        s_string("hello", fuzzable=True)
        s_static("\r\n")
        session.connect(s_get("spt_line_fault"))
    session.register_post_test_case_callback(_check_reply)
