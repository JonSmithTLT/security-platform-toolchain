#!/usr/bin/env python3
"""Real bounded Boofuzz campaign against the benign TCP line-protocol target."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import signal
import sqlite3
import sys
from pathlib import Path

import boofuzz
from boofuzz import (
    Session,
    Target,
    TCPSocketConnection,
    s_delim,
    s_group,
    s_initialize,
    s_static,
    s_string,
)
from boofuzz.fuzz_logger_db import FuzzLoggerDb


def _check_reply(target, fuzz_data_logger, session, **_kwargs) -> None:
    _ = target
    last_recv = getattr(session, "last_recv", b"") or b""
    if b"ERR FAULT" in last_recv:
        fuzz_data_logger.log_fail("target returned ERR FAULT")
    elif not last_recv:
        fuzz_data_logger.log_fail("target closed connection without reply")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--max-cases", type=int, default=8)
    parser.add_argument("--index-start", type=int, default=1)
    parser.add_argument("--mode", choices=["fault", "clean"], default="fault")
    args = parser.parse_args()

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "run-boofuzz.db"
    if db_path.exists():
        db_path.unlink()

    logger = FuzzLoggerDb(db_filename=str(db_path))
    connection = TCPSocketConnection(args.host, args.port, send_timeout=2.0, recv_timeout=2.0)
    index_start = max(1, int(args.index_start))
    index_end = index_start + max(1, int(args.max_cases)) - 1
    session = Session(
        target=Target(connection=connection),
        fuzz_loggers=[logger],
        web_port=None,
        receive_data_after_fuzz=True,
        check_data_received_each_request=False,
        post_test_case_callbacks=[_check_reply],
        index_start=index_start,
        index_end=index_end,
        sleep_time=0.0,
        restart_interval=0,
        keep_web_open=False,
    )

    stop_requested = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        # Boofuzz 0.4.2 has no public stop control (its pause flag only sleeps until
        # cleared). Lowering the session's end index makes _main_fuzz_loop break
        # after the in-flight case, so fuzz() returns normally and the DB closes.
        nonlocal stop_requested
        stop_requested = True
        if hasattr(session, "_index_end"):
            current = int(getattr(session, "total_mutant_index", 0) or 0)
            session._index_end = max(index_start, current)
        else:
            raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    if args.mode == "clean":
        s_initialize("spt_line_clean")
        s_group("cmd", values=["PING", "ECHO"])
        s_delim(" ", fuzzable=False)
        s_string("hello", fuzzable=False)
        s_static("\r\n")
        session.connect(boofuzz.s_get("spt_line_clean"))
    else:
        s_initialize("spt_line_fault")
        s_group("cmd", values=["FAULT", "PING", "ECHO"])
        s_delim(" ", fuzzable=False)
        s_string("hello", fuzzable=True)
        s_static("\r\n")
        session.connect(boofuzz.s_get("spt_line_fault"))

    if not stop_requested:
        try:
            session.fuzz()
        except KeyboardInterrupt:
            # Fallback path for Boofuzz versions without _index_end: Boofuzz closes
            # the DB log in its own finally block before re-raising.
            stop_requested = True

    abs_index = int(getattr(session, "total_mutant_index", 0) or 0)
    test_case_count = max(0, abs_index - (index_start - 1))
    failing_ids: list[str] = []
    # Prefer the actual per-run Boofuzz DB row count over the cumulative mutant index.
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        tables = {row[0] for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "cases" in tables:
            test_case_count = int(cur.execute("SELECT COUNT(*) FROM cases").fetchone()[0])
        if "steps" in tables:
            rows = cur.execute(
                "SELECT DISTINCT test_case_index FROM steps WHERE type = 'fail' ORDER BY test_case_index"
            ).fetchall()
            failing_ids = [f"case-{int(row[0]):04d}" for row in rows]
    finally:
        conn.close()

    try:
        boofuzz_version = importlib.metadata.version("boofuzz")
    except importlib.metadata.PackageNotFoundError:
        boofuzz_version = ""

    summary = {
        "boofuzz_version": boofuzz_version,
        "mode": args.mode,
        "db_path": db_path.name,
        "test_case_count": test_case_count,
        "failure_count": len(failing_ids),
        "failing_case_ids": failing_ids,
        "stopped_early": stop_requested,
    }
    (out_dir / "campaign-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
