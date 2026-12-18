#!/usr/bin/env python3
"""Benign isolated TCP line-protocol target for Phase 12 P7 Boofuzz qualification."""

from __future__ import annotations

import argparse
import signal
import socketserver
import sys

RUNNING = True


class BenignLineHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        raw = self.rfile.readline(4096)
        if not raw:
            return
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if line.startswith("PING"):
            self.wfile.write(b"PONG\r\n")
            self.wfile.flush()
        elif line.startswith("ECHO "):
            self.wfile.write(f"OK {line[5:64]}\r\n".encode("utf-8"))
            self.wfile.flush()
        elif line.startswith("FAULT") or len(raw) > 128:
            # Deterministically return an error and drop connection without normal OK reply.
            self.wfile.write(b"ERR FAULT\r\n")
            self.wfile.flush()
            self.connection.close()
        else:
            self.wfile.write(b"ERR UNKNOWN\r\n")
            self.wfile.flush()


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _handle_stop(_signum: int, _frame: object) -> None:
    global RUNNING
    RUNNING = False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    with ReusableTCPServer((args.host, args.port), BenignLineHandler) as server:
        server.timeout = 0.2
        print(f"benign_tcp_target listening on {args.host}:{args.port}", flush=True)
        while RUNNING:
            server.handle_request()
    return 0


if __name__ == "__main__":
    sys.exit(main())
