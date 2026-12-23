#!/usr/bin/env python3
"""Stand-in stateful server for qa-protocol checks: a small key-value line protocol on TCP and UDP.

State is shared by every connection and every datagram, so what one connection stores, the next one
reads. Each TCP connection gets its own thread, and a few idle worker threads run from the start, so
the thread count moves with the number of open connections.

Commands, one per line on TCP and one per datagram on UDP:

    PING              -> PONG
    SET <key> <value> -> OK              (key up to 32 bytes, value up to 256 bytes)
    GET <key>         -> VALUE <value>, or MISSING
    COUNT             -> COUNT <keys> <requests>
    CRASH             -> abort() with --allow-crash; otherwise ERR DISABLED
    anything else     -> ERR UNKNOWN

With --tls-cert and --tls-key, the TCP port speaks TLS.

Planted bug: a SET whose value holds "%" answers "ERR INTERNAL" and loses the request count, as a
server with a broken format call might. The campaign template's reply check reports that answer.
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import socketserver
import ssl
import sys
import threading
import time

MAX_KEY = 32
MAX_VALUE = 256
MAX_LINE = 4096


class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.store: dict[str, str] = {}
        self.requests = 0


def handle_line(state: State, raw: bytes, allow_crash: bool) -> bytes:
    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
    cmd, _, rest = line.partition(" ")
    with state.lock:
        state.requests += 1
        if cmd == "PING":
            return b"PONG\r\n"
        if cmd == "SET":
            key, _, value = rest.partition(" ")
            if not key or len(key) > MAX_KEY or len(value) > MAX_VALUE:
                return b"ERR TOO LONG\r\n"
            if "%" in value:
                state.requests = 0
                return b"ERR INTERNAL\r\n"
            state.store[key] = value
            return b"OK\r\n"
        if cmd == "GET":
            if rest in state.store:
                return f"VALUE {state.store[rest]}\r\n".encode("utf-8")
            return b"MISSING\r\n"
        if cmd == "COUNT":
            return f"COUNT {len(state.store)} {state.requests}\r\n".encode("ascii")
    if cmd == "CRASH":
        if allow_crash:
            sys.stdout.flush()
            os.abort()
        return b"ERR DISABLED\r\n"
    return b"ERR UNKNOWN\r\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--workers", type=int, default=2, help="Idle worker threads started at launch")
    parser.add_argument("--allow-crash", action="store_true", help="Let CRASH abort the process")
    parser.add_argument("--no-udp", action="store_true", help="Serve TCP only")
    parser.add_argument("--tls-cert", default="", help="Speak TLS on the TCP port, with this certificate (PEM)")
    parser.add_argument("--tls-key", default="", help="The key of the certificate (PEM)")
    args = parser.parse_args()
    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error("--tls-cert and --tls-key go together")
    context = None
    if args.tls_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.tls_cert, args.tls_key)

    state = State()
    stop = threading.Event()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            while not stop.is_set():
                raw = self.rfile.readline(MAX_LINE)
                if not raw:
                    return
                self.wfile.write(handle_line(state, raw, args.allow_crash))
                self.wfile.flush()

    class TCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

        def finish_request(self, request: socket.socket, client_address: object) -> None:
            """Runs in the thread of the connection, so a slow handshake stops nobody else."""
            if context is None:
                super().finish_request(request, client_address)
                return
            try:
                with context.wrap_socket(request, server_side=True) as inside:
                    super().finish_request(inside, client_address)
            except OSError:
                pass  # no TLS, or the client went away

    def _worker() -> None:
        while not stop.wait(1.0):
            pass

    def _udp(sock: socket.socket) -> None:
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(MAX_LINE)
            except socket.timeout:
                continue
            except OSError:
                return
            sock.sendto(handle_line(state, data, args.allow_crash), peer)

    def _stop(_signum: int, _frame: object) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    for _ in range(max(0, args.workers)):
        threading.Thread(target=_worker, daemon=True).start()
    udp_sock = None
    if not args.no_udp:
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind((args.host, args.port))
        threading.Thread(target=_udp, args=(udp_sock,), daemon=True).start()
    with TCPServer((args.host, args.port), Handler) as server:
        server.timeout = 0.2
        print(f"stateful_target listening on {args.host}:{args.port} (udp={udp_sock is not None})", flush=True)
        while not stop.is_set():
            server.handle_request()
    if udp_sock is not None:
        udp_sock.close()
    time.sleep(0.1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
