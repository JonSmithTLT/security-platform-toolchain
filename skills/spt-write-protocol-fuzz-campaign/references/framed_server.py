"""The server for framed_campaign.py. It drops wrong frames without a word, as many real servers do.

At the end it prints how far the messages came: {"frames": .., "bad_frame": .., "bad_session": .., "put": ..}."""

import argparse
import json
import secrets
import signal
import socketserver
import struct
import zlib

COUNTS = {"frames": 0, "bad_frame": 0, "bad_session": 0, "bad_body": 0, "hello": 0, "put": 0}


def frame(kind, body):
    head = b"SP" + struct.pack(">BH", kind, len(body)) + body
    return head + struct.pack(">I", zlib.crc32(head))


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        number = None
        while head := self.rfile.read(5):
            COUNTS["frames"] += 1
            size = struct.unpack(">H", head[3:])[0] if len(head) == 5 else 0
            body, crc = self.rfile.read(size), self.rfile.read(4)
            if head[:2] != b"SP" or crc != struct.pack(">I", zlib.crc32(head + body)):
                COUNTS["bad_frame"] += 1
                return
            if head[2] == 1:
                COUNTS["hello"] += 1
                number = secrets.token_bytes(4)
                self.wfile.write(frame(1, number))
            elif number is None or body[:4] != number:
                COUNTS["bad_session"] += 1
                return
            else:
                length = int.from_bytes(body[4:6], "big")
                good = len(body) == 10 + length
                COUNTS["put" if good else "bad_body"] += 1
                self.wfile.write(frame(2 if good else 0x7F, b""))


class Server(socketserver.TCPServer):
    allow_reuse_address = True


parser = argparse.ArgumentParser()
# SPT gives both options to a --target-script.
parser.add_argument("--host", default="127.0.0.1")
parser.add_argument("--port", type=int, required=True)
args = parser.parse_args()


def stop(*_):
    raise SystemExit


signal.signal(signal.SIGTERM, stop)
try:
    with Server((args.host, args.port), Handler) as server:
        server.serve_forever()
finally:
    print(json.dumps(COUNTS), flush=True)
