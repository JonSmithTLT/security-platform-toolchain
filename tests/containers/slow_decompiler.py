#!/opt/reader/bin/python
"""Stands in for Ghidra's decompiler in tests/containers/check_export_steps.py: passes everything on to the real one, later than it came.

The plan says for a function which of its tries fail, with which message, and which one is slow.
The plan is /decompiler/plan.json: {"each": seconds for every result, "functions": {name: {"fail": [message, ...], "slow": try, "seconds": n}}}.
Java and the decompiler talk in text between marks of the bytes 0, 0, 1 and the kind, see Ghidra's DecompileProcess.java.
"""

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

PLAN = json.loads(Path("/decompiler/plan.json").read_text())
MARK = re.compile(rb"\x00\x00+\x01([\x01-\x1f])")
COMMAND, COMMAND_END, QUERY, QUERY_END, ANSWER_END, TEXT, TEXT_END = 2, 3, 4, 5, 7, 14, 15
NAMES = re.compile(rb"\b(?:" + b"|".join(re.escape(name.encode()) for name in PLAN.get("functions", {})) + rb"|main)\b")
TRIES = Path("/tmp/decompiler-tries")


class Now:
    """What is asked at the moment."""
    command = b""
    name = None


def parts(stream):
    """The stream in pieces that each end with a mark. Nothing in between has a byte 0."""
    held = b""
    while piece := os.read(stream.fileno(), 1 << 20):
        held += piece
        while found := MARK.search(held):
            yield found[1][0], held[:found.start()], held[:found.end()]
            held = held[found.end():]


def questions(real):
    """From Java to the decompiler. The first answer after decompileAt is about the function itself, and has its name."""
    last = None
    for kind, text, whole in parts(sys.stdin.buffer):
        if kind == COMMAND:
            Now.command, Now.name = b"", None
        elif kind == TEXT_END and last == TEXT:
            if not Now.command:
                Now.command = text
            elif Now.command == b"decompileAt" and Now.name is None and (found := NAMES.search(text)):
                Now.name = found[0].decode()
        last = kind
        real.stdin.write(whole)
        real.stdin.flush()
    real.stdin.close()


def count(name):
    """Which try of this function it is. Each core has a decompiler of its own."""
    TRIES.mkdir(exist_ok=True)
    with (TRIES / name).open("a+") as file:
        file.write(".")
        return file.tell()


def main():
    # The plan is for the export alone. The analysis, and what is added to it, are other runs of Java, which may change the program.
    export = b"-readOnly" in Path(f"/proc/{os.getppid()}/cmdline").read_bytes()
    real = subprocess.Popen(["/decompiler/decompile.real", *sys.argv[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    threading.Thread(target=questions, args=(real,), daemon=True).start()
    asks, fault = False, None
    for kind, text, whole in parts(real.stdout):
        asks = kind == QUERY or asks and kind != QUERY_END
        if fault is not None:
            # The decompiler also asks Java while it writes its result. Those questions go on, and the result does not.
            if kind == ANSWER_END:
                whole, fault = b"\0\0\1\x10" + fault.encode() + b"\0\0\1\x11" + whole, None
            elif kind == QUERY:
                whole = whole[len(text):]
            elif not asks and kind != QUERY_END:
                continue
        elif kind == TEXT and not asks and Now.command == b"decompileAt":
            time.sleep(PLAN.get("each", 0))
            plan = PLAN.get("functions", {}).get(Now.name) if export else None
            if plan:
                number = count(Now.name)
                if number == plan.get("slow"):
                    time.sleep(plan["seconds"])
                if number <= len(plan.get("fail", ())):
                    fault = plan["fail"][number - 1]
                    continue
        sys.stdout.buffer.write(whole)
        sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
