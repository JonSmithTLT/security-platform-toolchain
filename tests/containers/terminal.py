"""A program in a terminal of its own, with the keys that a person presses."""

import contextlib
import fcntl
import os
import pty
import re
import select
import signal
import struct
import termios
import time

CODES = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*\x07)|\r")


class Terminal:
    """A program in a terminal of its own."""

    def __init__(self, *command, folder="/", size=(50, 120)):
        self.text, self.seen = "", 0
        self.pid, self.end = pty.fork()
        if not self.pid:
            os.chdir(folder)
            os.execvpe(command[0], command, {**os.environ, "TERM": "xterm-256color"})
        fcntl.ioctl(self.end, termios.TIOCSWINSZ, struct.pack("HHHH", *size, 0, 0))

    def read(self, seconds):
        if not select.select([self.end], [], [], seconds)[0]:
            return False
        try:
            self.text += CODES.sub("", os.read(self.end, 65536).decode(errors="replace"))
        except OSError:
            return None
        return True

    def until(self, *wanted, seconds=60):
        """Wait for a text after the last one that was found, and return the one that came."""
        limit = time.monotonic() + seconds
        while time.monotonic() < limit:
            found = [(self.text.index(text, self.seen), -len(text), text) for text in wanted if text in self.text[self.seen:]]
            if found:
                place, _, text = min(found)
                self.seen = place + len(text)
                return text
            if self.read(1) is None:
                break
        raise SystemExit(f"FAILED: none of {wanted} came. The end of the terminal:\n{self.text[-3000:]}")

    def press(self, keys):
        time.sleep(0.3)
        os.write(self.end, keys.encode())

    def close(self):
        with contextlib.suppress(OSError):
            os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)
        os.close(self.end)
