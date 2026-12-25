"""Read the C files of a large project on several cores, for the index of `source_index`.

One helper process gets the text of every file. It splits itself into workers, twice: first each worker turns files into
tokens, then, once the macros of all files are known, into facts. The helper passes on what they find. Its memory, with
all tokens and macros, is free again as soon as the last file is read.
"""

import gc
import os
import pickle
import select
import signal
import subprocess
import sys
import time
from collections import deque
from pathlib import Path

from commands import source_c


LEAST = 2 * 1024 * 1024     # characters of C from which this is faster than one process
WORKERS = 8
QUEUED = 3                  # files that a worker has in hand, so that it never waits for the next one
HEAD = 8                    # bytes for the length of a message
WAIT = 0.5


KILLED = 3                  # what the helper returns if a worker was killed


class Ended(Exception):
    """The helper is gone before it was done. `killed` says whether somebody ended it, most likely as the memory ran out."""

    def __init__(self, killed):
        super().__init__("The helper process ended.")
        self.killed = killed


def allowed(*files):
    """The first line of the first of these files of the container's limits, or an empty text."""
    for file in files:
        try:
            return Path("/sys/fs/cgroup", file).read_text().strip()
        except (OSError, ValueError):
            pass
    return ""


def cores():
    quota, _, period = allowed("cpu.max").partition(" ")
    most = max(1, -(-int(quota) // int(period))) if quota.isdigit() and period.isdigit() else WORKERS
    return min(WORKERS, most, len(os.sched_getaffinity(0)))


def start(index, paths):
    """Return a Reader for these files, or None if one process reads them just as well."""
    if cores() < 2 or sum(len(index.texts[path]) for path in paths) < LEAST:
        return None
    try:
        return Reader(index, paths)
    except OSError:         # no memory or no process left for a helper
        return None


class Reader:
    """The helper process, as the index sees it."""

    def __init__(self, index, paths):
        self.process = subprocess.Popen(
            [sys.executable, "-E", "-s", "-B", "-m", "commands.source_read"], cwd=Path(__file__).resolve().parents[1],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0, start_new_session=True)
        try:
            with os.fdopen(os.dup(self.process.stdin.fileno()), "wb") as out:
                pickle.dump((sys.getrecursionlimit(), {path: index.texts[path] for path in paths}, index.build), out, -1)
            self.process.stdin.close()
        except BrokenPipeError:
            raise self.ended() from None

    def ended(self):
        """What to raise when there is nothing more to read."""
        code = self.process.wait()
        self.close()
        return Ended(code < 0 or code == KILLED)

    def results(self, index, function, count):
        """Give (path, value, whether something could not be read) for each file, or a path of None while waiting."""
        source = self.process.stdout.fileno()
        while count:
            if not select.select([source], [], [], WAIT)[0]:
                yield None, None, False
                continue
            try:
                data = message(source)
            except EOFError:
                raise self.ended() from None
            path, value, bad = pickle.loads(data)
            if value is None:       # nothing that can be sent
                path, value, bad = function(path)
            elif hasattr(value, "attach"):
                value.attach(index.texts[path])
            count -= 1
            yield path, value, bad

    def close(self):
        """End the helper and its workers."""
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.process.wait()
        for file in (self.process.stdin, self.process.stdout):
            file.close()


def exactly(source, size):
    data = bytearray(size)
    view, at = memoryview(data), 0
    while at < size:
        got = os.readv(source, [view[at:]])
        if not got:
            raise EOFError
        at += got
    return data


def message(source):
    return exactly(source, int.from_bytes(exactly(source, HEAD), "big"))


def send(target, data):
    for part in (len(data).to_bytes(HEAD, "big"), data):
        view = memoryview(part)
        while view:
            view = view[os.write(target, view):]


def work(function, paths, orders, results):
    """Be a worker: a file number in, a result out."""
    gc.enable()
    while order := os.read(orders, HEAD):
        path, value, bad = function(paths[int.from_bytes(order, "big")])
        try:
            if isinstance(value, source_c.Facts):
                source_c.share(value)
            data = pickle.dumps((path, value, bad), -1)
        except (RecursionError, MemoryError):
            data = pickle.dumps((path, None, bad), -1)
        send(results, data)


def share(function, paths, sizes, target, keep):
    """Do one step for all files in workers, pass on the results and `keep` them too, if asked."""
    waiting = deque(sorted(range(len(paths)), key=lambda number: -sizes[paths[number]]))
    workers = {}
    gc.freeze()     # a collection would copy the memory that the workers have in common
    for _ in range(min(cores(), len(paths))):
        orders, order = os.pipe()
        results, result = os.pipe()
        child = os.fork()
        if not child:
            code = 1
            try:
                for other, (mine, _) in workers.items():
                    os.close(other)
                    os.close(mine)
                os.close(order)
                os.close(results)
                work(function, paths, orders, result)
                code = 0
            except BrokenPipeError:
                pass        # nobody wants the rest
            finally:
                os._exit(code)
        os.close(orders)
        os.close(result)
        workers[results] = order, [0]

    def give(order, busy):
        while waiting and busy[0] < QUEUED:
            os.write(order, waiting.popleft().to_bytes(HEAD, "big"))
            busy[0] += 1

    for order, busy in workers.values():
        give(order, busy)
    left = len(paths)
    while left:
        for results in select.select(list(workers), [], [])[0]:
            data = message(results)     # a worker that is gone ends this process too, see main()
            order, busy = workers[results]
            busy[0] -= 1
            give(order, busy)
            send(target, data)
            if keep is not None:
                keep(*pickle.loads(data))
            left -= 1
    for results, (order, _) in workers.items():
        os.close(order)
        os.close(results)
    for _ in workers:
        os.wait()


def main():
    from commands import source_index

    gc.disable()
    os.nice(5)          # searches go first
    target = os.dup(1)
    os.dup2(2, 1)
    limit, texts, build = pickle.load(sys.stdin.buffer)
    sys.setrecursionlimit(limit)
    index = source_index.Index(texts, build, wait=False)
    sizes = {path: len(text) for path, text in texts.items()}
    sources = dict.fromkeys(texts)

    def keep(path, source, _):
        if source is None:
            source = index.lex(path)[1]
        source.attach(texts[path])
        sources[path] = source

    try:
        share(index.lex, list(texts), sizes, target, keep)
        index.gather(sources)
        share(index.read, [path for path in texts if path.endswith(source_index.C_FILES)], sizes, target, None)
    except (EOFError, BrokenPipeError):
        # A worker is gone, or whoever wanted the results.
        for _ in range(20):
            try:
                gone, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break       # there are no workers at this moment
            if gone:
                return KILLED if os.WIFSIGNALED(status) else 1
            time.sleep(0.05)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
