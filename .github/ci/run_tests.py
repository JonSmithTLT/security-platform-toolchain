#!/usr/bin/env python3
"""Run the tests that need no image: each file in a process of its own, several at once.

    python .github/ci/run_tests.py [--part 1/3] [--at-once 4]

--part takes a share of the files, so that several machines can divide them. No list says which file goes where: the largest
files are dealt out first. Within a part, a process that is done takes the next file, so one slow file holds up no other.
"""

import argparse
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
NOTHING_RAN = 5  # pytest's exit code for a file that is skipped as a whole


def share(files, part, parts):
    """The files of one part. `files` has (size, name). They are dealt out as cards, and every second round goes backwards."""
    ordered = [name for _, name in sorted(files, key=lambda file: (-file[0], file[1]))]
    turn = [*range(parts), *reversed(range(parts))]
    return [name for number, name in enumerate(ordered) if turn[number % len(turn)] == part - 1]


def let_tests_be_stopped():
    """A shell starts a command with & or nohup so that it ignores Ctrl+C or a closed terminal, and so would every test."""
    for number in (signal.SIGINT, signal.SIGHUP):
        if signal.getsignal(number) == signal.SIG_IGN:
            # Still nothing happens here. But what starts from here has the usual behavior again.
            signal.signal(number, lambda *_: None)


def run(name, scratch, end=None, python=sys.executable, **options):
    """Run one file. After `end` it does not start, and what still runs then is stopped: its code is None, or 1 if a test failed by then."""
    begin = time.monotonic()
    if end and begin >= end:
        return name, None, "", 0
    child = subprocess.Popen([python, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--durations=3", "--durations-min=5",
                              f"--basetemp={scratch}/{re.sub('[^a-z0-9]', '_', name)}", name],
                             cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", **options)
    try:
        said, _ = child.communicate(timeout=end and end - begin)
    except subprocess.TimeoutExpired:
        # As Ctrl+C, so that the fixtures of the tests end what they started.
        child.send_signal(signal.SIGINT)
        try:
            said, _ = child.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            child.kill()
            said, _ = child.communicate()
        failed = re.search(r"^[1-9]\d* failed\b", said, re.MULTILINE)
        return name, 1 if failed else None, said, time.monotonic() - begin
    return name, child.returncode, said, time.monotonic() - begin


@contextmanager
def ended_by_ctrl_c(*pools):
    """Without this, a pool starts all files that still wait before it ends."""
    try:
        yield
    except KeyboardInterrupt:
        for pool in pools:
            pool.shutdown(wait=False, cancel_futures=True)
        print("\nStopped. What ran so far is no result.", file=sys.stderr, flush=True)
        raise SystemExit(130) from None


def part_of(value):
    found = re.fullmatch(r"([1-9]\d*)/([1-9]\d*)", value)
    if not found or int(found[1]) > int(found[2]):
        raise argparse.ArgumentTypeError("give a part such as 1/3")
    return int(found[1]), int(found[2])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--part", type=part_of, default=(1, 1))
    parser.add_argument("--at-once", type=int, default=os.cpu_count())
    args = parser.parse_args()
    let_tests_be_stopped()
    found = [path for folder in (".github/ci", "tests") for path in (ROOT / folder).rglob("test_*.py")]
    files = share([(path.stat().st_size, path.relative_to(ROOT).as_posix()) for path in found], *args.part)
    if not files:
        print("There are no tests in this part.")
        return 1
    print(f"{len(files)} of {len(found)} test files, {args.at_once} at once", flush=True)
    failed, skipped, begin = [], [], time.monotonic()
    with tempfile.TemporaryDirectory(prefix="spt-tests-") as scratch, ThreadPoolExecutor(args.at_once) as pool, \
            ended_by_ctrl_c(pool):
        for number, waiting in enumerate(as_completed([pool.submit(run, name, scratch) for name in files]), 1):
            name, code, said, seconds = waiting.result()
            (failed if code not in (0, NOTHING_RAN) else skipped if code == NOTHING_RAN else []).append(name)
            print(f"\n[{number}/{len(files)}] {name}, {seconds:.0f} s\n{said.strip()}", flush=True)
    print(f"\n{len(files)} test files in {time.monotonic() - begin:.0f} s")
    if skipped:
        print(f"Skipped as a whole: {', '.join(skipped)}")
    if failed:
        print(f"FAILED: {', '.join(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
