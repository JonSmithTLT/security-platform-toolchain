"""Run the short fuzzing example of docs/images/qa-native.md again and again, several at once, and keep each run that prints something else.

example.py MINUTES AT_ONCE [OPTION OF FUZZ...]
"""
import collections
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "scripts")
import check_docs  # noqa: E402

minutes, at_once, options = float(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]
name = "-".join(["example", str(at_once), *options]).replace("--", "")
expected = check_docs.first_run(Path("docs/images/qa-native.md").read_text())[1]
out, scratch = Path.home() / "evidence" / name, Path.home() / "rehearsal" / name
out.mkdir(parents=True)
end = time.time() + minutes * 60


def one(number):
    folder = scratch / str(number)
    folder.mkdir(parents=True)
    begin = time.time()
    run = subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "JOB_ID=first-run",
                          "-v", f"{folder}:/artifacts", "registry.internal/security-platform/spt-qa-native:latest", "fuzz", "--engine", "libfuzzer",
                          "--allow-default-seed", "--timeout", "10", "--build-source", "/opt/spt/examples/qa/native/libfuzzer_target.c", *options],
                         capture_output=True, text=True)
    text = re.sub(r"\x1b\[[0-9;]*m", "", run.stderr)
    missing = check_docs.not_printed(expected, text)
    if missing or run.returncode:
        (out / f"{number}.log").write_text(f"exit {run.returncode}, not printed: {missing}\n{run.stderr}\n--- stdout\n{run.stdout}")
        shutil.make_archive(str(out / str(number)), "gztar", folder)
    shutil.rmtree(folder, ignore_errors=True)
    lines = [line for line in text.splitlines() if re.match(r"- (Stop reason|Crashes|Hangs)|## Different|\| +\d+ +\|", line)]
    return time.time() - begin, bool(missing or run.returncode), "; ".join(re.sub(" +", " ", line) for line in lines)


kinds, number, slowest, failed = collections.Counter(), 0, 0, 0
with concurrent.futures.ThreadPoolExecutor(at_once) as pool:
    waiting = set()
    while time.time() < end or waiting:
        while time.time() < end and len(waiting) < at_once:
            number += 1
            waiting.add(pool.submit(one, number))
        done, waiting = concurrent.futures.wait(waiting, return_when=concurrent.futures.FIRST_COMPLETED)
        for future in done:
            seconds, bad, kind = future.result()
            kinds[(bad, kind)] += 1
            failed, slowest = failed + bad, max(slowest, seconds)
summary = {"options": options, "at_once": at_once, "runs": number, "failed": failed, "slowest": round(slowest, 1),
           "kinds": [[count, bad, kind] for (bad, kind), count in kinds.most_common()]}
(out / "summary.json").write_text(json.dumps(summary, indent=1))
print(json.dumps(summary, indent=1), flush=True)
