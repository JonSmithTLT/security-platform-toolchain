"""Every minute, compare what a fuzzing job says with what AFL++'s own files and Docker say.

watch.py JOB_FOLDER STOP_FILE STATE_FOLDER OUTPUT
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

job, stop, state, output = map(Path, sys.argv[1:5])


def size(folder):
    return round(sum(os.lstat(os.path.join(top, name)).st_size for top, _, names in os.walk(folder) for name in names
                     if os.path.lexists(os.path.join(top, name))) / 1e6, 1)


def stats(path):
    return dict((part.strip() for part in line.split(":", 1)) for line in path.read_text().splitlines() if ":" in line)


with output.open("a", buffering=1) as log:
    while not stop.exists():
        row = {"time": time.strftime("%H:%M:%S", time.gmtime())}
        try:
            beat = json.loads(next(job.rglob("heartbeat.json")).read_text())
            row["says"] = {k: beat.get(k) for k in ("state", "timestamp", "elapsed_seconds", "exec_count", "crash_count", "hang_count",
                                                    "execs_per_second", "edges_found", "corpus_count", "memory_bytes", "cores")}
            row["says"]["workers"] = [[w.get("name"), w.get("state")] for w in beat.get("workers") or []]
        except Exception as exc:
            row["says"] = f"{type(exc).__name__}: {exc}"
        try:
            own = [stats(path) for path in sorted(state.rglob("fuzzer_stats"))]
            row["afl"] = {"processes": len(own), "execs": sum(int(s["execs_done"]) for s in own),
                          "crashes": sum(int(s["saved_crashes"]) for s in own), "edges": [int(s["edges_found"]) for s in own],
                          "oldest_update": round(time.time() - min(int(s["last_update"]) for s in own))}
        except Exception as exc:
            row["afl"] = f"{type(exc).__name__}: {exc}"
        row["afl_processes"] = int(subprocess.run(["pgrep", "-c", "afl-fuzz"], capture_output=True, text=True).stdout or 0)
        row["docker"] = [json.loads(line) for line in subprocess.run(
            ["docker", "stats", "--no-stream", "--format", '{"name":"{{.Name}}","cpu":"{{.CPUPerc}}","memory":"{{.MemUsage}}","pids":"{{.PIDs}}"}'],
            capture_output=True, text=True).stdout.splitlines()]
        row["job_mb"], row["state_mb"], row["free_mb"] = size(job), size(state), round(os.statvfs(job).f_bavail * os.statvfs(job).f_frsize / 1e6)
        memory = dict(line.split(":") for line in Path("/proc/meminfo").read_text().splitlines())
        row["host_available_mb"] = int(memory["MemAvailable"].split()[0]) // 1024
        log.write(json.dumps(row) + "\n")
        for _ in range(60):
            if stop.exists():
                break
            time.sleep(1)
