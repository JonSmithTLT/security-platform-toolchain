"""Compare a trusted local checkout or inventory a source-only folder."""

import argparse
import os
import runpy
import tempfile
from pathlib import Path


def source(value):
    if not value.strip():
        raise argparse.ArgumentTypeError("select a directory")
    return Path(value)


def configure(parser, command):
    parser.add_argument("--input", required=True, type=source, help="worktree root or source-only folder")
    parser.add_argument("--base", help="compare from this local Git commit")
    parser.add_argument("--head", default="HEAD", help="compare to this local Git commit (default HEAD)")


def inspect(worker, args):
    if (args.base is not None and not args.base.strip()) or not args.head.strip():
        raise ValueError("expected a Git revision")
    # A shell running inside a different Git project may already select its
    # metadata or index. Isolate this CLI call and restore the caller's settings.
    local = {
        "PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
    previous = {k: v for k, v in os.environ.items() if k == "PATH" or k.startswith("GIT_")}
    try:
        for key in previous:
            del os.environ[key]
        os.environ.update(local)
        return worker["inspect"](args.input.resolve(), args.base or "", args.head)
    finally:
        for key in local:
            os.environ.pop(key, None)
        os.environ.update(previous)


def execute(args, job):
    worker = runpy.run_path(str(job.path("commands/file_jobs/workers/diff-impact.py")))
    target = str(args.input)
    try:
        details, names = inspect(worker, args)
        if any("\n" in name or "\r" in name for name in names):
            raise ValueError("changed-files.txt cannot represent a path containing CR or LF")
        lines = "".join(name + "\n" for name in names).encode("utf-8")
        details["changed_file_count"] = len(names)
        with tempfile.TemporaryDirectory(dir=job.results) as stage:
            raw = Path(stage) / "raw"
            raw.mkdir()
            (raw / "changed-files.txt").write_bytes(lines)
            worker["write_json"](raw / "impact.json", {
                "schema_version": "1.0.0", "target": target, **details, "changed_files": names,
            })
            raw.replace(job.raw)
    except (OSError, ValueError) as exc:
        job.raw.rmdir()
        return job.finish(1, target, message=str(exc))

    job.log.write_text(f"{details['mode']}: {len(names)} paths\n", encoding="utf-8")
    result = {
        "schema_version": "1.0.0", "tool": job.tool, "target": target, "status": "success",
        "summary": dict.fromkeys(("total", "critical", "high", "medium", "low", "info"), 0),
        "findings": [], **details,
    }
    return job.finish(0, target, result=result, mode=details["mode"], changed_file_count=len(names))
