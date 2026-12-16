"""Check the image, import local metadata or read saved programs from an authorized server."""

import argparse
import asyncio
import json
import os
import tempfile
from pathlib import Path

from . import batch, runtime, service


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="task", required=True)
    commands.add_parser("version", help="print the component candidate and supported contracts offline")
    commands.add_parser("doctor", help="verify local versions, compiler and bridge CLI availability")
    local = commands.add_parser("describe", help="import one small local program without analysis")
    local.add_argument("file", type=Path)
    service.arguments(commands)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="reader-") as home:
            os.environ["HOME"] = home
            if args.task == "version":
                result = json.loads(Path(__file__).with_name("compatibility.json").read_bytes())
            elif args.task == "doctor":
                result = runtime.doctor()
            elif args.task == "describe":
                result = batch.describe(args.file)
            else:
                result = service.execute(Path(home), args)
    except batch.BatchError as exc:
        error = {"code": "import_failed", "message": str(exc)}
        print(json.dumps({"status": "error", "result": None, "error": error}))
        return 1
    except (Exception, asyncio.CancelledError, KeyboardInterrupt) as exc:
        # Child process output can include local paths. Keep it off the wire.
        if args.task not in ("version", "doctor", "describe"):
            return service.report_failure(args.task, service.error_code(exc))
        error = {"code": "runtime_failed", "message": "Check the selected image and writable scratch space."}
        print(json.dumps({"status": "error", "result": None, "error": error}))
        return 1
    if args.task == "mcp":
        return 0
    if args.task not in ("version", "doctor", "describe", "export", "verify-export"):
        print(json.dumps(result, allow_nan=False))
        return 0 if result["status"] in ("ok", "empty") else 1
    print(json.dumps({"status": "ok", "result": result, "error": None}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
