"""Check this offline reader candidate without touching a shared server."""

import argparse
import json
import os
import tempfile
from pathlib import Path

from . import batch, runtime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="task", required=True)
    commands.add_parser("doctor", help="verify local versions, compiler and bridge startup")
    local = commands.add_parser("describe", help="import one small local program without analysis")
    local.add_argument("file", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="reader-") as home:
            os.environ["HOME"] = home
            if args.task == "doctor":
                result = runtime.doctor()
            elif args.task == "describe":
                result = batch.describe(args.file)
    except batch.BatchError as exc:
        error = {"code": "import_failed", "message": str(exc)}
        print(json.dumps({"status": "error", "result": None, "error": error}))
        return 1
    except Exception:
        # Child process output can include local paths. Keep it off the wire.
        error = {"code": "runtime_failed", "message": "Check the selected image and writable scratch space."}
        print(json.dumps({"status": "error", "result": None, "error": error}))
        return 1
    print(json.dumps({"status": "ok", "result": result, "error": None}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
