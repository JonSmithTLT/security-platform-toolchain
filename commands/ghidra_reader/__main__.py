"""Check the image, import local metadata, analyze or export locally or read saved programs from an authorized server."""

import argparse
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from . import batch, local_batch, local_mcp, runtime, service, shared, verbose_export


def report(args, error, stream=None):
    """Print why a command failed: as JSON, or as text for a person who runs an export."""
    if args.task == "export-verbose" and not args.json:
        print(f"The export did not finish. {error['code']}: {error['message']}", file=sys.stderr)
    else:
        print(json.dumps({"status": "error", "result": None, "error": error}), file=stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="task", required=True)
    commands.add_parser("version", help="print the component candidate and supported contracts offline")
    commands.add_parser("doctor", help="verify local versions, compiler and bridge CLI availability")
    local = commands.add_parser("describe", help="import one small local program without analysis")
    local.add_argument("file", type=Path)
    local_batch.arguments(commands)
    verbose_export.arguments(commands)
    local_mcp.arguments(commands)
    service.arguments(commands)
    shared.arguments(commands)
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
            elif args.task in ("analyze", "run-script"):
                result = local_batch.execute(args)
            elif args.task == "export-verbose":
                result = verbose_export.execute(args)
            elif args.task in ("headless", "bridge"):
                return local_mcp.execute(Path(home), args)
            elif args.task == "serve":
                return shared.execute(Path(home), args, sys.argv[1:])
            else:
                result = service.execute(Path(home), args)
    except local_mcp.LocalMcpError as exc:
        error = {"code": exc.code, "message": exc.message}
        report(args, error, sys.stderr)
        return 1
    except verbose_export.ExportError as exc:
        error = {"code": exc.code, "message": exc.message}
        report(args, error)
        return 1
    except batch.BatchError as exc:
        code = "import_failed" if args.task == "describe" else "batch_failed"
        error = {"code": code, "message": str(exc)}
        report(args, error)
        return 1
    except (Exception, asyncio.CancelledError, KeyboardInterrupt) as exc:
        # Child process output can include local paths. Keep it off the wire.
        if args.task in ("headless", "bridge"):
            error = {"code": "runtime_failed", "message": "Check the selected image and writable scratch space."}
            report(args, error, sys.stderr)
            return 1
        if args.task not in ("version", "doctor", "describe", "analyze", "run-script", "export-verbose"):
            return service.report_failure(args.task, service.error_code(exc))
        error = {"code": "runtime_failed", "message": "Check the selected image and writable scratch space."}
        report(args, error)
        return 1
    if args.task == "mcp":
        return 0
    if args.task not in ("version", "doctor", "describe", "analyze", "run-script", "export-verbose", "export",
                         "verify-export"):
        print(json.dumps(result, allow_nan=False))
        return 0 if result["status"] in ("ok", "empty") else 1
    if args.task == "export-verbose" and not args.json:
        # A name that this terminal's encoding does not have must not make a finished export look failed.
        sys.stdout.reconfigure(errors="backslashreplace")
        print(verbose_export.summary(result))
        return 0
    print(json.dumps({"status": "ok", "result": result, "error": None}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
