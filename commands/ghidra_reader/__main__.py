"""Check the image, import local metadata, analyze or export locally or read saved programs from an authorized server."""

import asyncio
import json
import os
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

from commands import spt_settings

from . import batch, check_page, config, gaps, job_answers, local_batch, local_mcp, runtime, service, shared, verbose_export


def report(args, error, stream=None):
    """Print why a command failed, as an answer for a program. A full export says it to a person too."""
    if drawn():
        verbose_export.SCREEN.failed(error)
        return
    export = args.task == "export-verbose"
    if not export or not sys.stdout.isatty():
        print(json.dumps(job_answers.failed(args.task, error["code"], error["message"])), file=stream)
    if export:
        # Without a terminal, stderr has only JSON lines until here.
        if args.settings_note and not sys.stdout.isatty():
            tell(args.settings_note)
        whole = error["message"].startswith(gaps.WHOLE_EXPORT)
        tell(("" if whole else "The export did not finish. ") + f"{error['code']}: {error['message']}")


def drawn():
    """Whether a person watches this command on a screen of its own."""
    return hasattr(verbose_export.SCREEN, "succeeded")


def tell(text):
    """Print text for a person: to the terminal, or to stderr if a program may read stdout."""
    if sys.stdout.isatty():
        verbose_export.say(text, 1)
        return
    sys.stdout.flush()
    # Docker copies stdout and stderr separately. Without a pause the text can appear first.
    # The answer is out, so Ctrl+C has nothing left to stop.
    with suppress(KeyboardInterrupt):
        time.sleep(0.2)
    verbose_export.say(text)


def main():
    parser = job_answers.Parser(prog="ghidra-reader", description=__doc__)
    commands = parser.add_subparsers(dest="task", required=True)
    commands.add_parser("version", help="print the component candidate and supported contracts offline")
    commands.add_parser("doctor", help="verify local versions, compiler and bridge CLI availability")
    local = commands.add_parser("describe", help="import one small local program without analysis")
    local.add_argument("file", type=Path)
    local_batch.arguments(commands)
    settings = verbose_export.arguments(commands)
    check_page.arguments(commands)
    local_mcp.arguments(commands)
    service.arguments(commands)
    shared.arguments(commands)
    commands.add_parser("store-login", help="keep the login of a Ghidra Server that arrives as JSON on standard input; "
                        "mcp-servers/ghidra_login.py runs this")
    args = spt_settings.parse(parser, None, {"export-verbose": settings}, folder=verbose_export.settings_folder, command="task")
    if args.settings_note and sys.stdout.isatty():
        verbose_export.say(args.settings_note)
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="reader-") as home:
            os.environ["HOME"] = home
            if args.task == "version":
                result = json.loads(Path(__file__).with_name("compatibility.json").read_bytes())
            elif args.task == "doctor":
                result = runtime.doctor()
            elif args.task == "store-login":
                try:
                    config.store(sys.stdin.read(8 << 20))
                except config.ReaderError as exc:
                    report(args, {"code": str(exc), "message": "The login was not stored, because it is not valid."})
                    return 1
                result = {"stored": True}
            elif args.task == "describe":
                result = batch.describe(args.file)
            elif args.task in ("analyze", "run-script"):
                result = local_batch.execute(args)
            elif args.task == "export-verbose":
                result = verbose_export.execute(args)
            elif args.task == "check-export":
                return check_page.run(args)
            elif args.task in ("headless", "bridge"):
                return local_mcp.execute(Path(home), args)
            elif args.task == "serve":
                return shared.execute(Path(home), args, sys.argv[1:])
            else:
                result = service.execute(Path(home), args)
    except local_mcp.LocalMcpError as exc:
        error = {"code": exc.code, "message": exc.message}
        # A server leaves standard output to its protocol. A job gives its answer there.
        report(args, error, sys.stderr if args.task in job_answers.SERVERS else None)
        return 1
    except verbose_export.ExportError as exc:
        verbose_export.ignore_stops()
        error = {"code": exc.code, "message": exc.message}
        report(args, error)
        return 1
    except batch.BatchError as exc:
        code = "IMPORT_FAILED" if args.task == "describe" else "BATCH_FAILED"
        error = {"code": code, "message": str(exc)}
        report(args, error)
        return 1
    except (Exception, asyncio.CancelledError, KeyboardInterrupt) as exc:
        if args.task == "export-verbose":
            verbose_export.ignore_stops()
        # Child process output can include local paths. Keep it off the wire.
        if args.task in ("headless", "bridge"):
            error = {"code": "RUNTIME_FAILED", "message": "Check the selected image and writable scratch space."}
            report(args, error, sys.stderr)
            return 1
        if args.task not in ("version", "doctor", "describe", "analyze", "run-script", "export-verbose", "check-export"):
            return service.report_failure(args.task, service.error_code(exc))
        error = {"code": "RUNTIME_FAILED", "message": "Check the selected image and writable scratch space."}
        if isinstance(exc, KeyboardInterrupt):
            error = {"code": "STOPPED", "message": "stopped by a signal"}
        report(args, error)
        return 1
    if args.task == "mcp":
        return 0
    if args.task not in ("version", "doctor", "describe", "analyze", "run-script", "export-verbose", "export", "store-login",
                         "verify-export"):
        print(json.dumps(result, allow_nan=False))
        return 0 if result["status"] in ("ok", "empty") else 1
    if drawn():
        verbose_export.SCREEN.succeeded(result)
        if local_batch.UNLISTED:
            tell("\n".join(local_batch.UNLISTED))
        return 0
    if args.task != "export-verbose" or not sys.stdout.isatty():
        print(json.dumps(job_answers.done(args.task, result)))
    if args.task == "export-verbose":
        if args.settings_note and not sys.stdout.isatty():
            tell(args.settings_note)
        tell(verbose_export.summary(result))
    if local_batch.UNLISTED:
        tell("\n".join(local_batch.UNLISTED))
    return 0


if __name__ == "__main__":
    config.no_core_dumps()
    raise SystemExit(main())
