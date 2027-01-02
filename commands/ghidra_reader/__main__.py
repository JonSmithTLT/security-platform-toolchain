"""Check the image, import local metadata, analyze or export locally or read saved programs from an authorized server."""

import asyncio
import json
import os
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

from commands import command_help, spt_settings

from . import batch, check_page, config, gaps, job_answers, local_batch, local_mcp, runtime, service, shared, verbose_export


OUT = '-v "$PWD:/sample:ro" -v "$PWD/results:/artifacts"'
PROJECT = '-v "$PWD/project:/project:ro"'
LOGIN = '-v "spt-ghidra-$(id -u):/run/spt:ro"'


def _call(words, *options, **how):
    return command_help.in_image("ghidra-reader", words, *options, **how)


def _server(words, *options, **how):
    """A call that signs in to the Ghidra Server, with the login that mcp-servers/ghidra_login.py keeps."""
    return _call(words, LOGIN, *options, **how).replace("--network none ", "").replace(":$(id -g)", ":60999")


DATA, LOCAL, SERVER = "docs/tasks/ghidra-verbose-export.md", "docs/tasks/ghidra-local.md", "docs/tasks/ghidra-server.md"
LIMITS = ["--timeout", "--cores", "--heap-mb", "--max-file-mib", "--no-analysis"]
# What the help of each command has beside its options. tests/commands.toml has the files of these calls.
USE = {
    "version": {"guide": "docs/images/ghidra-reader.md", "calls": [(_call("version", makes=""), "Which Ghidra is in the image, and which formats it reads and writes")],
             "then": "export-verbose writes what this Ghidra sees in a program."},
    "doctor": {"guide": "docs/images/ghidra-reader.md", "calls": [(_call("doctor", makes=""), "Whether Ghidra, Java and the other tools in the image work")],
             "then": "export-verbose writes what this Ghidra sees in a program."},
    "describe": {"guide": LOCAL, "calls": [(_call("describe /sample/rev", '-v "$PWD:/sample:ro"', makes=""), "Format, processor and entry points, in a few seconds")],
                 "then": "export-verbose writes all about the program."},
    "analyze": {"guide": LOCAL, "description": "Let Ghidra analyze one program, and say what it found. To get the C and all names as files, use export-verbose.",
                "calls": [(_call("analyze /sample/rev --output /artifacts", OUT), "Counts of what Ghidra found, in a report"),
                          (_call("analyze /sample/rev --output /artifacts --project-dir /project", OUT, '-v "$PWD/project:/project"', makes="results project"), "And keep the Ghidra project, to open it in Ghidra")],
                "parts": {"The program": ["file", "--output"], "How long, and with what": LIMITS, "The Ghidra project": ["--project-dir", "--project-name"],
                          "More": ["--scratch-dir", "--job-id"]},
                "then": "mcp --local-project lets an agent ask about the project that was kept."},
    "run-script": {"guide": LOCAL, "description": "Let Ghidra analyze one program, and then run a script of yours on it.",
                   "calls": [(_call("run-script /sample/rev --output /artifacts --script-dir /sample/scripts --post-script Count.java", OUT), "With scripts/Count.java")],
                   "parts": {"The program, and the script": ["file", "--output", "--script-dir", "--post-script", "--script-arg"], "How long, and with what": LIMITS,
                             "The Ghidra project": ["--project-dir", "--project-name"], "More": ["--scratch-dir", "--job-id"]},
             "then": "Look at what the script wrote. export-verbose needs no script for the C, the types and the names."},
    "export-verbose": {"guide": DATA, "description": "Write all that Ghidra sees in a program into files: the C of each function, types, strings, globals and who uses them. One that was stopped goes on with --resume.",
                       "calls": [(_call("export-verbose /sample/rev --output /artifacts/rev", OUT, watch=True), "A program on this machine, with the steps on the screen"),
                                 (_call("export-verbose /sample/rev --output /artifacts/rev --resume", OUT), "Go on with one that was stopped"),
                                 (_call("export-verbose --output /artifacts/rev --fill-gaps --function-timeout 20m", OUT), "Only what ran out of time, with more of it")],
                       "parts": {"What is exported": ["file", "--local-project", "--repository", "--path", "--revision", "--kinds", "--output"],
                                 "Go on, and fill gaps": ["--resume", "--export-now", "--fill-gaps", "--retry-slow"],
                                 "How long, and with what": ["--timeout", "--analysis-timeout", "--function-timeout", "--cores", "--heap-mb", "--max-file-mib", "--no-analysis"],
                                 "The files": ["--no-sqlite", "--part-mib", "--checkpoint-every", "--heartbeat-interval"],
                                 "More": ["--scratch-dir", "--backend-log", "--settings", "--stall-function"]},
                       "epilog": "On the machine itself, `spt run export PROGRAM` starts this, and goes on by itself with what was stopped.",
                       "then": "check-export says what the export lacks, and which C can't be trusted."},
    "check-export": {"guide": DATA, "calls": [(_call("check-export /artifacts/rev", '-v "$PWD/results:/artifacts:ro"', makes=""), "What the export of rev lacks"),
                                             (_call("check-export /artifacts/rev --program /sample/rev", '-v "$PWD:/sample:ro" -v "$PWD/results:/artifacts:ro"', makes=""), "And whether each function of its symbol table is there")],
                     "then": "export-verbose --fill-gaps does only what is missing."},
    "headless": {"guide": LOCAL, "description": "Start the GhidraMCP server on a Ghidra project of this machine, which it can change. For reading alone, use mcp.",
                 "calls": [(_call("headless --project-dir /project", '--name spt-headless -v "$PWD/project:/project"', makes=""), "Serve this project until Ctrl+C. The token is in the project's folder")],
                 "parts": {"The project": ["--project-dir", "--allow-scripts"], "Who can reach it": ["--bind", "--port", "--allow-non-loopback", "--auth-token-file", "--write-token-file"],
                           "With what": ["--heap-mb", "--max-cpu"]},
                 "then": "bridge connects an agent with it."},
    "bridge": {"guide": LOCAL, "description": "Connect an agent with the server that headless started, over standard input and output.",
               "calls": [(_call("bridge --auth-token-file /run/token", '-i --network container:spt-headless -v "$PWD/project/.spt-headless-token:/run/token:ro"', makes="").replace("--network none ", ""),
                          "The line for the settings of the agent. The server's container is named spt-headless")],
             "then": "Ask the agent for the functions of the program."},
    "mcp": {"guide": "docs/tasks/ghidra-research.md", "description": "Answer an agent's questions about programs in Ghidra, over standard input and output. Nothing is changed.",
            "calls": [(_call("mcp --local-project /project", f"-i {PROJECT}", makes=""), "The line for the settings of the agent, for a project on this machine")],
            "epilog": "For a Ghidra Server, mcp-servers/setup.py --ghidra keeps these tools running for all agents, so that no agent needs this line.",
             "then": "Put the line into the settings of your agent, and ask it for the functions of the program."},
    "serve": {"guide": "docs/tasks/mcp-servers.md", "description": "The same tools over HTTP for several agents. mcp-servers/setup.py --ghidra starts it, so nobody types this.",
             "calls": [("python3.12 mcp-servers/setup.py --ghidra", "Start it on your machine, from SPT's folder")],
             "then": "spt servers shows whether it works."},
    "store-login": {"guide": SERVER, "description": "Keep the login of a Ghidra Server that arrives as JSON on standard input. mcp-servers/ghidra_login.py runs this, so nobody types it.",
             "calls": [("python3.12 mcp-servers/ghidra_login.py", "Give the login, from SPT's folder")],
             "then": "spt servers shows whether the login works."},
    "repositories": {"guide": SERVER, "calls": [(_server("repositories", makes=""), "The repositories of your Ghidra Server that the stored login can read")],
                     "then": "browse lists the programs in one."},
    "browse": {"guide": SERVER, "calls": [(_server("browse --repository Example", makes=""), "The folders and programs at the top of the repository Example")],
               "then": "export-verbose --repository Example --path /rev exports one of them."},
    "read": {"guide": SERVER, "calls": [(_server("read --repository Example --path /rev", makes=""), "The first ten functions, without C")],
             "then": "export-verbose --repository Example --path /rev writes them all, with their C."},
    "export": {"guide": SERVER, "description": "Write the list of the functions of one saved program into a folder, with a checksum for each file. For the C and everything else, use export-verbose --repository.",
               "calls": [(_server("export --repository Example --path /rev", '-v "$PWD/results:/artifacts"'), "Into results/rev")],
               "parts": {"The program": ["--repository", "--path", "--revision", "--output"], "A long list": ["--checkpoint", "--resume-sha256", "--timeout-seconds"],
                         "To find a fault": ["--backend-log", "--diagnostics", "--operation-id"]}, "then": "verify-export checks it again, without the server."},
    "verify-export": {"guide": SERVER, "calls": [(_call("verify-export /artifacts/rev", '-v "$PWD/results:/artifacts:ro"', makes=""), "Whether each file has its checksum")],
             "then": "If a file is wrong, export it again."},
}
COMMANDS = {"A program on this machine": ["export-verbose", "check-export", "describe", "analyze", "run-script"],
            "Your Ghidra Server": ["repositories", "browse", "read", "export", "verify-export"], "For an agent": ["mcp", "headless", "bridge"],
            "The image itself": ["doctor", "version"], "Started by SPT itself": ["serve", "store-login"]}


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
    parser = job_answers.Parser(prog="ghidra-reader", description="Open a program in Ghidra without its window: export what Ghidra sees, answer an agent, or read a Ghidra Server.",
                                calls=USE["export-verbose"]["calls"][:1] + USE["check-export"]["calls"][:1], parts=COMMANDS, guide="docs/images/ghidra-reader.md", image=True,
                                epilog=USE["export-verbose"]["epilog"], then="Each command has its own help, such as: export-verbose --help, after the image's name.")
    commands = parser.add_subparsers(dest="task", required=True)
    commands.add_parser("version", help="say which Ghidra and which formats are in the image")
    commands.add_parser("doctor", help="say whether Ghidra and the tools beside it work")
    local = commands.add_parser("describe", help="say what kind of file a program is, without analysis")
    local.add_argument("file", type=Path, help="the program")
    local_batch.arguments(commands)
    settings = verbose_export.arguments(commands)
    check_page.arguments(commands)
    local_mcp.arguments(commands)
    service.arguments(commands)
    shared.arguments(commands)
    commands.add_parser("store-login", help="keep the login of a Ghidra Server that arrives as JSON on standard input; "
                        "mcp-servers/ghidra_login.py runs this")
    for name, about in USE.items():
        commands.choices[name].about(**about)
    args = spt_settings.parse(parser, None, {"export-verbose": settings}, folder=verbose_export.settings_folder, command="task")
    if args.task == "export-verbose" and not (args.resume or args.fill_gaps) and all(given is None for given in (args.file, args.local_project, args.repository, args.path)):
        commands.choices[args.task].error("give a file, or --local-project, or --repository and --path")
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
