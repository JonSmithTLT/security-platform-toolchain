"""Expose a small stdio interface and the same read operations for shell callers."""

import asyncio
import json
import logging
import signal
import sys
import tempfile
from builtins import BaseExceptionGroup
from pathlib import Path

from common.spt_export import InvalidExport, verify

from . import config, routes, runtime, snapshot, transport
from .responses import output_schema, response
from .session import Reader


def arguments(commands):
    mcp = commands.add_parser("mcp", help="serve the six read-only tools over stdio")
    mcp.add_argument("--with-data", action="store_true", help="also read defined data and named C layouts")
    commands.add_parser("repositories", help="list repositories available to the mounted account")
    browse = commands.add_parser("browse", help="list a repository folder")
    browse.add_argument("--repository", required=True)
    browse.add_argument("--path", default="/")
    read = commands.add_parser("read", help="read a page of functions from one saved program")
    selection(read)
    read.add_argument("--offset", type=int, default=0)
    read.add_argument("--limit", type=int, default=10)
    export = commands.add_parser("export", help="save one verified listing to /artifacts/NAME")
    selection(export)
    export.add_argument("--output", type=Path, required=True)
    check = commands.add_parser("verify-export", help="verify an existing /artifacts/NAME without a server")
    check.add_argument("directory", type=Path)
    check.add_argument("--manifest-sha256", help="expected digest received independently")


def selection(parser):
    parser.add_argument("--repository", required=True)
    parser.add_argument("--path", required=True)
    parser.add_argument("--revision", type=int, required=True)


async def serve(reader):
    from mcp import types
    from mcp.server.lowlevel import Server
    from mcp.server.stdio import stdio_server

    server = Server("spt-ghidra-reader", version=runtime.VERSION,
                    instructions="Use open_program with the exact saved path and revision. "
                                 "Keep program handles in this session. Check status before reading records.")

    @server.list_tools()
    async def tools():
        return [types.Tool(name=name, description=description, inputSchema=routes.input_schema(name),
                           outputSchema=output_schema(name)) for name, (description, _) in reader.tools.items()]

    @server.call_tool(validate_input=False)
    async def call(name, arguments):
        # Validate in dispatch so invalid arguments follow the same error contract.
        if name not in reader.tools:
            return types.CallToolResult(isError=True, content=[types.TextContent(type="text", text="UNKNOWN_TOOL")])
        result = await reader.dispatch(name, arguments)
        text = json.dumps(result, allow_nan=False, separators=(",", ":"))
        return types.CallToolResult(
            structuredContent=result, content=[types.TextContent(type="text", text=text)],
            isError=result["status"] in ("partial", "error"),
        )

    async with stdio_server() as (source, target):
        await server.run(source, target, server.create_initialization_options())


async def read_page(reader, args):
    result = await reader.dispatch("open_program", {
        "repository": args.repository, "program_path": args.path, "revision": args.revision,
    })
    if result["status"] != "ok":
        return response("functions", error=result["error"]["code"])
    handle = result["records"][0]["program_id"]
    return await reader.dispatch("functions", {"program_id": handle, "offset": args.offset, "limit": args.limit})


async def run(home, args, spool=None):
    if args.task in ("read", "export"):
        selected = {"repository": args.repository, "program_path": args.path, "revision": args.revision}
        routes.validate("open_program", selected)
    if args.task == "read":
        # Check the requested page before opening a potentially large program.
        routes.validate("functions", {"program_id": "pending", "offset": args.offset, "limit": args.limit})
    if args.task == "browse":
        routes.validate("browse", {"repository": args.repository, "path": args.path})
    settings = config.load()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)
    try:
        extra = {"with_data": True} if args.task == "mcp" and args.with_data else {}
        async with transport.connected(settings, home, **extra) as client:
            async with Reader(client, server=settings.id, **extra) as reader:
                if args.task == "mcp":
                    return await serve(reader)
                if args.task == "read":
                    return await read_page(reader, args)
                if args.task == "export":
                    return await snapshot.capture(reader, selected, spool)
                if args.task == "browse":
                    return await reader.dispatch("browse", {"repository": args.repository, "path": args.path})
                if args.task == "repositories":
                    return await reader.dispatch("repositories", {})
                raise config.ReaderError("INVALID_ARGUMENT")
    finally:
        loop.remove_signal_handler(signal.SIGTERM)


def error_code(exc):
    if isinstance(exc, InvalidExport):
        return "INVALID_EXPORT"
    if isinstance(exc, BaseExceptionGroup):
        return error_code(exc.exceptions[0])
    if isinstance(exc, config.ReaderError):
        return str(exc)
    if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt)):
        return "CANCELLED"
    if isinstance(exc, TimeoutError):
        return "TIMEOUT"
    return "SESSION_FAILED"


def report_failure(task, code):
    if task == "mcp":
        print(json.dumps({"status": "error", "error": {"code": code}}), file=sys.stderr)
    elif task in ("export", "verify-export"):
        print(json.dumps({"status": "error", "result": None, "error": {"code": code}}))
    else:
        print(json.dumps(response("functions" if task == "read" else task, error=code)))
    return 1


def execute(home, args):
    # The SDK and its child transports can include source content in log messages.
    logging.disable(logging.CRITICAL)
    if args.task == "verify-export":
        return verify(snapshot.destination(args.directory, new=False), args.manifest_sha256)
    if args.task == "export":
        target = snapshot.destination(args.output, new=True)
        with tempfile.TemporaryFile(dir=home) as spool:
            selected = asyncio.run(run(home, args, spool))
            return snapshot.publish(target, selected, spool)
    return asyncio.run(run(home, args))
