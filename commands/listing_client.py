"""Read one whole saved listing from an already initialized SPT MCP session."""

import asyncio
import json
import tempfile
from contextlib import ExitStack, asynccontextmanager, suppress

from common.spt_export import InvalidExport
from commands import answer
from commands.ghidra_reader import answers, responses, routes, snapshot, wire
from commands.ghidra_reader.config import ReaderError, require


class ListingError(ReaderError):
    """An incomplete walk. The last checked position is diagnostic only."""

    def __init__(self, code, verified_rows):
        super().__init__(code)
        self.verified_rows = verified_rows


def _result(tool, asked, reply):
    """The result of the reader that an answer was made from. Anything else than a whole answer is a ValueError."""
    try:
        if (reply.keys() != set(answer.OUTPUT["required"]) or reply["schema"] != answer.SCHEMA or reply["data_schema"] != answers.name(tool)
                or reply["status"] not in (answer.OK, answer.EMPTY) or reply["gaps"] or reply["error"] is not None):
            raise ValueError("not a whole answer to this call")
        data, following, page = reply["data"], reply["next"], None
        if tool == "functions":
            if following is not None and following != {**asked, "offset": following["offset"]}:
                raise ValueError("the next page is of another question")
            page = {"offset": asked["offset"], "limit": asked["limit"], "next_offset": following and following["offset"],
                    **{key: data[key] for key in ("total", "function_count", "import_count")}}
        result = {"schema": "spt.tool-result/2", "tool": tool, "kind": responses.output_schema(tool)["properties"]["kind"]["const"],
                  "status": "ok" if data["rows"] else "empty", "source": data["source"], "records": data["rows"], "page": page,
                  "error": None}
    except (AttributeError, KeyError, TypeError):
        raise ValueError("not an answer of the reader") from None
    responses.validate_result(tool, result)
    return result


class _Session:
    """Adapt MCP replies to the same checked walk used by the export command."""

    def __init__(self, session, server, call_seconds):
        self.session = session
        self.server = server
        self.call_seconds = call_seconds
        self.handle = None
        self.retries = 2  # shared across the entire walk
        self.verified_rows = 0

    def staged(self, end):
        self.verified_rows = end

    async def dispatch(self, tool, arguments):
        routes.validate(tool, arguments)
        if tool == "close_program":
            # A lost close response is ambiguous. Do not send another close.
            self.handle = None
        while True:
            try:
                async with asyncio.timeout(self.call_seconds):
                    reply = await self.session.call_tool(tool, arguments=arguments.copy())
                break
            except TimeoutError:
                # Only an unanswered, read-only page can be requested again.
                # Server errors are final, including a typed TIMEOUT.
                if tool != "functions" or not self.retries:
                    raise ReaderError("TIMEOUT") from None
                self.retries -= 1
            except Exception:
                # SDK and transport failures may contain connection details.
                raise ReaderError("SESSION_FAILED") from None

        require(getattr(reply, "isError", None) is False, "TOOL_ERROR")
        try:
            result = _result(tool, arguments, wire.decode_result(reply))
        except ValueError:
            raise ReaderError("INCONSISTENT_RESULT") from None
        if tool == "open_program":
            self.handle = result["records"][0]["program_id"]
        return result


@asynccontextmanager
async def complete_listing(session, *, server, repository, program_path, revision,
                           call_seconds=60, walk_seconds=1800):
    """Yield an iterator only after a complete read and a confirmed close.

    Pass an initialized, dedicated MCP client session. On failure discard it.
    The caller owns transport startup, shutdown, and its outer job deadline.
    """
    if type(server) is not str or not server.strip() or not all(
        type(n) is int and n > 0 for n in (call_seconds, walk_seconds)
    ):
        raise ListingError("INVALID_ARGUMENTS", 0)
    selected = dict(repository=repository, program_path=program_path, revision=revision)
    reader = _Session(session, server, call_seconds)
    with ExitStack() as stack:
        try:
            spool = stack.enter_context(tempfile.TemporaryFile())
            async with asyncio.timeout(walk_seconds):
                await snapshot.capture(reader, selected, spool, on_page=reader.staged)
            spool.seek(0)
        except TimeoutError:
            raise ListingError("TIMEOUT", reader.verified_rows) from None
        except ReaderError as exc:
            raise ListingError(str(exc), reader.verified_rows) from None
        except InvalidExport:
            raise ListingError("EXPORT_LIMIT", reader.verified_rows) from None
        except OSError:
            raise ListingError("STAGING_FAILED", reader.verified_rows) from None
        finally:
            if reader.handle is not None:
                # A protocol failure can leave an open handle. Make one bounded
                # cleanup attempt, preserving the original failure or cancellation.
                with suppress(Exception):
                    await reader.dispatch("close_program", {"program_id": reader.handle})
        yield (json.loads(line) for line in spool)
