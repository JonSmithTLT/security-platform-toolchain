"""One serialized reader session with at most four open programs."""

import asyncio
import secrets
from contextlib import contextmanager
from posixpath import basename

from . import definitions, diagnostics, rebatch, routes, saved, wire
from . import research as research_tools
from . import research_data, research_fields, research_find, research_read
from .config import ReaderError, require
from .responses import response


# Input or handle errors. Nothing upstream changed, so the session goes on.
_SOFT = {"INVALID_ARGUMENTS", "DUPLICATE_NAME", "PROGRAM_LIMIT", "UNKNOWN_PROGRAM",
         "OTHER_REPOSITORY", "REPOSITORY_NOT_FOUND", "PATH_NOT_FOUND", "NOT_A_PROGRAM", "SESSION_ENDED"}
# Errors in one answered reply. The session goes on if a recheck of every
# open program passes afterwards.
_ITEM = {"INCONSISTENT_RESULT", "UNSUPPORTED_ADDRESS_SPACE", "PROGRAM_RENAMED",
         *research_tools.REFUSALS}
# How long a research call waits for the call before it. A default tool waits as long as it takes.
LOCK_SECONDS = 5
research_tools.TOOLS.update({**research_find.TOOLS, **research_read.TOOLS, **research_data.TOOLS,
                             **research_fields.TOOLS})


def _classify(exc):
    """Return the public code, a fixed reason and whether upstream answered the call.

    Timeouts, lost connections and unknown exceptions leave upstream state
    unknown, so they end the session.
    """
    if isinstance(exc, ReaderError):
        code = str(exc)
        return code, "validation_failed" if code == "INCONSISTENT_RESULT" else None, code in _ITEM
    if isinstance(exc, TimeoutError):
        return "TIMEOUT", diagnostics.reason(exc), False
    if isinstance(exc, wire.ProtocolError):
        # A cut status and a cut flag keep their old codes but share one reason,
        # so a caller can tell a cut reply from a failure.
        reason = "upstream_truncated" if exc.cut else diagnostics.reason(exc)
        code = "UPSTREAM_FAILED" if str(exc) in ("UPSTREAM_ERROR", "TOOL_ERROR") else "INCONSISTENT_RESULT"
        # A provider timeout marker cannot tell whether the work stopped.
        return code, reason, reason != "provider_timeout"
    if isinstance(exc, (ValueError, KeyError, IndexError, TypeError, AttributeError)):
        return "INCONSISTENT_RESULT", "validation_failed", True
    return "UPSTREAM_FAILED", diagnostics.reason(exc), False


async def _coverage(client, path, count):
    # Metadata, enumerated functions and imports have different scopes.
    # Establish each total independently before exposing a handle.
    page = await client.call("find_functions", program=path, offset=0, limit=1, sort_by="address")
    total = page["total"]
    require(page["program"] == basename(path) and type(total) is int and 0 <= total <= count)
    wire.function_page(page, offset=0, limit=1, total=total)
    imports = await client.call("list_program_items", program=path, kind="imports", offset=0, limit=1)
    require(imports["program"] == basename(path) and imports["kind"] == "imports")
    number = imports["total"]
    require(type(number) is int and number >= 0 and saved.count(imports["offset"], 0)
            and saved.count(imports["limit"], 1) and saved.count(imports["count"], min(1, number))
            and type(imports["items"]) is list and len(imports["items"]) == imports["count"])
    for item in imports["items"]:
        require(type(item) is dict and all(type(item.get(key)) is str and item[key].strip()
                                           for key in ("name", "address")))
    require(count - total <= number, "INCONSISTENT_RESULT")
    return dict(listed_function_count=total, import_count=number)


async def _rows(client, program, offset, limit):
    path, total = program["program_path"], program["listed_function_count"]
    name = basename(path)
    page = await client.call("find_functions", program=path, limit=limit, offset=offset, sort_by="address")
    require(page["program"] == name, "PROGRAM_MISMATCH")
    inventory = wire.function_page(page, offset=offset, limit=limit, total=total)
    if not inventory:
        return []
    addresses = [item["address"] for item in inventory]
    data = await client.call("get_functions", program=path, functions=",".join(addresses),
                             fields="signature,plate_comment,entry_point")
    require(data["program"] == name, "PROGRAM_MISMATCH")
    details = wire.function_details(data, addresses)
    rows = []
    for item, detail in zip(inventory, details, strict=True):
        require(detail["name"] == item["name"])
        if "revision" in detail:
            # The change token says if anything changed after Ghidra converted the program.
            require(detail["revision"]["unsaved_changes"] is False or program.get("converted"), "UNSAFE_WORKING_COPY")
        rows.append({
            "name": item["name"], "address": item["address"],
            "is_thunk": item["is_thunk"], "is_external": item["is_external"],
            "signature": detail.get("signature"), "plate_comment": detail.get("plate_comment"),
        })
    return rows


class _NotOpened(Exception):
    """Upstream refused to open a program and did not open it. The cause is its answer."""


class Reader:
    def __init__(self, upstream, server, *, research=False, project=None):
        """Read programs of `server`, or of the local_project.Project given as `project`."""
        self.place = project or saved.Server(server)
        # Picks the inputs, the descriptions and the schemas of a local project.
        self.local = self.place.local
        self.research = research
        self.tools = routes.available(research, self.local)
        if research:
            # Written so that a research tool with the name of another tool is a TypeError.
            self.tools = dict(**self.tools, **{name: (tool.description, tool.inputs)
                                               for name, tool in research_tools.TOOLS.items()})
        # The change token of each open program, read only for the research tools.
        self.tokens = {}
        self.data_boundary = {}
        # Nested type lookups per handle. A handle reads one saved revision.
        self.types = {}
        # What the research tools keep, per handle.
        self.kept = {}
        self.past = research_tools.Past()
        self.upstream = upstream
        # Re-asks smaller when upstream cuts a paged or batched reply short.
        self.client = rebatch.Smaller(upstream)
        self.server = server
        self.opened = {}
        self.boundary = {}
        self.lock = asyncio.Lock()
        self.stopped = False
        # A server for several clients opens more programs, names them itself and shows a tool only some of them.
        self.limit = research_tools.PROGRAMS
        self.handle = lambda selection: secrets.token_hex(16)
        self.scope = None
        # It also goes on when somebody saves a newer revision of an open program.
        self.outlives_revisions = False
        # The names of programs that a question could not use, because a newer revision of them was saved.
        self.left_out = ()
        # The programs that the running call read.
        self.touched = {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        self.stopped = True
        if self.place.project is None or self.place.disposable:
            return
        try:
            failure = None
            for handle in list(self.opened):
                try:
                    with diagnostics.validating():
                        await self._close(handle)
                except Exception as exc:
                    # Still release the other program if this revision changed during the read.
                    failure = failure or exc
            if failure is not None:
                raise failure
        finally:
            with diagnostics.validating():
                closed = await self.client.call("close_project")
                require(closed["closed"] == self.place.project, "CLOSE_FAILED")

    @contextmanager
    def _changing(self):
        """Wrap a call that changes upstream state, and the checks on its reply.

        That is open_project, open_program or close_program. After any error
        there, even an answered one or a reply that fails a check, the reader
        cannot tell whether the change happened or will still happen, so the
        session ends. Only _ask_to_open() can find out that nothing happened.
        """
        try:
            yield
        except _NotOpened as exc:
            raise exc.__cause__ from None
        except BaseException:
            self.stopped = True
            raise

    async def _open(self, **selection):
        path, place = selection["program_path"], self.place
        place.same_project(selection)
        require(all(basename(p["program_path"]).casefold() != basename(path).casefold()
                    for p in self.opened.values()), "DUPLICATE_NAME")
        require(len(self.opened) < self.limit, "PROGRAM_LIMIT")
        # A program of a local project has none.
        if (revision := await place.find(self.client, selection)) is not None:
            selection["revision"] = revision
        if place.project is None:
            with self._changing():
                await place.open_project(self.client, selection)
        await saved.verify_open(self.client, self.opened.values())
        try:
            await place.check(self.client, selection)
        except ReaderError as exc:
            if self.outlives_revisions and str(exc) == "PROGRAM_MISMATCH" and (
                    await self.available(selection))["status"] == "error" and not self.stopped:
                # It went away since find(), and nothing was opened yet. If the server still has it, only a new
                # session shows it in the project.
                raise ReaderError("REVISION_MISMATCH") from None
            raise
        with self._changing():
            data = await self._ask_to_open(path)
            require(data["path"] == path, "PROGRAM_MISMATCH")
            place.accepts(path, data)
            require(data["auto_analyzed"] is False, "UNSAFE_WORKING_COPY")
            total = data["function_count"]
            require(type(total) is int and 0 <= total <= 2147483647)
        handle = self.handle(selection)
        program = dict(program_id=handle, **place.program(selection, total))
        self.opened[handle] = program
        try:
            # First, because closing the program again needs what opened() remembers.
            await place.opened(self.upstream, program, data["name"])
            await saved.verify_open(self.client, self.opened.values())
            if self.research:
                self.tokens[handle] = await self._first_token(program)
            metadata = await self.client.call("get_metadata", program=path)
            require(metadata["program_name"] == basename(path)
                    and saved.count(metadata["function_count"], total), "PROGRAM_MISMATCH")
            program.update(await _coverage(self.client, path, total))
            await self._confirm(program)
        except Exception as exc:
            # The caller never got this handle. After an answered error, close
            # the program without saving so the session can go on without it.
            if self._answered(exc):
                try:
                    with diagnostics.validating():
                        await self._close(handle)
                except Exception:
                    self.stopped = True
            raise
        return response("open_program", [program], source=place.source(program), local=self.local)

    async def _ask_to_open(self, path):
        try:
            return await self.client.call("open_program", path=path, auto_analyze=False)
        except Exception as exc:
            # If the bridge only stopped waiting, Ghidra can still open it later.
            if not self.outlives_revisions or not self._answered(exc) or getattr(exc, "unfinished", False):
                raise
            failure = exc
        # Ghidra refused this program. The others go on if it is really not open.
        await saved.verify_open(self.client, self.opened.values())
        raise _NotOpened from failure

    async def _saved(self, program):
        """Check the saved file of one program."""
        try:
            await self.place.confirm(self.client, program)
        except ReaderError as exc:
            if self.outlives_revisions and str(exc) == "PROGRAM_MISMATCH":
                # Somebody deleted or moved it. That is as good as a newer revision.
                raise ReaderError("REVISION_MISMATCH") from None
            raise

    def _outdated(self, exc):
        return self.outlives_revisions and isinstance(exc, ReaderError) and str(exc) == "REVISION_MISMATCH"

    def _answered(self, exc):
        return _classify(exc)[2] or self._outdated(exc)

    async def _token(self, program):
        """Read the token that moves if anything changes the open program in memory."""
        # Every call that read a program comes here. So a disk that was full for a default tool counts too.
        self.past.watch(self.upstream, self.opened)
        token = (await self.upstream.read("get_change_token", program=program["program_path"])).value
        self.place.same_version(program, token)
        return token["token"]

    async def _first_token(self, program):
        """Read the token of a program that was just opened.

        If an older Ghidra saved it, this one has converted it in memory and says that it has changes that nobody saved.
        Later changes still show, because they move the token.
        """
        try:
            return await self._token(program)
        except ReaderError as exc:
            if str(exc) != "UNSAFE_WORKING_COPY":
                raise
        self.upstream.converted.add(program["program_path"])
        program["converted"] = True
        return await self._token(program)

    async def _unmoved(self, program):
        require(await self._token(program) == self.tokens[program["program_id"]], "UNSAFE_WORKING_COPY")

    async def _confirm(self, program):
        """Check that one open program still matches its saved revision."""
        await self._saved(program)
        if self.research:
            await self._unmoved(program)

    async def _confirm_all(self, needed=()):
        """Check every open program. For several clients, what the server says of the others does not matter."""
        for program in list(self.opened.values()):
            try:
                await self._confirm(program)
            except Exception as exc:
                if program["program_id"] in needed or not self.outlives_revisions or not self._answered(exc):
                    raise

    async def _close(self, program_id):
        program = self.opened[program_id]
        if program.get("converted"):
            self.upstream.converted.discard(program["program_path"])
        with self._changing():
            closed = await self.client.call("close_program", name=program["program_path"], save=False)
            require(saved.count(closed["closed_count"], 1)
                    and closed.get("name", program["program_path"]) == program["program_path"], "CLOSE_FAILED")
        del self.opened[program_id]
        self.boundary.pop(program_id, None)
        self.data_boundary.pop(program_id, None)
        self.types.pop(program_id, None)
        self.kept.pop(program_id, None)
        self.past.scans.pop(program_id, None)
        self.past.low.discard(program_id)
        self.tokens.pop(program_id, None)
        await saved.verify_open(self.client, self.opened.values())
        # Not its token: a read of a closed program would open it again.
        try:
            await self._saved(program)
        except Exception as exc:
            if not self.outlives_revisions or not self._answered(exc):
                raise
        return response("close_program", [{"program_id": program_id}])

    async def available(self, selection):
        """Check that this program can be opened, before other programs make room for it. Say which revision of it that is."""
        try:
            with diagnostics.validating():
                revision = await self.place.find(self.client, selection)
        except Exception as exc:
            code, reason, _ = _classify(exc)
            # A file that is no program is an answer too. Nothing was opened.
            if code not in _SOFT and code != "PROGRAM_MISMATCH" and not self._answered(exc):
                self.stopped = True
            return response("open_program", error=code, reason=reason, session="ended" if self.stopped else "open")
        return {"status": "ok", "revision": revision}

    async def alive(self):
        """True if the Ghidra Server still answers, and the open project too."""
        if (await self.dispatch("repositories", {}))["status"] == "error":
            return False
        try:
            if self.place.project is not None:
                # A list that is cut short is an answer too.
                await saved._listing(self.client, "list_project_files", folder="/")
        except Exception:
            return False
        return not self.stopped

    async def leave(self):
        """Close every program and the project, so that the next program can be in another repository."""
        try:
            with diagnostics.validating(), self._changing():
                for handle in list(self.opened):
                    await self._close(handle)
                closed = await self.client.call("close_project")
                require(closed["closed"] == self.place.project, "CLOSE_FAILED")
                self.place.project = None
        except Exception as exc:
            code, reason, _ = _classify(exc)
            return response("close_program", error=code, reason=reason, session="ended")
        return {"status": "ok"}

    async def _functions(self, program_id, offset, limit):
        program = self.opened[program_id]
        await saved.verify_open(self.client, self.opened.values())
        rows = await _rows(self.client, program, offset, limit)
        previous = self.boundary.get(program_id)
        if rows and previous and offset == previous[0]:
            require(int(rows[0]["address"], 16) > previous[1], "INCONSISTENT_RESULT")
        await self._confirm(program)
        await saved.verify_open(self.client, self.opened.values())
        total, end = program["listed_function_count"], offset + len(rows)
        page = dict(offset=offset, limit=limit, total=total, next_offset=end if end < total else None,
                    function_count=program["function_count"], import_count=program["import_count"])
        if rows:
            self.boundary[program_id] = (end, int(rows[-1]["address"], 16))
        return response("functions", rows, source=self.place.source(program), page=page, local=self.local)

    async def _data(self, tool, program_id, **arguments):
        program = self.opened[program_id]
        source, self.touched = self.place.source(program), {program_id: program}
        await saved.verify_open(self.client, self.opened.values())
        if tool == "defined_data":
            result, boundary = await definitions.listing(
                self.client, source, self.data_boundary.get(program_id), local=self.local, **arguments)
            self.data_boundary[program_id] = boundary
        else:
            try:
                result = await definitions.layout(self.client, source, program_id=program_id, local=self.local,
                                                  cache=self.types.setdefault(program_id, {}), **arguments)
            except ReaderError as exc:
                if str(exc) not in {"TYPE_MATCH_LIMIT", "AMBIGUOUS_TYPE", "UNSUPPORTED_TYPE", "UNSUPPORTED_LAYOUT",
                                    "CURSOR_STALE"}:
                    raise
                result = response(tool, source=source, error=str(exc), session="open", local=self.local)
        if any(field.get("nested", {}).get("reason") == "lookup_failed"
               for row in result["records"] for field in row.get("fields", ())):
            # The reply hides an error in an answered nested lookup. As after any
            # such error, every open program must still match its saved revision.
            await self._confirm_all((program_id,))
        else:
            await self._confirm(program)
        await saved.verify_open(self.client, self.opened.values())
        return result

    async def _investigate(self, tool, arguments, started):
        """Run one research tool, with the identity checks around it for every program it touches."""
        require(self.opened, "UNKNOWN_PROGRAM")
        await saved.verify_open(self.client, self.opened.values())
        opened = self.opened if self.scope is None else {
            handle: program for handle, program in self.opened.items() if handle in self.scope}
        call = research_tools.Call(self.upstream, self.place, opened, self.kept, self._unmoved,
                                   self.past, started, "cursor" in arguments)
        self.touched = call.touched
        for name in self.left_out:
            call.miss("program", "newer_revision", subject=name)
        try:
            found = await research_tools.TOOLS[tool].run(call, **arguments)
        except ReaderError as exc:
            # Dispatch checks nothing after an input error, and the tool may have read before it.
            if str(exc) in _SOFT:
                await self._settled(call)
            raise
        await self._settled(call)
        return research_tools.response(tool, call, arguments, **found)

    async def _settled(self, call):
        # An answer can hide an error in one program's replies. As after any such error, every open program
        # must then still match its saved revision.
        if call.failed:
            await self._confirm_all(call.touched)
        else:
            for program in list(call.touched.values()):
                await self._confirm(program)
        await saved.verify_open(self.client, self.opened.values())

    async def _invoke(self, tool, arguments, started):
        if tool == "repositories":
            names, cut = await saved.repository_list(self.client)
            return response(tool, [{"repository": name} for name in names], truncated=cut is not None)
        if tool == "browse":
            rows, cut = await self.place.browse(self.client, **arguments)
            return response(tool, rows, truncated=cut is not None, local=self.local)
        if tool == "open_program":
            return await self._open(**arguments)
        if tool == "programs":
            if self.place.project is not None:
                await saved.verify_open(self.client, self.opened.values())
                for program in self.opened.values():
                    await self._confirm(program)
            return response(tool, list(self.opened.values()), local=self.local)
        if self.is_research(tool):
            return await self._investigate(tool, arguments, started)
        require(arguments["program_id"] in self.opened, "UNKNOWN_PROGRAM")
        if tool == "functions":
            return await self._functions(**arguments)
        if tool in routes.DATA_TOOLS:
            return await self._data(tool, **arguments)
        require(tool == "close_program", "UNKNOWN_TOOL")
        return await self._close(**arguments)

    def is_research(self, tool):
        return self.research and tool in research_tools.TOOLS

    async def dispatch(self, tool, arguments):
        """Accept only advertised operations. Serialize access even with concurrent MCP requests."""
        if tool not in self.tools:
            raise ReaderError("UNKNOWN_TOOL")
        started, investigates = research_tools.clock(), self.is_research(tool)
        failed = research_tools.failure if investigates else response
        try:
            async with asyncio.timeout(LOCK_SECONDS if investigates else None):
                await self.lock.acquire()
        except TimeoutError:
            # Nothing was read, and a recheck would disturb the call that runs.
            return failed(tool, error="BUSY", session="ended" if self.stopped else "open")
        self.touched = {}
        try:
            try:
                require(not self.stopped, "SESSION_ENDED")
                if investigates:
                    research_tools.validate(tool, arguments)
                else:
                    routes.validate(tool, arguments, self.local)
                with diagnostics.validating():
                    return await self._invoke(tool, arguments, started)
            except ReaderError as exc:
                if str(exc) in _SOFT:
                    about = research_tools.refusal(tool, arguments, exc) if investigates else {}
                    return failed(tool, error=str(exc), session="ended" if self.stopped else "open", **about)
                failure = exc
            except asyncio.CancelledError:
                self.stopped = True
                raise
            except Exception as exc:
                failure = exc
            code, reason, _ = _classify(failure)
            # A cancelled or ambiguous read may have changed upstream session
            # state. So may an answered one, unless every open program still
            # matches its pinned saved revision.
            if self._answered(failure) and not self.stopped:
                await self._recheck()
                if code not in research_tools.REFUSALS:
                    # What was kept may hold the reply that failed. Ask again next time.
                    for handle in list(self.touched if self.outlives_revisions else self.opened):
                        self.types.pop(handle, None)
                        self.kept.pop(handle, None)
            else:
                self.stopped = True
            cut = {"partial": True} if tool in ("functions", "defined_data") else {}
            return failed(tool, error=code, reason=reason, session="ended" if self.stopped else "open", **cut)
        finally:
            self.lock.release()

    async def _recheck(self):
        if self.place.project is None:
            return
        try:
            with diagnostics.validating():
                await saved.verify_open(self.client, self.opened.values())
                await self._confirm_all()
        except asyncio.CancelledError:
            self.stopped = True
            raise
        except Exception:
            self.stopped = True
