"""One Ghidra session for several clients that do not know of each other."""

import asyncio
import json
from contextlib import asynccontextmanager
from posixpath import basename
from types import SimpleNamespace

import pytest

from commands import mcp_http, server_state
from commands.ghidra_reader import research, shared, transport, wire
from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.session import Reader
from test_reader_research import SAMPLE, Lab


class Server(Lab):
    """Any program in any repository. A route in `slow` waits for its event, and one in `lost` loses the connection."""

    def __init__(self):
        super().__init__()
        self.refused, self.other = set(), set()
        self.project, self.slow, self.lost, self.most, self.failing, self.newer = None, {}, set(), 0, set(), {}
        self.deleted = set()

    async def call(self, tool, /, **kw):
        await self._wait(tool)
        return await super().call(tool, **kw)

    async def read(self, route, /, **kw):
        await self._wait(route)
        return await super().read(route, **kw)

    async def _wait(self, name):
        server_state.step(transport.STEPS[name])
        if name in self.slow:
            await self.slow[name].wait()
        if name in self.lost:
            raise ConnectionResetError
        if name in self.failing:
            raise wire.ProtocolError("TOOL_ERROR")

    def kill(self):
        self.killed = True

    def server_repositories(self):
        return {"repositories": ["Other", "Weather"], "count": 2}

    def server_repository_file(self, repo, path):
        if path in self.deleted:
            raise wire.ProtocolError("TOOL_ERROR")
        return {"name": basename(path), "path": path, "type": "DataTypeArchive" if path in self.other else "Program",
                "version": self.newer.get(path, 4)}

    def server_repository_files(self, repo, path):
        files = [self.server_repository_file(repo, f"{path}/{name}") for name in "abcdefghijkl"
                 if path != "/" and f"{path}/{name}" not in self.deleted]
        folders = ["v1", "v2"] if path == "/" else []
        return {"repository": repo, "path": path, "folders": folders, "files": files, "total_count": len(files) + len(folders)}

    def open_project(self, path):
        assert self.project is None
        self.project = path.rpartition("/")[2]
        return {"shared": True, "project": self.project, "repository": self.project}

    def close_project(self):
        assert not self.opened
        name, self.project = self.project, None
        return {"closed": name}

    def list_project_files(self, folder):
        return {"project_name": self.project, "current_folder": folder, "files": [
            {"path": f"{folder.rstrip('/')}/{name}", "content_type": "Program", "is_versioned": True, "is_checked_out": False,
             "is_checked_out_exclusive": False, "version": self.newer.get(f"{folder}/{name}", 4),
             "latest_version": self.newer.get(f"{folder}/{name}", 4)}
            for name in "abcdefghijkl" if f"{folder}/{name}" not in self.deleted]}

    def open_program(self, path, auto_analyze):
        if path in self.refused:
            raise wire.ProtocolError("TOOL_ERROR")
        reply = super().open_program(path, auto_analyze)
        self.most = max(self.most, len(self.opened))
        return reply


class Room:
    """The shared server with its clients. Each start of Ghidra gets a new Server."""

    def __init__(self, *failures):
        self.failures, self.labs = list(failures), []
        self.start = asyncio.Event()
        self.start.set()
        self.shared = shared.Shared(self.connect)

    @asynccontextmanager
    async def connect(self):
        await self.start.wait()
        if self.failures:
            raise self.failures.pop(0)
        self.labs.append(Server())
        async with Reader(self.labs[-1], server="example", research=True) as reader:
            yield reader

    async def ask(self, client, tool, **arguments):
        shared.CLIENT.set(client)
        return await self.shared.dispatch(tool, arguments)

    async def open(self, client, path, repository="Weather"):
        result = await self.ask(client, "open_program", repository=repository, program_path=path, revision=4)
        assert result["status"] == "ok", result["error"]
        return result["records"][0]["program_id"]

    async def state_of_strings(self, handle):
        """How often Ghidra searched the strings after one more question."""
        assert (await self.find("a", handle))["status"] == "ok"
        events = self.labs[0].events
        return [events.count(("search_strings", "/v1/a"))]

    async def find(self, client, *handles, **more):
        return await self.ask(client, "find_sample", program_ids=list(handles), text="north", **more)


def running(work, *failures):
    async def run():
        room = Room(*failures)
        keeper = asyncio.create_task(room.shared.keep())
        try:
            return await asyncio.wait_for(work(room), 20)
        finally:
            keeper.cancel()
            await asyncio.gather(keeper, return_exceptions=True)
    return asyncio.run(run())


@pytest.fixture(autouse=True)
def sample(monkeypatch):
    monkeypatch.setitem(research.TOOLS, "find_sample", SAMPLE)


def code(result):
    return result["error"] and result["error"]["code"]


def test_each_client_sees_and_closes_only_its_own_programs():
    async def work(room):
        mine, yours = await room.open("a", "/v1/a"), await room.open("b", "/v1/b")
        assert await room.open("b", "/v1/a") == mine
        assert [row["program_id"] for row in (await room.ask("a", "programs"))["records"]] == [mine]
        assert code(await room.find("a", yours)) == "UNKNOWN_PROGRAM"
        assert code(await room.ask("a", "functions", program_id=yours, offset=0, limit=2)) == "UNKNOWN_PROGRAM"
        assert (await room.ask("a", "close_program", program_id=mine))["status"] == "ok"
        assert code(await room.find("a", mine)) == "UNKNOWN_PROGRAM"
        assert (await room.find("b", mine))["status"] == "ok"
        assert room.labs[0].opened == ["/v1/a", "/v1/b"]
    running(work)


def test_a_tool_follows_only_the_programs_of_its_client(monkeypatch):
    seen = []

    async def look(call, *, program_ids, text, cursor=None):
        seen.append(sorted(program["program_path"] for program in call.opened.values()))
        return await SAMPLE.run(call, program_ids=program_ids, text=text)
    monkeypatch.setitem(research.TOOLS, "find_sample", SAMPLE._replace(run=look))

    async def work(room):
        mine = await room.open("a", "/v1/a")
        await room.open("b", "/v1/b")
        await room.open("a", "/v1/c")
        await room.find("a", mine)
        assert seen == [["/v1/a", "/v1/c"]]
    running(work)


def test_programs_make_room_and_come_back_by_themselves():
    async def work(room):
        handles = {(name, path): await room.open(name, path) for name in ("one", "two", "three")
                   for path in (f"/{name}/{letter}" for letter in "abcd")}
        for (name, _), handle in handles.items():
            assert (await room.find(name, handle))["status"] == "ok"
        assert room.labs[0].most <= shared.OPEN and len(room.labs) == 1
        assert code(await room.ask("one", "open_program", repository="Weather", program_path="/x/e", revision=4)) == "PROGRAM_LIMIT"
        assert code(await room.ask("one", "open_program", repository="Other", program_path="/x/e", revision=4)) == "OTHER_REPOSITORY"
        await room.ask("one", "close_program", program_id=handles["one", "/one/a"])
        assert code(await room.ask("one", "open_program", repository="Weather", program_path="/x/b", revision=4)) == "DUPLICATE_NAME"
    running(work)


def test_two_clients_can_use_two_repositories():
    async def work(room):
        mine, yours = await room.open("a", "/v1/a"), await room.open("b", "/v1/a", "Other")
        assert mine != yours
        for _ in range(2):
            assert (await room.find("a", mine))["source"]["repository"] == "Weather"
            assert (await room.find("b", yours))["source"]["repository"] == "Other"
        assert len(room.labs) == 1
    running(work)


def test_a_client_that_goes_away_leaves_the_others_alone():
    async def work(room):
        for name in "abc":
            mine = await room.open(name, "/v1/a")
        lab = room.labs[0]
        lab.slow["search_strings"] = asyncio.Event()
        calls = [asyncio.create_task(room.find(name, mine)) for name in "abc"]
        await asyncio.sleep(0.05)
        # The first one runs, the second one waits.
        calls[0].cancel()
        calls[1].cancel()
        await asyncio.sleep(0.05)
        assert not calls[2].done()
        lab.slow.pop("search_strings").set()
        assert (await calls[2])["status"] == "ok"
        assert calls[0].cancelled() and calls[1].cancelled() and len(room.labs) == 1
        # Only two of them read the strings.
        assert [event for event in lab.events if event == ("search_strings", "/v1/a")] == [("search_strings", "/v1/a")] * 2
    running(work)


def test_a_lost_session_is_replaced_and_the_call_answered():
    async def work(room):
        mine = await room.open("a", "/v1/a")
        room.labs[0].lost.add("search_strings")
        assert (await room.find("a", mine))["status"] == "ok"
        assert len(room.labs) == 2 and room.labs[1].opened == ["/v1/a"] and room.labs[0].killed
        # A question that ends every session gets its error, and the next one works.
        for lab in room.labs:
            lab.lost.add("search_strings")
        real = room.connect
        broken = iter((True, False))

        @asynccontextmanager
        async def connect():
            async with real() as reader:
                if next(broken):
                    room.labs[-1].lost.add("search_strings")
                yield reader
        room.shared.connect = connect
        result = await room.find("a", mine)
        assert result["error"]["code"] == "UPSTREAM_FAILED" and result["error"]["session"] == "open"
        assert (await room.find("a", mine))["status"] == "ok"
    running(work)


@pytest.mark.parametrize("kind, error", [("refused", "UPSTREAM_FAILED"), ("other", "PROGRAM_MISMATCH")])
def test_a_program_that_cannot_be_opened_does_not_disturb_the_others(kind, error):
    async def work(room):
        mine = await room.open("a", "/v1/a")
        lab = room.labs[0]
        lab.strings = ["north"] * 5
        following = (await room.find("a", mine))["records"][0]["more"]["next"]["arguments"]
        getattr(lab, kind).add("/v1/b")
        for _ in range(3):
            result = await room.ask("b", "open_program", repository="Weather", program_path="/v1/b", revision=4)
            assert (code(result), result["error"]["session"]) == (error, "open")
        assert (await room.ask("a", "find_sample", **following))["status"] == "ok"
        assert len(room.labs) == 1 and lab.opened == ["/v1/a"]
    running(work)


def test_a_refused_program_that_is_open_after_all_ends_the_session():
    async def work(room):
        await room.open("a", "/v1/a")
        real = room.labs[0].open_program

        def both(path, auto_analyze):
            real(path, auto_analyze)
            raise wire.ProtocolError("TOOL_ERROR")
        room.labs[0].open_program = both
        assert (await room.ask("b", "open_program", repository="Weather", program_path="/v1/b", revision=4))["status"] == "ok"
        assert len(room.labs) == 2
    running(work)


def test_a_session_without_its_project_is_replaced():
    async def work(room):
        mine = await room.open("a", "/v1/a")
        room.labs[0].failing.add("list_project_files")
        assert (await room.find("a", mine))["status"] == "ok"
        assert len(room.labs) == 2
    running(work)


def test_the_next_page_works_until_the_program_was_opened_again():
    async def work(room):
        mine = await room.open("a", "/v1/a")
        room.labs[0].strings = ["north"] * 5
        first = await room.find("a", mine)
        following = first["records"][0]["more"]["next"]["arguments"]
        second = await room.ask("a", "find_sample", **following)
        assert second["status"] == "ok"
        # The program of the other client has the same file name, so the first one is closed for it.
        await room.open("b", "/v2/a")
        assert code(await room.ask("a", "find_sample", **following)) == "CURSOR_STALE"
        assert (await room.find("a", mine))["status"] == "ok"
    running(work)


def test_it_says_why_it_cannot_serve(monkeypatch, capsys):
    monkeypatch.setattr(shared, "START_SECONDS", 0.05)
    monkeypatch.setattr(shared, "RETRY_SECONDS", (0.2, 0.3))

    async def work(room):
        assert code(await room.ask("a", "repositories")) == "LOGIN_REFUSED"
        assert room.shared.healthy()
        await asyncio.sleep(0.5)
        assert (await room.ask("a", "repositories"))["status"] == "ok"
        # Nobody waits for another one to hear the reason.
        room.failures.append(ReaderError("LOGIN_REFUSED"))
        room.shared.reader.stopped = True
        monkeypatch.setattr(shared, "RETRY_SECONDS", (60,))
        await room.ask("a", "repositories")
        monkeypatch.setattr(shared, "START_SECONDS", 60)
        begin = asyncio.get_running_loop().time()
        answers = await asyncio.gather(*(room.ask(name, "repositories") for name in "abcdefgh"))
        assert {code(result) for result in answers} == {"LOGIN_REFUSED"} and asyncio.get_running_loop().time() - begin < 1
    running(work, ReaderError("LOGIN_REFUSED"))
    assert "Cannot use the Ghidra Server: LOGIN_REFUSED. Next try in 0.3 seconds." in capsys.readouterr().err


def test_it_answers_while_ghidra_starts_and_when_it_is_busy(monkeypatch):
    monkeypatch.setattr(shared, "START_SECONDS", 0.05)
    monkeypatch.setattr(shared, "WAIT_SECONDS", 0.05)

    async def work(room):
        room.start.clear()
        await asyncio.sleep(0.01)
        if room.shared.reader:
            room.shared.ended.set()
            await asyncio.sleep(0.01)
        for starting in await asyncio.gather(*(room.ask(name, "repositories") for name in "abc")):
            assert starting["error"].pop("message").endswith("some seconds. Now: Starting.")
            assert starting["error"] == {"code": "STARTING", "session": "open"}
        room.start.set()
        await asyncio.sleep(0.05)
        room.labs = room.labs[-1:]
        mine = await room.open("a", "/v1/a")
        lab = room.labs[0]
        lab.slow["search_strings"] = asyncio.Event()
        first = asyncio.create_task(room.find("a", mine))
        await asyncio.sleep(0.01)
        busy = (await room.find("b", mine))["error"]
        # It says what the other client's call does, but not on which program.
        assert busy.pop("message").endswith("Now: Searching the strings.") and busy == {"code": "BUSY", "session": "open"}
        monkeypatch.setattr(shared, "STUCK_SECONDS", 0)
        assert not room.shared.healthy()
        lab.slow["search_strings"].set()
        assert (await first)["status"] == "ok" and room.shared.healthy()
    running(work)


def test_work_that_nobody_asks_for_any_more_ends_when_another_client_waits(monkeypatch):
    monkeypatch.setattr(shared, "WAIT_SECONDS", 0.02)
    monkeypatch.setattr(shared, "ANSWER_SECONDS", 0.05)

    async def work(room):
        mine, yours = await room.open("a", "/v1/a"), await room.open("b", "/v1/b")
        lab = room.labs[0]
        lab.killed = False
        endless = lab.slow["search_strings"] = asyncio.Event()

        def kill():
            lab.lost.add("search_strings")
            lab.killed = True
            endless.set()

        lab.kill = kill
        # As long as its client comes back for it, or came back lately, the others wait.
        assert code(await room.find("a", mine)) == "STILL_WORKING"
        assert code(await room.find("b", yours)) == "BUSY"
        assert not lab.killed
        monkeypatch.setattr(shared, "ABANDONED_SECONDS", -1)
        again = asyncio.create_task(room.find("a", mine))
        await asyncio.sleep(0.01)
        assert code(await room.find("b", yours)) == "BUSY"
        assert not lab.killed and code(await again) == "STILL_WORKING"
        # Now nobody waits for it. A client that waits only for a moment is enough.
        monkeypatch.setattr(shared, "WAIT_SECONDS", 5)
        assert (await room.find("b", yours))["status"] == "ok"
        assert lab.killed
        ended = await room.find("a", mine)
        assert code(ended) == "TIMEOUT" and "Nobody asked for this call" in ended["error"]["message"]
        await asyncio.sleep(0.05)
        assert (await room.find("b", yours))["status"] == "ok" and len(room.labs) == 2
        # The endless work was not started again in the new session.
        assert ("search_strings", "/v1/a") not in room.labs[1].events
    running(work)


def test_clients_without_a_name_share_four_programs():
    async def work(room):
        handles = [await room.open(None, f"/v1/{letter}") for letter in "abcdef"]
        assert code(await room.find(None, handles[0])) == "UNKNOWN_PROGRAM"
        assert (await room.find(None, *handles[-2:]))["status"] == "ok"
    running(work)


def test_a_wrong_call_changes_nothing():
    async def work(room):
        assert code(await room.ask("a", "find_sample", program_ids="x")) == "INVALID_ARGUMENTS"
        assert code(await room.ask("a", "functions", program_id="x")) == "INVALID_ARGUMENTS"
        assert code(await room.ask("a", "open_program", repository="None", program_path="/v1/a", revision=4)) == "REPOSITORY_NOT_FOUND"
        assert (await room.ask("a", "programs"))["records"] == []
        with pytest.raises(ReaderError, match="UNKNOWN_TOOL"):
            await room.ask("a", "write_memory")
    running(work)


# The arguments that each research tool needs besides its programs.
NEEDED = {"at_address": {"frames": [{"offset": "1000"}]}, "read_function": {"functions": ["main"]},
          "calls": {"function": "main", "direction": "callers"},
          "references": {"target": "main"}, "find_string": {"query": "north"}, "find_field": {"query": "a"}, "find_type": {"query": "a"},
          "find_number": {"value": "5"}, "read_data": {"target": "main"}, "field_accesses": {"function": "main"}}


@pytest.mark.parametrize("tool", list(research.TOOLS))
def test_every_research_tool_reaches_the_programs_that_it_names(tool, monkeypatch):
    seen = []

    async def run(call, **arguments):
        seen.append(arguments)
        raise ReaderError("BUSY")
    monkeypatch.setitem(research.TOOLS, tool, research.TOOLS[tool]._replace(run=run))

    def named(*handles):
        inputs = research.TOOLS[tool].inputs
        return {**NEEDED.get(tool, {}), **(
            {"modules": [{"name": f"m{at}", "program_id": handle} for at, handle in enumerate(handles)]} if "modules" in inputs else
            {"program_ids": list(dict.fromkeys(handles))} if "program_ids" in inputs else {"program_id": handles[0]})}

    async def work(room):
        mine, other = await room.open("a", "/v1/a"), await room.open("b", "/v1/b")
        assert code(await room.ask("a", tool, **named(other, mine))) == "UNKNOWN_PROGRAM" and not seen
        assert code(await room.ask("a", tool, **named(mine, mine))) == "BUSY"
        assert seen == [named(mine, mine)]
    running(work)


@pytest.mark.parametrize("tool, more", [
    ("functions", {"offset": 0, "limit": 5}), ("defined_data", {"offset": 0, "limit": 5}),
    ("struct_layout", {"name": "a"}), ("close_program", {})])
def test_the_other_tools_know_only_the_programs_of_their_client(tool, more):
    async def work(room):
        await room.open("a", "/v1/a")
        other = await room.open("b", "/v1/b")
        assert code(await room.ask("a", tool, program_id=other, **more)) == "UNKNOWN_PROGRAM"
        named = {"functions", "defined_data", "struct_layout", "close_program", "repositories", "browse", "programs", "open_program"}
        # A new tool needs a call here or in the test above, and one in tests/containers/check_shared_reader.py.
        assert set(room.shared.tools) == named | set(research.TOOLS)
    running(work)


@pytest.mark.parametrize("given, about", [
    ({"text": 5}, {"argument": "text"}), ({"txt": "a"}, {"arguments": ["program_ids", "text", "cursor"]})])
def test_a_refused_call_says_what_is_wrong(given, about):
    async def work(room):
        handle = await room.open("a", "/v1/a")
        result = await room.ask("a", "find_sample", program_ids=[handle], **given)
        assert result["error"] == {"code": "INVALID_ARGUMENTS", "session": "open", **about}
    running(work)


def test_a_mistake_in_the_server_is_an_answer_too(monkeypatch, capsys):
    async def work(room):
        handle = await room.open("a", "/v1/a")
        with monkeypatch.context() as patch:
            patch.setattr(shared, "_programs", lambda arguments: arguments["nothing"])
            result = await room.ask("a", "find_sample", program_ids=[handle], text="north")
            assert result["error"] == {"code": "INCONSISTENT_RESULT", "reason": "validation_failed", "session": "open"}
        assert (await room.find("a", handle))["status"] == "ok"
        assert "find_sample failed: KeyError" in capsys.readouterr().err
    running(work)


def test_a_dead_ghidra_is_noticed_without_an_open_program():
    async def work(room):
        assert (await room.ask("a", "repositories"))["status"] == "ok"
        # The bridge lives on and answers each call with an error.
        room.labs[0].failing.add("server_repositories")
        assert (await room.ask("a", "repositories"))["status"] == "ok" and len(room.labs) == 2
        room.labs[1].failing.update(("server_repositories", "server_repository_file"))
        assert await room.open("a", "/v1/a") and len(room.labs) == 3
        # An error in a session that still answers ends nothing.
        await room.ask("a", "close_program", program_id=await room.open("a", "/v1/a"))
        await room.shared.reader.leave()
        room.labs[2].failing.add("server_repository_file")
        failed = await room.ask("a", "open_program", repository="Weather", program_path="/v1/b", revision=4)
        assert code(failed) == "UPSTREAM_FAILED" and len(room.labs) == 3
    running(work)


def test_a_wrong_revision_disturbs_nobody():
    async def work(room):
        mine = await room.open("a", "/v1/a")
        room.labs[0].strings = ["north"] * 5
        following = (await room.find("a", mine))["records"][0]["more"]["next"]["arguments"]
        for path in ("/v1/a", "/v1/b", "/v2/a"):
            wrong = await room.ask("b", "open_program", repository="Weather", program_path=path, revision=3)
            assert wrong["error"]["code"] == "REVISION_MISMATCH" and wrong["error"]["session"] == "open"
        assert (await room.ask("a", "find_sample", **following))["status"] == "ok" and len(room.labs) == 1
    running(work)


def test_a_program_opens_without_a_revision_as_the_newest():
    async def work(room):
        first = await room.ask("a", "open_program", repository="Weather", program_path="/v1/a")
        assert first["records"][0]["revision"] == first["source"]["revision"] == 4
        # The same program for everybody, with a revision or without.
        assert await room.open("b", "/v1/a") == first["records"][0]["program_id"]
        room.labs[0].newer["/v1/a"] = 5
        assert code(await room.find("a", first["records"][0]["program_id"])) == "REVISION_MISMATCH"
        # With a revision it stays as it was: this client closes its program first. Without one, the newest takes its place.
        assert code(await room.ask("a", "open_program", repository="Weather", program_path="/v1/a", revision=5)) == "DUPLICATE_NAME"
        again = await room.ask("a", "open_program", repository="Weather", program_path="/v1/a")
        assert again["error"] is None, again
        assert again["records"][0]["revision"] == 5 and (await room.find("a", again["records"][0]["program_id"]))["status"] == "ok"
        assert [row["revision"] for row in (await room.ask("a", "programs"))["records"]] == [5]
    running(work)


def test_a_newer_revision_matters_only_to_a_question_about_it():
    async def work(room):
        mine, old, current = await room.open("a", "/v1/a"), await room.open("b", "/v1/b"), await room.open("b", "/v1/c")
        lab = room.labs[0]
        lab.newer["/v1/b"] = 5
        for _ in range(2):
            assert code(await room.find("b", old)) == "REVISION_MISMATCH"
            assert (await room.find("b", current))["status"] == (await room.find("a", mine))["status"] == "ok"
        assert [row["program_id"] for row in (await room.ask("b", "programs"))["records"]] == [old, current]
        # An answered error has every open program checked, also those of others.
        old = await room.open("a", "/v1/d")
        lab.newer["/v1/d"] = 5
        lab.failing.add("search_strings")
        assert code(await room.find("a", mine)) == "UPSTREAM_FAILED"
        lab.failing.clear()
        assert (await room.ask("b", "close_program", program_id=(await room.ask("b", "programs"))["records"][0]["program_id"]))["status"] == "ok"
        assert (await room.find("b", current))["status"] == "ok"
        assert (await room.ask("a", "close_program", program_id=old))["status"] == "ok"
        assert (await room.find("a", mine))["status"] == "ok" and len(room.labs) == 1
    running(work)


def test_a_call_whose_client_has_gone_is_not_made():
    async def work(room):
        mine = await room.open("a", "/v1/a")
        lab = room.labs[0]
        lab.slow["search_strings"] = asyncio.Event()
        first = asyncio.create_task(room.find("a", mine))
        await asyncio.sleep(0.01)
        # Over HTTP a client that disconnects sets this event. Nobody cancels the call.
        gone = asyncio.Event()
        mcp_http.GONE.set(gone)
        second = asyncio.create_task(room.open("a", "/v1/b"))
        mcp_http.GONE.set(None)
        await asyncio.sleep(0.01)
        gone.set()
        lab.slow.pop("search_strings").set()
        assert (await first)["status"] == "ok"
        await asyncio.gather(second, return_exceptions=True)
        assert lab.opened == ["/v1/a"]
    running(work)


def test_a_long_call_says_what_it_does_and_the_same_call_gets_the_answer(monkeypatch):
    monkeypatch.setattr(shared, "ANSWER_SECONDS", 0.05)

    async def work(room):
        mine = await room.open("a", "/v1/a")
        lab = room.labs[0]
        lab.slow["search_strings"] = release = asyncio.Event()
        for _ in range(2):
            result = await room.find("a", mine)
            assert result["status"] == "error" and result["error"].pop("message").endswith("It is at: Searching the strings.")
            assert result["error"] == {"code": "STILL_WORKING", "session": "open"}
        health = await room.shared.state.health()
        assert [(one["tool"], one["state"], one["step"]) for one in health["work"]] == [
            ("find_sample", "running", "Searching the strings")]
        assert (health["state"], health["running"], health["waiting"]) == ("ready", 1, 0)
        assert health["details"]["programs"] == [
            {"repository": "Weather", "program_path": "/v1/a", "revision": 4, "clients": 1}]
        lab.slow.clear()
        release.set()
        await asyncio.sleep(0.05)
        # It ended while nobody waited. The next call gets that answer, and one more asks Ghidra again.
        assert (await room.state_of_strings(mine))[0] == 1 and not room.shared.going
        assert not room.shared.state.work_now()   # Collected later, it does not show as running again.
        assert (await room.state_of_strings(mine))[0] == 2
    running(work)


def test_an_answer_is_not_kept_for_long_or_for_a_short_call(monkeypatch):
    async def work(room):
        mine = await room.open("a", "/v1/a")
        lab = room.labs[0]
        for short, kept in ((20, 0), (0, 1)):
            monkeypatch.setattr(shared, "SHORT_SECONDS", short)
            lab.slow["search_strings"] = release = asyncio.Event()
            call = asyncio.create_task(room.find("a", mine))
            await asyncio.sleep(0.02)
            call.cancel()
            release.set()
            await asyncio.sleep(0.02)
            assert len(room.shared.going) == kept
        lab.slow.clear()
        monkeypatch.setattr(shared, "KEEP_SECONDS", 0)
        room.shared._forget()
        assert not room.shared.going
        # A program that its client closed does not come back from an old answer.
        monkeypatch.setattr(shared, "KEEP_SECONDS", 300)
        monkeypatch.setattr(shared, "ANSWER_SECONDS", 0.02)
        lab.slow["open_program"] = asyncio.Event()
        assert code(await room.ask("a", "open_program", repository="Weather", program_path="/v1/b", revision=4)) == "STILL_WORKING"
        lab.slow.pop("open_program").set()
        await asyncio.sleep(0.05)
        monkeypatch.setattr(shared, "ANSWER_SECONDS", 5)
        assert len(room.shared.going) == 1
        await room.ask("a", "close_program", program_id=mine)
        assert not room.shared.going
    running(work)


def test_an_agent_sees_only_its_own_programs_in_the_status():
    async def work(room):
        await room.open("a", "/v1/a")
        await room.open("b", "/v1/b")
        everything = await room.shared.state.health()
        assert len(everything["details"]["programs"]) == 2
        for name, own, others in (("a", ["/v1/a"], 1), ("c", [], 2)):
            shared.CLIENT.set(name)
            seen = room.shared.for_agent(everything)["details"]
            assert ([one["program_path"] for one in seen["programs"]], seen["programs_of_others"]) == (own, others)
    running(work)


def test_messages_of_ghidra_hide_secrets_and_cannot_forge_a_line(monkeypatch, capsys):
    monkeypatch.setenv("LOG_LEVEL", "debug")

    async def work():
        stream = asyncio.StreamReader()
        stream.feed_data(b"login of viewer with s3cret! and " + b"ab" * 32 + b"\nfirst\r2026-01-01 forged \x1b[31m\n" + b"x" * 200_000 + b"\nlast")
        stream.feed_eof()
        await shared.Messages("s3cret!").pump("backend-out", stream)
    asyncio.run(work())
    lines = capsys.readouterr().err.splitlines()
    assert [line.partition("Ghidra says: ")[2][:60] for line in lines] == [
        "login of viewer with [hidden] and [hidden]", "first\\u{d}2026-01-01 forged \\u{1b}[31m", "x" * 60, "last"]
    assert max(map(len, lines)) < 700
    hidden = shared.Messages('pa"ss\\w/é')._hidden
    for text in ('pa"ss\\w/é', json.dumps('pa"ss\\w/é'), json.dumps('pa"ss\\w/é', ensure_ascii=False), "x=pa%22ss%5Cw%2F%C3%A9&"):
        assert "ss" not in hidden.sub("[hidden]", text), text


def test_a_server_that_goes_away_while_nobody_asks_is_noticed(monkeypatch):
    monkeypatch.setattr(shared, "IDLE_SECONDS", 0.05)

    async def work(room):
        await room.ask("a", "repositories")
        first = (await room.shared.state.health())["details"]["ghidra_server"]
        assert first["signed_in"] and first["sessions"] == 1
        room.failures.append(ReaderError("CONNECTION_FAILED"))
        room.labs[0].lost.add("server_repositories")
        for _ in range(30):   # These need no Ghidra Server, so they do not put off the look at it.
            await room.ask("a", "programs")
            await asyncio.sleep(0.01)
        monkeypatch.setattr(server_state, "KEEP_SECONDS", 0)
        health = await room.shared.state.health()
        assert (health["state"], health["problem"]["code"]) == ("failing", "CONNECTION_FAILED") and room.labs[0].killed
        assert not health["details"]["ghidra_server"]["signed_in"] and health["details"]["ghidra_server"]["next_try_seconds"] > 0
    running(work)


def test_clients_take_turns():
    async def work(room):
        order, real = [], room.shared._run

        async def run(reader, tool, arguments):
            order.append(shared.CLIENT.get())
            await asyncio.sleep(0.001)
            return await real(reader, tool, arguments)
        room.shared._run = run
        await asyncio.gather(*(room.ask(name, "browse", repository="Weather", path=f"/{at}")
                                for at, name in enumerate("aaaaaabbc")))
        assert "".join(order) == "aabcabaaa"
        # A turn that was given in the moment of a cancellation goes on to the next one.
        turns = shared.Turns()
        await turns.acquire("a")
        waiting = [asyncio.create_task(turns.acquire(name)) for name in "abc"]
        await asyncio.sleep(0)
        waiting[1].cancel()
        turns.release()
        waiting[0].cancel()
        await asyncio.wait_for(waiting[2], 1)
        turns.release()
        assert not turns.taken and not turns.waiting
    running(work)


def test_another_program_of_the_client_leaves_its_pages_alone():
    async def work(room):
        mine = await room.open("a", "/v1/a")
        room.labs[0].strings = ["north"] * 5
        following = (await room.find("a", mine))["records"][0]["more"]["next"]["arguments"]
        await room.open("a", "/v1/b")
        assert (await room.ask("a", "find_sample", **following))["status"] == "ok"
    running(work)


def test_a_failed_open_takes_no_program_from_clients_without_a_name():
    async def work(room):
        handles = [await room.open(None, f"/v1/{letter}") for letter in "abcd"]
        for wrong, repository, revision in (("OTHER_REPOSITORY", "Other", 4), ("REVISION_MISMATCH", "Weather", 9)):
            assert code(await room.ask(None, "open_program", repository=repository, program_path="/v1/e", revision=revision)) == wrong
        assert [row["program_id"] for row in (await room.ask(None, "programs"))["records"]] == handles
    running(work)


def test_an_ended_session_does_not_end_the_next_one():
    async def work(room):
        mine = await room.open("a", "/v1/a")
        old = room.labs[0]
        old.slow["search_strings"] = asyncio.Event()
        late = asyncio.create_task(room.find("a", mine))
        await asyncio.sleep(0.01)
        room.shared.ended.set()
        await asyncio.sleep(0.01)
        old.lost.add("search_strings")
        old.slow["search_strings"].set()
        assert (await late)["status"] == "ok" and len(room.labs) == 2
    running(work)


def test_a_full_disk_marks_a_program_only_while_it_is_full():
    async def work(room):
        mine, yours = await room.open("a", "/v1/a"), await room.open("b", "/v1/b")
        lab = room.labs[0]
        lab.space = 0
        assert [gap["reason"] for gap in (await room.find("a", mine))["records"][0]["unknown"]] == ["short_scan"]
        assert lab.opened == ["/v1/a"]
        lab.space = 2 ** 30
        assert (await room.find("a", mine))["records"][0]["unknown"] == []
        assert (await room.find("b", yours))["records"][0]["unknown"] == []
    running(work)


@pytest.fixture
def kept(monkeypatch):
    """A sample that pages through what its first call kept, as the real tools do."""
    async def run(call, *, program_ids, text, cursor=None):
        handle, = program_ids
        label, cache = await call.program(handle), call.cache(handle)
        if "strings" not in cache and call.may_start("search_strings", program=label):
            reply = await call.read(handle, "search_strings", search_term=".*", min_length=1, offset=0, limit=100)
            cache["strings"] = reply.value["rows"]
        rows = [{"program": label, "address": row["address"], "text": row["value"]} for row in cache.get("strings", [])]
        query = {"program_ids": program_ids, "text": text, **({} if cursor is None else {"cursor": cursor})}
        shown, more = research.page("find_sample", query, rows, 2, call.unfinished)
        return {"rows": shown, "searched": [{"program": label, "strings": len(rows)}], "more": more}
    monkeypatch.setitem(research.TOOLS, "find_sample", SAMPLE._replace(run=run))


def following(result):
    return result["records"][0]["more"]["next"]["arguments"]


def test_an_open_finds_out_that_the_server_was_restarted():
    async def work(room):
        await room.open("a", "/v1/a")
        # The bridge lives on, and the program of the other client is still open in it.
        room.labs[0].failing.update(("server_repositories", "server_repository_file", "list_project_files"))
        assert await room.open("b", "/v1/b") and len(room.labs) == 2
    running(work)


@pytest.mark.parametrize("mistake", ["outdated", "failed", "browse"])
def test_an_error_about_one_program_keeps_the_pages_of_another(kept, mistake):
    async def work(room):
        mine, yours = await room.open("a", "/v1/a"), await room.open("b", "/v1/b")
        lab = room.labs[0]
        lab.strings = ["north"] * 5
        more = following(await room.find("a", mine))
        if mistake == "outdated":
            lab.newer["/v1/b"] = 5
        elif mistake == "failed":
            lab.failing.add("search_strings")
        else:
            lab.failing.add("server_repository_files")
        result = await (room.ask("b", "browse", repository="Weather", path="/x") if mistake == "browse" else room.find("b", yours))
        assert code(result) == ("REVISION_MISMATCH" if mistake == "outdated" else "UPSTREAM_FAILED")
        assert (await room.ask("a", "find_sample", **more))["status"] == "ok" and len(room.labs) == 1
    running(work)


def test_the_program_that_was_not_asked_about_makes_room_first(kept):
    async def work(room):
        mine = [await room.open("a", f"/v1/{letter}") for letter in "abcd"]
        yours = [await room.open("b", f"/v1/{letter}") for letter in "efgh"]
        room.labs[0].strings = ["north"] * 5
        more = following(await room.find("a", mine[0]))
        for _ in range(3):
            assert (await room.find("b", yours[0]))["status"] == "ok"
            assert (await room.ask("a", "find_sample", **more))["status"] == "ok"
    running(work)


def test_a_stop_ends_the_server_also_when_the_session_cannot_be_closed():
    async def run():
        room = Room()
        keeper = asyncio.create_task(room.shared.keep())
        await room.open("a", "/v1/a")
        room.labs[0].lost.update(("close_program", "close_project"))
        keeper.cancel()
        done, _ = await asyncio.wait([keeper], timeout=1)
        assert done and keeper.cancelled() and len(room.labs) == 1
    asyncio.run(run())


@pytest.mark.parametrize("path", ["/v2/a", "/v1/c"])
def test_a_deleted_program_matters_only_to_its_client(path):
    async def work(room):
        mine = await room.open("a", "/v1/a")
        for letter in "bdefg":
            yours = await room.open("b" if letter == "b" else "c", f"/v1/{letter}")
        lab = room.labs[0]
        lab.deleted.add("/v1/a")
        assert await room.open("b", path)
        assert (await room.find("c", yours))["status"] == "ok"
        lab.failing.add("search_strings")
        assert code(await room.find("c", yours)) == "UPSTREAM_FAILED"
        lab.failing.clear()
        assert code(await room.find("a", mine)) == "PATH_NOT_FOUND" and len(room.labs) == 1
        assert (await room.ask("a", "close_program", program_id=mine))["status"] == "ok"
    running(work)


@pytest.mark.parametrize("path, error", [
    ("/v1/none", "PATH_NOT_FOUND"), ("/none/a", "PATH_NOT_FOUND"), ("/v1/a/b", "PATH_NOT_FOUND"), ("/v1", "NOT_A_PROGRAM")])
def test_a_wrong_path_says_so(path, error):
    async def work(room):
        await room.ask("a", "repositories")
        room.labs[0].deleted.add(path)
        result = await room.ask("a", "open_program", repository="Weather", program_path=path, revision=4)
        assert result["error"] == {"code": error, "session": "open"} and len(room.labs) == 1
        assert await room.open("a", "/v1/a")
    running(work)


@pytest.mark.parametrize("open_again", [False, True])
def test_a_deleted_program_does_not_stop_questions_about_another_one(open_again):
    async def work(room):
        await room.open("b", "/v1/a")
        current = await room.open("b", "/v1/b")
        room.labs[0].deleted.add("/v1/a")
        if open_again:
            await room.open("c", "/v2/a")
        for _ in range(2):
            result = await room.find("b", current)
            assert (result["status"], result["records"][0]["unknown"]) == (
                "ok", [{"fact": "program", "reason": "newer_revision", "subject": "a"}])
        assert len(room.labs) == 1
    running(work)


def test_a_program_that_is_missing_only_in_the_project_gets_a_new_session():
    async def work(room):
        await room.open("a", "/v1/a")
        lab = room.labs[0]
        real = lab.list_project_files
        lab.list_project_files = lambda folder: (view := real(folder)) | {
            "files": [row for row in view["files"] if row["path"] != "/v1/b"]}
        wanted = {"repository": "Weather", "program_path": "/v1/b", "revision": 4}
        assert code(await room.ask("b", "open_program", **wanted)) == "PROGRAM_MISMATCH"
        assert (await room.ask("b", "open_program", **wanted))["status"] == "ok" and len(room.labs) == 2
    running(work)


@pytest.mark.parametrize("structured", [False, True])
def test_an_open_that_the_bridge_stopped_waiting_for_ends_the_session(structured):
    text = "No complete response for POST /open_program: timed out. The write may have been applied in Ghidra and was not retried."

    def late(path, auto_analyze):
        if structured:
            wire.decode_result(SimpleNamespace(isError=False, structuredContent=None, content=[
                SimpleNamespace(type="text", text=json.dumps({"error": text}))]))
        wire.decode_result(SimpleNamespace(isError=True, structuredContent=None, content=[
            SimpleNamespace(type="text", text="Error executing tool open_program: " + text)]))

    async def work(room):
        await room.open("a", "/v1/a")
        room.labs[0].open_program = late
        assert (await room.ask("b", "open_program", repository="Weather", program_path="/v1/b", revision=4))["status"] == "ok"
        assert len(room.labs) == 2
    running(work)


def test_an_answer_names_the_outdated_program_that_it_left_out():
    async def work(room):
        await room.open("b", "/v1/a")
        current = await room.open("b", "/v1/b")
        room.labs[0].newer["/v1/a"] = 5
        # It is the same whether Ghidra still has it open or another client took its place with the same file name.
        for _ in range(2):
            assert (await room.find("b", current))["records"][0]["unknown"] == [
                {"fact": "program", "reason": "newer_revision", "subject": "a"}]
            await room.open("c", "/v2/a")
        await room.ask("b", "close_program", program_id=(await room.ask("b", "programs"))["records"][0]["program_id"])
        assert (await room.find("b", current))["records"][0]["unknown"] == [] and len(room.labs) == 1
    running(work)


def test_an_outdated_revision_is_refused_although_ghidra_has_it_open():
    async def work(room):
        await room.open("a", "/v1/a")
        room.labs[0].newer["/v1/a"] = 5
        again = await room.ask("b", "open_program", repository="Weather", program_path="/v1/a", revision=4)
        assert code(again) == "REVISION_MISMATCH"
    running(work)


def test_cancelled_calls_do_not_cost_their_client_its_turn():
    async def run():
        turns, order = shared.Turns(), []

        async def one(name):
            await turns.acquire(name)
            order.append(name)
            turns.release()
        await turns.acquire("x")
        dead = [asyncio.create_task(one("a")) for _ in range(3)]
        await asyncio.sleep(0)
        live = [asyncio.create_task(one(name)) for name in "abb"]
        await asyncio.sleep(0)
        for call in dead:
            call.cancel()
        await asyncio.sleep(0)
        turns.release()
        await asyncio.gather(*live)
        assert order == ["a", "b", "b"] and not turns.taken
    asyncio.run(run())


def test_the_reason_is_known_while_the_next_start_runs(monkeypatch):
    monkeypatch.setattr(shared, "RETRY_SECONDS", (0.01,))

    async def work(room):
        await asyncio.sleep(0)
        room.start.clear()
        await asyncio.sleep(0.05)
        assert code(await asyncio.wait_for(room.ask("a", "repositories"), 1)) == "SERVER_NOT_FOUND"
        room.start.set()
        await asyncio.sleep(0.05)
        assert (await room.ask("a", "repositories"))["status"] == "ok"
    running(work, ReaderError("SERVER_NOT_FOUND"))
