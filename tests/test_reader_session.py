"""Offline reader session checks with two synthetic saved programs."""

import asyncio
from contextlib import asynccontextmanager
from posixpath import basename, dirname
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import config, runtime, service, snapshot
from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.session import Reader


FIRST, SECOND, ALIAS = "/v2/compass", "/v2/gauge", "/v1/compass"
TOP = "/beacon"
ADDRESSES = ["001000", "001010", "001020"]


def selector(path=FIRST):
    return {"repository": "Weather", "program_path": path, "revision": 4}


def rejected(result):
    assert result["status"] in ("error", "partial")
    assert result["records"] == [] and result["page"] is None and result["error"]["code"]


class Station:
    def __init__(self, addresses=ADDRESSES):
        self.addresses = addresses
        self.opened = []
        self.fault = None
        self.queries = []

    def project_url(self, repo):
        return f"ghidra://example.invalid:13100/{repo}"

    async def call(self, tool, /, **kw):
        return getattr(self, tool)(**kw)

    def server_repositories(self):
        return {"repositories": ["Weather"], "count": 1}

    def server_repository_file(self, repo, path):
        assert repo == "Weather" and path in (FIRST, SECOND, ALIAS)
        return {"name": basename(path), "path": path, "type": "Program", "version": 4}

    def server_repository_files(self, repo, path):
        files = [self.server_repository_file(repo, p) for p in (FIRST, SECOND, ALIAS) if dirname(p) == path]
        folders = ["v1", "v2"] if path == "/" else []
        return {"repository": repo, "path": path, "folders": folders, "files": files,
                "total_count": len(files) + len(folders)}

    def open_project(self, path):
        assert path == self.project_url("Weather")
        return {"shared": True, "project": "Weather", "repository": "Weather"}

    def close_project(self):
        self.opened.clear()
        return {"closed": "Weather"}

    def list_project_files(self, folder):
        files = [{"path": path, "content_type": "Program", "is_versioned": True,
                  "is_checked_out": self.fault == "checked_out", "is_checked_out_exclusive": False,
                  "version": 4, "latest_version": 5 if self.fault == "newer" else 4}
                 for path in (FIRST, SECOND, ALIAS) if dirname(path) == folder]
        return {"project_name": "Weather", "current_folder": folder, "files": files}

    def open_program(self, path, auto_analyze):
        assert auto_analyze is False
        self.opened.append(path)
        return {"name": "other" if self.fault == "renamed" else basename(path), "path": path,
                "function_count": len(self.addresses), "read_only": self.fault != "writable", "auto_analyzed": False}

    def list_open_programs(self):
        programs = [{"name": basename(path), "path": path, "function_count": len(self.addresses),
                     "is_current": path == self.opened[-1]} for path in self.opened]
        return {"count": len(programs), "programs": programs}

    def close_program(self, name, save):
        assert save is False
        self.opened.remove(name)
        return {"closed_count": 1}

    def get_metadata(self, program):
        assert program in self.opened
        return {"program_name": basename(program), "function_count": len(self.addresses)}

    def list_program_items(self, program, kind, offset, limit):
        assert kind == "imports" and program in self.opened and (offset, limit) == (0, 1)
        return {"program": basename(program), "kind": kind, "count": 0, "items": [],
                "total": 0, "offset": offset, "limit": limit}

    def find_functions(self, program, limit, offset, sort_by):
        assert program in self.opened and sort_by == "address"
        self.queries.append(program)
        rows = [{"address": a, "name": basename(program) + "_" + a, "is_external": False,
                 "is_thunk": False} for a in self.addresses[offset:offset + limit]]
        return {"program": "other" if self.fault == "wrong_program" else basename(program),
                "limit": limit, "offset": offset, "total": len(self.addresses), "functions": rows,
                "count": 0 if self.fault == "count" else len(rows)}

    def get_functions(self, program, functions, fields):
        assert program in self.opened and fields == "signature,plate_comment,entry_point"
        self.queries.append(program)
        addresses = functions.split(",")
        rows = {a: {"address": a, "name": basename(program) + "_" + a, "entry_point": a,
                    "signature": "int sample(void)", "plate_comment": basename(program)}
                for a in reversed(addresses)}
        if self.fault == "identity":
            rows[addresses[-1]]["entry_point"] = "ffff"
        return {"program": "other" if self.fault == "wrong_detail" else basename(program),
                "count": len(rows), "requested": len(addresses), "functions": rows}


async def open_saved(reader, path):
    result = await reader.dispatch("open_program", selector(path))
    assert result["status"] == "ok" and result["source"] == {"server": "example", **selector(path)}
    handle = result["records"][0]["program_id"]
    assert handle not in (path, basename(path))
    expected = {**selector(path), "program_id": handle, "function_count": 3,
                "listed_function_count": 3, "import_count": 0, "read_only": True}
    assert result["records"] == [expected]
    return handle


def page(handle, offset=0):
    return {"program_id": handle, "offset": offset, "limit": 2}


def test_browse_open_and_page_two_programs_by_handle():
    async def exercise():
        station = Station()
        async with Reader(station, server="example") as reader:
            repos = await reader.dispatch("repositories", {})
            assert repos["records"] == [{"repository": "Weather"}]
            folder = await reader.dispatch("browse", {"repository": "Weather", "path": "/v2"})
            assert {(row["path"], row["revision"]) for row in folder["records"]} == {(FIRST, 4), (SECOND, 4)}
            first = await open_saved(reader, FIRST)
            second = await open_saved(reader, SECOND)
            listing = await reader.dispatch("programs", {})
            assert first != second and {row["program_id"] for row in listing["records"]} == {first, second}
            for handle, path in ((first, FIRST), (second, SECOND)):
                result = await reader.dispatch("functions", page(handle))
                assert result["source"] == {"server": "example", **selector(path)}
                assert result["page"] == {"offset": 0, "limit": 2, "total": 3, "next_offset": 2,
                                          "function_count": 3, "import_count": 0}
                assert [row["address"] for row in result["records"]] == ADDRESSES[:2]
                assert [row["plate_comment"] for row in result["records"]] == [basename(path)] * 2
                assert station.queries[-2:] == [path, path]
            last = await reader.dispatch("functions", page(first, 2))
            assert last["page"] == {"offset": 2, "limit": 2, "total": 3, "next_offset": None,
                                    "function_count": 3, "import_count": 0}
            assert [row["address"] for row in last["records"]] == ADDRESSES[2:]
            closed = await reader.dispatch("close_program", {"program_id": first})
            assert closed["records"] == [{"program_id": first}] and station.opened == [SECOND]
            before = list(station.queries)
            for stale in (first, FIRST, basename(SECOND)):
                rejected(await reader.dispatch("functions", page(stale)))
            assert station.queries == before
        assert not station.opened

    asyncio.run(exercise())


def test_page_offset_echo_is_distinct_from_the_next_request():
    # Only read the boundaries here. A large live repository stays outside CI.
    addresses = [f"{i + 1:08x}" for i in range(10_027)]

    async def exercise():
        station = Station(addresses)
        async with Reader(station, server="example") as reader:
            opened = await reader.dispatch("open_program", selector())
            handle = opened["records"][0]["program_id"]
            args = {"program_id": handle, "offset": 0, "limit": 5000}
            before = list(station.queries)
            invalid = await reader.dispatch("functions", args)
            rejected(invalid)
            assert invalid["error"]["code"] == "INVALID_ARGUMENTS" and station.queries == before

            for start, following in ((4980, 5000), (5000, 5020), (9980, 10000),
                                     (10000, 10020), (10020, None), (10027, None)):
                args = {"program_id": handle, "offset": start, "limit": 20}
                reply = await reader.dispatch("functions", args)
                assert reply["status"] == ("ok" if start < len(addresses) else "empty")
                assert reply["page"]["offset"] == start and reply["page"]["next_offset"] == following
                assert reply["page"]["limit"] == 20 and reply["page"]["total"] == len(addresses)
                assert [row["address"] for row in reply["records"]] == addresses[start:start + 20]
                assert await reader.dispatch("functions", args) == reply

    asyncio.run(exercise())


def test_a_program_opens_without_a_revision_as_the_newest():
    async def exercise():
        async with Reader(Station(), server="example") as reader:
            await reader.dispatch("close_program", {"program_id": await open_saved(reader, FIRST)})
            asked = {key: value for key, value in selector(FIRST).items() if key != "revision"}
            newest = await reader.dispatch("open_program", asked)
            assert newest["status"] == "ok" and newest["source"] == {"server": "example", **selector(FIRST)}
            assert newest["records"][0]["revision"] == selector(FIRST)["revision"]

    asyncio.run(exercise())


def test_revision_change_still_closes_both_without_saving():
    class Changed(Station):
        closed = []

        def close_program(self, name, save):
            self.closed.append(name)
            return super().close_program(name, save)

    async def exercise():
        station = Changed()
        with pytest.raises(ReaderError, match="REVISION_MISMATCH"):
            async with Reader(station, server="example") as reader:
                await open_saved(reader, FIRST)
                await open_saved(reader, SECOND)
                station.fault = "newer"
        assert station.closed == [FIRST, SECOND] and not station.opened

    asyncio.run(exercise())


def test_duplicate_basename_cannot_replace_open_program():
    async def exercise():
        station = Station()
        async with Reader(station, server="example") as reader:
            first = await open_saved(reader, FIRST)
            rejected(await reader.dispatch("open_program", selector(ALIAS)))
            assert station.opened == [FIRST]
            assert (await reader.dispatch("functions", page(first)))["status"] == "ok"

    asyncio.run(exercise())


@pytest.mark.parametrize("fault", ["wrong_revision", "newer", "checked_out", "writable"])
def test_require_pinned_saved_read_only_revision(fault):
    async def exercise():
        station = Station()
        station.fault = fault
        async with Reader(station, server="example") as reader:
            request = selector()
            if fault == "wrong_revision":
                request["revision"] = 3
            rejected(await reader.dispatch("open_program", request))
        assert not station.opened

    asyncio.run(exercise())


def test_a_server_program_that_opens_under_another_name_ends_the_session():
    async def exercise():
        station = Station()
        station.fault = "renamed"
        async with Reader(station, server="example") as reader:
            result = await reader.dispatch("open_program", selector())
            assert result["error"] == {"code": "PROGRAM_MISMATCH", "session": "ended"}

    asyncio.run(exercise())


# A bad reply about the same program keeps the session once the program
# rechecks. A reply naming another program ends it.
@pytest.mark.parametrize("fault,session", [
    ("count", "open"), ("wrong_program", "ended"), ("wrong_detail", "ended"), ("identity", "open"),
])
def test_incomplete_or_misdirected_page_returns_no_rows(fault, session):
    async def exercise():
        station = Station()
        async with Reader(station, server="example") as reader:
            handle = await open_saved(reader, FIRST)
            station.queries.clear()
            station.fault = fault
            result = await reader.dispatch("functions", page(handle))
            rejected(result)
            assert result["error"]["session"] == session and reader.stopped is (session == "ended")
            assert station.queries
            station.fault = None
            after = await reader.dispatch("programs", {})
            if session == "ended":
                assert after["error"] == {"code": "SESSION_ENDED", "session": "ended"}
            else:
                assert after["status"] == "ok"
                assert (await reader.dispatch("functions", page(handle)))["status"] == "ok"

    asyncio.run(exercise())


@pytest.mark.parametrize("import_count,item,valid", [
    (0, None, False), (1, None, False), (1, "diagnostic", False),
    (1, {}, False), (1, {"name": "current", "address": " "}, False),
    (1, {"address": "EXTERNAL:01", "name": "current"}, True),
    (2, {"address": "EXTERNAL:01", "name": "current"}, True),
])
def test_listing_and_metadata_have_distinct_totals(import_count, item, valid):
    class Linked(Station):
        def find_functions(self, **kw):
            result = super().find_functions(**kw)
            result["total"] = 2
            return result

        def list_program_items(self, **kw):
            result = super().list_program_items(**kw)
            result.update(total=import_count, count=min(1, import_count), items=[item] if import_count else [])
            return result

    async def exercise():
        async with Reader(Linked(), server="example") as reader:
            opened = await reader.dispatch("open_program", selector())
            if not valid:
                rejected(opened)
                return
            row, = opened["records"]
            assert row["function_count"] == 3 and row["listed_function_count"] == 2
            result = await reader.dispatch("functions", page(row["program_id"]))
            assert result["page"]["total"] == 2 and result["page"]["next_offset"] is None
            assert result["page"]["function_count"] == 3 and result["page"]["import_count"] == import_count

    asyncio.run(exercise())


def test_reject_repetition_across_pages_and_noncanonical_paths():
    class Repeated(Station):
        def find_functions(self, **kw):
            result = super().find_functions(**kw)
            if kw["offset"] == 2:
                result["functions"][0]["address"] = ADDRESSES[1]
                result["functions"][0]["name"] = "compass_" + ADDRESSES[1]
            return result

    async def exercise():
        async with Reader(Repeated(), server="example") as reader:
            for path in ("/", "compass", "//compass", "/v2/../compass", "/v2/./compass", "/v2/compass/"):
                invalid = await reader.dispatch("open_program", selector(path))
                assert invalid["error"]["code"] == "INVALID_ARGUMENTS"
            handle = await open_saved(reader, FIRST)
            assert (await reader.dispatch("functions", page(handle)))["status"] == "ok"
            rejected(await reader.dispatch("functions", page(handle, 2)))

    asyncio.run(exercise())


class Recorded(Station):
    """Records each program close. Station.close_project empties opened, so opened cannot show it."""

    def __init__(self):
        super().__init__()
        self.closed = []

    def close_program(self, name, save):
        self.closed.append((name, save))
        return super().close_program(name, save)


class Rooted(Recorded):
    """One program at the repository root. The 7.1.0 folder listing doubles its leading slash."""

    def __init__(self, single=TOP):
        super().__init__()
        self.single = single

    def server_repository_file(self, repo, path):
        if path != TOP:
            return super().server_repository_file(repo, path)
        return {"name": basename(TOP), "path": self.single, "type": "Program", "version": 4}

    def server_repository_files(self, repo, path):
        result = super().server_repository_files(repo, path)
        if path == "/":
            result["files"].append({**self.server_repository_file(repo, TOP), "path": "/" + TOP})
            result["total_count"] += 1
        return result

    def list_project_files(self, folder):
        result = super().list_project_files(folder)
        if folder == "/":
            result["files"].append({"path": TOP, "content_type": "Program", "is_versioned": True,
                                    "is_checked_out": False, "is_checked_out_exclusive": False,
                                    "version": 4, "latest_version": 4})
        return result


# Opening checks the single-file reply through the same adapter, in case it is doubled too.
@pytest.mark.parametrize("single", [TOP, "/" + TOP])
def test_root_child_listed_with_a_doubled_slash_opens_by_its_canonical_path(single):
    async def exercise():
        station = Rooted(single)
        async with Reader(station, server="example") as reader:
            root = await reader.dispatch("browse", {"repository": "Weather", "path": "/"})
            assert root["status"] == "ok" and root["records"] == [
                {"name": "beacon", "path": TOP, "kind": "program", "revision": 4},
                {"name": "v1", "path": "/v1", "kind": "folder", "revision": None},
                {"name": "v2", "path": "/v2", "kind": "folder", "revision": None},
            ]
            handle = await open_saved(reader, root["records"][0]["path"])
            assert station.opened == [TOP]
            result = await reader.dispatch("functions", page(handle))
            assert result["status"] == "ok" and result["source"] == {"server": "example", **selector(TOP)}
            assert [row["address"] for row in result["records"]] == ADDRESSES[:2]
        assert station.closed == [(TOP, False)]

    asyncio.run(exercise())


def test_doubled_slash_is_accepted_only_for_a_root_child():
    class Nested(Station):
        def server_repository_files(self, repo, path):
            result = super().server_repository_files(repo, path)
            for row in result["files"]:
                row["path"] = "/" + row["path"]
            return result

    async def exercise():
        station = Nested()
        async with Reader(station, server="example") as reader:
            listing = await reader.dispatch("browse", {"repository": "Weather", "path": "/v2"})
            rejected(listing)
            assert listing["error"]["code"] == "INCONSISTENT_RESULT"

    asyncio.run(exercise())


class Segmented(Recorded):
    """The bridge reports more than one address space for each open program."""

    def list_open_programs(self):
        result = super().list_open_programs()
        for row in result["programs"]:
            row["has_multiple_address_spaces"] = True
        return result


def test_multiple_address_spaces_close_the_program_without_exposing_it():
    async def exercise():
        station = Segmented()
        async with Reader(station, server="example") as reader:
            result = await reader.dispatch("open_program", selector())
            rejected(result)
            assert result["error"] == {"code": "UNSUPPORTED_ADDRESS_SPACE", "session": "open"}
            assert result["source"] is None
            # A soft refusal: the session goes on without the program.
            assert (await reader.dispatch("programs", {}))["status"] == "empty"
            assert station.closed == [(FIRST, False)] and not station.opened
        # The program was opened upstream before the check. It is closed once, without saving.
        assert station.closed == [(FIRST, False)]

    asyncio.run(exercise())


def test_multiple_address_spaces_stop_an_export_before_publication(tmp_path, monkeypatch):
    station = Segmented()

    @asynccontextmanager
    async def connected(settings, home):
        yield station

    monkeypatch.setattr(config, "load", lambda: SimpleNamespace(id="example"))
    monkeypatch.setattr(service.transport, "connected", connected)
    monkeypatch.setattr(snapshot, "ROOT", tmp_path)
    # Without the check, this export would publish. A missing build file must not hide that.
    monkeypatch.setattr(runtime, "build_id", lambda: "a" * 64)
    monkeypatch.setattr(service.logging, "disable", lambda level: None)
    target = tmp_path / "attempt"
    args = SimpleNamespace(task="export", output=target, repository="Weather", path=FIRST, revision=4)
    with pytest.raises(ReaderError, match="^UNSUPPORTED_ADDRESS_SPACE$"):
        service.execute(tmp_path, args)
    assert station.closed == [(FIRST, False)]
    assert not target.exists() and not list(tmp_path.iterdir())
