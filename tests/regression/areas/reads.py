"""How much an answer reads. A program that reads far too much is right and quick on a fast disk, and stands still on a slow one.

It counts and does not measure time, so the speed of the machine does not matter. The kernel counts the bytes that a process asks
for, also those that come from memory. It does not see what a program reads through mmap, so SQLite must not do that. A small library counts how often a file of a project is looked at.
"""

import hashlib
import json
import re
import shutil
from concurrent.futures import ThreadPoolExecutor

import job
from areas.search import pause

IMAGE = "search"
PAGE, TIMES = 4096, 8
# An address of the program: eight digits, of which the first two are free.
PLACE = re.compile(rb"(?<![0-9a-zA-Z_])00([0-9a-f]{6})(?![0-9a-zA-Z])")
NAMED = ("function", "global", "string", "data_type")


def store(source, folder, times):
    """An export with the records of another one, TIMES over. Each copy has addresses and names of its own."""
    (folder / "records").mkdir(parents=True)
    about = json.loads((source / "manifest.json").read_text())
    parts = []
    for part in about["parts"]:
        lines = (source / part["path"]).read_bytes().splitlines()
        for copy in range(times):
            path = re.sub(r"-(\d{5})", lambda number: f"-{int(number[1]) + copy:05}", part["path"])
            digest, size = hashlib.sha256(), 0
            with open(folder / path, "xb") as out:
                for line in lines:
                    if copy:
                        row = json.loads(PLACE.sub(lambda place: b"%02x" % copy + place[1], line))
                        if part["kind"] in NAMED and row["name"]:
                            row["name"] += f"_{copy}"
                        if part["kind"] == "data_type":
                            row["path"] += f"_{copy}"
                            row["id"] = f"data_type:{row['path']}"
                        line = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
                    out.write(line + b"\n")
                    digest.update(line + b"\n")
                    size += len(line) + 1
            parts.append({**part, "path": path, "bytes": size, "sha256": digest.hexdigest()})
    about["parts"], about["derived"] = parts, []
    about["counts"] = {kind: {state: number * times for state, number in states.items()} for kind, states in about["counts"].items()}
    about["program"]["name"] = folder.name
    about["program"]["sha256"] = about["identity"]["program"]["sha256"] = hashlib.sha256(folder.name.encode()).hexdigest()
    (folder / "manifest.json").write_text(json.dumps(about))


def bytes_read(server):
    """What all programs of a server have read since they started, with those that ended."""
    told = job.docker("exec", server.name, "bash", "-c", "cat /proc/[0-9]*/io 2>/dev/null").stdout
    return sum(int(number) for number in re.findall(r"^rchar: (\d+)$", told, re.MULTILINE))


def ask_store(kit, rows, times):
    """Pages that each question reads in a store with one program. Nothing else is in the index."""
    home = kit.work / f"store-{times}"
    for name in ("projects", "documents", "index"):
        (home / name).mkdir(parents=True)
    store(kit.input("exports/mosquitto"), home / f"exports/store-{times}", times)
    server = job.Server(kit.image(IMAGE), home, "commands.search_http", "--projects", "/projects", "--documents", "/documents", memory="3g", mounts=[
        (home / "projects", "/projects:ro"), (home / "exports", "/exports:ro"), (home / "documents", "/documents:ro"), (home / "index", "/index")])
    try:
        pause(server, [f"store-{times}@"])
        # What a server keeps in memory from its first question on is read once, and is no part of the others.
        program = job.answer(server.ask("status"))["data"]["collections"][0]["collection"]
        pages, right, gaps, before = {}, {}, {}, bytes_read(server)
        server.ask("search", query="config__init")
        pages["first-question"] = (bytes_read(server) - before) // PAGE
        for row in rows:
            ask, tool = dict(row.get("arguments") or {}), row.get("tool", "search")
            if row.get("in_program"):
                ask["collection"] = program
            if "of" in row:
                ask["evidence"] = job.answer(server.ask("search", query=row["of"]))["data"]["hits"][0]["evidence"]
            before = bytes_read(server)
            reply = job.answer(server.ask(tool, **ask))
            pages[row["id"]] = (bytes_read(server) - before) // PAGE
            found = [reply["data"].get("record") or {}] if tool == "evidence" else reply["data"].get("hits") or []
            # An answer that is wrong or missing costs nothing, and would pass.
            right[row["id"]] = not reply["error"] and (bool(found) and found[0].get("name") == row["right"] if "right" in row else not found)
            # Nobody checked the made-up program, and the answer says so. Another gap means that the search gave up on something.
            right[row["id"]] = right[row["id"]] and set(reply["gaps"]) <= {"COLLECTION_IN_DOUBT"}
            gaps[row["id"]] = reply["gaps"] if reply["codes"] else None
        return pages, right, gaps
    finally:
        server.close()
        shutil.rmtree(home)


def searches(kit):
    rows = [row for row in kit.questions("reads") if row["part"] == "store"]
    with ThreadPoolExecutor() as both:
        (small, right, _), (large, also, gaps) = both.map(lambda times: ask_store(kit, rows, times), (1, TIMES))
    for name in small:
        for size, pages in (("", small), (f", {TIMES} times the store", large)):
            if pages[name] <= 0:
                raise job.Failed(f"{name}: no page was counted")
            kit.measure(f"search/{name}{size}", {"pages": pages[name]})
    for row in rows:
        kit.score(f"search/{row['id']}", [right[row["id"]] + also[row["id"]], 2])
        if gaps[row["id"]] is not None:
            kit.gaps(f"search/{row['id']}", gaps[row["id"]])
        waits = row.get("waits_for")
        kit.limit(f"search/{row['id']}, pages", large[row["id"]], row["most"], waits)
        # A small count can double by chance, such as when the server looks for new exports during the question.
        kit.limit(f"search/{row['id']}, pages in a store {TIMES} times larger", large[row["id"]], row["growth"] * max(small[row["id"]], 150), waits)


def sources(kit):
    folder = kit.work / "count"
    folder.mkdir()
    looks = folder / "looks"
    shutil.copy(kit.here / "questions/count-looks.c", folder)
    job.bash(kit.image("native-rocky8"), "gcc -shared -fPIC -O1 -Wall -Werror /count/count-looks.c -o /count/looks.so -ldl", mounts=[(folder, "/count")])
    (folder / "preload").write_text("/count/looks.so\n")
    counted = [(kit.input("projects"), "/projects:ro"), (folder, "/count"), (folder / "preload", "/etc/ld.so.preload:ro")]

    def number():
        return int.from_bytes(looks.read_bytes(), "little")

    # Without this, a library that counts nothing would pass every limit.
    looks.write_bytes(bytes(8))
    done = job.bash(kit.image(IMAGE), "cd /projects/redis && git -c safe.directory='*' ls-files | wc -l && git -c safe.directory='*' status --porcelain > /dev/null", mounts=counted)
    files = int(done["out"])
    if not 0 < files <= number():
        raise job.Failed(f"git status has {files} files to look at, and {number()} looks were counted")
    looks.write_bytes(bytes(8))
    server = job.Server(kit.image(IMAGE), kit.work, "commands.source_http", "--root", "/projects", mounts=counted)
    try:
        server.start_session()
        server.call("list_repositories", {})
        for row in (row for row in kit.questions("reads") if row["part"] == "source"):
            before, read = number(), bytes_read(server)
            reply = json.dumps(server.call(row["tool"], row["arguments"]))
            after, name = number() - before, f"source/{row['id']}"
            pages = (bytes_read(server) - read) // PAGE
            kit.measure(name, {"looks": after, "pages": pages})
            if "right" in row:
                kit.score(name, [int(row["right"] in reply), 1])
            if "most_looks" in row:
                # To know what nobody committed, each file has to be looked at once, and the folders for new files.
                kit.limit(f"{name}, looks", after, round(row["most_looks"] * files), row.get("waits_for"))
            if "most_pages" in row:
                kit.limit(f"{name}, pages", pages, row["most_pages"])
    finally:
        server.close()


def everything(kit):
    searches(kit)
    sources(kit)


PARTS = {"reads": everything}
