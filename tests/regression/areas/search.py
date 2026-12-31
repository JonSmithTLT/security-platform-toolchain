"""spt-search: one search over exported programs, repositories and documents, with the links between them."""

import shutil
import time

import job
from areas.ghidra import ROOM, short
from areas.source import small_projects

IMAGE = "search"


def where(hit):
    """The place of a hit, without the name of the record in the index, which is a checksum and can change."""
    return " ".join(str(hit.get(key) or "-") for key in ("collection", "kind", "name", "address")) + f" {hit.get('path') or '-'}:{hit.get('line') or '-'}"


def pause(server, wanted):
    """Wait until everything is indexed. Return the seconds, and what the server says about its collections."""
    begin = time.monotonic()
    while True:
        reply = job.answer(server.ask("status"))
        data = reply["data"]
        busy = {"NOT_INDEXED_YET", "FIRST_LOOK_RUNNING"} & set(reply["gaps"]) or data.get("not_indexed_yet") or data.get("jobs_running") or data.get("first_look")
        ready = [row["collection"] for row in data["collections"]]
        if not busy and all(any(name.startswith(part) for name in ready) for part in wanted):
            return round(time.monotonic() - begin, 1), data
        if time.monotonic() - begin > 900:
            raise job.Failed(f"not indexed after 15 minutes: {ready}")
        time.sleep(0.5)


def questions_of(kit, exports, wanted, prefix, small=None):
    """Ask the questions about the large projects, or those about the small ones if their folder is given."""
    rows = [row for row in kit.questions("search", prefix) if row.get("small", False) == bool(small)]
    index = kit.work / ("index-small" if small else "index")
    index.mkdir()
    server = job.Server(kit.image(IMAGE), kit.work, "commands.search_http", "--projects", "/projects", "--documents", "/documents", memory="3g", mounts=[
        (small or kit.input("projects"), "/projects:ro"), (exports, "/exports:ro"), (kit.input("documents"), "/documents:ro"), (index, "/index")])
    try:
        seconds, data = pause(server, wanted)
        for row in data["collections"] if not small else ():
            kit.fact(f"{prefix}collection/{row['collection']}", {key: row.get(key) for key in ("type", "records", "missing", "analyzed")} |
                     {"verdict": row["check"]["verdict"]})
        kit.measure(f"{prefix}index {'small projects' if small else 'all'}", {"seconds": seconds, "peak_mb": round((server.memory.peak or 0) / 2**20)}, size=job.size_of(index))
        for row in rows:
            start = kit.clock()
            reply = job.answer(server.ask("search", limit=row.get("limit", 10), **row["arguments"]))
            took = round(kit.clock() - start, 2)
            hits = reply["data"].get("hits") or []
            lines, best = [], [where(hit) for hit in hits]
            for number, hit in enumerate(hits, 1):
                # The number is part of the line: the order of the hits is an answer too.
                lines.append(f"{number:02} {where(hit)} by {hit.get('match')}")
                for link in hit.get("links") or []:
                    lines.append(f"{number:02} {hit.get('name')} => {link['kind']} {link['collection']} {link['name']} {link['where']} {link['certainty']}: {'; '.join(link['because'])}")
            kit.lines(f"{prefix}{row['id']}", lines, extra={"error": reply["error"], "matched": reply["data"].get("matched")}, revision=row.get("revision", 1))
            if reply["codes"]:
                kit.gaps(f"{prefix}{row['id']}", set(reply["gaps"]), revision=row.get("revision", 1))
            kit.measure(f"{prefix}{row['id']}", {"seconds": took}, small=True)
            if "right" in row:
                # The right record must be the first, or among the first few if the question says so.
                top = "\n".join(best[:row.get("among", 1)])
                kit.score(f"{prefix}{row['id']}", [sum(part in top for part in row["right"]), len(row["right"])])
            if "wrong" in row:
                kit.score(f"{prefix}{row['id']}, wrong ones", sum(part in "\n".join(best) for part in row["wrong"]))
            if "gaps" in row:
                kit.score(f"{prefix}{row['id']}, says what is missing", [len(set(reply["gaps"]) & set(row["gaps"])), len(row["gaps"])])
            if "links" in row:
                kit.score(f"{prefix}{row['id']}, links", [sum(any(part in line for line in lines if "=>" in line) for part in row["links"]), len(row["links"])])
            if "beside" in row:
                # What an answer says about records and files that are not among its hits.
                said = {key: {name: value for name, value in (reply["data"].get(key) or {}).items() if name != "text"} for key in ("nearly", "files_not_read")}
                kit.fact(f"{prefix}{row['id']}, beside the hits", said, revision=row.get("revision", 1))
                kit.score(f"{prefix}{row['id']}, beside the hits", [sum(part in short(said) for part in row["beside"]), len(row["beside"])])
            if row.get("open") and hits:
                record = job.answer(server.ask("evidence", evidence=hits[0]["evidence"]))
                body = dict(record["data"].get("record") or {})
                body["links"] = sorted(f"{link['kind']} {link['name']} {link['where']} {link['certainty']}" for link in body.get("links") or [])
                kit.lines(f"{prefix}{row['id']}, record", {f"{key} {short(value)}" for key, value in body.items()},
                          extra={"omitted": sorted(record["data"].get("omitted") or {}), "error": record["error"]}, revision=row.get("revision", 1))
            if "fields" in row and hits:
                # Who asks for a field by a wrong name has to learn the right ones from the error.
                error = server.ask("evidence", evidence=hits[0]["evidence"], field="nonsense").get("error") or {}
                choices = error.get("choices") or []
                kit.fact(f"{prefix}{row['id']}, wrong field", {"error": error.get("code"), "choices": sorted(choices)}, revision=row.get("revision", 1))
                kit.score(f"{prefix}{row['id']}, wrong field", [sum(name in choices for name in row["fields"]), len(row["fields"])])
                kit.score(f"{prefix}{row['id']}, wrong field, names of other records", sum(name in choices for name in row["fields_of_others"]))
        kit.measure(f"{prefix}server{', small projects' if small else ''}", {"peak_mb": round((server.memory.peak or 0) / 2**20)})
    finally:
        server.close()


def fixed(kit):
    """Exports made once, by version 1.0.0-rc.1. So only the search differs. It also shows that old exports still work."""
    questions_of(kit, kit.input("exports"), ["mosquitto@", "mosquitto-stripped@", "mosquitto", "redis", "documents/"], "")
    exports = kit.work / "no-exports"
    exports.mkdir()
    questions_of(kit, exports, ["branch-and-edits"], "", small_projects(kit))


def own(kit):
    """The export that this version makes itself, which is what a person has who uses only this version."""
    exports = kit.work / "exports"
    exports.mkdir()
    for program in ("mosquitto", "mosquitto-stripped"):
        job.run(kit.image("ghidra-reader"), "export-verbose", f"/in/{program}", "--output", f"/out/{program}",
                mounts=[(kit.input("programs"), "/in:ro"), (exports, "/out")], options=ROOM)
    questions_of(kit, exports, ["mosquitto@", "mosquitto-stripped@", "mosquitto", "redis", "documents/"], "own export: ")
    shutil.rmtree(exports, ignore_errors=True)


PARTS = {"search": fixed, "search-own-export": own}
