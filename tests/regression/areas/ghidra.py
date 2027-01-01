"""Ghidra: exports of real programs, and the live tools that agents ask."""

import gzip
import json
import sqlite3
import struct
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import job

IMAGE = "ghidra-reader"
# The size of the function `giant` of questions/kinds.sh, as readelf says it.
GIANT = 165_024
ROOM = ["--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=3g"]


def rows(folder, part):
    for path in sorted(folder.glob(part)):
        with open(path, encoding="utf-8") as lines:
            for line in lines:
                yield json.loads(line)


def short(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def export_facts(folder):
    """What an export says about the program, as sorted lines, one set for each kind of question.

    Sets by question, and not one checksum for each record, so that a difference names itself.
    """
    facts = defaultdict(set)
    for row in rows(folder, "records/function-*.jsonl"):
        at, code = row["address"], row.get("decompiled") or {}
        facts["functions"].add(f"{at} {row['name']} {row['body_size']}")
        facts["signatures"].add(f"{at} {code.get('signature')}")
        facts["c-code"].add(f"{at} {row['name']} {job.digest(code.get('c') or '')}")
        for call in row["callees"]:
            facts["calls"].add(f"{call['call_site']} {row['name']} -> {call['name']} {call['target']}")
        for use in row["data_references"]:
            facts["data-references"].add(f"{use['from']} {use['type']} {use['to']}")
        for number in row["constants"]:
            facts["constants"].add(f"{at} {number['hex']} x{number['count']}")
        facts["instructions"].add(f"{at} {job.digest(short(row.get('disassembly')))}")
        facts["locals"].add(f"{at} {job.digest(short([row.get('parameters'), row.get('locals') or row.get('local_variables')]))}")
    for row in rows(folder, "records/string-*.jsonl"):
        facts["strings"].add(f"{row['address']} {short(row['value'])}")
    for row in rows(folder, "records/global-*.jsonl"):
        facts["globals"].add(f"{row['address']} {row['name']} {(row['data_type'] or {}).get('path')} {row['length']} {short(row['value'])}")
    for row in rows(folder, "records/data_type-*.jsonl"):
        facts["types"].add(short({key: row.get(key) for key in ("path", "class", "size", "members", "values", "base_type")}))
    for row in rows(folder, "records/global_fields-*.jsonl"):
        for field in row["rows"]:
            facts["global-fields"].add(f"{row['global']} {short(field)}")
    for row in rows(folder, "records/memory-*.jsonl"):
        facts["memory"].add(f"{row['address']} {job.digest(row['bytes_hex'] or '')}")
    for name in ("global", "pointer"):
        for row in rows(folder, f"derived/{name}_access-*.jsonl"):
            facts[f"{name}-access"].add(short({key: row.get(key) for key in (
                "function_name", "access_kind", "address", "path", "name", "offset", "width", "possible", "indexed", "method", "instructions")}))
    return facts


def key_of(kit, name):
    with gzip.open(kit.input(f"keys/{name}.json.gz"), "rt") as text:
        return json.load(text)


def writable(program):
    """The parts of a program that can be written once it is loaded, from its own headers (64-bit, little-endian)."""
    data = Path(program).read_bytes()
    first, size, count = *struct.unpack_from("<Q", data, 32), *struct.unpack_from("<HH", data, 54)
    parts = []
    for number in range(count):
        kind, flags, _, start, _, _, length, _ = struct.unpack_from("<IIQQQQQQ", data, first + number * size)
        if kind == 1 and flags & 2:
            parts.append((start, start + length))
    return parts


def impossible_writes(facts, parts):
    """Writes that the export lists for memory that can't be written, also the ones that it calls possible. Right is 0."""
    rows = (json.loads(line) for line in facts["global-access"])
    return sum(row["access_kind"] in ("write", "rmw") and bool(row["address"]) and ":" not in row["address"]
               and not any(start <= int(row["address"], 16) < end for start, end in parts) for row in rows)


def export_score(facts, code, stores):
    """Against the program itself: nm, objdump and DWARF. `code` and `stores` come from there, never from Ghidra."""
    names = {int(line.split()[0], 16): line.split()[1] for line in facts["functions"] if ":" not in line.split()[0]}
    wanted = {int(at): about[1] for at, about in code["F"].items()}
    score = {"functions": [sum(at in names for at in wanted), len(wanted)]}
    score["function names"] = [sum(names.get(at) in right for at, right in wanted.items()), len(wanted)]
    found = defaultdict(set)
    by_name = defaultdict(set)
    for at, name in names.items():
        by_name[name].add(at)
    for line in facts["calls"]:
        _, caller, _, _, target = line.split(" ", 4)
        for at in by_name[caller]:
            found[at].add(int(target, 16) if ":" not in target else -1)
    pairs = [(int(at), target) for at, targets in code["edges"].items() for target in targets]
    score["calls between functions"] = [sum(target in found[at] for at, target in pairs), len(pairs)]
    writes = defaultdict(list)
    for line in facts["global-access"]:
        row = json.loads(line)
        if row["access_kind"] in ("write", "rmw") and row["address"] and ":" not in row["address"]:
            for at in by_name[row["function_name"]]:
                writes[at].append((int(row["address"], 16), row["width"] or 1, row["possible"], row["method"]))
    asked = {(int(at), use[1], use[4]) for at, uses in stores.items() if int(at) in wanted for use in uses if use[2] in ("write", "rmw")}
    score["writes to globals found"] = [sum(any(o < a + w and a < o + n for o, n, _, _ in writes[at]) for at, a, w in asked), len(asked)]
    wrong = set()
    for at, listed in writes.items():
        # A row names its function only by name. Where several have that name, one of them must have the write.
        same_name = by_name[names[at]]
        if not all(str(one) in stores for one in same_name):
            continue
        uses = [use for one in same_name for use in stores[str(one)]]
        real = [(use[1], use[4]) for use in uses if use[2] in ("write", "rmw")]
        near = [use[1] for use in uses if use[2] in ("addr", "imm") or use[2][0] == "i"]
        for o, n, possible, method in listed:
            if method == "direct" and not possible and not any(o < a + w and a < o + n for a, w in real) \
                    and not any(-4096 < o - a < 65536 for a in near):
                wrong.add((names[at], o))
    # Fewer is better here, so it is no share.
    score["wrong writes called certain"] = len(wrong)
    return score


def ask_sqlite(kit, program, folder, found):
    """The SQLite file of an export: it has to hold the same C as the records, and to answer questions in SQL."""
    rows = [row for row in kit.questions("sqlite", f"{program}/SQLite ") if row["program"] == program]
    if not rows:
        return
    file = sqlite3.connect(f"file:{folder / 'export.sqlite'}?mode=ro", uri=True)
    try:
        for row in rows:
            lines = {" ".join(map(str, line)) for line in file.execute(row["sql"])}
            name = f"{program}/SQLite {row['id']}"
            kit.lines(name, lines, revision=row.get("revision", 1))
            # `right` is the whole answer, so a row too many counts as wrong too.
            kit.score(name, [len(lines & set(row["right"])), len(lines | set(row["right"]))])
        inside = {f"{name} {job.digest(code or '')}" for name, code in file.execute("SELECT name, c FROM function")}
        wanted = {line.split(" ", 1)[1] for line in found["c-code"]}
        kit.score(f"{program}/SQLite, functions with the C of the records", [len(inside & wanted), len(wanted)])
    finally:
        file.close()


def export(kit, program, code=None, stores=None):
    with tempfile.TemporaryDirectory(dir=kit.work) as out:
        done = job.counted(kit.image(IMAGE), "export-verbose", f"/in/{program}", "--output", f"/out/{program}", codes=(0, 1),
                       mounts=[(kit.input("programs"), "/in:ro"), (out, "/out")], options=ROOM)
        reply = job.answer(job.last_json(done["out"]))
        if reply["error"]:
            raise job.Failed(f"export of {program}: {reply['error']}")
        folder = Path(out) / program
        found = export_facts(folder)
        data = reply["data"]
        size = job.size_of(folder)
        kit.measure(f"export {program}", {**done, "read_for_each_byte": round(done["read"] / size, 1)}, size=size)
        least = kit.input(f"programs/{program}").stat().st_size
        if done["read"] < least:
            raise job.Failed(f"export of {program}: only {done['read']} bytes were counted as read, and the program has {least}")
        row = next(row for row in kit.questions("reads") if row["id"] == "export")
        kit.limit(f"export {program}, bytes read for each of its own", round(done["read"] / size, 1), row["most"], row.get("waits_for"))
        kit.measure(f"export {program}, JSON only", {}, size=sum(job.size_of(folder / part) for part in ("records", "derived")))
        kit.fact(f"{program}/counts", data["counts"])
        kit.fact(f"{program}/not-finished", {key: data[key] for key in ("timeouts", "errors", "decompile_errors", "unusable_c", "partial_c", "unchecked_c", "derived_errors")})
        check = data["check"]
        findings = check.get("findings") or []
        kit.fact(f"{program}/check", {"functions": check["functions"], "percent_of_code": check["percent_of_code"],
                                      "gaps": sorted({row["code"].upper() for row in findings} | set(reply["gaps"]))})
        for name, lines in sorted(found.items()):
            kit.lines(f"{program}/{name}", lines)
        if code:
            for name, value in export_score(found, code, stores).items():
                kit.score(f"{program}/{name}", value)
        ask_sqlite(kit, program, folder, found)
        kit.score(f"{program}/writes to memory that can't be written", impossible_writes(found, writable(kit.input(f"programs/{program}"))))
        if kit.keep:
            kit.keep_folder(f"export-{program}", folder)


def small(kit):
    for program, key in (("mosquitto", True), ("mosquitto-stripped", False)):
        export(kit, program, *((key_of(kit, "m2"), key_of(kit, "ma")) if key else ()))


def large(kit):
    export(kit, "redis", key_of(kit, "r2"), key_of(kit, "ra"))


def everything(session, tool, arguments, most=3000):
    """All pages of an answer. Return its rows, what it says is missing, and how it ended."""
    found, gaps, pages, status = [], set(), 0, []
    ask = dict(arguments)
    while True:
        reply = job.answer(session.call(tool, ask))
        pages += 1
        status.append(reply["status"])
        new = [] if reply["error"] else reply["data"].get("rows")
        if new is None:
            new = [reply["data"]]
        # Unfinished work without a cursor gives all rows again.
        found = new if reply["data"].get("unfinished") and "cursor" not in (reply["next"] or {}) else found + new
        # How much one page did in its time depends on the machine. It is a gap only if no next page goes on with the work.
        gaps |= set(reply["gaps"]) - ({"TIME_BUDGET"} if reply["next"] else set())
        if reply["error"]:
            return found, gaps, reply["error"]
        if reply["next"] and pages >= most:
            raise job.Failed(f"{tool} has more than {most} pages")
        if not reply["next"]:
            # Version 1.0 says none and incomplete with other words than 2.0. Rows and gaps are the facts.
            return found, gaps, None
        ask = {**arguments, **reply["next"]}


# What a row says about this one run or about the form, and not about the program.
VOLATILE = {"program_id", "cursor", "next", "project_sha256", "seconds", "change_token"}


def plain(value):
    if isinstance(value, dict):
        return {key: plain(item) for key, item in value.items() if key not in VOLATILE and item is not None}
    return [plain(item) for item in value] if isinstance(value, list) else value


def live(kit):
    """The same questions to every live tool, about Mosquitto with its names and about the stripped one."""
    project = kit.work / "project"
    project.mkdir()
    out = kit.work / "project-out"
    out.mkdir()
    done = job.run(kit.image(IMAGE), "analyze", "/in/mosquitto", "--output", "/out", "--project-dir", "/project", "--project-name", "mosquitto",
                   mounts=[(kit.input("programs"), "/in:ro"), (project, "/project"), (out, "/out")], options=ROOM)
    kit.measure("analyze mosquitto", done, size=job.size_of(project))
    questions = kit.questions("ghidra", "live/")
    session = job.Session(kit.image(IMAGE), "mcp", "--local-project", "/project", mounts=[(project, "/project:ro")], options=ROOM)
    begin = kit.clock()
    try:
        kit.lines("live/tools", session.tools())
        opened = job.answer(session.call("open_program", {"program_path": "/mosquitto"}))
        handle = opened["data"]["rows"][0]["program_id"]
        for row in questions:
            ask = json.loads(json.dumps(row["arguments"]).replace("HANDLE", handle))
            start = kit.clock()
            found, gaps, error = everything(session, row["tool"], ask)
            kit.lines(f"live/{row['id']}", {short(plain(item)).replace(handle, "HANDLE") for item in found}, extra={"gaps": sorted(gaps), "error": error},
                      revision=row.get("revision", 1))
            kit.measure(f"live/{row['id']}", {"seconds": round(kit.clock() - start, 2)}, small=True)
            if "right" in row:
                text = short(found)
                kit.score(f"live/{row['id']}", [sum(part in text for part in row["right"]), len(row["right"])])
            if "says" in row:
                # Nothing was found, and the answer has to say why. Without that, it reads as if the program did not have it.
                said = "\n".join(job.answer(session.call(row["tool"], ask))["said"]) if not found else ""
                kit.score(f"live/{row['id']}, says why", [sum(part in said for part in row["says"]), len(row["says"])])
    finally:
        session.close()
    kit.measure("live, all questions", {"seconds": round(kit.clock() - begin, 1)})


def flat(value, name=""):
    """{"a": {"b": 1}} as {"a.b": 1}."""
    if not isinstance(value, dict) or not value:
        return {name: value}
    return {key: item for part, inner in value.items() for key, item in flat(inner, f"{name}.{part}" if name else part).items()}


def facts_of(kit, row, manifest):
    """What the export says about the program file. `right` is from the build and from readelf."""
    told = json.loads(manifest.read_text())["program"].get("facts") or {}
    kit.fact(f"facts/{row['id']}", told, revision=row.get("revision", 1))
    right, languages = dict(row["right"]), row["right"]["languages"]
    wanted = flat({key: value for key, value in right.items() if key not in ("languages", "likely")})
    wanted["debug_info.elsewhere"] = False
    given = flat(told)
    checks = [key in given and given[key] == value for key, value in wanted.items()]
    about = told.get("languages") or {}
    checks += [sorted(about.get("names", ["nothing"])) == sorted(languages or ()), about.get("source_files", "nothing") == languages, about.get("likely") == right["likely"]]
    # Ghidra reads the debug info of each program that has some.
    checks.append("debug_info.used" in given and bool(given["debug_info.used"]) == right["debug_info"]["in_file"])
    kit.score(f"facts/{row['id']}", [sum(checks), len(checks)])


def steps_of(kit, errors):
    """Does each step have the text that the guide gives it? tests/containers/check_export_steps.py measures whether the texts are true.

    The export says once a second where it is. So these are only steps that take several seconds, and `errors` is what all the exports said.
    """
    rows = kit.questions("steps", "steps/")
    seen = defaultdict(list)
    for line in errors.splitlines():
        if line.startswith("{"):
            step = (json.loads(line).get("data") or {}).get("progress") or {}
            seen[step.get("name"), step.get("detail")].append(step.get("text") or "")
    for row in rows:
        texts = seen[row["id"], row["detail"]]
        kit.fact(f"steps/{row['id']}", sorted({text.startswith(row["right"]) for text in texts}), revision=row.get("revision", 1))
        kit.score(f"steps/{row['id']}", [int(bool(texts) and all(text.startswith(row["right"]) for text in texts)), 1])


def giant_of(kit, folder):
    """A function of 165,000 bytes, which has more instructions than Ghidra takes by itself. Since 2.1.2 the first try has room for it."""
    found = next((row for row in rows(folder, "records/function-*.jsonl") if row["name"] == "giant"), {})
    code = found.get("decompiled") or {}
    text = (code.get("c") or "").lower()
    # The numbers of its source: one is used before the long part, and one after it.
    checks = {"has all of its bytes": found.get("body_size") == GIANT,
              "has the start": hex(271828) in text and "first_part(" in text,
              "has the end": hex(314159) in text and "last_part(" in text,
              # The record lists in `tried` why there was another try. If that field ever gets a new name, this check needs it too.
              "the first try was enough": bool(text) and not code.get("tried")}
    kit.about["giant"] = {"since": "2.1.2"}
    kit.fact("giant", checks)
    kit.score("giant", [sum(checks.values()), len(checks)])


def kinds(kit):
    """Small programs in C and C++, with and without debug info, and stripped: what the file is, what each step does, and a very large function."""
    questions = kit.questions("kinds", "facts/")
    if not questions:
        return
    out = kit.work / "kinds"
    out.mkdir()

    def one(name):
        return job.run(kit.image(IMAGE), "export-verbose", f"/in/{name}", "--output", f"/out/{name}", "--heartbeat-seconds", "1", codes=(0, 1),
                       mounts=[(kit.input("kinds"), "/in:ro"), (out, "/out")], options=ROOM)

    # Nothing here is a time, so they can run side by side.
    with ThreadPoolExecutor(3) as pool:
        done = dict(zip([row["id"] for row in questions], pool.map(one, [row["id"] for row in questions]), strict=True))
    for row in questions:
        facts_of(kit, row, out / row["id"] / "manifest.json")
    steps_of(kit, "\n".join(one["err"] for one in done.values()))
    giant_of(kit, out / "giant")


PARTS = {"ghidra-export": small, "ghidra-export-large": large, "ghidra-live": live, "ghidra-kinds": kinds}
