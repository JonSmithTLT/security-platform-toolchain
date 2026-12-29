"""spt-source: text search and tracing in the source of real C projects, without a build."""

import json
import time

import job
from areas.ghidra import short
from areas.scan import git

IMAGE = "search"


def trace_lines(data):
    """One line for each thing that a trace says. A list gives a line for each of its items."""
    lines = set()
    for key, value in data.items():
        if key in ("gaps", "page", "total", "note", "status", "source", "coverage"):
            continue
        lines |= {f"{key} {short(item)}" for item in value} if isinstance(value, list) else {f"{key} {short(value)}"}
    return lines


def ready(server, name):
    """The first trace in a large project says "not read yet". Ask again until it has read it, and return the seconds."""
    start = time.monotonic()
    while job.answer(server.call("trace_source", {"repository": name, "name": "g_no_such_name"}))["error"] == "TRACE_NOT_READY":
        if time.monotonic() - start > 600:
            raise job.Failed(f"{name} was not read within 10 minutes")
        time.sleep(1)
    return round(time.monotonic() - start, 1)


def ask_pages(server, tool, arguments):
    """All pages of one answer: its lines, how it ended, and the codes of what may be missing, or None if this version has none."""
    lines, after, gaps = set(), {}, set()
    for _ in range(50):
        reply = job.answer(server.call(tool, {**arguments, **after}))
        gaps |= set(reply["gaps"])
        codes = gaps if reply["codes"] else None
        lines |= trace_lines(reply["data"])
        if reply["status"] == "ambiguous" or reply["error"] == "NAME_AMBIGUOUS":
            return lines, "NAME_AMBIGUOUS", codes
        if reply["error"] or not reply["next"]:
            return lines, reply["error"], codes
        after = reply["next"]
    raise job.Failed(f"no end of the pages of {arguments}")


def ask_all(kit, server, questions):
    for name in sorted({row["arguments"]["repository"] for row in questions}):
        kit.measure(f"read {name}", {"seconds": ready(server, name)})
    for row in questions:
        start, ask = kit.clock(), row["arguments"]
        if row["tool"] == "search_source":
            lines, offset, text, gaps = [], 0, "", None
            while True:
                text = server.call("search_source", {**ask, "limit": 200, "offset": offset})["text"]
                *found, note = text.split("\n")
                lines += found
                if "offset " not in note or not found:
                    break
                offset += len(found)
            # The last line has the commit, the total and what was not searched. The place in the pages is no fact.
            extra = {"files_left_out": note.partition("Files not searched: ")[2] or None}
            whole = "\n".join(lines)
        else:
            lines, error, gaps = ask_pages(server, row["tool"], ask)
            extra, whole = {"error": error}, "\n".join([*lines, error or ""])
        kit.lines(row["id"], set(lines), extra=extra, revision=row.get("revision", 1))
        if gaps is not None:
            kit.gaps(row["id"], gaps, revision=row.get("revision", 1))
        if "gaps" in row:
            kit.score(f"{row['id']}, says what is missing", [len((gaps or set()) & set(row["gaps"])), len(row["gaps"])])
        kit.measure(row["id"], {"seconds": round(kit.clock() - start, 2)})
        if "right" in row:
            kit.score(row["id"], [sum(part in whole for part in row["right"]), len(row["right"])])
        if "wrong" in row:
            kit.score(f"{row['id']}, wrong ones", sum(part in whole for part in row["wrong"]))


def small_projects(kit):
    """Projects of a few files each, for a question that a large one has no example of. A group of files has the name of its branch, or is not committed."""
    projects = kit.work / "small-projects"
    for name, files in json.loads((kit.here / "small-projects.json").read_text()).items():
        folder = projects / name
        folder.mkdir(parents=True)

        def write(group, folder=folder):
            for path, text in group.items():
                (folder / path).parent.mkdir(parents=True, exist_ok=True)
                (folder / path).write_text(text)

        git(folder, "init", "-q", "-b", "main")
        write({path: text for path, text in files.items() if isinstance(text, str)})
        git(folder, "add", "-A")
        git(folder, "commit", "-qm", "one")
        for group, inside in files.items():
            if group.startswith("branch "):
                git(folder, "switch", "-qc", group.removeprefix("branch "))
                write(inside)
                git(folder, "add", "-A")
                git(folder, "commit", "-qm", "two")
                git(folder, "switch", "-q", "main")
        write(files.get("uncommitted", {}))
    return projects


def source(kit):
    questions = kit.questions("source")
    small = json.loads((kit.here / "small-projects.json").read_text())
    server = job.Server(kit.image(IMAGE), kit.work, "commands.source_http", "--root", "/projects", mounts=[(kit.input("projects"), "/projects:ro")])
    try:
        kit.lines("tools", server.start_session())
        ask_all(kit, server, [row for row in questions if row["arguments"]["repository"] not in small])
        kit.measure("server", {"peak_mb": round((server.memory.peak or 0) / 2**20)})
    finally:
        server.close()
    projects = small_projects(kit)
    server = job.Server(kit.image(IMAGE), kit.work, "commands.source_http", "--root", "/projects", mounts=[(projects, "/projects:ro")])
    try:
        server.start_session()
        ask_all(kit, server, [row for row in questions if row["arguments"]["repository"] in small])
    finally:
        server.close()


PARTS = {"source": source}
