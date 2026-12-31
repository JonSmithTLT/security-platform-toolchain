#!/usr/bin/env python3
"""Take one program through every image a person uses on it, and compare each answer with the program itself.

native-rocky8 builds tests/fixtures/research-chain, which has one planted bug. qa-native crashes the stripped program.
The addresses of that crash go to the Ghidra reader, which has only the stripped program. The full export of the
reader goes to the search server, and the source goes to the source server, both started by mcp-servers/setup.py.
What is right comes from nm, objdump and the source text, never from another SPT answer. Each image has a
qualification of its own. This one checks that what one part hands on is what the next one needs.

Run as a normal user who may use Docker, on a disposable Linux host with binutils and the packages of
.github/ci/requirements.txt. Build the four images first.
"""

import argparse
import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import httpx  # noqa: E402
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamablehttp_client  # noqa: E402

from containers import every_tool  # noqa: E402
from containers.source_sample import git  # noqa: E402
from tests import answers  # noqa: E402

FIXTURE = ROOT / "tests/fixtures/research-chain"
LABEL = f"spt-research-chain={os.getpid()}"
LIMITS = ["--rm", "--label", LABEL, "--init", "--pull=never", "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges",
          "--user", f"{os.getuid()}:{os.getgid()}"]
# Ghidra puts a program without a fixed address here.
BASE = 0x100000
# The way from main to the planted bug, the fault first.
STACK = ["copy_owner", "badge_read", "main"]
CASES = {"long": bytes.fromhex("5bad6e01000728") + b"A" * 40, "good": bytes.fromhex("5bad6e01000703") + b"Ann",
         "other": b"nothing here"}


def require(condition, reason):
    if not condition:
        raise SystemExit(f"Check failed: {reason}")


def same(label, seen, wanted):
    require(seen == wanted, f"{label}: {json.dumps(seen, default=str)[:1500]} is not {json.dumps(wanted, default=str)[:1500]}")


def run(*command, code=0, **options):
    done = subprocess.run(list(map(str, command)), stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                          timeout=options.pop("timeout", 300), **options)
    require(done.returncode == code, f"exit {done.returncode}, not {code}, of {' '.join(map(str, command))[-300:]}\n"
                                     f"{done.stdout[-2000:]}\n{done.stderr[-2000:]}")
    return done.stdout


def line_of(name, text):
    """The number of the only line of this source file that has the text."""
    lines = (FIXTURE / "src" / name).read_text(encoding="utf-8").splitlines()
    number, = (number for number, line in enumerate(lines, 1) if text in line)
    return number


def symbols(program):
    rows = [line.split() for line in run("nm", program).splitlines()]
    return {row[2]: int(row[0], 16) for row in rows if len(row) == 3}


def calls(program):
    """Where each function calls which other one, as objdump shows it: {(caller, callee): [address]}."""
    found, caller = {}, None
    for line in run("objdump", "-d", "--no-show-raw-insn", program).splitlines():
        if start := re.fullmatch(r"[0-9a-f]+ <([^>]+)>:", line):
            caller = start[1]
        elif call := re.fullmatch(r"\s*([0-9a-f]+):\s+call\S*\s+[0-9a-f]+ <([^>+]+)>", line):
            found.setdefault((caller, call[2]), []).append(int(call[1], 16))
    return found


def build(image, project):
    """The project's own make, in the project's folder. Return the commit of the source that was built."""
    shutil.copytree(FIXTURE, project)
    (project / ".gitignore").write_text("build/\n", encoding="utf-8")
    git(project, "init", "-q", "-b", "main")
    git(project, "add", "--all")
    git(project, "commit", "-qm", "badge")
    run("docker", "run", *LIMITS, "-v", f"{project}:{project}", "-w", project, image, "build", "--", "make")
    for name in ("badge", "badge-asan"):
        require(symbols(project / "build" / name).keys() >= set(STACK), f"{name} has no symbols")
        require("no symbols" in subprocess.run(["nm", str(project / f"build/{name}.stripped")], capture_output=True,
                                               text=True).stderr, f"{name}.stripped has symbols")
    print("PASS build: native-rocky8 built the project, and its stripped copies have no names")
    return git(project, "rev-parse", "HEAD")


def crash(image, project, work):
    """Replay three inputs. Return the frames of the one crash that are in the program, as a person would copy them."""
    (work / "cases").mkdir()
    for name, data in CASES.items():
        (work / "cases" / name).write_bytes(data)
    out = work / "crash"
    out.mkdir()
    run("docker", "run", *LIMITS, "-v", f"{project}/build:/workspace:ro", "-v", f"{work}/cases:/cases:ro",
        "-v", f"{out}:/artifacts", "-e", "JOB_ID=research-chain", image, "replay", "--target", "badge-asan.stripped", "--cases", "/cases", "--timeout", "10",
        code=1)
    results = json.loads((out / "results/replay-runner/normalized/replay-result.json").read_bytes())["results"]
    same("replay", {row["input"]: row["status"] for row in results}, {"long": "still_repro", "good": "not_reproduced", "other": "not_reproduced"})
    number = [row["input"] for row in results].index("long") + 1
    row = results[number - 1]
    same("the image's own reading of the crash", [report["crash_type"] for report in row["reports"]], ["heap-buffer-overflow"])
    report = (out / f"results/replay-runner/raw/case-{number:04d}.stderr.log").read_text()
    require("heap-buffer-overflow" in report, f"another crash: {report[:400]}")
    frames = re.findall(r"^    #\d+ 0x[0-9a-f]+ +\((\S+)\+(0x[0-9a-f]+)\)", report.partition("is located")[0], re.MULTILINE)
    require(len(frames) >= len(STACK), f"the crash names no places in the program: {report[:1200]}")
    frames = frames[:len(STACK)]
    same("the places in the crash key", [[place.rpartition("+")[2] for place in stack] for stack in (row["crash_key"] or {}).get("stacks", [])],
         [[offset for _, offset in frames]])
    print("PASS crash: qa-native crashed the stripped program, and its report has addresses and no names")
    return [{"module": module, "offset": offset} for module, offset in frames]


def reader(image, *mounts, options=()):
    return ["docker", "run", *LIMITS, "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g",
            *(part for mount in mounts for part in ("-v", mount)), *options, image]


def find_crash(image, project, work, frames):
    """Ask the reader, which has only the stripped program, which functions the crash went through."""
    for name in ("project", "analyzed"):
        (work / name).mkdir()
    run(*reader(image, f"{project}/build:/sample:ro", f"{work}/project:/project", f"{work}/analyzed:/artifacts"),
        "analyze", "/sample/badge-asan.stripped", "--output", "/artifacts", "--project-dir", "/project", "--project-name", "badge")
    asked = [["open_program", {"program_path": "/badge-asan.stripped"}],
             ["at_address", {"frames": frames, "modules": [{"name": "badge-asan.stripped", "program_id": "HANDLE"}]}]]
    said = json.loads(run(*reader(
        image, f"{work}/project:/project:ro", f"{ROOT}/tests/containers/local_session.py:/run/ask.py:ro",
        options=("--entrypoint", "/opt/reader/bin/python")), "/run/ask.py", json.dumps(asked)))
    replies = [answers.check(reply["answer"]) for reply in said]
    same("the reader's answers", [reply["status"] for reply in replies], ["ok", "ok"])
    program = project / "build/badge-asan"
    names, sites = symbols(program), calls(program)
    answer = replies[1]["data"]
    same("the functions of the crash", [(row["frame"], row["id"]) for row in answer["rows"]],
         [(number, f"function:{BASE + names[name]:08x}") for number, name in enumerate(STACK)])
    same("the places in those functions", [(row["address"], row["function_offset"]) for row in answer["rows"]],
         [(f"{BASE + int(frame['offset'], 16):08x}", hex(int(frame["offset"], 16) - names[name]))
          for frame, name in zip(frames, STACK)])
    for row, caller, callee in zip(answer["rows"][1:], STACK[1:], STACK):
        same(f"the call in {caller}", [int(row["call"]["address"], 16) - BASE], sites[caller, callee])
    print("PASS Ghidra: the crash addresses lead to the right functions and calls of the stripped program")


def export(image, project, exports):
    def one(name):
        return json.loads(run(*reader(image, f"{project}/build:/sample:ro", f"{exports}:/out"),
                              "export-verbose", f"/sample/{name}", "--output", f"/out/{name}"))

    names = ("badge", "badge.stripped")
    with ThreadPoolExecutor() as pool:
        replies = list(pool.map(one, names))
    for name, reply in zip(names, replies):
        same(f"the export of {name}", [reply["error"], reply["data"]["state"], reply["data"]["errors"]], [None, "complete", 0])
    print("PASS export: the reader exported the program with and without symbols")


class Dashboard:
    """The HTTP paths of the search server, as a program without MCP uses them."""

    def __init__(self, address, token):
        self.client = httpx.Client(base_url=address, headers={"Authorization": f"Bearer {token}"}, trust_env=False, timeout=60)

    def __call__(self, path, http=200, **body):
        reply = self.client.post(f"/v1/{path}", json=body)
        require(reply.status_code == http, f"/v1/{path} {body}: HTTP {reply.status_code} {reply.text[:600]}")
        self.gaps = {gap["code"] for gap in answers.check(reply.json())["gaps"]}
        return reply.json()["data"] if http == 200 else reply.json()["error"]["code"]

    def load(self, name, state="done"):
        """Import one export, and wait for how it ends."""
        job, end = self("import", export=name), time.monotonic() + 120
        while job["state"] in ("queued", "running"):
            require(time.monotonic() < end, f"the import of {name} did not end: {job}")
            time.sleep(0.5)
            job = self("job", job=job["job"])
        same(f"the import of {name}", job["state"], state)

    def first(self, query, program, **options):
        """The best hit in one program, and its whole record."""
        hits = self("search", query=query, collection=program, **options)["hits"]
        require(hits, f"{query} is not in {program}")
        return hits[0], self("evidence", evidence=hits[0]["evidence"])["record"]


def programs(ask):
    """The exported programs that the search covers, without the source and the documents."""
    return [row["collection"] for row in ask("status")["collections"] if "sha256" in row]


def damage(exports):
    """Change one name in one export, as a bad copy could. Return the file and what was in it."""
    part = next((exports / "badge/records").glob("function-*.jsonl"))
    good = part.read_bytes()
    require(b"copy_owner" in good, f"{part.name} does not have the function")
    part.write_bytes(good.replace(b"copy_owner", b"copy_other", 1))
    return part, good


def check_damage(ask, part, good):
    """The damaged export is refused, and the same export goes in once it is copied again."""
    ask.load("badge", "failed")
    same("the programs after a damaged export",
         [name for name in programs(ask) if ".stripped" not in name], [])
    part.write_bytes(good)
    ask.load("badge")
    print("PASS damage: a damaged export is refused, and its good copy is taken afterwards")


def check_search(ask, project):
    ask.load("badge.stripped")
    names = programs(ask)
    require(len(names) == 2, f"the programs are {names}")
    stripped, = (name for name in names if ".stripped" in name)
    named, = (name for name in names if name != stripped)
    names = symbols(project / "build/badge")

    def place(name):
        return f"{BASE + names[name]:08x}"

    hit, record = ask.first("copy_owner", named)
    same("search by name", [hit["name"], hit["address"], hit["kind"]], ["copy_owner", place("copy_owner"), "function"])
    same("the callers in the evidence", [row["name"] for row in record["callers"]], ["badge_read"])
    # The stripped program has other names for the same places. Each question leads to the function without one.
    inside = f"0x{BASE + names['copy_owner'] + 4:x}"
    for label, query, options, wanted in (
            ("an address inside a function", inside, {}, "copy_owner"),
            ("the magic number", "0x5bad6e01", {"kind": "function", "field": "number"}, "badge_read"),
            ("a message", '"badge record refused"', {"kind": "function"}, "badge_read"),
            ("a usage text", '"usage badge FILE"', {"kind": "function"}, "main")):
        for program in (named, stripped):
            hit, record = ask.first(query, program, **options)
            same(f"search by {label} in {program}", [hit["address"], record["entry"]], [place(wanted)] * 2)
    # The other kinds of record, and the decompiled code. The text stands at the same place in both files.
    text = (project / "build/badge").read_bytes().index(b"badge record refused")
    for query, options, where, wanted in (
            ("g_badge_stats", {"kind": "global"}, [named], [("g_badge_stats", place("g_badge_stats"))]),
            ("badge_stats", {"kind": "data_type"}, [named], [("badge_stats", None)]),
            ('"badge record refused"', {"kind": "string"}, [named, stripped], [(None, f"{BASE + text:08x}")]),
            ('"void copy_owner"', {"kind": "function", "field": "signature"}, [named], [("copy_owner", place("copy_owner"))]),
            ("copy_owner", {"kind": "function", "field": "code"}, [named],
             [("badge_read", place("badge_read")), ("copy_owner", place("copy_owner"))])):
        for program in where:
            hits = ask("search", query=query, collection=program, **options)["hits"]
            same(f"search for {query} in {options} of {program}",
                 sorted((hit["name"] if wanted[0][0] else None, hit["address"]) for hit in hits), wanted)
    _, record = ask.first("badge_stats", named, kind="data_type")
    same("the fields of a structure", [(row["name"], row["offset"]) for row in record["members"]], [("accepted", 0), ("rejected", 4)])
    same("a name that the stripped program has not", ask("search", query="copy_owner", collection=stripped)["hits"], [])
    same("a program that is not there", ask("search", 404, query="main", collection="no-such-program"), "COLLECTION_UNKNOWN")
    same("an export that is not there", ask("import", 404, export="no-such-export"), "EXPORT_UNKNOWN")
    print("PASS search: names, an address, a number and texts lead to the right functions of both real exports")


def check_links(ask, project):
    """From the program to its source and to a document, and back. A link that only might be right says possible."""
    end = time.monotonic() + 120
    while True:
        names = [row["collection"] for row in ask("status")["collections"]]
        if {"badge", "documents/"} <= set(names) and ask("search", query="badge") and not ask.gaps & {"NOT_INDEXED_YET", "FIRST_LOOK_RUNNING"}:
            break
        require(time.monotonic() < end, f"the source and the document are not indexed: {names}")
        time.sleep(0.5)
    stripped, = (name for name in names if ".stripped" in name)
    named, = (name for name in names if name.startswith("badge@"))
    places = {name: f"{BASE + value:08x}" for name, value in symbols(project / "build/badge").items()}
    lines = {name: f"src/{file}:{line_of(file, text)}" for name, file, text in (
        ("badge_read", "badge.c", "int badge_read("), ("copy_owner", "badge.c", "static void copy_owner("),
        ("main", "main.c", "int main("), ("badge_stats", "badge.h", "struct badge_stats {"),
        ("g_badge_stats", "badge.c", "struct badge_stats g_badge_stats;"))}
    sure = {"strong", "likely"}
    for query, collection, kind, address, linked, wanted, certainty in (
            ("badge_read", named, "function", places["badge_read"], "source_function", {lines["badge_read"]}, sure),
            ("copy_owner", named, "function", places["copy_owner"], "source_function", {lines["copy_owner"]}, sure),
            ("badge_stats", named, "data_type", None, "source_type", {lines["badge_stats"]}, sure),
            ("g_badge_stats", named, "global", places["g_badge_stats"], "source_variable", {lines["g_badge_stats"]}, sure),
            # These two have no name in the program, only what they use.
            ('"usage badge FILE"', stripped, "function", places["main"], "source_function", {lines["main"]}, sure),
            ('"usage badge FILE"', stripped, "function", places["main"], "document", {"badge-format.md:3"}, sure),
            ("0x5bad6e01", stripped, "function", places["badge_read"], "source_function", {lines["badge_read"]}, sure | {"possible"}),
            ("main", "badge", "source_function", None, "function", {places["main"]}, sure),
            ("badge_read", named, "function", places["badge_read"], "document", {"badge-format.md:3"}, sure),
            ("refuses", "documents/", "document", None, "function", {places["badge_read"]}, sure)):
        hits = [hit for hit in ask("search", query=query, collection=collection)["hits"]
                if hit["kind"] == kind and (address is None or hit["address"] == address)]
        require(hits, f"{query} finds no {kind} in {collection}")
        links = [link for link in hits[0]["links"] if link["kind"] == linked]
        same(f"the {linked} of {query} in {collection}", sorted({link["where"] for link in links}), sorted(wanted))
        if query == "main":
            # Both programs have it at the same address. Its name and its content agree only in the one with symbols.
            same("the programs with the main of the source", sorted((link["collection"], link["certainty"]) for link in links),
                 sorted([(named, "strong"), (stripped, "likely")]))
        require({link["certainty"] for link in links} <= certainty, f"the certainty of {links}")
    print("PASS links: the program leads to its source and to the document that names it, and both lead back")


async def check_source(url, token, commit):
    """The same function and the same counter, in the source that was built."""
    async with streamablehttp_client(url, headers={"Authorization": f"Bearer {token}"}) as (rx, tx, _), \
            ClientSession(rx, tx) as client:
        await client.initialize()

        async def ask(tool, **arguments):
            reply = (await client.call_tool(tool, dict(arguments, repository="badge"))).structuredContent
            require(reply["status"] == "ok", f"{tool} {arguments}: {json.dumps(reply)[:800]}")
            same(f"the source of {tool}", reply["data"]["source"],
                 {"repository": "badge", "commit": commit, "ref": "refs/heads/main", "uncommitted": 0, "on": commit})
            return reply["data"]

        found, note = every_tool.lines(await client.call_tool("search_source", {"repository": "badge", "query": "copy_owner("}))
        same("the source of search_source", note, f"badge at {commit} (main, nothing uncommitted). 2 lines.")
        same("the source of the crashed function", [row[:2] for row in found],
             [("src/badge.c", line_of("badge.c", "static void copy_owner(")),
              ("src/badge.c", line_of("badge.c", "    copy_owner(badge->owner"))])
        for field in ("rejected", "accepted"):
            traced = await ask("trace_source", name=f"g_badge_stats.{field}")
            line, call = line_of("badge.c", f"g_badge_stats.{field}++"), line_of("main.c", "badge_read(data")
            same(f"what changes {field}", [(site["at"], site["function"], site["kind"], site["op"], site.get("sure", True))
                                           for site in traced["sites"]], [(f"src/badge.c:{line}", "badge_read", "rmw", "++", True)])
            same(f"how the program gets to {field}",
                 [[(step["function"], step.get("calls_at")) for step in chain] for path in traced["paths"] for chain in path["chains"]],
                 [[("main", f"src/main.c:{call}"), ("badge_read", None)]])
    print("PASS source: search and tracing find the crashed function and its counters in the source that was built")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("native", "qa", "reader", "search"):
        parser.add_argument(f"--{name}-image", required=True)
    parser.add_argument("--port", type=int, default=18811)
    args = parser.parse_args()
    # Compose prefers these to the settings file. COMPOSE_PROJECT_NAME would even make the clean-up remove another project.
    for name in [name for name in os.environ if name.startswith(("COMPOSE_", "SPT_"))]:
        del os.environ[name]
    require(os.getuid() != 0, "run as a normal user")
    work = Path(tempfile.mkdtemp(prefix="spt-research-", dir=Path.home()))
    home, projects, exports, documents = (work / name for name in ("settings", "projects", "exports", "documents"))
    compose = ["docker", "compose", "--project-directory", str(home)]
    try:
        projects.mkdir()
        exports.mkdir()
        documents.mkdir()
        (documents / "badge-format.md").write_text(
            "# Badge records\n\nThe function badge_read refuses a record without the magic number. The program starts in main().\n", encoding="utf-8")
        project = projects / "badge"
        commit = build(args.native_image, project)
        frames = crash(args.qa_image, project, work)
        find_crash(args.reader_image, project, work, frames)
        export(args.reader_image, project, exports)
        damaged = damage(exports)   # Before the search server starts, because it looks for exports at once.
        run(sys.executable, ROOT / "mcp-servers/setup.py", "--projects", projects, "--image", args.search_image,
            "--home", home, "--source-port", args.port, "--search-port", args.port + 2, "--exports", exports, "--documents", documents, "--no-clients")
        token = (home / "token").read_text().strip()
        try:
            dashboard = Dashboard(f"http://127.0.0.1:{args.port + 2}", token)
            check_damage(dashboard, *damaged)
            check_search(dashboard, project)
            check_links(dashboard, project)
            asyncio.run(check_source(f"http://127.0.0.1:{args.port}/mcp", token, commit))
        except BaseException:
            subprocess.run([*compose, "logs", "--tail", "40"], check=False)
            raise
    finally:
        # A command that took too long has left its container running.
        left = subprocess.run(["docker", "ps", "--all", "--quiet", "--filter", f"label={LABEL}"], capture_output=True, text=True)
        if left.stdout.split():
            subprocess.run(["docker", "rm", "--force", *left.stdout.split()], check=False, capture_output=True)
        down = home.exists() and subprocess.run([*compose, "down", "--volumes"], check=False, capture_output=True, text=True)
        if down and down.returncode:
            print(f"The servers of {home} are still there: {down.stderr[-1000:]}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)
    require(not (down and down.returncode), "the clean-up did not end the servers")
    print("ALL RESEARCH CHAIN CHECKS PASSED")


if __name__ == "__main__":
    main()
