#!/usr/bin/env python3
"""Show what SPT found on a web site, and compare what the site shows with the program itself.

native-rocky8 builds tests/fixtures/results-site, which has five planted bugs. qa-native replays inputs on it, and
finding_report.py and finding_store.py turn the crashes into bugs in a store. The Ghidra reader exports the program, and
the search server gets the export, the source and a document. Then the frontend image builds examples/results-site and
runs its server, and Chromium in the browser image writes down what a person sees there.

What is right comes from nm, objdump, the source text and the table CASES below. Four things are compared with it: the
SQLite file of the export, the bug store, the answers of the site's server, and the page. Only the title of a bug, its
sentence and how easy it is are SPT's own words, so the page is compared with the store there. The bugs then change in the
store, and the site has to get only the changes. At the end the search server stops, and the page has to say so.

Run as a normal user who may use Docker, on a disposable Linux host with binutils and the packages of
.github/ci/requirements.txt. Build the six images first. --keep leaves the site running, to look at it.
"""

import argparse
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import httpx  # noqa: E402

from containers.qualify_research_chain import BASE, LIMITS, Dashboard, calls, reader, require, run, same, symbols  # noqa: E402
from containers.source_sample import git  # noqa: E402
from tests import answers  # noqa: E402

FIXTURE = ROOT / "tests/fixtures/results-site"
SITE = ROOT / "examples/results-site"
MAGIC = bytes.fromhex("50a7ce11")
HUGE = 0x90000000
CRASH_KEY = "sptCrashKey/v1"


def record(kind, data):
    return kind.encode() + bytes([len(data)]) + data


# Each input, and what is right for its bug: the kind, how bad, whether that is a guess, the function, the text of the
# line at fault, and the callers. None: this input must not crash. A crash log proves only the write past a buffer. For the
# others the finding report has to say that its score is a guess, because earlier damage can look the same.
CASES = {
    "sender-long": (record("S", b"A" * 40), ("memory-safety", 3, "computed", "copy_name", "name[at] = (char)text[at];")),
    "receiver-long": (record("R", b"B" * 40), ("memory-safety", 3, "computed", "copy_name", "name[at] = (char)text[at];")),
    "weights-short": (record("G", bytes([200, 1, 2, 3])),
                      ("memory-safety", 2, "guess", "add_weights", "parcel->grams += weights[at];")),
    "photo-huge": (record("P", HUGE.to_bytes(4, "big")),
                   ("huge-allocation", 1, "guess", "make_photo_room", "parcel->photo = malloc(")),
    "route-unknown": (record("Z", b"X"), ("memory-safety", 1, "guess", "set_zone", "find_route(data[0])->zone")),
    "price-zero": (record("C", bytes([5, 0])), ("arithmetic", 1, "guess", "split_price", "/ data[1];")),
    "good": (record("S", b"Ann") + record("R", b"Ben") + record("G", bytes([2, 100, 50])) + record("Z", b"E")
             + record("C", bytes([6, 3])), None),
}
# What the stack of an input's report must name: two inputs reach one bug through different callers.
STACKS = {name: bug[3] for name, (_, bug) in CASES.items() if bug} | {"sender-long": "read_sender", "receiver-long": "read_receiver"}
CRASHING = [name for name, (_, bug) in CASES.items() if bug]


def line_of(text):
    lines = (FIXTURE / "src/parcel.c").read_text(encoding="utf-8").splitlines()
    number, = (number for number, line in enumerate(lines, 1) if text in line)
    return number


def build(image, project):
    shutil.copytree(FIXTURE, project)
    (project / ".gitignore").write_text("build/\n", encoding="utf-8")
    git(project, "init", "-q")
    git(project, "add", "--all")
    git(project, "commit", "-qm", "parcel")
    run("docker", "run", *LIMITS, "-v", f"{project}:{project}", "-w", project, image, "build", "--", "make")
    return git(project, "rev-parse", "HEAD")


def replay(image, project, work):
    (work / "cases").mkdir()
    for name, (data, _) in CASES.items():
        (work / "cases" / name).write_bytes(MAGIC + data)
    (work / "replay").mkdir()
    run("docker", "run", *LIMITS, "-v", f"{project}/build:/workspace:ro", "-v", f"{work}/cases:/cases:ro",
        "-v", f"{work}/replay:/artifacts", "-e", "JOB_ID=results-site", image,
        "replay", "--target", "parcel-asan", "--cases", "/cases", "--timeout", "10", code=1)
    results = work / "replay/results/replay-runner"
    rows = json.loads((results / "normalized/replay-result.json").read_bytes())["results"]
    same("the replay", {row["input"]: row["status"] for row in rows},
         {name: "still_repro" if bug else "not_reproduced" for name, (_, bug) in CASES.items()})
    return json.loads((results / "tool-result.json").read_bytes())["findings"], results


class Store:
    """The bug store, only through its commands in the qa-native image, as a person or a script uses them."""

    def __init__(self, image, project, work):
        self.work, self.keys = work, {}
        self.command = ["docker", "run", *LIMITS, "-v", f"{work}/store:/store", "-v", f"{project}:/source:ro",
                        "-v", f"{work}/replay/results/replay-runner:/results:ro", "--entrypoint", "/usr/bin/python3.12", image, "-I", "-B"]
        (work / "store").mkdir()
        self("store", "init", "/store/findings.db")

    def __call__(self, name, *arguments):
        return run(*self.command, f"/opt/spt/commands/finding_{name}.py", *arguments)

    def ask(self, command, *arguments):
        return answers.check(json.loads(self("store", command, "/store/findings.db", *arguments)))

    def put(self, finding, results, why, *options):
        """What a person does with one crash: its finding and its stack go into a record, and the record into the store."""
        log = (results / finding["evidence"]["file"]).read_text(encoding="utf-8", errors="replace")
        stack = re.search(r"(?:^ +#\d+ .*\n)+", log, re.MULTILINE)
        require(stack, f"no stack in {log[:500]}")
        name = finding["raw_source"]
        (self.work / "store" / f"{name}.json").write_text(json.dumps(finding), encoding="utf-8")
        (self.work / "store" / f"{name}.frames").write_text(stack[0], encoding="utf-8")
        built = self("report", "build", f"/store/{name}.json", "--where", "product", "--found-by", "fuzzing",
                     "--frames", f"/store/{name}.frames", "--source-root", "/source", *options)
        (self.work / "store" / f"{name}.record.json").write_text(built, encoding="utf-8")
        self.ask("put", f"/store/{name}.record.json", "--who", "chain", "--why", why)
        self.keys[name] = finding["id"]


def used_memory(project, work):
    """How much memory the plain program really uses for the input that asks for a lot."""
    script = "import resource,subprocess,sys; subprocess.run(sys.argv[1:], capture_output=True, check=True); " \
             "print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)"
    return int(run(sys.executable, "-c", script, project / "build/parcel", work / "cases/photo-huge")) * 1024


def export(image, project, exports):
    answer = json.loads(run(*reader(image, f"{project}/build:/sample:ro", f"{exports}:/out"),
                            "export-verbose", "/sample/parcel", "--output", "/out/parcel"))
    same("the export", [answer["error"], answer["data"]["sqlite"]["state"]], [None, "done"])


def is_c_of(text, name):
    """Whether this C defines the function, and does not only call it."""
    return re.search(rf"\b{name}\(", text.partition("{")[0])


def check_export(file, project):
    """The SQLite file of the export against nm and objdump."""
    program = project / "build/parcel"
    names, sites = symbols(program), calls(program)
    ours = sorted({bug[3] for _, bug in CASES.values() if bug} | {"read_sender", "read_receiver", "read_record", "parcel_read", "main"})
    db = sqlite3.connect(f"file:{file}?mode=ro", uri=True)
    try:
        same("the program in export.sqlite", db.execute("SELECT sha256 FROM program").fetchall(),
             [(run("sha256sum", program).split()[0],)])
        rows = dict(db.execute("SELECT f.name, r.address FROM function f JOIN record r ON r.id = f.id WHERE NOT f.external"))
        same("the addresses in export.sqlite", {name: rows.get(name) for name in ours}, {name: f"{BASE + names[name]:08x}" for name in ours})
        found = {}
        for caller, callee, site in db.execute("SELECT caller, callee, site FROM calls WHERE site IS NOT NULL"):
            if caller in ours and callee in ours:
                found.setdefault((caller, callee), []).append(int(site, 16) - BASE)
        same("the calls in export.sqlite", sorted((pair, sorted(where)) for pair, where in found.items()),
             sorted((pair, sorted(where)) for pair, where in sites.items() if pair[0] in ours and pair[1] in ours))
        for name in ours:
            c, = db.execute("SELECT c FROM function WHERE name = ?", (name,)).fetchone()
            require(is_c_of(c, name), f"the C of {name} is another function's: {c}")
            for callee in sorted({pair[1] for pair in sites if pair[0] == name and pair[1] in ours}):
                require(f"{callee}(" in c, f"the C of {name} does not call {callee}: {c}")
        refused = db.execute("SELECT function FROM messages WHERE message = 'parcel label refused\n'").fetchall()
        same("who prints the message in export.sqlite", refused, [("parcel_read",)])
    finally:
        db.close()
    print("PASS export.sqlite: the program, addresses, calls, C and a message are those of nm, objdump and the source")


def right(name, **changed):
    kind, bad, basis, function, text = CASES[name][1]
    return {"kind": kind, "bad": bad, "basis": basis, "function": function, "place": f"src/parcel.c:{line_of(text)}"} | changed


def check_store(store):
    """The bug store against the table of planted bugs. No bug may be there twice, or be missing."""
    rows = store.ask("list")["data"]["findings"]
    same("the bugs in the store", sorted(row["key"] for row in rows), sorted(store.keys.values()))
    for name, key in store.keys.items():
        bug = store.ask("get", key)["data"]
        what, bad = bug["what"], bug["scores"]["bad"]
        same(f"the bug of {name} in the store", {"kind": what["kind"], "bad": bad["score"], "basis": bad["basis"], "function": what["function"],
             "place": f"{what['location']['file']}:{what['location']['line_start']}"}, right(name))
        same(f"the memory that {name} asks for", (what["memory"] or {}).get("requested_bytes"), HUGE if name == "photo-huge" else None)
        # The rule of the guide, as long as nobody checked who can reach the bug.
        same(f"the verdict on {name} in the store", bug["so_what"]["haste"], "soon" if right(name)["bad"] >= 2 else "normal")
        matched = store.ask("match", "--crash-key", f"{CRASH_KEY}:{what['crash_key']['value']}")
        same(f"the bug with the crash key of {name}", matched["data"]["finding"], key)
    print(f"PASS bug store: {len(rows)} bugs, each once, with the right kind, function, line and score")


class Site:
    def __init__(self, args, project, work, home, exports):
        self.args, self.work = args, work
        self.folder = work / "site"
        shutil.copytree(SITE, self.folder)
        for name in ("package.json", "package-lock.json"):
            shutil.copy(ROOT / "requirements/frontend" / name, self.folder)
        for name in ("state", "seen"):
            (work / name).mkdir()
        self.mine = ["-e", "HOME=/tmp", "-v", f"{self.folder}:{self.folder}", "-w", str(self.folder)]
        self.name = f"spt-results-site-{os.getpid()}"
        self.url = f"http://127.0.0.1:{args.site_port}"
        self.project, self.home, self.exports = project, home, exports
        self.client = httpx.Client(base_url=self.url, trust_env=False, timeout=120)

    def build(self):
        run("docker", "run", *LIMITS, *self.mine, self.args.node_image, "sh", "-ec",
            "npm ci --offline --ignore-scripts && npm run typecheck && npm run lint && npx prettier --check --print-width 130 "
            "src server.mjs vite.config.mts index.html browser.cjs && npm run build")

    def start(self):
        """The site gets SPT's files read-only and one folder of its own. It is on the host's network, as the servers listen only there."""
        run("docker", "run", "--detach", *[part for part in LIMITS if part != "--network=none"], "--network=host", "--read-only",
            "--name", self.name, *self.mine[:2], "-v", f"{self.folder}:{self.folder}:ro", "-w", self.folder,
            "-v", f"{self.home}/headers.json:/spt/headers.json:ro", "-v", f"{self.work}/store:/spt/store:ro",
            "-v", f"{self.exports}/parcel:/spt/export:ro", "-v", f"{self.work}/replay:/spt/replay:ro", "-v", f"{self.work}/state:/state",
            "-e", f"PORT={self.args.site_port}", "-e", "SPT_STORE=/spt/store/findings.db", "-e", "SPT_REPOSITORY=parcel",
            "-e", f"SPT_SOURCE_URL=http://127.0.0.1:{self.args.port}", "-e", f"SPT_SEARCH_URL=http://127.0.0.1:{self.args.port + 2}",
            self.args.node_image, "node", "server.mjs")
        end = time.monotonic() + 30
        while True:
            try:
                return self.client.get("/")
            except httpx.TransportError:
                require(time.monotonic() < end, "the site did not start: " + subprocess.run(
                    ["docker", "logs", self.name], capture_output=True, text=True).stderr[-2000:])
                time.sleep(0.2)

    def get(self, path, method="GET"):
        reply = self.client.request(method, path)
        require(reply.status_code == 200, f"{path}: HTTP {reply.status_code} {reply.text[:600]}")
        return reply.json()

    def look(self):
        found = self.get("/api/look", "POST")
        same("looking for new data", found["error"], None)
        return found["data"]

    def see(self, *steps):
        """What a person sees after each step, as {step: {part: [text]}}, and the bugs in the order of the page."""
        folder = self.work / "seen"
        run("docker", "run", *[part for part in LIMITS if part != "--network=none"], "--network=host", "--shm-size=256m", *self.mine,
            "-v", f"{folder}:/seen", self.args.browser_image, "node", "browser.cjs", self.url, "/seen", json.dumps(steps))
        found = json.loads((folder / "seen.json").read_bytes())
        same("errors in the browser", found["errors"], [])
        pages = {}
        for name, rows in found["seen"].items():
            page = pages[name] = {}
            for row in rows:
                page.setdefault(row["show"], []).append(row["text"])
                if row["show"] == "bug":
                    page.setdefault("keys", []).append(row["key"])
                if row["show"] == "gap":
                    page.setdefault("codes", []).append(row["code"])
        return pages


def bug_on_page(page, name, inputs, project, commit_lines, store, **changed):
    """One bug page against the table, the source and nm. The title, the verdict and how easy it is are compared with the store."""
    bug = store.ask("get", store.keys[name])["data"]
    same(f"the verdict on {name}", [page["title"], page["haste"], page["so-what"]],
         [[bug["what"]["title"]], [bug["so_what"]["haste"]], [bug["so_what"]["line"]]])
    wanted = right(name, **changed)
    program = project / "build/parcel"
    function = wanted["function"]
    text = CASES[name][1][4]
    same(f"the place of {name} on the page", [page["function"], page["place"]], [[function], [wanted["place"]]])
    bad, = page["bad"]
    require(bad.startswith(f"How bad{wanted['bad']}/3" + ("guess" if wanted["basis"] == "guess" else " ")), f"how bad {name} is: {bad}")
    easy, = page["easy"]
    known = bug["reachability"]["verdict"] != "unknown"
    require(easy.startswith(f"How easy{bug['scores']['easy']['score']}/3" if known else "How easy not yet known "), f"how easy {name} is: {easy}")
    if name == "photo-huge":
        require(page["memory"][0].startswith(f"Asks for {HUGE >> 20} MiB."), f"the memory on the page: {page['memory']}")
    else:
        require("memory" not in page, f"{name} asks for no memory: {page.get('memory')}")
    marked = [line for line in page["source"][0].splitlines() if line.startswith(">")]
    require(len(marked) == 1 and text in marked[0], f"the marked line of {name}: {marked}")
    same(f"the inputs of {name} on the page", sorted(page["input"]), sorted(inputs))
    for given, ran, report in zip(page["input"], page["command"], page["report"], strict=True):
        same(f"what ran for {given}", ran, f"parcel-asan {given}")
        stack = re.findall(r"^ +#\d+ .* in (\w+) src/parcel\.c", report, re.MULTILINE)
        require(function in stack[:1] and STACKS[given] in stack, f"the report of {given}: {report[:600]}")
    same(f"the address of {function} on the page", page["address"], [f"{BASE + symbols(program)[function]:08x}"])
    same(f"the callers of {function} on the page", page["callers"],
         [", ".join(sorted({caller for caller, callee in calls(program) if callee == function}))])
    require(is_c_of(page["code"][0], function), f"the C of {function} on the page: {page['code']}")
    same(f"the links of {function} on the page", sorted(page["link"]),
         sorted([f"src/parcel.c:{commit_lines[function]}"] + ["parcel-label.md:5"] * (function == "set_zone")))
    require("missing" not in page, f"a part of the page of {name} is missing: {page.get('missing')}")


def definitions():
    """The line where each function of the source begins."""
    lines = (FIXTURE / "src/parcel.c").read_text(encoding="utf-8").splitlines()
    return {found[1]: number for number, line in enumerate(lines, 1)
            if (found := re.match(r"(?:static )?(?:const )?(?:struct )?\w+ \**(\w+)\(.*\{$", line))}


def check_first(site, store, project, commit):
    empty = site.see({"name": "0-before", "go": ""})["0-before"]
    same("a site that has not looked yet", [empty.get("keys"), empty["no-bugs"]],
         [None, ["This site has not looked into SPT's bug store yet."]])
    news = site.look()
    same("the first look", sorted(row["key"] for row in news["changed"]), sorted(store.keys.values()))
    same("looking again", site.look()["changed"], [])

    # The site has no sign-in, so it must answer only on 127.0.0.1. A broken address must not end it.
    for address, wanted in (("127.0.0.1", b"HTTP/1.1 400"), ("127.0.0.2", None)):
        try:
            with socket.create_connection((address, site.args.site_port), timeout=10) as line:
                line.sendall(b"GET // HTTP/1.1\r\nHost: site\r\nConnection: close\r\n\r\n")
                same(f"a broken address at {address}", line.recv(12), wanted)
        except ConnectionRefusedError:
            same(f"a site at {address}", None, wanted)

    first = store.keys["sender-long"]
    steps = [{"name": f"1-{name}", "go": f"#bug/{store.keys[name]}"} for name in CRASHING]
    pages = site.see({"name": "1-start", "go": ""}, *steps, {"name": "1-search", "go": "#search/parcel_read"},
                     {"name": "1-nothing", "go": "#search/nosuchword"})
    start = pages["1-start"]
    same("the program on the page", [start["program"], start["sha256"]], [["parcel"], [run("sha256sum", project / "build/parcel").split()[0]]])
    same("the servers and the index on the page", [start["step-search"], start["step-trace"]], [["ready, 3 collections"], ["ready"]])
    same("the steps on the page", [start["step-source"], start["step-replay"], start["step-store"]],
         [[commit[:12]], [f"{len(CRASHING)} of {len(CASES)} inputs crash"], [f"{len(CRASHING)} bugs, {len(CRASHING)} writes"]])
    # The worst comes first. Bugs that are as bad as each other are sorted by key.
    same("the order of the bugs", start["keys"],
         [store.keys[name] for name in sorted(CRASHING, key=lambda name: (-right(name)["bad"], store.keys[name]))])
    lines = definitions()
    for name in CRASHING:
        bug_on_page(pages[f"1-{name}"], name, [name], project, lines, store)
    require("MEMORY_NOT_MEASURED" in pages["1-photo-huge"]["codes"], f"the gaps: {pages['1-photo-huge']['codes']}")
    require("REACHABILITY_UNKNOWN" in pages["1-sender-long"]["codes"], f"the gaps: {pages['1-sender-long']['codes']}")
    require("parcel_read" in pages["1-search"]["hit"], f"the search on the page: {pages['1-search']}")
    require("no-hits" in pages["1-nothing"] and "hit" not in pages["1-nothing"], f"a search for nothing: {pages['1-nothing']}")
    print("PASS page: the bugs, their order, lines, inputs, C, callers and links are those of the program")
    return first


def check_changes(site, store, findings, results, project, work):
    """A measurement and a merge. The site has to get these and nothing else, and an old address has to go on working."""
    memory = used_memory(project, work)
    require(memory < 64 << 20, f"the program really used {memory} bytes")
    store.put(findings["photo-huge"], results, "measured", "--committed-bytes", str(memory), "--measured-on", "the plain build")
    kept, gone = store.keys["sender-long"], store.keys["receiver-long"]
    store.ask("merge", gone, "--into", kept, "--who", "chain", "--why", "one mistake in copy_name")

    # Nothing in this test says who can reach a bug, so the worst bugs have the highest verdict, and no "how easy" is known.
    # A page that sorted only by "how bad" would pass. So one record gets other answers by hand, and has to come first with them.
    urgent = store.keys["weights-short"]
    changed = store.ask("get", urgent)["data"]
    changed["so_what"].update(haste="emergency", line="Written by hand for this check.")
    changed["reachability"]["verdict"] = "reached"
    changed["scores"]["easy"].update(score=3, why="written by hand", basis="asked")
    (work / "store/urgent.json").write_text(json.dumps(changed), encoding="utf-8")
    store.ask("put", "/store/urgent.json", "--who", "chain", "--why", "another verdict")

    before = site.get("/api/overview")["look"]["cursor"]
    pages = site.see({"name": "2-old", "go": f"#bug/{store.keys['photo-huge']}"}, {"name": "2-photo-huge", "click": "Look for new data"},
                     {"name": "2-start", "go": ""}, {"name": "2-merged", "go": f"#bug/{gone}"},
                     {"name": "2-kept", "go": f"#bug/{kept}", "click": "Look for new data"},
                     {"name": "2-dark", "go": f"#bug/{kept}", "dark": True}, {"name": "2-narrow", "go": f"#bug/{kept}", "width": 390})
    same("the bugs before a person looks", sorted(pages["2-old"]["keys"]), sorted(store.keys.values()))
    require("MEMORY_NOT_MEASURED" in pages["2-old"]["codes"], "the page had the measurement before the site fetched it")
    same("what the page says after a look", pages["2-photo-huge"]["news"], ["4 changed"])

    # The site's own copy against the store: the bugs that changed, where they went, and their whole records.
    listed = store.ask("list", "--since", str(before))["data"]
    same("what finding_store.py says changed", sorted((row["key"], row["merged_into"]) for row in listed["findings"]),
         sorted([(kept, None), (gone, kept), (store.keys["photo-huge"], None), (urgent, None)], key=lambda row: row[0]))
    db = sqlite3.connect(f"file:{work}/state/site.sqlite?mode=ro", uri=True)
    try:
        same("the cursors of the site", [row for row, in db.execute("SELECT cursor FROM look ORDER BY rowid")],
             [before, before, listed["cursor"], listed["cursor"]])
        copy = {key: (merged, json.loads(record)) for key, merged, record in db.execute("SELECT key, merged_into, record FROM bug")}
    finally:
        db.close()
    same("the merges in the site's copy", {key: merged for key, (merged, _) in copy.items() if merged}, {gone: kept})
    for key in set(store.keys.values()) - {gone}:
        same(f"the site's copy of {key}", copy[key][1], store.ask("get", key)["data"])
    same("the bugs after the merge", sorted(pages["2-photo-huge"]["keys"]), sorted(set(store.keys.values()) - {gone}))
    same("the first bug, which is now urgent", pages["2-start"]["keys"][0], urgent)
    bug_on_page(pages["2-start"], "weights-short", ["weights-short"], project, definitions(), store)
    same("its verdict", [pages["2-start"]["haste"], pages["2-start"]["easy"]], [["emergency"], ["How easy3/3 written by hand"]])
    same("the bugs on a new page", sorted(pages["2-start"]["keys"]), sorted(set(store.keys.values()) - {gone}))
    lines = definitions()
    bug_on_page(pages["2-photo-huge"], "photo-huge", ["photo-huge"], project, lines, store, basis="computed")
    require("MEMORY_NOT_MEASURED" not in pages["2-photo-huge"]["codes"], "the memory was measured, and the page says it was not")
    same("the history of the measured bug", [text.split(" by ")[0] for text in pages["2-photo-huge"]["change"]], ["added", "changed"])
    for name in ("2-merged", "2-kept"):
        bug_on_page(pages[name], "sender-long", ["sender-long", "receiver-long"], project, lines, store)
        same(f"the note on the merge in {name}", "merged" in pages[name], name == "2-merged")
    same("a second look by hand", pages["2-kept"]["news"], ["Nothing new"])
    print("PASS changes: the site got a measurement, a merge and a new verdict, and nothing else, and the old address leads to the kept bug")


def check_broken(site, compose, first):
    """Without the search server the page has to say that it is missing, and still show the rest."""
    run(*compose, "stop", "search")
    page = site.see({"name": "3-no-search", "go": f"#bug/{first}"})["3-no-search"]
    same("the step of a server that is down", page["step-search"], ["no answer"])
    require(len(page["missing"]) == 1 and "NO_ANSWER" in page["missing"][0], f"what the page says without a search: {page['missing']}")
    require("link" not in page and "code" in page and "input" in page, "the page lost more than the search")
    run(*compose, "start", "search")
    print("PASS broken: the page says that the search does not answer, and shows the rest")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("native", "qa", "reader", "search", "node", "browser"):
        parser.add_argument(f"--{name}-image", required=True)
    parser.add_argument("--port", type=int, default=18821, help="of the source server; the search server gets this plus 2")
    parser.add_argument("--site-port", type=int, default=18831)
    parser.add_argument("--pictures", type=Path, help="copy the pictures of the page into this folder")
    parser.add_argument("--keep", action="store_true", help="leave the site running and say how to stop it")
    args = parser.parse_args()
    for name in [name for name in os.environ if name.startswith(("COMPOSE_", "SPT_"))]:
        del os.environ[name]
    require(os.getuid() != 0, "run as a normal user")
    work = Path(tempfile.mkdtemp(prefix="spt-site-", dir=Path.home()))
    home, projects, exports, documents = (work / name for name in ("settings", "projects", "exports", "documents"))
    compose = ["docker", "compose", "--project-directory", str(home)]
    site, passed = None, False
    try:
        for folder in (projects, exports, documents):
            folder.mkdir()
        (documents / "parcel-label.md").write_text(
            "# Parcel labels\n\nThe function parcel_read refuses a label without the magic number.\n\nThe function set_zone looks up the route.\n", encoding="utf-8")
        project = projects / "parcel"
        commit = build(args.native_image, project)
        site = Site(args, project, work, home, exports)
        with ThreadPoolExecutor() as pool:
            jobs = [pool.submit(site.build), pool.submit(export, args.reader_image, project, exports)]
            found, results = replay(args.qa_image, project, work)
            store = Store(args.qa_image, project, work)
            findings = {finding["raw_source"]: finding for finding in found}
            same("the findings of the replay", sorted(findings), sorted(CRASHING))
            for name in CRASHING:
                store.put(findings[name], results, "replayed")
            for job in jobs:
                job.result()
        check_store(store)
        check_export(exports / "parcel/export.sqlite", project)
        run(sys.executable, ROOT / "mcp-servers/setup.py", "--projects", projects, "--image", args.search_image, "--home", home,
            "--source-port", args.port, "--search-port", args.port + 2, "--exports", exports, "--documents", documents, "--no-clients")
        dashboard = Dashboard(f"http://127.0.0.1:{args.port + 2}", (home / "token").read_text().strip())
        dashboard.load("parcel")
        end = time.monotonic() + 120
        while not ({"parcel", "documents/"} <= {row["collection"] for row in dashboard("status")["collections"]}
                   and dashboard("search", query="parcel") and not dashboard.gaps & {"NOT_INDEXED_YET", "FIRST_LOOK_RUNNING"}):
            require(time.monotonic() < end, "the source and the document are not indexed")
            time.sleep(0.5)
        site.start()
        first = check_first(site, store, project, commit)
        check_changes(site, store, findings, results, project, work)
        check_broken(site, compose, first)
        passed = True
    finally:
        if args.pictures and (work / "seen").is_dir():
            args.pictures.mkdir(parents=True, exist_ok=True)
            for picture in (work / "seen").glob("*.png"):
                shutil.copy(picture, args.pictures)
        if passed and args.keep:
            print(f"The site is at {site.url}. To end it:\n  docker rm --force {site.name}\n"
                  f"  docker compose --project-directory {home} down --volumes\n  rm -r {work}")
        else:
            if site:
                if not passed:
                    subprocess.run(["docker", "logs", "--tail", "40", site.name], check=False)
                subprocess.run(["docker", "rm", "--force", site.name], check=False, capture_output=True)
            if home.exists():
                subprocess.run([*compose, "down", "--volumes"], check=False, capture_output=True)
            shutil.rmtree(work, ignore_errors=True)
    print("ALL SITE CHECKS PASSED")


if __name__ == "__main__":
    main()
