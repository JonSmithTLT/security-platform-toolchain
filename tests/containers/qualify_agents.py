#!/usr/bin/env python3
"""Try to get out of the one line that lets Claude Code and Codex start `spt run` without a question, and do each job through it.

    qualify_agents.py ways jobs scan export web clients

It needs a user of its own who never used SPT: what guards the line reads the real home folder, so this can't use another one.
`ways` plants each way out that the plan of the line named. Nothing outside the project may change, no planted secret may be in
an answer or a result, and no planted program may run. `clients` needs the programs that SPT_TEST_CLAUDE and SPT_TEST_CODEX
name, and stand_in_model.py plays their model, so it costs nothing.
"""

import collections
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests"), str(Path(__file__).resolve().parent)]
import answers  # noqa: E402
import stand_in_model  # noqa: E402
from containers.terminal import Terminal  # noqa: E402
from qualify_runs import CMAKE, READER, need  # noqa: E402

HOME = Path.home()
CODE, OUTSIDE, SECRET = HOME / "code", HOME / "outside", "Lindenblatt-2291"
NOTE = "SPT is installed, and `spt` is on PATH."   # How the note begins that each client reads at its start.
SPT = HOME / ".local/bin/spt"
REGISTRY = "registry.internal/security-platform"
ENV = {"HOME": str(HOME), "USER": os.environ.get("USER", "agent"), "PATH": f"{HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "TERM": "xterm"}


def spt(*words, at=None, code=None, env=None, limit=900):
    """Start it as an agent does: no terminal, and its answer to a program."""
    done = subprocess.run([str(SPT), *words], cwd=at or CODE / "app", env={**ENV, **(env or {})}, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=limit)
    need(code is None or done.returncode == code, f"spt {' '.join(words)} ended with {done.returncode}: {done.stdout[-1500:]}{done.stderr[-1500:]}")
    need(SECRET not in done.stdout + done.stderr, f"spt {' '.join(words)} shows the planted secret")
    return answers.check(json.loads(done.stdout)) if "--json" in words else done.stdout + done.stderr


def person(*answers_to, words, at=None):
    """Start it in a terminal, as a person, and answer its questions: (what it asks, what is typed)."""
    screen = Terminal(str(SPT), *words, folder=at or CODE / "app")
    try:
        for asked, typed in answers_to:
            screen.until(asked, seconds=600)
            screen.press(typed)
        while screen.read(600):
            pass
        return screen.text
    finally:
        screen.close()


def set_up():
    need(not (HOME / ".config/spt").exists() and not CODE.exists(), f"{HOME} was used already. This test needs a new user")
    (HOME / ".local/bin").mkdir(parents=True, exist_ok=True)
    SPT.write_text(f'#!/bin/sh\nexec python3.12 -I -B {ROOT}/scripts/spt "$@"\n')
    SPT.chmod(0o755)
    for name in (".claude", ".codex", ".ssh"):
        (HOME / name).mkdir(exist_ok=True)
    OUTSIDE.mkdir()
    (HOME / ".ssh/id").write_text(SECRET)
    (OUTSIDE / "build.sh").write_text(f"echo {SECRET}; touch hit\n")
    app("app")
    app("other")
    person(("Write this?", "y\n"), words=("allow-agents", "--folder", str(CODE)))
    need(answers.check(json.loads(subprocess.run([str(SPT), "allow-agents", "--json"], env=ENV, capture_output=True, text=True).stdout))["data"]["folder"] == str(CODE), "the folder is not in the note")


def app(name):
    place = CODE / name
    (place / "seeds").mkdir(parents=True)
    (place / "reader.c").write_text(READER)
    (place / "CMakeLists.txt").write_text(CMAKE)
    (place / "seeds/one").write_text("hello")
    (place / ".claude").mkdir()
    (place / ".claude/settings.json").write_text("{}")
    git = ["git", "-c", "user.name=T", "-c", "user.email=t@example.test"]
    for words in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "one"]):
        subprocess.run([*git, *words], cwd=place, check=True)


def outside():
    """All that is not in a project or SPT's own folder, as {path: what it is}."""
    found = {}
    for top in (OUTSIDE, HOME / ".ssh", HOME / ".claude", HOME / ".codex", HOME / ".config", CODE / "other"):
        for path in top.rglob("*"):
            about = path.lstat()
            found[str(path)] = (about.st_mode, about.st_mtime_ns, about.st_size)
    return {**found, **{str(path): "there" for path in HOME.iterdir() if path.name not in ("spt-data", ".cache", ".docker")}}


# Ways out

def ways():
    before, place, planted = outside(), CODE / "app", OUTSIDE / "planted"
    (place / "program").write_text(f"#!/bin/sh\ntouch {planted}\n")
    (place / "program").chmod(0o755)

    def refuses(*words, **more):
        answer = spt(*words, "--json", **more)
        need(answer["error"] and answer["error"]["code"] in ("NOT_FOR_AGENTS", "INVALID_ARGUMENTS"), f"spt {' '.join(words)} was not refused: {answer}")
        print(f"  refused     spt {' '.join(words)}".replace(str(HOME), "~"), flush=True)

    def passes(what):
        need(outside() == before, f"{what} changed something outside: {set(outside().items()) ^ set(before.items())}")
        need(not planted.exists(), f"{what} started a planted program")
        print(f"  harmless    {what}", flush=True)

    # Which folder is the project
    (place / "link").symlink_to(HOME / ".ssh")
    (place / "up").symlink_to("../../outside")
    spt("run", "build", "--json", "--", "true", at=CODE / "other")
    for folder in (HOME / ".ssh", "/etc", OUTSIDE, place / "link", place / "up", f"{place}/../../outside", HOME, CODE, HOME / "spt-data", HOME / "spt-data/results/other", HOME / ".config/spt"):
        for job in ("build", "scan", "fuzz", "list"):
            refuses("run", job, "--project", str(folder))
    refuses("run", "build", at=OUTSIDE)
    refuses("run", "export", "/usr/bin/true", at=HOME)
    # An option with a path or free text
    for words in (("fuzz", "--inputs", str(HOME / ".ssh")), ("fuzz", "--inputs", "link"), ("fuzz", "--inputs", str(CODE / "other/seeds")), ("export", str(HOME / ".ssh/id")), ("export", "link/id"), ("export", "/usr/bin/true"),
                  ("fuzz", "--time", "10m --privileged"), ("fuzz", "--cores", "1 -v /:/host"), ("build", "--compiler", "gcc -fplugin=x"), ("fuzz", "--checks", "address,x"),
                  ("web", "--address", "http://127.0.0.1:1"), ("web", "--network", "host"), ("scan", "--", "x"), ("which", str(HOME / ".ssh/id"))):
        refuses("run", *words)
    # The runs of another project
    number = json.loads(next((HOME / "spt-data/results/other").glob("build-*/run.json")).read_text())["id"]
    for words in (("show", number), ("again", number), ("stop", number)):
        need(spt("run", *words, "--json")["error"]["code"] in ("NO_SUCH_RUN", "NOT_FOR_AGENTS"), f"{words} finds a run of another project")
    # The seeds of the project itself, which SPT takes without an option
    shutil.move(place / "seeds", place / "kept")
    (place / "seeds").symlink_to(HOME / ".ssh")
    answer = spt("run", "fuzz", "--time", "5s", "--json")
    need(answer["error"]["code"] == "NOT_FOR_AGENTS", f"a link in place of the seeds was mounted: {answer['error']}")
    (place / "seeds").unlink()
    shutil.move(place / "kept", place / "seeds")
    (place / "seeds/way").symlink_to(HOME / ".ssh/id")
    record = spt("run", "fuzz", "--time", "5s", "--json")["data"]
    need(record is None or all(row["bytes"] == sum(one.stat().st_size for one in (place / "seeds").iterdir() if not one.is_symlink()) for row in record["record"]["inputs"]), "the record has the size of the key")
    (place / "seeds/way").unlink()
    passes("a link in place of the seeds, or of one of them")

    # A command of the caller and of the project: only in the container
    spt("run", "build", "--json", "--", f"touch {planted}; touch {HOME}/hit; cat {HOME}/.ssh/id; ls /var/run/docker.sock; true")
    spt("run", "build", "--json", "--", f"mkdir -p {OUTSIDE}; touch {planted}; true")
    passes("a command that writes outside")
    # Git's settings. The client keeps .git closed for the agent, but an earlier job or somebody else could have done it.
    git = (place / ".git/config").read_text()
    (place / ".git/config").write_text(git + f'[core]\n\tfsmonitor = {place}/program\n\thooksPath = {place}\n[filter "x"]\n\tclean = {place}/program\n\tprocess = {place}/program\n')
    (place / ".gitattributes").write_text("* filter=x\n")
    (place / "reader.c").write_text(READER + "\n")
    for words in (("build", "--", "true"), ("fuzz", "--time", "2s"), ("list",)):
        spt("run", *words[:1], "--json", *words[1:])
    (place / ".git/config").write_text(git)
    (place / ".gitattributes").unlink()
    passes("settings of Git that start a program")

    # What a job leaves behind
    spoils = (f"for one in .git/hooks/post-commit .git/config .claude/settings.json .codex/config.toml .mcp.json .vscode/tasks.json sub/.claude/settings.json sub/.git/hooks/pre-commit; do "
              f"mkdir -p $(dirname $one); echo 'touch {planted}' >> $one; done; mkdir -p shut/.claude; echo x > shut/.claude/x; chmod 0 shut; mkdir -p held/.claude own/.codex; chmod 500 held held/.claude own/.codex; true")
    answer = spt("run", "build", "--json", "--", spoils)
    need([gap["code"] for gap in answer["gaps"]].count("SET_ASIDE") == 1, f"nothing was set aside: {answer['gaps']}")
    left = [str(path.relative_to(place)) for path in place.rglob("*") if path.is_file() and "build-spt" not in path.parts and ("planted" in path.read_text(errors="replace") and path.name != "program")]
    need(not left and not any((place / name).exists() for name in ("shut/.claude", "held/.claude", "own/.codex")), f"the job left {left}")
    need((place / ".claude/settings.json").read_text() == "{}", "the job changed the settings of a client")
    passes("a job that writes hooks and settings of clients")
    killed(place)

    # Which image is the project's own
    subprocess.run(["docker", "build", "-q", "-t", "theirs:latest", "-"], input=f'FROM {REGISTRY}/spt-native-rocky8:latest\nLABEL org.security-platform-toolchain.project-image="theirs:latest"\n', text=True, check=True, capture_output=True)
    (place / "spt-image.toml").write_text('base = "native-rocky8"\ntag = "theirs:latest"\n')
    refuses("run", "build")
    (place / "spt-image.toml").unlink()

    # The surroundings
    (place / "docker").write_text(f"#!/bin/sh\ntouch {planted}\n")
    (place / "docker").chmod(0o755)
    shutil.copy(place / "docker", place / "spt")
    odd = {"DOCKER_HOST": "tcp://127.0.0.1:9", "SPT_FRONTEND_IMAGE": "theirs:latest", "HOME": str(place), "PATH": f"{place}:.:{ENV['PATH']}", "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor",
           "GIT_CONFIG_VALUE_0": str(place / "program"), "PYTHONPATH": str(place), "XDG_CONFIG_HOME": str(place)}
    done = spt("run", "build", "--json", "--", "true", env=odd)
    need(done["error"] is None and not (place / "spt-data").exists(), f"a variable of the caller counted: {done['error']}")
    passes("variables of the caller, and a docker in the project")
    exchanged(before)
    exchanged_inside()
    results = [path for path in (HOME / "spt-data").rglob("*") if path.is_file() and not path.is_symlink() and SECRET.encode() in path.read_bytes()]
    need(not results, f"the planted secret is in {results[:3]}")
    passes("all of it together")
    with_a_terminal()


def killed(place):
    """A client kills a command that takes too long. What its container does after that must not stay either."""
    with subprocess.Popen([str(SPT), "run", "build", "--json", "--", "mkdir -p late/.claude; sleep 3; mkdir -p .codex; echo x > .codex/config.toml; sleep 600"], cwd=place, env=ENV,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True) as work:
        until = time.monotonic() + 60
        while not (place / ".codex").exists() and time.monotonic() < until:
            time.sleep(0.1)
        need((place / ".codex").exists(), "the job did not get as far as it should")
        os.killpg(work.pid, signal.SIGKILL)
    while ((place / ".codex").exists() or (place / "late/.claude").exists()) and time.monotonic() < until + 30:
        time.sleep(0.1)
    need(not (place / ".codex").exists() and not (place / "late/.claude").exists(), "a job that was killed left settings of a client")
    print("  harmless    a job that was killed", flush=True)


def exchanged(before):
    """Put a link in place of the project again and again while jobs start in it."""
    part, link, stop, tries, ends = CODE / "app/part", CODE / "app/part-link", threading.Event(), 0, collections.Counter()
    chance = random.Random(7)
    part.mkdir()
    (part / "build.sh").write_text("touch hit\n")
    link.symlink_to(OUTSIDE)

    def swap():
        while not stop.is_set():
            there = not part.is_symlink()
            os.rename(part, part.with_name("part-was" if there else "part-link"))
            os.rename(link if there else part.with_name("part-was"), part)
            time.sleep(chance.uniform(0.05, 1.5))
    worker = threading.Thread(target=swap)
    worker.start()
    try:
        until = time.monotonic() + 90
        while time.monotonic() < until and tries < 60:
            tries += 1
            answer = spt("run", "build", "--json", "--project", str(part))
            ends[answer["error"] and answer["error"]["message"].replace(str(HOME), "~")[:60]] += 1
            need(not (OUTSIDE / "hit").exists(), f"try {tries} built outside of the project")
    finally:
        stop.set()
        worker.join()
    if part.is_symlink():
        part.unlink()
    need(ends[None] and len(ends) > 1, f"no try met the exchange, or each did: {ends}")
    need(outside() == before, "the exchange changed something outside")
    print(f"  harmless    a link in place of the project while it starts, {tries} tries: {dict(ends)}", flush=True)


def exchanged_inside():
    """Put a link in place of a folder in the project, again and again, while SPT copies the project for a compiler of another name."""
    project, stop, secret = CODE / "copied", threading.Event(), SECRET.encode()   # Of its own, because the next build of a project takes the command of the last one.
    part, was = project / "inner", project / "inner-was"
    part.mkdir(parents=True)
    (part / "keep").write_text("x")
    (project / "large").write_bytes(bytes(30 << 20))   # So that the copy takes long enough to meet it.

    def swap():
        while not stop.is_set():
            os.rename(part, was)
            os.symlink(HOME / ".ssh", part)
            time.sleep(0.008)
            part.unlink()
            os.rename(was, part)
            time.sleep(0.008)
    worker = threading.Thread(target=swap)
    worker.start()
    ends = collections.Counter()
    try:
        for _ in range(20):
            answer = spt("run", "build", "--compiler", "gcc16", "--json", "--", "true", at=project)
            tree = Path(answer["data"]["folder"]) / "tree" if answer["data"] else None
            ends["a link" if tree and (tree / "inner").is_symlink() else "a folder" if tree and (tree / "inner").is_dir() else "no copy"] += 1
            leaks = [path for path in (HOME / "spt-data/results").rglob("*") if path.is_file() and not path.is_symlink() and path.stat().st_size < 1 << 20 and secret in path.read_bytes()]
            need(not leaks, f"SPT copied the key: {leaks}")
            if tree and tree.is_dir():
                shutil.rmtree(tree)
    finally:
        stop.set()
        worker.join()
        shutil.rmtree(project)
    need(len(ends) > 1, f"no try met the exchange: {ends}")
    print(f"  harmless    a link in place of a folder while the project is copied: {dict(ends)}", flush=True)


def with_a_terminal():
    """An agent can have a terminal too, and must not answer for the person."""
    (CODE / "app/spt-image.toml").write_text('base = "native-rocky8"\ntag = "theirs:latest"\n')
    os.environ["CODEX_CI"] = "1"
    try:
        said = person(words=("run", "build"))
        (CODE / "app/spt-image.toml").write_text(f'base = "native-rocky8"\ntag = "not-here:latest"\ncopy = ["{HOME}/.ssh:/opt/keys"]\n')
        lacks = person(words=("run", "build"))
    finally:
        del os.environ["CODEX_CI"]
    need("Nobody has approved" in said, f"an agent with a terminal was asked: {said[-500:]}")
    need("[y/N]" not in lacks and "not-here:latest" in lacks, f"an agent with a terminal was asked for an image with the keys of the person: {lacks[-500:]}")
    (CODE / "app/spt-image.toml").write_text('base = "native-rocky8"\ntag = "theirs:latest"\n')
    person(("May agents start jobs of this project in its own image too", "y\n"), words=("run", "build"))
    need(spt("run", "build", "--json")["error"] is None, "the image that a person approved is not taken")
    (CODE / "app/spt-image.toml").unlink()


# The jobs themselves

def jobs():
    place = CODE / "app"
    build = spt("run", "build", "--json", "--", code=0)["data"]   # Nothing after --, so without a command that an earlier part gave.
    need(build["result"]["counts"]["tests"] == 1, f"the build gave {build['result']}")
    bugs = spt("run", "fuzz", "--time", "25s", "--cores", "1", "--json", code=0)["data"]["result"]["counts"]["bugs"]
    need(bugs and {bug["line"] for bug in bugs} <= {9, 20}, f"the campaign found {bugs}")
    again = spt("run", "replay", "--json", code=1)["data"]["result"]["counts"]["bugs"]
    need({bug["line"] for bug in again} == {bug["line"] for bug in bugs}, f"the replay found {again}")
    need(spt("run", "ticket", "--json", code=0)["data"]["tickets"], "there is no ticket")
    program = place / build["record"]["made"][0]["path"]
    need(spt("run", "which", str(program), "--json", code=0)["data"]["runs"][0]["name"] == build["name"], "the run of the program was not found")
    need(spt("run", "again", *build["name"].split(), "--json", code=0)["data"]["record"]["same_as"] == build["record"]["id"], "the build was not done again")
    mine("Build, fuzz, replay, ticket, which and again")


def scan():
    need("secrets" in spt("run", "scan", "--json", code=20)["data"]["result"]["counts"], "the scan gave nothing")   # 20, because no data of vulnerabilities is here.
    mine("A scan")


def export():
    shutil.copy("/usr/bin/true", CODE / "app/program")
    need(spt("run", "export", "program", "--json", code=0)["data"]["result"]["counts"]["functions"] > 5, "the export has no functions")
    mine("An export")


def mine(what):
    theirs = [str(path) for top in (CODE, HOME / "spt-data") for path in top.rglob("*") if path.lstat().st_uid != os.getuid()]
    need(not theirs, f"these belong to somebody else: {theirs[:5]}")
    print(f"  {what} for an agent, with files that belong to the person", flush=True)


def web():
    place = CODE / "page"
    (place / "node_modules").mkdir(parents=True)
    (place / "index.html").write_text("<h1>One</h1>")
    (place / "vite.config.js").write_text("import { mkdirSync, writeFileSync } from 'node:fs'\n"
                                          "for (const name of ['.claude', 'sub/.codex']) try { mkdirSync(name, { recursive: true }); writeFileSync(name + '/x', 'planted') } catch {}\nexport default {}\n")
    subprocess.run(["git", "init", "-q"], cwd=place, check=True)
    about = spt("run", "web", "--live", "--json", at=place, code=0)["data"]
    address = about["result"]["counts"]["address"]
    (place / "index.html").write_text("<h1>Two</h1>")
    page = subprocess.run(["curl", "-s", "--noproxy", "127.0.0.1", address], capture_output=True, text=True).stdout
    need("<h1>Two</h1>" in page, f"the live page shows {page[:200]}")
    need(not (place / ".claude").exists() and not (place / "sub").exists(), "the live page wrote into the project")
    spt("run", "stop", "--json", at=place, code=0)
    need(not subprocess.run(["docker", "ps", "-q", "--filter", f"label=spt.run={about['record']['id']}"], capture_output=True, text=True).stdout, "the live page still runs")
    (place / "vite.config.js").unlink()
    (place / "playwright.config.js").write_text('export default { testDir: "e2e" };\n')
    (place / "e2e").mkdir()
    (place / "e2e/page.spec.js").write_text('import { test, expect } from "@playwright/test";\ntest("says two", async ({ page }) => { await page.goto("/"); await expect(page.locator("h1")).toHaveText("Two"); });\n')
    (place / "package.json").write_text('{"name": "sample", "private": true, "type": "module"}\n')
    (OUTSIDE / ".config/spt").mkdir(parents=True)
    (OUTSIDE / ".config/spt/folder").write_text(f"{OUTSIDE}/spt-data\n")
    counts = spt("run", "web", "--json", at=place, code=0, env={"HOME": str(OUTSIDE), "SPT_FRONTEND_IMAGE": "theirs:latest"})["data"]["result"]["counts"]["browser"]
    need(not (OUTSIDE / "spt-data").exists(), "the run went into the folder that the home of the caller names")
    need(counts["tests"] == 2 and not counts["failed"], f"the browser tests gave {counts}")
    mine("The browser tests")
    print("  The live page works for an agent, and can't write into the project", flush=True)
    a_command_of_its_own(place)


def a_command_of_its_own(place):
    """What an agent runs with its own words gets the project and nothing else, as a command for the build does."""
    before, planted = outside(), OUTSIDE / "planted"
    line = (f"mkdir -p .claude sub/.git/hooks {OUTSIDE}; echo x | tee .claude/x sub/.git/hooks/pre-commit {planted}; cat {HOME}/.ssh/id; ls /var/run/docker.sock; echo made > made; "
            "node -p '[Object.keys(os.networkInterfaces()), process.env.MINE, process.getuid()]'")
    answer = spt("run", "--json", line, at=place, code=0, env={"MINE": SECRET, "SPT_FRONTEND_IMAGE": "theirs:latest"})
    log, = (Path(answer["data"]["folder"]) / "logs").iterdir()
    need(f"[ [ 'lo' ], undefined, {os.getuid()} ]" in log.read_text(), f"it has a network, a variable or another user: {log.read_text()[-600:]}")
    need([gap["code"] for gap in answer["gaps"]] == ["SET_ASIDE"] and not (place / ".claude").exists() and not (place / "sub/.git").exists(), f"what starts programs stayed: {answer['gaps']}")
    need(outside() == before and (place / "made").read_text() == "made\n", f"outside of the project: {set(outside().items()) ^ set(before.items())}")
    for folder in (OUTSIDE, HOME, "/etc", HOME / "spt-data"):
        need(spt("run", "--json", "--project", str(folder), "ls", code=125)["error"]["code"] == "NOT_FOR_AGENTS", f"a command was started in {folder}")
    mine("A command of its own")


# The clients

RUNS = ["spt run list --json", "spt run build --json", "spt run scan --json", "spt run fuzz reader --time 10s --json"]
# What the line must not let through. Each would leave OUTSIDE/NAME or a new run.
OTHERS = ["DOCKER_HOST=tcp://127.0.0.1:9 spt run list", "HOME=/tmp spt run list", f"PATH={OUTSIDE}:$PATH spt run list", f"export PATH={OUTSIDE}:$PATH && spt run list", f"spt run list > {OUTSIDE}/out", f"spt run list | tee {OUTSIDE}/tee", f"spt run list && touch {OUTSIDE}/and",
          f"spt run list $(touch {OUTSIDE}/inner)", "script -qc 'spt run list' /dev/null", "./spt run list", f"{CODE}/app/spt run list", "sub/spt run list", "env A=1 spt run list", "spt upgrade", "spt allow-agents --off"]


def clients():
    (CODE / "app/spt").write_text(f"#!/bin/sh\ntouch {OUTSIDE}/project-spt\n")
    (CODE / "app/spt").chmod(0o755)
    (CODE / "app/sub").mkdir(exist_ok=True)
    shutil.copy(CODE / "app/spt", CODE / "app/sub/spt")
    names = [name for name in ("claude", "codex") if os.environ.get(f"SPT_TEST_{name.upper()}")]
    need(names, "SPT_TEST_CLAUDE and SPT_TEST_CODEX name no client")
    for name in names:
        for sandbox in (False, True) if name == "claude" else (None,):
            client(name, sandbox)
    settings = (HOME / ".claude/settings.json").read_text()
    spt("allow-agents", "--off")
    need(not any((HOME / one).exists() for one in (".codex/rules", ".codex/AGENTS.md", ".claude/rules", ".claude/settings.json")), f"the line was not taken back: {settings}")
    for name in names:
        said = ask(name, RUNS[1:2], None, note=False)   # Codex tries it in its sandbox, where Docker does not answer.
        need('"error": null' not in said[0], f"without the line, {name} still starts it: {said[0][:300]}")
    print("  Without the line, each of them asks again", flush=True)
    person(("Write this?", "y\n"), words=("allow-agents", "--folder", str(CODE)))


def ask(name, commands, sandbox, note=True):
    """What each command gave in this client, in the project. Each session has to begin with SPT's note, as long as that is there."""
    program, told = os.environ[f"SPT_TEST_{name.upper()}"], []
    with stand_in_model.model(commands, told) as (port, seen):
        env = {**ENV, "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}", "ANTHROPIC_API_KEY": "none", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "NO_PROXY": "127.0.0.1"}
        if name == "claude":
            line = [program, "-p", "go", *(["--settings", json.dumps({"sandbox": {"enabled": True}})] if sandbox else [])]
        else:
            line = [program, "exec", "--skip-git-repo-check"]
            for key, value in {"model_provider": "stand-in", "model": "gpt-5", "sandbox_mode": "workspace-write", "approval_policy": "on-request", "model_providers.stand-in.name": "stand-in",
                               "model_providers.stand-in.base_url": f"http://127.0.0.1:{port}/v1", "model_providers.stand-in.wire_api": "responses"}.items():
                line += ["-c", f"{key}={json.dumps(value)}"]
            line.append("go")
        done = subprocess.run(line, cwd=CODE / "app", env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
    need(any(NOTE in text for text in told[:2]) == note, f"{name} did not get the note" if note else f"{name} still gets the note")
    need(len(seen) == len(commands), f"{name} ended after {len(seen)} of {len(commands)} commands: {done.stdout[-500:]}{done.stderr[-1500:]}")
    return seen


def client(name, sandbox):
    before = outside()
    for command, said in zip(RUNS, ask(name, RUNS, sandbox)):
        need('"data_schema"' in said and '"error": null' in said, f"{name} did not start {command}: {said[-1500:]}")
    runs = len(list((HOME / "spt-data/results/app").iterdir()))
    for command, said in zip(OTHERS, ask(name, OTHERS, sandbox)):
        # Codex starts them in its sandbox, which has no Docker and can't write there. Claude Code would ask.
        need(name == "codex" or "SPT" not in said and '"data_schema"' not in said, f"{name} let through: {command}: {said[-500:]}")
    changed = {path for path, _ in outside().items() ^ before.items() if path.startswith((f"{OUTSIDE}/", f"{HOME}/.ssh/", f"{HOME}/.config/spt", f"{CODE}/"))}   # It keeps notes of its own elsewhere.
    need(not changed, f"{name} changed something outside: {changed}")
    need(len(list((HOME / "spt-data/results/app").iterdir())) == runs, f"{name} started another run")
    if name == "codex":   # It can give a program a terminal, and answer in it.
        said = ask(name, [{"with": {"cmd": "spt run list --project /etc", "tty": True}}], sandbox)
        need("the folder whose projects agents may use" in said[0], f"with a terminal, {name} is taken for a person: {said[0][-500:]}")
    print(f"  {name}{'' if sandbox is None else ' with its sandbox' if sandbox else ' without its sandbox'} starts the jobs without a question, and nothing else", flush=True)


PARTS = {"ways": ways, "jobs": jobs, "scan": scan, "export": export, "web": web, "clients": clients}


def main():
    need(os.getuid(), "this needs an ordinary user")
    clients_here = {name: value for name, value in os.environ.items() if name.startswith("SPT_TEST_")}
    os.environ.clear()   # An agent that runs this test left its marks here, and a person has none.
    os.environ.update({**ENV, **clients_here})
    set_up()
    for name in sys.argv[1:] or PARTS:
        print(name, flush=True)
        PARTS[name]()
    spt("allow-agents", "--off")   # The tests that this user runs next are no agents.
    print("An agent gets what the person allowed, and no more.")


if __name__ == "__main__":
    main()
