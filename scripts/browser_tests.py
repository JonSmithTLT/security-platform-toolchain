#!/usr/bin/env -S python3.12 -I -B
"""Run the browser tests of a web project in Chromium and Firefox, without internet: `spt browser-tests [FOLDER]`.

It installs with the one frontend image if that is needed, builds, and tests with the other. The page is started by the
tests themselves, or is one that runs already: --address with what you type in your own browser.
docs/tasks/frontend-images.md says what the images promise, and has the plain docker command.
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "commands")]
import answer  # noqa: E402
import terminal_ui as ui  # noqa: E402

SCHEMA = "spt.browser-tests/1"
REGISTRY = "registry.internal/security-platform"
NODE, BROWSER = (os.environ.get(f"SPT_FRONTEND_{kind}_IMAGE") or f"{REGISTRY}/spt-frontend-{name}:latest" for kind, name in (("NODE", "node-toolchain"), ("BROWSER", "browser")))
# Docker gives a container 64 MB, and a browser keeps large pictures there.
MEMORY = "1g"
CONFIGS = [f"playwright.config.{end}" for end in ("ts", "mts", "cts", "js", "mjs", "cjs")]


class Problem(Exception):
    """A message for the person, with a code for a program."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def packages(package):
    """The names that package.json asks for. A person may have written anything there."""
    return {name for kind in ("dependencies", "devDependencies") if isinstance(package.get(kind), dict) for name in package[kind]}


def is_project(folder):
    """Is this a web project, and not only some folder with a package.json?"""
    try:
        package = read(folder / "package.json")
    except Problem:
        return False
    named = packages(package)
    return any((folder / name).is_file() for name in ("index.html", *CONFIGS)) or not named.isdisjoint(("@playwright/test", "playwright", "vite"))


def read(path):
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise Problem("UNREADABLE", f"{path} can't be read: {error}") from None
    return found if isinstance(found, dict) else {}


def install(folder, package):
    """What brings the packages of the project into node_modules, as (command, whether something is replaced), or None."""
    if not packages(package) and not package.get("workspaces"):
        return None
    lock, installed = read(folder / "package-lock.json"), folder / "node_modules"
    command = ["npm", "ci" if lock else "install", "--ignore-scripts"]
    # Vite and Vitest leave a folder with a dot there, also without an install.
    if not installed.is_dir() or not any(not one.name.startswith(".") for one in installed.iterdir()):
        return command, False
    if not lock:
        return None
    have = read(installed / ".package-lock.json").get("packages", {})
    wanted = {name: about.get("version") for name, about in lock.get("packages", {}).items()
              if name.startswith("node_modules/") and not about.get("optional") and not about.get("link")}
    same = all(have.get(name, {}).get("version") == version for name, version in wanted.items())
    return None if same else (command, True)


def network(address):
    """The options with which a container reaches a page by the address that a person uses."""
    host = urlsplit(address).hostname
    if not host or urlsplit(address).scheme not in ("http", "https"):
        raise Problem("INVALID_ADDRESS", f"{address} is no address. Give what you type in your browser, such as http://localhost:3000.")
    if host not in ("localhost", "127.0.0.1", "::1", socket.gethostname()):
        # The name of a container is known only in its own network.
        found = subprocess.run(["docker", "container", "inspect", "--format", "{{json .NetworkSettings.Networks}}", host], capture_output=True, text=True)
        networks = {name: about["IPAddress"] for name, about in json.loads(found.stdout).items() if about.get("IPAddress")} if found.returncode == 0 else {}
        for name, number in networks.items():
            # In Docker's first network nobody knows the others by name.
            return ["--network", name, *(["--add-host", f"{host}:{number}"] if name == "bridge" else [])]
    return ["--network", "host"]


def settings(folder, address, serve, places):
    """A Playwright configuration that takes the one of the project, and adds only what is missing. It writes into `places` where the results go."""
    own = next((name for name in CONFIGS if (folder / name).is_file()), None)
    served = {"command": "vite preview --port 4173 --strictPort --host 127.0.0.1", "url": "http://127.0.0.1:4173"} if serve else None
    # Without settings Playwright takes *.test.js too, which are the unit tests in most projects.
    where = next((name for name in ("e2e", "tests/e2e") if (folder / name).is_dir()), None)
    found = {} if own else {"testDir": where} if where else {"testMatch": "**/*.{spec,browser}.{js,mjs,cjs,ts,mts,cts,jsx,tsx}"}
    return own, f"""// Written by `spt browser-tests` for one run.
import {{ writeFileSync }} from "node:fs";
{f'import * as read from "./{own}";' if own else 'const read = {};'}
let own = read.default ?? {{}};
own = own.default ?? own;
const address = {json.dumps(address)};
const served = own.webServer ?? (own.use?.baseURL || address ? undefined : {json.dumps(served)} ?? undefined);
const named = own.reporter === undefined ? [["list"]] : typeof own.reporter === "string" ? [[own.reporter]] : own.reporter;
const reporter = named.some(([name]) => name === "html") ? named : [...named, ["html", {{ open: "never", outputFolder: "playwright-report" }}]];
const use = {{ screenshot: "only-on-failure", ...own.use }};
if (address) use.baseURL = address;
else if (!own.webServer && served) use.baseURL ??= served.url;
const both = ["chromium", "firefox"].map((name) => ({{ name, use: {{ browserName: name }} }}));
const projects = (own.projects ?? both).map((one) => (address ? {{ ...one, use: {{ ...one.use, baseURL: address }} }} : one));
const html = reporter.find(([name]) => name === "html")[1]?.outputFolder ?? process.env.PLAYWRIGHT_HTML_OUTPUT_DIR ?? "playwright-report";
const results = projects.map((one) => one.outputDir ?? own.outputDir ?? "test-results");
if (process.env.TEST_WORKER_INDEX === undefined) writeFileSync({json.dumps(str(places))}, JSON.stringify({{ html, results }}));
export default {{ ...{json.dumps(found)}, ...own, use, projects, reporter, webServer: address ? undefined : served }};
"""


def run(folder, image, command, *options):
    """Run a step as this user. What it says goes to the terminal, and to standard error for a program that reads the answer."""
    done = subprocess.run(["docker", "run", "--rm", "--init", *(["-t"] if sys.stdout.isatty() and sys.stderr.isatty() else []),
                           "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", *options,
                           *mount(folder), "-w", str(folder), image, *command], stdout=sys.stderr)
    if done.returncode == 125:
        raise Problem("DOCKER_FAILED", "Docker could not start the image. The line above says why.")
    return done.returncode


def mount(folder):
    """A folder under its own name, which can have a colon or a comma."""
    place = str(folder).replace('"', '""')
    return ["--mount", f'type=bind,"source={place}","target={place}"']


def written(folder, named, begin):
    """Where this run wrote, and not an earlier one."""
    place = Path(os.path.normpath(folder / named))
    return str(place) if place.exists() and place.stat().st_mtime >= begin else None


def tested(folder, address, more, say, ask):
    package = read(folder / "package.json")
    for image in (NODE, BROWSER):
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
            raise Problem("NO_IMAGE", f"The image {image} is not here, or Docker doesn't answer. `spt` says which, and how to get it.")
    steps = []

    def step(name, *asked):
        say(name)
        code = run(*asked)
        steps.append({"step": name, "exit_code": code})
        return code

    needed = install(folder, package)
    if needed and needed[1] and not ask(f"node_modules in {folder} is not what package-lock.json names. Replace it?"):
        say("Going on with what is installed")
        needed = None
    if needed and step("Installing the packages of the project", folder, NODE, needed[0], "--network", "none"):
        raise Problem("INSTALL_FAILED", "The packages could not be installed. The lines above say why.")
    built = False
    if not address:
        scripts = package.get("scripts")
        build = ["npm", "run", "build"] if isinstance(scripts, dict) and "build" in scripts else ["vite", "build"] if (folder / "index.html").is_file() else None
        if build and step("Building the page", folder, NODE, build, "--network", "none"):
            raise Problem("BUILD_FAILED", "The page could not be built. The lines above say why.")
        # A script of the project's own can build anything. Vite serves what is in its folder, which its settings can name.
        built = bool(build) and build[0] == "vite" or (folder / "dist").is_dir() or any("outDir" in one.read_text(errors="replace") for one in folder.glob("vite.config.*"))
    # Beside the project's own settings, so that every relative path in them stays right. A new file, whatever is there.
    with tempfile.TemporaryDirectory(prefix="spt-browser-tests-") as kept, \
            tempfile.NamedTemporaryFile("w", dir=folder, prefix=".spt-playwright-", suffix=".config.mjs", encoding="utf-8") as ours:
        places = Path(kept) / "places.json"
        own, text = settings(folder, address, built, places)
        ours.write(text)
        ours.flush()
        begin = int(time.time())
        code = step("Testing in the browsers", folder, BROWSER, ["playwright", "test", "--config", Path(ours.name).name, *more],
                    *(network(address) if address else ["--network", "none"]), "--shm-size", MEMORY, "-e", "PLAYWRIGHT_HTML_OPEN=never", *mount(kept))
        wrote = read(places)
    if code == 3:
        raise Problem("OTHER_PLAYWRIGHT", "The Playwright of the project doesn't fit the browsers. The lines above say what to run.")
    report = written(folder, f"{wrote['html']}/index.html", begin) if wrote else None
    results = [place for named in dict.fromkeys(wrote.get("results", [])) if (place := written(folder, named, begin))]
    return {"folder": str(folder), "passed": code == 0, "steps": steps, "address": address, "settings": own, "report": report,
            "results": results[0] if results else None}, code


def main():
    parser = answer.parser(prog="spt browser-tests", description=__doc__.split("\n", maxsplit=1)[0],
                           epilog="Options after -- go to Playwright, such as -- --project firefox.")
    parser.add_argument("folder", nargs="?", default=".", help="the web project (default: this folder)")
    parser.add_argument("--address", help="test a page that runs already, such as http://localhost:3000")
    parser.add_argument("--json", action="store_true", help="answer for a program, on standard output")
    argv, more = sys.argv[1:], []
    if "--" in argv:
        at = argv.index("--")
        argv, more = argv[:at], argv[at + 1:]
    args = parser.parse_args(argv)
    folder = Path(args.folder).resolve()

    def ask(question):
        if args.json or not (sys.stdin.isatty() and sys.stderr.isatty()):
            return False
        print(f"{question} [y/N]: ", end="", file=sys.stderr, flush=True)
        return sys.stdin.readline().strip().lower() in ("y", "yes")

    try:
        if not folder.is_dir():
            raise Problem("NO_FOLDER", f"{folder} is no folder.")
        if not any((folder / name).is_file() for name in ("package.json", "index.html", *CONFIGS)):
            raise Problem("NO_PROJECT", f"{folder} has no package.json, no index.html and no settings for Playwright. Name the folder of the web project.")
        data, code = tested(folder, args.address, more, lambda text: print(ui.paint(f"  {text}", "accent"), file=sys.stderr, flush=True), ask)
    except KeyboardInterrupt:
        print("\nStopped", file=sys.stderr)
        return 130
    except (Problem, OSError) as problem:
        if not isinstance(problem, Problem):
            problem = Problem("NOT_POSSIBLE", f"{problem.filename or folder}: {problem.strerror or problem}")
        if args.json:
            print(json.dumps(answer.failed(SCHEMA, problem.code, str(problem))))
        else:
            print(f"{ui.sign('bad')} {problem}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(answer.found(SCHEMA, data) if code == 0 else answer.failed(SCHEMA, "TESTS_FAILED", "A test failed, or none was found.", data=data)))
    else:
        good = code == 0
        print(f"\n  {ui.paint(ui.sign('good' if good else 'bad'), 'good' if good else 'bad')} {'The browser tests passed' if good else 'Not all browser tests passed'}")
        if data["report"]:
            print(f"    Report       {data['report']}")
        if data["results"]:
            print(f"    Screenshots  {data['results']}")
    return code


if __name__ == "__main__":
    sys.exit(main())
