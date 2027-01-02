#!/usr/bin/env python3
"""The tools and the package lists of the frontend image, in the real image and without a network. Its build without browsers too.

T1  a folder with a page, a unit test and browser tests builds and passes without an install
T2  the project's own version goes first, however the tests start, and one that does not fit is named
T3  each package of the image is installed by its name, and what the image lacks is refused at once
T4  spt-frontend-version says the same as the programs, and says what a project has to fit
T5  spt browser-tests needs only the folder, and the address of a page that runs already
T6  an app that was made elsewhere passes after the repairs of the guide, and the page that says what is where in the image says what is true

Usage: qualify_frontend_tools.py IMAGE IMAGE_WITHOUT_BROWSERS [CASE ...]
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tests import one_reader  # noqa: E402

LOCK = json.loads((ROOT / "requirements/frontend/package-lock.json").read_text())["packages"]
LISTED = json.loads((ROOT / "requirements/frontend/package.json").read_text())
NAMES = sorted({**LISTED["dependencies"], **LISTED["devDependencies"]})
HERE = LOCK["node_modules/playwright"]["version"]
QUICK = 5  # seconds, for a refusal
STARTS = {"npx": "npx playwright test", "script": "npm run --silent e2e", "command": "playwright test"}
SPEC = """test("page", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#x")).toHaveText("got 4");
});
"""


def need(condition, what):
    if not condition:
        raise AssertionError(what)


def at_once(asked, ask):
    """A refusal has to come within QUICK seconds. `ask` checks what is said, and gives back how long that took. While a busy machine reads the image from its
    disk again, the start of a container alone can take longer, so the quickest of three tries counts. One that waits for a network is slow each time."""
    took = []
    while len(took) < 3:
        took.append(ask())
        if took[-1] < QUICK:
            return
    raise AssertionError(f"{asked}: each of three tries took {QUICK} seconds or more: {', '.join(f'{one:.1f}' for one in took)}")


def version_in_lock(name):
    return LOCK[f"node_modules/{name}"]["version"]


class Case:
    def __init__(self, images, work):
        self.images, self.work = images, work

    def run(self, image, command, folder, *options, network="none"):
        """Like an ordinary user, whose HOME is not the image's."""
        begin = time.monotonic()
        done = subprocess.run(
            ["docker", "run", "--rm", "--init", "--network", network, "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", *options,
             "-v", f"{folder}:{folder}", "-w", str(folder), self.images[image], "bash", "-c", command], capture_output=True, text=True, timeout=600)
        done.seconds = time.monotonic() - begin
        done.said = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", done.stdout + done.stderr)
        return done

    def good(self, *asked, **more):
        done = self.run(*asked, **more)
        need(done.returncode == 0, f"{asked[1]} ended with {done.returncode}:\n{done.said[-3000:]}")
        return done

    def project(self, name, package=None, wrong=False, imports="@playwright/test"):
        folder = self.work / name
        (folder / "e2e").mkdir(parents=True)
        (folder / "unit").mkdir()
        write = lambda file, text: (folder / file).write_text(text)  # noqa: E731
        write("index.html", '<!doctype html><title>Hi</title><h1 id="x">no</h1><script type="module" src="/main.js"></script>\n')
        write("main.js", 'import { twice } from "./twice.js";\ndocument.querySelector("#x").textContent = twice(2);\n')
        write("twice.js", 'export const twice = (n) => "got " + n * 2;\n')
        write("unit/twice.test.js", 'import { expect, test } from "vitest";\nimport { twice } from "../twice.js";\n'
              f'test("twice", () => expect(twice(2)).toBe("got {5 if wrong else 4}"));\n')
        spec = SPEC.replace("got 4", "got 5") if wrong else SPEC
        write("e2e/a.spec.cjs", f'const {{ test, expect }} = require("{imports}");\n{spec}')
        write("e2e/b.spec.mjs", f'import {{ test, expect }} from "{imports}";\n{spec}')
        write("e2e/c.spec.ts", f'import {{ test, expect, type Page }} from "{imports}";\nexport type Used = Page;\n{spec}')
        write("vite.config.mjs", 'export default { test: { include: ["unit/*.js"] } };\n')
        write("playwright.config.mjs", f'''import {{ defineConfig }} from "{imports}";
export default defineConfig({{
  testDir: "e2e", testMatch: /.*\\.spec\\..*/, reporter: "list", timeout: 20000, expect: {{ timeout: 3000 }},
  use: {{ baseURL: "http://127.0.0.1:4173" }},
  webServer: {{ command: "vite preview --port 4173 --host 127.0.0.1", url: "http://127.0.0.1:4173" }},
  projects: [{{ name: "chromium", use: {{ browserName: "chromium" }} }}, {{ name: "firefox", use: {{ browserName: "firefox" }} }}],
}});
''')
        write("package.json", json.dumps({"private": True, "scripts": {"e2e": "playwright test"}, **(package or {})}, indent=2) + "\n")
        return folder

    def own(self, folder, *names, version=None):
        """Put packages into the project as an install from the lockfile does. With `version` they say that they are another one."""
        (folder / "install").mkdir()
        for name in ("package.json", "package-lock.json"):
            shutil.copy(ROOT / "requirements/frontend" / name, folder / "install")
        self.good("web", "cd install && npm ci --offline --ignore-scripts --silent", folder)
        have, todo = set(), list(names)
        while todo:
            name = todo.pop()
            about = LOCK.get(f"node_modules/{name}")
            if name in have or about is None or not (folder / "install/node_modules" / name).is_dir():
                continue
            have.add(name)
            todo += [*about.get("dependencies", {}), *about.get("optionalDependencies", {}), *about.get("peerDependencies", {})]
        for name in have if "@playwright/test" in names or "vite" in names else names:
            if (folder / "install/node_modules" / name).is_dir():
                shutil.copytree(folder / "install/node_modules" / name, folder / "node_modules" / name, symlinks=True)
        (folder / "node_modules/.bin").mkdir(exist_ok=True)
        for link in (folder / "install/node_modules/.bin").iterdir():
            # As npm does it, a program of @playwright/test goes before the same one of playwright.
            target = os.readlink(link)
            if (folder / "node_modules/.bin" / target).resolve().exists():
                (folder / "node_modules/.bin" / link.name).symlink_to(target)
        if "@playwright/test" not in names and "playwright" in names:
            link = folder / "node_modules/.bin/playwright"
            link.unlink(missing_ok=True)
            link.symlink_to("../playwright/cli.js")
        shutil.rmtree(folder / "install")
        if version:
            # Vite has its version in its code too.
            for name in names:
                for file in (folder / "node_modules" / name).rglob("*"):
                    if file.is_file() and version_in_lock(name).encode() in (text := file.read_bytes()):
                        file.write_bytes(text.replace(version_in_lock(name).encode(), version.encode()))
        return folder

    def build(self, folder):
        self.good("web", "vite build", folder)

    def browser_tests(self, folder, start, passed=6, also=""):
        done = self.run("web", STARTS[start] + also, folder)
        need("did not expect test() to be called here" not in done.said, f"{folder.name}, {start}: two copies of Playwright\n{done.said[-2000:]}")
        need(done.returncode == 0 and re.search(rf"^ *{passed} passed", done.stdout, re.M), f"{folder.name}, {start}: not {passed} passed\n{done.said[-3000:]}")
        return done


# T1

def nothing_installed(case):
    folder = case.project("nothing")
    for image in ("bare", "web"):
        case.good(image, "vite build", folder)
    case.good("web", "vitest run", folder)
    for start in STARTS:
        case.browser_tests(folder, start)
    left = [path.name for path in (folder / "node_modules").glob("*")]
    need(all(name.startswith(".vite") for name in left), f"the project got more than Vitest's own notes: {left}")


def a_wrong_expectation_fails(case):
    folder = case.project("wrong", wrong=True)
    case.build(folder)
    unit = case.run("web", "vitest run", folder)
    need(unit.returncode == 1 and "1 failed" in unit.said, f"the unit test passed:\n{unit.said[-2000:]}")
    tests = case.run("web", "playwright test", folder)
    need(tests.returncode == 1 and re.search(r"^ *6 failed", tests.stdout, re.M), f"not 6 failed:\n{tests.said[-3000:]}")


# T2

def own_complete_runner(case):
    folder = case.own(case.project("complete"), "@playwright/test", "playwright", "playwright-core", "vite", "vitest")
    case.build(folder)
    for start in STARTS:
        said = case.browser_tests(folder, start).stderr
        if start == "command":
            need(f"Playwright {HERE} of the project" in said, f"it does not name the copy that ran:\n{said[-1000:]}")


def only_playwright(case):
    folder = case.own(case.project("only"), "playwright", "playwright-core")
    case.build(folder)
    for start in STARTS:
        case.browser_tests(folder, start)


def imports_from_playwright(case):
    for name, own in (("import-nothing", ()), ("import-only", ("playwright", "playwright-core"))):
        folder = case.project(name, imports="playwright/test")
        if own:
            case.own(folder, *own)
        case.build(folder)
        for start in STARTS:
            case.browser_tests(folder, start)


def refused(case, folder, start, *said):
    done = case.run("web", STARTS[start], folder)
    missing = [text for text in said if text not in done.stderr]
    need(done.returncode != 0 and not missing, f"{folder.name}, {start}: ended with {done.returncode}, not said: {missing}\n{done.said[-2000:]}")


def own_older_runner(case):
    """It does not fit the browsers, whose folders have the number of their own Playwright."""
    folder = case.own(case.project("older"), "@playwright/test", "playwright", "playwright-core", version="1.60.0")
    file = folder / "node_modules/playwright-core/browsers.json"
    file.write_text(re.sub(r'"revision": "\d+"', '"revision": "1000"', file.read_text()))
    case.build(folder)
    refused(case, folder, "command", "1.60.0", HERE, f"npm install -D @playwright/test@{HERE}")


def a_build_without_browsers(case):
    # Docker fills a new volume with what the image has there. So the browsers are borrowed as they are.
    volume = f"spt-borrowed-{os.getpid()}"
    try:
        subprocess.run(["docker", "run", "--rm", "-v", f"{volume}:/ms-playwright", case.images["web"], "true"], check=True, timeout=600)
        no_browser_of(case, volume)
    finally:
        subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True, timeout=600)


def no_browser_of(case, volume):
    # In an image that isn't SPT's: here SPT's own folder is hidden. With the libraries in a folder that somebody names, the browser starts.
    borrowed = ["-v", f"{volume}:/ms-playwright:ro", "--tmpfs", "/opt/spt-frontend"]
    for start in ("chromium_headless_shell-*/*/chrome-headless-shell", "firefox-*/firefox/firefox"):
        done = case.run("bare", f"/ms-playwright/{start} --version", case.work, *borrowed)
        need(done.returncode == 1 and "is from the image spt-frontend," in done.stderr and "libX11.so.6" in done.stderr, f"{start}: {done.said}")
    libraries = case.work / "libraries"
    libraries.mkdir()
    case.good("web", "cp -L /usr/lib64/*.so.* /usr/lib64/lib{nspr4,nss3,nssutil3,smime3,plc4,plds4}.so libraries/ 2>/dev/null; rm -f libraries/lib{c,m,dl,rt,pthread}.so.* libraries/ld-*", case.work)
    case.good("bare", f"LD_LIBRARY_PATH={libraries} /ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell --version", case.work, *borrowed)
    page = "SPT: this image was built without browsers"
    for name in ("none", "own"):
        folder = case.project(f"mixed-{name}")
        (folder / "e2e/address.spec.cjs").write_text('const { test, expect } = require("@playwright/test");\n'
                                                     'test("address", async ({ request }) => expect((await request.get("/")).status()).toBe(200));\n')
        case.build(folder)
        if name == "own":
            case.good("bare", f"npm install --ignore-scripts -D @playwright/test@{HERE}", folder)
        for how, start in STARTS.items():
            also = " --" if how == "script" else ""
            for browser in ("chromium", "firefox"):
                done = case.run("bare", f"{start}{also} --project={browser} a.spec.cjs", folder)
                need(done.returncode == 1 and page in done.said.partition("browserType.launch")[2], f"{name}, {how}, {browser}: {done.said[-2000:]}")
                need("playwright install" not in done.said, f"{name}, {how}, {browser} still advises a download: {done.said[-2000:]}")
        # Browsers that are mounted from the frontend image have no libraries here. The variable names them, as one would set it.
        for browser in ("chromium", "firefox"):
            done = case.run("bare", f"npx playwright test --project={browser} a.spec.cjs", folder, "-e", "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright",
                            "-v", f"{volume}:/ms-playwright:ro")
            late = done.said.partition("browserType.launch")[2]
            need(done.returncode == 1 and page in late and "Missing here: " in late and "libX11.so.6" in late, f"{name}, borrowed {browser}: {done.said[-3000:]}")
        # The first word comes before the tests where SPT starts them, also with browsers from elsewhere.
        done = case.run("bare", "playwright test address", folder, "-e", "PLAYWRIGHT_BROWSERS_PATH=/elsewhere")
        need(done.returncode == 0 and done.stderr.startswith(page), f"{name}: a test without a page fails, or nothing is said first: {done.said[-2000:]}")
        # The command that it names is run as it stands, but for the image, which has another name here.
        told = next(line for line in done.said.splitlines() if line.startswith("  docker run "))
        told = re.sub(r"\S+/spt-frontend:\S+", case.images["web"], told)
        ran = subprocess.run(["bash", "-c", told], cwd=folder, capture_output=True, text=True, timeout=600)
        need(ran.returncode == 0, f"{name}: the named command fails: {ran.stdout[-2000:]}{ran.stderr[-1000:]}")


def another_version_named(case):
    """Nothing is installed, so the image's own copy starts, also with npx. It is not the one that the project names."""
    folder = case.project("named", {"devDependencies": {"@playwright/test": "1.60.0"}})
    case.build(folder)
    for start in STARTS:
        refused(case, folder, start, "1.60.0", HERE, f"npm install -D @playwright/test@{HERE}")
    fits = case.project("named-fits", {"devDependencies": {"@playwright/test": "^1.60.0"}})
    case.build(fits)
    case.browser_tests(fits, "command")


def lockfile_differs(case):
    names = ("@playwright/test", "playwright", "playwright-core")

    def lock(folder, version):
        (folder / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
            "": {}, **{f"node_modules/{name}": {"version": version} for name in names}}}))

    # What is installed fits the browsers, so the tests run, and a person hears that a colleague gets another one.
    folder = case.own(case.project("lock-older"), *names)
    lock(folder, "1.60.0")
    case.build(folder)
    said = case.browser_tests(folder, "command").stderr
    need(all(text in said for text in ("package-lock.json", "1.60.0", HERE, f"npm install -D @playwright/test@{HERE}")), f"the lockfile is not named:\n{said[-1000:]}")
    # What the lockfile names fits, and what is installed does not.
    folder = case.own(case.project("installed-older"), *names, version="1.60.0")
    lock(folder, HERE)
    case.build(folder)
    refused(case, folder, "command", "1.60.0", HERE, "npm ci")


def own_vite_and_vitest(case):
    folder = case.own(case.project("vite"), "vite", "vitest", version="8.0.99")
    for image in ("bare", "web"):
        need("8.0.99" in case.good(image, "vite --version", folder).stdout, "vite is not the project's own")
        need("8.0.99" in case.good(image, "vitest --version", folder).stdout, "vitest is not the project's own")
    case.build(folder)
    case.good("web", "vitest run", folder)
    (folder / "src").mkdir()
    need("8.0.99" in case.good("web", "cd src && vite --version", folder).stdout, "vite is not the project's own in a folder of it")


# T3

def hash_of_tools(case, folder):
    return case.good("web", "cd /node_modules && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum", folder).stdout


def each_package_by_name(case):
    """One container for all, each into a new folder: with and without --offline, with and without a version."""
    folder = case.work / "names"
    folder.mkdir()
    before = hash_of_tools(case, folder)
    lines = ["set -u"]
    for i, name in enumerate(NAMES):
        asked = name if i % 2 else f"{name}@{version_in_lock(name)}"
        offline = "--offline" if i % 4 < 2 else ""
        lines.append(f"mkdir {i} && (cd {i} && echo '{{\"private\":true}}' > package.json && npm install --ignore-scripts {offline} {shlex.quote(asked)} > log 2>&1; "
                     f"echo {i} $? $(node -p 'require(\"./node_modules/{name}/package.json\").version' 2>&1 | tail -n 1) >> ../ended; rm -rf node_modules) &")
        if i % 4 == 3:
            lines.append("wait")
    case.good("web", "\n".join([*lines, "wait"]), folder)
    ended = {int(row[0]): row[1:] for row in map(str.split, (folder / "ended").read_text().splitlines())}
    wrong = [(name, ended.get(i), (folder / f"{i}/log").read_text()[-300:]) for i, name in enumerate(NAMES) if ended.get(i) != ["0", version_in_lock(name)]]
    need(not wrong, f"{len(wrong)} of {len(NAMES)} not installed by name: {wrong[:3]}")
    need(hash_of_tools(case, folder) == before, "an install changed the image's tools")


def into_other_folders(case):
    empty = case.work / "empty"
    empty.mkdir()
    case.good("web", "npm install --ignore-scripts vite", empty)
    need((empty / "node_modules/vite").is_dir() and (empty / "package.json").exists(), "an empty folder did not get the package")
    folder = case.project("work", {"devDependencies": {"playwright": HERE}})
    case.good("web", "npm install --ignore-scripts && test ! -e node_modules/@playwright && npm install -D @playwright/test", folder)
    lock = json.loads((folder / "package-lock.json").read_text())["packages"]
    about = lock["node_modules/@playwright/test"]
    need({key: about[key] for key in ("version", "resolved", "integrity")} == {key: LOCK["node_modules/@playwright/test"][key] for key in ("version", "resolved", "integrity")},
         "the lockfile got another entry than SPT's own")
    case.build(folder)
    case.browser_tests(folder, "npx")


def a_container_that_is_read_only(case):
    folder = case.project("readonly")
    only = ("--read-only", "--cap-drop=ALL", "--tmpfs", "/tmp")
    case.good("web", "npm install --ignore-scripts elkjs && npm install -D --ignore-scripts vite && npm ci --offline --ignore-scripts && npm view react version", folder, *only)
    need((folder / "node_modules/elkjs").is_dir(), "elkjs was not installed")
    case.good("web", "vite build", folder, *only)
    need("6 passed" in case.good("web", "playwright test", folder, *only).stdout, "the browser tests in a read-only container")
    done = case.run("web", "npm install --ignore-scripts react", folder, "--read-only")
    need(done.returncode and "--tmpfs /tmp" in done.stderr, f"without a writable /tmp the message does not help: {done.said}")


def absent_is_refused(case):
    folder = case.project("absent")
    for asked in ("left-pad", "@invented/thing", "vite@1.0.0", "react@99"):
        name = re.sub(r"(?<=.)@.*", "", asked)
        for flag in ("", " --offline"):
            def install(asked=asked, name=name, flag=flag):
                done = case.run("web", f"npm install {asked}{flag}", folder)
                need(done.returncode != 0, f"{asked}{flag}: ended with {done.returncode}")
                need(f"does not have {asked}" in done.stderr and "spt-frontend-version --packages" in done.stderr, f"{asked}{flag}: the message does not help:\n{done.stderr[-1500:]}")
                if name in NAMES:
                    need(version_in_lock(name) in done.stderr, f"{asked}: the version that is there is not named")
                return done.seconds
            at_once(f"npm install {asked}{flag}", install)
    need(not (folder / "node_modules").exists(), "a refused install left something")
    # `npm ci` gets no name. The lockfile has it, and npm alone would wait more than a minute for a registry.
    locked = case.project("locked", {"dependencies": {"left-pad": "1.3.0"}})
    address = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
    (locked / "package-lock.json").write_text(json.dumps({"name": "t", "lockfileVersion": 3, "requires": True, "packages": {
        "": json.loads((locked / "package.json").read_text()), "node_modules/left-pad": {"version": "1.3.0", "resolved": address, "integrity": "sha512-" + "A" * 86 + "=="}}}))

    def from_lockfile():
        done = case.run("web", "npm ci", locked)
        need(done.returncode and "ENOTCACHED" in done.stderr and "left-pad" in done.stderr, f"npm ci: ended with {done.returncode}:\n{done.said[-1500:]}")
        return done.seconds
    at_once("npm ci with a package that is not in the image", from_lockfile)
    # A network that is there and swallows everything: the names first, then the connections.
    (folder / "resolv.conf").write_text("nameserver 127.0.0.1\n")
    silent = "node -e 'require(\"node:dgram\").createSocket(\"udp4\").bind(53, \"127.0.0.1\")' & sleep 0.5; "

    def without_names():
        done = case.run("web", f"{silent} time npm install left-pad", folder, "-v", f"{folder}/resolv.conf:/etc/resolv.conf:ro")
        need(done.returncode and "does not have left-pad" in done.stderr, f"without an answer for names: ended with {done.returncode}:\n{done.said}")
        minutes, seconds = re.search(r"real\s+(\d+)m([\d.]+)s", done.stderr).groups()
        return 60 * int(minutes) + float(seconds)
    at_once("npm install left-pad without an answer for names", without_names)


# T4

def versions(case):
    folder = case.work / "versions"
    folder.mkdir()
    read = {}
    for image in ("bare", "web"):
        one, two = (case.good(image, "spt-frontend-version", folder, *options) for options in ((), ("--hostname", "other", "-e", "TZ=Asia/Tokyo", "-e", "LANG=C")))
        need(one.stdout == two.stdout, f"{image}: two runs differ")
        reading = one_reader.read(one.stdout)
        need(reading.status == "ok", f"{image}: {reading.status}")
        data = read[image] = reading.data
        for name, command in {"node": "node --version", "npm": "npm --version", "vite": "vite --version", "vitest": "vitest --version", "playwright": "playwright --version"}.items():
            said = re.search(r"\d+\.\d+\.\d+", case.good(image, command, folder).stdout)[0]
            need(data["versions"][name] == said, f"{image}: {name} is {said}, not {data['versions'][name]}")
        for name in ("list_packages", "add_package"):
            if name in data["commands"]:
                command = data["commands"][name].replace("NAME", "react")
                project = case.project(f"{image}-{name}")
                shown = case.good(image, command, project)
                need('"react"' in shown.stdout or (project / "node_modules/react").is_dir(), f"{image}: {command} brings no react")
    started = """const { chromium, firefox } = require("playwright");
(async () => { for (const kind of [chromium, firefox]) { const one = await kind.launch(); console.log(kind.name(), one.version()); await one.close(); } })();"""
    (folder / "started.cjs").write_text(started)
    said = dict(line.split() for line in case.good("web", "node started.cjs", folder).stdout.splitlines())
    need({name: read["web"]["versions"][name] for name in said} == said and len(said) == 2, f"the browsers say {said}")
    need("browsers" not in read["bare"]["places"] and not {"chromium", "firefox"} & read["bare"]["versions"].keys(), "the build without browsers names some")
    need(read["bare"]["versions"]["spt"].endswith("-no-browsers") and not read["web"]["versions"]["spt"].endswith("-no-browsers"), "the build without browsers has the version of a release")
    need(read["bare"]["fits"] == read["web"]["fits"], "the build without browsers has other packages")
    listed = case.good("web", "spt-frontend-version --packages", folder)
    packages = one_reader.read(listed.stdout).data["packages"]
    need(all(version_in_lock(name) in packages[name] for name in NAMES), "the list lacks a package")
    data = one_reader.read(listed.stdout).data
    need(data["chosen"] == NAMES and data["count"] == len(packages), "the list says something else of itself")
    # Each one that is listed can be had. `npm pack` takes it out of the cache, and one npm takes many.
    (folder / "packed").mkdir()
    names = [f"{name}@{version}" for name, versions in packages.items() for version in versions]
    done = case.run("web", f"cd packed && npm pack --silent {' '.join(names)}", folder)
    need(done.returncode == 0 and len(done.stdout.split()) == len(names), f"{len(done.stdout.split())} of {len(names)} listed packages can be had: {done.stderr[-1500:]}")
    for name in ("@emnapi/core", "lightningcss-win32-x64-msvc", "lightningcss-linux-x64-musl", "fsevents"):
        need(name not in packages, f"{name} is listed and can't be installed here")


def quiet_start(case):
    """What the image says when it starts goes to stderr, and a command of its own says nothing more."""
    for image in ("bare", "web"):
        done = subprocess.run(["docker", "run", "--rm", "--network", "none", case.images[image]], capture_output=True, text=True, timeout=60)
        need(re.fullmatch(r"v22\.\d+\.\d+\n", done.stdout), f"{image}: another output at the start: {done.stdout!r}")
        need("spt-frontend-version --packages" in done.stderr and "npm install NAME" in done.stderr, f"{image}: the start does not say how to list and add packages")
        done = subprocess.run(["docker", "run", "--rm", "--network", "none", case.images[image], "node", "--version"], capture_output=True, text=True, timeout=60)
        need(done.stderr == "", f"{image}: a command says more than its own: {done.stderr!r}")


# T5

def spt(case, *asked, code=0):
    """`spt browser-tests` as a program asks it. The person gives only the folder, and the address of a page that runs already."""
    names = {"SPT_FRONTEND_IMAGE": case.images["web"]}
    done = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/spt"), "browser-tests", "--json", *map(str, asked)], capture_output=True, text=True,
                          timeout=600, env={**os.environ, **names}, stdin=subprocess.DEVNULL)
    need(done.returncode == code, f"spt browser-tests ended with {done.returncode}:\n{(done.stdout + done.stderr)[-3000:]}")
    return one_reader.read(done.stdout), done.stderr


def one_command(case):
    """The folder of T1, the sample app of the repository with its own packages, and a page without any settings."""
    folder = case.project("one")
    reading, said = spt(case, folder)
    need("6 passed" in said and Path(reading.data["report"]).is_file(), f"not 6 passed, or no report:\n{said[-2000:]}")
    app = case.work / "app"
    shutil.copytree(ROOT / "examples/react-app", app)
    reading, said = spt(case, app)
    need("6 passed" in said and [step["step"][:5] for step in reading.data["steps"]] == ["Insta", "Build", "Testi"], f"the sample app:\n{said[-2000:]}")
    need(len(spt(case, app)[0].data["steps"]) == 2, "it installed again")
    bare = case.project("bare")
    (bare / "playwright.config.mjs").unlink()
    reading, said = spt(case, bare)
    need("6 passed" in said, f"without settings:\n{said[-2000:]}")
    need(not list(case.work.glob("*/.spt-*")), "its settings stayed behind")


def one_script(case):
    """All of it in one container. Agents wrote their check like this, and the install failed because the browsers and the packages were in two images then."""
    app = case.work / "app"
    shutil.copytree(ROOT / "examples/react-app", app)
    for install in ("npm install --ignore-scripts", "npm ci --offline --ignore-scripts"):   # The first one writes the lockfile for the second one.
        said = case.good("web", f"set -e; {install}; npm run lint; npm test; npm run build; npx playwright test --reporter=list", app).said
        need("6 passed" in said, f"{install}: not 6 passed:\n{said[-2000:]}")

    def absent():
        done = case.run("web", "npm install left-pad", app)
        need(done.returncode and "This image does not have left-pad" in done.stderr, f"a package that is not there: ended with {done.returncode}:\n{done.said}")
        return done.seconds
    at_once("npm install left-pad", absent)


def packages_older_than_the_lockfile(case):
    """As after a git pull. A program can't be asked, so it must hear what was tested, and what it is told to do must repair it."""
    folder = case.project("pulled", {"devDependencies": {"clsx": version_in_lock("clsx")}})
    case.good("web", "npm install --ignore-scripts", folder)
    need(spt(case, folder)[0].status == "ok", "with the packages of the lockfile")
    installed = folder / "node_modules/.package-lock.json"
    installed.write_text(installed.read_text().replace(f'"version": "{version_in_lock("clsx")}"', '"version": "1.0.0"'))
    test = folder / "e2e/a.spec.cjs"
    right = test.read_text()
    for text, code, status in ((right, 0, "partial"), (right.replace("got 4", "got 5"), 1, "error")):
        test.write_text(text)
        reading, said = spt(case, folder, code=code)
        need(reading.status == status and reading.lacks == {"OTHER_PACKAGES": 1}, f"{status}: {reading}")
        need(f"clsx 1.0.0 instead of {version_in_lock('clsx')}" in said, f"the reason is not on standard error:\n{said[-2000:]}")
    test.write_text(right)
    shutil.rmtree(folder / "node_modules")
    reading, _ = spt(case, folder)
    need(reading.status == "ok" and len(reading.data["steps"]) == 3, f"after what the message says: {reading}")


def installed(case, name, package):
    folder = case.project(name, package)
    case.good("web", "npm install --ignore-scripts", folder)
    return folder


def packages_that_package_json_asks_for(case):
    """npm says what fits. What it says to do must repair it, and here it is done as the message says it."""
    def asks(folder, **names):
        file = folder / "package.json"
        file.write_text(json.dumps({**json.loads(file.read_text()), "devDependencies": names}))

    def lacks(folder, code, count, *says):
        reading, said = spt(case, folder)
        need(reading.status == "partial" and reading.lacks == {code: count}, f"{folder.name}: {reading}")
        need(all(text in said for text in says), f"{folder.name}: the reason is not on standard error:\n{said[-2000:]}")

    def adds(folder, *names):
        reading, said = spt(case, folder)
        need(reading.status == "ok" and len(reading.data["steps"]) == 3, f"{folder.name}: {reading}\n{said[-2000:]}")
        need(all((folder / "node_modules" / name / "package.json").is_file() for name in names), f"{folder.name}: not all of {names} are installed")

    clsx, lock = version_in_lock("clsx"), "package-lock.json"
    # Without a lockfile: older than package.json asks for, and then not there at all.
    folder = installed(case, "no-lockfile", {"devDependencies": {"clsx": clsx}})
    (folder / lock).unlink()
    asks(folder, clsx="^99.0.0")
    lacks(folder, "OTHER_PACKAGES", 1, f"clsx {clsx} instead of ^99.0.0", "Remove node_modules")
    asks(folder, clsx=clsx)
    shutil.rmtree(folder / "node_modules")
    need(spt(case, folder)[0].status == "ok", "without a lockfile, after what the message says")
    # What is only missing is added without a question, also for a program. npm says less about each package if several are missing.
    (folder / lock).unlink()
    asks(folder, clsx=clsx, zustand="*", zod="*")
    adds(folder, "clsx", "zustand", "zod")
    # The lockfile and node_modules agree, and package.json asks for one more.
    folder = installed(case, "lockfile-lacks-one", {"devDependencies": {"clsx": clsx}})
    asks(folder, clsx=clsx, zustand="*")
    adds(folder, "clsx", "zustand")
    # The same on a fresh checkout. npm refuses an install from the lockfile alone then.
    shutil.rmtree(folder / "node_modules")
    asks(folder, clsx=clsx, zustand="*", zod="*")
    adds(folder, "clsx", "zustand", "zod")
    need({"node_modules/zustand", "node_modules/zod"} <= json.loads((folder / lock).read_text())["packages"].keys(), "the lockfile lacks what was added")
    asks(folder, clsx="^99.0.0", zustand="*")
    lacks(folder, "OTHER_PACKAGES", 1, f"clsx {clsx} instead of ^99.0.0", "Remove node_modules", f"changes {lock} too")
    # A package that the image lacks. npm leaves the others as they are, and the tests run with them.
    asks(folder, clsx=clsx, zustand="*", zod="*", **{"left-pad": "*"})
    lacks(folder, "OTHER_PACKAGES", 1, "left-pad * is missing", "npm error")
    need((folder / "node_modules/zod").is_dir(), "the packages from before are gone")
    # An install would take away what somebody put there by hand, and a link of theirs. So a program hears what is missing.
    by_hand = installed(case, "by-hand", {"devDependencies": {"clsx": clsx}}) / "node_modules"
    asks(by_hand.parent, clsx=clsx, zustand="*")
    (by_hand / "mine").mkdir()
    (by_hand / "mine/package.json").write_text('{"name": "mine", "version": "1.0.0"}')
    lacks(by_hand.parent, "OTHER_PACKAGES", 1, "zustand * is missing", "could also replace or remove node_modules/mine")
    # npm names neither one that is deeper down nor a link, if package.json takes any version.
    (by_hand / "clsx/node_modules").mkdir()
    (by_hand / "mine").rename(by_hand / "clsx/node_modules/mine")
    asks(by_hand.parent, clsx="*", zustand="*")
    lacks(by_hand.parent, "OTHER_PACKAGES", 1, "zustand * is missing", "could also replace or remove node_modules/clsx/node_modules/mine")
    (by_hand / "clsx").rename(by_hand.parent / "own")
    (by_hand / "clsx").symlink_to("../own")
    lacks(by_hand.parent, "OTHER_PACKAGES", 1, "zustand * is missing", "could also replace or remove node_modules/clsx")
    need((by_hand / "clsx/node_modules/mine").is_dir() and (by_hand / "clsx").is_symlink() and not (by_hand / "zustand").exists(), "something was installed without a question")
    # A project that leaves out the packages for developers. The tests are for developers, and npm would take away those that are there.
    omits = installed(case, "omits-dev", {"devDependencies": {"clsx": clsx}})
    (omits / ".npmrc").write_text("omit=dev\n")
    asks(omits, clsx=clsx, zod="*")
    adds(omits, "clsx", "zod")
    shutil.rmtree(omits / "node_modules")
    adds(omits, "clsx", "zod")
    # npm tidies the folder of a workspace too, and makes a link again of what somebody copied in its place.
    mono = case.project("monorepo", {"workspaces": ["packages/*"]})
    for place, names in (("packages/a", {"lib": "file:../../lib", "clsx": "*"}), ("lib", {})):
        (mono / place).mkdir(parents=True)
        (mono / place / "package.json").write_text(json.dumps({"name": Path(place).name, "version": "1.0.0", "dependencies": names}))
    case.good("web", "npm install --ignore-scripts", mono)
    asks(mono, zod="*")
    (mono / "packages/a/node_modules/mine").mkdir(parents=True)
    lacks(mono, "OTHER_PACKAGES", 1, "zod * is missing", "could also replace or remove packages/a/node_modules/mine")
    shutil.rmtree(mono / "packages/a/node_modules")
    (mono / "node_modules/lib").unlink()
    shutil.copytree(mono / "lib", mono / "node_modules/lib")
    lacks(mono, "OTHER_PACKAGES", 1, "zod * is missing", "could also replace or remove node_modules/lib")
    shutil.rmtree(mono / "node_modules/lib")
    (mono / "node_modules/lib").symlink_to("../lib")
    adds(mono, "clsx", "zod", "lib")
    asks(folder, clsx=clsx, zustand="*")
    # As npm 6 wrote it.
    (folder / lock).write_text(json.dumps({"name": "old", "lockfileVersion": 1, "requires": True, "dependencies": {
        name: {"version": version_in_lock(name), "resolved": LOCK[f"node_modules/{name}"]["resolved"], "integrity": LOCK[f"node_modules/{name}"]["integrity"], "dev": True}
        for name in ("clsx", "zustand")}}))
    lacks(folder, "PACKAGES_NOT_COMPARED", None, "npm 6", "npm install --ignore-scripts")
    case.good("web", "npm install --ignore-scripts", folder)
    need(spt(case, folder)[0].status == "ok", "with the old lockfile, after what the message says")

    def stops():
        """The lockfile of an app from elsewhere names a version that the image lacks."""
        shutil.rmtree(folder / "node_modules", ignore_errors=True)
        began = time.monotonic()
        reading, said = spt(case, folder, code=2)
        need(reading.failed == "INSTALL_FAILED" and "ENOTCACHED" in said, f"a version that is not there: {reading}\n{said[-2000:]}")
        return time.monotonic() - began

    asks(folder, clsx="*", zustand="*")
    written = json.loads((folder / lock).read_text())
    written["packages"][""]["devDependencies"] = {"clsx": "*", "zustand": "*"}
    written["packages"]["node_modules/clsx"].update(version="1.0.0", resolved="https://registry.npmjs.org/clsx/-/clsx-1.0.0.tgz", integrity="sha512-" + "A" * 86 + "==")
    (folder / lock).write_text(json.dumps(written))
    at_once("a lockfile with a version that is not there", stops)


def lockfile_of_another_program(case):
    """A fresh checkout, and the run after it. SPT installs with npm, which doesn't read that file."""
    folder = case.project("pnpm", {"devDependencies": {"clsx": "*"}})
    (folder / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
    for steps in (3, 2):
        reading, said = spt(case, folder)
        need("6 passed" in said and reading.lacks == {"PACKAGES_NOT_COMPARED": None} and len(reading.data["steps"]) == steps, f"{reading}")
    need(not (folder / "package-lock.json").exists(), "npm left a lockfile of its own")


def a_healthy_project_has_no_gap(case):
    """Workspaces, a folder, an archive, another name, a tag, Git, a peer that is left out, and an optional package for another system.
    After that the same project without its lockfile, where some of these can't be compared."""
    folder = case.project("healthy")
    for name, more in (("packages/a", {"dependencies": {"clsx": "*"}}), ("packages/b", {"dependencies": {"a": "*"}}), ("lib", {}), ("packed", {})):
        (folder / name).mkdir(parents=True)
        (folder / name / "package.json").write_text(json.dumps({"name": name.split("/")[-1], "version": "1.0.0", **more}))
    case.good("web", "cd packed && npm pack --silent && mv packed-1.0.0.tgz ..", folder)
    file = folder / "package.json"
    package = {**json.loads(file.read_text()), "workspaces": ["packages/*"], "optionalDependencies": {"fsevents": "*"},
               "devDependencies": {"lib": "file:lib", "packed": "file:packed-1.0.0.tgz", "other": "npm:clsx@*", "zustand": "latest", "vite": "^8.0.0", "alias": "npm:clsx@^2.0.0"}}
    file.write_text(json.dumps(package))
    case.good("web", "npm install --ignore-scripts", folder)
    reading, said = spt(case, folder)
    need(reading.status == "ok" and "6 passed" in said, f"with a lockfile: {reading}")
    # Without a lockfile, nothing says which copy of an archive or a tag is right, or why an optional package is missing.
    (folder / "package-lock.json").unlink()
    reading, said = spt(case, folder)
    need(reading.lacks == {"PACKAGES_NOT_COMPARED": 3} and "fsevents *" in said, f"without a lockfile: {reading}")
    # npm's own record does not count any more once a folder is younger. The Git package is only as npm leaves it, because nothing answers here.
    (folder / "node_modules/git").mkdir()
    (folder / "node_modules/git/package.json").write_text('{"name": "git", "version": "1.0.0"}')
    package["devDependencies"]["git"] = "github:example/git#main"
    file.write_text(json.dumps({**package, "peerDependencies": {"react": "*"}}))
    reading, _ = spt(case, folder)
    need(reading.status == "partial" and reading.lacks == {"PACKAGES_NOT_COMPARED": 4}, f"without npm's record: {reading}")


def a_run_without_a_test(case):
    folder = case.project("skipped")
    need(spt(case, folder, "--", "--reporter", "dot")[0].status == "ok", "with another reporter")
    (folder / "own.config.mjs").write_text((folder / "playwright.config.mjs").read_text())
    case.build(folder)
    need(spt(case, folder, "--", "--config", "own.config.mjs")[0].lacks == {"TESTS_NOT_COUNTED": None}, "with other settings")
    need(spt(case, folder, "--", "--list")[0].lacks == {"NO_TEST_RAN": None}, "a list of the tests is called a pass")
    for number, file in enumerate(sorted((folder / "e2e").iterdir())):
        file.write_text(file.read_text().replace('test("page"', 'test.skip("page"'))
        reading, said = spt(case, folder)
        need((reading.status, reading.data["passed"], reading.lacks) == (("ok", True, {}) if number < 2 else ("partial", False, {"NO_TEST_RAN": None})), f"{number}: {reading}")
    need("all 6 were skipped" in said, f"the reason is not on standard error:\n{said[-2000:]}")


def a_failed_test_leaves_its_picture(case):
    folder = case.project("failed", wrong=True)
    reading, said = spt(case, folder, code=1)
    need(reading.failed == "TESTS_FAILED" and "6 failed" in said, f"not 6 failed:\n{said[-2000:]}")
    need(len(list(Path(reading.data["results"]).rglob("*.png"))) == 6, "a failed test has no picture where the answer says")
    need(Path(reading.data["report"]).is_file(), "there is no report where the answer says")


def pages_that_run_already(case):
    """On the machine, in another container with a port, and in one without. In the last two the tests would start a page of their own otherwise."""
    folder = case.project("address")
    case.build(folder)
    shutil.move(folder / "dist", case.work / "served")
    (folder / "index.html").unlink()                    # So only the page behind the address can give the right answer.
    server = subprocess.Popen([sys.executable, "-m", "http.server", "--bind", "127.0.0.1", "--directory", str(case.work / "served"), "0"], stdout=subprocess.PIPE, text=True,
                              stderr=subprocess.DEVNULL, env={**os.environ, "PYTHONUNBUFFERED": "1"})
    name = f"spt-page-{os.getpid()}"
    serve = ["docker", "run", "-d", "--rm", "-v", f"{case.work / 'served'}:/dist:ro", "-w", "/"]
    # Not Vite: it refuses a name that its settings do not have.
    page = [case.images["bare"], "node", "-e", """require("http").createServer((asked, answer) => {
  const file = asked.url === "/" ? "/index.html" : asked.url;
  answer.setHeader("Content-Type", file.endsWith(".js") ? "text/javascript" : "text/html");
  require("fs").createReadStream("/dist" + file).on("error", () => answer.end()).pipe(answer);
}).listen(8000)"""]
    try:
        port = re.search(r"port (\d+)", server.stdout.readline())[1]
        need("6 passed" in spt(case, folder, "--address", f"http://localhost:{port}")[1], "a page on the machine")
        subprocess.run([*serve, "--name", name, "-p", "127.0.0.1::8000", *page], check=True, capture_output=True)
        port = subprocess.run(["docker", "port", name, "8000"], capture_output=True, text=True, check=True).stdout.split(":")[-1].strip()
        time.sleep(3)
        for address in (f"http://localhost:{port}", f"http://{name}:8000"):
            need("6 passed" in spt(case, folder, "--address", address)[1], f"a page in another container: {address}")
    finally:
        server.kill()
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def a_large_canvas(case):
    folder = case.project("canvas")
    for file in (folder / "e2e").iterdir():
        file.unlink()
    (folder / "e2e/canvas.spec.mjs").write_text("""import { test, expect } from "@playwright/test";
test("four canvases of 8000 by 8000", async ({ page }) => {
  await page.goto("/");
  const seen = await page.evaluate(() => ["red", "green", "blue", "gray"].map((color) => {
    const canvas = Object.assign(document.createElement("canvas"), { width: 8000, height: 8000 });
    const draw = canvas.getContext("2d");
    draw.fillStyle = color;
    draw.fillRect(0, 0, 8000, 8000);
    document.body.append(canvas);
    return draw.getImageData(7999, 7999, 1, 1).data.join();
  }));
  expect(seen).toEqual(["255,0,0,255", "0,128,0,255", "0,0,255,255", "128,128,128,255"]);
  expect((await page.screenshot({ fullPage: true })).length).toBeGreaterThan(100000);
});
""")
    need("2 passed" in spt(case, folder)[1], "a page with a large canvas")


# T6

def page_is_true(case):
    page = (ROOT / "docs/tasks/frontend-images.md").read_text()
    folder = case.work / "page"
    folder.mkdir()
    versions = {image: one_reader.read(case.good(image, "spt-frontend-version", folder).stdout).data["versions"] for image in case.images}
    rows = dict(re.findall(r"^\| (\w+) \| ([\d.]+) \|$", page, re.MULTILINE))
    need({name.lower(): version for name, version in rows.items()} == {name: version for name, version in versions["web"].items() if name != "spt"}, f"the page names {rows}")
    where = re.search(r"^## What is where\n(.*?)^## ", page, re.DOTALL | re.MULTILINE)[1]
    places = re.findall(r"^\| (.+?) \| (.*?`/.+?) \|$", where, re.MULTILINE)
    for _, place in places:
        path, named = re.search(r"`(/[^`]+)`", place)[1], re.search(r"which `(\w+)` names", place)
        case.good("web", f'test -d {path} && [ -n "$(ls {path})" ]' + (f' && [ "${named[1]}" = {path} ]' if named else ""), folder)
    need(len(places) == 5, f"{len(places)} places were checked, not 5")
    # The command for CI, as it stands on the page, with the settings that it names.
    command = re.search(r"```bash\n(.*?)```", page[page.index("## In CI"):], re.DOTALL)[1]
    project = case.project("ci", {"scripts": {"test": "vitest run", "build": "vite build"}, "devDependencies": {"vite": version_in_lock("vite")}})
    shutil.copy(ROOT / "examples/react-app/playwright.config.mjs", project)
    case.good("web", "npm install --ignore-scripts", project)
    command = command.replace("registry.internal/security-platform/spt-frontend:latest", case.images["web"])
    done = subprocess.run(["bash", "-ec", command], cwd=project, capture_output=True, text=True, timeout=300)
    need(done.returncode == 0 and "6 passed" in done.stdout, f"the command for CI: {done.returncode}\n{(done.stdout + done.stderr)[-2000:]}")


ELSEWHERE = {
    "package.json": """{
  "name": "board", "private": true, "type": "module",
  "scripts": { "build": "vite build", "test": "vitest run", "e2e": "playwright install && playwright test" },
  "dependencies": { "react": "^18.3.1", "react-dom": "^18.3.1" },
  "devDependencies": {
    "@playwright/test": "^1.48.0", "@vitejs/plugin-react": "^4.3.0", "autoprefixer": "^10.4.0", "jsdom": "^25.0.0",
    "postcss": "^8.4.0", "tailwindcss": "^3.4.0", "vite": "^5.4.0", "vitest": "^2.1.0"
  }
}
""",
    "index.html": '<!doctype html><title>Board</title><div id="root"></div><script type="module" src="/src/main.jsx"></script>\n',
    "src/main.jsx": 'import { createRoot } from "react-dom/client";\nimport "./index.css";\ncreateRoot(document.getElementById("root")).render(<h1 className="text-brand">Board</h1>);\n',
    "src/index.css": "@tailwind base;\n@tailwind components;\n@tailwind utilities;\n",
    "src/one.test.js": 'import { expect, test } from "vitest";\ntest("one", () => expect(1).toBe(1));\n',
    "e2e/board.spec.js": 'import { expect, test } from "@playwright/test";\ntest("board", async ({ page }) => {\n  await page.goto("/");\n'
                         '  await expect(page.locator("h1")).toHaveCSS("color", "rgb(51, 102, 170)");\n});\n',
    "postcss.config.js": "export default { plugins: { tailwindcss: {}, autoprefixer: {} } };\n",
    "tailwind.config.js": 'export default { content: ["./src/**/*.jsx"], theme: { extend: { colors: { brand: "#3366aa" } } } };\n',
    "vite.config.js": 'import react from "@vitejs/plugin-react";\nimport { defineConfig } from "vitest/config";\nexport default defineConfig({ plugins: [react()], test: { environment: "jsdom" } });\n',
    "playwright.config.js": 'export default {\n  testDir: "e2e",\n  projects: [\n    { name: "chromium", use: { channel: "chrome" } },\n    { name: "firefox", use: { browserName: "firefox" } },\n'
                            '    { name: "webkit", use: { browserName: "webkit" } },\n  ],\n};\n',
}


def an_app_from_elsewhere(case):
    """It stops where the guide says, with the words that the guide has, and passes after the repairs of the guide."""
    whole = (ROOT / "docs/tasks/frontend-develop.md").read_text()
    guide = whole[whole.index("## Bring an app"):whole.index("## Move an app")]
    repairs = dict(re.findall(r"^\| `([^`]+)` \| (.+) \|$", guide, re.MULTILINE))
    folder = case.work / "board"
    for name, text in ELSEWHERE.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)

    def stops(words, code=1, command="npm run build"):
        done = case.run("web", command, folder)
        need(done.returncode == code and words in done.said, f"{command} does not stop with {words}: {done.said[-2500:]}")
        return repairs.get(words, "")

    done = case.run("web", "npm install --ignore-scripts", folder)
    need(done.returncode and any(f"`{word}`" in guide and word in done.said for word in ("ETARGET", "ERESOLVE", "ENOTCACHED")), f"the old versions: {done.said[-2000:]}")
    web = re.search(r"```bash\n(app=.*?)```", whole, re.DOTALL)[1].replace("registry.internal/security-platform/spt-frontend:latest", case.images["web"])
    take = re.search(r"```bash\n(.*?)spt run web\n```", guide, re.DOTALL)[1]
    subprocess.run(["bash", "-ec", web + take], cwd=folder, check=True, stdin=subprocess.DEVNULL)
    package = json.loads((folder / "package.json").read_text())
    need({*package["dependencies"].values(), *package["devDependencies"].values()} == {"*"} and package["scripts"] == json.loads(ELSEWHERE["package.json"])["scripts"], f"the line of the guide left {package}")
    case.good("web", "npm install --ignore-scripts", folder)
    need("include: [" in stops("Playwright Test did not expect test() to be called here", command="npm test"), "no repair for the unit tests")
    told = stops("directly as a PostCSS plugin")
    for name in ("postcss.config.js", "tailwind.config.js"):
        need(name.partition(".js")[0] in told, f"the guide does not remove {name}")
        (folder / name).unlink()
    case.good("web", re.search(r"`web --network none \$image (npm install [^`]+)`", told)[1], folder)
    (folder / "src/index.css").write_text(f'{re.search(r"`(@import [^`]+)`", told)[1]}\n{re.search(r"`(@theme [^`]+)`", told)[1]}\n')
    inside = re.search(r"`test: (\{[^`]+\})`", repairs["Playwright Test did not expect test() to be called here"])[1].replace("{ts,tsx}", "{js,jsx}")
    (folder / "vite.config.js").write_text('import tailwindcss from "@tailwindcss/vite";\nimport react from "@vitejs/plugin-react";\nimport { defineConfig } from "vitest/config";\n'
                                           f"export default defineConfig({{ plugins: [react(), tailwindcss()], test: {inside} }});\n")
    case.good("web", "npm test && npm run build", folder)
    served = ('export default {\n', 'export default {\n  webServer: { command: "vite preview --port 4173", url: "http://localhost:4173" }, use: { baseURL: "http://localhost:4173" },\n')
    settings = folder / "playwright.config.js"
    settings.write_text(settings.read_text().replace(*served))
    stops("Failed to install browsers", command="npm run e2e")
    stops("Chromium distribution 'chrome' is not found", command="playwright test")
    need("Remove the project `webkit`" in next(text for words, text in repairs.items() if "webkit" in words) and "webkit-" in case.run("web", "playwright test", folder).said, "no word of webkit")
    settings.write_text(re.sub(r'channel: "chrome"', "", re.sub(r".*webkit.*\n", "", settings.read_text())))
    need("2 passed" in case.good("web", "playwright test", folder).stdout, "the repaired app")


REGISTRY = """const { createServer } = require("node:http");
const fs = require("node:fs");
createServer((asked, answer) => {
  const { pathname } = new URL(asked.url, "http://127.0.0.1:4873");
  const name = decodeURIComponent(pathname.slice(1));
  if (name === "-/ping") return setTimeout(() => answer.end("{}"), 6000); // Slower than SPT waits for it.
  if (name.endsWith(".tgz")) return answer.end(fs.readFileSync(`${__dirname}/${name}`));
  const known = ["vite", "own-thing", "@own/thing"].includes(name);
  answer.statusCode = known ? 200 : 404;
  const file = `${name.replace(/\\W/g, "")}.tgz`;
  answer.end(JSON.stringify({ name, "dist-tags": { latest: "0.0.7" }, versions: { "0.0.7": { name, version: "0.0.7", dist: { tarball: `http://127.0.0.1:4873/${file}` } } } }));
}).listen(4873);
"""


def a_registry_that_answers(case):
    """It is asked, and not the lists of the image, however npm learns of it. Each line passes with npm alone too."""
    folder = case.work / "registry"
    folder.mkdir()
    for name in ("vite", "own-thing", "@own/thing"):
        (folder / "package").mkdir(exist_ok=True)
        (folder / "package/package.json").write_text(json.dumps({"name": name, "version": "0.0.7"}))
        subprocess.run(["tar", "czf", re.sub(r"\W", "", name) + ".tgz", "package"], cwd=folder, check=True)
    (folder / "registry.cjs").write_text(REGISTRY)
    here = "http://127.0.0.1:4873/"
    ways = {  # name: (.npmrc, package.json, before npm, what npm is told, the package that comes)
        "npmrc": (f"registry={here}", None, "", "install vite", "vite"),
        "option": ("", {}, "", f"install own-thing --registry={here}", "own-thing"),
        "scope": (f"@own:registry={here}", {}, "", "install @own/thing", "@own/thing"),
        "alias": (f"registry=http://127.0.0.1:1/\n@own:registry={here}", {}, "", "install al@npm:@own/thing", "al"),
        "folder": (f"registry=http://127.0.0.1:1/\n@own:registry={here}", {}, "", "install --install-links ./packages/a", "@own/thing"),
        "scope-named": (f"@own:registry={here}", {"dependencies": {"@own/thing": "0.0.7"}}, "", "install", "@own/thing"),
        "proxy": (f"registry=http://registry.invalid/\nproxy={here}", {}, "", "install own-thing", "own-thing"),
        "no-proxy": (f"registry={here}", {}, "HTTPS_PROXY=http://127.0.0.1:1 HTTP_PROXY=http://127.0.0.1:1 NO_PROXY=127.0.0.1", "install own-thing", "own-thing"),
        "member": (f"registry={here}", {"workspaces": ["packages/a"]}, "cd packages/a;", "install own-thing", "own-thing"),
    }
    lines = ["node registry.cjs & until bash -c '</dev/tcp/127.0.0.1/4873' 2>/dev/null; do sleep 0.2; done"]
    for way, (npmrc, package, before, told, _) in ways.items():
        (folder / way / "packages/a").mkdir(parents=True)
        (folder / way / ".npmrc").write_text(npmrc + "\n")
        if package is not None:
            (folder / way / "package.json").write_text(json.dumps({"private": True, **package}))
        if "workspaces" in (package or {}):
            (folder / way / "packages/a/package.json").write_text('{"name": "a", "version": "1.0.0"}')
        if way == "folder":
            (folder / way / "packages/a/package.json").write_text('{"name": "a", "version": "1.0.0", "dependencies": {"@own/thing": "0.0.7"}}')
        lines.append(f"(cd {way}; {before} npm {told}) > {way}.log 2>&1")
    # On a busy machine SPT's question to a slow registry behind a proxy is stopped before it ends. Here it always is.
    lines.append("sed 's/LIMIT + 700/LIMIT - 400/' /opt/spt-frontend/programs/npm.cjs > early.cjs && ! cmp -s early.cjs /opt/spt-frontend/programs/npm.cjs"
                 " && cd proxy && rm -r node_modules package-lock.json && node ../early.cjs install own-thing > ../proxy.log 2>&1; cd ..")
    lines.append("cd npmrc && npm view vite version")
    # A cache of one's own is used as npm does it, and nothing is put there.
    lines.append(f"cd ../option && rm -r node_modules && export npm_config_cache=/tmp/own && npm cache add own-thing --registry={here} 2>/dev/null && find /tmp/own/_cacache -type f -print0 | sort -z | xargs -0 sha256sum > ../before")
    lines.append(f"npm install own-thing --prefer-offline --registry={here} >&2 && npm install own-thing --offline --registry={here} >&2; npm install react --offline >&2; find /tmp/own/_cacache -type f -print0 | sort -z | xargs -0 sha256sum > ../after")
    done = case.good("web", "\n".join(lines), folder)
    need((folder / "before").read_text() == (folder / "after").read_text() != "", "SPT wrote into a cache of one's own")
    need(done.stdout == "0.0.7\n", f"npm view: {done.said}")
    for way, (*_, name) in ways.items():
        came = folder / way / "node_modules" / name / "package.json"
        need(came.is_file() and json.loads(came.read_text())["version"] == "0.0.7", f"{way}: the registry was not asked\n{(folder / f'{way}.log').read_text()[-1500:]}")


def words_of_npm(case):
    """Without a registry: npm's other names of its commands, options with a value, a member of a workspace, and settings that name a registry that is away."""
    folder = case.work / "words"
    ways = {"in": "in react", "it": "it react", "isntall": "isntall react", "value": "install --fetch-retries 0 --cpu x64 --os linux react", "folder": "install -C sub react", "member": "install react",
            "away": "install react", "scope": "install @radix-ui/react-slot", "wrong": "install react"}
    for way in ways:
        (folder / way / "sub").mkdir(parents=True)
        (folder / way / "package.json").write_text(json.dumps({"private": True, "scripts": {"add": "npm config get offline", "test": "true"}, **({"workspaces": ["sub"]} if way == "member" else {})}))
        (folder / way / "sub/package.json").write_text('{"name": "sub", "version": "1.0.0"}')
    (folder / "away/.npmrc").write_text("registry=http://127.0.0.1:1/\n")
    (folder / "scope/.npmrc").write_text("@radix-ui:registry=http://127.0.0.1:1/\n")
    lines = [f"(cd {way}{'/sub' if way == 'member' else ''} && npm {told}) > {way}.log 2>&1 &" for way, told in ways.items()]
    said = case.good("web", "\n".join([*lines, "wait", "cd in && npm run --silent add"]), folder).stdout
    need(said == "false\n", f"a script with the name add runs in another way: {said}")
    for way in ways:
        name = "@radix-ui/react-slot" if way == "scope" else "react"
        need(any((folder / way / part / name).is_dir() for part in ("node_modules", "sub/node_modules")), f"{way}: {(folder / f'{way}.log').read_text()[-1500:]}")
    (folder / "wrong/.npmrc").write_text("registry=no address\n")
    done = case.run("web", "npm install zod; npm in left-pad", folder / "wrong")
    need("    at " not in done.stderr, f"a stack trace: {done.stderr[-1500:]}")
    for told in ("in left-pad", "view left-pad version", "pack left-pad", "install @emnapi/core"):
        def refused(told=told):
            done = case.run("web", f"npm {told}", folder / "in")
            need(done.returncode and ("Nothing was installed" in done.stderr) == (told[0] == "i") and "does not have" in done.stderr, f"npm {told}: ended with {done.returncode}:\n{done.said}")
            return done.seconds
        at_once(f"npm {told}", refused)


# More of T5

def other_projects(case):
    """What people have beside the usual: each needs a decision of the command."""
    def project(name, **more):
        folder = case.project(name, more or None)
        (folder / "playwright.config.mjs").unlink()
        return folder

    typescript = '''import { defineConfig, devices } from "@playwright/test";
export default defineConfig({ testDir: "e2e", outputDir: "out/pictures", reporter: [["html", { outputFolder: "out/report", open: "never" }], ["list"]],
  projects: [{ name: "one", use: { ...devices["Desktop Firefox"] } }] });\n'''
    # Settings in TypeScript, in a project that says nothing of modules. With places of its own for what comes out.
    for name in ("nothing", "only"):
        folder = project(name)
        if name == "only":
            case.own(folder, "playwright", "playwright-core")
        (folder / "playwright.config.ts").write_text(typescript)
        reading, said = spt(case, folder)
        need("3 passed" in said and reading.data["report"] == str(folder / "out/report/index.html") and reading.data["results"] == str(folder / "out/pictures"), f"{name}: {reading.data}\n{said[-2000:]}")
    # An earlier report is not the one of a run that did not begin.
    (folder / "playwright-report").mkdir()
    (folder / "playwright-report/index.html").write_text("old")
    (folder / "playwright.config.ts").write_text("export default {")
    reading, _ = spt(case, folder, code=1)
    need(reading.data["report"] is None and reading.data["results"] is None, f"an old report is named: {reading.data}")
    # A sample whose tests open a file and need no server.
    sample = case.work / "sample"
    shutil.copytree(ROOT / "examples/browser-tests", sample)
    need("2 passed" in spt(case, sample)[1], "the sample without a server")
    # Vite's page can be in another folder, which only its settings name.
    folder = project("elsewhere", scripts={"build": "vite build"})
    (folder / "web").mkdir()
    for name in ("index.html", "main.js", "twice.js"):
        shutil.move(folder / name, folder / "web" / name)
    (folder / "vite.config.mjs").write_text('export default { root: "web" };\n')
    need("6 passed" in spt(case, folder)[1], "a page that is built in another folder")
    # Settings that only Vitest needs, nothing to build, and a test that opens no page.
    folder = project("no-page")
    for name in ("index.html", "e2e/a.spec.cjs", "e2e/b.spec.mjs"):
        (folder / name).unlink()
    (folder / "e2e/c.spec.ts").write_text('import { test, expect } from "@playwright/test";\ntest("none", async ({ page }) => expect(page.url()).toBe("about:blank"));\n')
    need("2 passed" in spt(case, folder)[1], "tests without a page")
    # Leftovers in node_modules are no install, and the root of a workspace needs one. Its folder has a colon and a space.
    for name, more in {"left over": {"dependencies": {"react": "*"}}, "root: a, b": {"workspaces": ["packages/a"]}}.items():
        folder = project(name, **more)
        (folder / "node_modules/.vite").mkdir(parents=True)
        (folder / "packages/a").mkdir(parents=True)
        (folder / "packages/a/package.json").write_text('{"name": "a", "version": "1.0.0", "dependencies": {"react": "*"}}')
        (folder / "main.js").write_text('import { version } from "react";\nif (version) document.querySelector("#x").textContent = "got 4";\n')
        reading, said = spt(case, folder)
        need("6 passed" in said and len(reading.data["steps"]) == 3, f"{name}: {said[-2000:]}")


def its_program_is_elsewhere(case):
    """The project has Playwright, but not where npm usually puts it."""
    folder = case.own(case.project("nested"), "@playwright/test", "playwright", "playwright-core")
    inner = folder / "node_modules/@playwright/test/node_modules"
    inner.mkdir()
    for name in ("playwright", "playwright-core"):
        shutil.move(folder / "node_modules" / name, inner / name)
    program = folder / "node_modules/.bin/playwright"
    program.unlink()
    program.symlink_to("../@playwright/test/cli.js")
    case.build(folder)
    need(f"Playwright {HERE} of the project" in case.browser_tests(folder, "command").stderr, "the version is not named")


def small_and_fitting(case):
    """What the tools may take, and two versions that don't fit are told apart by what they say."""
    folder = case.work / "small"
    folder.mkdir()
    for image in ("bare", "web"):
        tools, lists = map(int, re.findall(r"^\d+", case.good(image, "du -sk /node_modules /opt/spt-frontend/lists.json", folder).stdout, re.MULTILINE))
        need(tools <= 75 * 1024 and lists <= 5 * 1024, f"{image}: tools {tools} kB, lists {lists} kB")
        print(f"  {image}: tools {tools / 1024:.0f} MB, lists {lists / 1024:.1f} MB", flush=True)
    planted = """echo >> /opt/spt-frontend/package/package-lock.json
spt-frontend-version --write other && spt-frontend-version"""
    other = subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "0", case.images["web"], "sh", "-c", planted], capture_output=True, text=True, check=True).stdout
    need(json.loads(other)["data"]["fits"] != json.loads(case.good("web", "spt-frontend-version", folder).stdout)["data"]["fits"], "a pair that does not fit looks as if it did")


CASES = {name.__name__: name for name in (
    nothing_installed, a_wrong_expectation_fails, own_complete_runner, only_playwright, imports_from_playwright, own_older_runner, another_version_named,
    lockfile_differs, own_vite_and_vitest, each_package_by_name, into_other_folders, a_container_that_is_read_only, absent_is_refused, versions, quiet_start, one_command, one_script, an_app_from_elsewhere, packages_older_than_the_lockfile, packages_that_package_json_asks_for,
    lockfile_of_another_program, a_healthy_project_has_no_gap, a_run_without_a_test, a_failed_test_leaves_its_picture, pages_that_run_already, a_large_canvas,
    page_is_true, a_registry_that_answers, words_of_npm, other_projects, its_program_is_elsewhere, small_and_fitting,
    a_build_without_browsers)}


def main():
    web, bare, *wanted = sys.argv[1:]
    failed = []

    def one(name):
        begin = time.monotonic()
        work = Path(tempfile.mkdtemp(prefix=f"spt-tools-{name}-", dir=os.environ.get("RUNNER_TEMP")))
        try:
            CASES[name](Case({"web": web, "bare": bare}, work))
            result = "passed"
        except (AssertionError, one_reader.Unreadable, KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
            failed.append(name)
            result = f"FAILED: {type(error).__name__}: {error}"
        finally:
            shutil.rmtree(work, ignore_errors=True)
        print(f"{name}: {result} ({time.monotonic() - begin:.0f} s)", flush=True)

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(one, wanted or CASES))
    print(f"{len(failed)} of {len(wanted or CASES)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
