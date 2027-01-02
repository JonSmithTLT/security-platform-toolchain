"""The frontend image, by the two names that it had before 2.2.1, so that every version can be asked. Two React apps are installed, checked, tested and built without a network, and then opened in both browsers."""

import json
import re
import shutil

import job
from areas import bugs

ROOM = ["-e", "HOME=/tmp", "--shm-size=256m"]
STEPS = (("install", "npm ci --offline --ignore-scripts"), ("types", "npm run typecheck"), ("lint", "npm run lint"),
         ("format", "npx prettier --check --print-width 110 ."), ("unit tests", "npm test"), ("build", "npm run build"))
COLOR = re.compile(r"\x1b\[[0-9;]*m")


def app_from(kit, example):
    """A copy of an example, and where its steps run."""
    app = kit.work / "app"
    shutil.copytree(kit.input(f"examples/{example}"), app)
    return app, {"mounts": [(app, app)], "options": ["-w", app, *ROOM], "codes": None}


def steps(kit, place):
    ended = {}
    for step, command in STEPS:
        done = job.run(kit.image("frontend-node-toolchain"), "bash", "-c", command, **place)
        ended[step] = done["code"]
        kit.measure(step, done)
        if step == "unit tests":
            kit.fact("unit tests", re.findall(r"Tests +(.+)", COLOR.sub("", done["out"] + done["err"])))
    kit.fact("steps", ended)
    kit.score("steps", [sum(code == 0 for code in ended.values()), len(STEPS)])


def browser_tests(kit, place, right, name="browser tests"):
    """Which tests passed. `right` is how many there are in both browsers together. Each part needs its own name for the file with the lines."""
    done = job.run(kit.image("frontend-browser"), "npx", "playwright", "test", "--reporter=list", **place)
    text = COLOR.sub("", done["out"])
    shown = {re.sub(r" \([\d.]+m?s\)$", "", line.strip()) for line in text.splitlines() if re.match(r" +(ok|✓|x|✘|-) ", line)}
    # The order of the tests depends on the machine, and so does their number at the front.
    kit.lines(name, {re.sub(r"^(\S+) +\d+ ", r"\1 ", line) for line in shown}, extra={"exit_code": done["code"]})
    kit.score(name, [int((re.search(r"(\d+) passed", text) or [0, 0])[1]), right])
    kit.measure(name, done)


def broken(kit, place, tests):
    """The app was broken on purpose, so these tests must fail."""
    built = job.run(kit.image("frontend-node-toolchain"), "bash", "-c", "npm run build", **place)
    done = job.run(kit.image("frontend-browser"), "npx", "playwright", "test", "--reporter=list", "--grep", tests, **place)
    return built["code"], {"exit_code": done["code"], "failed": (re.search(r"(\d+) failed", done["out"]) or [0, "0"])[1]}


def web(kit):
    app, place = app_from(kit, "react-app")
    # The versions of 1.0, which every image keeps.
    for name in ("package.json", "package-lock.json"):
        shutil.copy(kit.input(f"examples/frontend-packages/{name}"), app)
    steps(kit, place)
    built = {path.relative_to(app / "dist").as_posix(): job.digest(path.read_bytes().decode("latin-1")) for path in (app / "dist").rglob("*") if path.is_file()}
    kit.lines("built files", {f"{name} {value}" for name, value in built.items()})
    browser_tests(kit, place, 4)
    # The tests must also notice an app whose styles are missing.
    config = app / "vite.config.mts"
    config.write_text(re.sub(r".*import tailwindcss.*\n", "", config.read_text()).replace(", tailwindcss()", ""))
    kit.fact("missing styles", broken(kit, place, "Tailwind")[1])
    check = job.run(kit.image("frontend-browser"), "node", "/check.cjs", mounts=[(app, app), (kit.input("examples/frontend-browser-smoke/check.cjs"), "/check.cjs:ro")],
                    options=["-w", app, *ROOM], codes=None)
    kit.lines("browsers", set(check["out"].splitlines()), extra={"exit_code": check["code"]})


def evidence(kit):
    """A graph, C code, two versions of it, and a note. The tests of the app know each answer, and the numbers are those of its release."""
    if not kit.has("2.1"):
        return
    requirements = {"steps": "2.1-4", "unit tests": "2.1-2", "evidence tests": "2.1-1 to 2.1-4", "lines not compared first": "2.1-2"}
    kit.about.update({name: {"since": "2.1", "requirement": number} for name, number in requirements.items()})
    app, place = app_from(kit, "evidence-app")
    # The current versions of this image. It does not keep those of an earlier 2.x.
    job.run(kit.image("frontend-node-toolchain"), "bash", "-c", "cp /opt/spt-frontend/package/package{,-lock}.json .", **{**place, "codes": (0,)})
    steps(kit, place)
    browser_tests(kit, place, 104, "evidence tests")
    # The tests must also notice a comparison that marks more than the planted lines, as CodeMirror's own does in a long file.
    source = app / "src/line-diff.ts"
    text = source.read_text()
    changed = text.replace("if (numbers.size > 0xd800) return", "return presentableDiff(a, b, { scanLimit: 500 });\n  if (numbers.size > 0xd800) return")
    if changed == text:
        raise job.Failed("line-diff.ts has no place to break")
    source.write_text(changed)
    code, ended = broken(kit, place, "marks exactly the planted lines")
    kit.fact("lines not compared first", {"build": code, **ended})
    kit.score("lines not compared first", [int(ended["failed"]), 2])


PAGE = """<!doctype html>
<title>Twice</title>
<h1 id="twice"></h1><p id="react"></p>
<script type="module">
  import { version } from "react";
  document.querySelector("#twice").textContent = 2 * 21;
  document.querySelector("#react").textContent = version;
</script>
"""
TESTS = """import { expect, test } from "@playwright/test";

test("calculates", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#twice")).toHaveText("42");
});
test("shows a version", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#react")).toHaveText(/^[0-9]+[.]/);
});
"""
OLD = "1.0.0"


def one_command(kit):
    """`spt browser-tests` for a small page with one package: as it is, with one wrong test, and with an older package than its lockfile names."""
    if not kit.has("2.1.1"):
        return
    kit.about["one command"] = {"since": "2.1.1"}
    app = kit.work / "twice"
    app.mkdir()
    (app / "index.html").write_text(PAGE)
    test = app / "page.spec.mjs"
    test.write_text(TESTS)
    (app / "package.json").write_text(json.dumps({"private": True, "dependencies": {"react": "*"}}))
    # It makes the lockfile, with the version that the image has.
    job.run(kit.image("frontend-node-toolchain"), "npm", "install", "--offline", "--ignore-scripts", mounts=[(app, app)], options=["-w", app, *ROOM])
    names = {f"SPT_FRONTEND_{kind}_IMAGE": kit.image(f"frontend-{name}") for kind, name in (("NODE", "node-toolchain"), ("BROWSER", "browser"))}
    names["SPT_FRONTEND_IMAGE"] = kit.image("frontend-browser")   # Since 2.2.1
    found = {}

    def ask(name):
        begin = kit.clock()
        done = bugs.start(kit, "scripts/spt", "browser-tests", "--json", app, codes=(0, 1, 2), names=names)
        kit.measure(name, {"seconds": round(kit.clock() - begin, 1)})
        reply, said = job.answer(done.stdout), COLOR.sub("", done.stderr)
        # Two tests in two browsers. Playwright itself says how many passed.
        found[name] = {"exit_code": done.returncode, "status": reply["status"], "error": reply["error"], "gaps": sorted(reply["gaps"]), "passed": reply["data"].get("passed"),
                       "tests": {word: int((re.search(rf"^ *(\d+) {word}", said, re.MULTILINE) or [0, 0])[1]) for word in ("passed", "failed")}}
        return reply

    ask("passing")
    test.write_text(TESTS.replace('"42"', '"43"'))
    ask("failing")
    test.write_text(TESTS)
    # As after an update of the project: the lockfile is newer than what is installed. Each file of the package says the older version.
    new = json.loads((app / "node_modules/react/package.json").read_text())["version"]
    record = app / "node_modules/.package-lock.json"
    for file in [record, *(app / "node_modules/react").rglob("*")]:
        if file.is_file():
            file.write_text(file.read_text().replace(new, OLD))
    reply = ask("old packages")
    said = " ".join(reply["said"])
    found["old packages"] |= {"names the package": "react" in said, "names both versions": new in said and OLD in said, "left as it was": OLD in record.read_text()}
    kit.fact("one command", found)
    right = {
        "passing": {"exit_code": 0, "status": "ok", "error": None, "gaps": [], "passed": True, "tests": {"passed": 4, "failed": 0}},
        "failing": {"exit_code": 1, "status": "error", "error": "TESTS_FAILED", "gaps": [], "passed": False, "tests": {"passed": 2, "failed": 2}},
        # The tests pass, but with another package than the project asks for. So the answer must not be ok.
        "old packages": {"exit_code": 0, "status": "partial", "error": None, "gaps": ["OTHER_PACKAGES"], "passed": True, "tests": {"passed": 4, "failed": 0},
                         "names the package": True, "names both versions": True, "left as it was": True}}
    checks = [found[name][key] == value for name, about in right.items() for key, value in about.items()]
    kit.score("one command", [sum(checks), len(checks)])


PARTS = {"web": web, "web-evidence": evidence, "web-one-command": one_command}
