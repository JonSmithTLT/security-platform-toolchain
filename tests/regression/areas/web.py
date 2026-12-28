"""The two frontend images: a React app is installed, checked, tested and built without a network, and then opened in both browsers."""

import re
import shutil

import job

ROOM = ["-e", "HOME=/tmp", "--shm-size=256m"]
STEPS = (("install", "npm ci --offline --ignore-scripts"), ("types", "npm run typecheck"), ("lint", "npm run lint"),
         ("format", "npx prettier --check --print-width 110 ."), ("unit tests", "npm test"), ("build", "npm run build"))
COLOR = re.compile(r"\x1b\[[0-9;]*m")


def web(kit):
    app = kit.work / "app"
    shutil.copytree(kit.input("examples/react-app"), app)
    for name in ("package.json", "package-lock.json"):
        shutil.copy(kit.input(f"examples/frontend-packages/{name}"), app)
    node, browser = kit.image("frontend-node-toolchain"), kit.image("frontend-browser")
    place = {"mounts": [(app, app)], "options": ["-w", app, *ROOM], "codes": None}
    ended, said = {}, ""
    for step, command in STEPS:
        done = job.run(node, "bash", "-c", command, **place)
        ended[step], text = done["code"], COLOR.sub("", done["out"] + done["err"])
        said += text
        kit.measure(step, done)
        if step == "unit tests":
            kit.fact("unit tests", re.findall(r"Tests +(.+)", text))
    kit.fact("steps", ended)
    kit.score("steps", [sum(code == 0 for code in ended.values()), len(STEPS)])
    built = {path.relative_to(app / "dist").as_posix(): job.digest(path.read_bytes().decode("latin-1")) for path in (app / "dist").rglob("*") if path.is_file()}
    kit.lines("built files", {f"{name} {value}" for name, value in built.items()})
    done = job.run(browser, "npx", "playwright", "test", "--reporter=list", **place)
    text = COLOR.sub("", done["out"])
    shown = {re.sub(r" \([\d.]+m?s\)$", "", line.strip()) for line in text.splitlines() if re.match(r" +(ok|✓|x|✘|-) ", line)}
    # The order of the tests depends on the machine, and so does their number at the front.
    kit.lines("browser tests", {re.sub(r"^(\S+) +\d+ ", r"\1 ", line) for line in shown}, extra={"exit_code": done["code"]})
    kit.score("browser tests", [int((re.search(r"(\d+) passed", text) or [0, 0])[1]), 4])
    kit.measure("browser tests", done)
    # The tests must also notice an app whose styles are missing.
    config = app / "vite.config.mts"
    config.write_text(re.sub(r".*import tailwindcss.*\n", "", config.read_text()).replace(", tailwindcss()", ""))
    job.run(node, "bash", "-c", "npm run build", **place)
    done = job.run(browser, "npx", "playwright", "test", "--reporter=list", "--grep", "Tailwind", **place)
    kit.fact("missing styles", {"exit_code": done["code"], "failed": (re.search(r"(\d+) failed", done["out"]) or [0, "0"])[1]})
    check = job.run(browser, "node", "/check.cjs", mounts=[(app, app), (kit.input("examples/frontend-browser-smoke/check.cjs"), "/check.cjs:ro")],
                    options=["-w", app, *ROOM], codes=None)
    kit.lines("browsers", set(check["out"].splitlines()), extra={"exit_code": check["code"]})


PARTS = {"web": web}
