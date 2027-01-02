#!/usr/bin/env python3
"""Run the examples in the help of the commands that need an image, as they are written, and compare what they say with known right answers.

    qualify_help.py native protocol reader scanners tools runs web

Run it as an ordinary user. Each part needs its images under the names that SPT gives them. All projects here are made up, with planted bugs.
The unit test of the help does the same for the commands that need no image, and checks that each example is in ROWS or has another check.
"""

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests")]
from containers.terminal import Terminal  # noqa: E402

LIST = tomllib.loads((ROOT / "tests/commands.toml").read_text(encoding="utf-8"))
REGISTRY = "registry.internal/security-platform/spt-"
SUBCOMMANDS = {"run": ("build", "web", "command", "scan", "fuzz", "replay", "export", "list", "show", "ticket", "stop", "compare", "which", "again build 1")}
# What the two sides of a server say to each other first.
HELLO = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "check", "version": "1"}}},
         {"jsonrpc": "2.0", "method": "notifications/initialized"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
KEEP, UNTIL, SERVER, BACKGROUND = "keep", "until", "server", "background"
# {part: [(the example, what it has to say, and how it runs)]}, in an order where each finds what the ones before it made.
#   UNTIL, text        in a terminal. After this text it gets Ctrl+C
#   BACKGROUND, text   beside the next ones, which end it. It goes on after this text
#   SERVER             it gets HELLO on standard input
ROWS = {
    "native": [
        ("native-rocky8 build -- ./build.sh", ["everything is built"]),
        ("native-rocky8 build -- record-compile-commands make -B", ["compile_commands.json"]),
        ("native-rocky8 build -- spt-fuzz-package --target reader-fuzz --output fuzz-package", ["fuzz-package"]),
        ("native-rocky8 debug --expect-tests 1", ['"status": "ok"']),
        ("native-rocky8 analyze-source", ['"data_schema": "spt.source-analysis/1"']),
        ("qa-native doctor", ['"data_schema": "spt.installed-tools/1"', '"status": "ok"']),
        ("qa-native fixtures --mode deduplicate --input seeds", ['"output_file_count": 2']),
        ("qa-native fixtures --mode merge --input seeds --input crashes", ['"output_file_count": 4']),
        ("qa-native fixtures --mode minimise --input seeds --package fuzz-package", ['"status": "ok"']),
        ("qa-native replay --package fuzz-package --cases crashes", ["reader.c:9", "out-of-bounds"]),
        ("qa-native replay --target reader --cases crashes --valgrind", ["reader.c:9"]),
        ("qa-native triage-log --log crash.log", ["reader.c:9", "heap-buffer-overflow"]),
        ("qa-native triage-log --log crash.log --binary reader-asan --input crashes/one", ["reader.c:9", "heap-buffer-overflow"]),
        ("qa-native fuzz --package fuzz-package --corpus seeds --state-dir /state", ["reader.c:9", "Ctrl+C"], UNTIL, "NEW CRASH"),
        ("qa-native fuzz --package fuzz-package --state-dir /state --resume --timeout 10m", ["Earlier jobs of this campaign"], UNTIL, "No dashboard", "| "),
        ("qa-native fuzz --build-source harness.c --allow-default-seed --timeout 1m", ["harness.c:7"]),
        ("spt reachability --cases crashes --run './reader {input}'", ["crash"]),
        ("spt reachability --cases crashes --run 'cp {input} {dir}/one.bin && ./reader {dir}/one.bin' --program reader", ["crash"]),
        ("spt find-fix --cases crashes --bad v1.0 --build build.sh --build-image registry.internal/security-platform/spt-native-rocky8:latest", ["Check the length of a name"]),
        ("spt find-fix --cases crashes --bad v1.0 --build build.sh --build-image registry.internal/security-platform/spt-native-rocky8:latest --releases 'v*' --only-versions", ["v1.1"]),
    ],
    "protocol": [
        ("qa-protocol doctor", ['"data_schema": "spt.installed-tools/1"', '"status": "ok"']),
        ("qa-protocol run --builtin-benign --max-cases 20", ['"status": "ok"', "Findings: 1"]),
        ("qa-protocol run --campaign /opt/spt/examples/qa/protocol/campaign_template.py --target-script /opt/spt/examples/qa/protocol/stateful_target.py --timeout 20", ["Findings: 1"]),
        ("qa-protocol run --campaign campaign.py --target-script server.py --timeout 20", ["Findings: 1"]),
        ("qa-protocol records --file /job/results/protocol-fuzzing/raw/segments/cases.spr", ['"case"']),
        ("python3.12 qa_protocol_target.py run --campaign campaign.py --port 9000 --timeout 30 --state-dir state -- docker run our-server:latest", ["Findings: 1"]),
        ("python3.12 qa_protocol_target.py run --campaign campaign.py --port 9000 --timeout 30 -- docker run our-server:latest", ["Findings: 1"]),
        ("python3.12 qa_protocol_target.py replay -- docker run our-server:latest", ["3 of 3"]),
        ("python3.12 qa_protocol_target.py cleanup", [""]),
    ],
    "reader": [
        ("ghidra-reader version", ['"data_schema": "spt.reader-version/1"']),
        ("ghidra-reader doctor", ['"data_schema": "spt.reader-doctor/1"', '"status": "ok"']),
        ("ghidra-reader describe /sample/rev", ["x86"]),
        ("ghidra-reader export-verbose /sample/rev --output /artifacts/rev", ["--resume"], UNTIL, "Exported by"),
        ("ghidra-reader export-verbose /sample/rev --output /artifacts/rev --resume", ['"data_schema": "spt.program-export/1"', ("results/rev/manifest.json", '"records"')]),
        ("ghidra-reader export-verbose --output /artifacts/rev --fill-gaps --function-timeout 20m", ["ALREADY_COMPLETE", "functions have C that seems whole"]),
        ("ghidra-reader check-export /artifacts/rev", ['"data_schema": "spt.export-check/1"', "C seems whole"]),
        ("ghidra-reader check-export /artifacts/rev --program /sample/rev", ['"data_schema": "spt.export-check/1"', "C seems whole"]),
        ("ghidra-reader analyze /sample/rev --output /artifacts", ['"function_count": ']),
        ("ghidra-reader analyze /sample/rev --output /artifacts --project-dir /project", ['"function_count": ', '"persistent_local_project"']),
        ("ghidra-reader run-script /sample/rev --output /artifacts --script-dir /sample/scripts --post-script Count.java", ['"post_script": "Count.java"', ("results/raw/analyzeHeadless.log", "It has ")]),
        ("ghidra-reader mcp --local-project /project", ['"find_field"'], SERVER),
        ("ghidra-reader headless --project-dir /project", [], BACKGROUND, "8089"),
        ("ghidra-reader bridge --auth-token-file /run/token", ['"tools"'], SERVER),
        ("spt run export rev", ["export 1"]),
        ("spt run export rev --time 12h", ["export"]),
    ],
    "scanners": [
        ("scanners run-secrets", ['"data_schema": "spt.secret-scan/1"', '"status": "ok"']),
        ("scanners run-secrets --help", ["Settings"]),
        ("scanners run-sbom", [("results/sbom/sbom.cyclonedx.json", "left-pad")]),
        ("-e TARGET_REPO=docker-archive:/workspace/my-image.tar scanners run-sbom", ['"status": "ok"', ("results/sbom/sbom.cyclonedx.json", "right-pad")]),
        ("spt run scan", ["scan 1"]),
    ],
    "tools": [
        ("python3.12 check_runtime_mounts.py --engine docker --mode host --parent . registry.internal/security-platform/spt-tools-base:latest", ['"status": "ok"']),
        ("python3.12 image_config_id.py < my-image.tar", ["sha256:"]),
    ],
    "runs": [
        ("spt run build", ["build 1"]),
        ("spt run build --compiler gcc16", ["build 2"]),
        ("spt run build -- make release", ["build 3"]),
        ("spt run list", ["build 1", "build 2", "build 3"]),
        ("spt run show build 1", ["build 1"]),
        ("spt run compare build 1 build 2", ["ompiler"]),
        ("spt run which reader", ["build 1"]),
        ("spt run again build 1", ["build 4"]),
        ("spt run fuzz reader --time 10m", ["reader.c:9"], UNTIL, "NEW CRASH"),
        ("spt run fuzz --cores all", ["reader.c:9"], UNTIL, "RUNNING", "NEW CRASH"),
        ("spt run replay", ["reader.c:9"]),
        ("spt run replay fuzz 1", ["reader.c:9"]),
        ("spt run show fuzz", ["fuzz 1.2"]),
        ("spt run ticket", ["out-of-bounds in tag"]),
        ("spt run ticket fuzz 1", ["out-of-bounds in tag"]),
        ("spt run fuzz --inputs seeds --time 30m", [], BACKGROUND, "Fuzzing"),
        ("spt run stop", ["Ending fuzz 1.3", "It was stopped"]),
    ],
    "web": [
        ("spt run web --live", [], BACKGROUND, "http://127.0.0.1:"),
        ("spt run stop web 1", ["web 1"]),
        ("spt run web", ["web 2"]),
        ("spt run npm run lint", ["main.js is right", "npm run lint ended with 0"]),
        ("spt run ./check.sh", ["main.js is right", "pass 1", "./check.sh ended with 0"]),
        ("spt run 'npm ci && npm test'", ["up to date", "pass 1", "ended with 0"]),
    ],
}
# Without the vulnerability data, a scan does the rest. Without the commits, find-fix has only a part of the answer.
EXIT = {"spt run scan": 20, "spt find-fix --cases crashes --bad v1.0 --build build.sh --build-image registry.internal/security-platform/spt-native-rocky8:latest --releases 'v*' --only-versions": 3}

READER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int tag(const unsigned char *data, size_t size) {
    char *name = malloc(8);
    int got = 0;
    if (size > 2 && data[0] == 'T') {
        /* The planted bug: nothing compares the length with 8. */
        memset(name, data[2], data[1]);
        got = name[0];
    }
    free(name);
    return got;
}
int main(int argc, char **argv) {
    unsigned char data[256];
    FILE *in = argc > 1 ? fopen(argv[1], "rb") : stdin;
    if (in == NULL)
        return 2;
    printf("%d\\n", tag(data, fread(data, 1, sizeof data, in)));
    return 0;
}
"""
HARNESS = """#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *four = calloc(4, 1);
    if (size > 2 && data[0] == 'H' && data[1] == 'i')
        four[size + 2] = 1;
    free(four);
    return 0;
}
"""
BUILD = """#!/bin/sh
set -e
gcc -g -O0 reader.c -o reader
gcc -g -O1 reader.c -o rev
gcc -g -O1 -fsanitize=address reader.c -o reader-asan
afl-gcc-fast -g -O1 -fsanitize=address reader.c -o reader-fuzz
echo everything is built
"""
CMAKE = """cmake_minimum_required(VERSION 3.20)
project(sample C)
add_compile_options(-g)
add_executable(reader reader.c)
enable_testing()
add_test(NAME reads COMMAND reader ${CMAKE_SOURCE_DIR}/seeds/one)
"""
PRESETS = {"version": 3, "configurePresets": [{"name": "debug", "generator": "Ninja", "binaryDir": "${sourceDir}/build/debug", "cacheVariables": {"CMAKE_BUILD_TYPE": "Debug"}}],
           "buildPresets": [{"name": "debug", "configurePreset": "debug"}], "testPresets": [{"name": "debug", "configurePreset": "debug"}]}
COUNT = """import ghidra.app.script.GhidraScript;
public class Count extends GhidraScript {
    public void run() { println("It has " + currentProgram.getFunctionManager().getFunctionCount() + " functions"); }
}
"""


def need(condition, what):
    if not condition:
        raise SystemExit(f"FAILED: {what}")


def seen(name, *words):
    """The examples in the help of a command and of its subcommands."""
    done = subprocess.run([sys.executable, "-B", ROOT / "tests/help/seen.py", str(ROOT / name) if "/" in name else name, *words], cwd=ROOT, capture_output=True, text=True, timeout=60)
    need(done.returncode == 0, f"{name} {words}: {done.stderr[-2000:]}")
    about = json.loads(done.stdout)
    return [*(call for call, _ in about["calls"]), *(call for command in about["commands"] for call in seen(name, *words, command))]


def printed(text):
    """The examples in a help that is a text: what stands below the line about each, or beside it."""
    text = text.partition("\nMost often\n")[2].partition("\n\n")[0]
    for block in re.split(r"^  (?! )", text, flags=re.M)[1:]:
        line, _, call = block.partition("\n")
        yield call.strip() or line.partition("    ")[0]


def by_hand():
    for name, where in LIST["by_hand"].items():
        if where == "image":
            path = ROOT / name
            line = ["docker", "run", "--rm", "--network", "none", f"{REGISTRY}scanners:latest", path.stem] if "scanners" in name else [sys.executable, "-B", path]
            done = subprocess.run([*line, "--help"], cwd=ROOT, capture_output=True, text=True, timeout=60)
            need(done.returncode == 0, f"{name}: {done.stderr[-2000:]}")
            yield from printed(done.stdout)


def short(call):
    """An example without what docker run needs, and without SPT's folders."""
    call = re.sub(r"(python3\.12 )(?:commands|scripts)/", r"\1", re.sub(r"\s*\\?\n\s*", " ", call).replace(f"{ROOT}/", ""))
    return re.sub(rf"^(?:mkdir|docker) .*?( -e \S+)? {re.escape(REGISTRY)}(\S+?):latest ", r"\1 \2 ", call).strip()


def examples():
    """{the short form: the example} of every command that needs an image."""
    named = [(name, *words.split()) for name, where in LIST["typed"].items() if where == "image"
             for words in (SUBCOMMANDS["run"] if name == "scripts/run.py" else ("",))]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        return {short(call): call for calls in pool.map(lambda one: seen(*one), named) for call in calls}


def elsewhere(example):
    words = example.split()
    return LIST["elsewhere"].get(words[1]) if words[0] in ("ghidra-reader", "python3.12") else None


class Place:
    def __init__(self, work):
        self.work, self.home, self.examples, self.running = work, work / "home", examples(), []
        self.wrong = []
        self.home.mkdir()
        (work / "bin").mkdir()
        (work / "bin/spt").write_text(f'#!/bin/sh\nexec python3.12 -I -B "{ROOT}/scripts/spt" "$@"\n')
        (work / "bin/spt").chmod(0o755)
        os.environ.update(DOCKER_CONFIG=os.environ.get("DOCKER_CONFIG") or str(Path.home() / ".docker"), HOME=str(self.home), PATH=f"{work / 'bin'}:{os.environ['PATH']}")

    def project(self, name="reader"):
        folder = self.work / name
        files = {"reader.c": READER, "harness.c": HARNESS, "build.sh": BUILD, "CMakeLists.txt": CMAKE, "CMakePresets.json": json.dumps(PRESETS), "scripts/Count.java": COUNT,
                 "Makefile": "all release: reader\nreader: reader.c\n\tgcc -g reader.c -o reader\n.PHONY: all release\n",
                 "seeds/one": b"T\1a", "seeds/same": b"T\1a", "seeds/two": b"Lxy", "crashes/one": b"T\xffa"}
        for path, text in files.items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_bytes(text if isinstance(text, bytes) else text.encode())
        (folder / "build.sh").chmod(0o755)
        for words in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-qm", "one"]):
            subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "-C", folder, *words], check=True)
        return folder

    def native(self, folder, command):
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{folder}:{folder}", "-w", folder, f"{REGISTRY}native-rocky8:latest",
                        "build", "--", "bash", "-c", command], check=True, capture_output=True, timeout=300)

    def go(self, folder, example, right, how=None, *wanted):
        """Run one example as it is written. Give what it said."""
        call, began = self.examples[example], time.monotonic()
        if how == UNTIL:
            screen = Terminal("bash", "-c", call, folder=folder)
            try:
                if wanted != (None,):
                    screen.until(*wanted, seconds=180)
                    time.sleep(2)
                    screen.press("\x03")
                while screen.read(300):
                    pass
            finally:
                screen.close()
            said = screen.text
        elif how == BACKGROUND:
            log = self.work / f"background-{len(self.running)}"
            with log.open("wb") as out:
                self.running.append(subprocess.Popen(["bash", "-c", f"exec {call}"], cwd=folder, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT))
            while wanted[0] not in (said := log.read_text(errors="replace")):
                need(time.monotonic() - began < 180 and self.running[-1].poll() is None, f"{call}\nnever said {wanted[0]}:\n{said[-3000:]}")
                time.sleep(0.2)
        elif how == SERVER:
            with subprocess.Popen(["bash", "-c", call], cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as server:
                said = ""
                for message in HELLO:
                    server.stdin.write(json.dumps(message) + "\n")
                    server.stdin.flush()
                    if "id" in message:
                        said += (line := server.stdout.readline())
                        need(json.loads(line or "null"), f"{call}\ndid not answer:\n{server.stderr.read()[-3000:] if not line else line}")
                server.stdin.close()
        else:
            done = subprocess.run(["bash", "-c", call], cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
            said = done.stdout + done.stderr
            # A job that runs crashes again ends with 1 if they still crash, and 10 is a scan with findings.
            need(done.returncode in (0, 1, 10, EXIT.get(example)) and "INVALID_ARGUMENTS" not in said, f"{call}\nended with {done.returncode}:\n{said[-4000:]}")
        lacks = []
        for one in right:   # A text that it says, or a file in the folder and a text in it.
            file, text = one if isinstance(one, tuple) else (None, one)
            there = said if file is None else (folder / file).read_text(errors="replace") if (folder / file).is_file() else ""
            if text.replace('": ', '":') not in there.replace('": ', '":'):
                lacks.append(f"{text}{f' in {file}' if file else ''}")
        self.wrong += [(example, lacks)] if lacks else []
        print(f"{'WRONG' if lacks else 'ok'}: {example}   {time.monotonic() - began:.0f} s" + (f"\n{said[-5000:]}\nIT DID NOT SAY {lacks}" if lacks else ""), flush=True)

    def close(self):
        subprocess.run(["docker", "stop", "--time", "5", "spt-headless"], capture_output=True)
        for child in self.running:
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(60)
            child.kill()


def prepared(place, part):
    """What the examples of this part name. Gives the folder for each."""
    if part in ("scanners", "tools"):
        place.examples |= {short(call): call for call in by_hand()}
        folder = place.project()
        # One package in the folder, and another one in the image.
        (folder / "package-lock.json").write_text(json.dumps({"name": "sample", "lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.3.0"}}}))
        (place.work / "image/node_modules/right-pad").mkdir(parents=True)
        (place.work / "image/node_modules/right-pad/package.json").write_text('{"name": "right-pad", "version": "1.0.1"}')
        (place.work / "image/Dockerfile").write_text("FROM scratch\nCOPY node_modules /app/node_modules\n")
        subprocess.run(["docker", "build", "-q", "-t", "our-build:latest", place.work / "image"], check=True, capture_output=True)
        subprocess.run(["docker", "save", "-o", folder / "my-image.tar", "our-build:latest"], check=True)
        if part == "tools":   # These start in SPT's folder. A link there would do, and would stay after a stop.
            (folder / "scripts").rename(folder / "other-scripts")
            (folder / "scripts").symlink_to(ROOT / "scripts")
        return lambda example: folder
    if part == "web":
        site = place.work / "site"
        about = {"name": "sample", "private": True, "type": "module", "scripts": {"lint": "node --check main.js && echo main.js is right", "test": "node --test"}}
        for path, text in {"index.html": "<!doctype html><title>Sample</title><h1>Hello</h1>\n", "package.json": json.dumps(about), "main.js": "export const two = 2;\n",
                           "package-lock.json": json.dumps({"name": "sample", "lockfileVersion": 3, "requires": True, "packages": {"": {"name": "sample"}}}),
                           "main.test.js": 'import test from "node:test";\nimport { two } from "./main.js";\ntest("two", () => { if (two !== 2) throw new Error("not two"); });\n',
                           "check.sh": "#!/bin/bash\nset -e\nnpm run lint\nnpm test\n"}.items():
            site.mkdir(exist_ok=True)
            (site / path).write_text(text)
        (site / "check.sh").chmod(0o755)
        return lambda example: site
    folder = place.project()
    if part == "reader":   # The checks of that image have no build image.
        subprocess.run(["gcc", "-g", "-O1", "reader.c", "-o", "rev"], cwd=folder, check=True)
    if part == "native":
        import containers.qualify_find_fix as history   # noqa: PLC0415

        place.native(folder, "gcc -g -O1 -fsanitize=address reader.c -o /tmp/r && { /tmp/r crashes/one 2> crash.log || true; }")
        (place.work / "fix").mkdir()
        history.make(place.work / "fix")
        older = place.work / "fix/project"
        shutil.copytree(place.work / "fix/crashes", older / "crashes")
        shutil.copy(place.work / "fix/fuzz-build.sh", older / "build.sh")
        return lambda example: older if "find-fix" in example else folder
    if part == "protocol":
        for name, source in (("campaign.py", "campaign_template.py"), ("server.py", "stateful_target.py")):
            shutil.copy(ROOT.joinpath("examples", "qa", "protocol", source), folder / name)
        subprocess.run(["docker", "build", "-q", "-t", "our-server:latest", "-"], text=True, check=True, capture_output=True, input=(
            f'FROM {REGISTRY}qa-protocol:latest\nENTRYPOINT ["/opt/spt/venv/bin/python", "/opt/spt/examples/qa/protocol/stateful_target.py", "--host", "0.0.0.0", "--port", "9000"]\n'))
    return lambda example: folder


def quick(place, part):
    """Each --help in an image that is here already comes within two seconds."""
    names = {"native": ("native-rocky8", "qa-native"), "protocol": ("qa-protocol",), "reader": ("ghidra-reader",), "scanners": ("scanners",)}.get(part, ())
    for name in names:
        for words in {tuple(example.split()[1:2]) for example in place.examples if example.startswith(f"{name} ")}:
            began = time.monotonic()
            done = subprocess.run(["docker", "run", "--rm", "--network", "none", f"{REGISTRY}{name}:latest", *words, "--help"], capture_output=True, text=True, timeout=60)
            took = time.monotonic() - began
            need(done.returncode == 0 and "Most often" in done.stdout and took < 2, f"{name} {words} --help ended with {done.returncode} after {took:.1f} s:\n{done.stdout[-500:]}{done.stderr[-500:]}")
        print(f"ok: the help of {name} comes within two seconds", flush=True)


def main(parts):
    need(os.getuid(), "run it as an ordinary user")
    need(parts and set(parts) <= set(ROWS), f"give parts of {' '.join(ROWS)}")
    for part in parts:
        with tempfile.TemporaryDirectory(prefix="spt-help-", ignore_cleanup_errors=True) as work:
            place = Place(Path(work).resolve())
            try:
                quick(place, part)
                where = prepared(place, part)
                for row in ROWS[part]:
                    place.go(where(row[0]), *row)
                need(not place.wrong, f"{part}: {place.wrong}")
            finally:
                place.close()
    print("The examples do what the help says.")


if __name__ == "__main__":
    main(sys.argv[1:])
