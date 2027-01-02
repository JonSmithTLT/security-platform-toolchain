"""Take a release of SPT through a workplace that looks lived in, as a new user would.

    python3.12 visit.py --release FOLDER --source FOLDER

The folder of --release has the files of the release page. The one of --source has the unpacked source of the same release. A
check passes if the thing works, or if SPT says what is wrong and its advice then works. After a check that fails, the visit
takes the way around that a person would find, so that the next checks still say something. README.md has the rest."""

import argparse
import json
import re
import sys
import time
from pathlib import Path

from workplace import CODE, HOME, REGISTRY, USER, WORK, Machine


WRAPPERS = "/opt/harbour/bin"
CHECKS, AROUND, ONLY_VM = [], {}, set()


class Failed(Exception):
    """What SPT did wrong, in words for the table. Any other error is one of the test."""


def check(name, title, since, vm=False):
    """`since` is the first version that has to pass. None: it is not promised for a version yet. `vm`: only the virtual machine can show it."""
    def keep(function):
        CHECKS.append((name, title, since, function))
        ONLY_VM.update([name] * vm)
        return function
    return keep


def around(name):
    """What a person does after this check has failed."""
    def keep(function):
        AROUND[name] = function
        return function
    return keep


def end(said, count=3):
    return " / ".join(line.strip() for line in said.strip().splitlines()[-count:] if line.strip())


def wrong(said):
    """What the setup itself says that went wrong."""
    return " / ".join(line.strip() for line in said.splitlines() if re.search("FAILED|PROBLEM|Setup stopped", line)) or end(said)


def errors(said):
    """The lines of a scan that say what went wrong."""
    return " / ".join(line.partition("] ")[2] for line in said.splitlines() if re.search(r"\[(ERROR|WARN) *\]", line)) or end(said)


# The setup

@check("parts", "`spt init` finds the downloaded files beside the source", "2.0")
def parts(machine):
    code, said = machine.person("cd ~/Downloads/source && scripts/spt init --for build")
    if machine.person(f"docker image inspect {REGISTRY}/spt-native-rocky8:latest")[0] == 0:
        return "It checked and unpacked them"
    raise Failed("It does not see them, and tries to build the image from the internet" if "BUILDING native-rocky8" in said else end(said))


@around("parts")
def join_by_hand(machine):
    # The first block of the release notes checks and unpacks the files.
    notes = machine.root(f"cat /media/source/docs/releases/v{machine.args.version}.md")[1]
    block = re.search(r"^ *```bash\n(.*?)^ *```", notes, re.M | re.S)[1]
    machine.must(f"mkdir -p {WORK}/unpacked; cd {WORK}/unpacked; ln -sf ~/Downloads/spt-* .\n{block}\nbash spt-pack.sh init --for build || true")


@check("home", "The examples work, although Docker can't use the home folder", "2.0")
def home(machine):
    spt = machine.spt()
    code, said = machine.person(f"{spt} init --for build")
    if code == 0:
        return "They work"
    if "--work" in said:
        code, said = machine.person(f"{spt} init --for build --work {WORK}/spt-work")
        if code == 0:
            return "The setup says that Docker can't use it, and `--work` helps"
    raise Failed("The setup only says that the example failed" if "The example of native-rocky8 failed" in said else end(said))


@around("home")
def move_home(machine):
    pack = the_pack(machine)
    machine.home = f"{WORK}/home"
    machine.must(f"mkdir -p ~ && bash {pack}/spt-pack.sh init --for build")


def the_pack(machine):
    """The unpacked pack, wherever the setup or the person has put it."""
    found = machine.person(f"ls -d {WORK}/unpacked/spt-*/spt-pack.sh {HOME}/Downloads/spt-*/spt-pack.sh {HOME}/Downloads/source/spt-*/spt-pack.sh "
                           f"{WORK}/spt-*/spt-pack.sh 2> /dev/null | head -1")[1].strip()
    if not found:
        raise RuntimeError("There is no unpacked pack anywhere")
    return found.removesuffix("/spt-pack.sh")


@check("every-image", "The setup brings every image, and its example works", "1.0")
def every_image(machine):
    code, said = machine.person(f"{machine.spt()} init --for all --projects {WORK}/code", limit=3600)
    if code:
        raise Failed(wrong(said))
    return f"{len(re.findall(r'running .*ok|✓ ', said))} steps, all fine"


@check("locked-projects", "Checkouts in the locked home folder: the setup says that the servers can't read them", "2.0")
def locked_projects(machine):
    # This sets up the servers in use, so the second line puts them back.
    code, said = machine.person(f"{machine.spt()} init --for search --projects {HOME}/code")
    machine.must(f"{machine.spt()} init --for search --projects {WORK}/code")
    if code and re.search(re.escape(f"{HOME}/code") + r".*(can't|cannot|not).*(read|use|open)|(can't|cannot|not).*(read|use|open).*" + re.escape(f"{HOME}/code"), said):
        return "It says so"
    raise Failed("The setup accepts the folder" if code == 0 else f"The message does not name the cause: {wrong(said)}")


# What an agent gets without anybody telling it about SPT

def not_told(machine, client):
    knows = machine.ask(client)[0]
    return [word for word in ("search_source", "trace_source", "get_evidence", "spt-research-program-source-and-documents") if word not in knows]


def told(machine, client):
    missing = not_told(machine, client)
    if missing and client.startswith(WRAPPERS):
        # The setup may name an option for this. Then a person takes it.
        option, setup = f"--{client.rpartition('-')[2]}", f"{machine.spt()} init --for search --projects {WORK}/code"
        if not re.search(rf"{option} \S*{re.escape(client)}", machine.person(setup)[1]):
            raise Failed(f"Its model is not told about {', '.join(missing)}, and the setup does not name {client} and {option}")
        machine.person(f"{setup} {option} {client}")
        missing = not_told(machine, client)
    if missing:
        raise Failed(f"Its model is not told about {', '.join(missing)}")
    return "Its model is told about SPT"


@check("claude", "Claude Code offers SPT's tools and skills to its model", "1.0")
def claude(machine):
    return told(machine, "claude")


@check("codex", "Codex offers them too", "1.0")
def codex(machine):
    return told(machine, "codex")


@check("claude-wrapper", "So does Claude Code when it starts through the company's wrapper", "2.0")
def claude_wrapper(machine):
    return told(machine, f"{WRAPPERS}/harbour-claude")


@check("codex-wrapper", "So does Codex when it starts through the company's wrapper", "2.0")
def codex_wrapper(machine):
    machine.must("mkdir -p ~/.harbour/codex")
    return told(machine, f"{WRAPPERS}/harbour-codex")


# Questions about the repository, through the real client and the running servers

def source(query, **more):
    return {"tool": "mcp__spt-source__search_source", "input": {"repository": "tidewatch", "query": query, **more}}


def search(query, **more):
    return {"tool": "mcp__spt-search__search", "input": {"query": query, **more}}


def indexed(machine):
    """Wait until the index has the repository."""
    for _ in range(60):
        answer = machine.ask("claude", [search("frame_accept")])[1][0]
        if "src/ingest/frame.c" in answer:
            return
        time.sleep(5)
    raise Failed("The repository is not in the index after 5 minutes")


def both_find(machine, name, place, **version):
    silent = [server for server, call in (("spt-source", source(name, **version)), ("spt-search", search(name, collection="tidewatch", **version)))
              if place not in machine.ask("claude", [call])[1][0]]
    if silent:
        raise Failed(f"{' and '.join(silent)}: {place} is not in the answer")
    return "Both servers find it"


@check("right-place", "The lines that matter come before hundreds of tests and documents that name the same word", None)
def right_place(machine):
    indexed(machine)
    late = [server for server, call in (("spt-source", source("rejected_frames")), ("spt-search", search("rejected_frames")))
            if "src/ingest/frame.c" not in machine.ask("claude", [call])[1][0]]
    if late:
        raise Failed(f"{' and '.join(late)}: src/ingest/frame.c is not in the first answer")
    return "src/ingest/frame.c is in the first answer"


@check("branch", "A function that is only on another branch is found", "2.0")
def branch(machine):
    return both_find(machine, "quiet_hours_suppress", machine.facts["on_a_branch"]["file"], commit="feature/quiet-hours")


@check("not-committed", "A function that is not committed yet is found", "2.0")
def not_committed(machine):
    return both_find(machine, "drift_guard_apply", machine.facts["not_committed"]["file"])


@check("trace", "Claude Code has the tools that say what changes a counter, and since when", "2.0")
def trace(machine):
    # Claude Code leaves out a tool whose form its API would refuse, and tells nobody.
    counted = machine.facts["counted"]
    changes, since = machine.ask("claude", [
        {"tool": "mcp__spt-source__trace_source", "input": {"repository": "tidewatch", "name": "struct ingest_stats.rejected_frames"}},
        {"tool": "mcp__spt-source__source_history", "input": {"repository": "tidewatch", "at": f"{counted['file']}:{counted['lines'][0]}"}}])[1]
    missing = [line for line in counted["lines"] if not re.search(rf"{re.escape(counted['file'])}:{line}\b", changes)]
    if missing:
        raise Failed(f"trace_source does not name line {', '.join(map(str, missing))} of {counted['file']}: {changes[:300]}")
    # Every answer has the number of the commit that was read. The title is only there if the change was found.
    if "Collect frames and raise alarms" not in since:
        raise Failed(f"source_history does not name the commit: {since[:300]}")
    return "Both tools answer, and the answers are right"


@check("switch", "After `git switch` and a commit, the next answer has the new line", "1.0")
def switch(machine):
    # A new name each time, so that no earlier index can have it.
    name = f"night_watch_{int(time.time())}"
    git = f"git -C {CODE} -c user.name=Mira -c user.email=mira@tidewatch.example"
    try:
        machine.must(f"{git} switch -q feature/quiet-hours && echo 'int {name}(void) {{ return 1; }}' > {CODE}/src/alarm/night_watch.c && "
                     f"{git} add src/alarm/night_watch.c && {git} commit -q -m 'Watch at night'")
        begin = time.monotonic()
        while time.monotonic() - begin < 180:
            if all("src/alarm/night_watch.c" in answer for answer in machine.ask("claude", [source(name), search(name)])[1]):
                return f"Both servers have it after {time.monotonic() - begin:.0f} s"
        raise Failed("Not within 3 minutes")
    finally:
        machine.person(f"[ $({git} branch --show-current) != feature/quiet-hours ] || {{ {git} reset -q --keep origin/feature/quiet-hours && {git} switch -q develop; }}")


# The other images, on the repository

def package_server(machine, said):
    """After a build that failed: the errors in its whole output, and whether the company's server answers this machine now."""
    log = re.search(r"The whole output is in (\S+\.log)", said)
    shown = machine.person(f"grep -iE 'error|fail' {log[1]} | tail -8")[1] if log else ""
    code, answer = machine.person("curl --silent --show-error --max-time 20 --output /dev/null --write-out '%{http_code}' "
                                  "https://packages.harbour.example/rocky8/repodata/repomd.xml")
    lines = "".join(f"\n    {line[:400]}" for line in shown.splitlines())
    return f"{lines}\n    Afterwards, curl on the machine ends with {code}: {answer.strip()[:300]}"


@check("build", "The project builds with its own libraries, and a package from the company's server", "2.0")
def build(machine):
    make = f"cd {CODE} && docker run --rm --network none --user $(id -u):$(id -g) -v $PWD:$PWD -w $PWD"
    image = (f"cd {CODE} && {machine.spt()} project-image --repo /opt/harbour/harbour.repo --ca /etc/pki/ca-trust/source/anchors/harbour.crt "
             "--dnf harbour-ledger-devel --copy harbour/build:7:/opt/harbour --tag tidewatch-build:1")
    code, said = machine.person(image)
    if code and "--allow-unsigned" in said:
        # The company does not sign its packages. SPT says what to add.
        code, said = machine.person(f"{image} --allow-unsigned")
    if code:
        if "project-image" not in machine.person(f"{machine.spt()} --help")[1]:
            raise Failed("There is no command that adds them")
        raise Failed(f"{end(said)}{package_server(machine, said)}")
    code, said = machine.person(f"{make} tidewatch-build:1 build -- sh -c 'cmake -S . -B build-spt && cmake --build build-spt -j4 && build-spt/tidegate'")
    if "north pier: 1 above the limit" not in said:
        raise Failed(end(said))
    return "Built, and the program runs"


def fuzz(machine, name, seeds, seconds, options=""):
    """Compile and fuzz as the page of the image says, with the project's libraries copied out of its image.

    With the whole product in it, as a real target has: a small program has few branches, and to reach few of them is no sign."""
    machine.must(f"mkdir -p {WORK}/fuzz && cd {WORK}/fuzz && [ -d libraries ] || (docker rm -f taken > /dev/null 2>&1; docker create --name taken harbour/build:7 true && "
                 f"docker cp taken:/opt/harbour {WORK}/fuzz/libraries && docker rm taken)")
    machine.must(f"cd {CODE} && [ -d build-{name} ] || (mkdir build-{name} && docker run --rm --network none --user $(id -u):$(id -g) -v $PWD:$PWD "
                 f"-v {WORK}/fuzz/libraries:/opt/harbour:ro -w $PWD {REGISTRY}/spt-native-rocky8:latest build -- sh -c '"
                 f"afl-gcc-fast -g -O1 -fsanitize=address {options} -Isrc -I/opt/harbour/include apps/tidereplay.c src/*/*.c -L/opt/harbour/lib -lbrine -lkelp "
                 f"-o build-{name}/tidereplay && LD_LIBRARY_PATH=/opt/harbour/lib spt-fuzz-package --target build-{name}/tidereplay --output build-{name}/package')")
    folder = f"{WORK}/fuzz/{name}-{int(time.time())}"
    code, said = machine.person(f"cd {CODE} && mkdir -p {folder} && docker run --rm --network none --user $(id -u):$(id -g) -e JOB_ID={name} -v $PWD:/workspace:ro "
                                f"-v {folder}:/artifacts {REGISTRY}/spt-qa-native:latest fuzz --engine afl --package build-{name}/package --corpus {seeds} "
                                f"--timeout {seconds}")
    return folder, code, said


@check("weak-seeds", "Fuzzing with inputs that the program refuses says so", "2.0")
def weak_seeds(machine):
    folder, code, said = fuzz(machine, "weak", "seeds/quick", 40)
    if code:
        raise Failed(end(said))
    if re.search(r"nowhere|(few|hardly|only \d+|low|no new).{0,60}(edges|branches|code)|(edges|branches).{0,60}(few|hardly|low|stay)", said, re.I):
        return "The summary warns, and says what to do"
    raise Failed("The run ends as if all were well")


@check("good-seeds", "With real inputs it finds the bug behind the checks, and names its line", "1.0")
def good_seeds(machine):
    folder, code, said = fuzz(machine, "good", "seeds/real", 60, "-DTIDEWATCH_ANY_CHECKSUM")
    place = f"frame.c:{machine.facts['crash']['line']}"
    # The job prints the command that says where the bugs are, with the folders in it if it can see them.
    replay = re.search(r"^mkdir -p \S+-replay\n(?:.*\\\n)*.*$", said, re.M)
    if not replay:
        raise Failed(f"No crash: {end(said)}")
    said = machine.person(replay[0].replace("run --rm -t ", "run --rm ").replace("FOLDER_AT_WORKSPACE", CODE).replace("FOLDER_AT_ARTIFACTS", folder))[1]
    if place not in said:
        raise Failed(f"The replay does not name {place}: {end(said)}")
    return f"Found, and the printed replay command names {place}"


def programs(machine):
    """The project's own build, in the company's image."""
    machine.must(f"cd {CODE} && docker run --rm --user $(id -u):$(id -g) -v $PWD:$PWD -w $PWD harbour/build:7 sh -c "
                 "'cmake -S . -B build-ours && cmake --build build-ours -j4'")


@check("protocol", "Wrong messages to the project's server find the same bug, and the printed replay brings it back", "1.0")
def protocol(machine):
    programs(machine)
    folder = f"{WORK}/protocol-{int(time.time())}"
    tree = machine.spt().removesuffix("/scripts/spt")
    machine.must(f"mkdir -p {folder}/scripts && cp /lived-in/campaign.py {folder}/scripts/")

    def person(command, name=""):
        """If SPT refuses a machine with SELinux, take the option that it names, with new folders."""
        code, said = machine.person(command)
        option = "--allow-untested-engine"
        if code and option in said and option not in command:
            machine.must(f"rm -rf {name}")
            code, said = machine.person(re.sub(r"qa_protocol_target\.py (run|replay)", rf"qa_protocol_target.py \1 {option}", command))
        return code, said

    code, said = person(f"cd {tree} && JOB_ID=buoys python3.12 commands/qa_protocol_target.py run --fuzzer-image {REGISTRY}/spt-qa-protocol:latest "
                        f"--artifacts-dir {folder}/job --state-dir {folder}/state --workspace {folder}/scripts --campaign campaign.py --port 7400 "
                        f"--timeout 60 -- docker run -v {CODE}/build-ours:/tidewatch:ro harbour/build:7 /tidewatch/tidelink", f"{folder}/job {folder}/state")
    if code:
        raise Failed(f"Exit code {code}: {end(said)}")
    if "target-died-sigsegv" not in machine.root(f"cat {folder}/job/results/protocol-fuzzing/tool-result.json")[1].lower():
        raise Failed(f"The job does not report the crash: {end(said)}")
    replay = re.search(r"^.*qa_protocol_target\.py replay (?:.*\\\n)*.*$", said, re.M)
    if not replay:
        raise Failed(f"The job does not print how to send it again: {end(said)}")
    again = re.search(r"--artifacts-dir (\S+)", replay[0])
    code, said = person(f"cd {tree} && {replay[0]}", again[1] if again else "")
    if code or not re.search(r'"reproduced": [1-9]', said):
        raise Failed(f"The printed replay command does not bring it back: {end(said)}")
    return "Found, and the printed replay command brings it back"


def scan(machine, command):
    folder = f"{WORK}/scan-{command}-{int(time.time())}"
    code, said = machine.person(f"cd {CODE} && mkdir -p {folder} && docker run --rm --network none --user $(id -u):$(id -g) -v $PWD:/workspace:ro "
                                f"-v {folder}:/artifacts {REGISTRY}/spt-scanners:latest {command}")
    return folder, code, said


@check("secrets", "The secret scan gets past the large and the damaged zip and folders of root, and names what it skipped", "2.0")
def secrets(machine):
    folder, code, said = scan(machine, "run-secrets")
    if code != 10:
        raise Failed(f"Exit code {code}, nothing scanned: {errors(said)}")
    found = machine.root(f"cat {folder}/results/secrets/raw/gitleaks.json")[1]
    if machine.facts["secret"]["file"] not in found:
        raise Failed("It does not find the planted token")
    unnamed = [name for name in ("season-2018.zip", "build-old", "tests/output") if name not in said]
    if unnamed:
        raise Failed(f"It found the token, but does not name what it skipped: {', '.join(unnamed)}")
    return "Found the token, and named what it could not read"


@check("packages", "The package list gets past folders of root, and names them", "2.0")
def packages(machine):
    folder, code, said = scan(machine, "run-sbom")
    # 30: the list is written, and something could not be read.
    if code not in (0, 30):
        raise Failed(f"Exit code {code}, no list: {errors(said)}")
    if '"requests"' not in machine.root(f"cat {folder}/sbom/sbom.cyclonedx.json")[1]:
        raise Failed("The list lacks a package that is in requirements.txt")
    unnamed = [name for name in ("build-old", "tests/output") if name not in said]
    if unnamed:
        raise Failed(f"The list is there, but nothing names {', '.join(unnamed)}")
    return "The list is there, and says what it could not read"


# The same jobs with `spt run`, which finds the image, the folders and the command by itself

def job(machine, words, code=0, folder=CODE, line=""):
    """The answer of a job through a pipe. It comes last, after what is printed while the job works."""
    ended, said = machine.person(f"cd {folder} && {machine.spt()} run {words} --json{f' -- {line}' if line else ''}")
    try:
        answer = json.loads(said.strip().splitlines()[-1])
    except (IndexError, ValueError):
        raise Failed(f"spt run {words} gives no answer: {end(said)}") from None
    if ended != code:
        raise Failed(f"spt run {words} ends with {ended}: {(answer['error'] or {}).get('message') or answer['data']['result']['text']}")
    return answer


def built(machine, answer):
    """All programs of the project, in the image of the company."""
    wanted = {name.partition(".")[0] for name in machine.must(f"ls {CODE}/apps").split()}
    if missing := wanted - {Path(one["path"]).name for one in answer["data"]["record"]["made"]}:
        raise Failed(f"The build does not name {', '.join(sorted(missing))}: {answer['data']['result']['text']}")
    if (images := [one["name"] for one in answer["data"]["record"]["images"]]) != ["tidewatch-build:1"]:
        raise Failed(f"It took {', '.join(images)} and not the image of the project")


def scanned(machine, text, answer=None):
    """The planted token is named, and a result is not called whole while folders of root could not be read."""
    place = f"{machine.facts['secret']['file']}:{machine.facts['secret']['line']}"
    if place not in text:
        raise Failed(f"It does not name {place}: {text[-600:]}")
    unnamed = ["Not all could be read"] * ("Not all could be read" not in text)
    if answer:
        places = [place for gap in answer["gaps"] for place in gap.get("at", ())]
        unnamed += [name for name in ("build-old", "tests/output", "captures/season-2018.zip") if name not in places]
    if unnamed:
        raise Failed(f"The result looks whole. It lacks {', '.join(unnamed)}")


@check("runs", "`spt run` builds, fuzzes and scans the company's project with the known answers, through a pipe and for a person, and every file is the person's", "2.2")
def runs(machine):
    machine.must(f"rm -rf {CODE}/build-spt/gcc-*")   # A build that finds all done makes nothing.
    built(machine, job(machine, "build"))
    place = f"frame.c:{machine.facts['crash']['line']}"
    found = job(machine, "fuzz tidereplay --new --time 60s --inputs seeds/real", line="'cmake -S . -B build-fuzz -DCMAKE_C_FLAGS=-DTIDEWATCH_ANY_CHECKSUM && cmake --build build-fuzz -j4'")
    if place not in found["data"]["result"]["text"]:
        raise Failed(f"The campaign does not name {place}: {found['data']['result']['text']}")
    answer = job(machine, "scan", code=10)
    scanned(machine, answer["data"]["result"]["text"], answer)
    # In a terminal it asks whether the folders of root should be the person's. The other checks need them as they are.
    code, said = machine.person(f"cd {CODE} && echo n | script -qec '{machine.spt()} run scan' /dev/null")
    if code != 10 or "Give them to you" not in said:
        raise Failed(f"In a terminal it ends with {code}: {end(said)}")
    scanned(machine, " ".join(said.split()))
    folders = [Path(one["data"]["record"]["results"]).parent for one in (found, answer)]
    others = machine.root(f"find {folders[0].parent} {CODE}/build-spt ! -user {USER} | head -3")[1].split()
    if others:
        raise Failed(f"These files are not the person's: {', '.join(others)}")
    return f"Every program, {place} and the token are in the answers"


@check("runs-locked", "For a checkout in the locked home folder, `spt run` says why Docker can't open it, and its advice works", "2.2")
def runs_locked(machine):
    place, line = f"{HOME}/code/pebble", "gcc -c -o /tmp/pebble.o pebble.c"
    if machine.args.home == "disk":
        return job(machine, "build", folder=place, line=line) and "Docker can open it"
    said = job(machine, "build", code=2, folder=place, line=line)["error"]
    if said["code"] != "PROJECT_CLOSED":
        raise Failed(f"It names another cause: {said['message']}")
    if opens := re.search(r"^    (chmod o\+x .*)$", said["message"], re.M):
        machine.must(opens[1])
        try:
            job(machine, "build", folder=place, line=line)
        finally:
            machine.must(opens[1].replace("o+x", "o-x"))
        return "It says so, and the line that it names helps"
    if "to a disk of this machine" not in said["message"]:
        raise Failed(f"It does not say what to do: {said['message']}")
    machine.must(f"rm -rf {WORK}/pebble && cp -r {place} {WORK}/pebble")
    job(machine, "build", folder=f"{WORK}/pebble", line=line)
    return "It says so, and a copy on the disk works, as it says"


@check("runs-agent", "After one yes, Claude Code starts a job in the company's project without a question, and gets the known answer", "2.2")
def runs_agent(machine):
    code, said = machine.person(f"echo y | script -qec '{machine.spt()} allow-agents --folder {WORK}/code' /dev/null")
    if code:
        raise Failed(f"spt allow-agents ends with {code}: {end(said)}")
    # After the checks with the company's wrapper, the setup knows that one as Claude Code.
    client = f"{WRAPPERS}/harbour-claude" if "/.harbour/claude/" in said else "claude"
    try:
        # Claude Code shows its model both outputs as one text, and cuts the middle of a long one.
        scanned(machine, machine.ask(client, [{"tool": "Bash", "input": {"command": "spt run scan --json", "description": "Scan the project"}}])[1][0])
    finally:
        machine.must(f"echo y | script -qec '{machine.spt()} allow-agents --off' /dev/null")
    return "It gets the same answer as the person"


GHIDRA = (f"docker run --name export --rm --network none --user $(id -u):$(id -g) -v {CODE}/build-ours:/sample:ro -v {WORK}/export:/artifacts "
          f"{REGISTRY}/spt-ghidra-reader:latest export-verbose /sample/tided --output /artifacts/tided --heartbeat-seconds 1")


def export(machine, name, until="", options=""):
    """Export tided. `until` is a command that says when a person presses Ctrl+C, which sends the same signal as here."""
    machine.must("docker rm -f export > /dev/null 2>&1 || true")
    run = f"{GHIDRA} {options} > {WORK}/{name}.out 2> {WORK}/{name}.err"
    if not until:
        return machine.person(f"{run}; code=$?; tail -n 1 {WORK}/{name}.out | cut -c1-600; exit $code")
    return machine.person(f"{run} & for _ in $(seq 3000); do sleep .2; ! {until} || break; done; docker kill --signal INT export; wait $!")


def steps(machine, name):
    """The steps that a run went through. 1.0 calls them `step`, 2.0 has them in the form of all answers."""
    beats = [beat.get("data") or beat for beat in heartbeats(machine, name)]
    found = [beat.get("step") or beat.get("progress") or {} for beat in beats]
    return [step["name"] for step in found if step.get("name")]


def heartbeats(machine, name):
    return [json.loads(line) for line in machine.root(f"cat {WORK}/{name}.err")[1].splitlines() if line.startswith("{")]


@check("stop-analysis", "Ctrl+C in the middle of Ghidra's analysis keeps what it has done", "2.0")
def stop_analysis(machine):
    programs(machine)
    machine.must(f"rm -rf {WORK}/export && mkdir -p {WORK}/export")
    export(machine, "first", f"[ $(grep -c '\"name\": *\"analyze\"' {WORK}/first.err) -ge 4 ]")
    if "analyze" not in steps(machine, "first") or "decompile" in steps(machine, "first"):
        raise RuntimeError(f"The run did not stop in the analysis: {steps(machine, 'first')}")
    # The next check needs an export that has begun its records.
    export(machine, "second", f"[ $(cat {WORK}/export/tided/records/function-*.jsonl 2> /dev/null | wc -l) -ge 100 ]", "--resume")
    went = steps(machine, "second")
    # A run that goes on begins with a copy of what was saved. Later it names "import" too, while Ghidra starts.
    if went and "again" not in went:
        raise Failed("--resume begins the analysis again from nothing")
    if not went or "records" not in machine.root(f"ls {WORK}/export/tided")[1]:
        raise Failed(f"--resume does not go on: {machine.root(f'tail -n 2 {WORK}/second.err')[1][-400:]}")
    return "--resume goes on with it"


@check("stop-export", "A Ghidra export of 5,000 functions that somebody stops goes on where it was", "1.0")
def stop_export(machine):
    if "manifest.json" in machine.root(f"ls {WORK}/export/tided")[1]:
        raise RuntimeError("The export was complete before it was stopped")
    code, said = export(machine, "third", options="--resume")
    if code:
        raise Failed(f"--resume ends with {code}: {machine.root(f'tail -n 3 {WORK}/third.err')[1][-500:]}")
    if "analyze" in steps(machine, "third"):
        raise Failed("--resume does the whole analysis again")
    return "It ended the export without a new analysis"


@check("time-left", "Ghidra's analysis says how many steps are left, or how long it still takes", "2.0")
def time_left(machine):
    beats = heartbeats(machine, "first")
    if not beats:
        raise RuntimeError("There are no heartbeats. This check needs stop-analysis")
    if any(re.search(r'"(steps_waiting|seconds_left)": *[1-9]', json.dumps(beat)) for beat in beats):
        return "The heartbeat has it"
    raise Failed("Only the step it is at, and a percentage that starts again with each step")


@check("ghidra-guide", "The guide for a full export, word for word, ends with a program that an agent finds, also with little room in /tmp", "2.0")
def ghidra_guide(machine):
    tree = machine.spt().removesuffix("/scripts/spt")

    def first_block(page, title):
        text = machine.must(f"cat {tree}/docs/tasks/{page}").partition(f"\n## {title}\n")[2]
        return re.search(r"^```bash\n(.*?)^```", text, re.M | re.S)[1]

    programs(machine)
    # The person's own program stands where the guide has its sample. There is no terminal for -t here.
    lines = first_block("ghidra-reader.md", "Check the image") + first_block("ghidra-verbose-export.md", "Export a local binary")
    lines = lines.replace("temperature", "tided").replace(" -t ", " ")
    code, said = machine.person(f"cd {CODE}/build-ours\n{lines}", limit=400)
    if code:
        # A run that waits for room goes on in its container after its terminal is closed.
        machine.root(f"docker ps --quiet --filter ancestor={REGISTRY}/spt-ghidra-reader:latest | xargs -r docker kill; rm -rf /tmp/tmp.*")
        why = re.search(r"[^\"]*too full[^\"]*", said)
        raise Failed(f"The commands of the guide end with {code}: {why[0] if why else end(said)}")
    begin = time.monotonic()
    while time.monotonic() - begin < 300:
        status = machine.ask("claude", [{"tool": "mcp__spt-search__collection_status", "input": {}}])[1][0]
        if "tided" in status and '"name":"alarm_high_limit"' in machine.ask("claude", [search("alarm_high_limit", collection="tided")])[1][0]:
            return "The agent finds it"
        time.sleep(10)
    raise Failed("The export is complete, but the search server never sees it. The guide puts it into another folder and does not say so")


# Other things that machines have

@check("odd-shell", "The setup works with a strict umask, a shell without UTF-8 and Python settings of another tool", "2.0")
def odd_shell(machine):
    machine.must(f"mkdir -p {WORK}/other-tool && echo 'raise SystemExit(\"json of another tool\")' > {WORK}/other-tool/json.py")
    code, said = machine.person(f"umask 077; export LANG=C LC_ALL=C PYTHONPATH={WORK}/other-tool; {machine.spt()} init --for build")
    if code:
        raise Failed(end(said))
    return "It works"


@check("proxy", "The setup and its servers work with a company proxy in the environment", "2.0")
def proxy(machine):
    way = "http://proxy.harbour.example:3128"
    code, said = machine.person(f"export http_proxy={way} https_proxy={way} HTTP_PROXY={way} HTTPS_PROXY={way}; {machine.spt()} init --for search --projects {WORK}/code "
                                f"&& {machine.spt()} servers")
    if code:
        raise Failed(end(said))
    return "It works"


@check("second-person", "A second person sets SPT up on the same machine, and the first one keeps theirs", "2.0")
def second_person(machine):
    machine.root("id theo || useradd --home-dir /disk/theo --groups docker theo")
    machine.root(f"mkdir -p /disk/theo/code && cp -r {WORK}/code/pebble /disk/theo/code/ && chown -R theo: /disk/theo")
    # The first person's home is closed to everybody else, so they hand the pack over.
    place = f"{WORK}/for-theo"
    machine.must(f"rm -rf {place} && cp -r --reflink=auto {the_pack(machine)} {place}")
    code, said = machine.person(f"bash {place}/spt-pack.sh init --for search --projects /disk/theo/code", user="theo", home="/disk/theo")
    how = "Both work"
    if code and "--source-port" in said:
        how = "The setup says that the ports are in use, and the options that it names help"
        code, said = machine.person("python3.12 ~/spt/mcp-servers/setup.py --projects /disk/theo/code --source-port 8811 --search-port 8813",
                                    user="theo", home="/disk/theo")
    mine = machine.ask("claude", [source("frame_accept")])[1][0]
    machine.person("docker compose --project-directory ~/.config/spt-mcp down", user="theo", home="/disk/theo")
    if "src/ingest/frame.c" not in mine:
        raise Failed(f"The servers of the first person stopped working: {mine[:200]}")
    if code == 0:
        return how
    raise Failed(f"The setup stops: {wrong(said)}")


@check("runs-labels", "`spt run` works where Docker labels its containers for SELinux", "2.2", vm=True)
def runs_labels(machine):
    settings = "/etc/docker/daemon.json"
    machine.root(f"[ ! -e {settings} ] || cp {settings} {settings}.before")
    try:
        code, said = machine.root(f"echo '{{\"selinux-enabled\": true}}' > {settings} && systemctl restart docker && docker info --format '{{{{.SecurityOptions}}}}'")
        plain = machine.person(f"docker run --rm --network none --entrypoint ls -v {CODE}:/project:ro {REGISTRY}/spt-native-rocky8:latest /project")[0]
        if code or "selinux" not in said or plain == 0:
            raise RuntimeError(f"The labels change nothing here: {end(said)}, and a container without SPT ends with {plain}")
        built(machine, job(machine, "build", line="'rm -rf build-labels && cmake -S . -B build-labels && cmake --build build-labels -j4'"))
        answer = job(machine, "scan", code=10)
        scanned(machine, answer["data"]["result"]["text"], answer)
    finally:
        machine.root(f"if [ -e {settings}.before ]; then mv {settings}.before {settings}; else rm -f {settings}; fi; systemctl restart docker")
    return "A build and a scan give the known answers"


def later(version, since):
    """Whether a check has to pass in this version. A candidate counts as its version."""
    def number(text):
        return [int(part) for part in text.partition("-")[0].split(".")][:2]
    return since is None or number(version) < number(since)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build-only", action="store_true", help="only build the images of the machine, before there is a release")
    parser.add_argument("--release", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--version", help="default: from the name of the release files")
    parser.add_argument("--vm", action="store_true", help="a virtual machine with SELinux and systemd, and the home folder on NFS")
    parser.add_argument("--home", choices=("share", "nfs", "disk"), help="share, the default: a home folder that lets only its user in. nfs needs --vm")
    parser.add_argument("--small", action="store_true", help="a small repository, to try the test itself")
    parser.add_argument("--only", nargs="+", metavar="CHECK", choices=[name for name, *_ in CHECKS], help="in the machine of the last run, which --keep left")
    parser.add_argument("--show", action="store_true", help="after a check that fails, print the end of what its last command said")
    parser.add_argument("--keep", action="store_true", help="leave the machine running")
    parser.add_argument("--name", default="spt-lived-in", help="the name of the machine")
    parser.add_argument("--result", type=Path, default=Path("lived-in.json"))
    args = parser.parse_args()
    args.home = args.home or ("nfs" if args.vm else "share")
    if (args.home == "nfs") != args.vm and args.home != "disk":
        parser.error("--home nfs and --vm go together")
    if args.build_only:
        Machine(args).build()
        return 0
    if not (args.release and args.source):
        parser.error("give --release and --source")
    if not args.version:
        names = [re.match(r"spt-(\d+\.\d+\.\d+(?:-rc\.\d+)?)[.-]", path.name) for path in args.release.iterdir()]
        args.version = next((found[1] for found in names if found), None) or parser.error("give --version")

    machine = Machine(args)
    if args.only:
        machine.home = machine.root("cat /disk/home-in-use")[1].strip()
    else:
        print("Making the workplace", flush=True)
        machine.start()
    machine.ready()
    rows, bad = [], 0

    def save():
        args.result.write_text(json.dumps({"version": args.version, "home": args.home, "checks": rows}, indent=1, ensure_ascii=False) + "\n")

    try:
        for name, title, since, function in CHECKS:
            if args.only and name not in args.only or name in ONLY_VM and not args.vm:
                continue
            begin = time.monotonic()
            first = len(machine.log)
            print(f"\n{name}: {title}", flush=True)
            try:
                state, text = "passed", function(machine)
            except Failed as problem:
                state, text = "FAILED", str(problem)
            except Exception as problem:  # The next checks still count. This one is never a pass.
                state, text = "BROKEN", f"the test itself stopped: {type(problem).__name__}: {str(problem)[:1500]}"
            if state == "FAILED" and later(args.version, since):
                state = "open"
            bad += state in ("FAILED", "BROKEN")
            seconds = round(time.monotonic() - begin)
            print(f"  {state} after {seconds} s. {text}", flush=True)
            rows.append({"check": name, "title": title, "since": since, "state": state, "text": text, "seconds": seconds, "commands": machine.log[first:]})
            if args.show and state in ("FAILED", "BROKEN") and machine.log[first:]:
                last = machine.log[-1]
                print("  The last command said:\n" + "\n".join(f"    {line[:300]}" for line in last["said"].splitlines()[-25:]), flush=True)
            if state != "passed" and name in AROUND:
                print("  Taking the way around", flush=True)
                try:
                    AROUND[name](machine)
                except Exception as problem:  # The next checks show what it means for them.
                    print(f"  It did not work: {str(problem)[:1500]}", flush=True)
                    rows[-1]["way_around"] = str(problem)[:1500]
                    bad += 1
            save()
    finally:
        save()
        machine.root(f"echo {machine.home} > /disk/home-in-use")
        if not args.keep and not args.only:
            machine.stop()
    stuck = sum("way_around" in row for row in rows)
    counts = {state: sum(row["state"] == state for row in rows) for state in ("passed", "open", "FAILED", "BROKEN")}
    print(f"\nSPT {args.version}: " + ", ".join(f"{count} {state}" for state, count in counts.items() if count) + (f", {stuck} ways around did not work" if stuck else "") + f". Every command and its output: {args.result}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
