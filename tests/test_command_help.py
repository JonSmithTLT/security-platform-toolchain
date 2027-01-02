"""The help of every command is enough on its own, and a wrong call gets the nearest right one (tests/commands.toml)."""

import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "commands")]
import command_help  # noqa: E402
import finding_report  # noqa: E402
from containers.export_sample import STATION, export, function  # noqa: E402

LIST = tomllib.loads((ROOT / "tests/commands.toml").read_text(encoding="utf-8"))
SEEN = ROOT / "tests/help/seen.py"
FOLDERS = ("scripts", "commands", "mcp-servers", "images", "common", "data-bundles/fetch")
# `spt run` starts its jobs itself, before there is a parser with their names.
RUN = ("build", "web", "command", "scan", "fuzz", "replay", "export", "list", "show", "ticket", "stop", "compare", "which", "again build 1")


def start(name, *words, parse=False, **options):
    """What the parser of a command knows, or whether it takes these words."""
    return subprocess.run([sys.executable, "-B", str(SEEN), *(["--parse"] if parse else []), str(ROOT / name) if "/" in name else name, *words], capture_output=True,
                          text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=ROOT, **options)


def seen(name, words=()):
    done = start(name, *words)
    assert done.returncode == 0 and done.stdout.startswith('{"prog"'), (name, words, done.stdout[-500:], done.stderr[-1500:])
    about = json.loads(done.stdout)
    return [(" ".join([name, *words]), about), *(row for command in about["commands"] for row in seen(name, [*words, command]))]


@functools.cache
def every():
    """{command: what its parser knows}, with all subcommands."""
    first = [(name, ()) for name in LIST["typed"] if name not in ("scripts/run.py", "scripts/spt")]
    first += [("scripts/run.py", tuple(kind.split())) for kind in RUN] + [("scripts/spt", (kind,)) for kind in ("status", "tasks", "update", "rollback", "pack")]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        return dict(sum(pool.map(lambda one: seen(*one), first), []))


def test_the_list_has_every_program_of_the_repository():
    listed = [name for part in ("typed", "by_hand", "not_typed") for name in LIST[part]]
    known = {name.replace("commands.", "commands/") for name in listed}
    known |= {f"{name}.py" for name in known if "." not in Path(name).name} | {"commands/ghidra_reader/__main__.py"}
    there = set()
    for folder in FOLDERS:
        for path in (ROOT / folder).rglob("*"):
            if path.is_file() and path.suffix in ("", ".py", ".sh", ".cjs") and "__pycache__" not in path.parts and "templates" not in path.parts:
                text = path.read_text(encoding="utf-8", errors="replace")
                if text.startswith("#!") or '__name__ == "__main__"' in text:
                    there.add(str(path.relative_to(ROOT)))
    assert not there - known, "put these into tests/commands.toml"
    gone = {name for name in listed if not (ROOT / name.replace("commands.", "commands/")).exists() and not (ROOT / f"{name.replace('commands.', 'commands/')}.py").exists()}
    assert not gone, "take these out of tests/commands.toml"
    assert all(why.strip() for why in LIST["not_typed"].values())


def test_each_example_that_needs_an_image_is_run_in_one_or_has_a_check_that_does():
    from containers import qualify_help   # It needs no image to say what it would run.

    rows = [row[0] for part in qualify_help.ROWS.values() for row in part]
    there = {qualify_help.short(call) for name, about in every().items() if LIST["typed"][name.split()[0]] == "image" for call, _ in about["calls"]}
    assert len(rows) == len(set(rows)) and not {one for one in there - set(rows) if not qualify_help.elsewhere(one)}
    # Those of the images and scripts whose help is a text come from that text, in the image.
    assert all("scanners run-" in one or " check_runtime_mounts.py" in one or " image_config_id.py" in one for one in set(rows) - there)
    checks = {(name, where) for part in ("typed", "by_hand") for name, where in LIST[part].items() if where not in ("here", "image")} | {(f"{word}.py", where) for word, where in LIST["elsewhere"].items()}
    for name, where in checks:
        text = (ROOT / where).read_text(encoding="utf-8")
        words = {Path(name).stem, Path(name).stem.replace("_", "-"), {"version": "spt-frontend-version", "testing-pack-receive": "spt-pack.sh", "testing_pack": "testing-pack", "spt": "scripts/spt"}.get(Path(name).stem, name)}
        assert any(word in text for word in words), f"{where} does not start {name}"


def test_each_command_says_what_it_is_for_how_to_call_it_and_what_comes_next():
    wrong = []
    for name, about in every().items():
        lacks = [what for what, there in (("purpose", about["what"]), ("example", about["calls"]), ("guide", about["guide"]), ("next step", about["then"])) if not there]
        lacks += [f"guide {about['guide']}"] if about["guide"] and not (ROOT / about["guide"]).is_file() else []
        lacks += [f"place for {option}" for option in about["unsorted"]] + [f"line for {command}" for command in about["unnamed"]]
        lacks += [f"text for {option['name']}" for option in about["options"] if not option["help"]]
        for option in about["options"]:
            if option["default"] is not None and option["takes"]:
                # The parser adds the default itself if the text has none. A text that has one as a number names the right one.
                named = re.search(r"\(default:? (\d+)([smhd]?)[),.; ]", option["help"])
                if named and option["default"].replace(".", "", 1).isdigit() and float(named[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[named[2]] != float(option["default"]):
                    lacks.append(f"default of {option['name']}: {named[0]} and not {option['default']}")
            if option["name"].startswith("-") and option["name"] not in about["help"]:
                lacks.append(f"{option['name']} in the help")
        text = about["help"]
        if about["calls"] and not text.index("Most often") < min([text.find(f"\n{title}\n") for title in ("Options", "Commands", "More options") if f"\n{title}\n" in text] or [len(text)]):
            lacks.append("example before the options")
        wrong += [(name, lacks)] if lacks else []
    assert not wrong, "\n".join(f"{name}: {', '.join(lacks)}" for name, lacks in wrong)


def test_a_help_that_is_a_text_has_the_same_parts(tmp_path):
    for name in LIST["by_hand"]:
        text = help_of(name, tmp_path)
        for part in ("usage", "Most often", "Guide", "Next"):
            assert re.search(rf"^{part}", text, re.M), (name, part, text)
        guide = re.search(r"^Guide: (\S+)", text, re.M)[1]
        assert guide == "START-HERE.md" or (ROOT / guide).is_file(), (name, guide)
        # Each line in the options says something, and none has a default that is left out.
        assert not re.search(r"^  (--\S+)(?: [A-Z_]+)?$(?!\n {10,}\S)", text, re.M), (name, text)


def help_of(name, tmp_path):
    path = ROOT / name
    if "images/scanners" in name:
        return subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path[:0] = sys.argv[1:3]; import scan_help as s; n = sys.argv[3]\n"
                               "print((s.overview() if n == 'list-scanners' else s.parser(n)).format_help())", str(ROOT / "images/scanners"), str(ROOT / "commands"), path.stem],
                              capture_output=True, text=True, check=True, timeout=30).stdout
    if name.endswith("version.cjs"):
        text = path.read_text(encoding="utf-8")
        return text[text.index("`usage"):text.index("`);", text.index("`usage"))].replace("`usage", "usage").replace("${", "")
    done = subprocess.run([*(["bash"] if path.suffix == ".sh" else [sys.executable, "-B"]), str(path), "--help"], capture_output=True, text=True, timeout=30, cwd=tmp_path,
                          stdin=subprocess.DEVNULL)
    assert done.returncode == 0 and not any(tmp_path.iterdir()), (name, done)
    return done.stdout


def test_the_help_comes_within_a_second_without_docker(tmp_path):
    env = {"PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin", "HOME": str(tmp_path), "DOCKER_HOST": "unix:///nowhere", "PYTHONPATH": os.environ.get("PYTHONPATH", "")}
    names = [[sys.executable, "-I", "-B", str(ROOT / "scripts/spt"), *words] for words in (["--help"], ["help"], ["help", "fuzz"], ["run", "--help"])]
    names += [[sys.executable, "-B", str(ROOT / name), "--help"] for name in LIST["typed"] if "/" in name and name != "scripts/spt"]
    names += [[sys.executable, "-B", "-m", name, "--help"] for name in LIST["typed"] if "/" not in name]
    slow = []
    for command in names:
        # The best of three, because other tests run at the same time.
        took = []
        for _ in range(3):
            began = time.monotonic()
            done = subprocess.run(command, capture_output=True, text=True, timeout=30, cwd=ROOT, env=env, stdin=subprocess.DEVNULL)
            took.append(time.monotonic() - began)
            assert done.returncode == 0 and done.stdout.startswith("usage"), (command, done)
            if took[-1] < 1:
                break
        if min(took) >= 1:
            slow.append((command[-2:], took))
    assert not slow


# Wrong calls. Each: the command, the words, what the answer names, and the call that it gives.
WRONG = [
    ("scripts/spt", "fuzz reader --time 10m", "spt fuzz", "spt run fuzz reader --time 10m"),
    ("scripts/spt", "server", "spt server", "spt servers"),
    ("scripts/spt", "setings", "spt setings", "spt settings"),
    ("scripts/spt", "ghidra rev", "spt ghidra", "spt run export rev"),
    ("scripts/spt", "--jsno", "--jsno", "spt --json"),
    ("scripts/spt", "status --jsn", "--jsn", "spt status --json"),
    ("scripts/run.py", "fuzz reader --tiem 10m", "--tiem", "spt run fuzz reader --time 10m"),
    ("scripts/run.py", "fuzz --timeout 10m", "--timeout", "spt run fuzz --time 10m"),
    ("scripts/run.py", "fuzz --time ten", "ten", "spt run fuzz --time 10m"),
    ("scripts/run.py", "build --compiler gcc17", "gcc17", "spt run build --compiler gcc16"),
    ("scripts/run.py", "build --sanitizer address", "--sanitizer", "spt run build"),
    ("scripts/run.py", "scan --fast", "--fast", "spt run scan"),
    ("scripts/run.py", "test", "spt run test", "spt run build"),
    ("scripts/run.py", "compare", "RUN", "spt run compare build 1 build 2"),
    ("scripts/reachability.py", "--case crashes --rnu './reader {input}'", "--rnu", "spt reachability --cases crashes --run './reader {input}'"),
    ("scripts/find_fix.py", "--cases crashes --bda v1.0 --build build.sh", "--bda", "spt find-fix --cases crashes --bad v1.0 --build build.sh"),
    ("scripts/project_settings.py", "--jsn", "--jsn", "spt settings --json"),
    ("mcp-servers/setup.py", "--project ~/src", "--project", None),
    ("commands/qa_native.py", "fuz --package fuzz-package", "fuz", "the image's name, then: fuzz --package fuzz-package"),
    ("commands/qa_native.py", "fuzz --package fuzz-package --seeds seeds", "--seeds", "the image's name, then: fuzz --package fuzz-package --corpus seeds"),
    ("commands/qa_native.py", "fuzz --package fuzz-package --cores many", "many", None),
    ("commands/qa_protocol.py", "run --campain campaign.py --target-script server.py", "--campain", "the image's name, then: run --campaign campaign.py --target-script server.py"),
    ("commands/qa_protocol_target.py", "run --campaing campaign.py --port 9 --state-dir s -- docker run x", "--campaing", "python3.12 FILE run --state-dir s --campaign campaign.py --port 9 -- docker run x"),
    ("commands/qa_protocol_target.py", "run --campaign ../README.md --prt 9 --workspace . -- docker run x", "--prt", "python3.12 FILE run --workspace . --campaign ../README.md --port 9 -- docker run x"),
    ("commands/qa_protocol_target.py", "run --campaign tests/../README.md --prt 9 -- docker run x", "--prt", "python3.12 FILE run --campaign tests/../README.md --port 9 -- docker run x"),
    ("commands/native_ci.py", "debug --expct-tests 1", "--expct-tests", "the image's name, then: debug --expect-tests 1"),
    ("commands.ghidra_reader", "exprt-verbose /sample/rev --output /artifacts/rev", "exprt-verbose", "the image's name, then: export-verbose /sample/rev --output /artifacts/rev"),
    ("commands.ghidra_reader", "export-verbose /sample/rev --output /artifacts/rev --jobs-number 2", "--jobs-number", None),
    ("commands/finding_store.py", "lst store.db", "lst", "python3.12 FILE list store.db"),
    ("commands/finding_report.py", "build finding.json --were product", "--were", "python3.12 FILE build finding.json --where product"),
    ("commands.program_search", "serch sensor", "serch", "python3.12 -m commands.program_search search sensor"),
    ("commands.ghidra_sqlite", "save exports/reader reader.sqlite --lable first", "--lable", "python3.12 -m commands.ghidra_sqlite save exports/reader reader.sqlite --label first"),
    ("commands.source_search", "--repo . --qery sensor", "--qery", "python3.12 -m commands.source_search --repo . --query sensor"),
    ("commands.source_trace", "--repo . --fucntion main", "--fucntion", "python3.12 -m commands.source_trace --repo . --function main"),
    ("scripts/file_jobs.py", "inventory --inptu package --artifacts out", "--inptu", "python3.12 FILE inventory --input package --artifacts out"),
    ("scripts/check_runtime_mounts.py", "--engin docker", "--engin", None),
]


def accepted(call):
    """Whether a command takes this call: one of its own examples, or words that its parser reads without a mistake."""
    examples = {command_help.on_one_line(one) for about in every().values() for one, _ in about["calls"]}
    if call in examples or "docker run" in call and any(call in one for one in examples):
        return True
    words = shlex.split(call)
    names = {"settings": "scripts/project_settings.py", "servers": "mcp-servers/status.py", "reachability": "scripts/reachability.py", "find-fix": "scripts/find_fix.py", "run": "scripts/run.py"}
    if len(words) > 1 and words[1].endswith(".py") and str(Path(words[1]).relative_to(ROOT)) in LIST["by_hand"]:
        # They travel alone, and say their usual call in a text.
        return " ".join(words[1:]) in " ".join(subprocess.run([sys.executable, "-B", words[1], *words[2:3] * (words[1].endswith("file_jobs.py")), "--help"], capture_output=True, text=True,
                                                              timeout=30).stdout.split())
    if words[0] == "spt":
        if words[1:] in (["--json"], ["--help"]):
            return True
        name, words = (names[words[1]], words[2:]) if words[1] in names else ("scripts/spt", words[1:])
    elif words[:2] == ["python3.12", "-m"]:
        name, words = words[2], words[3:]
    else:
        name, words = str(Path(words[1]).relative_to(ROOT)), words[2:]
    done = start(name, *words, parse=True)
    return done.returncode == 0 and "parsed" in done.stdout


@pytest.mark.parametrize("name, words, named, right", WRONG, ids=[f"{Path(name).name} {words}"[:60] for name, words, _, _ in WRONG])
def test_a_wrong_call_names_the_wrong_word_and_a_call_that_works(name, words, named, right):
    command = [sys.executable, "-B", *([str(ROOT / name)] if "/" in name else ["-m", name]), *shlex.split(words)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30, cwd=ROOT, stdin=subprocess.DEVNULL)
    text = " ".join((done.stderr or done.stdout).split())
    if not done.stderr:
        text = json.loads(done.stdout)["error"]["message"]
    assert done.returncode not in (0, 130), done
    assert named in text.partition("This works:")[0], text
    call = re.search(r"This works: (.*?)(?:\.? All options: .*)?$", text)[1]
    if right is not None:
        assert call == right.replace("FILE", str(ROOT / name)), text
    if call.startswith("the image's name, then: "):
        done = start(name, *shlex.split(call.partition(": ")[2]), parse=True)
        assert "parsed" in done.stdout, (call, done)
    else:
        assert accepted(call), call


# The examples that need no image

CODE = """#include <stdio.h>
#include <string.h>

struct counters { int read, dropped; };
static struct counters stats;
static char last[64];

/* the sensor value of one line */
static int read_block(const char *line)
{
    if (strlen(line) >= sizeof last) {
        stats.dropped++;
        return -1;
    }
    strcpy(last, line);
    stats.read++;
    return 0;
}

int main(int argc, char **argv)
{
    return argc > 1 ? read_block(argv[1]) : 0;
}
"""
LOG = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018 at pc 0x0000004008f1 bp 0x7ffd sp 0x7ffc
WRITE of size 4 at 0x602000000018 thread T0
    #0 0x4008f0 in read_block /src/src/reader.c:16:5
    #1 0x400a10 in main /src/src/reader.c:23:23
    #2 0x7f00aa in __libc_start_main (/lib64/libc.so.6+0x3ad84)
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/src/reader.c:16:5 in read_block
"""
FINDING = {"id": "crash-1", "title": "Heap buffer overflow", "kind": "heap-buffer-overflow", "severity": "high", "message": "A write past the end of a buffer.",
           "cwe": ["CWE-787"], "location": {"file": "src/reader.c", "line": 16}, "partial_fingerprints": {"sptCrashKey/v1": "0123abcd"}}
# What the answer of each example has. A command that is not here has to end well, and no more.
RIGHT = {
    "finding_report.py build": "", "finding_report.py render": "src/reader.c", "finding_report.py answer": '"spt.finding/1"', "finding_store.py list": "crash-1",
    "finding_store.py get": '"key": "crash-1"', "finding_store.py history": '"who"', "finding_store.py match": "crash-1", "finding_store.py merge": "crash-1",
    "crash_report.py": "read_block", "program_search import ": "station", "program_search status": "station", "program_search search": "readSensorValue",
    "program_search evidence": "readSensorValue", "ghidra_sqlite search": "readSensorValue", "ghidra_sqlite show": "readSensorValue(3)", "ghidra_sqlite changes": "Nothing has changed since the first export",
    "source_search --repo ~/code/reader --query 'sensor": "src/reader.c", "source_search --repo ~/code/reader --query 'read": "read_block", "--name stats.dropped": "stats.dropped++;",
    "--function read_block": "main", "source_trace --repo ~/code/reader --at": "strlen(line) >= sizeof last", "source_history --repo ~/code/reader --at": "Count what is lost",
    "--text": "Read a line", "--change": "Count what is lost", "spt settings reader": "reader", "file_jobs.py list": '"inventory"', "file_jobs.py inventory --help": "--artifacts", "file_jobs.py inventory": '"error": null', "source_census.py": "",
}


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    """A folder that looks like SPT's own to these commands, and what their examples name, in it and in a home."""
    home = tmp_path_factory.mktemp("home")
    spt = home / "spt"
    spt.mkdir()
    for name in ("commands", "common", "scripts", "mcp-servers", "docs", "schemas", "images", "catalog", "requirements"):
        (spt / name).symlink_to(ROOT / name)
    (spt / "exports").mkdir()
    main = function("main", "00101300", "int main(void)\n{\n  return readSensorValue(3);\n}")
    export(spt / "exports/reader", [*STATION, main])
    (spt / "crash.log").write_text(LOG)
    (spt / "finding.json").write_text(json.dumps(FINDING))
    (spt / "old.json").write_text(json.dumps(finding_report.build_record({**FINDING, "id": "crash-0", "partial_fingerprints": {"sptCrashKey/v1": "4567"}}, where="product")))
    (spt / "package").mkdir()
    (spt / "package/one.txt").write_text("one\n")
    code = home / "code/reader"
    (code / "src").mkdir(parents=True)
    (home / "notes").mkdir()
    (home / "notes/sensor.txt").write_text("The sensor value is read once a second.\n")
    git = functools.partial(subprocess.run, cwd=code, check=True, capture_output=True, env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"})
    git(["git", "init", "-q"])
    for text, message in ((CODE.replace("        stats.dropped++;\n", "        /* too long */\n"), "Read a line"), (CODE, "Count what is lost")):
        (code / "src/reader.c").write_text(text)
        git(["git", "add", "."])
        git(["git", "-c", "user.name=A", "-c", "user.email=a@example.com", "commit", "-qm", message])
    (code / "compile_commands.json").write_text(json.dumps([{"directory": str(code), "file": "src/reader.c", "arguments": ["gcc", "-c", "src/reader.c"]}]))
    return home


def test_every_example_that_needs_no_image_runs_as_it_is_written(place, tmp_path):
    spt, code = place / "spt", place / "code/reader"
    env = {"PATH": f"{place / 'bin'}:{os.environ['PATH']}", "HOME": str(place), "USER": "tester", "LOGNAME": "tester"}
    (place / "bin").mkdir()
    for name, words in (("spt", f"{shlex.quote(sys.executable)} -I -B {shlex.quote(str(ROOT / 'scripts/spt'))}"), ("python3.12", f"{shlex.quote(sys.executable)} -B")):
        (place / "bin" / name).write_text(f'#!/bin/sh\nexec {words} "$@"\n')
        (place / "bin" / name).chmod(0o755)
    commit = subprocess.run(["git", "-C", code, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    values = {"COMMIT": commit, "OLD_KEY": "crash-0", "KEY": "crash-1", "VALUE": "0123abcd"}
    ran = []

    def go(call, folder=spt):
        for word, value in values.items():
            call = re.sub(rf"\b{word}\b", value, call)
        done = subprocess.run(["bash", "-c", call], cwd=folder, env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        assert done.returncode == 0, (call, done.stdout[-1500:], done.stderr[-1500:])
        right = next((right for part, right in RIGHT.items() if part in call), "")
        assert right in done.stdout + done.stderr, (call, right, done.stdout[-3000:], done.stderr[-1000:])
        ran.append(call)
        return done.stdout

    here = {name for part in ("typed", "by_hand") for name, where in LIST[part].items() if where == "here"}
    calls = []
    for name, about in every().items():
        if name.split()[0] in here:
            calls += [command_help.on_one_line(call).replace(f"{ROOT}/", "") for call, _ in about["calls"]]
    for name in here & set(LIST["by_hand"]):
        calls += re.findall(r"^ +(python3\S* \S+.*?)(?:  .*)?$", help_of(name, tmp_path).replace(f"{ROOT}/", "").partition("Guide:")[0].partition("Most often")[2].partition("\n\n")[0], re.M)
    calls = list(dict.fromkeys(calls))
    assert len(calls) > 35, calls
    # Each call needs what those before it made.
    order = ("finding_report.py build", "finding_report.py", "finding_store.py init", "finding_store.py put", "finding_store.py list", "finding_store.py get", "finding_store.py history",
             "finding_store.py match", "finding_store.py merge", "ghidra_sqlite save exports/reader reader.sqlite --label", "ghidra_sqlite", "program_search import", "program_search status",
             "program_search search", "program_search evidence", "program_search remove")
    calls.sort(key=lambda call: next((number for number, part in enumerate(order) if part in call), 99))
    docker = shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0   # A user may have no right to use it.
    for call in calls:
        if "finding_store.py merge" in call:
            go(call.partition(" merge")[0] + " put store.db old.json")
        if call.endswith("images --name registry.example.com/security"):
            continue   # It changes the images of this machine. tests/test_image_names.py does it with a stand-in for Docker.
        if call.startswith("spt images") and not docker:
            continue
        if "source_census" in call:
            shutil.copyfile(ROOT / "scripts/source_census.py", code / "source_census.py")   # Its guide has it in the project.
        if "scripts/file_jobs.py" in call and "--help" not in call and "inventory" in call:
            shutil.rmtree(spt / "out", ignore_errors=True)
        said = go(call, code if "source_census" in call or call == "spt settings" else code.parent if call.startswith("spt settings") else spt)
        if "program_search search" in call and "EVIDENCE" not in values:
            values["EVIDENCE"] = f"'{next(hit['evidence'] for hit in json.loads(said)['data']['hits'] if 'readSensorValue' in json.dumps(hit))}'"
        if "program_search status" in call:
            values["COLLECTION"] = f"'{json.loads(said)['data']['collections'][0]['collection']}'"
    assert (spt / "reader-json/manifest.json").is_file() and json.loads((code / "census.json").read_text())
