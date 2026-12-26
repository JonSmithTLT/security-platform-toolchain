"""The commands of the `spt` launcher: the pages, its help and what it starts name the same ones."""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
OWN = {"settings", "replace-ghidra", "servers"}
COMPONENTS = {"pack", "init", "update", "tasks", "status", "rollback"}


def run(*arguments, launcher=ROOT / "scripts/spt"):
    return subprocess.run([sys.executable, "-I", "-B", launcher, *arguments], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=30)


def listed(launcher=ROOT / "scripts/spt"):
    done = run("--help", launcher=launcher)
    assert done.returncode == 0, done
    return set(re.findall(r"^    ([a-z][a-z-]*)(?:\s|$)", done.stdout, re.MULTILINE))


def test_help_lists_every_command():
    assert listed() == OWN | COMPONENTS


@pytest.mark.parametrize("command", sorted(OWN | COMPONENTS))
def test_each_command_has_help(command):
    done = run(command, "--help")
    # `servers` is also a program that people start as status.py.
    name = "status.py" if command == "servers" else f"spt {command}"
    assert done.returncode == 0 and done.stdout.startswith(f"usage: {name}"), done


def test_the_pages_name_only_commands_that_exist():
    named = {}
    for page in (path for folder in ("scripts", "docs", "tests/containers", "images", "mcp-servers") for path in (ROOT / folder).rglob("*.md")):
        for command in re.findall(r"`(?:python3\.12 )?(?:\S*/)?spt ([a-z][a-z-]*)", page.read_text(encoding="utf-8")):
            named.setdefault(command, page)
    assert OWN <= named.keys()
    assert not {command: str(page) for command, page in named.items() if command not in OWN | COMPONENTS}


def test_a_command_in_another_place_is_refused():
    refused = run("--", "settings")
    assert refused.returncode == 1 and refused.stderr.startswith("USAGE") and "Traceback" not in refused.stderr


def test_a_launcher_that_travels_alone_lists_only_what_it_can_do(tmp_path):
    alone = tmp_path / "delivery/spt"
    alone.parent.mkdir()
    shutil.copyfile(ROOT / "scripts/spt", alone)
    assert listed(alone) == COMPONENTS
    refused = run("servers", "--help", launcher=alone)
    assert refused.returncode == 1 and refused.stderr.startswith("USAGE")
