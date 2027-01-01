"""The commands of the `spt` launcher: the pages, its help and what it starts name the same ones."""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
OWN = {"run", "images", "project-image", "settings", "replace-ghidra", "browser-tests", "find-fix", "reachability", "servers", "allow-agents"}
COMPONENTS = {"pack", "init", "update", "tasks", "status", "rollback"}


def run(*arguments, launcher=ROOT / "scripts/spt"):
    return subprocess.run([sys.executable, "-I", "-B", launcher, *arguments], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=30)


def test_status_without_components_says_what_it_does_not_cover(tmp_path):
    done = run("status", "--root", tmp_path / "root")
    assert done.returncode == 0 and "No active components from a delivery." in done.stdout
    named = set(re.findall(r"^  spt ([a-z]+) ", done.stdout, re.MULTILINE))
    assert named == {"images", "servers", "init"} and named <= listed()
    # The launcher of a delivery came without those commands.
    alone = tmp_path / "spt"
    alone.write_bytes((ROOT / "scripts/spt").read_bytes())
    said = run("status", "--root", tmp_path / "root", launcher=alone).stdout
    assert "spt init DELIVERY" in said and "spt servers" not in said


def listed(launcher=ROOT / "scripts/spt"):
    done = run("--help", launcher=launcher)
    assert done.returncode == 0, done
    return set(re.findall(r"^(?:  spt|   ) ([a-z][a-z-]*)(?:\s|$)", done.stdout, re.MULTILINE)) - {"help"}


def test_help_lists_every_command():
    assert listed() == OWN | COMPONENTS


@pytest.mark.parametrize("command", sorted(OWN | COMPONENTS))
def test_each_command_has_help_under_its_own_name(command):
    done = run(command, "--help")
    assert done.returncode == 0 and done.stdout.startswith(f"usage: spt {command}"), done


def test_the_pages_name_only_commands_that_exist():
    named = {}
    for page in (path for folder in ("scripts", "docs", "tests/containers", "images", "mcp-servers") for path in (ROOT / folder).rglob("*.md")):
        for command in re.findall(r"`(?:python3\.12 )?(?:\S*/)?spt ([a-z][a-z-]*)", page.read_text(encoding="utf-8")):
            named.setdefault(command, page)
    assert OWN <= named.keys()
    assert not {command: str(page) for command, page in named.items() if command not in OWN | COMPONENTS}


def test_a_command_in_another_place_is_refused():
    refused = run("--", "settings")
    assert refused.returncode == 1 and refused.stderr.startswith("INVALID_ARGUMENTS") and "Traceback" not in refused.stderr


def test_a_launcher_that_travels_alone_lists_only_what_it_can_do(tmp_path):
    alone = tmp_path / "delivery/spt"
    alone.parent.mkdir()
    shutil.copyfile(ROOT / "scripts/spt", alone)
    assert listed(alone) == COMPONENTS
    refused = run("reachability", "--help", launcher=alone)
    assert refused.returncode == 1 and refused.stderr.startswith("INVALID_ARGUMENTS")


def test_reachability_answers_through_the_launcher(tmp_path):
    crash = tmp_path / "crash.bin"
    crash.write_bytes(b"x")
    done = run("reachability", "--json", "--cases", str(crash), "--run", "true {input}", "--output", str(tmp_path / "out"))
    assert done.returncode == 0 and '"spt.reachability/2"' in done.stdout and '"no_path_found"' in done.stdout, done
