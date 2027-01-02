"""examples/spt.toml has every setting of every command, with the help and the default of the option itself.

After a change to an option: python3.12 tests/test_settings_example.py
"""

import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "commands"), str(ROOT / "scripts")]

import native_ci  # noqa: E402
import project_lists  # noqa: E402
import project_settings  # noqa: E402
import qa_native  # noqa: E402
import qa_protocol  # noqa: E402
import qa_protocol_target  # noqa: E402
import spt_settings  # noqa: E402

from commands.ghidra_reader import verbose_export  # noqa: E402
from tests import answers  # noqa: E402

EXAMPLE = ROOT / "examples/spt.toml"
GUIDE = ROOT / "docs/tasks/settings.md"
HEAD = """\
# Settings of SPT for this project. Keep this file in the folder that you mount into the images.
#
# Every setting is here with its default, switched off. Remove the # in front of one to change it.
# An option on the command line wins over this file. docs/tasks/settings.md has more.
#
# Write a time as "90s", "15m", "12h", "3d" or "1d12h".
"""
TITLES = {
    "fuzz": "Fuzzing a program: qa-native fuzz",
    "replay": "Running crashes again: qa-native replay",
    "triage-log": "Explaining one crash: qa-native triage-log",
    "fixtures": "Shrinking a set of inputs: qa-native fixtures --mode minimise",
    "protocol": "Fuzzing a server: qa-protocol run, also under qa_protocol_target.py",
    "protocol-target": "The server under test in its own container: qa_protocol_target.py run",
    "protocol-replay": "Sending the findings of a server again: qa_protocol_target.py replay --settings FILE",
    "native": "Builds and code analysis: native-rocky8 with a preset, and analyze-source",
    "ghidra-export": "Exporting a program with Ghidra: export-verbose",
}


def sections():
    native = {section.name: section for section in qa_native._parser()[1].values()}
    protocol = {section.name: section for section in qa_protocol.parser_and_settings()[1].values()}
    target = qa_protocol_target.parser_and_settings()[1]
    builds = native_ci.add_settings(argparse.ArgumentParser(), "build and check")
    ghidra = verbose_export.arguments(argparse.ArgumentParser().add_subparsers())
    every = native | protocol | {target.name: target, builds.name: builds, ghidra.name: ghidra}
    return [every[name] for name in spt_settings.SECTIONS]


def text():
    return HEAD + "".join(f"\n\n# --- {TITLES[section.name]} ---\n{section.template()}" for section in sections()) \
        + f"\n\n# --- What the folders are ---\n{project_lists.TEMPLATE}"


def switched_on():
    return "\n".join(re.sub(r"^# (?=[a-z][a-z0-9-]* = )", "", line) for line in EXAMPLE.read_text().splitlines())


def test_the_example_is_what_the_programs_say():
    assert EXAMPLE.read_text(encoding="utf-8") == text(), "Run python3.12 tests/test_settings_example.py"


def test_the_example_changes_nothing_until_it_is_edited():
    assert not any(tomllib.loads(EXAMPLE.read_text()).values())


def test_every_line_of_the_example_works_when_it_is_switched_on():
    values = tomllib.loads(switched_on())
    for section in sections():
        assert set(values[section.name]) == set(section.actions)
        section.apply(values[section.name], "spt.toml")
        for option, action in section.actions.items():
            if section.defaults[option] is not None:
                assert action.default == section.defaults[option], (section.name, option)


def test_every_option_has_a_help_text():
    assert [(s.name, option) for s in sections() for option, action in s.actions.items() if not action.help] == []


def test_the_guide_names_every_part():
    guide = GUIDE.read_text(encoding="utf-8")
    assert [name for name in spt_settings.SECTIONS + spt_settings.LISTS if f"`[{name}]`" not in guide] == []


def settings(*argv):
    return subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/spt"), "settings", *map(str, argv)],
                          capture_output=True, text=True, check=False)


def test_the_command_writes_the_file_once_and_then_shows_it(tmp_path):
    done = settings(tmp_path)
    path = tmp_path / "spt.toml"
    assert done.returncode == 0 and path.read_bytes() == EXAMPLE.read_bytes() and f"Wrote {path}." in done.stdout
    assert "It sets nothing yet" in settings(tmp_path).stdout
    changed = path.read_text().replace('# timeout = "0s"', 'timeout = "3d"', 1)
    path.write_text(changed)
    done = settings(tmp_path)
    assert done.returncode == 0 and '  [fuzz] timeout = "3d"\n' in done.stdout and path.read_text() == changed


@pytest.mark.parametrize("wrong, message", [
    ("[fuzz]\ntimeuot = 3\n", "Did you mean timeout?"), ("[fuzz\n", "spt.toml"), ('[fuzz]\ntimeout = "3 days"\n', "is not a time")])
def test_the_command_names_a_mistake(tmp_path, wrong, message):
    (tmp_path / "spt.toml").write_text(wrong)
    done = settings(tmp_path)
    assert done.returncode == 1 and message in done.stderr and "Traceback" not in done.stderr


def test_the_command_takes_what_the_jobs_take(tmp_path):
    """Each setting with values of every kind. How large a value may be is left to the job."""
    values = ["1.5", '"1.5"', "30", '"30"', '"2m"', '"soon"', '"on"', '"maybe"', "true", "false", "[1]", '"half"']
    wrong = []
    path = tmp_path / "spt.toml"
    for section in sections():
        for option, usual in section.defaults.items():
            for value in values:
                path.write_text(f"[{section.name}]\n{option} = {value}\n")
                read = spt_settings.load(path)[0][section.name][option]
                try:
                    section.read(option, read, "")
                    job = True
                except ValueError:  # the Ghidra reader has its own copy of the class
                    job = False
                try:
                    project_settings.show(path)
                    command = True
                except ValueError:  # the Ghidra reader has its own copy of the class
                    command = False
                if job != command:
                    wrong.append((section.name, option, value, usual, f"job {job}, command {command}"))
    assert wrong == []


def test_the_command_shows_folders_and_words(tmp_path):
    (tmp_path / "spt.toml").write_text("[folders]\ntests = ['tests']\n[text]\nleave-out = ['tests']\n")
    assert "  [folders] tests = [\"tests\"]\n  [text] leave-out = [\"tests\"]\n" in settings(tmp_path).stdout
    for wrong in ("[text]\nleave-out = ['tests']\n", "[fuzz]\ntimeout = [1979-05-27]\n"):
        (tmp_path / "spt.toml").write_text(wrong)
        done = settings(tmp_path)
        assert done.returncode == 1 and "Traceback" not in done.stderr


def test_the_command_says_that_there_is_no_folder(tmp_path):
    done = settings(tmp_path / "gone")
    assert done.returncode == 1 and "could not be written" in done.stderr


def test_a_program_gets_what_the_file_sets(tmp_path):
    def told(code=0):
        done = subprocess.run([sys.executable, "-I", "-B", ROOT / "scripts/spt", "settings", "--json"], cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert done.returncode == code and done.stdout.count("\n") == 1, done
        return answers.check(json.loads(done.stdout))

    place = tmp_path / "spt.toml"
    first = told()
    assert first["data_schema"] == "spt.settings/1" and first["data"] == {"file": str(place), "made": True, "settings": {}} and place.is_file()
    place.write_text('[fuzz]\ntimeout = "3d"\n')
    assert told()["data"] == {"file": str(place), "made": False, "settings": {"fuzz": {"timeout": "3d"}}}
    place.write_text('[fuzz]\ntimeuot = "3d"\n')
    assert "timeuot" in told(1)["error"]["message"]


if __name__ == "__main__":
    EXAMPLE.write_text(text(), encoding="utf-8")
