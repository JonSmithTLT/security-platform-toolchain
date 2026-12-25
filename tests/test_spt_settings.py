"""Times such as 3d, and spt.toml: the command line wins over the file, and the file over the defaults."""

import argparse
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "commands"))

import spt_settings  # noqa: E402


@pytest.mark.parametrize("text, expected", [
    ("0", 0), ("90", 90), ("90s", 90), ("15m", 900), ("12h", 43200), ("3d", 259200), ("1w", 604800), ("1D12h", 129600),
    (" 2h30m ", 9000),
])
def test_a_time_is_read(text, expected):
    assert spt_settings.seconds(text) == expected


@pytest.mark.parametrize("text", ["", "3 days", "h", "-5m", "1.5h", "12h1d", "3dd", "\u0663d", "9" * 50])
def test_what_is_no_time_is_refused(text):
    with pytest.raises(argparse.ArgumentTypeError, match="is not a time"):
        spt_settings.seconds(text)


@pytest.mark.parametrize("value", [0, 1, 59, 60, 3600, 90000, 259200, 1209600, 1209661])
def test_a_shown_time_reads_back(value):
    assert spt_settings.seconds(spt_settings.time_text(value)) == value


def test_days_are_shown_as_days():
    assert spt_settings.time_text(14 * 86400) == "14d"


def run(tmp_path, *argv, toml=None):
    if toml is not None:
        (tmp_path / "spt.toml").write_text(toml, encoding="utf-8")
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    fuzz = commands.add_parser("fuzz")
    fuzz.add_argument("--target")
    fuzz.add_argument("--timeout", type=spt_settings.seconds, default=15, help="How long, default %(default)s")
    fuzz.add_argument("--max-allocation-mb", type=int, default=1024)
    fuzz.add_argument("--record", choices=["on", "off"], default="on")
    fuzz.add_argument("--pcap", action="store_true")
    spt_settings.add_option(fuzz)
    commands.add_parser("doctor")
    section = spt_settings.Section("fuzz", fuzz, ["timeout", "max-allocation-mb", "record", "pcap"])
    return spt_settings.parse(parser, argv, {"fuzz": section}, folder=lambda _args: tmp_path), section


def test_without_a_file_nothing_changes(tmp_path):
    args, _ = run(tmp_path, "fuzz")
    assert (args.timeout, args.settings_note) == (15, "")


def test_the_file_replaces_the_defaults(tmp_path):
    args, _ = run(tmp_path, "fuzz", toml='[fuzz]\ntimeout = "3d"\nmax-allocation-mb = 0\nrecord = false\npcap = true\n')
    assert (args.timeout, args.max_allocation_mb, args.record, args.pcap) == (259200, 0, "off", True)
    assert args.settings_note == (
        f"Settings from {tmp_path}/spt.toml: timeout 3d, max-allocation-mb 0, record off, pcap on.")


def test_the_command_line_wins(tmp_path):
    args, _ = run(tmp_path, "fuzz", "--timeout", "2h", toml='[fuzz]\ntimeout = "3d"\nmax-allocation-mb = 7\n')
    assert (args.timeout, args.max_allocation_mb) == (7200, 7)
    assert args.settings_note.endswith("max-allocation-mb 7. The command line replaces timeout.")


def test_another_file_can_be_named(tmp_path, capsys):
    (tmp_path / "long.toml").write_text('[fuzz]\ntimeout = "9d"\n')
    args, _ = run(tmp_path, "fuzz", "--settings", str(tmp_path / "long.toml"), toml='[fuzz]\ntimeout = "3d"\n')
    assert args.timeout == 9 * 86400
    with pytest.raises(SystemExit):
        run(tmp_path, "fuzz", "--settings", str(tmp_path / "gone.toml"))
    assert "there is no settings file" in capsys.readouterr().err


def test_parts_of_a_second():
    assert spt_settings.exact_seconds("1.5") == 1.5 and spt_settings.exact_seconds("2m") == 120


def test_the_parts_of_other_images_are_left_alone(tmp_path):
    args, _ = run(tmp_path, "fuzz", toml='[ghidra-export]\nanything = 1\n')
    assert (args.timeout, args.settings_note) == (15, "")


def test_a_command_without_settings_does_not_read_the_file(tmp_path):
    args, _ = run(tmp_path, "doctor", toml="broken")
    assert args.command == "doctor"


@pytest.mark.parametrize("toml, message", [
    ('[fuzz]\ntimeuot = "3d"\n', "Did you mean timeout?"),
    ('[fuzz]\ntarget = "/bin/sh"\n', "has no setting 'target'"),
    ('[fuz]\ntimeout = 3\n', "Did you mean [fuzz]?"),
    ('[fuzz]\ntimeout = "3 days"\n', "is not a time"),
    ('[fuzz]\ntimeout = [3]\n', "must be one number"),
    ('[fuzz]\nmax-allocation-mb = "much"\n', "'much' is not a valid value"),
    ('[fuzz]\nrecord = "maybe"\n', "must be one of on, off"),
    ('[fuzz]\npcap = "yes"\n', "must be true or false"),
    ("fuzz = 3\n", "[fuzz]"),
    ("[fuzz\n", "spt.toml"),
])
def test_a_mistake_in_the_file_stops_the_job_and_is_named(tmp_path, capsys, toml, message):
    with pytest.raises(SystemExit) as stopped:
        run(tmp_path, "fuzz", toml=toml)
    assert stopped.value.code == 2
    assert message in capsys.readouterr().err


def test_the_template_is_the_defaults(tmp_path):
    _, section = run(tmp_path, "fuzz", toml='[fuzz]\ntimeout = "3d"\n')
    text = section.template()
    assert '# timeout = "15s"' in text and "How long, default 15" in text
    on = "\n".join(line.removeprefix("# ") if " = " in line else line for line in text.splitlines())
    assert tomllib.loads(on) == {
        "fuzz": {"timeout": "15s", "max-allocation-mb": 1024, "record": "on", "pcap": False}}
