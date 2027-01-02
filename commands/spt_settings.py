"""Times such as 90m or 3d, and the settings that a project keeps in its spt.toml.

An option on the command line wins over spt.toml, and spt.toml wins over the default of the program. The file only has
limits and switches. What a job works on, such as its target or its folders, always comes from the command line.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import textwrap
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

FILE_NAME = "spt.toml"
MAX_BYTES = 64 * 1024
# One file serves all images, and each image reads only its own parts. So a program knows the names of the others too.
SECTIONS = ("fuzz", "replay", "triage-log", "fixtures", "protocol", "protocol-target", "protocol-replay",
            "native", "ghidra-export")
LISTS = ("folders", "text")  # Parts that are no options of a command. project_lists.py reads them.
NO_FILE = "none"  # as --settings none
CHOICES_LINE, PARTS_LINE = "# One of: ", "# Parts of a second work too, such as 1.5"  # `spt settings` reads them in the example
CORES_LINE = "# all, half or a number"
MAX_CORES = 1024
UNITS = {"w": 7 * 86400, "d": 86400, "h": 3600, "m": 60, "s": 1}
TIME_RE = re.compile(r"(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?")


class SettingsError(ValueError):
    """What is wrong in spt.toml, for the person who wrote it."""


def seconds(text: str) -> int:
    """The seconds of "90", "90s", "15m", "12h", "3d", "1w" or "1d12h". A job itself refuses a number below 0, with its report."""
    text = text.strip().lower()
    if re.fullmatch(r"-?[0-9]{1,12}", text):
        return int(text)
    found = TIME_RE.fullmatch(text) if text.isascii() and len(text) <= 40 else None
    if not text or found is None:
        raise argparse.ArgumentTypeError(f"{text!r} is not a time. Write seconds, or for example 90m, 12h, 3d or 1d12h")
    return sum(int(number) * size for number, size in zip(found.groups(), UNITS.values()) if number)


def exact_seconds(text: str) -> float:
    """As seconds(), and also parts of a second such as 1.5."""
    if re.fullmatch(r"[0-9]{0,12}\.[0-9]{1,6}", text.strip()):
        return float(text)
    return float(seconds(text))


def time_text(value: float) -> str:
    """The shortest text that seconds() reads back as this many whole seconds."""
    rest, parts = int(value), []
    for unit, size in UNITS.items():
        if unit == "w":  # 14d is clearer than 2w
            continue
        count, rest = divmod(rest, size)
        if count:
            parts.append(f"{count}{unit}")
    return "".join(parts) or "0s"


def seconds_text(value: float) -> str:
    """A time in a sentence: 1 second, 0.5 seconds, 15 seconds."""
    return f"{value:g} second{'' if value == 1 else 's'}"


def cores(text: str) -> str:
    """How many CPU cores: all, half or a number."""
    if text not in ("all", "half") and not (text.isascii() and text.isdigit() and 1 <= int(text) <= MAX_CORES):
        raise argparse.ArgumentTypeError(f"{text!r} is not all, half or a number from 1 to {MAX_CORES}")
    return text


def _name(action: argparse.Action) -> str:
    """The first long name. An option can keep an older name after it."""
    return next(name for name in action.option_strings if name.startswith("--")).removeprefix("--")


def unknown(where: Any, section: str, option: str, known: Iterable[str]) -> str:
    known = list(known)
    near = difflib.get_close_matches(option, known, n=1)
    hint = f"Did you mean {near[0]}?" if near else f"It can have: {', '.join(known)}"
    return f"{where}: [{section}] has no setting {option!r}. {hint}"


def defaults(example: str) -> dict[str, dict[str, Any]]:
    """The settings that the example file has, by section, with the values that it shows. All are switched off there."""
    import tomllib

    return tomllib.loads(re.sub(r"^# (?=[a-z][a-z0-9-]* = )", "", example, flags=re.MULTILINE))


def notes(example: str) -> dict[tuple[str, str], list[str]]:
    """The comment lines above each setting in the example file, by section and setting."""
    found, section, lines = {}, "", []
    for line in example.splitlines():
        setting = re.match(r"# ([a-z][a-z0-9-]*) = ", line)
        if line.startswith("["):
            section = line.strip("[]")
        elif setting:
            found[section, setting[1]] = lines
        lines = [*lines, line] if line.startswith("#") and not setting else []
    return found


def shown(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return f'"{value}"' if isinstance(value, str) else _text(value) if not isinstance(value, bool) else str(value).lower()


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "on" if value else "off"
    return str(value)


class Section:
    """The options of one command that spt.toml can set."""

    def __init__(
        self, name: str, parser: argparse.ArgumentParser, options: Iterable[str], examples: dict[str, str] | None = None,
    ) -> None:
        """examples has a value to show for each option without a default, as spt.toml writes it."""
        assert name in SECTIONS, name
        self.name, self.examples = name, examples or {}
        actions = {_name(action): action for action in parser._actions if any(name.startswith("--") for name in action.option_strings)}
        self.actions = {option: actions[option] for option in options}
        self.defaults = {option: action.default for option, action in self.actions.items()}

    def read(self, option: str, value: Any, where: str) -> Any:
        """The value as the option itself would read it."""
        action = self.actions[option]
        if not isinstance(value, (bool, int, float, str)):
            raise SettingsError(f"{where}: {option} must be one number, text or switch")
        if action.nargs == 0:  # a switch such as --pcap
            if not isinstance(value, bool):
                raise SettingsError(f"{where}: {option} must be true or false")
            return action.const if value else self.defaults[option]
        text = _text(value)
        try:
            read = action.type(text) if action.type is not None else text
        except (argparse.ArgumentTypeError, TypeError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, argparse.ArgumentTypeError) else f"{text!r} is not a valid value"
            raise SettingsError(f"{where}: {option}: {reason}") from exc
        if action.choices is not None and read not in action.choices:
            raise SettingsError(f"{where}: {option} must be one of {', '.join(map(str, action.choices))}, not {text!r}")
        return read

    def apply(self, values: dict[str, Any], where: str) -> None:
        """Make the values the defaults of the parser, so that the command line still wins."""
        found = {}
        for option, value in values.items():
            if option not in self.actions:
                raise SettingsError(unknown(where, self.name, option, self.actions))
            found[option] = self.read(option, value, f"{where}: [{self.name}]")
        for option, value in found.items():
            self.actions[option].default = value

    def words(self, values: dict[str, Any]) -> list[str]:
        """The values as options, for a command that hands them on to another one."""
        found = []
        for option, value in values.items():
            if self.actions[option].nargs == 0:
                found += [f"--{option}"] if value else []
            else:
                found.append(f"--{option}={_text(value)}")
        return found

    def template(self) -> str:
        """This part of the example file: each setting with what it does and its default, switched off."""
        lines = [f"[{self.name}]"]
        for option, action in self.actions.items():
            default = self.defaults[option]
            help_text = " ".join((action.help or "").split()) % {"default": default} if action.help else ""
            help_text = help_text[:1].upper() + help_text[1:]
            lines.append("")
            lines += [f"# {line}" for line in textwrap.wrap(help_text, 96)]
            if action.choices is not None:
                lines.append(f"{CHOICES_LINE}{', '.join(map(str, action.choices))}")
            if action.type is exact_seconds:
                lines.append(PARTS_LINE)
            if action.type is cores:
                lines.append(CORES_LINE)
            if action.nargs == 0:
                shown = "false"
            elif default is None:
                shown = f"{self.examples[option]}   # an example: it has no fixed default"
            elif action.type in (seconds, exact_seconds) and default == int(default):
                shown = f'"{time_text(default)}"'
            else:
                shown = str(default) if isinstance(default, (int, float)) else f'"{default}"'
            lines.append(f"# {option} = {shown}")
        return "\n".join(lines) + "\n"


def add_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--settings", type=Path, default=None, metavar="FILE",
                        help=f"Settings of the project (default: {FILE_NAME} in the project folder, if there is one). "
                             f"{NO_FILE}: use no file")


def load(path: Path) -> tuple[dict[str, dict[str, Any]], Path | None]:
    """What this file says, by section, and its path. Nothing if there is no such file."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except (FileNotFoundError, NotADirectoryError):
        return {}, None
    except OSError as exc:
        raise SettingsError(f"{path} could not be read: {exc.strerror}") from exc
    if len(raw) > MAX_BYTES:
        raise SettingsError(f"{path} is larger than {MAX_BYTES // 1024} KiB")
    try:
        import tomllib
    except ImportError as exc:  # a command that runs on the host, with an older Python
        raise SettingsError(f"{path} needs Python 3.11 or later. Use it, or give the settings as options") from exc
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SettingsError(f"{path}: {exc}") from exc
    for name, values in data.items():
        if name not in SECTIONS + LISTS:
            near = difflib.get_close_matches(name, SECTIONS + LISTS, n=1)
            raise SettingsError(f"{path}: there is no part [{name}]. " + (
                f"Did you mean [{near[0]}]?" if near else f"The parts are: {', '.join(SECTIONS + LISTS)}"))
        if not isinstance(values, dict):
            raise SettingsError(f"{path}: {name} must be a part of its own: [{name}]")
    return data, path


def note_text(path: Path | None, values: dict[str, Any], over: Sequence[str]) -> str:
    """What came from the file. over names the settings that the command line replaces."""
    used = [f"{option} {_text(value)}" for option, value in values.items() if option not in over]
    replaced = f". The command line replaces {', '.join(over)}" if over else ""
    return f"Settings from {path}: {', '.join(used) or 'none'}{replaced}."


def parse(
    parser: argparse.ArgumentParser, argv: Sequence[str] | None, sections: dict[str, Section], *, folder: Any,
    command: str = "command", read: Callable[[Sequence[str] | None], argparse.Namespace] | None = None,
) -> argparse.Namespace:
    """parse_args, with the settings of the project as the defaults.

    sections has the Section of each command that has one, and args.<command> names the command. folder(args) is the folder
    of the project, where spt.toml is unless --settings names another file, or None. read replaces parser.parse_args. The
    result has settings_note, a line that says what came from the file or "", settings_path and settings_values, all parts.
    """
    read = read or parser.parse_args
    args = read(argv)
    args.settings_note, args.settings_values, args.settings_path = "", {}, None
    section = sections.get(getattr(args, command, "") or "")
    if section is None:
        return args
    named = getattr(args, "settings", None)
    place = folder(args) if named is None else None
    if str(named) == NO_FILE or (named is None and place is None):
        return args
    try:
        data, path = load(named or Path(place) / FILE_NAME)
        if named is not None and path is None:
            raise SettingsError(f"there is no settings file {named}")
        args.settings_path, args.settings_values = path, data
        values = data.get(section.name, {})
        if not values:
            return args
        section.apply(values, str(path))
    except SettingsError as exc:
        message = f"The settings are not right, so nothing was started. {exc}"
        if hasattr(parser, "refused"):  # answer.Parser, whose answers a program reads.
            parser.refused("INVALID_SETTINGS", message)
        parser.exit(2, f"{message}\n")
    given = read(argv)
    given.settings_path, given.settings_values = path, data
    over = [option for option in values if getattr(given, section.actions[option].dest) != section.actions[option].default]
    given.settings_note = note_text(path, values, over)
    return given
