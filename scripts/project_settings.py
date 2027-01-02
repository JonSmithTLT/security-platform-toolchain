#!/usr/bin/env -S python3.12 -I -B
"""Write the settings file of a project, or check the one it has: `spt settings FOLDER`."""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "commands"))
import answer  # noqa: E402
import project_lists  # noqa: E402
import spt_settings  # noqa: E402

EXAMPLE = ROOT / "examples" / spt_settings.FILE_NAME
GUIDE = "docs/tasks/settings.md"
FORM = "spt.settings/1"


def show(path):
    """What the file sets, and what is wrong in it. A job checks how large or small a value may be when it starts."""
    data, _ = spt_settings.load(path)
    example = EXAMPLE.read_text(encoding="utf-8")
    known, notes = spt_settings.defaults(example), spt_settings.notes(example)
    lines = []
    project_lists.folders(data, path)
    project_lists.text(data, path)
    for section, values in data.items():
        if section in spt_settings.LISTS:
            lines += [f"  [{section}] {option} = {spt_settings.shown(value)}" for option, value in values.items()]
            continue
        for option, value in values.items():
            if option not in known[section]:
                raise spt_settings.SettingsError(spt_settings.unknown(path, section, option, known[section]))
            usual = known[section][option]
            text, note = spt_settings.shown(value), notes[section, option]
            choices = [line.removeprefix(spt_settings.CHOICES_LINE) for line in note if line.startswith(spt_settings.CHOICES_LINE)]
            if spt_settings.CORES_LINE in note:
                try:
                    spt_settings.cores(("on" if value else "off") if isinstance(value, bool) else str(value))
                except argparse.ArgumentTypeError as exc:
                    raise spt_settings.SettingsError(f"{path}: [{section}] {option}: {exc}") from exc
            elif isinstance(usual, str) and usual[:1].isdigit():
                read = spt_settings.exact_seconds if spt_settings.PARTS_LINE in note else spt_settings.seconds
                try:
                    read(str(value))
                except argparse.ArgumentTypeError as exc:
                    raise spt_settings.SettingsError(f"{path}: [{section}] {option}: {exc}") from exc
            elif isinstance(usual, bool):
                if not isinstance(value, bool):
                    raise spt_settings.SettingsError(f"{path}: [{section}] {option} must be true or false, not {text}")
            elif isinstance(usual, int) and (isinstance(value, bool) or re.fullmatch(r"[+-]?[0-9]+", str(value)) is None):
                raise spt_settings.SettingsError(f"{path}: [{section}] {option} must be a whole number, not {text}")
            elif choices and (("on" if value else "off") if isinstance(value, bool) else value) not in choices[0].split(", "):
                raise spt_settings.SettingsError(f"{path}: [{section}] {option} must be one of {choices[0]}, not {text}")
            lines.append(f"  [{section}] {option} = {text}")
    return lines


def main(argv=None):
    parser = answer.parser(argv, prog="spt settings", description="Write the settings file of a project, spt.toml, or check the one that is there. The new file lists every setting with its default, switched off.", allow_abbrev=False, guide=GUIDE,
                           calls=[("spt settings", "Write spt.toml into this folder, or say what the one here sets"), ("spt settings reader", "The same for another folder")],
                           then="Remove the # in front of a setting in spt.toml to change it. Every job reads the file by itself.")
    parser.add_argument("folder", type=Path, nargs="?", default=Path("."),
                        help="the folder that you mount into the images (default: this folder)")
    parser.add_argument("--json", action="store_true", help="answer for a program, on standard output")
    args = parser.parse_args(argv)
    path = (args.folder.expanduser() / spt_settings.FILE_NAME).absolute()

    def failed(code, text):
        print(json.dumps(answer.failed(FORM, code, text))) if args.json else print(text, file=sys.stderr)
        return 1

    def done(made):
        print(json.dumps(answer.found(FORM, {"file": str(path), "made": made, "settings": {} if made else spt_settings.load(path)[0]})))
        return 0
    try:
        try:
            with path.open("x", encoding="utf-8") as stream:
                stream.write(EXAMPLE.read_text(encoding="utf-8"))
            if args.json:
                return done(True)
            print(f"Wrote {path}. Every setting is in it with its default, switched off.\n"
                  f"Remove the # in front of a setting to change it. {ROOT / GUIDE} explains them.")
        except FileExistsError:
            changed = show(path)
            if args.json:
                return done(False)
            print(f"{path} is there already and was not changed. " + (
                "It sets:\n" + "\n".join(changed) if changed else "It sets nothing yet, so the defaults hold."))
    except spt_settings.SettingsError as exc:
        return failed("INVALID_SETTINGS", str(exc))
    except OSError as exc:
        return failed("NOT_WRITTEN", f"{path} could not be written: {exc.strerror}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
