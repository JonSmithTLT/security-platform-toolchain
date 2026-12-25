#!/usr/bin/env -S python3.12 -I -B
"""Write the settings file of a project, or check the one it has: `spt settings FOLDER`.

The new spt.toml lists every setting with its default, switched off. Remove the # in front of one to change it.
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "commands"))
import spt_settings  # noqa: E402

EXAMPLE = ROOT / "examples" / spt_settings.FILE_NAME
GUIDE = "docs/tasks/settings.md"


def show(path):
    """What the file sets, and a check that each setting exists. A job checks the values when it starts."""
    data, _ = spt_settings.load(path)
    known = spt_settings.names(EXAMPLE.read_text(encoding="utf-8"))
    lines = []
    for section, values in data.items():
        for option, value in values.items():
            if option not in known[section]:
                raise spt_settings.SettingsError(spt_settings.unknown(path, section, option, known[section]))
            lines.append(f"  [{section}] {option} = {spt_settings.shown(value)}")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(prog="spt settings", description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path, nargs="?", default=Path("."),
                        help="the folder that you mount into the images (default: this folder)")
    path = (parser.parse_args(argv).folder.expanduser() / spt_settings.FILE_NAME).absolute()
    try:
        try:
            with path.open("x", encoding="utf-8") as stream:
                stream.write(EXAMPLE.read_text(encoding="utf-8"))
            print(f"Wrote {path}. Every setting is in it with its default, switched off.\n"
                  f"Remove the # in front of a setting to change it. {ROOT / GUIDE} explains them.")
        except FileExistsError:
            changed = show(path)
            print(f"{path} is there already and was not changed. " + (
                "It sets:\n" + "\n".join(changed) if changed else "It sets nothing yet, so the defaults hold."))
    except spt_settings.SettingsError as exc:
        print(exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"{path} could not be written: {exc.strerror}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
