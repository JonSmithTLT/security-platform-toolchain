#!/usr/bin/env python3
"""Write one compile_commands.json at the root of a built source-graph fixture.

    compile_db.py ROOT [--config base|trace]

Every unit of the main repository and of the lib/tally submodule goes into the one file.
The "trace" configuration adds -DFX_TRACE, which switches the #ifdef'd counters.
"""

import argparse
import json
import sys
from pathlib import Path


CONFIGS = {"base": [], "trace": ["-DFX_TRACE"]}
UNITS = (
    "src/main.c", "src/link.c", "src/store.c", "src/conf.c", "src/pool.c", "src/dump.c",
    "lib/tally/src/tally.c",
)
FLAGS = ["-std=c99", "-O0", "-Wall", "-Iinclude", "-Ilib/tally/include"]


def commands(root, config):
    root = Path(root).resolve()
    entries = []
    for unit in UNITS:
        obj = "build/" + unit.replace("/", "_")[:-2] + ".o"
        entries.append({
            "directory": str(root),
            "file": unit,
            "arguments": ["cc", *FLAGS, *CONFIGS[config], "-c", unit, "-o", obj],
            "output": obj,
        })
    return entries


def write(root, config):
    path = Path(root) / "compile_commands.json"
    path.write_text(json.dumps(commands(root, config), indent=2) + "\n", encoding="utf-8")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", type=Path)
    parser.add_argument("--config", choices=sorted(CONFIGS), default="base")
    args = parser.parse_args(argv)
    print(write(args.root, args.config))
    return 0


if __name__ == "__main__":
    sys.exit(main())
