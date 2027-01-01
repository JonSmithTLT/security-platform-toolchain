"""Start a program with --help, and print what its parser knows, as JSON. For tests/test_command_help.py.

    python3.12 seen.py FILE-OR-MODULE [WORD...]
    python3.12 seen.py --parse FILE-OR-MODULE WORD...     only whether it takes these words: the program itself does not go on
"""

import json
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "commands")]
import command_help  # noqa: E402

# A program can know it under either name.
sys.modules["commands.command_help"] = command_help


def seen(parser, file=None):
    commands = parser._commands()
    hidden = {row.dest for row in commands._choices_actions if row.help == command_help.argparse.SUPPRESS} if commands else set()
    shown = {row.dest for row in commands._choices_actions} if commands else set()
    print(json.dumps({
        "prog": parser.prog, "image": parser.image, "what": parser.description, "calls": parser.calls, "guide": parser.guide, "then": parser.then,
        "unsorted": parser.unsorted() if parser.parts else [], "sorted": bool(parser.parts), "help": parser.format_help(),
        "commands": sorted(set(commands.choices) - hidden if commands else ()), "unnamed": sorted(set(commands.choices) - shown if commands else ()),
        "meant": sorted({*parser.meant.values()} - {*parser._option_string_actions} - set(commands.choices if commands else ()) - {str(one) for action in parser._actions for one in action.choices or ()}),
        "options": [{"name": action.option_strings[-1] if action.option_strings else action.dest, "help": action.help, "takes": action.nargs != 0, "required": action.required,
                     "default": None if action.default is None or action.default is False or action.default in (command_help.argparse.SUPPRESS, "") or action.default == [] else str(action.default)}
                    for action in parser._actions if action.help != command_help.argparse.SUPPRESS and not isinstance(action, (command_help.argparse._HelpAction, command_help.argparse._SubParsersAction))],
    }))
    sys.exit(0)


def parsed(parser, args=None, namespace=None):
    read(parser, args, namespace)
    print("parsed")
    sys.exit(0)


only = sys.argv[1] == "--parse"
name, *words = sys.argv[1 + only:]
if only:
    read, command_help.Parser.parse_args = command_help.Parser.parse_args, parsed
else:
    command_help.Parser.print_help = seen
sys.argv[:] = [name, *words, *([] if only else ["--help"])]
if name.endswith(".py") or "/" in name:
    sys.path.insert(0, str(Path(name).resolve().parent))
    runpy.run_path(name, run_name="__main__")
else:
    runpy.run_module(name, run_name="__main__", alter_sys=True)
