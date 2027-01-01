"""The help of every command of SPT, and what a command says about a mistake in its own line.

A command gives its Parser what argparse does not know: the usual calls, the options sorted by what a person wants to do,
the guide and the next step. The help starts with the purpose and the usual calls, and names the default of each option. A
mistake is told with the wrong word, the nearest right one, and a call that works as it is written.
tests/commands.toml lists all commands, and tests/test_command_help.py checks each of them.
"""

import argparse
import difflib
import functools
import re
import shlex
import shutil
import sys
import textwrap
from pathlib import Path
from typing import NoReturn

ROOT = Path(__file__).resolve().parents[1]
IMAGES = "registry.internal/security-platform/spt-"
HELP = ("-h", "--help")


def in_image(image, call, *options, watch=False, makes="results"):
    """The whole line that starts a command of an image, as the guides have it. Each of `options` gets a line of its own.
    With `watch` it gets the terminal. `makes` is the folder for what it writes, because Docker would make it as root."""
    first = f"docker run --rm{' -it' * watch} --network none --user \"$(id -u):$(id -g)\""
    return (f"mkdir -p {makes} &&\n" if makes else "") + " \\\n    ".join([first, *options, f"{IMAGES}{image}:latest {call}"])


# Where the folder that a person is in, and the one for the results, are in an image that reads /workspace and writes /artifacts.
IN_OUT = '-v "$PWD:/workspace:ro" -v "$PWD/results:/artifacts"'


def typed():
    """How a person starts this file, if it is no command of `spt`: as they did it now."""
    return f"python3.12 {shlex.quote(sys.argv[0])}"


def width():
    return max(min(shutil.get_terminal_size((90, 24)).columns, 100), 50)


class _Form(argparse.HelpFormatter):
    """The options of one part, each with its default."""

    def __init__(self, prog):
        super().__init__(prog, max_help_position=28, width=width() - 1)

    def _split_lines(self, text, width):
        return textwrap.wrap(" ".join(text.split()), width, break_long_words=False, break_on_hyphens=False)

    def _get_default_metavar_for_optional(self, action):
        return "PATH" if action.type is Path else "NUMBER" if action.type is int else action.dest.rpartition("_")[2].upper()

    def _get_default_metavar_for_positional(self, action):
        return action.dest.upper()

    def _get_help_string(self, action):
        text, default = action.help or "", action.default
        if action.option_strings and action.nargs != 0 and "default" not in text.lower() and default not in (None, "", argparse.SUPPRESS) and default != []:
            text += f" (default: {str(default).replace('%', '%%')})"
        return text


class _Mistake(Exception):
    def __init__(self, parser, message):
        super().__init__(message)
        self.parser = parser


class Parser(argparse.ArgumentParser):
    """Options as argparse has them, and a help that is enough on its own.

    calls   (call, what it does), the usual one first. A call in an image is the whole line from in_image().
    parts   {title: [options or commands]}, in the order of the help. What no part names comes last.
    guide   the page with more, such as docs/tasks/runs.md
    then    what to do after it, one line or more
    meant   {another word: the right option}, for words that other programs have for the same
    image   true if the command is what an image starts, so that only the words after the image's name are typed
    """

    _reading = False

    def __init__(self, *args, calls=(), parts=None, guide=None, then=None, meant=None, image=False, **options):
        self.calls, self.parts, self.meant, self.image = list(calls), parts or {}, meant or {}, image
        self.guide, self.then, self.works, self.as_typed = guide, then, None, None
        super().__init__(*args, **options)

    def about(self, **facts):
        """Say one of these, or the description, after the options were added."""
        for name, fact in facts.items():
            setattr(self, name, fact)

    def add_subparsers(self, **options):
        options.setdefault("parser_class", functools.partial(type(self), image=self.image))
        commands = super().add_subparsers(**options)
        add = commands.add_parser

        def add_parser(name, **about):
            # The line in the list of commands is also the purpose, if the command says no more about itself.
            if about.get("help") not in (None, argparse.SUPPRESS):
                about.setdefault("description", f"{about['help'][:1].upper()}{about['help'][1:].rstrip('.')}.")
            return add(name, **about)
        commands.add_parser = add_parser
        return commands

    # The help

    def _commands(self):
        return next((action for action in self._actions if isinstance(action, argparse._SubParsersAction)), None)

    def format_usage(self):
        if self.usage:
            return super().format_usage()
        words = ["docker run [DOCKER'S OPTIONS] IMAGE" + "".join(self.prog.partition(" ")[1:])] if self.image else [self.prog]
        form, more = _Form(self.prog), False
        for action in self._actions:
            if action.help == argparse.SUPPRESS:
                continue
            if isinstance(action, argparse._SubParsersAction):
                words.append("COMMAND")
            elif not action.option_strings:
                words.append(form._format_args(action, form._metavar_formatter(action, action.dest.upper())(1)[0]))
            elif action.required:
                words.append(action.option_strings[-1] + " " * (action.nargs != 0) + form._format_args(action, form._get_default_metavar_for_optional(action)))
            more = more or bool(action.option_strings) and not action.required and not isinstance(action, argparse._HelpAction)
        return f"usage: {' '.join(words)}{' [OPTIONS]' * more}\n"

    def format_help(self):
        wide, parts = width(), [self.format_usage().rstrip()]
        for text in (self.description or "").strip().split("\n\n"):
            parts.append(textwrap.fill(" ".join(text.split()), wide, break_long_words=False, break_on_hyphens=False))
        if self.calls:
            parts.append(calls_text(self.calls, wide))
        parts.extend(self._parts())
        if self.epilog:
            parts.append(textwrap.fill(" ".join(self.epilog.split()), wide, break_long_words=False, break_on_hyphens=False))
        last = []
        if self.guide:
            last.append(f"Guide: {guide_place(self.guide)}")
        if self.then:
            last.append(textwrap.fill(f"Next:  {' '.join(self.then.split())}", wide, subsequent_indent=" " * 7, break_long_words=False, break_on_hyphens=False))
        return "\n\n".join(part for part in [*parts, "\n".join(last)] if part) + "\n"

    def _parts(self):
        """The options and commands as texts, each with its title."""
        commands = self._commands()
        rows = {row.dest: row for row in commands._choices_actions} if commands else {}
        left = [action for action in self._actions if action is not commands and action.help != argparse.SUPPRESS and not isinstance(action, argparse._HelpAction)]
        for title, names in self.parts.items():
            named = [action for name in names for action in left if name in (*action.option_strings, action.dest)]
            left = [action for action in left if action not in named]
            yield self._part(title, [rows.pop(name) for name in names if name in rows], named)
        yield self._part("Commands", [row for row in rows.values() if row.help != argparse.SUPPRESS], [])
        yield self._part("More options" if self.parts else "Options", [], left)

    def _part(self, title, commands, options):
        if not commands and not options:
            return ""
        form = _Form(self.prog)
        form.start_section(title)
        form.add_arguments([*commands, *options])
        form.end_section()
        return form.format_help().strip("\n").replace(f"{title}:", title, 1)

    def unsorted(self):
        """The options that no part names, for the test."""
        named = {name for names in self.parts.values() for name in names}
        return [action.option_strings[-1] if action.option_strings else action.dest for action in self._actions if action.help != argparse.SUPPRESS
                and not isinstance(action, (argparse._HelpAction, argparse._SubParsersAction)) and not named & {*action.option_strings, action.dest}]

    # A mistake

    def parse_args(self, args=None, namespace=None):
        words = [str(word) for word in (sys.argv[1:] if args is None else args)]
        try:
            return self._read(words, namespace)
        except _Mistake as wrong:
            hints, call = self._meant(words, wrong)
            at = wrong.parser
            at.works = call
            at.error(f"{wrong}{'.' * (not str(wrong).endswith(('.', '?')))} {' '.join(hints)}" if hints else str(wrong))

    def parse_known_args(self, args=None, namespace=None):
        if Parser._reading:
            return super().parse_known_args(args, namespace)
        Parser._reading = True
        try:
            return super().parse_known_args(args, namespace)
        except _Mistake as wrong:
            Parser._reading = False
            wrong.parser.works = None
            wrong.parser.error(str(wrong))
        finally:
            Parser._reading = False

    def _read(self, words, namespace=None):
        """parse_args, with a _Mistake for whatever is wrong."""
        Parser._reading = True
        try:
            read, rest = super().parse_known_args(words, namespace)
            if rest:
                at, _ = self._deepest(words)
                what = "there is no option" if rest[0].startswith("-") else "there is no place for"
                raise _Mistake(at, f"{what} {rest[0].partition('=')[0] if rest[0].startswith('--') else rest[0]}")
            return read
        except _Mistake as wrong:
            # argparse misses a required option first, also if it is there and mistyped.
            typed = self._mistyped(words, wrong.parser) if "arguments are required" in str(wrong) else None
            if typed:
                raise _Mistake(wrong.parser, f"there is no option {typed}") from None
            raise
        finally:
            Parser._reading = False

    def _mistyped(self, words, at):
        """The first word that looks like an option, is none, and is close to one."""
        options = [name for parser in {at, self} for name in parser._option_string_actions if name.startswith("--")]
        words = words[:words.index("--")] if "--" in words else words
        for word in (word.partition("=")[0] for word in words if word.startswith("--")):
            if not any(option.startswith(word) for option in options) and (at.meant.get(word) in options or near(word, options)):
                return word
        return None

    def _deepest(self, words):
        """The parser of the command that these words name, and where its own words begin."""
        at, start = self, 0
        for place, word in enumerate(words):
            commands = at._commands()
            if commands and word in commands.choices:
                at, start = commands.choices[word], place + 1
        return at, start

    def _meant(self, words, wrong):
        """What was probably meant, as sentences, and a call that works as it is written."""
        words, hints, first = list(words), [], wrong.parser
        for _ in range(6):
            changed = self._mended(words, wrong)
            if not changed:
                break
            words, hint = changed
            if hint and hint not in hints:
                hints.append(hint)
            if set(HELP) & set(words):
                return hints, self._typed(words)
            try:
                self._read(words)
            except _Mistake as other:
                wrong = other
            except SystemExit:  # such as --version
                break
            else:
                return hints, self._typed(words)
        return hints[:1], usual(first) or usual(self)

    def _typed(self, words):
        if self.as_typed:   # A program that reads these words for another one knows how a person types them.
            return self.as_typed(words)
        line = " ".join(word if re.fullmatch(r"[\w./:=,+@%-]+", word) else shlex.quote(word) for word in words)
        return f"the image's name, then: {line}" if self.image else f"{self.prog} {line}".rstrip()

    def _mended(self, words, wrong):
        """The words with one mistake repaired, and a sentence about it. None if nobody can say what was meant."""
        at, message = wrong.parser, str(wrong)
        options = {name: action for parser in {at, self} for action in parser._actions for name in action.option_strings if action.help != argparse.SUPPRESS}
        found = re.match(r"there is no (option|place for) (.*)", message, re.S)
        if found:
            name = found[2]
            place = next((number for number, word in enumerate(words) if word == name or found[1] == "option" and word.startswith(f"{name}=")), None)
            if place is None:
                return None
            right = (at.meant.get(name) in options and at.meant[name]) or (near(name, [option for option in options if option.startswith("--")]) if name.startswith("--") else None)
            if right:
                return [*words[:place], words[place].replace(name, right, 1), *words[place + 1:]], f"Did you mean {right}?"
            value = found[1] == "option" and "=" not in words[place] and place + 1 < len(words) and not words[place + 1].startswith("-")
            return [*words[:place], *words[place + 1 + value:]], ""
        found = re.match(r"argument ([^:]+): (.*)", message, re.S)
        if not found:
            return None
        action = next((action for action in at._actions if found[1] in ("/".join(action.option_strings), action.metavar, action.dest)), None)
        if action is None:
            return None
        bad = re.search(r"invalid (?:choice|.* value): '(.*?)'(?: \(|$)", found[2])
        if not action.option_strings:
            _, start = self._deepest(words)
            place = next((number for number in range(start, len(words)) if bad and words[number] == bad[1]), None)
            right = place is not None and (at.meant.get(bad[1]) or near(bad[1], list(map(str, action.choices or ()))))
            return ([*words[:place], right, *words[place + 1:]], f"Did you mean {right}?") if right else None
        place = next((number for number, word in enumerate(words) if word.partition("=")[0] in action.option_strings), None)
        if place is None:
            return None
        if "not allowed with" in found[2]:
            return [*words[:place], *words[place + 1 + (action.nargs != 0 and "=" not in words[place]):]], ""
        right = bad and near(bad[1], list(map(str, action.choices or ())))
        value, hint = right or at._example_of(action), f"Did you mean {right}?" if right else ""
        if value is None:
            return None
        if "expected" in found[2]:
            return [*words[:place + 1], value, *words[place + 1:]], hint
        if "=" in words[place]:
            return [*words[:place], f"{words[place].partition('=')[0]}={value}", *words[place + 1:]], hint
        return [*words[:place + 1], value, *words[place + 2:]], hint

    def _example_of(self, action):
        """A value that this option takes: from the usual calls, from its choices or its default."""
        for call, _ in self.calls:
            words = shlex.split(on_one_line(call))
            for word, value in zip(words, [*words[1:], ""]):
                if word in action.option_strings:
                    return value
        value = next(iter(action.choices or ()), action.default)
        return None if value in (None, argparse.SUPPRESS, "") or isinstance(value, (list, bool)) else str(value)

    def told(self, message):
        """What a person reads about a mistake."""
        prog = self.prog.partition(" ")[2] or self.prog if self.image else self.prog
        works = self.works or usual(self)
        lines = [self.format_usage().rstrip(), "", f"{prog}: {message}"]
        if works:
            lines.append(f"This works: {works}")
        if self.add_help:
            lines.append(f"All options: {self._typed([*self.prog.split()[1:], '--help']) if self.image else f'{self.prog} --help'}")
        return "\n".join(lines) + "\n"

    def error(self, message) -> NoReturn:
        if Parser._reading:
            raise _Mistake(self, message)
        self.exit(2, self.told(message))

    def sentence(self, message):
        """The same for a program, in one text."""
        works = self.works or usual(self)
        return f"{self.prog}: {message}" + (("" if message.endswith((".", "?")) else ".") + f" This works: {works}" if works else "")


def near(word, others):
    """The one of the others that was probably meant, or None."""
    short = {other.lower().lstrip("-"): other for other in others}
    found = difflib.get_close_matches(word.lower().lstrip("-"), list(short), 1, 0.6)
    begins = [other for other in short if len(word.lstrip("-")) > 2 and other.startswith(word.lower().lstrip("-"))]
    return short[found[0]] if found else short[begins[0]] if len(begins) == 1 else None


def usual(parser):
    return on_one_line(parser.calls[0][0]) if parser.calls else None


def on_one_line(call):
    return re.sub(r"( \\)?\n\s*", " ", call)


def guide_place(guide):
    """Where the guide is: its file on this machine, or its place in SPT for somebody who is in an image."""
    return str(ROOT / guide) if (ROOT / guide).is_file() else f"{guide} in SPT's folder"


def calls_text(calls, wide, title="Most often"):
    """The usual calls, each with what it does: beside it if all are short, or else above it."""
    longest = max(len(call) for call, _ in calls)
    lines = [title]
    if longest <= 38 and not any("\n" in call for call, _ in calls):
        for call, what in calls:
            lines += textwrap.wrap(what, wide, initial_indent=f"  {call:<{longest}}  ", subsequent_indent=" " * (longest + 4), break_long_words=False, break_on_hyphens=False)
    else:
        for call, what in calls:
            lines += textwrap.wrap(f"{what}:", wide, initial_indent="  ", subsequent_indent="  ", break_long_words=False, break_on_hyphens=False)
            lines += [f"    {line}" for line in call.split("\n")]
    return "\n".join(lines)
