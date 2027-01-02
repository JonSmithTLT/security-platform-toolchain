"""The two parts of spt.toml that are lists and no options of a command: [folders] and [text].

[folders] says which folders and files of the project are tests, documents and so on. Whoever treats them differently reads
it here, so that a project says it once. [text] is for the text check alone.
"""

import re
from typing import Any, NamedTuple

try:
    from spt_settings import SettingsError, unknown
except ImportError:
    from commands.spt_settings import SettingsError, unknown

# A path that several of them name belongs to the first one here. So product can take a folder back out of tests.
PARTS = ("product", "tests", "documents", "pipeline")
TEXT = ("words", "leave-out", "comments")
TEMPLATE = """\
[folders]

# What the folders and files of this project are. Each is a path from the top, with *, ? and ** as
# in .spt-scan-exclude: "tests" is the one at the top, and "**/tests" is every one.
# Tests, and what they use
# tests = ["tests", "**/testdata"]

# Documents
# documents = ["docs", "**/*.md"]

# Builds and pipelines
# pipeline = ["ci", "Jenkinsfile"]

# The product itself, where a line above would take too much
# product = ["tests/simulator"]


# --- The text in the source code: run-text of spt-scanners ---
[text]

# Words to mark, each with what to write instead. "" if there is nothing better. Whole words, and
# upper and lower case are the same
# words = { "blacklist" = "blocklist", "utilize" = "" }

# Parts of [folders] whose text is not wanted: tests, documents or pipeline
# leave-out = ["tests"]

# Write the comments too
# comments = false
"""


class TextSettings(NamedTuple):
    words: dict[str, str | None]  # the word, and the better one if there is one
    leave_out: tuple[str, ...]
    comments: bool


def path(item: Any, where: str) -> str:
    """A path as .spt-scan-exclude has it, without what makes no difference. not_scanned.py refuses the same ones."""
    text = item.strip() if isinstance(item, str) else ""
    short = re.sub(r"(/\*\*)+$", "", text.removeprefix("./").rstrip("/"))
    parts = short.split("/")
    if set("\\!") & set(short) or {"", ".", ".."} & set(parts) or any("**" in part and part != "**" for part in parts) \
            or not short.isprintable() or "\ufffd" in short or text.startswith("#"):
        raise SettingsError(f"{where}: {item!r} is not a path from the top of the project, such as tests or **/testdata")
    return short


def _known(data: dict[str, dict[str, Any]], section: str, known: tuple[str, ...], where: Any) -> dict[str, Any]:
    values = data.get(section, {})
    for name in values:
        if name not in known:
            raise SettingsError(unknown(where, section, name, known))
    return values


def _list(values: dict[str, Any], name: str, where: str) -> list[Any]:
    found = values.get(name, [])
    if not isinstance(found, list):
        raise SettingsError(f'{where}: {name} must be a list, such as ["tests"]')
    return found


def folders(data: dict[str, dict[str, Any]], where: Any) -> dict[str, tuple[str, ...]]:
    """The paths of each part, from what spt_settings.load() gave. `where` is the file, for a mistake in it."""
    values = _known(data, "folders", PARTS, where)
    return {part: tuple(path(item, f"{where}: [folders] {part}") for item in _list(values, part, f"{where}: [folders]")) for part in PARTS}


def text(data: dict[str, dict[str, Any]], where: Any) -> TextSettings:
    values, place = _known(data, "text", TEXT, where), f"{where}: [text]"
    words, seen = {}, set()
    if not isinstance(values.get("words", {}), dict):
        raise SettingsError(f'{place}: words must be written as {{ "blacklist" = "blocklist" }}')
    for word, use in values.get("words", {}).items():
        word = " ".join(word.split())
        if not word or not isinstance(use, str):
            raise SettingsError(f'{place}: words: each needs a word and a text, such as "blacklist" = "blocklist", or "" for none')
        if word.casefold() in seen:
            raise SettingsError(f"{place}: words has {word!r} twice. Upper and lower case are the same")
        seen.add(word.casefold())
        words[word] = use.strip() or None
    leave_out, named = _list(values, "leave-out", place), folders(data, where)
    for part in leave_out:
        if part not in PARTS[1:]:
            raise SettingsError(f"{place}: leave-out can have {', '.join(PARTS[1:])}, not {part!r}. Folders go into [folders]")
        if not named[part]:
            raise SettingsError(f"{place}: leave-out has {part}, but [folders] doesn't say which folders these are")
    comments = values.get("comments", False)
    if not isinstance(comments, bool):
        raise SettingsError(f"{place}: comments must be true or false")
    return TextSettings(words, tuple(leave_out), comments)
