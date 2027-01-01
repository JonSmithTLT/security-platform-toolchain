"""Check an answer of SPT to a program against the forms that schemas/answers promises, and with the one reader of one_reader.py."""

import json
import re
import sys
from pathlib import Path

from jsonschema import Draft7Validator, Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
import one_reader  # noqa: E402

FOLDER = Path(__file__).resolve().parents[1] / "schemas/answers"


def schema(name):
    """The promised form of spt.search/1 and so on."""
    return json.loads((FOLDER / f"{name.replace('/', '.')}.json").read_text(encoding="utf-8"))


def _strict(rule):
    """The same form, but without any field that it does not name. A reader has to accept such a field, and a change of SPT has
    to add it to the form."""
    if isinstance(rule, list):
        return [_strict(part) for part in rule]
    if not isinstance(rule, dict):
        return rule
    more = {"additionalProperties": False} if rule.get("type") == "object" and "properties" in rule and "additionalProperties" not in rule else {}
    return {**{key: _strict(value) for key, value in rule.items()}, **more}


def strict(name):
    """The promised form, where a field that it does not name is a mistake."""
    return _strict(schema(name))


def check(answer):
    """Fail if it lacks one of the seven keys, or a field that its data_schema promises. Return the answer."""
    # An error can say more than the form names, such as choices.
    Draft7Validator(schema("spt.answer/1")).validate(answer)
    if answer["data"] is not None:
        Draft7Validator(strict(answer["data_schema"])).validate(answer["data"])
    one_reader.read(answer)
    return answer


def check_forms(tools):
    """Fail if Claude's API refuses the form of a tool's arguments. Claude Code then leaves the tool out without telling anyone.
    A program can also cut a long description, and an agent then doesn't see its end."""
    for tool in tools:
        form = tool.inputSchema
        assert len(tool.description or "") <= 2048, tool.name
        Draft202012Validator.check_schema(form)
        assert form.get("type") == "object" and not form.keys() & {"oneOf", "anyOf", "allOf"}, f"{tool.name}: {sorted(form)}"
        assert all(re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", name) for name in form.get("properties", {})), tool.name
