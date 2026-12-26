"""Check an answer of SPT to a program against the forms that schemas/answers promises."""

import json
from pathlib import Path

from jsonschema import Draft7Validator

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


def check(answer):
    """Fail if it lacks one of the seven keys, or a field that its data_schema promises. Return the answer."""
    # An error can say more than the form names, such as choices.
    Draft7Validator(schema("spt.answer/1")).validate(answer)
    if answer["data"] is not None:
        rule = _strict(schema(answer["data_schema"]))
        Draft7Validator(rule).validate(answer["data"])
    return answer
