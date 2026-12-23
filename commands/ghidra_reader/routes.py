"""Protocol descriptions and input checks shared by the reader CLI and MCP."""

from copy import deepcopy

from jsonschema import Draft7Validator

from .config import require


TEXT = {"type": "string", "minLength": 1, "maxLength": 4096}
HANDLE = {"type": "string", "minLength": 1, "maxLength": 64}
COUNT = {"type": "integer", "minimum": 0, "maximum": 2147483647}
TOOLS = {
    "repositories": ("List repositories visible to this session.", {}),
    "browse": ("List one repository folder by canonical absolute path, starting at /.",
               {"repository": TEXT, "path": TEXT}),
    "open_program": ("Open a saved program read-only if its latest Ghidra revision matches. "
                     "Use the returned program_id in this session.",
                     {"repository": TEXT, "program_path": TEXT, "revision": {**COUNT, "minimum": 1}}),
    "programs": ("List the open programs and their session handles.", {}),
    "functions": ("Read 1–20 functions per page in address order. Start at offset 0. "
                  "page.offset echoes the start. Follow page.next_offset until null.",
                  {"program_id": HANDLE, "offset": COUNT,
                   "limit": {"type": "integer", "minimum": 1, "maximum": 20}}),
    "close_program": ("Release one handle without saving. The other open program remains available.",
                      {"program_id": HANDLE}),
}


DATA_TOOLS = {
    "defined_data": ("Read 1–20 saved data definitions in listing order, including generated labels. "
                     "Cite source, block and address together. Start at 0 and follow page.next_offset until null.",
                     {"program_id": HANDLE, "offset": COUNT,
                      "limit": {"type": "integer", "minimum": 1, "maximum": 20}}),
    "struct_layout": ("Look up one exact C structure or union name on this handle. Check the type path and "
                      "byte offsets. Missing names return empty. Ambiguous names are refused. The fields are the "
                      "whole layout only when fields_complete is true. Over 256 fields, an ok reply is one page "
                      "of field_total: pass page.next_cursor back as cursor until it is null. Members "
                      "marked view share bytes. Set nested to true to see the member count of nested structures "
                      "and the call that opens each one. Repeat the call while a member is marked lookup_budget.",
                      {"program_id": HANDLE, "name": {"type": "string", "maxLength": 128,
                                                        "pattern": r"^[A-Za-z_][A-Za-z_0-9]*(?![\s\S])"},
                       "cursor": {"type": "string", "pattern": r"^[0-9]{1,10}\.[0-9a-f]{16}(?![\s\S])"},
                       "nested": {"type": "boolean"}}),
}
# These take the place of the server's tools on a local project. It has no repositories and no revisions.
LOCAL_TOOLS = {
    "browse": ("List one folder of the project by canonical absolute path, starting at /.", {"path": TEXT}),
    "open_program": ("Open one program of the project by its path in browse. "
                     "Use the returned program_id in this session.", {"program_path": TEXT}),
}
# Omitting these keeps the original request and reply.
OPTIONAL = {"cursor", "nested"}


def available(with_data=False, research=False, local=False):
    if local:
        tools = available(with_data, research)
        return {name: LOCAL_TOOLS.get(name, tool) for name, tool in tools.items() if name != "repositories"}
    if with_data:
        return {**TOOLS, **DATA_TOOLS}
    return {**TOOLS, "struct_layout": DATA_TOOLS["struct_layout"]} if research else TOOLS


def input_schema(tool, local=False):
    fields = deepcopy(available(True, local=local)[tool][1])
    return {"type": "object", "properties": fields, "additionalProperties": False,
            "required": [key for key in fields if key not in OPTIONAL]}


def leaf(name):
    return (type(name) is str and name.strip() and name.isprintable() and name not in (".", "..")
            and "/" not in name and "\\" not in name)


def file_path(value):
    return value.startswith("/") and all(leaf(s) for s in value[1:].split("/"))


def validate(tool, arguments, local=False):
    require(tool in available(True, local=local)
            and Draft7Validator(input_schema(tool, local)).is_valid(arguments), "INVALID_ARGUMENT")
    for key, value in arguments.items():
        if key in ("revision", "limit", "offset"):
            require(type(value) is int, "INVALID_ARGUMENT")
        elif key == "repository":
            require(leaf(value), "INVALID_ARGUMENT")
        elif key in ("path", "program_path"):
            if key == "path" and value == "/":
                continue
            require(file_path(value), "INVALID_ARGUMENT")
