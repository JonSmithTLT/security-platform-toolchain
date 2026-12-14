"""Offline checks for the Ghidra reader's structured outputs."""

import json
from unittest import TestCase

from jsonschema import Draft7Validator

from commands.ghidra_reader.responses import output_schema, response


SOURCE = {"server": "example.invalid:13100", "repository": "samples", "program_path": "/v1/weather", "revision": 4}
PROGRAM = {"program_id": "first", "repository": "samples", "program_path": "/v1/weather",
           "revision": 4, "function_count": 4, "listed_function_count": 3, "import_count": 1, "read_only": True}
FUNCTION = {"address": "001000", "name": "read_temperature", "is_thunk": False, "is_external": False,
            "signature": None, "plate_comment": None}
PAGE = {"offset": 0, "limit": 1, "total": 3, "next_offset": 1, "function_count": 4, "import_count": 1}
EXAMPLES = {
    "repositories": ("repository", {"repository": "samples"}, {}),
    "browse": ("entry", {"name": "v1", "path": "/v1", "kind": "folder", "revision": None}, {}),
    "open_program": ("program", PROGRAM, {"source": SOURCE}),
    "programs": ("program", PROGRAM, {}),
    "functions": ("function", FUNCTION, {"source": SOURCE, "page": PAGE}),
    "close_program": ("closed_program", {"program_id": "first"}, {}),
}


class ReaderResponseTests(TestCase):
    def test_published_schemas_and_exact_json(self):
        for tool, (kind, row, context) in EXAMPLES.items():
            with self.subTest(tool=tool):
                schema = output_schema(tool)
                Draft7Validator.check_schema(schema)
                validator = Draft7Validator(schema)
                result = response(tool, [row], **context)
                self.assertEqual(json.loads(json.dumps(result)), {
                    "schema": "spt.tool-result/1", "tool": tool, "kind": kind, "status": "ok",
                    "records": [row], "source": context.get("source"), "page": context.get("page"), "error": None,
                })
                validator.validate(result)
                for change in ({"extra": 1}, {"records": []}, {"records": [dict(row, extra=1)]},
                               {"records": [json.dumps(row)]}, {"kind": "wrong"}, {"status": "empty"}):
                    self.assertFalse(validator.is_valid({**result, **change}))
                for key in row:
                    incomplete = {k: v for k, v in row.items() if k != key}
                    self.assertFalse(validator.is_valid({**result, "records": [incomplete]}))

    def test_schema_and_returned_rows_are_independent(self):
        output_schema("open_program")["properties"]["records"]["items"]["required"].clear()
        self.assertIn("read_only", output_schema("open_program")["properties"]["records"]["items"]["required"])
        row = dict(PROGRAM)
        result = response("programs", [row])
        row["program_id"] = "changed"
        self.assertEqual(result["records"][0]["program_id"], "first")
        with self.assertRaises(ValueError):
            output_schema("unsupported")

    def test_partial_and_error_results_never_publish_records_or_pages(self):
        for tool, (_, row, _) in EXAMPLES.items():
            for partial in (False, True):
                with self.subTest(tool=tool, partial=partial):
                    result = response(tool, error="READ_FAILED", partial=partial)
                    self.assertEqual(result["status"], "partial" if partial else "error")
                    self.assertEqual(result["error"], {"code": "READ_FAILED"})
                    self.assertEqual(result["records"], [])
                    self.assertIsNone(result["page"])
                    validator = Draft7Validator(output_schema(tool))
                    validator.validate(result)
                    for change in ({"error": None}, {"page": PAGE}, {"records": [row]}):
                        self.assertFalse(validator.is_valid({**result, **change}))
                    with self.assertRaises(ValueError):
                        response(tool, [row], error="READ_FAILED", partial=partial)
        for bad in ("", "bad", "BAD\n", "READ FAILED", {"code": "BAD"}, 1):
            with self.assertRaises(ValueError):
                response("functions", error=bad)
        with self.assertRaises(ValueError):
            response("functions", partial=True)
        with self.assertRaises(ValueError):
            response("functions", error="READ_FAILED", page=PAGE)
        with self.assertRaises(ValueError):
            response("functions", error="READ_FAILED", partial=1)

    def test_scoped_results_need_consistent_source_and_read_only_program(self):
        for tool, rows in (("open_program", [PROGRAM]), ("functions", [FUNCTION])):
            options = {"page": PAGE} if tool == "functions" else {}
            for source in (None, {}, dict(SOURCE, extra=1), dict(SOURCE, revision=0),
                           dict(SOURCE, revision=True), dict(SOURCE, revision=4.0)):
                with self.subTest(tool=tool, source=source), self.assertRaises(ValueError):
                    response(tool, rows, source=source, **options)
        for change in ({"repository": "elsewhere"}, {"program_path": "/new"}, {"revision": 5},
                       {"read_only": False}, {"read_only": 1}, {"function_count": -1}, {"listed_function_count": 5}):
            with self.assertRaises(ValueError):
                response("open_program", [{**PROGRAM, **change}], source=SOURCE)
        for tool in ("open_program", "close_program"):
            _, row, context = EXAMPLES[tool]
            for rows in ([], [row, row]):
                with self.assertRaises(ValueError):
                    response(tool, rows, **context)
        with self.assertRaises(ValueError):
            response("browse", [{"name": "x", "path": "/x", "kind": "unknown", "revision": 4}])

    def test_function_page_boundaries_and_empty_lists(self):
        for tool in ("programs", "browse", "repositories"):
            self.assertEqual(response(tool)["status"], "empty")
        last = dict(PAGE, offset=2, limit=2, next_offset=None)
        row = dict(FUNCTION, signature="int read_temperature(void)", plate_comment="Sample")
        self.assertEqual(response("functions", [row], source=SOURCE, page=last)["status"], "ok")
        for page in (dict(PAGE, total=0, function_count=0, import_count=0, next_offset=None),
                     dict(PAGE, offset=3, next_offset=None)):
            self.assertEqual(response("functions", source=SOURCE, page=page)["status"], "empty")
        for page in (None, {}, dict(PAGE, extra=1), dict(PAGE, offset=-1), dict(PAGE, limit=0),
                     dict(PAGE, function_count=2), dict(PAGE, function_count=5), dict(PAGE, import_count=False),
                     dict(PAGE, limit=True), dict(PAGE, limit=21), dict(PAGE, total=3.0), dict(PAGE, next_offset=0),
                     dict(PAGE, next_offset=2), dict(PAGE, next_offset=None), dict(last, next_offset=3)):
            with self.subTest(page=page), self.assertRaises(ValueError):
                response("functions", [row], source=SOURCE, page=page)
        for rows in ([], [row, row], [dict(row, is_thunk=1)], [dict(row, signature={})], json.dumps([row])):
            with self.assertRaises(ValueError):
                response("functions", rows, source=SOURCE, page=PAGE)

    def test_function_address_order(self):
        page = dict(PAGE, total=2, limit=2, next_offset=None)
        for address in ("1000", "0fff", "ram:1001", "1001\n", ""):
            with self.assertRaises(ValueError):
                response("functions", [FUNCTION, dict(FUNCTION, address=address)], source=SOURCE, page=page)
