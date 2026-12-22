"""Offline tests for how qa-protocol turns failed checks into findings and SARIF."""

from __future__ import annotations

import copy
import json
import re
import runpy
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol_findings as qpf  # noqa: E402

TEMPLATE = ROOT / "examples/qa/protocol/campaign_template.py"
WRITER = runpy.run_path(str(ROOT / "images/result-normalizers/result-normalizers.py"))

# The parts of the SARIF 2.1.0 schema that the shared writer uses, closed against any other property.
TEXT = {"type": "string", "minLength": 1}
MESSAGE = {"type": "object", "required": ["text"], "properties": {"text": TEXT}, "additionalProperties": False}
LEVEL = {"enum": ["none", "note", "warning", "error"]}
SARIF_RESULT = {
    "type": "object",
    "required": ["message"],
    "additionalProperties": False,
    "properties": {
        "ruleId": TEXT,
        "level": LEVEL,
        "message": MESSAGE,
        "occurrenceCount": {"type": "integer", "minimum": 1},
        "partialFingerprints": {"type": "object", "additionalProperties": {"type": "string"}},
        "properties": {"type": "object"},
        "locations": {
            "type": "array",
            "uniqueItems": True,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "physicalLocation": {"type": "object"},
                    "logicalLocations": {
                        "type": "array",
                        "uniqueItems": True,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {"name": TEXT, "fullyQualifiedName": TEXT, "kind": TEXT},
                        },
                    },
                },
            },
        },
    },
}
SARIF_SUBSET = {
    "type": "object",
    "required": ["version", "runs"],
    "properties": {
        "version": {"const": "2.1.0"},
        "runs": {"type": "array", "minItems": 1, "items": {
            "type": "object",
            "required": ["tool", "results"],
            "properties": {
                "results": {"type": "array", "items": SARIF_RESULT},
                "tool": {"type": "object", "required": ["driver"], "properties": {"driver": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {"name": TEXT, "rules": {"type": "array", "uniqueItems": True, "items": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {"id": TEXT, "shortDescription": MESSAGE, "defaultConfiguration": {
                            "type": "object", "properties": {"level": LEVEL}}},
                    }}},
                }}},
            },
        }},
    },
}


def _groups(*failures, protocol="kv", literals=("no reply", "internal error reply: ")):
    """The checked export after failures given as (case index, case name, text)."""
    groups = qpf.FailureGroups(protocol, literals)
    for index, name, text in failures:
        groups.add(text, index, index, name)
    return qpf.checked_groups(json.loads(json.dumps(groups.export())), len({f[0] for f in failures}))


def _sarif(findings):
    return WRITER["tool_result_to_sarif"](WRITER["tool_result"]("protocol-fuzzing", "kv", findings))


# --------------------------------------------------------------------------------------------------
# What a check is called.
# --------------------------------------------------------------------------------------------------


def test_the_literals_of_the_failure_calls_name_the_checks(tmp_path):
    script = tmp_path / "campaign.py"
    script.write_text(
        's_string("hunter2")\n'
        'log.log_info("just a note")\n'
        'log.log_fail(f"bad answer {reply!r}")\n'
        'log.log_fail(description="too slow: %s" % seconds)\n'
        'log.log_fail("wrong code {}".format(code))\n'
        'raise BoofuzzFailure("login refused")\n'
        'log.log_fail(": ")\n',
        encoding="utf-8",
    )
    literals = qpf.check_literals(script)
    assert "hunter2" not in literals and "just a note" not in literals and ": " not in literals
    named = {text: qpf.classify(text, literals) for text in (
        "bad answer b'hunter2'", "too slow: 12.5", "wrong code 500", "login refused")}
    assert named == {
        "bad answer b'hunter2'": ("check-bad-answer", "bad answer"),
        "too slow: 12.5": ("check-too-slow", "too slow"),
        "wrong code 500": ("check-wrong-code", "wrong code"),
        "login refused": ("check-login-refused", "login refused"),
    }


def test_a_script_that_does_not_parse_names_no_check(tmp_path):
    script = tmp_path / "campaign.py"
    script.write_text("def broken(:\n", encoding="utf-8")
    assert qpf.check_literals(script) == ()


@pytest.mark.parametrize(
    ("text", "rule_id"),
    [
        ("Target connection reset.", "boofuzz-connection-reset"),
        ("Target connection reset -- considered a failure case when triggered from post_send", "boofuzz-connection-reset"),
        ("Target connection lost (socket error: 103 aborted): You may have a network issue", "boofuzz-connection-lost"),
        ("Cannot connect to target; target presumed down. Note: ...", "boofuzz-connect-failed"),
        ("Nothing received from target.", "boofuzz-no-reply"),
        ("hunter2 was sent back", qpf.UNNAMED_RULE),
        ("", qpf.UNNAMED_RULE),
    ],
)
def test_boofuzz_texts_and_texts_without_fixed_words(text, rule_id):
    got, check = qpf.classify(text, ("no reply",))
    assert got == rule_id and "hunter2" not in check


def test_the_longest_literal_wins_and_long_or_foreign_names_stay_distinct():
    literals = ("bad reply to GET", "bad reply")
    assert qpf.classify("bad reply to GET x", literals)[0] == "check-bad-reply-to-get"
    long_names = tuple(f"{'very ' * 20}long text {end}" for end in ("one", "two"))
    rules = {qpf.classify(text, long_names)[0] for text in long_names}
    rules |= {qpf.classify(text, ("\u5fdc\u7b54\u306a\u3057",))[0] for text in ("\u5fdc\u7b54\u306a\u3057",)}
    assert len(rules) == 3 and all(re.fullmatch(r"check-[a-z0-9-]+", rule) for rule in rules)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("set:[set.String3:4]", ("set", ("set.String3",))),
        ("set->get:[get.key:0]", ("set->get", ("get.key",))),
        ("set:[set.b:0, set.a:1]", ("set", ("set.a", "set.b"))),
        ("set:[set.odd:name:7]", ("set", ("set.odd:name",))),
        ("set", ("", ())),
        ("set:[]", ("", ())),
        ("set:[set.key]", ("", ())),
        ("set:[set.key:x]", ("", ())),
        ("", ("", ())),
    ],
)
def test_case_names(name, expected):
    assert qpf.parse_case_name(name) == expected


# --------------------------------------------------------------------------------------------------
# Counting.
# --------------------------------------------------------------------------------------------------


def test_repeats_are_counted_with_the_first_case_and_bounded_examples():
    data = _groups(*((i, f"set:[set.value:{i}]", f"internal error reply: b'x{i}'") for i in range(3, 40)))
    finding, = qpf.build_findings(data, "kv")
    assert finding["occurrences"] == 37 and finding["first_case"] == {
        "id": "case-0003", "index": 3, "name": "set:[set.value:3]"}
    assert len(finding["example_cases"]) == qpf.MAX_EXAMPLE_CASES
    assert finding["example_cases_omitted"] == 37 - qpf.MAX_EXAMPLE_CASES
    assert finding["check"] == "internal error reply" and finding["message_path"] == "set"


def test_another_check_message_or_field_is_another_finding():
    data = _groups(
        (1, "set:[set.value:0]", "no reply"),
        (2, "set:[set.value:1]", "internal error reply: b'x'"),
        (3, "set:[set.key:0]", "no reply"),
        (4, "set->get:[get.key:0]", "no reply"),
    )
    assert [g["occurrences"] for g in data["groups"]] == [1, 1, 1, 1]
    assert len({f["id"] for f in qpf.build_findings(data, "kv")}) == 4


def test_a_case_with_several_changed_fields_joins_the_finding_of_one_field():
    data = _groups(
        (1, "set:[set.value:0]", "no reply"),
        (2, "set:[set.key:0, set.value:0]", "no reply"),
        (3, "set:[set.a:0, set.b:0]", "no reply"),
        (4, "set:[set.b:1, set.a:2]", "no reply"),
    )
    assert [(g["fields"], g["occurrences"], g["cases_with_other_fields"]) for g in data["groups"]] == [
        (["set.value"], 2, 1), (["set.a", "set.b"], 2, 0)]
    message = qpf.build_findings(data, "kv")[0]["message"]
    assert "2 cases failed" in message and "(1 case changed other fields too)" in message


def test_a_case_counts_once_per_check_and_in_every_check_it_fails():
    data = _groups(*(
        (1, "set:[set.value:0]", text) for text in ("no reply", "no reply", "internal error reply: b'x'")))
    assert data["failed_checks"] == 2 and [g["occurrences"] for g in data["groups"]] == [1, 1]


def test_kinds_past_the_limit_are_counted_in_one_finding(monkeypatch):
    monkeypatch.setattr(qpf, "MAX_FINDINGS", 3)
    data = _groups(*((i, f"set:[set.f{i % 5}:{i}]", "no reply") for i in range(1, 21)))
    findings = qpf.build_findings(data, "kv")
    assert [f["rule_id"] for f in findings] == ["check-no-reply"] * 3 + [qpf.BEYOND_LIMIT_RULE]
    assert findings[-1]["occurrences"] == data["beyond_limit"] == 8 and "8 more failed checks" in findings[-1]["message"]
    assert sum(f["occurrences"] for f in findings) == 20


def test_a_case_name_of_another_form_is_still_a_finding():
    finding, = qpf.build_findings(_groups((5, "odd name", "no reply")), "kv")
    assert finding["message_path"] == "" and "logical_locations" not in finding
    assert "does not say which message" in finding["message"]
    assert "locations" not in _sarif([finding])["runs"][0]["results"][0]


def test_fingerprints_are_the_same_in_another_job_and_differ_by_place():
    first = _groups((3, "set:[set.value:0]", "internal error reply: b'a'"))["groups"][0]
    later = _groups((900, "set:[set.value:77]", "internal error reply: b'b'"))["groups"][0]
    assert first["key"] == later["key"]
    others = [
        _groups((3, "set:[set.key:0]", "internal error reply: b'a'")),
        _groups((3, "x->set:[set.value:0]", "internal error reply: b'a'")),
        _groups((3, "set:[set.value:0]", "no reply")),
        _groups((3, "set:[set.value:0]", "internal error reply: b'a'"), protocol="other"),
    ]
    assert len({first["key"], *(data["groups"][0]["key"] for data in others)}) == 5
    # Pinned: a changed key would make every known problem look new. Raise the /v1 name with it.
    assert qpf.fingerprint("kv", "check-no-reply", "set", ("set.value",)) == (
        "140bb08fed7d8a05daf2cbc837f70a9810422e3736d366b8bf5e17928d947370")


def _broken(change):
    data = _groups((1, "set:[set.value:0]", "no reply"), (2, "set:[set.value:1]", "no reply"))
    data = copy.deepcopy(data)
    change(data, data["groups"][0])
    return data


@pytest.mark.parametrize(
    "change",
    [
        lambda d, g: d.pop("groups"),
        lambda d, g: d.pop("beyond_limit"),
        lambda d, g: d.update(failed_checks=True),
        lambda d, g: d.update(failed_checks=3),
        lambda d, g: d.update(failed_checks=1, beyond_limit=-1),
        lambda d, g: d["groups"].append(dict(g)),
        lambda d, g: d["groups"].append("x"),
        lambda d, g: d.update(groups=[], failed_checks=0),
        lambda d, g: g.update(key="short"),
        lambda d, g: g.update(rule_id="Not a rule"),
        lambda d, g: g.update(check=None),
        lambda d, g: g.update(fields="set.value"),
        lambda d, g: g.update(occurrences="2"),
        lambda d, g: g.update(occurrences=3),
        lambda d, g: g.update(cases_with_other_fields=3),
        lambda d, g: g.update(example_cases=[]),
        lambda d, g: g["example_cases"][0].pop("index"),
    ],
)
def test_malformed_groups_are_refused(change):
    with pytest.raises(ValueError):
        qpf.checked_groups(_broken(change), 2)


def test_missing_groups_are_refused():
    for data in (None, [], {}):
        with pytest.raises(ValueError):
            qpf.checked_groups(data, 0)


# --------------------------------------------------------------------------------------------------
# tool-result.json and SARIF.
# --------------------------------------------------------------------------------------------------


def test_findings_fit_the_result_contract_and_sarif_and_hold_no_payload(monkeypatch):
    monkeypatch.setattr(qpf, "MAX_FINDINGS", 3)
    literals = qpf.check_literals(TEMPLATE)
    findings = qpf.build_findings(_groups(
        (3, "set:[set.String3:0]", "internal error reply: b'ERR INTERNAL hunter2\\r\\n'"),
        (4, "set->get:[get.String6:1]", "no reply"),
        (5, "set:[set.String3:2]", "hunter2 came back"),
        (6, "set:[set.key:2]", "no reply"),
        literals=literals,
    ), "kv")
    findings.append(qpf.unreachable_finding("kv", "127.0.0.1:9100", 12))
    result = WRITER["tool_result"]("protocol-fuzzing", "kv", findings)
    schema = json.loads((ROOT / "schemas/tool-result.schema.json").read_text(encoding="utf-8"))
    assert list(Draft7Validator(schema).iter_errors(result)) == []
    assert [f["rule_id"] for f in findings] == [
        "check-internal-error-reply", "check-no-reply", qpf.UNNAMED_RULE, qpf.BEYOND_LIMIT_RULE, qpf.UNREACHABLE_RULE]
    assert all("lead, not a confirmed bug" in f["message"] for f in findings)

    sarif = _sarif(findings)
    assert list(Draft7Validator(SARIF_SUBSET).iter_errors(sarif)) == []
    run = sarif["runs"][0]
    assert len(run["results"]) == result["summary"]["total"] == result["summary"]["high"] == 5
    assert {r["ruleId"] for r in run["results"]} == {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    for finding, got in zip(findings, run["results"], strict=True):
        assert got["occurrenceCount"] == finding["occurrences"]
        assert got["partialFingerprints"] == finding["partial_fingerprints"]
    assert len({r["partialFingerprints"][qpf.FINGERPRINT_NAME] for r in run["results"]}) == 5
    assert run["results"][1]["locations"] == [{"logicalLocations": [
        {"name": "get", "fullyQualifiedName": "set->get", "kind": "message"},
        {"name": "String6", "fullyQualifiedName": "set->get:get.String6", "kind": "field"},
    ]}]
    for text in (json.dumps(result), json.dumps(sarif)):
        assert "hunter2" not in text and "ERR INTERNAL" not in text


def test_a_rule_has_one_title_for_every_field():
    findings = qpf.build_findings(_groups(
        (1, "set:[set.value:0]", "no reply"), (2, "set:[set.key:0]", "no reply")), "kv")
    assert findings[0]["title"] == findings[1]["title"] == "Protocol check failed: no reply"


def test_names_lose_hidden_characters_but_keep_their_own_fingerprint():
    hidden = _groups((1, "set:[set.va\u202elue\n:0]", "no reply"))["groups"][0]
    plain = _groups((1, "set:[set.va lue:0]", "no reply"))["groups"][0]
    assert hidden["fields"] == plain["fields"] == ["set.va lue"] and hidden["key"] != plain["key"]


def test_a_cut_name_says_how_much_is_missing():
    field = "set." + "f" * 300
    group, = _groups((1, f"set:[{field}:0]", "no reply"))["groups"]
    assert group["fields"] == [f"{field[:qpf.NAME_CHARS]}... [104 more characters]"]
    long_check = "slow " * 40 + "reply"
    rule_id, check = qpf.classify(long_check, (long_check,))
    assert check.endswith("... [85 more characters]") and rule_id.startswith("check-slow-slow") and "more" not in rule_id


def test_the_shared_writer_adds_nothing_to_other_tools_results():
    finding = {"id": "1", "title": "t", "severity": "high", "rule_id": "r", "message": "m",
               "location": {"file": "a.c", "line_start": 3}}
    got, = _sarif([finding])["runs"][0]["results"]
    assert got == {
        "ruleId": "r", "level": "error", "message": {"text": "m"},
        "properties": {"sptFindingId": "1", "sptSeverity": "high"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.c"}, "region": {"startLine": 3}}}],
    }
    both, = _sarif([{**finding, "logical_locations": [
        {"name": "f", "fully_qualified_name": "m:f", "kind": "field"}]}])["runs"][0]["results"]
    assert set(both["locations"][0]) == {"physicalLocation", "logicalLocations"}


def test_the_image_holds_every_file_the_command_loads():
    recipe = (ROOT / "images/protocol-fuzzing/Dockerfile.rocky8").read_text(encoding="utf-8")
    copied = {word for line in recipe.splitlines() if line.startswith("COPY ") for word in line.split()[1:-1]}
    assert {"commands/qa_protocol.py", "commands/qa_protocol_findings.py", "commands/qa_tools.py",
            "images/result-normalizers/result-normalizers.py"} <= copied
    assert "COPY images/result-normalizers/result-normalizers.py /opt/spt/images/result-normalizers/" in recipe
