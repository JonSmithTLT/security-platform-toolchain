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
WRITER = runpy.run_path(str(ROOT / "commands/file_jobs/workers/result-normalizers.py"))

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


def _groups(*failures, protocol="kv", literals=("no reply", "internal error reply: "), known=()):
    """The checked export after failures given as (case index, case name, text)."""
    groups = qpf.FailureGroups(protocol, literals, known)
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


def test_only_the_text_itself_names_a_check(tmp_path):
    # A string that is an argument or a key of something that computes a value is not part of the text.
    script = tmp_path / "campaign.py"
    script.write_text(
        'log.log_fail(reply.replace("inner-one", "").strip())\n'
        'log.log_fail(lookup("inner-two"))\n'
        'log.log_fail(table["inner-three"])\n'
        'log.log_fail(f"bad {table[\'inner-four\']} here")\n'
        'log.log_fail("wrong size %d" % sizes["inner-five"])\n'
        'log.log_fail("wrong code {}".format(codes["inner-six"]))\n'
        'log.log_fail(("too slow" if slow else "too fast") + str("inner-seven"))\n',
        encoding="utf-8",
    )
    literals = qpf.check_literals(script)
    assert not [text for text in literals if "inner" in text]
    assert {"bad ", "wrong size ", "wrong code ", "too slow", "too fast"} <= set(literals)
    assert qpf.classify("inner-one returned", literals) == (qpf.UNNAMED_RULE, qpf.UNNAMED_CHECK)


@pytest.mark.parametrize(
    "pair",
    [
        ("status != 200", "status == 200"),
        ("reply length < limit", "reply length > limit"),
        ("size < ", "size > "),
        ("size < ", "size: "),
        ("size = ", "size "),
        ("no-reply", "no reply"),
    ],
)
def test_checks_that_differ_only_in_punctuation_stay_apart(pair):
    literals = tuple(sorted(pair, key=lambda text: (-len(text), text)))
    named = [qpf.classify(f"{text}7", literals) for text in pair]
    assert len({rule for rule, _ in named}) == len({check for _, check in named}) == 2
    assert all(qpf._RULE_RE.fullmatch(rule) for rule, _ in named)
    assert len(_groups(*((1, "set:[set.value:0]", f"{text}7") for text in pair), literals=literals)["groups"]) == 2


def test_case_and_the_punctuation_before_a_value_do_not_make_another_rule():
    texts = ("Status != 200: ", "status != 200", "status != 200 (")
    assert len({qpf.classify(text, (text,))[0] for text in texts}) == 1


def test_plain_names_have_no_digest():
    for text, rule in (("No reply", "check-no-reply"), ("internal error reply: ", "check-internal-error-reply")):
        assert qpf.classify(text, (text,))[0] == rule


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
        ("login, admin:[login, admin.user, name:0]", ("login, admin", ("login, admin.user, name",))),
        ("a, b:[a, b.x, y:0, a, b.z:12]", ("a, b", ("a, b.x, y", "a, b.z"))),
        ("set:[set.a:0, ]", ("", ())),
        ("set:[set.a:0, set.b]", ("", ())),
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


def test_a_later_job_counts_several_changed_fields_under_the_field_an_earlier_job_reported():
    first = _groups((1, "set:[set.value:0]", "no reply"), (2, "set:[set.a:0, set.b:0]", "no reply"))
    known, dropped = qpf.merged_known_keys([], first)
    # Only the single field is known; the pair is not a place of its own for a later job.
    assert known == [first["groups"][0]["key"]] and dropped == 0
    later = _groups((900, "set:[set.key:0, set.value:0]", "no reply"), (901, "set:[set.key:1, set.value:0]", "no reply"),
                    (902, "set:[set.key:0, set.value:0]", "internal error reply: x"), known=known)
    assert [(g["fields"], g["occurrences"], g["cases_with_other_fields"]) for g in later["groups"]] == [
        (["set.value"], 2, 2), (["set.key", "set.value"], 1, 0)]
    assert later["groups"][0]["key"] == first["groups"][0]["key"]
    assert qpf.merged_known_keys(known, later) == (known, 0)


def test_the_known_failures_are_bounded_and_the_rest_counted(monkeypatch):
    monkeypatch.setattr(qpf, "MAX_KNOWN_KEYS", 3)
    first = _groups(*((i, f"set:[set.f{i}:0]", "no reply") for i in range(5)))
    known, dropped = qpf.merged_known_keys(["ab" * 32], first)
    assert known == ["ab" * 32, *(g["key"] for g in first["groups"][:2])] and dropped == 3
    assert qpf.checked_known_keys(known) == known
    for bad in (None, {}, "x", [*known, "cd" * 32], ["short"], [7]):
        with pytest.raises(ValueError):
            qpf.checked_known_keys(bad)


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


def test_an_unnamed_finding_says_that_several_checks_can_be_behind_it():
    finding, = qpf.build_findings(_groups((1, "set:[set.value:0]", "hunter2")), "kv")
    assert finding["rule_id"] == qpf.UNNAMED_RULE and "Several different checks can be behind" in finding["message"]


def test_the_unreachable_finding_names_the_last_case_that_sent_data():
    case = {"index": 12, "name": "set:[set.va\u202elue:3]"}
    finding = qpf.unreachable_finding("kv", "127.0.0.1:9100", 5, case)
    assert finding["last_case"] == {"id": "case-0012", "index": 12, "name": "set:[set.va lue:3]"}
    assert "sent data was case-0012 set:[set.va lue:3]" in finding["message"]
    for unknown in (None, {}, {"index": "12", "name": "x"}):
        other = qpf.unreachable_finding("kv", "127.0.0.1:9100", 5, unknown)
        assert "last_case" not in other and "is not known" in other["message"]
        assert other["partial_fingerprints"] == finding["partial_fingerprints"]


def test_the_unreachable_finding_says_where_the_records_are():
    evidence = {"segment": 2, "records": [5, 9], "file": "raw/segments/cases.spr"}
    finding = qpf.unreachable_finding("kv", "127.0.0.1:9100", 5, {"index": 1, "name": "x", "evidence": evidence})
    assert finding["evidence"] is evidence is finding["last_case"]["evidence"]
    assert "are in raw/segments/cases.spr (segment 2, records 5 to 9)." in finding["message"]
    assert "ended (5 failed connects)" in finding["message"] and "x; an earlier" in finding["message"]
    missing = {**evidence, "file": "", "file_omitted": "no_space"}
    finding = qpf.unreachable_finding("kv", "", 5, {"index": 1, "name": "x", "evidence": missing}, earlier_job=True)
    assert "could not connect to the target when that job ended (5 or more failed connects)" in finding["message"]
    assert "are not in this job's artifacts (no_space)" in finding["message"] and "That job's raw/target.log" in finding["message"]


def test_a_place_is_listed_once_when_two_cut_names_are_the_same():
    long = "set." + "f" * 300
    finding, = qpf.build_findings(_groups((1, f"set:[{long}a:0, {long}b:0]", "no reply")), "kv")
    assert len(finding["fields"]) == 2 and [p["kind"] for p in finding["logical_locations"]] == ["message", "field"]
    assert list(Draft7Validator(SARIF_SUBSET).iter_errors(_sarif([finding]))) == []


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
    recipe = (ROOT / "images/qa-protocol/Dockerfile").read_text(encoding="utf-8")
    copied = {word for line in recipe.splitlines() if line.startswith("COPY ") for word in line.split()[1:-1]}
    assert {"commands/qa_protocol.py", "commands/qa_protocol_findings.py", "commands/qa_tools.py",
            "commands/file_jobs/workers/result-normalizers.py"} <= copied
    assert "COPY commands/file_jobs/workers/result-normalizers.py /opt/spt/commands/file_jobs/workers/" in recipe


EVIDENCE = {"segment": 1, "part": 2, "offset": 0, "records": [5, 9], "sequence_from": 1, "sequence": "complete",
            "clean_start": "clean", "gaps": 0}


@pytest.mark.parametrize(
    "change",
    [{"records": [9, 5]}, {"records": [5]}, {"records": [0, 5]}, {"records": None}, {"segment": 0}, {"part": True},
     {"offset": -1}, {"gaps": "0"}, {"sequence_from": 6}, {"sequence_from": 0}, {"sequence": "most"},
     {"clean_start": "yes"}, {"file": None}, {"file_omitted": 1}],
)
def test_a_malformed_reference_to_records_is_refused(change):
    groups = qpf.FailureGroups("kv", ("no reply",))
    groups.add("no reply", 1, 1, "kv:[kv.key:1]", dict(EVIDENCE))
    assert qpf.checked_groups(groups.export(), 1)["failed_checks"] == 1
    groups.export()["groups"][0]["example_cases"][0]["evidence"].update(change)
    with pytest.raises(ValueError, match="evidence reference"):
        qpf.checked_groups(groups.export(), 1)


def test_references_to_records_do_not_change_a_finding_and_restored_groups_go_on():
    plain, referenced = (qpf.FailureGroups("kv", ("no reply",)) for _ in range(2))
    plain.add("no reply", 1, 1, "kv:[kv.key:1]")
    referenced.add("no reply", 1, 1, "kv:[kv.key:1]", {**EVIDENCE, "file": "raw/segments/cases.spr"})
    (one,), (two,) = (qpf.build_findings(g.export(), "kv") for g in (plain, referenced))
    assert (one["id"], one["partial_fingerprints"]) == (two["id"], two["partial_fingerprints"])
    assert "evidence" not in one and "raw/segments/cases.spr (segment 1, records 5 to 9)" in two["message"]
    later = qpf.FailureGroups("kv", ("no reply",))
    later.restore(referenced.export(), 1, referenced.case_keys(1))
    # The same check of the same case is not counted again; one of the next case is.
    assert later.add("no reply", 1, 1, "kv:[kv.key:1]") is False and later.failed_checks == 1
    assert later.add("no reply", 2, 2, "kv:[kv.key:2]") is True and later.export()["groups"][0]["occurrences"] == 2
    assert referenced.case_keys(2) == []


def test_a_carried_finding_names_the_database_of_the_job_that_found_it(monkeypatch):
    monkeypatch.setattr(qpf, "MAX_FINDINGS", 1)
    groups = _groups((1, "kv:[kv.key:1]", "no reply"), (2, "kv:[kv.value:1]", "no reply"))
    assert groups["beyond_limit"] == 1
    own = qpf.build_findings(groups, "kv")
    carried = qpf.carried_findings([
        {"job_id": "a", "reason": "killed", "failure_groups": groups, "target": "127.0.0.1:9", "target_lost": None}], "kv")
    assert len(own) == len(carried) == 2
    assert not any("that job's raw/" in finding["message"] for finding in own)
    assert all("that job's raw/boofuzz-results/run-boofuzz.db" in finding["message"] for finding in carried)


def test_the_newest_problems_say_what_an_earlier_job_found():
    first = qpf.FailureGroups("kv", ("no reply",))
    first.add("no reply", 1, 1, "[get]:[get.key:1]")
    key = first.export()["groups"][0]["key"]
    later = qpf.FailureGroups("kv", ("no reply",), [key])
    later.add("no reply", 2, 2, "[get]:[get.key:2]")
    later.add("no reply", 3, 3, "[get]:[get.size:2]")
    assert [(problem["field"], problem["known"]) for problem in later.newest(10)] == [("get.key", True), ("get.size", False)]
    assert [problem["field"] for problem in later.newest(1)] == ["get.size"]


def test_a_problem_without_a_field_is_known_to_the_next_job():
    first = _groups((1, "odd name", "no reply"), (2, "set:[set.key:0, set.value:0]", "no reply"))
    known, _ = qpf.merged_known_keys([], first)
    later = qpf.FailureGroups("kv", ("no reply",), known)
    later.add("no reply", 9, 9, "odd name")
    assert known == [first["groups"][0]["key"]] and later.newest(1)[0]["known"] is True
