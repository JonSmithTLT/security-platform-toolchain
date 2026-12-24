"""Reader fixtures: the build confirms every hand-written answer, and a wrong answer stops the build.
The compiled tests need gcc, readelf and strip on x86-64 Linux and skip elsewhere."""

import copy
import importlib.util
import json
import os
import platform
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/reader-programs"
spec = importlib.util.spec_from_file_location("reader_fixtures_build", FIXTURE / "build.py")
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
Refused = fixtures.gs.OracleError


def toolchain_missing():
    if sys.platform != "linux" or platform.machine() != "x86_64":
        return "needs x86-64 Linux"
    missing = [t for t in (os.environ.get("CC", "gcc"), "readelf", "strip") if shutil.which(t) is None]
    return "missing " + ", ".join(missing) if missing else None


needs_gcc = pytest.mark.skipif(toolchain_missing() is not None, reason=str(toolchain_missing()))


def key(folder):
    return json.loads((FIXTURE / folder / "key.json").read_bytes())


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("reader") / "out"
    return out, fixtures.build(out)


def test_values_match_at_the_width_of_the_enum():
    assert fixtures.same(0xFFFFFFFB, -5, 4) and fixtures.same(-5, -5, 4) and fixtures.same(-1, 0xFFFFFFFF, 4)
    assert fixtures.same(0xFFFFFFFF, -1, 1)
    assert not fixtures.same(0xFFFFFFFF, -1, 8)
    assert not fixtures.same(0x100000005, 5, 4)


@needs_gcc
def test_build_is_reproducible_in_another_directory(built, tmp_path):
    out, answers = built
    again = fixtures.build(tmp_path / "nested" / "again")
    assert again == answers
    assert json.loads((out / "answers.json").read_bytes()) == answers
    assert {n for n in answers["programs"] if n.startswith("vf")} == {"vf-o0", "vf-o2", "vf-o2.strip", "vf-o2.sym"}


@needs_gcc
def test_every_answered_function_is_in_both_builds(built):
    _, answers = built
    for name, fields in answers["fields"].items():
        for level in ("-o0", "-o2", "-o2.sym"):
            program = answers["programs"][name + level]
            assert {row["function"] for row in fields["accesses"]} <= program["functions"].keys()
            assert fields["global"] in program["globals"]
        assert not answers["programs"][name + "-o2.strip"]["functions"]


@needs_gcc
def test_field_answers(built):
    _, answers = built
    rows = answers["fields"]["vf"]["accesses"]
    assert (len(rows), sum(row["pattern"] == "direct" for row in rows)) == (33, 5)
    place = answers["fields"]["vf"]["positions"]
    assert (place["downlink.speed"]["offset"], place["downlink.speed"]["bit_offset"], place["downlink.speed"]["bit_size"]) == (62, 3, 5)
    assert (place["downlink.win.hi"]["offset"], place["downlink.win.hi"]["owner"], place["downlink.win.hi"]["owner_offset"]) == (
        68, "struct vf_window", 64)
    place = answers["fields"]["vt"]["positions"]
    # A struct with no tag is known by its typedef, and a union member shares bytes with its neighbours.
    assert (place["stats.count"]["offset"], place["stats.count"]["owner"]) == (16, "struct vt_stats_t")
    assert (place["local.word"]["offset"], place["local.word"]["size"]) == (20, 4)
    assert (place["local.parts.port"]["offset"], place["local.parts.port"]["size"]) == (22, 2)
    assert (place["remote.half[1]"]["offset"], place["remote.half[1]"]["type"]) == (26, "uint16_t")


@needs_gcc
def test_enum_answers_keep_each_definition_apart(built):
    _, answers = built
    modes = [e for e in answers["enums"]["en"]["enums"] if e["name"] == "mode"]
    assert [(e["units"], e["members"]) for e in modes] == [
        (["en_a.c"], {"MODE_OFF": 0, "MODE_FAST": 1, "MODE_SAFE": 2}),
        (["en_b.c"], {"MODE_SLOW": 1, "MODE_TURBO": 2, "MODE_PANIC": 7})]
    by_name = {e["name"]: e for e in answers["enums"]["en"]["enums"]}
    assert by_name["err"]["members"]["ERR_IO"] == -5
    assert (by_name["tiny_u"]["size"], by_name["tiny_u"]["members"]["TU_HIGH"]) == (1, 255)
    assert by_name["wide"]["members"]["WIDE_TOP"] == 0x8000000000000001
    assert by_name["td_anon_t"]["units"] == ["en_a.c", "en_b.c"]
    many = answers["enums"]["en-many"]["enums"]
    assert (len(many), max(len(e["members"]) for e in many)) == (3001, 5000)


def drop_row(rows):
    del rows[0]


def wrong_kind(rows):
    rows[0]["kind"] = "read"


def wrong_path(rows):
    next(row for row in rows if row["function"] == "vp_link_prio")["path"] = "uplink.prio"


def extra_row(rows):
    rows.append({"function": "vn_spare_drops", "path": "drops", "kind": "write", "pattern": "direct"})


def wrong_copy(rows):
    # vp_copy_uplink copies the uplink, not the downlink.
    next(row for row in rows if row["function"] == "vp_copy_uplink")["path"] = "downlink.prio"


def pointer_called_direct(rows):
    rows[0]["pattern"] = "direct"


def direct_called_pointer(rows):
    next(row for row in rows if row["function"] == "vd_get_errors")["pattern"] = "param"


def missing_bitfield_mark(rows):
    del next(row for row in rows if row["function"] == "vp_get_speed")["bitfield"]


@needs_gcc
@pytest.mark.parametrize("change,message", [
    (drop_row, "the key and GIMPLE disagree on vp_set_state.state"),
    (wrong_kind, "the key and GIMPLE disagree on vp_set_state.state"),
    (wrong_path, "the key and GIMPLE disagree on vp_link_prio.downlink.prio, vp_link_prio.uplink.prio"),
    (extra_row, "the key and GIMPLE disagree on vn_spare_drops.drops"),
    (wrong_copy, "the key and GIMPLE disagree on vp_copy_uplink.downlink.prio, vp_copy_uplink.uplink"),
    (pointer_called_direct, "vp_set_state.state is not direct"),
    (direct_called_pointer, "vd_get_errors.errors is not param"),
    (missing_bitfield_mark, "wrong bitfield mark on vp_get_speed.downlink.speed"),
])
def test_a_wrong_field_access_is_refused(built, change, message):
    out, answers = built
    places = answers["fields"]["vf"]["positions"]
    wrong = key("fields")
    fixtures.check_accesses(out, "vf", wrong, places)
    change(wrong["accesses"])
    with pytest.raises(Refused, match="vf: " + re.escape(message)):
        fixtures.check_accesses(out, "vf", wrong, places)


@needs_gcc
def test_a_field_that_a_function_uses_is_not_listed_as_unused(built):
    out, answers = built
    wrong = key("aliases")
    wrong["queries_without_access"].append("local.word")
    with pytest.raises(Refused, match="vt: a function uses local.word"):
        fixtures.check_accesses(out, "vt", wrong, answers["fields"]["vt"]["positions"])


@needs_gcc
def test_a_position_that_the_compiler_does_not_confirm_is_refused(built, tmp_path, monkeypatch):
    out, _ = built
    copied = tmp_path / "out"
    shutil.copytree(out, copied)
    flatten = fixtures.gs.flatten
    monkeypatch.setattr(fixtures.gs, "flatten", lambda *args: [
        dict(view, absbit=view["absbit"] + 8 * (view["path"] == "tick.fired")) for view in flatten(*args)])
    with pytest.raises(Refused, match="vf: tick.fired is at bit 11424"):
        fixtures.positions(copied, "vf", key("fields"), "vf_types.h", os.environ.get("CC", "gcc"))


@needs_gcc
@pytest.mark.parametrize("part,change,message", [
    ("values", {"value": "737", "names": ["color.COLOR_BLUE"]}, "737 names"),
    ("values", {"value": "2", "names": ["mode.MODE_SAFE"]}, "2 names"),
    ("members", {"member": "ERR_AUTH", "values": {"err": "13"}}, "wrong values for ERR_AUTH"),
    # The same number, but another enum: only the source tells them apart.
    ("uses", {"function": "en_mode_b", "names": ["mode.MODE_SAFE"]}, "en_mode_b uses ['mode.MODE_TURBO']"),
    ("uses", {"function": "en_union", "names": ["color.COLOR_BLUE", "perm.PERM_EXEC"]}, "en_union uses ['color.COLOR_BLUE']"),
    ("uses", {"function": "en_state", "names": ["state.ST_ALIAS"]}, "en_state uses ['state.ST_ALIAS', 'state.ST_DONE']"),
    ("uses", {"function": "en_nothing", "names": ["err.ERR_IO"]}, "en_nothing uses []"),
    ("types", {"name": "value_t", "kind": "typedef", "size": 8, "target": "union other"}, "no type"),
])
def test_a_wrong_enum_or_type_answer_is_refused(built, part, change, message):
    out, _ = built
    enums, named = fixtures.type_tables(fixtures.read_types(out / "en-o0"))
    functions = fixtures.function_words(out, fixtures.ENUM_PROGRAMS["en"])
    good = key("enums")["programs"]["en"]
    fixtures.check_enums("en", good, enums, named, functions)
    wrong = copy.deepcopy(good)
    wrong[part].append(change)
    with pytest.raises(Refused, match="en: " + re.escape(message)):
        fixtures.check_enums("en", wrong, enums, named, functions)
