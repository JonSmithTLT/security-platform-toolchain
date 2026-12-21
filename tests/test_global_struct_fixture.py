"""Global-struct fixture: reproducible build, self-consistent oracle and a scorer that rewards only
correct exports. All names and values are synthetic. The compiled tests need gcc, readelf, strip
and objdump on x86-64 Linux and skip elsewhere; the scorer tests run anywhere."""

import copy
import importlib.util
import json
import os
import platform
import shutil
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples/global-struct-fixture"


def load(name):
    spec = importlib.util.spec_from_file_location("gs_fixture_" + name, FIXTURE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


score = load("score")
oracle_mod = load("oracle")


def toolchain_missing():
    if sys.platform != "linux" or platform.machine() != "x86_64":
        return "needs x86-64 Linux"
    tools = [os.environ.get("CC", "gcc"), "readelf", "strip", "objdump"]
    missing = [t for t in tools if shutil.which(t) is None]
    return "missing " + ", ".join(missing) if missing else None


needs_gcc = pytest.mark.skipif(toolchain_missing() is not None, reason=str(toolchain_missing()))


# A tiny hand-built oracle, so the scorer is tested without a compiler.

def tiny_oracle():
    base = 0x601000

    def leaf(offset, size, path, cls, value, bit=None, **extra):
        item = {"key": oracle_mod.leaf_key(base, offset, size, *(bit or (None, None))), "offset": offset,
                "size": size, "bit_offset": bit[0] if bit else None, "bit_size": bit[1] if bit else None,
                "views": [{"path": path, "type": cls, "type_class": cls, "union": None}], "value": value}
        item.update(extra)
        return item

    leaves = [
        leaf(0, 4, "count", "u32", 7),
        leaf(4, 1, "mode", "u8", 5, bit=(0, 3)),
        leaf(4, 2, "level", "u8", 37, bit=(3, 6)),
        leaf(8, 4, "pair", "array", [1, 2],
             array={"elements": 2, "element_size": 2, "element_class": "u16", "element_type": "uint16_t"}),
        leaf(12, 4, "tag", "char[]", "ab", hex="61620000"),
        leaf(16, 8, "label", "str", 0x402000, target={"string": "hi"}),
    ]
    functions = {"f_read": "00401000", "f_bits": "00401010", "f_helper": "00401020", "main": "00401030"}

    def access(function, path, kind, method, keys, bitfield=False):
        return {"function": function, "entry": functions[function], "global": "g", "path": path, "kind": kind,
                "method": method, "indexed": False, "bitfield": bitfield, "keys": keys}

    return {
        "binary": "tiny", "functions": functions, "fixture_functions": sorted(functions),
        "expected_noise": [], "data_references": [],
        "globals": [{"name": "g", "address": "%08x" % base, "size": 24, "section": ".data", "bss": False,
                     "type": "struct t", "leaf_count": len(leaves), "bytes_sha256": "00" * 32, "padding": [[6, 2]],
                     "leaves": leaves}],
        "accesses": [
            access("f_read", "count", "read", "direct", [leaves[0]["key"]]),
            access("f_bits", "mode", "write", "direct", [leaves[1]["key"]], bitfield=True),
            access("f_bits", "level", "rmw", "direct", [leaves[2]["key"]], bitfield=True),
            access("f_helper", "pair", "rmw", "field_addr", [leaves[3]["key"]]),
            access("main", "", "addr", "direct", ["%08x+0x0/24" % base]),
        ],
    }


def find_access(records, kind, key_part):
    for rec in records:
        for name in ("direct_accesses", "global_accesses"):
            for row in rec.get(name, []):
                if row["kind"] == kind and key_part in row["keys"][0]:
                    return rec, name, row
    raise AssertionError("no %s access on %s" % (kind, key_part))


def test_tiny_reference_export_is_perfect():
    oracle = tiny_oracle()
    report = score.score(oracle, score.reference_export(oracle, chunk_rows=2))
    assert report["perfect"], report
    assert report["layout"]["covered"] == 6
    assert report["accesses"]["recall"]["hit"] == 5


def test_tiny_scorer_counts_each_planted_error():
    oracle = tiny_oracle()
    good = score.reference_export(oracle, chunk_rows=2)

    bad = copy.deepcopy(good)
    bad[1]["rows"][0]["views"][0]["value"] = 8
    assert score.score(oracle, bad)["values"]["correct"] == 5

    bad = copy.deepcopy(good)
    rec, name, row = find_access(bad, "read", "+0x0/4")
    rec[name].remove(row)
    report = score.score(oracle, bad)["accesses"]
    assert (report["recall"]["hit"], report["recall"]["total"]) == (4, 5)
    assert report["dark"] == [{"function": "f_read", "global": "g", "path": "count", "kind": "read",
                               "method": "direct"}]

    bad = copy.deepcopy(good)
    bad.append({"function": "function:00401000", "keys": ["00601000+0x10/8"], "kind": "write", "method": "direct"})
    bad.append({"kind": "global_access", "access_kind": "read", "function": "f_read", "keys": ["00601000+0x10/8"]})
    report = score.score(oracle, bad)["accesses"]
    assert (report["precision"]["hit"], report["precision"]["total"]) == (5, 7)
    unknown = report["precision"]["by_method"]["unknown"]
    assert (unknown["hit"], unknown["total"], unknown["value"]) == (0, 1, 0.0)

    bad = copy.deepcopy(good)
    bad[0]["leaf_count"] = 5
    assert not score.score(oracle, bad)["truncation"]["ok"]


def test_tiny_scorer_tolerates_equivalent_shapes():
    oracle = tiny_oracle()
    good = score.reference_export(oracle, chunk_rows=2)

    # A source-level bitfield write reported as a machine-level read-modify-write.
    shapes = copy.deepcopy(good)
    find_access(shapes, "write", ".0.3")[2]["kind"] = "rmw"
    # An rmw reported as a read row and a write row.
    rec, name, row = find_access(shapes, "rmw", "+0x8/4")
    rec[name].remove(row)
    rec[name] += [dict(row, kind="read"), dict(row, kind="write")]
    # A function given by name instead of its entry address.
    rec, name, row = find_access(shapes, "read", "+0x0/4")
    row["function"] = "f_read"
    # Two-byte rows for the u16 array instead of one row for the whole array.
    chunk = [r for r in shapes if r["kind"] == "global_fields" and any(x["offset"] == 8 for x in r["rows"])][0]
    whole = [x for x in chunk["rows"] if x["offset"] == 8][0]
    chunk["rows"].remove(whole)
    report = score.score(oracle, shapes)
    assert report["perfect"] is False  # the row count no longer equals leaf_count
    assert report["truncation"]["problems"] == ["g: 5 rows across chunks, oracle 6 leaves"]
    assert report["accesses"]["recall"]["value"] == 1.0
    assert report["accesses"]["precision"]["value"] == 1.0
    chunk["rows"] += [dict(whole, key="00601000+0x8/2", length=2,
                           views=[{"path": "pair[0]", "type_class": "u16", "value": 1}]),
                      dict(whole, key="00601000+0xa/2", offset=10, length=2,
                           views=[{"path": "pair[1]", "type_class": "u16", "value": 2}])]
    report = score.score(oracle, shapes)
    assert report["perfect"], report
    assert report["layout"]["element_rows"] == 1
    # The header may also count each element.
    shapes[0]["leaf_count"] = 7
    assert score.score(oracle, shapes)["perfect"]
    # A wrong element value is a wrong value for the array.
    chunk["rows"][-1]["views"][0]["value"] = 3
    assert score.score(oracle, shapes)["values"]["correct"] == 5


def test_tiny_scorer_keeps_coarse_keys_apart():
    oracle = tiny_oracle()
    good = score.reference_export(oracle, chunk_rows=2)

    # A key over count, both bitfields and the padding names no one field.
    bad = copy.deepcopy(good)
    find_access(bad, "read", "+0x0/4")[2]["keys"] = ["00601000+0x0/8"]
    report = score.score(oracle, bad)
    recall = report["accesses"]["recall"]
    assert (recall["hit"], recall["coarse"], recall["total"]) == (4, 1, 5)
    assert recall["value"] == 0.8 and recall["value_with_coarse"] == 1.0
    assert report["accesses"]["precision"]["coarse"] == 1 and report["accesses"]["precision"]["value"] < 1.0
    assert report["accesses"]["counts"]["coarse_keys"] == 1 and report["perfect"] is False

    # One byte holding the whole of mode and part of level is mode's storage unit: exact.
    shapes = copy.deepcopy(good)
    find_access(shapes, "write", ".0.3")[2].update(kind="rmw", keys=["00601000+0x4/1"])
    report = score.score(oracle, shapes)
    assert report["perfect"], report
    assert report["accesses"]["counts"]["coarse_keys"] == 0

    # Eight bytes are not a storage unit when they hold a plain field as well.
    bad = copy.deepcopy(good)
    find_access(bad, "write", ".0.3")[2].update(kind="rmw", keys=["00601000+0x0/8"])
    assert score.score(oracle, bad)["accesses"]["recall"]["coarse"] == 1


def test_tiny_scorer_checks_keys_status_and_pointer_names():
    oracle = tiny_oracle()
    good = score.reference_export(oracle, chunk_rows=2)

    for key in ("deadbeef+0x99/3", "00600ff0+0x10/4", None):
        bad = copy.deepcopy(good)
        bad[1]["rows"][0]["key"] = key
        report = score.score(oracle, bad)
        assert report["layout"]["key_mismatches"] == 1 and report["layout"]["covered"] == 6
        assert report["perfect"] is False

    for change in ({"status": "timeout"}, {"global_accesses_status": "step_capped"}):
        bad = copy.deepcopy(good)
        [r for r in bad if r["kind"] == "function"][0].update(change)
        report = score.score(oracle, bad)
        assert not report["truncation"]["ok"] and report["perfect"] is False
    # A function outside the fixture may say its tree is missing.
    other = copy.deepcopy(good)
    other.append({"kind": "function", "id": "function:00409000", "global_accesses_status": "no_tree"})
    assert score.score(oracle, other)["perfect"]

    bad = copy.deepcopy(good)
    label = [r for c in bad if c["kind"] == "global_fields" for r in c["rows"] if r["offset"] == 16][0]
    label["pointer"]["string"] = "bye"
    report = score.score(oracle, bad)
    assert report["values"]["correct"] == 5 and report["perfect"] is False


def test_tiny_scorer_noise_and_data_references():
    oracle = tiny_oracle()
    label_key = oracle["globals"][0]["leaves"][5]["key"]
    oracle["expected_noise"] = [{"function": "f_read", "global": "g", "offset": 16, "keys": [label_key],
                                 "instruction": "cmp $0x601010,%rax"}]
    oracle["data_references"] = [{"function": None, "from": "g_ptr", "global": "g", "offset": 0, "path": "",
                                  "kind": "addr", "keys": ["00601000+0x0/24"]}]
    records = score.reference_export(oracle, chunk_rows=2)
    assert score.score(oracle, records)["accesses"]["data_references"]["found"] == 1
    records.append({"function": "f_read", "keys": [label_key], "kind": "read", "method": "direct"})
    report = score.score(oracle, records)
    assert report["perfect"] and report["accesses"]["counts"]["expected_noise"] == 1
    # The same row in another function, or as a write, is a phantom.
    for change in ({"function": "f_bits"}, {"kind": "write"}):
        assert score.score(oracle, records[:-1] + [dict(records[-1], **change)])["accesses"]["phantom_count"] == 1


def test_tiny_precision_is_judged_per_key():
    oracle = tiny_oracle()
    bad = score.reference_export(oracle, chunk_rows=2)
    row = find_access(bad, "read", "+0x0/4")[2]
    row["keys"] = row["keys"] + [oracle["globals"][0]["leaves"][5]["key"]]  # count, and label as well
    report = score.score(oracle, bad)["accesses"]
    assert report["recall"]["value"] == 1.0
    assert (report["precision"]["hit"], report["precision"]["total"]) == (4, 5)
    assert report["phantom"][0]["fields"] == ["g:" + oracle["globals"][0]["leaves"][5]["key"]]


def test_tiny_untyped_headers():
    oracle = tiny_oracle()
    header = {"kind": "global", "address": "00601000", "length": 24, "typed": False, "bytes_sha256": "00" * 32}
    assert score.score_untyped(oracle, [header])["perfect"]
    for change in ({"length": 23}, {"typed": True}, {"bytes_sha256": "11" * 32}):
        assert not score.score_untyped(oracle, [dict(header, **change)])["perfect"]
    assert not score.score_untyped(oracle, [])["perfect"]


def test_tiny_scorer_counts_wrong_paths_and_types():
    oracle = tiny_oracle()
    bad = score.reference_export(oracle, chunk_rows=2)
    bad[1]["rows"][0]["views"][0]["path"] = "total"
    bad[1]["rows"][1]["views"][0]["type_class"] = "s8"
    report = score.score(oracle, bad)
    assert (report["layout"]["path_matches"], report["layout"]["type_class_matches"]) == (5, 5)
    assert report["layout"]["covered"] == 6 and report["perfect"] is False


# Compiled fixture.

@pytest.fixture(scope="module")
def built(tmp_path_factory):
    build = load("build")
    out = tmp_path_factory.mktemp("gs") / "first"
    record = build.build(out)
    oracles = oracle_mod.build_oracles(out)
    return out, record, oracles


@needs_gcc
def test_build_is_reproducible_in_another_directory(built, tmp_path):
    out, record, _ = built
    again = load("build").build(tmp_path / "elsewhere" / "second")
    assert again["binaries"] == record["binaries"]
    assert again["sources"] == record["sources"]
    assert again["commands"] == record["commands"]
    for name, digest in record["binaries"].items():
        assert oracle_mod.hashlib.sha256((out / name).read_bytes()).hexdigest() == digest


@needs_gcc
def test_build_record_and_binary_shape(built):
    out, record, _ = built
    assert record["cc_version"] and record["machine"].startswith("x86_64")
    assert "-fno-pie" in record["flags"] and any("-no-pie" in c for c in record["commands"])
    for variant in ("o0", "o2"):
        elf = oracle_mod.Elf(out / ("gsfix-" + variant))
        assert (elf.type, elf.machine) == (2, 62)  # ET_EXEC, x86-64
        sections = {s["name"] for s in elf.sections}
        assert {".debug_info", ".symtab"} <= sections
    stripped = oracle_mod.Elf(out / "gsfix-o2.strip")
    assert not stripped.symbols and stripped.section(".debug_info") is None
    nodwarf = oracle_mod.Elf(out / "gsfix-o2.sym")
    assert nodwarf.section(".debug_info") is None and nodwarf.symbol("g_cfg", kind=1)["size"] > 0x10000


@needs_gcc
def test_untyped_headers_from_the_copy_without_dwarf(built):
    # What an export of gsfix-o2.sym can show: each global's extent from its sized symbol, untyped.
    out, _, oracles = built
    elf = oracle_mod.Elf(out / "gsfix-o2.sym")
    headers = []
    for name in oracle_mod.INSTANCES:
        sym = elf.symbol(name, kind=1)
        raw = elf.read(sym["value"], sym["size"])
        headers.append({"kind": "global", "address": "%08x" % sym["value"], "length": sym["size"], "typed": False,
                        "bytes_sha256": oracle_mod.hashlib.sha256(raw).hexdigest()})
    assert score.score_untyped(oracles["o2"], headers)["perfect"]
    headers[0]["length"] -= 1
    report = score.score_untyped(oracles["o2"], headers)
    assert report["perfect"] is False and report["globals"]["g_cfg"]["length_ok"] is False


@needs_gcc
def test_oracle_is_self_consistent(built):
    _, _, oracles = built
    for oracle in oracles.values():
        checks = oracle["checks"]
        globs = {g["name"]: g for g in oracle["globals"]}
        cfg, mod, cmds = globs["g_cfg"], globs["g_mod"], globs["gs_cmds"]
        assert (cfg["section"], mod["section"], cmds["section"]) == (".data", ".bss", ".rodata")
        assert cfg["size"] > 0x10000 and cfg["leaf_count"] > 5000
        assert any(leaf["offset"] > 0xFFFF for leaf in cfg["leaves"])
        assert mod["bss"] and mod["bytes_sha256"] is None
        classes = {v["type_class"] for leaf in cfg["leaves"] for v in leaf["views"]}
        assert {"u8", "u16", "u32", "u64", "s8", "s64", "bool", "enum", "f32", "f64", "char[]", "str", "fnptr",
                "array"} <= classes
        assert sum(leaf["bit_size"] is not None for leaf in cfg["leaves"]) > 300
        assert any(v["union"] for leaf in cfg["leaves"] for v in leaf["views"])
        assert cfg["padding"]
        # Every leaf has an intended value except the union views the initializer does not name.
        assert checks["intent_values"] == 1 + sum(
            1 for g in oracle["globals"] for leaf in g["leaves"] for v in leaf["views"] if not v["union"])
        assert checks["probe_offsets"] > 5000 and checks["probe_bitfields"] > 300
        assert checks["key_rows"] == len(oracle["accesses"]) == 50
        methods = {a["method"] for a in oracle["accesses"]}
        assert methods == {"direct", "param", "global_ptr", "getter", "field_addr"}
        assert {a["kind"] for a in oracle["accesses"]} == {"read", "write", "rmw", "addr"}
        assert sum(a["indexed"] for a in oracle["accesses"]) == 5
        weight = [a for a in oracle["accesses"] if a["path"] == "rules[*].weight"][0]
        assert len(weight["keys"]) == 512
        labels = [leaf for leaf in cfg["leaves"] if leaf["views"][0]["type_class"] == "str" and leaf.get("target")]
        assert labels and all(t["target"]["string"].startswith("s:g_cfg.") for t in labels)
        # gs_active's initializer points at g_cfg.
        assert {(r["from"], r["global"], r["path"]) for r in oracle["data_references"]} == {("gs_active", "g_cfg", "")}
        # Noise names fixture functions and fields they do not access; it may differ by compiler.
        keyed = {(a["function"], a["global"], k) for a in oracle["accesses"] for k in a["keys"]}
        for noise in oracle["expected_noise"]:
            assert noise["function"] in oracle["fixture_functions"]
            assert not {(noise["function"], noise["global"], k) for k in noise["keys"]} & keyed
    assert oracle_mod.comparable(oracles["o0"]) == oracle_mod.comparable(oracles["o2"])
    assert oracles["o0"]["functions"]["gs_apply"] != oracles["o2"]["functions"]["gs_apply"]


@needs_gcc
def test_oracle_rejects_a_wrong_key_or_value(built):
    out, _, oracles = built
    elf = oracle_mod.Elf(out / "gsfix-o0")
    types = oracle_mod.Types(oracle_mod.read_dies(out / "gsfix-o0"))
    targets = oracle_mod.Targets(elf)
    globs = [oracle_mod.instance(elf, types, targets, n) for n in oracle_mod.INSTANCES]
    texts = "\n".join(p.read_text() for p in sorted((out / "gimple").glob("*gimple")))
    gimple = oracle_mod.gimple_accesses(oracle_mod.gimple_functions(texts), set(oracle_mod.INSTANCES),
                                        oracle_mod.pointer_globals(elf, globs))
    rows = json.loads((FIXTURE / "access_key.json").read_bytes())["rows"]
    assert oracle_mod.check_key(rows, gimple, globs) == 50
    for broken in (rows[1:], rows + [["gs_tail", "g_cfg", "magic", "read", "direct"]],
                   [r[:3] + ["write"] + r[4:] if r[0] == "gs_tail" else r for r in rows],
                   [r[:4] + ["direct"] if r[0] == "gs_peer_retries" else r for r in rows]):
        with pytest.raises(oracle_mod.OracleError):
            oracle_mod.check_key(broken, gimple, globs)
    intended = json.loads((out / "src/intent.json").read_bytes())["g_cfg"]
    intended["tail_marker"] += 1
    with pytest.raises(oracle_mod.OracleError):
        oracle_mod.check_intent(globs[0], intended)


@needs_gcc
@pytest.mark.parametrize("variant", ["o0", "o2"])
def test_reference_export_scores_perfect(built, variant, tmp_path):
    _, _, oracles = built
    oracle = oracles[variant]
    records = score.reference_export(oracle)
    assert sum(r["kind"] == "global_fields" for r in records) > 7
    path = tmp_path / "export.jsonl"
    score.write_jsonl(records, path)
    report = score.score(json.loads(json.dumps(oracle)), score.read_export(path))
    assert report["perfect"], json.dumps(report)[:2000]
    assert report["layout"]["covered"] == sum(g["leaf_count"] for g in oracle["globals"])
    assert report["accesses"]["recall"]["total"] == 50


def planted(oracle, change):
    records = score.reference_export(oracle)
    change(records, {g["name"]: g for g in oracle["globals"]})
    return score.score(oracle, records)


def chunk_of(records, glob, index):
    return [r for r in records if r["kind"] == "global_fields" and r["global"] == "global:" + glob["address"]][index]


@needs_gcc
def test_planted_wrong_exports_score_lower(built):
    oracle = built[2]["o2"]
    cfg_leaves = {g["name"]: g for g in oracle["globals"]}["g_cfg"]["leaf_count"]
    values_expected = cfg_leaves + {g["name"]: g for g in oracle["globals"]}["gs_cmds"]["leaf_count"]

    def wrong_value(records, globs):
        chunk_of(records, globs["g_cfg"], 0)["rows"][0]["views"][0]["value"] += 1
    report = planted(oracle, wrong_value)
    assert (report["values"]["correct"], report["values"]["expected"]) == (values_expected - 1, values_expected)
    assert report["values"]["wrong"][0]["path"] == "magic"

    def dropped_chunk(records, globs):
        records.remove(chunk_of(records, globs["g_cfg"], 1))
    report = planted(oracle, dropped_chunk)
    lost = len(chunk_of(score.reference_export(oracle), {g["name"]: g for g in oracle["globals"]}["g_cfg"], 1)["rows"])
    assert report["layout"]["covered"] == report["layout"]["leaves"] - lost
    assert not report["truncation"]["ok"] and len(report["truncation"]["problems"]) == 3

    def shifted_offset(records, globs):
        chunk_of(records, globs["g_cfg"], 0)["rows"][0]["offset"] = 1
    report = planted(oracle, shifted_offset)
    assert report["layout"]["covered"] == report["layout"]["leaves"] - 1
    assert report["layout"]["unexpected_rows"] == 1

    def wrong_path_and_type(records, globs):
        rows = chunk_of(records, globs["g_cfg"], 2)["rows"]
        rows[0]["views"][0]["path"] = "no.such.field"
        rows[1]["views"][0]["type_class"] = "u128"
    report = planted(oracle, wrong_path_and_type)
    layout = report["layout"]
    assert layout["covered"] == layout["leaves"]
    assert (layout["path_matches"], layout["type_class_matches"]) == (layout["leaves"] - 1, layout["leaves"] - 1)
    assert report["perfect"] is False

    def no_helper_rows(records, globs):
        for rec in records:
            if rec.get("name") == "gs_add_u32":
                rec["global_accesses"] = []
    report = planted(oracle, no_helper_rows)["accesses"]
    assert (report["recall"]["hit"], report["recall"]["total"]) == (47, 50)
    assert (report["recall"]["by_method"]["field_addr"]["hit"], report["recall"]["by_method"]["field_addr"]["total"]) == (1, 4)
    assert report["precision"]["value"] == 1.0

    def phantom(records, globs):
        records.append({"kind": "global_access", "function": "function:" + oracle["functions"]["gs_read_magic"],
                        "keys": [globs["g_cfg"]["leaves"][0]["key"]], "kind": "write", "method": "direct"})
    report = planted(oracle, phantom)["accesses"]
    assert (report["precision"]["hit"], report["precision"]["total"]) == (50, 51)
    assert report["phantom"][0]["function"] == "gs_read_magic"

    def wrong_kind(records, globs):
        mtu = [leaf for leaf in globs["g_cfg"]["leaves"] if leaf["views"][0]["path"] == "net.mtu"][0]
        find_access(records, "write", mtu["key"])[2]["kind"] = "read"
    report = planted(oracle, wrong_kind)["accesses"]
    assert report["recall"]["hit"] == 49 and report["precision"]["hit"] == 49
    assert report["dark"][0]["function"] == "gs_set_mtu"

    def bad_function(records, globs):
        find_access(records, "read", globs["g_cfg"]["leaves"][0]["key"])[2]["function"] = "function:00000001"
    report = planted(oracle, bad_function)["accesses"]
    assert report["recall"]["hit"] == 49 and report["precision"]["hit"] == 49

    def pinned_loop(records, globs):
        # A loop reported as a plain access to element 0.
        row = find_access(records, "read", by_path(globs)[("g_cfg", "rules[0].weight")]["key"])[2]
        row["indexed"] = False
    report = planted(oracle, pinned_loop)
    assert report["accesses"]["pinned"] == [{"function": "gs_rule_weight_sum", "global": "g_cfg",
                                             "path": "rules[*].weight", "kind": "read", "method": "direct"}]
    indexed = report["accesses"]["recall"]["by_method"]["indexed"]
    assert (indexed["hit"], indexed["pinned"], indexed["total"]) == (4, 1, 5) and report["perfect"] is False


def by_path(globs):
    return {(g, v["path"]): leaf for g in globs for leaf in globs[g]["leaves"] for v in leaf["views"]}


@needs_gcc
def test_keys_that_name_no_field_score_low(built):
    # One row per expected (function, global, kind), each keyed on the whole global but its last byte.
    oracle = built[2]["o2"]
    globs = {g["name"]: g for g in oracle["globals"]}
    records = [r for r in score.reference_export(oracle) if r["kind"] != "function"]
    for rec in records:
        rec.get("direct_accesses", []).clear()
    seen = set()
    for row in oracle["accesses"]:
        glob = globs[row["global"]]
        if (row["function"], row["global"], row["kind"]) in seen:
            continue
        seen.add((row["function"], row["global"], row["kind"]))
        records.append({"function": "function:" + row["entry"], "kind": row["kind"], "method": row["method"],
                        "keys": ["%s+0x0/%d" % (glob["address"], glob["size"] - 1)]})
    report = score.score(oracle, records)
    recall, precision = report["accesses"]["recall"], report["accesses"]["precision"]
    # Only the two rows that take the address of the whole of g_cfg still match exactly.
    assert recall["hit"] == 2 and recall["value"] < 0.1
    assert recall["value_with_coarse"] > 0.8 and precision["value"] < 0.1
    assert report["accesses"]["counts"]["coarse_keys"] == len(seen) and report["perfect"] is False

    # The same rows keyed on every field of the global, one exact key each: the stray keys are phantoms.
    where = score.Oracle(oracle)
    for rec in records:
        if "keys" in rec:
            name = where.instance_at(score.key_parts(rec["keys"][0])[0])[2]
            rec["keys"] = [leaf["key"] for leaf in globs[name]["leaves"]]
    report = score.score(oracle, records)
    precision = report["accesses"]["precision"]
    assert report["accesses"]["counts"]["coarse_keys"] == 0 and report["accesses"]["recall"]["value"] == 1.0
    assert precision["hit"] == 0 and precision["value"] == 0.0 and report["perfect"] is False


@needs_gcc
def test_equivalent_exports_still_score_perfect(built):
    oracle = built[2]["o2"]
    globs = {g["name"]: g for g in oracle["globals"]}
    by_path = {(g, v["path"]): leaf for g in globs for leaf in globs[g]["leaves"] for v in leaf["views"]}
    records = score.reference_export(oracle)
    # Extra fields everywhere are ignored.
    for rec in records:
        rec["x_extra"] = {"note": "ignored"}
        for row in rec.get("rows", []):
            row["x_extra"] = 1
    # An indexed loop reported as another element, still flagged indexed.
    rec, name, row = find_access(records, "read", by_path[("g_cfg", "rules[0].weight")]["key"])
    row.update(keys=[by_path[("g_cfg", "rules[77].weight")]["key"]], indexed=True)
    # Indexed loops without the flag: one row naming two elements, and two rows naming one each.
    rec, name, row = find_access(records, "read", by_path[("g_cfg", "net.peers[0].port")]["key"])
    row.update(keys=[by_path[("g_cfg", "net.peers[%d].port" % i)]["key"] for i in (0, 1)], indexed=False)
    rec, name, row = find_access(records, "write", by_path[("g_cfg", "channels[0].level")]["key"])
    row["indexed"] = False
    rec[name].append(dict(row, keys=[by_path[("g_cfg", "channels[1].level")]["key"]]))
    # An rmw reported as a read and a write.
    rec, name, row = find_access(records, "rmw", by_path[("g_cfg", "version")]["key"])
    rec[name].remove(row)
    rec[name] += [dict(row, kind="read"), dict(row, kind="write")]
    # A bitfield write seen as a read-modify-write of its storage byte, with a byte-wide key.
    rec, name, row = find_access(records, "write", by_path[("g_cfg", "net.primary.secure")]["key"])
    row.update(kind="rmw", keys=[row["keys"][0].split(".")[0]])
    # Two bitfield stores merged into one row with both keys.
    dirty = find_access(records, "write", by_path[("g_mod", "dirty")]["key"])
    phase = find_access(records, "write", by_path[("g_mod", "phase")]["key"])
    dirty[0][dirty[1]].remove(dirty[2])
    phase[0][phase[1]].remove(phase[2])
    dirty[0][dirty[1]].append(dict(dirty[2], keys=dirty[2]["keys"] + phase[2]["keys"]))
    # The largest array of scalars given as one row per element.
    cfg = globs["g_cfg"]
    blob = max((leaf for leaf in cfg["leaves"] if leaf.get("array")), key=lambda leaf: leaf["size"])
    chunk = [c for c in records if c["kind"] == "global_fields"
             and any(r["offset"] == blob["offset"] and r["length"] == blob["size"] for r in c["rows"])][0]
    whole = [r for r in chunk["rows"] if r["offset"] == blob["offset"] and r["length"] == blob["size"]][0]
    chunk["rows"].remove(whole)
    step = blob["array"]["element_size"]
    elements = list(blob["value"]) if isinstance(blob["value"], list) else list(bytes.fromhex(blob["hex"]))
    for i, value in enumerate(elements):
        offset = blob["offset"] + i * step
        chunk["rows"].append({"key": "%s+0x%x/%d" % (cfg["address"], offset, step), "offset": offset, "length": step,
                              "views": [{"path": "%s[%d]" % (blob["views"][0]["path"], i),
                                         "type_class": blob["array"]["element_class"], "value": value}]})
    # Each expected noise address reported as a read: left out of precision.
    noise = [n for n in oracle["expected_noise"] if n["keys"]]
    records += [{"function": n["function"], "keys": n["keys"][:1], "kind": "read", "method": "direct"} for n in noise]
    report = score.score(oracle, records)
    assert report["perfect"], json.dumps(report)[:2000]
    assert report["accesses"]["counts"].get("expected_noise", 0) == len(noise)
    assert report["layout"]["element_rows"] == len(elements) - 1
    assert report["accesses"]["counts"]["coarse_keys"] == 0
