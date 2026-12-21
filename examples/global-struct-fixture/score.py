#!/usr/bin/env python3
"""Score a candidate global-struct export against an oracle written by oracle.py.

The candidate is JSON Lines. Records the scorer reads (any other record or field is ignored):

  {"kind": "global", "address": "00605060", "leaf_count": 6922,
   "chunk_ids": ["global_fields:00605060+0-1f40", ...], "bytes_sha256": "...", "status": "ok"}
  {"kind": "global_fields", "id": "global_fields:00605060+0-1f40", "global": "global:00605060",
   "range": {"start": 0, "end": 8000},
   "rows": [{"key": "00605060+0x0/4", "offset": 0, "length": 4, "bit_offset": null, "bit_size": null,
             "views": [{"path": "magic", "type_class": "u32", "value": 3735928559}],
             "pointer": {"address": "00401136"}}],
   "direct_accesses": [ACCESS, ...]}
  {"kind": "function", "id": "function:00400890", "status": "ok", "global_accesses_status": "complete",
   "global_accesses": [ACCESS, ...]}
  ACCESS, alone on a line (for example from a join pass)
  {"kind": "global_access", "access_kind": "rmw", ...the other ACCESS fields}

  ACCESS = {"function": "function:00400890", "keys": ["00605060+0x31c/1.0.1"], "kind": "rmw",
            "method": "direct", "indexed": false}

Addresses are hex, with or without 0x or a "space:" prefix. A function may also be given by name.
An ACCESS with "function": null is a data reference (one global's initial value points at another).

Paths use dots and [n], from the global down: "net.peers[2].port", or "[3].code" in an array of
structs. Type classes: u8 u16 u32 u64 s8 s16 s32 s64 (a bitfield takes the class of its declared
type), bool, f32, f64, enum, char[] (a char array), str (a char pointer), fnptr (a function
pointer), ptr (any other pointer) and array (an array of scalars kept as one row; per-element rows
use the element class). Every view in a row must carry a path and a type class of that field.

Layout rules:
- Fields are matched by physical position, never by name: offset, length and, for bitfields, the
  bit offset and width counted from the least significant bit of the first byte.
- Each row's key must be the global's own address plus the row's offset, length and bits; a
  missing or different key is counted as a key mismatch.
- An array of scalars is one leaf. One row per element is also accepted: it covers the leaf, the
  element values together give its value, and the row and header counts may count each element.
  Union views at the same position share one leaf.
- A pointer row may carry "pointer": {"address": ..., "function" | "string" | "object": ...}. A
  name it gives must equal the oracle's target.
- A function record with a bad status, or with a global_accesses_status other than "complete",
  counts as truncation if the function is one of the fixture's.

Access rules. A key gives exact credit only when it names the field itself:
- its span equals the field's span; or
- it lies inside an array of scalars (an element of that array); or
- it is a bitfield's storage unit: no bit part, 1, 2, 4 or 8 bytes, holding the whole bitfield
  and overlapping only bitfields. That is how machine code stores a bitfield. Each bitfield it
  holds whole is credited; one it holds only in part is not.
Any other key that overlaps fields (for example a whole struct) is coarse. Coarse hits are
reported apart, and an export with any coarse key is not perfect.

- An access matches when an exact key hits the field in the same function with a compatible kind.
  rmw is a read plus a write, so a read and a write row together match rmw, and an rmw row matches a
  read or a write. An rmw row on a bitfield also matches a source-level write, since storing a
  bitfield reads its storage unit.
- Precision is judged per key: a row is precise only if every key in it hits a field the function
  accesses with a compatible kind. A row that lists a right field and a wrong one is a phantom.
- A loop over [*] matches only a row that says "indexed": true, or rows of one kind in that
  function that together name at least two elements of the loop. A single unflagged element is
  reported as pinned, not as a hit.
- The oracle lists expected noise: addresses inside a fixture global that a function's machine code
  uses without accessing that field, for example a loop's end bound. A read or addr row whose keys
  hit only such fields is counted as noise and left out of precision.
- Rows with no function are scored apart as data references. Kinds other than read, write, rmw and
  addr are counted but left out of precision.

With --untyped the scorer checks only the global headers: address, length equal to the symbol
size, "typed": false and the bytes. That is what an export of a copy without DWARF can show;
its fields and accesses are not scored.
"""

import argparse
import json
import math
import re
import sys
from collections import Counter, defaultdict

KINDS = ("read", "write", "rmw", "addr")
KEY = re.compile(r"^(?:\w+:)?(?:0x)?([0-9a-fA-F]+)\+(?:0x)?([0-9a-fA-F]+)/(\d+)(?:\.(\d+)\.(\d+))?$")
BAD_STATUS = {"timeout", "truncated", "partial", "error", "failed"}


def parse_addr(value):
    if isinstance(value, int):
        return value
    if not isinstance(value, str) or not value:
        return None
    text = value.split(":")[-1].strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    try:
        return int(text, 16)
    except ValueError:
        return None


def parse_int(value):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip():
        text = value.strip().split()[0]
        try:
            return int(text, 0)
        except ValueError:
            return None
    if isinstance(value, dict):
        for name in ("value", "decimal", "int", "address"):
            if name in value:
                return parse_int(value[name]) if name != "address" else parse_addr(value[name])
    return None


def ratio(hit, total):
    return 1.0 if total == 0 else hit / total


def key_parts(key):
    """(absolute address, length, bit offset, bit width) of a key, or None if it does not parse."""
    match = KEY.match(key) if isinstance(key, str) else None
    if not match:
        return None
    bits = (int(match[4]), int(match[5])) if match[5] is not None else (None, None)
    return (int(match[1], 16) + int(match[2], 16), int(match[3])) + bits


def span_of(offset, length, bit_offset=None, bit_size=None):
    if bit_size is not None:
        start = offset * 8 + (bit_offset or 0)
        return start, start + bit_size
    return offset * 8, (offset + length) * 8


class Oracle:
    def __init__(self, data):
        self.data = data
        self.globals = {g["name"]: g for g in data["globals"]}
        self.ranges = sorted((int(g["address"], 16), g["size"], g["name"]) for g in data["globals"])
        self.entry_to_name = {int(v, 16): k for k, v in data["functions"].items()}
        self.leaves = {}    # (global, leaf key) -> leaf
        self.by_span = {}   # global -> {span: [leaf key]}
        for glob in data["globals"]:
            spans = self.by_span.setdefault(glob["name"], defaultdict(list))
            for leaf in glob["leaves"]:
                self.leaves[(glob["name"], leaf["key"])] = leaf
                spans[span_of(leaf["offset"], leaf["size"], leaf["bit_offset"], leaf["bit_size"])].append(leaf["key"])
        self.accesses = []
        self.kinds_at = defaultdict(set)  # (function, global, leaf id) -> oracle kinds
        for row in data["accesses"]:
            glob = self.globals[row["global"]]
            ids = {"root"} if row["path"] == "" else set(row["keys"])
            if row["path"] == "":
                assert row["keys"] == ["%s+0x0/%d" % (glob["address"], glob["size"])]
            self.accesses.append(dict(row, ids=ids))
            for leaf_id in ids:
                self.kinds_at[(row["function"], row["global"], leaf_id)].add(row["kind"])
        self.fixture_functions = set(data.get("fixture_functions") or data["functions"])
        self.noise = {(n["function"], n["global"], k) for n in data.get("expected_noise", []) for k in n["keys"]}
        self.data_refs = [dict(ref, ids={"root"} if ref["path"] == "" else set(ref["keys"]))
                          for ref in data.get("data_references", [])]

    def instance_at(self, addr):
        for base, size, name in self.ranges:
            if base <= addr < base + size:
                return base, size, name
        return None

    def targets(self, key, kind):
        """Map a candidate key to [(global, leaf id, exact)]. Empty if outside the fixture globals,
        None if the key does not parse."""
        parts = key_parts(key)
        if parts is None:
            return None
        addr, length, bits = parts[0], parts[1], parts[2:]
        where = self.instance_at(addr)
        if where is None:
            return []
        base, size, name = where
        rel = addr - base
        root = []
        if rel == 0 and bits[1] is None:
            if length == size:
                return [(name, "root", True)]
            if kind == "addr":  # the address of the start may stand for the whole global
                root = [(name, "root", True)]
        span = span_of(rel, length, *bits)
        exact = self.by_span[name].get(span)
        if exact:
            return root + [(name, leaf_id, True) for leaf_id in exact]
        over = [(s, k) for s, keys in self.by_span[name].items() if s[0] < span[1] and span[0] < s[1] for k in keys]
        if len(over) == 1 and self.leaves[(name, over[0][1])].get("array"):
            leaf = self.leaves[(name, over[0][1])]
            lo, hi = span_of(leaf["offset"], leaf["size"])
            if lo <= span[0] and span[1] <= hi:
                return root + [(name, over[0][1], True)]
        if (bits[1] is None and length in (1, 2, 4, 8)
                and all(self.leaves[(name, k)]["bit_size"] is not None for _, k in over)):
            # A bitfield storage unit: exact for each bitfield it holds whole. A bitfield it only
            # partly holds is not credited; a store to its neighbour touches those bits as well.
            inside = [k for s, k in over if span[0] <= s[0] and s[1] <= span[1]]
            if inside:
                return root + [(name, k, True) for k in inside]
        return root + [(name, k, False) for _, k in over]

    def function_name(self, value):
        if value is None:
            return None
        if isinstance(value, str) and value in self.data["functions"]:
            return value
        addr = parse_addr(value)
        if addr is None:
            return str(value)
        return self.entry_to_name.get(addr, "unknown:%x" % addr)


def read_export(path):
    records = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                value = json.loads(line)
            except ValueError as error:
                raise SystemExit("%s:%d: not JSON: %s" % (path, number, error))
            if isinstance(value, dict):
                records.append(value)
    return records


def collect(records):
    headers, chunks, access_rows, functions = {}, [], [], []
    for record in records:
        kind = record.get("kind")
        if kind == "global":
            addr = parse_addr(record.get("address")) or parse_addr(record.get("id"))
            if addr is not None:
                headers[addr] = record
        elif kind == "global_fields":
            chunks.append(record)
            access_rows += [r for r in record.get("direct_accesses") or [] if isinstance(r, dict)]
        elif kind == "function":
            functions.append(record)
            for row in record.get("global_accesses") or []:
                if isinstance(row, dict):
                    access_rows.append(dict({"function": record.get("id")}, **row))
        elif kind == "global_access":
            access_rows.append(dict(record, kind=record.get("access_kind")))
        elif "keys" in record and "function" in record:
            access_rows.append(record)  # a bare access row, as a join pass may write
    return headers, chunks, access_rows, functions


def function_problems(oracle, functions):
    """Fixture functions whose record says its accesses are incomplete."""
    problems = []
    for record in functions:
        name = oracle.function_name(record.get("id")) if record.get("id") else record.get("name")
        if name not in oracle.fixture_functions and record.get("name") not in oracle.fixture_functions:
            continue
        status = str(record.get("status", "ok")).lower()
        accesses = record.get("global_accesses_status")
        if status in BAD_STATUS or record.get("truncated") is True:
            problems.append("function %s has status %s" % (name, record.get("status")))
        if accesses is not None and accesses != "complete":
            problems.append("function %s has global_accesses_status %s" % (name, accesses))
    return problems


def chunk_range(chunk):
    rng = chunk.get("range")
    if isinstance(rng, dict):
        return parse_int(rng.get("start")), parse_int(rng.get("end"))
    if isinstance(rng, list) and len(rng) == 2:
        return parse_int(rng[0]), parse_int(rng[1])
    return None, None


# Layout, values and truncation.

def same_float(a, b, cls):
    if a is None or b is None:
        return False
    if cls == "f32":
        return math.isclose(a, b, rel_tol=1e-6, abs_tol=1e-30)
    return a == b


def to_float(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.split()[0])
        except (ValueError, IndexError):
            return None
    return None


def pointer_matches(cand, want_addr, want_target):
    """A dict must give an address or a target name, and every one it gives must be right."""
    if isinstance(cand, dict):
        named = [name for name in ("function", "string", "object") if name in cand]
        if "address" not in cand and not named:
            return False
        if "address" in cand and parse_addr(cand["address"]) != want_addr:
            return False
        want = want_target if isinstance(want_target, dict) else {}
        return all(name in want and cand[name] == want[name] for name in named)
    if want_addr == 0 and cand in (None, 0, "0", "0x0", "null"):
        return True
    return parse_addr(cand) == want_addr if isinstance(cand, str) else cand == want_addr


def scalar_matches(cls, cand, want, leaf, target=None):
    if cls in ("f32", "f64"):
        return same_float(to_float(cand), want, cls)
    if cls in ("str", "fnptr", "ptr"):
        return pointer_matches(cand, want, target)
    if cls == "enum" and isinstance(cand, str) and cand in (leaf.get("enum") or {}):
        return leaf["enum"][cand] == want
    if isinstance(cand, dict) and "name" in cand and cls == "enum":
        return (leaf.get("enum") or {}).get(cand["name"]) == want
    return parse_int(cand) == want


def value_matches(leaf, cand):
    cls = leaf["views"][0]["type_class"]
    if leaf["bit_size"] is not None:
        return parse_int(cand) == leaf["value"]
    if cls == "char[]":
        if isinstance(cand, str) and cand.rstrip("\0") == leaf["value"]:
            return True
        return isinstance(cand, dict) and cand.get("hex") == leaf["hex"]
    if cls == "array":
        arr = leaf["array"]
        if isinstance(cand, str) and arr["element_size"] == 1:
            try:
                return bytes.fromhex(cand) == bytes(leaf["value"])
            except ValueError:
                return False
        if not isinstance(cand, list) or len(cand) != len(leaf["value"]):
            return False
        targets = leaf.get("target") or [None] * len(cand)
        return all(scalar_matches(arr["element_class"], c, w, leaf, t)
                   for c, w, t in zip(cand, leaf["value"], targets))
    return scalar_matches(cls, cand, leaf["value"], leaf, leaf.get("target"))


def elements_match(leaf, cands):
    """Values of one row per element, against an array leaf."""
    arr = leaf["array"]
    if leaf["views"][0]["type_class"] == "char[]":
        got = []
        for cand in cands:
            number = ord(cand) if isinstance(cand, str) and len(cand) == 1 else parse_int(cand)
            if number is None:
                return False
            got.append(number & 0xFF)
        return bytes(got) == bytes.fromhex(leaf["hex"])
    if len(cands) != len(leaf["value"]):
        return False
    targets = leaf.get("target") or [None] * len(cands)
    return all(scalar_matches(arr["element_class"], c, w, leaf, t) for c, w, t in zip(cands, leaf["value"], targets))


def row_value(row):
    for view in row.get("views") or []:
        if isinstance(view, dict) and "value" in view:
            return True, view["value"]
    if "value" in row:
        return True, row["value"]
    if isinstance(row.get("pointer"), dict):
        return True, row["pointer"]
    return False, None


def score_layout(oracle, headers, chunks):
    layout = {"leaves": 0, "covered": 0, "path_matches": 0, "type_class_matches": 0, "unexpected_rows": 0,
              "key_mismatches": 0, "key_mismatch_examples": [], "element_rows": 0, "by_global": {}}
    values = {"expected": 0, "checked": 0, "correct": 0, "missing": 0, "wrong": [], "by_type_class": {}}
    trunc = []
    bytes_ok = {}
    for glob in oracle.data["globals"]:
        name, base = glob["name"], int(glob["address"], 16)
        header = headers.get(base)
        mine = [c for c in chunks if parse_addr(c.get("global")) == base]
        rows = [r for c in mine for r in c.get("rows") or [] if isinstance(r, dict)]
        # Positions, and each row's key against its own position.
        spans = defaultdict(list)
        for row in rows:
            offset = parse_int(row.get("offset"))
            length = parse_int(row.get("length"))
            if offset is None or length is None:
                layout["unexpected_rows"] += 1
                continue
            bit_size = parse_int(row.get("bit_size"))
            bit_offset = parse_int(row.get("bit_offset")) if bit_size is not None else None
            key = row.get("key")
            if (key_parts(key) != (base + offset, length, bit_offset, bit_size)
                    or int(KEY.match(key)[1], 16) != base):
                layout["key_mismatches"] += 1
                if len(layout["key_mismatch_examples"]) < 10:
                    layout["key_mismatch_examples"].append({"global": name, "key": row.get("key"),
                                                            "offset": offset, "length": length})
            spans[span_of(offset, length, bit_offset, bit_size)].append(row)
        # Coverage, paths, types and values.
        used = set()
        covered = 0
        element_extra = 0  # rows beyond one per leaf, from arrays given one row per element
        for leaf in glob["leaves"]:
            span = span_of(leaf["offset"], leaf["size"], leaf["bit_offset"], leaf["bit_size"])
            found = spans.get(span)
            want_paths = {v["path"] for v in leaf["views"]}
            want_types = {v["type_class"] for v in leaf["views"]}
            parts = None
            if found:
                used.add(span)
                views = found[0].get("views") or []
            elif leaf.get("array"):
                # One row per element also covers an array of scalars.
                step = leaf["array"]["element_size"]
                parts = [span_of(leaf["offset"] + i, step) for i in range(0, leaf["size"], step)]
                if not all(p in spans for p in parts):
                    continue
                used.update(parts)
                element_extra += len(parts) - 1
                views = [v for p in parts for v in spans[p][0].get("views") or []]
                want_types.add(leaf["array"]["element_class"])
            else:
                continue
            covered += 1
            views = [v for v in views if isinstance(v, dict)]
            if views and all(re.sub(r"\[\d+\]$", "", str(v.get("path"))) in want_paths if parts
                             else v.get("path") in want_paths for v in views):
                layout["path_matches"] += 1
            if views and all(v.get("type_class") in want_types for v in views):
                layout["type_class_matches"] += 1
            if glob["bss"]:
                continue
            values["checked"] += 1
            cls = leaf["views"][0]["type_class"] if leaf["bit_size"] is None else "bitfield"
            bucket = values["by_type_class"].setdefault(cls, {"checked": 0, "correct": 0})
            bucket["checked"] += 1
            if parts:
                given = [row_value(spans[p][0]) for p in parts]
                has, cand = all(h for h, _ in given), [c for _, c in given]
                right = has and elements_match(leaf, cand)
            else:
                has, cand = row_value(found[0])
                right = has and value_matches(leaf, cand)
                pointer = found[0].get("pointer")
                if right and isinstance(pointer, dict) and "target" in leaf and not leaf.get("array"):
                    right = pointer_matches(pointer, leaf["value"], leaf["target"])
            if not has:
                values["missing"] += 1
            elif right:
                values["correct"] += 1
                bucket["correct"] += 1
            elif len(values["wrong"]) < 20:
                values["wrong"].append({"global": name, "path": leaf["views"][0]["path"], "candidate": cand,
                                        "oracle": leaf["value"]})
        layout["unexpected_rows"] += sum(len(v) for s, v in spans.items() if s not in used)
        layout["element_rows"] += element_extra
        # Truncation: header count and extent, row count, chunk list, contiguous ranges and status.
        counts = {glob["leaf_count"], glob["leaf_count"] + element_extra}
        if header is None:
            trunc.append("%s: no global header" % name)
        else:
            if parse_int(header.get("leaf_count")) not in counts:
                trunc.append("%s: header leaf_count %r, oracle %d" % (name, header.get("leaf_count"), glob["leaf_count"]))
            length = header.get("length", header.get("size"))
            if length is not None and parse_int(length) != glob["size"]:
                trunc.append("%s: header length %r, size %d" % (name, length, glob["size"]))
            listed = set(header.get("chunk_ids") or [])
            present = {c.get("id") for c in mine}
            if listed != present:
                trunc.append("%s: %d chunk ids listed, %d chunks present, %d differ"
                             % (name, len(listed), len(present), len(listed ^ present)))
            if not glob["bss"]:
                bytes_ok[name] = header.get("bytes_sha256") == glob["bytes_sha256"]
        if len(rows) - element_extra != glob["leaf_count"]:
            trunc.append("%s: %d rows across chunks, oracle %d leaves" % (name, len(rows), glob["leaf_count"]))
        ranges = sorted(chunk_range(c) for c in mine if None not in chunk_range(c))
        end = 0
        for start, stop in ranges:
            if start != end:
                trunc.append("%s: chunk ranges break at %#x" % (name, end))
                break
            end = stop
        else:
            if end != glob["size"]:
                trunc.append("%s: chunk ranges end at %#x, size %#x" % (name, end, glob["size"]))
        for record in ([header] + mine) if header else mine:
            if str(record.get("status", "ok")).lower() in BAD_STATUS or record.get("truncated") is True:
                trunc.append("%s: record %s has status %s" % (name, record.get("id"), record.get("status")))
        layout["leaves"] += glob["leaf_count"]
        layout["covered"] += covered
        layout["by_global"][name] = {"leaves": glob["leaf_count"], "covered": covered,
                                     "coverage": ratio(covered, glob["leaf_count"])}
        if not glob["bss"]:
            values["expected"] += glob["leaf_count"]
    layout["coverage"] = ratio(layout["covered"], layout["leaves"])
    layout["path_accuracy"] = ratio(layout["path_matches"], layout["covered"])
    layout["type_class_accuracy"] = ratio(layout["type_class_matches"], layout["covered"])
    values["accuracy"] = ratio(values["correct"], values["expected"])
    return layout, values, {"ok": not trunc, "problems": trunc}, bytes_ok


# Accesses.

def satisfied(kind, have):
    if kind == "read":
        return bool(have & {"read", "rmw"})
    if kind == "write":
        return bool(have & {"write", "rmw"})
    if kind == "rmw":
        return "rmw" in have or {"read", "write"} <= have
    return kind in have


def precise(kind, oracle_kinds, bitfield):
    if kind == "read":
        return bool(oracle_kinds & {"read", "rmw"})
    if kind == "write":
        return bool(oracle_kinds & {"write", "rmw"})
    if kind == "rmw":
        return ("rmw" in oracle_kinds or {"read", "write"} <= oracle_kinds
                or (bitfield and "write" in oracle_kinds))
    return kind in oracle_kinds


def bucket_of(group, name, fields):
    return group.setdefault(name, dict.fromkeys(fields, 0))


def finish(block, fields):
    """value is the exact score; value_with_coarse also counts the looser matches."""
    for bucket in [block] + list(block["by_kind"].values()) + list(block["by_method"].values()):
        bucket["value"] = ratio(bucket["hit"], bucket["total"])
        bucket["value_with_coarse"] = ratio(sum(bucket[f] for f in fields if f != "total"), bucket["total"])


def score_accesses(oracle, access_rows):
    rows = []                  # (function, kind, method, indexed flag, targets)
    data_rows = []             # targets of rows with no function
    counts = Counter()
    for raw in access_rows:
        kind = raw.get("kind")
        function = oracle.function_name(raw.get("function"))
        keys = raw.get("keys") or ([raw["key"]] if raw.get("key") else [])
        per_key = []  # the targets of each key that falls in a fixture global
        for key in keys:
            found = oracle.targets(key, kind)
            if found is None:
                counts["unparsed_keys"] += 1
            elif found:
                per_key.append(found)
        targets = [t for found in per_key for t in found]
        if not targets:
            counts["outside_fixture_globals"] += 1
            continue
        if function is None:
            counts["data_references"] += 1
            data_rows.append(targets)
            continue
        if kind not in KINDS:
            counts["other_kinds"] += 1
            continue
        counts["coarse_keys"] += sum(any(not exact for _, _, exact in found) for found in per_key)
        rows.append((function, kind, str(raw.get("method") or "unknown"), raw.get("indexed") is True, targets,
                     per_key))

    exact_have = defaultdict(set)   # (function, global, leaf id) -> kinds, from exact keys
    coarse_have = defaultdict(set)  # the same, from coarse keys
    for function, kind, _, _, targets, _ in rows:
        for glob, leaf_id, exact in targets:
            (exact_have if exact else coarse_have)[(function, glob, leaf_id)].add(kind)

    def hit_in(have, row):
        return any(satisfied(row["kind"], have.get((row["function"], row["global"], leaf_id), set()))
                   for leaf_id in row["ids"])

    def loop_hit(row):
        # A row flagged indexed, or rows of one kind that together name two elements of this loop.
        kinds, spread = set(), defaultdict(set)
        for function, kind, _, flagged, targets, _ in rows:
            if function != row["function"]:
                continue
            inside = {leaf for glob, leaf, exact in targets if exact and glob == row["global"] and leaf in row["ids"]}
            if inside and flagged:
                kinds.add(kind)
            spread[kind] |= inside
        kinds |= {kind for kind, leaves in spread.items() if len(leaves) >= 2}
        return satisfied(row["kind"], kinds)

    fields = ("total", "hit", "pinned", "coarse")
    recall = dict(dict.fromkeys(fields, 0), by_kind={}, by_method={})
    dark, pinned = [], []
    for row in oracle.accesses:
        if row["indexed"]:
            outcome = "hit" if loop_hit(row) else "pinned" if hit_in(exact_have, row) else None
        else:
            outcome = "hit" if hit_in(exact_have, row) else None
        if outcome is None and hit_in(coarse_have, row):
            outcome = "coarse"
        buckets = [recall, bucket_of(recall["by_kind"], row["kind"], fields),
                   bucket_of(recall["by_method"], row["method"], fields)]
        if row["indexed"]:
            buckets.append(bucket_of(recall["by_method"], "indexed", fields))
        for bucket in buckets:
            bucket["total"] += 1
            if outcome:
                bucket[outcome] += 1
        brief = {k: row[k] for k in ("function", "global", "path", "kind", "method")}
        if outcome is None:
            dark.append(brief)
        elif outcome == "pinned":
            pinned.append(brief)

    pfields = ("total", "hit", "coarse")
    precision = dict(dict.fromkeys(pfields, 0), by_kind={}, by_method={})
    phantom = []
    for function, kind, method, _, targets, per_key in rows:
        # Every key must be right on its own: one good key does not cover a stray one.
        verdicts, stray = [], set()
        for found in per_key:
            verdict = None
            for glob, leaf_id, exact in sorted(found, key=lambda t: not t[2]):
                leaf = oracle.leaves.get((glob, leaf_id)) or {}
                known = oracle.kinds_at.get((function, glob, leaf_id), set())
                if precise(kind, known, leaf.get("bit_size") is not None):
                    verdict = "hit" if exact else "coarse"
                    break
            if verdict is None and kind in ("read", "addr") and all(
                    (function, glob, leaf_id) in oracle.noise for glob, leaf_id, _ in found):
                verdict = "noise"
            if verdict is None:
                stray |= {"%s:%s" % (g, l) for g, l, _ in found}
            verdicts.append(verdict)
        if all(v == "noise" for v in verdicts):
            counts["expected_noise"] += 1
            continue
        outcome = None if stray else "coarse" if "coarse" in verdicts else "hit"
        for bucket in (precision, bucket_of(precision["by_kind"], kind, pfields),
                       bucket_of(precision["by_method"], method, pfields)):
            bucket["total"] += 1
            if outcome:
                bucket[outcome] += 1
        if outcome is None and len(phantom) < 50:
            phantom.append({"function": function, "kind": kind, "method": method, "fields": sorted(stray)[:5]})
    finish(recall, fields)
    finish(precision, pfields)

    found = [ref for ref in oracle.data_refs
             if any(glob == ref["global"] and leaf in ref["ids"] for targets in data_rows for glob, leaf, _ in targets)]
    data = {"expected": len(oracle.data_refs), "found": len(found), "rows": len(data_rows),
            "missing": [{k: ref[k] for k in ("from", "global", "path")} for ref in oracle.data_refs if ref not in found]}
    return {"recall": recall, "precision": precision, "dark": dark, "pinned": pinned, "phantom": phantom,
            "phantom_count": precision["total"] - precision["hit"] - precision["coarse"], "counts": dict(counts),
            "data_references": data}


def score(oracle_data, records):
    oracle = Oracle(oracle_data)
    headers, chunks, access_rows, functions = collect(records)
    layout, values, truncation, bytes_ok = score_layout(oracle, headers, chunks)
    truncation["problems"] += function_problems(oracle, functions)
    truncation["ok"] = not truncation["problems"]
    access = score_accesses(oracle, access_rows)
    perfect = (layout["coverage"] == 1.0 and layout["unexpected_rows"] == 0 and layout["path_accuracy"] == 1.0
               and layout["type_class_accuracy"] == 1.0 and layout["key_mismatches"] == 0
               and values["accuracy"] == 1.0 and truncation["ok"] and all(bytes_ok.values())
               and access["recall"]["value"] == 1.0 and access["precision"]["value"] == 1.0
               and not access["counts"].get("coarse_keys"))
    return {"format": "gs-score/2", "binary": oracle_data["binary"], "perfect": perfect, "layout": layout,
            "values": values, "truncation": truncation, "bytes_sha256_match": bytes_ok, "accesses": access}


def score_untyped(oracle_data, records):
    """Headers only: what an export of a copy without DWARF can show."""
    headers = collect(records)[0]
    result = {}
    for glob in oracle_data["globals"]:
        header = headers.get(int(glob["address"], 16))
        if header is None:
            result[glob["name"]] = {"present": False, "ok": False}
            continue
        length = parse_int(header.get("length", header.get("size")))
        item = {"present": True, "length": length, "length_ok": length == glob["size"],
                "typed": header.get("typed"), "typed_false": header.get("typed") is False}
        if not glob["bss"]:
            item["bytes_ok"] = header.get("bytes_sha256") == glob["bytes_sha256"]
        item["ok"] = item["length_ok"] and item["typed_false"] and item.get("bytes_ok", True)
        result[glob["name"]] = item
    return {"format": "gs-score-untyped/1", "binary": oracle_data["binary"],
            "perfect": all(item["ok"] for item in result.values()), "globals": result,
            "not_scored": "fields, values and accesses"}


# Reference export: the oracle written in the export shape. It scores 100% and shows the shape.

def reference_export(oracle_data, chunk_rows=1000):
    records = []
    placed = {}  # (global, leaf key) -> chunk record
    for glob in oracle_data["globals"]:
        addr = glob["address"]
        groups, current, reach = [], [], 0
        for leaf in glob["leaves"]:
            if current and len(current) >= chunk_rows and leaf["offset"] >= reach:
                groups.append(current)
                current = []
            current.append(leaf)
            reach = max(reach, leaf["offset"] + leaf["size"])
        groups.append(current)
        chunk_records = []
        for i, group in enumerate(groups):
            start = 0 if i == 0 else group[0]["offset"]
            end = glob["size"] if i == len(groups) - 1 else groups[i + 1][0]["offset"]
            chunk = {"kind": "global_fields", "id": "global_fields:%s+%x-%x" % (addr, start, end),
                     "global": "global:" + addr, "status": "ok", "range": {"start": start, "end": end},
                     "rows": [export_row(leaf, glob["bss"]) for leaf in group], "direct_accesses": []}
            for leaf in group:
                placed[(glob["name"], leaf["key"])] = chunk
            chunk_records.append(chunk)
        records.append({"kind": "global", "id": "global:" + addr, "status": "ok", "address": addr,
                        "label": glob["name"], "length": glob["size"], "typed": True, "bss": glob["bss"],
                        "block": {"name": glob["section"]}, "leaf_count": glob["leaf_count"],
                        "chunk_ids": [c["id"] for c in chunk_records], "bytes_sha256": glob["bytes_sha256"]})
        records += chunk_records
    functions = defaultdict(list)
    for row in oracle_data["accesses"]:
        access = {"function": "function:" + row["entry"], "keys": row["keys"][:1], "kind": row["kind"],
                  "method": row["method"], "indexed": row["indexed"], "confidence": "high"}
        chunk = placed.get((row["global"], row["keys"][0]))
        if row["method"] == "direct" and not row["indexed"] and chunk is not None:
            chunk["direct_accesses"].append(access)
        else:
            functions[row["function"]].append(access)
    for name in sorted(functions):
        entry = oracle_data["functions"][name]
        records.append({"kind": "function", "id": "function:" + entry, "name": name, "status": "ok",
                        "global_accesses_status": "complete", "global_accesses": functions[name]})
    for ref in oracle_data.get("data_references", []):
        records.append({"kind": "global_access", "function": None, "from": ref["from"], "keys": ref["keys"][:1],
                        "access_kind": "addr", "method": "data"})
    return records


def export_row(leaf, bss):
    views = []
    for view in leaf["views"]:
        item = {"path": view["path"], "type_path": view["type"], "type_class": view["type_class"]}
        if not bss:
            item["value"] = leaf["value"]
        views.append(item)
    row = {"key": leaf["key"], "offset": leaf["offset"], "length": leaf["size"],
           "bit_offset": leaf["bit_offset"], "bit_size": leaf["bit_size"], "views": views}
    if leaf.get("array"):
        row["array"] = {"elements": leaf["array"]["elements"], "element_length": leaf["array"]["element_size"]}
    if not bss and isinstance(leaf.get("target"), dict):
        row["pointer"] = dict(leaf["target"], address="%08x" % leaf["value"])
    return row


def write_jsonl(records, path):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Score a global-struct export against the oracle.")
    parser.add_argument("oracle", help="oracle-<variant>.json from oracle.py")
    parser.add_argument("export", nargs="?", help="candidate export, JSON Lines")
    parser.add_argument("--write-reference", metavar="PATH",
                        help="write the oracle as an export in the expected shape, then score it")
    parser.add_argument("--chunk-rows", type=int, default=1000)
    parser.add_argument("--untyped", action="store_true",
                        help="check only the global headers, for an export of a copy without DWARF")
    args = parser.parse_args()
    with open(args.oracle, encoding="utf-8") as handle:
        oracle_data = json.load(handle)
    if args.write_reference:
        write_jsonl(reference_export(oracle_data, args.chunk_rows), args.write_reference)
        args.export = args.export or args.write_reference
    if not args.export:
        parser.error("give an export to score, or --write-reference")
    scorer = score_untyped if args.untyped else score
    report = scorer(oracle_data, read_export(args.export))
    json.dump(report, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
