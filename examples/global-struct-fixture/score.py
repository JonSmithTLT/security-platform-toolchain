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
  {"kind": "function", "id": "function:00400890", "global_accesses": [ACCESS, ...]}
  ACCESS, alone on a line (for example from a join pass)
  {"kind": "global_access", "access_kind": "rmw", ...the other ACCESS fields}

  ACCESS = {"function": "function:00400890", "keys": ["00605060+0x31c/1.0.1"], "kind": "rmw",
            "method": "direct", "indexed": false}

Addresses are hex, with or without 0x or a "space:" prefix. A function may also be given by name.

Paths use dots and [n], from the global down: "net.peers[2].port", or "[3].code" in an array of
structs. Type classes: u8 u16 u32 u64 s8 s16 s32 s64 (a bitfield takes the class of its declared
type), bool, f32, f64, enum, char[] (a char array), str (a char pointer), fnptr (a function
pointer), ptr (any other pointer) and array (an array of scalars kept as one row; per-element rows
use the element class). Every view in a row must carry a path and a type class of that field.

Matching rules:
- Fields are matched by physical position, never by name: the key gives the address, length and,
  for bitfields, the bit offset and width counted from the least significant bit of the first byte.
- A primitive array is one leaf; rows for every element also cover it. Union views at the same
  position share one leaf.
- An access matches when one of its keys hits the field in the same function with a compatible kind.
  rmw is a read plus a write, so a read and a write row together match rmw, and an rmw row matches a
  read or a write. An rmw row on a bitfield also matches a source-level write, since storing a
  bitfield reads its storage unit. A key that spans several fields credits each of them and is
  counted as coarse. An access to any element matches a loop over [*].
- Rows with no function (data references) and kinds other than read, write, rmw and addr are
  counted but left out of precision.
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

    def instance_at(self, addr):
        for base, size, name in self.ranges:
            if base <= addr < base + size:
                return base, size, name
        return None

    def targets(self, key, kind):
        """Map a candidate key to [(global, leaf id, coarse)]. Empty if outside the fixture globals."""
        match = KEY.match(key) if isinstance(key, str) else None
        if not match:
            return None
        addr = int(match[1], 16) + int(match[2], 16)
        length = int(match[3])
        bits = (int(match[4]), int(match[5])) if match[5] is not None else (None, None)
        where = self.instance_at(addr)
        if where is None:
            return []
        base, size, name = where
        rel = addr - base
        root = []
        if rel == 0 and bits[1] is None:
            if length == size:
                return [(name, "root", False)]
            if kind == "addr":  # the address of the start may stand for the whole global
                root = [(name, "root", False)]
        span = span_of(rel, length, *bits)
        exact = self.by_span[name].get(span)
        if exact:
            return root + [(name, leaf_id, False) for leaf_id in exact]
        over = [k for s, keys in self.by_span[name].items() if s[0] < span[1] and span[0] < s[1] for k in keys]
        if len(over) == 1 and self.leaves[(name, over[0])].get("array"):
            leaf = self.leaves[(name, over[0])]
            lo, hi = span_of(leaf["offset"], leaf["size"])
            if lo <= span[0] and span[1] <= hi:
                return root + [(name, over[0], False)]
        return root + [(name, k, True) for k in over]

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
    headers, chunks, access_rows = {}, [], []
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
            for row in record.get("global_accesses") or []:
                if isinstance(row, dict):
                    access_rows.append(dict({"function": record.get("id")}, **row))
        elif kind == "global_access":
            access_rows.append(dict(record, kind=record.get("access_kind")))
        elif "keys" in record and "function" in record:
            access_rows.append(record)  # a bare access row, as a join pass may write
    return headers, chunks, access_rows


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
    if isinstance(cand, dict):
        if "address" in cand and parse_addr(cand["address"]) == want_addr:
            return True
        if want_target:
            for name in ("function", "string", "object"):
                if name in want_target and cand.get(name) == want_target[name]:
                    return True
        return False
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
              "by_global": {}}
    values = {"expected": 0, "checked": 0, "correct": 0, "missing": 0, "wrong": [], "by_type_class": {}}
    trunc = []
    bytes_ok = {}
    for glob in oracle.data["globals"]:
        name, base = glob["name"], int(glob["address"], 16)
        header = headers.get(base)
        mine = [c for c in chunks if parse_addr(c.get("global")) == base]
        rows = [r for c in mine for r in c.get("rows") or [] if isinstance(r, dict)]
        # Truncation: header count, row count, chunk list and contiguous ranges.
        if header is None:
            trunc.append("%s: no global header" % name)
        else:
            if parse_int(header.get("leaf_count")) != glob["leaf_count"]:
                trunc.append("%s: header leaf_count %r, oracle %d" % (name, header.get("leaf_count"), glob["leaf_count"]))
            listed = set(header.get("chunk_ids") or [])
            present = {c.get("id") for c in mine}
            if listed != present:
                trunc.append("%s: %d chunk ids listed, %d chunks present, %d differ"
                             % (name, len(listed), len(present), len(listed ^ present)))
            if not glob["bss"]:
                bytes_ok[name] = header.get("bytes_sha256") == glob["bytes_sha256"]
        if len(rows) != glob["leaf_count"]:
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
        for record in [header] + mine if header else mine:
            if str(record.get("status", "ok")).lower() in BAD_STATUS or record.get("truncated") is True:
                trunc.append("%s: record %s has status %s" % (name, record.get("id"), record.get("status")))
        # Coverage, paths, types and values.
        spans = defaultdict(list)
        for row in rows:
            offset = parse_int(row.get("offset"))
            length = parse_int(row.get("length"))
            if offset is None or length is None:
                layout["unexpected_rows"] += 1
                continue
            spans[span_of(offset, length, parse_int(row.get("bit_offset")), parse_int(row.get("bit_size")))].append(row)
        used = set()
        covered = 0
        for leaf in glob["leaves"]:
            span = span_of(leaf["offset"], leaf["size"], leaf["bit_offset"], leaf["bit_size"])
            found = spans.get(span)
            want_paths = {v["path"] for v in leaf["views"]}
            want_types = {v["type_class"] for v in leaf["views"]}
            if found:
                used.add(span)
                row = found[0]
                views = row.get("views") or []
            elif leaf.get("array"):
                # One row per element also covers an array of scalars.
                step = leaf["array"]["element_size"]
                parts = [span_of(leaf["offset"] + i, step) for i in range(0, leaf["size"], step)]
                if not all(p in spans for p in parts):
                    continue
                used.update(parts)
                row = None
                views = [v for p in parts for v in spans[p][0].get("views") or []]
                want_types.add(leaf["array"]["element_class"])
            else:
                continue
            covered += 1
            views = [v for v in views if isinstance(v, dict)]
            if views and all(re.sub(r"\[\d+\]$", "", str(v.get("path"))) in want_paths if row is None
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
            has, cand = row_value(row) if row else (False, None)
            if not has:
                values["missing"] += 1
            elif value_matches(leaf, cand):
                values["correct"] += 1
                bucket["correct"] += 1
            elif len(values["wrong"]) < 20:
                values["wrong"].append({"global": name, "path": leaf["views"][0]["path"], "candidate": cand,
                                        "oracle": leaf["value"]})
        layout["unexpected_rows"] += sum(len(v) for s, v in spans.items() if s not in used)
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


def score_accesses(oracle, access_rows):
    have = defaultdict(set)   # (function, global, leaf id) -> candidate kinds
    rows = []
    counts = Counter()
    for raw in access_rows:
        kind = raw.get("kind")
        function = oracle.function_name(raw.get("function"))
        keys = raw.get("keys") or ([raw["key"]] if raw.get("key") else [])
        targets = []
        for key in keys:
            found = oracle.targets(key, kind)
            if found is None:
                counts["unparsed_keys"] += 1
            else:
                targets += found
        if not targets:
            counts["outside_fixture_globals"] += 1
            continue
        if function is None:
            counts["data_references"] += 1
            continue
        if kind not in KINDS:
            counts["other_kinds"] += 1
            continue
        counts["coarse_keys"] += sum(1 for t in targets if t[2])
        method = str(raw.get("method") or "unknown")
        rows.append((function, kind, method, targets))
        for glob, leaf_id, _ in targets:
            have[(function, glob, leaf_id)].add(kind)

    recall = {"total": 0, "hit": 0, "by_kind": {}, "by_method": {}}
    dark = []
    for row in oracle.accesses:
        hit = any(satisfied(row["kind"], have.get((row["function"], row["global"], leaf_id), set()))
                  for leaf_id in row["ids"])
        buckets = [recall, recall["by_kind"].setdefault(row["kind"], {"total": 0, "hit": 0}),
                   recall["by_method"].setdefault(row["method"], {"total": 0, "hit": 0})]
        if row["indexed"]:
            buckets.append(recall["by_method"].setdefault("indexed", {"total": 0, "hit": 0}))
        for bucket in buckets:
            bucket["total"] += 1
            bucket["hit"] += hit
        if not hit:
            dark.append({k: row[k] for k in ("function", "global", "path", "kind", "method")})

    precision = {"total": 0, "hit": 0, "by_kind": {}, "by_method": {}}
    phantom = []
    for function, kind, method, targets in rows:
        good = False
        for glob, leaf_id, _ in targets:
            leaf = oracle.leaves.get((glob, leaf_id)) or {}
            known = oracle.kinds_at.get((function, glob, leaf_id), set())
            if precise(kind, known, leaf.get("bit_size") is not None):
                good = True
                break
        for bucket in (precision, precision["by_kind"].setdefault(kind, {"total": 0, "hit": 0}),
                       precision["by_method"].setdefault(method, {"total": 0, "hit": 0})):
            bucket["total"] += 1
            bucket["hit"] += good
        if not good and len(phantom) < 50:
            phantom.append({"function": function, "kind": kind, "method": method,
                            "fields": sorted({"%s:%s" % (g, l) for g, l, _ in targets})[:5]})
    for block in (recall, precision):
        block["value"] = ratio(block["hit"], block["total"])
        for group in (block["by_kind"], block["by_method"]):
            for bucket in group.values():
                bucket["value"] = ratio(bucket["hit"], bucket["total"])
    return {"recall": recall, "precision": precision, "dark": dark, "phantom": phantom,
            "phantom_count": precision["total"] - precision["hit"], "counts": dict(counts)}


def score(oracle_data, records):
    oracle = Oracle(oracle_data)
    headers, chunks, access_rows = collect(records)
    layout, values, truncation, bytes_ok = score_layout(oracle, headers, chunks)
    access = score_accesses(oracle, access_rows)
    perfect = (layout["coverage"] == 1.0 and layout["unexpected_rows"] == 0 and layout["path_accuracy"] == 1.0
               and layout["type_class_accuracy"] == 1.0 and values["accuracy"] == 1.0
               and truncation["ok"] and all(bytes_ok.values()) and access["recall"]["value"] == 1.0
               and access["precision"]["value"] == 1.0)
    return {"format": "gs-score/1", "binary": oracle_data["binary"], "perfect": perfect, "layout": layout,
            "values": values, "truncation": truncation, "bytes_sha256_match": bytes_ok, "accesses": access}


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
        records.append({"kind": "function", "id": "function:" + entry, "name": name,
                        "global_accesses": functions[name]})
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
    args = parser.parse_args()
    with open(args.oracle, encoding="utf-8") as handle:
        oracle_data = json.load(handle)
    if args.write_reference:
        write_jsonl(reference_export(oracle_data, args.chunk_rows), args.write_reference)
        args.export = args.export or args.write_reference
    if not args.export:
        parser.error("give an export to score, or --write-reference")
    report = score(oracle_data, read_export(args.export))
    json.dump(report, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
