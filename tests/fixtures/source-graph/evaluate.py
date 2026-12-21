#!/usr/bin/env python3
"""Score a candidate rows file against the source-graph fixture's answer key.

    evaluate.py CANDIDATE [--key expected.json] [--config all|base|trace]

CANDIDATE is JSON: {"rows": [...]} (or a bare list), each row with at least file, line,
path and kind (op too for rmw). Optional per row: function, guard ({"kind", "text"}),
method and configs. Optional at the top: "labels" ({dump key: path}) and "call_paths"
(as in the key). The score is printed as JSON.

- A row matches a key row on (file, line, path). A match with a different kind counts as
  a miss of the true kind and a false positive of the claimed kind.
- Kinds are scored as read, write, rmw:inc, rmw:dec, rmw:compound, addr and escape.
- Function and guard accuracy are over matched rows. Guards compare kind and text, with
  whitespace collapsed; a missing guard is wrong where the key has one.
- A false direct claim is a row with method "direct" whose site is not in the key, or whose
  key row was resolved another way than by naming the global (direct or macro).
- Misses are listed by the key row's planted case; false positives by cause (a key decoy's
  cause, "wrong-kind" or "not-in-key").
- --config keeps the key rows of one configuration, and candidate rows whose configs
  include it (rows without configs are kept). "all" uses every row.
"""

import argparse
import json
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
KINDS = ("read", "write", "rmw:inc", "rmw:dec", "rmw:compound", "addr", "escape")
NAMED = ("direct", "macro")


def label(item):
    kind = item.get("kind")
    return f"rmw:{item.get('op')}" if kind == "rmw" else kind


def site(item):
    return item.get("file"), item.get("line"), item.get("path")


def guard_value(guard):
    if not guard:
        return None
    return guard.get("kind"), " ".join(str(guard.get("text", "")).split())


def ratio(part, whole):
    return round(part / whole, 6) if whole else None


def in_config(item, config):
    configs = item.get("configs")
    return config == "all" or configs is None or config in configs


def score(key, candidate, config="all"):
    rows = candidate.get("rows", []) if isinstance(candidate, dict) else candidate
    expected = {site(item): item for item in key["rows"] if in_config(item, config)}
    decoys = {site(item): item["cause"] for item in key.get("decoys", [])}

    claimed, seen = [], set()
    for item in rows:
        if not in_config(item, config):
            continue
        ident = (*site(item), label(item))
        if ident not in seen:
            seen.add(ident)
            claimed.append(item)

    counts = {kind: {"tp": 0, "fp": 0, "fn": 0} for kind in KINDS}
    matched, extras, false_direct = {}, {}, []
    for item in claimed:
        truth = expected.get(site(item))
        kind = label(item)
        counts.setdefault(kind, {"tp": 0, "fp": 0, "fn": 0})
        if truth is not None and label(truth) == kind and site(item) not in matched:
            counts[kind]["tp"] += 1
            matched[site(item)] = item
        else:
            counts[kind]["fp"] += 1
            cause = "wrong-kind" if truth is not None else decoys.get(site(item), "not-in-key")
            extras.setdefault(cause, []).append({"file": item.get("file"), "line": item.get("line"),
                                                 "path": item.get("path"), "kind": kind})
        if item.get("method") == "direct" and (truth is None or truth.get("method") not in NAMED):
            false_direct.append({"file": item.get("file"), "line": item.get("line"), "path": item.get("path")})

    misses = {}
    for ident, truth in expected.items():
        if ident not in matched:
            counts[label(truth)]["fn"] += 1
            misses.setdefault(truth["case"], []).append(
                {"file": truth["file"], "line": truth["line"], "path": truth["path"], "kind": label(truth)})

    for value in counts.values():
        value["precision"] = ratio(value["tp"], value["tp"] + value["fp"])
        value["recall"] = ratio(value["tp"], value["tp"] + value["fn"])
    tp = sum(v["tp"] for v in counts.values())
    fp = sum(v["fp"] for v in counts.values())
    fn = sum(v["fn"] for v in counts.values())
    functions = sum(1 for ident, item in matched.items() if item.get("function") == expected[ident]["function"])
    guards = sum(1 for ident, item in matched.items()
                 if guard_value(item.get("guard")) == guard_value(expected[ident].get("guard")))
    result = {
        "config": config,
        "rows": {"key": len(expected), "candidate": len(claimed), "matched": tp},
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "kinds": counts,
        "function_accuracy": ratio(functions, tp),
        "guard_accuracy": ratio(guards, tp),
        "false_direct": len(false_direct),
        "false_direct_rows": false_direct,
        "misses": {case: misses[case] for case in sorted(misses)},
        "false_positives": {cause: extras[cause] for cause in sorted(extras)},
    }
    if isinstance(candidate, dict) and "labels" in candidate:
        truth = {item["key"]: item["path"] for item in key.get("labels", []) if in_config(item, config)}
        right = sum(1 for name, path in candidate["labels"].items() if truth.get(name) == path)
        result["labels"] = {"key": len(truth), "right": right, "accuracy": ratio(right, len(truth))}
    if isinstance(candidate, dict) and "call_paths" in candidate:
        def chain(item):
            return json.dumps([site(item["site"]), item["chain"]], sort_keys=True)
        truth = {chain(item) for item in key.get("call_paths", [])}
        right = len(truth & {chain(item) for item in candidate["call_paths"]})
        result["call_paths"] = {"key": len(truth), "exact": right, "accuracy": ratio(right, len(truth))}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--key", type=Path, default=HERE / "expected.json")
    parser.add_argument("--config", default="all")
    args = parser.parse_args(argv)
    key = json.loads(args.key.read_text(encoding="utf-8"))
    if args.config != "all" and args.config not in key["configs"]:
        parser.error(f"unknown configuration {args.config}")
    candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
    json.dump(score(key, candidate, args.config), sys.stdout, indent=1)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
