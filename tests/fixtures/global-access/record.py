#!/usr/bin/env python3
"""Keep the part of a verbose export that the join reads: record.py EXPORT GLOBAL,... > NAME.jsonl

With * for the globals it keeps all of them. With the word types at the end it keeps the structs too.
"""

import json
import sys
from pathlib import Path

ROW = {"key", "offset", "length", "bit_offset", "bit_size", "views"}


def main():
    export, wanted = Path(sys.argv[1]), set(sys.argv[2].split(","))
    for path in sorted((export / "records").glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            item = json.loads(line)
            if item["kind"] in ("global", "global_fields") and ({item["name"], "*"} & wanted):
                keep = {"kind", "id", "name", "status", "address", "label", "length", "length_from",
                        "data_type", "structs", "typed",
                        "inside", "long_arrays", "rows", "references", "pointers"}
                if item["kind"] == "global":
                    keep -= {"references"}
                elif "rows" in item:
                    item["rows"] = [{key: row[key] for key in ROW} for row in item["rows"]]
            elif item["kind"] == "data_type" and item.get("members") and "types" in sys.argv[3:]:
                keep = {"kind", "id", "name", "status", "path", "size", "members"}
            elif item["kind"] == "function" and (
                    (item.get("memory") or {}).get("accesses") or (item.get("memory") or {}).get("addresses")
                    or item["name"] in ("memset", "malloc", "free", "strncpy")):
                keep = {"kind", "id", "name", "status", "memory", "thunk_final_target", "callers"}
                item["callers"] = item["callers"][:1]
            else:
                continue
            print(json.dumps({key: item[key] for key in sorted(keep) if key in item}, separators=(",", ":"),
                             sort_keys=True))


if __name__ == "__main__":
    main()
