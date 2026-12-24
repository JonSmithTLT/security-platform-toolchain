# Filters for a full export

`$x` is the export directory. Function records are in `records/function-*.jsonl`. Read `manifest.json` first: without that file the export is not complete. Records with a `status` other than `complete` have gaps, so count them before you say "all".

```bash
f() { jq -c "$@" "$x"/records/function-*.jsonl; }

# Functions without a complete record
f 'select(.status != "complete") | [.name, .status]'

# Functions that call both strcmp and strcpy. A hardened build calls __strcpy_chk instead of strcpy
f 'select([.callees[]?.name] | any(. == "strcmp") and any(test("^(__)?strcpy(_chk)?$"))) | [.name, .entry]'

# Functions that call memcpy and have no comparison before it: a list to look at, not a result
f 'select(any(.callees[]?.name; test("^(__)?memcpy(_chk)?$"))) | select([.disassembly[]?.text | select(test("^(CMP|TEST)"))] | length == 0) | .name'

# Lines of C with a pattern, with the function
f 'select(.decompiled.c) | .name as $n | .decompiled.c | split("\n")[] | select(test("memset\\(")) | [$n, .]'

# Functions that use a constant
f 'select(any(.constants[]?; .hex == "0x18")) | .name'

# Large functions that nobody is seen to call: often handlers in a table
f 'select((.callers | length) == 0 and .body_size > 200) | [.name, .body_size]'

# Everyone who writes a field, also through pointers
jq -c 'select(.path == "lim" and .global_name == "cfg" and (.access_kind == "write" or .access_kind == "rmw"))
  | [.function_name, .method, .possible]' "$x"/derived/global_access-*.jsonl

# Every field that one function writes
jq -c 'select(.function_name == "cpy" and .access_kind == "write") | [.global_name, .path, .possible]' \
  "$x"/derived/global_access-*.jsonl

# Everyone who uses the byte at 388 (0x184) behind a global pointer, without types. A wider access can start earlier
jq -c 'select(.pointer.address == "0013e1a0" and .way == [] and .offset <= 388 and .offset + .width > 388)
  | [.function_name, .access_kind, .offset, .width, .possible]' "$x"/derived/pointer_access-*.jsonl

# Every write of 4 bytes at offset 4 of a parameter or of new memory, to find who sets a field of a struct
f '. as $r | .memory.accesses[]? | select(.kind == "write" and (.base.kind | IN("parameter", "result"))
  and .steps == [] and .offset == 4 and .width == 4) | [.instruction, $r.name]'

# The most complex functions, and functions that call themselves
f '[.cyclomatic_complexity // 0, .entry, .name]' | sort -t'[' -k2 -rn | head -5
f 'select(.entry as $e | any(.callees[]?; .target == $e)) | [.entry, .name]'

# memcpy into the function's own frame, only for a program without debug data: there Ghidra names such places local_
# or Stack. With debug data a buffer has its own name and this finds nothing. List every memcpy line and read them
f 'select(.decompiled.c) | .name as $n | .decompiled.c | split("\n")[]
  | select(test("memcpy(_chk)?\\((\\([^)]*\\))*\\(?&?(local_|a[a-z]*Stack|Stack)")) | [$n, .]'
```

A name that C gives no meaning, such as `iVar1`, differs between two exports. Compare addresses and `body` instead.

For a rule over several functions, such as "A is reached from B without a call to C", load the callees once. Two functions can have one name, such as a `static` helper in two files, so this follows addresses. Give a name or an address for each of the three:

```python
import collections, glob, json, sys

root, start, goal, never = sys.argv[1:5]
calls, names = collections.defaultdict(set), {}
for path in glob.glob(f"{root}/records/function-*.jsonl"):
    for line in open(path):
        record = json.loads(line)
        names[record["entry"]] = record["name"]
        for callee in record.get("callees") or ():
            names.setdefault(callee["target"], callee["name"])
            calls[record["entry"]].add(callee["target"])


def places(what):
    return {address for address, name in names.items() if what in (address, name)}


starts, goals, closed = places(start), places(goal), places(never)
if not starts or not goals:
    sys.exit("no such function: " + (goal if starts else start))
queue, came = collections.deque(sorted(starts)), dict.fromkeys(starts)
while queue:
    at = queue.popleft()
    for callee in sorted(calls[at] - came.keys() - closed):
        came[callee] = at
        queue.append(callee)
at = next((address for address in came if address in goals), None)
way = []
while at:
    way.append(f"{names[at]} ({at})")
    at = came[at]
print(" > ".join(reversed(way)) or "no way over direct calls")
```

If a name for the start fits several functions, the way begins at one of them. Calls through a pointer are not in `callees`. "No way" holds for direct calls only.
