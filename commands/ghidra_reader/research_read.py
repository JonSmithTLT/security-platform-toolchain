"""The research tools that read and walk: read_function, calls, references and find_string.

The rules of research_find hold here too. An address that Ghidra refers to can lie anywhere in a function or
in a data item, so these tools ask for the place itself and never guess what holds it from the order alone.
"""

import hashlib
import json
import re
from bisect import bisect_right
from collections import Counter, defaultdict

from . import trust
from .config import require
from .research import CANDIDATES, CURSOR, LATER, PROGRAMS, Tool, page, place, row
from .research_find import _asked, _block, _detail, _exports, _ground, _left_out, _listed, _look_up, _named, _text
from .research_routes import MAX_ADDRESSES, MAX_BYTES, MAX_FUNCTIONS, Reply
from .responses import _NUMBER, _POSITIVE, _TEXT, _optional
from .routes import HANDLE


# The callers and callees that read_function names without detail full.
NEAR = 10
# The users or places in one row, without and with detail full.
FEW, FULL = 5, 100
# The most lines of one page of read_function.
LINES = 400
ROWS = 50
# The most functions that one call follows, and the most call instructions it reads from one function.
NODES = 200
SITES = 5000
STRING_PAGE = 1000000
DATA_PAGE = 1000000
# The functions whose C is kept for each open program.
KEPT = 300
# The most places of a text that are checked for being a whole string.
RAW = 100
# The most characters shown of one string.
SHOWN = 400
# The most bytes of one item whose references are read, from its start.
SPAN = 1 << 20
_DIRECT = re.compile("0x[0-9a-f]{1,16}")
# These sections describe functions to the C++ runtime and to debuggers. A row there is no use of a function.
_TABLES = (".eh_frame", ".gcc_except_table")
_SECTIONS = ("c", "disassembly", "callers", "callees", "comments", "variables")


def _entry(item):
    return int(item["address"], 16)


def _keep(call, kept, key, value, before):
    """Keep a value with what `unknown` got since `before`. Keep that there is none only if it stays so."""
    gaps = call.unknown[before:]
    if value is not None or gaps and not any(gap["reason"] in LATER for gap in gaps):
        kept[key] = value, gaps


# References

async def _refs(call, handle, addresses):
    """Return the references to each address, by address. One that is missing is in `unknown`."""
    kept = call.cache(handle).setdefault("refs", {})
    wanted = sorted({address for address in addresses if address not in kept})
    for start in range(0, len(wanted), MAX_ADDRESSES):
        batch = wanted[start:start + MAX_ADDRESSES]
        reply = await call.fresh(handle, "get_xrefs_to", {"address": f"0x{batch[0]:x}"},
                                 addresses=",".join(f"0x{address:x}" for address in batch))
        if reply.value is None:
            break
        kept.update((address, reply.value[f"0x{address:x}"]) for address in batch)
    return {address: kept[address] for address in addresses if address in kept}


async def _users(call, handle, rows, fact="function", ahead=False):
    """Return the function around each of these references, by its address, or why it is not known.

    `unknown` says it too. With `ahead` the rows are for the page, so also a call with a cursor reads them.
    """
    functions, found, unsure = await call.functions(handle), {}, []
    for item in rows:
        site = int(item["from_address"], 16)
        named = [other for other in functions.names.get(item["from_function"], ()) if "address_space" not in other] if (
            functions is not None) else []
        if len(named) == 1:
            found[site] = named[0]
        else:
            # Two functions can have one name, such as a function and the stub that jumps to it.
            unsure.append(site)
    if unsure:
        looked, places = {}, [f"0x{site:x}" for site in dict.fromkeys(unsure)]
        for at in range(0, len(places), MAX_FUNCTIONS):
            batch = places[at:at + MAX_FUNCTIONS]
            while left := [text for text in batch if looked.get(text) is None]:
                looked.update(await _look_up(call, handle, left, ahead))
        for site in unsure:
            user = looked[f"0x{site:x}"]
            # The row of the list also says if it is a stub.
            found[site] = functions.entries.get(_entry(user), "lookup_failed") if type(user) is dict and functions else user
            if type(found[site]) is str:
                call.miss(fact, found[site], address=f"0x{site:x}", program=await call.program(handle))
    return found


def _kind(reference):
    """Return the kind of a reference as this reader names it."""
    if "CALL" in reference:
        return "call"
    if "JUMP" in reference:
        return "jump"
    return {"READ": "read", "WRITE": "write", "READ_WRITE": "rmw"}.get(reference, "address")


def _useful(blocks, item):
    """True for a reference from the running program itself. False for an entry point or an exception table."""
    if item["from_address"] == "Entry Point":
        return False
    site = int(item["from_address"], 16)
    return blocks.loaded_at(site) == 1 and not _block(blocks, site)["name"].startswith(_TABLES)


# The call graph

def _part_of(name, other):
    return name.startswith(other + ".") or other.startswith(name + ".")


async def _callers(call, handle, entries):
    """Return the edges into each of these places, by address. One that could not be read is left out.

    An edge is the other function or None, the kind, the address of the instruction and its text or None.
    """
    functions, blocks = await call.functions(handle), await call.blocks(handle)
    if functions is None:
        return {}
    refs = await _refs(call, handle, entries)
    rows = {entry: [item for item in found if _useful(blocks, item)] for entry, found in refs.items()}
    around = await _users(call, handle, [item for found in rows.values() for item in found if "from_function" in item],
                          "caller")
    edges = {}
    for entry, found in rows.items():
        edges[entry] = []
        name = functions.entries[entry]["name"] if entry in functions.entries else functions.placeholders.get(entry, "")
        for item in found:
            site, kind = int(item["from_address"], 16), _kind(item["type"])
            user = around.get(site)
            if type(user) is not dict:
                # A table of pointers, or code that Ghidra did not put into a function.
                edges[entry].append((None, "call" if kind == "call" else "address_taken", site, None))
            elif kind == "jump" and _entry(user) != entry:
                edges[entry].append((user, "split_part" if _part_of(user["name"], name) else "tail_call", site, None))
            elif kind != "jump":
                edges[entry].append((user, kind if kind == "call" else "address_taken", site, None))
    return edges


async def _behind(call, handle, name):
    """Return the program and the function that a stub or an import of this name leads to, or None.

    Then `unknown` says why, unless the stub leads to a function with another name.
    """
    functions, label = await call.functions(handle), await call.program(handle)
    real = [item for item in functions.names.get(name, ()) if not item["is_thunk"] and "address_space" not in item]
    if len(real) == 1:
        return handle, real[0]
    if name not in functions.imports:
        return None
    imports, found = await _listed(call, handle, "imports") or [], []
    linker = next((item.get("original_imported_name", name) for item in imports if item["name"] == name), name)
    for other in list(call.opened):
        if other == handle:
            continue
        await call.program(other)
        theirs = await call.attempt(other, _exported)
        found += [] if theirs is None else [(other, item) for item in theirs[0].get(linker, ())]
    if len(found) == 1:
        return found[0]
    if found:
        call.miss("callee", "ambiguous_name", subject=name, program=label)
    else:
        # The row says which function it is. One gap for all of them is enough.
        call.miss("callee", "library_not_open", program=label)
    return None


async def _exported(call, handle):
    """Return the functions that one program exports, by name, and the names by entry, or None."""
    kept = call.cache(handle)
    if "exported" not in kept:
        exports, functions = await _exports(call, handle), await call.functions(handle)
        if exports is None or functions is None:
            return None
        by_name, by_entry = {}, defaultdict(set)
        for name, places in exports[0].items():
            entries = [int(address, 16) for address in sorted(places) if ":" not in address]
            by_name[name] = [functions.entries[entry] for entry in entries if entry in functions.entries]
            for entry in entries:
                by_entry[entry].add(name)
        kept["exported"] = by_name, by_entry
    return kept["exported"]


async def _callees(call, handle, entry):
    """Return the edges out of one function as in _callers(), or None if they could not be read."""
    kept = call.cache(handle).setdefault("callees", {})
    if entry in kept:
        edges, gaps = kept[entry]
        call.unknown += gaps
        return edges
    label, ground, functions = await call.program(handle), await _ground(call, handle), await call.functions(handle)
    if ground is None or functions is None:
        return None
    before, asked = len(call.unknown), f"0x{entry:x}"
    if call.paging:
        call.miss("callees", "time_budget", address=asked, program=label)
        return None
    if ground[0]["language"].startswith("x86:"):
        edges = await _call_sites(call, handle, functions, entry)
    else:
        # Only the call instructions of x86 are known here. Upstream's own list stops at 50.
        reply = await call.read(handle, "get_functions", functions=asked, fields="callees",
                                include_call_context=False, include_disasm=False)
        edges = None
        if reply.value is not None and asked in reply.value["functions"]:
            call.miss("sites", "not_searched", address=asked, program=label)
            edges = [(functions.entries[_entry(item)], "call", None, None)
                     for item in reply.value["functions"][asked]["callees"]
                     if "address_space" not in item and _entry(item) in functions.entries]
    _keep(call, kept, entry, edges, before)
    return edges


async def _call_sites(call, handle, functions, entry):
    label, asked, found, edges = await call.program(handle), f"0x{entry:x}", [], []
    own = functions.entries[entry]["name"]
    for query in ({"mnemonic": "CALL"}, {"mnemonic": "JMP"}, {"operand_pattern": "0x"}):
        reply = await call.read(handle, "search_instructions", function=asked, limit=SITES, **query)
        if reply.value is None:
            return None
        # The last search finds the conditional jumps, mostly into a part that was split off.
        found += [item for item in reply.value["matches"] if "address_space" not in item and (
            "mnemonic" in query or item["mnemonic"].startswith("J") and item["mnemonic"] != "JMP")]
    for item in sorted(found, key=_entry):
        site, called, operands = _entry(item), item["mnemonic"] == "CALL", item["operands"]
        text = f"{item['mnemonic']} {operands}"
        if _DIRECT.fullmatch(operands):
            target = functions.entries.get(int(operands, 16))
            if target is None and called:
                call.miss("callee", "no_function_at_address", address=f"0x{int(operands, 16):x}", program=label)
            elif target is not None and (called or _entry(target) != entry):
                kind = "call" if called else "split_part" if _part_of(target["name"], own) else "tail_call"
                edges.append((target, kind, site, None))
            continue
        reply = await call.read(handle, "get_xrefs_from", address=f"0x{site:x}", offset=0, limit=100)
        if reply.value is None:
            return None
        targets = {int(other["to_address"], 16): other for other in reply.value["rows"]
                   if _kind(other["type"]) in ("call", "jump") and re.fullmatch("[0-9a-f]+", other["to_address"])}
        imported = [functions.placeholders[target] for target in targets if target in functions.placeholders]
        if imported:
            # The loader fills this pointer, so the target is as sure as that of a stub.
            edges += [({"name": name, "is_import": True}, "call" if called else "tail_call", site, None)
                      for name in imported]
        elif called or not targets or any("to_function" in other for other in targets.values()):
            # Also with a named target the pointer can hold others.
            call.miss("callee", "indirect_target", program=label)
            named = [functions.entries[target] for target in targets if target in functions.entries]
            edges += [(other, "indirect", site, text) for other in named or [None]]
        # What is left is the jump table of a switch.
    return edges


async def _importers(call, handle, entry):
    """Return the places in the other open programs that stand for this exported function."""
    exported = await call.attempt(handle, _exported) if len(call.opened) > 1 else None
    names, found = set() if exported is None else exported[1].get(entry, set()), []
    for other in list(call.opened) if names else ():
        if other == handle:
            continue
        await call.program(other)
        functions, imports = await call.functions(other), await _listed(call, other, "imports")
        if functions is not None and imports is not None:
            shown = {item["name"] for item in imports if item.get("original_imported_name", item["name"]) in names}
            found += [(other, address) for address, name in functions.placeholders.items() if name in shown]
    return found


async def _down(call, nodes):
    """Return the edges out of each function of one level: the program and function or None, via, kind, site, text."""
    result = {}
    for handle, entry in nodes:
        result[handle, entry] = edges = []
        for item, kind, site, text in await call.attempt(handle, _callees, entry) or ():
            other, via = item and (handle, item), None
            if item is not None and (item.get("is_import") or item["is_thunk"]):
                real = await _behind(call, handle, item["name"])
                if real is not None:
                    other, via = real, "stub" if real[0] == handle else "import"
                elif item["name"] in (await call.functions(handle)).imports:
                    other = handle, {"name": item["name"], "is_import": True}
            edges.append((other, via, kind, site, text))
    return result


async def _up(call, nodes):
    """Return the edges into each function of one level, as in _down()."""
    asked, origin, result = defaultdict(set), defaultdict(set), {node: [] for node in nodes}
    # A call through a stub or from another program refers to another place than the function itself.
    for node in nodes:
        for via, (handle, entry) in [(None, node), *(("import", other) for other in await _importers(call, *node))]:
            asked[handle].add(entry)
            origin[handle, entry].add((node, via))
    done = set()
    while asked:
        following = defaultdict(set)
        for handle, entries in asked.items():
            functions = await call.functions(handle)
            for entry, edges in (await call.attempt(handle, _callers, sorted(entries)) or {}).items():
                name = functions.entries[entry]["name"] if entry in functions.entries else functions.placeholders[entry]
                stubbed = any(item is not None and item["is_thunk"] and item["name"] == name for item, *_ in edges)
                for item, kind, site, text in edges:
                    if item is not None and item["is_thunk"] and item["name"] == name:
                        stub = handle, _entry(item)
                        origin[stub] |= {(node, via or "stub") for node, via in origin[handle, entry]}
                        if stub not in done and stub not in nodes:
                            done.add(stub)
                            following[handle].add(stub[1])
                    elif item is not None or not stubbed or not _block(
                            await call.blocks(handle), site)["name"].startswith(".got"):
                        # The loader fills the slot of a stub, which is no use of its own.
                        for node, via in sorted(origin[handle, entry], key=str):
                            result[node].append((item and (handle, item), via, kind, site, text))
        asked = following
    return result


async def _resolved(call, handle, text):
    """Return the function that the caller means, and the candidates as rows if there is none."""
    item, candidates = await call.resolve(handle, text)
    functions, label = await call.functions(handle), await call.program(handle)
    real = [other for other in candidates if other["name"] == text and not other["is_thunk"]]
    if len(real) == 1 and "address_space" not in real[0]:
        # The function and the stub that jumps to it have one name. The code is in the function.
        call.unknown.pop()
        return real[0], []
    if item is None and not candidates and functions is not None and text in functions.imports:
        entry = next((address for address, name in functions.placeholders.items() if name == text), None)
        if entry is not None:
            call.unknown.pop()
            return {"name": text, "address": f"{entry:x}", "is_import": True, "is_thunk": False}, []
    if item is None and call.unknown and call.unknown[-1]["reason"] == "no_function_at_address":
        # The address of an instruction names the function around it.
        gap = call.unknown.pop()
        found = (await _look_up(call, handle, [gap["address"]]))[gap["address"]]
        item = functions.entries.get(_entry(found)) if type(found) is dict else None
        if item is None:
            call.unknown.append(gap)
    return item, [{"program": label, **({"address": other["address_full"]} if "address_space" in other else
                                        call.identity(handle, "function", other)), "name": other["name"]}
                  for other in call.first(candidates, CANDIDATES, "candidates", text, label)]


def _side(call, prefix, handle, item):
    """Return one end of an edge as keys of its row."""
    if item is None:
        return {}
    known = {} if item.get("is_import") else call.identity(handle, "function", item)
    return {prefix: item["name"], **({f"{prefix}_id": known["id"]} if known else {"is_import": True})}


async def _calls(call, *, program_id, function, direction, max_depth=None, reach=None, detail="standard", cursor=None):
    label, up = await call.program(program_id), direction == "callers"
    limit = max_depth or (5 if up else 1 if reach is None else 8)
    start, candidates = await _resolved(call, program_id, function)
    absent = [function] if start is None and not candidates and not call.unknown else []
    goals, others = (set(), []) if reach is None else await _goals(call, program_id, reach)
    if reach is not None and not goals and not others and not call.unknown:
        absent.append(reach)
    asked = _asked(cursor, program_id=program_id, function=function, direction=direction, max_depth=limit,
                   detail=detail, **({} if reach is None else {"reach": reach}))
    if start is not None and start.get("is_import") and not up:
        call.miss("callees", "external_library", subject=start["name"], program=label)
        start = None
    first = start and (program_id, _entry(start))
    items = {first: start} if first else {}
    depth, level, grouped, full = 0, list(items), {}, False
    while level and depth < limit:
        depth, found, level = depth + 1, await (_up if up else _down)(call, level), []
        for node, edges in found.items():
            for other, via, kind, site, text in edges:
                step = other and "address" in other[1] and (other[0], _entry(other[1]))
                key = node, step or other and other[1]["name"], via, kind, text
                edge = grouped.setdefault(key, {"node": node, "step": step or None, "other": other, "depth": depth,
                                                "sites": set()})
                edge["sites"] |= {site} - {None}
                if step and step not in items:
                    if len(items) < NODES:
                        items[step] = other[1]
                        level.append(step)
                    else:
                        full = True
    if up and any(key[3] == "address_taken" for key in grouped):
        call.miss("callers", "indirect_target", program=label)
    if full:
        call.miss("calls", "match_limit", subject=f"more than {NODES} functions", program=label)
    if reach is not None:
        if level and goals and start is not None:
            call.miss("calls", "not_searched", subject=f"more than {limit} steps", program=label)
        grouped = _between(grouped, first, goals) if goals and start is not None else {}
    rows, kinds = [], Counter()
    for (node, _, via, kind, text), edge in grouped.items():
        other = edge["other"]
        near = _side(call, "callee" if up else "caller", node[0], items[node])
        far = _side(call, "caller" if up else "callee", *other) if other else {}
        # The caller holds the call, so its program is that of the row.
        origin, target = (other or node, node) if up else (node, other or node)
        sites = [f"{site:08x}" for site in sorted(edge["sites"])]
        most = FULL if detail == "full" else FEW
        kinds[kind] += 1
        rows.append({
            "program": await call.program(origin[0]), "depth": edge["depth"], "kind": kind,
            **(far if up else near), **(near if up else far),
            **({} if target[0] == origin[0] else {"callee_program": await call.program(target[0])}),
            **({"via": via} if via else {}), **({"instruction": text} if text else {}),
            **({"block": _block(await call.blocks(origin[0]), min(edge["sites"]))["name"]} if up and not other else {}),
            **({} if detail == "brief" or not sites else {"sites": sites[:most]}),
            **({"site_count": len(sites)} if len(sites) > 1 else {})})
    shown, more = page("calls", asked, rows, ROWS, call.unfinished)
    for item in shown:
        if "sites" in item and item.get("site_count", 1) > len(item["sites"]):
            call.shortened("call_sites", len(item["sites"]), item["site_count"],
                           f"{item.get('caller', 'data')} to {item.get('callee', 'a pointer')}", item["program"])
    searched = [{"program": await call.program(handle)} for handle in list(call.touched)]
    searched[0].update(functions=len(items), depth=depth, edges=dict(kinds), not_followed=len(level),
                       **({"not_found": absent} if absent else {}))
    return {"rows": shown, "searched": searched, "more": more, "candidates": candidates + others}


async def _goals(call, handle, text):
    """Return what `reach` can mean, as the ends of edges, and the candidates if it is not one function."""
    before, candidates = len(call.unknown), []
    # An address or an id means this program. A name can also be that of a function in another one.
    others = () if re.match("0x|function:", text) else [other for other in call.opened if other != handle]
    for other in (handle, *others):
        await call.program(other)
        found = await (_resolved(call, other, text) if other == handle else call.attempt(other, _resolved, text))
        item, more = found or (None, [])
        candidates += more
        if item is None:
            continue
        del call.unknown[before:]
        goals = {(other, _entry(item)), (other, item["name"])} if item.get("is_import") else {(other, _entry(item))}
        if item.get("is_import") or item["is_thunk"]:
            real = await _behind(call, other, item["name"])
            # The walk says itself which library is not open.
            del call.unknown[before:]
            goals |= {(real[0], _entry(real[1]))} if real is not None else {(other, item["name"])}
        return goals, []
    return set(), candidates


def _between(edges, first, goals):
    """Keep the edges on a way from the first function to one of the goals. An import has only a name."""
    def end(edge):
        return edge["step"] or edge["other"] and (edge["other"][0], edge["other"][1]["name"])

    back = defaultdict(set)
    for edge in edges.values():
        back[end(edge)].add(edge["node"])
    leads, waiting = set(goals), list(goals)
    while waiting:
        new = back[waiting.pop()] - leads
        leads |= new
        waiting += new
    # Every function here was reached from the first one.
    return {key: edge for key, edge in edges.items() if first in leads and edge["node"] in leads and end(edge) in leads}


# One function

async def _facts(call, handle, item, code):
    """Return what upstream says about one function, with its C if `code` is set, or None."""
    kept, entry = call.cache(handle).setdefault("code" if code else "facts", {}), f"0x{_entry(item):x}"
    if entry not in kept:
        fields, before = "signature,plate_comment,body_start,body_end,comments,parameters", len(call.unknown)
        reply = await _new(call, handle, "get_functions", "function", entry, functions=entry,
                           fields=fields + ",decompiled_code,locals" if code else fields,
                           include_call_context=False, include_disasm=False)
        value = None if reply.value is None else reply.value["functions"].get(entry)
        _keep(call, kept, entry, value, before)
        while code and len(kept) > KEPT:
            del kept[next(iter(kept))]
        return value
    value, gaps = kept[entry]
    call.unknown += [gap for gap in gaps if gap not in call.unknown]
    return value


async def _new(call, handle, route, fact, address, /, **arguments):
    """Read something that is not kept yet, or say in `unknown` that a call with a cursor does not."""
    if call.paging and (route, json.dumps(arguments, sort_keys=True)) not in call.refused(handle):
        call.miss(fact, "time_budget", program=await call.program(handle), **({} if address is None else {"address": address}))
        return Reply(None, call.unknown[-1:])
    return await call.read(handle, route, **arguments)


async def _instructions(call, handle, facts):
    """Return the instructions of one function as (address, text), or None."""
    kept, entry = call.cache(handle).setdefault("instructions", {}), f"0x{_entry(facts):x}"
    if entry in kept:
        lines, gaps = kept[entry]
        call.unknown += [gap for gap in gaps if gap not in call.unknown]
        return lines
    before, whole = len(call.unknown), _contiguous(facts)
    lines = None
    if not whole:
        # The plain list has gaps for such a function, or holds the code of others. This one is exact up to 200.
        reply = await _new(call, handle, "get_functions", "disassembly", entry, function=entry, fields="disassembly",
                           include_disasm=True)
        if reply.value is None and call.unfinished:
            return None
        if reply.value is not None and not reply.unknown:
            lines = [(int(line["address"].rpartition(":")[2], 16), f"{line['mnemonic']} {line['operands']}".strip())
                     for line in reply.value["disassembly"]]
        else:
            del call.unknown[before:]
    if lines is None:
        reply = await _new(call, handle, "disassemble_function", "disassembly", entry, address=entry)
        if reply.value is None:
            _keep(call, kept, entry, None, before)
            return None
        lines = [(_entry(line), line["instruction"]) for line in reply.value["instructions"]]
        if not whole:
            start, end = int(facts["body_start"], 16), int(facts["body_end"], 16)
            lines = [line for line in lines if start <= line[0] <= end]
            call.miss("disassembly", "split_body", address=entry, program=await call.program(handle))
    kept[entry] = lines, call.unknown[before:]
    while len(kept) > KEPT:
        del kept[next(iter(kept))]
    return lines


def _contiguous(facts):
    start, end = int(facts["body_start"].rpartition(":")[2], 16), int(facts["body_end"].rpartition(":")[2], 16)
    return start == _entry(facts) and facts["size"] == end - start + 1


async def _digest(call, handle, facts):
    """Return the hash of the code of one function, to compare it with another build, or None."""
    kept, entry = call.cache(handle).setdefault("digests", {}), _entry(facts)
    if entry not in kept:
        if not _contiguous(facts):
            call.miss("body_sha256", "split_body", address=f"0x{entry:x}", program=await call.program(handle))
            return None
        digest = hashlib.sha256()
        for start in range(entry, entry + facts["size"], MAX_BYTES):
            length = min(MAX_BYTES, entry + facts["size"] - start)
            reply = await _new(call, handle, "read_memory", "body_sha256", f"0x{entry:x}", address=f"0x{start:x}",
                               length=length)
            if reply.value is None or len(reply.value) != length:
                return None
            digest.update(reply.value)
        kept[entry] = digest.hexdigest()
    return kept[entry]


async def _neighbours(call, handle, item, up):
    """Return the callers or the callees of one function, each once, as rows without a program."""
    node, seen = (handle, _entry(item)), {}
    for other, via, kind, *_ in (await (_up if up else _down)(call, [node])).get(node, ()):
        if other is not None and kind != "address_taken":
            shown = _side(call, "name", *other)
            shown = {**({"id": shown["name_id"]} if "name_id" in shown else {"is_import": True}), "name": shown["name"],
                     **({} if other[0] == handle else {"in_program": await call.program(other[0])})}
            seen.setdefault(tuple(sorted(shown.items())), shown)
        elif not up or kind == "address_taken":
            key = "indirect" if not up else "address_taken"
            seen.setdefault(key, {"name": f"({key.replace('_', ' ')})", "count": 0})["count"] += 1
    return list(seen.values())


def _picked(lines, match, context):
    """Return the numbers of the lines that match, with the lines around them."""
    hits = [number for number, line in enumerate(lines) if match in line]
    return hits, sorted({near for hit in hits for near in range(max(0, hit - context), min(len(lines), hit + context + 1))})


async def _read_function(call, *, program_id, functions, sections=None, match=None, around=None, context=3,
                         detail="standard", cursor=None):
    label = await call.program(program_id)
    if sections is None:
        sections = ["disassembly"] if around else ["c"] if match else {
            "brief": [], "standard": ["c", "callers", "callees"], "full": list(_SECTIONS)}[detail]
    near, shown_near = None if around is None else int(around, 16), False
    unread = False
    lines, candidates, heads, absent, chosen = [], [], [], [], []
    for text in functions:
        before = len(call.unknown)
        item, others = await _resolved(call, program_id, text)
        if item is None and not others and len(call.unknown) == before:
            absent.append(text)
        candidates += others
        if item is not None and item.get("is_import"):
            call.miss("function", "external_library", subject=text, program=label)
        elif item is not None and item not in chosen:
            chosen.append(item)
    for number, item in enumerate(chosen):
        head = {"program": label, **_named(call, program_id, item)}
        heads.append(head)
        facts = await _facts(call, program_id, item, "c" in sections or "variables" in sections)
        about = {} if facts is None else {
            "signature": facts["signature"], "size": facts["size"],
            **({"comment": facts["plate_comment"]} if facts["plate_comment"] else {}),
            **({"is_thunk": True} if item["is_thunk"] else {})}
        lines.append([number, "", about])
        if facts is None:
            continue
        if detail == "full" and (digest := await _digest(call, program_id, facts)) is not None:
            about["body_sha256"] = digest
        for up, section in ((True, "callers"), (False, "callees")):
            if section in sections:
                near_by = await _neighbours(call, program_id, item, up)
                about[f"{section[:-1]}_total"] = len(near_by)
                lines += [[number, section, other] for other in (near_by if detail == "full" else near_by[:NEAR])]
        if "variables" in sections:
            lines += [[number, "variables", {key: one[key] for key in ("name", "type", "storage") if one.get(key)}]
                      for one in {(one["name"], one["type"]): one
                                  for one in facts.get("locals", []) + facts["parameters"]}.values()]
        if "comments" in sections:
            lines += [[number, "comments", {key: one[key] for key in ("address", "kind", "text")}]
                      for one in facts["comments"]]
        code = facts.get("decompiled_code", "").strip("\n").split("\n") if facts.get("decompiled_code") else []
        # Ghidra also gives C for what it did not understand, and says nothing about it.
        if "c" in sections and not item["is_thunk"] and (doubt := trust.in_text("\n".join(code), facts["size"], facts["comments"])):
            about["c_warning"] = doubt
        listed = await _instructions(call, program_id, facts) if "disassembly" in sections else None
        unread = unread or listed is None and "disassembly" in sections
        for section, texts in (("c", code if "c" in sections else []),
                               ("disassembly", [f"{address:08x} {text}" for address, text in listed or ()])):
            if not texts:
                continue
            wanted, numbered = range(len(texts)), False
            if section == "disassembly" and near is not None:
                # The instruction that holds this address, which can point into its middle.
                at = bisect_right([address for address, _ in listed], near) - 1
                inside = at >= 0 and near < int(facts["body_end"], 16) + 1
                shown_near = shown_near or inside
                wanted = range(max(0, at - context), min(len(texts), at + context + 1)) if inside else []
            elif match is not None:
                hits, wanted = _picked(texts, match, context)
                about[f"{section}_matches"] = len(hits)
                numbered = section == "c"
            lines += [[number, section, f"{at + 1}: {texts[at]}" if numbered else texts[at], at + 1, len(texts)]
                      for at in wanted]
    if near is not None and not shown_near and not unread and chosen and not call.unfinished:
        call.miss("instructions", "not_read", address=f"0x{near:x}", program=label,
                  subject="around is not in these functions" if "disassembly" in sections else "around needs disassembly")
    asked = _asked(cursor, program_id=program_id, functions=functions, sections=sections, context=context, detail=detail,
                   **({} if match is None else {"match": match}), **({} if around is None else {"around": around}))
    shown, more = page("read_function", asked, lines, LINES, call.unfinished)
    rows = {}
    for number, section, value, *where in shown:
        item = rows.setdefault(number, dict(heads[number]))
        if not section:
            item.update(value)
        elif where:
            part = item.setdefault(section, {"first": where[0], "last": where[0], "total": where[1], "text": []})
            part["last"] = where[0]
            part["text"].append(value)
        else:
            item.setdefault(section, []).append(value)
    for number, item in rows.items() if detail != "full" else ():
        for section in sections:
            if (total := item.get(f"{section[:-1]}_total", 0)) > NEAR:
                call.shortened(section, NEAR, total, heads[number]["name"], label)
    for item in rows.values():
        for section in ("c", "disassembly"):
            if section in item:
                item[section]["text"] = "\n".join(item[section]["text"])
    searched = [{"program": await call.program(handle)} for handle in list(call.touched)]
    searched[0].update(functions=len(chosen), **({"not_found": absent} if absent else {}))
    return {"rows": list(rows.values()), "searched": searched, "more": more, "candidates": candidates}


# Data

async def _data(call, handle):
    """Return the starts of the data items in the default space and the items, or None. `unknown` then says why."""
    kept = call.cache(handle)
    if "data" not in kept:
        blocks = await call.blocks(handle)
        rows = blocks and (await call.all_rows(handle, "list_program_items", DATA_PAGE, kind="data_items")).value
        if rows is None:
            return None
        rows = sorted((item for item in rows if blocks.default_space(item)), key=_entry)
        kept["data"] = [_entry(item) for item in rows], rows
    return kept["data"]


def _item_at(data, address):
    """Return the data item that holds this address, or None."""
    at = bisect_right(data[0], address) - 1
    return data[1][at] if at >= 0 and address < data[0][at] + data[1][at]["size"] else None


_TARGET = re.compile("(?:(?:function|global|string):|0x)([0-9a-f]{1,16})", re.IGNORECASE)


async def _references(call, *, program_id, target, length=None, detail="standard", cursor=None):
    label, functions = await call.program(program_id), await call.functions(program_id)
    blocks, match = await call.blocks(program_id), _TARGET.fullmatch(target)
    start = int(match[1], 16) if match else None
    require(start is None or start + (length or 1) <= 1 << 64, "INVALID_ARGUMENTS")
    if match is None and functions is not None:
        named = [item for item in functions.names.get(target, ()) if "address_space" not in item]
        start = _entry(named[0]) if len(named) == 1 else None
    if functions is not None and start in functions.entries:
        # The list of the data can take a minute in a large program. Read what does not need it first.
        await _refs(call, program_id, range(start, start + (length or 1)))
    entry = functions is not None and start in functions.entries
    # For a function it is needed only if data refers to it.
    data = None if entry else await _data(call, program_id)
    asked = _asked(cursor, program_id=program_id, target=target, detail=detail,
                   **({} if length is None else {"length": length}))
    about, candidates, rows, left_out = {"program": label}, [], [], Counter()
    if start is None and data is not None:
        named = [item for item in data[1] if item["label"] == target]
        if len(named) == 1:
            start = _entry(named[0])
        elif named:
            call.miss("target", "ambiguous_name", subject=target, program=label)
            candidates = [{"program": label, **call.identity(program_id, "global", item), "name": item["label"]}
                          for item in call.first(named, CANDIDATES, "candidates", target, label)]
    if start is None and not candidates:
        item, candidates = await _resolved(call, program_id, target)
        start = item and _entry(item)
        if start is None and not candidates and not call.unknown:
            about["not_found"] = [target]
    if start is not None and blocks is not None and functions is not None and not (
            blocks.loaded_at(start) or start in functions.placeholders):
        call.miss("target", "outside_program", address=f"0x{start:x}", program=label)
    elif start is not None and blocks is not None and functions is not None:
        item, near = None if data is None or start in functions.entries else _item_at(data, start), ()
        if length is None:
            length = 1
            if item is not None:
                # Code mostly refers to the start of a table and not to one slot, so take the whole item.
                asked_for, start, length = start, _entry(item), min(item["size"], SPAN)
                if asked_for + MAX_ADDRESSES // 2 > start + SPAN:
                    # What is around the address itself is not left out.
                    first = max(start + SPAN, asked_for - MAX_ADDRESSES // 2)
                    near = range(first, min(first + MAX_ADDRESSES, start + item["size"]))
                if item["size"] > SPAN:
                    call.miss("references", "match_limit", address=f"0x{start + SPAN:x}", program=label)
        if item is not None:
            about.update(call.identity(program_id, "global", item), name=item["label"], type=item["type"])
        elif start in functions.entries:
            about.update(_named(call, program_id, functions.entries[start]))
        about.update(address=f"{start:08x}", length=length)
        wanted = [*range(start, start + length), *near]
        found = await _refs(call, program_id, wanted)
        if len(found) < len(wanted) and (entry or data is not None) and not call.unfinished:
            call.miss("references", "not_read", address=f"0x{start:x}", program=label)
        pairs = [(address - start, one) for address, all_ in sorted(found.items()) for one in all_]
        around = await _users(call, program_id, [one for _, one in pairs if "from_function" in one])
        if entry and any(_useful(blocks, one) and type(around.get(int(one["from_address"], 16))) is not dict
                         for _, one in pairs if one["from_address"] != "Entry Point"):
            data = await _data(call, program_id)
        for offset, one in pairs:
            if not _useful(blocks, one):
                left_out["entry_and_unwind_tables"] += 1
                if detail != "full" or one["from_address"] == "Entry Point":
                    continue
            site = int(one["from_address"], 16)
            shown = {"program": label, "from": f"{site:08x}", "kind": _kind(one["type"])}
            if offset:
                shown["offset"] = offset
            user = around.get(site)
            if type(user) is dict:
                shown.update(function=user["name"], **{f"function_{key}": value for key, value in
                                                       call.identity(program_id, "function", user).items()})
            else:
                holder = None if data is None else _item_at(data, site)
                shown["block"] = _block(blocks, site).get("name", "?")
                if holder is not None:
                    shown.update(item=holder["label"], item_offset=site - _entry(holder))
            rows.append(shown)
    kinds = Counter(shown["kind"] for shown in rows)
    if detail == "brief":
        per = Counter((shown.get("function"), shown.get("function_id"), shown.get("item"), shown["kind"]) for shown in rows)
        rows = [{"program": label, "kind": kind, "count": count, **{key: value for key, value in (
            ("function", name), ("function_id", known), ("item", holder)) if value is not None}}
                for (name, known, holder, kind), count in per.items()]
    shown, more = page("references", asked, rows, ROWS, call.unfinished)
    if detail == "full":
        left_out.clear()
    return {"rows": shown, "searched": [{**about, "kinds": dict(kinds), **_left_out(left_out)}], "more": more,
            "candidates": candidates}


# Strings

# A conversion of printf, or a placeholder in braces.
_CONVERSION = re.compile(r"%[-+ #0']*(?:\*|[0-9]+)?(?:\.(?:\*|[0-9]*))?(?:hh|h|ll|l|j|z|t|L|q|I64|I32)?[a-zA-Z]"
                         r"|\{[^{}\s]{0,20}\}")
_WORD = re.compile(r"[^\W_][\w.-]{3,}")
_LEAST = 6


async def _strings(call, handle):
    """Return the strings of the loaded program, or None. `unknown` then says why."""
    kept = call.cache(handle)
    if "strings" not in kept:
        blocks = await call.blocks(handle)
        if blocks is None:
            return None
        reply = await call.all_rows(handle, "search_strings", STRING_PAGE, search_term=".*", min_length=1)
        if reply.value is None:
            return None
        kept["strings"] = [item for item in reply.value if blocks.holds(item)], reply.unknown
        return kept["strings"][0]
    rows, gaps = kept["strings"]
    call.unknown += [gap for gap in gaps if gap not in call.unknown]
    return rows


def _pieces(text):
    """Return the fixed parts of a format string."""
    parts = _CONVERSION.split(text.replace("%%", "%\0"))
    return [part for part in (" ".join(part.replace("%\0", "%").split()) for part in parts) if part]


def _fixed(text, line):
    """Return how many characters of the line this format string explains, or 0. Takes linear time."""
    at, count = 0, 0
    for part in _pieces(text):
        at = line.find(part, at)
        if at < 0:
            return 0
        at, count = at + len(part), count + len(part)
    return count if count >= _LEAST else 0


def _by_line(strings, query, fold):
    """Return the strings that can have made this log line, the best first, and how they were found."""
    line = " ".join(fold(query).split())
    scored = [(score, item) for item in strings if (score := _fixed(fold(item["value"]), line))]
    if scored:
        best = max(score for score, _ in scored)
        # A short string that is in the line by chance explains much less of it.
        kept = [pair for pair in scored if 2 * pair[0] >= best]
        return [item for _, item in sorted(kept, key=lambda pair: (-pair[0], _entry(pair[1])))], "line", len(scored) - len(kept)
    words = sorted(set(_WORD.findall(line)), key=lambda word: (-len(word), word))[:3]
    scored = [(sum(len(word) for word in words if word in fold(item["value"])), item) for item in strings]
    return [item for score, item in sorted(scored, key=lambda pair: (-pair[0], _entry(pair[1]))) if score], "words", 0


def _extent(item):
    unit = {"utf-16": 2, "utf-32": 4}.get(re.sub("[^a-z0-9-].*", "", item["encoding"].lower().replace("_", "-"))[:6], 1)
    return min(MAX_ADDRESSES, unit * (len(item["value"]) + 1) if unit > 1 else len(item["value"].encode()) + 1)


def _subject(query):
    """Return the start of the text as a subject, or nothing if that has no visible character."""
    return {"subject": query[:80]} if query[:80].strip() else {}


def _longer(call, label, count):
    return call.miss("longer_strings", "not_searched", program=label,
                     subject=f"{count} places where a longer text ends with this one, use contains")


# What a string of C source has in place of a line break, a quote or a byte.
_ESCAPE = re.compile(rb"""\\(?:x([0-9a-fA-F]{2})|([0-7]{3})|([abefnrtv0"'\\]))""")
_MEANS = dict(zip(b"abefnrtv0", b"\a\b\x1b\f\n\r\t\v\0"))


def _meant(query):
    """Return the text that this one stands for in C source, or None if that is the same or no text."""
    def byte(match):
        value = int(match[1], 16) if match[1] else int(match[2], 8) if match[2] else _MEANS.get(match[3][0], match[3][0])
        return bytes([value & 255])
    try:
        text = _ESCAPE.sub(byte, query.encode()).decode()
    except UnicodeDecodeError:
        return None
    return text if text != query and "\0" not in text.rstrip("\0") and text.strip("\0 ") else None


async def _elsewhere(call, handle, strings, query, mode, fold):
    """Say where the text is after all, if this mode did not find it. Without that, no match reads as if the program did not have it."""
    async def places(text):
        listed = sum(fold(text) in fold(item["value"]) for item in strings)
        if fold is not str:
            return listed
        # A string that Ghidra does not list can have it too.
        raw = await call.attempt(handle, _raw, text, False)
        if raw is None and not listed and len(text.encode()) < _LEAST and not any(
                gap["fact"] == "raw_bytes" and gap.get("program") == label for gap in call.unknown):
            call.miss("raw_bytes", "not_searched", program=label, **_subject(text))
        return max(listed, len(raw or ()))

    label = await call.program(handle)
    if mode == "exact" and (count := await places(query)):
        # The ends of longer texts are in this count.
        call.unknown[:] = [gap for gap in call.unknown if gap["fact"] != "longer_strings" or gap.get("program") != label]
        call.miss("longer_strings", "not_searched", program=label, subject=f"{count} places where a longer text has this one in it, use contains")
    elif (meant := _meant(query)) and (count := await places(meant.rstrip("\0"))):
        call.miss("escapes", "not_searched", program=label,
                  subject=f"{count} places have the text that this one stands for in C source. Give a line break, tab or quote itself, not with a backslash")


async def _find_string(call, *, program_ids, query, mode="contains", ignore_case=False, detail="standard", cursor=None):
    fold = str.casefold if ignore_case else str
    rows, searched, places = [], [], {}
    for handle in program_ids:
        label = await call.program(handle)
        strings, method, weaker, found = await call.attempt(handle, _strings), mode, 0, []
        about = {"program": label, "strings": len(strings or ())}
        searched.append(about)
        if strings is not None:
            if mode == "line":
                found, method, weaker = _by_line(strings, query, fold)
            else:
                wanted = fold(query)
                found = [item for item in strings if (wanted == fold(item["value"]) if mode == "exact"
                                                      else wanted in fold(item["value"]))]
        if strings is not None and (mode != "line" or not found):
            # A string inside a structure is not in Ghidra's list of strings.
            raw = await call.attempt(handle, _raw, query, mode == "exact") if mode != "line" and not ignore_case else None
            if raw is None and not (call.unknown and call.unknown[-1]["fact"] == "raw_bytes"):
                call.miss("raw_bytes", "not_searched", program=label, **_subject(query))
            # Ghidra can list only a part of a text, so a match is only known already if its string was found too.
            # A byte that it could not read is one mark, which takes three bytes in UTF-8.
            known, listed, ends = {id(item) for item in found}, [], 0
            if raw:
                listed = sorted((_entry(item), _entry(item) + len(item["value"].replace("\ufffd", "?").encode()),
                                 id(item) in known) for item in strings if "address_space" not in item)
            for item in raw or ():
                at = bisect_right(listed, (_entry(item), 1 << 64)) - 1
                inside = at >= 0 and _entry(item) < listed[at][1]
                if inside and mode == "exact" and _entry(item) > listed[at][0]:
                    ends += 1
                elif not inside or not listed[at][2]:
                    found.append({**item, "value": query, "encoding": "ascii", "raw": True})
            if ends:
                _longer(call, label, ends)
            if not found and mode != "line":
                await _elsewhere(call, handle, strings, query, mode, fold)
        about.update(matches=len(found), **_left_out({"weaker_matches": weaker}))
        for item in found:
            if "address_space" in item:
                known = {"address": item["address_full"]}
            else:
                known = {"address": item["address"]} if "raw" in item else call.identity(handle, "string", item)
            text = item["value"]
            shown = {"program": label, **known, "text": text[:SHOWN], **({"length": len(text)} if len(text) > SHOWN else {}),
                     **({"method": "raw_bytes"} if "raw" in item else {"method": method} if method == "words" else {})}
            places[len(rows)] = handle, item
            rows.append({**shown, "row": len(rows)})

    async def add(shown):
        handle, item = places[shown.pop("row")]
        if detail == "brief" or "address_space" in item:
            return shown
        start, blocks = _entry(item), await call.blocks(handle)
        found = await _refs_of_page(call, handle, range(start, start + _extent(item)))
        if found is None:
            return shown
        refs = [one for all_ in found for one in all_ if _useful(blocks, one)]
        around = await _users(call, handle, [one for one in refs if "from_function" in one], ahead=True)
        users = {}
        for one in refs:
            user = around.get(int(one["from_address"], 16))
            if type(user) is dict:
                users.setdefault(_entry(user), _named(call, handle, user))
        tables = [one["from_address"] for one in refs if "from_function" not in one]
        shown["user_total"] = len(users)
        most, name = FULL if detail == "full" else FEW, shown.get("id") or f"0x{start:x}"
        shown["users"] = call.first(list(users.values()), most, "users", name, shown["program"])
        if tables:
            shown["data_references"] = call.first(tables, most, "data_references", name, shown["program"])
        return shown

    asked = _asked(cursor, program_ids=program_ids, query=query, mode=mode, ignore_case=ignore_case, detail=detail)
    shown, more = await call.finish("find_string", asked, rows, ROWS, add)
    for item in shown:
        item.pop("row", None)
    return {"rows": shown, "searched": searched, "more": more}


async def _refs_of_page(call, handle, addresses):
    """Return the references to these addresses. Also a call with a cursor reads them, for the rows of its page."""
    kept = call.cache(handle).setdefault("refs", {})
    if any(address not in kept for address in addresses):
        reply = await call.read(handle, "get_xrefs_to", addresses=",".join(f"0x{address:x}" for address in addresses))
        if reply.value is None:
            return None
        kept.update((address, reply.value[f"0x{address:x}"]) for address in addresses)
    return [kept[address] for address in addresses]


async def _raw(call, handle, query, whole):
    """Search the bytes of a text in the loaded program, or of a whole string. Return None if that was not done."""
    data = query.encode() + b"\0" * whole
    if len(data) < _LEAST:
        return None
    kept = call.cache(handle).setdefault("raw", {})
    if data not in kept:
        blocks = await call.blocks(handle)
        reply = await _new(call, handle, "search_byte_patterns", "raw_bytes", None, pattern=data.hex())
        if reply.value is None:
            return None
        found, gaps = [item for item in reply.value["matches"] if blocks.holds(item)], list(reply.unknown)
        if whole:
            begins = []
            for item in found[:RAW]:
                # Text before it means that this is only the end of a string. A letter outside ASCII ends like this.
                place = f"0x{max(0, _entry(item) - 1):x}"
                known = len(call.unknown)
                before = await _new(call, handle, "read_memory", "raw_bytes", place, address=place, length=1)
                if before.value is None and call.unfinished:
                    return None
                # At the start of a block there is nothing before it.
                del call.unknown[known:]
                if not before.value or not (32 <= before.value[0] < 127 or 0x80 <= before.value[0] < 0xC0
                                            or before.value[0] in b"\t\r\n"):
                    begins.append(item)
            if len(found) > RAW:
                gaps.append(call.miss("raw_bytes", "match_limit", program=await call.program(handle), **_subject(query)))
            if ends := min(len(found), RAW) - len(begins):
                gaps.append(_longer(call, await call.program(handle), ends))
            found = begins
        kept[data] = found, gaps
    found, gaps = kept[data]
    call.unknown += [gap for gap in gaps if gap not in call.unknown]
    return found


_CANDIDATES = {"candidates": row(["name"], id=_TEXT, address=_TEXT, name=_TEXT)}
_KINDS = ("call", "jump", "read", "write", "rmw", "address")
_EDGES = ("call", "tail_call", "split_part", "address_taken", "indirect")
_TEXTS = {"type": "array", "items": _TEXT}
_FLAG = {"const": True}
_COUNTS = {"type": "object", "additionalProperties": _POSITIVE}
_OTHERS = {"type": "array", "items": _optional(["name"], id=_TEXT, name=_TEXT, in_program=_TEXT, is_import=_FLAG,
                                               count=_POSITIVE)}
_PART = _optional(["first", "last", "total", "text"], first=_POSITIVE, last=_POSITIVE, total=_POSITIVE,
                  text={"type": "string"})
_ONE = "An id, an address such as 0x401000, or an exact name"
TOOLS = {
    "read_function": Tool(
        "Read functions: decompiled C, callers and callees. sections picks other parts. match returns only the "
        "lines with that text and those around them, which is much shorter for a long function. around returns the "
        "instructions at one address. C is Ghidra's reconstruction: check a surprising line in the disassembly. c_warning "
        "says that the C is blank, cut or missing: tell the person, and use the disassembly.",
        "function", {
            "program_id": HANDLE,
            "functions": {"type": "array", "items": _text(_ONE), "minItems": 1, "maxItems": 8, "uniqueItems": True},
            "sections": {"type": "array", "items": {"enum": list(_SECTIONS)}, "uniqueItems": True, "minItems": 1},
            "match": {**_text("Plain text, not a pattern"), "minLength": 1},
            "around": {"type": "string", "pattern": "^0x[0-9a-fA-F]{1,16}$"},
            "context": {"type": "integer", "minimum": 0, "maximum": 50, "default": 3},
            "detail": _detail("standard"), "cursor": CURSOR},
        ("sections", "match", "around", "context", "detail", "cursor"),
        row(["name"], id=_TEXT, name=_TEXT, signature=_TEXT, size=_NUMBER, comment={"type": "string"}, is_thunk=_FLAG,
            body_sha256=_TEXT, caller_total=_NUMBER, callee_total=_NUMBER, c_matches=_NUMBER, disassembly_matches=_NUMBER,
            c_warning=_TEXT, c=_PART, disassembly=_PART, callers=_OTHERS, callees=_OTHERS,
            comments={"type": "array", "items": _optional(["address", "kind", "text"], address=_TEXT, kind=_TEXT,
                                                          text={"type": "string"})},
            variables={"type": "array", "items": _optional([], name=_TEXT, type=_TEXT, storage=_TEXT)}),
        row([], functions=_NUMBER, not_found=_TEXTS), _CANDIDATES, _read_function),
    "calls": Tool(
        "Walk the call graph up (callers) or down (callees), through linker stubs and into other open programs. "
        "Each row is one caller and callee. address_taken: a table or code holds the function's address, so it can "
        "be called through a pointer. Ask references about that place. indirect: the target is chosen at run time, "
        "and a named one is only one of the possible. reach keeps only the ways to that function.",
        "call", {
            "program_id": HANDLE, "function": _text(_ONE), "direction": {"enum": ["callers", "callees"]},
            "max_depth": {"type": "integer", "minimum": 1, "maximum": 8, "description": "Default 5 up, 1 down"},
            "reach": _text("As function"), "detail": _detail("standard"), "cursor": CURSOR},
        ("max_depth", "reach", "detail", "cursor"),
        row(["depth", "kind"], depth=_POSITIVE, kind={"enum": list(_EDGES)}, caller=_TEXT, caller_id=_TEXT, callee=_TEXT,
            callee_id=_TEXT, callee_program=_TEXT, is_import=_FLAG, via={"enum": ["stub", "import"]}, instruction=_TEXT,
            block=_TEXT, sites=_TEXTS, site_count=_POSITIVE),
        row([], functions=_NUMBER, depth=_NUMBER, edges=_COUNTS, not_followed=_NUMBER, not_found=_TEXTS), _CANDIDATES, _calls),
    "references": Tool(
        "List what refers to a global, table, string, function or address: which function reads, writes, calls or "
        "takes the address. Covers the whole data item that holds the address. offset is where in it. Accesses "
        "through a pointer to it are not listed.",
        "reference", {
            "program_id": HANDLE, "target": _text(_ONE),
            "length": {"type": "integer", "minimum": 1, "maximum": 1048576,
                       "description": "Bytes from target, in place of the item"},
            "detail": _detail("standard"), "cursor": CURSOR}, ("length", "detail", "cursor"),
        row(["kind"], **{"from": _TEXT}, kind={"enum": list(_KINDS)}, offset=_POSITIVE, function=_TEXT, function_id=_TEXT,
            block=_TEXT, item=_TEXT, item_offset=_NUMBER, count=_POSITIVE),
        row([], id=_TEXT, name=_TEXT, type=_TEXT, address=_TEXT, length=_POSITIVE, kinds=_COUNTS, left_out=_COUNTS,
            not_found=_TEXTS), _CANDIDATES, _references),
    "find_string": Tool(
        "Find strings and the functions that use them. mode line takes a whole log line as it was printed and finds "
        "the format string behind it.",
        "string", {
            "program_ids": {"type": "array", "items": HANDLE, "minItems": 1, "maxItems": PROGRAMS, "uniqueItems": True},
            "query": {**_text("Plain text, not a pattern"), "minLength": 1},
            "mode": {"enum": ["contains", "exact", "line"], "default": "contains"},
            "ignore_case": {"type": "boolean", "default": False},
            "detail": _detail("standard"), "cursor": CURSOR}, ("mode", "ignore_case", "detail", "cursor"),
        row(["text"], id=_TEXT, address=_TEXT, text={"type": "string"}, length=_POSITIVE,
            method={"enum": ["words", "raw_bytes"]}, user_total=_NUMBER,
            users={"type": "array", "items": _optional(["name"], id=_TEXT, name=_TEXT)}, data_references=_TEXTS),
        row(["strings"], strings=_NUMBER, matches=_NUMBER, left_out=_COUNTS), {}, _find_string),
}
