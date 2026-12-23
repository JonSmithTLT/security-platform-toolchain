"""The research tools that find things: program_info, find_function and at_address.

A detail level changes how much is shown, never a fact, its key or its id. `searched` counts what a level
leaves out, under left_out. Several programs can be in one answer. Every row then names its program, and a
program whose replies cannot be used is a gap in `unknown`, see Call.attempt().
"""

import re
from collections import Counter, defaultdict
from posixpath import basename

from .config import require
from .research import CURSOR, LATER, PAGE_BYTES, PROGRAMS, Tool, escape, page, place, row
from .research_routes import MAX_FUNCTIONS, ROUTES, missing
from .responses import _NUMBER, _POSITIVE, _TEXT, _object, _optional
from .routes import HANDLE


LIST_PAGE = 20000
# The most rows of find_function on one page.
MATCHES = 50
# The most call instructions read from one function.
CALLS = 5000
# A part that the compiler split off a function, such as parse.part.0 or parse.cold.
_PART = re.compile(r"(.+)\.(?:cold|part|isra|constprop)(?:\.[0-9]+)?", re.DOTALL)
_HEX = re.compile("(0x)?[0-9a-fA-F]{1,16}")
# A system maps a file in whole pages of at least this size.
_MAP_PAGE = 0x1000
# What each level of find_function reads for a row.
_FACTS = {"brief": (), "standard": ("signature",), "full": ("signature", "plate_comment", "tags")}


def _asked(cursor, **arguments):
    """Return the query that the next call repeats, with every default written out."""
    return arguments if cursor is None else {**arguments, "cursor": cursor}


async def _listed(call, handle, kind):
    """Return all imports or all exports of one program, or None. `unknown` then says why."""
    kept = call.cache(handle)
    if kind not in kept:
        rows = (await call.all_rows(handle, "list_program_items", LIST_PAGE, kind=kind)).value
        if rows is None:
            return None
        kept[kind] = rows
    return kept[kind]


async def _ground(call, handle):
    """Return the metadata and the Blocks of one program, or None. `unknown` then says why."""
    kept = call.cache(handle)
    if "metadata" not in kept:
        if not call.may_start("get_metadata", program=await call.program(handle)):
            return None
        facts = (await call.read(handle, "get_metadata")).value
        if facts is None:
            return None
        kept["metadata"] = facts
    blocks = await call.blocks(handle)
    return None if blocks is None else (kept["metadata"], blocks)


async def _exports(call, handle):
    """Return the addresses by the name that the linker uses, the Blocks and if they are candidates only, or None."""
    exports, blocks = await _listed(call, handle, "exports"), await call.blocks(handle)
    if exports is None or blocks is None:
        return None
    linker, names = defaultdict(list), defaultdict(set)
    for item in exports:
        if item["name"].startswith("_Z"):
            linker[item["address"]].append(item["name"])
    for item in exports:
        name, address = item["name"], item["address"]
        # Upstream lists a C++ function by its linker name, such as _ZNSi4readEPcl, and again as read.
        # An import of the C function read is not this one.
        short = any(f"{len(name)}{name}" in other for other in linker[address])
        # The name of a symbol version is listed too, at address 0.
        if not short and (":" in address or blocks.loaded_at(int(address, 16))):
            names[name].add(address)
    # For an executable with a symbol table upstream lists every global symbol, not only what it exports.
    return names, blocks, "_start" in names


def _import(label, item):
    linker = item.get("original_imported_name")
    return {"program": label, "name": item["name"], **({} if linker is None else {"linker_name": linker})}


async def _program_info(call, *, program_id, detail="standard", cursor=None):
    label, program = await call.program(program_id), call.opened[program_id]
    ground, imports = await _ground(call, program_id), await _listed(call, program_id, "imports")
    info = {"program": label}
    if ground is not None:
        info.update(image_base=ground[0]["base_address"], language=ground[0]["language"],
                    compiler=ground[0]["compiler"])
    info.update({key: program[key] for key in ("function_count", "listed_function_count", "import_count")},
                limits={"open_programs": PROGRAMS, "call_seconds": ROUTES["get_metadata"].starts,
                        "page_bytes": PAGE_BYTES, "heap_mb": call.upstream.heap_mb})
    segments = [] if ground is None else [
        {"name": block["name"], "start": block["start"], "end": block["end"], "size": block["size"],
         "access": "".join(flag[0] if block[flag] else "-" for flag in ("readable", "writable", "executable")
                           ).replace("e", "x"),
         **({} if block["initialized"] else {"initialized": False})} for block in ground[1].loaded]
    links, found, searched, unread = [], Counter(), [], False
    for other in call.opened:
        if other == program_id:
            continue
        name, exported = await call.program(other), await call.attempt(other, _exports)
        unread = unread or exported is None
        names, blocks, candidate = exported or ({}, None, False)
        searched.append({"program": name, "exports": len(names)})
        for item in imports or ():
            places = names.get(item.get("original_imported_name", item["name"]), ())
            if not places:
                continue
            found[item["address"]] += not candidate
            link = {**_import(label, item), "to_program": name, "method": "name"}
            address = min(places)
            if len(places) > 1:
                # Such as two versions of one symbol.
                call.miss("to_address", "ambiguous_name", subject=item["name"], program=name)
            elif ":" in address or blocks.loaded_at(int(address, 16)) > 1:
                call.miss("to_address", "ambiguous_space", subject=item["name"], program=name)
            else:
                link["to_address"] = address
            links.append({**link, "is_candidate": True} if candidate else link)
    for item in imports or ():
        if found[item["address"]] > 1:
            call.miss("imports", "ambiguous_name", subject=item["name"], program=label)
    if any(not found[item["address"]] for item in imports or ()):
        # The program that was not read may define them.
        call.miss("imports", "not_read" if unread else "library_not_open", program=label)
    rest = [_import(label, item) for item in imports or () if item["address"] not in found]
    levels = {"brief": [], "standard": segments + links, "full": segments + links + rest}
    lines = levels[detail]
    shown, more = page("program_info", _asked(cursor, program_id=program_id, detail=detail), lines,
                       max(1, len(lines)), call.unfinished)
    if detail != "brief":
        info["segments"] = [line for line in shown if "access" in line]
    left_out = {"segments": 0 if "segments" in info else len(segments),
                "imports": {"brief": len(links) + len(rest), "standard": len(rest), "full": 0}[detail]}
    searched.insert(0, {"program": label, "imports": len(imports or ()), "imports_found": sum(map(bool, found.values())),
                        "not_loaded": [] if ground is None else ground[1].dropped, **_left_out(left_out)})
    return {"rows": [info], "searched": searched, "more": more,
            "imports": [line for line in shown if "access" not in line]}


def _left_out(counts):
    """Say what the detail level leaves out, or nothing."""
    counts = {fact: count for fact, count in counts.items() if count}
    return {"left_out": counts} if counts else {}


async def _look_up(call, handle, places, ahead=False):
    """Return the function at or around each place, or the reason why it is not known.

    With `ahead` only the first place is needed now. The others are the next ones that the page will need.
    """
    kept, late = call.cache(handle).setdefault("around", {}), {}
    while (wanted := [address for address in places if address not in kept and address not in late]) and (
            not ahead or places[0] in wanted):
        batch, before = wanted[:MAX_FUNCTIONS], len(call.unknown)
        # A call with a cursor starts no new work, apart from what the rows of its page need.
        reply = missing("get_functions", {}, "time_budget") if call.paging and not ahead else await call.read(
            handle, "get_functions", functions=",".join(batch), fields="signature,plate_comment",
            include_call_context=False, include_disasm=False)
        # The caller says again what is missing, for the row or the frame that it is about.
        del call.unknown[before:]
        reasons = {gap.get("address"): gap["reason"] for gap in reply.unknown}
        for address in batch:
            facts = reply.value and (reply.value["functions"].get(address) or reply.value["containing"].get(address))
            reason = None
            if facts is None:
                reason = reasons.get(address) or reasons.get(None, "lookup_failed")
            elif "address_space" in facts:
                reason = "ambiguous_space"
            (late if reason in LATER else kept)[address] = reason or facts
    return {address: kept.get(address) or late.get(address) for address in places}


def _matching(query, mode):
    """Return the test for one name. An earlier answer may have shown the name escaped."""
    if mode == "exact":
        return lambda name: query in (name, escape(name))
    wanted = query.casefold()
    test = str.startswith if mode == "prefix" else str.__contains__
    return lambda name: any(test(text.casefold(), wanted) for text in {name, escape(name)})


async def _shown(call, handle):
    """Return the functions and the imports of one program with the names that Ghidra shows, or None."""
    functions = await call.functions(handle)
    return functions and (functions.rows, await _listed(call, handle, "imports") or [])


async def _matches(call, handle, functions, imports, query, mode):
    """Return the rows of the functions and of the imports that match, and how much was searched."""
    label, exports = await call.program(handle), await _listed(call, handle, "exports") or []
    blocks, matching = await call.blocks(handle), _matching(query, mode)
    # A function can have more names than its own one. A C++ linker name holds the types of all arguments,
    # so read would match each Thread in them. It counts only if the query is one.
    linker, others = query.startswith("_Z"), defaultdict(set)
    named = [(item["name"], item["address"]) for item in exports
             # Upstream leaves out the address space, so this can be a function in another one.
             if ":" not in item["address"] and blocks.loaded_at(int(item["address"], 16)) == 1]
    named += [(item["original_imported_name"], item["address"]) for item in imports if "original_imported_name" in item]
    for name, address in named:
        if (linker or not name.startswith("_Z")) and matching(name):
            others[address].add(name)
    rows = []
    for item in functions + imports:
        external, aliases = "xref_count" not in item, sorted(others.get(item["address"], ()))
        own = matching(item["name"])
        if not own and not aliases:
            continue
        shown = {"program": label, **({"address": item["address_full"]} if "address_space" in item
                                      else call.identity(handle, "function", item)), "name": item["name"]}
        if not own:
            shown["aliases"] = aliases
        if not external:
            shown["references"] = item["xref_count"]
        rows.append(({**shown, **({"is_external": True} if external else {"is_thunk": True} if item["is_thunk"] else {})},
                     item))
    return rows, {"functions": len(functions), "imports": len(imports), "exports": len(exports)}


def _key(shown):
    return shown["program"], shown.get("id", shown.get("address"))


async def _find_function(call, *, program_ids, query="", mode="contains", sort="address", detail="brief", cursor=None):
    labels = {handle: await call.program(handle) for handle in program_ids}
    found, facts = {}, _FACTS[detail]
    # The shortest list first, so that a long one takes no time from the others. The exports come last,
    # because they only add other names.
    handles = sorted(program_ids, key=lambda handle: call.opened[handle]["listed_function_count"])
    lists = {handle: await call.attempt(handle, _shown) for handle in handles}
    for handle in handles:
        found[handle] = lists[handle] and await call.attempt(handle, _matches, *lists[handle], query, mode) or (
            [], dict.fromkeys(("functions", "imports", "exports"), 0))
    origin, order, searched = {}, [], []
    for number, (handle, label) in enumerate(labels.items()):
        rows, counts = found[handle]
        own = sum("references" in shown for shown, _ in rows)
        searched.append({"program": label, **counts, "matches": len(rows),
                         **_left_out({fact: own for fact in _FACTS["full"] if fact not in facts})})
        for shown, item in rows:
            origin[_key(shown)] = handle, item
            # An import has no count of its own, so it comes last in both orders.
            key = (number, "is_external" in shown, int(item["address"].rpartition(":")[2], 16))
            order.append(((-shown.get("references", -1), *key) if sort == "references" else key, shown))
    order.sort(key=lambda pair: pair[0])
    rows = [shown for _, shown in order]
    # Upstream gives a function's own name, and only the linker names that are exported. So a search for
    # A::run or for _ZN1A3runEv cannot tell.
    for fact, asked in (("namespace", "::" in query), ("linker_name", query.startswith("_Z"))):
        if asked:
            call.miss(fact, "not_reported_by_bridge", subject=query)
    # The entries in the order of the rows, to read the facts of the next rows together.
    entries = defaultdict(list)
    for shown in rows:
        handle, item = origin[_key(shown)]
        if "references" in shown and "id" in shown:
            entries[handle].append(place(item["address"]))
    position = {handle: {entry: at for at, entry in enumerate(places)} for handle, places in entries.items()}

    async def add(shown):
        label, (handle, item) = shown["program"], origin[_key(shown)]
        about, known, reason = {"program": label}, {}, "external_library"
        if "id" not in shown:
            # This says why.
            call.identity(handle, "function", item)
        if facts and "references" in shown:
            about["subject"], reason = shown.get("id", shown.get("address")), "ambiguous_space"
            if "id" in shown:
                at = position[handle][place(item["address"])]
                ahead = entries[handle][at:at + MAX_FUNCTIONS]
                reason = (await call.attempt(handle, _look_up, ahead, True) or {}).get(ahead[0], "upstream_error")
            known = {**(reason if type(reason) is dict else {}), "tags": item["tags"]}
        for fact in facts:
            if fact in known:
                shown[fact] = known[fact]
            else:
                call.miss(fact, reason, **about)
        return shown

    asked = _asked(cursor, program_ids=program_ids, query=query, mode=mode, sort=sort, detail=detail)
    shown, more = await call.finish("find_function", asked, rows, MATCHES, add)
    return {"rows": shown, "searched": searched, "more": more}


def _subject(number, frame):
    return f"frame {number}" + (f" {frame['module']}" if "module" in frame else "")


def _read(call, number, frame):
    """Return the frame with its two numbers. A text that is not one, such as (nil), is in `unknown`."""
    frame = dict(frame)
    for key in ("offset", "address"):
        text = frame.pop(key, None)
        if text is not None and _HEX.fullmatch(text):
            frame[key] = int(text, 16)
        elif text is not None:
            call.miss(key, "not_searched", subject=f"{_subject(number, frame)} {text}")
    return frame


def _block(blocks, address):
    """Return the loaded block that holds this address, or an empty one."""
    return next((block for block, (start, end) in zip(blocks.loaded, blocks.ranges) if start <= address <= end), {})


def _placed(frame, load_base, ground):
    """Return the address of a frame in one program, or the reason why it is not known."""
    facts, blocks = ground
    image = int(facts["base_address"], 16)
    # Ghidra puts a file without an address of its own here. Any other base comes from the file.
    fixed = image != (0x100000 if facts["address_size_bits"] == 64 else 0x10000)
    if load_base is not None and (load_base - image) % _MAP_PAGE:
        # No file starts there. It can be the start of .text, which debuggers also show.
        load_base = None
    # A return address can be the first one after a block.
    before = 0 if frame.get("kind") == "fault" else 1

    def loaded(address):
        return max(blocks.loaded_at(address), blocks.loaded_at(address - before))

    places = []
    if "address" in frame:
        if load_base is not None:
            places = [frame["address"] - load_base + image]
        elif fixed and loaded(frame["address"]):
            places = [frame["address"]]
    if "offset" in frame:
        # For a program with a fixed address, some traces print the whole address as the offset.
        readings = [image + frame["offset"], *([frame["offset"]] if fixed and image else [])]
        if places and places[0] not in readings:
            # The two do not fit together, so one of them or the load base is wrong.
            return "needs_load_base"
        places = places or readings
    found = [address for address in places if loaded(address)]
    if len(found) > 1:
        found = [address for address in found if any(
            _block(blocks, at).get("executable") for at in (address, address - before))] or found
    if len(found) > 1 and load_base is not None:
        # An offset counts from there.
        found = found[:1]
    if len(found) == 1:
        return found[0] if loaded(found[0]) == 1 else "ambiguous_space"
    return "outside_program" if not found and (load_base is not None or "offset" in frame) else "needs_load_base"


def _find_module(frame, modules, grounds):
    """Return the handle and the address of one frame, or the handle if it is known and the reason."""
    if not frame.keys() & {"address", "offset"}:
        return None, "not_searched"
    named = basename(frame["module"]) if "module" in frame else None
    if named is not None and named not in modules:
        return None, "library_not_open"
    if named is None and len(modules) > 1:
        # An offset counts from the start of its file. Without the name it could be any file.
        frame = {key: value for key, value in frame.items() if key != "offset"}
        if "address" not in frame:
            return None, "ambiguous_name"
    options = {(handle, "not_read" if grounds[handle] is None else _placed(frame, load_base, grounds[handle]))
               for name, (handle, load_base) in modules.items() if named in (None, name)}
    hits = [option for option in options if type(option[1]) is int]
    if hits:
        # Without a module name, two programs can have this address.
        return hits[0] if len(hits) == 1 else (None, "ambiguous_name")
    handles, reasons = ({option[part] for option in options} for part in (0, 1))
    return handles.pop() if len(handles) == 1 else None, next(
        reason for reason in ("ambiguous_space", "not_read", "needs_load_base", "outside_program") if reason in reasons)


async def _calls(call, handle, entry):
    """Return the call instructions of one function by the address after each, and why one may be missing."""
    kept = call.cache(handle).setdefault("calls", {})
    if entry in kept:
        return kept[entry]
    before = len(call.unknown)
    reply = missing("search_instructions", {}, "time_budget") if call.paging else await call.read(
        handle, "search_instructions", mnemonic="CALL", function=entry, limit=CALLS)
    del call.unknown[before:]
    after = {} if reply.value is None else {
        int(item["address"], 16) + item["length"]:
            {"address": item["address"], "instruction": f"{item['mnemonic']} {item['operands']}".strip()}
        for item in reply.value["matches"] if "address_space" not in item}
    found = after, next((gap["reason"] for gap in reply.unknown if gap["fact"] == "matches"), None)
    if found[1] not in LATER:
        kept[entry] = found
    return found


async def _parent(call, handle, name):
    """Return the function that the compiler split this part off, or None."""
    functions = await call.functions(handle)
    if functions is None:
        return None
    while match := _PART.fullmatch(name):
        name = match[1]
        found = [item for item in functions.names.get(name, ()) if not item["is_thunk"]]
        if len(found) > 1:
            call.miss("part_of", "ambiguous_name", subject=name, program=await call.program(handle))
        if found:
            return None if len(found) > 1 else {
                **call.identity(handle, "function", found[0]), "name": found[0]["name"], "method": "name_suffix"}
    return None


def _named(call, handle, facts):
    return {**call.identity(handle, "function", facts), "name": facts["name"]}


async def _frame(call, handle, number, frame, found, ground):
    """Return the row of one frame, or None. `unknown` then says why."""
    label, address, asked = await call.program(handle), frame["address"], frame.get("kind")
    subject, kind, site = _subject(number, frame), asked, {}
    here, before = found.get(address), found.get(address - 1)
    nothing = (None, "no_function_at_address")
    if asked == "fault":
        before = None
    elif before in nothing:
        # No function holds the byte before, so no call ends here.
        kind = "fault"
    elif type(before) is dict and not ground[0]["language"].startswith("x86:"):
        # Only this processor's call instructions are known here.
        call.miss("call", "not_searched", program=label)
    elif type(before) is dict:
        after, reason = await call.attempt(handle, _calls, place(before["address"])) or ({}, "upstream_error")
        # A sanitizer prints the last byte of the call. No instruction starts there, so nothing failed there.
        end = next((end for end in (address, address + 1) if end in after), None)
        if end is not None:
            site = {"call": after[end]}
            # The innermost frame can also have failed right after this call came back.
            kind = asked if number == 0 and end == address and here not in nothing else "return"
        elif reason is None:
            kind = "fault"
        else:
            call.miss("call", reason, subject=subject, program=label)
    # Without a kind the first frame is a fault, unless there is no function at all.
    chosen, other = (before, here) if kind == "return" or kind is None and (number > 0 or here in nothing) else (
        here, before)
    if type(chosen) is not dict:
        call.miss("function", chosen or "no_function_at_address", subject=subject, program=label,
                  address=f"0x{address:x}")
        return None
    for fact, reason in (("call", before), ("other", other)):
        if type(reason) is str and reason not in nothing:
            call.miss(fact, reason, subject=subject, program=label)
    entry = int(chosen["address"], 16)
    stub = _block(ground[1], entry).get("name", "").startswith(".plt")
    parent = await call.attempt(handle, _parent, chosen["name"]) if _PART.fullmatch(chosen["name"]) else None
    return {"program": label, "frame": number, **_named(call, handle, chosen), "function_offset": f"{address - entry:#x}",
            "address": f"{address:08x}", **({"is_linker_stub": True} if stub else {}),
            **({} if kind is None else {"kind": kind}), "signature": chosen["signature"], **site,
            **({} if parent is None else {"part_of": parent}),
            **({"other": _named(call, handle, other)} if type(other) is dict and other["address"] != chosen["address"]
               else {})}


async def _at_address(call, *, frames, modules, detail="standard", cursor=None):
    require(len({basename(module["name"]) for module in modules}) == len(modules), "INVALID_ARGUMENT")
    names, grounds, placed = {}, {}, defaultdict(list)
    for module in modules:
        handle, load_base = module["program_id"], module.get("load_base")
        await call.program(handle)
        names[basename(module["name"])] = handle, None if load_base is None else int(load_base, 16)
        if handle not in grounds:
            grounds[handle] = await call.attempt(handle, _ground)
    for number, frame in enumerate(frames):
        frame = _read(call, number, frame)
        handle, address = _find_module(frame, names, grounds)
        if type(address) is int:
            placed[handle].append((number, {**frame, "address": address}))
            continue
        where = {} if handle is None else {"program": await call.program(handle)}
        call.miss("function", address, subject=_subject(number, frame), **where)
    rows, searched = [], []
    for handle, ground in grounds.items():
        label, mine = await call.program(handle), placed[handle]
        # The place before a return address belongs to the call. The place itself can be the next function.
        places = sorted({where for _, frame in mine for where in (
            frame["address"], frame["address"] - (frame.get("kind") != "fault")) if ground[1].loaded_at(where) == 1})
        found = await call.attempt(handle, _look_up, [f"0x{where:x}" for where in places]) if places else {}
        found = {where: "upstream_error" if found is None else found[f"0x{where:x}"] for where in places}
        done = [await _frame(call, handle, *one, found, ground) for one in mine]
        done = [item for item in done if item is not None]
        left_out = {"signature": len(done), "call": sum("call" in item for item in done)} if detail == "brief" else {}
        for item in done:
            for fact in left_out:
                item.pop(fact, None)
        rows += done
        searched.append({"program": label, "frames": len(mine), "found": len(done),
                         **({} if ground is None else {"image_base": ground[0]["base_address"]}), **_left_out(left_out)})
    rows.sort(key=lambda item: item["frame"])
    asked = _asked(cursor, frames=frames, modules=modules, detail=detail)
    shown, more = page("at_address", asked, rows, len(frames), call.unfinished)
    return {"rows": shown, "searched": searched, "more": more}


def _text(description):
    return {"type": "string", "maxLength": 1000, "description": description}


def _detail(default):
    return {"enum": ["brief", "standard", "full"], "default": default}


_MARK = {"const": True}
_COUNTS = {"type": "object", "additionalProperties": _POSITIVE}
_OTHER = _optional(["name"], id=_TEXT, name=_TEXT)
TOOLS = {
    "program_info": Tool(
        "Describe one open program: image base, processor, segments, counts, session limits, and which imported "
        "functions the other open programs define, by name only. brief has base, counts and limits, standard adds "
        "segments and found imports, full adds the other imports. is_candidate: that program is an executable and "
        "may not export the name.",
        "program", {"program_id": HANDLE, "detail": _detail("standard"), "cursor": CURSOR}, ("detail", "cursor"),
        row(["function_count", "listed_function_count", "import_count", "limits"], image_base=_TEXT, language=_TEXT,
            compiler=_TEXT, function_count=_NUMBER, listed_function_count=_NUMBER, import_count=_NUMBER,
            limits=_object(**dict.fromkeys(("open_programs", "call_seconds", "page_bytes", "heap_mb"), _POSITIVE)),
            segments={"type": "array", "items": _optional(
                ["name", "start", "end", "size", "access"], name=_TEXT, start=_TEXT, end=_TEXT, size=_POSITIVE,
                access={"type": "string", "pattern": "^[r-][w-][x-]$"}, initialized={"const": False})}),
        row([], imports=_NUMBER, imports_found=_NUMBER, exports=_NUMBER, not_loaded={"type": "array", "items": _TEXT},
            left_out=_COUNTS),
        {"imports": row(["name"], name=_TEXT, linker_name=_TEXT, to_program=_TEXT, to_address=_TEXT,
                        method={"const": "name"}, is_candidate=_MARK)}, _program_info),
    "find_function": Tool(
        "Find functions by name in open programs. contains and prefix ignore case, exact does not. "
        "A name has no class or namespace: search run, not A::run. brief gives id, name and reference count, "
        "standard adds the signature, full adds comment and tags. is_thunk marks a stub that jumps to the function, "
        "is_external an import, whose code is in another library. aliases: its other names that match.",
        "function", {
            "program_ids": {"type": "array", "items": HANDLE, "minItems": 1, "maxItems": PROGRAMS, "uniqueItems": True},
            "query": {**_text("One part of the name, such as repair. No spaces or *. Empty: all functions"),
                      "default": ""},
            "mode": {"enum": ["contains", "prefix", "exact"], "default": "contains"},
            "sort": {"enum": ["address", "references"], "default": "address",
                     "description": "references: most references first, tables and debug data included"},
            "detail": _detail("brief"), "cursor": CURSOR}, ("query", "mode", "sort", "detail", "cursor"),
        row(["name"], id=_TEXT, address=_TEXT, name=_TEXT, aliases={"type": "array", "items": _TEXT},
            references=_NUMBER, is_thunk=_MARK, is_external=_MARK, signature=_TEXT,
            plate_comment={"type": ["string", "null"]}, tags={"type": "array", "items": {"type": "string"}}),
        row(["functions", "imports", "exports", "matches"], functions=_NUMBER, imports=_NUMBER, exports=_NUMBER,
            matches=_NUMBER, left_out=_COUNTS), {}, _find_function),
    "at_address": Tool(
        "Find the functions of a crash or stack trace. Copy each frame from the trace, innermost first: module, "
        "offset and address, as far as it has them. Frames count from 0. One that cannot be placed is in unknown "
        "with its reason. brief gives function and offset, standard adds signature and the call before each return "
        "address.",
        "frame", {
            "frames": {"type": "array", "minItems": 1, "maxItems": 64, "items": _optional(
                [], module=_text("A name from modules"),
                offset=_text("0x11e0 in libx.so+0x11e0, not 0x4a in libx.so(name+0x4a)"),
                address=_text("Address in the process"),
                kind={"enum": ["fault", "return"], "description":
                      "Omit it: the code decides. fault: the instruction that failed. Below a signal handler that "
                      "is not frame 0"})},
            "modules": {"type": "array", "minItems": 1, "maxItems": 8, "items": _optional(
                ["name", "program_id"], name=_text("As in the trace, each name once"), program_id=HANDLE,
                load_base={**_text("Lowest address of this file in /proc/PID/maps"), "pattern": f"^{_HEX.pattern}$"})},
            "detail": _detail("standard"), "cursor": CURSOR}, ("detail", "cursor"),
        row(["frame", "name", "function_offset", "address"], frame=_NUMBER, id=_TEXT, name=_TEXT, function_offset=_TEXT,
            address=_TEXT, is_linker_stub=_MARK, kind={"enum": ["fault", "return"]}, signature=_TEXT,
            call=_object(address=_TEXT, instruction=_TEXT),
            part_of=_optional(["name", "method"], id=_TEXT, name=_TEXT, method={"const": "name_suffix"}), other=_OTHER),
        row(["frames", "found"], frames=_NUMBER, found=_NUMBER, image_base=_TEXT, left_out=_COUNTS), {}, _at_address),
}
