#!/usr/bin/env python3
"""Derive the ground truth for the global-struct fixture from a finished build.

For each binary (-O0 and -O2) it writes oracle-<variant>.json with:
- the full layout of every fixture global, from DWARF: leaf path, offset, size, type, bit offset
  and width, plus padding;
- the initial value of every leaf, from the ELF section bytes;
- the expected field-level accesses per function, from the hand-written access_key.json;
- expected noise: addresses inside a fixture global that a function's machine code uses without
  accessing that field (a loop's end bound, for example), from objdump;
- data references: other globals whose initial value points into a fixture global.

It fails on any disagreement between independent sources:
- DWARF layout against the compiler's own offsetof, sizeof and bitfield probes;
- decoded values against the generator's intended values;
- the access key against the accesses found in the compiler's GIMPLE dump;
- the -O0 and -O2 layouts, and the -O2 binary against its stripped copy and its copy without
  DWARF (same loaded bytes; the second keeps each global's symbol address and size).

DWARF comes from `readelf --debug-dump=info`. pyelftools is locked only in optional groups that
are not installed in the CI test environment or the native build image, so it cannot be relied
on where the oracle runs. ELF sections and symbols are read with the standard library.
"""

import argparse
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
INSTANCES = ("g_cfg", "g_mod", "gs_cmds")
KINDS = ("read", "write", "rmw", "addr")
METHODS = ("direct", "param", "global_ptr", "getter", "field_addr")
FLAGS = {"read": {"r"}, "write": {"w"}, "rmw": {"r", "w"}, "addr": {"a"}}


class OracleError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise OracleError(message)


# ELF, standard library only. Little-endian ELF64.

class Elf:
    def __init__(self, path):
        self.path = Path(path)
        data = self.data = self.path.read_bytes()
        require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not a little-endian ELF64 file")
        self.type, self.machine = struct.unpack_from("<HH", data, 16)
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        raw = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        names = raw[shstrndx]
        self.sections = []
        for name, kind, flags, addr, offset, size, link, _, _, entsize in raw:
            label = data[names[4] + name:data.index(b"\0", names[4] + name)].decode()
            self.sections.append(dict(name=label, type=kind, flags=flags, addr=addr, offset=offset,
                                      size=size, link=link, entsize=entsize))
        self.symbols = []
        for sec in self.sections:
            if sec["type"] != 2:  # SHT_SYMTAB
                continue
            strtab = self.sections[sec["link"]]
            for off in range(sec["offset"], sec["offset"] + sec["size"], 24):
                name, info, _, shndx, value, size = struct.unpack_from("<IBBHQQ", data, off)
                start = strtab["offset"] + name
                label = data[start:data.index(b"\0", start)].decode()
                self.symbols.append(dict(name=label, type=info & 0xF, bind=info >> 4, shndx=shndx,
                                         value=value, size=size))

    def section(self, name):
        for sec in self.sections:
            if sec["name"] == name:
                return sec
        return None

    def section_at(self, addr):
        for sec in self.sections:
            if sec["flags"] & 2 and sec["addr"] <= addr < sec["addr"] + sec["size"]:  # SHF_ALLOC
                return sec
        return None

    def read(self, addr, size):
        sec = self.section_at(addr)
        require(sec is not None and addr + size <= sec["addr"] + sec["size"], "unmapped read at %#x" % addr)
        if sec["type"] == 8:  # SHT_NOBITS
            return bytes(size)
        start = sec["offset"] + addr - sec["addr"]
        return self.data[start:start + size]

    def symbol(self, name, kind=None):
        found = [s for s in self.symbols if s["name"] == name and (kind is None or s["type"] == kind)]
        require(len(found) == 1, "expected one symbol %s, found %d" % (name, len(found)))
        return found[0]

    def symbol_bytes(self, name):
        """Bytes of a symbol in a relocatable object, where values are section offsets."""
        sym = self.symbol(name)
        sec = self.sections[sym["shndx"]]
        start = sec["offset"] + sym["value"]
        return self.data[start:start + sym["size"]]

    def loaded(self):
        """Address, size and file bytes of every allocated section, for comparing copies."""
        result = {}
        for sec in self.sections:
            if sec["flags"] & 2:
                body = b"" if sec["type"] == 8 else self.data[sec["offset"]:sec["offset"] + sec["size"]]
                result[sec["name"]] = (sec["addr"], sec["size"], hashlib.sha256(body).hexdigest())
        return result


# DWARF, from readelf's text dump.

DIE = re.compile(r"^\s*<(\d+)><([0-9a-f]+)>: Abbrev Number: (\d+)(?: \((DW_TAG_\w+)\))?")
ATTR = re.compile(r"^\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s?(.*)$")
STRING = re.compile(r"^\((?:indirect|strx|strp)[^)]*\):\s*")


def read_dies(path, readelf="readelf"):
    proc = subprocess.run([readelf, "--debug-dump=info", str(path)], capture_output=True, text=True,
                          timeout=300, check=True)
    dies, stack = {}, []
    current = None
    for line in proc.stdout.splitlines():
        match = DIE.match(line)
        if match:
            depth, offset, abbrev, tag = int(match[1]), int(match[2], 16), int(match[3]), match[4]
            del stack[depth:]
            if abbrev == 0:
                current = None
                continue
            current = dict(offset=offset, tag=tag, attrs={}, children=[],
                           parent=stack[-1]["offset"] if stack else None)
            dies[offset] = current
            if stack:
                stack[-1]["children"].append(offset)
            stack.append(current)
            continue
        match = ATTR.match(line)
        if match and current is not None:
            current["attrs"][match[1]] = match[2].strip()
    require(dies, "no DWARF debug info in %s" % path)
    return dies


def attr_str(die, name):
    value = die["attrs"].get(name)
    return None if value is None else STRING.sub("", value)


def attr_int(die, name):
    value = die["attrs"].get(name)
    if value is None:
        return None
    plus = re.search(r"DW_OP_plus_uconst: (\d+)", value)
    if plus:
        return int(plus[1])
    return int(value.split()[0], 0)


def attr_ref(die, name):
    value = die["attrs"].get(name)
    if value is None:
        return None
    match = re.search(r"<0x([0-9a-f]+)>", value)
    require(match, "unexpected reference %r" % value)
    return int(match[1], 16)


class Types:
    QUALIFIERS = ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type",
                  "DW_TAG_restrict_type", "DW_TAG_atomic_type")

    def __init__(self, dies):
        self.dies = dies

    def strip(self, ref):
        die = self.dies[ref]
        while die["tag"] in self.QUALIFIERS:
            die = self.dies[attr_ref(die, "DW_AT_type")]
        return die

    def size(self, ref):
        die = self.strip(ref)
        if die["tag"] == "DW_TAG_array_type":
            n = 1
            for dim in self.dims(die):
                n *= dim
            return n * self.size(attr_ref(die, "DW_AT_type"))
        size = attr_int(die, "DW_AT_byte_size")
        require(size is not None, "type without size at %#x" % die["offset"])
        return size

    def dims(self, die):
        dims = []
        for child in die["children"]:
            sub = self.dies[child]
            if sub["tag"] != "DW_TAG_subrange_type":
                continue
            count = attr_int(sub, "DW_AT_count")
            if count is None:
                count = attr_int(sub, "DW_AT_upper_bound") + 1
            dims.append(count)
        return dims

    def name(self, ref):
        die = self.dies[ref]
        tag = die["tag"]
        if tag == "DW_TAG_typedef" or tag == "DW_TAG_base_type":
            return attr_str(die, "DW_AT_name")
        if tag == "DW_TAG_const_type":
            inner = attr_ref(die, "DW_AT_type")
            label = self.name(inner) if inner else "void"
            return label if label.startswith("const ") else "const " + label
        if tag in ("DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"):
            return self.name(attr_ref(die, "DW_AT_type"))
        if tag == "DW_TAG_pointer_type":
            inner = attr_ref(die, "DW_AT_type")
            if inner is None:
                return "void *"
            if self.strip(inner)["tag"] == "DW_TAG_subroutine_type":
                return "function *"
            return self.name(inner) + " *"
        if tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_enumeration_type"):
            word = {"DW_TAG_structure_type": "struct", "DW_TAG_union_type": "union",
                    "DW_TAG_enumeration_type": "enum"}[tag]
            return "%s %s" % (word, attr_str(die, "DW_AT_name") or "<anonymous>")
        if tag == "DW_TAG_array_type":
            return self.name(attr_ref(die, "DW_AT_type")) + "".join("[%d]" % d for d in self.dims(die))
        if tag == "DW_TAG_subroutine_type":
            return "function"
        raise OracleError("unexpected type tag %s" % tag)

    def scalar_class(self, ref):
        """Type class of a leaf that is not an aggregate."""
        die = self.strip(ref)
        tag = die["tag"]
        if tag == "DW_TAG_base_type":
            enc = attr_int(die, "DW_AT_encoding")
            bits = 8 * attr_int(die, "DW_AT_byte_size")
            if enc == 2:
                return "bool"
            if enc == 4:
                return "f%d" % bits
            if enc in (5, 6, 0xD):
                return "s%d" % bits
            if enc in (7, 8, 0x10):
                return "u%d" % bits
            raise OracleError("unexpected base type encoding %r" % enc)
        if tag == "DW_TAG_enumeration_type":
            return "enum"
        if tag == "DW_TAG_pointer_type":
            inner = attr_ref(die, "DW_AT_type")
            if inner is not None:
                target = self.strip(inner)
                if target["tag"] == "DW_TAG_subroutine_type":
                    return "fnptr"
                if target["tag"] == "DW_TAG_base_type" and attr_str(target, "DW_AT_name") == "char":
                    return "str"
            return "ptr"
        raise OracleError("unexpected leaf tag %s" % tag)

    def enumerators(self, ref):
        die = self.strip(ref)
        return {attr_str(self.dies[c], "DW_AT_name"): attr_int(self.dies[c], "DW_AT_const_value")
                for c in die["children"] if self.dies[c]["tag"] == "DW_TAG_enumerator"}


def is_char(types, ref):
    die = types.strip(ref)
    return die["tag"] == "DW_TAG_base_type" and attr_str(die, "DW_AT_name") == "char"


def flatten(types, ref, path="", offset=0, union=None, parent=None):
    """Yield leaf views in declaration order. Arrays of aggregates are expanded per element;
    arrays of scalars stay one leaf, with their element count and size."""
    die = types.strip(ref)
    tag = die["tag"]
    if tag in ("DW_TAG_structure_type", "DW_TAG_union_type"):
        is_union = tag == "DW_TAG_union_type"
        for child in die["children"]:
            member = types.dies[child]
            if member["tag"] != "DW_TAG_member":
                continue
            name = attr_str(member, "DW_AT_name")
            require(name, "anonymous members are not supported at %#x" % child)
            mref = attr_ref(member, "DW_AT_type")
            loc = attr_int(member, "DW_AT_data_member_location") or 0
            mpath = name if not path else path + "." + name
            inner_union = union if not is_union else (union or path)
            bits = attr_int(member, "DW_AT_bit_size")
            if bits is not None:
                if "DW_AT_data_bit_offset" in member["attrs"]:
                    absbit = offset * 8 + attr_int(member, "DW_AT_data_bit_offset")
                else:
                    unit = attr_int(member, "DW_AT_byte_size") or types.size(mref)
                    absbit = (offset + loc) * 8 + unit * 8 - attr_int(member, "DW_AT_bit_offset") - bits
                yield dict(path=mpath, absbit=absbit, bit_size=bits, type=types.name(mref),
                           type_class=types.scalar_class(mref), union=inner_union, enum_ref=mref,
                           parent=dict(type=types.name(die["offset"]), offset=offset, member=name))
                continue
            yield from flatten(types, mref, mpath, offset + loc, inner_union,
                               dict(type=types.name(die["offset"]), offset=offset, member=name))
        return
    if tag == "DW_TAG_array_type":
        eref = attr_ref(die, "DW_AT_type")
        dims = types.dims(die)
        elem = types.strip(eref)
        esize = types.size(eref)
        total = 1
        for d in dims:
            total *= d
        if elem["tag"] in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_array_type"):
            for i in range(total):
                index, rest = [], i
                for d in reversed(dims):
                    index.append(rest % d)
                    rest //= d
                label = path + "".join("[%d]" % k for k in reversed(index))
                yield from flatten(types, eref, label, offset + i * esize, union, parent)
            return
        cls = "char[]" if is_char(types, eref) and len(dims) == 1 else "array"
        yield dict(path=path, absbit=offset * 8, size=total * esize, type=types.name(die["offset"]),
                   type_class=cls, union=union, enum_ref=None, parent=parent,
                   array=dict(elements=total, element_size=esize, element_class=types.scalar_class(eref),
                              element_type=types.name(eref)))
        return
    yield dict(path=path, absbit=offset * 8, size=types.size(ref), type=types.name(ref),
               type_class=types.scalar_class(ref), union=union, enum_ref=ref, parent=parent)


def leaf_key(base, offset, size, bit_offset=None, bit_size=None):
    key = "%08x+0x%x/%d" % (base, offset, size)
    if bit_size is not None:
        key += ".%d.%d" % (bit_offset, bit_size)
    return key


def layout(types, ref, base):
    """Leaves keyed by physical position. Views with the same position share one leaf."""
    leaves, order = {}, []
    for view in flatten(types, ref):
        if "bit_size" in view:
            offset, bit = divmod(view["absbit"], 8)
            size = (bit + view["bit_size"] + 7) // 8
            pos = (offset, size, bit, view["bit_size"])
        else:
            offset = view["absbit"] // 8
            pos = (offset, view["size"], None, None)
        if pos not in leaves:
            leaf = dict(key=leaf_key(base, *pos), offset=pos[0], size=pos[1], bit_offset=pos[2],
                        bit_size=pos[3], views=[])
            if view.get("array"):
                leaf["array"] = view["array"]
            if view["type_class"] == "enum":
                leaf["enum"] = types.enumerators(view["enum_ref"])
            leaves[pos] = leaf
            order.append(pos)
        leaves[pos]["views"].append(dict(path=view["path"], type=view["type"], type_class=view["type_class"],
                                         union=view["union"]))
        if pos[3] is not None:
            leaves[pos]["parent"] = view["parent"]
    result = [leaves[pos] for pos in sorted(order, key=lambda p: (p[0], p[2] or 0, -p[1]))]
    return result


def padding(leaves, size):
    covered = bytearray(size)
    for leaf in leaves:
        covered[leaf["offset"]:leaf["offset"] + leaf["size"]] = b"\1" * leaf["size"]
    gaps, start = [], None
    for i, used in enumerate(covered + b"\1"):
        if not used and start is None:
            start = i
        elif used and start is not None:
            gaps.append([start, i - start])
            start = None
    return gaps


# Values.

def decode_scalar(cls, raw):
    if cls == "bool" or cls.startswith("u") or cls in ("enum", "str", "fnptr", "ptr"):
        return int.from_bytes(raw, "little")
    if cls.startswith("s"):
        return int.from_bytes(raw, "little", signed=True)
    if cls == "f32":
        return struct.unpack("<f", raw)[0]
    if cls == "f64":
        return struct.unpack("<d", raw)[0]
    raise OracleError("cannot decode %s" % cls)


class Targets:
    def __init__(self, elf):
        self.elf = elf
        self.functions = {s["value"]: s["name"] for s in elf.symbols if s["type"] == 2 and s["value"]}
        self.objects = [s for s in elf.symbols if s["type"] == 1 and s["size"]]
        self.rodata = elf.section(".rodata")

    def resolve(self, cls, address):
        if address == 0:
            return None
        if address in self.functions:
            return {"function": self.functions[address]}
        for sym in self.objects:
            if sym["value"] <= address < sym["value"] + sym["size"]:
                return {"object": sym["name"], "offset": address - sym["value"]}
        ro = self.rodata
        if cls == "str" and ro and ro["addr"] <= address < ro["addr"] + ro["size"]:
            start = ro["offset"] + address - ro["addr"]
            end = self.elf.data.index(b"\0", start)
            return {"string": self.elf.data[start:end].decode("utf-8", "replace")}
        return {"unknown": "%x" % address}


def leaf_value(leaf, raw, targets):
    """Set value (and target, for pointers) on a leaf from the instance bytes."""
    view = leaf["views"][0]
    chunk = raw[leaf["offset"]:leaf["offset"] + leaf["size"]]
    if leaf["bit_size"] is not None:
        leaf["value"] = (int.from_bytes(chunk, "little") >> leaf["bit_offset"]) & ((1 << leaf["bit_size"]) - 1)
        return
    cls = view["type_class"]
    if cls == "char[]":
        leaf["value"] = chunk.split(b"\0", 1)[0].decode("utf-8", "replace")
        leaf["hex"] = chunk.hex()
        return
    if cls == "array":
        arr = leaf["array"]
        step, ecls = arr["element_size"], arr["element_class"]
        values = [decode_scalar(ecls, chunk[i:i + step]) for i in range(0, len(chunk), step)]
        leaf["value"] = values
        if ecls in ("str", "fnptr", "ptr"):
            leaf["target"] = [targets.resolve(ecls, v) for v in values]
        return
    leaf["value"] = decode_scalar(cls, chunk)
    if cls in ("str", "fnptr", "ptr"):
        leaf["target"] = targets.resolve(cls, leaf["value"])
    if cls == "enum":
        names = [n for n, v in leaf["enum"].items() if v == leaf["value"]]
        leaf["enum_name"] = names[0] if names else None


def check_intent(glob, intended):
    """Compare decoded values with the generator's intended values. Returns the count checked."""
    by_path = {}
    for leaf in glob["leaves"]:
        for view in leaf["views"]:
            by_path[view["path"]] = leaf
    for path, want in intended.items():
        leaf = by_path.get(path)
        require(leaf is not None, "%s: intended leaf %s is missing from DWARF" % (glob["name"], path))
        cls = leaf["views"][0]["type_class"]
        if cls in ("str", "fnptr"):
            got = leaf["target"]
        elif cls == "array" and leaf["array"]["element_class"] in ("str", "fnptr"):
            got = leaf["target"]
        else:
            got = leaf["value"]
        require(got == want, "%s.%s: decoded %r, intended %r" % (glob["name"], path, got, want))
    extra = [p for p, leaf in by_path.items() if p not in intended
             and not any(v["path"] == p and v["union"] for v in leaf["views"])]
    require(not extra, "%s: leaves with no intended value: %s" % (glob["name"], extra[:5]))
    return len(intended)


# Compiler probe: offsetof, sizeof and bitfield positions as the compiler itself lays them out.

def probe(build, globs, cc):
    lines = ['#include <stddef.h>', '#include "gs_config.h"', ""]
    offsets, sizes, expected, bitfields = [], [], [], []
    for glob in globs:
        array = glob["type"].endswith("]")
        elem = glob["type"].split("[")[0].replace("const ", "").strip()
        for leaf in glob["leaves"]:
            for view in leaf["views"]:
                if leaf["bit_size"] is not None:
                    parent = leaf["parent"]
                    bitfields.append((parent["type"], view["path"].rsplit(".", 1)[-1], leaf, parent["offset"]))
                    continue
                path = view["path"]
                if array:
                    index, rest = re.match(r"\[(\d+)\]\.?(.*)", path).groups()
                    off = "%s * sizeof(%s) + offsetof(%s, %s)" % (index, elem, elem, rest)
                    size = "sizeof(((%s *)0)->%s)" % (elem, rest)
                else:
                    off = "offsetof(%s, %s)" % (glob["type"], path)
                    size = "sizeof(((%s *)0)->%s)" % (glob["type"], path)
                offsets.append(off)
                sizes.append(size)
                expected.append((glob["name"], path, leaf["offset"], leaf["size"]))
    lines.append("const unsigned long gs_probe_off[] = {\n  %s\n};" % ",\n  ".join(offsets))
    lines.append("const unsigned long gs_probe_size[] = {\n  %s\n};" % ",\n  ".join(sizes))
    seen = {}
    for parent_type, member, leaf, parent_offset in bitfields:
        if (parent_type, member) in seen:
            continue
        name = "gs_probe_bf_%d" % len(seen)
        seen[(parent_type, member)] = name
        lines.append("const %s %s = { .%s = %d };" % (parent_type, name, member, (1 << leaf["bit_size"]) - 1))
    work = Path(build) / "probe"
    work.mkdir(exist_ok=True)
    (work / "gs_probe.c").write_bytes(("\n".join(lines) + "\n").encode())
    subprocess.run([cc, "-std=gnu11", "-O0", "-I../src", "-c", "gs_probe.c", "-o", "gs_probe.o"], cwd=work,
                   check=True, timeout=300)
    obj = Elf(work / "gs_probe.o")
    got_off = obj.symbol_bytes("gs_probe_off")
    got_size = obj.symbol_bytes("gs_probe_size")
    for i, (gname, path, offset, size) in enumerate(expected):
        off = struct.unpack_from("<Q", got_off, 8 * i)[0]
        sz = struct.unpack_from("<Q", got_size, 8 * i)[0]
        require((off, sz) == (offset, size),
                "%s.%s: DWARF gives offset %d size %d, compiler gives %d %d" % (gname, path, offset, size, off, sz))
    for parent_type, member, leaf, parent_offset in bitfields:
        raw = int.from_bytes(obj.symbol_bytes(seen[(parent_type, member)]), "little")
        require(raw, "bitfield probe %s.%s is empty" % (parent_type, member))
        low = (raw & -raw).bit_length() - 1
        width = bin(raw).count("1")
        absbit = leaf["offset"] * 8 + leaf["bit_offset"]
        require((parent_offset * 8 + low, width) == (absbit, leaf["bit_size"]),
                "%s.%s: DWARF bit %d width %d, compiler bit %d width %d"
                % (parent_type, member, absbit, leaf["bit_size"], parent_offset * 8 + low, width))
    return {"offsets": len(expected), "bitfields": len(bitfields)}


# GIMPLE cross-check of the access key.

# Newer GCC prints the return type before the name; older GCC prints the name alone.
FUNC_HEAD = re.compile(r"^(?:\S.*?[\s*])?([A-Za-z_]\w*) \(((?:[^()]|\([^()]*\))*)\)$")
NAME = r"[A-Za-z_]\w*(?:\.\d\w*)*"
REF = re.compile(r"(?<![\w.])(&?)(\*?)(%s)((?:(?:->|\.)[A-Za-z_]\w*|\[[^\]]*\])*)" % NAME)
CALL = re.compile(r"^(?:(%s) = )?([A-Za-z_]\w*) \((.*)\);$" % NAME)


def gimple_functions(text):
    """Split a GIMPLE dump into {name: (params, statements)}."""
    functions, lines = {}, text.splitlines()
    i = 0
    while i < len(lines):
        head = FUNC_HEAD.match(lines[i])
        if head and i + 1 < len(lines) and lines[i + 1] == "{":
            params = [p.strip().replace("*", " ").split()[-1] for p in head[2].split(",") if p.strip()]
            body, depth, i = [], 0, i + 1
            while i < len(lines):
                line = lines[i]
                depth += line.count("{") - line.count("}") if line.strip() in ("{", "}") else 0
                if line.strip().endswith(";"):
                    body.append(line.strip())
                if depth == 0:
                    break
                i += 1
            functions[head[1]] = (params, body)
        i += 1
    return functions


def normal_path(prefix, selectors=""):
    """Join a bound prefix and GIMPLE selectors into a dotted path; variable indexes become [*]."""
    path = (prefix + selectors.replace("->", ".")).lstrip(".")
    return re.sub(r"\[([^\]]*)\]", lambda m: "[%s]" % (m[1] if m[1].isdigit() else "*"), path)


def gimple_accesses(functions, instances, pointer_globals):
    """Accesses per (function, global, raw path, method) with flags r, w and a."""
    params = {}   # (function, index) -> set of bindings
    returns = {}  # function -> set of bindings

    def scan(fname, record):
        names, body = functions[fname]
        bound = {}
        for i, name in enumerate(names):
            if (fname, i) in params:
                bound[name] = set(params[(fname, i)])
        hits = []

        def refs(text, side):
            for amp, star, base, sel in REF.findall(text):
                if base in instances:
                    targets = {(base, "", "direct")}
                elif base in bound:
                    if not (star or sel.startswith("->")) and not amp:
                        continue
                    targets = bound[base]
                else:
                    continue
                for glob, prefix, method in targets:
                    path = normal_path(prefix, sel)
                    flag = "a" if amp else ("w" if side == "lhs" else "r")
                    if base in instances and not sel and not amp:
                        continue
                    hits.append((glob, path, method, flag))

        def binding(expr):
            expr = expr.strip()
            match = re.fullmatch(r"&(%s)((?:(?:->|\.)[A-Za-z_]\w*|\[[^\]]*\])*)" % NAME, expr)
            if match and match[1] in instances:
                return {(match[1], normal_path(match[2]), "direct")}
            if match and match[1] in bound:
                return {(g, normal_path(p, match[2]), m) for g, p, m in bound[match[1]]}
            if expr in pointer_globals:
                return {pointer_globals[expr] + ("global_ptr",)}
            if expr in bound:
                return set(bound[expr])
            arith = re.fullmatch(r"(%s) [+-] \S+" % NAME, expr)
            if arith and arith[1] in bound:
                return set(bound[arith[1]])
            return set()

        for stmt in body:
            call = CALL.match(stmt)
            if stmt.startswith("return "):
                value = binding(stmt[7:-1])
                if value:
                    returns.setdefault(fname, set()).update(value)
                refs(stmt[7:-1], "rhs")
                continue
            if call and call[2] != "MEM":
                args = [a.strip() for a in call[3].split(",")] if call[3].strip() else []
                for index, arg in enumerate(args):
                    value = binding(arg)
                    if value and call[2] in functions:
                        kind = {(g, p, "param" if not p else "field_addr") for g, p, _ in value}
                        params.setdefault((call[2], index), set()).update(kind)
                    refs(arg, "rhs")
                if call[1]:
                    got = {(g, p, "getter") for g, p, _ in returns.get(call[2], ())}
                    if got:
                        bound[call[1]] = got
                continue
            if " = " in stmt:
                lhs, rhs = stmt[:-1].split(" = ", 1)
                value = binding(rhs)
                if value and REF.fullmatch(lhs) and not lhs.startswith("*") and "->" not in lhs:
                    bound[lhs] = value
                refs(lhs, "lhs")
                refs(rhs, "rhs")
                continue
            refs(stmt, "rhs")
        if record:
            return hits
        return None

    for _ in range(8):
        before = (repr(sorted((k, sorted(v)) for k, v in params.items())),
                  repr(sorted((k, sorted(v)) for k, v in returns.items())))
        for fname in functions:
            scan(fname, False)
        after = (repr(sorted((k, sorted(v)) for k, v in params.items())),
                 repr(sorted((k, sorted(v)) for k, v in returns.items())))
        if before == after:
            break
    result = {}
    for fname in functions:
        for glob, path, method, flag in scan(fname, True):
            result.setdefault((fname, glob, path, method), set()).add(flag)
    return result


def leaf_path(glob, path):
    """Map a source path to its leaf: a path inside a scalar array maps to the array leaf."""
    if path == "":
        return ""
    paths = glob["paths"]
    probe_path = path
    while probe_path not in paths:
        trimmed = re.sub(r"\[[^\]]*\]$", "", probe_path)
        require(trimmed != probe_path, "%s: no leaf for path %s" % (glob["name"], path))
        probe_path = trimmed
    return probe_path


def generalize(path):
    return re.sub(r"\[\d+\]", "[*]", path)


def check_key(key_rows, gimple, globs):
    by_name = {g["name"]: g for g in globs}
    derived = {}
    for (fname, gname, path, method), flags in gimple.items():
        glob = by_name[gname]
        target = path if "[*]" in path else leaf_path(glob, path)
        if "[*]" in path:
            require(any(generalize(p) == path for p in glob["paths"]) or path in glob["paths"],
                    "%s: no leaf matches %s" % (gname, path))
        derived.setdefault((fname, gname, target, method), set()).update(flags)
    expected = {}
    for row in key_rows:
        fname, gname, path, kind, method = row
        require(kind in KINDS and method in METHODS, "bad key row %r" % (row,))
        expected.setdefault((fname, gname, path, method), set()).update(FLAGS[kind])
    missing = sorted(set(expected) - set(derived))
    extra = sorted(set(derived) - set(expected))
    differ = sorted(k for k in set(expected) & set(derived) if expected[k] != derived[k])
    require(not (missing or extra or differ),
            "access key and GIMPLE disagree: missing %s, extra %s, flags %s"
            % (missing, extra, [(k, sorted(expected[k]), sorted(derived[k])) for k in differ]))
    return len(expected)


# Oracle assembly.

def find_variable(types, name):
    for die in types.dies.values():
        if die["tag"] != "DW_TAG_variable" or "DW_AT_location" not in die["attrs"]:
            continue
        spec = attr_ref(die, "DW_AT_specification")
        source = types.dies[spec] if spec is not None else die
        if attr_str(source, "DW_AT_name") == name:
            return die, attr_ref(source, "DW_AT_type")
    raise OracleError("no DWARF definition of %s" % name)


def instance(elf, types, targets, name):
    die, ref = find_variable(types, name)
    sym = elf.symbol(name, kind=1)
    sec = elf.sections[sym["shndx"]]
    loc = re.search(r"DW_OP_addr: ([0-9a-f]+)", die["attrs"]["DW_AT_location"])
    require(loc and int(loc[1], 16) == sym["value"], "%s: DWARF address differs from the symbol" % name)
    require(types.size(ref) == sym["size"], "%s: DWARF size differs from the symbol size" % name)
    leaves = layout(types, ref, sym["value"])
    bss = sec["type"] == 8
    raw = elf.read(sym["value"], sym["size"])
    for leaf in leaves:
        leaf_value(leaf, raw, targets)
    glob = dict(name=name, address="%08x" % sym["value"], size=sym["size"], section=sec["name"], bss=bss,
                type=types.name(ref), leaf_count=len(leaves), view_count=sum(len(x["views"]) for x in leaves),
                bytes_sha256=None if bss else hashlib.sha256(raw).hexdigest(),
                padding=padding(leaves, sym["size"]), leaves=leaves)
    glob["paths"] = {v["path"] for leaf in leaves for v in leaf["views"]}
    return glob


def pointer_globals(elf, globs):
    """Pointer-sized data globals whose initial value points at the start of a fixture global."""
    starts = {int(g["address"], 16): g["name"] for g in globs}
    result = {}
    for sym in elf.symbols:
        if sym["type"] == 1 and sym["size"] == 8 and sym["name"] not in starts.values():
            value = int.from_bytes(elf.read(sym["value"], 8), "little")
            if value in starts:
                result[sym["name"]] = (starts[value], "")
    return result


def leaves_at(glob, rel):
    """Keys of the leaves that hold byte rel of a global."""
    return [leaf["key"] for leaf in glob["leaves"] if leaf["offset"] <= rel < leaf["offset"] + leaf["size"]]


def glob_at(globs, addr):
    for glob in globs:
        base = int(glob["address"], 16)
        if base <= addr < base + glob["size"]:
            return glob, addr - base
    return None, None


def data_references(elf, globs):
    """Other data globals whose pointer-sized initial value points into a fixture global."""
    names = {g["name"] for g in globs}
    refs = []
    for sym in sorted(elf.symbols, key=lambda s: s["name"]):
        if sym["type"] != 1 or sym["size"] != 8 or sym["name"] in names:
            continue
        glob, rel = glob_at(globs, int.from_bytes(elf.read(sym["value"], 8), "little"))
        if glob is None:
            continue
        keys = [leaf_key(int(glob["address"], 16), 0, glob["size"])] if rel == 0 else leaves_at(glob, rel)
        path = "" if rel == 0 else next(v["path"] for leaf in glob["leaves"] if leaf["key"] == keys[0]
                                        for v in leaf["views"])
        refs.append({"function": None, "from": sym["name"], "global": glob["name"], "offset": rel,
                     "path": path, "kind": "addr", "keys": keys})
    return refs


# Expected noise: addresses inside a fixture global that a function's machine code uses without
# accessing that field. At -O2 a loop's end bound is the address just past the array, which is the
# next field. Found with objdump, so it tracks the compiler.

DISASM_FUNC = re.compile(r"^([0-9a-f]+) <([^>]+)>:$")
DISASM_INSN = re.compile(r"^\s*([0-9a-f]+):\s+(\S.*)$")
COMMENT_ADDR = re.compile(r"#\s*([0-9a-f]+)\s*<")
OPERAND_ADDR = re.compile(r"0x([0-9a-f]+)(\(%rip\))?")


def disassemble(binary, objdump="objdump"):
    proc = subprocess.run([objdump, "-d", "--no-show-raw-insn", str(binary)], capture_output=True, text=True,
                          timeout=300, check=True)
    functions, current = {}, None
    for line in proc.stdout.splitlines():
        head = DISASM_FUNC.match(line)
        if head:
            current = functions.setdefault(head[2], [])
            continue
        insn = DISASM_INSN.match(line)
        if insn and current is not None:
            current.append(" ".join(insn[2].split()))
    return functions


def insn_addresses(text):
    operands, _, comment = text.partition("#")
    found = {int(m[1], 16) for m in OPERAND_ADDR.finditer(operands) if not m[2]}
    found |= {int(m[1], 16) for m in COMMENT_ADDR.finditer("#" + comment)}
    return found


def expected_noise(disasm, globs, rows):
    by_name = {g["name"]: g for g in globs}
    accessed, roots = {}, set()
    for row in rows:
        if row["path"] == "":
            roots.add((row["function"], row["global"]))
        accessed.setdefault((row["function"], row["global"]), set()).update(row["keys"])
    noise = {}
    for fname in sorted({row["function"] for row in rows}):
        for text in disasm.get(fname, []):
            for addr in sorted(insn_addresses(text)):
                glob, rel = glob_at(globs, addr)
                if glob is None or (fname, glob["name"]) in roots:
                    continue
                keys = leaves_at(by_name[glob["name"]], rel)
                if set(keys) & accessed.get((fname, glob["name"]), set()):
                    continue
                noise.setdefault((fname, glob["name"], rel), {
                    "function": fname, "global": glob["name"], "offset": rel, "keys": keys, "instruction": text})
    return [noise[k] for k in sorted(noise)]


def accesses(key_rows, globs, functions):
    by_name = {g["name"]: g for g in globs}
    rows = []
    for fname, gname, path, kind, method in key_rows:
        glob = by_name[gname]
        base = int(glob["address"], 16)
        if path == "":
            keys = [leaf_key(base, 0, glob["size"])]
        else:
            keys = [leaf["key"] for leaf in glob["leaves"]
                    if any((generalize(v["path"]) if "[*]" in path else v["path"]) == path for v in leaf["views"])]
        require(keys, "%s: key path %s has no leaf" % (gname, path))
        bitfield = path != "" and any(leaf["bit_size"] is not None and leaf["key"] in keys for leaf in glob["leaves"])
        rows.append({"function": fname, "entry": functions[fname], "global": gname, "path": path,
                     "kind": kind, "method": method, "indexed": "[*]" in path, "bitfield": bitfield,
                     "keys": keys})
    return rows


def derive(build, variant, cc, readelf="readelf", objdump="objdump"):
    build = Path(build)
    binary = build / ("gsfix-" + variant)
    elf = Elf(binary)
    require(elf.machine == 62 and elf.type == 2, "expected a non-PIE x86-64 executable (ET_EXEC)")
    types = Types(read_dies(binary, readelf))
    targets = Targets(elf)
    globs = [instance(elf, types, targets, name) for name in INSTANCES]
    intended = json.loads((build / "src/intent.json").read_bytes())
    checks = {"intent_values": sum(check_intent(g, intended[g["name"]]) for g in globs)}
    checks.update({"probe_" + k: v for k, v in probe(build, globs, cc).items()})
    key = json.loads((HERE / "access_key.json").read_bytes())
    require(key["columns"] == ["function", "global", "path", "kind", "method"], "unexpected key columns")
    texts = "\n".join(p.read_text() for p in sorted((build / "gimple").glob("*gimple")))
    functions = gimple_functions(texts)
    require({"gs_apply", "main"} <= set(functions), "GIMPLE dump not found or not parsed")
    gimple = gimple_accesses(functions, set(INSTANCES), pointer_globals(elf, globs))
    checks["key_rows"] = check_key(key["rows"], gimple, globs)
    entries = {s["name"]: "%08x" % s["value"] for s in elf.symbols if s["type"] == 2 and s["value"]}
    for fname in {row[0] for row in key["rows"]}:
        require(fname in entries, "%s: keyed function missing from %s" % (fname, binary.name))
    record = json.loads((build / "build.json").read_bytes())
    for glob in globs:
        glob.pop("paths")
    rows = accesses(key["rows"], globs, entries)
    return {
        "format": "gs-oracle/2",
        "binary": binary.name,
        "sha256": record["binaries"][binary.name],
        "build": dict({k: record[k] for k in ("cc_version", "ld_version", "flags", "machine")},
                      objdump_version=first_line([objdump, "--version"])),
        "level": record["variants"][variant],
        "instances": list(INSTANCES),
        "fixture_functions": sorted({row[0] for row in key["rows"]} | {n for n in entries if n.startswith("gs_cb_")}),
        "functions": entries,
        "globals": globs,
        "accesses": rows,
        "expected_noise": expected_noise(disassemble(binary, objdump), globs, rows),
        "data_references": data_references(elf, globs),
        "checks": checks,
    }


def first_line(command):
    proc = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
    lines = proc.stdout.splitlines()
    return lines[0].strip() if lines else None


def comparable(oracle):
    """Layout and values without addresses, for comparing builds."""
    result = []
    for glob in oracle["globals"]:
        leaves = []
        for leaf in glob["leaves"]:
            item = {k: v for k, v in leaf.items() if k not in ("key", "value", "target", "hex")}
            leaves.append(item)
        result.append((glob["name"], glob["size"], glob["type"], glob["padding"], leaves))
    return result


def build_oracles(build, readelf="readelf", objdump="objdump"):
    build = Path(build)
    record = json.loads((build / "build.json").read_bytes())
    oracles = {variant: derive(build, variant, record["cc"], readelf, objdump) for variant in record["variants"]}
    names = list(oracles)
    for other in names[1:]:
        require(comparable(oracles[names[0]]) == comparable(oracles[other]),
                "layouts differ between %s and %s" % (names[0], other))
    full, stripped = Elf(build / "gsfix-o2"), Elf(build / "gsfix-o2.strip")
    require(full.loaded() == stripped.loaded(), "the stripped copy does not match the -O2 build")
    require(not stripped.symbols and not stripped.section(".debug_info"), "the stripped copy kept symbols")
    # The copy with symbols and no DWARF: same loaded bytes, and each global keeps its sized symbol.
    sym = Elf(build / "gsfix-o2.sym")
    require(full.loaded() == sym.loaded(), "the copy without DWARF does not match the -O2 build")
    require(not sym.section(".debug_info"), "the copy without DWARF kept .debug_info")
    for glob in oracles["o2"]["globals"]:
        found = sym.symbol(glob["name"], kind=1)
        require((found["value"], found["size"]) == (int(glob["address"], 16), glob["size"]),
                "%s: the copy without DWARF has a different symbol extent" % glob["name"])
    oracles["o2"]["also"] = {name: record["binaries"][name] for name in ("gsfix-o2.strip", "gsfix-o2.sym")}
    for variant, oracle in oracles.items():
        path = build / ("oracle-%s.json" % variant)
        path.write_bytes((json.dumps(oracle, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return oracles


def main():
    parser = argparse.ArgumentParser(description="Derive the oracle for a finished fixture build.")
    parser.add_argument("build", help="directory written by build.py")
    parser.add_argument("--readelf", default="readelf")
    parser.add_argument("--objdump", default="objdump")
    args = parser.parse_args()
    try:
        oracles = build_oracles(args.build, args.readelf, args.objdump)
    except OracleError as error:
        raise SystemExit("oracle check failed: %s" % error)
    for variant, oracle in sorted(oracles.items()):
        print(json.dumps({"variant": variant, "binary": oracle["binary"], "checks": oracle["checks"],
                          "leaves": {g["name"]: g["leaf_count"] for g in oracle["globals"]},
                          "accesses": len(oracle["accesses"])}))


if __name__ == "__main__":
    main()
