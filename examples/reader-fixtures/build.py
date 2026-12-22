#!/usr/bin/env python3
"""Build the reader fixtures and write their expected answers.

The programs test tools that read struct fields, enums and other types from an analysed program. The answers
never come from such a tool. The key.json files are written by hand, and the compiler checks every row:

- field positions: DWARF against offsetof, sizeof and the bits that a bitfield assignment sets;
- field accesses: GCC's GIMPLE dump of the same sources;
- enum members, sizes and types: DWARF.

Any disagreement stops the build. answers.json holds the keys with the compiler's positions and enum tables.
"""

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREFIX = "/reader-fixtures"
FIELD_PROGRAMS = {"vf": ("fields", "vf_types.h", ("vf_data", "vf_access", "vf_main")),
                  "vt": ("aliases", "vt_types.h", ("vt_access", "vt_main"))}
ENUM_PROGRAMS = {"en": ("en_a", "en_b"), "en-dup": ("d_a", "d_b"), "en-sign": ("s",), "en-switch": ("w",),
                 "en-many": ("many",)}
KINDS = {"DW_TAG_structure_type": "struct", "DW_TAG_union_type": "union", "DW_TAG_enumeration_type": "enum",
         "DW_TAG_typedef": "typedef"}


def load(path, name):
    # Load by path, so nothing is added to sys.path for other importers.
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The DWARF, ELF and GIMPLE readers of the global-struct fixture.
gs = load(HERE.parent / "global-struct-fixture" / "oracle.py", "gs_fixture_oracle")
gs_build = load(HERE.parent / "global-struct-fixture" / "build.py", "gs_fixture_build")
require = gs.require


# Compiling

def run(command, cwd):
    return subprocess.run(command, cwd=cwd, check=True, timeout=600, env=dict(os.environ, LC_ALL="C"),
                          stdout=subprocess.PIPE, text=True).stdout


def compile_program(out, name, units, cc, flags):
    """NAME-o0 and NAME-o2, and the GIMPLE dump that the keys are checked against."""
    for level in ("O0", "O2"):
        objects = []
        for unit in units:
            objects.append("obj/%s-%s-%s.o" % (name, level, unit))
            dump = ["-fdump-tree-gimple=gimple/%s.%s" % (name, unit)] if level == "O0" else []
            run([cc, *flags, "-" + level, *dump, "-c", "src/%s.c" % unit, "-o", objects[-1]], out)
        run([cc, "-" + level, "-no-pie", "-o", "%s-%s" % (name, level.lower()), *objects], out)


# Fields

def read_types(path):
    """The DWARF types of a program. A struct, union or enum with no tag takes the name of its typedef."""
    types = gs.Types(gs.read_dies(path))
    for die in types.dies.values():
        if die["tag"] == "DW_TAG_typedef" and "DW_AT_type" in die["attrs"]:
            target = types.dies[gs.attr_ref(die, "DW_AT_type")]
            if KINDS.get(target["tag"], "typedef") != "typedef":
                target["attrs"].setdefault("DW_AT_name", gs.attr_str(die, "DW_AT_name"))
    return types


def positions(out, name, key, header, cc):
    """{path: position} of every path in the key, from DWARF, checked against the compiler's own arithmetic."""
    types = read_types(out / (name + "-o2"))
    _, ref = gs.find_variable(types, key["global"])
    views = {view["path"]: view for view in gs.flatten(types, ref)}
    found, code = {}, []
    for path in sorted({row["path"] for row in key["accesses"]} | set(key["queries_without_access"])):
        first = path.replace("[*]", "[0]")
        element = re.fullmatch(r"(.*)\[(\d+)\]", first)
        if first in views:
            view = views[first]
            start, bits, kind = view["absbit"], view.get("bit_size") or view["size"] * 8, view["type"]
        else:
            require(element and element[1] in views, "%s: no field %s" % (name, path))
            view = views[element[1]]
            bits, kind = view["array"]["element_size"] * 8, view["array"]["element_type"]
            start = view["absbit"] + int(element[2]) * bits
        parent = view["parent"]
        found[path] = {"offset": start // 8, "size": (start % 8 + bits + 7) // 8, "owner": parent["type"],
                       "owner_offset": parent["offset"], "type": kind}
        if "bit_size" in view:
            found[path].update(bit_offset=start % 8, bit_size=bits)
            code.append("memset(&z, 0, sizeof z); z.%s = -1; show_bits(\"%s\");" % (first, path))
        else:
            code.append('printf("%s %%zu %%zu\\n", offsetof(%s, %s) * 8, sizeof z.%s * 8);'
                        % (path, types.name(ref), first, first))
    program = """#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "%s"
static __typeof__(%s) z;
static __attribute__((unused)) void show_bits(const char *path)
{
    const unsigned char *bytes = (const unsigned char *)&z;
    size_t i, first = 0, count = 0;
    for (i = 0; i < sizeof z * 8; i++)
        if (bytes[i / 8] >> i %% 8 & 1 && !count++)
            first = i;
    printf("%%s %%zu %%zu\\n", path, first, count);
}
int main(void)
{
    %s
    return 0;
}
""" % (header, key["global"], "\n    ".join(code))
    (out / "src" / (name + "_offsets.c")).write_bytes(program.encode())
    run([cc, "-std=gnu11", "-o", "obj/%s-offsets" % name, "src/%s_offsets.c" % name], out)
    for line in run(["obj/%s-offsets" % name], out).splitlines():
        path, start, bits = line.split()
        place = found[path]
        dwarf = (place["offset"] * 8 + place.get("bit_offset", 0), place.get("bit_size", place["size"] * 8))
        require(dwarf == (int(start), int(bits)),
                "%s: %s is at bit %s with %s bits, DWARF says %s with %s" % (name, path, start, bits, *dwarf))
    return found


def gimple(out, name):
    """(unit, GIMPLE text) of every unit of the program that has functions."""
    return [(path.name[len(name) + 1:] + ".c", path.read_text()) for path in sorted((out / "gimple").glob(name + ".*"))]


def check_accesses(out, name, key):
    """The key must list exactly the reads and writes that GIMPLE has on the global."""
    functions = gs.gimple_functions("\n".join(text for _, text in gimple(out, name)))
    for _, body in functions.values():
        # A pointer loaded from a field that holds the global's address: follow it like a global pointer.
        for i in range(len(body) - 1, -1, -1):
            match = re.fullmatch(r"(\S+) = \S+->(\w+);", body[i])
            if match and match[2] in key["pointers"]:
                body.insert(i + 1, "%s = %s;" % (match[1], match[2]))
    expected, copies = {}, {}
    for row in key["accesses"]:
        place = (row["function"], row["path"])
        require(place not in expected, "%s: %s.%s is listed twice" % (name, *place))
        expected[place] = gs.FLAGS[row["kind"]]
        if row["pattern"] == "struct copy":
            copies.setdefault(row["function"], []).append(row["path"])
    actual = {}
    pointers = {pointer: (key["global"], "") for pointer in key["pointers"]}
    for (function, _, path, _), flags in gs.gimple_accesses(functions, {key["global"]}, pointers).items():
        if not flags & {"r", "w"}:
            continue
        element = re.sub(r"\[\d+\]$", "", path)
        inside = [p for p in copies.get(function, []) if path == "" or p.startswith(path + ".")]
        if (function, path) not in expected and (function, element) in expected:
            path = element
        elif inside:
            path = inside[0]
        actual.setdefault((function, path), set()).update(flags & {"r", "w"})
    wrong = sorted("%s.%s" % place for place in expected.keys() | actual.keys()
                   if expected.get(place) != actual.get(place))
    require(not wrong, "%s: the key and GIMPLE disagree on %s" % (name, ", ".join(wrong)))


# Enums and types

def same(value, member, size):
    """VALUE can stand for MEMBER in an enum of SIZE bytes: equal in that width, or sign-extended to a wider one."""
    return any(value % (1 << 8 * w) == member % (1 << 8 * w) and -(1 << 8 * w - 1) <= value < 1 << 8 * w
               for w in (1, 2, 4, 8) if w >= size)


def type_tables(types):
    """Every enum of the program once per distinct definition, and its named types."""
    dies = types.dies
    enums, named = {}, []
    for die in dies.values():
        kind = KINDS.get(die["tag"])
        if not kind or "DW_AT_declaration" in die["attrs"]:
            continue
        name = gs.attr_str(die, "DW_AT_name")
        unit = die
        while unit["parent"] is not None:
            unit = dies[unit["parent"]]
        size = types.size(die["offset"])
        row = {"name": name, "kind": kind, "size": size}
        if kind == "typedef":
            row["target"] = types.name(gs.attr_ref(die, "DW_AT_type"))
        elif kind != "enum":
            row["members"] = {gs.attr_str(dies[c], "DW_AT_name"): types.name(gs.attr_ref(dies[c], "DW_AT_type"))
                              for c in die["children"] if dies[c]["tag"] == "DW_TAG_member"}
        if name and row not in named:
            named.append(row)
        if kind == "enum":
            members = {}
            for member, value in types.enumerators(die["offset"]).items():
                # DWARF gives the bits. DW_ATE_signed says how to read them.
                value %= 1 << 8 * size
                if gs.attr_int(die, "DW_AT_encoding") == 5 and value >> 8 * size - 1:
                    value -= 1 << 8 * size
                members[member] = value
            entry = enums.setdefault((name, size, json.dumps(members)),
                                     {"name": name or "", "size": size, "units": [], "members": members})
            entry["units"].append(Path(gs.attr_str(unit, "DW_AT_name")).name)
    return list(enums.values()), named


def numbers_in(text):
    return {int(n) for n in re.findall(r"(?<![\w.])-?\d+(?![\w.])", text)}


def function_numbers(out, name):
    """{function: (unit, the whole numbers in its GIMPLE)}, case labels included."""
    result = {}
    for unit, text in gimple(out, name):
        lines = text.splitlines()
        current = None
        for line, following in zip(lines, lines[1:] + [""]):
            head = gs.FUNC_HEAD.match(line)
            if head and following == "{":
                current = result.setdefault(head[1], (unit, set()))
            elif current:
                current[1].update(numbers_in(line))
    return result


def check_enums(name, key, enums, named, functions):
    for row in key["values"]:
        found = sorted({"%s.%s" % (e["name"], m) for e in enums for m, v in e["members"].items()
                        if same(int(row["value"], 0), v, e["size"])})
        require(found == sorted(row["names"]), "%s: %s names %s" % (name, row["value"], found))
    for row in key["members"]:
        holders = [e for e in enums if row["member"] in e["members"]]
        found = {e["name"] if len(holders) == 1 else "%s in %s" % (e["name"], ", ".join(e["units"])): e
                 for e in holders}
        require(found.keys() == row["values"].keys() and all(
            same(int(value, 0), found[label]["members"][row["member"]], found[label]["size"])
            for label, value in row["values"].items()), "%s: wrong values for %s" % (name, row["member"]))
    for row in key["uses"]:
        unit, numbers = functions[row["function"]]
        for label in row["names"]:
            enum, member = label.rsplit(".", 1)
            found = [e for e in enums if e["name"] == enum and member in e["members"] and unit in e["units"]]
            require(len(found) == 1 and any(same(n, found[0]["members"][member], found[0]["size"]) for n in numbers),
                    "%s: %s does not use %s" % (name, row["function"], label))
    for row in key["types"]:
        require(any(row.items() <= found.items() for found in named), "%s: no type %s" % (name, row))


# Build

def build(out, cc=None, strip=None, source=HERE):
    """Build into OUT (created, must be empty or absent). Returns the answers."""
    out, source = Path(out).resolve(), Path(source)
    out.mkdir(parents=True, exist_ok=True)
    require(not any(out.iterdir()), "output directory is not empty: %s" % out)
    cc = cc or os.environ.get("CC") or "gcc"
    strip = strip or os.environ.get("STRIP") or "strip"
    machine = gs_build.first_line([cc, "-dumpmachine"]) or ""
    require(machine.startswith("x86_64-") and "linux" in machine, "an x86-64 Linux compiler is required")
    for name in ("src", "obj", "gimple"):
        (out / name).mkdir()
    for folder in ("fields", "aliases", "enums"):
        for path in sorted((source / folder).glob("*.[ch]")):
            shutil.copyfile(path, out / "src" / path.name)
    (out / "src/many.c").write_text(run([sys.executable, str(source / "enums/mkmany.py")], out), newline="\n")
    flags = ["-std=gnu11", "-g", "-gdwarf-4", "-gno-record-gcc-switches", "-fno-common", "-fno-pie",
             "-fdebug-prefix-map=%s=%s" % (out, PREFIX)]
    answers = {"format": "reader-fixtures/1", "cc_version": gs_build.first_line([cc, "--version"]),
               "flags": flags[:-1], "fields": {}, "enums": {}}

    for name, (folder, header, units) in FIELD_PROGRAMS.items():
        key = json.loads((source / folder / "key.json").read_bytes())
        compile_program(out, name, units, cc, flags)
        answers["fields"][name] = dict(key, positions=positions(out, name, key, header, cc))
        check_accesses(out, name, key)
    enum_key = json.loads((source / "enums/key.json").read_bytes())["programs"]
    for name, units in ENUM_PROGRAMS.items():
        compile_program(out, name, units, cc, flags)
        enums, named = type_tables(read_types(out / (name + "-o0")))
        check_enums(name, enum_key[name], enums, named, function_numbers(out, name))
        answers["enums"][name] = dict(enum_key[name], enums=enums)

    # Copies without types: one keeps its symbols, one has none.
    for name in ("vf-o2", "vt-o2", "en-o2"):
        run([strip, "--strip-debug", "-o", name + ".sym", name], out)
        run([strip, "--strip-all", "-o", name + ".strip", name], out)
    answers["programs"] = {}
    for path in sorted(p for p in out.iterdir() if p.is_file()):
        symbols = gs.Elf(path).symbols
        answers["programs"][path.name] = {
            "sha256": gs_build.sha256(path),
            "functions": {s["name"]: "%08x" % s["value"] for s in symbols if s["type"] == 2 and s["value"]},
            "globals": {s["name"]: "%08x" % s["value"] for s in symbols if s["type"] == 1 and s["size"]}}
    (out / "answers.json").write_bytes((json.dumps(answers, indent=1, sort_keys=True) + "\n").encode())
    return answers


def main():
    parser = argparse.ArgumentParser(description="Build the reader fixtures and write answers.json.")
    parser.add_argument("out", help="new or empty build directory")
    parser.add_argument("--cc", help="C compiler (default: $CC or gcc)")
    parser.add_argument("--strip", help="strip program (default: $STRIP or strip)")
    args = parser.parse_args()
    try:
        answers = build(args.out, args.cc, args.strip)
    except gs.OracleError as error:
        raise SystemExit("reader fixtures: %s" % error)
    print(json.dumps({"cc_version": answers["cc_version"], "programs": sorted(answers["programs"])}, indent=1))


if __name__ == "__main__":
    main()
