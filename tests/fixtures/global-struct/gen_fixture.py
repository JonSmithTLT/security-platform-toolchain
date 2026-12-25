#!/usr/bin/env python3
"""Generate the synthetic global-struct fixture sources.

Standard library only. The output depends only on this file: values come from SHA-256 of the
field path, never from a random generator, so every host writes the same bytes.

Writes gs_config.h, gs_config_data.c and intent.json into the output directory.
"""

import argparse
import hashlib
import json
from pathlib import Path

INTS = {
    "u8": ("uint8_t", 8, False), "u16": ("uint16_t", 16, False),
    "u32": ("uint32_t", 32, False), "u64": ("uint64_t", 64, False),
    "s8": ("int8_t", 8, True), "s16": ("int16_t", 16, True),
    "s32": ("int32_t", 32, True), "s64": ("int64_t", 64, True),
}
LEVELS = (("GS_LEVEL_OFF", 0), ("GS_LEVEL_LOW", 3), ("GS_LEVEL_MID", 7), ("GS_LEVEL_HIGH", 12))
CALLBACKS = 16
COUNTS = {
    "GS_PEERS": 8, "GS_CHANNELS": 64, "GS_NAMES": 16, "GS_HOOKS": 4, "GS_RULES": 512,
    "GS_SUBS": 24, "GS_SUB_TYPES": 16, "GS_BLOB": 28672, "GS_CMDS": 24, "GS_COUNTERS": 8,
}

# A member is (name, spec). Specs:
#   ("int", key) ("bool",) ("enum",) ("f32",) ("f64",) ("text", n) ("str",) ("hook",)
#   ("bits", key, width) ("array", elem_spec, n) ("struct", name) ("structs", name, n) ("union", name)
FIXED_TYPES = {
    "gs_limits": [
        ("lo8", ("int", "s8")), ("lo16", ("int", "s16")), ("lo32", ("int", "s32")),
        ("lo64", ("int", "s64")), ("hi", ("int", "u64")),
    ],
    "gs_endpoint": [
        ("host", ("text", 40)), ("port", ("int", "u16")),
        ("proto", ("bits", "u8", 3)), ("secure", ("bits", "u8", 1)), ("retries", ("bits", "u8", 4)),
        ("timeout_ms", ("int", "u32")), ("label", ("str",)),
    ],
    "gs_channel": [
        ("level", ("enum",)),
        ("enabled", ("bits", "u32", 1)), ("mode", ("bits", "u32", 3)),
        ("weight", ("bits", "u32", 5)), ("quota", ("bits", "u32", 23)),
        ("limits", ("struct", "gs_limits")), ("on_event", ("hook",)),
    ],
    "gs_addr_hdr": [("family", ("int", "u16")), ("port", ("int", "u16")), ("scope", ("int", "u32"))],
    "gs_rule": [
        ("id", ("int", "u32")), ("action", ("int", "u16")), ("prio", ("int", "u8")),
        ("flags", ("int", "u8")), ("weight", ("int", "s32")), ("ratio", ("f32",)),
        ("tag", ("text", 12)), ("note", ("str",)), ("range", ("array", ("int", "s16"), 4)),
        ("mask", ("int", "u64")), ("scale", ("f64",)),
    ],
    "gs_net": [
        ("primary", ("struct", "gs_endpoint")), ("backup", ("struct", "gs_endpoint")),
        ("peers", ("structs", "gs_endpoint", "GS_PEERS")), ("bind_addr", ("union", "gs_addr")),
        ("mtu", ("int", "u16")), ("ipv6", ("bool",)),
    ],
    "gs_cmd": [
        ("name", ("str",)), ("code", ("int", "u16")), ("argc_min", ("bits", "u8", 4)),
        ("argc_max", ("bits", "u8", 4)), ("fn", ("hook",)), ("flags", ("int", "u32")),
    ],
    "gs_module_state": [
        ("generation", ("int", "u32")), ("active_channel", ("int", "u16")),
        ("dirty", ("bits", "u8", 1)), ("phase", ("bits", "u8", 3)), ("last_cmd", ("text", 16)),
        ("status", ("str",)), ("window", ("struct", "gs_limits")),
        ("counters", ("array", ("int", "u64"), "GS_COUNTERS")),
    ],
}
UNIONS = {"gs_addr": [("v4", ("int", "u32")), ("v6", ("array", ("int", "u8"), 16)),
                      ("hdr", ("struct", "gs_addr_hdr"))]}
UNION_INIT = {"gs_addr": "v6"}
SUB_KINDS = ("u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64", "bool", "enum", "f32", "f64",
             "text", "str", "hook", "u16x3", "limits", "bits")


def digest(*parts):
    return int.from_bytes(hashlib.sha256("|".join(map(str, parts)).encode()).digest()[:8], "little")


def count(n):
    return COUNTS[n] if isinstance(n, str) else n


def sub_types():
    types = {}
    for t in range(COUNTS["GS_SUB_TYPES"]):
        members = [("id", ("int", "u32"))]
        for i in range(9 + digest("type", t) % 14):
            kind = SUB_KINDS[digest("type", t, i) % len(SUB_KINDS)]
            name = "f%02d_%s" % (i, kind)
            if kind in INTS:
                members.append((name, ("int", kind)))
            elif kind == "text":
                members.append((name, ("text", 8 + digest("len", t, i) % 24)))
            elif kind == "u16x3":
                members.append((name, ("array", ("int", "u16"), 3)))
            elif kind == "limits":
                members.append((name, ("struct", "gs_limits")))
            elif kind == "bits":
                members += [(name + "_a", ("bits", "u32", 2)), (name + "_b", ("bits", "u32", 5)),
                            (name + "_c", ("bits", "u32", 9))]
            else:
                members.append((name, (kind,)))
        types["gs_sub_%02d" % t] = members
    return types


def big_config(subs):
    members = [
        ("magic", ("int", "u32")), ("version", ("int", "u16")), ("flags", ("int", "u8")),
        ("net", ("struct", "gs_net")), ("channels", ("structs", "gs_channel", "GS_CHANNELS")),
        ("banner", ("text", 96)), ("names", ("array", ("str",), "GS_NAMES")),
        ("hooks", ("array", ("hook",), "GS_HOOKS")), ("rules", ("structs", "gs_rule", "GS_RULES")),
    ]
    for k in range(COUNTS["GS_SUBS"]):
        members.append(("sub_%02d" % k, ("struct", sorted(subs)[(k * 5) % len(subs)])))
    members += [("blob", ("array", ("int", "u8"), "GS_BLOB")), ("maint_epoch", ("int", "u32")),
                ("tail_marker", ("int", "u32"))]
    return members


class Model:
    def __init__(self):
        self.structs = dict(FIXED_TYPES)
        subs = sub_types()
        self.structs.update(subs)
        self.structs["gs_big_config"] = big_config(subs)
        self.unions = UNIONS

    # Values. Each instance and path gives a distinct value; about one in eleven is left zero.
    def value(self, spec, key):
        n = digest(key)
        kind = spec[0]
        if kind in ("int", "bits"):
            _, bits, signed = INTS[spec[1]]
            if kind == "bits":
                bits, signed = spec[2], False
            if n % 11 == 0:
                return 0
            if signed:
                magnitude = 1 + (n >> 8) % ((1 << (bits - 1)) - 1)
                return -magnitude if n & 0x10 else magnitude
            return 1 + (n >> 8) % ((1 << bits) - 1)
        if kind == "bool":
            return n % 2
        if kind == "enum":
            return LEVELS[n % 4][1]
        if kind == "f32":
            return (n % 100000) / 8.0
        if kind == "f64":
            return (n % 1000000000) / 16.0
        if kind == "text":
            return "" if n % 11 == 0 else key.split(".", 1)[1][-(spec[1] - 1):]
        if kind == "str":
            return None if n % 13 == 0 else {"string": "s:" + key}
        if kind == "hook":
            return None if n % 17 == 0 else {"function": "gs_cb_%02d" % (n % CALLBACKS)}
        raise ValueError(spec)

    def blob_value(self, index):
        return (index * 37 + 11) & 0xFF if index < 256 else 0

    # Leaves: (path, value) in declaration order. Union members other than the initialised one
    # are views of the same bytes and are left to the oracle.
    def leaves(self, spec, path, inst, zero=False):
        kind = spec[0]
        if kind == "struct":
            for name, sub in self.structs[spec[1]]:
                yield from self.leaves(sub, join(path, name), inst, zero)
        elif kind == "structs":
            for i in range(count(spec[2])):
                yield from self.leaves(("struct", spec[1]), "%s[%d]" % (path, i), inst, zero)
        elif kind == "union":
            name = UNION_INIT[spec[1]]
            sub = dict(self.unions[spec[1]])[name]
            yield from self.leaves(sub, join(path, name), inst, zero)
        elif kind == "array":
            elem = spec[1]
            n = count(spec[2])
            if zero:
                yield path, [zero_of(elem)] * n
            elif path.endswith("blob"):
                yield path, [self.blob_value(i) for i in range(n)]
            else:
                yield path, [self.value(elem, "%s.%s[%d]" % (inst, path, i)) for i in range(n)]
        else:
            yield path, zero_of(spec) if zero else self.value(spec, inst + "." + path)

    # C source.
    def c_type(self, spec, name):
        kind = spec[0]
        if kind == "int":
            return "%s %s" % (INTS[spec[1]][0], name)
        if kind == "bits":
            return "%s %s : %d" % ("unsigned int" if spec[1] == "u32" else INTS[spec[1]][0], name, spec[2])
        if kind == "array":
            return self.c_type(spec[1], "%s[%s]" % (name, spec[2]))
        simple = {"bool": "bool", "enum": "enum gs_level", "f32": "float", "f64": "double",
                  "str": "const char *", "hook": "gs_hook_fn"}
        if kind in simple:
            sep = "" if simple[kind].endswith("*") else " "
            return simple[kind] + sep + name
        if kind == "text":
            return "char %s[%d]" % (name, spec[1])
        if kind == "struct":
            return "struct %s %s" % (spec[1], name)
        if kind == "structs":
            return "struct %s %s[%s]" % (spec[1], name, spec[2])
        if kind == "union":
            return "union %s %s" % (spec[1], name)
        raise ValueError(spec)

    def literal(self, spec, value):
        kind = spec[0]
        if kind in ("int", "bits"):
            key = spec[1]
            if key.startswith("u"):
                return "%d%s" % (value, "ULL" if key == "u64" else "u")
            return "%d%s" % (value, "LL" if key == "s64" else "")
        if kind in ("bool", "enum"):
            return str(value)
        if kind == "f32":
            return repr(value) + "f"
        if kind == "f64":
            return repr(value)
        if kind == "text":
            return '"%s"' % value
        if kind == "str":
            return "0" if value is None else '"%s"' % value["string"]
        if kind == "hook":
            return "0" if value is None else value["function"]
        raise ValueError(spec)

    def initializer(self, spec, path, inst, indent):
        kind = spec[0]
        pad = "    " * indent
        if kind == "struct":
            parts = ["%s    .%s = %s" % (pad, name, self.initializer(sub, join(path, name), inst, indent + 1))
                     for name, sub in self.structs[spec[1]]]
            return "{\n" + ",\n".join(parts) + "\n" + pad + "}"
        if kind == "structs":
            parts = ["%s    [%d] = %s" % (pad, i, self.initializer(("struct", spec[1]), "%s[%d]" % (path, i),
                                                                    inst, indent + 1))
                     for i in range(count(spec[2]))]
            return "{\n" + ",\n".join(parts) + "\n" + pad + "}"
        if kind == "union":
            name = UNION_INIT[spec[1]]
            sub = dict(self.unions[spec[1]])[name]
            return "{ .%s = %s }" % (name, self.initializer(sub, join(path, name), inst, indent + 1))
        if kind == "array":
            ((_, values),) = list(self.leaves(spec, path, inst))
            if path.endswith("blob"):
                return "{ " + ", ".join("[%d] = %d" % (i, v) for i, v in enumerate(values) if v) + " }"
            return "{ " + ", ".join(self.literal(spec[1], v) for v in values) + " }"
        return self.literal(spec, self.value(spec, inst + "." + path))


def join(path, name):
    return name if not path else path + "." + name


def zero_of(spec):
    return {"f32": 0.0, "f64": 0.0, "text": "", "str": None, "hook": None}.get(spec[0], 0)


def header(model):
    out = ["/* Generated by gen_fixture.py. Synthetic fixture: every name and value is invented. */",
           "#ifndef GS_CONFIG_H", "#define GS_CONFIG_H", "", "#include <stdbool.h>", "#include <stdint.h>", ""]
    out += ["#define %s %d" % item for item in COUNTS.items()]
    out += ["", "enum gs_level { %s };" % ", ".join("%s = %d" % item for item in LEVELS),
            "typedef int (*gs_hook_fn)(int);", ""]
    order = ["gs_limits", "gs_endpoint", "gs_channel", "gs_addr_hdr", "gs_addr", "gs_rule", "gs_net"]
    order += sorted(k for k in model.structs if k.startswith("gs_sub_"))
    order += ["gs_big_config", "gs_cmd", "gs_module_state"]
    for name in order:
        if name in model.unions:
            out.append("union %s {" % name)
            members = model.unions[name]
        else:
            out.append("struct %s {" % name)
            members = model.structs[name]
        out += ["    %s;" % model.c_type(spec, member) for member, spec in members]
        out += ["};", ""]
    out += ["extern struct gs_big_config g_cfg;", "extern const struct gs_cmd gs_cmds[GS_CMDS];",
            "extern struct gs_module_state g_mod;", ""]
    out += ["int gs_cb_%02d(int x);" % i for i in range(CALLBACKS)]
    out += ["", "#endif", ""]
    return "\n".join(out)


def data_source(model):
    out = ["/* Generated by gen_fixture.py. Synthetic fixture: every name and value is invented. */",
           '#include "gs_config.h"', "",
           "#define GS_KEEP __attribute__((noinline, noclone, noipa, used))", ""]
    for i in range(CALLBACKS):
        out.append("GS_KEEP int gs_cb_%02d(int x) { return x * %d + %d; }" % (i, i + 3, 101 + i * 7))
    out += ["", "struct gs_big_config g_cfg = %s;" % model.initializer(("struct", "gs_big_config"), "", "g_cfg", 0), ""]
    rows = ",\n".join("    [%d] = %s" % (i, model.initializer(("struct", "gs_cmd"), "[%d]" % i, "gs_cmds", 1))
                      for i in range(COUNTS["GS_CMDS"]))
    out += ["const struct gs_cmd gs_cmds[GS_CMDS] = {", rows, "};", ""]
    return "\n".join(out)


def intent(model):
    result = {"g_cfg": dict(model.leaves(("struct", "gs_big_config"), "", "g_cfg"))}
    cmds = {}
    for i in range(COUNTS["GS_CMDS"]):
        cmds.update(model.leaves(("struct", "gs_cmd"), "[%d]" % i, "gs_cmds"))
    result["gs_cmds"] = cmds
    result["g_mod"] = dict(model.leaves(("struct", "gs_module_state"), "", "g_mod", zero=True))
    return result


def generate(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    model = Model()
    files = {"gs_config.h": header(model), "gs_config_data.c": data_source(model)}
    files["intent.json"] = json.dumps(intent(model), indent=1, sort_keys=True) + "\n"
    for name, text in files.items():
        (out / name).write_bytes(text.encode())
    return sorted(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out", help="directory for the generated files")
    args = parser.parse_args()
    for name in generate(args.out):
        print(name)


if __name__ == "__main__":
    main()
