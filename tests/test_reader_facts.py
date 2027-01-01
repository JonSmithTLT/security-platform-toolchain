"""What a program file says about itself. Each file is built here, and the truth beside it comes from how it was built."""

import json
import os
import shutil
import struct
import subprocess
import sys
import time
import zlib

import pytest

from commands.ghidra_reader import facts

SOURCES = {
    "a.c": "int add(int a, int b) { return a + b; }\n",
    "b.c": "int add(int, int);\nint twice(int a) { return add(a, a); }\n",
    "main.c": "int add(int, int);\nint main(void) { return add(1, 2); }\n",
    "main2.c": "int twice(int);\nint main(void) { return twice(1); }\n",
    "one.cc": '#include <string>\n#include <iostream>\nextern "C" int add(int, int);\nint one(const std::string &s) { std::cout << s; return add(1, s.size()); }\n',
    "main.cc": '#include <string>\nint one(const std::string &);\nint main(int, char **v) { return one(v[0]); }\n',
    "asm.s": ".globl low\nlow: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    "module.c": '__attribute__((section(".modinfo"), used)) static const char text[] = "version=4.5.6\\0license=GPL";\nint start(void) { return 0; }\n',
    "note.c": '''#define TEXT "{\\"type\\":\\"rpm\\",\\"name\\":\\"gateway\\",\\"version\\":\\"7.8.9-1.el8\\"}"
__attribute__((section(".note.package"), used, aligned(4))) static const struct { unsigned n, d, t; char name[4]; char text[(sizeof TEXT + 3) & ~3]; } note =
  { 4, sizeof TEXT, 0xcafe1a7e, "FDO", TEXT };
int main(void) { return 0; }
''',
    "r.rs": 'fn main() { println!("{}", std::env::args().count()); }\n',
    "g.go": 'package main\nimport "fmt"\nfunc main() { fmt.Println("x") }\n',
}
NONE = {"in_file": False}
C, CC = "gcc -O1", "g++ -O1"


def known(**files):
    return {"names": list(files), "source_files": files, "likely": []}


UNKNOWN = {"names": [], "source_files": None, "likely": []}
LIKE_CC = {"names": [], "source_files": None, "likely": ["C++"]}
# The name, how it is built ($ is its path), and what is right about it.
FILES = [
    ("c-plain", f"{C} -o $ main.c a.c", {"kind": "program", "machine": "x86-64", "bits": 64, "linked": True, "languages": UNKNOWN, "debug_info": NONE, "stripped": False, "damaged": None}),
    ("c-dwarf5", f"{C} -gdwarf-5 -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True, "versions": [5], "elsewhere": False}, "stripped": False}),
    ("c-dwarf4", f"{C} -gdwarf-4 -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True, "versions": [4]}}),
    ("c-dwarf3", f"{C} -gdwarf-3 -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True, "versions": [3]}}),
    ("c-dwarf2", f"{C} -gdwarf-2 -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True, "versions": [2]}}),
    ("c-dwarf64", f"{C} -g -gdwarf64 -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True}}),
    ("c-two-versions", f"{C} -gdwarf-4 -c -o $.4 main.c && {C} -gdwarf-5 -c -o $.5 a.c && gcc -o $ $.4 $.5", {"languages": known(C=2), "debug_info": {"in_file": True, "versions": [4, 5]}}),
    ("c-few-lines", f"{C} -g1 -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True}}),
    ("c-stripped", f"{C} -g -o $ main.c a.c && strip $", {"languages": UNKNOWN, "debug_info": NONE, "stripped": True, "named_functions": None}),
    ("c-no-debug-info", f"{C} -g -o $ main.c a.c && strip -g $", {"languages": UNKNOWN, "debug_info": NONE, "stripped": False}),
    ("c-static", f"{C} -static -o $ main.c a.c", {"kind": "program", "linked": False, "languages": UNKNOWN, "debug_info": NONE, "stripped": False}),
    ("c-static-stripped", f"{C} -static -s -o $ main.c a.c", {"kind": "program", "linked": False, "languages": UNKNOWN, "stripped": True}),
    ("c-library", f"{C} -shared -fPIC -o $ a.c", {"kind": "shared library", "languages": UNKNOWN, "stripped": False}),
    ("c-library-stripped", f"{C} -g -shared -fPIC -o $ a.c && strip $", {"kind": "shared library", "languages": UNKNOWN, "debug_info": NONE, "stripped": True}),
    ("c-not-pie", f"{C} -no-pie -o $ main.c a.c", {"kind": "program", "linked": True}),
    ("c-object", f"{C} -c -o $ a.c", {"kind": "object file", "languages": UNKNOWN, "debug_info": NONE, "stripped": False, "named_functions": 1}),
    ("c-object-dwarf", f"{C} -g -c -o $ a.c", {"kind": "object file", "languages": known(C=1), "debug_info": {"in_file": True}}),
    ("objects-in-one", f"{C} -g -c -o $.1 a.c && {CC} -g -c -o $.2 one.cc && {C} -g -c -o $.3 b.c && ld -r -o $ $.1 $.2 $.3",
     {"kind": "object file", "languages": known(C=2, **{"C++": 1}), "compilers": ["GCC"]}),
    ("c-packed", f"{C} -g -gz=zlib -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True, "versions": [5]}}),
    ("c-packed-zstd", f"{C} -g -o $ main.c a.c && objcopy --compress-debug-sections=zstd $", {"languages": UNKNOWN, "debug_info": {"in_file": True}}),
    ("c-split", f"{C} -g -gsplit-dwarf -o $ main.c a.c", {"languages": UNKNOWN, "debug_info": {"in_file": True, "elsewhere": True}}),
    ("c-split-dwarf4", f"{C} -gdwarf-4 -gsplit-dwarf -o $ main.c a.c", {"debug_info": {"in_file": True, "elsewhere": True}}),
    ("c-split-clang", "clang -g -gsplit-dwarf -o $ main.c a.c", {"debug_info": {"in_file": True, "elsewhere": True}}),
    ("c-debug-file-beside", f"{C} -g -o $ main.c a.c && objcopy --only-keep-debug $ $.debug && strip $ && objcopy --add-gnu-debuglink=$.debug $",
     {"debug_info": {"in_file": False, "separate": "c-debug-file-beside.debug"}, "stripped": True, "languages": UNKNOWN}),
    ("c-only-debug-info", f"{C} -g -o $.all main.c a.c && objcopy --only-keep-debug $.all $", {"languages": known(C=2), "debug_info": {"in_file": True}, "stripped": False}),
    ("c-without-build-id", f"{C} -Wl,--build-id=none -o $ main.c a.c", {"build_id": None}),
    ("c-own-build-id", f"{C} -Wl,--build-id=0xc0ffee00c0ffee00 -o $ main.c a.c", {"build_id": "c0ffee00c0ffee00"}),
    ("c-lto", f"{C} -g -flto -o $ main.c a.c", {"languages": {"names": ["C"], "likely": []}, "debug_info": {"in_file": True}}),
    ("cc-lto", f"{CC} -g -flto -o $ main.cc one.cc a.o", {"languages": {"names": ["C++"], "likely": []}, "debug_info": {"in_file": True}}),
    ("c-package", f"{C} -o $ note.c", {"version": "gateway 7.8.9-1.el8"}),
    ("c-module", f"{C} -c -o $ module.c", {"kind": "kernel module", "version": "4.5.6"}),
    ("clang-plain", "clang -o $ main.c a.c", {"languages": UNKNOWN, "debug_info": NONE, "compilers": ["Clang", "GCC"]}),
    ("clang-dwarf", "clang -g -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True}, "compilers": ["Clang", "GCC"]}),
    ("clang-lines", "clang -gline-tables-only -o $ main.c a.c", {"languages": known(C=2), "debug_info": {"in_file": True}}),
    ("cc-plain", f"{CC} -o $ main.cc one.cc a.o", {"languages": LIKE_CC, "debug_info": NONE, "stripped": False}),
    ("cc-dwarf", f"{CC} -g -o $ main.cc one.cc a.o", {"languages": known(**{"C++": 2}), "debug_info": {"in_file": True}, "compilers": ["GCC"]}),
    ("cc-type-units", f"{CC} -g -fdebug-types-section -o $ main.cc one.cc a.o", {"languages": known(**{"C++": 2})}),
    ("cc-type-units-dwarf4", f"{CC} -gdwarf-4 -fdebug-types-section -o $ main.cc one.cc a.o", {"languages": known(**{"C++": 2})}),
    ("cc-stripped", f"{CC} -g -s -o $ main.cc one.cc a.o", {"languages": LIKE_CC, "debug_info": NONE, "stripped": True}),
    ("cc-static-stripped", f"{CC} -static -s -o $ main.cc one.cc a.o", {"languages": UNKNOWN, "linked": False, "stripped": True}),
    ("mixed", f"{C} -g -c -o $.1 a.c && {C} -g -c -o $.2 b.c && {CC} -g -o $ main.cc one.cc $.1 $.2", {"languages": known(C=2, **{"C++": 2}), "stripped": False}),
    ("mixed-only-c-has-it", f"{C} -g -c -o $.1 a.c && {CC} -o $ main.cc one.cc $.1", {"languages": {"names": ["C"], "source_files": {"C": 1}, "likely": ["C++"]}}),
    ("with-assembly", f"{C} -g -o $ main.c a.c asm.s", {"languages": {"names": ["C", "assembly"], "source_files": {"C": 2, "assembly": 1}, "likely": []}}),
    ("arm64-object", "clang --target=aarch64-linux-gnu -g -c -o $ a.c", {"machine": "AArch64", "bits": 64, "languages": known(C=1)}),
    ("riscv-object", "clang --target=riscv64-linux-gnu -g -c -o $ a.c", {"machine": "RISC-V", "languages": known(C=1), "compilers": ["Clang"]}),
    ("x86-object", "clang -m32 -g -c -o $ a.c", {"machine": "x86", "bits": 32, "languages": known(C=1), "compilers": ["Clang"]}),
    ("big-endian-object", "clang --target=powerpc64-linux-gnu -g -c -o $ a.c", {"machine": "PowerPC64", "byte_order": "big", "languages": known(C=1), "compilers": ["Clang"]}),
    ("big-endian-32", "clang --target=mips-linux-gnu -g -c -o $ a.c", {"machine": "MIPS", "bits": 32, "byte_order": "big", "languages": known(C=1), "stripped": False}),
    # Rust's own library brings its debug info along.
    ("rust", "rustc -O -o $ r.rs", {"kind": "program", "languages": {"names": ["Rust"], "likely": []}, "stripped": False}),
    ("rust-no-debug-info", "rustc -O -C strip=debuginfo -o $ r.rs", {"languages": {"names": [], "likely": ["Rust"]}, "debug_info": NONE, "stripped": False}),
    ("rust-dwarf", "rustc -g -o $ r.rs", {"languages": {"names": ["Rust"]}, "debug_info": {"in_file": True}}),
    ("rust-stripped", "rustc -O -C strip=symbols -o $ r.rs", {"debug_info": NONE, "stripped": True}),
    ("go", "go build -o $ g.go", {"languages": {"names": ["Go"]}, "debug_info": {"in_file": True}, "stripped": False}),
    ("go-stripped", "go build -ldflags '-s -w' -o $ g.go", {"languages": {"names": [], "likely": ["Go"]}, "debug_info": NONE, "stripped": True}),
]


def fits(told, right):
    """Whether what is told has all of what is right. The version of a compiler depends on the machine."""
    if isinstance(right, dict) and "names" in right:
        # Of two languages with as many files, either can come first.
        return set(told["names"]) == set(right["names"]) and all(told[key] == value for key, value in right.items() if key != "names")
    if isinstance(right, dict):
        return isinstance(told, dict) and all(fits(told[key], value) for key, value in right.items())
    if isinstance(right, list) and right and right[0] in ("GCC", "Clang"):
        # The linker decides which comes first.
        return {name.split()[0] for name in told} == set(right)
    return told == right


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    if not shutil.which("gcc"):
        pytest.skip("needs a compiler")
    folder = tmp_path_factory.mktemp("programs")
    for name, text in SOURCES.items():
        (folder / name).write_text(text)
    subprocess.run("gcc -O1 -c -o a.o a.c", shell=True, check=True, cwd=folder)
    return folder


def build(place, name, how):
    if (place / name).exists():
        return place / name
    missing = [tool for tool in ("g++", "clang", "rustc", "go") if f"{tool} " in how and not shutil.which(tool)]
    if missing:
        pytest.skip(f"needs {missing[0]}")
    made = subprocess.run(how.replace("$", name), shell=True, cwd=place, capture_output=True, text=True,
                          env={**os.environ, "GO111MODULE": "off", "GOFLAGS": "", "GOTOOLCHAIN": "local"})
    if made.returncode and ("zstd" in how or "--target" in how or "-static" in how or "-m32" in how or "-gdwarf64" in how):
        pytest.skip(made.stderr[-200:])
    assert made.returncode == 0, made.stderr
    return place / name


@pytest.mark.parametrize("name, how, right", FILES, ids=[name for name, _, _ in FILES])
def test_no_fact_is_wrong(place, name, how, right):
    told = facts.read(build(place, name, how))
    for key, value in right.items():
        assert fits(told[key], value), (key, told[key])
    assert told["format"] == "ELF" and told["size"] == (place / name).stat().st_size and told["damaged"] is None
    json.dumps(told, allow_nan=False)
    # Whatever it says, the lines for a person can say it.
    assert facts.lines(told)


def test_the_build_id_and_the_count_of_names_are_those_of_binutils(place):
    file = build(place, *FILES[1][:2])
    said = subprocess.run(["readelf", "-nsW", file], capture_output=True, text=True).stdout
    told = facts.read(file)
    assert f"Build ID: {told['build_id']}\n" in said
    table = said.partition("Symbol table '.symtab'")[2].partition("Symbol table '")[0]
    assert told["named_functions"] == sum(" FUNC " in line and " UND " not in line for line in table.splitlines())


def change(place, name, content):
    file = place / name
    file.write_bytes(content)
    return facts.read(file)


def test_a_damaged_file_says_not_known_and_never_stops(place):
    whole = build(place, *FILES[1][:2]).read_bytes()
    cut = change(place, "cut", whole[:len(whole) // 2])
    assert cut["damaged"] and (cut["stripped"], cut["debug_info"]["in_file"], cut["languages"]["names"]) == (None, None, [])
    # Each length and many changed bytes: it says something, and never what the whole file doesn't have.
    right = facts.read(place / FILES[1][0])
    for size in [*range(0, 70), *range(70, len(whole), 997)]:
        told = change(place, "cut", whole[:size])
        assert told["size"] == size and (size < 64 or told["damaged"]), size
        assert told["languages"]["names"] in ([], ["C"]) and told["build_id"] in (None, right["build_id"])
        facts.lines(told)
    for at in range(0, len(whole), 211):
        facts.lines(change(place, "changed", whole[:at] + bytes([whole[at] ^ 0xFF]) + whole[at + 1:]))


def test_without_its_section_table_a_program_says_not_known(place):
    whole = bytearray(build(place, *FILES[0][:2]).read_bytes())
    whole[40:48] = bytes(8)     # e_shoff
    whole[60:62] = bytes(2)     # e_shnum
    told = change(place, "no-sections", bytes(whole))
    assert (told["stripped"], told["debug_info"]["in_file"], told["damaged"]) == (None, None, None)
    # These are in the segments.
    assert told["build_id"] == facts.read(place / FILES[0][0])["build_id"] and told["linked"] is True


@pytest.mark.parametrize("content, form", [(b"", None), (b"hello\n", None), (b"MZ" + bytes(200), "PE"), (b"\xcf\xfa\xed\xfe" + bytes(60), "Mach-O"),
                                           (b"\xca\xfe\xba\xbe" + bytes(60), None), (b"\x7fELF", "ELF"), (b"\x7fELF" + bytes(100), "ELF")])
def test_another_kind_of_file_says_not_known(tmp_path, content, form):
    told = change(tmp_path, "other", content)
    assert (told["format"], told["stripped"], told["debug_info"]["in_file"], told["languages"]) == (form, None, None, UNKNOWN)
    assert set(told) == set(facts.nothing(0)) and facts.lines(told)


def test_a_file_that_cannot_be_read_says_so(tmp_path):
    told = facts.read(tmp_path / "none")
    assert told == facts.nothing(None) | {"damaged": "it can't be read"}


def test_a_gigabyte_takes_less_than_a_second(place):
    """The size is in the code and data, as in a program that has a lot of it. Only headers and tables are read."""
    file = build(place, *FILES[1][:2])
    whole = bytearray(file.read_bytes())
    table, = struct.unpack_from("<Q", whole, 40)
    big = place / "big"
    with big.open("wb") as out:
        out.write(whole)
        out.seek(1 << 30)
        out.write(whole[table:])
    with big.open("r+b") as out:
        out.seek(40)
        out.write(struct.pack("<Q", 1 << 30))
    began = time.monotonic()
    told = facts.read(big)
    assert time.monotonic() - began < 1 and told["languages"] == known(C=2) and told["size"] > 1 << 30
    big.unlink()


def elf(sections, segments=(), kind=2):
    """An ELF file with these sections, each a name, a type, its flags and its bytes, and with segments of note."""
    names, out, rows = b"\0", bytearray(64 + 56 * len(segments)), [bytes(64)]
    for name, what, flags, content in [*sections, (".shstrtab", 3, 0, None)]:
        at = len(names)
        names += name.encode() + b"\0"
        content = names if content is None else content
        # The content can be a place in the file that another section has already.
        place, size = content if isinstance(content, tuple) else (len(out), len(content))
        rows.append(struct.pack("<IIQQQQIIQQ", at, what, flags, 0, place, size, 0, 0, 1, 0))
        out += b"" if isinstance(content, tuple) else content
    table = len(out)
    head = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\2\1\1", kind, 62, 1, 0, 64 if segments else 0, table, 0, 64, 56, len(segments), 64,
                       len(rows) if len(rows) < 0xFF00 else 0, len(rows) - 1 if len(rows) < 0xFF00 else 0xFFFF)
    out[:64] = head
    if len(rows) >= 0xFF00:
        rows[0] = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, len(rows), len(rows) - 1, 0, 0, 0)
    return bytes(out + b"".join(rows))


def note(name, kind, text):
    return struct.pack("<III", len(name), len(text), kind) + name.ljust(-(-len(name) // 4) * 4, b"\0") + text.ljust(-(-len(text) // 4) * 4, b"\0")


def unit(table=0):
    """A unit of DWARF 4 with entry 1 of that table, in the language C++."""
    body = struct.pack("<HIB", 4, table, 8) + b"\1" + struct.pack("<H", 4)
    return struct.pack("<I", len(body)) + body


SHAPE = bytes([1, 0x11, 0, 0x13, 0x05, 0, 0, 0])


def packed(size, head=b""):
    """A section that is unpacked to this many bytes."""
    squeeze = zlib.compressobj(9)
    out = [struct.pack("<IIQQ", 1, 0, size, 1), squeeze.compress(head)]
    left = size - len(head)
    while left > 0:
        out.append(squeeze.compress(bytes(min(left, 1 << 22))))
        left -= 1 << 22
    return b"".join([*out, squeeze.flush()])


def hostile():
    """Files that were made to stop, slow down or fill up whoever reads them."""
    yield "deep-brackets", lambda: elf([(".note.package", 7, 0, note(b"FDO\0", 0xCAFE1A7E, b"[" * 60_000)), (".note.gnu.build-id", 7, 0, note(b"GNU\0", 3, b"abcd"))])
    yield "many-sections", lambda: elf([(f".text.a_long_name_of_a_function_{n:06}", 1, 0, b"") for n in range(60_000)])
    yield "names-without-an-end", lambda: elf([("x" * 4000, 1, 0, b"")] * 3000)
    yield "same-notes-again", lambda: elf([(".note.a", 7, 0, note(b"GNU\0", 3, b"abcd") * 3000), *[(".note.b", 7, 0, (64, 60_000))] * 20_000])
    yield "long-shape", lambda: elf([(".debug_info", 1, 0, unit()), (".debug_abbrev", 1, 0, b"\1\x11\0" + b"\x49\x13" * (8 << 20))])
    yield "packed-bomb", lambda: elf([(name, 1, 0x800, packed(1 << 30, head)) for name, head in ((".debug_info", unit()), (".debug_abbrev", SHAPE), (".debug_str", b""))])
    yield "many-compilers", lambda: elf([(".comment", 1, 0, b"".join(b"GCC: () %d\0" % n for n in range(6000)))])
    wide = bytearray(elf([]) + bytes(1 << 20))
    struct.pack_into("<QQIHHHHHH", wide, 32, 64, 0, 0, 64, 65535, 65535, 64, 0, 0)
    yield "wide-segments", lambda: bytes(wide)


@pytest.mark.parametrize("name, make", list(hostile()), ids=[name for name, _ in hostile()])
def test_a_hostile_file_costs_little_time_and_memory(tmp_path, name, make):
    file = tmp_path / "file"
    file.write_bytes(make())
    if name == "wide-segments":
        os.truncate(file, 5 << 30)      # With holes, so it needs no room.
    run = subprocess.run([sys.executable, "-c", """if True:
        import json, resource, sys, time
        from commands.ghidra_reader import facts
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        began = time.monotonic()
        told = facts.read(sys.argv[1])
        print(json.dumps([time.monotonic() - began, (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) >> 10, told, facts.lines(told)]))
        """, str(file)], capture_output=True, text=True, cwd=facts.__file__.partition("/commands/")[0], check=True)
    seconds, mebibytes, told, _ = json.loads(run.stdout)
    assert seconds < 1.5 and mebibytes < 400, (seconds, mebibytes)
    assert told["format"] == "ELF" and len(told["compilers"]) <= 20
    if name == "deep-brackets":
        assert (told["damaged"], told["version"], told["build_id"]) == (None, None, "61626364")
    if name == "many-sections":
        assert (told["damaged"], told["stripped"]) == (None, True)
    if name == "packed-bomb":
        assert told["languages"]["names"] in ([], ["C++"]) and told["languages"]["source_files"] is None


def test_an_object_with_a_section_for_each_function_is_read_in_full(place):
    """As from g++ -ffunction-sections."""
    (place / "many.c").write_text("".join(f"int a_function_with_a_long_name_{n}(int a) {{ return a + {n}; }}\n" for n in range(4000)))
    told = facts.read(build(place, "many", "gcc -O1 -g -ffunction-sections -c -o $ many.c"))
    assert (told["named_functions"], told["languages"]["source_files"]) == (4000, {"C": 1})


@pytest.mark.parametrize("code, name", [(0x04, "C++"), (0x1A, "C++"), (0x21, "C++"), (0x2A, "C++"), (0x2B, "C++"), (0x3A, "C++"), (0x0C, "C"), (0x2C, "C"),
                                        (0x3E, "C"), (0x1C, "Rust"), (0x3B, "another language"), (0x26, "another language")])
def test_the_codes_of_the_languages(tmp_path, code, name):
    """From the list of the DWARF committee. 3b is Odin and 26 is Kotlin."""
    one = bytearray(unit())
    one[-2:] = struct.pack("<H", code)
    told = change(tmp_path, "one", elf([(".debug_info", 1, 0, bytes(one)), (".debug_abbrev", 1, 0, SHAPE)]))
    assert told["languages"]["source_files"] == {name: 1}


def test_too_much_debug_info_ends_in_time_and_says_that_it_is_not_all(place, monkeypatch):
    file = build(place, *FILES[1][:2])
    read = facts.Reader.debug_info

    def late(reader, named, kind):
        reader.ends = 0
        read(reader, named, kind)

    monkeypatch.setattr(facts.Reader, "debug_info", late)
    told = facts.read(file)
    assert told["debug_info"]["in_file"] is True and told["languages"]["source_files"] is None
