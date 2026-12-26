"""The check of the C in a function record. Each case is what Ghidra 12.2 really writes, made short."""

import pytest

from commands.ghidra_reader import trust


def line(number, text="MOV EAX,0x1"):
    return {"address": f"{0x1000 + number:08x}", "bytes": "90", "text": text}


def record(c, *, texts=(), instructions=40, callees=(), listing=(), external=False, thunk=None, uses=(), entry="00001000", **decompiled):
    lines = [line(number) for number in range(instructions)]
    for number, text in texts:
        lines[number] = line(number, text)
    return {"entry": entry, "is_external": external, "thunk_target": thunk, "disassembly": lines, "strings": [], "data_references": list(uses),
            "callees": [{"name": name, "call_site": lines[at]["address"], "target": target} for name, at, target in callees],
            "comments": {"listing": [{"text": text} for text in listing]},
            "decompiled": {"c": c, "error": None, "signature": None, **decompiled}}


GOOD = "\nint f(int x)\n\n{\n  int a;\n  \n  a = x * 3;\n  return a;\n}\n\n"
BLANK = "\nvoid f(void)\n\n{\n  return;\n}\n\n"
REMOVED = "/* WARNING: Removing unreachable block (ram,0x%08x) */"
TWO = [(5, "CALL 0x00002000"), (6, "CALL 0x00003000")]
CALL = {"texts": [(5, "CALL 0x00002000")], "callees": [("helper", 5, "00002000")]}


@pytest.mark.parametrize("given, grade, reasons", [
    (record(GOOD), "good", ()),
    (record(None), "none", ("no_c",)),
    (record(" \n"), "none", ("no_c",)),
    (record(GOOD, instructions=0), "unusable", ("no_instructions",)),
    (record(BLANK), "unusable", ("blank",)),
    # Too short to say anything, and one that only reads.
    (record(BLANK, instructions=3), "good", ()),
    (record(BLANK, instructions=20), "good", ()),
    (record(BLANK, instructions=20, uses=[{"type": "WRITE", "to": "00004000"}]), "unusable", ("blank",)),
    (record(BLANK, instructions=20, uses=[{"type": "WRITE", "to": "Stack[-0x8]"}]), "good", ()),
    (record("\nvoid f(void)\n\n{\n                    /* WARNING: Bad instruction - Truncating control flow here */\n"
            "  halt_baddata();\n}\n\n"), "unusable", ("blank", "bad_instructions")),
    (record(GOOD.replace("return a;", "/* WARNING: Bad instruction - Truncating control flow here */\n  halt_baddata();")),
     "partial", ("bad_instructions",)),
    # 30 of 40 instructions behind the first jump are gone, then 10 of 40, then 4, then 3, which is only worth a note.
    (record(REMOVED % 0x100a + GOOD, texts=[(9, "JMP 0x00001001")]), "unusable", ("removed_code",)),
    (record(REMOVED % 0x101e + GOOD, texts=[(29, "JMP 0x00001001"), (9, "JZ 0x0000101e")]), "partial", ("removed_code",)),
    (record(REMOVED % 0x1024 + GOOD, texts=[(35, "JZ 0x00001001")]), "partial", ("removed_code",)),
    (record(REMOVED % 0x1025 + GOOD, texts=[(36, "JZ 0x00001001")]), "good", ("removed_little",)),
    # The jump that GCC leaves in two small functions of every program, to something that is not there.
    (record(REMOVED % 0x1009 + GOOD, instructions=14, texts=[(8, "JZ 0x0000100d"), (12, "JMP RAX")]), "good", ()),
    # What PSLLDQ does in a case that the program can't have. The C has all of it.
    (record(REMOVED % 0x1005 + REMOVED % 0x1014 + GOOD, texts=[(5, "PSLLDQ XMM7,0x4"), (20, "PSLLDQ XMM7,0x8")]), "good", ()),
    (record(REMOVED % 0x1000 + GOOD, texts=[(0, "PSLLDQ XMM7,0x4")]), "good", ()),
    (record(REMOVED % 0x1001 + GOOD, texts=[(0, "ENDBR64"), (1, "PSLLDQ XMM7,0x4")]), "good", ()),
    # The same instruction at the start of a block, or behind a call that may not return: here code can be gone.
    (record(REMOVED % 0x100a + GOOD, texts=[(9, "JMP 0x00001001"), (10, "PSLLDQ XMM7,0x4")]), "unusable", ("removed_code",)),
    (record(REMOVED % 0x100a + GOOD, texts=[(9, "CALL RAX"), (10, "CMOVZ EAX,EDX")]), "unusable", ("removed_code",)),
    # Ghidra names a block by its first instruction that does something.
    (record(REMOVED % 0x100b + GOOD, texts=[(9, "JMP 0x00001001"), (10, "NOP")]), "unusable", ("removed_code",)),
    (record(REMOVED % 0x100c + GOOD, texts=[(9, "JMP 0x00001001"), (10, "ENDBR64"), (11, "NOP")]), "unusable", ("removed_code",)),
    (record(REMOVED % 0x100b + GOOD, texts=[(9, "JMP 0x00001001"), (10, "PAUSE"), (11, "PSLLDQ XMM7,0x4")]), "unusable",
     ("removed_code",)),
    (record(REMOVED % 0x100b + GOOD, texts=[(9, "CALL RAX"), (10, "NOP"), (11, "CMOVZ EAX,EDX")]), "unusable", ("removed_code",)),
    # The function does not start at its lowest address, which is left out here.
    (record(REMOVED % 0x1000 + GOOD, entry="00001020", texts=[(31, "RET"), (32, "JZ 0x00001000")]), "unusable", ("removed_code",)),
    (record(REMOVED % 0x1020 + GOOD, entry="00001020", texts=[(31, "RET"), (32, "PSLLDQ XMM7,0x4"), (39, "JMP 0x00001000")]), "good", ()),
    # A call of the function itself in what is left out.
    (record(REMOVED % 0x100a + GOOD, texts=[(9, "JMP 0x00001001"), (11, "CALL 0x00001000")]), "unusable", ("removed_code",)),
    *[(record(REMOVED % 0x100b + GOOD, texts=[(9, "b 0x00001001"), (10, "_nop"), (13, call), (14, "_nop")]), "unusable",
       ("removed_code",)) for call in ("jalr t9", "jal 0x00001000", "bgezal zero,0x00001000", "bleq 0x00001000", "bla 0x00001000",
                                                "jialc t9,0x0", "bgezall zero,0x00001000", "beql 0x00001000", "bic r0,r0,#0x1000")],
    # On MIPS the instruction behind a branch still belongs to it.
    (record(REMOVED % 0x100b + GOOD, texts=[(9, "beq v0,zero,0x00001001"), (10, "_nop")]), "unusable", ("removed_code",)),
    (record(REMOVED % 0x100b + GOOD, texts=[(9, "beq v0,zero,0x00001001"), (10, "_li a0,0x1")]), "unusable", ("removed_code",)),
    (record(REMOVED % 0x100a + GOOD, texts=[(9, "bxeq lr")]), "unusable", ("removed_code",)),
    # A removed block ends with its return. The cases of a switch behind it stay.
    (record(REMOVED % 0x1005 + GOOD, texts=[(4, "JZ 0x00001014"), (7, "RET"), (30, "JZ 0x00001008")]), "good", ("removed_little",)),
    # Code that only other functions jump to: from 3 and from 26 of the 40 instructions on. Then a few after a call that never returns.
    (record(GOOD, texts=[(2, "RET")]), "unusable", ("unreached_code",)),
    (record(GOOD, texts=[(25, "RET")]), "partial", ("unreached_code",)),
    (record(GOOD, texts=[(33, "UD2")]), "good", ()),
    # Something leads there after all, or can: a table, the address in a register, or a jump on MIPS with the instruction behind it.
    (record(GOOD, texts=[(1, "JZ 0x00001003"), (2, "RET")]), "good", ()),
    (record(GOOD, texts=[(1, "LEA RAX,[0x1003]"), (2, "RET")]), "good", ()),
    *[(record(GOOD, texts=[(1, jump), (2, "JMP 0x00001001")]), "good", ()) for jump in (
        "JMP RAX", "NOTRACK JMP RAX", "br x8", "bctr", "ldrls pc,[pc,r3,lsl #0x2]", "tbb [pc,r0]", "add pc,pc,r3", "bx r3", "jr t9")],
    (record(GOOD, texts=[(1, "b 0x00001003"), (2, "_nop")]), "good", ()),
    (record(GOOD, entry="00001020", texts=[(39, "RET")]), "unusable", ("unreached_code",)),
    # The way goes on behind the last instruction, in code that is not a part of the function.
    (record(GOOD, entry="00001020"), "good", ()),
    # A jump to code outside, which can come back. Only calls that are nowhere in the C tell that it does not.
    (record(GOOD, texts=[(2, "JMP 0x00009000")]), "good", ()),
    (record(GOOD, texts=[(2, "JMP 0x00009000")], callees=[("other", 2, "00009000")]), "unusable", ("unreached_code", "lost_calls")),
    (record(GOOD.replace("x * 3", "other(x)"), texts=[(2, "JMP 0x00009000")], callees=[("other", 2, "00009000")]), "unusable", ("unreached_code",)),
    (record(GOOD, texts=[(2, "JMP 0x00009000"), *TWO], callees=[("one", 5, "00002000"), ("two", 6, "00003000")]), "unusable",
     ("unreached_code", "lost_calls")),
    (record(GOOD.replace("x * 3", "one(x)"), texts=[(2, "JMP 0x00009000"), *TWO], callees=[("one", 5, "00002000"), ("two", 6, "00003000")]),
     "partial", ("lost_calls",)),
    # A comment or a text of the program is no warning of Ghidra.
    (record("/* WARNING: Bad instruction - Truncating control flow here */" + GOOD,
            listing=["WARNING: Bad instruction - Truncating control flow here"]), "good", ()),
    (record(GOOD.replace("x * 3", '"halt_baddata() /* WARNING: Too many instructions */"')), "good", ()),
    (record(GOOD, **CALL), "partial", ("lost_calls",)),
    (record(GOOD.replace("x * 3", "helper(x)"), **CALL), "good", ()),
    # Names that C++ and GCC make, which C can't have. One that is missing beside them is still found.
    (record(GOOD.replace("x * 3", "init_part_0(operator_delete(x))"), texts=TWO, callees=[
        ("operator.delete", 5, "00002000"), ("init.part.0", 6, "00003000")]), "good", ()),
    (record(GOOD.replace("x * 3", "operator_delete(x)"), texts=TWO, callees=[
        ("operator.delete", 5, "00002000"), ("init.part.0", 6, "00003000")]), "partial", ("lost_calls",)),
    (record(GOOD.replace("x * 3", "init(x)"), texts=TWO[:1], callees=[("init.part.0", 5, "00002000")]), "partial", ("lost_calls",)),
    # The name of the function itself is no call, and a part of a longer name is none either.
    (record(GOOD.replace("int f(", "void operator_delete("), texts=TWO[:1], callees=[("operator.delete", 5, "00002000")]),
     "partial", ("lost_calls",)),
    (record(GOOD.replace("int f(int x)", "void push(vector<std::string> *x)"), texts=TWO[:1],
            callees=[("emplace<std::string>", 5, "00002000")]), "partial", ("lost_calls",)),
    (record(GOOD.replace("x * 3", "emplace<std::string>(x)"), texts=TWO[:1],
            callees=[("emplace<std::string>", 5, "00002000")]), "good", ()),
    # A lambda of GCC, one of Clang and a closure of Rust: Ghidra changes some of the characters.
    *[(record(GOOD.replace("x * 3", f"{inside}(x)"), texts=TWO[:1], callees=[(called, 5, "00002000")]), *result)
      for called, written in [("apply<main::{lambda(int)#1}>", "apply<main::_lambda(int)_1_>"),
                              ("apply<main::$_0>", "apply<main::__0>"), ("run<app::{closure#0}>", "run<app::_closure_0_>")]
      for inside, result in [(written, ("good", ())), (written.replace("0", "2").replace("1", "2"), ("partial", ("lost_calls",)))]],
    (record(GOOD.replace("x * 3", "Base::~Base(x)"), texts=TWO[:1], callees=[("~Base", 5, "00002000")]), "good", ()),
    (record(GOOD.replace("x * 3", "Base::~Base(x)"), texts=TWO[:1], callees=[("~B", 5, "00002000")]), "partial", ("lost_calls",)),
    # Ghidra puts code of its own in place of this one. Every function of 32-bit position-independent code has it.
    (record("/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */" + GOOD,
            texts=[(5, "CALL 0x00002000")], callees=[("__x86.get_pc_thunk.bx", 5, "00002000")]), "good", ()),
    # A call through a pointer has another name in the C.
    (record(GOOD, texts=[(5, "CALL qword ptr [RAX]")], callees=[("helper", 5, "00002000")]), "good", ()),
    (record("/* WARNING: Could not recover jumptable at 0x00001005. Too many branches */" + GOOD), "good", ("lost_jump",)),
    (record(GOOD.replace("a = x", "if (true) {\n    return 7;\n  }\n  a = x"), tried=["keep_unreachable"], way="keep_unreachable"),
     "partial", ("kept_code",)),
    (record(GOOD, tried=["keep_unreachable"], way=None), "good", ()),
])
def test_the_grade_of_c(given, grade, reasons):
    found = trust.check(given)
    assert (found.grade, found.reasons) == (grade, reasons)
    assert set(found.reasons) <= set(trust.REASONS)


def test_a_function_of_another_library_has_no_c_to_judge():
    assert trust.check(record(None, external=True)) is None
    assert trust.check(record(None, instructions=0, thunk={"address": "00002000"})) is None


@pytest.mark.parametrize("words, jumps", [
    ("JMP JZ JNBE JRCXZ LOOP LOOPNE B B.EQ B.W BEQ BLE BLT BLS BLO BLT.W CBZ CBNZ TBNZ J JR JIC BEQZ BLEZ BLEZL BLTZ BLTC BNEZC "
     "BGEU BDNZ BNE+", True),
    ("CALL JAL JALR JALX JIALC JSR JARL BL BLX BLEQ BLNE.W BLA BLR BLRL BAL BALC BGEZAL BLTZALL BEQL BLTL BDNZL BT BTS BSF BSR BSWAP BLSR "
     "BIC BFI BREAK BKPT TBL", False),
])
def test_only_a_jump_ends_a_block(words, jumps):
    assert [word for word in words.split() if bool(trust._JUMPS.fullmatch(word)) != jumps] == []
