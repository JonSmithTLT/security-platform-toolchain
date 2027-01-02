"""Read a crash log: its reports, the hashes SPT always had, a crash key, and findings.

Used by commands/qa_tools.py (fuzz, triage-log and replay) and by the conversion of saved reports
(commands/file_jobs/workers/result-normalizers.py). It reads what AddressSanitizer, UBSan, ThreadSanitizer, MemorySanitizer, LeakSanitizer, libFuzzer, Valgrind and gdb print.

A log can hold several reports. Each becomes an event with its own crash key. The key names the kind of
failure and the first functions of the program on the crash stack. It holds no address, path or line
number, so it stays the same when the program is loaded elsewhere, built in another folder or edited above
the bug. Equal keys are a hint that two crashes may be the same bug. They are never proof.

Any change to a rule or a list below changes keys. It needs a new KEY_VERSION. The one exception is POISONED, a kind split
off from use-after-free: all other keys stayed, and compare_runs() knows its earlier name.

    python3 crash_report.py LOG [--binary FILE] [--job-id ID] [--copy FILE] [--exit-code N]    the report as JSON
    python3 crash_report.py --hash JSON                                        the old hashes of such a report
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import struct
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from signal import Signals
from typing import Any

KEY_VERSION = "sptCrashKey/v1"

# The first part of a log, and the end of a longer one: the report that stopped the program comes last. Between them
# only the first report of each error that did not stop it is read, for at most so many errors and seconds.
HEAD_BYTES = 16 * 1024 * 1024
TAIL_BYTES = 1024 * 1024
BLOCK_BYTES = 1024 * 1024
EXCERPT_BYTES = 64 * 1024
MAX_EXCERPTS = 500
MAX_OTHERS = 100_000
SEARCH_SECONDS = 30
CANCELLED_SEARCH_SECONDS = 2  # a stopped job has about 10 seconds for all it still has to write
CUT_MARK = b"\n... [%d bytes left out] ...\n"
CUT_RE = re.compile(r"\.\.\. \[\d+ bytes left out\] \.\.\.$")
FIRST_CUT_RE = re.compile(rb"\n\.\.\. \[\d+ bytes left out\] \.\.\.\n")
MAX_LINE = 64 * 1024
MAX_EVENTS = 200
MAX_FRAMES = 256
# A stack is read as runaway recursion only when this many program frames of a repeating cycle precede
# any entry frame: a saturated stack, not a few nested calls above main.
RECURSION_DEPTH = 100
MAX_STACKS = 512
KEY_FUNCTIONS = 3
KEY_CYCLE_FUNCTIONS = 8
MAX_FINDINGS = 200
MAX_MESSAGE = 1000

# ---------------------------------------------------------------------------
# Lines of a log
# ---------------------------------------------------------------------------

# Breaks inside a line of the file: progress output, for example, goes back to its start.
BREAK_RE = re.compile("[\r\v\f\x1c-\x1e\x85\u2028\u2029]")
COLOR_RE = re.compile(r"\x1b\[[0-9;]*[mK]")
FRAME_RE = re.compile(r"^\s*#(\d+)\s+")
FRAME_ZERO_RE = re.compile(r"#0(?!\d)")
# libFuzzer's progress lines, such as "#2<tab>INITED cov: 5", look like frames but are not.
STATUS_RE = re.compile(r"^#\d+\t\w")
LOC_RE = re.compile(r"(?<!\S)(\S+:\d+:\d+|\S+:\d+)")
SIGNAL_RE = re.compile(r"\b(SIGSEGV|SIGABRT|SIGILL|SIGFPE|SIGBUS|SIGTRAP|SIGTERM|SIGKILL)\b")
HEADER_RE = re.compile(r"(ERROR|WARNING): ?(\w*Sanitizer|libFuzzer)\b(:?) ?(.*)")
SUMMARY_RE = re.compile(r"SUMMARY: (\w*Sanitizer|libFuzzer): (.*)")
# GCC 8's sanitizers have no "ERROR:" line for a malloc() that they refuse. The stack follows. A line before it gives the
# size, but not for calloc().
REFUSED_RE = re.compile(r"==\d+==(\w*Sanitizer)'s (allocator is terminating the process instead of returning 0)$")
NOT_ALLOCATED_RE = re.compile(r"WARNING: \w*Sanitizer failed to allocate 0x([0-9a-f]{1,16}) bytes")
# What images/qa-native/malloc-limit.c prints when the program asks for more than the limit of the job.
OVER_LIMIT_RE = re.compile(r"==\d+==SPT: (huge allocation) of (\d{1,20}) bytes, the limit is \d{1,20} bytes$")
# The size in the words of newer sanitizers and of libFuzzer.
ASKED_RE = re.compile(r"(?:requested allocation size |trying to allocate |malloc\()(?:0x([0-9a-f]{1,16})|(\d{1,20}))(?![0-9a-fx])")
DEADLY_RE = re.compile(r"\b(\w*Sanitizer):DEADLYSIGNAL")
UBSAN_MARK = ": runtime error: "
VALGRIND_RE = re.compile(r"==\d+== ?(.*)")
VALGRIND_LOC_RE = re.compile(r"^(?:==\d+==\s+)?(?:at|by)\s+0x[0-9a-fA-F]+:\s+(.+)$")
VALGRIND_SIGNAL_RE = re.compile(r"Process terminating with default action of signal \d+ \((SIG\w+)\)")
GDB_STOP_RE = re.compile(
    r'(?:Program|Thread (\d+)(?: "[^"]*")?) (?:received|terminated with) signal (SIG[A-Z0-9]+)'
)
GDB_THREAD_RE = re.compile(r"Thread (\d+) \((.*)\)(?: \"[^\"]*\")?:")
GDB_SWITCH_RE = re.compile(r"\[Switching to (Thread .*)\]")
CRASH_SIGNALS = {"SIGSEGV", "SIGABRT", "SIGILL", "SIGFPE", "SIGBUS", "SIGTRAP", "SIGSYS"}

# Headings of the stacks inside a report. A stack under any other heading, such as "allocated by thread T0
# here:" or "Thread T1 created by main thread at:", does not say where the program failed.
ACCESS_RE = re.compile(r"\s+(?:Previous )?(?:[Aa]tomic )?(?:[Rr]ead|[Ww]rite) of size ")
# Captures the direction too, and matches the sanitizer's all-caps "WRITE of size"/"READ of size" line
# (which has no leading indent), without changing what ACCESS_RE labels as an access stack.
_ACCESS_DIR_RE = re.compile(r"\s*(?:Previous )?(?:atomic )?(write|read) of size ", re.IGNORECASE)
LOCK_RE = re.compile(r"\s+Mutex \S+ acquired here while holding mutex ")
LEAK_RE = re.compile(r"Direct leak of ")
OTHER_RE = re.compile(r"allocated by|freed by|created by|was created|was stored|is located in stack|Indirect leak of")

TOOLS = {
    "AddressSanitizer": "asan",
    "HWAddressSanitizer": "hwasan",
    "UndefinedBehaviorSanitizer": "ubsan",
    "ThreadSanitizer": "tsan",
    "MemorySanitizer": "msan",
    "LeakSanitizer": "lsan",
    "libFuzzer": "libfuzzer",
}
SANITIZERS = set(TOOLS.values()) - {"libfuzzer"}

# A program that asks for a huge amount of memory at once, for example because an input holds a huge length.
HUGE_ALLOCATION = "huge-allocation"

# Memory that the program itself, or the driver of a fuzz harness, told AddressSanitizer to guard: often the end of the
# input, and sometimes freed memory of the program's own pool. SPT 1.0 called it use-after-free.
POISONED = "use-after-poison"
POISONED_HINT = ("Something in the program marked this memory as not to be used. AFL++'s driver for harnesses does so right behind each "
                 "input, so this is often an access past the end of the input, in the harness or in the code that it calls. A memory "
                 "pool can mark its freed memory in the same way")
PAST_INPUT_HINT = ("The memory is the input that AFL++'s driver for harnesses gave to the harness, so this is an access past the end of the "
                   "input. The harness may have given the code a wrong size, or the code that it calls goes too far")
# The function of AFL++'s driver that keeps the input of a replay. (Its name has this spelling.)
_DRIVER_INPUT = "ExecuteFilesOnyByOne"

# A program that has used up its memory in small pieces also ends at a request, but not because of the size of that one.
OUT_OF_MEMORY, SMALL_REQUEST = "out-of-memory", 16 << 20
OUT_OF_MEMORY_RE = re.compile(r"^(?:out of memory: allocator is trying|allocator is terminating the process)")

# One word for each kind of failure, so that a fuzz log and a replay log of one bug agree. First match wins.
KINDS = tuple(
    (re.compile(pattern), kind)
    for pattern, kind in (
        (r"^call to function ", "function-type"),  # first: the function's name follows
        (r"(?:heap|stack|global)-buffer-(?:over|under)flow|container-overflow|intra-object-overflow", "out-of-bounds"),
        (r"with insufficient space for an object", "out-of-bounds"),
        (r"use-after-poison", POISONED),
        (r"use-after-", "use-after-free"),
        (r"double-free|attempting free|bad-free|alloc-dealloc-mismatch|new-delete-type-mismatch", "bad-free"),
        (r"Invalid free|Mismatched (?:new/delete|free)", "bad-free"),
        (r"^[Ss]tack.overflow", "stack-exhaustion"),
        (r"uninitiali[sz]ed", "uninitialized"),
        (r"[Dd]ata race", "data-race"),
        (r"^lock-order-inversion", "lock-order"),
        (r"memory leaks|lost in loss record|\) leaked in ", "memory-leak"),
        (r"^ABRT|SIGABRT", "abort"),
        (r"^FPE|SIGFPE|division by zero|^division of ", "arithmetic"),
        (r"^(?:SEGV|BUS)\b|SIGSEGV|SIGBUS", "bad-access"),
        (r"^(?:ILL|TRAP)\b|SIGILL|SIGTRAP", "illegal-instruction"),
        (r"^deadly signal", "deadly-signal"),
        (r"integer overflow|^negation of ", "integer-overflow"),
        (r"^shift exponent|^left shift of", "bad-shift"),
        (r"^index .* out of bounds", "index"),
        (r"^applying .* offset|^pointer index expression|^(?:addition|subtraction) of unsigned offset", "pointer-overflow"),
        (r"outside the range of representable values", "float-cast"),
        (r"null pointer", "null-pointer"),
        (r"misaligned address", "misaligned"),
        (r"^Invalid (?:read|write) of size|^Jump to the invalid address", "invalid-access"),
        (r"^timeout after ", "timeout"),
        (r"^huge allocation|^allocator is terminating the process|^requested allocation size", HUGE_ALLOCATION),
        (r"^allocation-size-too-big|^out of memory: allocator is trying|^out-of-memory \(malloc\(", HUGE_ALLOCATION),
    )
)
# Of the other kinds, one tool's words can stand for a failure that another tool names exactly.
CLEAR_KINDS = {kind for _, kind in KINDS} - {"invalid-access", "deadly-signal"}


@lru_cache(maxsize=256)
def kind_of(text: str) -> str:
    """The kind of failure in a tool's own words. Unknown words stay, without numbers and quoted names."""
    text = re.sub(r"'[^']*'", " ", text)
    for pattern, kind in KINDS:
        if pattern.search(text):
            return kind
    text = re.split(r" on (?:unknown )?address|: | \(", text, maxsplit=1)[0].lower()
    text = re.sub(r"(?<![\w-])-?\d[\w.+-]*", " ", text)
    return re.sub(r"[^a-z]+", "-", text).strip("-")[:60].strip("-") or "unknown"


def _asked_bytes(match: re.Match[str] | None) -> int | None:
    """The size that ASKED_RE found."""
    if match is None:
        return None
    return int(match[1], 16) if match[1] else int(match[2])


# What UBSan says about the errors that have no kind above.
_UBSAN_WORDS = re.compile(
    r"^(?:execution reached |variable length array bound |load of value |passing zero to |implicit conversion "
    r"|assumption (?:of|is violated) |control flow integrity check |downcast of |upcast of |cast to virtual base |member (?:access|call) |constructor call )"
    r"|which does not point to an object of type"
)


def _is_ubsan(text: str) -> bool:
    """Whether these are UBSan's words after "runtime error: ". An interpreter can print such a line too."""
    return _error_kind(text) in CLEAR_KINDS or _UBSAN_WORDS.search(text) is not None


def _error_kind(text: str) -> str:
    """kind_of(), fast for reports that differ only in their numbers."""
    return kind_of(re.sub(r"\d+", "0", text))


# ---------------------------------------------------------------------------
# Function names
# ---------------------------------------------------------------------------

_NAME_TOKEN = re.compile(
    r"\(anonymous namespace\)(?:::)?|\{anonymous\}(?:::)?|\(anonymous (?:class|struct|union)\)|<lambda|\{lambda|\{unnamed|'lambda\d*'|'unnamed\d*'"
    r"|\$_\d+|(?<![\w$])(?:operator|decltype)(?![\w$])|[<>(){}\[\] ]"
)
_BRACKET = re.compile(r"[<>(){}\[\]]|->|operator(?:<=>|<<=?|>>=?|[<>]=?|\(\)|\[\])")
_PAIRS = {">": "<", ")": "(", "}": "{", "]": "["}
_OPERATOR = re.compile(
    r"operator(\(\)|\[\]|<=>|->\*?|<<=?|>>=?|&&|\|\||\+\+|--|[-+*/%^&|~!=<>]=?|,|\"\" ?[\w$]+"
    r"| (?:new|delete)(?![\w$])(?:\[\])?| co_await(?![\w$]))"
)
_BUILTIN_TYPE = re.compile(
    r"(?:(?:unsigned|signed|long|short|int|char|bool|float|double|void|auto|wchar_t|char8_t|char16_t|char32_t|__int128)"
    r"(?![\w$])(?: (?=[a-z_]))?)+"
)
_TYPE_PART = re.compile(r"(?:::)?[A-Za-z_$][\w$]*")
_TYPE_END = re.compile(r"(?: const)?[*&]*")
# What may stand between a name and its place: qualifiers, and marks of a compiler's copies of a function.
_QUALIFIERS = re.compile(
    r"(?: ?\[(?:clone|abi:)[^\]]*\]| ?\(\.[\w.]+\)| const(?![\w$])| volatile(?![\w$])| noexcept(?![\w$])| ?&&?(?=[ :]|$))*"
)
_COPY_MARK = re.compile(r"\.(?:cold|part|isra|constprop|lto_priv|llvm|localalias|\d+)(?=\.|$)|@")
_PLACE_START = re.compile(r"\.{0,2}/|<null>|\((?!anonymous )")
_PLACE = re.compile(r"\.{0,2}/|<null>|[^\s()<>]+:\d")
_IDENTIFIER = r"(?:~?[A-Za-z_$][\w$]*|\{(?:lambda|unnamed)\}|\x00)"
_STRICT_NAME = re.compile(rf"{_IDENTIFIER}(?:::{_IDENTIFIER})*")
_TYPE_WORDS = {
    "unsigned", "signed", "long", "short", "int", "char", "bool", "float", "double", "void", "auto", "const",
    "struct", "class", "enum", "union", "typename", "decltype", "operator",
}


def _close(text: str, start: int) -> int:
    """The index after the bracket that closes the one at start, or -1."""
    open_brackets: list[str] = []
    for match in _BRACKET.finditer(text, start):
        mark = match[0]
        if len(mark) > 1:
            continue  # "->" or an operator's own name
        if mark not in _PAIRS:
            open_brackets.append(mark)
            continue
        # A ">" that closes nothing is a comparison. Any other bracket also ends the "<" left open inside it.
        while mark != ">" and open_brackets and open_brackets[-1] == "<":
            open_brackets.pop()
        if open_brackets and open_brackets[-1] == _PAIRS[mark]:
            open_brackets.pop()
            if not open_brackets:
                return match.end()
        elif mark != ">":
            return -1
    return -1


def _read_operator(text: str, start: int) -> tuple[str, int]:
    """(name, end) of the operator at start. A conversion keeps its type, without template arguments."""
    match = _OPERATOR.match(text, start)
    if match:
        return match[0], match.end()
    end = start + len("operator ")
    if text[end - 1:end] != " ":
        return "", start
    match = _BUILTIN_TYPE.match(text, end)
    if match:
        words, end = [match[0].rstrip()], end + len(match[0].rstrip())
    else:
        words = []
        while (match := _TYPE_PART.match(text, end)) is not None:
            words.append(match[0])
            end = match.end()
            if text[end:end + 1] == "<":
                end = _close(text, end)
                if end < 0:
                    return "", start
    if not words:
        return "", start
    match = _TYPE_END.match(text, end)
    assert match is not None
    return f"operator {''.join(words)}{match[0]}", match.end()


def read_name(text: str) -> tuple[str, str]:
    """(function name, the text after it) of a frame.

    The name ends after its parameter list, or at the first space outside brackets. It loses template
    arguments, parameters, the return type and the marks of a compiler's copies, and "(anonymous namespace)",
    which GCC 8 does not print. A name that then does not have the form of a C or C++ name is "": a path, for
    example, is never taken for a name.
    """
    word: list[str] = []
    operators: list[str] = []
    first: tuple[str, str] | None = None  # the first word and the rest: the name, if no parameter list follows
    position = 0

    def finish(name: str, rest: str) -> tuple[str, str]:
        mark = _COPY_MARK.search(name)
        name = name[:mark.start()] if mark else name
        if name in _TYPE_WORDS or not _STRICT_NAME.fullmatch(name):
            return "", rest.strip()
        parts = iter(operators)
        return re.sub("\x00", lambda _: next(parts), name), rest.strip()

    def give_up() -> tuple[str, str]:
        if first is not None and _PLACE.match(first[1]):
            return finish(*first)
        return "", text

    text = text.replace("\x00", " ")
    if text.startswith("_GLOBAL__"):  # start-up code, named after a file or a function that it does not call
        return "_GLOBAL__", text.partition(" ")[2].strip()
    if text.startswith("_Z"):  # a name that the tool could not decode; it can hold the number of a lambda
        name, _, rest = text.partition(" ")
        return finish(re.sub(r"\$_\d+", "$_", name), rest)
    while True:
        match = _NAME_TOKEN.search(text, position)
        if match is None:
            word.append(text[position:])
            return finish(*first) if first is not None else finish("".join(word), "")
        word.append(text[position:match.start()])
        token, start, position = match[0], match.start(), match.end()
        if token.startswith(("(anonymous namespace)", "{anonymous}")):
            continue
        if token.startswith("(anonymous "):
            word.append("{lambda}" if token == "(anonymous class)" else "{unnamed}")
        elif token[0] in "'$":
            word.append("{unnamed}" if token.startswith("'unnamed") else "{lambda}")
        elif token in ("<lambda", "{lambda", "{unnamed"):
            position = _close(text, start)
            word.append("{unnamed}" if token == "{unnamed" else "{lambda}")
        elif token == "operator":
            name, position = _read_operator(text, start)
            if not name:
                return give_up()
            operators.append(name)
            word.append("\x00")
        elif token == "decltype":
            # A return type: the name comes after it.
            opening = text.find("(", position)
            position = _close(text, opening) if opening >= 0 else -1
            word.append("decltype")
        elif token == "<":
            position = _close(text, start)
        elif token == "(":
            position = _close(text, start)
            if position >= 0:
                qualifiers = _QUALIFIERS.match(text, position)
                assert qualifiers is not None
                position = qualifiers.end()
                if position == len(text) or text[position] == " ":
                    return finish("".join(word), text[position:])
                if not text.startswith("::", position):
                    return give_up()
        elif token in " [":
            qualifiers = _QUALIFIERS.match(text, start)
            assert qualifiers is not None
            if qualifiers.end() > start:
                position = qualifiers.end()
            elif token == "[":
                return give_up()
            elif _PLACE_START.match(text, position):
                return finish("".join(word), text[position:])
            elif text[position:position + 1] != "<":  # not "operator< <int>"
                if first is None:
                    first = ("".join(word), text[position:])
                word, operators = [], operators if first[0].count("\x00") else []
        else:
            return give_up()
        if position < 0:
            return give_up()


# ---------------------------------------------------------------------------
# Frames
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Frame:
    name: str = ""
    place: str = ""  # source file and line, or an object file
    module: str = ""
    offset: str = ""
    build_id: str = ""
    handler: bool = False  # gdb's "<signal handler called>"


_FRAME_START = re.compile(r"\s*#\d+\s+(0x[0-9a-fA-F]+(?![\w]))?\s*(in )?")
_BUILD_ID = re.compile(r" ?\(BuildId: ([0-9a-fA-F]+)\)$")
_OFFSET = re.compile(r"0x[0-9a-fA-F]+")


def _split_module(text: str) -> tuple[str, str, str]:
    """(text before it, module, offset) of a frame that ends in "(module+0x12)"."""
    if text.endswith("(<unknown module>)"):
        return text[: -len("(<unknown module>)")].rstrip(), "<unknown module>", ""
    plus = text.rfind("+0x")
    if plus < 0 or not text.endswith(")") or not _OFFSET.fullmatch(text, plus + 1, len(text) - 1):
        return text, "", ""
    depth, start = 1, plus
    while start > 0 and depth:
        start -= 1
        depth += (text[start] == ")") - (text[start] == "(")
    return (text[:start].rstrip(), text[start + 1:plus], text[plus + 1:-1]) if not depth else (text, "", "")


def read_frame(line: str) -> Frame:
    """One frame line of a sanitizer or gdb, or the text after the address of a Valgrind frame."""
    start = _FRAME_START.match(line)
    if start is None:  # Valgrind: "name (file.c:12)" or "name (in /lib64/libc-2.28.so)"
        opening = line.rfind(" (")
        inside = line[opening + 2:-1] if opening >= 0 and line.endswith(")") else ""
        name = read_name(line[:opening] if inside else line)[0]
        if inside.startswith("in "):
            return Frame(name, module=inside[3:])
        return Frame(name, place=inside)
    text = line[start.end():].rstrip()
    if text == "<signal handler called>":
        return Frame(handler=True)
    build = _BUILD_ID.search(text[-200:])
    if build:
        text = text[: -len(build[0])]
    text, module, offset = _split_module(text)
    build_id = build[1].lower() if build else ""
    if start[1] and not start[2]:  # a sanitizer prints the address alone when it knows no name
        return Frame("", text, module, offset, build_id)
    name, rest = read_name(text)
    if rest.startswith("("):  # gdb: the arguments, then "at file.c:12" or "from /lib64/libc.so.6"
        at, origin = rest.rfind(") at "), rest.rfind(") from ")
        rest, module = ("", rest[origin + 7:]) if origin > at else (rest[at + 5:] if at >= 0 else "", module)
    return Frame(name, "" if rest == "<null>" else rest, module, offset, build_id)


# ---------------------------------------------------------------------------
# Which frames are the program's own
# ---------------------------------------------------------------------------

_LIBC_MODULE = re.compile(
    r"(?:^|/)(?:libc|libpthread|librt|libm|libdl|ld|ld-linux[\w-]*)(?:-[\d.]+)?\.so|\[vdso\]|linux-vdso"
)
_RUNTIME_MODULE = re.compile(
    r"(?:^|/)(?:lib(?:(?:hw)?asan|[tlm]san|ubsan|clang_rt\.[\w-]+|stdc\+\+|c\+\+(?:abi)?|gcc_s|unwind)\.so|vgpreload_|spt-malloc-limit\.so)"
    r"|^<unknown module>$"
)
_RUNTIME_PLACE = re.compile(
    r"(?:^|/)(?:libsanitizer|compiler-rt|sanitizer_common|libstdc\+\+-v3)/|^(?:\.\./)+(?:libgcc|sysdeps|nptl|csu)/"
    r"|/include/c\+\+/(?:\d|v1/)|^/usr/include/(?:[\w-]+/)?bits/|^/usr/src/debug/(?:glibc|gcc)|(?:^|/)vg_replace_\w+\.c:"
    # Valgrind prints a header of the C++ library without its folder.
    r"|^(?:stl_\w+|std_\w+|predefined_ops|\w*_ptr(?:_base)?|\w*alloc(?:ator|_traits)|basic_\w+|char_traits|invoke|refwrap"
    r"|hashtable(?:_policy)?|range_access|vector|deque|thread|functional|tuple|future)(?:\.h|\.tcc)?:\d"
)
# Names of runtime code. They count only in a frame without a source file: a project may have a function
# of its own with such a name.
_RUNTIME_PREFIX = re.compile(
    r"_{0,3}(?:interceptor|asan|hwasan|ubsan|tsan|msan|lsan|sanitizer|interception)_"
    r"|(?:__(?:asan|hwasan|ubsan|tsan|msan|lsan|sanitizer|interception|cxxabiv1)|fuzzer)::"
    r"|_Unwind_|__gxx_personality_|__cxa_|__clang_call_terminate$|_*pthread_|execute_native_thread_routine$"
    r"|operator (?:new|delete)"
    r"|(?:SignalAction|sighandler)$"  # the signal handlers of MemorySanitizer and ThreadSanitizer
)
_LIBC_PREFIX = re.compile(r"^(?:_*interceptor_|__libc_|__isoc\d+_|_IO_|__+)+")
_LIBC_SUFFIX = re.compile(r"(?:_chk|_(?:sse|ssse|avx|evex|erms|unaligned)\w*)$")
# clang links its sanitizers into the program, so there a call such as snprintf() or qsort() is a frame of the
# program's own module. With GCC the same frame is in libasan or in libc.
_LIBC_NAMES = frozenset(
    """
    raise gsignal abort kill tgkill exit
    malloc free cfree calloc realloc reallocarray memalign aligned_alloc posix_memalign valloc pvalloc malloc_usable_size
    memcpy memmove mempcpy memset memcmp memchr memrchr memmem bcmp bcopy bzero wmemcpy wmemmove wmemset
    strcpy strncpy stpcpy stpncpy strcat strncat strlen strnlen strcmp strncmp strcasecmp strncasecmp strcoll strchr
    strchrnul strrchr strstr strcasestr strdup strndup strtok strtok_r strspn strcspn strpbrk strxfrm strlcpy strlcat
    strtol strtoll strtoul strtoull strtod strtof atoi atol atoll wcslen wcsnlen wcscpy wcsncpy wcscat wcscmp wcsdup
    printf fprintf sprintf snprintf dprintf asprintf vprintf vfprintf vsprintf vsnprintf vdprintf vasprintf
    printf_common scanf fscanf sscanf vscanf vfscanf vsscanf scanf_common fwrite fread fgets fputs puts gets getline
    getdelim read write pread pwrite readv writev recv recvfrom recvmsg send sendto sendmsg read_iovec write_iovec
    qsort qsort_r bsearch getenv realpath getcwd
    """.split()
)
# glibc's inner functions, whole: a project may have a function message() or chk_fail().
_LIBC_INNER_NAMES = frozenset(
    """
    __assert_fail __assert_fail_base __assert_perror_fail __libc_message __fortify_fail __fortify_fail_abort __chk_fail
    __stack_chk_fail malloc_printerr malloc_consolidate _int_malloc _int_free _int_realloc msort_with_tmp _quicksort
    __run_exit_handlers call_init _dl_init _dl_fini
    """.split()
)
# With glibc's debug information these frames have a source file too: "abort.c:79", "../sysdeps/unix/sysv/linux/raise.c:50".
# Such a file counts only together with a name from the lists, because a project may have a file abort.c.
_LIBC_PLACE = re.compile(r"(?:\.{1,2}/(?:[\w.-]+/)*)?([\w-]+)\.[chS]:\d")
_LIBC_FILES = frozenset(
    "assert libc_fatal fortify_fail stack_chk_fail chk_fail malloc msort qsort stdlib-bsearch exit dl-init dl-fini".split()
)
# What runs before main() or starts a thread. Below it there is no function of the program.
_START_UP = re.compile(
    r"(?:_start|__libc_start_\w+|__libc_csu_init|__clone\w*|_GLOBAL__|__static_initialization_and_destruction_\d+"
    r"|__cxx_global_(?:var_init|array_dtor))$"
)
_THREAD_START = {"start_thread": "pthread_create", "clone": "clone", "clone3": "clone3"}
_ENTRY_NAMES = {"main", "LLVMFuzzerTestOneInput"}
_ABORT_NAMES = {"raise", "gsignal", "abort", "__GI_raise", "__GI_abort", "pthread_kill", "__pthread_kill_implementation"}
# A sanitizer that ends the program after its own report, because of -fno-sanitize-recover, or SPT's allocation limit.
_SANITIZER_END = re.compile(
    r"\b__sanitizer::(?:Die|Abort) ?\(|\b__ubsan_handle_\w+_abort\b|/libubsan\.so|/spt-malloc-limit\.so"
)


def _has_source(frame: Frame) -> bool:
    return bool(frame.place) and not frame.place.endswith(".o")


def _libc_file(frame: Frame) -> str:
    """The name of a source file as glibc's debug information gives it, without its folder and its ending."""
    file = _LIBC_PLACE.match(frame.place)
    return file[1] if file else ""


def _is_c_library(frame: Frame) -> bool:
    if _LIBC_MODULE.search(frame.module) or frame.name.startswith("__GI_"):
        return True
    if not frame.name or len(frame.name) > 80:
        return False
    name = _LIBC_SUFFIX.sub("", _LIBC_PREFIX.sub("", frame.name, count=1))
    if name not in _LIBC_NAMES and frame.name not in _LIBC_INNER_NAMES:
        return False
    return not _has_source(frame) or _libc_file(frame) in (name, *_LIBC_FILES)


def _is_runtime(frame: Frame) -> bool:
    if _RUNTIME_MODULE.search(frame.module) or _RUNTIME_PLACE.search(frame.place):
        return True
    if frame.name.startswith(("std::", "__gnu_cxx::")):
        # Without -g clang names the program's file for these, and Valgrind the header, both without a folder.
        return re.search(r"/.*:\d", frame.place) is None
    return not _has_source(frame) and _RUNTIME_PREFIX.match(frame.name) is not None


def _is_start(frame: Frame) -> bool:
    if _START_UP.match(frame.name):
        return True
    file = _THREAD_START.get(frame.name)
    return file is not None and (
        _libc_file(frame) == file or _LIBC_MODULE.search(frame.module) is not None or not (frame.place or frame.module)
    )


def _program_frames(stack: list[str], kind: str) -> Iterator[Frame]:
    """The program's own frames of a stack, from the failure on.

    The C library ends the stack once a frame was found: below it is what a signal interrupted, or who
    called qsort(). Two kinds go on. Many programs catch SIGSEGV and call abort(), so an abort needs the
    functions below the handler, and an endless recursion may go through the C library.
    """
    found = False
    for line in stack[:MAX_FRAMES]:
        frame = read_frame(line[:MAX_LINE])
        if _is_start(frame):
            return
        if frame.handler or _is_c_library(frame):
            if found and kind not in ("abort", "stack-exhaustion"):
                return
        elif frame.name in _ENTRY_NAMES:
            if not found:
                yield frame
            return
        elif not _is_runtime(frame):
            found = True
            yield frame


def program_stack(report: dict[str, Any], event: dict[str, Any]) -> list[Frame]:
    """The program's own frames of one event of a report, for a reader that wants their files and lines."""
    stack = report["frames"][event["frame_start"]: event["frame_start"] + event["frame_count"]]
    # A report can go on with other stacks, such as the one that allocated the memory. Each starts with #0 again.
    first = next((number for number, line in enumerate(stack) if number and FRAME_ZERO_RE.match(line)), len(stack))
    return list(_program_frames(stack[:first], event["kind"]))


# ---------------------------------------------------------------------------
# The key
# ---------------------------------------------------------------------------


def _key(kind: str, basis: str, stacks: list[list[str]], *, build: str = "", suggestion: str = "",
         reason: str = "") -> dict[str, Any]:
    value = None
    if basis == "functions" or (basis == "offsets" and build):
        text = json.dumps([KEY_VERSION, basis, build, kind, stacks], separators=(",", ":"))
        value = hashlib.sha256(text.encode("ascii")).hexdigest()
    return {
        "version": KEY_VERSION, "value": value, "basis": basis, "kind": kind, "stacks": stacks, "build": build,
        "suggestion": suggestion, "reason": reason,
    }


def compare_keys(left: dict[str, Any], right: dict[str, Any]) -> str:
    """"equal", "different" or "not_comparable". Equal is a hint of one bug, and different is no proof of two."""
    if not left.get("value") or not right.get("value"):
        return "not_comparable"
    if any(left.get(name) != right.get(name) for name in ("version", "basis", "build")):
        return "not_comparable"
    return "equal" if left["value"] == right["value"] else "different"


def _module_name(path: str) -> str:
    return path.rsplit("/", 1)[-1]


# GCC gives a lambda no other name in its debug information.
_LAMBDA = re.compile(r"(?:\{\w+\}(?:::)?)*(?:operator\(\))?")


def _stack_key(kind: str, stacks: list[list[str]], wanted: int, binary: dict[str, str], weak: str) -> dict[str, Any]:
    """The key of a report whose failure is described by `wanted` stacks: one, or two of a race.

    weak says why the stack does not tell the failure's place. The key is then only a suggestion.
    """
    sides: list[list[Frame]] = []
    for stack in stacks:
        frames = []
        if kind == "stack-exhaustion":
            frames = list(_program_frames(stack, kind))
        else:
            seen: set[Any] = set()
            for frame in _program_frames(stack, kind):
                token = frame.name or (frame.module, frame.offset)
                if token not in seen:
                    seen.add(token)
                    frames.append(frame)
                if len(seen) == KEY_FUNCTIONS:
                    break
        if frames:
            sides.append(frames)
    if not sides:
        return _key(kind, "none", [], reason="the crash stack holds only runtime and start-up code" if stacks else "the report has no crash stack")
    if any(not side[0].name and not (side[0].module and side[0].offset) for side in sides):
        return _key(kind, "none", [], reason="the first frame of the program has no readable name and no module offset")

    offsets = any(not side[0].name for side in sides)
    builds: dict[str, str] = {}

    def token(frame: Frame) -> str:
        if frame.name:
            return frame.name
        if not offsets or not frame.offset:
            return "in ?"
        module = _module_name(frame.module)
        build = frame.build_id or (binary.get("build", "") if module == binary.get("name") else "")
        builds[frame.module] = build
        # Not the file's name: a copy of the program can have another one.
        return f"{build.split(':')[-1][:12] or module}+{frame.offset}"

    named: list[list[str]] = []
    for side in sides:
        names = [token(frame) for frame in side]
        if kind == "stack-exhaustion":
            # The functions that come back, in a fixed order: which one ran last does not matter.
            again = sorted(name for name, count in Counter(names).items() if count > 1)
            names = again[:KEY_CYCLE_FUNCTIONS] or list(dict.fromkeys(names))[:KEY_FUNCTIONS]
        named.append(list(dict.fromkeys(names)))
    named.sort()
    hint = f"{kind} in {' and '.join(', '.join(names) for names in named)}"
    if any(all(_LAMBDA.fullmatch(name) for name in names) for names in named):
        weak = weak or "the only function is a lambda, and the log does not say where it is"
    if weak:
        return _key(kind, "none", [], suggestion=hint, reason=weak)
    if len(named) < wanted:
        return _key(kind, "partial", named, suggestion=hint, reason=f"only {len(named)} of {wanted} stacks can be read")
    if not offsets:
        return _key(kind, "functions", named)
    missing = [_module_name(module) for module, build in builds.items() if not build]
    if missing:
        return _key(kind, "offsets", named, suggestion=hint, reason=f"the build of {', '.join(missing)} is not known")
    return _key(kind, "offsets", named, build=",".join(sorted(set(builds.values()))))


# ---------------------------------------------------------------------------
# Logs of several tests and processes
# ---------------------------------------------------------------------------

# What other programs put in front of each line: a CI system or a logger the time, `ctest -V` the number of the test,
# `docker compose` the name of the container, `docker build` the number of the step, and `gh run view --log` the job and
# the step. All but the time tell the lines of programs that ran side by side apart.
_TIME = (r"(?:\[?\d{4}-\d\d-\d\d[T ]\d\d:[\d:.,]{2,18}(?:Z| ?[+-]\d\d:?\d\d)?\]? "
         r"(?:(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL) )?)")
_LANE = r"(?:(?P<test>\d{1,6}): |(?P<name>[\w.-]{1,64}) *\| |(?P<step>\#\d{1,6}) \d{1,7}\.\d{1,3} |(?P<job>[^\t\n]{1,100}\t[^\t\n]{1,100})\t(?=\[?\d{4}-))"
_ANY_LANE = re.sub(r"\?P<\w+>", "?:", _LANE)
_PREFIX_RE = re.compile(rf"{_TIME}?(?:{_LANE}{_TIME}?)?")
_REPORT_LINE = r"(?:\s*#0 |==\d+==(?:ERROR: |WARNING: | \S)|\S+:\d+(?::\d+)?: runtime error: )"
# Such a line in front of a report's own. Without one, nothing is taken off: a program can print "3: text" too.
_PREFIXED_RE = re.compile(rf"^(?=(?:{_TIME}|{_ANY_LANE}))(?:{_TIME})?(?:{_ANY_LANE}(?:{_TIME})?)?{_REPORT_LINE}", re.MULTILINE)
# What a sanitizer itself puts in front of its heading.
_OWN_PREFIX_RE = re.compile(r"\s*(?:==\d+==\s*)?")
# A heading of Valgrind with something else in front.
_VALGRIND_INSIDE_RE = re.compile(r"(?<=.)==\d+== ((?:Invalid (?:read|write|free)|Conditional jump|Use of uninitialised|Process terminating|Mismatched free|Jump to the invalid|"
                                 r"Syscall param|Source and destination|Possible data race|Argument ).*)")
_BEGINS_RE = re.compile(r"(?:ERROR|WARNING): ?(?:\w*Sanitizer|libFuzzer)\b|: runtime error: |^==\d+== [A-Z]")
_ENDS_RE = re.compile(r"^SUMMARY: |^==\d+==(?:ABORTING| *$)|^\[[ =\w-]{10}\] ")
_PID_RE = re.compile(r"==(\d{1,10})==")
# How a test runner says which test the next lines are of. A line of Google Test's first pattern starts a new process.
_GTEST_RE = re.compile(r"\[(==========|----------| RUN      |       OK |  FAILED  |  SKIPPED )\] (\S+)")
_CTEST_RE = re.compile(r"(?:\s+Start|\s*\d+/\d+ Test)\s+#?(\d+): (\S+)")
_PYTEST_RE = re.compile(r"_{3,} (\S+) _{3,}$")
_BLOCK_RE = re.compile(r"-byte region \[0x([0-9a-f]+),0x([0-9a-f]+)\)")
_GLOBAL_RE = re.compile(r" global variable '([^']*)' defined in '[^']*' \(0x([0-9a-f]+)\)")
_VALGRIND_BLOCK_RE = re.compile(r"\s*Address 0x([0-9a-fA-F]+) is ([\d,]+) bytes (before|inside|after) a block of size ([\d,]+) ")
# The C library found its own heap damaged.
_HEAP_CHECK_RE = re.compile(r"\b(?:malloc_printerr|__libc_message)\b")
MAX_SEEN = 20
MAX_EARLIER = 200
# What UBSan calls a value that is wrong before anything is accessed with it.
WRONG_VALUES = ("integer-overflow", "bad-shift", "pointer-overflow", "float-cast")
# Why one error probably follows from another.
FOLLOWS = {
    "same_block": "it is in the same block of memory",
    "same_line": "it is in the same line of the program",
    "after_bad_write": "that one wrote outside its memory, which can break any pointer after it",
}


def _untangled(lines: Iterable[tuple[int, str]]) -> list[tuple[int, str, str]]:
    """(number, line, lane) without what a test runner put in front, and the lines of each report next to each other.

    A lane is the test or the container that printed the line, if the line says it."""
    begin: dict[str, int] = {}
    inside: set[str] = set()
    found = []
    for position, (number, line) in enumerate(lines):
        match = _PREFIX_RE.match(line)
        lane, line = (match["test"] or match["name"] or match["step"] or match["job"] or "", line[match.end():]) if match else ("", line)
        begins = _BEGINS_RE.search(line) is not None
        if begins or lane not in inside:
            begin[lane] = position
        if begins:
            inside.add(lane)
        found.append((begin[lane], number, line, lane))
        if lane in inside and _ENDS_RE.match(line):
            inside.discard(lane)
    found.sort(key=lambda item: item[0])  # stable, so the lines of a report keep their order
    return [item[1:] for item in found]


class _Runs:
    """Which test and which process the lines of a log are from, as far as the log says it."""

    def __init__(self) -> None:
        self.lane = ""
        self.pid: int | None = None
        self.names: dict[str, str] = {}  # of CTest's tests, by number
        self.now: dict[str, tuple[str, str]] = {}  # by lane: CTest's test, and the one inside the program
        self.started: Counter[str] = Counter()  # by lane: another program started, which can get a used number again

    def read(self, line: str, lane: str) -> None:
        self.lane, self.pid = lane, None
        if line.startswith("=="):
            match = _PID_RE.match(line)
            if match:
                self.pid = int(match[1])
        elif line.startswith("["):
            match = _GTEST_RE.match(line)
            if match:
                self._set(lane, case=match[2] if match[1] == " RUN      " else "")
                self.started[lane] += match[1] == "==========" and match[2] == "Running"
        elif line.startswith("___"):
            match = _PYTEST_RE.match(line)
            if match:
                self._set(lane, case=match[1])
        elif line[:1].isspace() or line[:1].isdigit():
            match = _CTEST_RE.match(line)
            if match:
                self.names[match[1]] = match[2]
                self.now[lane] = (match[2], "")
                self.started[lane] += 1

    def _set(self, lane: str, *, case: str) -> None:
        self.now[lane] = (self.now.get(lane, ("", ""))[0], case)

    def ended(self) -> None:
        """The process of this line ended."""
        self.started[self.lane] += 1

    def test(self) -> str:
        suite, case = self.now.get(self.lane, ("", ""))
        return " / ".join(filter(None, (suite or self.names.get(self.lane, self.lane), case)))

    def run(self) -> tuple[str, int]:
        return self.lane, self.started[self.lane]


# ---------------------------------------------------------------------------
# Reports of a log
# ---------------------------------------------------------------------------


@dataclass(eq=False)
class Event:
    line: int
    tool: str
    crash_type: str
    text: str  # the tool's own words
    fatal: bool
    place: str = ""  # UBSan's "file.c:3:9"
    index: int = 0
    occurrences: int = 1
    error: int = 0  # what same_error() says
    sure: bool = True  # False for a line "runtime error:" with other words than UBSan's: only a stack makes it a report
    frame_start: int = 0
    frame_count: int = 0
    thread: str = ""  # gdb: the thread that got the signal
    asked: int | None = None  # of a huge allocation: how many bytes
    access: str | None = None  # "write" or "read": the memory access the sanitizer named
    null: bool = False  # ASan's hint that the address is in the zero page
    pid: int | None = None
    test: str = ""  # the test that ran, if the log names it
    run: tuple[str, int] = ("", 0)  # what _Runs.run() said
    block: tuple[int, int] | None = None  # the block of memory that the address is in or next to
    site: str = ""  # the line of the program that failed
    seen: list[dict[str, Any]] = field(default_factory=list)  # each report of this error, the first MAX_SEEN
    after: bool = True  # whether each report came after one of another error of the same process
    follows: tuple[Event, str] | None = None  # the error that this one probably follows from, and why
    alone: bool = False  # whether a report of it follows from no other error
    also_writes: bool = False  # a report of the same error, or of one that follows from it, was a write
    unread: bool = False  # something unknown stands in front of its lines
    abort_cause: str | None = None  # for an abort: "assert" (the program's own) vs a stopped
    # corruption ("fortify", "stack-protector", "heap-corruption"), told apart by the libc frames
    stacks: list[tuple[str, list[str]]] = field(default_factory=list)

    def crash_stacks(self) -> list[list[str]]:
        """The stacks that say where the program failed, the first one first."""
        if self.tool != "signal":
            return [stack for label, stack in self.stacks if label in ("crash", "access", "lock") and stack]
        after_stop = [stack for label, stack in self.stacks if label == "crash"]
        if after_stop:
            # gdb can print the top frame alone, then the whole stack.
            return [max((stack for stack in after_stop if stack[0] == after_stop[0][0]), key=len)]
        threads = [(label, stack) for label, stack in self.stacks if label.startswith("thread ")]
        named = [stack for label, stack in threads if self.thread and self.thread in label.split("\t")]
        return named[:1] or [stack for _, stack in threads if len(threads) == 1]

    def same_error(self) -> int:
        """Equal for two reports of one error. A program that forks, for example, reports one place many times.

        Numbers and addresses do not count, because they can be others each time. A report without a place and without a
        stack is only the same if all its words are.
        """
        kind = _error_kind(self.text)
        if self.place:
            return hash((self.tool, self.place, kind))
        stacks = []
        for stack in self.crash_stacks():
            starts = ((line, _FRAME_START.match(line)) for line in stack)
            stacks.append(tuple(line[start.end():] if start else line for line, start in starts))
        if self.unread:  # its stack is there, behind something that SPT does not know
            return hash((self.tool, self.text, self.line))
        return hash((self.tool, kind, *sorted(stacks)) if stacks else (self.tool, self.text))

    def report_kind(self) -> str:
        kind = kind_of(self.text)
        if self.asked is not None and self.asked < SMALL_REQUEST and OUT_OF_MEMORY_RE.match(self.text):
            return OUT_OF_MEMORY
        stacks = self.crash_stacks()
        if kind == "deadly-signal" and stacks:
            # libFuzzer does not name the signal, but abort() is on the stack.
            for line in stacks[0][:MAX_FRAMES]:
                frame = read_frame(line[:MAX_LINE])
                if frame.name in _ABORT_NAMES:
                    return "abort"
                if frame.name and not _is_runtime(frame) and not _is_c_library(frame):
                    break
        return kind

    def key(self, binary: dict[str, str]) -> dict[str, Any]:
        kind, stacks = self.report_kind(), self.crash_stacks()
        if self.tool == "signal" and not stacks and self.stacks:
            return _key(kind, "none", [], reason="the log lists several threads and does not say which one failed")
        if self.place and not stacks:
            return _key(kind, "location", [], suggestion=f"{kind} at {self.place}", reason="UBSan printed no stack")
        weak = ""
        if kind == "timeout" or self.text.startswith("out-of-memory (used:"):
            weak = "libFuzzer stopped the program, and the function that ran then can be another one next time"
        elif self.tool == "signal" and not self.fatal:
            weak = f"{self.text} is not a signal of a crash"
        pair = kind in ("data-race", "lock-order")
        stacks = stacks if kind == "lock-order" else stacks[: 2 if pair else 1]
        return _stack_key(kind, stacks, 2 if pair else 1, binary, weak)


def _crash_type(tool: str, text: str) -> str:
    """The name of a failure in the `crash_type` field, as triage-log always gave it."""
    if tool == "asan":
        words = re.match(r"(?:attempting\s+)?([^\s]+)", text)
        name = words[1] if words else "asan-error"
        # "attempting free on address which was not malloc()-ed"
        return "bad-free" if name == "free" else name
    if tool == "libfuzzer":
        return "-".join(text.split("(")[0].split()).lower()[:80] or "libfuzzer-error"
    if tool == "valgrind":
        return {"Invalid read": "invalid-read", "Invalid write": "invalid-write"}.get(text[:13].strip(), "memcheck-error")
    if tool != "ubsan":
        text = re.split(r" on | \(", text, maxsplit=1)[0]  # an address or a process number follows
    fallback = {"ubsan": "undefined-behavior", "tsan": "data-race", "msan": "uninitialized-use"}
    return text.strip()[:80] or fallback.get(tool, f"{tool}-error")


class _Reader:
    """Splits the lines of a log into reports. Keeps at most MAX_EVENTS different ones, and the first fatal one.

    A report of an error that is known already is counted on the first one.
    """

    def __init__(self) -> None:
        self.frames: list[str] = []
        self.valgrind_frames: list[str] = []
        self.kept: list[Event] = []
        self.total = 0  # all reports
        self.not_counted = 0  # lines of the program that only look like UBSan's
        self.errors: dict[int, Event | None] = {}  # the first report of each error. None if it is not kept
        self.last: Event | None = None  # the last report that ended, or the first one of its error
        self.fatal: Event | None = None
        self.only_line: tuple[int, str, str] | None = None  # a SUMMARY or DEADLYSIGNAL line
        self._open: Event | None = None
        self._label = "crash"
        self._stack: list[str] | None = None
        self._next = 0  # the number of the next frame of the open stack
        self._heading: tuple[int, str] | None = None
        self._settled = True
        self._skip = False
        self.runs = _Runs()
        self.writes_left_out = 0  # different errors that are writes, and not kept
        self.unread = 0  # reports with something unknown in front of their lines
        self.mixed = False  # whether a report started inside the report of another process
        self.earlier: dict[tuple[str, int], list[Event]] = {}  # the reports of each run, each error once
        self.placed: set[tuple[Any, ...]] = set()
        self._asked: int | None = None  # the size in the last line that says that memory could not be allocated
        self._pending_cause: str | None = None  # an abort cause seen before its ERROR heading opened the event
        self._pending_cause_line = 0  # the line it was seen on, for an abort event with no report of its own

    def _start(self, event: Event, label: str = "crash") -> None:
        self.settle()
        event.index = self.total
        event.pid, event.test, event.run = event.pid or self.runs.pid, self.runs.test(), self.runs.run()
        event.frame_start = len(self.valgrind_frames if event.tool == "valgrind" else self.frames)
        self.total += 1
        self.kept.append(event)
        self._open, self._label, self._stack, self._settled = event, label, None, False
        if self._pending_cause and event.abort_cause is None:
            event.abort_cause = self._pending_cause
        self._pending_cause = None

    def settle(self) -> None:
        """End the last report: join it to the one before it, count it on the first one of its error, or keep it."""
        if self._settled:
            return
        self._settled, self._open = True, None
        event, before = self.kept[-1], self.last
        if not event.sure and not event.stacks:
            self.kept.pop()
            self.total -= 1
            self.not_counted += 1
            return
        if before is not None and self._ends(before, event):
            self.kept.pop()
            self.total -= 1
            before.fatal = True
            if not before.crash_stacks():
                # UBSan printed no stack, but this report has it, below UBSan's own frames.
                stack = event.crash_stacks()[0]
                own = max(number for number, line in enumerate(stack) if _SANITIZER_END.search(line)) + 1
                before.stacks = [("crash", stack[own:])]
                before.frame_start, before.frame_count = event.frame_start + own, event.frame_count - own
            event = before
        else:
            event.unread = event.unread and not event.stacks
            self.unread += event.unread
            event.error = event.same_error()
            first = self.errors.setdefault(event.error, event)
            if first is not None:
                self._place_in_run(event, first)
            if first is not event:
                self.kept.pop()
            if first is not None and first is not event:
                first.occurrences += 1
                first.fatal = first.fatal or event.fatal
                event = first
        self.last = event
        if event.fatal and self.fatal is None:
            self.fatal = event
        if len(self.kept) > MAX_EVENTS + 1 and self.kept[-2] is not self.fatal:
            left_out = self.kept.pop(-2)
            self.errors[left_out.error] = None
            self.writes_left_out += (left_out.access or _access(left_out.text)) == "write"

    def _place_in_run(self, event: Event, first: Event) -> None:
        """Note where a report was seen, and which earlier error of its process it probably follows from. first is the
        first report of the same error."""
        access = event.access or _access(event.text)
        if first is event:
            event.site = _site(event)
        event.site = first.site
        if len(first.seen) < MAX_SEEN:
            first.seen.append({"line": event.line, "test": event.test, "process": event.pid, "access": access})
        first.also_writes = first.also_writes or access == "write"
        here = (event.run, event.pid, event.block, event.error)
        if here in self.placed:  # the same error again, in the same process
            return
        self.placed.add(here)
        earlier = self.earlier.setdefault(event.run, [])
        others = [old for old in earlier if old.error != event.error and (old.pid == event.pid or None in (old.pid, event.pid))
                  and not _same_access(old, event) and not old.unread and not event.unread]
        first.after = first.after and bool(others)
        cause = next(((old, why) for old in others for why in (_why_after(old, event),) if why), None)
        if cause is None:
            first.alone, first.follows = True, None
        else:
            old = self.errors.get(cause[0].error)
            if old is not None:
                old.also_writes = old.also_writes or access == "write"
                if not first.alone and first.follows is None:
                    first.follows = old, cause[1]
        if len(earlier) < MAX_EARLIER:
            earlier.append(event)

    @staticmethod
    def _ends(before: Event, event: Event) -> bool:
        """Whether a report only says that the program ended because of the report before it."""
        stacks = event.crash_stacks()
        if not event.fatal or not stacks:
            return False
        if event.tool == "valgrind":  # an invalid access, and then the signal it raised
            return before.tool == "valgrind" and before.crash_stacks()[:1] == stacks[:1]
        ends = re.match(r"ABRT|SIGABRT|deadly signal", event.text) is not None
        return ends and before.tool in SANITIZERS and any(_SANITIZER_END.search(line) for line in stacks[0])

    def _numbered(self, line: str, number: str) -> None:
        """A line such as "#3 0x12 in load a.c:3". The program can print numbered lines too: only the next number
        belongs to the open stack, and a first frame of UBSan has an address."""
        event, first, start = self._open, number == "0", _FRAME_START.match(line)
        if event is None or start is None or (event.tool == "ubsan" and first and start[1] is None):
            return
        if first or (self._stack is not None and number == str(self._next)):
            self._frame(line, first, self.frames)

    def _frame(self, line: str, first: bool, frames: list[str]) -> None:
        """Add the last line of `frames` to the open report. `first` starts a new stack."""
        event = self._open
        assert event is not None
        if not event.frame_count:
            event.frame_start = len(frames) - 1
        event.frame_count = len(frames) - event.frame_start
        self._next = 1 if first else self._next + 1
        if first or self._stack is None:
            self._stack = []
            if self._label != "other" and len(event.stacks) < MAX_STACKS:
                event.stacks.append((self._label, self._stack))
        if len(self._stack) < MAX_FRAMES:
            self._stack.append(line)

    def read(self, lines: Iterable[tuple[int, str, str]]) -> None:
        for number, line, lane in lines:
            cause = _abort_cause_in(line)
            if cause:
                if self._open is not None:
                    if _stronger_cause(cause, self._open.abort_cause):
                        self._open.abort_cause = cause  # a libc frame or message inside the open report
                elif _stronger_cause(cause, self._pending_cause):
                    self._pending_cause = cause  # a message line before the ERROR heading opens the event
                    self._pending_cause_line = number
            frame = FRAME_RE.match(line)
            if frame:
                if not STATUS_RE.match(line):
                    self.frames.append(line.strip())
                    if not self._skip:
                        self._numbered(self.frames[-1], frame[1])
                continue
            if len(line) > MAX_LINE:  # a target that ends no line has a report at the end of one
                line = line[-MAX_LINE:] if "ERROR: " in line[-MAX_LINE:] and "ERROR: " not in line[:MAX_LINE] else line[:MAX_LINE]
            if self._skip:
                self._skip = not line.startswith(("=====", "... ["))
                if self._skip:
                    continue
            if not line or line.isspace():
                continue
            self.runs.read(line, lane)
            if self.runs.pid is not None and line.endswith("==ABORTING"):
                self.runs.ended()
            if self._report(number, line) or self._valgrind(number, line):
                continue
            if self._open is not None:
                self._note(line)
            if line.startswith("... [") and CUT_RE.match(line):
                self.settle()

    def _report(self, number: int, line: str) -> bool:
        """A line that starts or ends a report."""
        if UBSAN_MARK in line:
            place, _, text = line.partition(UBSAN_MARK)
            known = re.fullmatch(r"\S.*:\d+", place) is not None
            event = Event(number, "ubsan", _crash_type("ubsan", text), text, False, place if known else "")
            event.sure = _is_ubsan(text)
            self._start(event)
            return True
        if "Sanitizer" in line or "libFuzzer" in line:
            match = HEADER_RE.search(line)
            if match:
                level, name, colon, text = match.groups()
                if level == "WARNING" and not colon:
                    match = NOT_ALLOCATED_RE.search(line)
                    self._asked = int(match[1], 16) if match else None
                    return False  # "AddressSanitizer failed to allocate 0x... bytes": a note, and no report of an error
                tool = TOOLS.get(name, name.lower())
                named = text if colon else ""
                # UBSan's own reports of a signal were always called undefined behaviour here.
                crash_type = _crash_type(tool, "" if tool == "ubsan" else named)
                fatal = level == "ERROR" or (tool == "msan" and bool(colon))
                last = self.last if self._settled else self.kept[-1]
                if tool == "tsan" and text.startswith("signal-unsafe call") and last and last.tool == "libfuzzer" and last.fatal:
                    # libFuzzer handles the crash inside the program. ThreadSanitizer reports the handler's own calls of
                    # malloc(), between the lines of libFuzzer's report.
                    self._skip = True
                    return True
                asked = ASKED_RE.search(text)
                if self._open is not None and None not in (self._open.pid, self.runs.pid) and self._open.pid != self.runs.pid:
                    self.mixed = True
                self._start(Event(number, tool, crash_type, text, fatal, asked=_asked_bytes(asked),
                                  unread=_OWN_PREFIX_RE.fullmatch(line, 0, match.start()) is None))
                return True
            match = REFUSED_RE.search(line.rstrip())
            if match:
                name, text = match.groups()
                self._start(Event(number, TOOLS.get(name, name.lower()), HUGE_ALLOCATION, text, True, asked=self._asked))
                self._asked = None
                return True
            match = SUMMARY_RE.search(line) or DEADLY_RE.search(line)
            if match:
                if self.only_line is None or match.re is SUMMARY_RE:
                    text = match[2] if match.re is SUMMARY_RE else "deadly signal"
                    self.only_line = (number, match[1], text)
                if match.re is SUMMARY_RE:
                    if self._open is not None and match[1] == "UndefinedBehaviorSanitizer":
                        self._open.sure = True
                    self.settle()
                return True
        if "==SPT: " in line:
            match = OVER_LIMIT_RE.search(line.rstrip())
            if match:
                self._start(Event(number, "asan", HUGE_ALLOCATION, match[1], True, asked=int(match[2])))
                return True
        if " signal SIG" in line:
            match = GDB_STOP_RE.match(line)
            if match:
                thread, signal = match.groups()
                event = Event(number, "signal", f"signal-{signal.lower()}", signal, signal in CRASH_SIGNALS)
                event.thread = thread or ""
                self._start(event)
                return True
        return False

    def _valgrind(self, number: int, line: str) -> bool:
        """Valgrind: a heading, stacks, and indented notes between them."""
        frame = VALGRIND_LOC_RE.match(line.strip()) if " 0x" in line else None
        if frame:
            self.valgrind_frames.append(frame[1].strip())
        match = VALGRIND_RE.match(line)
        if match is None:
            inside = _VALGRIND_INSIDE_RE.search(line) if "== " in line and not line.startswith("==") else None
            if inside:
                before = self.total
                self._valgrind_report(number, inside[1])
                if self.total > before and self._open is not None:
                    self._open.unread = True
            return inside is not None
        text = match[1]
        if not text.strip():
            self._heading = None
        elif frame:
            if self._heading is not None:
                self._valgrind_report(*self._heading)
                self._heading = None
            if self._open is not None and self._open.tool == "valgrind":
                self._frame(self.valgrind_frames[-1], text.lstrip().startswith("at "), self.valgrind_frames)
        elif text[0] != " ":
            if not re.match(r"Thread \d+.*:$|Locks held: ", text):
                self._heading = (number, text)
        elif self._open is not None and self._open.tool == "valgrind" and self._open.stacks and self._heading is None:
            self._label = "other"
            block = _VALGRIND_BLOCK_RE.match(text)
            if block and self._open.block is None:
                address, away, size = int(block[1], 16), int(block[2].replace(",", "")), int(block[4].replace(",", ""))
                start = address + away if block[3] == "before" else address - away - (size if block[3] == "after" else 0)
                self._open.block = start, start + size
        # A sanitizer's lines can start with "==123==" too.
        return self._open is None or self._open.tool == "valgrind"

    def _valgrind_report(self, number: int, text: str) -> None:
        signal = VALGRIND_SIGNAL_RE.match(text)
        if text.startswith("This conflicts with a previous ") and self._open is not None:
            self._label, self._stack = "access", None  # Helgrind: the other side of a race
            return
        if (signal and signal[1] not in CRASH_SIGNALS) or (
            " in loss record " in text and " definitely lost " not in text
        ):
            self.settle()  # stopped from outside, or memory that is not known to be lost
            return
        event = Event(number, "valgrind", _crash_type("valgrind", text), signal[1] if signal else text, bool(signal))
        self._start(event, "access" if text.startswith("Possible data race ") else "crash")

    def _note(self, line: str) -> None:
        """A heading inside a report: what the next stack is."""
        event = self._open
        assert event is not None
        direction = _ACCESS_DIR_RE.match(line)
        if direction and event.access is None:  # keep the primary access (the crash's own, before any "Previous")
            event.access = direction.group(1).lower()
        signal = _ACCESS_SIGNAL_RE.search(line)
        if signal and event.access is None:  # a SEGV says it on a line of its own, below the heading
            event.access = signal.group(1).lower()
        if _NULL_ADDR_RE.search(line):
            event.null = True
        if event.block is None and " is located " in line:
            block, variable = _BLOCK_RE.search(line), _GLOBAL_RE.search(line)
            if block:
                event.block = int(block[1], 16), int(block[2], 16)
            elif variable:
                event.block = int(variable[2], 16), 0
        if ACCESS_RE.match(line):
            self._label = "access"
        elif LOCK_RE.match(line):
            self._label = "lock"
        elif event.tool == "lsan" and LEAK_RE.match(line):
            # Each leak is a bug of its own.
            if event.stacks:
                self._start(Event(event.line, event.tool, event.crash_type, event.text, event.fatal))
            self._label = "crash"
        elif event.tool == "signal":
            thread, switch = GDB_THREAD_RE.match(line), GDB_SWITCH_RE.match(line)
            if thread:
                self._label = f"thread \t{thread[1]}\t{thread[2]}"
            elif switch and not event.thread:
                event.thread = switch[1]
        elif "failed to restore the stack" in line:
            pass
        elif line.rstrip().endswith(":") or OTHER_RE.search(line):
            self._label = "other"


def _site(event: Event) -> str:
    """The line of the program that a report is about, or ""."""
    if event.place:
        return ":".join(_source_line(event.place))
    kind = kind_of(event.text)
    frame = next((frame for stack in event.crash_stacks()[:1] for frame in _program_frames(stack, kind)), None)
    return ":".join(_source_line(frame.place)) if frame is not None and frame.place else ""


def _same_access(old: Event, event: Event) -> bool:
    """Whether two sanitizers reported one access, so that neither report follows from the other.

    A wrong value, such as an overflowed index, is an error of its own, and an access in its line can follow from it."""
    return bool(event.site) and old.site == event.site and old.tool != event.tool and kind_of(old.text) not in WRONG_VALUES


def _why_after(old: Event, event: Event) -> str:
    """Why an error probably follows from an earlier one of the same process: a key of FOLLOWS, or ""."""
    if event.block is not None and event.block == old.block:
        return "same_block"
    if event.site and event.site == old.site:
        return "same_line"
    wrote = old.access == "write" and kind_of(old.text) in ("out-of-bounds", "use-after-free", POISONED)
    kind = kind_of(event.text)
    # ASan calls some broken pointers null too. Nothing tells them from a real null, so they are left alone.
    broken = (kind == "bad-access" and not event.null) or kind == "bad-free" or (
        kind == "abort" and any(_HEAP_CHECK_RE.search(line) for stack in event.crash_stacks()[:1] for line in stack))
    return "after_bad_write" if wrote and broken else ""


# ---------------------------------------------------------------------------
# The hashes SPT always had
# ---------------------------------------------------------------------------

ASAN_ERR_RE = re.compile(r"ERROR: AddressSanitizer:\s*(?:attempting\s+)?([^\s]+)")
LIBFUZZER_ERR_RE = re.compile(r"ERROR: libFuzzer:\s*([^\n(]+)")
LIBFUZZER_ASAN_NOTE = "Combine libFuzzer with AddressSanitizer"
UBSAN_ERR_RE = re.compile(r"runtime error:\s*([^\n]+)")
TSAN_ERR_RE = re.compile(r"WARNING: ThreadSanitizer:\s*([^\n]+)")
MSAN_ERR_RE = re.compile(r"WARNING: MemorySanitizer:\s*([^\n]+)")


def _first_names(text: str, signal: str) -> tuple[str, str]:
    """(sanitizer, crash type) of a whole log, as the old hashes need them. ("unknown", "unknown") if none fits."""
    # libFuzzer's crash note ("Combine libFuzzer with AddressSanitizer ...") is not an ASan report.
    if "AddressSanitizer" in text.replace(LIBFUZZER_ASAN_NOTE, ""):
        match = ASAN_ERR_RE.search(text)
        if match:
            return "asan", "bad-free" if match[1] == "free" else match[1]
        return "asan", "deadly-signal" if "AddressSanitizer:DEADLYSIGNAL" in text else "asan-error"
    if "UndefinedBehaviorSanitizer" in text or "runtime error:" in text:
        match = UBSAN_ERR_RE.search(text)
        return "ubsan", match[1].strip()[:80] if match else "undefined-behavior"
    if "ThreadSanitizer" in text:
        match = TSAN_ERR_RE.search(text)
        return "tsan", match[1].strip()[:80] if match else "data-race"
    if "MemorySanitizer" in text:
        match = MSAN_ERR_RE.search(text)
        return "msan", match[1].strip()[:80] if match else "uninitialized-use"
    match = LIBFUZZER_ERR_RE.search(text)
    if match:
        # libFuzzer's own handler reported the crash (for example abort() without a sanitizer report).
        return "libfuzzer", "-".join(match[1].split()).lower()[:80] or "libfuzzer-error"
    if "Memcheck" in text or "Invalid read" in text or "Invalid write" in text:
        if "Invalid read" in text:
            return "valgrind", "invalid-read"
        return "valgrind", "invalid-write" if "Invalid write" in text else "memcheck-error"
    if signal:
        return "signal", f"signal-{signal.lower()}"
    return "unknown", "unknown"


def crash_hashes(sanitizer: str, crash_type: str, frames: list[str], top_frame: str = "") -> dict[str, str]:
    """stack_hash and dedup_hash hold frame lines as printed, so they change with addresses, paths and lines."""
    basis = "\n".join(frames[:5]) or top_frame or crash_type
    dedup_basis = f"{sanitizer}:{crash_type}:{frames[0] if frames else ''}"
    return {
        "stack_hash": hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16],
        "dedup_hash": hashlib.sha256(dedup_basis.encode("utf-8")).hexdigest()[:16],
        "similarity_key": dedup_basis,
    }


# ---------------------------------------------------------------------------
# The whole report
# ---------------------------------------------------------------------------


UBSAN_BYTES = b" runtime error: "  # with color=always the colon before it is not next to it
TSAN_START = b"WARNING: ThreadSanitizer: "
TSAN_END = b"SUMMARY: ThreadSanitizer: "
# The line of the error, notes with the bytes in memory and a line that points at one of them, the stack, the summary.
_UBSAN_REPORT = re.compile(
    rb"[^\n]*\n(?:[^\n]*note: [^\n]*\n(?:(?![^\n]*error: )[ \t\x1b][^\n#]*\n){0,2})*"
    rb"((?:[ \t]*#\d+[ \t][^\n]*\n)*)(SUMMARY: UndefinedBehaviorSanitizer: [^\n]*\n)?"
)


def _errors_between(path: Path, start: int, end: int, stop: Callable[[], bool]) -> tuple[list[tuple[int, bytes]], bool]:
    """(the first report of each error in a part of a log, with its place; whether the whole part was searched).

    These are the errors that let the program go on. UBSan's report starts with the line that names the error, and
    ThreadSanitizer's ends with it.
    """
    found: dict[Any, tuple[int, bytes]] = {}
    others: set[Any] = set()  # lines of the program that only look like UBSan's
    with path.open("rb") as log, path.open("rb") as again:
        at = log.seek(start)
        while at < end:
            if stop():
                return list(found.values()), False
            block = log.read(min(BLOCK_BYTES, end - at))
            if at + len(block) < end:
                block += log.readline(MAX_LINE)
            if not block:
                break
            if UBSAN_BYTES in block or TSAN_END in block:
                for line in dict.fromkeys(block.split(b"\n")):  # a program can print one line again and again
                    line = line[:MAX_LINE]
                    error: tuple[str, ...]
                    if UBSAN_BYTES in line:
                        place, mark, text = _text(line).partition(UBSAN_MARK)
                        if not mark:
                            continue
                        error = (*place.splitlines()[-1:], _error_kind(text))
                    elif TSAN_END in line:
                        error = (_text(line),)
                    else:
                        continue
                    if error in found or error in others:
                        continue
                    if len(found) == MAX_EXCERPTS:
                        return list(found.values()), False
                    inside = 0 if block.startswith(line) else block.find(b"\n" + line) + 1
                    first = at + inside
                    if UBSAN_BYTES in line:
                        report = block[inside:inside + EXCERPT_BYTES]
                        if len(report) < EXCERPT_BYTES:
                            again.seek(first)
                            report = again.read(EXCERPT_BYTES)
                        whole = _UBSAN_REPORT.match(report)
                        if _is_ubsan(text) or (whole and (whole[1] or whole[2])):
                            found[error] = first, whole[0] if whole else report
                        elif len(others) < MAX_OTHERS:
                            others.add(error)
                    else:
                        before = max(start, first - EXCERPT_BYTES)
                        again.seek(before)
                        report = again.read(first - before)
                        heading = report.rfind(TSAN_START)
                        skip = report.rfind(b"\n", 0, heading) + 1 if heading >= 0 else len(report)
                        found[error] = before + skip, report[skip:] + line + b"\n"
            at += len(block)
    return list(found.values()), True


def _without_cut_report(data: bytes) -> bytes:
    """The first part of a log up to its last whole line, or up to a report that can go on after it."""
    data = data[: data.rfind(b"\n") + 1] or data
    near = max(0, len(data) - EXCERPT_BYTES)
    last = data.rfind(TSAN_START, near)
    if last < 0 or TSAN_END in data[last:]:
        last = data.rfind(UBSAN_BYTES, near)
        whole = _UBSAN_REPORT.match(data, data.rfind(b"\n", 0, last) + 1) if last >= 0 else None
        if whole is None or whole.end() < len(data):
            return data
    return data[: data.rfind(b"\n", 0, last) + 1] or data


def _read_parts(path: Path, cancelled: Callable[[], bool]) -> tuple[bytes, str, bool]:
    """(the bytes to read, a limitation or "", whether every error of the log is in these bytes)."""
    started = time.monotonic()
    with path.open("rb") as fh:
        data = fh.read(HEAD_BYTES)
        size = fh.seek(0, 2)
        if size <= HEAD_BYTES + TAIL_BYTES:
            fh.seek(len(data))
            return data + fh.read(), "", True
        fh.seek(size - TAIL_BYTES)
        tail = fh.read(TAIL_BYTES)
    tail = tail[tail.find(b"\n") + 1:]
    data = _without_cut_report(data)
    found, searched = _errors_between(
        path, len(data), size - len(tail),
        lambda: time.monotonic() - started > (CANCELLED_SEARCH_SECONDS if cancelled() else SEARCH_SECONDS),
    )
    parts, end = [data], len(data)
    for at, part in [*sorted(found), (size - len(tail), tail)]:
        parts += [CUT_MARK % max(at - end, 0), part]
        end = at + len(part)
    limitation = (
        f"Crash log truncated: {size} bytes, only the first {HEAD_BYTES} and the last {TAIL_BYTES} were read, and "
        "between them the first report of each UBSan and ThreadSanitizer error"
    )
    if not searched:
        limitation += ". The search between them stopped early, so there can be more errors"
    return b"".join(parts), limitation, searched


def read_log(path: Path) -> tuple[bytes, str]:
    """(the bytes to read, a limitation or ""). Of a long log, the start, the end and some reports between them."""
    return _read_parts(path, lambda: False)[:2]


def read_report(path: Path, *, binary: dict[str, str] | None = None, stopped: bool = False,
                ended_signal: str = "", cancelled: Callable[[], bool] = lambda: False) -> dict[str, Any]:
    """parse_log() for the output of a run, where the program can print null bytes too. It never fails: a log that
    cannot be read must not cost a job its other results.

    limitation says what was not read. readable and searched are False if nothing was, and if the search for errors in a
    very long log stopped early: soon after cancelled() is true, for example. log is the file next to path that the line
    numbers are for: of a very long log, the parts that were read.
    """
    try:
        raw, limitation, searched = _read_parts(path, cancelled)
        raw = raw.replace(b"\x00", b"?")
        report = parse_log(raw, binary=binary, stopped=stopped, ended_signal=ended_signal)
        log = path
        if limitation:
            report["limitations"].append(limitation)
            log = path.with_name(f"{path.stem}-read.log")
            log.write_bytes(raw)
        report.update(limitation=limitation, readable=True, searched=searched, log=log.name)
    except Exception as exc:  # noqa: BLE001 - see above
        limitation = f"{path.name} could not be read: {type(exc).__name__}: {exc}"
        report = {**_malformed("unreadable-log", limitation), "limitation": limitation, "readable": False,
                  "searched": False, "log": path.name}
    return report


def binary_identity(path: Path | None) -> dict[str, str]:
    """The name, SHA-256 and GNU build ID of a program, and the build to use in a key. Empty without a file."""
    if path is None or path.is_symlink() or not path.is_file():
        return {}
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    build_id = elf_build_id(path)
    return {
        "name": path.name, "sha256": digest.hexdigest(), "build_id": build_id,
        "build": build_id or f"sha256:{digest.hexdigest()}",
    }


def elf_build_id(path: Path) -> str:
    """The GNU build ID of an ELF file, or ""."""
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
            if head[:4] != b"\x7fELF" or head[4] not in (1, 2) or head[5] not in (1, 2):
                return ""
            order, wide = "<" if head[5] == 1 else ">", head[4] == 2
            table, = struct.unpack_from(order + ("Q" if wide else "I"), head, 32 if wide else 28)
            entry_size, entries = struct.unpack_from(order + "HH", head, 54 if wide else 42)
            for number in range(entries):
                fh.seek(table + number * entry_size)
                entry = fh.read(entry_size)
                if struct.unpack_from(order + "I", entry)[0] != 4:  # PT_NOTE
                    continue
                if wide:
                    offset, size, align = (struct.unpack_from(order + "Q", entry, at)[0] for at in (8, 32, 48))
                else:
                    offset, size, align = (struct.unpack_from(order + "I", entry, at)[0] for at in (4, 16, 28))
                fh.seek(offset)
                notes, at = fh.read(min(size, 64 * 1024)), 0
                align = 8 if align == 8 else 4
                while at + 12 <= len(notes):
                    name_size, text_size, note = struct.unpack_from(order + "III", notes, at)
                    name_end = at + 12 + name_size
                    start = -(-name_end // align) * align
                    if note == 3 and notes[at + 12:name_end] == b"GNU\x00" and 0 < text_size <= 64:
                        text = notes[start:start + text_size]
                        return text.hex() if len(text) == text_size else ""
                    at = -(-(start + text_size) // align) * align
    except (OSError, struct.error, IndexError, OverflowError):
        pass
    return ""


def identity(report: dict[str, Any], binary: dict[str, str], *, job_id: str, triaged_at: str) -> dict[str, Any]:
    """Which build and which triage job a report is about. A disagreement goes into the report's limitations."""
    name, main = binary.get("name", ""), report["main_event"]
    in_log = ""
    if name:
        lines = [line for line in report["frames"] if f"/{name}+0x" in line and "(BuildId: " in line]
        in_log = read_frame(lines[0][:MAX_LINE]).build_id if lines else ""
    else:
        # Without the program: the last module of the crash stack that is neither libc nor a runtime library.
        for event in report["events"]:
            if event["index"] == main:
                stack = report["frames"][event["frame_start"]: event["frame_start"] + event["frame_count"]][:MAX_FRAMES]
                for number, line in enumerate(stack):
                    if number and FRAME_ZERO_RE.match(line):
                        break
                    frame = read_frame(line[:MAX_LINE])
                    if not _LIBC_MODULE.search(frame.module) and not _RUNTIME_MODULE.search(frame.module):
                        in_log = frame.build_id or in_log
    in_file = binary.get("build_id", "")
    if in_file and in_log and in_file != in_log:
        report["limitations"].append(f"The log is of another build of {name}: build ID {in_log}, the file has {in_file}")
    return {
        "binary_sha256": binary.get("sha256", ""),
        "build_id": in_file or in_log,
        "build_id_source": "binary" if in_file else ("log" if in_log else "none"),
        "triage_job_id": job_id,
        "triaged_at": triaged_at,
        "campaign": None,
    }


def _source_line(place: str) -> tuple[str, str]:
    """(file name, line) of "dir/file.c:12:3" or "dir/file.c:12"."""
    match = re.fullmatch(r"(.+?):(\d+)(?::\d+)?", place.rsplit("/", 1)[-1])
    return (match[1], match[2]) if match else ("", "")


def _location(frame: str) -> str:
    match = LOC_RE.search(frame)
    return match[1] if match else ""


def program_function(frames: list[str]) -> str:
    """The program's first function on gdb's stack of a crash, else the function on top. "" if neither has a name."""
    named = [frame.name for frame in _program_frames(frames, "abort") if frame.name]
    return next(iter(named), read_frame(frames[0]).name if frames else "")


def sanitizer_ended(frames: list[str]) -> bool:
    """Whether gdb's stack of an abort shows that a sanitizer ended the program after its own report."""
    return any(_SANITIZER_END.search(line) for line in frames)


def check_signal(report: dict[str, Any], signal: str) -> bool:
    """False if a signal ended the program and no report of the log is known to be about it.

    UBSan and ThreadSanitizer print a report and let the program go on. If it crashes later without another report,
    the key of the harmless one would be the same for every such crash, so the report then loses its key. Valgrind's
    logs are left alone: the program runs without Valgrind when triage reproduces the crash.
    """
    main = next((event for event in report["events"] if event["index"] == report["main_event"]), None)
    if not signal or main is None or main["fatal"] or main["tool"] == "valgrind":
        return True
    report["crash_key"] = _key("unknown", "none", [], reason=f"no report of the log is known to be about the {signal} that ended the program")
    report["limitations"].append(
        f"The program ended with {signal}, and no report of the log is known to be about it. The top-level fields "
        f"describe report {main['index'] + 1}, which may be harmless; see debugger"
    )
    return False


def _malformed(crash_type: str, limitation: str) -> dict[str, Any]:
    return {
        "parse_status": "malformed", "sanitizer": "unknown", "crash_type": crash_type, "signal": "", "frames": [],
        "top_frame": "", "source_location": "", "limitations": [limitation], "events": [], "main_event": None,
        "events_total": 0, "events_omitted": 0, "events_distinct": 0, "crash_key": _key("unknown", "none", [], reason=limitation),
        **crash_hashes("unknown", crash_type, []),
    }


def _lines(text: str, number: int) -> Iterator[tuple[int, str]]:
    """Each line with its number in the file. One line of the file can hold several lines of a terminal."""
    for number, line in enumerate(text.split("\n"), number):
        if BREAK_RE.search(line):
            for part in line.splitlines():
                yield number, part
        else:
            yield number, line


def _text(raw: bytes) -> str:
    return COLOR_RE.sub("", raw.decode("utf-8", errors="replace"))


def parse_log(raw: bytes, *, binary: dict[str, str] | None = None, stopped: bool = False,
              ended_signal: str = "") -> dict[str, Any]:
    """Everything triage reads from a log. The same bytes always give the same result.

    binary is what binary_identity() says about the program, for frames without a function name. stopped says
    that a sanitizer ended the program, for a caller that knows how it ended: the last report is then the
    fatal one, if no other is. ended_signal is the signal the process really ended with, when the caller
    knows it (e.g. "SIGABRT"): it lets a bare glibc corruption message with no report become an abort event
    only when the process truly aborted, so a program that merely prints the message and exits is not scored.
    """
    head = raw[:HEAD_BYTES]
    if not head.strip():
        return _malformed("empty-log", "Crash log is empty")
    if b"\x00" in head:
        return _malformed("binary-or-corrupt-log", "Crash log contains null bytes and cannot be parsed as text")
    # Whole lines of the first part, which alone feeds the old hashes, and then the rest.
    cut = FIRST_CUT_RE.search(head)
    split = cut.start() + 1 if cut else head.rfind(b"\n") + 1 if len(raw) > HEAD_BYTES else len(raw)
    text = _text(raw[:split])
    reader = _Reader()
    rest = _lines(_text(raw[split:]), text.count("\n") + 1) if split < len(raw) else iter(())
    if _PREFIXED_RE.search(text):
        reader.read(_untangled(itertools.chain(_lines(text, 1), rest)))
        first_frames, first_valgrind_frames = len(reader.frames), len(reader.valgrind_frames)
    else:
        reader.read((number, line, "") for number, line in _lines(text, 1))
        first_frames, first_valgrind_frames = len(reader.frames), len(reader.valgrind_frames)
        reader.read((number, line, "") for number, line in rest)
    reader.settle()

    signal_match = SIGNAL_RE.search(text)
    signal = signal_match[1] if signal_match else ""
    sanitizer, crash_type = _first_names(text, signal)
    use_valgrind = not reader.frames and (sanitizer == "valgrind" or any(e.tool == "valgrind" for e in reader.kept))
    frames = reader.valgrind_frames if use_valgrind else reader.frames
    old_frames = reader.frames[:first_frames]
    if not old_frames and sanitizer == "valgrind":
        old_frames = reader.valgrind_frames[:first_valgrind_frames]
    hashes = crash_hashes(sanitizer, crash_type, old_frames)

    events, main = reader.kept, reader.fatal
    if not events and reader.only_line is not None:
        # The rest of the report is missing: only its last or its first line is there.
        number, name, message = reader.only_line
        tool = TOOLS.get(name, name.lower())
        known = crash_type if sanitizer == tool else _crash_type(tool, message)
        events = [Event(number, tool, known, message, tool != "ubsan")]
        reader.total = 1
    if not events and reader._pending_cause in _CORRUPTION_CAUSES and ended_signal == "SIGABRT":
        # A program built WITHOUT a sanitizer that hits a FORTIFY_SOURCE check, the stack protector or the
        # allocator's own check prints glibc's "*** ... detected ***" (or "free(): ...") line and aborts
        # with SIGABRT, with no sanitizer report and no stack. That message is a stopped memory corruption;
        # record it as an abort so triage does not read it as an unclassified crash. A program can print
        # the text itself, so this needs the process to have really ended with SIGABRT, not the line alone;
        # the cause stays a guess, which finding_report scores as a stopped overflow, never a certain low.
        synthetic = Event(reader._pending_cause_line or 1, "signal", "signal-sigabrt", "SIGABRT", True)
        synthetic.abort_cause = reader._pending_cause
        events = [synthetic]
        reader.total = 1
    if main is None and events:
        main = events[0]
        if stopped:
            main = reader.last or main
            main.fatal = True

    limitations: list[str] = []
    if main is not None:
        sanitizer, crash_type = main.tool, main.crash_type
        stacks = main.crash_stacks()
        top_frame = stacks[0][0] if stacks else ""
    else:
        top_frame = frames[0] if frames else ""
        if sanitizer == "unknown":
            limitations.append("No known sanitizer or signal signature matched")
    if not top_frame:
        limitations.append("No symbolized stack frames found")
    if reader.total > 1 and main is not None:
        limitations.append(
            f"The log holds {reader.total} reports; the top-level fields describe report {main.index + 1}, see events"
        )
    if reader.not_counted:
        limitations.append(
            f'{reader.not_counted} lines with "runtime error:" are not counted: they have other words than UBSan\'s and no stack'
        )

    if reader.unread:
        limitations.append(
            f"{reader.unread} reports have something in front of each line that SPT does not know, so their stacks are not read, and they are not "
            "compared with each other. Take it off, for example with sed, and try again"
        )
    if reader.mixed:
        limitations.append(
            "Processes that ran side by side wrote into each other's reports, so stacks can be cut or missing. "
            "Run the tests one at a time, or give each process its own file with log_path= in the options of the sanitizer"
        )

    listed = events[:MAX_EVENTS]
    if main is not None and main not in listed:
        listed = [*events[: MAX_EVENTS - 1], main]
    writes = reader.writes_left_out + sum((event.access or _access(event.text)) == "write" for event in events if not any(event is one for one in listed))
    if writes:
        limitations.append(f"{writes} errors that are writes are not listed, because the log has more than {MAX_EVENTS} different errors")
    program = binary or {}
    crashed = None
    if main is not None and main.fatal and any(event.tool == "ubsan" and event.place for event in listed):
        crashed = next((frame for stack in main.crash_stacks()[:1] for frame in _program_frames(stack, "")), None)
    records = [_record(event, program, use_valgrind, main, crashed) for event in listed]
    for event, record in zip(listed, records):
        old, why = event.follows or (None, "")
        record.update(
            seen=event.seen or [{"line": event.line, "test": event.test, "process": event.pid, "access": record["access"]}],
            after_another_error=event.after and bool(event.seen),
            probably_follows={"line": old.line, "why": why} if any(old is one for one in listed) else None,
            also_writes=event.also_writes and record["access"] != "write",
        )
    return {
        "parse_status": "parsed" if sanitizer != "unknown" else "unrecognized",
        "sanitizer": sanitizer,
        "crash_type": crash_type,
        "signal": signal,
        "frames": frames,
        "top_frame": top_frame,
        "source_location": _location(top_frame),
        "limitations": limitations,
        "events": records,
        "main_event": main.index if main is not None else None,
        "events_total": reader.total,
        "events_omitted": reader.total - sum(record["occurrences"] for record in records),
        "events_distinct": len(reader.errors) or len(events),
        "crash_key": next(
            (record["crash_key"] for record in records if main is not None and record["index"] == main.index),
            _key("unknown", "none", [], reason="the log holds no report"),
        ),
        **hashes,
    }


# Whether a memory fault was a write or a read, and whether it hit a null or near-null (zero page) address.
# A write past a buffer is worse than a read; a null dereference is a reliable crash, not a wild access.
_ACCESS_SIZE_RE = re.compile(r"\b(WRITE|READ) of size \d", re.IGNORECASE)
_ACCESS_SIGNAL_RE = re.compile(r"caused by a (WRITE|READ) memory access", re.IGNORECASE)
_NULL_ADDR_RE = re.compile(r"(?:unknown )?address 0x0{6,}\b|points to the zero page|\bzero page\b", re.IGNORECASE)
# The faulting address and the program counter, from a sanitizer heading such as
# "SEGV on unknown address 0xADDR (pc 0xPC bp ...)". The address tells a null dereference from a wild
# access; pc == the address means the program jumped to that address (a corrupted code pointer).
_FAULT_ADDR_RE = re.compile(r"\bon (?:unknown )?address 0x([0-9a-fA-F]+)")
_PC_RE = re.compile(r"\(pc 0x([0-9a-fA-F]+)")
_BP_RE = re.compile(r"\bbp 0x([0-9a-fA-F]+)")
_SP_RE = re.compile(r"\bsp 0x([0-9a-fA-F]+)")

# An abort (SIGABRT) is the program stopping itself. Why it stopped decides whether it is a clean crash
# or a caught memory corruption. The libc helper in the stack, or the message line, tells them apart:
# the program's own assert vs a FORTIFY_SOURCE check, the stack protector, or the allocator's own
# consistency check. A caught corruption is a stopped overflow, not a clean crash.
_ABORT_CAUSES = (
    ("heap-corruption", re.compile(r"malloc_printerr|double free or corruption|\bfree\(\): |\bmalloc\(\): ")),
    ("stack-protector", re.compile(r"__stack_chk_fail|stack smashing detected|__stack_smash")),
    ("fortify", re.compile(r"__fortify_fail|__chk_fail|buffer overflow detected")),
    # "assert" is read ONLY from the real libc frame, never from a printed "Assertion ... failed" line:
    # a program can print that text from attacker input without any assertion firing.
    ("assert", re.compile(r"__assert_fail|__assert_perror")),
)
# A corruption message is firmer proof than a program's assertion, so it overrides an "assert" already set
# (e.g. a forged-looking message followed by the allocator's own "free(): invalid pointer").
_CORRUPTION_CAUSES = frozenset({"heap-corruption", "stack-protector", "fortify"})

# When several abort helpers show up in one stack, the most specific cause wins. glibc routes the
# stack-protector abort (and some heap-corruption aborts) through __fortify_fail / __fortify_fail_abort
# and __libc_message as well, so on a real Rocky 8 (glibc 2.28) stack smash the frames read
# __fortify_fail_abort ABOVE __stack_chk_fail. A bare "fortify" match is therefore the least specific
# corruption signal: __stack_chk_fail (stack-protector) and malloc_printerr (heap-corruption) name the
# real check and override it. Any caught corruption still overrides the program's own "assert".
_CAUSE_RANK = {"assert": 0, "fortify": 1, "heap-corruption": 2, "stack-protector": 2}


def _stronger_cause(new: str, current: str | None) -> bool:
    """True when abort cause `new` is firmer than the one already set (None means nothing is set)."""
    if current is None:
        return True
    return _CAUSE_RANK.get(new, 0) > _CAUSE_RANK.get(current, 0)


def _abort_cause_in(line: str) -> str | None:
    for cause, pattern in _ABORT_CAUSES:
        if pattern.search(line):
            return cause
    return None


def _access(text: str) -> str | None:
    """`write` or `read` when the sanitizer or signal report names the memory access, else None."""
    m = _ACCESS_SIZE_RE.search(text) or _ACCESS_SIGNAL_RE.search(text)
    return m.group(1).lower() if m else None


def _null_deref(text: str) -> bool:
    return bool(_NULL_ADDR_RE.search(text))


def _hex_group(pattern: "re.Pattern[str]", text: str) -> int | None:
    m = pattern.search(text)
    return int(m.group(1), 16) if m else None


def _record(
    event: Event, binary: dict[str, str], use_valgrind: bool, main: Event | None, crashed: Frame | None
) -> dict[str, Any]:
    """An entry of `events`. crashed is the program's first frame in the fatal report."""
    stacks = event.crash_stacks()
    top_frame = stacks[0][0] if stacks else ""
    key = event.key(binary)
    # For a stack overflow: genuine runaway recursion fills the stack until the guard page stops it, so
    # the sanitizer prints a very deep stack of the repeating cycle and never reaches an entry frame
    # (_program_frames stops at main/_start). A few repeated frames above main are NOT proof: a shallow
    # stack means the exhaustion came from one big frame (an input-sized local array) that can jump the
    # guard page. The depth is read from the frames, so it does not depend on bp/sp, which a build without
    # frame pointers reuses for other values.
    stack_recursion = None
    if key["kind"] == "stack-exhaustion" and stacks:
        names = [frame.name for frame in _program_frames(stacks[0], key["kind"]) if frame.name]
        repeats = any(count > 1 for count in Counter(names).values())
        stack_recursion = repeats and len(names) >= RECURSION_DEPTH
    in_frames = event.tool != "valgrind" or use_valgrind
    same_place = None
    if main is not None and main is not event and crashed is not None and event.tool == "ubsan" and event.place:
        # GCC prints UBSan's report and then ASan's for one null write or one division by zero.
        if crashed.place and _source_line(crashed.place) == _source_line(event.place):
            same_place = main.index
    return {
        "index": event.index,
        "line": event.line,
        "tool": event.tool,
        "crash_type": event.crash_type,
        "kind": key["kind"],
        "fatal": event.fatal,
        "occurrences": event.occurrences,
        "top_frame": top_frame,
        "source_location": _location(top_frame) or event.place,
        "frame_start": event.frame_start if in_frames else 0,
        "frame_count": event.frame_count if in_frames else 0,
        "crash_key": key,
        "same_place_as": same_place,
        "requested_bytes": event.asked if key["kind"] == HUGE_ALLOCATION else None,
        "access": event.access or _access(event.text),
        "null_deref": event.null or _null_deref(event.text),
        "fault_address": _hex_group(_FAULT_ADDR_RE, event.text),
        "pc": _hex_group(_PC_RE, event.text),
        "bp": _hex_group(_BP_RE, event.text),
        "sp": _hex_group(_SP_RE, event.text),
        "abort_cause": event.abort_cause,
        "stack_recursion": stack_recursion,
    }


# ---------------------------------------------------------------------------
# Findings, and a crash compared with an earlier one
# ---------------------------------------------------------------------------

TOOL_NAMES = {short: name for name, short in TOOLS.items()} | {"valgrind": "Valgrind", "signal": "gdb"}
BEYOND_LIMIT_RULE = "crashes-beyond-finding-limit"


def listed_report(event: dict[str, Any]) -> dict[str, Any]:
    """What a campaign or a replay keeps of an entry of `events`."""
    names = ("line", "tool", "crash_type", "kind", "fatal", "occurrences", "top_frame", "source_location", "crash_key",
             "requested_bytes", "access", "null_deref", "fault_address", "pc", "bp", "sp", "abort_cause",
             "stack_recursion", "after_another_error", "probably_follows", "also_writes")
    return {name: event[name] for name in (*names, "log") if name in event}


def _with_new_name(earlier: dict[str, Any], now: dict[str, Any]) -> dict[str, Any]:
    """An earlier run, with the keys that this run has under the name POISONED.

    SPT 1.0 wrote use-after-free for them. A result does not say which SPT wrote it. For one input that fails in the same
    functions, the old name is far more likely than another bug, and "same" never makes a bug look fixed."""
    poisoned = [key for run in (now, *(now.get("reports") or [])) if (key := run.get("crash_key")) and key["kind"] == POISONED and key["value"]]

    def renamed(key: dict[str, Any] | None) -> dict[str, Any] | None:
        old = key and key.get("value") and key.get("kind") == "use-after-free"
        return next((new for new in poisoned if all(new[name] == key.get(name) for name in ("version", "basis", "build", "stacks"))), key) if old else key

    if not poisoned:
        return earlier
    return {**earlier, "crash_key": renamed(earlier["crash_key"]),
            "reports": [{**report, "crash_key": renamed(report["crash_key"])} for report in earlier.get("reports") or []]}


def compare_runs(earlier: dict[str, Any], now: dict[str, Any]) -> tuple[str, str]:
    """("same", "changed" or "not_comparable", why) for two runs of one input that crashed.

    A run has its crash_key, the reports in its log and reports_omitted. Without reports only the crash that ended it is
    known. If no report ended a run, crash_key is the one of its first report. That can be a harmless error which every
    run prints, so all reports are compared then.
    """
    earlier = _with_new_name(earlier, now)
    found = compare_crashes(earlier["crash_key"], now["crash_key"])
    if any(not (run["crash_key"] or {}).get("value") for run in (earlier, now)):
        return found
    reports = [run.get("reports") or [{"fatal": True, "crash_key": run["crash_key"]}] for run in (earlier, now)]
    ended = [any(report["fatal"] for report in side) for side in reports]
    if all(ended):
        return found
    before, after = ({report["crash_key"].get("value"): report["crash_key"] for report in side} for side in reports)
    for run, keys, where in ((earlier, before, "the baseline"), (now, after, "this run")):
        if None in keys:
            return "not_comparable", f"{where} has a report without a crash key: {keys[None].get('reason') or 'no reason given'}"
        if run.get("reports_omitted"):
            return "not_comparable", f"{where} has more reports than are listed"
    gone = [key for value, key in before.items() if value not in after]
    new = [key for value, key in after.items() if value not in before]
    if not gone and not new:
        return "same", ""
    if (ended[0] and not gone) or (ended[1] and not new):
        return "not_comparable", "one run ended at a report that the other has too, so what would follow it is not known"
    for old in gone:
        for key in new:
            found = compare_crashes(old, key)
            if found[0] == "not_comparable":
                return found
    if len(gone) == len(new) == 1:
        return found
    parts = [f"{word}: {', '.join(map(_crash_name, some))}" for word, some in (("gone", gone), ("new", new)) if some]
    return "changed", _plain("; ".join(parts), MAX_MESSAGE)


def compare_crashes(earlier: dict[str, Any] | None, now: dict[str, Any]) -> tuple[str, str]:
    """("same", "changed" or "not_comparable", why) for two crashes of one input, by their crash keys."""
    if earlier is None:
        return "not_comparable", "the baseline has no crash key for this input"
    found = compare_keys(earlier, now)
    if found == "equal":
        return "same", ""
    if found == "different":
        kinds = {earlier.get("kind"), now.get("kind")}
        if earlier.get("stacks") == now.get("stacks") and not kinds <= CLEAR_KINDS:
            return "not_comparable", "the functions are the same, and one log does not say exactly what failed"
        return "changed", f"it was {_crash_name(earlier)} and is now {_crash_name(now)}"
    for key, where in ((earlier, "the baseline"), (now, "this run")):
        if not key.get("value"):
            return "not_comparable", f"{where} has no crash key for this input: {key.get('reason') or 'no reason given'}"
    return "not_comparable", "the two crash keys have another version, basis or build"


def _crash_name(key: dict[str, Any]) -> str:
    """"out-of-bounds in read_msg, load", from a crash key."""
    stacks = " and ".join(", ".join(stack) for stack in key.get("stacks", []))
    return f"{key.get('kind')} in {stacks}" if stacks else str(key.get("kind"))


def _plain(text: str, limit: int) -> str:
    """One line of printable characters. A cut is marked."""
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())
    return text if len(text) <= limit else f"{text[:limit]}..."


def size_text(count: int) -> str:
    """A number of bytes for a person: "4.0 GiB", or "300 bytes"."""
    for unit, size in (("EiB", 1 << 60), ("PiB", 1 << 50), ("TiB", 1 << 40), ("GiB", 1 << 30), ("MiB", 1 << 20)):
        if count >= size:
            return f"{count / size:,.1f} {unit}"
    return f"{count} bytes"


def _finding(name: str, kind: str, severity: str, message: str, source: str) -> dict[str, Any]:
    kind = _plain(kind, 60) or "unknown"
    return {
        "id": f"crash-{name[:16]}",
        "title": f"Program error: {kind}",
        "severity": severity,
        "rule_id": f"crash-{re.sub(r'[^a-z0-9]+', '-', kind.lower()).strip('-') or 'unknown'}",
        "message": _plain(message, MAX_MESSAGE),
        "occurrences": 1,
        "raw_source": source,
    }


def crash_without_report(source: str, kind: str, message: str) -> dict[str, Any]:
    """The finding of a crash that no report of a log is about. source names the input."""
    return _finding(hashlib.sha256(f"{source}|{kind}|{message}".encode()).hexdigest(), kind, "high", message, source)


def _place(report: dict[str, Any], event: dict[str, Any]) -> dict[str, Any]:
    """The file and line of the program's first frame on the crash stack. Empty if the log does not name them."""
    stack = report["frames"][event["frame_start"]: event["frame_start"] + event["frame_count"]]
    end = next((number for number, line in enumerate(stack) if number and FRAME_ZERO_RE.match(line)), len(stack))
    place = next((frame.place for frame in _program_frames(stack[:end], event["kind"])), "")
    if not place and event["tool"] == "ubsan":
        place = event["source_location"]
    match = re.fullmatch(r"(.+?):(\d{1,9})(?::(\d{1,9}))?", place)
    if match is None:
        return {}
    location: dict[str, Any] = {"file": match[1]}
    if int(match[2]):
        location["line_start"] = int(match[2])
        if match[3]:
            location["col_start"] = int(match[3])
    return location


def huge_request(report: dict[str, Any]) -> dict[str, Any] | None:
    """The huge memory request that ended the program: how much, and where. None if the report is about something else."""
    event = next((event for event in report["events"] if event["index"] == report["main_event"]), None)
    if event is None or event["kind"] != HUGE_ALLOCATION:
        return None
    place = _place(report, event)
    return {
        "requested_bytes": event["requested_bytes"],
        "place": _plain(f"{place['file'].rsplit('/', 1)[-1]}:{place.get('line_start', '?')}", 200) if place else "",
        "functions": [_plain(name, 200) for stack in event["crash_key"]["stacks"][:1] for name in stack],
    }


def _is_driver_input(report: dict[str, Any], event: dict[str, Any]) -> bool:
    """Whether the log says that AFL++'s driver allocated the memory of this report."""
    stack = report["frames"][event["frame_start"]: event["frame_start"] + event["frame_count"]]
    starts = [number for number, line in enumerate(stack) if FRAME_ZERO_RE.match(line)]
    return len(starts) == 2 and any(read_frame(line).name == _DRIVER_INPUT for line in stack[starts[1]:][1:2])


def log_findings(report: dict[str, Any], source: str, *, log: str = "", saved_input: str = "") -> list[dict[str, Any]]:
    """A finding for each report of a log. A UBSan report about the line of the fatal one is part of that crash.

    source names the log or the input, for reports without a key. log and saved_input are files to open: the log, and
    the input of the fatal report.
    """
    findings = []
    for event in report["events"]:
        if event["same_place_as"] is not None:
            continue
        key, place = event["crash_key"], _place(report, event)
        its_log = f"raw/{event['log']}" if "log" in event else log  # a campaign on several cores has several
        huge, asked = event["kind"] == HUGE_ALLOCATION, event["requested_bytes"]
        if huge:
            text = "The program asked for " + (
                f"{size_text(asked)} ({asked} bytes) of memory at once" if asked is not None
                else "more memory at once than it can get")
        else:
            text = f"{TOOL_NAMES.get(event['tool'], event['tool'])} reported {event['crash_type']}"
        if key["stacks"]:
            text += f" in {' and '.join(', '.join(stack) for stack in key['stacks'])}"
        if place:
            text += f" at {place['file']}:{place.get('line_start', '?')}"
        text += "." if event["fatal"] else ". The log does not show that this ended the program."
        if event["kind"] == POISONED:
            text += f" {PAST_INPUT_HINT if _is_driver_input(report, event) else POISONED_HINT}."
        if key["value"] is None:
            text += f" It has no crash key: {key['reason']}."
            if key["suggestion"] and not key["stacks"]:
                text += f" Suggestion: {key['suggestion']}."
        if log:
            text += f" See line {event['line']} of {its_log}."
        if event["seen"][0]["test"]:
            text += f" The test was {_plain(event['seen'][0]['test'], 200)}."
        if event["probably_follows"]:
            follows = event["probably_follows"]
            text += (f" It probably follows from the error at line {follows['line']}, because {FOLLOWS[follows['why']]}. "
                     "Look at it again when that one is fixed.")
        if saved_input and event["index"] == report["main_event"]:
            text += f" The input is {saved_input}."
        words = "|".join((source, str(event["index"]), event["kind"], event["source_location"], event["crash_type"]))
        name = key["value"] or hashlib.sha256(words.encode()).hexdigest()
        finding = _finding(name, event["kind"], "high" if event["fatal"] else "medium", text, source)
        finding["occurrences"] = event["occurrences"]
        if huge:
            # Whoever controls the input can use up the memory of the machine.
            finding.update(title="Huge memory request", cwe=["CWE-789"])
        if place:
            finding["location"] = place
        if log:
            finding["evidence"] = {"file": its_log}
        functions = [name for stack in key["stacks"] for name in stack if name != "in ?" and "+0x" not in name]
        if functions:
            finding["logical_locations"] = [
                {"name": name.rsplit("::", 1)[-1], "fully_qualified_name": name, "kind": "function"}
                for name in dict.fromkeys(functions)
            ]
        if key["value"]:
            finding["partial_fingerprints"] = {key["version"]: key["value"]}
        findings.append({**finding, "raw": event})
    if report["events_omitted"]:
        severity = "high" if all(event["fatal"] for event in report["events"]) else "medium"
        findings.append(_beyond_limit(report["events_omitted"], severity, source))
    return findings


def _beyond_limit(count: int, severity: str, source: str) -> dict[str, Any]:
    message = f"{count} more reports are only counted here. The raw logs hold them all."
    return {**_finding("", "", severity, message, source), "id": BEYOND_LIMIT_RULE, "rule_id": BEYOND_LIMIT_RULE,
            "title": "More crash reports than are listed as findings", "occurrences": count}


def join_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings with one crash key become one that counts them. raw_sources names their sources, if there are several."""
    joined: list[dict[str, Any]] = []
    by_key: dict[str, tuple[dict[str, Any], dict[str, None]]] = {}
    for finding in findings:
        value = (finding.get("partial_fingerprints") or {}).get(KEY_VERSION)
        source = finding.get("raw_source", "")
        if value is None or value not in by_key:
            finding = dict(finding)
            joined.append(finding)
            if value is not None:
                by_key[value] = finding, {source: None}
            continue
        first, sources = by_key[value]
        first["occurrences"] = first.get("occurrences", 1) + finding.get("occurrences", 1)
        if finding["severity"] == "high":
            first["severity"] = "high"
        raw, other = first.get("raw"), finding.get("raw") or {}
        if raw and raw.get("access") != "write" and (other.get("access") == "write" or other.get("also_writes")):
            raw = first["raw"] = {**raw, "also_writes": True}
        if raw and raw.get("after_another_error") and not other.get("after_another_error"):
            first["raw"] = {**raw, "after_another_error": False, "probably_follows": None}
            first["message"] += f" In {_plain(str(source), 200)} it came first."
        elif raw and raw.get("probably_follows") and not other.get("probably_follows"):
            first["raw"] = {**raw, "probably_follows": None}
        sources[source] = None
        if len(sources) > 1:
            first["raw_sources"] = list(sources)
    return joined


def job_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings of one job or log: joined, crashes first, at most MAX_FINDINGS and one that counts the rest."""
    joined = sorted(join_findings(findings), key=lambda item: item["severity"] != "high")
    listed = [item for item in joined if item["rule_id"] != BEYOND_LIMIT_RULE]
    rest = listed[MAX_FINDINGS:] + [item for item in joined if item["rule_id"] == BEYOND_LIMIT_RULE]
    if not rest:
        return listed
    severity = "high" if any(item["severity"] == "high" for item in rest) else "medium"
    count = sum(item["occurrences"] for item in rest)
    return [*listed[:MAX_FINDINGS], _beyond_limit(count, severity, rest[0]["raw_source"])]


def main(argv: list[str] | None = None) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent))   # `python -I` leaves it out, and only the command line needs this.
    import command_help

    parser = command_help.Parser(
        prog=command_help.typed(), description="Read the log of a crash and print what it shows as JSON: the kind of error, the place and the call stack.",
        calls=[(f"{command_help.typed()} crash.log", "The log of a sanitizer, libFuzzer, Valgrind or gdb")], guide="docs/tasks/finding-report.md",
        parts={"The log": ["log", "--exit-code", "--binary"], "What is written": ["--copy", "--job-id", "--hash"]},
        then="commands/finding_report.py build makes a report from it that you can paste into a ticket.")
    parser.add_argument("log", type=Path, nargs="?", help="Sanitizer, libFuzzer, Valgrind or gdb log")
    parser.add_argument("--binary", type=Path, default=None, help="The program, for frames without a function name")
    parser.add_argument("--job-id", default=None, help="Add an identity object that names this triage job")
    parser.add_argument("--copy", type=Path, default=None, help="Write the log here as it was read: its start and its end")
    parser.add_argument("--exit-code", type=int, default=0, help="The program's exit code. Over 128 a signal ended it, "
                        "and a report that is not known to be about that signal gives no key")
    parser.add_argument("--hash", metavar="JSON", default=None, help="Print the old hashes of this JSON report")
    args = parser.parse_args(argv)
    if args.hash is not None:
        report = json.loads(args.hash)
        result: dict[str, Any] = crash_hashes(
            report.get("sanitizer"), report.get("crash_type", "unknown"), report.get("frames", []),
            report.get("top_frame", ""),
        )
        # A report of this program has them already. They can come from other words than its crash_type.
        result = {name: report.get(name, value) for name, value in result.items()}
    elif args.log is None:
        parser.error("name a log file")
    else:
        raw, limitation = read_log(args.log)
        if args.copy is not None:
            args.copy.write_bytes(raw)
        binary = binary_identity(args.binary)
        ended_signal = ""
        if args.exit_code > 128:
            try:
                ended_signal = Signals(args.exit_code - 128).name
            except ValueError:  # not a signal
                ended_signal = ""
        result = parse_log(raw, binary=binary, ended_signal=ended_signal)
        if limitation:
            result["limitations"].append(limitation)
        if ended_signal:
            check_signal(result, ended_signal)
        if args.job_id is not None:
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            result["identity"] = identity(result, binary, job_id=args.job_id, triaged_at=now)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
