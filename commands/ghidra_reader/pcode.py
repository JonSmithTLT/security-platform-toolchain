"""Memory accesses and handed-over addresses in the p-code of one function. No I/O.

The input is a decoded get_function_pcode reply (granularity=basic) from GhidraMCP 7.1.0 for an
x86-64 Linux program. The reply leaves out two things that Ghidra knows. The reader works them out:

- Which value a register read means. A value is named only by where it is stored, and Ghidra keeps
  using an old value after its register was written again. A read that can mean more than one value
  gives a row for each, with certain=False.
- The edges between blocks. They come from branch targets, from addresses, and from the number of
  inputs of a join. Where the ways into a block are not all known, a read can mean any value that the
  function puts in that place. A few edges can be wrong: the reply does not show every jump.

Not followed, so that the base is unknown: pointers that the caller passes on the stack, and pointers
in a struct of 16 bytes that a call returns.
"""

import re
from bisect import bisect_right
from collections import Counter, defaultdict, namedtuple
from heapq import heappop, heappush
from itertools import chain, product
from math import gcd

from .wire import ProtocolError


# base is one of:
#   ("global",)                 offset is the absolute address
#   ("register", number)        what this argument register held on entry: RDI, RSI, RDX, RCX, R8, R9 from 0
#   ("loaded", (base, offset))  the pointer saved at that place, or
#   ("loaded", site)            the pointer that this instruction loads
#   ("result", callee, site)    what this call returned; callee is None for an indirect call
#   ("stack",)                  this function's own frame
#   ("unknown",)                offset is None, and certain is always False
# site: the instruction. Ghidra can put a write to a global into a later call or join, which then is the site.
# varying: a loop or an index adds to offset. A constant inside a 4-byte index is not seen.
# certain: False when the reply allows another reading. True does not mean that the access always
# happens: a pointer to one of two fields gives two certain rows.
Access = namedtuple("Access", "site base offset width kind varying certain")
# A register is not always the parameter with its number: a float takes none of them, and a struct of 16 bytes
# passed by value takes two. The storage that Ghidra shows for a parameter names its registers.
#
# use is "passed", "stored" or "returned". callee and argument are set for "passed". argument counts from 0
# over the parameters of the callee as Ghidra shows them.
# The reply does not say what is a pointer. A row can also mean a plain number: the value of a parameter, a
# load or a result at offset 0, and the sum n + 8 at offset 8. certain does not rule that out, so the caller
# must check that the base is a pointer.
# An ("unknown",) row says that the value can also be something else. A value that is only unknown has no
# row, and neither has an address that the function puts into its own frame.
Address = namedtuple("Address", "site use callee argument base offset varying certain")
# steps: for each (site, base, offset) that varies, what is added is a multiple of so many bytes. With 1, it can be any.
# It is negative if an index of which nothing is known is added too, and _UNSURE if that is all. Mostly this is an old
# value of its register, and the rest is the step. But it can also be a real index, and then any byte can be meant.
Result = namedtuple("Result", "accesses addresses steps", defaults=({},))

MAX_OPS = 60_000
MAX_WORK = 1_000_000
_KEPT = 8                   # readings kept for one read, and places for one value. More become unknown.
_ROUNDED = 64               # the widest step to which an address is rounded and still means the same field
_INSTRUCTION = 15           # longest x86-64 instruction in bytes
_PADDED = 30                # the same with alignment after it
_JUMPS = (2, 6)             # length of a conditional jump, near and far
# Ghidra's register offsets: the System V argument registers in order, and the stack pointer.
_ARGUMENTS = (0x38, 0x30, 0x10, 0x08, 0x80, 0x88)
_STACK_POINTER = 0x20
# Next to the number of an operation, which value a read means. None is a value of unknown origin.
_ENTRY, _ANYWHERE = -1, -2
_ROOT = -1                  # above the top block of a dominator tree

_Op = namedtuple("_Op", "name site inputs output block")
_Node = namedtuple("_Node", "space offset size group tied")
# step: see Result, or 0 if nothing varies.
# start: the offset with which the base came into a loop. It tells a step of the loop from another field.
_Place = namedtuple("_Place", "base offset step certain start", defaults=(None,))
_GLOBAL, _STACK, _UNKNOWN = ("global",), ("stack",), ("unknown",)
_NUMBER = ("number",)       # a constant. It may be an address.
_INDEX = ("index",)         # the result of arithmetic that does not make an address
_UNSURE = -1
_NOTHING = frozenset({_Place(_UNKNOWN, 0, 0, True)})
_SCALAR = frozenset({_Place(_INDEX, 0, _UNSURE, True)})
_ARITHMETIC = {"INT_ZEXT", "INT_SEXT", "INT_MULT", "INT_LEFT", "INT_RIGHT", "INT_SRIGHT", "INT_DIV", "INT_SDIV",
               "INT_REM", "INT_SREM", "INT_2COMP", "POPCOUNT", "LZCOUNT", "FLOAT_TRUNC"}
_INPUTS = {"LOAD": 2, "STORE": 3, "CALL": 1, "CALLIND": 1, "BRANCH": 1, "CBRANCH": 1, "COPY": 1, "CAST": 1,
           "INDIRECT": 1, "PTRSUB": 2, "PTRADD": 3, "INT_ADD": 2, "INT_SUB": 2, "MULTIEQUAL": 1}


class _Work:
    """Counts steps, so that a hostile reply cannot keep the reader busy."""

    left = MAX_WORK

    def spend(self, steps=1):
        self.left -= steps
        if self.left < 0:
            raise ProtocolError("PCODE_TOO_LARGE")


# Reading the reply

def _hex(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-fA-F]{1,16}", value):
        raise ProtocolError("INVALID_PCODE")
    return int(value, 16)


def _get(value, key, kind):
    if type(value) is not dict or type(value.get(key)) is not kind:
        raise ProtocolError("INVALID_PCODE")
    return value[key]


def _node(value):
    size = _get(value, "size", int)
    if not 0 <= size < 1 << 31:
        raise ProtocolError("INVALID_PCODE")
    return _Node(_get(value, "space", str), _hex(value.get("offset")), size,
                 _get(value, "merge_group", int), _get(value, "is_addrtied", bool))


def _parse(reply):
    """All operations, and each block's (start, stop, numbers of its operations)."""
    if type(reply) is not dict or "basic_blocks_error" in reply:
        raise ProtocolError("INVALID_PCODE")
    ops, blocks, work = [], [], _Work()
    for block in _get(reply, "basic_blocks", list):
        start, stop = (_hex(_get(block, key, dict).get("address")) for key in ("start", "stop"))
        first = len(ops)
        for op in _get(block, "pcodes", list):
            name, output = _get(op, "mnemonic", str), op.get("output")
            inputs = _get(op, "inputs", list)
            work.spend(len(inputs))
            inputs = tuple(map(_node, inputs))
            if len(inputs) < _INPUTS.get(name, 0):
                raise ProtocolError("INVALID_PCODE")
            ops.append(_Op(name, _hex(_get(op, "seq", dict).get("address")), inputs,
                           None if output is None else _node(output), len(blocks)))
            if len(ops) > MAX_OPS:
                raise ProtocolError("PCODE_TOO_LARGE")
        blocks.append((start, stop, range(first, len(ops))))
    if not blocks:
        raise ProtocolError("INVALID_PCODE")
    if len(blocks) > MAX_OPS:
        raise ProtocolError("PCODE_TOO_LARGE")
    return ops, blocks


# The graph

def _edges(ops, blocks, work):
    """Known predecessors of each block, and the blocks that may have others.

    A block without a branch can run on into the next one. But Ghidra drops a jump that leads to a jump,
    and joins two tests of one condition, and then the block goes elsewhere. The reply does not say so. A
    wrong edge can hide the right value, and a missing one adds readings. So an edge that is in doubt
    counts only where the inputs of a join confirm it, or where nothing else leads to the block.
    """
    names = [ops[body[-1]].name if body else "" for _, _, body in blocks]
    at = defaultdict(list)
    for i, (start, _, _) in enumerate(blocks):
        at[start].append(i)
    starts = sorted(at)
    sure, next_to, likely, lost = *([set() for _ in blocks] for _ in range(3)), False

    def after(address):
        k = bisect_right(starts, address)
        return (at[starts[k]][0], starts[k] - address) if k < len(starts) else (None, _PADDED + 1)

    for i, (start, stop, body) in enumerate(blocks):
        if names[i] in ("BRANCH", "CBRANCH"):
            target = ops[body[-1]].inputs[0].offset
            block, gap = after(target)
            if target in at:
                sure[at[target][0]].add(i)
            elif gap <= _PADDED:    # The block starts with an instruction that does nothing, or is gone.
                likely[block].add(i)
            else:
                lost = True
        if names[i] not in ("BRANCH", "RETURN", "BRANCHIND"):
            # One instruction can be several blocks at one address, in order.
            same = at.get(stop, [])
            n = bisect_right(same, i) if start == stop else 0
            block, gap = after(stop)
            size = None             # of the last instruction, where the reply tells it
            if names[i] == "CBRANCH":
                size = 2 if -128 <= target - (stop + 2) < 128 else 6
            elif names[i] == "CALL" and ops[body[-1]].site == stop:
                size = 5
            if n < len(same):
                sure[same[n]].add(i)
            elif gap == size:
                sure[block].add(i)
            elif names[i] != "CBRANCH" and gap <= _INSTRUCTION and gap not in _JUMPS:
                next_to[block].add(i)
            elif gap <= _PADDED:    # Padding, or a jump that is gone.
                likely[block].add(i)
            else:
                lost = True
    returns = Counter(start for (start, _, _), name in zip(blocks, names) if name == "RETURN")
    before, more, alone = [], set(), []
    for i, (start, _, body) in enumerate(blocks):
        work.spend()
        joined = next((len(ops[k].inputs) for k in body if ops[k].name == "MULTIEQUAL"), 0)
        ways = sure[i] | next_to[i] | likely[i]
        if len(ways) != joined:     # A join has one input for each way in.
            ways = sure[i]
            if joined > len(ways) or not (joined or ways or likely[i]):
                ways = ways | next_to[i]
            # An edge of next_to that is left out goes elsewhere, as a rule into a join. It is not lost.
            lost = lost or bool(likely[i] - ways)
        # Ghidra may copy a last block for each way into it. The reply does not say which copy is whose.
        copied = names[i] == "RETURN" and returns[start] > 1
        if copied or joined and len(ways) > joined:
            ways = set()
        elif not ways and not joined and i:
            alone.append(i)
        if not ways or joined and len(ways) != joined:
            more.add(i)
        before.append(ways)
    switches = {i for i, name in enumerate(names) if name == "BRANCHIND"}
    if len(switches) == 1 and not lost:
        for i in alone:             # What nothing else reaches is a case of the only switch.
            before[i] = switches
    return before, more


def _dominators(before, more, work):
    """Dominator trees: (parent of each block, _ROOT for the top of a tree; blocks in order).

    The first tree starts at the entry. The others hold the blocks that no known path reaches.
    """
    after = defaultdict(list)
    for i, sources in enumerate(before):
        for k in sources:
            after[k].append(i)
    parent, order = {}, []
    for group in [0], sorted(more), range(len(before)):
        roots = [i for i in group if i not in parent]
        seen, done, stack = {*parent, *roots}, [], [(_ROOT, iter(roots))]
        while stack:
            block, ways = stack[-1]
            following = next((k for k in ways if k not in seen or block == _ROOT), None)
            if following is None:
                done.append(block)
                stack.pop()
            else:
                seen.add(following)
                stack.append((following, iter(after[following])))
        done.reverse()
        rank = {block: n for n, block in enumerate(done)}
        tops = dict.fromkeys(roots, _ROOT)
        parent.update(tops)
        changed = True
        while changed:
            changed = False
            for block in done[1:]:
                new = None
                for k in () if block in tops else before[block]:
                    work.spend()
                    if k in rank and k in parent:
                        new = k if new is None else new
                        while new != k:
                            work.spend()
                            if rank[new] > rank[k]:
                                new = parent[new]
                            else:
                                k = parent[k]
                if new is not None and parent.get(block) != new:
                    parent[block], changed = new, True
        order += done[1:]
    return parent, order


# Which value a read means

def _key(node):
    return node[:4]


def _tracked(node):
    return node.size == 8 and node.space not in ("const", "ram")


# The most pointers in a row that name a place.
_POINTERS = 3


class _Readings:
    """For each 8-byte read, the operations that can have made its value.

    A read is (operation, input), or for a join (operation, block it comes from, place).
    """

    def __init__(self, ops, blocks, registers, work):
        self.ops, self.blocks, self.work = ops, blocks, work
        self.given = {_STACK_POINTER, *_ARGUMENTS[:registers]}
        self.before, more = _edges(ops, blocks, work)
        self.parent, self.order = _dominators(self.before, more, work)
        self.all = defaultdict(list)
        for k, op in enumerate(ops):
            if op.output and _tracked(op.output):
                self.all[_key(op.output)].append(k)
        self.older = {}                     # operation -> the value that its output replaced
        self.newest = {}                    # read -> the newest value in its place
        self.settled = {}                   # read -> the only value it can mean
        self.barred = set()                 # places with a read that can mean any value
        self.span = {}                      # block -> its interval in the dominator tree
        self.offers = defaultdict(dict)     # join -> {way in: {place: newest value}}
        self.joins = defaultdict(list)      # join -> [(input, read)]
        self.back = set()                   # reads of a join on the way back into its loop
        self.unmatched = set()              # reads of a join that may not happen
        self.variable = {}                  # value -> another value of the same variable
        self.inputs = defaultdict(dict)     # block -> {join: its different inputs}
        for k, op in enumerate(ops):
            if op.name == "MULTIEQUAL" and op.output and op.output.size == 8:
                self.inputs[op.block][k] = dict.fromkeys(op.inputs)
        self._walk()
        for joins in self.inputs.values():
            for k, inputs in joins.items():
                self._join(k, ops[k], inputs)
        self._settle()
        self._unite()

    def _entry(self, key):
        return _ENTRY if key[0] == "register" and key[1] in self.given else None

    def _walk(self):
        """Follow every dominator tree and note the newest value in each place at each read."""
        children, after = defaultdict(list), defaultdict(list)
        for block in self.order:
            children[self.parent[block]].append(block)
        for block, sources in enumerate(self.before):
            for k in sources:
                after[k].append(block)
        now, clock, stack = {}, 0, [(block, None) for block in reversed(children[_ROOT])]
        while stack:
            block, undo = stack.pop()
            if undo is not None:
                now.update(reversed(undo))
                self.span[block] = (self.span[block], clock)
                continue
            if self.parent[block] == _ROOT:
                now, first = {}, self._entry if block == 0 else self._anywhere

            def newest(node):
                key = _key(node)
                return now[key] if key in now else first(key)

            clock += 1
            self.span[block] = clock
            undo = []
            for k in self.blocks[block][2]:
                op = self.ops[k]
                if op.name != "MULTIEQUAL":
                    self.newest.update(((k, n), newest(node)) for n, node in enumerate(op.inputs) if _tracked(node))
                if op.output and _tracked(op.output):
                    self.older[k] = newest(op.output)
                    undo.append((_key(op.output), self.older[k]))
                    now[_key(op.output)] = k
            for following in after[block]:
                for k, inputs in self.inputs[following].items():
                    self.work.spend(1 + len(inputs))
                    self.offers[k][block] = {_key(node): newest(node) for node in inputs}
            stack.append((block, undo))
            stack.extend((child, None) for child in children[block])

    def _anywhere(self, key):
        """The value in a place when no known path leads to the read."""
        values = self.all.get(key, [])
        entry = self._entry(key)
        if not values:
            return entry
        if len(values) == 1 and entry is None:
            return values[0]
        self.barred.add(key)
        return _ANYWHERE

    def _inside(self, block, loop):
        return self.span[loop][0] <= self.span[block][0] <= self.span[loop][1]

    def _outside(self, value, read):
        """On the way back into a loop, a value from before the loop is gone: the join replaced it."""
        k = read[0]
        return read in self.back and (value == k or value < 0 or not self._inside(self.ops[value].block,
                                                                                   self.ops[k].block))

    def _join(self, k, op, inputs):
        """Find which input of a join comes along which way in."""
        ways = self.offers.get(k, {})
        if len(ways) != len(op.inputs):
            for n, node in enumerate(op.inputs):
                if _tracked(node):
                    self.newest[k, n] = self._anywhere(_key(node))
                self.joins[k].append((node, (k, n)))
            return
        options = {}
        for block, offered in ways.items():
            if self._inside(block, op.block):
                self.back.update((k, block, key) for key in offered)
            options[block] = [node for node in inputs if not _tracked(node) or offered[_key(node)] == k or
                              offered[_key(node)] is not None and
                              not self._outside(offered[_key(node)], (k, block, _key(node)))]
        left, ready = Counter(op.inputs), [block for block, nodes in options.items() if len(nodes) == 1]
        while ready:                # A way in with one option takes it from the others.
            node, = options[ready.pop()]
            left[node] -= 1
            if not left[node]:
                self.work.spend(len(options))
                for block, nodes in options.items():
                    if len(nodes) > 1 and node in nodes:
                        nodes.remove(node)
                        if len(nodes) == 1:
                            ready.append(block)
        short = min(left.values()) < 0      # Two ways took one input, so a way in has a value that is not known.
        if short or not all(options.values()):
            self.joins[k].append((None, None))
        for block, nodes in options.items():
            for node in nodes:
                read = k, block, _key(node)
                if _tracked(node) and ways[block][_key(node)] == k:
                    continue        # The join's own value: nothing changes on this way.
                self.joins[k].append((node, read))
                if _tracked(node):
                    self.newest[read] = ways[block][_key(node)]
                if short or len(nodes) > 1:
                    self.unmatched.add(read)

    def _own_address(self, value, read):
        """An instruction that works out an address in a temporary uses that address."""
        op, made = self.ops[read[0]], self.ops[value]
        return (read[1] == {"LOAD": 1, "STORE": 1, "CALLIND": 0}.get(op.name) and made.output.space == "unique"
                and (made.site, made.block) == (op.site, op.block))

    def _settle(self):
        """Ghidra drops a value that nothing reads. So a value with one possible read is what that read means."""
        waiting, used = defaultdict(lambda: (0, None)), set()
        for read, value in self.newest.items():
            made = value is not None and value >= 0
            older = self.older[value] if made else None
            if read in self.unmatched:
                if made:
                    waiting[value] = (waiting[value][0] + 2, None)
            elif made and (older is None or self.ops[value].output.tied or self._own_address(value, read)
                           or self._outside(older, read)) or value in (None, _ENTRY):
                self.settled[read] = value
                used.add(value)
            elif made:
                waiting[value] = (waiting[value][0] + 1, read)
        for value in reversed(self.older):
            count, read = waiting[value]
            if count == 1 and value not in used and _key(self.ops[value].output) not in self.barred:
                self.settled[read] = value
                count = 0
            older = self.older[value]
            if count and older is not None and older >= 0:
                waiting[older] = (waiting[older][0] + count, read)

    def _find(self, value):
        while self.variable.setdefault(value, value) != value:
            self.variable[value] = value = self.variable[self.variable[value]]
        return value

    def _unite(self):
        """To Ghidra, a join and its inputs are one variable. So a new value of it ends the old one."""
        for read, value in self.settled.items():
            k = read[0]
            if value is not None and self.ops[k].name in ("MULTIEQUAL", "INDIRECT"):
                name = value if value >= 0 else read[2] if len(read) == 3 else _key(self.ops[k].inputs[read[1]])
                self.variable[self._find(name)] = self._find(k)

    def sources(self, read):
        """The operations that can have made this value, _ENTRY for the value on entry, None for unknown."""
        if read in self.settled:
            return [self.settled[read]]
        value, k = self.newest[read], read[0]
        key = read[2] if len(read) == 3 else _key(self.ops[k].inputs[read[1]])
        found, gone = [], set()
        for _ in range(_KEPT):
            self.work.spend()
            if value is not None and self._outside(value, read):
                value = None
            if value is None or value == _ANYWHERE:
                break
            variable = self._find(value if value >= 0 else key)
            if variable not in gone:
                gone.add(variable)
                found.append(value)
            value = None if value == _ENTRY else self.older[value]
        else:
            return found + [None]
        if value == _ANYWHERE:
            rest = [v for v in self.all[key][:2 * _KEPT] if v not in found]
            entry = self._entry(key)
            found += rest[:_KEPT] + [entry] * (entry is not None)
            if len(rest) > _KEPT:
                found.append(None)
        return found or [None]


# What a value points at

def _signed(value, size=8):
    bits = 8 * max(1, min(size, 8))
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _place(base, offset, step, certain, start=None):
    return _Place(base, offset & (1 << 64) - 1 if base == _GLOBAL else _signed(offset), step, certain, start)


def _groups(uses, heads, work):
    """The values, each after those that it uses. Values of a loop, which use each other, are one group.

    heads gets one or more values of each loop, so that every way around a loop meets one of them.
    """
    number, low, path, closed, above = {_ROOT: 0}, {_ROOT: 0}, [_ROOT], set(), {_ROOT}
    stack = [(_ROOT, iter(uses))]
    while stack:
        k, rest = stack[-1]
        for value in rest:
            work.spend()
            if value not in number:
                number[value] = low[value] = len(number)
                path.append(value)
                above.add(value)
                stack.append((value, iter(uses[value])))
                break
            if value not in closed:
                low[k] = min(low[k], number[value])
            if value in above:
                heads.add(value)
        else:
            stack.pop()
            above.discard(k)
            if stack:
                low[stack[-1][0]] = min(low[stack[-1][0]], low[k])
                if low[k] == number[k]:
                    group = [path.pop()]
                    while group[-1] != k:
                        group.append(path.pop())
                    closed.update(group)
                    yield group


def join_steps(*steps):
    """The step of a sum, or of two readings of one value."""
    known = gcd(*(step for step in steps if step != _UNSURE))
    unsure = min(steps, default=0) < 0
    return known if known == 1 or not unsure else -known or _UNSURE


def _unite(places):
    same = defaultdict(list)
    for p in places:
        same[p.base, p.offset, p.start].append(p)
    return frozenset(_Place(base, offset, join_steps(*(p.step for p in found)), all(p.certain for p in found), start)
                     for (base, offset, start), found in same.items())


class _Values:
    """The places that every 8-byte value can point at."""

    def __init__(self, ops, blocks, memory, registers, work):
        self.ops, self.memory, self.work = ops, sorted(memory), work
        self.readings = _Readings(ops, blocks, registers, work)
        self.made, self.sources, self.full = {}, {}, set()
        self._solve()

    def _solve(self):
        rank = {block: n for n, block in enumerate(self.readings.order)}
        order = sorted((k for k, op in enumerate(self.ops) if op.output and _tracked(op.output)),
                       key=lambda k: (rank[self.ops[k].block], k))
        position = {k: n for n, k in enumerate(order)}
        uses, readers = {k: [] for k in order}, defaultdict(set)
        for read in self.readings.newest:
            self.sources[read] = self.readings.sources(read)
            for value in self.sources[read]:
                if value is not None and value >= 0 and read[0] in uses:
                    uses[read[0]].append(value)
                    readers[value].add(read[0])
        heads = set()
        for group in _groups(uses, heads, self.work):
            queue, together = sorted(position[k] for k in group), set(group)
            queued = set(queue)
            while queue:
                n = heappop(queue)
                queued.discard(n)
                k = order[n]
                new = self.make(k)
                self.work.spend(1 + len(new))
                if k in heads or len(new) > _KEPT:
                    new = self._widen(self.made.get(k, ()) if k in heads else (), new)
                if len(new) > _KEPT:
                    self.full.add(k)
                if k in self.full:
                    new = _NOTHING
                if new != self.made.get(k):
                    self.made[k] = new
                    self.work.spend(len(readers[k]))
                    for reader in readers[k]:
                        if reader in together and position[reader] not in queued:
                            queued.add(position[reader])
                            heappush(queue, position[reader])
            for k in group:
                self.made[k] = _unite(p._replace(start=None) for p in self.made[k])

    def _widen(self, old, new):
        """Add places to a value of a loop. A place that comes back with another offset is a step of the loop."""
        places = {(p.base, p.start): p for p in old}
        came = Counter((p.base, p.start) for p in new)
        for p in sorted(new, key=repr):
            start = p.offset if p.start is None else p.start
            same = places.get((p.base, start), p)
            # Two offsets with one start can be two fields. Only one of them gets a place, so it is not certain.
            places[p.base, start] = same._replace(
                step=join_steps(p.step, same.step, abs(p.offset - same.offset)), start=start,
                certain=p.certain and same.certain and (p.start is None or came[p.base, start] == 1))
        return frozenset(places.values())

    def _look(self, node, read):
        """The places that one input can point at."""
        if node is None:
            return _NOTHING
        if node.space == "const":
            return frozenset({_Place(_NUMBER, _signed(node.offset, node.size), 0, True)})
        if node.size != 8:
            return _NOTHING
        if node.space == "ram":
            return frozenset({_Place(("loaded", (_GLOBAL, node.offset)), 0, 0, True)})
        found = []
        for value in self.sources[read]:
            if value == _ENTRY:
                base = _STACK if node.offset == _STACK_POINTER else ("register", _ARGUMENTS.index(node.offset))
                found.append(frozenset({_Place(base, 0, 0, True)}))
            elif value is None:
                found.append(_NOTHING)
            elif value in self.made:
                found.append(self.made[value])
        if len(found) == 1 and len(self.sources[read]) == 1 and read not in self.readings.unmatched:
            return found[0]
        places = _unite(p._replace(start=p.offset) if p.start is None else p for p in chain.from_iterable(found))
        if len(places) == 1 and len(found) == len(self.sources[read]) and read not in self.readings.unmatched:
            return places
        return frozenset(p._replace(certain=False) for p in places)

    def read(self, k, n):
        return self._look(self.ops[k].inputs[n], (k, n))

    def make(self, k):
        """The places that the result of an operation can point at."""
        op = self.ops[k]
        if op.name in ("COPY", "CAST"):
            return self.read(k, 0)
        if op.name == "MULTIEQUAL":
            self.work.spend(len(self.readings.joins[k]))
            return frozenset().union(*(self._look(*way) for way in self.readings.joins[k]))
        if op.name == "INDIRECT":           # A call or a store may have changed it.
            return frozenset(p._replace(certain=False) for p in _NOTHING | self.read(k, 0))
        if op.name == "PTRSUB" and op.inputs[0].space == "const" and op.inputs[0].offset == 0:
            return frozenset({_place(_GLOBAL, op.inputs[1].offset, 0, True)})
        if op.name in ("PTRSUB", "INT_ADD", "INT_SUB"):
            return self._add(self.read(k, 0), self.read(k, 1), op.name)
        if op.name == "PTRADD":
            return self._add(self.read(k, 0), self._times(k, 1, op.inputs[2]), op.name)
        if op.name == "INT_MULT":
            return self._times(k, 0, op.inputs[1])
        if op.name == "LOAD":
            return frozenset(self._loaded(op.site, p) for p in self.pointers(k, 1))
        if op.name in ("CALL", "CALLIND"):
            return frozenset({_Place(("result", _callee(op), op.site), 0, 0, True)})
        if op.name == "INT_AND" and op.inputs[1].space == "const" and -_ROUNDED <= _signed(*op.inputs[1][1:3]) < 0:
            # An address that is rounded down, as memset does before it writes whole words.
            return _NOTHING | {p._replace(certain=False) for p in self.read(k, 0) if p.base not in (_NUMBER, _INDEX, _UNKNOWN)}
        return _SCALAR if op.name in _ARITHMETIC else _NOTHING

    def _loaded(self, site, place):
        named = place.base[0] != "unknown" and not place.step
        inner, depth = place.base, 0
        while named and inner[0] == "loaded":
            # A pointer from a struct behind another pointer, as in state->peer->port. In a loop over a list, the
            # same link would otherwise get a new name in each turn.
            depth += 1
            named = type(inner[1]) is tuple and depth < _POINTERS and inner[1][1] != place.offset
            inner = inner[1][0] if named else (None,)
        return _Place(("loaded", (place.base, place.offset) if named else site), 0, 0, place.certain)

    def _times(self, k, n, scale):
        """An index. Ghidra may put a part of a field's offset into it, so its fixed part counts."""
        if scale.space != "const":
            return _SCALAR
        found = defaultdict(int)
        for p in self.read(k, n):
            offset = _signed(p.offset * _signed(scale.offset, scale.size))
            step = join_steps(p.step, int(p.base not in (_NUMBER, _INDEX)))
            step = (abs(step) if step == _UNSURE else step) * abs(_signed(scale.offset, scale.size))
            found[offset, p.start] = join_steps(found[offset, p.start], step)
        return {_Place(_INDEX if step else _NUMBER, offset, step, len(found) == 1, start)
                for (offset, start), step in found.items()}

    def _add(self, left, right, name):
        found, sign = set(), -1 if name == "INT_SUB" else 1
        for p, q in product(left, right):
            self.work.spend()
            if sign > 0 and (p.base == _NUMBER or p.base == _INDEX and q.base != _NUMBER):
                p, q = q, p
            offset, step, certain = p.offset + sign * q.offset, join_steps(p.step, q.step), p.certain and q.certain
            start = q.start if p.start is None else p.start
            if q.base not in (_NUMBER, _INDEX):     # Either can be the address. A difference can be a plain distance.
                found.add(_place(p.base, offset, join_steps(step, _UNSURE), False, start))
                found.add(_place(q.base if sign > 0 else _INDEX, offset, join_steps(step, _UNSURE), False, start))
            elif name == "INT_ADD" and p.base not in (_NUMBER, _STACK, _GLOBAL) and self.mapped(q.offset):
                # In an untyped sum, either side can be the address: pointer + offset or index + table.
                found.add(_place(_NUMBER, offset, step if p.base == _INDEX and step else _UNSURE, certain and p.base == _INDEX, start))
                if p.base != _INDEX:
                    found.add(_place(p.base, offset, step, False, start))
            else:
                found.add(_place(p.base, offset, step, certain, start))
        return _unite(found)

    def mapped(self, address):
        k = bisect_right(self.memory, (address, 1 << 64)) - 1
        return address > 0 and k >= 0 and address <= self.memory[k][1]

    def pointers(self, k, n):
        """Where a load or a store goes. Its address is an address, so a number in the program counts."""
        places = self.read(k, n)
        for p in places:
            if p.base == _NUMBER and self.mapped(p.offset):
                yield p._replace(base=_GLOBAL)
            elif p.base in (_NUMBER, _INDEX, _UNKNOWN):
                yield _Place(_UNKNOWN, None, 0, all(p.certain for p in places))
            else:
                yield p

    def handed(self, k, n):
        """The addresses that an input can be. A plain number in the program may be only a number."""
        return self.addresses(self.read(k, n)) if self.ops[k].inputs[n].size == 8 else ()

    def addresses(self, places):
        found = [p._replace(base=_GLOBAL, certain=False) if p.base == _NUMBER else p for p in places
                 if p.base not in (_NUMBER, _INDEX, _UNKNOWN) or p.base == _NUMBER and self.mapped(p.offset)]
        if found and any(p.base == _UNKNOWN for p in places):
            found.append(_Place(_UNKNOWN, None, 0, False))
        return found


def _writes(op, makers, work):
    """Whether a join or a call that has a global as its result shows a write to it: True, False, or None for maybe.

    Ghidra can leave out the write itself. The new value then comes in from another place. A value that is only
    a copy of the global is no write.
    """
    place, shown = op.output[:3], set()
    for first in dict.fromkeys(op.inputs[:1 if op.name == "INDIRECT" else None]):
        nodes, seen, new = [first], set(), set()
        while nodes:
            node = nodes.pop()
            work.spend()
            if node.space == "ram":
                new.add(node[:3] != place)
            elif node[:3] not in seen:
                seen.add(node[:3])
                for made in makers.get(node[:3], ()) or (None,):
                    work.spend()
                    if made and made.name in ("COPY", "CAST", "INDIRECT"):
                        nodes.append(made.inputs[0])
                    elif made and made.name == "MULTIEQUAL":
                        nodes.extend(made.inputs)
                    else:
                        new.add(True)
        # Without any maker outside a circle, the value is what the place held before, or what a call put there.
        shown.add(None if len(new) == 2 else new != {False})
    return True if True in shown else None if None in shown else False


def _split(op):
    """True if this only names a part of a wider value of a global, or joins its parts. Ghidra does that for a copy
    of a struct. The program writes nothing here."""
    if op.output is None or op.output.space != "ram" or any(node.space != "ram" for node in op.inputs[:1]):
        return False
    first, *rest = op.inputs
    if op.name == "SUBPIECE" and rest and rest[0].space == "const":
        return op.output.offset == first.offset + rest[0].offset and rest[0].offset + op.output.size <= first.size
    # The first input of PIECE is the upper half.
    return op.name == "PIECE" and bool(rest) and rest[0].space == "ram" and rest[0].offset == op.output.offset and (
        first.offset == rest[0].offset + rest[0].size and first.size + rest[0].size == op.output.size)


def _callee(op):
    return op.inputs[0].offset if op.name == "CALL" and op.inputs[0].space == "ram" else None


def read(reply, memory, registers=len(_ARGUMENTS)):
    """Result of one get_function_pcode reply. memory is the program's blocks as (first, last) addresses.

    Pass only blocks that are loaded. Ghidra lists debug sections at address 0, and with those a small
    number would look like an address.

    registers is how many of the argument registers the function's parameters use. The reply does not say
    it. Without it, every register that can carry an argument is taken to carry one, which adds readings.
    A bitfield write is a read and a write of the same place. Raises ProtocolError with INVALID_PCODE
    for a reply that is not whole, and with PCODE_TOO_LARGE when the reader gives up.
    """
    if type(registers) is not int or not 0 <= registers <= len(_ARGUMENTS):
        raise ValueError("registers must be 0 to 6")
    work = _Work()
    ops, blocks = _parse(reply)
    values = _Values(ops, blocks, memory, registers, work)
    accesses, addresses, steps, makers = [], [], {}, defaultdict(list)
    for op in ops:
        if op.output:
            makers[op.output[:3]].append(op)

    def note(op, places):
        for p in places:
            if p.step:
                steps[op.site, p.base, p.offset] = join_steps(steps.get((op.site, p.base, p.offset), 0), p.step)

    def access(op, places, width, kind):
        places = tuple(places)
        note(op, places)
        accesses.extend(Access(op.site, p.base, p.offset, width, kind, p.step != 0,
                               p.certain and p.base != _UNKNOWN)
                        for p in sorted(places, key=repr))

    def address(op, use, places, callee=None, argument=None):
        places = tuple(places)
        note(op, places)
        addresses.extend(Address(op.site, use, callee, argument, p.base, p.offset, p.step != 0, p.certain) for p in sorted(places, key=repr))

    for k, op in enumerate(ops):
        name, output = op.name, op.output
        if name in ("MULTIEQUAL", "INDIRECT") and output and output.space == "ram":
            written = _writes(op, makers, work)
            if written is not False:
                access(op, [_Place(_GLOBAL, output.offset, 0, written is True)], output.size, "write")
                if output.size == 8:
                    places = values.read(k, 0) if name == "INDIRECT" else values.make(k)
                    itself = "loaded", (_GLOBAL, output.offset)
                    address(op, "stored", values.addresses([p for p in places if p.base != itself]))
        if name in ("MULTIEQUAL", "INDIRECT") or name == "COPY" and output and op.inputs[0][:3] == output[:3] or _split(
                op):
            continue        # Ghidra's bookkeeping. The program does nothing here.
        for node in op.inputs[name in ("CALL", "BRANCH", "CBRANCH"):]:
            if node.space == "ram":
                access(op, [_Place(_GLOBAL, node.offset, 0, True)], node.size, "read")
        if name == "LOAD" and output:
            access(op, values.pointers(k, 1), output.size, "read")
        elif name == "STORE":
            access(op, values.pointers(k, 1), op.inputs[2].size, "write")
            address(op, "stored", values.handed(k, 2))
        elif name in ("CALL", "CALLIND"):
            for n in range(1, len(op.inputs)):
                address(op, "passed", values.handed(k, n), _callee(op), n - 1)
        elif name == "RETURN":
            for n in range(1, len(op.inputs)):
                address(op, "returned", values.handed(k, n))
        if output and output.space == "ram":
            # A copy of the global that only comes back can be Ghidra's bookkeeping, or old = g; f(); g = old;
            certain = name not in ("COPY", "CAST") or _writes(op, makers, work) is not False
            access(op, [_Place(_GLOBAL, output.offset, 0, certain)], output.size, "write")
            if output.size == 8:
                address(op, "stored", values.addresses(values.make(k)))
        work.spend(len(op.inputs))
    return Result(list(dict.fromkeys(accesses)), list(dict.fromkeys(addresses)),
                  dict(sorted(steps.items(), key=repr)))
