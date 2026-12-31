// Work out from the instructions where the jump of a switch goes, and prove it.
//
// Ghidra's decompiler finds how many cases a switch has from the check before its jump. It misses that check when the
// compiler reads the number twice, once for the check and once for the jump, which GCC does for a switch on a byte in
// memory. This follows each way back from the jump and writes down what the instructions do, as expressions. Two
// equal expressions are the same object, so the check and the jump are known to use the same number. The checks on
// the way give the values that the number can have. For each of them the entry of the table is read, and the entries of
// all ways together are the cases. Where one way can't be followed, there is no proof and nothing changes.
//
// SptRepairSwitches.java uses it and keeps the proved tables in the program. SptVerboseExport.java reads them.
//
// It was tried with x86-64 only. Other processors get no proof.

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

public class SptSwitchProof {
    // Where the program keeps the proved tables, at the address of the jump.
    static final String TABLES = "SptSwitchTables";
    // A switch with more cases than this gets no proof.
    static final int MOST = 1 << 16;
    // How many ways back from one jump to follow, how many instructions back, and how much of a function to look at for
    // what one register holds.
    static final int WAYS = 200, FAR = 400, WIDE = 100_000;
    // How large an expression may get. A long calculation has nothing to do with a table.
    static final int LARGE = 4_000;

    final Program program;
    final TaskMonitor monitor;
    final AddressSpace registers;
    final Register stack;
    // The bytes of the registers that a function leaves as they were.
    final Set<Long> kept = new HashSet<>();
    final boolean able;

    SptSwitchProof(Program program, TaskMonitor monitor) {
        this.program = program;
        this.monitor = monitor;
        registers = program.getAddressFactory().getRegisterSpace();
        stack = program.getCompilerSpec().getStackPointer();
        for (Varnode one : program.getCompilerSpec().getDefaultCallingConvention().getUnaffectedList()) {
            for (int i = 0; one.isRegister() && i < one.getSize(); i++) {
                kept.add(one.getOffset() + i);
            }
        }
        able = stack != null && program.getLanguage().getProcessor().toString().equals("x86") && program.getDefaultPointerSize() == 8;
    }

    /** The time for this function is over. */
    static final class Late extends RuntimeException {
        Late() {
            super("the time is over", null, false, false);
        }
    }

    // The System.nanoTime() at which to give up, if `limited`.
    long ends;
    boolean limited;

    void limit(long seconds) {
        ends = System.nanoTime() + seconds * 1_000_000_000L;
        limited = true;
    }

    void go() throws CancelledException {
        monitor.checkCancelled();
        if (limited && System.nanoTime() - ends > 0) {
            throw new Late();
        }
    }

    // What the instructions do, which takes Ghidra long to say, and which ones come before a place.
    final Map<Address, PcodeOp[]> codes = new HashMap<>();
    final Map<Address, List<Before>> befores = new HashMap<>();

    PcodeOp[] code(Instruction instruction) {
        if (codes.size() > 200_000) {
            codes.clear();
        }
        return codes.computeIfAbsent(instruction.getAddress(), at -> instruction.getPcode());
    }

    // ---- The tables that the program keeps -----------------------------------------------------

    /**
     * Entries of `width` bytes, one after the other from `first` on. Entry i leads to `base` plus its content. `idle` are the
     * entries that no value reaches. It is not `sure` if a jump that nobody knows can be one more way to this one.
     */
    record Table(long first, int width, long base, int count, boolean sure, Set<Integer> idle) {
        String text() {
            StringBuilder out = new StringBuilder();
            out.append(Long.toHexString(first)).append(' ').append(width).append(' ').append(Long.toHexString(base))
                    .append(' ').append(count).append(' ').append(sure ? 1 : 0);
            for (int i : idle) {
                out.append(' ').append(i);
            }
            return out.toString();
        }

        static Table of(String text) {
            String[] parts = text.split(" ");
            Set<Integer> idle = new TreeSet<>();
            for (int i = 5; i < parts.length; i++) {
                idle.add(Integer.parseInt(parts[i]));
            }
            return new Table(Long.parseUnsignedLong(parts[0], 16), Integer.parseInt(parts[1]), Long.parseUnsignedLong(parts[2], 16),
                    Integer.parseInt(parts[3]), parts[4].equals("1"), idle);
        }

        /** Where each entry leads to. */
        List<Address> places(Program program) throws MemoryAccessException {
            AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
            List<Address> out = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                Address at = space.getAddress(first + (long) i * width);
                long content = width == 8 ? program.getMemory().getLong(at) : program.getMemory().getInt(at);
                out.add(space.getAddress(base + content));
            }
            return out;
        }
    }

    /** The proved tables of a program by the address of the jump, or null if nobody looked for any. */
    static StringPropertyMap tables(Program program) {
        return program.getUsrPropertyManager().getStringPropertyMap(TABLES);
    }

    static StringPropertyMap newTables(Program program) throws DuplicateNameException {
        program.getUsrPropertyManager().removePropertyMap(TABLES);
        return program.getUsrPropertyManager().createStringPropertyMap(TABLES);
    }

    // ---- Expressions ---------------------------------------------------------------------------

    /** What an instruction calculates. Equal expressions are the same object. */
    static final class Node {
        final String op;
        final int size, id, weight;
        final long value;
        final Node[] kids;

        Node(String op, int size, long value, Node[] kids, int id) {
            this.op = op;
            this.size = size;
            this.value = value;
            this.kids = kids;
            this.id = id;
            long all = 1;
            for (Node kid : kids) {
                all += kid.weight;
            }
            weight = (int) Math.min(all, Integer.MAX_VALUE / 2);
        }

        boolean constant() {
            return op.equals("const");
        }

        boolean is(String... ops) {
            return Arrays.asList(ops).contains(op);
        }

        /** The constant at the end of a sum, or 0. */
        long extra() {
            return op.equals("add") && kids[kids.length - 1].constant() ? kids[kids.length - 1].value : 0;
        }
    }

    /** This expression can't be calculated. */
    static final class Unknown extends RuntimeException {
        Unknown() {
            super(null, null, false, false);
        }
    }

    final Map<String, Node> pool = new HashMap<>();
    // Each has one more than the last, for values that nobody knows and for the state of the memory.
    int unknowns, writes;

    static long mask(int size) {
        return size >= 8 ? -1L : (1L << (size * 8)) - 1;
    }

    static long signed(long value, int size) {
        return size >= 8 ? value : value << (64 - 8 * size) >> (64 - 8 * size);
    }

    Node node(String op, int size, long value, Node... kids) {
        StringBuilder key = new StringBuilder(op).append(':').append(size).append(':').append(value);
        for (Node kid : kids) {
            key.append(',').append(kid.id);
        }
        Node made = pool.computeIfAbsent(key.toString(), k -> new Node(op, size, value, kids, pool.size()));
        return made.weight > LARGE ? unknown(size) : made;
    }

    Node constant(long value, int size) {
        return node("const", size, value & mask(size));
    }

    Node unknown(int size) {
        return node("unknown", size, unknowns++);
    }

    /** A sum in one fixed order: what is added by its number, and the constant last. */
    Node sum(int size, Node... parts) {
        long constant = 0;
        TreeMap<Integer, Node> terms = new TreeMap<>();
        Map<Integer, Long> times = new HashMap<>();
        Deque<Node> todo = new ArrayDeque<>();
        Deque<Long> factors = new ArrayDeque<>();
        for (Node part : parts) {
            todo.add(part);
            factors.add(1L);
        }
        while (!todo.isEmpty()) {
            Node next = todo.poll();
            long factor = factors.poll();
            if (next.constant()) {
                constant += factor * next.value;
            } else if (next.op.equals("add")) {
                for (Node kid : next.kids) {
                    todo.add(kid);
                    factors.add(factor);
                }
            } else if (next.op.equals("mul") && next.kids[1].constant() && !next.kids[0].op.equals("add")) {
                todo.add(next.kids[0]);
                factors.add(factor * next.kids[1].value);
            } else {
                boolean product = next.op.equals("mul") && next.kids[1].constant();
                Node term = product ? next.kids[0] : next;
                terms.put(term.id, term);
                times.merge(term.id, product ? factor * next.kids[1].value : factor, Long::sum);
            }
        }
        List<Node> out = new ArrayList<>();
        for (Node term : terms.values()) {
            long factor = times.get(term.id) & mask(size);
            if (factor != 0) {
                out.add(factor == 1 ? term : node("mul", size, 0, term, constant(factor, size)));
            }
        }
        if (out.isEmpty()) {
            return constant(constant, size);
        }
        if ((constant & mask(size)) != 0) {
            out.add(constant(constant, size));
        }
        return out.size() == 1 ? out.get(0) : node("add", size, 0, out.toArray(new Node[0]));
    }

    /** `size` bytes of a value from byte `at` on, counted from the lowest. */
    Node part(Node of, int at, int size) {
        if (at == 0 && size == of.size) {
            return of;
        }
        if (of.size > 8 && !of.is("piece", "zext")) {
            return node("part", size, at, of);
        }
        switch (of.op) {
            case "const":
                return constant(at >= 8 ? 0 : of.value >>> (8 * at), size);
            case "part":
                return part(of.kids[0], at + (int) of.value, size);
            case "zext":
            case "sext":
                if (at >= of.kids[0].size && of.op.equals("zext")) {
                    return constant(0, size);
                }
                if (at + size <= of.kids[0].size) {
                    return part(of.kids[0], at, size);
                }
                if (at == 0) {
                    return extend(of.op, of.kids[0], size);
                }
                break;
            case "piece": // the high part, then the low one
                if (at + size <= of.kids[1].size) {
                    return part(of.kids[1], at, size);
                }
                if (at >= of.kids[1].size) {
                    return part(of.kids[0], at - of.kids[1].size, size);
                }
                break;
            case "add":
            case "mul":
                if (at == 0) {
                    Node[] kids = new Node[of.kids.length];
                    for (int i = 0; i < kids.length; i++) {
                        kids[i] = part(of.kids[i], 0, size);
                    }
                    return of.op.equals("add") ? sum(size, kids) : apply("mul", size, kids[0], kids[1]);
                }
                break;
            case "and":
            case "or":
            case "xor":
                return apply(of.op, size, part(of.kids[0], at, size), part(of.kids[1], at, size));
            default:
        }
        return node("part", size, at, of);
    }

    Node extend(String op, Node of, int size) {
        if (size == of.size) {
            return of;
        }
        if (of.constant()) {
            return constant(op.equals("zext") ? of.value : signed(of.value, of.size), size);
        }
        if (of.op.equals("zext") || of.op.equals(op)) {
            return extend(of.op, of.kids[0], size);
        }
        return node(op, size, 0, of);
    }

    Node not(Node of) {
        return of.constant() ? constant(of.value ^ 1, 1) : of.op.equals("not") ? of.kids[0] : node("not", 1, 0, of);
    }

    /** An operation with two operands, in its simplest form. */
    Node apply(String op, int size, Node a, Node b) {
        if (a.constant() && b.constant() && a.size <= 8 && size <= 8) {
            return constant(calculate(op, size, a.size, a.value, b.value), size);
        }
        if (a.constant() && Set.of("mul", "and", "or", "xor", "eq", "ne", "bxor").contains(op)) {
            return apply(op, size, b, a);
        }
        switch (op) {
            case "add":
                return sum(size, a, b);
            case "sub":
                return sum(size, a, apply("mul", size, b, constant(-1, size)));
            case "shl":
                if (b.constant() && size <= 8) {
                    return b.value < 0 || b.value >= size * 8 ? constant(0, size) : apply("mul", size, a, constant(1L << b.value, size));
                }
                break;
            case "mul":
                if (!b.constant()) {
                    break;
                }
                if (b.value == 0 || b.value == 1) {
                    return b.value == 0 ? b : a;
                }
                // A sum of several unknown parts stays whole, because it can be the number of the case.
                if (a.op.equals("add") && (b.value == mask(size) || a.kids.length == 2 && a.kids[1].constant())) {
                    Node[] kids = new Node[a.kids.length];
                    for (int i = 0; i < kids.length; i++) {
                        kids[i] = apply("mul", size, a.kids[i], b);
                    }
                    return sum(size, kids);
                }
                if (a.op.equals("mul") && a.kids[1].constant()) {
                    return apply("mul", size, a.kids[0], constant(a.kids[1].value * b.value, size));
                }
                break;
            case "and":
            case "or":
            case "xor":
                if (a == b) {
                    return op.equals("xor") ? constant(0, size) : a;
                }
                if (b.constant() && b.value == 0) {
                    return op.equals("and") ? b : a;
                }
                if (b.constant() && op.equals("and") && size <= 8) {
                    if (b.value == mask(size)) {
                        return a;
                    }
                    if (CONDITIONS.contains(a.op)) {
                        // x86 sets its flags after a shift only if that is by more than zero, and most often it is.
                        return (b.value & 1) != 0 ? a : constant(0, size);
                    }
                    if (a.op.equals("mul") && a.kids[1].constant() && (b.value & -Long.lowestOneBit(a.kids[1].value)) == 0) {
                        // The lowest bits of a multiple of 8 are always zero.
                        return constant(0, size);
                    }
                    if (a.op.equals("zext")) {
                        Node low = a.kids[0];
                        return (b.value & mask(low.size)) == mask(low.size) ? a
                                : extend("zext", apply("and", low.size, low, constant(b.value, low.size)), size);
                    }
                    for (int width = 1; width < size; width *= 2) {
                        if (b.value == mask(width)) {
                            return extend("zext", part(a, 0, width), size);
                        }
                    }
                }
                if (!b.constant() && a.id > b.id) {
                    return node(op, size, 0, b, a);
                }
                break;
            default:
        }
        return node(op, size, 0, a, b);
    }

    /** The same operation on other operands. */
    Node again(Node of, Node[] kids) {
        return switch (of.op) {
            case "add" -> sum(of.size, kids);
            case "zext", "sext" -> extend(of.op, kids[0], of.size);
            case "part" -> part(kids[0], (int) of.value, of.size);
            case "load" -> node("load", of.size, of.value, kids);
            case "piece" -> node("piece", of.size, 0, kids);
            case "not" -> not(kids[0]);
            default -> apply(of.op, of.size, kids[0], kids[1]);
        };
    }

    /** An operation on numbers. `in` is the size of the first operand. */
    static long calculate(String op, int size, int in, long a, long b) {
        long whole = mask(size);
        switch (op) {
            case "add": return (a + b) & whole;
            case "sub": return (a - b) & whole;
            case "mul": return (a * b) & whole;
            case "and": case "band": return a & b;
            case "or": case "bor": return a | b;
            case "xor": case "bxor": return a ^ b;
            case "shl": return b < 0 || b >= size * 8 ? 0 : (a << b) & whole;
            case "shr": return b < 0 || b >= size * 8 ? 0 : a >>> b;
            case "sar": return signed(a, size) >> (b < 0 || b >= size * 8 ? 63 : b) & whole;
            case "eq": return a == b ? 1 : 0;
            case "ne": return a != b ? 1 : 0;
            case "lt": return Long.compareUnsigned(a, b) < 0 ? 1 : 0;
            case "le": return Long.compareUnsigned(a, b) <= 0 ? 1 : 0;
            case "slt": return signed(a, in) < signed(b, in) ? 1 : 0;
            case "sle": return signed(a, in) <= signed(b, in) ? 1 : 0;
            case "carry": return Long.compareUnsigned((a + b) & mask(in), a) < 0 ? 1 : 0;
            case "sborrow": case "scarry": {
                boolean minus = op.equals("sborrow"), first = signed(a, in) < 0, second = signed(b, in) < 0;
                boolean result = signed((minus ? a - b : a + b) & mask(in), in) < 0;
                return first != second == minus && result != first ? 1 : 0;
            }
            default: throw new Unknown();
        }
    }

    static final Set<String> CONDITIONS = Set.of("not", "bor", "band", "bxor", "eq", "ne", "lt", "le", "slt", "sle", "carry", "sborrow", "scarry");

    // ---- What the instructions of one way do ---------------------------------------------------

    static final Map<Integer, String> OPERATIONS = Map.ofEntries(
            Map.entry(PcodeOp.INT_ADD, "add"), Map.entry(PcodeOp.INT_SUB, "sub"), Map.entry(PcodeOp.INT_MULT, "mul"),
            Map.entry(PcodeOp.INT_AND, "and"), Map.entry(PcodeOp.INT_OR, "or"), Map.entry(PcodeOp.INT_XOR, "xor"),
            Map.entry(PcodeOp.INT_LEFT, "shl"), Map.entry(PcodeOp.INT_RIGHT, "shr"), Map.entry(PcodeOp.INT_SRIGHT, "sar"),
            Map.entry(PcodeOp.INT_EQUAL, "eq"), Map.entry(PcodeOp.INT_NOTEQUAL, "ne"), Map.entry(PcodeOp.INT_LESS, "lt"),
            Map.entry(PcodeOp.INT_LESSEQUAL, "le"), Map.entry(PcodeOp.INT_SLESS, "slt"), Map.entry(PcodeOp.INT_SLESSEQUAL, "sle"),
            Map.entry(PcodeOp.INT_CARRY, "carry"), Map.entry(PcodeOp.INT_SBORROW, "sborrow"), Map.entry(PcodeOp.INT_SCARRY, "scarry"),
            Map.entry(PcodeOp.BOOL_AND, "band"), Map.entry(PcodeOp.BOOL_OR, "bor"), Map.entry(PcodeOp.BOOL_XOR, "bxor"));

    final class State {
        // For each byte of a register: the value it belongs to, and which byte of that value it is.
        final Map<Long, Node> values = new HashMap<>();
        final Map<Long, Integer> places = new HashMap<>();
        // What only one instruction uses.
        final Map<Long, Node> inner = new HashMap<>();
        // What holds because the way took a branch or did not.
        final List<Node> facts = new ArrayList<>();
        // Changes when something is written to memory: a value that was read before can be another one then.
        int memory;
        // Where this way read from memory.
        final Set<Node> read = new HashSet<>();
        Node target;

        /** Whether these bytes can be some that this way read before, as far as their address shows. */
        boolean overlaps(Node at) {
            for (Node one : read) {
                Node apart = one.size == at.size ? sum(at.size, at, apply("mul", at.size, one, constant(-1, at.size))) : at;
                if (apart.constant() && Math.abs(signed(apart.value, apart.size)) < 64) {
                    return true;
                }
            }
            return false;
        }

        /** Forget what the registers hold that a call can change, or with `all` every one. */
        void lose(boolean all) {
            for (Register one : program.getLanguage().getRegisters()) {
                if (one.isBaseRegister() && (all || one != stack)) {
                    for (long at = one.getOffset(); at < one.getOffset() + one.getMinimumByteSize(); at += 8) {
                        if (all || !kept.contains(at)) {
                            int size = (int) Math.min(8, one.getOffset() + one.getMinimumByteSize() - at);
                            set(at, size, unknown(size));
                        }
                    }
                }
            }
            memory = ++writes;
        }

        Node register(long at, int size) {
            Node first = values.get(at);
            if (first == null) {
                unread(at, size);
                first = values.get(at);
            }
            int from = places.get(at), run = 1;
            for (; run < size; run++) {
                if (values.get(at + run) == null) {
                    unread(at + run, size - run);
                }
                if (values.get(at + run) != first || places.get(at + run) != from + run) {
                    break;
                }
            }
            Node low = part(first, from, run);
            return run == size ? low : node("piece", size, 0, register(at + run, size - run), low);
        }

        /** Give a register that this way did not write the value from before it: that of its widest parent of up to 8 bytes. */
        void unread(long at, int size) {
            Register whole = program.getLanguage().getRegister(registers, at, 1);
            while (whole != null && whole.getParentRegister() != null && whole.getParentRegister().getMinimumByteSize() <= 8) {
                whole = whole.getParentRegister();
            }
            if (whole != null) {
                Node before = node("register", whole.getMinimumByteSize(), whole.getOffset());
                for (int i = 0; i < before.size; i++) {
                    if (values.putIfAbsent((long) whole.getOffset() + i, before) == null) {
                        places.put((long) whole.getOffset() + i, i);
                    }
                }
            }
            for (int i = 0; i < size; i++) {
                if (values.putIfAbsent(at + i, node("register", 1, at + i)) == null) {
                    places.put(at + i, 0);
                }
            }
        }

        void set(long at, int size, Node value) {
            for (int i = 0; i < size; i++) {
                values.put(at + i, value);
                places.put(at + i, i);
            }
        }

        Node read(Varnode from) {
            if (from.isConstant()) {
                return constant(from.getOffset(), from.getSize());
            }
            if (from.isRegister()) {
                return register(from.getOffset(), from.getSize());
            }
            if (!from.isUnique()) {
                return node("load", from.getSize(), memory, constant(from.getOffset(), 8));
            }
            for (int back = 0; back < 16; back++) {
                Node had = inner.get(from.getOffset() - back);
                if (had != null) {
                    return had.size >= back + from.getSize() ? part(had, back, from.getSize()) : unknown(from.getSize());
                }
            }
            return unknown(from.getSize());
        }

        void write(Varnode to, Node value) {
            if (to.isRegister()) {
                set(to.getOffset(), to.getSize(), value);
            } else if (to.isUnique()) {
                inner.put(to.getOffset(), value);
            } else {
                memory = ++writes;
            }
        }

        /**
         * Do one instruction. `taken` is null, or for a conditional branch whether this way takes it. One that only does its work
         * if a condition holds, such as CMOVNE, takes a branch to the next one if not. With null it can do both.
         */
        void run(Instruction instruction, Boolean taken) {
            inner.clear();
            PcodeOp[] ops = code(instruction);
            boolean choice = choice(instruction), maybe = false;
            for (PcodeOp op : ops) {
                // A loop or another condition inside of one instruction, as in REP STOSQ.
                if ((op.getOpcode() == PcodeOp.CBRANCH || op.getOpcode() == PcodeOp.BRANCH)
                        && (op.getInput(0).isConstant() || !choice && instruction.getFlowType().isFallthrough())) {
                    memory = ++writes;
                    for (PcodeOp each : ops) {
                        if (each.getOutput() != null) {
                            write(each.getOutput(), unknown(each.getOutput().getSize()));
                        }
                    }
                    return;
                }
            }
            Node top = register(stack.getOffset(), stack.getMinimumByteSize());
            boolean push = Arrays.stream(ops).anyMatch(op -> op.getOutput() != null && op.getOutput().isRegister()
                    && op.getOutput().getOffset() == stack.getOffset());
            for (PcodeOp op : ops) {
                Varnode out = op.getOutput();
                int size = out == null ? 0 : out.getSize();
                Node value = null;
                switch (op.getOpcode()) {
                    case PcodeOp.CBRANCH:
                        if (taken != null) {
                            Node condition = read(op.getInput(1));
                            facts.add(taken ? condition : not(condition));
                            if (choice && taken) {
                                return;
                            }
                        }
                        maybe = choice && taken == null;
                        break;
                    case PcodeOp.BRANCHIND:
                        target = read(op.getInput(0));
                        break;
                    case PcodeOp.STORE:
                        // A push writes below the stack, so it changes only what this way read there, such as a place that was free again.
                        Node to = read(op.getInput(1));
                        Node above = to.size == top.size ? sum(top.size, to, apply("mul", top.size, top, constant(-1, top.size))) : to;
                        if (!push || !above.constant() || signed(above.value, above.size) >= 0 || overlaps(to)) {
                            memory = ++writes;
                        }
                        break;
                    case PcodeOp.CALL:
                    case PcodeOp.CALLIND:
                        called(top);
                        return;
                    case PcodeOp.CALLOTHER:
                        // Ghidra does not say what a system call changes, not even its result.
                        if (asks(op)) {
                            lose(false);
                        }
                        memory = ++writes;
                        break;
                    case PcodeOp.UNIMPLEMENTED:
                        lose(true);
                        return;
                    default:
                        value = out == null ? null : result(op, size);
                }
                if (out != null) {
                    write(out, maybe || value == null || value.size != size ? unknown(size) : value);
                }
            }
        }

        Node result(PcodeOp op, int size) {
            Node first = read(op.getInput(0));
            switch (op.getOpcode()) {
                case PcodeOp.COPY: return first;
                case PcodeOp.LOAD: {
                    Node from = read(op.getInput(1));
                    read.add(from);
                    return node("load", size, memory, from);
                }
                case PcodeOp.INT_2COMP: return apply("mul", size, first, constant(-1, size));
                case PcodeOp.INT_NEGATE: return apply("xor", size, first, constant(-1, size));
                case PcodeOp.INT_ZEXT: return extend("zext", first, size);
                case PcodeOp.INT_SEXT: return extend("sext", first, size);
                case PcodeOp.BOOL_NEGATE: return not(first);
                case PcodeOp.PIECE: return node("piece", size, 0, first, read(op.getInput(1)));
                case PcodeOp.SUBPIECE: {
                    int at = (int) op.getInput(1).getOffset();
                    return at + size <= first.size ? part(first, at, size) : null;
                }
                default:
            }
            String name = OPERATIONS.get(op.getOpcode());
            if (name == null) {
                return null;
            }
            Node second = read(op.getInput(1));
            if (second.constant() && name.startsWith("sh") || second.constant() && name.equals("sar")) {
                second = constant(second.value, 8); // the width of the number of bits says nothing
            }
            return apply(name, size, first, second);
        }

        /** After a call only the stack and the registers that a function keeps are as before. */
        void called(Node top) {
            lose(false);
            set(stack.getOffset(), top.size, top);
        }
    }

    // ---- Sets of unsigned numbers, as sorted pairs of the first and the last ------------------

    static List<long[]> span(long first, long last) {
        return new ArrayList<>(List.of(new long[] {first, last}));
    }

    static List<long[]> others(List<long[]> all, int size) {
        List<long[]> out = new ArrayList<>();
        long next = 0;
        for (long[] one : all) {
            if (Long.compareUnsigned(one[0], next) > 0) {
                out.add(new long[] {next, one[0] - 1});
            }
            if (one[1] == mask(size)) {
                return out;
            }
            next = one[1] + 1;
        }
        out.add(new long[] {next, mask(size)});
        return out;
    }

    static List<long[]> both(List<long[]> a, List<long[]> b) {
        List<long[]> out = new ArrayList<>();
        for (long[] x : a) {
            for (long[] y : b) {
                long first = Long.compareUnsigned(x[0], y[0]) > 0 ? x[0] : y[0], last = Long.compareUnsigned(x[1], y[1]) < 0 ? x[1] : y[1];
                if (Long.compareUnsigned(first, last) <= 0) {
                    out.add(new long[] {first, last});
                }
            }
        }
        out.sort((x, y) -> Long.compareUnsigned(x[0], y[0]));
        return out;
    }

    static List<long[]> either(List<long[]> a, List<long[]> b, int size) {
        return others(both(others(a, size), others(b, size)), size);
    }

    /** The set with `by` added to each number, which can go around the end. */
    static List<long[]> moved(List<long[]> all, long by, int size) {
        List<long[]> out = new ArrayList<>();
        for (long[] one : all) {
            long first = (one[0] + by) & mask(size), last = (one[1] + by) & mask(size);
            if (one[0] == 0 && one[1] == mask(size)) {
                out.add(one);
            } else if (Long.compareUnsigned(first, last) <= 0) {
                out.add(new long[] {first, last});
            } else {
                out.add(new long[] {0, last});
                out.add(new long[] {first, mask(size)});
            }
        }
        out.sort((x, y) -> Long.compareUnsigned(x[0], y[0]));
        return out;
    }

    /** `of` is one of these numbers. */
    record Limit(Node of, List<long[]> in) {
        Limit not() {
            return new Limit(of, others(in, of.size));
        }
    }

    /** A sum without its constant. */
    Node bare(Node of) {
        return of.extra() == 0 ? of : sum(of.size, Arrays.copyOf(of.kids, of.kids.length - 1));
    }

    /** What a condition says about one expression, or null. */
    Limit limit(Node condition) {
        if (condition.op.equals("not")) {
            Limit inner = limit(condition.kids[0]);
            return inner == null ? null : inner.not();
        }
        if (condition.kids.length != 2 || condition.kids[0].size > 8) {
            return null;
        }
        Node a = condition.kids[0], b = condition.kids[1];
        int size = a.size;
        switch (condition.op) {
            case "bor":
            case "band": {
                Limit x = limit(a), y = limit(b);
                return x == null || y == null || x.of != y.of ? null
                        : new Limit(x.of, condition.op.equals("bor") ? either(x.in, y.in, x.of.size) : both(x.in, y.in));
            }
            case "eq":
            case "ne": {
                Limit equal = less(a, b);
                if (equal != null) {
                    return condition.op.equals("ne") ? equal : equal.not();
                }
                if (!b.constant()) {
                    return null;
                }
                if (b.value == 0 && CONDITIONS.contains(a.op)) {
                    Limit inner = limit(a);
                    return inner == null ? null : condition.op.equals("ne") ? inner : inner.not();
                }
                Limit one = new Limit(bare(a), moved(span(b.value, b.value), -a.extra(), size));
                return condition.op.equals("eq") ? one : one.not();
            }
            case "lt":
            case "le":
            case "slt":
            case "sle": {
                if (!a.constant() && !b.constant()) {
                    return null;
                }
                // Signed numbers are in the order of unsigned ones once the half of the range is added.
                boolean equal = condition.op.endsWith("e");
                long half = condition.op.startsWith("s") ? 1L << (size * 8 - 1) : 0;
                Node of = b.constant() ? a : b;
                long bound = ((b.constant() ? b.value : a.value) + half) & mask(size);
                if (!equal && bound == (b.constant() ? 0 : mask(size))) {
                    return new Limit(bare(of), new ArrayList<>());
                }
                List<long[]> in = b.constant() ? span(0, equal ? bound : bound - 1) : span(equal ? bound : bound + 1, mask(size));
                return new Limit(bare(of), moved(moved(in, half, size), -of.extra(), size));
            }
            default:
                return null;
        }
    }

    /** x86 says "less" for signed numbers when the flags for overflow and sign differ. What that says for a constant, or null. */
    Limit less(Node a, Node b) {
        if (a.op.equals("slt") && b.op.equals("sborrow")) {
            return less(b, a);
        }
        if (!a.op.equals("sborrow") || !b.op.equals("slt") || !a.kids[1].constant() || !b.kids[1].constant() || b.kids[1].value != 0) {
            return null;
        }
        Node of = a.kids[0];
        return b.kids[0] == sum(of.size, of, constant(-a.kids[1].value, of.size)) ? limit(node("slt", 1, 0, of, a.kids[1])) : null;
    }

    // ---- From the values of a number to the cases ----------------------------------------------

    // The place in memory that was read last: the entry of the table.
    long entry;

    /** The value of an expression if `number`, a part of it, has this value. */
    long value(Node of, Node number, long is, Map<Integer, Long> done) {
        if (of == number) {
            return is;
        }
        if (of.constant()) {
            return of.value;
        }
        Long had = done.get(of.id);
        if (had != null) {
            return had;
        }
        if (of.size > 8 || of.kids.length == 0) {
            throw new Unknown();
        }
        long out;
        if (of.op.equals("add")) {
            out = of.extra();
            if (out == 0 || bare(of) != number) {
                out = 0;
                for (Node kid : of.kids) {
                    out += value(kid, number, is, done);
                }
            } else {
                out += is;
            }
            out &= mask(of.size);
        } else {
            long first = value(of.kids[0], number, is, done);
            out = switch (of.op) {
                case "load" -> content(first, of.size);
                case "zext" -> first;
                case "sext" -> signed(first, of.kids[0].size) & mask(of.size);
                case "part" -> (of.value >= 8 ? 0 : first >>> (8 * of.value)) & mask(of.size);
                case "piece" -> first << (8 * of.kids[1].size) | value(of.kids[1], number, is, done);
                case "not" -> first ^ 1;
                default -> calculate(of.op, of.size, of.kids[0].size, first, value(of.kids[1], number, is, done));
            };
        }
        done.put(of.id, out);
        return out;
    }

    /** What is in memory, if the program can't change it. */
    long content(long at, int size) {
        try {
            Address place = program.getAddressFactory().getDefaultAddressSpace().getAddress(at);
            MemoryBlock block = program.getMemory().getBlock(place);
            // The loader fills .data.rel.ro in and then locks it.
            if (block == null || !block.isInitialized() || block.isWrite() && !block.getName().startsWith(".data.rel.ro")) {
                throw new Unknown();
            }
            byte[] bytes = new byte[size];
            if (program.getMemory().getBytes(place, bytes) != size) {
                throw new Unknown();
            }
            long out = 0;
            for (int i = size - 1; i >= 0; i--) {
                out = out << 8 | bytes[i] & 0xff;
            }
            entry = at;
            return out;
        } catch (MemoryAccessException | AddressOutOfBoundsException fault) {
            throw new Unknown();
        }
    }

    /** Where a jump can go. */
    static final class Cases {
        // The place of each entry of the table that can be used, and where it leads to.
        final TreeMap<Long, Long> places = new TreeMap<>();
        // Whether a check says so. Without one, the form of the number does, such as a mask, and a check further back can say more.
        boolean checked;
        // How many bytes an entry has.
        int width;

        Set<Long> targets() {
            return new LinkedHashSet<>(places.values());
        }
    }

    void collect(Node of, Set<Node> into) {
        if (into.add(of)) {
            for (Node kid : of.kids) {
                collect(kid, into);
            }
        }
    }

    /** The cases for one way to the jump, which starts at `start`. Null if this way does not say. */
    Cases solve(State state, Address start, Function function) throws CancelledException {
        if (state.target == null) {
            return null;
        }
        Set<Node> parts = new LinkedHashSet<>();
        collect(state.target, parts);
        // What the function did before this way can be known for a register: that it always holds the same constant, or that
        // its upper half is zero. Then a check of the lower half is one of the whole.
        Map<Node, Node> known = new HashMap<>();
        for (Node one : parts) {
            if (one.op.equals("register") && one.size == 8) {
                Long constant = always(one, start, function, false);
                if (constant != null) {
                    known.put(one, constant(constant, 8));
                } else if (always(one, start, function, true) != null) {
                    known.put(one, extend("zext", part(one, 0, 4), 8));
                }
            }
        }
        Node target = replaced(state.target, known, new HashMap<>());
        List<Node> facts = new ArrayList<>();
        Map<Node, List<long[]>> limits = new HashMap<>();
        for (Node fact : state.facts) {
            Node one = replaced(fact, known, new HashMap<>());
            facts.add(one);
            Limit limit = limit(one);
            while (limit != null && !limit.of.constant()) {
                limits.merge(limit.of, limit.in, SptSwitchProof::both);
                // What holds for a number that was made longer with zeros also holds for the short one.
                Node low = limit.of.op.equals("zext") ? limit.of.kids[0] : null;
                limit = low == null ? null : new Limit(bare(low), moved(both(limit.in, span(0, mask(low.size))), -low.extra(), low.size));
            }
        }
        // On this way the number can be known already, for example after a jump past the check. That is one entry.
        Cases best = null;
        try {
            entry = 0;
            long to = value(target, null, 0, new HashMap<>());
            if (entry != 0) {
                best = new Cases();
                best.places.put(entry, to);
                best.checked = true;
                best.width = width(target);
            }
            return best;
        } catch (Unknown notConstant) {
            // The number is one of the parts.
        }
        parts.clear();
        collect(target, parts);
        Set<Node> numbers = new LinkedHashSet<>();
        for (Node one : parts) {
            numbers.add(one);
            numbers.add(bare(one));
        }
        for (Node number : numbers) {
            if (number.constant() || number == target || number.size > 8) {
                continue;
            }
            List<long[]> in = limits.containsKey(number) ? limits.get(number) : form(number);
            Cases found = in == null || count(in) > MOST ? null : cases(target, number, in, facts);
            if (found != null) {
                found.checked = limits.containsKey(number);
                if (best == null || found.places.size() < best.places.size() || found.checked && !best.checked && found.places.size() == best.places.size()) {
                    best = found;
                }
            }
        }
        return best;
    }

    static long count(List<long[]> all) {
        long count = 0;
        for (long[] one : all) {
            long more = one[1] - one[0] + 1;
            if (more <= 0 || more > MOST) {
                return MOST + 1L;
            }
            count += more;
        }
        return count;
    }

    /** The cases if `number` can have the values `in` and all facts hold, or null. */
    Cases cases(Node target, Node number, List<long[]> in, List<Node> facts) throws CancelledException {
        Cases out = new Cases();
        out.width = width(target);
        for (long[] range : in) {
            for (long is = range[0];; is++) {
                go();
                boolean possible = true;
                for (Node fact : facts) {
                    try {
                        possible &= value(fact, number, is, new HashMap<>()) != 0;
                    } catch (Unknown other) {
                        // It says something about another number.
                    }
                }
                if (possible) {
                    entry = 0;
                    try {
                        long to = value(target, number, is, new HashMap<>());
                        if (entry == 0) {
                            return null;
                        }
                        out.places.put(entry, to);
                    } catch (Unknown notInTheProgram) {
                        return null;
                    }
                }
                if (is == range[1]) {
                    break;
                }
            }
        }
        return out.places.isEmpty() ? null : out;
    }

    /** The values that an expression can have by its form, if these are few. A table can still be shorter. */
    static List<long[]> form(Node of) {
        if (of.size == 1 && !CONDITIONS.contains(of.op)) {
            return span(0, 255);
        }
        if (of.op.equals("and") && of.kids[1].constant()) {
            long mask = of.kids[1].value;
            return mask > 0 && mask < 256 && (mask & (mask + 1)) == 0 ? span(0, mask) : null;
        }
        if (of.op.equals("shr") && of.kids[1].constant() && of.kids[1].value > 0 && of.kids[1].value < of.size * 8) {
            long top = mask(of.size) >>> of.kids[1].value;
            return top >= 0 && top < 256 ? span(0, top) : null;
        }
        return null;
    }

    /** How many bytes the last read of an expression takes. */
    static int width(Node of) {
        if (of.op.equals("load")) {
            return of.size;
        }
        for (Node kid : of.kids) {
            int width = width(kid);
            if (width > 0) {
                return width;
            }
        }
        return 0;
    }

    Node replaced(Node of, Map<Node, Node> with, Map<Integer, Node> done) {
        if (with.isEmpty() || of.kids.length == 0) {
            return with.getOrDefault(of, of);
        }
        Node had = done.get(of.id);
        if (had == null) {
            Node[] kids = new Node[of.kids.length];
            for (int i = 0; i < kids.length; i++) {
                kids[i] = replaced(of.kids[i], with, done);
            }
            had = Arrays.equals(kids, of.kids) ? of : again(of, kids);
            done.put(of.id, had);
        }
        return had;
    }

    // ---- The ways to an instruction ------------------------------------------------------------

    /** An instruction that comes right before another one, and whether it jumps there. */
    record Before(Instruction from, boolean jumped) { }

    /** What can come right before this place, or null if a call goes here. */
    List<Before> before(Address at) {
        if (!befores.containsKey(at)) {
            befores.put(at, look(at));
        }
        return befores.get(at);
    }

    List<Before> look(Address at) {
        List<Before> out = new ArrayList<>();
        Listing listing = program.getListing();
        Instruction above = listing.getInstructionBefore(at);
        if (above != null && at.equals(above.getFallThrough()) && !stops(above)) {
            out.add(new Before(above, false));
        }
        for (Reference reference : program.getReferenceManager().getReferencesTo(at)) {
            RefType type = reference.getReferenceType();
            if (type.isCall()) {
                return null;
            }
            Instruction from = type.isJump() ? listing.getInstructionAt(reference.getFromAddress()) : null;
            if (from != null) {
                out.add(new Before(from, true));
            }
        }
        return out;
    }

    boolean starts(Address at, Function function) {
        return at.equals(function.getEntryPoint()) || program.getFunctionManager().getFunctionAt(at) != null;
    }

    /** Whether this calls a function that never comes back. */
    boolean stops(Instruction call) {
        return call.getFlowType().isCall() && call.getFlows().length == 1 && ends(call.getFlows()[0]);
    }

    /** Whether nothing gets here: a call that never comes back is right before it. */
    boolean dead(Address at) {
        // What catches an exception can start here, and nothing in the listing leads to it.
        if (program.getMemory().getBlock(".gcc_except_table") != null) {
            return false;
        }
        Instruction above = program.getListing().getInstructionBefore(at);
        return above != null && above.getMaxAddress().next().equals(at) && stops(above);
    }

    final Map<Address, Boolean> ending = new HashMap<>();

    /** Whether a function never comes back, because all of its code is known and nothing in it returns. */
    boolean ends(Address at) {
        Boolean had = ending.get(at);
        if (had == null) {
            had = neverReturns(program.getFunctionManager().getFunctionAt(at));
            ending.put(at, had);
        }
        return had;
    }

    boolean neverReturns(Function function) {
        if (function == null || function.isExternal() || function.hasNoReturn() || function.isThunk()) {
            return function != null && function.hasNoReturn();
        }
        // Until this is known, for functions that call each other at their end.
        ending.put(function.getEntryPoint(), false);
        boolean any = false;
        for (Instruction one : program.getListing().getInstructions(function.getBody(), true)) {
            any = true;
            FlowType flow = one.getFlowType();
            // A jump to another function is a call that ends this one, and that one can return. Nobody knows all places of a
            // computed jump for sure.
            if (flow.isTerminal() && !(flow.isCall() && one.getFlows().length == 1 && ends(one.getFlows()[0])) || flow.isJump() && flow.isComputed()
                    || one.getFallThrough() != null && !function.getBody().contains(one.getFallThrough())) {
                return false;
            }
            for (Address to : one.getFlows()) {
                if (flow.isJump() && !function.getBody().contains(to)) {
                    return false;
                }
            }
        }
        return any;
    }

    // What `always` found, by register and place.
    final Map<String, Long> held = new HashMap<>();

    /**
     * What every way to this place leaves in a register of 8 bytes: one constant or, with `upper`, an upper half of zero, for which
     * the answer is 0. Null if it is not so, or nobody can tell.
     */
    Long always(Node register, Address start, Function function, boolean upper) throws CancelledException {
        String key = register.value + (upper ? " upper " : " ") + start;
        if (!held.containsKey(key)) {
            held.put(key, look(register, start, function, upper));
        }
        return held.get(key);
    }

    Long look(Node register, Address start, Function function, boolean upper) throws CancelledException {
        Long found = null;
        Set<Address> seen = new HashSet<>(Set.of(start));
        Deque<Address> todo = new ArrayDeque<>(seen);
        while (!todo.isEmpty()) {
            go();
            Address at = todo.poll();
            List<Before> ways = starts(at, function) || seen.size() > WIDE ? null : before(at);
            if (ways != null && ways.isEmpty() && dead(at)) {
                continue;
            }
            if (ways == null || ways.isEmpty()) {
                return null;
            }
            for (Before way : ways) {
                if (calls(way.from) && !kept.contains(register.value) && !spares(way.from, register)) {
                    return null;
                }
                if (!changes(way.from, register)) {
                    if (seen.add(way.from.getAddress())) {
                        todo.add(way.from.getAddress());
                    }
                    continue;
                }
                State state = new State();
                state.run(way.from, null);
                Node value = state.register(register.value, register.size);
                Node half = upper ? part(value, 4, 4) : value;
                if (!half.constant() || upper && half.value != 0 || found != null && found != half.value) {
                    return null;
                }
                found = half.value;
            }
        }
        return found;
    }

    boolean calls(Instruction instruction) {
        for (PcodeOp op : code(instruction)) {
            if (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND || asks(op)) {
                return true;
            }
        }
        return false;
    }

    /** Whether this asks the system or the processor for something, and Ghidra says nothing about the result. */
    boolean asks(PcodeOp op) {
        if (op.getOpcode() != PcodeOp.CALLOTHER || op.getOutput() != null) {
            return false;
        }
        String name = program.getLanguage().getUserDefinedOpName((int) op.getInput(0).getOffset());
        return !"LOCK".equals(name) && !"UNLOCK".equals(name);
    }

    boolean changes(Instruction instruction, Node register) {
        for (PcodeOp op : code(instruction)) {
            if (op.getOpcode() == PcodeOp.UNIMPLEMENTED) {
                return true;
            }
            Varnode out = op.getOutput();
            if (out != null && out.isRegister() && out.getOffset() < register.value + register.size
                    && out.getOffset() + out.getSize() > register.value) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a called function, with all that it calls, leaves alone a register that it could change. GCC uses that where it
     * compiles both (-fipa-ra).
     */
    boolean spares(Instruction call, Node register) {
        if (call.getFlows().length != 1) {
            return false;
        }
        Set<Function> seen = new HashSet<>();
        Deque<Address> todo = new ArrayDeque<>(List.of(call.getFlows()[0]));
        while (!todo.isEmpty()) {
            Function function = program.getFunctionManager().getFunctionAt(todo.poll());
            if (function == null || function.isExternal() || function.isThunk() || seen.size() > 50) {
                return false;
            }
            if (!seen.add(function)) {
                continue;
            }
            for (Instruction one : program.getListing().getInstructions(function.getBody(), true)) {
                FlowType flow = one.getFlowType();
                if (flow.isComputed() && one.getFlows().length < (flow.isJump() ? 2 : 1) || changes(one, register)
                        || Arrays.stream(code(one)).anyMatch(this::asks)
                        || one.getFallThrough() != null && !function.getBody().contains(one.getFallThrough())) {
                    return false;
                }
                for (Address to : one.getFlows()) {
                    if (!function.getBody().contains(to)) {
                        todo.add(to);
                    }
                }
            }
        }
        return true;
    }

    // ---- The proof -----------------------------------------------------------------------------

    /** One instruction of a way, and for a conditional branch whether the way takes it. */
    record Step(Instruction instruction, Boolean taken) { }

    /** Whether this does its work only if a condition holds, and then goes on with the next instruction like the others. */
    boolean choice(Instruction instruction) {
        if (!instruction.getFlowType().isFallthrough()) {
            return false;
        }
        int branches = 0;
        for (PcodeOp op : code(instruction)) {
            if (op.getOpcode() == PcodeOp.BRANCH || op.getOpcode() == PcodeOp.CBRANCH) {
                branches++;
                if (op.getOpcode() == PcodeOp.BRANCH || !op.getInput(0).getAddress().equals(instruction.getMaxAddress().next())) {
                    return false;
                }
            }
        }
        return branches == 1;
    }

    /** Whether it makes a difference for the jump at the end of this way if the instruction before it does its work. */
    boolean matters(Instruction choice, List<Step> way) {
        State state = ran(way);
        Set<Node> parts = new HashSet<>();
        for (Node fact : state.facts) {
            collect(fact, parts);
        }
        if (state.target != null) {
            collect(state.target, parts);
        }
        for (PcodeOp op : code(choice)) {
            Varnode out = op.getOutput();
            if (out != null && out.isRegister()) {
                for (Node one : parts) {
                    if (one.op.equals("register") && one.value < out.getOffset() + out.getSize() && out.getOffset() < one.value + one.size) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** The state after a way, whose steps are in the order from its end to its start. */
    State ran(List<Step> way) {
        State state = new State();
        for (int i = way.size() - 1; i >= 0; i--) {
            state.run(way.get(i).instruction, way.get(i).taken);
        }
        return state;
    }

    // Whether to go back past the first check that bounds the number, because an earlier one can leave fewer cases.
    boolean deep;

    /** The entries of a proved table that no value gets to, as far as the whole way from the start of the function shows it. */
    Set<Integer> never(Instruction jump, Function function, Table table) throws CancelledException {
        Set<Integer> out = new TreeSet<>(table.idle);
        deep = true;
        try {
            Cases cases = prove(jump, function);
            if (cases != null && cases.checked) {
                for (int i = 0; i < table.count; i++) {
                    if (!cases.places.containsKey(table.first + (long) i * table.width)) {
                        out.add(i);
                    }
                }
            }
        } finally {
            deep = false;
        }
        return out;
    }

    // How many ways back from the present jump were tried.
    int tries;

    /** Forget what was found out about the code, because it changed. */
    void forget() {
        held.clear();
        ending.clear();
        befores.clear();
    }

    /** Where this jump can go, or null. That holds as long as the function gets no new code, which can be another way to the jump. */
    Cases prove(Instruction jump, Function function) throws CancelledException {
        if (!able) {
            return null;
        }
        pool.clear();
        tries = 0;
        try {
            Cases found = back(jump.getAddress(), new ArrayList<>(List.of(new Step(jump, null))), new HashSet<>(Set.of(jump.getAddress())),
                    function);
            return found == null || found.places.isEmpty() ? null : found;
        } catch (StackOverflowError tooDeep) {
            return null;
        }
    }

    /**
     * The one case of this jump, if every way to it leads to the same place, or null. The other entries of its table are never
     * used then. The last check before the jump can let more through, so this looks at the whole way from the start of the function.
     * Another jump that nobody knows can be one more way to this one, so then the answer is null too.
     */
    Cases single(Instruction jump, Function function) throws CancelledException {
        for (Instruction other : jumps(program, function)) {
            if (!other.equals(jump) && other.getFlows().length == 0) {
                return null;
            }
        }
        for (boolean whole : new boolean[] {false, true}) {
            deep = whole;
            try {
                Cases found = prove(jump, function);
                if (found == null || !found.checked) {
                    return null;
                }
                if (found.targets().size() == 1) {
                    return found;
                }
            } finally {
                deep = false;
            }
        }
        return null;
    }

    /** Go back from `at` until each way to it says where the jump goes. `way` has the steps so far, the last one first. */
    Cases back(Address at, List<Step> way, Set<Address> on, Function function) throws CancelledException {
        int before = way.size();
        try {
            while (true) {
                List<Before> ways = starts(at, function) ? null : before(at);
                if (ways != null && ways.size() == 1 && !ways.get(0).jumped && ways.get(0).from.getFlowType().isFallthrough()
                        && !(choice(ways.get(0).from) && matters(ways.get(0).from, way))) {
                    // Straight back to where the block starts.
                    Instruction above = ways.get(0).from;
                    if (!on.add(above.getAddress())) {
                        return null;
                    }
                    way.add(new Step(above, null));
                    at = above.getAddress();
                    continue;
                }
                if (++tries > WAYS) {
                    return null;
                }
                Cases here = solve(ran(way), at, function);
                // The rest of the way can only rule out more, and of one case nothing is left to rule out.
                if (here != null && here.checked && (!deep || here.places.size() == 1)) {
                    return here;
                }
                if (ways != null && ways.isEmpty() && dead(at)) {
                    // Nothing comes this way, so it adds no case.
                    here = new Cases();
                    here.checked = true;
                    return here;
                }
                if (ways == null || ways.isEmpty() || way.size() > FAR) {
                    return here;
                }
                Cases all = new Cases();
                all.checked = true;
                for (Before one : ways) {
                    Address from = one.from.getAddress();
                    if (!on.add(from)) {
                        return here;
                    }
                    List<Boolean> each = new ArrayList<>();
                    if (choice(one.from) && matters(one.from, way)) {
                        each.addAll(List.of(true, false));
                    } else {
                        each.add(one.from.getFlowType().isConditional() ? one.jumped : null);
                    }
                    boolean known = true;
                    for (Boolean taken : each) {
                        way.add(new Step(one.from, taken));
                        Cases found = known ? back(from, way, on, function) : null;
                        way.remove(way.size() - 1);
                        known = found != null && join(all, found);
                    }
                    on.remove(from);
                    if (!known) {
                        return here;
                    }
                }
                return here != null && here.checked && !all.checked ? here : all;
            }
        } finally {
            while (way.size() > before) {
                on.remove(way.remove(way.size() - 1).instruction.getAddress());
            }
        }
    }

    /** Add the cases of another way. False if the two contradict each other. */
    static boolean join(Cases all, Cases more) {
        for (Map.Entry<Long, Long> one : more.places.entrySet()) {
            Long had = all.places.putIfAbsent(one.getKey(), one.getValue());
            if (had != null && !had.equals(one.getValue())) {
                return false;
            }
        }
        if (all.width != 0 && more.width != 0 && all.width != more.width) {
            return false;
        }
        all.width = Math.max(all.width, more.width);
        all.checked &= more.checked;
        return true;
    }

    /**
     * The table that these cases come from, with all of its entries from its start on, also those that no value reaches: the
     * decompiler counts the cases from there. Null if the entries are not in one row.
     */
    Table table(Cases cases, boolean sure) {
        int width = cases.width;
        if (width != 4 && width != 8 || cases.places.size() < 2) {
            return null;
        }
        long first = cases.places.firstKey(), last = cases.places.lastKey();
        if ((last - first) % width != 0 || (last - first) / width >= MOST) {
            return null;
        }
        try {
            // An entry is the place itself, or how far the place is from one address, which is most often that of the table.
            long base = cases.places.get(first) - signed(content(first, width), width);
            if (base != 0 && Long.compareUnsigned(base, first) < 0 && (first - base) % width == 0 && (first - base) / width <= 64) {
                first = base;
            }
            Table table = new Table(first, width, base, (int) ((last - first) / width) + 1, sure, new TreeSet<>());
            // The entries of an array of structs are apart, and what is between them leads nowhere.
            long step = cases.places.keySet().stream().mapToLong(at -> at - cases.places.firstKey()).reduce(0, SptSwitchProof::divisor);
            if (step > width) {
                return null;
            }
            for (int i = 0; i < table.count; i++) {
                long at = first + (long) i * width, to = base + signed(content(at, width), width);
                Long known = cases.places.get(at);
                if (known == null) {
                    table.idle.add(i);
                } else if (known != to) {
                    return null;
                }
            }
            return table;
        } catch (Unknown notInTheProgram) {
            return null;
        }
    }

    static long divisor(long a, long b) {
        return b == 0 ? a : divisor(b, a % b);
    }

    /**
     * Whether the jump goes to places[i] when `number`, which the C switches on, is numbers[i], and whether these are all
     * entries that can be used. `from` is the instruction that gives the number its value, or the start of the code where the
     * ways to it meet if `meet`. Null if the instructions between there and the jump don't tell.
     */
    Boolean agrees(Instruction jump, Function function, Varnode number, Address from, boolean meet, Integer[] numbers, Address[] places,
            int count, Table table, Set<Integer> never) throws CancelledException {
        if (!able || number.getSize() > 8 || !number.isRegister() && !number.isUnique()) {
            return null;
        }
        List<Step> way = new ArrayList<>(List.of(new Step(jump, null)));
        Address at = jump.getAddress();
        Instruction first = null;
        while (first == null) {
            List<Before> ways = starts(at, function) ? null : before(at);
            if (ways == null || ways.size() != 1 || way.size() > FAR) {
                break;
            }
            Instruction above = ways.get(0).from;
            if (!meet && above.getAddress().equals(from)) {
                first = above;
            } else {
                way.add(new Step(above, above.getFlowType().isConditional() ? ways.get(0).jumped : null));
                at = above.getAddress();
            }
        }
        if (meet ? !at.equals(from) : first == null) {
            return null;
        }
        pool.clear();
        State state = new State();
        Node is = null;
        if (number.isUnique()) {
            if (first == null) {
                return null;
            }
            state.run(first, null);
            is = state.inner.get(number.getOffset());
            if (is == null || is.size != number.getSize()) {
                return null;
            }
        } else {
            is = state.register(number.getOffset(), number.getSize());
        }
        for (int i = way.size() - 1; i >= 0; i--) {
            state.run(way.get(i).instruction, way.get(i).taken);
        }
        if (state.target == null) {
            return null;
        }
        Set<Node> parts = new LinkedHashSet<>();
        collect(state.target, parts);
        Map<Node, Node> known = new HashMap<>();
        for (Node one : parts) {
            if (one.op.equals("register") && one.size == 8 && one != is) {
                Set<Node> own = new HashSet<>();
                collect(is, own);
                if (own.contains(one)) {
                    // The C switches on the lower part, so the rest has to be zero.
                    if (is.op.equals("part") && is.value == 0 && is.size == 4) {
                        known.put(one, extend("zext", is, 8));
                    }
                } else {
                    Long constant = always(one, first == null ? at : first.getAddress(), function, false);
                    if (constant != null) {
                        known.put(one, constant(constant, 8));
                    }
                }
            }
        }
        Node target = replaced(state.target, known, new HashMap<>());
        Set<Integer> used = new HashSet<>();
        try {
            for (int i = 0; i < count; i++) {
                entry = 0;
                long to = value(target, is, numbers[i] & mask(is.size), new HashMap<>());
                long place = (entry - table.first) / table.width;
                if (to != places[i].getOffset() || (entry - table.first) % table.width != 0 || place < 0 || place >= table.count) {
                    return false;
                }
                used.add((int) place);
            }
        } catch (Unknown other) {
            return null;
        }
        for (int i = 0; i < table.count; i++) {
            if (!never.contains(i) && !used.contains(i)) {
                return false;
            }
        }
        return true;
    }

    /** Whether something else begins inside of the table, such as the next one. Then it is shorter than the number can get. */
    boolean cut(Table table) {
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        AddressSet inside = new AddressSet(space.getAddress(table.first + 1), space.getAddress(table.first + (long) table.count * table.width - 1));
        for (Address at : program.getReferenceManager().getReferenceDestinationIterator(inside, true)) {
            for (Reference reference : program.getReferenceManager().getReferencesTo(at)) {
                Instruction from = program.getListing().getInstructionAt(reference.getFromAddress());
                // One that reads an entry for a value that Ghidra knows has the address of the table in it, and not this one.
                // Ghidra also takes some tables for code, and that says nothing.
                if (from != null && !inside.contains(from.getAddress()) && names(from, at.getOffset())) {
                    return true;
                }
            }
        }
        return false;
    }

    boolean names(Instruction instruction, long address) {
        return Arrays.stream(code(instruction)).flatMap(op -> Arrays.stream(op.getInputs()))
                .anyMatch(from -> (from.isConstant() || from.isAddress()) && from.getOffset() == address);
    }

    /** The jumps of a function to a place in a register or in memory. */
    static List<Instruction> jumps(Program program, Function function) {
        List<Instruction> found = new ArrayList<>();
        for (Instruction one : program.getListing().getInstructions(function.getBody(), true)) {
            if (one.getFlowType().isJump() && one.getFlowType().isComputed()) {
                found.add(one);
            }
        }
        return found;
    }

    /** The places as addresses in the space of the jump. */
    static Set<Address> addresses(Instruction jump, Collection<Long> places) {
        Set<Address> out = new LinkedHashSet<>();
        for (long place : places) {
            out.add(jump.getAddress().getNewAddress(place));
        }
        return out;
    }
}
