// A decompiler that can be told where the jumps of a function's switches go.
//
// Ghidra's own way to tell it (JumpTable.writeOverride) loses case numbers: the decompiler stops counting at the last
// place that it did not have before, and each further number that leads to one of the same places is missing in the C. It
// also makes one of the cases the default. So this gives it the whole tables of SptSwitchProof.java in the form in which
// the decompiler itself hands a table from one of its stages to the next. It then works out the case numbers as usual.
//
// That form is not a promise of Ghidra. It was tried with 12.0.4 and 12.2. A version that does not take it gives an error
// instead of C, and SptVerboseExport.java then keeps the C that it had and says that the switch is not sure.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileCallback;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.AddressXML;
import ghidra.program.model.pcode.ElementId;
import ghidra.program.model.pcode.Encoder;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

public class SptSwitchDecompiler extends DecompInterface {
    // The cases of a function in the C can count from another number than its table. Look at so many differences.
    static final int SHIFTS = 256;

    /** The proved table of one jump, where each entry leads to, and the entries that no value gets to. */
    static final class Known {
        final SptSwitchProof.Table table;
        final List<Address> places;
        Set<Integer> never;
        // Whether `never` comes from all that the function checks. That takes longer, so only a table that needs it gets it.
        boolean deep;

        Known(SptSwitchProof.Table table, List<Address> places) {
            this.table = table;
            this.places = places;
            never = table.idle();
        }
    }

    // By the start of the function, for each of its jumps where each entry of the table leads to.
    final Map<String, Map<Address, List<Address>>> told;

    /** `told` can be changed at any time and counts from the next function on. Several decompilers can share it. */
    SptSwitchDecompiler(Map<String, Map<Address, List<Address>>> told) {
        this.told = told;
    }

    static String key(Function function) {
        return function.getEntryPoint().toString(true);
    }

    @Override
    public synchronized boolean openProgram(Program program) {
        if (!super.openProgram(program)) {
            return false;
        }
        decompCallback = new DecompileCallback(program, program.getLanguage(), program.getCompilerSpec(), getDataTypeManager()) {
            @Override
            public void getMappedSymbols(Address entry, Encoder out) throws IOException {
                Function function = program.getFunctionManager().getFunctionAt(entry);
                Map<Address, List<Address>> tables = function == null ? null : told.get(key(function));
                super.getMappedSymbols(entry, tables == null ? out : with(tables, out));
            }
        };
        // The process of the decompiler got the other callback.
        resetDecompiler();
        return true;
    }

    /** What is written to this goes to `out`, and the tables too, at the end of what is said about the function. */
    static Encoder with(Map<Address, List<Address>> tables, Encoder out) {
        return (Encoder) Proxy.newProxyInstance(SptSwitchDecompiler.class.getClassLoader(), new Class<?>[] {Encoder.class},
                (Object proxy, Method method, Object[] arguments) -> {
                    if (method.getName().equals("closeElement") && arguments[0] == ElementId.ELEM_FUNCTION) {
                        write(tables, out);
                    }
                    try {
                        return method.invoke(out, arguments);
                    } catch (InvocationTargetException fault) {
                        throw fault.getCause();
                    }
                });
    }

    static void write(Map<Address, List<Address>> tables, Encoder out) throws IOException {
        out.openElement(ElementId.ELEM_JUMPTABLELIST);
        for (Map.Entry<Address, List<Address>> one : tables.entrySet()) {
            out.openElement(ElementId.ELEM_JUMPTABLE);
            AddressXML.encode(out, one.getKey());
            for (Address place : one.getValue()) {
                // The decompiler opens this element and reads the address in it, but never closes it. So it must not be closed here.
                out.openElement(ElementId.ELEM_DEST);
                AddressXML.encode(out, place);
            }
            out.closeElement(ElementId.ELEM_JUMPTABLE);
        }
        out.closeElement(ElementId.ELEM_JUMPTABLELIST);
    }

    /** The proved tables of a function, by jump. Empty if there are none. One that can't be read counts as not proved. */
    static Map<Address, Known> known(Function function) {
        Map<Address, Known> out = new TreeMap<>();
        StringPropertyMap tables = SptSwitchProof.tables(function.getProgram());
        if (tables != null) {
            for (Address jump : tables.getPropertyIterator(function.getBody())) {
                try {
                    SptSwitchProof.Table table = SptSwitchProof.Table.of(tables.getString(jump));
                    out.put(jump, new Known(table, table.places(function.getProgram())));
                } catch (MemoryAccessException | RuntimeException unreadable) {
                    continue;
                }
            }
        }
        return out;
    }

    /** The jumps to more than one place whose cases are not proved for sure, in a program where the reader looked for proofs. */
    static List<String> unproved(Function function, Map<Address, Known> known) {
        List<String> out = new ArrayList<>();
        if (SptSwitchProof.tables(function.getProgram()) != null) {
            for (Instruction jump : SptSwitchProof.jumps(function.getProgram(), function)) {
                Known one = known.get(jump.getAddress());
                if (jump.getFlows().length > 1 && (one == null || !one.table.sure())) {
                    out.add(jump.getAddress().toString());
                }
            }
        }
        return out;
    }

    // Ghidra writes this where it counts the cases from 0 on, whatever the number is that the C switches on.
    static final String COUNTED = "Could not find normalized switch variable";

    // Ghidra writes this where it takes a jump through a table for one to a single place. The other cases are not in the C then.
    static final String REMOVED = "Switch with 1 destination removed at 0x";

    // Ghidra writes this at a case whose number it can't tell. The number in the C is then only filler.
    static final String BAD_CASE = "WARNING: Bad switch case";

    /** Whether this C has cases without a number, and the one before it had none. */
    static boolean spoiled(DecompiledFunction before, DecompiledFunction now) {
        return before != null && now != null && now.getC().contains(BAD_CASE) && !before.getC().contains(BAD_CASE);
    }

    /**
     * The proved switches that this C does not have with all of their cases and the right number for each. Those of which nobody
     * can tell count as wrong, and so does a jump that Ghidra took for one to a single place, if nothing proves that. All if there is no C or nothing is known about it.
     */
    static List<String> wrong(Function function, Map<Address, Known> known, DecompiledFunction c, HighFunction high) throws CancelledException {
        List<String> out = new ArrayList<>();
        if (c != null && c.getC().contains(REMOVED) && SptSwitchProof.tables(function.getProgram()) != null) {
            SptSwitchProof proof = new SptSwitchProof(function.getProgram(), TaskMonitor.DUMMY);
            proof.limit(SECONDS);
            for (Instruction jump : SptSwitchProof.jumps(function.getProgram(), function)) {
                if (!known.containsKey(jump.getAddress()) && c.getC().contains(REMOVED + jump.getAddress())
                        && !single(proof, jump, function)) {
                    out.add(jump.getAddress().toString());
                }
            }
        }
        if (known.isEmpty()) {
            return out;
        }
        Map<Address, JumpTable> has = new HashMap<>();
        for (JumpTable table : high == null ? new JumpTable[0] : high.getJumpTables()) {
            has.put(table.getSwitchAddress(), table);
        }
        boolean counted = c == null || c.getC().contains(COUNTED);
        SptSwitchProof proof = new SptSwitchProof(function.getProgram(), TaskMonitor.DUMMY);
        proof.limit(SECONDS);
        for (Map.Entry<Address, Known> one : known.entrySet()) {
            JumpTable table = has.get(one.getKey());
            Boolean right = table == null || c == null ? Boolean.FALSE : null;
            try {
                if (right == null && !one.getValue().deep && table.getCases().length < one.getValue().places.size()) {
                    // An earlier check can rule out entries that the last one before the jump lets through, and Ghidra knows that.
                    one.getValue().deep = true;
                    one.getValue().never = proof.never(function.getProgram().getListing().getInstructionAt(one.getKey()), function,
                            one.getValue().table);
                }
                right = right == null ? agrees(proof, function, one.getKey(), one.getValue(), table, high) : right;
            } catch (SptSwitchProof.Late | StackOverflowError tooMuch) {
                right = null;
            }
            if (right == null ? counted && fromZero(table) || !same(one.getValue(), table) : !right) {
                out.add(one.getKey().toString());
            }
        }
        return out;
    }

    /** Whether the one place that Ghidra has for this jump is proved to be the only one that is ever used. */
    static boolean single(SptSwitchProof proof, Instruction jump, Function function) throws CancelledException {
        try {
            SptSwitchProof.Cases only = proof.single(jump, function);
            // The C does not say which place it has. It is the one that Ghidra knows.
            return only != null && SptSwitchProof.addresses(jump, only.places.values()).equals(new HashSet<>(List.of(jump.getFlows())));
        } catch (SptSwitchProof.Late | StackOverflowError tooMuch) {
            return false;
        }
    }

    static boolean fromZero(JumpTable table) {
        return table.getLabelValues().length > 0 && table.getLabelValues()[0] == 0;
    }

    /** How many of the proved switches lack a case or go to a place that is none of them, whatever the numbers are. */
    static int amiss(Map<Address, Known> known, HighFunction high) {
        int out = known.size();
        for (JumpTable table : high == null ? new JumpTable[0] : high.getJumpTables()) {
            Known one = known.get(table.getSwitchAddress());
            Set<Address> reached = new HashSet<>(List.of(table.getCases()));
            if (one != null && whole(one, reached) && new HashSet<>(one.places).containsAll(reached)) {
                out--;
            }
        }
        return out;
    }

    static boolean whole(Known known, Set<Address> reached) {
        for (int i = 0; i < known.places.size(); i++) {
            if (!known.never.contains(i) && !reached.contains(known.places.get(i))) {
                return false;
            }
        }
        return true;
    }

    // How long to look whether the numbers in the C of one function are right.
    static final int SECONDS = 60;

    /** Whether the instructions say that each number in the C leads to its case. Null if they don't tell. */
    static Boolean agrees(SptSwitchProof proof, Function function, Address at, Known known, JumpTable table, HighFunction high)
            throws CancelledException {
        Instruction jump = function.getProgram().getListing().getInstructionAt(at);
        Varnode number = null;
        for (Iterator<PcodeOpAST> ops = high.getPcodeOps(at); ops.hasNext();) {
            PcodeOpAST op = ops.next();
            number = op.getOpcode() == PcodeOp.BRANCHIND ? op.getInput(0) : number;
        }
        while (number != null && number.getDef() != null
                && (number.getDef().getOpcode() == PcodeOp.COPY || number.getDef().getOpcode() == PcodeOp.CAST)) {
            number = number.getDef().getInput(0);
        }
        if (jump == null || number == null) {
            return null;
        }
        PcodeOp from = number.getDef();
        int count = Math.min(table.getCases().length, table.getLabelValues().length);
        return proof.agrees(jump, function, number, from == null ? function.getEntryPoint() : from.getSeqnum().getTarget(),
                from == null || from.getOpcode() == PcodeOp.MULTIEQUAL, table.getLabelValues(), table.getCases(), count, known.table, known.never);
    }

    /** Whether a switch in the C has the cases of the table. The numbers can all differ by the same, as in `switch (x - 5)`. */
    static boolean same(Known known, JumpTable table) {
        Address[] places = table.getCases();
        Integer[] numbers = table.getLabelValues();
        int count = Math.min(places.length, numbers.length);
        if (count == 0) {
            return false;
        }
        if (!whole(known, new HashSet<>(List.of(places)))) {
            return false;
        }
        Set<Integer> shifts = new LinkedHashSet<>();
        for (int i = 0; i < Math.min(SHIFTS, known.places.size()); i++) {
            shifts.add(numbers[0] - i);
        }
        for (int shift : shifts) {
            Set<Integer> named = new HashSet<>();
            boolean right = true;
            for (int i = 0; right && i < count; i++) {
                int entry = numbers[i] - shift;
                right = entry >= 0 && entry < known.places.size() && known.places.get(entry).equals(places[i]);
                named.add(entry);
            }
            for (int i = 0; right && i < known.places.size(); i++) {
                right = named.contains(i) || known.never.contains(i);
            }
            if (right) {
                return true;
            }
        }
        return false;
    }

    /**
     * The tables to tell the decompiler: all proved ones, and those that it found itself. It wants all or none of a function. But
     * without a table it can run into other functions, and what it finds there is no part of this one.
     */
    static Map<Address, List<Address>> tables(Function function, Map<Address, Known> known, HighFunction high) {
        Map<Address, List<Address>> out = new TreeMap<>();
        for (JumpTable table : high == null ? new JumpTable[0] : high.getJumpTables()) {
            int count = Math.min(table.getCases().length, table.getLabelValues().length);
            List<Address> places = List.of(table.getCases()).subList(0, count);
            if (count > 0 && function.getBody().contains(table.getSwitchAddress()) && places.stream().allMatch(function.getBody()::contains)) {
                out.put(table.getSwitchAddress(), places);
            }
        }
        known.forEach((jump, one) -> out.put(jump, one.places));
        return out;
    }
}
