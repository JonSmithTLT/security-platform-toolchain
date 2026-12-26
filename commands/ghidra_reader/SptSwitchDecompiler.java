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
import ghidra.program.model.util.StringPropertyMap;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

public class SptSwitchDecompiler extends DecompInterface {
    // The cases of a function in the C can count from another number than its table. Look at so many differences.
    static final int SHIFTS = 256;

    /** The proved table of one jump. */
    record Known(SptSwitchProof.Table table, List<Address> places) { }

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

    /** The jumps to more than one place that have no proved table, in a program where the reader looked for proofs. */
    static List<String> unproved(Function function, Map<Address, Known> known) {
        List<String> out = new ArrayList<>();
        if (SptSwitchProof.tables(function.getProgram()) != null) {
            for (Instruction jump : SptSwitchProof.jumps(function.getProgram(), function)) {
                if (jump.getFlows().length > 1 && !known.containsKey(jump.getAddress())) {
                    out.add(jump.getAddress().toString());
                }
            }
        }
        return out;
    }

    /** The proved switches that this result does not have with all of their cases and the right number for each. All if it is null. */
    static List<String> wrong(Map<Address, Known> known, HighFunction high) {
        Map<Address, JumpTable> has = new HashMap<>();
        for (JumpTable table : high == null ? new JumpTable[0] : high.getJumpTables()) {
            has.put(table.getSwitchAddress(), table);
        }
        List<String> out = new ArrayList<>();
        for (Map.Entry<Address, Known> one : known.entrySet()) {
            JumpTable table = has.get(one.getKey());
            if (table == null || !same(one.getValue(), table)) {
                out.add(one.getKey().toString());
            }
        }
        return out;
    }

    /** Whether a switch in the C has the cases of the table. The numbers can all differ by the same, as in `switch (x - 5)`. */
    static boolean same(Known known, JumpTable table) {
        Address[] places = table.getCases();
        Integer[] numbers = table.getLabelValues();
        int count = Math.min(places.length, numbers.length);
        if (count == 0) {
            return false;
        }
        Set<Address> reached = new HashSet<>(List.of(places));
        for (int i = 0; i < known.places.size(); i++) {
            if (!known.table.idle().contains(i) && !reached.contains(known.places.get(i))) {
                return false;
            }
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
                right = named.contains(i) || known.table.idle().contains(i);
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
