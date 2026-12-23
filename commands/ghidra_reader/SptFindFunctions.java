// Make a function of code that Ghidra found but left outside every function. In a stripped program
// that is often main() and every function that is only reached through a pointer. Each one gets the
// tag "found-by-reader". Nothing else in the program changes. With an argument, it writes the number of
// new functions to that file at the end.
//@category SPT

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class SptFindFunctions extends GhidraScript {
    static final String TAG = "found-by-reader";
    // The table of an ELF program that lists where each function starts.
    static final String STARTS = ".eh_frame_hdr";

    // That table, or null if the program has none.
    MemoryBlock table;
    // False if it leaves most functions out.
    boolean whole;

    @Override
    protected void run() throws Exception {
        int made = 0;
        table = currentProgram.getMemory().getBlock(STARTS);
        whole = whole();
        // A new function can have the only reference to the next one.
        for (int round = 0; round < 8; round++) {
            List<Address> found = new ArrayList<>();
            for (Address address : currentProgram.getReferenceManager()
                    .getReferenceDestinationIterator(outside(), true)) {
                monitor.checkCancelled();
                if (starts(address)) {
                    found.add(address);
                }
            }
            int before = made;
            for (Address address : found) {
                if (currentProgram.getFunctionManager().getFunctionContaining(address) != null) {
                    continue;
                }
                Function function = createFunction(address, null);
                if (function != null) {
                    function.addTag(TAG);
                    made++;
                }
            }
            if (made == before) {
                break;
            }
        }
        println("Functions added: " + made);
        if (getScriptArgs().length > 0) {
            Files.writeString(Path.of(getScriptArgs()[0]), made + "\n");
        }
    }

    /** All instructions that are in no function. */
    AddressSet outside() throws Exception {
        AddressSet code = new AddressSet();
        for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
            monitor.checkCancelled();
            code.add(instruction.getMinAddress(), instruction.getMaxAddress());
        }
        AddressSet functions = new AddressSet();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            functions.add(function.getBody());
        }
        return code.subtract(functions);
    }

    /** Without the option for it, GCC lists only the start files of the C library and no function of the program. */
    boolean whole() throws Exception {
        int functions = 0, listed = 0;
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (table == null || !".text".equals(currentProgram.getMemory().getBlock(function.getEntryPoint()).getName())) {
                continue;
            }
            functions++;
            for (Reference reference : currentProgram.getReferenceManager().getReferencesTo(function.getEntryPoint())) {
                if (table.contains(reference.getFromAddress())) {
                    listed++;
                    break;
                }
            }
        }
        return table != null && listed * 2 >= functions;
    }

    /** Whether a function starts here: nothing runs or jumps into it, and something has its address. */
    boolean starts(Address address) {
        Instruction instruction = currentProgram.getListing().getInstructionAt(address);
        if (instruction == null) {
            return false;
        }
        Address before = instruction.getFallFrom();
        // After a call that does not return, only the filling runs into the next function.
        boolean filled = before != null
                && currentProgram.getListing().getInstructionAt(before).getMnemonicString().startsWith("NOP");
        if (before != null && !filled) {
            return false;
        }
        MemoryBlock own = currentProgram.getMemory().getBlock(address);
        if (own.getName().startsWith(".plt")) {
            // A step to a function of a library, or the shared start of these.
            return false;
        }
        boolean listed = false, used = false, named = false, jumped = false, chosen = false;
        for (Reference reference : currentProgram.getReferenceManager().getReferencesTo(address)) {
            RefType type = reference.getReferenceType();
            Address from = reference.getFromAddress();
            if (type.isJump() || type.isFallthrough()) {
                // A part of a function that the compiler moved away, or a case of a switch. A function can end with a
                // jump to another one too, also through a pointer.
                jumped |= !type.isComputed();
                chosen |= type.isComputed();
                continue;
            }
            MemoryBlock block = currentProgram.getMemory().getBlock(from);
            if (block == null) {
                continue;
            }
            if (table != null && table.contains(from)) {
                listed = true;
                continue;
            }
            if (block.getName().startsWith(".eh_frame") || block.getName().startsWith(".gcc_except_table")) {
                // These have the addresses of all code that can throw an exception.
                continue;
            }
            named |= type.isCall() || type.isData();
            // A read-only table of addresses can be a switch that Ghidra did not follow.
            used |= type.isCall() || currentProgram.getListing().getInstructionContaining(from) != null
                    || block.isWrite();
        }
        // The table lists such a part too, but nothing else has its address.
        return listed ? !jumped || named : !whole && used && !filled && !jumped && !chosen;
    }
}
