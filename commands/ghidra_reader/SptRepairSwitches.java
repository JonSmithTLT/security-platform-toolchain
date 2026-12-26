// Give a function the code of its switches. The decompiler can know where the jump of a switch goes when the
// analysis did not, for example because a type was not known yet. Then the listing ends at the jump, and the
// function lacks most of its code. This adds the cases that the decompiler finds, reads them as instructions and
// makes them a part of the function, which gets the tag "switch-repaired". A jump is only touched if all its cases
// are code that no other function has, and if it can't be a call at the end through a table of functions.
//
// Arguments, all optional: a file for how far it is, as SptVerboseExport.java writes it, or -; after how many seconds to look at no
// further function (0: no limit); a file for the numbers of functions with such a jump, repaired, without an answer,
// and of the others that still have such a jump, which is only there if the script came to its end; and how many seconds the decompiler gets for one function. A fault never ends the job, which would cost the analysis.
//@category SPT

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CallDepthChangeInfo;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class SptRepairSwitches extends GhidraScript {
    static final String TAG = "switch-repaired";
    // How often to look at a function again. New code can have the next switch.
    static final int ROUNDS = 16;

    // The decompiler's time for one look at a function.
    int limit = 120;
    // Whether the decompiler said of the last function where its jumps go, or that it does not know.
    boolean answered;

    // When to look at no further function, or 0.
    long ends;
    // When step() last wrote.
    long said = System.nanoTime() - 1_000_000_000L;

    @Override
    protected void run() throws Exception {
        try {
            repairAll();
        }
        catch (CancelledException stopped) {
            throw stopped;
        }
        catch (Throwable fault) {
            // Also when there is no memory left: Ghidra gives up the whole job for an Error.
            println("Switches not repaired: " + fault);
        }
    }

    void repairAll() throws Exception {
        List<Function> open = new ArrayList<>();
        Set<Function> unanswered = new LinkedHashSet<>();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (!function.isThunk() && !jumps(function).isEmpty()) {
                open.add(function);
            }
        }
        int repaired = 0, done = 0;
        if (getScriptArgs().length > 3) {
            limit = Integer.parseInt(getScriptArgs()[3]);
        }
        long budget = getScriptArgs().length > 1 ? Long.parseLong(getScriptArgs()[1]) : 0;
        ends = budget > 0 ? System.nanoTime() + budget * 1_000_000_000L : 0;
        // Those of an earlier run whose program was saved, but that nobody counted.
        Set<Function> whole = tagged();
        whole.removeAll(open);
        DecompInterface decompiler = new DecompInterface();
        try {
            DecompileOptions options = new DecompileOptions();
            options.grabFromProgram(currentProgram);
            decompiler.setOptions(options);
            decompiler.toggleCCode(false);
            decompiler.toggleSyntaxTree(true);
            decompiler.openProgram(currentProgram);
            for (Function function : open) {
                step(done++, open.size());
                if (seconds() < 1) {
                    unanswered.add(function);
                    continue;
                }
                long before = function.getBody().getNumAddresses();
                answered = true;
                try {
                    for (int round = 0; round < ROUNDS && repair(decompiler, function); round++) {
                        monitor.checkCancelled();
                    }
                }
                catch (CancelledException stopped) {
                    throw stopped;
                }
                catch (Throwable fault) {
                    // One function must not cost the others, or the analysis before this.
                    println("Switches of " + function.getEntryPoint() + " not read: " + fault);
                    answered = false;
                }
                if (!answered) {
                    unanswered.add(function);
                }
                long after = function.getBody().getNumAddresses();
                if (after > before) {
                    function.addTag(TAG);
                    repaired++;
                    println("Switch repaired: " + function.getEntryPoint() + " " + before + " to " + after + " bytes");
                }
            }
        }
        finally {
            decompiler.dispose();
        }
        int late = unanswered.size(), left = 0;
        for (Function function : open) {
            // A repaired one can have a second jump that nobody knows.
            if (!unanswered.contains(function) && !jumps(function).isEmpty()) {
                left++;
            }
        }
        println("Functions with a repaired switch: " + repaired + " of " + open.size() + " with an open jump"
                + (late > 0 ? ", no answer for " + late : ""));
        if (getScriptArgs().length > 2) {
            Files.writeString(Path.of(getScriptArgs()[2]), (open.size() + whole.size()) + " " + tagged().size() + " " + late + " " + left + "\n");
        }
    }

    /** The functions that this script gave cases to. */
    Set<Function> tagged() {
        Set<Function> found = new LinkedHashSet<>();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if (function.getTags().stream().anyMatch(tag -> tag.getName().equals(TAG))) {
                found.add(function);
            }
        }
        return found;
    }

    /** How long the decompiler may take for the next function. */
    int seconds() {
        return ends == 0 ? limit : (int) Math.min(limit, (ends - System.nanoTime()) / 1_000_000_000L);
    }

    /** Say how far this is, for the progress that the reader shows. */
    void step(int done, int total) {
        if (getScriptArgs().length == 0 || getScriptArgs()[0].equals("-") || System.nanoTime() - said < 1_000_000_000L) {
            return;
        }
        said = System.nanoTime();
        Path target = Path.of(getScriptArgs()[0]);
        try {
            Path fresh = Files.writeString(target.resolveSibling(target.getFileName() + ".switches"),
                    "{\"done\":" + done + ",\"step\":\"switches\",\"total\":" + total + "}\n");
            Files.move(fresh, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException ignored) {
            // A missed progress update must never stop the export.
        }
    }

    /** The jumps of this function to a place in a register or in memory that nobody knows. */
    List<Instruction> jumps(Function function) {
        List<Instruction> found = new ArrayList<>();
        for (Instruction instruction : currentProgram.getListing().getInstructions(function.getBody(), true)) {
            if (instruction.getFlowType().isJump() && instruction.getFlowType().isComputed() && instruction.getFlows().length == 0) {
                found.add(instruction);
            }
        }
        return found;
    }

    /** Add the cases of the open jumps that the decompiler knows. Whether there were any. */
    boolean repair(DecompInterface decompiler, Function function) throws Exception {
        List<Instruction> jumps = jumps(function);
        if (jumps.isEmpty()) {
            return false;
        }
        int seconds = seconds();
        if (seconds < 1) {
            answered = false;
            return false;
        }
        DecompileResults results = decompiler.decompileFunction(function, seconds, monitor);
        if (results.isTimedOut()) {
            println("No answer about the switches of " + function.getEntryPoint() + " in " + seconds + " s");
            answered = false;
        }
        if (results.getHighFunction() == null) {
            if (answered) {
                println("No answer about the switches of " + function.getEntryPoint() + ": " + results.getErrorMessage());
            }
            answered = false;
            return false;
        }
        boolean changed = false;
        for (JumpTable table : results.getHighFunction().getJumpTables()) {
            Instruction jump = currentProgram.getListing().getInstructionAt(table.getSwitchAddress());
            if (jump == null || !jumps.contains(jump)) {
                continue;
            }
            Set<Address> cases = new LinkedHashSet<>(List.of(table.getCases()));
            // One case is a call at the end through a constant pointer, and no switch.
            if (cases.size() < 2 || !cases.stream().allMatch(place -> fits(function, jump, place))) {
                continue;
            }
            if (!surelySwitch(function, jump, cases)) {
                println("Left alone, because it can be a table of functions: the jump at " + jump.getAddress());
                continue;
            }
            for (Address place : cases) {
                jump.addMnemonicReference(place, RefType.COMPUTED_JUMP, SourceType.ANALYSIS);
            }
            for (Address place : cases) {
                if (currentProgram.getListing().getInstructionAt(place) == null) {
                    new DisassembleCommand(place, null, true).applyTo(currentProgram, monitor);
                }
            }
            changed = true;
        }
        if (changed) {
            CreateFunctionCmd.fixupFunctionBody(currentProgram, function, monitor);
        }
        return changed;
    }

    /**
     * Whether this can't be a call at the end of the function through a table of functions, which looks the same to the
     * decompiler. Such a call comes after the stack is back where it was. In doubt the answer is no.
     */
    boolean surelySwitch(Function function, Instruction jump, Set<Address> cases) throws CancelledException {
        for (Address place : cases) {
            if (place.equals(function.getEntryPoint()) || marked(place) || listed(place)) {
                return false;
            }
        }
        // Where the instruction behind a jump runs before it, that one can put the stack back. In 32-bit programs for x86,
        // functions can take their arguments off the stack, and Ghidra does not always know how many.
        boolean known = jump.getDelaySlotDepth() == 0
                && !(currentProgram.getLanguage().getProcessor().toString().equals("x86") && currentProgram.getDefaultPointerSize() < 8);
        int depth = new CallDepthChangeInfo(function, monitor).getSPDepth(jump.getAddress());
        if (known && depth != 0 && depth != Function.UNKNOWN_STACK_DEPTH_CHANGE && depth != Function.INVALID_STACK_DEPTH_CHANGE) {
            return true;
        }
        // A place that the function also reaches in another way, or a program that lists its functions, but not these.
        return cases.stream().anyMatch(place -> function.getBody().contains(place)) || listed(function.getEntryPoint());
    }

    /** Whether ENDBR64 or ENDBR32 is here, which a compiler puts at the start of a function, but not of a case. */
    boolean marked(Address place) {
        byte[] bytes = new byte[4];
        try {
            currentProgram.getMemory().getBytes(place, bytes);
        }
        catch (MemoryAccessException unreadable) {
            return false;
        }
        return currentProgram.getLanguage().getProcessor().toString().equals("x86")
                && bytes[0] == (byte) 0xf3 && bytes[1] == 0x0f && bytes[2] == 0x1e && (bytes[3] == (byte) 0xfa || bytes[3] == (byte) 0xfb);
    }

    /** Whether the program's own list of functions has this address. */
    boolean listed(Address address) {
        MemoryBlock table = currentProgram.getMemory().getBlock(".eh_frame_hdr");
        if (table != null) {
            for (Reference reference : currentProgram.getReferenceManager().getReferencesTo(address)) {
                if (table.contains(reference.getFromAddress())) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Whether this place can be a case: code or unread bytes in the block of the jump, and in no other function. */
    boolean fits(Function function, Instruction jump, Address place) {
        MemoryBlock block = currentProgram.getMemory().getBlock(place);
        if (block == null || !block.isExecute() || !block.isInitialized()
                || !block.equals(currentProgram.getMemory().getBlock(jump.getAddress()))) {
            return false;
        }
        Function owner = currentProgram.getFunctionManager().getFunctionContaining(place);
        if (owner != null && !owner.equals(function)) {
            return false;
        }
        Instruction there = currentProgram.getListing().getInstructionContaining(place);
        if (there != null) {
            return there.getAddress().equals(place);
        }
        Data data = currentProgram.getListing().getDefinedDataContaining(place);
        return data == null;
    }
}
