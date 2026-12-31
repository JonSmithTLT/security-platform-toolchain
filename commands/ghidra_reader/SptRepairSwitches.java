// Give a function the code of its switches. Ghidra's analysis often can't follow the jump of a switch. Then the listing
// ends at the jump, and the function lacks most of its code. This adds the cases, reads them as instructions and makes
// them a part of the function, which gets the tag "switch-repaired".
//
// First SptSwitchProof.java looks for a proof of where the jump goes. It also corrects a switch of which Ghidra has only some
// cases, and the program keeps the proved tables for the export, which gives them to the decompiler. Then the decompiler
// is asked about the jumps that are still open. It can know them when the analysis did not, for example because a type was
// not known yet. A jump is only touched if all its cases are code that no other function has, and if it can't be a
// call at the end through a table of functions.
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
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class SptRepairSwitches extends GhidraScript {
    static final String TAG = "switch-repaired";
    // How often to look at a function again. New code can have the next switch.
    static final int ROUNDS = 64;

    // The decompiler's time for one look at a function.
    int limit = 120;
    // Whether the decompiler said of the last function where its jumps go, or that it does not know.
    boolean answered;
    // Whether the time for proofs in the function was over.
    boolean tooLong;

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
        List<Function> functions = new ArrayList<>();
        Map<Function, Long> before = new HashMap<>();
        Set<Function> open = new LinkedHashSet<>(), unanswered = new LinkedHashSet<>(), changed = new LinkedHashSet<>();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (!function.isThunk() && !SptSwitchProof.jumps(currentProgram, function).isEmpty()) {
                functions.add(function);
                before.put(function, function.getBody().getNumAddresses());
                if (!jumps(function).isEmpty()) {
                    open.add(function);
                }
            }
        }
        if (getScriptArgs().length > 3) {
            limit = Integer.parseInt(getScriptArgs()[3]);
        }
        long budget = getScriptArgs().length > 1 ? Long.parseLong(getScriptArgs()[1]) : 0;
        ends = budget > 0 ? System.nanoTime() + budget * 1_000_000_000L : 0;
        // Those of an earlier run whose program was saved, but that nobody counted.
        Set<Function> whole = tagged();
        whole.removeAll(open);
        SptSwitchProof proof = new SptSwitchProof(currentProgram, monitor);
        // Without it the export knows that nobody looked for proofs.
        StringPropertyMap tables = proof.able ? SptSwitchProof.newTables(currentProgram) : null;
        // The time goes to both kinds of work, one function after the other, so the progress counts each function once.
        int done = 0;
        DecompInterface decompiler = new DecompInterface();
        try {
            DecompileOptions options = new DecompileOptions();
            options.grabFromProgram(currentProgram);
            decompiler.setOptions(options);
            decompiler.toggleCCode(false);
            decompiler.toggleSyntaxTree(true);
            decompiler.openProgram(currentProgram);
            for (Function function : functions) {
                step(done++, functions.size());
                if (seconds() < 1) {
                    if (open.contains(function)) {
                        unanswered.add(function);
                    }
                    continue;
                }
                answered = true;
                try {
                    if (repair(proof, tables, decompiler, function)) {
                        changed.add(function);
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
                if (!answered && open.contains(function)) {
                    unanswered.add(function);
                }
            }
        }
        finally {
            decompiler.dispose();
        }
        int late = unanswered.size(), left = 0, corrected = 0;
        for (Function function : changed) {
            long now = function.getBody().getNumAddresses();
            if (now <= before.get(function) && open.contains(function)) {
                continue;
            }
            function.addTag(TAG);
            corrected += open.contains(function) ? 0 : 1;
            println("Switch repaired: " + function.getEntryPoint() + " " + before.get(function) + " to " + now + " bytes");
        }
        for (Function function : open) {
            // A repaired one can have a second jump that nobody knows.
            if (!unanswered.contains(function) && !jumps(function).isEmpty()) {
                left++;
            }
        }
        // One that Ghidra had with too few cases counts like one with an open jump.
        whole.removeAll(changed);
        println("Functions with a repaired switch: " + tagged().size() + " of " + (open.size() + corrected + whole.size())
                + " with an open jump or a lack of cases" + (late > 0 ? ", no answer for " + late : ""));
        if (getScriptArgs().length > 2) {
            Files.writeString(Path.of(getScriptArgs()[2]),
                    (open.size() + corrected + whole.size()) + " " + tagged().size() + " " + late + " " + left + "\n");
        }
    }

    /** Find the cases of one function, first by proof and then with the decompiler. Whether the function got any. */
    boolean repair(SptSwitchProof proof, StringPropertyMap tables, DecompInterface decompiler, Function function) throws Exception {
        boolean changed = false, settled = false;
        tooLong = false;
        // Half of the time, so that the decompiler gets its turn too.
        proof.limit(Math.max(1, seconds() / 2));
        spare = seconds() * 1_000_000_000L / 8;
        proof.forget();
        Map<Instruction, SptSwitchProof.Cases> found = new HashMap<>();
        for (int round = 0; round < ROUNDS && !settled; round++) {
            monitor.checkCancelled();
            boolean whole = found.isEmpty();
            boolean more = prove(proof, function, found) || repair(decompiler, function);
            if (!more && !whole) {
                // Once more for all jumps, now that all of the code is there: a new case can be another way to a jump.
                found.clear();
                more = prove(proof, function, found);
            }
            proof.forget();
            settled = !more;
            changed |= more;
        }
        if (tooLong || !settled) {
            // Without the last look at all jumps nothing is proved.
            println("The proofs for the switches of " + function.getEntryPoint() + " take too long");
            return changed;
        }
        // A jump that nobody knows can be one more way to another one, for example past its check.
        boolean any = false, all = found.keySet().containsAll(SptSwitchProof.jumps(currentProgram, function));
        // So is one that was left alone with its proof: the code of its cases is not there either.
        for (Map.Entry<Instruction, SptSwitchProof.Cases> one : found.entrySet()) {
            all &= new HashSet<>(List.of(one.getKey().getFlows()))
                    .containsAll(SptSwitchProof.addresses(one.getKey(), one.getValue().places.values()));
        }
        for (Map.Entry<Instruction, SptSwitchProof.Cases> one : found.entrySet()) {
            Instruction jump = one.getKey();
            Set<Address> places = SptSwitchProof.addresses(jump, one.getValue().places.values());
            SptSwitchProof.Table table = proof.table(one.getValue(), all);
            // Ghidra itself can have taken a call through a table of functions for a switch.
            if (table != null && !proof.cut(table) && new HashSet<>(List.of(jump.getFlows())).containsAll(places)
                    && (allowed(function, jump, places) || shared(function, jump, places))) {
                tables.add(jump.getAddress(), table.text());
                any = true;
            }
        }
        if (any && changed) {
            callOthers(function);
        }
        return changed;
    }

    /**
     * Say of each jump to the start of another function that it is a call at the end. Ghidra does that itself where it knew both
     * in time. Without it the decompiler reads the other function as a part of this one, and can't use the tables then.
     */
    void callOthers(Function function) {
        for (Instruction one : currentProgram.getListing().getInstructions(function.getBody(), true)) {
            if (one.getFlowType().isJump() && !one.getFlowType().isComputed() && one.getFlows().length == 1
                    && one.getFlowOverride() == FlowOverride.NONE && !function.getBody().contains(one.getFlows()[0])
                    && currentProgram.getFunctionManager().getFunctionAt(one.getFlows()[0]) != null) {
                one.setFlowOverride(FlowOverride.CALL_RETURN);
            }
        }
    }

    // The nanoseconds that single() can still take in this function.
    long spare;

    /** The one case that is ever used, or null. This has its own time, so that no other switch is left out for it. */
    SptSwitchProof.Cases single(SptSwitchProof proof, Instruction jump, Function function) throws CancelledException {
        if (spare <= 0) {
            return null;
        }
        long end = proof.ends, from = System.nanoTime();
        proof.ends = from + spare;
        try {
            return proof.single(jump, function);
        }
        catch (SptSwitchProof.Late | StackOverflowError tooMuch) {
            return null;
        }
        finally {
            long took = System.nanoTime() - from;
            spare -= took;
            proof.ends = end + took;
        }
    }

    /**
     * Add the cases that can be proved, where Ghidra has none or not all. Whether there were any. `found` gets the proofs, and
     * the jumps that are in it are not looked at.
     */
    boolean prove(SptSwitchProof proof, Function function, Map<Instruction, SptSwitchProof.Cases> found) throws Exception {
        boolean changed = false;
        for (Instruction jump : SptSwitchProof.jumps(currentProgram, function)) {
            SptSwitchProof.Cases cases = null, only = null;
            try {
                cases = tooLong || found.containsKey(jump) ? null : proof.prove(jump, function);
                if (cases != null && cases.places.size() > 1 && jump.getFlows().length < 2) {
                    // Ghidra has no cases, or one. If only one is ever used, the others would make the C worse.
                    only = single(proof, jump, function);
                }
            }
            catch (SptSwitchProof.Late | StackOverflowError tooMuch) {
                // The decompiler can still find some.
                tooLong = true;
            }
            if (cases != null) {
                found.put(jump, only == null ? cases : only);
            }
            Set<Address> had = new HashSet<>(List.of(jump.getFlows()));
            Set<Address> places = cases == null ? Set.of() : SptSwitchProof.addresses(jump, cases.places.values());
            // Without a check the table can be shorter than the number can get, if the program never has the other numbers. So that
            // proves only what is there.
            Set<Address> used = only == null ? places : SptSwitchProof.addresses(jump, only.places.values());
            if (places.isEmpty() || !cases.checked || had.containsAll(used) || !allowed(function, jump, places)) {
                continue;
            }
            SptSwitchProof.Table table = proof.table(cases, false);
            if (table != null && proof.cut(table)) {
                println("Left alone, because its table seems shorter than its cases: the jump at " + jump.getAddress());
                continue;
            }
            // What Ghidra had is wrong then: it lacks a case. What a person added stays.
            for (Reference old : jump.getReferencesFrom()) {
                if (old.getReferenceType().isJump() && old.getSource() != SourceType.USER_DEFINED) {
                    currentProgram.getReferenceManager().delete(old);
                }
            }
            add(jump, used);
            changed = true;
        }
        if (changed) {
            CreateFunctionCmd.fixupFunctionBody(currentProgram, function, monitor);
        }
        return changed;
    }

    /**
     * Whether this is a switch that Ghidra has with all of its cases, although it takes some of them for functions of their own.
     * The others are in this function, so it is no table of functions. A place inside of another function is no case: the
     * table is shorter then. And a jump in one of them that nobody knows could lead back here.
     */
    boolean shared(Function function, Instruction jump, Set<Address> cases) throws CancelledException {
        for (Address place : cases) {
            Function own = currentProgram.getFunctionManager().getFunctionAt(place);
            if (!fits(function, jump, place)
                    && (own == null || currentProgram.getListing().getInstructionAt(place) == null || !jumps(own).isEmpty())) {
                return false;
            }
        }
        return cases.size() > 1 && cases.stream().anyMatch(place -> function.getBody().contains(place))
                && surelySwitch(function, jump, cases);
    }

    /** Whether these places can be the cases of this jump. One place is a call at the end through a constant pointer, and no switch. */
    boolean allowed(Function function, Instruction jump, Set<Address> cases) throws CancelledException {
        if (cases.size() < 2 || !cases.stream().allMatch(place -> fits(function, jump, place))) {
            return false;
        }
        if (!surelySwitch(function, jump, cases)) {
            println("Left alone, because it can be a table of functions: the jump at " + jump.getAddress());
            return false;
        }
        return true;
    }

    void add(Instruction jump, Set<Address> cases) {
        for (Address place : cases) {
            jump.addMnemonicReference(place, RefType.COMPUTED_JUMP, SourceType.ANALYSIS);
        }
        for (Address place : cases) {
            if (currentProgram.getListing().getInstructionAt(place) == null) {
                new DisassembleCommand(place, null, true).applyTo(currentProgram, monitor);
            }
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
            if (!allowed(function, jump, cases)) {
                continue;
            }
            add(jump, cases);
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
        // A place that the function also reaches in another way, or a program that lists its functions, but not these.
        if (cases.stream().anyMatch(place -> function.getBody().contains(place)) || listed(function.getEntryPoint())) {
            return true;
        }
        // Where the instruction behind a jump runs before it, that one can put the stack back. In 32-bit programs for x86,
        // functions can take their arguments off the stack, and Ghidra does not always know how many.
        if (jump.getDelaySlotDepth() != 0
                || currentProgram.getLanguage().getProcessor().toString().equals("x86") && currentProgram.getDefaultPointerSize() < 8) {
            return false;
        }
        // This looks at the whole function, so it comes last.
        int depth = new CallDepthChangeInfo(function, monitor).getSPDepth(jump.getAddress());
        return depth != 0 && depth != Function.UNKNOWN_STACK_DEPTH_CHANGE && depth != Function.INVALID_STACK_DEPTH_CHANGE;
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
