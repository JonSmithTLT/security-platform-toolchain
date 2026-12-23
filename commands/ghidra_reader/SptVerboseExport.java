// Write a verbose, resumable JSON Lines export of the active program. The reader supplies one
// properties file; see commands/ghidra_reader/verbose_export.py for the meaning of each key.
//@category SPT

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.SourceArchive;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public class SptVerboseExport extends HeadlessScript {
    static final String FORMAT = "spt.ghidra-verbose/1-draft";
    static final String CHECKPOINT = "spt.ghidra-verbose-checkpoint/1-draft";
    static final String[] ORDER = {"data_type", "string", "global", "function"};
    static final long GRACE_MS = 5000;
    // Owner-only, like the reader's own files; the Ghidra launcher may use a wider umask.
    static final FileAttribute<Set<PosixFilePermission>> PRIVATE_FILE =
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
    static final FileAttribute<Set<PosixFilePermission>> PRIVATE_DIR =
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));

    /** A value written as is, already encoded as JSON. */
    static final class Raw {
        final String json;
        Raw(String json) { this.json = json; }
    }

    static final class Part {
        final String path;
        final String kind;
        long records;
        long bytes;
        MessageDigest digest;
        OutputStream stream;
        FileChannel channel;

        Part(String path, String kind) { this.path = path; this.kind = kind; }

        String prefixSha256() throws Exception {
            return hex(((MessageDigest) digest.clone()).digest());
        }
    }

    static final class Item {
        final String kind;
        final String id;
        final String name;
        final Object target;
        // Cheap content summary for the fingerprint: signature and body, or type and length.
        final String summary;

        Item(String kind, String id, String name, Object target, String summary) {
            this.kind = kind; this.id = id; this.name = name; this.target = target; this.summary = summary;
        }
    }

    static final class Stage {
        volatile String name = "start";
    }

    Properties config;
    Path output;
    Path records;
    Listing listing;
    long functionMs;
    long deadline;
    int checkpointEvery;
    long partBytes;
    String stall;
    DecompInterface decompiler;
    ExecutorService worker;
    final List<Part> parts = new ArrayList<>();
    Part current;
    int sequence;
    final Map<String, Long> done = new ConcurrentSkipListMap<>();
    final Map<String, Long> totals = new ConcurrentSkipListMap<>();
    // Progress, read by the heartbeat thread.
    volatile String progressKind;
    volatile long progressIndex;
    volatile String currentId;
    volatile String currentName;
    volatile long currentStarted;
    volatile long runTimedOut;
    volatile long runErrors;
    volatile long runWritten;

    @Override
    protected void run() throws Exception {
        config = new Properties();
        try (InputStream in = Files.newInputStream(Path.of(getScriptArgs()[0]))) {
            config.load(in);
        }
        Path status = Path.of(config.getProperty("status"));
        if ("analysis".equals(config.getProperty("mode"))) {
            // First launch: import and analysis only. Headless Ghidra saves the program to the
            // project after this script returns; the export launch opens that saved program.
            Files.writeString(status, "analyzed " + analysisTimeoutOccurred() + "\n", StandardCharsets.UTF_8);
            return;
        }
        try {
            String outcome = export();
            Files.writeString(status, outcome + "\n", StandardCharsets.UTF_8);
        } catch (Throwable error) {
            Files.writeString(status, "failed " + error.getClass().getName() + "\n", StandardCharsets.UTF_8);
            throw error;
        }
    }

    String export() throws Exception {
        output = Path.of(config.getProperty("output"));
        records = output.resolve("records");
        Files.createDirectories(records, PRIVATE_DIR);
        listing = currentProgram.getListing();
        functionMs = Long.parseLong(config.getProperty("function_ms"));
        deadline = Long.parseLong(config.getProperty("deadline_ms"));
        checkpointEvery = Integer.parseInt(config.getProperty("checkpoint_every"));
        partBytes = Long.parseLong(config.getProperty("part_bytes"));
        stall = config.getProperty("stall_function", "");
        List<String> kinds = new ArrayList<>();
        List<String> selected = List.of(config.getProperty("kinds").split(","));
        for (String kind : ORDER) {
            if (selected.contains(kind)) {
                kinds.add(kind);
            }
        }

        // Every selected item, in a stable order. Every run reads the same saved analysis; the
        // fingerprint also covers each item's content summary, so a changed analysis is refused.
        Map<String, List<Item>> items = new LinkedHashMap<>();
        MessageDigest fingerprint = MessageDigest.getInstance("SHA-256");
        for (String kind : kinds) {
            List<Item> list = collect(kind);
            items.put(kind, list);
            totals.put(kind, (long) list.size());
            done.put(kind, 0L);
            for (Item item : list) {
                fingerprint.update((kind + "\t" + item.id + "\t" + item.name + "\t" + item.summary + "\n")
                        .getBytes(StandardCharsets.UTF_8));
            }
        }
        String programFingerprint = hex(fingerprint.digest());

        int startKind = 0;
        long startIndex = 0;
        sequence = Integer.parseInt(config.getProperty("sequence"));
        String run = config.getProperty("runs");
        if (Boolean.parseBoolean(config.getProperty("resume", "false"))) {
            if (!programFingerprint.equals(config.getProperty("resume.fingerprint"))) {
                return "mismatch";
            }
            String kind = config.getProperty("resume.kind", "");
            startKind = kind.isEmpty() ? kinds.size() : kinds.indexOf(kind);
            startIndex = Long.parseLong(config.getProperty("resume.index"));
            for (String name : kinds) {
                done.put(name, Long.parseLong(config.getProperty("resume.done." + name, "0")));
            }
            restoreParts();
        } else {
            // The first checkpoint with the item list, before any record, so a stop right away resumes.
            checkpoint(kinds, kinds.get(0), 0, programFingerprint, run, "running");
        }

        ScheduledExecutorService heartbeat = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "spt-heartbeat");
            thread.setDaemon(true);
            return thread;
        });
        long every = Long.parseLong(config.getProperty("heartbeat_ms"));
        heartbeat.scheduleAtFixedRate(this::progress, 0, every, TimeUnit.MILLISECONDS);
        openDecompiler();
        worker = newWorker();
        String state = "complete";
        try {
            long sinceCheckpoint = 0;
            outer:
            for (int k = startKind; k < kinds.size(); k++) {
                String kind = kinds.get(k);
                List<Item> list = items.get(kind);
                progressKind = kind;
                for (long i = (k == startKind ? startIndex : 0); i < list.size(); i++) {
                    if (System.currentTimeMillis() >= deadline) {
                        checkpoint(kinds, kind, i, programFingerprint, run, "stopped");
                        state = "stopped";
                        break outer;
                    }
                    progressIndex = i;
                    write(kind, capture(list.get((int) i)));
                    done.merge(kind, 1L, Long::sum);
                    if (++sinceCheckpoint >= checkpointEvery) {
                        boolean last = i + 1 == list.size();
                        String nextKind = last ? (k + 1 < kinds.size() ? kinds.get(k + 1) : null) : kind;
                        checkpoint(kinds, nextKind, last ? 0 : i + 1, programFingerprint, run, "running");
                        sinceCheckpoint = 0;
                    }
                }
                closePart();
                String nextKind = k + 1 < kinds.size() ? kinds.get(k + 1) : null;
                checkpoint(kinds, nextKind, 0, programFingerprint, run, "running");
                sinceCheckpoint = 0;
            }
            if (state.equals("complete")) {
                checkpoint(kinds, null, 0, programFingerprint, run, "complete");
            }
        } finally {
            heartbeat.shutdownNow();
            progressKind = null;
            currentId = null;
            progress();
            worker.shutdownNow();
            decompiler.dispose();
            closePart();
        }
        return state;
    }

    // ---- Items ---------------------------------------------------------------------------------

    List<Item> collect(String kind) {
        List<Item> list = new ArrayList<>();
        switch (kind) {
            case "function": {
                for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                    list.add(new Item(kind, "function:" + f.getEntryPoint(), f.getName(), f, functionSummary(f)));
                }
                TreeMap<Address, Function> external = new TreeMap<>();
                for (Function f : currentProgram.getFunctionManager().getExternalFunctions()) {
                    external.put(f.getEntryPoint(), f);
                }
                for (Function f : external.values()) {
                    list.add(new Item(kind, "function:" + f.getEntryPoint(), f.getName(), f, functionSummary(f)));
                }
                break;
            }
            case "data_type": {
                TreeMap<String, DataType> types = new TreeMap<>();
                Iterator<DataType> all = currentProgram.getDataTypeManager().getAllDataTypes();
                while (all.hasNext()) {
                    DataType type = all.next();
                    if (type instanceof Composite || type instanceof ghidra.program.model.data.Enum
                            || type instanceof TypeDef || type instanceof FunctionDefinition) {
                        types.put(type.getPathName(), type);
                    }
                }
                for (DataType type : types.values()) {
                    list.add(new Item(kind, "data_type:" + type.getPathName(), type.getName(), type,
                            typeClass(type) + "\t" + type.getLength()));
                }
                break;
            }
            default: {
                boolean strings = kind.equals("string");
                for (Data data : listing.getDefinedData(true)) {
                    if (data.hasStringValue() == strings) {
                        Symbol symbol = data.getPrimarySymbol();
                        String name = symbol == null ? "" : symbol.getName();
                        list.add(new Item(kind, kind + ":" + data.getAddress(), name, data,
                                data.getDataType().getPathName() + "\t" + data.getLength()));
                    }
                }
            }
        }
        return list;
    }

    static String functionSummary(Function f) {
        StringBuilder out = new StringBuilder(f.getPrototypeString(false, false));
        for (AddressRange range : f.getBody().getAddressRanges()) {
            out.append('\t').append(range.getMinAddress()).append('-').append(range.getMaxAddress());
        }
        return out.toString();
    }

    // ---- Capture with a per-item time limit ----------------------------------------------------

    Map<String, Object> capture(Item item) throws Exception {
        TaskMonitor monitor = new TaskMonitorAdapter(true);
        Stage stage = new Stage();
        CountDownLatch finished = new CountDownLatch(1);
        currentId = item.id;
        currentName = item.name;
        currentStarted = System.currentTimeMillis();
        Future<Map<String, Object>> future = worker.submit(() -> {
            try {
                return build(item, monitor, stage);
            } finally {
                finished.countDown();
            }
        });
        Map<String, Object> record;
        try {
            record = future.get(functionMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException timeout) {
            monitor.cancel();
            future.cancel(true);
            if (!finished.await(GRACE_MS, TimeUnit.MILLISECONDS)) {
                // The capture did not stop. Leave its thread and decompiler behind and use new ones.
                worker.shutdownNow();
                worker = newWorker();
            }
            openDecompiler();
            record = base(item);
            record.put("status", "timed_out");
            record.put("stage", stage.name);
            record.put("limit_seconds", functionMs / 1000.0);
            runTimedOut++;
        } catch (ExecutionException failure) {
            Throwable cause = failure.getCause();
            if (cause instanceof TimedOut) {
                openDecompiler();
                record = base(item);
                record.put("status", "timed_out");
                record.put("stage", stage.name);
                record.put("limit_seconds", functionMs / 1000.0);
                runTimedOut++;
            } else {
                record = base(item);
                record.put("status", "error");
                record.put("stage", stage.name);
                Map<String, Object> error = new TreeMap<>();
                error.put("type", cause == null ? "unknown" : cause.getClass().getName());
                String message = cause == null ? null : cause.getMessage();
                error.put("message", message == null ? null : message.substring(0, Math.min(500, message.length())));
                record.put("error", error);
                runErrors++;
            }
        }
        currentId = null;
        return record;
    }

    static final class TimedOut extends Exception {
        TimedOut() { super("decompiler time limit"); }
    }

    Map<String, Object> base(Item item) {
        Map<String, Object> record = new TreeMap<>();
        record.put("format", FORMAT);
        record.put("kind", item.kind);
        record.put("id", item.id);
        record.put("name", item.name);
        return record;
    }

    Map<String, Object> build(Item item, TaskMonitor monitor, Stage stage) throws Exception {
        Map<String, Object> record = base(item);
        switch (item.kind) {
            case "function":
                function(record, (Function) item.target, monitor, stage);
                break;
            case "data_type":
                stage.name = "data_type";
                dataType(record, (DataType) item.target);
                break;
            default:
                stage.name = item.kind;
                data(record, (Data) item.target, monitor);
        }
        record.put("status", "complete");
        return record;
    }

    static void check(TaskMonitor monitor) throws CancelledException {
        if (Thread.currentThread().isInterrupted() || monitor.isCancelled()) {
            throw new CancelledException();
        }
    }

    void function(Map<String, Object> r, Function f, TaskMonitor monitor, Stage stage) throws Exception {
        stage.name = "signature";
        if (!stall.isEmpty() && stall.equals(f.getName())) {
            stage.name = "stall";
            Thread.sleep(3_600_000L);
        }
        Address entry = f.getEntryPoint();
        r.put("address", entry.toString());
        r.put("entry", entry.toString());
        r.put("qualified_name", f.getName(true));
        r.put("namespace", f.getParentNamespace() == null ? null : f.getParentNamespace().getName(true));
        r.put("is_external", f.isExternal());
        r.put("is_thunk", f.isThunk());
        r.put("is_inline", f.isInline());
        r.put("no_return", f.hasNoReturn());
        r.put("has_varargs", f.hasVarArgs());
        r.put("custom_storage", f.hasCustomVariableStorage());
        r.put("signature", f.getPrototypeString(false, false));
        r.put("signature_source", String.valueOf(f.getSignatureSource()));
        r.put("calling_convention", f.getCallingConventionName());
        r.put("return_type", type(f.getReturnType()));
        List<Object> ranges = new ArrayList<>();
        AddressSetView body = f.getBody();
        for (AddressRange range : body.getAddressRanges()) {
            Map<String, Object> span = new TreeMap<>();
            span.put("start", range.getMinAddress().toString());
            span.put("end", range.getMaxAddress().toString());
            ranges.add(span);
        }
        r.put("body", ranges);
        r.put("body_size", body.getNumAddresses());
        List<Object> parameters = new ArrayList<>();
        for (Parameter p : f.getParameters()) {
            Map<String, Object> item = variable(p);
            item.put("ordinal", p.getOrdinal());
            parameters.add(item);
        }
        r.put("parameters", parameters);
        TreeMap<String, Object> locals = new TreeMap<>();
        for (Variable v : f.getLocalVariables()) {
            Map<String, Object> item = variable(v);
            item.put("first_use_offset", v.getFirstUseOffset());
            locals.put(v.getVariableStorage() + "\t" + v.getName() + "\t" + locals.size(), item);
        }
        r.put("locals", new ArrayList<>(locals.values()));
        StackFrame frame = f.getStackFrame();
        Map<String, Object> stack = new TreeMap<>();
        stack.put("frame_size", frame.getFrameSize());
        stack.put("local_size", frame.getLocalSize());
        stack.put("parameter_size", frame.getParameterSize());
        stack.put("parameter_offset", frame.getParameterOffset());
        stack.put("return_address_offset", frame.getReturnAddressOffset());
        r.put("stack_frame", stack);
        TreeSet<String> tags = new TreeSet<>();
        for (FunctionTag tag : f.getTags()) {
            tags.add(tag.getName());
        }
        r.put("tags", new ArrayList<>(tags));
        Function thunked = f.isThunk() ? f.getThunkedFunction(false) : null;
        Function resolved = f.isThunk() ? f.getThunkedFunction(true) : null;
        r.put("thunk_target", thunked == null ? null : reference(thunked));
        r.put("thunk_final_target", resolved == null ? null : reference(resolved));
        ExternalLocation location = f.getExternalLocation();
        if (location == null && resolved != null) {
            location = resolved.getExternalLocation();
        }
        r.put("external", external(location));

        stage.name = "comments";
        Map<String, Object> comments = new TreeMap<>();
        comments.put("function", f.getComment());
        comments.put("repeatable", f.getRepeatableComment());
        List<Object> listed = new ArrayList<>();
        if (!f.isExternal()) {
            int count = 0;
            for (CodeUnit unit : listing.getCodeUnits(body, true)) {
                if (++count % 256 == 0) {
                    check(monitor);
                }
                for (CommentType kind : CommentType.values()) {
                    String text = unit.getComment(kind);
                    if (text != null) {
                        Map<String, Object> comment = new TreeMap<>();
                        comment.put("address", unit.getAddress().toString());
                        comment.put("type", kind.name().toLowerCase());
                        comment.put("text", text);
                        listed.add(comment);
                    }
                }
            }
        }
        comments.put("listing", listed);
        r.put("comments", comments);

        stage.name = "disassembly";
        List<Object> disassembly = new ArrayList<>();
        List<Object> callees = new ArrayList<>();
        List<Object> imported = new ArrayList<>();
        List<Object> strings = new ArrayList<>();
        List<Object> dataRefs = new ArrayList<>();
        TreeMap<String, long[]> constants = new TreeMap<>();
        if (!f.isExternal()) {
            int count = 0;
            for (Instruction instruction : listing.getInstructions(body, true)) {
                if (++count % 256 == 0) {
                    check(monitor);
                }
                Address at = instruction.getAddress();
                Map<String, Object> line = new TreeMap<>();
                line.put("address", at.toString());
                line.put("bytes", hex(instruction.getBytes()));
                line.put("text", instruction.toString());
                disassembly.add(line);
                for (int op = 0; op < instruction.getNumOperands(); op++) {
                    for (Object part : instruction.getOpObjects(op)) {
                        if (part instanceof Scalar) {
                            Scalar scalar = (Scalar) part;
                            String key = String.format("%016x", scalar.getUnsignedValue());
                            long[] seen = constants.computeIfAbsent(key, k -> new long[] {scalar.getSignedValue(), 0});
                            seen[1]++;
                        }
                    }
                }
                for (Reference ref : instruction.getReferencesFrom()) {
                    Address to = ref.getToAddress();
                    if (ref.getReferenceType().isCall()) {
                        Function callee = currentProgram.getFunctionManager().getFunctionAt(to);
                        Map<String, Object> call = new TreeMap<>();
                        call.put("call_site", at.toString());
                        call.put("target", to.toString());
                        call.put("name", callee == null ? null : callee.getName());
                        call.put("is_thunk", callee != null && callee.isThunk());
                        call.put("is_external", callee != null && callee.isExternal());
                        callees.add(call);
                        Function end = callee != null && callee.isThunk() ? callee.getThunkedFunction(true) : callee;
                        if (end != null && end.isExternal()) {
                            Map<String, Object> link = new TreeMap<>();
                            link.put("call_site", at.toString());
                            link.put("name", end.getName());
                            link.put("external", external(end.getExternalLocation()));
                            imported.add(link);
                        }
                    } else if (ref.getReferenceType().isData() || ref.getReferenceType().isRead()
                            || ref.getReferenceType().isWrite()) {
                        Data target = listing.getDataContaining(to);
                        if (target != null && target.hasStringValue()) {
                            Map<String, Object> text = new TreeMap<>();
                            text.put("from", at.toString());
                            text.put("address", target.getAddress().toString());
                            text.put("value", String.valueOf(target.getValue()));
                            strings.add(text);
                        } else {
                            Map<String, Object> use = new TreeMap<>();
                            use.put("from", at.toString());
                            use.put("to", to.toString());
                            use.put("type", ref.getReferenceType().getName());
                            Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(to);
                            use.put("symbol", symbol == null ? null : symbol.getName(true));
                            dataRefs.add(use);
                        }
                    }
                }
            }
        }
        r.put("disassembly", disassembly);
        r.put("instruction_count", disassembly.size());
        r.put("callees", callees);
        r.put("imported_calls", imported);
        r.put("strings", strings);
        r.put("data_references", dataRefs);
        List<Object> values = new ArrayList<>();
        for (Map.Entry<String, long[]> constant : constants.entrySet()) {
            Map<String, Object> value = new TreeMap<>();
            value.put("hex", "0x" + constant.getKey().replaceFirst("^0+(?=.)", ""));
            value.put("signed", constant.getValue()[0]);
            value.put("count", constant.getValue()[1]);
            values.add(value);
        }
        r.put("constants", values);

        stage.name = "callers";
        TreeMap<String, Object> callers = new TreeMap<>();
        ReferenceIterator to = currentProgram.getReferenceManager().getReferencesTo(entry);
        int count = 0;
        while (to.hasNext()) {
            Reference ref = to.next();
            if (++count % 256 == 0) {
                check(monitor);
            }
            if (!ref.getReferenceType().isCall()) {
                continue;
            }
            Function caller = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            Map<String, Object> call = new TreeMap<>();
            call.put("call_site", ref.getFromAddress().toString());
            call.put("function", caller == null ? null : caller.getEntryPoint().toString());
            call.put("name", caller == null ? null : caller.getName());
            callers.put(ref.getFromAddress().toString() + "\t" + callers.size(), call);
        }
        r.put("callers", new ArrayList<>(callers.values()));

        stage.name = "decompile";
        Map<String, Object> decompiled = new TreeMap<>();
        if (f.isExternal()) {
            decompiled.put("c", null);
            decompiled.put("signature", null);
            decompiled.put("error", "external function");
        } else {
            check(monitor);
            long left = functionMs - (System.currentTimeMillis() - currentStarted);
            int seconds = (int) Math.max(1, Math.min(Integer.MAX_VALUE, (left + 999) / 1000));
            DecompileResults result = decompiler.decompileFunction(f, seconds, monitor);
            check(monitor);
            if (result.isTimedOut()) {
                throw new TimedOut();
            }
            DecompiledFunction c = result.getDecompiledFunction();
            decompiled.put("c", c == null ? null : c.getC());
            decompiled.put("signature", c == null ? null : c.getSignature());
            String message = result.getErrorMessage();
            decompiled.put("error", c == null ? (message == null || message.isBlank() ? "no result" : message.strip()) : null);
        }
        r.put("decompiled", decompiled);
    }

    Map<String, Object> variable(Variable v) {
        Map<String, Object> item = new TreeMap<>();
        item.put("name", v.getName());
        item.put("type", type(v.getDataType()));
        item.put("storage", String.valueOf(v.getVariableStorage()));
        item.put("stack_offset", v.isStackVariable() ? (Object) v.getStackOffset() : null);
        item.put("source", String.valueOf(v.getSource()));
        item.put("comment", v.getComment());
        return item;
    }

    static Map<String, Object> reference(Function f) {
        Map<String, Object> item = new TreeMap<>();
        item.put("address", f.getEntryPoint().toString());
        item.put("name", f.getName());
        item.put("is_external", f.isExternal());
        return item;
    }

    static Map<String, Object> external(ExternalLocation location) {
        if (location == null) {
            return null;
        }
        Map<String, Object> item = new TreeMap<>();
        item.put("library", location.getLibraryName());
        item.put("label", location.getLabel());
        item.put("original_name", location.getOriginalImportedName());
        item.put("address", location.getAddress() == null ? null : location.getAddress().toString());
        return item;
    }

    static Map<String, Object> type(DataType t) {
        if (t == null) {
            return null;
        }
        Map<String, Object> item = new TreeMap<>();
        item.put("name", t.getName());
        item.put("path", t.getPathName());
        item.put("size", t.getLength());
        return item;
    }

    static String typeClass(DataType t) {
        if (t instanceof Structure) return "structure";
        if (t instanceof Union) return "union";
        if (t instanceof ghidra.program.model.data.Enum) return "enum";
        if (t instanceof TypeDef) return "typedef";
        if (t instanceof FunctionDefinition) return "function_definition";
        if (t instanceof Pointer) return "pointer";
        if (t instanceof Array) return "array";
        if (t instanceof BuiltInDataType) return "builtin";
        return "other";
    }

    void dataType(Map<String, Object> r, DataType t) {
        r.put("path", t.getPathName());
        r.put("category", t.getCategoryPath().getPath());
        r.put("class", typeClass(t));
        r.put("size", t.getLength());
        r.put("alignment", t.getAlignment());
        r.put("description", t.getDescription());
        SourceArchive archive = t.getSourceArchive();
        r.put("source_archive", archive == null ? null : archive.getName());
        if (t instanceof Composite) {
            Composite composite = (Composite) t;
            r.put("packed", composite.isPackingEnabled());
            List<Object> members = new ArrayList<>();
            for (DataTypeComponent c : composite.getDefinedComponents()) {
                Map<String, Object> m = new TreeMap<>();
                m.put("offset", c.getOffset());
                m.put("ordinal", c.getOrdinal());
                m.put("name", c.getFieldName());
                m.put("type", type(c.getDataType()));
                m.put("size", c.getLength());
                m.put("bitfield", c.isBitFieldComponent());
                m.put("comment", c.getComment());
                members.add(m);
            }
            r.put("members", members);
        } else if (t instanceof ghidra.program.model.data.Enum) {
            ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) t;
            TreeMap<String, Object> values = new TreeMap<>();
            for (String name : e.getNames()) {
                Map<String, Object> v = new TreeMap<>();
                v.put("name", name);
                v.put("value", e.getValue(name));
                v.put("comment", e.getComment(name));
                values.put(String.format("%020d\t%s", e.getValue(name), name), v);
            }
            r.put("values", new ArrayList<>(values.values()));
        } else if (t instanceof TypeDef) {
            r.put("base_type", type(((TypeDef) t).getDataType()));
        } else if (t instanceof FunctionDefinition) {
            FunctionDefinition d = (FunctionDefinition) t;
            r.put("prototype", d.getPrototypeString());
            r.put("return_type", type(d.getReturnType()));
            List<Object> arguments = new ArrayList<>();
            for (ParameterDefinition p : d.getArguments()) {
                Map<String, Object> a = new TreeMap<>();
                a.put("ordinal", p.getOrdinal());
                a.put("name", p.getName());
                a.put("type", type(p.getDataType()));
                a.put("comment", p.getComment());
                arguments.add(a);
            }
            r.put("arguments", arguments);
            r.put("calling_convention", d.getCallingConventionName());
            r.put("has_varargs", d.hasVarArgs());
        }
    }

    void data(Map<String, Object> r, Data d, TaskMonitor monitor) throws CancelledException {
        Address at = d.getAddress();
        Symbol symbol = d.getPrimarySymbol();
        r.put("address", at.toString());
        r.put("label", symbol == null ? null : symbol.getName(true));
        r.put("symbol_source", symbol == null ? null : String.valueOf(symbol.getSource()));
        r.put("data_type", type(d.getDataType()));
        r.put("length", d.getLength());
        if (d.hasStringValue()) {
            r.put("value", String.valueOf(d.getValue()));
        } else {
            r.put("value", d.getDefaultValueRepresentation());
            r.put("namespace", symbol == null ? null : symbol.getParentNamespace().getName(true));
        }
        Map<String, Object> comments = new TreeMap<>();
        for (CommentType kind : CommentType.values()) {
            String text = d.getComment(kind);
            if (text != null) {
                comments.put(kind.name().toLowerCase(), text);
            }
        }
        r.put("comments", comments);
        TreeMap<String, Object> refs = new TreeMap<>();
        ReferenceIterator to = currentProgram.getReferenceManager().getReferencesTo(at);
        int count = 0;
        while (to.hasNext()) {
            Reference ref = to.next();
            if (++count % 256 == 0) {
                check(monitor);
            }
            Function from = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            Map<String, Object> use = new TreeMap<>();
            use.put("from", ref.getFromAddress().toString());
            use.put("type", ref.getReferenceType().getName());
            use.put("function", from == null ? null : from.getEntryPoint().toString());
            use.put("function_name", from == null ? null : from.getName());
            refs.put(ref.getFromAddress() + "\t" + refs.size(), use);
        }
        r.put("references", new ArrayList<>(refs.values()));
    }

    // ---- Parts and checkpoints -----------------------------------------------------------------

    void restoreParts() throws Exception {
        int count = Integer.parseInt(config.getProperty("resume.parts", "0"));
        for (int i = 0; i < count; i++) {
            String prefix = "resume.part." + i + ".";
            Part part = new Part(config.getProperty(prefix + "path"), config.getProperty(prefix + "kind"));
            part.records = Long.parseLong(config.getProperty(prefix + "records"));
            part.bytes = Long.parseLong(config.getProperty(prefix + "bytes"));
            part.digest = MessageDigest.getInstance("SHA-256");
            Path file = output.resolve(part.path);
            if (Files.size(file) != part.bytes) {
                throw new IOException("part size differs from the checkpoint");
            }
            try (InputStream in = Files.newInputStream(file)) {
                byte[] block = new byte[1 << 16];
                for (int n; (n = in.read(block)) > 0; ) {
                    part.digest.update(block, 0, n);
                }
            }
            if (!part.prefixSha256().equals(config.getProperty(prefix + "sha256"))) {
                throw new IOException("part digest differs from the checkpoint");
            }
            parts.add(part);
        }
        String kind = config.getProperty("resume.kind", "");
        if (!parts.isEmpty() && parts.get(parts.size() - 1).kind.equals(kind)) {
            current = parts.get(parts.size() - 1);
            open(current, true);
        }
    }

    void open(Part part, boolean append) throws IOException {
        Path file = output.resolve(part.path);
        part.channel = FileChannel.open(file, Set.of(StandardOpenOption.WRITE,
                append ? StandardOpenOption.APPEND : StandardOpenOption.CREATE_NEW), PRIVATE_FILE);
        part.stream = new BufferedOutputStream(java.nio.channels.Channels.newOutputStream(part.channel), 1 << 16);
    }

    void write(String kind, Map<String, Object> record) throws Exception {
        if (current != null && (!current.kind.equals(kind) || current.bytes >= partBytes)) {
            closePart();
        }
        if (current == null) {
            int index = 1;
            for (Part part : parts) {
                if (part.kind.equals(kind)) {
                    index++;
                }
            }
            current = new Part(String.format("records/%s-%05d.jsonl", kind, index), kind);
            current.digest = MessageDigest.getInstance("SHA-256");
            open(current, false);
            parts.add(current);
        }
        byte[] line = (json(record) + "\n").getBytes(StandardCharsets.UTF_8);
        current.stream.write(line);
        current.digest.update(line);
        current.bytes += line.length;
        current.records++;
        runWritten++;
    }

    void flushPart() throws IOException {
        if (current != null) {
            current.stream.flush();
            current.channel.force(true);
        }
    }

    void closePart() throws IOException {
        if (current != null) {
            flushPart();
            current.stream.close();
            current = null;
        }
    }

    void checkpoint(List<String> kinds, String nextKind, long nextIndex, String fingerprint, String runs,
                    String state) throws Exception {
        flushPart();
        Map<String, Object> c = new TreeMap<>();
        c.put("format", CHECKPOINT);
        c.put("export_format", FORMAT);
        c.put("identity", new Raw(config.getProperty("identity")));
        c.put("identity_sha256", config.getProperty("identity_sha256"));
        c.put("fingerprint", fingerprint);
        c.put("kinds", kinds);
        c.put("totals", totals);
        c.put("done", done);
        Map<String, Object> next = new TreeMap<>();
        next.put("kind", nextKind);
        next.put("index", nextIndex);
        c.put("next", next);
        List<Object> listed = new ArrayList<>();
        for (Part part : parts) {
            Map<String, Object> p = new TreeMap<>();
            p.put("path", part.path);
            p.put("kind", part.kind);
            p.put("records", part.records);
            p.put("bytes", part.bytes);
            p.put("sha256", part.prefixSha256());
            listed.add(p);
        }
        c.put("parts", listed);
        c.put("state", state);
        c.put("stop_reason", state.equals("stopped") ? "total_limit" : null);
        c.put("sequence", ++sequence);
        c.put("runs", new Raw(runs));
        c.put("analysis", new Raw(config.getProperty("analysis")));
        c.put("program", program());
        c.put("updated", Instant.now().toString());
        replace(output.resolve("checkpoint.json"), json(c) + "\n");
    }

    Map<String, Object> program() {
        Program p = currentProgram;
        Map<String, Object> info = new TreeMap<>();
        info.put("name", p.getName());
        info.put("sha256", p.getExecutableSHA256());
        info.put("md5", p.getExecutableMD5());
        info.put("format", p.getExecutableFormat());
        info.put("language", p.getLanguageID().getIdAsString());
        info.put("compiler", p.getCompilerSpec().getCompilerSpecID().getIdAsString());
        info.put("processor", p.getLanguage().getProcessor().toString());
        info.put("image_base", p.getImageBase().toString());
        info.put("function_count", p.getFunctionManager().getFunctionCount());
        info.put("analyzed", p.getOptions(Program.PROGRAM_INFO).getBoolean(Program.ANALYZED_OPTION_NAME, false));
        // Recorded by the analysis launch; this launch opens the saved program without analysis.
        info.put("analysis_timed_out", Boolean.parseBoolean(config.getProperty("analysis_timed_out")));
        Map<String, Object> tools = new TreeMap<>();
        tools.put("ghidra", Application.getApplicationVersion());
        tools.put("java", System.getProperty("java.version"));
        info.put("tools", tools);
        return info;
    }

    void progress() {
        try {
            Map<String, Object> p = new TreeMap<>();
            p.put("kind", progressKind);
            p.put("index", progressIndex);
            p.put("totals", new TreeMap<>(totals));
            p.put("done", new TreeMap<>(done));
            p.put("written_this_run", runWritten);
            p.put("timed_out_this_run", runTimedOut);
            p.put("errors_this_run", runErrors);
            String id = currentId;
            if (id != null) {
                Map<String, Object> item = new TreeMap<>();
                item.put("id", id);
                item.put("name", currentName);
                item.put("elapsed_ms", System.currentTimeMillis() - currentStarted);
                p.put("current", item);
            } else {
                p.put("current", null);
            }
            p.put("updated", Instant.now().toString());
            replace(output.resolve(".progress.json"), json(p) + "\n");
        } catch (Throwable ignored) {
            // A missed progress update must never stop the export.
        }
    }

    static void replace(Path target, String text) throws IOException {
        Path temporary = target.resolveSibling(target.getFileName() + ".tmp");
        try (FileChannel channel = FileChannel.open(temporary, Set.of(StandardOpenOption.WRITE,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING), PRIVATE_FILE)) {
            channel.write(java.nio.ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8)));
            channel.force(true);
        }
        Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        try (FileChannel directory = FileChannel.open(target.getParent(), StandardOpenOption.READ)) {
            directory.force(true);
        } catch (IOException ignored) {
            // Some file systems cannot sync a directory.
        }
    }

    void openDecompiler() {
        if (decompiler != null) {
            try {
                decompiler.dispose();
            } catch (Throwable ignored) {
                // The old process may already be gone.
            }
        }
        decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(currentProgram);
        decompiler.setOptions(options);
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        decompiler.setSimplificationStyle("decompile");
        decompiler.openProgram(currentProgram);
    }

    static ExecutorService newWorker() {
        return Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "spt-capture");
            thread.setDaemon(true);
            return thread;
        });
    }

    // ---- JSON ----------------------------------------------------------------------------------

    static String json(Object value) {
        StringBuilder out = new StringBuilder();
        json(out, value);
        return out.toString();
    }

    static void json(StringBuilder out, Object value) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof Raw) {
            out.append(((Raw) value).json);
        } else if (value instanceof String) {
            string(out, (String) value);
        } else if (value instanceof Boolean || value instanceof Integer || value instanceof Long
                || value instanceof Short || value instanceof Byte) {
            out.append(value);
        } else if (value instanceof Double || value instanceof Float) {
            double d = ((Number) value).doubleValue();
            out.append(Double.isFinite(d) ? Double.toString(d) : "null");
        } else if (value instanceof Map) {
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : new TreeMap<>((Map<?, ?>) value).entrySet()) {
                if (!first) out.append(',');
                first = false;
                string(out, String.valueOf(entry.getKey()));
                out.append(':');
                json(out, entry.getValue());
            }
            out.append('}');
        } else if (value instanceof Collection) {
            out.append('[');
            boolean first = true;
            for (Object item : (Collection<?>) value) {
                if (!first) out.append(',');
                first = false;
                json(out, item);
            }
            out.append(']');
        } else {
            string(out, value.toString());
        }
    }

    static void string(StringBuilder out, String s) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                case '\b': out.append("\\b"); break;
                case '\f': out.append("\\f"); break;
                default:
                    if (c < 0x20 || c > 0x7e) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        out.append('"');
    }

    static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }
}
