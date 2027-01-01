// Write a verbose, resumable JSON Lines export of the active program. The reader supplies one
// properties file; see commands/ghidra_reader/verbose_export.py for the meaning of each key.
//@category SPT

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.framework.Application;
import ghidra.framework.cmd.Command;
import ghidra.app.plugin.core.analysis.DWARFAnalyzer;
import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.framework.model.DomainFile;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.BitFieldDataType;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.Category;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DefaultDataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.SourceArchive;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Undefined;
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
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
import java.lang.management.MemoryUsage;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigInteger;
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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SptVerboseExport extends HeadlessScript {
    static final String FORMAT = "spt.ghidra-verbose/1-draft";
    static final String CHECKPOINT = "spt.ghidra-verbose-checkpoint/1-draft";
    // The bytes in one record of memory.
    static final int MEMORY_BYTES = 4096;
    static final String[] ORDER = {"memory", "data_type", "string", "global", "global_fields", "function"};
    static final long GRACE_MS = 5000;
    // From here on the progress tells what is being done for an item.
    static final long SLOW_MS = 5000;
    // PcodeOp.ZPULL and SPULL. Ghidra before 12.1 has no such names: 71 is EXTRACT there, which does the same, and 74 is unused.
    static final int ZPULL = 71;
    static final int SPULL = 74;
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

    /** A part of one global: the fields that start at these offsets, or these bytes if it has no type. */
    static final class Chunk {
        final Address address;
        final long start;
        final long end;

        Chunk(Address address, long start, long end) { this.address = address; this.start = start; this.end = end; }

        String id() {
            return "global_fields:" + address + "+" + Long.toHexString(start) + "-" + Long.toHexString(end);
        }
    }

    /** What is being done for an item, for the progress. `tries` counts the calls of the decompiler, and `why` names the last one. */
    record Doing(String what, int tries, String why, long tryStarted, long tryMs) {
        static final Doing START = new Doing("read", 0, null, 0, 0);
    }

    static final class Stage {
        final Lane lane;
        final Item item;
        // Read by the heartbeat thread. A worker that was left behind changes only its own.
        volatile Doing doing = Doing.START;
        volatile long bytes = -1;
        // Not read from the lane later: by then it can have another item.
        final long started;
        volatile String name = "start";
        // Whether nothing else runs beside this item, so that more of Java's memory is not to be had.
        final boolean alone;
        // Whether a try that the record can do without ended for lack of time or memory.
        boolean late;
        boolean outOfMemory;
        // What the item gives if its time ends during such a try.
        volatile Map<String, Object> soFar;

        Stage(Lane lane, Item item, long started, boolean alone) {
            this.lane = lane;
            this.item = item;
            this.started = started;
            this.alone = alone;
        }

        /** From now on SPT itself works on this item: it reads the program ("read"), makes a second copy of it for another try
         * ("copy"), works on a result ("result"), or looks for the uses of memory in it ("memory"). */
        void does(String what) {
            Doing now = doing;
            doing = new Doing(what, now.tries, now.why, now.tryStarted, now.tryMs);
        }

        /** Ask the decompiler, and tell that it is at work. Every try goes through here. `why` says which kind of try it is. */
        DecompileResults decompile(String why, DecompInterface decompiler, Function f, int seconds, TaskMonitor monitor) {
            doing = new Doing("decompile", doing.tries + 1, why, System.currentTimeMillis(), seconds * 1000L);
            try {
                return decompiler.decompileFunction(f, seconds, monitor);
            } finally {
                does("result");
            }
        }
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
    final List<Lane> lanes = new ArrayList<>();
    final List<Part> parts = new ArrayList<>();
    Part current;
    int sequence;
    final Map<String, Long> done = new ConcurrentSkipListMap<>();
    final Map<String, Long> totals = new ConcurrentSkipListMap<>();
    // Like done, but with the items that wait for a slow one before them to be saved.
    final Map<String, Long> ready = new ConcurrentSkipListMap<>();
    boolean debugInfoUsed;
    // Progress, read by the heartbeat thread.
    volatile String progressKind;
    volatile long progressIndex;
    volatile long runTimedOut;
    volatile long runErrors;
    volatile long runWritten;
    // Ghidra 12.2 has this option, and 12.0 does not.
    static final Method MAX_BAD_DATA = maxBadData();
    // How long each step of the analysis took.
    Object ranMs;
    // A second copy of the program, in which types can go away. Nobody saves it.
    Program copy;
    // One more, in which unions have no bit fields. Nothing changes it after that, so all lanes read it at the same time.
    Program wholeUnions;
    boolean noWholeUnions;
    final ReentrantLock copyLock = new ReentrantLock();
    // The functions for which Ghidra's own size limits were too low in an earlier run.
    final Set<String> large = new HashSet<>();

    @Override
    protected void run() throws Exception {
        config = new Properties();
        try (InputStream in = Files.newInputStream(Path.of(getScriptArgs()[0]))) {
            config.load(in);
        }
        Path status = Path.of(config.getProperty("status"));
        String mode = config.getProperty("mode", "export");
        if (mode.equals("watch")) {
            watchAnalysis();
            return;
        }
        if (mode.equals("changes")) {
            // Ghidra's launcher analyzes what the scripts before this one changed, also after a cut at the time limit.
            // After a cut for lack of memory it would run out of it.
            if (!Files.readString(status).contains("memory")) {
                String cut = analyzeProgram(manager -> { });
                // Only a cut is news. The first pass may have had one already.
                if (!cut.equals("false")) {
                    Files.writeString(status, "analyzed " + cut + "\n", StandardCharsets.UTF_8);
                }
            }
            waitForRoom();
            step("save", new TreeMap<>());
            return;
        }
        if (mode.equals("analysis")) {
            // First launch: import and analysis only. Headless Ghidra saves the program to the
            // project after this script returns; the export launch opens that saved program.
            String cut = "false";
            if (Boolean.parseBoolean(config.getProperty("analyze"))) {
                cut = analyzeProgram(manager -> {
                    manager.initializeOptions();
                    manager.reAnalyzeAll(null);
                });
                if (cut.equals("false")) {
                    GhidraProgramUtilities.markProgramAnalyzed(currentProgram);
                }
            }
            String next = config.getProperty("next", "save");
            if (next.equals("save")) {
                waitForRoom();
            }
            Map<String, Object> last = new TreeMap<>();
            if (ranMs != null) {
                last.put("ran_ms", ranMs);
            }
            step(next, last);
            Files.writeString(status, "analyzed " + cut + "\n", StandardCharsets.UTF_8);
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

    // ---- Analysis ------------------------------------------------------------------------------

    /**
     * What Ghidra's own launcher does without -noanalysis, but with a monitor that can say how far it is, and with a
     * time limit that can be longer than 24 days. Returns "true" if the analysis was cut at that limit, "memory" if it was
     * cut because Java had almost no memory left, "stop" if a person stopped it, and otherwise "false".
     */
    String analyzeProgram(Consumer<AutoAnalysisManager> start) throws Exception {
        AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
        Watched watched = new Watched(manager);
        ScheduledExecutorService clock = daemon("spt-analysis-clock");
        // Counting can wait for the lock of the program. It has its own thread, so that nothing waits for it.
        ScheduledExecutorService counter = daemon("spt-analysis-counter");
        ScheduledExecutorService memory = daemon("spt-analysis-memory");
        Heap heap = new Heap();
        AtomicLong functions = new AtomicLong();
        long every = Long.parseLong(config.getProperty("heartbeat_ms"));
        // What cut the analysis first.
        AtomicReference<String> cut = new AtomicReference<>("false");
        long limit = Long.parseLong(config.getProperty("limit_ms"));
        if (limit > 0) {
            clock.schedule(() -> {
                cut.compareAndSet("false", "true");
                watched.cancel();
            }, limit, TimeUnit.MILLISECONDS);
        }
        clock.scheduleAtFixedRate(() -> step("analyze", watched.look(functions.get())), 0, every, TimeUnit.MILLISECONDS);
        // A person who stops the run. A signal would end Java at once, and with it hours of work. So the reader deletes this file,
        // which works on a full disk too.
        String going = config.getProperty("going", "");
        if (!going.isEmpty()) {
            memory.scheduleWithFixedDelay(() -> {
                if (!watched.isCancelled() && Files.notExists(Path.of(going))) {
                    cut.compareAndSet("false", "stop");
                    watched.cancel();
                }
            }, 200, 200, TimeUnit.MILLISECONDS);
        }
        counter.scheduleWithFixedDelay(() -> functions.set(currentProgram.getFunctionManager().getFunctionCount()),
                every, every, TimeUnit.MILLISECONDS);
        memory.scheduleWithFixedDelay(() -> {
            if (!watched.isCancelled() && heap.full()) {
                cut.compareAndSet("false", "memory");
                watched.cancel();
            }
        }, 1, 1, TimeUnit.SECONDS);
        try {
            start.accept(manager);
            manager.startAnalysis(watched);
        } finally {
            clock.shutdownNow();
            memory.shutdownNow();
            // Not interrupted: it can be reading the program.
            counter.shutdown();
            // A last look can still be under way, and the next step is written to the same file.
            clock.awaitTermination(30, TimeUnit.SECONDS);
            counter.awaitTermination(30, TimeUnit.SECONDS);
        }
        ranMs = watched.look(0).get("ran_ms");
        // In this order, since a cut is noted before it cancels. One can still arrive now.
        boolean cancelled = watched.isCancelled();
        String why = cut.get();
        switch (why) {
            case "memory" -> println("Analysis cut because Java had almost no memory left");
            case "true" -> println("Analysis cut at its time limit");
            case "stop" -> println("Analysis cut because the run was stopped");
            default -> {
                if (cancelled) {
                    throw new IllegalStateException("Ghidra ended its analysis early");
                }
            }
        }
        return why;
    }

    /** For run-script, where Ghidra's launcher runs the analysis: say its step. Nobody can ask it for a percentage. */
    void watchAnalysis() {
        AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
        Watched watched = new Watched(manager);
        Program program = currentProgram;
        AtomicBoolean ended = new AtomicBoolean(!Boolean.parseBoolean(config.getProperty("analyze")));
        manager.addListener((ignored, cancelled) -> ended.set(true));
        long every = Long.parseLong(config.getProperty("heartbeat_ms"));
        // A daemon, so it ends with Ghidra.
        daemon("spt-analysis-watch").scheduleWithFixedDelay(() -> {
            boolean active = watched.active() != null;
            if (ended.get() && !active) {
                step("script", new TreeMap<>());
            } else {
                // This can wait for the program while Ghidra works on it. Then the last step stays.
                step("analyze", watched.look(active ? program.getFunctionManager().getFunctionCount() : 0));
            }
        }, 0, every, TimeUnit.MILLISECONDS);
    }

    /** Sees that the analysis is about to run out of Java memory, while there is enough left to save its work. */
    static final class Heap {
        // One step of a large program can fill gigabytes in a minute or two. It needs some of that to notice the cut.
        static final double SUSPECT = 0.9;
        static final double FULL = 0.85;
        final List<MemoryPoolMXBean> pools = new ArrayList<>();
        // Not before this, or a program that needs most of the memory would only collect.
        long next = System.nanoTime();

        Heap() {
            for (MemoryPoolMXBean pool : ManagementFactory.getMemoryPoolMXBeans()) {
                if (pool.getType() == MemoryType.HEAP) {
                    pools.add(pool);
                }
            }
        }

        /** After most collections some garbage is left. So a high number is only a reason to collect all of it, and look again. */
        boolean full() {
            long now = System.nanoTime();
            if (now - next < 0 || !over(SUSPECT)) {
                return false;
            }
            System.gc();
            long end = System.nanoTime();
            next = end + Math.max(TimeUnit.SECONDS.toNanos(5), 2 * (end - now));
            return over(FULL);
        }

        /** Whether more than this share was in use after Java's last collection. */
        boolean over(double share) {
            long used = 0;
            for (MemoryPoolMXBean pool : pools) {
                MemoryUsage kept = pool.getCollectionUsage();
                used += kept == null ? 0 : kept.getUsed();
            }
            return used > share * Runtime.getRuntime().maxMemory();
        }
    }

    static ScheduledExecutorService daemon(String name) {
        return Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, name);
            thread.setDaemon(true);
            return thread;
        });
    }

    /** Keeps what Ghidra's analysis tells its monitor. */
    static final class Watched extends TaskMonitorAdapter {
        final AutoAnalysisManager manager;
        final AtomicLong progress = new AtomicLong();
        volatile long maximum;
        volatile String message;
        // The task that gave the maximum. One task can run another one in between, with its own numbers.
        volatile Object measured;

        Watched(AutoAnalysisManager manager) {
            super(true);
            this.manager = manager;
        }

        /** A step may not switch off the time limit. The monitor of Ghidra's launcher ignores this too. */
        @Override public void setCancelEnabled(boolean enable) { }
        @Override public void setMessage(String text) { message = text; }
        @Override public String getMessage() { return message; }
        @Override public void setProgress(long value) { progress.set(value); }
        @Override public void incrementProgress(long amount) { progress.addAndGet(amount); }
        @Override public long getProgress() { return progress.get(); }
        @Override public long getMaximum() { return maximum; }
        @Override public void setMaximum(long value) { maximum = value; measured = active(); }
        @Override public void initialize(long value) { setMaximum(value); progress.set(0); }

        /** Ghidra has no public way to ask for the task at hand. Null if it cannot be found. */
        Object active() {
            try {
                return ACTIVE == null ? null : ACTIVE.get(manager);
            } catch (ReflectiveOperationException error) {
                return null;
            }
        }

        Map<String, Object> look(long functions) {
            Map<String, Object> seen = new TreeMap<>();
            Object task = active();
            String name = null;
            try {
                name = task == null ? null : ((Command<?>) TASK.get(task)).getName();
            } catch (ReflectiveOperationException | RuntimeException error) {
                // The message is often the name too.
            }
            long done = progress.get(), total = maximum;
            boolean known = task != null && task == measured && total > 0 && done >= 0 && done <= total;
            seen.put("task", name == null ? message : name);
            seen.put("message", message);
            seen.put("done", known ? done : null);
            seen.put("total", known ? total : null);
            seen.put("functions", functions > 0 ? functions : null);
            overall(seen, name);
            return seen;
        }

        /** What Ghidra knows of the whole analysis: the steps that have run, with their time, and the ones that wait. More can
         * still be added, so this is no share of the whole. Another thread works on both lists, so a look can fail. */
        void overall(Map<String, Object> seen, String name) {
            try {
                Map<String, Object> ran = new TreeMap<>();
                for (Map.Entry<?, ?> entry : new ArrayList<>(((Map<?, ?>) TIMES.get(manager)).entrySet())) {
                    ran.put((String) entry.getKey(), entry.getValue());
                }
                Set<String> waits = new java.util.TreeSet<>();
                Object queue = QUEUE.get(manager);
                synchronized (queue) {
                    for (Object list : ((Map<?, ?>) TREE.get(queue)).values()) {
                        for (Object item : (Iterable<?>) list) {
                            waits.add(((Command<?>) item).getName());
                        }
                    }
                }
                if (name != null) {
                    waits.remove(name);
                }
                seen.put("ran_ms", ran);
                seen.put("waiting", new ArrayList<>(waits));
            } catch (ReflectiveOperationException | RuntimeException error) {
                // Only for people. The analysis goes on without it.
            }
        }

        static final Field TIMES = field(AutoAnalysisManager.class, "cumulativeTasks");
        static final Field QUEUE = field(AutoAnalysisManager.class, "queue");
        static final Field TREE = QUEUE == null ? null : field(QUEUE.getType(), "tree");

        static final Field ACTIVE = field(AutoAnalysisManager.class, "activeTask");
        static final Field TASK = ACTIVE == null ? null : field(ACTIVE.getType(), "task");

        static Field field(Class<?> type, String name) {
            try {
                Field field = type.getDeclaredField(name);
                field.setAccessible(true);
                return field;
            } catch (ReflectiveOperationException | RuntimeException error) {
                return null;
            }
        }
    }

    /** Say which step this launch is at, for the progress that the reader shows. */
    void step(String name, Map<String, Object> values) {
        Path target = Path.of(config.getProperty("step"));
        try {
            values.put("step", name);
            String text = json(values) + "\n";
            try {
                replace(target, text);
            } catch (IOException full) {
                // A full disk has no room for a second file, but often for this one.
                Files.writeString(target, text, StandardCharsets.UTF_8);
            }
        } catch (Throwable ignored) {
            // A missed progress update must never stop the export.
        }
    }

    /**
     * Ghidra saves the program after this script, and only its log says when the disk is too full for that. The analysis can
     * have taken days, so wait until there is room.
     */
    void waitForRoom() throws InterruptedException {
        if (config.getProperty("project") == null) {
            // Nobody keeps this project.
            return;
        }
        long needed;
        try {
            Object database = ((DomainObjectAdapterDB) currentProgram).getDBHandle();
            Object buffers = hidden(database, "bufferMgr");
            Object index = hidden(buffers, "indexProvider");
            Method count = index.getClass().getDeclaredMethod("getIndexCount");
            count.setAccessible(true);
            // Every buffer goes to the file, with a few bytes of its own. One more MiB for the small files.
            needed = ((Number) count.invoke(index)).longValue()
                * (((DomainObjectAdapterDB) currentProgram).getDBHandle().getBufferSize() + 64L) + (1 << 20);
        } catch (ReflectiveOperationException | RuntimeException error) {
            println("The size of the program is not known: " + error);
            return;
        }
        File project = new File(config.getProperty("project"));
        while (true) {
            // Some file systems do not say their size. Then both are 0.
            long free = project.getUsableSpace();
            if (free >= needed || project.getTotalSpace() <= 0) {
                return;
            }
            Map<String, Object> values = new TreeMap<>();
            values.put("task", String.format(Locale.ROOT, "%,d MiB, and %,d MiB is free", (needed >> 20) + 1, free >> 20));
            step("room", values);
            Thread.sleep(2000);
        }
    }

    static Object hidden(Object owner, String name) throws ReflectiveOperationException {
        Class<?> type = owner.getClass();
        while (true) {
            try {
                Field field = type.getDeclaredField(name);
                field.setAccessible(true);
                return field.get(owner);
            } catch (NoSuchFieldException error) {
                type = type.getSuperclass();
                if (type == null) {
                    throw error;
                }
            }
        }
    }

    String export() throws Exception {
        output = Path.of(config.getProperty("output"));
        records = output.resolve("records");
        Files.createDirectories(records, PRIVATE_DIR);
        listing = currentProgram.getListing();
        debugInfoUsed = usedDebugInfo();
        original(config.getProperty("original", ""));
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
            step("list", new TreeMap<>(Map.of("kind", kind, "done", items.size(), "total", kinds.size())));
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
        int only = Integer.parseInt(config.getProperty("only", "0"));
        if (only > 0) {
            if (!programFingerprint.equals(config.getProperty("only.fingerprint"))) {
                return "mismatch";
            }
            // Only what an earlier export could not do. The fingerprint above still covers the whole program.
            Set<String> wanted = new HashSet<>();
            for (int i = 0; i < only; i++) {
                wanted.add(config.getProperty("only." + i));
            }
            for (String kind : kinds) {
                items.get(kind).removeIf(item -> !wanted.contains(kind + "\t" + item.id));
                totals.put(kind, (long) items.get(kind).size());
            }
            for (int i = 0; i < Integer.parseInt(config.getProperty("large", "0")); i++) {
                large.add(config.getProperty("large." + i));
            }
        }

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

        ScheduledExecutorService heartbeat = daemon("spt-heartbeat");
        long every = Long.parseLong(config.getProperty("heartbeat_ms"));
        ready.putAll(done);
        heartbeat.scheduleAtFixedRate(this::progress, 0, every, TimeUnit.MILLISECONDS);
        for (int lane = Integer.parseInt(config.getProperty("cores", "1")); lane > 0; lane--) {
            lanes.add(new Lane());
        }
        String state = "complete";
        try {
            long sinceCheckpoint = 0;
            outer:
            for (int k = startKind; k < kinds.size(); k++) {
                String kind = kinds.get(k);
                List<Item> list = items.get(kind);
                progressKind = kind;
                int from = (int) (k == startKind ? startIndex : 0);
                // The other kinds share what they found out about the globals, and need no decompiler.
                try (Ahead ahead = new Ahead(list, from, kind.equals("function") ? lanes : lanes.subList(0, 1))) {
                    for (int i = from; i < list.size(); i++) {
                        if (System.currentTimeMillis() >= deadline) {
                            checkpoint(kinds, kind, i, programFingerprint, run, "stopped");
                            state = "stopped";
                            break outer;
                        }
                        progressIndex = i;
                        write(kind, ahead.take(i));
                        done.merge(kind, 1L, Long::sum);
                        if (++sinceCheckpoint >= checkpointEvery) {
                            boolean last = i + 1 == list.size();
                            String nextKind = last ? (k + 1 < kinds.size() ? kinds.get(k + 1) : null) : kind;
                            checkpoint(kinds, nextKind, last ? 0 : i + 1, programFingerprint, run, "running");
                            sinceCheckpoint = 0;
                        }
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
            for (Lane lane : lanes) {
                lane.stage = null;
            }
            // What was not saved is done again by the next run.
            ready.putAll(done);
            progress();
            for (Lane lane : lanes) {
                lane.close();
            }
            closePart();
            // A lane that was given up can still be at work in the copy. Then it goes away with Java.
            if (copyLock.tryLock(GRACE_MS, TimeUnit.MILLISECONDS)) {
                if (copy != null) {
                    copy.release(this);
                }
                if (wholeUnions != null) {
                    wholeUnions.release(this);
                }
                copyLock.unlock();
            }
        }
        return state;
    }

    // ---- Items ---------------------------------------------------------------------------------

    List<Item> collect(String kind) throws Exception {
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
            case "memory": {
                for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                    if (!block.isInitialized() || !loaded(block)) {
                        continue;
                    }
                    for (long at = 0; at < block.getSize(); at += MEMORY_BYTES) {
                        Address start = block.getStart().add(at);
                        int length = (int) Math.min(MEMORY_BYTES, block.getSize() - at);
                        list.add(new Item(kind, "memory:" + start, block.getName(), new Piece(block, start, length),
                                String.valueOf(length)));
                    }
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
            case "global_fields": {
                for (Data data : globals()) {
                    Symbol symbol = data.getPrimarySymbol();
                    for (Chunk chunk : plan(data).chunks) {
                        list.add(new Item(kind, chunk.id(), symbol == null ? "" : symbol.getName(), chunk,
                                data.getDataType().getPathName()));
                    }
                }
                break;
            }
            case "global": {
                for (Data data : globals()) {
                    Symbol symbol = data.getPrimarySymbol();
                    list.add(new Item(kind, "global:" + data.getAddress(), symbol == null ? "" : symbol.getName(), data,
                            data.getDataType().getPathName() + "\t" + extent(data)));
                }
                break;
            }
            default: {
                for (Data data : listing.getDefinedData(true)) {
                    if (data.hasStringValue()) {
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

    /** One worker thread with a decompiler of its own, for one item at a time. */
    final class Lane {
        volatile DecompInterface decompiler;
        ExecutorService worker = newWorker();
        boolean forLarge;
        // Progress, read by the heartbeat thread.
        volatile Stage stage;

        DecompInterface decompiler(boolean large) {
            if (large != forLarge) {
                closeDecompiler();
                forLarge = large;
            }
            DecompInterface open = decompiler;
            if (open == null) {
                open = openDecompiler(large);
                decompiler = open;
            }
            return open;
        }

        // For functions that use bit fields of unions. Starting one takes a quarter of a second, and a program can have thousands.
        DecompInterface ofWholeUnions;

        /** The next item gets a new decompiler. The process of this one may hang or be gone. */
        void closeDecompiler() {
            close(decompiler);
            decompiler = null;
            close(ofWholeUnions);
            ofWholeUnions = null;
        }

        static void close(DecompInterface old) {
            if (old != null) {
                try {
                    old.dispose();
                } catch (Throwable ignored) {
                    // The old process may already be gone.
                }
            }
        }

        void close() {
            worker.shutdownNow();
            closeDecompiler();
        }

        /** The record, or null if Java ran out of memory and other lanes were at work. */
        Map<String, Object> capture(Item item, boolean alone) throws InterruptedException {
            TaskMonitor monitor = new TaskMonitorAdapter(true);
            Stage stage = new Stage(this, item, System.currentTimeMillis(), alone);
            CountDownLatch finished = new CountDownLatch(1);
            this.stage = stage;
            Future<Map<String, Object>> future = worker.submit(() -> {
                try {
                    return build(item, monitor, stage);
                } finally {
                    finished.countDown();
                }
            });
            Map<String, Object> record = base(item);
            try {
                return future.get(functionMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException stopped) {
                // The export ends before this item's turn.
                monitor.cancel();
                throw stopped;
            } catch (TimeoutException timeout) {
                monitor.cancel();
                future.cancel(true);
                if (!finished.await(GRACE_MS, TimeUnit.MILLISECONDS)) {
                    // The capture did not stop. Leave its thread behind and use a new one.
                    worker.shutdownNow();
                    worker = newWorker();
                }
                closeDecompiler();
                if (stage.soFar != null) {
                    return stage.soFar;
                }
                timedOut(record, stage);
            } catch (ExecutionException failure) {
                Throwable cause = failure.getCause();
                if (cause instanceof TimedOut) {
                    closeDecompiler();
                    if (stage.soFar != null) {
                        return stage.soFar;
                    }
                    timedOut(record, stage);
                } else if (cause instanceof OutOfMemoryError && !alone) {
                    closeDecompiler();
                    return null;
                } else if (stage.soFar != null) {
                    println("the record of " + item.id + " stays without its last step: " + cause);
                    return keptAfter(cause, stage.soFar, stage.late);
                } else {
                    record.put("status", "error");
                    record.put("stage", stage.name);
                    Map<String, Object> error = new TreeMap<>();
                    error.put("type", cause == null ? "unknown" : cause.getClass().getName());
                    String message = cause == null ? null : cause.getMessage();
                    error.put("message", message == null ? null : message.substring(0, Math.min(500, message.length())));
                    record.put("error", error);
                }
            } finally {
                this.stage = null;
            }
            return record;
        }
    }

    void timedOut(Map<String, Object> record, Stage stage) {
        record.put("status", "timed_out");
        record.put("stage", stage.name);
        record.put("limit_seconds", functionMs / 1000.0);
    }

    /** A record as it goes to the file. It has no bytes if Java's memory ran out while other lanes needed some of it. */
    record Line(byte[] bytes, String status) { }

    /**
     * Captures items on several lanes, and gives the records back in the order of the items, so that the export does not
     * depend on the number of lanes. One slow item does not hold up the others: they go on until this many bytes wait.
     * Nor does one that waits for memory: a part of the memory is only for small items, and large ones take turns in the rest.
     */
    final class Ahead implements AutoCloseable {
        static final int MOST = 5000;
        final long mostBytes = Math.min(512L << 20, Runtime.getRuntime().maxMemory() / 8);
        // Made now, because there is no memory for it later.
        final Line noMemory = new Line(new byte[0], "no_memory");
        final AtomicLong waiting = new AtomicLong();
        final Semaphore finished = new Semaphore(0);
        final ArrayDeque<CompletableFuture<Line>> queue = new ArrayDeque<>();
        final BlockingQueue<Lane> free = new LinkedBlockingQueue<>();
        final ExecutorService pool;
        final int width;
        final List<Item> items;
        int next;
        // The decompilers run beside Java, each in its own process. Together they may take this many MiB.
        final int most = Math.max(1, Integer.parseInt(config.getProperty("decompiler_mb", "0")));
        static final int KEPT_MB = 256, SMALL_MB = KEPT_MB / 2;
        // The interpreter loop of Python has 57 KiB of code and needs 2.1 GiB.
        static final int MB_PER_KIB = 40;

        /** An item that waits for a lane and for memory. */
        record Job(int index, Item item, int megabytes, CompletableFuture<Line> result) { }

        // Guarded by this object, as is everything that dispatch() and ended() change.
        final LinkedList<Job> pending = new LinkedList<>();
        final int forSmall, forAll;
        int smallFree, allFree, running, taking;
        boolean alone;

        /** What the decompiler may need for this item, on the safe side. A function that needs more than there is waits for all large ones. */
        int decompilerMb(Item item) {
            if (most == 1 || !(item.target instanceof Function f) || f.isExternal()) {
                return 0;
            }
            return (int) Math.min(forAll, Math.max(SMALL_MB, f.getBody().getNumAddresses() * MB_PER_KIB / 1024));
        }

        Ahead(List<Item> items, int from, List<Lane> lanes) {
            this.items = items;
            next = from;
            taking = from;
            width = lanes.size();
            free.addAll(lanes);
            // Room for a small item on each lane but one, for the time that a giant has the rest.
            forSmall = SMALL_MB * Math.min(width - 1, most / 2 / SMALL_MB);
            forAll = most - forSmall;
            smallFree = forSmall;
            allFree = forAll;
            pool = Executors.newFixedThreadPool(width, r -> {
                Thread thread = new Thread(r, "spt-lane");
                thread.setDaemon(true);
                return thread;
            });
        }

        /** The record of item `index`, which is the one after the last. */
        Line take(int index) throws Exception {
            synchronized (this) {
                taking = index;
            }
            fill();
            CompletableFuture<Line> first = queue.remove();
            while (!first.isDone()) {
                await();
                fill();
            }
            Line line;
            try {
                line = first.get();
            } catch (ExecutionException failure) {
                if (failure.getCause() instanceof Exception cause) {
                    throw cause;
                }
                throw (Error) failure.getCause();
            }
            waiting.addAndGet(-line.bytes().length);
            if (line.status().equals("no_memory")) {
                // It may have been the memory of another item that was missing. Once more, with nothing beside it.
                synchronized (this) {
                    alone = true;
                }
                while (running() > 0) {
                    await();
                }
                int megabytes = decompilerMb(items.get(index));
                Lane lane = free.take();
                try {
                    return line(lane.capture(items.get(index), true));
                } finally {
                    giveBack(lane, megabytes);
                    synchronized (this) {
                        alone = false;
                    }
                }
            }
            return line;
        }

        void await() throws InterruptedException {
            finished.tryAcquire(200, TimeUnit.MILLISECONDS);
            finished.drainPermits();
        }

        synchronized int running() {
            return running;
        }

        synchronized void fill() {
            while (next < items.size() && (queue.size() < width || queue.size() < MOST && waiting.get() < mostBytes)) {
                Item item = items.get(next);
                CompletableFuture<Line> result = new CompletableFuture<>();
                queue.add(result);
                pending.add(new Job(next++, item, decompilerMb(item), result));
            }
            dispatch();
        }

        /** Starts what has a lane and memory, in the order of the items as far as that goes. */
        synchronized void dispatch() {
            boolean largeWaits = false;
            for (Iterator<Job> jobs = pending.iterator(); !alone && running < width && jobs.hasNext();) {
                Job job = jobs.next();
                if (job.index >= taking + width && waiting.get() >= mostBytes) {
                    return;
                }
                boolean small = job.megabytes <= SMALL_MB && job.megabytes <= smallFree;
                if (!small && (largeWaits || job.megabytes > allFree)) {
                    // A large one behind it must not take the memory that it waits for.
                    largeWaits = true;
                    continue;
                }
                if (small) {
                    smallFree -= job.megabytes;
                } else {
                    allFree -= job.megabytes;
                }
                jobs.remove();
                running++;
                pool.execute(() -> work(job, small));
            }
        }

        synchronized void ended(Job job, boolean small) {
            if (small) {
                smallFree += job.megabytes;
            } else {
                allFree += job.megabytes;
            }
            running--;
            if (!pool.isShutdown()) {
                dispatch();
            }
        }

        void work(Job job, boolean small) {
            Lane lane = null;
            try {
                lane = free.take();
                Map<String, Object> record = lane.capture(job.item, width == 1);
                Line line = record == null ? noMemory : line(record);
                waiting.addAndGet(line.bytes().length);
                job.result.complete(line);
            } catch (OutOfMemoryError full) {
                job.result.complete(noMemory);
            } catch (Throwable failure) {
                job.result.completeExceptionally(failure);
            } finally {
                try {
                    if (lane != null) {
                        giveBack(lane, job.megabytes);
                    }
                } finally {
                    ended(job, small);
                    finished.release();
                }
            }
        }

        void giveBack(Lane lane, int megabytes) {
            try {
                if (megabytes > KEPT_MB) {
                    // The process does not give the memory back.
                    lane.closeDecompiler();
                }
            } finally {
                free.add(lane);
            }
        }

        Line line(Map<String, Object> record) {
            Line line = new Line((json(record) + "\n").getBytes(StandardCharsets.UTF_8), String.valueOf(record.get("status")));
            ready.merge((String) record.get("kind"), 1L, Long::sum);
            return line;
        }

        @Override public void close() {
            pool.shutdownNow();
        }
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
            case "memory":
                stage.name = item.kind;
                memory(record, (Piece) item.target);
                break;
            case "global_fields":
                stage.name = item.kind;
                fields(record, (Chunk) item.target, monitor);
                break;
            default:
                stage.name = item.kind;
                data(record, (Data) item.target, monitor);
                if (item.kind.equals("global")) {
                    header(record, (Data) item.target);
                }
        }
        record.put("status", "complete");
        return record;
    }

    /** A part of the program's memory. */
    record Piece(MemoryBlock block, Address start, int length) { }

    static boolean loaded(MemoryBlock block) {
        return block.isLoaded() && !block.isOverlay() && !block.isArtificial();
    }

    /** The bytes themselves, for tables that Ghidra did not recognize. */
    void memory(Map<String, Object> r, Piece piece) throws Exception {
        byte[] bytes = new byte[piece.length()];
        int read = piece.block().getBytes(piece.start(), bytes);
        r.put("address", piece.start().toString());
        r.put("block", piece.block().getName());
        r.put("length", read);
        r.put("bytes_hex", hex(Arrays.copyOf(bytes, Math.max(0, read))));
    }

    static void check(TaskMonitor monitor) throws CancelledException {
        if (Thread.currentThread().isInterrupted() || monitor.isCancelled()) {
            throw new CancelledException();
        }
    }

    /** Edges - blocks + exits + 1, over the basic blocks and the jumps inside the function. */
    static int complexity(Function f, TaskMonitor monitor) throws Exception {
        int blocks = 0, edges = 0, exits = 0;
        CodeBlockIterator all = new BasicBlockModel(f.getProgram()).getCodeBlocksContaining(f.getBody(), monitor);
        while (all.hasNext()) {
            blocks++;
            CodeBlockReferenceIterator to = all.next().getDestinations(monitor);
            int inside = 0, outside = 0;
            while (to.hasNext()) {
                CodeBlockReference next = to.next();
                if (!next.getFlowType().isCall()) {
                    if (f.getBody().contains(next.getDestinationAddress())) {
                        inside++;
                    } else {
                        // It ends with a jump to another function, perhaps only in one case.
                        outside++;
                    }
                }
            }
            edges += inside;
            exits += inside + outside == 0 ? 1 : outside;
        }
        return blocks == 0 ? 0 : edges - blocks + Math.max(1, exits) + 1;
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
        r.put("cyclomatic_complexity", f.isExternal() ? null : complexity(f, monitor));
        r.put("signature", f.getPrototypeString(false, false));
        r.put("signature_source", String.valueOf(f.getSignatureSource()));
        r.put("name_source", String.valueOf(f.getSymbol().getSource()));
        r.put("calling_convention", f.getCallingConventionName());
        r.put("return_type", type(f.getReturnType()));
        List<Object> ranges = new ArrayList<>();
        AddressSetView body = f.getBody();
        stage.bytes = body.getNumAddresses();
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
            r.put("memory", Map.of("status", "external", "accesses", List.of(), "addresses", List.of()));
        } else {
            check(monitor);
            DecompInterface decompiler = stage.lane.decompiler(
                    f.getBody().getNumAddresses() >= GIANT || large.contains("function:" + f.getEntryPoint()));
            if (stage.lane.forLarge) {
                // Its first try can take all of the time and of Java's memory. What its instructions say stays then.
                keep(stage, r, new Second(null, null, null), new ArrayList<>(), null, LOST);
            }
            long left = functionMs - (System.currentTimeMillis() - stage.started);
            int seconds = (int) Math.max(1, Math.min(Integer.MAX_VALUE, (left + 999) / 1000));
            DecompileResults result = stage.decompile(stage.lane.forLarge ? "first_large" : "first", decompiler, f, seconds, monitor);
            check(monitor);
            if (result.isTimedOut()) {
                throw new TimedOut();
            }
            // From here on there is a result. Whatever another try does, the record keeps at least that.
            List<Object> tried = new ArrayList<>();
            Map<String, Object> uses = null;
            Second best = new Second(null, result.getDecompiledFunction(), result.getHighFunction());
            keep(stage, r, best, tried, result.getErrorMessage(), LOST);
            if (best.c == null && !stage.lane.forLarge && tooLarge(result.getErrorMessage())) {
                // Not from the start: a result of a gigabyte also needs Java's memory, and hardly any function of this size has one.
                best = better(best, "larger_limits", stage, monitor, tried,
                        () -> second("larger_limits", "larger_limits", stage.lane.decompiler(true), f, stage, monitor,
                                mostSecondsLeft(stage)));
                keep(stage, r, best, tried, result.getErrorMessage(), LOST);
            }
            if (best.c == null && result.getErrorMessage() != null && result.getErrorMessage().contains("may not be a bitfield")) {
                best = better(best, "whole_union_fields", stage, monitor, tried, () -> withWholeUnionFields(f, stage, monitor));
                keep(stage, r, best, tried, result.getErrorMessage(), LOST);
            }
            if (best.c == null && best.high == null) {
                // The syntax tree makes the reply larger. Without it, a very large function may still have its C.
                best = better(best, null, stage, monitor, tried, () -> {
                    DecompInterface plain = stage.lane.decompiler(stage.lane.forLarge);
                    plain.toggleSyntaxTree(false);
                    try {
                        return second("no_syntax_tree", tried.contains("larger_limits") ? "larger_limits" : null, plain, f, stage, monitor);
                    } finally {
                        plain.toggleSyntaxTree(true);
                    }
                });
                keep(stage, r, best, tried, result.getErrorMessage(), LOST);
            }
            Map<Address, SptSwitchDecompiler.Known> known = SptSwitchDecompiler.known(f);
            List<String> unproved = SptSwitchDecompiler.unproved(f, known);
            if (!unproved.isEmpty()) {
                r.put(UNPROVED, unproved);
            }
            sayWrong(r, f, known, best);
            keep(stage, r, best, tried, result.getErrorMessage(), LOST);
            best = switches(f, known, best, stage, monitor, tried);
            sayWrong(r, f, known, best);
            if (best.c == null) {
                best = better(best, "no_types", stage, monitor, tried, () -> withoutTypes(f, stage, monitor));
            } else if (best.high != null) {
                keep(stage, r, best, tried, null, LOST);
                if (mostlyRemoved(f, best.c.getC(), monitor)) {
                    Second whole = best;
                    stage.does("memory");
                    uses = memory(best.high, monitor);
                    stage.does("result");
                    keep(stage, r, best, tried, null, uses);
                    best = better(best, "keep_unreachable", stage, monitor, tried, () -> withUnreachable(f, stage, monitor));
                    uses = best == whole ? uses : null;
                }
            }
            sayWrong(r, f, known, best);
            stage.name = "memory";
            stage.does("memory");
            if (uses == null) {
                keep(stage, r, best, tried, result.getErrorMessage(), LOST);
                uses = best.high == null
                        ? Map.of("status", "no_syntax_tree", "accesses", List.of(), "addresses", List.of())
                        : memory(best.high, monitor);
            }
            finish(r, best, tried, result.getErrorMessage(), stage.late, stage.outOfMemory, uses);
            return;
        }
        r.put("decompiled", decompiled);
    }

    // What the decompilers are told about the switches of a function, by its start.
    final Map<String, Map<Address, List<Address>>> told = new ConcurrentHashMap<>();

    /** The C of a function with all of its proved switches, for which the decompiler is told about them if it has to be. */
    Second switches(Function f, Map<Address, SptSwitchDecompiler.Known> known, Second first, Stage stage, TaskMonitor monitor, List<Object> tried)
            throws CancelledException, InterruptedException {
        List<String> wrong = SptSwitchDecompiler.wrong(f, known, first.c, first.high);
        if (wrong.isEmpty()) {
            return first;
        }
        String key = SptSwitchDecompiler.key(f);
        told.put(key, SptSwitchDecompiler.tables(f, known, first.high));
        Second next = better(first, null, stage, monitor, tried, () -> second("switches", first.way, stage.lane.decompiler(stage.lane.forLarge), f, stage, monitor),
                other -> {
                    if (SptSwitchDecompiler.spoiled(first.c, other.c)) {
                        return false;
                    }
                    // A case with a wrong number shows its code at least.
                    int less = SptSwitchDecompiler.amiss(known, first.high) - SptSwitchDecompiler.amiss(known, other.high);
                    return first.c == null || less > 0
                            || less == 0 && SptSwitchDecompiler.wrong(f, known, other.c, other.high).size() < wrong.size();
                });
        if (next == first) {
            told.remove(key);
        }
        return next;
    }

    // Move to "decompiled" with the rest of what is said about the C.
    static final String WRONG = "wrong_switches", UNPROVED = "unproved_switches";

    /** Say in the record which switches the C does not have right. */
    static void sayWrong(Map<String, Object> r, Function f, Map<Address, SptSwitchDecompiler.Known> known, Second best)
            throws CancelledException {
        List<String> wrong = best.c == null ? List.of() : SptSwitchDecompiler.wrong(f, known, best.c, best.high);
        if (wrong.isEmpty()) {
            r.remove(WRONG);
        } else {
            r.put(WRONG, wrong);
        }
    }

    /** Keep the record as it is now, for when the time of the item ends during what follows. */
    void keep(Stage stage, Map<String, Object> r, Second best, List<Object> tried, String message, Map<String, Object> uses) {
        Map<String, Object> soFar = new TreeMap<>(r);
        finish(soFar, best, tried, message, true, stage.outOfMemory, uses);
        soFar.put("status", "complete");
        stage.soFar = soFar;
    }

    /** That record, if the item ended with a fault and not for lack of time. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> keptAfter(Throwable fault, Map<String, Object> soFar, boolean late) {
        Map<String, Object> decompiled = new TreeMap<>((Map<String, Object>) soFar.get("decompiled"));
        if (!late) {
            decompiled.remove("limit_seconds");
        }
        if (fault instanceof OutOfMemoryError) {
            decompiled.put("out_of_memory", true);
        }
        Map<String, Object> kept = new TreeMap<>(soFar);
        kept.put("decompiled", decompiled);
        return kept;
    }

    // The uses of memory, if time or Java's memory ended before they were found.
    static final Map<String, Object> LOST = Map.of("status", "error", "accesses", List.of(), "addresses", List.of());

    /** Put the C and what comes from it into the record. */
    void finish(Map<String, Object> r, Second best, List<Object> tried, String message, boolean late, boolean outOfMemory,
            Map<String, Object> uses) {
        Map<String, Object> decompiled = new TreeMap<>();
        for (String about : List.of(WRONG, UNPROVED)) {
            Object switches = r.remove(about);
            if (switches != null) {
                decompiled.put(about, switches);
            }
        }
        if (!tried.isEmpty()) {
            decompiled.put("tried", new ArrayList<>(tried));
            decompiled.put("way", best.way);
        }
        if (late) {
            decompiled.put("limit_seconds", functionMs / 1000.0);
        }
        if (outOfMemory) {
            decompiled.put("out_of_memory", true);
        }
        r.put("memory", uses);
        decompiled.put("c", best.c == null ? null : best.c.getC());
        decompiled.put("signature", best.c == null ? null : best.c.getSignature());
        decompiled.put("error", best.c != null ? null
                : message == null || message.isBlank() ? "no result" : message.strip());
        r.put("decompiled", decompiled);
    }

    /** What another way to decompile a function gave. */
    record Second(String way, DecompiledFunction c, HighFunction high) { }

    /** The seconds for another try. It must not take the time that the rest of the record needs. 0 if there are none. */
    int secondsLeft(Stage stage) {
        long left = functionMs - (System.currentTimeMillis() - stage.started);
        return (int) Math.max(0, Math.min(Integer.MAX_VALUE, left / 2000));
    }

    /**
     * The result of another try, or the one so far if that try gives no C, says no more, fails or runs out of time.
     * Nothing that goes wrong here may cost the record.
     */
    Second better(Second first, String way, Stage stage, TaskMonitor monitor, List<Object> tried, Callable<Second> next)
            throws CancelledException, InterruptedException {
        return better(first, way, stage, monitor, tried, next,
                other -> first.c == null || other.high != null && said(other.high) > said(first.high));
    }

    interface Better {
        boolean test(Second other) throws CancelledException;
    }

    Second better(Second first, String way, Stage stage, TaskMonitor monitor, List<Object> tried, Callable<Second> next, Better more)
            throws CancelledException, InterruptedException {
        if (secondsLeft(stage) < 1) {
            stage.late = true;
            return first;
        }
        if (way != null) {
            tried.add(way);
        }
        try {
            Second other = next.call();
            check(monitor);
            return other != null && other.c != null && more.test(other) ? other : first;
        } catch (CancelledException | InterruptedException stopped) {
            throw stopped;
        } catch (Exception | OutOfMemoryError fault) {
            check(monitor);
            stage.lane.closeDecompiler();
            if (fault instanceof OutOfMemoryError full) {
                if (!stage.alone) {
                    // The item gets another turn, with nothing beside it.
                    throw full;
                }
                stage.outOfMemory = true;
            }
            println("another try to decompile gave nothing: " + fault);
            return first;
        }
    }

    /** For the try that most likely gives the whole C: all but an eighth, which is for the rest of the record. */
    int mostSecondsLeft(Stage stage) {
        long left = functionMs - (System.currentTimeMillis() - stage.started);
        return (int) Math.max(0, Math.min(Integer.MAX_VALUE, left / 8 * 7 / 1000));
    }

    /** One more result, in the time that is left for it. `way` goes into the record, and `why` only tells what is tried now. */
    Second second(String why, String way, DecompInterface decompiler, Function f, Stage stage, TaskMonitor monitor) {
        return second(why, way, decompiler, f, stage, monitor, secondsLeft(stage));
    }

    Second second(String why, String way, DecompInterface decompiler, Function f, Stage stage, TaskMonitor monitor, int seconds) {
        DecompileResults result = stage.decompile(why, decompiler, f, Math.max(1, seconds), monitor);
        stage.late |= result.isTimedOut();
        return new Second(way, result.getDecompiledFunction(), result.getHighFunction());
    }

    /** A decompiler for one try. The lane's own one goes first: its process keeps the memory of the last function. */
    DecompInterface another(Stage stage, Program program, boolean keepUnreachable) {
        boolean forLarge = stage.lane.forLarge;
        stage.lane.closeDecompiler();
        return openDecompiler(program, forLarge, keepUnreachable);
    }

    // GCC puts a short check into every program (register_tm_clones) that rightly never runs.
    static final int FEW = 8;
    static final Pattern REMOVED = Pattern.compile("WARNING: Removing unreachable block \\((\\w+),0x([0-9a-f]+)\\)");

    /** Whether the C leaves out at least half of the instructions as code that never runs. trust.py asks nearly the same. */
    boolean mostlyRemoved(Function f, String c, TaskMonitor monitor) throws CancelledException {
        Matcher removed = REMOVED.matcher(c);
        AddressSet gone = new AddressSet();
        BasicBlockModel blocks = null;
        while (removed.find()) {
            Address at = currentProgram.getAddressFactory().getAddress(removed.group(1) + ":" + removed.group(2));
            if (at == null || gone.contains(at)) {
                continue;
            }
            blocks = blocks == null ? new BasicBlockModel(currentProgram) : blocks;
            CodeBlock block = blocks.getFirstCodeBlockContaining(at, monitor);
            if (block != null && !insideInstruction(f, at, block)) {
                gone.add(block);
            }
        }
        if (gone.isEmpty()) {
            return false;
        }
        long lost = instructions(gone.intersect(f.getBody()));
        return lost >= FEW && lost * 2 >= instructions(f.getBody());
    }

    /**
     * Whether Ghidra removed only a part of what the instruction at this address does, such as a shift by more than the
     * width of its register. Nothing is lost then. At the start of a block nobody can tell, except where the function starts.
     */
    boolean insideInstruction(Function f, Address at, CodeBlock block) {
        // A block that starts with instructions that do nothing gets the address behind them.
        Address start = block.getFirstStartAddress();
        Instruction first = currentProgram.getListing().getInstructionAt(start);
        while (first != null && first.getPcode().length == 0 && first.getNext() != null && block.contains(first.getNext().getAddress())) {
            first = first.getNext();
        }
        if (first != null && at.compareTo(first.getAddress()) <= 0) {
            return start.equals(f.getEntryPoint());
        }
        Instruction instruction = currentProgram.getListing().getInstructionAt(at);
        if (instruction != null) {
            for (PcodeOp op : instruction.getPcode()) {
                if (op.getOpcode() != PcodeOp.CBRANCH && op.getOpcode() != PcodeOp.BRANCH) {
                    continue;
                }
                // To another step of the same instruction, to its start as REP does, or over the rest of it as CMOV does.
                Address to = op.getInput(0).getAddress();
                if (op.getInput(0).isConstant() || to.equals(at) || to.equals(instruction.getMaxAddress().next())) {
                    return true;
                }
            }
        }
        return false;
    }

    long instructions(AddressSetView where) {
        long all = 0;
        for (Instruction ignored : currentProgram.getListing().getInstructions(where, true)) {
            all++;
        }
        return all;
    }

    /**
     * Ghidra leaves out code that it takes for code that never runs. If it is wrong about a jump near the start, that is
     * nearly all of the function.
     */
    Second withUnreachable(Function f, Stage stage, TaskMonitor monitor) {
        DecompInterface decompiler = another(stage, currentProgram, true);
        try {
            return second("keep_unreachable", "keep_unreachable", decompiler, f, stage, monitor);
        } finally {
            decompiler.dispose();
        }
    }

    // From this many bytes of code on, a function gets the larger limits at once. Ghidra gives up on one only after all its
    // work, a minute for one of 300 KB. The result of one of 40 KB takes a sixth of Ghidra's limit at most, so this is early enough.
    static final int GIANT = 64 << 10;

    /** Whether Ghidra gave up at one of the limits that a decompiler for large functions raises. */
    static boolean tooLarge(String message) {
        return message != null && (message.contains("Response buffer size exceeded")
                || message.contains("maximum allowable instructions"));
    }

    /** How many instructions have a part in the C. */
    static int said(HighFunction high) {
        Set<Address> places = new HashSet<>();
        for (Iterator<PcodeOpAST> ops = high.getPcodeOps(); ops.hasNext();) {
            places.add(ops.next().getSeqnum().getTarget());
        }
        return places.size();
    }

    /**
     * Types that Ghidra gave a function, or the functions it calls, can contradict each other. Then it gives no C at all.
     * This takes them away in a second copy of the program, because other lanes read the first one.
     */
    Second withoutTypes(Function f, Stage stage, TaskMonitor monitor) throws Exception {
        stage.does("copy");
        if (!copyLock.tryLock(secondsLeft(stage), TimeUnit.SECONDS)) {
            stage.late = true;
            return null;
        }
        try {
            if (copy == null) {
                // Not with the monitor of the item: at its limit, the next one would have to start all over.
                copy = openCopy(TaskMonitor.DUMMY);
            }
            if (secondsLeft(stage) < 1) {
                stage.late = true;
                return null;
            }
            Function same = copy.getFunctionManager().getFunctionAt(in(copy, f.getEntryPoint()));
            if (same == null) {
                return null;
            }
            int change = copy.startTransaction("types");
            DecompInterface decompiler = null;
            try {
                for (Function called : same.getCalledFunctions(monitor)) {
                    if (!called.isExternal()) {
                        dropTypes(called);
                    }
                }
                dropTypes(same);
                for (Variable local : same.getLocalVariables()) {
                    same.removeVariable(local);
                }
                decompiler = another(stage, copy, false);
                return second("no_types", "no_types", decompiler, same, stage, monitor);
            } finally {
                if (decompiler != null) {
                    decompiler.dispose();
                }
                copy.endTransaction(change, false);
            }
        } finally {
            copyLock.unlock();
        }
    }

    /**
     * Ghidra tells its decompiler that a bit field of a union is a type of its own, and then can't read a pointer to one. So
     * no function that takes the address of such a field, or reads it by a pointer, gets a result. Whole numbers of the same
     * size and sign give the same C, but it can name another field of the union that has the same place.
     */
    Second withWholeUnionFields(Function f, Stage stage, TaskMonitor monitor) throws Exception {
        stage.does("copy");
        if (!copyLock.tryLock(secondsLeft(stage), TimeUnit.SECONDS)) {
            stage.late = true;
            return null;
        }
        try {
            if (wholeUnions == null && !noWholeUnions) {
                try {
                    wholeUnions = openWholeUnions();
                } catch (IllegalStateException fault) {
                    // It would be the same for the next function. Too little memory for a moment would not.
                    noWholeUnions = true;
                    throw fault;
                }
            }
        } finally {
            copyLock.unlock();
        }
        if (wholeUnions == null) {
            return null;
        }
        if (secondsLeft(stage) < 1) {
            stage.late = true;
            return null;
        }
        Function same = wholeUnions.getFunctionManager().getFunctionAt(in(wholeUnions, f.getEntryPoint()));
        if (same == null) {
            return null;
        }
        if (!stage.lane.forLarge && f.getBody().getNumAddresses() * Ahead.MB_PER_KIB / 1024 <= Ahead.KEPT_MB / 2) {
            // What it keeps after a function of this size is little, so it can stay open beside the lane's own one.
            if (stage.lane.ofWholeUnions == null) {
                stage.lane.ofWholeUnions = openDecompiler(wholeUnions, false, false);
            }
            return second("whole_union_fields", "whole_union_fields", stage.lane.ofWholeUnions, same, stage, monitor);
        }
        DecompInterface decompiler = another(stage, wholeUnions, false);
        try {
            return second("whole_union_fields", "whole_union_fields", decompiler, same, stage, monitor);
        } finally {
            decompiler.dispose();
        }
    }

    Program openWholeUnions() throws Exception {
        // Not with the monitor of the item, as for the other copy.
        Program opened = openCopy(TaskMonitor.DUMMY);
        int change = opened.startTransaction("unions");
        boolean done = false;
        try {
            List<Union> unions = new ArrayList<>();
            for (Iterator<DataType> all = opened.getDataTypeManager().getAllDataTypes(); all.hasNext();) {
                if (all.next() instanceof Union union && Arrays.stream(union.getDefinedComponents()).anyMatch(DataTypeComponent::isBitFieldComponent)) {
                    unions.add(union);
                }
            }
            unions.forEach(SptVerboseExport::wholeFields);
            done = true;
            return opened;
        } finally {
            opened.endTransaction(change, done);
            if (!done) {
                opened.release(this);
            }
        }
    }

    static void wholeFields(Union union) {
        int size = union.getLength();
        int alignment = union.getAlignment();
        // A smaller union, or one with another alignment, would move the fields of the structs around it.
        union.setExplicitMinimumAlignment(alignment);
        for (DataTypeComponent c : union.getDefinedComponents()) {
            if (c.isBitFieldComponent()) {
                int at = c.getOrdinal();
                DataType whole = c.getDataType() instanceof BitFieldDataType field
                        && field.getPrimitiveBaseDataType() instanceof AbstractIntegerDataType number && number.isSigned()
                        ? AbstractIntegerDataType.getSignedDataType(c.getLength(), union.getDataTypeManager())
                        : AbstractIntegerDataType.getUnsignedDataType(c.getLength(), union.getDataTypeManager());
                String name = c.getFieldName();
                union.delete(at);
                union.insert(at, whole, -1, name, null);
            }
        }
        if (union.getLength() < size) {
            union.add(Undefined.getUndefinedDataType(size));
        }
        if (union.getLength() != size || union.getAlignment() != alignment) {
            throw new IllegalStateException("the union " + union.getPathName() + " would get another size");
        }
    }

    static Address in(Program program, Address address) {
        return program.getAddressFactory().getAddress(address.toString(true));
    }

    /** The saved program once more, with the functions that SptFindFunctions.java added to the first one. */
    Program openCopy(TaskMonitor monitor) throws Exception {
        Program opened = (Program) currentProgram.getDomainFile().getReadOnlyDomainObject(this, DomainFile.DEFAULT_VERSION, monitor);
        int change = opened.startTransaction("functions");
        try {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                Address entry = opened.getAddressFactory().getAddress(f.getEntryPoint().toString(true));
                if (f.isThunk() || opened.getFunctionManager().getFunctionAt(entry) != null) {
                    continue;
                }
                AddressSet body = new AddressSet();
                for (AddressRange range : f.getBody().getAddressRanges()) {
                    body.add(opened.getAddressFactory().getAddress(range.getMinAddress().toString(true)),
                            opened.getAddressFactory().getAddress(range.getMaxAddress().toString(true)));
                }
                try {
                    opened.getFunctionManager().createFunction(null, entry, body, SourceType.DEFAULT);
                } catch (InvalidInputException | OverlappingFunctionException | RuntimeException fault) {
                    println("no function in the copy at " + entry + ": " + fault);
                }
            }
            opened.endTransaction(change, true);
            return opened;
        } catch (Throwable fault) {
            opened.endTransaction(change, false);
            opened.release(this);
            throw fault;
        }
    }

    static void dropTypes(Function f) {
        for (Parameter parameter : f.getParameters()) {
            try {
                parameter.setDataType(Undefined.getUndefinedDataType(parameter.getLength()), SourceType.USER_DEFINED);
            } catch (InvalidInputException | RuntimeException kept) {
                // Ghidra makes some parameters itself, such as `this`. They keep their type.
            }
        }
        int length = f.getReturn().getLength();
        if (length > 0 && length <= 8) {
            try {
                f.setReturnType(Undefined.getUndefinedDataType(length), SourceType.USER_DEFINED);
            } catch (InvalidInputException | RuntimeException kept) {
                // The result keeps its type.
            }
        }
    }

    static Method maxBadData() {
        try {
            return DecompileOptions.class.getMethod("setMaxBadData", int.class);
        } catch (NoSuchMethodException older) {
            return null;
        }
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
        }
        if (allGlobals != null && allGlobals.get(at) == d || !d.hasStringValue()) {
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
            refs.put(ref.getFromAddress() + "\t" + ref.getReferenceType().getName() + "\t" + refs.size(), use);
        }
        r.put("references", new ArrayList<>(refs.values()));
    }

    // ---- The fields of a global -----------------------------------------------------------------

    // About this many fields, or this many bytes without a type, go into one record.
    static final int CHUNK_FIELDS = 2000;
    // A smaller number is not taken for an address, also in a program that starts at address 0.
    static final long LEAST_ADDRESS = 0x1000;
    static final int CHUNK_BYTES = 65536;
    // Tables that the loader of a program reads. Nobody's code has fields there.
    static final Set<String> LOADER_BLOCKS = Set.of(".dynsym", ".dynstr", ".symtab", ".strtab", ".shstrtab", ".hash",
            ".gnu.hash", ".gnu.version", ".gnu.version_r", ".gnu.version_d", ".eh_frame", ".eh_frame_hdr", ".interp",
            ".gcc_except_table", "segment_2.1");

    static final class Plan {
        // Null, or why there are no fields.
        String without;
        boolean typed;
        long fields;
        final List<Chunk> chunks = new ArrayList<>();
        final List<Object> longArrays = new ArrayList<>();
    }

    static DataType resolve(DataType t) {
        while (t instanceof TypeDef) {
            t = ((TypeDef) t).getBaseDataType();
        }
        return t;
    }

    /** True for a string that Ghidra found itself. Its type is one of these, and not an array of char. */
    static boolean isText(DataType t) {
        return Set.of("string", "TerminatedCString").contains(t.getName())
                && t instanceof ghidra.program.model.data.AbstractStringDataType;
    }

    static boolean isCharacter(DataType t) {
        return t instanceof CharDataType;
    }

    static boolean isUndefined(DataType t) {
        while (t instanceof Array) {
            t = resolve(((Array) t).getDataType());
        }
        return Undefined.isUndefined(t) || t instanceof DefaultDataType;
    }

    /** Receives each field: a member that is not itself a struct, a union or an array of those. */
    interface Leaves {
        /** Return true to enter a struct, a union or an array of them that has these bytes. */
        boolean enter(long offset, long length);
        void leaf(String path, long offset, int length, DataType type, DataTypeComponent bits, long first, long count)
                throws Exception;
        void union(boolean begin);
        /** Return the first element of an array of structs to go through, and the one to stop before. */
        default int[] elements(String path, long offset, Array array) { return new int[] {0, array.getNumElements()}; }
    }

    // In a longer array of structs without initial values, the first element stands for all of them.
    static final int LONG_ARRAY = 64;

    static boolean folds(MemoryBlock block, Array array) {
        return !block.isInitialized() && array.getNumElements() > LONG_ARRAY;
    }

    static void walk(String path, long offset, DataType type, DataTypeComponent component, Leaves to) throws Exception {
        DataType t = resolve(type);
        if (t instanceof BitFieldDataType || component != null && component.isBitFieldComponent()) {
            to.leaf(path, offset, component.getLength(), type, component, 0, 1);
            return;
        }
        if (t instanceof Composite) {
            if (!to.enter(offset, t.getLength())) {
                return;
            }
            if (t instanceof Union) {
                to.union(true);
            }
            for (DataTypeComponent c : ((Composite) t).getDefinedComponents()) {
                String name = name(c);
                if (c.getLength() > 0) {
                    walk(path.isEmpty() ? name : path + "." + name, offset + c.getOffset(), c.getDataType(), c, to);
                }
            }
            if (t instanceof Union) {
                to.union(false);
            }
            return;
        }
        if (t instanceof Array) {
            Array array = (Array) t;
            DataType element = resolve(array.getDataType());
            int size = array.getElementLength();
            if (element instanceof Composite || element instanceof Array) {
                if (to.enter(offset, t.getLength())) {
                    int[] range = to.elements(path, offset, array);
                    for (int i = range[0]; i < range[1]; i++) {
                        walk(path + "[" + i + "]", offset + (long) i * size, array.getDataType(), null, to);
                    }
                }
                return;
            }
            // One field, in slices if it is large.
            int most = Math.max(1, CHUNK_BYTES / Math.max(1, size));
            for (int i = 0; i < array.getNumElements(); i += most) {
                int count = Math.min(most, array.getNumElements() - i);
                to.leaf(path, offset + (long) i * size, count * size, type, null, i, count);
            }
            return;
        }
        // A string has no length of its own.
        to.leaf(path, offset, t.getLength() > 0 || component == null ? t.getLength() : component.getLength(), type,
                null, 0, 1);
    }

    /** Return the bytes and bits of a bit field: its first byte, the bytes that hold it, its first bit and its bits. */
    static int[] bits(DataTypeComponent c) {
        BitFieldDataType field = (BitFieldDataType) c.getDataType();
        int first = field.getBitOffset();
        int size = field.getBitSize();
        int skipped = first / 8;
        return new int[] {skipped, (first % 8 + size + 7) / 8, first % 8, size};
    }

    static byte[] whole(MemoryBlock block) throws Exception {
        byte[] bytes = new byte[(int) Math.min(Integer.MAX_VALUE - 16, block.getSize())];
        int got = block.getBytes(block.getStart(), bytes);
        return Arrays.copyOf(bytes, Math.max(0, got));
    }

    /** Return the size that the symbol table of an ELF program gives each variable. Ghidra does not use it for data. */
    TreeMap<Address, Long> symbolSizes() throws Exception {
        TreeMap<Address, Long> sizes = new TreeMap<>();
        if (!ElfLoader.ELF_NAME.equals(currentProgram.getExecutableFormat())) {
            return sizes;
        }
        boolean wide = currentProgram.getDefaultPointerSize() == 8;
        Long original = ElfLoader.getElfOriginalImageBase(currentProgram);
        long moved = original == null ? 0 : currentProgram.getImageBase().getOffset() - original;
        String kind = currentProgram.getOptions(Program.PROGRAM_INFO).getString("ELF File Type", "");
        boolean relocatable = kind.toLowerCase().startsWith("reloc");
        int entry = wide ? 24 : 16;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (!Set.of(".symtab", ".dynsym").contains(block.getName()) || !block.isInitialized()) {
                continue;
            }
            byte[] bytes = whole(block);
            int got = bytes.length;
            byte[] names = null;
            for (MemoryBlock other : currentProgram.getMemory().getBlocks()) {
                String wanted = block.getName().equals(".symtab") ? ".strtab" : ".dynstr";
                if (other.isInitialized() && other.getName().equals(wanted)) {
                    names = whole(other);
                }
            }
            for (int i = 0; i + entry <= got; i += entry) {
                long value = number(bytes, i + (wide ? 8 : 4), wide ? 8 : 4, false).longValue();
                long size = number(bytes, i + (wide ? 16 : 8), wide ? 8 : 4, false).longValue();
                int type = bytes[i + (wide ? 4 : 12)] & 15;
                int section = number(bytes, i + (wide ? 6 : 14), 2, false).intValue();
                if (type != 1 || section == 0 || size <= 0 || size > Integer.MAX_VALUE) {
                    continue;
                }
                Address at = null;
                if (relocatable) {
                    // The value counts from the start of the section. Only the name says where Ghidra put it.
                    int name = number(bytes, i, 4, false).intValue();
                    int end = name;
                    while (names != null && end >= 0 && end < names.length && names[end] != 0) {
                        end++;
                    }
                    SymbolIterator same = end <= name ? null : currentProgram.getSymbolTable()
                            .getSymbols(new String(names, name, end - name, StandardCharsets.UTF_8));
                    while (same != null && same.hasNext()) {
                        Symbol symbol = same.next();
                        if (symbol.getAddress().isMemoryAddress() && !symbol.isExternal()) {
                            if (at != null && !at.equals(symbol.getAddress())) {
                                // Two variables have this name.
                                at = null;
                                break;
                            }
                            at = symbol.getAddress();
                        }
                    }
                    if (at == null) {
                        continue;
                    }
                } else {
                    try {
                        at = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value + moved);
                    } catch (ghidra.program.model.address.AddressOutOfBoundsException outside) {
                        continue;
                    }
                }
                MemoryBlock home = currentProgram.getMemory().getBlock(at);
                // A label shows that Ghidra put this symbol at the same place.
                if (home != null && at.add(size - 1).compareTo(home.getEnd()) <= 0
                        && currentProgram.getSymbolTable().hasSymbol(at)) {
                    sizes.merge(at, size, Math::max);
                }
            }
        }
        return sizes;
    }

    TreeMap<Address, Data> allGlobals;
    TreeMap<Address, Long> symbolLengths = new TreeMap<>();
    // The globals without a type that their symbol makes longer than what Ghidra has there.
    final TreeMap<Address, Long> extents = new TreeMap<>();

    /** Return the globals in the order of their addresses. */
    Collection<Data> globals() throws Exception {
        if (allGlobals == null) {
            TreeMap<Address, Data> all = new TreeMap<>();
            for (Data data : listing.getDefinedData(true)) {
                // An array of characters is a variable. A string without a type of its own is text of the code.
                if (!data.hasStringValue() || resolve(data.getDataType()) instanceof Array) {
                    all.put(data.getAddress(), data);
                }
            }
            symbolLengths = symbolSizes();
            for (Map.Entry<Address, Long> one : symbolLengths.entrySet()) {
                Data data = listing.getDataAt(one.getKey());
                if (data == null || data.getLength() > one.getValue()) {
                    continue;
                }
                boolean string = data.hasStringValue() && !(resolve(data.getDataType()) instanceof Array);
                if (string || data.getLength() < one.getValue() && (isUndefined(data.getDataType())
                        || isScalar(data.getDataType()) || flexible(data.getDataType()) != null)) {
                    all.put(one.getKey(), data);
                    extents.put(one.getKey(), one.getValue());
                }
            }
            Address longer = null;
            Address end = null;
            for (Data data : all.values()) {
                Address at = data.getAddress();
                if (longer != null && at.getAddressSpace().equals(longer.getAddressSpace()) && at.compareTo(end) <= 0) {
                    outer.put(at, longer);
                } else {
                    longer = at;
                    end = at.add(Math.max(1, extents.getOrDefault(at, (long) data.getLength())) - 1);
                }
            }
            allGlobals = all;
        }
        return allGlobals.values();
    }

    /** Return the array without a length at the end of a struct, or null. */
    static DataTypeComponent flexible(DataType type) {
        DataType t = resolve(type);
        DataTypeComponent last = null;
        if (t instanceof Structure) {
            for (DataTypeComponent c : ((Structure) t).getDefinedComponents()) {
                last = c;
            }
        }
        return last != null && last.getLength() == 0 && !last.isBitFieldComponent()
                && resolve(last.getDataType()) instanceof Array ? last : null;
    }

    /** Return the type of the array at the end of a global, with as many elements as the global has room for. */
    ArrayDataType tail(Data data) {
        DataTypeComponent last = flexible(data.getDataType());
        if (last == null) {
            return null;
        }
        Array array = (Array) resolve(last.getDataType());
        long count = (extent(data) - last.getOffset()) / Math.max(1, array.getElementLength());
        return count < 1 ? null : new ArrayDataType(array.getDataType(), (int) count, array.getElementLength());
    }

    static String name(DataTypeComponent c) {
        return c.getFieldName() == null ? c.getDefaultFieldName() : c.getFieldName();
    }

    /** Go through all fields of a global. */
    void walk(Data data, Leaves to) throws Exception {
        if (resolve(data.getDataType()).getLength() <= 0) {
            to.leaf("", 0, data.getLength(), data.getDataType(), null, 0, 1);
            return;
        }
        walk("", 0, data.getDataType(), null, to);
        ArrayDataType tail = tail(data);
        if (tail != null) {
            DataTypeComponent last = flexible(data.getDataType());
            walk(name(last), last.getOffset(), tail, null, to);
        }
    }

    static boolean isScalar(DataType type) {
        DataType t = resolve(type);
        return !(t instanceof Composite) && !(t instanceof Array);
    }

    long extent(Data data) {
        return extents.getOrDefault(data.getAddress(), (long) data.getLength());
    }

    // For each global that starts in a longer one: the longer one.
    final Map<Address, Address> outer = new HashMap<>();

    /** Return the longer global that has this one in it, or null. */
    Address inside(Data data) {
        return outer.get(data.getAddress());
    }

    // The last answer of plan(). The records of one global follow each other.
    Data planned;
    Plan plan;

    /** Say which records hold the fields of a global. It depends only on the saved program. */
    Plan plan(Data data) throws Exception {
        globals();
        if (planned == null || !planned.getAddress().equals(data.getAddress())) {
            plan = makePlan(data);
            planned = data;
        }
        return plan;
    }

    Plan makePlan(Data data) throws Exception {
        long length = extent(data);
        Plan plan = new Plan();
        Address at = data.getAddress();
        MemoryBlock block = currentProgram.getMemory().getBlock(at);
        DataType type = resolve(data.getDataType());
        plan.typed = !isUndefined(type);
        if (block == null || !block.isLoaded() || block.isOverlay() || block.isArtificial()
                || LOADER_BLOCKS.contains(block.getName()) || block.getName().startsWith(".note")
                || block.getName().startsWith(".rel")) {
            plan.without = "loader_table";
            return plan;
        }
        if (data.getLength() < type.getLength() || length > data.getLength() && tail(data) == null) {
            // The program or other data ends inside of it, or it is the first number of a longer global.
            plan.typed = false;
        }
        if (!plan.typed) {
            plan.fields = 0;
            for (long start = 0; start < length; start += CHUNK_BYTES) {
                plan.chunks.add(new Chunk(at, start, Math.min(length, start + CHUNK_BYTES)));
            }
            return plan;
        }
        long[] state = {0, 0, 0, 0};
        List<Long> cuts = new ArrayList<>();
        Set<String> union = new TreeSet<>();
        walk(data, new Leaves() {
            final List<long[]> arrays = new ArrayList<>();
            int inside;
            long bytes;

            public boolean enter(long offset, long length) { return true; }
            public int[] elements(String path, long offset, Array array) {
                boolean first = folds(block, array);
                boolean known = false;
                for (long[] one : arrays) {
                    known |= offset >= one[0] + one[1] && offset < one[2];
                }
                if (array.getNumElements() > LONG_ARRAY && !known
                        && resolve(array.getDataType()) instanceof Composite) {
                    // Every element has the same fields. In a later element this is known already.
                    arrays.add(new long[] {offset, array.getElementLength(), offset + array.getLength()});
                    Map<String, Object> item = new TreeMap<>();
                    item.put("path", path);
                    item.put("offset", offset);
                    item.put("element_length", array.getElementLength());
                    item.put("elements", array.getNumElements());
                    item.put("listed", first ? "first" : "all");
                    plan.longArrays.add(item);
                }
                return new int[] {0, first ? 1 : array.getNumElements()};
            }
            public void union(boolean begin) {
                inside += begin ? 1 : -1;
                if (inside == 0) {
                    union.clear();
                }
            }
            public void leaf(String path, long offset, int length, DataType t, DataTypeComponent c, long first,
                    long count) {
                int[] bits = c != null && c.isBitFieldComponent() ? bits(c) : null;
                offset += bits == null ? 0 : bits[0];
                length = bits == null ? length : bits[1];
                if (inside == 0 && offset >= state[2] && (state[1] >= CHUNK_FIELDS || bytes + length > 4 * CHUNK_BYTES
                        && state[1] > 0)) {
                    cuts.add(offset);
                    state[1] = 0;
                    bytes = 0;
                }
                state[2] = Math.max(state[2], offset + length);
                bytes += length;
                // Members of a union at the same place are one field.
                String place = offset + "/" + length + (bits == null ? "" : "." + bits[2] + "." + bits[3]);
                if (inside == 0 || union.add(place)) {
                    state[0]++;
                    state[1]++;
                }
            }
        });
        plan.fields = state[0];
        long start = 0;
        cuts.add(length);
        for (long end : cuts) {
            plan.chunks.add(new Chunk(at, start, end));
            start = end;
        }
        return plan;
    }

    /** List each struct and union in a type once for each place, with an array of them as one place. */
    static void structs(String path, long offset, DataType type, List<Object> dims, List<Object> to) {
        DataType t = resolve(type);
        if (t instanceof Array) {
            Array array = (Array) t;
            List<Object> more = new ArrayList<>(dims);
            more.add(List.of(array.getElementLength(), array.getNumElements()));
            DataType element = resolve(array.getDataType());
            if (element instanceof Array && !(resolve(((Array) element).getDataType()) instanceof Composite)) {
                // Rows of numbers. They have no struct, but an index can choose the row.
                Map<String, Object> item = new TreeMap<>();
                item.put("path", path + "[*]");
                item.put("offset", offset);
                item.put("length", element.getLength());
                item.put("type", element.getPathName());
                item.put("arrays", more);
                to.add(item);
            }
            structs(path + "[*]", offset, array.getDataType(), more, to);
        } else if (t instanceof Composite) {
            Map<String, Object> item = new TreeMap<>();
            item.put("path", path);
            item.put("offset", offset);
            item.put("length", t.getLength());
            item.put("type", t.getPathName());
            item.put("arrays", dims);
            to.add(item);
            for (DataTypeComponent c : ((Composite) t).getDefinedComponents()) {
                String name = name(c);
                if (!c.isBitFieldComponent() && c.getLength() > 0) {
                    structs(path.isEmpty() ? name : path + "." + name, offset + c.getOffset(), c.getDataType(), dims,
                            to);
                }
            }
        }
    }

    void header(Map<String, Object> r, Data d) throws Exception {
        Plan plan = plan(d);
        MemoryBlock block = currentProgram.getMemory().getBlock(d.getAddress());
        Map<String, Object> in = new TreeMap<>();
        in.put("name", block == null ? null : block.getName());
        in.put("initialized", block != null && block.isInitialized());
        in.put("write", block != null && block.isWrite());
        in.put("execute", block != null && block.isExecute());
        r.put("block", in);
        r.put("length", extent(d));
        Long symbolLength = symbolLengths.get(d.getAddress());
        r.put("symbol_length", symbolLength);
        r.put("length_from", extents.containsKey(d.getAddress()) ? "symbol" : "data");
        Address around = inside(d);
        r.put("inside", around == null ? null : "global:" + around);
        r.put("typed", plan.typed);
        r.put("leaf_count", plan.typed ? (Object) plan.fields : null);
        r.put("fields_left_out", plan.without);
        List<Object> structs = new ArrayList<>();
        if (plan.typed) {
            structs("", 0, d.getDataType(), List.of(), structs);
            if (tail(d) != null) {
                DataTypeComponent last = flexible(d.getDataType());
                structs(name(last), last.getOffset(), tail(d), List.of(), structs);
            }
        }
        r.put("structs", structs);
        r.put("long_arrays", plan.longArrays);
        List<Object> ids = new ArrayList<>();
        for (Chunk chunk : plan.chunks) {
            ids.add(chunk.id());
        }
        r.put("chunk_ids", ids);
        String digest = null;
        if (block != null && block.isInitialized() && plan.without == null) {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] bytes = new byte[1 << 16];
            long left = extent(d);
            Address from = d.getAddress();
            while (left > 0) {
                int count = currentProgram.getMemory().getBytes(from, bytes, 0, (int) Math.min(left, bytes.length));
                sha.update(bytes, 0, count);
                left -= count;
                from = left > 0 ? from.add(count) : from;
            }
            digest = hex(sha.digest());
        }
        r.put("bytes_sha256", digest);
    }

    void fields(Map<String, Object> r, Chunk chunk, TaskMonitor monitor) throws Exception {
        Data data = listing.getDataAt(chunk.address);
        MemoryBlock block = currentProgram.getMemory().getBlock(chunk.address);
        Plan plan = plan(data);
        r.put("global", "global:" + chunk.address);
        r.put("address", chunk.address.toString());
        Map<String, Object> range = new TreeMap<>();
        range.put("start", chunk.start);
        range.put("end", chunk.end);
        r.put("range", range);
        r.put("typed", plan.typed);
        LinkedHashMap<String, Map<String, Object>> rows = new LinkedHashMap<>();
        if (plan.typed) {
            walk(data, new Leaves() {
                int count;

                public boolean enter(long offset, long length) {
                    return offset < chunk.end && offset + length > chunk.start;
                }
                public void union(boolean begin) { }
                public int[] elements(String path, long offset, Array array) {
                    int size = Math.max(1, array.getElementLength());
                    int count = folds(block, array) ? 1 : array.getNumElements();
                    return new int[] {(int) Math.max(0, Math.min(count, (chunk.start - offset) / size)),
                        (int) Math.max(0, Math.min(count, (chunk.end - offset + size - 1) / size))};
                }
                public void leaf(String path, long offset, int length, DataType t, DataTypeComponent c, long first,
                        long number) throws Exception {
                    int[] bits = c != null && c.isBitFieldComponent() ? bits(c) : null;
                    offset += bits == null ? 0 : bits[0];
                    length = bits == null ? length : bits[1];
                    if (offset < chunk.start || offset >= chunk.end) {
                        return;
                    }
                    if (++count % 256 == 0) {
                        check(monitor);
                    }
                    String key = chunk.address + "+0x" + Long.toHexString(offset) + "/" + length
                            + (bits == null ? "" : "." + bits[2] + "." + bits[3]);
                    Map<String, Object> row = rows.computeIfAbsent(key, k -> new TreeMap<>());
                    row.put("key", key);
                    row.put("offset", offset);
                    row.put("length", length);
                    row.put("bit_offset", bits == null ? null : bits[2]);
                    row.put("bit_size", bits == null ? null : bits[3]);
                    Map<String, Object> view = new TreeMap<>();
                    DataType whole = resolve(t);
                    if (whole instanceof Array || isText(whole)) {
                        Map<String, Object> slice = new TreeMap<>();
                        slice.put("elements", isText(whole) ? length : number);
                        slice.put("element_length", isText(whole) ? 1 : ((Array) whole).getElementLength());
                        slice.put("first", first);
                        view.put("array", slice);
                    }
                    view.put("path", path);
                    view.put("type", t.getPathName());
                    view.put("type_class", fieldClass(t));
                    if (block.isInitialized()) {
                        view.put("value", value(chunk.address.add(offset), length, t, bits, number));
                    }
                    @SuppressWarnings("unchecked")
                    List<Object> views = (List<Object>) row.computeIfAbsent("views", k -> new ArrayList<Object>());
                    views.add(view);
                }
            });
        } else if (block.isInitialized()) {
            int length = (int) (chunk.end - chunk.start);
            byte[] bytes = new byte[length];
            Address from = chunk.address.add(chunk.start);
            int got = currentProgram.getMemory().getBytes(from, bytes);
            r.put("bytes_hex", hex(Arrays.copyOf(bytes, got)));
            // A number that is an address in the program is probably a pointer.
            List<Object> pointers = new ArrayList<>();
            int size = currentProgram.getDefaultPointerSize();
            for (int i = (int) (-chunk.start & (size - 1)); i + size <= got; i += size) {
                long value = number(bytes, i, size, false).longValue();
                Map<String, Object> target = pointer(value, false);
                if (target.containsKey("block") && (value < 0 || value >= LEAST_ADDRESS)) {
                    target.put("offset", chunk.start + i);
                    pointers.add(target);
                }
            }
            r.put("pointers", pointers);
        }
        r.put("rows", new ArrayList<>(rows.values()));

        List<Object> refs = new ArrayList<>();
        AddressSet set = new AddressSet(chunk.address.add(chunk.start), chunk.address.add(chunk.end - 1));
        AddressIterator places = currentProgram.getReferenceManager().getReferenceDestinationIterator(set, true);
        int count = 0;
        while (places.hasNext()) {
            Address to = places.next();
            // Ghidra keeps them in the order in which its analysis found them, which can differ from run to run.
            TreeMap<String, Object> uses = new TreeMap<>();
            for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(to)) {
                if (++count % 256 == 0) {
                    check(monitor);
                }
                Function from = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                Map<String, Object> use = new TreeMap<>();
                use.put("from", ref.getFromAddress().toString());
                use.put("offset", to.subtract(chunk.address));
                use.put("type", ref.getReferenceType().getName());
                use.put("function", from == null ? null : from.getEntryPoint().toString());
                use.put("function_name", from == null ? null : from.getName());
                uses.put(ref.getFromAddress() + "\t" + ref.getReferenceType().getName() + "\t" + uses.size(), use);
            }
            refs.addAll(uses.values());
        }
        r.put("references", refs);
    }

    static String fieldClass(DataType type) {
        DataType t = resolve(type);
        if (t instanceof BitFieldDataType) {
            return fieldClass(((BitFieldDataType) t).getBaseDataType());
        }
        if (isText(t)) {
            return "char[]";
        }
        if (t instanceof Array) {
            return isCharacter(resolve(((Array) t).getDataType())) ? "char[]" : "array";
        }
        if (t instanceof Pointer) {
            DataType to = resolve(((Pointer) t).getDataType());
            return to instanceof FunctionDefinition ? "fnptr" : to != null && isCharacter(to) ? "str" : "ptr";
        }
        if (t instanceof ghidra.program.model.data.Enum) return "enum";
        if (t instanceof BooleanDataType) return "bool";
        if (t instanceof AbstractFloatDataType) return "f" + 8 * t.getLength();
        if (Undefined.isUndefined(t) || t instanceof DefaultDataType) return "undefined" + t.getLength();
        if (t instanceof AbstractIntegerDataType) {
            return (((AbstractIntegerDataType) t).isSigned() ? "s" : "u") + 8 * t.getLength();
        }
        return "other";
    }

    BigInteger number(byte[] bytes, int from, int size, boolean signed) {
        byte[] big = new byte[size];
        boolean reverse = !currentProgram.getMemory().isBigEndian();
        for (int i = 0; i < size; i++) {
            big[reverse ? size - 1 - i : i] = bytes[from + i];
        }
        return signed ? new BigInteger(big) : new BigInteger(1, big);
    }

    Object value(Address at, int length, DataType type, int[] bits, long elements) throws Exception {
        byte[] bytes = new byte[length];
        if (currentProgram.getMemory().getBytes(at, bytes) != length) {
            return null;
        }
        DataType t = resolve(type);
        if (bits != null) {
            DataType base = resolve(((BitFieldDataType) t).getBaseDataType());
            BigInteger mask = BigInteger.ONE.shiftLeft(bits[3]).subtract(BigInteger.ONE);
            BigInteger raw = number(bytes, 0, length, false).shiftRight(bits[2]).and(mask);
            boolean signed = base instanceof AbstractIntegerDataType && ((AbstractIntegerDataType) base).isSigned();
            if (signed && raw.testBit(bits[3] - 1)) {
                raw = raw.subtract(mask).subtract(BigInteger.ONE);
            }
            return new Raw(raw.toString());
        }
        if (isText(t) || t instanceof Array && isCharacter(resolve(((Array) t).getDataType()))) {
            int end = 0;
            while (end < bytes.length && bytes[end] != 0) {
                end++;
            }
            Map<String, Object> text = new TreeMap<>();
            text.put("text", new String(bytes, 0, end, StandardCharsets.UTF_8));
            text.put("hex", hex(bytes));
            return text;
        }
        if (t instanceof Array) {
            DataType element = resolve(((Array) t).getDataType());
            int size = ((Array) t).getElementLength();
            if (size == 1 && !(element instanceof ghidra.program.model.data.Enum)) {
                return hex(bytes);
            }
            List<Object> values = new ArrayList<>();
            for (int i = 0; i < elements; i++) {
                values.add(scalar(bytes, i * size, size, element));
            }
            return values;
        }
        return scalar(bytes, 0, length, t);
    }

    Object scalar(byte[] bytes, int from, int size, DataType t) {
        if (t instanceof Pointer) {
            return pointer(number(bytes, from, size, false).longValue(), fieldClass(t).equals("str"));
        }
        if (t instanceof ghidra.program.model.data.Enum) {
            ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) t;
            long number = number(bytes, from, size, e.isSigned()).longValue();
            Map<String, Object> item = new TreeMap<>();
            item.put("value", number);
            item.put("name", e.getName(number));
            return item;
        }
        if (t instanceof AbstractFloatDataType && (size == 4 || size == 8)) {
            long raw = number(bytes, from, size, false).longValue();
            double number = size == 4 ? Float.intBitsToFloat((int) raw) : Double.longBitsToDouble(raw);
            return Double.isFinite(number) ? (Object) number : String.valueOf(number);
        }
        if (t instanceof BooleanDataType || t instanceof AbstractIntegerDataType || Undefined.isUndefined(t)
                || t instanceof DefaultDataType) {
            boolean signed = t instanceof AbstractIntegerDataType && ((AbstractIntegerDataType) t).isSigned();
            return new Raw(number(bytes, from, size, signed).toString());
        }
        return hex(Arrays.copyOfRange(bytes, from, from + size));
    }

    /** Return the function at an address. The lowest bit of an Arm or MIPS pointer can choose the instruction set. */
    Function function(Address at) {
        Function f = currentProgram.getFunctionManager().getFunctionAt(at);
        String processor = currentProgram.getLanguage().getProcessor().toString();
        if (f == null && (at.getOffset() & 1) == 1 && Set.of("ARM", "MIPS").contains(processor.toUpperCase())) {
            f = currentProgram.getFunctionManager().getFunctionAt(at.subtract(1));
        }
        return f;
    }

    /** Return the text that ends with a zero byte at an address, or null if this is not text. */
    String text(Address at) {
        byte[] bytes = new byte[4096];
        int got;
        try {
            got = currentProgram.getMemory().getBytes(at, bytes);
        } catch (ghidra.program.model.mem.MemoryAccessException none) {
            return null;
        }
        int end = 0;
        while (end < got && bytes[end] != 0) {
            if ((bytes[end] & 0xff) < 32 && !(bytes[end] >= 7 && bytes[end] <= 13) && bytes[end] != 27) {
                return null;
            }
            end++;
        }
        if (end == got) {
            return null;
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes, 0, end)).toString();
        } catch (java.nio.charset.CharacterCodingException other) {
            return null;
        }
    }

    /** Return a pointer with what it points to, if that is in the program. */
    Map<String, Object> pointer(long number, boolean text) {
        Map<String, Object> item = new TreeMap<>();
        Address to;
        try {
            to = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(number);
        } catch (ghidra.program.model.address.AddressOutOfBoundsException outside) {
            item.put("address", Long.toHexString(number));
            return item;
        }
        item.put("address", to.toString());
        MemoryBlock block = number == 0 ? null : currentProgram.getMemory().getBlock(to);
        if (block == null || !block.isLoaded()) {
            return item;
        }
        item.put("block", block.getName());
        Function f = function(to);
        if (f != null) {
            item.put("function", f.getName());
            if (!f.getEntryPoint().equals(to)) {
                item.put("function_address", f.getEntryPoint().toString());
            }
            return item;
        }
        if (text) {
            // Ghidra does not make a string of each short one.
            String found = text(to);
            if (found != null) {
                item.put("string", found);
                return item;
            }
        }
        Data data = listing.getDefinedDataContaining(to);
        if (data == null) {
            return item;
        }
        long offset = to.subtract(data.getAddress());
        Object string = data.hasStringValue() ? data.getValue() : null;
        if (string != null) {
            String all = String.valueOf(string);
            // The compiler can store a string as the end of a longer one.
            if (offset == 0 || data.getDataType().getName().equals("string") && offset <= all.length()) {
                item.put("string", all.substring((int) offset));
            }
            return item;
        }
        Symbol symbol = data.getPrimarySymbol();
        item.put("object", symbol == null ? data.getAddress().toString() : symbol.getName(true));
        item.put("object_address", data.getAddress().toString());
        if (offset != 0) {
            item.put("object_offset", offset);
        }
        return item;
    }

    // ---- What a function does with memory -------------------------------------------------------

    /** A place that a value can point at: an offset from a base. */
    static final class Place {
        final String base;
        final Object of;
        final long offset;
        // The bytes between the elements that an index or a loop can choose. Empty if there is none.
        final Set<Long> steps;
        // The struct that the program says is there, and where it starts, counted from the base.
        final DataType type;
        final long typeOffset;
        // The offset that the index counts from, or without an index the offset that this place was made with.
        // The compiler and the decompiler can add a constant to the index, so the sum can be in another object.
        final long anchor;
        // True if a loop moves the pointer itself.
        boolean loop;
        // For a list: where the next address is, counted from this one, and what is added to it. And the offset of
        // this address, before something was added for a read or write.
        // True if the offset is the one of the first turn of a loop. Then it is in the right object itself.
        boolean exact;
        // True if the address was rounded down. It can be a few bytes lower than the offset says.
        boolean rounded;
        Set<List<Long>> next = Set.of();
        long nextAt;

        Place(String base, Object of, long offset, Set<Long> steps, DataType type, long typeOffset, long anchor) {
            this.base = base; this.of = of; this.offset = offset; this.steps = steps;
            this.type = type; this.typeOffset = typeOffset; this.anchor = anchor;
        }

        static Place at(String base, Object of, long offset) {
            return new Place(base, of, offset, Set.of(), null, 0, offset);
        }

        Place move(long by, Set<Long> more) {
            Set<Long> all = steps;
            if (!more.isEmpty()) {
                all = new TreeSet<>(steps);
                all.addAll(more);
            }
            return like(new Place(base, of, offset + by, all, type, typeOffset,
                    exact ? offset + by : steps.isEmpty() && !more.isEmpty() ? offset : anchor));
        }

        /** The ways to the next address, for an address that is this many bytes further on. */
        Set<List<Long>> links(long by) {
            Set<List<Long>> all = new LinkedHashSet<>();
            next.forEach(link -> all.add(List.of(link.get(0) - by, link.get(1) + by)));
            return all;
        }

        Place like(Place made) {
            made.loop = loop;
            made.exact = exact;
            made.rounded = rounded;
            made.next = next;
            made.nextAt = nextAt;
            return made;
        }

        Place typed(DataType t) {
            return t == null || type != null ? this
                    : like(new Place(base, of, offset, steps, t, offset, anchor));
        }

        String key() {
            return key(true);
        }

        /** The same with or without the call that returned it. Two calls of one function return the same kind of thing. */
        String key(boolean calls) {
            String what = of instanceof Place ? ((Place) of).key(calls)
                    : base.equals("result") && !calls ? String.valueOf(((Object[]) of)[0]) : of instanceof Object[] ? Arrays.toString((Object[]) of) : String.valueOf(of);
            return base + "\t" + what + "\t" + offset + "\t"
                    + steps + (next.isEmpty() ? "" : "\t" + next + nextAt);
        }

        /** Add the offset, and what an index does to it, to a record. */
        Map<String, Object> position(Map<String, Object> item) {
            item.put("offset", offset);
            item.put("steps", steps);
            item.put("anchor", anchor);
            item.put("loop", loop);
            if (exact) {
                item.put("exact", true);
            }
            return item;
        }

        Map<String, Object> record() {
            Map<String, Object> item = new TreeMap<>();
            item.put("kind", base);
            if (base.equals("parameter")) item.put("index", of);
            if (base.equals("result")) {
                item.put("function", ((Object[]) of)[0]);
                item.put("call", ((Object[]) of)[1].toString());
            }
            if (base.equals("loaded") && of != null) {
                item.put("from", ((Place) of).position(((Place) of).record()));
            }
            if (type != null && !base.equals("global")) {
                item.put("type", type.getPathName());
                item.put("type_offset", typeOffset);
            }
            if (!next.isEmpty()) {
                item.put("next", Map.of("at", nextAt, "links", next));
            }
            return item;
        }
    }

    /** Return what a function does with memory. A fault in this part does not lose the rest of the record. */
    Map<String, Object> memory(HighFunction high, TaskMonitor monitor) throws CancelledException {
        if (!high.getPcodeOps().hasNext()) {
            // The try without the syntax tree still has an object for it, with nothing inside.
            return Map.of("status", "no_syntax_tree", "accesses", List.of(), "addresses", List.of());
        }
        try {
            return new Memory(high, monitor).record();
        } catch (RuntimeException fault) {
            println("no memory part for " + high.getFunction().getEntryPoint() + ": " + fault);
            return Map.of("status", "error", "accesses", List.of(), "addresses", List.of());
        }
    }

    // As in elf_symbols.py, without the sections that only the loader reads.
    private static final String CONSTANTS = "\\.(rodata1?(\\..+)?|eh_frame(_hdr)?|gcc_except_table(\\..+)?)";
    /** The blocks that can be executed, by their start, and whether they are sections of constants without code. */
    private final Map<Address, Boolean> noCode = new java.util.concurrent.ConcurrentHashMap<>();

    /** Every read and write through a base that is not the function's own frame, and every address handed on. */
    final class Memory {
        static final int PLACES = 32;
        static final int DEPTH = 400;
        // The most work for one value. A loop with many pointers in it can need far more than this.
        static final long STEPS = 50_000;
        static final long ALL_STEPS = 20_000_000;
        List<Reference> referred;
        // The numbers that the decompiler gives builtin_memcpy and builtin_strncpy. The length is in bytes.
        static final Set<Long> COPIES = Set.of(0x10000003L, 0x10000004L);
        // The most bytes that one instruction writes.
        static final int WIDEST = 64;
        // How far before a place without a type its struct can start.
        static final int NEAR = 4096;
        final HighFunction high;
        final TaskMonitor monitor;
        final Map<Varnode, List<Place>> known = new HashMap<>();
        final Set<Varnode> open = new HashSet<>();
        final LinkedHashMap<String, Map<String, Object>> accesses = new LinkedHashMap<>();
        final LinkedHashMap<String, Map<String, Object>> addresses = new LinkedHashMap<>();
        final int pointerSize = currentProgram.getDefaultPointerSize();
        final Varnode stackPointer;
        long steps;
        long unknown;
        long spent;
        // True if the value at hand needed too much work, and if any value did.
        boolean over;
        boolean cut;
        // True if the pointer at hand can have a place that is not known.
        boolean others;
        // The arguments that get an address that is not in a global, or that is not known.
        final Set<List<Object>> openArguments = new LinkedHashSet<>();
        boolean openResult;
        // The first value of the loops in the index at hand.
        long begin;
        boolean exact;
        final Map<Long, Object> tables = new TreeMap<>();
        // Uses of the function's own frame, by the row with its place there. Few of them are kept: see frame().
        final List<Map.Entry<Map<String, Object>, Place>> framed = new ArrayList<>();
        final Map<Object, List<PcodeOp>> blocks = new HashMap<>();

        Memory(HighFunction high, TaskMonitor monitor) {
            this.high = high;
            this.monitor = monitor;
            ghidra.program.model.lang.Register register = currentProgram.getCompilerSpec().getStackPointer();
            stackPointer = register == null ? null : new Varnode(register.getAddress(), register.getMinimumByteSize());
        }

        Map<String, Object> record() throws CancelledException {
            Iterator<PcodeOpAST> all = high.getPcodeOps();
            while (all.hasNext()) {
                PcodeOp op = all.next();
                if (++steps % 256 == 0) {
                    check(monitor);
                }
                operation(op);
            }
            frame();
            Map<String, Object> r = new TreeMap<>();
            r.put("status", cut ? "partial" : "complete");
            r.put("accesses", new ArrayList<>(accesses.values()));
            r.put("addresses", new ArrayList<>(addresses.values()));
            r.put("unknown_bases", unknown);
            r.put("open_arguments", new ArrayList<>(openArguments));
            r.put("open_result", openResult);
            r.put("tables", new ArrayList<>(tables.values()));
            return r;
        }

        /**
         * Keep the uses of a struct in the function's frame if the function saves its address, as main does with the
         * settings of a program. Others can then reach it through that pointer. The offset counts from the saved address.
         */
        void frame() {
            TreeMap<Long, Long> structs = new TreeMap<>();
            for (Map.Entry<Map<String, Object>, Place> one : framed) {
                if (one.getKey().get("to") instanceof List && !((List<?>) one.getKey().get("to")).isEmpty()
                        && one.getValue().steps.isEmpty()) {
                    structs.put(one.getValue().offset, Long.MAX_VALUE);
                }
            }
            if (structs.isEmpty()) {
                return;
            }
            Iterator<ghidra.program.model.pcode.HighSymbol> symbols = high.getLocalSymbolMap().getSymbols();
            while (symbols.hasNext()) {
                ghidra.program.model.pcode.HighSymbol symbol = symbols.next();
                DataType t = plain(symbol.getDataType());
                // Ghidra guesses the type of a single value. Only one that the program or a person gave says how long it is.
                if (!symbol.getStorage().isStackStorage()
                        || !(t instanceof Composite || t instanceof Array) && !symbol.isTypeLocked()) {
                    continue;
                }
                long start = symbol.getStorage().getStackOffset();
                for (long at : structs.subMap(start, start + Math.max(1, t.getLength())).keySet()) {
                    structs.put(at, start + end(t, at - start));
                }
            }
            for (Map.Entry<Map<String, Object>, Place> one : framed) {
                Place p = one.getValue();
                boolean direct = one.getKey().remove("direct") != null;
                // One struct can be in another one whose address is saved too. Each use then counts for both.
                int near = 0;
                for (Map.Entry<Long, Long> struct : structs.headMap(p.offset, true).descendingMap().entrySet()) {
                    boolean open = struct.getValue() == Long.MAX_VALUE;
                    if (p.offset >= struct.getValue() || direct && open) {
                        // Another variable, or perhaps another one: without a type nothing says where the struct ends.
                        continue;
                    }
                    if (++near > 8) {
                        break;
                    }
                    long from = struct.getKey();
                    Map<String, Object> row = new TreeMap<>(one.getKey());
                    row.put("base", Map.of("kind", "stack", "start", from));
                    row.put("offset", p.offset - from);
                    row.put("anchor", (p.steps.isEmpty() ? p.offset : p.anchor) - from);
                    String key = from + "\t" + row.get("instruction") + "\t" + p.key() + "\t" + row.get("width")
                            + row.get("kind") + row.get("use") + row.get("argument") + row.get("to");
                    (row.containsKey("use") ? addresses : accesses).putIfAbsent(key, row);
                    if (open || "stored".equals(row.get("use"))) {
                        // Where the address is saved says what this struct is, and not the one around it.
                        break;
                    }
                }
            }
        }

        DataType plain(DataType t) {
            return t instanceof TypeDef ? ((TypeDef) t).getBaseDataType() : t;
        }

        /** Return where the struct or the array ends that starts at this offset in a type, or that has it as an element. */
        long end(DataType t, long at) {
            long start = 0;
            while (at > start) {
                if (t instanceof Array) {
                    return start + t.getLength();
                }
                DataTypeComponent part = t instanceof Structure
                        ? ((Structure) t).getComponentContaining((int) (at - start)) : null;
                if (part == null) {
                    break;
                }
                start += part.getOffset();
                t = plain(part.getDataType());
            }
            return start + Math.max(1, t.getLength());
        }

        /** A read or write of a local variable by its name. */
        void local(PcodeOp op, Varnode v, String kind) {
            if (v != null && v.getAddress().isStackAddress()) {
                Place p = Place.at("stack", null, v.getOffset());
                Map<String, Object> row = new TreeMap<>();
                row.put("instruction", op.getSeqnum().getTarget().toString());
                row.put("width", v.getSize());
                row.put("kind", kind);
                row.put("certain", true);
                row.put("others", false);
                row.put("direct", true);
                p.position(row);
                framed.add(new java.util.AbstractMap.SimpleEntry<>(row, p));
            }
        }

        void operation(PcodeOp op) throws CancelledException {
            int code = op.getOpcode();
            Varnode out = op.getOutput();
            boolean joins = code == PcodeOp.INDIRECT || code == PcodeOp.MULTIEQUAL;
            if (code == PcodeOp.COPY && global(out) && global(op.getInput(0))
                    && out.getAddress().equals(op.getInput(0).getAddress())) {
                // The decompiler adds these where a function returns. They change nothing.
                return;
            }
            if (code == PcodeOp.PIECE && within(op.getInput(0), out) && within(op.getInput(1), out)
                    || code == PcodeOp.SUBPIECE && within(out, op.getInput(0))) {
                // The parts of one variable, as one value or apart. The parts have their own reads and writes.
                return;
            }
            for (int i = 0; i < op.getNumInputs(); i++) {
                Varnode in = op.getInput(i);
                if (i == 0 && (code == PcodeOp.CALL || code == PcodeOp.BRANCH || code == PcodeOp.CBRANCH)
                        || i == 1 && code == PcodeOp.INDIRECT || in.isConstant()) {
                    continue;
                }
                if (joins) {
                    if (out != null && out.getAddress().isStackAddress() && !in.getAddress().equals(out.getAddress())) {
                        local(in.getDef() == null ? op : in.getDef(), out, "write");
                    }
                    if (global(out) && !(global(in) && in.getAddress().equals(out.getAddress()))) {
                        // The value of the global from here on: this is where the decompiler put the write.
                        write(in.getDef() == null ? op : in.getDef(), out, in);
                    }
                } else if (!global(in)) {
                    local(op, in, "read");
                } else {
                    Place place = Place.at("global", null, in.getOffset());
                    // The decompiler adds reads whose value only goes back to where it is, as it adds such writes.
                    Boolean certain = returns(op, in) ? instructed(in, false) : Boolean.TRUE;
                    if (certain != null) {
                        access(op, place, in.getSize(), "read", certain, null,
                                used(op, in, new Spot(List.of(place), null, op, in), 0));
                    }
                }
            }
            if (!joins && out != null && out.getAddress().isStackAddress() && out.getSize() == pointerSize
                    && Set.of("global", "number").contains(places(out, 0).get(0).base)) {
                // An address in a local variable or a local struct.
                handed(op, out, "stored", null, 0, List.of());
            }
            if (!joins) {
                local(op, out, "write");
            }
            if (!joins && global(out)) {
                write(op, out, code == PcodeOp.COPY || code == PcodeOp.CAST ? op.getInput(0) : out);
            }
            switch (code) {
                case PcodeOp.LOAD:
                    through(op, op.getInput(1), out.getSize(), "read", null,
                            used(out, new Spot(places(op.getInput(1), 0), op.getInput(1), op, out), 0));
                    break;
                case PcodeOp.STORE:
                    through(op, op.getInput(1), op.getInput(2).getSize(), "write", op.getInput(2),
                            changed(op.getInput(2), new Spot(places(op.getInput(1), 0), op.getInput(1), op, null), 0));
                    handed(op, op.getInput(2), "stored", null, 0, places(op.getInput(1), 0));
                    break;
                case PcodeOp.CALL:
                case PcodeOp.CALLIND: {
                    String callee = code == PcodeOp.CALL ? op.getInput(0).getAddress().toString() : null;
                    for (int i = 1; i < op.getNumInputs(); i++) {
                        handed(op, op.getInput(i), "passed", callee, i - 1, null);
                    }
                    break;
                }
                case PcodeOp.CALLOTHER:
                    // An instruction that Ghidra has no exact meaning for, or its own name for several that copy a fixed text.
                    boolean copies = COPIES.contains(op.getInput(0).getOffset()) && op.getNumInputs() == 4
                            && op.getInput(3).isConstant() && op.getInput(3).getOffset() > 0;
                    if (copies) {
                        through(op, op.getInput(1), (int) Math.min(op.getInput(3).getOffset(), 1 << 20), "write", null, -1L);
                    }
                    for (int i = copies ? 2 : 1; i < op.getNumInputs(); i++) {
                        handed(op, op.getInput(i), "passed", null, i - 1, null);
                    }
                    break;
                case PcodeOp.RETURN:
                    if (op.getNumInputs() > 1) {
                        handed(op, op.getInput(1), "returned", null, 0, null);
                    }
                    break;
                default:
            }
        }

        /**
         * Whether an instruction of this function writes to this part of a global, or reads it: true, false if the
         * function only has an address in the global, through which it can do that, and null if it has neither.
         */
        Boolean instructed(Varnode to, boolean write) {
            Address first = to.getAddress(), last = first.add(to.getSize() - 1);
            Data around = currentProgram.getListing().getDefinedDataContaining(first);
            boolean held = false, typed = around != null && !Undefined.isUndefined(around.getDataType());
            for (Reference ref : references()) {
                Address place = ref.getToAddress();
                if (!place.getAddressSpace().equals(first.getAddressSpace()) || place.compareTo(last) > 0
                        && (around == null || !around.contains(place))) {
                    continue;
                }
                if (write ? ref.getReferenceType().isWrite() : ref.getReferenceType().isRead()) {
                    if (place.compareTo(last) <= 0 && (place.compareTo(first) >= 0
                            || first.subtract(place) < WIDEST && reaches(ref.getFromAddress(), first, write))) {
                        return true;
                    }
                } else if (!ref.getReferenceType().isRead() && !ref.getReferenceType().isWrite()) {
                    // Without a type, an address a little below can be the start of the struct.
                    held |= around != null && around.contains(place) || place.compareTo(last) <= 0
                            && (place.compareTo(first) >= 0 || !typed && first.subtract(place) < NEAR);
                }
            }
            return held ? false : null;
        }

        /** The references of this function's instructions to memory. */
        List<Reference> references() {
            if (referred == null) {
                referred = new ArrayList<>();
                ghidra.program.model.symbol.ReferenceManager all = currentProgram.getReferenceManager();
                for (Address from : all.getReferenceSourceIterator(high.getFunction().getBody(), true)) {
                    for (Reference ref : all.getReferencesFrom(from)) {
                        if (ref.isMemoryReference() && !ref.getReferenceType().isFlow()) {
                            referred.add(ref);
                        }
                    }
                }
            }
            return referred;
        }

        /** True if a wide store, or a wide load, that starts before this address reaches it. */
        boolean reaches(Address from, Address to, boolean write) {
            Instruction one = currentProgram.getListing().getInstructionContaining(from);
            for (PcodeOp op : one == null ? new PcodeOp[0] : one.getPcode()) {
                if (!write) {
                    for (Varnode in : op.getInputs()) {
                        if (in.getAddress().getAddressSpace().equals(to.getAddressSpace()) && in.contains(to)) {
                            return true;
                        }
                    }
                    if (op.getOpcode() == PcodeOp.LOAD && op.getInput(1).isConstant()) {
                        long at = to.getOffset() - op.getInput(1).getOffset();
                        if (at >= 0 && at < op.getOutput().getSize()) {
                            return true;
                        }
                    }
                    continue;
                }
                Varnode out = op.getOutput();
                if (out != null && out.getAddress().getAddressSpace().equals(to.getAddressSpace()) && out.contains(to)) {
                    return true;
                }
                if (op.getOpcode() == PcodeOp.STORE && op.getInput(1).isConstant()) {
                    long at = to.getOffset() - op.getInput(1).getOffset();
                    if (at >= 0 && at < op.getInput(2).getSize()) {
                        return true;
                    }
                }
            }
            return false;
        }

        /**
         * True if this value, which a global gets, can be another one than it already has.
         * The decompiler often copies the global before a join and joins the copies again. The program writes nothing there.
         */
        boolean changes(Varnode value, Varnode to) throws CancelledException {
            Set<Varnode> seen = new HashSet<>(List.of(value));
            java.util.ArrayDeque<Varnode> queue = new java.util.ArrayDeque<>(seen);
            while (!queue.isEmpty()) {
                Varnode v = queue.remove();
                if (++steps % 256 == 0) {
                    check(monitor);
                }
                if (global(v) && v.getAddress().equals(to.getAddress())) {
                    continue;
                }
                PcodeOp op = v.getDef();
                int code = op == null ? -1 : op.getOpcode();
                // A call can fill a variable in the frame, but not a copy that the decompiler made for itself.
                boolean kept = code == PcodeOp.INDIRECT && !v.getAddress().isStackAddress();
                if (code != PcodeOp.COPY && code != PcodeOp.CAST && code != PcodeOp.MULTIEQUAL && !kept) {
                    return true;
                }
                for (int i = 0; i < (kept ? 1 : op.getNumInputs()); i++) {
                    if (seen.add(op.getInput(i))) {
                        queue.add(op.getInput(i));
                    }
                }
            }
            return false;
        }

        /** True if all that this operation does with the value of a global is to give it back to the global, the other side of changes(). */
        boolean returns(PcodeOp by, Varnode from) throws CancelledException {
            Set<Varnode> seen = new HashSet<>();
            java.util.ArrayDeque<PcodeOp> queue = new java.util.ArrayDeque<>(List.of(by));
            boolean back = false;
            while (!queue.isEmpty()) {
                PcodeOp op = queue.remove();
                if (++steps % 256 == 0) {
                    check(monitor);
                }
                int code = op.getOpcode();
                Varnode out = op.getOutput();
                boolean kept = code == PcodeOp.INDIRECT && !out.getAddress().isStackAddress();
                if (code != PcodeOp.COPY && code != PcodeOp.CAST && code != PcodeOp.MULTIEQUAL && !kept) {
                    return false;
                }
                if (global(out)) {
                    if (!out.getAddress().equals(from.getAddress()) || out.getSize() != from.getSize()) {
                        return false;
                    }
                    // What is done with the global from here on is a read of its own.
                    back = true;
                } else if (seen.add(out)) {
                    out.getDescendants().forEachRemaining(queue::add);
                }
            }
            return back;
        }

        /** True if one part of the program's memory, or of the function's frame, is inside of another. */
        boolean within(Varnode part, Varnode whole) {
            return (global(part) && global(whole) || part != null && whole != null
                    && part.getAddress().isStackAddress() && whole.getAddress().isStackAddress()) && part.getOffset() >= whole.getOffset()
                    && part.getOffset() + part.getSize() <= whole.getOffset() + whole.getSize();
        }

        boolean global(Varnode v) {
            return v != null && v.isAddress() && v.getAddress().getAddressSpace()
                    .equals(currentProgram.getAddressFactory().getDefaultAddressSpace());
        }

        void write(PcodeOp op, Varnode to, Varnode value) throws CancelledException {
            // A copy that comes back is no write, unless the program does it, as in old = g; f(); g = old;
            Boolean certain = value == to || changes(value, to) ? Boolean.TRUE : instructed(to, true);
            if (certain == null) {
                return;
            }
            Place place = Place.at("global", null, to.getOffset());
            access(op, place, to.getSize(), "write", certain, value,
                    changed(value, new Spot(List.of(place), null, op, null), 0));
            handed(op, value, "stored", null, 0, List.of(place));
        }

        void through(PcodeOp op, Varnode pointer, int width, String kind, Varnode value, long bits)
                throws CancelledException {
            List<Place> places = places(pointer, 0);
            others = open(places);
            for (Place p : places) {
                access(op, p, width, kind, single(places), value, bits);
            }
            others = false;
        }

        /** True if all of these places are the same thing. */
        boolean single(List<Place> places) {
            for (Place p : places) {
                if (!p.key(false).equals(places.get(0).key(false))) {
                    return false;
                }
            }
            return true;
        }

        /** True if a pointer can have a place that is not known, or one that is not in a global. */
        boolean open(List<Place> places) {
            for (Place p : places) {
                if (Set.of("unknown", "computed", "stack", "loop", "next").contains(p.base)) {
                    return true;
                }
            }
            return false;
        }

        /** Read a table of pointers where Ghidra has no array, such as the one that a compiler makes of a switch. */
        void table(Place p) {
            long step = Collections.min(p.steps);
            ghidra.program.model.address.AddressSpace space = currentProgram.getAddressFactory()
                    .getDefaultAddressSpace();
            if (step < pointerSize || step > 64 || tables.containsKey(p.offset) || !inData(p.offset)) {
                return;
            }
            Data data = currentProgram.getListing().getDefinedDataContaining(space.getAddress(p.offset));
            if (data != null && data.getLength() > step) {
                return;
            }
            List<Object> found = new ArrayList<>();
            int length = 0;
            try {
                for (int i = 0; i < 1024; i++) {
                    Address at = space.getAddress(p.offset + i * step);
                    long to = pointerSize == 8 ? currentProgram.getMemory().getLong(at)
                            : pointerSize == 4 ? currentProgram.getMemory().getInt(at) & 0xffffffffL : 0;
                    // After an empty place, the table goes on only to the next thing that the program names.
                    boolean named = i > 0 && (to == 0 || found.size() > length) && currentProgram.getSymbolTable().hasSymbol(at);
                    if (named || to != 0 && !inData(to) && !isFunction(to)) {
                        break;
                    }
                    found.add(new Raw(Long.toUnsignedString(to)));
                    length = to == 0 ? length : found.size();
                }
            } catch (ghidra.program.model.mem.MemoryAccessException
                    | ghidra.program.model.address.AddressOutOfBoundsException end) {
                // The table ends with the memory.
            }
            if (length > 0) {
                tables.put(p.offset, Map.of("offset", p.offset, "step", step, "values",
                        new ArrayList<>(found.subList(0, length))));
            }
        }

        void access(PcodeOp op, Place p, int width, String kind, boolean certain, Varnode value, long bits) {
            if (p.base.equals("number") && inData(p.offset)) {
                p = p.like(new Place("global", null, p.offset, p.steps, null, 0, p.anchor));
            }
            if (p.base.equals("number")) {
                return;
            }
            if (Set.of("unknown", "loop", "next").contains(p.base)) {
                unknown++;
                return;
            }
            Map<String, Object> row = new TreeMap<>();
            if (width <= 8 && (bits & all(width)) != all(width)) {
                row.put("bits", Long.toHexString(bits & all(width)));
            }
            String site = op.getSeqnum().getTarget().toString();
            row.put("instruction", site);
            row.put("base", p.base.equals("stack") ? null : p.record());
            p.position(row);
            row.put("width", width);
            row.put("kind", kind);
            row.put("certain", certain && !p.rounded);
            row.put("others", others);
            if (kind.equals("read") && width == pointerSize && p.base.equals("global") && !p.steps.isEmpty()) {
                table(p);
            }
            if (value != null && value.isConstant()) {
                row.put("stored_value", new Raw(Long.toUnsignedString(value.getOffset())));
            }
            if (p.base.equals("stack")) {
                framed.add(new java.util.AbstractMap.SimpleEntry<>(row, p));
                return;
            }
            accesses.putIfAbsent(site + "\t" + p.key() + "\t" + width + "\t" + kind + "\t" + p.steps
                    + "\t" + row.get("bits"), row);
        }

        void handed(PcodeOp op, Varnode value, String use, String callee, int argument, List<Place> to)
                throws CancelledException {
            if (value.getSize() != pointerSize) {
                return;
            }
            List<Place> places = places(value, 0);
            if (open(places)) {
                if (use.equals("passed") && callee != null) {
                    openArguments.add(List.of(callee, argument));
                }
                openResult |= use.equals("returned");
            }
            for (Place p : places) {
                boolean number = p.base.equals("number");
                DataType at = pointed(value);
                if (number && !inData(p.offset) && !isFunction(p.offset)
                        || Set.of("unknown", "computed", "loop", "next").contains(p.base) && struct(value) == null) {
                    continue;
                }
                Map<String, Object> row = new TreeMap<>();
                row.put("instruction", op.getSeqnum().getTarget().toString());
                row.put("use", use);
                row.put("base", number ? Map.of("kind", "global") : p.base.equals("stack") ? null : p.record());
                p.position(row);
                row.put("certain", single(places) && !p.rounded);
                row.put("others", open(places));
                row.put("points_to", at == null ? null : type(at));
                if (use.equals("passed")) {
                    row.put("callee", callee);
                    row.put("argument", argument);
                    Map<String, Object> constants = new TreeMap<>();
                    for (int i = 1; i < op.getNumInputs(); i++) {
                        if (op.getInput(i).isConstant()) {
                            constants.put(String.valueOf(i - 1),
                                    new Raw(Long.toUnsignedString(op.getInput(i).getOffset())));
                        }
                    }
                    row.put("constant_arguments", constants);
                }
                if (to != null) {
                    List<Object> stored = new ArrayList<>();
                    for (Place one : to) {
                        if (!one.base.equals("stack") && !one.base.equals("unknown") && !one.base.equals("number")) {
                            stored.add(one.position(one.record()));
                        }
                    }
                    row.put("to", stored);
                }
                if (p.base.equals("stack")) {
                    framed.add(new java.util.AbstractMap.SimpleEntry<>(row, p));
                    continue;
                }
                addresses.putIfAbsent(row.get("instruction") + "\t" + p.key() + "\t" + p.steps + "\t" + use + "\t"
                        + argument + "\t" + row.get("to"), row);
            }
        }

        long all(int bytes) {
            return bytes >= 8 ? -1 : (1L << 8 * bytes) - 1;
        }

        long constant(PcodeOp op, int input) {
            return op.getInput(input).getOffset();
        }

        boolean constants(PcodeOp op, int from) {
            for (int i = from; i < op.getNumInputs(); i++) {
                if (!op.getInput(i).isConstant() || op.getInput(i).getOffset() < 0 || op.getInput(i).getOffset() > 63) {
                    return false;
                }
            }
            return true;
        }

        long field(PcodeOp op, int from) {
            long size = constant(op, from + 1);
            return (size > 63 ? -1 : (1L << size) - 1) << constant(op, from);
        }

        /** The bits of a value that can be other than zero. */
        long set(Varnode v, int depth) {
            long all = all(v.getSize());
            if (v.isConstant()) {
                return v.getOffset() & all;
            }
            PcodeOp op = v.getDef();
            if (op == null || depth > 12) {
                return all;
            }
            switch (op.getOpcode()) {
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                case PcodeOp.INT_ZEXT:
                    return set(op.getInput(0), depth + 1) & all;
                case PcodeOp.INT_AND:
                    return set(op.getInput(0), depth + 1) & set(op.getInput(1), depth + 1);
                case PcodeOp.INT_OR:
                case PcodeOp.INT_XOR:
                    return set(op.getInput(0), depth + 1) | set(op.getInput(1), depth + 1);
                case PcodeOp.INT_LEFT:
                    return constants(op, 1) ? set(op.getInput(0), depth + 1) << constant(op, 1) & all : all;
                case PcodeOp.SUBPIECE:
                    return op.getInput(0).getSize() <= 8
                            ? set(op.getInput(0), depth + 1) >>> 8 * constant(op, 1) & all : all;
                case PcodeOp.INT_RIGHT:
                    return constants(op, 1) ? set(op.getInput(0), depth + 1) >>> constant(op, 1) : all;
                case PcodeOp.INT_MULT:
                case PcodeOp.INT_ADD: {
                    // The highest value says which bits can be set, if nothing goes over the end.
                    long a = set(op.getInput(0), depth + 1);
                    long b = set(op.getInput(1), depth + 1);
                    boolean times = op.getOpcode() == PcodeOp.INT_MULT;
                    if (a == 0 || b == 0) {
                        return times ? 0 : a | b;
                    }
                    long most = times ? a * b : a + b;
                    int low = times ? Long.numberOfTrailingZeros(a) + Long.numberOfTrailingZeros(b)
                            : Math.min(Long.numberOfTrailingZeros(a), Long.numberOfTrailingZeros(b));
                    boolean large = a < 0 || b < 0 || a > Integer.MAX_VALUE || b > Integer.MAX_VALUE;
                    return (large || (most & ~all) != 0 ? all : below(most)) & (low > 63 ? 0 : -1L << low);
                }
                case ZPULL:
                    return constants(op, 1) ? field(op, 1) >>> constant(op, 1) & all : all;
                default:
                    return Set.of(PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL, PcodeOp.INT_LESS, PcodeOp.INT_SLESS,
                            PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL, PcodeOp.BOOL_AND, PcodeOp.BOOL_OR,
                            PcodeOp.BOOL_XOR, PcodeOp.BOOL_NEGATE).contains(op.getOpcode()) ? 1 : all;
            }
        }

        /** Every bit up to the highest one of this number. */
        long below(long bits) {
            return bits == 0 ? 0 : -1L >>> Long.numberOfLeadingZeros(bits);
        }

        /** What one operation reads or writes: the place, the pointer to it if there is one, and the value it read. */
        record Spot(List<Place> places, Varnode pointer, PcodeOp op, Varnode value) {
            boolean global(Varnode v) {
                return places.size() == 1 && places.get(0).base.equals("global") && places.get(0).steps.isEmpty()
                        && places.get(0).offset == v.getOffset();
            }
        }

        /** True if a pointer has the address of this spot. Two elements of one array have the same Place. */
        boolean same(Varnode pointer, Spot spot) throws CancelledException {
            List<Place> a = places(pointer, 0);
            List<Place> b = spot.places;
            if (a.size() != 1 || b.size() != 1 || !a.get(0).key().equals(b.get(0).key())
                    || Set.of("unknown", "computed", "loop", "next").contains(a.get(0).base)) {
                return false;
            }
            return a.get(0).steps.isEmpty() && Set.of("global", "parameter", "stack").contains(a.get(0).base)
                    || spot.pointer != null && alike(pointer, spot.pointer, 0);
        }

        /** True if two values are computed in the same way from the same values. */
        boolean alike(Varnode a, Varnode b, int depth) {
            if (a == b) {
                return true;
            }
            if (depth > 6) {
                return false;
            }
            List<Object[]> first = new ArrayList<>();
            List<Object[]> second = new ArrayList<>();
            if (terms(a, 1, 0, first) != terms(b, 1, 0, second) || first.size() != second.size()) {
                return false;
            }
            for (Object[] one : first) {
                Object[] other = null;
                for (Object[] each : second) {
                    if (each[1].equals(one[1]) && equal((Varnode) one[0], (Varnode) each[0], depth + 1)) {
                        other = each;
                        break;
                    }
                }
                if (other == null) {
                    return false;
                }
                second.remove(other);
            }
            return true;
        }

        /** Take a sum apart: add each value that is not constant with its factor, and return the constant part. */
        long terms(Varnode v, long factor, int depth, List<Object[]> found) {
            if (v.isConstant()) {
                return factor * signed(v);
            }
            PcodeOp op = v.getDef();
            switch (op == null || depth > 12 ? -1 : op.getOpcode()) {
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                case PcodeOp.INT_SEXT:
                case PcodeOp.INT_ZEXT:
                    return terms(op.getInput(0), factor, depth + 1, found);
                case PcodeOp.INT_ADD:
                case PcodeOp.PTRSUB:
                    return terms(op.getInput(0), factor, depth + 1, found)
                            + terms(op.getInput(1), factor, depth + 1, found);
                case PcodeOp.PTRADD:
                    return terms(op.getInput(0), factor, depth + 1, found)
                            + terms(op.getInput(1), factor * op.getInput(2).getOffset(), depth + 1, found);
                case PcodeOp.INT_MULT:
                    if (op.getInput(1).isConstant()) {
                        return terms(op.getInput(0), factor * terms(op.getInput(1), 1, 0, found), depth + 1, found);
                    }
                    break;
                case PcodeOp.INT_LEFT:
                    if (constants(op, 1)) {
                        return terms(op.getInput(0), factor << constant(op, 1), depth + 1, found);
                    }
                    break;
                default:
            }
            found.add(new Object[] {v, factor});
            return 0;
        }

        /** The same for a value that is not a sum. Two calls can give two results. */
        boolean equal(Varnode a, Varnode b, int depth) {
            PcodeOp one = a.getDef();
            PcodeOp two = b.getDef();
            if (a == b) {
                return true;
            }
            if (one == null || two == null || global(a) || global(b) || one.getOpcode() != two.getOpcode()
                    || one.getNumInputs() != two.getNumInputs() || Set.of(PcodeOp.CALL, PcodeOp.CALLIND,
                            PcodeOp.CALLOTHER, PcodeOp.MULTIEQUAL, PcodeOp.INDIRECT).contains(one.getOpcode())) {
                return false;
            }
            for (int i = 0; i < one.getNumInputs(); i++) {
                if (!alike(one.getInput(i), two.getInput(i), depth + 1)) {
                    return false;
                }
            }
            return true;
        }

        /** True if something can have changed a place between the read of a value and this write to the place. */
        boolean stale(PcodeOp write, Varnode read) throws CancelledException {
            ghidra.program.model.pcode.PcodeBlockBasic block = write.getParent();
            Set<Object> seen = new HashSet<>();
            int count = 0;
            PcodeOp load = global(read) ? null : read.getDef();
            Spot spot = load == null || load.getOpcode() != PcodeOp.LOAD ? null
                    : new Spot(places(load.getInput(1), 0), load.getInput(1), load, read);
            boolean before = false;
            while (block != null && seen.add(block)) {
                List<PcodeOp> all = blocks.get(block);
                if (all == null) {
                    all = new ArrayList<>();
                    block.getIterator().forEachRemaining(all::add);
                    blocks.put(block, all);
                }
                for (int i = all.size() - 1; i >= 0; i--) {
                    PcodeOp op = all.get(i);
                    if (!before) {
                        before = op == write;
                        continue;
                    }
                    if (++count > 1000 || op == load || op.getOutput() == read) {
                        return false;
                    }
                    int code = op.getOpcode();
                    if (spot != null) {
                        if (Set.of(PcodeOp.CALL, PcodeOp.CALLIND).contains(code)
                                || code == PcodeOp.STORE && op != write && same(op.getInput(1), spot)) {
                            return true;
                        }
                    } else if (global(op.getOutput()) && op != write && op.getOutput().getSize() == read.getSize()
                            && op.getOutput().getOffset() == read.getOffset()) {
                        PcodeOp by = code == PcodeOp.INDIRECT ? high.getOpRef((int) op.getInput(1).getOffset()) : null;
                        if (code != PcodeOp.INDIRECT || by != null && by.getOpcode() != PcodeOp.STORE) {
                            return true;
                        }
                    }
                }
                before = true;
                block = block.getInSize() == 0 ? null
                        : (ghidra.program.model.pcode.PcodeBlockBasic) block.getIn(0);
            }
            return false;
        }

        /** The bits of a value that can differ from what this place had before. */
        long changed(Varnode v, Spot place, int depth) throws CancelledException {
            long all = all(v.getSize());
            PcodeOp op = v.getDef();
            if (v.getSize() > 8 || depth > 12) {
                return -1;
            }
            if (global(v) && depth > 0 && place.global(v) && !stale(place.op, v)) {
                return 0;
            }
            if (op == null) {
                return all;
            }
            switch (op.getOpcode()) {
                case PcodeOp.LOAD:
                    return same(op.getInput(1), place) && !stale(place.op, v) ? 0 : all;
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                    return changed(op.getInput(0), place, depth + 1);
                case PcodeOp.INT_AND: {
                    boolean second = op.getInput(1).isConstant();
                    return second ? (changed(op.getInput(0), place, depth + 1) | ~constant(op, 1)) & all : all;
                }
                case PcodeOp.INT_ADD:
                    if (!apart(op)) {
                        return all;
                    }
                    // Fall through.
                case PcodeOp.INT_OR:
                case PcodeOp.INT_XOR: {
                    // A bit stays if one side has it from before, and the other side has it too or not at all.
                    long first = ~changed(op.getInput(0), place, depth + 1);
                    long second = ~changed(op.getInput(1), place, depth + 1);
                    long both = op.getOpcode() != PcodeOp.INT_XOR ? first & second : 0;
                    return ~(both | first & ~set(op.getInput(1), 0) | second & ~set(op.getInput(0), 0)) & all;
                }
                case ZPULL:
                    return constants(op, 1) && constant(op, 1) == 0 && op.getInput(0).getSize() == v.getSize()
                            ? (changed(op.getInput(0), place, depth + 1) | ~field(op, 1)) & all : all;
                case PcodeOp.INT_ZEXT:
                    return changed(op.getInput(0), place, depth + 1) | ~all(op.getInput(0).getSize()) & all;
                case PcodeOp.SUBPIECE:
                    return op.getInput(1).getOffset() == 0 && op.getInput(0).getSize() <= 8
                            ? changed(op.getInput(0), place, depth + 1) & all : all;
                case PcodeOp.INSERT:
                    return constants(op, 2) ? (changed(op.getInput(0), place, depth + 1) | field(op, 2)) & all : all;
                default:
                    return all;
            }
        }

        /** The bits of a value that the function uses for more than to write them back. */
        long used(Varnode v, Spot place, int depth) throws CancelledException {
            long all = all(v.getSize());
            if (v.getSize() > 8 || depth > 12) {
                return -1;
            }
            long bits = 0;
            Iterator<PcodeOp> uses = v.getDescendants();
            if (uses == null || !uses.hasNext()) {
                return all;
            }
            while (uses.hasNext() && (bits & all) != all) {
                bits |= used(uses.next(), v, place, depth);
            }
            return bits & all;
        }

        /** The same for a value that was made of others: to write it back is to use what it was made of. */
        long moved(Varnode v, Spot place, int depth) throws CancelledException {
            long bits = used(v, place, depth + 1);
            if (bits != 0) {
                return bits;
            }
            Iterator<PcodeOp> uses = v.getDescendants();
            while (uses != null && uses.hasNext()) {
                PcodeOp op = uses.next();
                bits |= op.getOpcode() == PcodeOp.INT_AND && op.getInput(1).isConstant() ? constant(op, 1) : -1;
            }
            return bits == 0 ? all(v.getSize()) : bits & all(v.getSize());
        }

        /** True for a sum that is the same as an or, because no bit is in both numbers. */
        boolean apart(PcodeOp op) {
            return op.getOpcode() == PcodeOp.INT_ADD && (set(op.getInput(0), 0) & set(op.getInput(1), 0)) == 0;
        }

        long used(PcodeOp op, Varnode v, Spot place, int depth) throws CancelledException {
            long all = v.getSize() > 8 ? -1 : all(v.getSize());
            Varnode out = op.getOutput();
            if (v.getSize() > 8 || depth > 12) {
                return -1;
            }
            // The value that is written back to the place that it came from.
            boolean back = op.getOpcode() == PcodeOp.STORE && op.getInput(2) == v
                    && same(op.getInput(1), place) && !stale(op, place.value);
            if (back) {
                return changed(v, new Spot(place.places, op.getInput(1), op, null), 0) == 0 ? all : 0;
            }
            boolean ends = global(out) && place.global(out) && out.getSize() == v.getSize()
                    && !stale(op, place.value);
            switch (op.getOpcode()) {
                case PcodeOp.INT_AND:
                    if (op.getInput(1).isConstant()) {
                        return ends ? 0 : used(out, place, depth + 1) & constant(op, 1);
                    }
                    return all;
                case PcodeOp.INT_OR:
                    return ends ? 0 : used(out, place, depth + 1);
                case PcodeOp.INT_XOR: {
                    // To turn a bit over needs its value.
                    long other = set(op.getInput(0) == v ? op.getInput(1) : op.getInput(0), 0);
                    return (ends ? 0 : used(out, place, depth + 1)) | other;
                }
                case PcodeOp.INSERT:
                    if (op.getInput(0) == v && op.getInput(1) != v && constants(op, 2)) {
                        return ends ? 0 : used(out, place, depth + 1) & ~field(op, 2);
                    }
                    return op.getInput(0) != v && op.getInput(1) == v && constants(op, 2)
                            ? field(op, 2) >>> constant(op, 2) : all;
                case ZPULL:
                    if (!constants(op, 1)) {
                        return all;
                    }
                    return field(op, 1) & (constant(op, 1) == 0 ? ends ? 0 : used(out, place, depth + 1)
                            : moved(out, place, depth) << constant(op, 1));
                case SPULL:
                    return constants(op, 1) ? field(op, 1) : all;
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                case PcodeOp.INT_ZEXT:
                    return ends ? 0 : used(out, place, depth + 1);
                case PcodeOp.SUBPIECE:
                    return op.getInput(1).getOffset() == 0 ? used(out, place, depth + 1)
                            : op.getInput(1).getOffset() < 8 ? moved(out, place, depth) << 8 * constant(op, 1) : all;
                case PcodeOp.INT_RIGHT:
                    return constants(op, 1) ? moved(out, place, depth) << constant(op, 1) : all;
                case PcodeOp.INT_SRIGHT: {
                    if (!constants(op, 1)) {
                        return all;
                    }
                    // The highest bit fills the places that become free.
                    long wanted = moved(out, place, depth);
                    long sign = all ^ all >>> 1;
                    return wanted << constant(op, 1) & all
                            | (Long.compareUnsigned(wanted, all >>> constant(op, 1)) > 0 ? sign : 0);
                }
                case PcodeOp.INT_NEGATE:
                    return ends ? all : moved(out, place, depth);
                case PcodeOp.INT_LEFT:
                    return constants(op, 1) && !ends ? moved(out, place, depth) >>> constant(op, 1) : all;
                case PcodeOp.INT_ADD:
                case PcodeOp.INT_SUB: {
                    // A bit of the sum depends on those below it, from the first one that the other number has.
                    Varnode other = op.getInput(0) == v ? op.getInput(1) : op.getInput(0);
                    if (apart(op)) {
                        return ends ? 0 : used(out, place, depth + 1);
                    }
                    if (ends || other == v) {
                        return all;
                    }
                    long wanted = moved(out, place, depth);
                    long carry = set(other, 0);
                    long low = carry == 0 ? 0 : -1L << Long.numberOfTrailingZeros(carry);
                    return wanted & ~low | below(wanted) & low;
                }
                default:
                    return all;
            }
        }

        boolean inData(long number) {
            try {
                MemoryBlock block = currentProgram.getMemory().getBlock(
                        currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(number));
                return number != 0 && block != null && block.isLoaded() && (!block.isExecute()
                        // The first addresses are also plain numbers, and those of a kernel are below 0 here.
                        || (number < 0 || number >= LEAST_ADDRESS)
                                && (noCode(block) || amongCode(block.getStart().getNewAddress(number))));
            } catch (ghidra.program.model.address.AddressOutOfBoundsException outside) {
                return false;
            }
        }

        /** True for a section of constants in which Ghidra found no code. The linker of Rocky 8 puts constants into the
         * segment of the code, so the block of .rodata says that it can be executed. */
        boolean noCode(MemoryBlock block) {
            return noCode.computeIfAbsent(block.getStart(), start -> block.getName().matches(CONSTANTS)
                    && !currentProgram.getListing().getInstructions(
                            new ghidra.program.model.address.AddressSet(start, block.getEnd()), true).hasNext());
        }

        /** True if a block with code has data here, as in firmware. A plain number can fall into some data too, so a place
         * inside of it only counts if Ghidra knows a use of it. */
        boolean amongCode(Address place) {
            Data data = currentProgram.getListing().getDefinedDataContaining(place);
            return data != null
                    && (data.getMinAddress().equals(place) || currentProgram.getReferenceManager().hasReferencesTo(place));
        }

        /** True if the program's data starts soon after this address. */
        boolean beforeData(long number) {
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                long gap = block.getStart().getOffset() - number;
                if (gap > 0 && gap <= 0x1000 && inData(block.getStart().getOffset())) {
                    return true;
                }
            }
            return false;
        }

        boolean isFunction(long number) {
            try {
                return function(currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(number)) != null;
            } catch (ghidra.program.model.address.AddressOutOfBoundsException outside) {
                return false;
            }
        }

        /** The type that a pointer points to, or null. */
        DataType pointed(Varnode v) {
            DataType t = v.getHigh() == null ? null : resolve(v.getHigh().getDataType());
            return t instanceof Pointer ? ((Pointer) t).getDataType() : null;
        }

        /** The struct that a pointer points to, or null. */
        DataType struct(Varnode v) {
            DataType t = resolve(pointed(v));
            while (t instanceof Array) {
                t = resolve(((Array) t).getDataType());
            }
            return t instanceof Composite ? t : null;
        }

        List<Place> root(String base, Object of, Varnode v) {
            return List.of(Place.at(base, of, 0).typed(struct(v)));
        }

        List<Place> moved(List<Place> places, long by, Set<Long> steps) {
            List<Place> result = new ArrayList<>();
            for (Place p : places) {
                result.add(p.move(by, steps));
            }
            return result;
        }

        /** Where this value can point at. */
        List<Place> places(Varnode v, int depth) throws CancelledException {
            if (depth > 0) {
                return find(v, depth);
            }
            // This can be called in the middle of another value.
            long outer = spent;
            boolean outerOver = over;
            over = false;
            Set<Varnode> outerOpen = new HashSet<>(open);
            open.clear();
            spent = 0;
            List<Place> places = find(v, 0);
            if (over) {
                places = reach(v);
                known.put(v, places);
            }
            if (places.isEmpty()) {
                places = root("unknown", null, v);
            }
            open.clear();
            open.addAll(outerOpen);
            spent = outer;
            over = outerOver;
            return places;
        }

        /** Go through everything that a value comes from once. This finds the bases, but not each offset. */
        List<Place> reach(Varnode from) throws CancelledException {
            Map<String, Place> found = new LinkedHashMap<>();
            Set<Varnode> seen = new HashSet<>(List.of(from));
            java.util.ArrayDeque<Object[]> queue = new java.util.ArrayDeque<>();
            queue.add(new Object[] {from, 0L, new TreeSet<Long>()});
            while (!queue.isEmpty()) {
                Object[] item = queue.remove();
                Varnode v = (Varnode) item[0];
                long offset = (Long) item[1];
                @SuppressWarnings("unchecked")
                Set<Long> by = (Set<Long>) item[2];
                if (++steps % 256 == 0) {
                    check(monitor);
                }
                PcodeOp op = v.getDef();
                int code = op == null || global(v) && op.getOpcode() == PcodeOp.INDIRECT ? -1 : op.getOpcode();
                List<Varnode> next = new ArrayList<>();
                if (Set.of(PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INDIRECT).contains(code)) {
                    next.add(op.getInput(0));
                } else if (code == PcodeOp.MULTIEQUAL) {
                    next.addAll(List.of(op.getInputs()));
                } else if ((code == PcodeOp.PTRSUB || code == PcodeOp.INT_ADD) && op.getInput(1).isConstant()
                        && !op.getInput(0).isConstant()) {
                    offset += signed(op.getInput(1));
                    next.add(op.getInput(0));
                } else if (code == PcodeOp.PTRADD) {
                    by = new TreeSet<>(by);
                    offset += index(op.getInput(1), op.getInput(2).getOffset(), 0, by, new ArrayList<>());
                    next.add(op.getInput(0));
                } else {
                    // A base, or a sum of two values. What it is made of has its own limit.
                    List<Place> base = code == PcodeOp.LOAD ? root(struct(v) == null ? "unknown" : "loaded", null, v)
                            : v.isConstant() || code == -1 || code == PcodeOp.CALL || code == PcodeOp.PTRSUB
                            ? make(v, DEPTH) : root("unknown", null, v);
                    for (Place p : base) {
                        Place moved = p.move(offset, by);
                        if (!(p.base.equals("number") && p.offset == 0)) {
                            found.putIfAbsent(moved.key(), moved);
                        }
                    }
                }
                for (Varnode one : next) {
                    if (seen.add(one)) {
                        queue.add(new Object[] {one, offset, by});
                    }
                }
            }
            return found.isEmpty() || found.size() > PLACES ? root("unknown", null, from)
                    : new ArrayList<>(found.values());
        }

        /** The same as places(). A value of a loop comes back as the base "loop". */
        List<Place> find(Varnode v, int depth) throws CancelledException {
            if (v.isConstant()) {
                return List.of(Place.at("number", null, v.getOffset()));
            }
            List<Place> found = known.get(v);
            if (found != null) {
                return found;
            }
            if (open.contains(v)) {
                return List.of(Place.at("loop", v, 0));
            }
            if (depth > DEPTH || spent > STEPS || steps > ALL_STEPS) {
                cut = true;
                over = true;
                return root("unknown", null, v);
            }
            spent++;
            if (++steps % 256 == 0) {
                check(monitor);
            }
            open.add(v);
            List<Place> places = new ArrayList<>();
            boolean inLoop = false;
            DataType struct = struct(v);
            Set<String> seen = new HashSet<>();
            List<Place> made = make(v, depth);
            Set<Long> moves = new TreeSet<>();
            Set<List<Long>> links = new LinkedHashSet<>();
            for (Place p : made) {
                if (p.base.equals("next") && ((Object[]) p.of)[0] == v && p.steps.isEmpty()) {
                    links.add(List.of((Long) ((Object[]) p.of)[1], p.offset));
                    links.addAll(p.links(-p.nextAt));
                }
                if (p.base.equals("loop") && p.of == v) {
                    moves.addAll(p.steps);
                    if (p.offset != 0) {
                        moves.add(step(p.offset));
                    }
                    links.addAll(p.links(-p.nextAt));
                }
            }
            for (Place p : made) {
                if (p.base.equals("loop") && p.of == v
                        || p.base.equals("next") && ((Object[]) p.of)[0] == v && p.steps.isEmpty()) {
                    continue;
                }
                inLoop |= Set.of("loop", "next").contains(p.base);
                if (p.base.equals("next") && ((Object[]) p.of)[0] == v) {
                    p = root("unknown", null, v).get(0);
                }
                Place one = p.typed(struct).move(0, moves);
                one.loop |= !moves.isEmpty();
                if (!links.isEmpty()) {
                    // A loop in a loop, or a tree, has more than one way to the next address.
                    Set<List<Long>> all = new LinkedHashSet<>(one.next);
                    long by = one.next.isEmpty() ? 0 : one.offset - one.nextAt;
                    links.forEach(link -> all.add(List.of(link.get(0) + by, link.get(1) - by)));
                    one.nextAt = one.offset - by;
                    one.next = all;
                }
                if (seen.add(one.key())) {
                    places.add(one);
                }
            }
            open.remove(v);
            if (places.size() > PLACES) {
                // More calls of one function than this are one place.
                Set<String> kinds = new HashSet<>();
                places = new ArrayList<>(places);
                places.removeIf(one -> !kinds.add(one.key(false)));
            }
            if (places.size() > PLACES) {
                cut = true;
                places = root("unknown", null, v);
                inLoop = false;
            }
            if (!inLoop && !over) {
                known.put(v, places);
            }
            return places;
        }

        List<Place> make(Varnode v, int depth) throws CancelledException {
            if (v.isConstant()) {
                return List.of(Place.at("number", null, v.getOffset()));
            }
            PcodeOp op = v.getDef();
            if (op == null) {
                if (global(v)) {
                    return root("loaded", Place.at("global", null, v.getOffset()), v);
                }
                if (stackPointer != null && v.getAddress().equals(stackPointer.getAddress())) {
                    return root("stack", null, v);
                }
                HighVariable variable = v.getHigh();
                if (variable instanceof HighParam && ((HighParam) variable).getSlot() >= 0
                        && v.getSize() == pointerSize) {
                    return root("parameter", ((HighParam) variable).getSlot(), v);
                }
                return root("unknown", null, v);
            }
            switch (op.getOpcode()) {
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                    return places(op.getInput(0), depth + 1);
                case PcodeOp.INDIRECT:
                    if (global(v)) {
                        // A call can have changed it.
                        return root("loaded", Place.at("global", null, v.getOffset()), v);
                    }
                    return places(op.getInput(0), depth + 1);
                case PcodeOp.MULTIEQUAL: {
                    List<Place> all = new ArrayList<>();
                    for (Varnode in : op.getInputs()) {
                        for (Place p : places(in, depth + 1)) {
                            // A pointer that starts as null points nowhere.
                            if (!(p.base.equals("number") && p.offset == 0)) {
                                all.add(p);
                            }
                        }
                    }
                    return all.isEmpty() ? root("number", null, v) : all;
                }
                case PcodeOp.PTRSUB: {
                    Varnode base = op.getInput(0);
                    if (base.isConstant() && base.getOffset() == 0) {
                        return List.of(Place.at("global", null, op.getInput(1).getOffset()));
                    }
                    return moved(places(base, depth + 1), signed(op.getInput(1)), Set.of());
                }
                case PcodeOp.PTRADD: {
                    return indexed(places(op.getInput(0), depth + 1), op.getInput(1), op.getInput(2).getOffset());
                }
                case PcodeOp.INT_ADD:
                case PcodeOp.INT_SUB: {
                    Varnode a = op.getInput(0);
                    Varnode b = op.getInput(1);
                    boolean minus = op.getOpcode() == PcodeOp.INT_SUB;
                    if (b.isConstant()) {
                        List<Place> from = places(a, depth + 1);
                        // An index plus the address of a global, which the decompiler shows as a plain number.
                        if (!minus && b.getOffset() >= LEAST_ADDRESS && weight(from) == 0 && pointed(a) == null) {
                            Set<Long> by = new TreeSet<>();
                            index(a, 1, 0, by, new ArrayList<>());
                            long step = by.isEmpty() ? 0 : Collections.min(by);
                            if (inData(b.getOffset())) {
                                return indexed(List.of(Place.at("global", null, b.getOffset())), a, 1);
                            }
                            if (step > 1 && inData(b.getOffset() + step)) {
                                // For list[i - 1] the sum can start before the list, where the program has nothing.
                                return moved(indexed(List.of(Place.at("global", null, b.getOffset() + step)), a, 1),
                                        -step, Set.of());
                            }
                            if (step > 1 && beforeData(b.getOffset())) {
                                // For list[c - 'a'] it starts further before. A reference can still say which list.
                                return indexed(List.of(Place.at("global", null, b.getOffset())), a, 1);
                            }
                        }
                        return moved(from, minus ? -signed(b) : signed(b), Set.of());
                    }
                    if (minus) {
                        return indexed(places(a, depth + 1), b, -1);
                    }
                    if (a.isConstant()) {
                        return moved(places(b, depth + 1), signed(a), Set.of());
                    }
                    boolean first = isBase(a, b, depth);
                    return indexed(places(first ? a : b, depth + 1), first ? b : a, 1);
                }
                case PcodeOp.INT_AND: {
                    long mask = op.getInput(1).isConstant() ? signed(op.getInput(1)) : 0;
                    if (v.getSize() == pointerSize && mask <= -2 && mask >= -16 && Long.bitCount(-mask) == 1) {
                        // Rounded down to a whole word, as at the start of a fast copy. Allocated memory starts at one,
                        // but a pointer into the middle of something need not.
                        List<Place> all = new ArrayList<>();
                        for (Place p : places(op.getInput(0), depth + 1)) {
                            Place down = p.move((p.offset & mask) - p.offset, Set.of());
                            down.rounded = true;
                            all.add(down);
                        }
                        return all;
                    }
                    return root(struct(v) == null ? "unknown" : "computed", null, v);
                }
                case PcodeOp.LOAD: {
                    if (v.getSize() != pointerSize) {
                        return root("unknown", null, v);
                    }
                    List<Place> from = places(op.getInput(1), depth + 1);
                    List<Place> all = new ArrayList<>();
                    for (Place p : from) {
                        if (Set.of("loop", "next").contains(p.base) && p.steps.isEmpty()) {
                            // The next element of a list. The way to it can have other elements.
                            Object of = p.base.equals("loop") ? p.of : ((Object[]) p.of)[0];
                            all.add(Place.at("next", new Object[] {of, p.offset}, 0));
                            if (p.base.equals("next")) {
                                all.add(Place.at("next", p.of, 0));
                            }
                            for (List<Long> link : p.links(-p.nextAt)) {
                                all.add(Place.at("next", new Object[] {of, link.get(0)}, link.get(1)));
                            }
                            continue;
                        }
                        boolean nameless = Set.of("unknown", "stack", "loop", "next", "number").contains(p.base)
                                || nested(p) > 4;
                        all.addAll(root(nameless && struct(v) == null ? "unknown" : "loaded", nameless ? null : p, v));
                    }
                    return all;
                }
                case PcodeOp.CALL:
                    return root("result", new Object[] {op.getInput(0).getAddress().toString(), op.getSeqnum().getTarget()}, v);
                case PcodeOp.CALLIND:
                    return root("result", new Object[] {null, op.getSeqnum().getTarget()}, v);
                default:
                    return root(struct(v) == null ? "unknown" : "computed", null, v);
            }
        }

        /** The value of a constant. In a 32-bit program -4 is otherwise a large number. */
        static long signed(Varnode v) {
            int unused = 64 - 8 * Math.min(8, v.getSize());
            return v.getOffset() << unused >> unused;
        }

        /** Add how far apart the elements are that an index chooses, and return what is added to all of them. */
        long index(Varnode v, long factor, int depth, Set<Long> steps, List<Long> choices) {
            if (v.isConstant()) {
                return factor * signed(v);
            }
            PcodeOp op = v.getDef();
            int code = op == null || depth > 12 ? -1 : op.getOpcode();
            switch (code) {
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                case PcodeOp.INT_SEXT:
                case PcodeOp.INT_ZEXT:
                    return index(op.getInput(0), factor, depth + 1, steps, choices);
                case PcodeOp.INT_2COMP:
                    return index(op.getInput(0), -factor, depth + 1, steps, choices);
                case PcodeOp.INT_ADD:
                case PcodeOp.INT_SUB:
                    return index(op.getInput(0), factor, depth + 1, steps, choices)
                            + index(op.getInput(1), code == PcodeOp.INT_SUB ? -factor : factor, depth + 1, steps,
                                    choices);
                case PcodeOp.INT_MULT:
                    if (op.getInput(1).isConstant()) {
                        return index(op.getInput(0), index(op.getInput(1), factor, 0, steps, choices), depth + 1, steps,
                                choices);
                    }
                    break;
                case PcodeOp.INT_LEFT:
                    if (constants(op, 1)) {
                        return index(op.getInput(0), factor << constant(op, 1), depth + 1, steps, choices);
                    }
                    break;
                case PcodeOp.INT_OR:
                    // How some code widens a signed index: the shifted index, and copies of its sign above it.
                    for (int i = 0; i < 2; i++) {
                        PcodeOp side = op.getInput(i).getDef();
                        while (side != null && Set.of(PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT)
                                .contains(side.getOpcode())) {
                            side = side.getInput(0).getDef();
                        }
                        boolean shifted = side != null && side.getInput(1) != null && side.getInput(1).isConstant()
                                && (side.getOpcode() == PcodeOp.INT_LEFT && constants(side, 1)
                                        || side.getOpcode() == PcodeOp.INT_MULT);
                        if (shifted && (set(op.getInput(1 - i), 0) & 0xffff) == 0) {
                            return index(side.getOutput(), factor, depth + 1, steps, choices);
                        }
                    }
                    break;
                default:
            }
            if (op != null && set(v, 0) == 1) {
                // A condition: 0 or 1. The compiler uses it to choose between two fields.
                choices.add(factor);
            } else if (factor != 0) {
                long[] turn = Math.abs(factor) == 1 ? turn(v) : new long[] {step(factor), 0};
                exact &= Math.abs(factor) == 1;
                steps.add(turn[0]);
                begin += factor * turn[1];
                exact &= turn[0] > 1;
                return factor * turn[1];
            }
            return 0;
        }

        /** Return the value that this one is a copy of. */
        Varnode source(Varnode v) {
            for (int i = 0; i < 12 && v.getDef() != null && Set.of(PcodeOp.COPY, PcodeOp.CAST)
                    .contains(v.getDef().getOpcode()); i++) {
                v = v.getDef().getInput(0);
            }
            return v;
        }

        /** The bytes of a step in either direction. Java has no positive number for the lowest one, so it gets the highest. */
        static long step(long by) {
            return by == Long.MIN_VALUE ? Long.MAX_VALUE : Math.abs(by);
        }

        /** Return by how much a loop changes a number of bytes in each turn, or 1, and what the number is at first. */
        long[] turn(Varnode v) {
            long[] unknown = {1, 0};
            PcodeOp op = v.getDef();
            long by = 0;
            Long start = null;
            int unused = 64 - 8 * Math.min(8, v.getSize());
            for (int i = 0; op != null && op.getOpcode() == PcodeOp.MULTIEQUAL && i < op.getNumInputs(); i++) {
                Varnode in = source(op.getInput(i));
                if (in.isConstant()) {
                    long value = in.getOffset() << unused >> unused;
                    if (start != null && start != value) {
                        return unknown;
                    }
                    start = value;
                    continue;
                }
                PcodeOp next = in.getDef();
                if (next == null || next.getOpcode() != PcodeOp.INT_ADD || source(next.getInput(0)) != v
                        || !next.getInput(1).isConstant() || by != 0) {
                    return unknown;
                }
                by = step(next.getInput(1).getOffset() << unused >> unused);
            }
            return by == 0 || start == null ? unknown : new long[] {by, start};
        }

        /** Move places by a number that the program computes. */
        List<Place> indexed(List<Place> places, Varnode index, long factor) {
            Set<Long> steps = new TreeSet<>();
            List<Long> choices = new ArrayList<>();
            begin = 0;
            exact = true;
            // For list[i - 1] in a 32-bit program the index can be i + 0xfffffff, times 16.
            int unused = 64 - 8 * Math.min(8, pointerSize);
            long by = index(index, factor, 0, steps, choices) << unused >> unused;
            long first = begin << unused >> unused;
            boolean known = exact && steps.size() == 1;
            if (choices.size() > 2) {
                choices.forEach(choice -> steps.add(step(choice)));
                choices.clear();
            }
            // Where a loop starts is a part of the address, and not of what the index adds to it.
            List<Place> all = moved(moved(places, first, Set.of()), by - first, steps);
            if (known) {
                for (int i = 0; i < all.size(); i++) {
                    Place p = all.get(i);
                    if (places.get(i).steps.isEmpty()) {
                        p.exact = true;
                        all.set(i, p.move(0, Set.of()));
                    }
                }
            }
            for (long choice : choices) {
                List<Place> both = new ArrayList<>(all);
                both.addAll(moved(all, choice, Set.of()));
                all = both;
            }
            return all;
        }

        int nested(Place p) {
            int count = 0;
            while (p.of instanceof Place) {
                p = (Place) p.of;
                count++;
            }
            return count;
        }

        /** Say which of two added values is the pointer. */
        boolean isBase(Varnode a, Varnode b, int depth) throws CancelledException {
            boolean first = pointed(a) != null;
            boolean second = pointed(b) != null;
            if (first != second) {
                return first;
            }
            return weight(places(a, depth + 1)) >= weight(places(b, depth + 1));
        }

        int weight(List<Place> places) {
            int best = 0;
            for (Place p : places) {
                best = Math.max(best, p.base.equals("unknown") ? 0 : p.base.equals("number") ? inData(p.offset) ? 3 : 0
                        : p.base.equals("global") ? 4 : p.type != null ? 3 : 1);
            }
            return best;
        }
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

    void write(String kind, Line line) throws Exception {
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
        current.stream.write(line.bytes());
        current.digest.update(line.bytes());
        current.bytes += line.bytes().length;
        current.records++;
        runWritten++;
        if (line.status().equals("timed_out")) {
            runTimedOut++;
        } else if (line.status().equals("error")) {
            runErrors++;
        }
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

    /** Whether Ghidra took anything from the debug info. It marks the program after it has read it, also when nothing was in it. */
    boolean usedDebugInfo() {
        if (!DWARFAnalyzer.isAlreadyImported(currentProgram)) {
            return false;
        }
        Category made = currentProgram.getDataTypeManager().getCategory(new CategoryPath("/DWARF"));
        return made != null && (made.getCategories().length > 0 || made.getDataTypes().length > 0);
    }

    /** Write the file that this program came from, as Ghidra keeps it, for the facts at the top of the screen. */
    void original(String target) {
        if (target.isEmpty()) {
            return;
        }
        Path file = Path.of(target), temporary = Path.of(target + ".tmp");
        try {
            List<FileBytes> kept = currentProgram.getMemory().getAllFileBytes();
            // A program can have other files added to it. The first one is its own, and it starts at the first byte.
            if (kept.isEmpty() || kept.get(0).getFileOffset() != 0
                    || Files.getFileStore(file.getParent()).getUsableSpace() < 2 * kept.get(0).getSize()) {
                // An empty file says that nothing is known.
                Files.createFile(file);
                return;
            }
            FileBytes bytes = kept.get(0);
            byte[] part = new byte[1 << 20];
            try (OutputStream out = Files.newOutputStream(temporary)) {
                for (long at = 0; at < bytes.getSize();) {
                    int count = bytes.getOriginalBytes(at, part, 0, (int) Math.min(part.length, bytes.getSize() - at));
                    if (count <= 0) {
                        break;
                    }
                    out.write(part, 0, count);
                    at += count;
                }
            }
            Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException | RuntimeException error) {
            // Only for people. The export goes on without it.
            printerr("The facts of the original file are not known: " + error);
            try {
                Files.deleteIfExists(temporary);
                Files.createFile(file);
            } catch (IOException | RuntimeException ignored) {
                // Nobody learns that there is nothing to wait for.
            }
        }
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
        List<Object> blocks = new ArrayList<>();
        for (MemoryBlock block : p.getMemory().getBlocks()) {
            Map<String, Object> item = new TreeMap<>();
            item.put("name", block.getName());
            item.put("start", block.getStart().toString());
            item.put("end", block.getEnd().toString());
            item.put("length", block.getSize());
            item.put("read", block.isRead());
            item.put("write", block.isWrite());
            item.put("execute", block.isExecute());
            item.put("initialized", block.isInitialized());
            item.put("loaded", loaded(block));
            item.put("source", block.getSourceName());
            blocks.add(item);
        }
        info.put("memory_blocks", blocks);
        info.put("function_count", p.getFunctionManager().getFunctionCount());
        info.put("debug_info_used", debugInfoUsed);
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
            p.put("finished", new TreeMap<>(ready));
            p.put("debug_info_used", debugInfoUsed);
            // Of the items at hand, the one that has taken longest, and all that take long.
            long now = System.currentTimeMillis();
            List<Stage> open = new ArrayList<>();
            for (Lane lane : lanes) {
                Stage at = lane.stage;
                if (at != null) {
                    open.add(at);
                }
            }
            open.sort(Comparator.comparingLong(at -> at.started));
            List<Object> slow = new ArrayList<>();
            for (Stage at : open) {
                if (now - at.started >= SLOW_MS) {
                    slow.add(doing(at, now));
                }
            }
            p.put("slow", slow);
            Map<String, Object> current = open.isEmpty() ? null : doing(open.get(0), now);
            p.put("current", current);
            p.put("updated", Instant.now().toString());
            replace(output.resolve(".progress.json"), json(p) + "\n");
        } catch (Throwable ignored) {
            // A missed progress update must never stop the export.
        }
    }

    /** An item that is not ready yet, and what is being done for it. */
    Map<String, Object> doing(Stage at, long now) {
        Doing doing = at.doing;
        Map<String, Object> said = new TreeMap<>();
        said.put("id", at.item.id);
        said.put("name", at.item.name);
        said.put("elapsed_ms", now - at.started);
        said.put("limit_ms", functionMs);
        said.put("doing", doing.what);
        said.put("tries", doing.tries);
        said.put("try", doing.why);
        boolean asks = doing.what.equals("decompile");
        said.put("try_elapsed_ms", asks ? now - doing.tryStarted : null);
        said.put("try_limit_ms", asks ? doing.tryMs : null);
        said.put("bytes", at.bytes < 0 ? null : at.bytes);
        return said;
    }

    static void replace(Path target, String text) throws IOException {
        Path temporary = target.resolveSibling(target.getFileName() + ".tmp");
        try (FileChannel channel = FileChannel.open(temporary, Set.of(StandardOpenOption.WRITE,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING), PRIVATE_FILE)) {
            // On a disk that is nearly full, one call can write a part and report no error.
            java.nio.ByteBuffer left = java.nio.ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8));
            while (left.hasRemaining()) {
                channel.write(left);
            }
            channel.force(true);
        }
        Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        try (FileChannel directory = FileChannel.open(target.getParent(), StandardOpenOption.READ)) {
            directory.force(true);
        } catch (IOException ignored) {
            // Some file systems cannot sync a directory.
        }
    }

    DecompInterface openDecompiler(boolean forLarge) {
        return openDecompiler(currentProgram, forLarge, false);
    }

    DecompInterface openDecompiler(Program program, boolean forLarge, boolean keepUnreachable) {
        // Most programs of other processors, and those of a server, have no proved switches.
        DecompInterface decompiler = SptSwitchProof.tables(program) == null ? new DecompInterface() : new SptSwitchDecompiler(told);
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(program);
        if (MAX_BAD_DATA != null) {
            // Ghidra gives up on a function that runs into more than 100 bytes it can't read as instructions. A big
            // function with one wrong turn has them, and the rest of its C is good.
            try {
                MAX_BAD_DATA.invoke(options, 100_000);
            } catch (ReflectiveOperationException fault) {
                println("Ghidra's limit for bad instructions stays: " + fault);
            }
        }
        if (keepUnreachable) {
            options.setEliminateUnreachable(false);
        }
        if (forLarge) {
            // Ghidra gives up on a function with more instructions than 100,000, or more than 50 MiB of result.
            options.setMaxInstructions(Math.max(options.getMaxInstructions(), 10_000_000));
            options.setMaxPayloadMBytes(Math.max(options.getMaxPayloadMBytes(), 1024));
        }
        decompiler.setOptions(options);
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        decompiler.openProgram(program);
        return decompiler;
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
