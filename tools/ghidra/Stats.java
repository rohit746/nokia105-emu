// Run by tools/tracks.py, which counts. Arguments: the directory to write a file
// in, named like the program, and "calls" for the body, call, target, code and
// jump lines alone (tools/indirect.py reads them while the project is built).
// Lines of
//   segment   name address size, bytes of code, bytes of data, functions
//   body      function, first and last address of a range of it
//   io        register, function that reads or writes it
//   call      a computed call: address, 1 for Thumb, its function or -
//   target    a computed call, or any instruction a run saw call (a computed
//             call reference), where a reference from it calls, 1 if a
//             function starts there, 1 for Thumb (-1: no instruction)
//   code      an instruction of a function with a computed call: address,
//             size, 1 for Thumb
//   jump      in such a function, a computed jump and where it goes
//   error     an error bookmark: its address, the instruction whose flow
//             failed (- if Ghidra names none), where that instruction goes on
//             after it if it is a call (- if not), what is at the address
//             (function, data, code or none), 1 for Thumb of that instruction,
//             of the code at the address and of the start of the function
//             with that instruction (- for none), and Ghidra's words
//   caller    of a function with an instruction whose flow failed: the
//             function and a call to it
//   count     what number
// Addresses and counts only: no names, nothing of the firmware.
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.*;

public class Stats extends GhidraScript {
    // the decompiler is tried on about one function in this many
    static final int SAMPLE = 20;
    static final int SECONDS = 600;     // a slow machine must not change the counts
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    StringBuilder out = new StringBuilder(1 << 20);

    private static void appendHex8(StringBuilder sb, long v) {
        sb.append(HEX[(int) ((v >>> 28) & 0xf)]);
        sb.append(HEX[(int) ((v >>> 24) & 0xf)]);
        sb.append(HEX[(int) ((v >>> 20) & 0xf)]);
        sb.append(HEX[(int) ((v >>> 16) & 0xf)]);
        sb.append(HEX[(int) ((v >>> 12) & 0xf)]);
        sb.append(HEX[(int) ((v >>> 8) & 0xf)]);
        sb.append(HEX[(int) ((v >>> 4) & 0xf)]);
        sb.append(HEX[(int) (v & 0xf)]);
    }

    void segments() {
        Listing listing = currentProgram.getListing();
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!b.isInitialized()) continue;
            AddressSet set = new AddressSet(b.getStart(), b.getEnd());
            long code = 0, data = 0, functions = 0;
            for (Instruction i : listing.getInstructions(set, true)) code += i.getLength();
            for (Data d : listing.getDefinedData(set, true)) data += d.getLength();
            for (Function f : currentProgram.getFunctionManager().getFunctions(set, true)) functions++;
            out.append("segment\t").append(b.getName()).append('\t');
            appendHex8(out, b.getStart().getOffset());
            out.append('\t').append(b.getSize()).append('\t').append(code).append('\t').append(data)
               .append('\t').append(functions).append('\n');
        }
    }

    void bodies() {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            long entry = f.getEntryPoint().getOffset();
            for (AddressRange r : f.getBody()) {
                out.append("body\t");
                appendHex8(out, entry);
                out.append('\t');
                appendHex8(out, r.getMinAddress().getOffset());
                out.append('\t');
                appendHex8(out, r.getMaxAddress().getOffset());
                out.append('\n');
            }
        }
    }

    void functions() throws Exception {
        bodies();
        Random random = new Random(1);
        List<Function> picked = new ArrayList<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.isThunk() || random.nextInt(SAMPLE) != 0) continue;
            picked.add(f);
        }
        int sample = picked.size();
        AtomicInteger decompiled = new AtomicInteger(), bad = new AtomicInteger(), warnings = new AtomicInteger();
        int workers = Math.max(1, Math.min(4, Math.min(picked.size() / 16 + 1, Runtime.getRuntime().availableProcessors())));
        if (workers == 1) {
            DecompInterface decompiler = new DecompInterface();
            try {
                decompiler.openProgram(currentProgram);
                for (Function f : picked) {
                    DecompileResults r = decompiler.decompileFunction(f, SECONDS, monitor);
                    if (!r.decompileCompleted() || r.getDecompiledFunction() == null) continue;
                    decompiled.incrementAndGet();
                    String c = r.getDecompiledFunction().getC();
                    if (c.contains("halt_baddata")) bad.incrementAndGet();
                    if (c.contains("WARNING")) warnings.incrementAndGet();
                }
            } finally {
                decompiler.dispose();
            }
        } else {
            AtomicInteger next = new AtomicInteger();
            ExecutorService pool = Executors.newFixedThreadPool(workers);
            List<Future<?>> tasks = new ArrayList<>();
            try {
                for (int w = 0; w < workers; w++) {
                    tasks.add(pool.submit(() -> {
                        DecompInterface decompiler = new DecompInterface();
                        try {
                            decompiler.openProgram(currentProgram);
                            for (int idx; (idx = next.getAndIncrement()) < picked.size(); ) {
                                DecompileResults r = decompiler.decompileFunction(picked.get(idx), SECONDS, monitor);
                                if (!r.decompileCompleted() || r.getDecompiledFunction() == null) continue;
                                decompiled.incrementAndGet();
                                String c = r.getDecompiledFunction().getC();
                                if (c.contains("halt_baddata")) bad.incrementAndGet();
                                if (c.contains("WARNING")) warnings.incrementAndGet();
                            }
                        } finally {
                            decompiler.dispose();
                        }
                    }));
                }
                for (Future<?> t : tasks) t.get();
            } finally {
                pool.shutdownNow();
            }
        }
        count("decompiler_sample", sample);
        count("decompiled", decompiled.get());
        count("decompiled_bad_data", bad.get());
        count("decompiled_warnings", warnings.get());
    }

    void registers() {
        TreeSet<String> found = new TreeSet<>();
        for (Reference r : currentProgram.getReferenceManager().getReferenceIterator(currentProgram.getMinAddress())) {
            MemoryBlock b = currentProgram.getMemory().getBlock(r.getToAddress());
            if (b == null || !b.getName().startsWith("io_")) continue;
            Function f = getFunctionContaining(r.getFromAddress());
            if (f == null || !(r.getReferenceType().isRead() || r.getReferenceType().isWrite())) continue;
            found.add(String.format("io\t%s\t%s\n", r.getToAddress(), f.getEntryPoint()));
        }
        found.forEach(out::append);
    }

    int calls() {
        Listing listing = currentProgram.getListing();
        Register mode = currentProgram.getRegister("TMode");
        Set<Function> with = new TreeSet<>(Comparator.comparing(Function::getEntryPoint));
        int indirect = 0;
        for (Instruction i : listing.getInstructions(true)) {
            boolean counted = i.getFlowType().isComputed() && i.getFlowType().isCall();
            if (counted) {
                indirect++;
                Function f = getFunctionContaining(i.getAddress());
                if (f != null) with.add(f);
                out.append("call\t");
                appendHex8(out, i.getAddress().getOffset());
                out.append('\t').append(thumb(i, mode)).append('\t');
                if (f == null) out.append('-');
                else appendHex8(out, f.getEntryPoint().getOffset());
                out.append('\n');
            }
            for (Reference r : i.getReferencesFrom()) {     // and where a run saw a call go from anywhere
                if (counted ? !r.getReferenceType().isCall() : r.getReferenceType() != RefType.COMPUTED_CALL) continue;
                Address to = r.getToAddress();
                Instruction there = listing.getInstructionAt(to);
                out.append("target\t");
                appendHex8(out, i.getAddress().getOffset());
                out.append('\t');
                appendHex8(out, to.getOffset());
                out.append('\t').append(getFunctionAt(to) != null ? '1' : '0').append('\t')
                   .append(there == null ? -1 : thumb(there, mode)).append('\n');
            }
        }
        for (Function f : with)
            for (Instruction i : listing.getInstructions(f.getBody(), true)) {
                out.append("code\t");
                appendHex8(out, i.getAddress().getOffset());
                out.append('\t').append(i.getLength()).append('\t').append(thumb(i, mode)).append('\n');
                if (!i.getFlowType().isComputed() || i.getFlowType().isCall()) continue;
                for (Reference r : i.getReferencesFrom())
                    if (r.getReferenceType().isJump()) {
                        out.append("jump\t");
                        appendHex8(out, i.getAddress().getOffset());
                        out.append('\t');
                        appendHex8(out, r.getToAddress().getOffset());
                        out.append('\n');
                    }
            }
        return indirect;
    }

    void errors() {
        Pattern flow = Pattern.compile("flow from ([0-9a-fA-F]{8})");
        Set<Function> failed = new TreeSet<>(Comparator.comparing(Function::getEntryPoint));
        Iterator<Bookmark> it = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);
        List<String> lines = new ArrayList<>();       // sorted below, as the other lines: by address
        int n = 0;
        while (it.hasNext()) {
            Bookmark b = it.next();
            n++;
            String words = b.getComment().replaceAll("\\s+", " "), from = "-", after = "-", modes = "-\t-";
            Matcher m = flow.matcher(words);
            if (m.find()) {
                Address a = toAddr(Long.parseLong(m.group(1), 16));
                from = a.toString();
                Instruction i = getInstructionAt(a);
                if (i != null && i.getFlowType().isCall() && i.getFallThrough() != null) after = i.getFallThrough().toString();
                Function f = getFunctionContaining(a);
                if (f != null) failed.add(f);
                modes = mode(i) + "\t" + (f == null ? "-" : mode(getInstructionAt(f.getEntryPoint())));
            }
            Address at = b.getAddress();
            String what = getFunctionAt(at) != null ? "function"
                : currentProgram.getListing().getDefinedDataContaining(at) != null ? "data"
                : getInstructionContaining(at) != null ? "code" : "none";
            String[] of = modes.split("\t", -1);
            lines.add(String.format("error\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", at, from, after, what, of[0],
                mode(getInstructionContaining(at)), of[1], words));
        }
        Collections.sort(lines);
        lines.forEach(out::append);
        for (Function f : failed)
            for (Reference r : getReferencesTo(f.getEntryPoint()))
                if (r.getReferenceType().isCall())
                    out.append(String.format("caller\t%s\t%s\n", f.getEntryPoint(), r.getFromAddress()));
        count("errors", n);
    }

    String mode(Instruction i) {
        return i == null ? "-" : String.valueOf(thumb(i, currentProgram.getRegister("TMode")));
    }

    static int thumb(Instruction i, Register mode) {
        return i.getLength() == 2 || BigInteger.ONE.equals(i.getValue(mode, false)) ? 1 : 0;
    }

    void count(String what, int number) {
        out.append("count\t" + what + "\t" + number + "\n");
    }

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length > 1 && getScriptArgs()[1].equals("calls")) {
            bodies();
            calls();
            Files.writeString(Path.of(getScriptArgs()[0], currentProgram.getName()), out);
            return;
        }
        segments();
        functions();
        registers();
        count("indirect_calls", calls());
        errors();
        Files.writeString(Path.of(getScriptArgs()[0], currentProgram.getName()), out);
    }
}
