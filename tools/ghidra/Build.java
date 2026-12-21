// Run by tools/tracks.py before the analysis of a new program, which holds the
// first segment. Arguments: the plan and the file to answer in. Lines of the
// plan:
//   first   name
//   bytes   name address flags file
//   blank   name address flags size     flags: some of r w x, v for volatile
//   run     address thumb size          a block that was executed
//   code    address thumb               disassemble there before analysis, in that mode
//   data    address size                no code
//   interwork address address          an indirect branch to a Thumb continuation
//   terminal address                    a Thumb call with no fallthrough here
//   jump    address                     a Thumb call instruction that is a far jump
//   call    address address             a jump that calls, and where that returns to
//   fixup   address name                an ARM function that Ghidra's call fixup of that name describes
//   switch  address table size target...    a Thumb switch that jumps by the table
//   arm_switch address table size target... an ARM switch that jumps by the table
//   entry   address thumb               where a function starts
//   noreturn address thumb              a function that doesn't return (symbols/noreturn.csv)
//   target  address thumb address thumb a computed call there went to a function there (a run)
//   measure 1                           project is not kept: skip Stack analyzer and keep context in RAM
import db.DBHandle;
import db.buffers.BufferMgr;
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.AbstractStoredProgramContext;
import ghidra.program.util.LanguageTranslator;
import ghidra.program.util.RangeMapAdapter;
import ghidra.program.util.RegisterValueStore;
import ghidra.util.task.TaskMonitor;
import java.io.ByteArrayInputStream;
import java.lang.reflect.Field;
import java.math.BigInteger;
import java.nio.file.*;
import java.util.*;

public class Build extends GhidraScript {
    // TreeMap-backed RangeMapAdapter for ProgramContext (TMode). Ghidra's
    // DatabaseRangeMapAdapter walks an uncached DB B-tree on every lookup
    // (~30% of analysis CPU), while its InMemoryRangeMapAdapter uses an
    // ArrayList with O(N) writes. Keeping context in a TreeMap gives O(log N)
    // reads and writes; when the project is kept (backing != null), Session
    // flushes the final ranges back to backing before saving.
    static final class ListRangeIter implements AddressRangeIterator {
        private final Iterator<AddressRange> it;
        ListRangeIter(List<AddressRange> list) { this.it = list.iterator(); }
        @Override public boolean hasNext() { return it.hasNext(); }
        @Override public AddressRange next() { return it.next(); }
        @Override public Iterator<AddressRange> iterator() { return this; }
    }

    public static final class FastRangeMap implements RangeMapAdapter {
        static final class Entry {
            final Address start;
            final Address end;
            final long startOff;
            final long endOff;
            final AddressSpace space;
            final AddressRange range;
            final byte[] value;
            Entry(Address s, Address e, byte[] v) {
                start = s;
                end = e;
                startOff = s.getOffset();
                endOff = e.getOffset();
                space = s.getAddressSpace();
                range = new AddressRangeImpl(s, e);
                value = v;
            }
        }

        final AddressSpace ramSpace;
        final TreeMap<Long, Entry> ramMap = new TreeMap<>(Long::compareUnsigned);
        final TreeMap<Address, Entry> otherMap = new TreeMap<>();
        final RangeMapAdapter backing;
        RegisterValueStore store;
        private volatile Entry last;

        FastRangeMap(AddressSpace ramSpace, RegisterValueStore store, RangeMapAdapter backing) {
            this.ramSpace = ramSpace;
            this.store = store;
            this.backing = backing;
        }

        public synchronized void flushToBacking() throws Exception {
            if (backing == null) return;
            backing.clearAll();
            for (Entry e : ramMap.values()) backing.set(e.start, e.end, e.value);
            for (Entry e : otherMap.values()) backing.set(e.start, e.end, e.value);
            Field fRm = RegisterValueStore.class.getDeclaredField("rangeMap");
            fRm.setAccessible(true);
            fRm.set(store, backing);
        }

        @Override public synchronized void clearAll() { ramMap.clear(); otherMap.clear(); last = null; }
        @Override public synchronized boolean isEmpty() { return ramMap.isEmpty() && otherMap.isEmpty(); }
        @Override public void checkWritableState() {}
        @Override public synchronized void invalidate() { last = null; }

        @Override
        public byte[] getValue(Address addr) {
            AddressSpace space = addr.getAddressSpace();
            long off = addr.getOffset();
            Entry l = last;
            if (l != null && l.space == space
                    && Long.compareUnsigned(off, l.startOff) >= 0
                    && Long.compareUnsigned(off, l.endOff) <= 0)
                return l.value;
            return getValueSlow(addr, space, off);
        }

        private synchronized byte[] getValueSlow(Address addr, AddressSpace space, long off) {
            if (space == ramSpace) {
                Map.Entry<Long, Entry> fe = ramMap.floorEntry(off);
                if (fe != null) {
                    Entry e = fe.getValue();
                    if (Long.compareUnsigned(off, e.endOff) <= 0) {
                        last = e;
                        return e.value;
                    }
                }
                return null;
            }
            Map.Entry<Address, Entry> fe = otherMap.floorEntry(addr);
            if (fe != null) {
                Entry e = fe.getValue();
                if (e.space.equals(space) && addr.compareTo(e.end) <= 0) {
                    last = e;
                    return e.value;
                }
            }
            return null;
        }

        @Override
        public AddressRange getValueRangeContaining(Address addr) {
            AddressSpace space = addr.getAddressSpace();
            long off = addr.getOffset();
            Entry l = last;
            if (l != null && l.space == space
                    && Long.compareUnsigned(off, l.startOff) >= 0
                    && Long.compareUnsigned(off, l.endOff) <= 0)
                return l.range;
            return getValueRangeContainingSlow(addr, space, off);
        }

        private synchronized AddressRange getValueRangeContainingSlow(Address addr, AddressSpace space, long off) {
            if (space == ramSpace) {
                Map.Entry<Long, Entry> fe = ramMap.floorEntry(off);
                if (fe != null) {
                    Entry e = fe.getValue();
                    if (Long.compareUnsigned(off, e.endOff) <= 0) {
                        last = e;
                        return e.range;
                    }
                }
                Address min = (fe != null) ? fe.getValue().end.next() : space.getMinAddress();
                Map.Entry<Long, Entry> ce = ramMap.ceilingEntry(off);
                Address max = (ce != null) ? ce.getValue().start.previous() : space.getMaxAddress();
                return new AddressRangeImpl(min, max);
            }
            Map.Entry<Address, Entry> fe = otherMap.floorEntry(addr);
            if (fe != null) {
                Entry e = fe.getValue();
                if (e.space.equals(space) && addr.compareTo(e.end) <= 0) {
                    last = e;
                    return e.range;
                }
            }
            Address min = (fe != null && fe.getValue().space.equals(space))
                ? fe.getValue().end.next() : space.getMinAddress();
            Map.Entry<Address, Entry> ce = otherMap.ceilingEntry(addr);
            Address max = (ce != null && ce.getValue().space.equals(space))
                ? ce.getValue().start.previous() : space.getMaxAddress();
            return new AddressRangeImpl(min, max);
        }

        @Override
        public synchronized void clearRange(Address start, Address end) {
            last = null;
            AddressSpace space = start.getAddressSpace();
            if (space == ramSpace) {
                long sOff = start.getOffset(), eOff = end.getOffset();
                Map.Entry<Long, Entry> fe = ramMap.floorEntry(sOff);
                if (fe != null) {
                    Entry e = fe.getValue();
                    if (Long.compareUnsigned(e.endOff, sOff) >= 0) {
                        ramMap.remove(e.startOff);
                        if (Long.compareUnsigned(e.startOff, sOff) < 0)
                            ramMap.put(e.startOff, new Entry(e.start, start.previous(), e.value));
                        if (Long.compareUnsigned(e.endOff, eOff) > 0) {
                            Address after = end.next();
                            ramMap.put(after.getOffset(), new Entry(after, e.end, e.value));
                        }
                    }
                }
                List<Entry> tail = new ArrayList<>();
                Iterator<Entry> it = ramMap.subMap(sOff, true, eOff, true).values().iterator();
                while (it.hasNext()) {
                    Entry e = it.next();
                    it.remove();
                    if (Long.compareUnsigned(e.endOff, eOff) > 0)
                        tail.add(new Entry(end.next(), e.end, e.value));
                }
                for (Entry t : tail) ramMap.put(t.startOff, t);
                return;
            }
            Map.Entry<Address, Entry> fe = otherMap.floorEntry(start);
            if (fe != null) {
                Entry e = fe.getValue();
                if (e.space.equals(space) && e.end.compareTo(start) >= 0) {
                    otherMap.remove(e.start);
                    if (e.start.compareTo(start) < 0)
                        otherMap.put(e.start, new Entry(e.start, start.previous(), e.value));
                    if (e.end.compareTo(end) > 0)
                        otherMap.put(end.next(), new Entry(end.next(), e.end, e.value));
                }
            }
            List<Entry> tail = new ArrayList<>();
            Iterator<Entry> it = otherMap.subMap(start, true, end, true).values().iterator();
            while (it.hasNext()) {
                Entry e = it.next();
                if (!e.space.equals(space)) continue;
                it.remove();
                if (e.end.compareTo(end) > 0)
                    tail.add(new Entry(end.next(), e.end, e.value));
            }
            for (Entry t : tail) otherMap.put(t.start, t);
        }

        @Override
        public synchronized void set(Address start, Address end, byte[] value) {
            clearRange(start, end);
            if (value == null) return;
            AddressSpace space = start.getAddressSpace();
            Address s = start, e = end;
            if (space == ramSpace) {
                long sOff = s.getOffset(), eOff = e.getOffset();
                Map.Entry<Long, Entry> prev = ramMap.lowerEntry(sOff);
                if (prev != null) {
                    Entry pe = prev.getValue();
                    if (Arrays.equals(pe.value, value) && pe.endOff + 1 == sOff) {
                        ramMap.remove(pe.startOff);
                        s = pe.start;
                        sOff = pe.startOff;
                    }
                }
                Map.Entry<Long, Entry> next = ramMap.higherEntry(sOff);
                if (next != null) {
                    Entry ne = next.getValue();
                    if (Arrays.equals(ne.value, value) && eOff + 1 == ne.startOff) {
                        ramMap.remove(ne.startOff);
                        e = ne.end;
                    }
                }
                Entry added = new Entry(s, e, value);
                ramMap.put(sOff, added);
                last = added;
                return;
            }
            Map.Entry<Address, Entry> prev = otherMap.lowerEntry(s);
            if (prev != null) {
                Entry pe = prev.getValue();
                if (pe.space.equals(space) && Arrays.equals(pe.value, value)) {
                    Address next = pe.end.next();
                    if (next != null && next.equals(s)) {
                        otherMap.remove(pe.start);
                        s = pe.start;
                    }
                }
            }
            Map.Entry<Address, Entry> next = otherMap.higherEntry(s);
            if (next != null) {
                Entry ne = next.getValue();
                if (ne.space.equals(space) && Arrays.equals(ne.value, value)) {
                    Address after = e.next();
                    if (after != null && after.equals(ne.start)) {
                        otherMap.remove(ne.start);
                        e = ne.end;
                    }
                }
            }
            Entry added = new Entry(s, e, value);
            otherMap.put(s, added);
            last = added;
        }

        @Override
        public synchronized AddressRangeIterator getAddressRangeIterator() {
            List<AddressRange> list = new ArrayList<>(ramMap.size() + otherMap.size());
            for (Entry e : ramMap.values()) list.add(e.range);
            for (Entry e : otherMap.values()) list.add(e.range);
            if (!ramMap.isEmpty() && !otherMap.isEmpty())
                list.sort(Comparator.comparing(AddressRange::getMinAddress));
            return new ListRangeIter(list);
        }

        @Override
        public synchronized AddressRangeIterator getAddressRangeIterator(Address start, Address end) {
            List<AddressRange> list = new ArrayList<>();
            AddressSpace space = start.getAddressSpace();
            if (space == ramSpace) {
                long sOff = start.getOffset(), eOff = end.getOffset();
                Map.Entry<Long, Entry> fe = ramMap.floorEntry(sOff);
                if (fe != null) {
                    Entry e = fe.getValue();
                    if (Long.compareUnsigned(e.endOff, sOff) >= 0) {
                        Address hi = Long.compareUnsigned(e.endOff, eOff) <= 0 ? e.end : end;
                        list.add(new AddressRangeImpl(start, hi));
                    }
                }
                for (Entry e : ramMap.subMap(sOff, false, eOff, true).values()) {
                    Address hi = Long.compareUnsigned(e.endOff, eOff) <= 0 ? e.end : end;
                    list.add(new AddressRangeImpl(e.start, hi));
                }
                return new ListRangeIter(list);
            }
            Map.Entry<Address, Entry> fe = otherMap.floorEntry(start);
            if (fe != null) {
                Entry e = fe.getValue();
                if (e.space.equals(space) && e.end.compareTo(start) >= 0) {
                    Address hi = e.end.compareTo(end) <= 0 ? e.end : end;
                    list.add(new AddressRangeImpl(start, hi));
                }
            }
            for (Entry e : otherMap.subMap(start, false, end, true).values()) {
                if (!e.space.equals(space)) continue;
                Address hi = e.end.compareTo(end) <= 0 ? e.end : end;
                list.add(new AddressRangeImpl(e.start, hi));
            }
            return new ListRangeIter(list);
        }

        @Override
        public void moveAddressRange(Address fromAddr, Address toAddr, long length, TaskMonitor monitor) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void setLanguage(LanguageTranslator t, Register r, TaskMonitor m) {
            throw new UnsupportedOperationException();
        }
    }

    void tuneProgram(boolean keepBacking) {
        // Keep the program DB buffers in RAM (default is 4 MB, which thrashes
        // LocalBufferFile on the 6 MB main firmware).
        try {
            DBHandle dbh = ((DomainObjectAdapterDB) currentProgram).getDBHandle();
            Field fbm = DBHandle.class.getDeclaredField("bufferMgr");
            fbm.setAccessible(true);
            Object bm = fbm.get(dbh);
            Field fmc = BufferMgr.class.getDeclaredField("maxCacheSize");
            fmc.setAccessible(true);
            fmc.setInt(bm, 8192);
        } catch (Throwable ignored) {}
        // Replace the base context register's DB-backed range map with FastRangeMap.
        try {
            AddressSpace ramSpace = currentProgram.getAddressFactory().getDefaultAddressSpace();
            ProgramContext ctx = currentProgram.getProgramContext();
            Register baseCtx = ctx.getBaseContextRegister();
            Field fMap = AbstractStoredProgramContext.class.getDeclaredField("registerValueMap");
            fMap.setAccessible(true);
            @SuppressWarnings("unchecked")
            Map<Register, RegisterValueStore> rmap = (Map<Register, RegisterValueStore>) fMap.get(ctx);
            ctx.getRegisterValueRangeContaining(baseCtx, currentProgram.getMinAddress());
            RegisterValueStore store = rmap.get(baseCtx);
            if (store == null) {
                RangeMapAdapter backing = null;
                if (keepBacking) {
                    var create = ctx.getClass().getDeclaredMethod("createNewRangeMapAdapter", Register.class);
                    create.setAccessible(true);
                    backing = (RangeMapAdapter) create.invoke(ctx, baseCtx);
                }
                FastRangeMap mem = new FastRangeMap(ramSpace, null, backing);
                store = new RegisterValueStore(baseCtx, mem, true);
                mem.store = store;
                rmap.put(baseCtx, store);
            } else {
                Field fRm = RegisterValueStore.class.getDeclaredField("rangeMap");
                fRm.setAccessible(true);
                RangeMapAdapter old = (RangeMapAdapter) fRm.get(store);
                if (!(old instanceof FastRangeMap)) {
                    FastRangeMap mem = new FastRangeMap(ramSpace, store, keepBacking ? old : null);
                    AddressRangeIterator it = old.getAddressRangeIterator();
                    while (it.hasNext()) {
                        AddressRange r = it.next();
                        mem.set(r.getMinAddress(), r.getMaxAddress(), old.getValue(r.getMinAddress()));
                    }
                    fRm.set(store, mem);
                }
            }
        } catch (Throwable ignored) {}
    }

    void disassemble(AddressSet set, boolean thumb) {
        if (!set.isEmpty()) new ArmDisassembleCommand(set, null, thumb).applyTo(currentProgram, monitor);
    }

    Function function(Address a, boolean thumb) throws Exception {
        if (getInstructionAt(a) == null) disassemble(new AddressSet(a, a), thumb);
        // Build.java only creates functions on fresh entries; skip when already created (e.g. a target also in entry)
        if (getFunctionAt(a) == null) new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
        Function f = getFunctionAt(a);
        if (f == null) throw new Exception("no function at " + a);
        BigInteger mode = getInstructionAt(a).getValue(currentProgram.getRegister("TMode"), false);
        if (thumb != BigInteger.ONE.equals(mode)) throw new Exception("not " + (thumb ? "Thumb" : "ARM") + " at " + a);
        return f;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        List<String> rawLines = Files.readAllLines(Path.of(args[0]));
        boolean measureOnly = false;
        for (String line : rawLines) {
            if (line.equals("measure\t1")) { measureOnly = true; break; }
        }
        tuneProgram(!measureOnly);
        Memory memory = currentProgram.getMemory();
        Register mode = currentProgram.getRegister("TMode");
        AddressSet arm = new AddressSet(), thumb = new AddressSet();
        List<String[]> more = new ArrayList<>();
        for (String line : rawLines) {
            String[] f = line.split("\t");
            if (f[0].equals("measure")) {
                continue;
            } else if (f[0].equals("first")) {
                memory.getBlocks()[0].setName(f[1]);
            } else if (f[0].equals("run")) {
                Address a = toAddr(Long.decode(f[1]));
                boolean t = f[2].equals("1");
                (t ? thumb : arm).add(a);
                currentProgram.getProgramContext().setValue(mode, a, a.add(Math.max(1, Integer.parseInt(f[3]) - 1)),
                    t ? BigInteger.ONE : BigInteger.ZERO);
            } else if (f[0].equals("code")) {
                Address a = toAddr(Long.decode(f[1]));
                (f[2].equals("1") ? thumb : arm).add(a);
            } else if (!f[0].equals("bytes") && !f[0].equals("blank")) {
                more.add(f);
            } else {
                MemoryBlock block;
                Address a = toAddr(Long.decode(f[2]));
                if (f[0].equals("bytes")) {
                    byte[] data = Files.readAllBytes(Path.of(f[4]));
                    block = memory.createInitializedBlock(f[1], a, new ByteArrayInputStream(data), data.length, monitor, false);
                } else {
                    block = memory.createUninitializedBlock(f[1], a, Long.decode(f[4]), false);
                }
                block.setPermissions(f[3].contains("r"), f[3].contains("w"), f[3].contains("x"));
                block.setVolatile(f[3].contains("v"));
            }
        }
        // it finds a function that returned in every run, and clears what follows the calls
        setAnalysisOption(currentProgram, "Non-Returning Functions - Discovered", "false");
        if (measureOnly) {
            // Stack variables do not affect any Stats.java or Grow.java output; keep enabled when saving a project.
            setAnalysisOption(currentProgram, "Stack", "false");
        }
        AddressSet switchCode = new AddressSet(), armSwitchCode = new AddressSet();
        List<String[]> switches = new ArrayList<>();
        for (String[] f : more) {
            Address a = toAddr(Long.decode(f[1]));
            if (f[0].equals("data")) createData(a, new ArrayDataType(ByteDataType.dataType, Integer.parseInt(f[2]), 1));
            if (f[0].equals("fixup")) function(a, false).setCallFixup(f[2]);
            if (f[0].equals("jump") || f[0].equals("terminal")) {
                new ArmDisassembleCommand(a, new AddressSet(a, a.add(3)), true).applyTo(currentProgram, monitor);
                if (f[0].equals("terminal")) getInstructionAt(a).setFallThrough(null);
                else getInstructionAt(a).setFlowOverride(FlowOverride.BRANCH);
            }
            if (f[0].equals("switch") || f[0].equals("arm_switch")) {
                Address table = toAddr(Long.decode(f[2]));
                createData(table, new ArrayDataType(ByteDataType.dataType, Integer.parseInt(f[3]), 1));
                AddressSet dest = f[0].equals("switch") ? switchCode : armSwitchCode;
                dest.add(a);
                for (int i = 4; i < f.length; i++) dest.add(toAddr(Long.decode(f[i])));
                switches.add(f);
            }
        }
        disassemble(switchCode, true);
        disassemble(armSwitchCode, false);
        for (String[] f : switches) {
            Instruction call = getInstructionAt(toAddr(Long.decode(f[1])));
            for (int i = 4; i < f.length; i++)
                call.addMnemonicReference(toAddr(Long.decode(f[i])), RefType.COMPUTED_JUMP, SourceType.ANALYSIS);
        }
        // before the code of the runs: what Ghidra disassembles skips what follows a call to them
        List<Function> noreturn = new ArrayList<>();
        for (String[] f : more) {
            if (!f[0].equals("noreturn")) continue;
            Address a = toAddr(Long.decode(f[1]));
            boolean t = f[2].equals("1");
            for (int size : t ? new int[] {2, 4} : new int[] {4})      // that instruction alone
                if (getInstructionAt(a) == null)
                    new ArmDisassembleCommand(a, new AddressSet(a, a.add(size - 1)), t).applyTo(currentProgram, monitor);
            Instruction i = getInstructionAt(a);
            if (i == null) throw new Exception("no instruction at " + a);
            Function fn = getFunctionAt(a);
            if (fn == null)
                fn = currentProgram.getFunctionManager().createFunction(null, a, new AddressSet(a, i.getMaxAddress()), SourceType.DEFAULT);
            fn.setNoReturn(true);
            noreturn.add(fn);
        }
        for (Function fn : noreturn) {      // then their code, which may call each other
            Instruction i = getInstructionAt(fn.getEntryPoint());
            AddressSet next = new AddressSet();
            for (Address to : i.getFlows()) next.add(to);
            if (i.getFallThrough() != null) next.add(i.getFallThrough());
            disassemble(next, BigInteger.ONE.equals(i.getValue(mode, false)));
            CreateFunctionCmd.fixupFunctionBody(currentProgram, fn, monitor);
        }
        disassemble(thumb, true);
        disassemble(arm, false);
        AddressSet jumpFlows = new AddressSet();
        for (String[] f : more) {
            Address a = toAddr(Long.decode(f[1]));
            if (f[0].equals("jump")) for (Address to : getInstructionAt(a).getFlows()) jumpFlows.add(to);
            if (f[0].equals("interwork")) {
                Address to = toAddr(Long.decode(f[2]));
                getInstructionAt(a).addMnemonicReference(to, RefType.COMPUTED_JUMP, SourceType.ANALYSIS);
            }
            if (f[0].equals("call")) {
                getInstructionAt(a).setFlowOverride(FlowOverride.CALL);
                getInstructionAt(a).setFallThrough(toAddr(Long.decode(f[2])));
            }
        }
        disassemble(jumpFlows, true);
        AddressSet entryThumb = new AddressSet(), entryArm = new AddressSet();
        for (String[] f : more) {
            if (!f[0].equals("entry")) continue;
            Address a = toAddr(Long.decode(f[1]));
            if (getInstructionAt(a) == null) (f[2].equals("1") ? entryThumb : entryArm).add(a);
        }
        disassemble(entryThumb, true);
        disassemble(entryArm, false);
        for (String[] f : more)
            if (f[0].equals("entry")) function(toAddr(Long.decode(f[1])), f[2].equals("1"));
        AddressSet targetThumb = new AddressSet(), targetArm = new AddressSet();
        for (String[] f : more) {
            if (!f[0].equals("target")) continue;
            Address site = toAddr(Long.decode(f[1])), to = toAddr(Long.decode(f[3]));
            if (getInstructionAt(site) == null) (f[2].equals("1") ? targetThumb : targetArm).add(site);
            if (getInstructionAt(to) == null) (f[4].equals("1") ? targetThumb : targetArm).add(to);
        }
        disassemble(targetThumb, true);
        disassemble(targetArm, false);
        for (String[] f : more) {
            if (!f[0].equals("target")) continue;
            Address site = toAddr(Long.decode(f[1])), to = toAddr(Long.decode(f[3]));
            function(to, f[4].equals("1"));
            getInstructionAt(site).addMnemonicReference(to, RefType.COMPUTED_CALL, SourceType.ANALYSIS);
        }
        for (Function fn : noreturn) CreateFunctionCmd.fixupFunctionBody(currentProgram, fn, monitor);    // with what came since
        Files.writeString(Path.of(args[1]), "built\n");
    }
}
