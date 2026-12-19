// Run by tools/tracks.py on a program it built, after the analysis. Arguments:
// the plan and the file to write the listing to. Lines of the plan:
//   entry   address thumb       a function starts there (tools/gaps.py says why)
//   leaf    address thumb       an uncalled leaf function (disassemble and create
//                               function without re-running constant-reference analysis)
//   data    address size kind   data: read, copied, string, unicode, cstring,
//                               wstring, string_part, pointers, padding, fill,
//                               table, copy,
//                               descriptor, wintab, standard
//   target  address thumb address thumb   a computed call there goes to a
//                               function there (tools/indirect.py says why)
//   inside  address address     no function starts at the first: it is in the
//                               function at the second (tools/tracks.py, INSIDE)
//   clear   address size        take away the data or the code in no function
//                               there, which the runs or a sound flow contradict
//   resume  address thumb from  disassemble at address in that mode and fix up
//                               the body of the function containing from
//   infunc  address size thumb fn   disassemble unreachable code strictly inside
//                                   function fn (without altering fn's CFG body)
// The analysis then follows what the new functions lead to; data leads to
// nothing. Lines of the listing:
//   code      address size thumb owned    an instruction, 1 if in a function
//   data      address size referenced     defined data, 1 if anything refers to it
//   function  address                     where a function starts
//   ref       address from reads          a reference to an undefined address
//                                         from a function or defined data,
//                                         1 if what refers to it reads it
//   flow      address                     an undefined address a function's
//                                         flow goes to: a jump, call or the
//                                         next instruction
// Addresses and sizes only: nothing of the firmware.
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.util.*;

public class Grow extends GhidraScript {
    private static final char[] HEX = "0123456789abcdef".toCharArray();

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

    private static void putIntLE(ByteArrayOutputStream buf, int v) {
        buf.write(v & 0xff);
        buf.write((v >>> 8) & 0xff);
        buf.write((v >>> 16) & 0xff);
        buf.write((v >>> 24) & 0xff);
    }

    private void dumpBinary(Path target, Listing listing, ghidra.program.model.lang.Register mode,
                            ReferenceManager refs, AddressSet inFunction) throws Exception {
        ByteArrayOutputStream codeBuf = new ByteArrayOutputStream(1 << 20);
        ByteArrayOutputStream dataBuf = new ByteArrayOutputStream(1 << 16);
        ByteArrayOutputStream fnBuf = new ByteArrayOutputStream(1 << 16);
        ByteArrayOutputStream flowBuf = new ByteArrayOutputStream(1 << 12);
        ByteArrayOutputStream refBuf = new ByteArrayOutputStream(1 << 16);
        int nCode = 0, nData = 0, nFn = 0, nFlow = 0, nRef = 0;
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!b.isInitialized()) continue;
            AddressSet set = new AddressSet(b.getStart(), b.getEnd());
            AddressRangeIterator fnRanges = inFunction.getAddressRanges(b.getStart(), true);
            AddressRange curFnRange = fnRanges.hasNext() ? fnRanges.next() : null;
            InstructionIterator it = listing.getInstructions(set, true);
            Instruction cur = it.hasNext() ? it.next() : null;
            while (cur != null) {
                Instruction nextInsn = it.hasNext() ? it.next() : null;
                Address addr = cur.getAddress();
                while (curFnRange != null && curFnRange.getMaxAddress().compareTo(addr) < 0)
                    curFnRange = fnRanges.hasNext() ? fnRanges.next() : null;
                boolean owned = curFnRange != null && curFnRange.getMinAddress().compareTo(addr) <= 0;
                putIntLE(codeBuf, (int) addr.getOffset());
                int len = cur.getLength();
                codeBuf.write(len & 0xff);
                codeBuf.write(len == 2 || BigInteger.ONE.equals(cur.getValue(mode, false)) ? 1 : 0);
                codeBuf.write(owned ? 1 : 0);
                codeBuf.write(0);
                nCode++;
                Address next = cur.getFallThrough();
                if (owned && next != null && (nextInsn == null || !next.equals(nextInsn.getAddress()))) {
                    CodeUnit cu = listing.getCodeUnitContaining(next);
                    if (!(cu instanceof Instruction) && !(cu instanceof Data && ((Data) cu).isDefined())) {
                        putIntLE(flowBuf, (int) next.getOffset());
                        nFlow++;
                    }
                }
                cur = nextInsn;
            }
            AddressSet referenced = new AddressSet();
            for (Address to : refs.getReferenceDestinationIterator(set, true)) referenced.add(to);
            for (Data d : listing.getDefinedData(set, true)) {
                putIntLE(dataBuf, (int) d.getAddress().getOffset());
                putIntLE(dataBuf, d.getLength());
                dataBuf.write(referenced.intersects(d.getMinAddress(), d.getMaxAddress()) ? 1 : 0);
                dataBuf.write(0);
                dataBuf.write(0);
                dataBuf.write(0);
                nData++;
            }
            for (Function f : currentProgram.getFunctionManager().getFunctions(set, true)) {
                putIntLE(fnBuf, (int) f.getEntryPoint().getOffset());
                nFn++;
            }
            for (Address to : refs.getReferenceDestinationIterator(set, true)) {
                CodeUnit cu = listing.getCodeUnitContaining(to);
                if (cu instanceof Instruction || (cu instanceof Data && ((Data) cu).isDefined())) continue;
                int toOff = (int) to.getOffset();
                for (Reference r : refs.getReferencesTo(to)) {
                    Address from = r.getFromAddress();
                    boolean fromFn = inFunction.contains(from);
                    if (!fromFn && listing.getDefinedDataContaining(from) == null) continue;
                    if (r.getReferenceType().isFlow()) {
                        if (fromFn) {
                            putIntLE(flowBuf, toOff);
                            nFlow++;
                        }
                        continue;
                    }
                    putIntLE(refBuf, toOff);
                    putIntLE(refBuf, (int) from.getOffset());
                    refBuf.write(r.getReferenceType().isRead() ? 1 : 0);
                    refBuf.write(0);
                    refBuf.write(0);
                    refBuf.write(0);
                    nRef++;
                }
            }
        }
        Path part = Path.of(target + ".part");
        try (BufferedOutputStream out = new BufferedOutputStream(new FileOutputStream(part.toFile()), 65536)) {
            out.write(new byte[] {'G', 'R', 'W', '2'});
            ByteArrayOutputStream hdr = new ByteArrayOutputStream(20);
            putIntLE(hdr, nCode);
            putIntLE(hdr, nData);
            putIntLE(hdr, nFn);
            putIntLE(hdr, nFlow);
            putIntLE(hdr, nRef);
            hdr.writeTo(out);
            codeBuf.writeTo(out);
            dataBuf.writeTo(out);
            fnBuf.writeTo(out);
            flowBuf.writeTo(out);
            refBuf.writeTo(out);
        }
        Files.move(part, target);
    }

    DataType type(String kind, int size) {
        switch (kind) {
            case "string":
            case "cstring": return new TerminatedStringDataType();
            case "unicode":
            case "wstring": return new TerminatedUnicodeDataType();
            case "string_part": return new ArrayDataType(ByteDataType.dataType, size, 1);
            case "pointers": return size == 4 ? PointerDataType.dataType : new ArrayDataType(PointerDataType.dataType, size / 4, 4);
            default:
                if (size == 1) return ByteDataType.dataType;
                if (size == 2 && !kind.equals("padding")) return WordDataType.dataType;
                if (size == 4 && kind.equals("read")) return DWordDataType.dataType;
                return new ArrayDataType(ByteDataType.dataType, size, 1);
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        boolean changed = false;
        Listing listing = currentProgram.getListing();
        List<String[]> lines = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            if (!line.isEmpty()) lines.add(line.split("\t"));
        }
        // Collect pre-existing error bookmarks outside functions so stale ones
        // cleared by valid disassembly below can be removed without hiding new errors.
        BookmarkManager bm = currentProgram.getBookmarkManager();
        List<Bookmark> oldLooseErrors = new ArrayList<>();
        boolean hadClear = false;
        for (String[] f : lines) {
            if (f[0].equals("clear")) { hadClear = true; break; }
        }
        if (hadClear) {
            for (Iterator<Bookmark> it = bm.getBookmarksIterator(BookmarkType.ERROR); it.hasNext(); ) {
                Bookmark b = it.next();
                if (getFunctionContaining(b.getAddress()) == null) oldLooseErrors.add(b);
            }
        }
        // Apply clears first, then batch-disassemble entries and targets by mode.
        AddressSet disThumb = new AddressSet(), disArm = new AddressSet();
        boolean skipAnalyze = false;
        for (String[] f : lines) {
            if (f[0].equals("leaf") || f[0].equals("data")) skipAnalyze = true;
        }
        for (String[] f : lines) {
            if (f[0].equals("clear")) {
                Address a = toAddr(Long.decode(f[1]));
                Address end = a.add(Long.parseLong(f[2]) - 1);
                for (Address at = a; at.compareTo(end) <= 0; at = at.next())
                    if (getFunctionContaining(at) != null) throw new Exception(at + " is in a function");
                listing.clearCodeUnits(a, end, false);
                bm.removeBookmarks(new AddressSet(a, end), BookmarkType.ERROR, monitor);
                if (!skipAnalyze) changed = true;
            } else if (f[0].equals("entry") || f[0].equals("leaf") || f[0].equals("resume")) {
                Address a = toAddr(Long.decode(f[1]));
                (f[2].equals("1") ? disThumb : disArm).add(a);
            } else if (f[0].equals("infunc")) {
                Address a = toAddr(Long.decode(f[1]));
                (f[3].equals("1") ? disThumb : disArm).add(a);
            } else if (f[0].equals("target")) {
                Address to = toAddr(Long.decode(f[3]));
                (f[4].equals("1") ? disThumb : disArm).add(to);
            }
        }
        if (!disThumb.isEmpty()) new ArmDisassembleCommand(disThumb, null, true).applyTo(currentProgram, monitor);
        if (!disArm.isEmpty()) new ArmDisassembleCommand(disArm, null, false).applyTo(currentProgram, monitor);
        var mode = currentProgram.getRegister("TMode");
        for (String[] f : lines) {
            if (f[0].equals("clear")) continue;
            Address a = toAddr(Long.decode(f[1]));
            if (f[0].equals("entry") || f[0].equals("leaf")) {
                if (getFunctionAt(a) == null) new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                if (getFunctionAt(a) == null) throw new Exception("no function at " + a);
                if (f[0].equals("entry")) changed = true;
            } else if (f[0].equals("resume")) {
                Function fn = getFunctionContaining(toAddr(Long.decode(f[3])));
                if (fn == null) throw new Exception("no function at " + f[3]);
                CreateFunctionCmd.fixupFunctionBody(currentProgram, fn, monitor);
                changed = true;
            } else if (f[0].equals("infunc")) {
                // Disassembled in the first pass without extending fn's body so
                // unreachable trampolines/NOPs do not add orphan paths to CFG slicers.
            } else if (f[0].equals("target")) {
                Address to = toAddr(Long.decode(f[3]));
                boolean thumb = f[4].equals("1");
                if (getFunctionAt(to) == null) new CreateFunctionCmd(to).applyTo(currentProgram, monitor);
                if (getFunctionAt(to) == null) throw new Exception("no function at " + to);
                if (thumb != BigInteger.ONE.equals(listing.getInstructionAt(to).getValue(mode, false)))
                    throw new Exception("not " + (thumb ? "Thumb" : "ARM") + " at " + to);
                listing.getInstructionAt(a).addMnemonicReference(to, RefType.COMPUTED_CALL, SourceType.ANALYSIS);
                changed = true;
            } else if (f[0].equals("inside")) {
                Address in = toAddr(Long.decode(f[2]));
                Function outer = getFunctionAt(in);
                if (outer == null) throw new Exception("no function at " + in);
                if (getFunctionAt(a) != null) currentProgram.getFunctionManager().removeFunction(a);
                CreateFunctionCmd.fixupFunctionBody(currentProgram, outer, monitor);
                if (!outer.getBody().contains(a)) throw new Exception(a + " is not in the function at " + in);
                changed = true;
            } else if (f[0].equals("data")) {
                int size = Integer.parseInt(f[2]);
                DataUtilities.ClearDataMode clearMode =
                    (f[3].equals("table") || f[3].equals("copy") || f[3].equals("descriptor") || f[3].equals("wintab")
                     || f[3].equals("standard") || f[3].equals("cstring") || f[3].equals("wstring"))
                    ? DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA
                    : DataUtilities.ClearDataMode.CHECK_FOR_SPACE;
                Data d = DataUtilities.createData(currentProgram, a, type(f[3], size), size, clearMode);
                if (d.getLength() != size) throw new Exception(f[3] + " at " + a + " is " + d.getLength() + " bytes");
            }
        }
        if (hadClear) {
            for (Bookmark b : oldLooseErrors) {
                Address ba = b.getAddress();
                if (listing.getInstructionContaining(ba) != null && getFunctionContaining(ba) != null)
                    bm.removeBookmark(b);
            }
        }
        if (changed) analyzeChanges(currentProgram);
        if (args.length > 2 && args[2].equals("nodump")) {
            Files.writeString(Path.of(args[1] + ".part"), "ok\n");
            Files.move(Path.of(args[1] + ".part"), Path.of(args[1]));
            return;
        }
        ReferenceManager refs = currentProgram.getReferenceManager();
        AddressSet inFunction = new AddressSet();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true))
            inFunction.add(f.getBody());
        if (args.length > 2 && args[2].equals("bin")) {
            dumpBinary(Path.of(args[1]), listing, mode, refs, inFunction);
            return;
        }
        StringBuilder sb = new StringBuilder(65536);
        try (BufferedWriter out = new BufferedWriter(new FileWriter(args[1] + ".part"), 65536)) {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                if (!b.isInitialized()) continue;
                AddressSet set = new AddressSet(b.getStart(), b.getEnd());
                AddressRangeIterator fnRanges = inFunction.getAddressRanges(b.getStart(), true);
                AddressRange curFnRange = fnRanges.hasNext() ? fnRanges.next() : null;
                InstructionIterator it = listing.getInstructions(set, true);
                Instruction cur = it.hasNext() ? it.next() : null;
                while (cur != null) {
                    Instruction nextInsn = it.hasNext() ? it.next() : null;
                    Address addr = cur.getAddress();
                    while (curFnRange != null && curFnRange.getMaxAddress().compareTo(addr) < 0)
                        curFnRange = fnRanges.hasNext() ? fnRanges.next() : null;
                    boolean owned = curFnRange != null && curFnRange.getMinAddress().compareTo(addr) <= 0;
                    sb.append("code\t");
                    appendHex8(sb, addr.getOffset());
                    int len = cur.getLength();
                    sb.append('\t').append(len).append('\t')
                      .append(len == 2 || BigInteger.ONE.equals(cur.getValue(mode, false)) ? '1' : '0')
                      .append('\t').append(owned ? '1' : '0').append('\n');
                    Address next = cur.getFallThrough();
                    if (owned && next != null && (nextInsn == null || !next.equals(nextInsn.getAddress()))) {
                        CodeUnit cu = listing.getCodeUnitContaining(next);
                        if (!(cu instanceof Instruction) && !(cu instanceof Data && ((Data) cu).isDefined())) {
                            sb.append("flow\t");
                            appendHex8(sb, next.getOffset());
                            sb.append('\n');
                        }
                    }
                    if (sb.length() >= 60000) { out.write(sb.toString()); sb.setLength(0); }
                    cur = nextInsn;
                }
                AddressSet referenced = new AddressSet();
                for (Address to : refs.getReferenceDestinationIterator(set, true)) referenced.add(to);
                for (Data d : listing.getDefinedData(set, true)) {
                    sb.append("data\t");
                    appendHex8(sb, d.getAddress().getOffset());
                    sb.append('\t').append(d.getLength())
                      .append('\t').append(referenced.intersects(d.getMinAddress(), d.getMaxAddress()) ? '1' : '0')
                      .append('\n');
                    if (sb.length() >= 60000) { out.write(sb.toString()); sb.setLength(0); }
                }
                for (Function f : currentProgram.getFunctionManager().getFunctions(set, true)) {
                    sb.append("function\t");
                    appendHex8(sb, f.getEntryPoint().getOffset());
                    sb.append('\n');
                    if (sb.length() >= 60000) { out.write(sb.toString()); sb.setLength(0); }
                }
                for (Address to : refs.getReferenceDestinationIterator(set, true)) {
                    CodeUnit cu = listing.getCodeUnitContaining(to);
                    if (cu instanceof Instruction || (cu instanceof Data && ((Data) cu).isDefined())) continue;
                    for (Reference r : refs.getReferencesTo(to)) {
                        Address from = r.getFromAddress();     // code in no function is Ghidra's guess
                        boolean fromFn = inFunction.contains(from);
                        if (!fromFn && listing.getDefinedDataContaining(from) == null) continue;
                        if (r.getReferenceType().isFlow()) {    // where code goes is no data
                            if (fromFn) {
                                sb.append("flow\t");
                                appendHex8(sb, to.getOffset());
                                sb.append('\n');
                            }
                            continue;
                        }
                        sb.append("ref\t");
                        appendHex8(sb, to.getOffset());
                        sb.append('\t');
                        appendHex8(sb, from.getOffset());
                        sb.append('\t').append(r.getReferenceType().isRead() ? '1' : '0').append('\n');
                    }
                    if (sb.length() >= 60000) { out.write(sb.toString()); sb.setLength(0); }
                }
            }
            if (sb.length() > 0) out.write(sb.toString());
        }
        Files.move(Path.of(args[1] + ".part"), Path.of(args[1]));
    }
}
