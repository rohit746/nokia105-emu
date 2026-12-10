// Run by tools/tracks.py on a program it built, after the analysis. Arguments:
// the plan and the file to write the listing to. Lines of the plan:
//   entry   address thumb       a function starts there (tools/gaps.py says why)
//   data    address size kind   data: read, string, unicode, pointers, padding, fill
//   target  address thumb address thumb   a computed call there goes to a
//                               function there (tools/indirect.py says why)
//   inside  address address     no function starts at the first: it is in the
//                               function at the second (tools/tracks.py, INSIDE)
//   clear   address size        take away the data or the code in no function
//                               there, which the runs contradict
// The analysis then follows what the new functions lead to; data leads to
// nothing. Lines of the listing:
//   code      address size thumb owned    an instruction, 1 if in a function
//   data      address size                defined data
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

public class Grow extends GhidraScript {
    DataType type(String kind, int size) {
        switch (kind) {
            case "string": return new TerminatedStringDataType();
            case "unicode": return new TerminatedUnicodeDataType();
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
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            String[] f = line.split("\t");
            Address a = toAddr(Long.decode(f[1]));
            if (f[0].equals("clear")) {
                Address end = a.add(Long.parseLong(f[2]) - 1);
                for (Address at = a; at.compareTo(end) <= 0; at = at.next())
                    if (getFunctionContaining(at) != null) throw new Exception(at + " is in a function");
                listing.clearCodeUnits(a, end, false);
                changed = true;
            } else if (f[0].equals("entry")) {
                boolean thumb = f[2].equals("1");
                new ArmDisassembleCommand(new AddressSet(a, a), null, thumb).applyTo(currentProgram, monitor);
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                if (getFunctionAt(a) == null) throw new Exception("no function at " + a);
                changed = true;
            } else if (f[0].equals("target")) {
                Address to = toAddr(Long.decode(f[3]));
                boolean thumb = f[4].equals("1");
                new ArmDisassembleCommand(new AddressSet(to, to), null, thumb).applyTo(currentProgram, monitor);
                new CreateFunctionCmd(to).applyTo(currentProgram, monitor);
                if (getFunctionAt(to) == null) throw new Exception("no function at " + to);
                if (thumb != BigInteger.ONE.equals(listing.getInstructionAt(to).getValue(currentProgram.getRegister("TMode"), false)))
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
                Data d = DataUtilities.createData(currentProgram, a, type(f[3], size), size,
                    DataUtilities.ClearDataMode.CHECK_FOR_SPACE);
                if (d.getLength() != size) throw new Exception(f[3] + " at " + a + " is " + d.getLength() + " bytes");
            }
        }
        if (changed) analyzeChanges(currentProgram);
        var mode = currentProgram.getRegister("TMode");
        ReferenceManager refs = currentProgram.getReferenceManager();
        AddressSet inFunction = new AddressSet();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true))
            inFunction.add(f.getBody());
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(args[1] + ".part")))) {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                if (!b.isInitialized()) continue;
                AddressSet set = new AddressSet(b.getStart(), b.getEnd());
                InstructionIterator it = listing.getInstructions(set, true);
                Instruction cur = it.hasNext() ? it.next() : null;
                while (cur != null) {
                    Instruction nextInsn = it.hasNext() ? it.next() : null;
                    Address addr = cur.getAddress();
                    boolean owned = inFunction.contains(addr);
                    out.printf("code\t%s\t%d\t%d\t%d\n", addr, cur.getLength(),
                        BigInteger.ONE.equals(cur.getValue(mode, false)) ? 1 : 0, owned ? 1 : 0);
                    Address next = cur.getFallThrough();
                    if (owned && next != null && (nextInsn == null || !next.equals(nextInsn.getAddress())) &&
                            listing.getInstructionContaining(next) == null &&
                            listing.getDefinedDataContaining(next) == null)
                        out.printf("flow\t%s\n", next);
                    cur = nextInsn;
                }
                for (Data d : listing.getDefinedData(set, true))
                    out.printf("data\t%s\t%d\n", d.getAddress(), d.getLength());
                for (Function f : currentProgram.getFunctionManager().getFunctions(set, true))
                    out.printf("function\t%s\n", f.getEntryPoint());
                for (Address to : refs.getReferenceDestinationIterator(set, true)) {
                    if (listing.getInstructionContaining(to) != null || listing.getDefinedDataContaining(to) != null) continue;
                    for (Reference r : refs.getReferencesTo(to)) {
                        Address from = r.getFromAddress();     // code in no function is Ghidra's guess
                        boolean fromFn = inFunction.contains(from);
                        if (!fromFn && listing.getDefinedDataContaining(from) == null) continue;
                        if (r.getReferenceType().isFlow()) {    // where code goes is no data
                            if (fromFn) out.printf("flow\t%s\n", to);
                            continue;
                        }
                        out.printf("ref\t%s\t%s\t%d\n", to, from, r.getReferenceType().isRead() ? 1 : 0);
                    }
                }
            }
        }
        Files.move(Path.of(args[1] + ".part"), Path.of(args[1]));
    }
}
