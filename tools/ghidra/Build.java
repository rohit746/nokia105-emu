// Run by tools/tracks.py before the analysis of a new program, which holds the
// first segment. Arguments: the plan and the file to answer in. Lines of the
// plan:
//   first   name
//   bytes   name address flags file
//   blank   name address flags size     flags: some of r w x, v for volatile
//   run     address thumb size          a block that was executed
//   data    address size                no code
//   jump    address                     a Thumb call instruction that is a far jump
//   call    address address             a jump that calls, and where that returns to
//   fixup   address name                an ARM function that Ghidra's call fixup of that name describes
//   switch  address table size target...    a Thumb call that jumps by the table behind it
//   entry   address thumb               where a function starts
//   noreturn address thumb              a function that doesn't return (symbols/noreturn.csv)
//   target  address thumb address thumb a computed call there went to a function there (a run)
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.*;
import java.util.*;

public class Build extends GhidraScript {
    void disassemble(AddressSet set, boolean thumb) {
        new ArmDisassembleCommand(set, null, thumb).applyTo(currentProgram, monitor);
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

    void table(String[] f) throws Exception {
        Address call = toAddr(Long.decode(f[1])), table = toAddr(Long.decode(f[2]));
        createData(table, new ArrayDataType(ByteDataType.dataType, Integer.parseInt(f[3]), 1));
        AddressSet code = new AddressSet(call, call);
        for (int i = 4; i < f.length; i++) code.add(toAddr(Long.decode(f[i])));
        disassemble(code, true);
        for (int i = 4; i < f.length; i++)
            getInstructionAt(call).addMnemonicReference(toAddr(Long.decode(f[i])), RefType.COMPUTED_JUMP, SourceType.ANALYSIS);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Memory memory = currentProgram.getMemory();
        Register mode = currentProgram.getRegister("TMode");
        AddressSet arm = new AddressSet(), thumb = new AddressSet();
        List<String[]> more = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            String[] f = line.split("\t");
            if (f[0].equals("first")) {
                memory.getBlocks()[0].setName(f[1]);
            }
            else if (f[0].equals("run")) {
                Address a = toAddr(Long.decode(f[1]));
                boolean t = f[2].equals("1");
                (t ? thumb : arm).add(a);
                currentProgram.getProgramContext().setValue(mode, a, a.add(Math.max(1, Integer.parseInt(f[3]) - 1)),
                    t ? BigInteger.ONE : BigInteger.ZERO);
            }
            else if (!f[0].equals("bytes") && !f[0].equals("blank")) {
                more.add(f);
            }
            else {
                MemoryBlock block;
                Address a = toAddr(Long.decode(f[2]));
                if (f[0].equals("bytes")) {
                    byte[] data = Files.readAllBytes(Path.of(f[4]));
                    block = memory.createInitializedBlock(f[1], a, new ByteArrayInputStream(data), data.length, monitor, false);
                }
                else {
                    block = memory.createUninitializedBlock(f[1], a, Long.decode(f[4]), false);
                }
                block.setPermissions(f[3].contains("r"), f[3].contains("w"), f[3].contains("x"));
                block.setVolatile(f[3].contains("v"));
            }
        }
        // it finds a function that returned in every run, and clears what follows the calls
        setAnalysisOption(currentProgram, "Non-Returning Functions - Discovered", "false");
        for (String[] f : more) {
            Address a = toAddr(Long.decode(f[1]));
            if (f[0].equals("data")) createData(a, new ArrayDataType(ByteDataType.dataType, Integer.parseInt(f[2]), 1));
            if (f[0].equals("fixup")) function(a, false).setCallFixup(f[2]);
            if (f[0].equals("jump")) {
                new ArmDisassembleCommand(a, new AddressSet(a, a.add(3)), true).applyTo(currentProgram, monitor);
                getInstructionAt(a).setFlowOverride(FlowOverride.BRANCH);
            }
            if (f[0].equals("switch")) table(f);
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
        for (String[] f : more) {
            Address a = toAddr(Long.decode(f[1]));
            if (f[0].equals("jump")) for (Address to : getInstructionAt(a).getFlows()) disassemble(new AddressSet(to, to), true);
            if (f[0].equals("call")) {
                getInstructionAt(a).setFlowOverride(FlowOverride.CALL);
                getInstructionAt(a).setFallThrough(toAddr(Long.decode(f[2])));
            }
        }
        for (String[] f : more)
            if (f[0].equals("entry")) function(toAddr(Long.decode(f[1])), f[2].equals("1"));
        for (String[] f : more) {
            if (!f[0].equals("target")) continue;
            Address site = toAddr(Long.decode(f[1])), to = toAddr(Long.decode(f[3]));
            if (getInstructionAt(site) == null) disassemble(new AddressSet(site, site), f[2].equals("1"));
            function(to, f[4].equals("1"));
            getInstructionAt(site).addMnemonicReference(to, RefType.COMPUTED_CALL, SourceType.ANALYSIS);
        }
        for (Function fn : noreturn) CreateFunctionCmd.fixupFunctionBody(currentProgram, fn, monitor);    // with what came since
        Files.writeString(Path.of(args[1]), "built\n");
    }
}
