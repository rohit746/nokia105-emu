// Run by tools/tracks.py on a program it built, after the analysis. Arguments:
// the plan and the file to write the listing to. Lines of the plan:
//   entry   address thumb     a function starts there (tools/gaps.py says why)
// The analysis then follows what the new functions lead to. Lines of the listing:
//   code      address size thumb owned    an instruction, 1 if in a function
//   data      address size          defined data
//   function  address               where a function starts
// Addresses and sizes only: nothing of the firmware.
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;

public class Grow extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        boolean changed = false;
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            String[] f = line.split("\t");
            Address a = toAddr(Long.decode(f[1]));
            if (f[0].equals("entry")) {
                boolean thumb = f[2].equals("1");
                new ArmDisassembleCommand(new AddressSet(a, a), null, thumb).applyTo(currentProgram, monitor);
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                if (getFunctionAt(a) == null) throw new Exception("no function at " + a);
                changed = true;
            }
        }
        if (changed) analyzeChanges(currentProgram);
        Listing listing = currentProgram.getListing();
        var mode = currentProgram.getRegister("TMode");
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(args[1] + ".part")))) {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                if (!b.isInitialized()) continue;
                AddressSet set = new AddressSet(b.getStart(), b.getEnd());
                for (Instruction i : listing.getInstructions(set, true))
                    out.printf("code\t%s\t%d\t%d\t%d\n", i.getAddress(), i.getLength(),
                        BigInteger.ONE.equals(i.getValue(mode, false)) ? 1 : 0,
                        listing.getFunctionContaining(i.getAddress()) == null ? 0 : 1);
                for (Data d : listing.getDefinedData(set, true))
                    out.printf("data\t%s\t%d\n", d.getAddress(), d.getLength());
                for (Function f : currentProgram.getFunctionManager().getFunctions(set, true))
                    out.printf("function\t%s\n", f.getEntryPoint());
            }
        }
        Files.move(Path.of(args[1] + ".part"), Path.of(args[1]));
    }
}
