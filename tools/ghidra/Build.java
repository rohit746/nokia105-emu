// Run by tools/tracks.py before the analysis of a new program, which holds the
// first segment. Arguments: the plan and the file to answer in. Lines of the
// plan:
//   first   name
//   bytes   name address flags file
//   blank   name address flags size     flags: some of r w x, v for volatile
//   run     address thumb size          a block that was executed
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.*;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.*;

public class Build extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Memory memory = currentProgram.getMemory();
        Register mode = currentProgram.getRegister("TMode");
        AddressSet arm = new AddressSet(), thumb = new AddressSet();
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
        new ArmDisassembleCommand(thumb, null, true).applyTo(currentProgram, monitor);
        new ArmDisassembleCommand(arm, null, false).applyTo(currentProgram, monitor);
        Files.writeString(Path.of(args[1]), "built\n");
    }
}
