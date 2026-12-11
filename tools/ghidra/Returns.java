// Run by tools/tracks.py after the analysis of a program, before anything
// else. Arguments: the file to answer in. A call to a function that doesn't
// return (symbols/noreturn.csv) doesn't go on after it, and Ghidra makes it
// so; but a computed call can go elsewhere too, as the runs saw: it goes on.
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.math.BigInteger;
import java.nio.file.*;

public class Returns extends GhidraScript {
    @Override
    public void run() throws Exception {
        int n = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (!f.hasNoReturn()) continue;
            for (Reference r : getReferencesTo(f.getEntryPoint())) {
                Instruction call = getInstructionAt(r.getFromAddress());
                if (call == null || !call.getFlowType().isComputed() || call.getFlowOverride() != FlowOverride.CALL_RETURN)
                    continue;
                call.setFlowOverride(FlowOverride.NONE);
                Address next = call.getFallThrough();
                boolean thumb = BigInteger.ONE.equals(call.getValue(currentProgram.getRegister("TMode"), false));
                if (next != null && getInstructionAt(next) == null)
                    new ArmDisassembleCommand(new AddressSet(next), null, thumb).applyTo(currentProgram, monitor);
                Function caller = getFunctionContaining(call.getAddress());
                if (caller != null) CreateFunctionCmd.fixupFunctionBody(currentProgram, caller, monitor);
                n++;
            }
        }
        Files.writeString(Path.of(getScriptArgs()[0]), n + "\n");
    }
}
