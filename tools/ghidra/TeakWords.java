// Run by tools/dspghidra.py: how the processor module reads each of the 65,536 first words, with 0x1234
// behind it. Argument: the file to answer in, which gets a line for each: the number of words and the
// text, or nothing where there is no instruction.
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.*;
import java.io.PrintWriter;

public class TeakWords extends GhidraScript {
    @Override
    public void run() throws Exception {
        Language language = currentProgram.getLanguage();
        Address place = language.getDefaultSpace().getAddress(0x1000, true);
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (int word = 0; word < 0x10000; word++) {
                MemBuffer bytes = new ByteMemBufferImpl(place, new byte[] { (byte) word, (byte) (word >> 8), 0x34, 0x12 }, false);
                ProcessorContextImpl context = new ProcessorContextImpl(language);
                try {
                    InstructionPrototype read = language.parse(bytes, context, false);
                    out.println(read.getLength() / 2 + "\t" + new PseudoInstruction(place, read, bytes, context));
                }
                catch (UnknownInstructionException | InsufficientBytesException e) {
                    out.println();
                }
            }
        }
    }
}
