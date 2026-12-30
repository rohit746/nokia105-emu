// Run by tools/dspghidra.py on the DSP's program in its project: writes what the decompiler makes of
// each function. Arguments: the file for the code, and the file for the counts, which gets a line for
// each function: its address in words, how it went ("ok", or the decompiler's error), and its warnings.
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.PrintWriter;
import java.util.*;
import java.util.regex.*;

public class TeakDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        decompiler.setOptions(new DecompileOptions());
        decompiler.openProgram(currentProgram);
        Pattern warning = Pattern.compile("WARNING: ([^*]*?)(?: at | 0x|\\(|\\*/|$)", Pattern.MULTILINE);
        try (PrintWriter code = new PrintWriter(getScriptArgs()[0]); PrintWriter counts = new PrintWriter(getScriptArgs()[1])) {
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                if (getInstructionAt(function.getEntryPoint()) == null) {
                    continue;       // outside of the image
                }
                DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
                DecompiledFunction made = results.getDecompiledFunction();
                String text = made == null ? "" : made.getC();
                code.println("// " + function.getEntryPoint() + "\n" + text);
                Set<String> warnings = new TreeSet<>();
                for (Matcher m = warning.matcher(text); m.find();) {
                    warnings.add(m.group(1).strip());
                }
                counts.println(String.join("\t", Long.toHexString(function.getEntryPoint().getAddressableWordOffset()),
                    results.decompileCompleted() && made != null ? "ok" : String.valueOf(results.getErrorMessage()).strip().replaceAll("\\s+", " "),
                    String.join("; ", warnings)));
            }
        }
    }
}
