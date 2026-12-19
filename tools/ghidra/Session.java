// Run by tools/headless.py after the analysis of a new program, to keep Ghidra
// open for the steps that follow: it runs our scripts on the program, one after
// the other as asked, each as if Ghidra had been started for it with
// -noanalysis. Arguments: a directory and the process that asks. A request is
// the file N.request there (N = 0, 1, ...), put in place whole: the name of a
// script and its arguments, one per line, or "end". The answer is N.done: "ok",
// or "failed" and why. After "end" Ghidra analyses no more and saves the program
// unless it was imported read-only; after a failure, or when the process that
// asks is gone, it keeps nothing.
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.util.AbstractStoredProgramContext;
import ghidra.program.util.RegisterValueStore;
import java.io.*;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.*;
import java.util.*;

public class Session extends HeadlessScript {
    private void flushFastContext() throws Exception {
        ProgramContext ctx = currentProgram.getProgramContext();
        Register baseCtx = ctx.getBaseContextRegister();
        Field fMap = AbstractStoredProgramContext.class.getDeclaredField("registerValueMap");
        fMap.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<Register, RegisterValueStore> rmap = (Map<Register, RegisterValueStore>) fMap.get(ctx);
        RegisterValueStore store = rmap.get(baseCtx);
        if (store == null) return;
        Field fRm = RegisterValueStore.class.getDeclaredField("rangeMap");
        fRm.setAccessible(true);
        Object rm = fRm.get(store);
        if (rm != null && rm.getClass().getSimpleName().equals("FastRangeMap")) {
            Method flush = rm.getClass().getMethod("flushToBacking");
            int tx = currentProgram.startTransaction("flush context");
            boolean ok = false;
            try {
                flush.invoke(rm);
                ok = true;
            } finally {
                currentProgram.endTransaction(tx, ok);
            }
        }
    }

    @Override
    public void run() throws Exception {
        end(true);      // each script has its own transaction, as when it runs alone
        Path folder = Path.of(getScriptArgs()[0]);
        ProcessHandle asker = ProcessHandle.of(Long.parseLong(getScriptArgs()[1])).orElse(null);
        for (int n = 0; ; n++) {
            Path request = folder.resolve(n + ".request");
            for (int waited = 0; !Files.exists(request); waited++) {
                if (waited % 100 == 0 && (asker == null || !asker.isAlive())) {
                    setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
                    return;
                }
                Thread.sleep(10);
            }
            List<String> lines = Files.readAllLines(request);
            if (lines.get(0).equals("end")) {
                flushFastContext();
                // what Ghidra would analyse after its scripts: a run with -noanalysis doesn't
                setHeadlessContinuationOption(HeadlessContinuationOption.ABORT);
                return;
            }
            String answer = "ok\n";
            try {
                runScript(lines.get(0), lines.subList(1, lines.size()).toArray(new String[0]), state);
            }
            catch (Exception e) {
                StringWriter why = new StringWriter();
                e.printStackTrace(new PrintWriter(why));
                answer = "failed\n" + why;
                setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
            }
            Path part = folder.resolve(n + ".part");
            Files.writeString(part, answer);
            Files.move(part, folder.resolve(n + ".done"), StandardCopyOption.ATOMIC_MOVE);
            if (!answer.equals("ok\n")) return;
        }
    }
}
