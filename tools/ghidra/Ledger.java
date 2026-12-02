// Run by tools/ledger.py, which decides what to change. Arguments: a file of
// addresses (to write: with module and name, both empty to take the name
// away), the file to answer in, and "read" or "write".
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.StringPropertyMap;
import java.math.BigInteger;
import java.nio.file.*;
import java.util.*;

public class Ledger extends GhidraScript {
    // "module<tab>name" as last applied
    static final String APPLIED = "ledger";
    static final String UNSORTED = "unsorted";

    Symbol named(Address a) {
        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a);
        return s != null && s.getSource() == SourceType.USER_DEFINED ? s : null;
    }

    String kind(Address a) {
        if (getFunctionAt(a) == null) return "label";
        Register t = currentProgram.getRegister("TMode");
        BigInteger v = currentProgram.getProgramContext().getValue(t, a, false);
        return v != null && v.signum() != 0 ? "thumb" : "arm";
    }

    String symbol(Symbol s) {
        if (s == null || s.getParentNamespace() instanceof Function) return "\t";
        return s.getParentNamespace().isGlobal() ? "\t" + s.getName()
            : s.getParentNamespace().getName(true) + "\t" + s.getName();
    }

    void change(Address a, String module, String name) throws Exception {
        Symbol s = named(a);
        Function f = getFunctionAt(a);
        if (name.isEmpty()) {
            if (f != null) {
                f.setName(null, SourceType.DEFAULT);
                f.setParentNamespace(currentProgram.getGlobalNamespace());
            }
            else if (s != null) s.delete();
            return;
        }
        SymbolTable table = currentProgram.getSymbolTable();
        Namespace global = currentProgram.getGlobalNamespace(), ns = global;
        if (!module.equals(UNSORTED)) {
            ns = table.getNamespace(module, global);
            if (ns == null) ns = table.createNameSpace(global, module, SourceType.USER_DEFINED);
        }
        if (s == null && f == null) table.createLabel(a, name, ns, SourceType.USER_DEFINED).setPrimary();
        else (f != null ? f.getSymbol() : s).setNameAndNamespace(name, ns, SourceType.USER_DEFINED);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        boolean write = args[2].equals("write");
        StringPropertyMap applied = currentProgram.getUsrPropertyManager().getStringPropertyMap(APPLIED);
        if (applied == null && write)
            applied = currentProgram.getUsrPropertyManager().createStringPropertyMap(APPLIED);
        TreeSet<Address> answer = new TreeSet<>();
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            String[] f = line.split("\t", -1);
            Address a = toAddr(Long.decode(f[0]));
            answer.add(a);
            if (!write) continue;
            change(a, f[1], f[2]);
            if (f[2].isEmpty()) applied.remove(a);
            else applied.add(a, f[1] + "\t" + f[2]);
        }
        for (Symbol s : currentProgram.getSymbolTable().getSymbolIterator(true))
            if (s.isPrimary() && s.getSource() == SourceType.USER_DEFINED && s.getAddress().isMemoryAddress()
                && !(s.getParentNamespace() instanceof Function))
                answer.add(s.getAddress());
        if (applied != null)
            for (AddressIterator it = applied.getPropertyIterator(); it.hasNext();) answer.add(it.next());
        StringBuilder out = new StringBuilder();
        for (Address a : answer) {
            String base = applied == null ? null : applied.getString(a);
            out.append(String.format("0x%08x\t%s\t%s\t%s\n", a.getOffset(), kind(a), symbol(named(a)),
                base == null ? "\t" : base));
        }
        Files.writeString(Path.of(args[1]), out);
    }
}
