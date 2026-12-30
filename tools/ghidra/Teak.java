// Run by tools/dspghidra.py on the DSP's program, right after its import: follows the code and makes
// its functions. Arguments: the file to answer in, and the places to start from, in words.
//
// It goes where Ghidra's own instructions say, by the rules of tools/dspdis.py (docs/DSP-CODE.md,
// "The disassembler"): behind a call only once something in the function returns; behind a push of a
// constant and a jump to a register, at that constant; and last from the first word that isn't 0
// behind each jump or return, until nothing is new.
//
// The answer has a line for each instruction, for tools/dspghidra.py to compare:
//   ins ADDRESS WORDS FLOW FALLTHROUGH|- TARGET,TARGET...|- repeated|- TEXT
// and one for each count: count NAME NUMBER.
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.app.plugin.core.analysis.ConstantPropagationContextEvaluator;
import ghidra.program.model.address.*;
import ghidra.program.model.data.Undefined2DataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.*;
import ghidra.program.util.SymbolicPropogator;
import java.math.BigInteger;
import java.nio.file.*;
import java.util.*;

public class Teak extends GhidraScript {
    private static final String OUTSIDE = "outside";
    private AddressSpace code;
    private long end;                               // the first word behind the program
    private int words;
    private final Map<Long, Instruction> found = new TreeMap<>();
    private final Set<Long> behind = new TreeSet<>(), returning = new HashSet<>(), invalid = new TreeSet<>();
    private final Set<Long> called = new TreeSet<>(), starts = new TreeSet<>(), outside = new TreeSet<>();
    private final Map<Long, Set<Long>> before = new HashMap<>(), waiting = new HashMap<>();
    private final Deque<Long> todo = new ArrayDeque<>();

    private Address at(long word) throws Exception {
        return code.getAddress(word, true);
    }

    private long word(Address address) {
        return address.getAddressableWordOffset();
    }

    private Instruction disassemble(long word) throws Exception {
        Address place = at(word);
        Instruction there = getInstructionAt(place);
        if (there == null) {
            new DisassembleCommand(place, new AddressSet(place), false).applyTo(currentProgram, monitor);
            there = getInstructionAt(place);
        }
        if (there != null) {
            mark(there, word);
        }
        return there;
    }

    /** Sets what an instruction says of another one, which Ghidra does itself only for those that it
        reaches in the same run: that it is repeated, ends a block, or jumps behind a pushed address. */
    private void mark(Instruction ins, long word) throws Exception {
        long next = word + ins.getLength() / 2;
        switch (ins.getMnemonicString()) {
            case "rep" -> set(next, "repeated", 1);
            case "push" -> {
                if (ins.getLength() == 4) {
                    set(next, "pushed", 1);
                }
            }
            case "bkrep" -> {
                long last = getShort(at(word + 1)) & 0xffff;
                set(last, "start", next);
                set(last, "end1", 1);
                set(last - 1, "start", next);
                set(last - 1, "end2", 1);
            }
            default -> { }
        }
    }

    private void set(long word, String register, long value) throws Exception {
        Address place = at(word);
        Instruction there = getInstructionAt(place);
        if (there != null) {        // it was reached another way first
            clearListing(place, there.getMaxAddress());
        }
        currentProgram.getProgramContext().setValue(currentProgram.getRegister(register), place, place.add(1), BigInteger.valueOf(value));
        if (there != null) {
            new DisassembleCommand(place, new AddressSet(place), false).applyTo(currentProgram, monitor);
            found.put(word, getInstructionAt(place));
        }
    }

    private void go(long word, Long source) {
        if (word >= end) {
            outside.add(word);
            return;
        }
        if (source != null) {
            link(source, word);
        }
        todo.push(word);
    }

    private void link(long source, long word) {
        before.computeIfAbsent(word, w -> new HashSet<>()).add(source);
        if (returning.contains(word)) {
            returns(source);
        }
    }

    /** A call of a function (null where a register holds it) that returns to the word behind. */
    private void call(Long function, long source, long back) {
        if (function != null) {
            called.add(function);
            go(function, null);
        }
        if (function == null || function >= end || returning.contains(function)) {
            go(back, source);
        }
        else {
            waiting.computeIfAbsent(function, f -> new LinkedHashSet<>()).add(source << 16 | back);
        }
    }

    /** A path leads from this word to a return, and so from all before it. */
    private void returns(long word) {
        Deque<Long> next = new ArrayDeque<>(List.of(word));
        while (!next.isEmpty()) {
            long place = next.pop();
            if (!returning.add(place)) {
                continue;
            }
            next.addAll(before.getOrDefault(place, Set.of()));
            Set<Long> calls = waiting.remove(place);
            for (long each : calls == null ? Set.<Long>of() : calls) {
                go(each & 0xffff, each >> 16);
            }
        }
    }

    private void follow() throws Exception {
        while (!todo.isEmpty()) {
            long place = todo.pop();
            Instruction last = null;
            while (place < end && !found.containsKey(place)) {
                Instruction ins = disassemble(place);
                if (ins == null) {
                    invalid.add(place);
                    break;
                }
                found.put(place, ins);
                if (last != null) {
                    link(word(last.getAddress()), place);
                }
                long next = place + ins.getLength() / 2;
                FlowType flow = ins.getFlowType();
                Address[] to = ins.getDefaultFlows();
                if (flow.isCall()) {
                    long back = next;
                    if (last != null && says(ins, "pushed")) {      // it returns to the constant that was pushed
                        back = last.getScalar(0).getUnsignedValue();
                        behind.add(next);
                        if (back != next) {
                            ins.setFallThrough(at(back));
                        }
                    }
                    call(to.length > 0 ? word(to[0]) : null, place, back);
                    break;
                }
                for (Address target : to) {
                    go(word(target), place);
                }
                if (flow.isTerminal()) {
                    returns(place);
                }
                if (!flow.hasFallthrough()) {
                    behind.add(next);
                    break;
                }
                last = ins;
                place = next;
            }
            if (last != null && found.containsKey(place)) {
                link(word(last.getAddress()), place);
            }
        }
    }

    private boolean says(Instruction ins, String register) {
        BigInteger value = ins.getValue(currentProgram.getRegister(register), false);
        return value != null && value.signum() != 0;
    }

    private boolean covered(long word) throws Exception {
        return getInstructionContaining(at(word)) != null;
    }

    private void fill() throws Exception {
        Set<Long> tried = new HashSet<>();
        for (boolean more = true; more;) {
            more = false;
            for (long place : new ArrayList<>(behind)) {
                while (place < end && getShort(at(place)) == 0) {
                    place++;
                }
                if (place < end && !covered(place) && tried.add(place)) {
                    starts.add(place);
                    go(place, null);
                    follow();
                    more = true;
                    break;
                }
            }
        }
    }

    private void functions() throws Exception {
        MemoryBlock rest = currentProgram.getMemory().createUninitializedBlock(OUTSIDE, at(end), (0x10000 - end) * 2, false);
        rest.setPermissions(true, false, true);
        FunctionManager manager = currentProgram.getFunctionManager();
        for (long word : outside) {     // there is no code to see there: a name, for what goes to it
            Address place = at(word);
            manager.createFunction(String.format("outside_%04x", word), place, new AddressSet(place), SourceType.ANALYSIS);
        }
        Set<Long> entries = new TreeSet<>(starts);
        entries.addAll(called);
        for (long word : entries) {
            if (word >= end || !found.containsKey(word)) {
                continue;
            }
            Address place = at(word);
            if (getFunctionAt(place) == null) {
                new CreateFunctionCmd(place).applyTo(currentProgram, monitor);
            }
            Function function = getFunctionAt(place);
            if (function != null && called.contains(word) && !returning.contains(word)) {
                function.setNoReturn(true);
            }
        }
        for (Function function : manager.getFunctions(true)) {
            // only with a convention of its own does the decompiler heed that rets takes arguments off the stack
            function.setCallingConvention(Function.DEFAULT_CALLING_CONVENTION_STRING);
            for (Instruction ins : currentProgram.getListing().getInstructions(function.getBody(), true)) {
                if (ins.getMnemonicString().equals("rets")) {
                    function.setStackPurgeSize((int) ins.getScalar(0).getUnsignedValue());
                }
            }
        }
    }

    /** The words of data memory that the code names, by itself or in a register that it has just set. */
    private void data() throws Exception {
        AddressSpace space = currentProgram.getAddressFactory().getAddressSpace("data");
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if (word(function.getEntryPoint()) < end) {
                new SymbolicPropogator(currentProgram).flowConstants(function.getEntryPoint(), function.getBody(),
                    new ConstantPropagationContextEvaluator(monitor, true), true, monitor);
            }
        }
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {      // [page:0x12], where the page is 0
            List<Instruction> named = new ArrayList<>();
            boolean moved = false;
            for (Instruction ins : currentProgram.getListing().getInstructions(function.getBody(), true)) {
                moved |= ins.getMnemonicString().equals("load") && ins.toString().endsWith("page") && !ins.toString().contains(" 0x0,");
                if (ins.toString().contains("[page:")) {
                    named.add(ins);
                }
            }
            for (Instruction ins : moved ? List.<Instruction>of() : named) {
                int operand = ins.getDefaultOperandRepresentation(0).contains("[page:") ? 0 : 1;
                String shown = ins.getDefaultOperandRepresentation(operand);
                Address place = space.getAddress(Long.decode(shown.substring(shown.indexOf(':') + 1, shown.indexOf(']'))), true);
                RefType how = ins.getOperandRefType(operand);
                createMemoryReference(ins, operand, place, how.isData() ? how : RefType.DATA);
            }
        }
        for (Address place : currentProgram.getReferenceManager().getReferenceDestinationIterator(space.getMinAddress(), true)) {
            if (!place.getAddressSpace().equals(space)) {
                continue;
            }
            Data there = getDataAt(place);
            if (there == null || !(there.getDataType() instanceof Undefined2DataType)) {
                clearListing(place, place.add(1));
                createData(place, Undefined2DataType.dataType);
            }
            words++;
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        code = currentProgram.getAddressFactory().getDefaultAddressSpace();
        end = word(currentProgram.getMemory().getBlock(at(0)).getEnd()) + 1;
        for (int i = 1; i < args.length; i++) {
            long word = Long.decode(args[i]);
            starts.add(word);
            go(word, null);
        }
        follow();
        fill();
        functions();
        data();
        StringBuilder out = new StringBuilder();
        for (Instruction ins : found.values()) {
            StringJoiner to = new StringJoiner(",");
            for (Address target : ins.getDefaultFlows()) {
                to.add(Long.toHexString(word(target)));
            }
            Address next = ins.getFallThrough();
            out.append(String.join("\t", "ins", Long.toHexString(word(ins.getAddress())), "" + ins.getLength() / 2,
                ins.getFlowType().getName(), next == null ? "-" : Long.toHexString(word(next)),
                to.length() == 0 ? "-" : to.toString(), says(ins, "repeated") ? "repeated" : "-", ins.toString())).append('\n');
        }
        out.append("count\tinvalid\t" + invalid.size() + "\n");
        out.append("count\tfunctions\t" + (currentProgram.getFunctionManager().getFunctionCount() - outside.size()) + "\n");
        out.append("count\twithout an effect\t" + found.values().stream().filter(
            ins -> Arrays.stream(ins.getPcode()).anyMatch(op -> op.getOpcode() == PcodeOp.CALLOTHER)).count() + "\n");
        out.append("count\twords of data\t" + words + "\n");
        out.append("count\toutside\t" + outside.size() + "\n");
        Files.writeString(Path.of(args[0]), out);
    }
}
