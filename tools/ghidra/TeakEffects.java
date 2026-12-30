// Run by tools/teak_effects.py: has Ghidra's emulator do what tools/teakra_effects.cpp has teakra do,
// with the same input and output. Arguments: a language, its input and the file to answer in, and so on.
import ghidra.app.script.GhidraScript;
import ghidra.app.plugin.processors.sleigh.*;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.emu.*;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeProgram;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.*;
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.util.*;

public class TeakEffects extends GhidraScript {
    private static final int START = 0x1000, STOP = 0x1080;
    private final TreeMap<Integer, Boolean> data = new TreeMap<>(), code = new TreeMap<>();
    private PcodeExecutorState<byte[]> memory;
    private AddressSpace dataSpace, codeSpace;
    private final Map<Address, RegisterValue> says = new HashMap<>();
    private Integer direct;     // where an instruction writes, if that is an operand of its own

    private static int filled(int address, int salt) {
        return ((address + salt) * 0x9e3b ^ address >> 5) & 0xffff;
    }

    private void put(AddressSpace space, int address, int value) {
        memory.setVar(space, address, 2, true, new byte[] { (byte) value, (byte) (value >> 8) });
    }

    private int get(AddressSpace space, int address) {
        byte[] two = memory.getVar(space, address, 2, true, Reason.INSPECT);
        return two[0] & 0xff | (two[1] & 0xff) << 8;
    }

    private int code(int address) {
        return address >= START && address <= STOP ? 0 : filled(address, 7);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        for (int i = 0; i < args.length; i += 3) {
            test((SleighLanguage) DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(args[i])), args[i + 1], args[i + 2]);
        }
    }

    private void test(SleighLanguage language, String input, String output) throws Exception {
        dataSpace = language.getAddressFactory().getAddressSpace("data");
        codeSpace = language.getDefaultSpace();
        PcodeEmulator machine = new PcodeEmulator(language, new PcodeEmulationCallbacks<byte[]>() {
            // The emulator takes the address of an operand such as [0x1234], which counts bytes, for one
            // that counts words, and so uses the word at twice the address: put the right one there
            @Override
            public void beforeExecuteInstruction(PcodeThread<byte[]> thread, Instruction ins, PcodeProgram program) {
                // it also hands what an instruction says of another one only to the next: keep it for all
                try {
                    ((SleighParserContext) ((PseudoInstruction) ins).getParserContext()).applyCommits(new DisassemblerContextAdapter() {
                        @Override
                        public void setFutureRegisterValue(Address address, RegisterValue value) {
                            says.merge(address, value, RegisterValue::combineValues);
                        }
                    });
                }
                catch (MemoryAccessException e) {
                    throw new AssertionError(e);
                }
                direct = null;
                for (PcodeOp op : program.getCode()) {
                    for (Varnode node : op.getInputs()) {
                        if (node.getAddress().getAddressSpace().equals(dataSpace)) {
                            int address = (int) node.getAddress().getAddressableWordOffset();
                            put(dataSpace, 2 * address & 0xffff, get(dataSpace, address));
                            data.put(2 * address & 0xffff, false);
                        }
                    }
                    if (op.getOutput() != null && op.getOutput().getAddress().getAddressSpace().equals(dataSpace)) {
                        direct = (int) op.getOutput().getAddress().getAddressableWordOffset();
                    }
                }
            }

            @Override
            public void afterExecuteInstruction(PcodeThread<byte[]> thread, Instruction ins) {
                if (direct != null) {
                    int value = get(dataSpace, 2 * direct & 0xffff);
                    put(dataSpace, 2 * direct & 0xffff, filled(2 * direct & 0xffff, 0));
                    put(dataSpace, direct, value);
                    data.put(direct, true);
                }
            }

            @Override
            public void afterStore(PcodeThread<byte[]> thread, PcodeOp op, AddressSpace space, byte[] offset, int size, byte[] value) {
                int address = offset[0] & 0xff | (offset[1] & 0xff) << 8;
                (space.equals(dataSpace) ? data : code).put(address, true);
            }
        });
        memory = machine.getSharedState();
        for (int address = 0; address < 0x10000; address++) {
            put(dataSpace, address, filled(address, 0));
            put(codeSpace, address, code(address));
        }
        PcodeThread<byte[]> one = machine.newThread();
        try (BufferedReader in = Files.newBufferedReader(Path.of(input));
                PrintWriter out = new PrintWriter(output)) {
            List<Register> fields = new ArrayList<>();
            for (String name : in.readLine().split(" ")) {
                fields.add(Objects.requireNonNull(language.getRegister(name), name));
            }
            List<Register> hidden = new ArrayList<>();      // what teakra starts with at 0
            for (Register register : language.getRegisters()) {
                if (register.isBaseRegister() && !fields.contains(register) && !register.isProcessorContext()) {
                    hidden.add(register);
                }
            }
            for (String line; (line = in.readLine()) != null;) {
                String[] parts = line.split(" ");
                int steps = Integer.parseInt(parts[0]), at = START;
                String[] words = parts[1].split(",");
                // a thread remembers what instructions of an earlier program said of an address
                PcodeThread<byte[]> thread = steps > 0 ? one : machine.newThread();
                PcodeExecutorState<byte[]> state = thread.getState();
                for (String word : words) {
                    put(codeSpace, at++, Integer.parseInt(word, 16));
                }
                for (Register register : hidden) {
                    state.setVar(register, new byte[register.getNumBytes()]);
                }
                for (int i = 0; i < fields.size(); i++) {
                    Register register = fields.get(i);
                    long value = Long.parseUnsignedLong(parts[2 + i], 16);
                    byte[] bytes = new byte[register.getNumBytes()];
                    for (int b = 0; b < bytes.length; b++) {
                        bytes[b] = (byte) (value >> 8 * b);
                    }
                    state.setVar(register, bytes);
                }
                data.clear();
                code.clear();
                says.clear();
                StringBuilder answer = new StringBuilder();
                try {
                    thread.reInitialize();
                    thread.overrideContextWithDefault();
                    // the emulator keeps the instruction it read last until it runs another one elsewhere
                    thread.overrideCounter(codeSpace.getAddress(STOP, true));
                    thread.stepInstruction();
                    thread.overrideCounter(codeSpace.getAddress(START, true));
                    for (int done = 0; steps > 0 ? done < steps : place(thread) != STOP; done++) {
                        thread.overrideContextWithDefault();
                        if (says.containsKey(thread.getCounter())) {
                            thread.assignContext(says.get(thread.getCounter()));
                        }
                        thread.stepInstruction();
                        if (done > 5000) {
                            throw new IllegalStateException("no end");
                        }
                    }
                    for (Register register : fields) {
                        byte[] bytes = state.getVar(register, Reason.INSPECT);
                        long value = 0;
                        for (int b = bytes.length; b-- > 0;) {
                            value = value << 8 | bytes[b] & 0xff;
                        }
                        answer.append(Long.toHexString(value)).append(' ');
                    }
                    answer.append(Long.toHexString(place(thread)));
                    data.forEach((a, own) -> answer.append(own ? String.format(" d%x=%x", a, get(dataSpace, a)) : ""));
                    code.keySet().forEach(a -> answer.append(String.format(" c%x=%x", a, get(codeSpace, a))));
                }
                catch (RuntimeException e) {
                    answer.setLength(0);
                    answer.append("undefined ").append(String.valueOf(e.getMessage()).split("\n")[0]);
                    thread.dropInstruction();
                }
                out.println(answer);
                for (int a : data.keySet()) {
                    put(dataSpace, a, filled(a, 0));
                }
                for (int a : code.keySet()) {
                    put(codeSpace, a, code(a));
                }
                for (int i = 0; i < words.length; i++) {
                    put(codeSpace, START + i, 0);
                }
            }
        }
    }

    private long place(PcodeThread<byte[]> thread) {
        return thread.getCounter().getAddressableWordOffset();
    }
}
