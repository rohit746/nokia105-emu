// Run by tools/dsprom.py ghidra: has Ghidra's emulator run tools/romcopy/dsp.teak against a made-up ROM.
// Arguments: a file with the program's words in its first line and a question in each other one (whether of
// the data memory, bank, page, address, count), and the file to answer in: the words 7 to 10 of the shared
// memory, and those that were copied.
import ghidra.app.script.GhidraScript;
import ghidra.app.plugin.processors.sleigh.*;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.emu.*;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeProgram;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import java.io.PrintWriter;
import java.nio.file.*;
import java.util.*;

public class TeakRun extends GhidraScript {
    private static final int RAM = 0x6000, DATA_ROM = 0x4000, SHARED = 0xa800, BANK = 0xbf29, PAGE = 0xbf23;
    private final Map<Address, RegisterValue> says = new HashMap<>();
    private PcodeExecutorState<byte[]> memory;
    private AddressSpace dataSpace, codeSpace;
    private int bank = -1, page = -1;

    // as made_up() of tools/dsprom.py
    private static int madeUp(int at, int salt) {
        return ((at + salt * 0x1357) * 0x9e3b & 0xffff) ^ at >> 5;
    }

    private void put(AddressSpace space, int address, int value) {
        memory.setVar(space, address, 2, true, new byte[] { (byte) value, (byte) (value >> 8) });
    }

    private int get(AddressSpace space, int address) {
        byte[] two = memory.getVar(space, address, 2, true, Reason.INSPECT);
        return two[0] & 0xff | (two[1] & 0xff) << 8;
    }

    // puts the ROMs there that the two registers choose
    private void choose() {
        int newBank = get(dataSpace, BANK) & 3, newPage = get(dataSpace, PAGE) >> 13 & 3;
        for (int at = RAM; newBank != bank && at < 0x10000; at++) {
            put(codeSpace, at, madeUp(at, 1 + newBank));
        }
        for (int at = DATA_ROM; newPage != page && at < SHARED; at++) {
            put(dataSpace, at, madeUp(at, 5 + newPage));
        }
        bank = newBank;
        page = newPage;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        List<String> lines = Files.readAllLines(Path.of(args[0]));
        SleighLanguage language = (SleighLanguage) currentProgram.getLanguage();
        dataSpace = language.getAddressFactory().getAddressSpace("data");
        codeSpace = language.getDefaultSpace();
        PcodeEmulator machine = new PcodeEmulator(language, new PcodeEmulationCallbacks<byte[]>() {
            // the emulator hands what an instruction says of another one, such as where a block ends, only
            // to the next: keep it for all
            @Override
            public void beforeExecuteInstruction(PcodeThread<byte[]> thread, Instruction ins, PcodeProgram program) {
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
            }

            @Override
            public void afterStore(PcodeThread<byte[]> thread, PcodeOp op, AddressSpace space, byte[] offset, int size, byte[] value) {
                int address = offset[0] & 0xff | (offset[1] & 0xff) << 8;
                if (space.equals(dataSpace) && (address == BANK || address == PAGE)) {
                    choose();
                }
            }
        });
        memory = machine.getSharedState();
        int at = 0;
        for (String word : lines.get(0).split(" ")) {
            put(codeSpace, at++, Integer.parseInt(word, 16));
        }
        for (int address = 0; address < 0x10000; address++) {
            put(dataSpace, address, 0);
        }
        choose();
        PcodeThread<byte[]> thread = machine.newThread();
        for (Register register : language.getRegisters()) {
            if (register.isBaseRegister() && !register.isProcessorContext()) {
                thread.getState().setVar(register, new byte[register.getNumBytes()]);
            }
        }
        thread.overrideContextWithDefault();
        thread.overrideCounter(codeSpace.getAddress(0, true));
        try (PrintWriter out = new PrintWriter(args[1])) {
            for (int number = 1; number < lines.size(); number++) {
                String[] question = lines.get(number).split(" ");
                int[] places = { 1, 2, 5, 3, 4 };
                for (int i = 0; i < places.length; i++) {
                    put(dataSpace, SHARED + places[i], Integer.parseInt(question[i], 16));
                }
                put(dataSpace, SHARED, number);
                for (int steps = 0; get(dataSpace, SHARED + 7) != number; steps++) {
                    if (steps > 30000) {
                        throw new IllegalStateException("no answer to question " + number);
                    }
                    thread.overrideContextWithDefault();
                    if (says.containsKey(thread.getCounter())) {
                        thread.assignContext(says.get(thread.getCounter()));
                    }
                    thread.stepInstruction();
                }
                StringBuilder answer = new StringBuilder();
                for (int place = 7; place < 11; place++) {
                    answer.append(Integer.toHexString(get(dataSpace, SHARED + place))).append(' ');
                }
                for (int i = 0; i < Integer.parseInt(question[4], 16); i++) {
                    answer.append(Integer.toHexString(get(dataSpace, SHARED + 0x100 + i))).append(' ');
                }
                out.println(answer);
            }
        }
    }
}
