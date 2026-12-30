#!/usr/bin/env python3
"""The mask ROM of the DSP: what is known of it from outside, and a way to read it (docs/DSP-ROM.md).

usage: .venv/bin/python -I tools/dsprom.py facts [IMAGE.bin]     what the DSP's program says of the ROM
       .venv/bin/python -I tools/dsprom.py check [IMAGE.bin]     that docs/DSP-ROM.md still says so (make dsprom)
       .venv/bin/python -I tools/dsprom.py build OUT.bin         what runs on the phone; needs clang
       .venv/bin/python -I tools/dsprom.py try                   the same, against a chip with a made-up ROM
       .venv/bin/python -I tools/dsprom.py ghidra                its DSP part in Ghidra's emulator
       .venv/bin/python -I tools/dsprom.py commands FOLDER       how to send it: prints, runs nothing
       .venv/bin/python -I tools/dsprom.py judge READ READ       whether two reads are the same, and good

Nothing here talks to a phone: that needs the owner's yes for each step. build, try and ghidra need no
dump. A read is a part of the chip: keep it out of git, as the dump.
"""
import argparse
import collections
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dsp  # noqa: E402
import dspdis  # noqa: E402
import teakrun  # noqa: E402

DOCUMENT = ROOT / "docs" / "DSP-ROM.md"
SOURCES = ROOT / "tools" / "romcopy"

# the DSP's memories, in words
PROGRAM_RAM = 0x6000            # the program of the firmware fills it, but for two words more
SUM_AT = 0x5ffe                 # where it has the sum of the words before, the upper half first
UPLOADED = 0x6002               # words that the firmware sends, the last two 0
BANK, PAGE = 0xbf29, 0xbf23     # the registers that choose the banks: bits 0 and 1, and 13 and 14
BANKS, PAGES = range(4), (0, 0x2000, 0x4000, 0x6000)
DATA_ROM = range(0x4000, 0xa800)
SHARED = 0xa800                 # the memory shared with the ARM, also the low half of dsp.START

# the ARM's side of it (tools/romcopy/arm.c)
LOAD, JOB, RESULT = 0x14000000, 0x14001000, 0x14100000
MARK, DONE = b"PROM", b"DONE"
HEAD, RANGE, RANGES = struct.Struct("<4I"), struct.Struct("<4HI"), 16
RESULT_HEAD = struct.Struct("<4s7I4I4I64x")
PSRAM = 2 << 20                 # bytes of it that are used at most
LOADER, LOADER_AT = "nor_fdl1.bin", 0x40004000
IRAM, STACK = 0x40000000, LOADER_AT + 0x5000        # the loader's own memory, and the end of its stack
FLASH = range(0x10000000, 0x11000000)       # what the loader takes for the flash when it is told to write
SMALL = range(0, 0x01000000)                # the flash or the boot ROM again
FLAGS = ("--target=armv5te-none-eabi -marm -mfloat-abi=soft -Os -std=c11 -ffreestanding -fno-builtin -fno-jump-tables "
         "-fno-pic -fno-unwind-tables -fno-asynchronous-unwind-tables -Wall -Wextra -Werror").split()
ERRORS = {1: "the program isn't in the PSRAM as it was sent", 2: "the shared memory doesn't keep what the ARM writes",
          3: "the DSP's ROM doesn't answer", 4: "the shared memory doesn't keep what the ARM writes, in the upload",
          5: "the ROM doesn't see a piece", 6: "the ROM doesn't take a piece", 7: "the ROM raises no interrupt for a piece",
          8: "the shared memory can't be cleared", 9: "our program doesn't start",
          10: "the shared memory doesn't keep a question", 11: "our program doesn't answer",
          12: "a block came wrong again and again", 13: "the DSP started anew in between"}


class Range(NamedTuple):
    """Words to copy: of the program memory with a bank, or of the data memory with a page."""
    data: bool
    bank: int
    page: int
    start: int
    count: int


ALL = [Range(False, 0, 0, 0, PROGRAM_RAM),
       *(Range(False, bank, 0, PROGRAM_RAM, 0x10000 - PROGRAM_RAM) for bank in BANKS),
       *(Range(True, 0, page, DATA_ROM.start, len(DATA_ROM)) for page in PAGES)]


# what is known from outside

def banks(code):
    """{place of a jump or call out of the image: the bank that the code chose right before, or None}.

    Follows the words from each mov 0xbf29, rN on: what is read from there, which bits are changed and
    whether that is written back. Where another path comes in, or the code goes elsewhere, nothing is known."""
    out, pointer, values, bank = {}, None, {}, None
    entered = {at for at, sources in code.sources.items() if any(how in ("jump", "call", "start") for _, how in sources)}
    for at in sorted(code.found):
        ins = code.found[at]
        if at in entered or at in code.behind:
            pointer, values, bank = None, {}, None
        parts = ins.operands.split(", ")
        if ins.target in code.outside and ins.flow in ("jump", "call"):
            out[at] = bank
        if ins.flow in ("jump", "return") and not ins.conditional:
            pointer, values, bank = None, {}, None
        elif ins.name == "mov" and parts[0] == f"{BANK:#x}":
            pointer, values = f"[{parts[1]}]", {}
        elif ins.name == "mov" and pointer and parts[0] == pointer:
            values[parts[1]] = 0, 0             # which bits are known, and what they are
        elif ins.name == "mov" and parts[1:] == [pointer]:
            known, value = values.get(parts[0], (0, 0))
            bank = value & 3 if known & 3 == 3 else None
        elif ins.name == "mov":
            values[parts[1]] = values.get(parts[0], (0, 0))
        elif ins.name in ("rst", "set") and parts[0].startswith("0x") and parts[1] in values:
            bits, (known, value) = int(parts[0], 16), values[parts[1]]
            values[parts[1]] = known | bits, value & ~bits if ins.name == "rst" else value | bits
    return out


def beginnings(code):
    """How many functions called in the program begin with a push, and with push r7 and mov sp, r7."""
    called = [at for at, sources in code.sources.items() if any(how == "call" for _, how in sources)]
    texts = [(code.found[at].text, getattr(code.found.get(at + 1), "text", "")) for at in called]
    return len(called), sum(a.startswith("push") for a, _ in texts), sum((a, b) == ("push r7", "mov sp, r7") for a, b in texts)


def follow(words):
    code = dspdis.Code(words, dspdis.VECTORS, "tl")
    code.fill()
    return code


def total(words):
    """What the firmware's program has at SUM_AT."""
    value = sum(words[:SUM_AT]) & 0xffffffff
    return [value >> 16, value & 0xffff]


def facts(words, code):
    """The tables of docs/DSP-ROM.md."""
    chosen, places = banks(code), collections.defaultdict(set)
    calls = collections.Counter(chosen.values())
    for at, bank in chosen.items():
        places[bank].add(code.found[at].target)
    yield "| Bank chosen right before | Jumps and calls | Places | Lowest | Highest |"
    yield "|---|---:|---:|---:|---:|"
    for bank in (*BANKS, None):
        yield (f"| {bank if bank is not None else 'none'} | {calls[bank]} | {len(places[bank])} | "
               f"`{min(places[bank]):#06x}` | `{max(places[bank]):#06x}` |")
    called, push, frame = beginnings(code)
    table = [word for word in words[dspdis.TABLES.start:dspdis.TABLES.stop] if word]
    yield ""
    yield "| | |"
    yield "|---|---:|"
    yield f"| words the firmware sends | {len(words):,} |"
    yield (f"| the words at `{SUM_AT:#x}` and `{SUM_AT + 1:#x}` are the sum of all before | "
           f"{'yes' if words[SUM_AT:SUM_AT + 2] == total(words) else 'no'} |")
    above = [word for word in table if word >= PROGRAM_RAM]
    yield f"| words in the tables from {dspdis.TABLES.start:#x} on that are addresses above the program | {len(above)} of {len(table)} |"
    yield f"| different ones | {len(set(above))} |"
    yield f"| functions called in the program | {called} |"
    yield f"| of them begin with a `push` | {push} |"
    yield f"| with `push r7` and `mov sp, r7` | {frame} |"
    yield f"| `movp`, which reads program memory as data | {sum(ins.name == 'movp' for ins in code.found.values())} |"


def check(image):
    words = dspdis.program(image)
    text = DOCUMENT.read_text().splitlines()
    missing = [line for line in facts(words, follow(words)) if line and line not in text]
    for line in missing:
        print(f"{DOCUMENT.name} doesn't say: {line}")
    if missing:
        raise SystemExit(1)
    print(f"{DOCUMENT.name} says what the program does")


# what runs on the phone

def dsp_program():
    """The words that the DSP gets: as many as the firmware's, with ours, a pattern to know them by, and the sum."""
    words = [made_up(at, 0) for at in range(SUM_AT)] + [0] * (UPLOADED - SUM_AT)
    ours = teakrun.assemble((SOURCES / "dsp.teak").read_text())
    words[:0x100] = [0] * 0x100
    for at, word in ours.items():
        words[at] = word
    words[SUM_AT:SUM_AT + 2] = total(words)
    return words


def text_of(data):
    """The code in an ELF object that needs no linker."""
    if data[:6] != b"\x7fELF\x01\x01":
        raise SystemExit("the compiler made no 32-bit ELF")
    table, size, count, names = struct.unpack_from("<I", data, 0x20)[0], *struct.unpack_from("<3H", data, 0x2e)
    sections = [struct.unpack_from("<10I", data, table + size * i) for i in range(count)]

    def name(section):
        at = sections[names][4] + section[0]
        return data[at:data.index(b"\0", at)].decode()
    found = {name(section): section for section in sections}
    # what would need a linker or a place of its own: other code or data, and relocations of the code
    extra = [n for n, s in found.items() if n != ".text" and s[5] and s[2] & 2 and not n.startswith(".ARM.ex")]
    if ".text" not in found or ".rel.text" in found or extra:
        raise SystemExit(f"this code can't do without a linker: {', '.join(extra) or 'relocations'}")
    if [struct.unpack_from("<I", data, s[4] + i)[0] for n, s in found.items() if n == ".symtab"
            for i in range(4, s[5], 16) if data[s[4] + i + 8] == 0x12] != [0]:
        raise SystemExit("run() has to be the only function, and the first")
    return data[found[".text"][4]:found[".text"][4] + found[".text"][5]]


def compilers():
    return [os.environ["ROMCOPY_CC"]] if "ROMCOPY_CC" in os.environ else [
        name for name in ("clang", "/opt/homebrew/opt/llvm/bin/clang") if shutil.which(name)]


def compile_arm(source=SOURCES / "arm.c", defines=(f"-DJOB={JOB:#x}", f"-DRESULT={RESULT:#x}")):
    """The code of a C file with one function, run(), for the ARM: as it stands, the ARM's part. None if no
    compiler here can make it."""
    said = "no clang"
    for compiler in compilers():
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "arm.o"
            done = subprocess.run([compiler, *FLAGS, *defines, "-c", source, "-o", out],
                                  capture_output=True, text=True)
            if not done.returncode:
                return text_of(out.read_bytes())
            said = done.stderr
            if "error: " in said and source.name in said:
                raise SystemExit(said)
    print(said.strip()[-500:], file=sys.stderr)
    return None


def pack(code, ranges=tuple(ALL), words=None):
    """What goes to LOAD: the code, and at JOB what it has to do."""
    if len(ranges) > RANGES or len(code) > JOB - LOAD:
        raise SystemExit("too much for one run")
    words = dsp_program() if words is None else words
    job = HEAD.pack(int.from_bytes(MARK, "little"), SHARED, len(words), len(ranges))
    job += b"".join(RANGE.pack(r.data, r.bank, r.page, r.start, r.count) for r in ranges)
    job = job.ljust(HEAD.size + RANGES * RANGE.size, b"\0") + struct.pack(f"<{len(words)}H", *words)
    return (code.ljust(JOB - LOAD, b"\0") + job).ljust(-(-(JOB - LOAD + len(job)) // 4) * 4, b"\0")


def result_size(ranges=tuple(ALL)):
    return RESULT_HEAD.size + 2 * sum(r.count for r in ranges)


def commands(folder):
    """The commands for the dumping tool, two sessions. Each word of them is checked here: none writes to the
    flash, and none is of the kind that could."""
    load, size, where = f"{LOAD:#x}", result_size(), Path(folder)
    begin = ["./spd_dump", "--wait", "600", "end_data", "0", "fdl", LOADER, f"{LOADER_AT:#x}"]
    look = [word for address in (dsp.START, 0x8b0001c0, 0x8b000068, 0x8b0000a8, 0x205000b4, 0x205000c4)
            for word in ("read_mem", f"{address:#x}", "4", str(where / f"{address:08x}.bin"))]
    sent = str(where / "romcopy.bin")
    length = f"{len(pack(b''))}"
    first = [*begin, *look, "write_data", load, "0", length, sent, "read_mem", load, length, str(where / "back.bin")]
    second = [*begin, *(word for number in (1, 2) for word in
                        ("fdl", sent, load, "read_mem", f"{RESULT:#x}", f"{size:#x}", str(where / f"read{number}.bin")))]
    for command in (first, second):
        writes_no_flash(command)
    return first, second


def writes_no_flash(command):
    """Stops unless all that a command writes goes to memory: the loader takes FLASH for the flash."""
    takes = {"fdl": 2, "read_mem": 3, "write_data": 4, "end_data": 1}
    at = command.index("end_data")
    while at < len(command):
        word = command[at]
        if word not in takes:
            raise SystemExit(f"{word} isn't a command for this")
        place = {"fdl": 2, "write_data": 1}.get(word)
        if place and (int(command[at + place], 16) in FLASH or int(command[at + place], 16) in SMALL):
            raise SystemExit(f"{word} {command[at + place]} would go to the flash")
        at += 1 + takes[word]


# a chip with a made-up ROM

def made_up(at, salt):
    """The same words as TeakRun.java has."""
    return (at + salt * 0x1357) * 0x9e3b & 0xffff ^ at >> 5


def rom_word(bank, at):
    return made_up(at, 1 + bank)


def data_word(page, at):
    return made_up(at, 5 + (page >> 13))


class Chip:
    """The ARM's and the DSP's side of a chip, as far as arm.c and dsp.teak need them. The DSP's own ROM, which
    takes the program, is that of dsp.py, which does it for the firmware too; what our program does is
    teakrun's. "faults" are for the tests: {"rom silent", "deaf", "lost", "restart", "no movp"}."""
    STEPS = 400                 # of the DSP, for each time that the ARM looks for its answer

    def __init__(self, faults=()):
        self.regs, self.nblocks, self.blocks_per_ms, self.events = {}, 0, 1000, []
        self.intc, self.faults, self.held, self.resets = self, set(faults), True, 0
        self.rom, self.core, self.ram, self.lost = dsp.Dsp(self), None, {}, False
        self.written = set()    # the registers that were written

    # what dsp.py needs of a machine

    def schedule(self, delay, function):
        self.events.append((self.nblocks + delay, function))

    def set_line(self, line, level):
        pass

    def unmodelled(self, what):
        raise AssertionError(what)

    def pass_time(self):
        self.nblocks += self.blocks_per_ms
        due, self.events = [e for e in self.events if e[0] <= self.nblocks], [e for e in self.events if e[0] > self.nblocks]
        for _, function in due:
            function()

    # the ARM's view

    def read(self, address):
        if address == dsp.INT_STS:
            self.pass_time()
        return self.regs.get(address, 0)

    def write(self, address, value):
        self.written.add(address)
        if address in (0x8b001068, 0x8b002068):
            if value != dsp.RESET_APB:
                raise AssertionError(f"another block's reset: {value:#x}")
            self.hold(address == 0x8b001068)
        elif address == dsp.INT_CLR:
            self.regs[dsp.INT_STS] = self.regs.get(dsp.INT_STS, 0) & ~value
        elif address in (dsp.START, 0x8b0001c0):
            self.regs[address] = value
        else:
            raise AssertionError(f"a write to {address:#010x}")

    def hold(self, held):
        self.held, self.core = held, None
        self.rom.hold(True)
        if held:
            return
        if self.regs.get(dsp.START, 0) & 0xffff != SHARED:
            raise AssertionError("the low half of the control word")
        if self.regs[dsp.START] & dsp.START_ROM:
            if "rom silent" not in self.faults:
                self.rom.hold(False)
        else:
            self.program = struct.unpack(f"<{len(self.rom.program) // 2}H", self.rom.program)
            self.core = teakrun.Core(ProgramMemory(self), DataMemory(self))

    def read_shared(self, place):
        # the DSP only runs while the ARM waits for it
        if place in (14, 20) and self.core and "deaf" not in self.faults:
            for _ in range(self.STEPS):
                self.core.step()
        if place == 0x210 and self.core and "lost" in self.faults and not self.lost:
            self.lost = True
            return self.rom.get(place) ^ 0x10
        return self.rom.get(place)

    def write_shared(self, place, value):
        self.rom.put(place, value)
        if place == 0 and self.rom.mode == "rom":
            self.rom.on_request(value)
        if place == 0 and value == 5 and "restart" in self.faults and self.core:
            self.faults.remove("restart")
            self.core = teakrun.Core(ProgramMemory(self), DataMemory(self))


class ProgramMemory:
    def __init__(self, chip):
        self.chip = chip

    def __getitem__(self, at):
        if at >= PROGRAM_RAM:
            if "no movp" in self.chip.faults:
                return 0
            return rom_word(self.chip.ram.get(BANK, 0) & 3, at)
        return self.chip.program[at]


class DataMemory:
    def __init__(self, chip):
        self.chip = chip

    def __getitem__(self, at):
        if SHARED <= at < SHARED + 0x800:
            return self.chip.rom.get(2 * (at - SHARED))
        if at in DATA_ROM:
            return data_word(self.chip.ram.get(PAGE, 0) & 0x6000, at)
        return self.chip.ram.get(at, 0)

    def __setitem__(self, at, value):
        if SHARED <= at < SHARED + 0x800:
            self.chip.rom.put(2 * (at - SHARED), value)
        elif at in (BANK, PAGE) or at < DATA_ROM.start:
            self.chip.ram[at] = value
        else:
            raise AssertionError(f"dsp.teak writes to {at:#06x}")


def run(blob, chip, size):
    """Runs what build made in an emulator, as the loader does, and gives what is at RESULT afterwards."""
    import unicorn
    import unicorn.arm_const as arm
    uc = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    uc.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    uc.mem_map(LOAD, PSRAM)
    uc.mem_map(IRAM, STACK - IRAM)
    uc.mem_write(LOAD, blob)
    failed = []

    def access(kind, wide, function):
        def call(_, offset, size, *value):
            try:
                if size != wide or offset % wide:
                    raise AssertionError(f"{kind} {offset:#x} with {size} bytes")
                return function(offset, *value[:-1])
            except Exception as error:      # none may leave through Unicorn
                failed.append(error)
                uc.emu_stop()
                return 0
        return call
    uc.mmio_map(dsp.SHARED, dsp.SIZE, access("reads", 2, chip.read_shared), None, access("writes", 2, chip.write_shared), None)
    uc.mmio_map(0x8b000000, 0x3000, access("reads", 4, lambda at: chip.read(0x8b000000 + at)), None,
                access("writes", 4, lambda at, value: chip.write(0x8b000000 + at, value)), None)
    kept = {getattr(arm, f"UC_ARM_REG_R{n}"): 0x1000 + n for n in range(4, 12)}
    for register, value in kept.items():
        uc.reg_write(register, value)
    uc.reg_write(arm.UC_ARM_REG_SP, STACK)
    uc.reg_write(arm.UC_ARM_REG_LR, LOADER_AT)
    before = bytes(uc.mem_read(LOAD, RESULT - LOAD))
    uc.emu_start(LOAD, LOADER_AT)
    if failed:
        raise failed[0]
    if uc.reg_read(arm.UC_ARM_REG_SP) != STACK or any(uc.reg_read(r) != value for r, value in kept.items()):
        raise AssertionError("the loader's registers are lost")
    if bytes(uc.mem_read(LOAD, RESULT - LOAD)) != before or any(uc.mem_read(IRAM, STACK - IRAM - 0x1000)):
        raise AssertionError("it writes where it shouldn't")
    return bytes(uc.mem_read(RESULT, size))


def expected(ranges=tuple(ALL)):
    """The words that a run against Chip has to bring."""
    words = dsp_program()
    out = []
    for r in ranges:
        out += [data_word(r.page, at) if r.data else words[at] if at < PROGRAM_RAM else rom_word(r.bank, at)
                for at in range(r.start, r.start + r.count)]
    return out


# a read

class Read(NamedTuple):
    done: bool
    stage: int
    error: int
    detail: int
    retries: int
    starts: int
    copied: int
    before: tuple
    after: tuple
    words: list


def read(data):
    if len(data) < RESULT_HEAD.size:
        raise SystemExit("this is no read: too short")
    mark, stage, error, detail, _, retries, starts, copied, *registers = RESULT_HEAD.unpack_from(data)
    if mark not in (MARK, DONE):
        raise SystemExit("this is no read: arm.c didn't run")
    body = data[RESULT_HEAD.size:]
    return Read(mark == DONE and not error, stage, error, detail, retries, starts, copied, tuple(registers[:4]), tuple(registers[4:]),
                list(struct.unpack(f"<{len(body) // 2}H", body)))


def parts(words, ranges=tuple(ALL)):
    """{range: its words}"""
    out, at = {}, 0
    for r in ranges:
        out[r] = words[at:at + r.count]
        at += r.count
    return out


def judge(first, second, image=None, say=print):
    """Whether two reads are good: the same, whole, with our own program where it has to be, and with code
    where the firmware's program calls. image is the firmware's program, or None without one."""
    reads, bad = [read(first), read(second)], []
    for number, r in enumerate(reads, 1):
        say(f"read {number}: {'whole' if r.done else 'not whole'}, stage {r.stage}, {r.copied:,} words, {r.retries} blocks again, "
            f"control word {r.before[0]:#x}, after it {r.after[0]:#x}")
        if not r.done:
            bad.append(f"read {number}: {ERRORS.get(r.error, 'it was cut off')} (at word {r.detail:#x})")
    if bad:
        return bad
    if reads[0].words != reads[1].words:
        differ = sum(a != b for a, b in zip(reads[0].words, reads[1].words))
        bad.append(f"the reads differ in {differ:,} words")
    memory = parts(reads[0].words)
    control, *roms = [memory[r] for r in ALL if not r.data]
    if control != dsp_program()[:PROGRAM_RAM]:
        bad.append("our own program doesn't read back: movp doesn't read what the DSP runs, or not with these addresses")
    for name, words in [(f"bank {bank}", roms[bank]) for bank in BANKS] + [(f"data, bits {r.page:#x}", memory[r]) for r in ALL if r.data]:
        word, often = collections.Counter(words).most_common(1)[0]
        say(f"{name}: {len(set(words)):,} different words, {often / len(words):.0%} are {word:#06x}")
        if name.startswith("bank") and often > len(words) * 0.9:
            bad.append(f"{name} is empty, or not to be read as data")
    for a in BANKS:
        for b in BANKS[a + 1:]:
            same = [0x6000 + at for at in range(0, len(roms[a]), 0x1000) if roms[a][at:at + 0x1000] == roms[b][at:at + 0x1000]]
            say(f"banks {a} and {b}: the same in the 4K words from {' '.join(map(hex, same)) or 'nowhere'}")
    if image is not None:
        code = follow(image)
        chosen = banks(code)
        frames = known = wrong = found = 0
        for bank in BANKS:
            targets = {code.found[at].target for at, b in chosen.items() if b == bank}
            words = image[:PROGRAM_RAM] + roms[bank]
            frames += sum(words[at:at + 2] == [0x5e46, 0x58cd] for at in targets)
            known += len(targets)
            inside = dspdis.Code(words, targets, "tl")
            wrong, found = wrong + len(inside.invalid), found + len(inside.found)
        say(f"of {known} places that the firmware's program calls in a known bank, {frames} begin with push r7 and mov sp, r7; "
            f"{found:,} instructions follow from them, {wrong} paths end in a word that is none")
        if frames < known / 3 or wrong > found / 1000:
            bad.append("where the firmware's program calls, there is no code")
    return bad


# in Ghidra

QUESTIONS = [Range(False, 0, 0, 0x5fc0, 0x80), Range(False, 1, 0, 0x6000, 0x200), Range(False, 2, 0, 0xfff0, 0x10),
             Range(False, 3, 0x6000, 0x9ffe, 3), Range(True, 0, 0, 0x4000, 1), Range(True, 1, 0x2000, 0xa700, 0x100),
             Range(True, 0, 0x4000, 0x8000, 0x33), Range(True, 2, 0x6000, 0x7ffe, 0x40), Range(False, 0, 0, 0x0000, 0x200)]


def answers():
    """What teakrun's core answers to QUESTIONS: (sum, sums, words) for each."""
    chip = Chip()
    chip.regs[dsp.START] = SHARED
    chip.rom.program = bytearray(struct.pack(f"<{UPLOADED}H", *dsp_program()))
    chip.hold(False)
    for number, q in enumerate(QUESTIONS, 1):
        for place, value in ((1, int(q.data)), (2, q.bank), (3, q.start), (4, q.count), (5, q.page), (0, number)):
            chip.rom.put(2 * place, value)
        for _ in range(30000):
            chip.core.step()
            if chip.rom.get(14) == number:
                break
        yield [chip.rom.get(2 * place) for place in (7, 8, 9, 10, *range(0x100, 0x100 + q.count))]


def in_ghidra():
    import dspghidra
    with tempfile.TemporaryDirectory() as tmp:
        given, answer = Path(tmp) / "in.txt", Path(tmp) / "out.txt"
        given.write_text("\n".join([" ".join(f"{word:x}" for word in dsp_program()),
                                    *(" ".join(f"{int(v):x}" for v in q) for q in QUESTIONS)]) + "\n")
        dspghidra.run_script("TeakRun.java", given, answer, answer=answer)
        theirs = [[int(word, 16) for word in line.split()] for line in answer.read_text().splitlines()]
    ours = list(answers())
    for number, (a, b) in enumerate(zip(ours, theirs), 1):
        if a != b:
            print(f"question {number}: {a[:8]} here, {b[:8]} in Ghidra")
    if ours != theirs:
        raise SystemExit("Ghidra's emulator doesn't agree")
    print(f"{len(ours)} questions, {sum(q.count for q in QUESTIONS)} words: Ghidra's emulator gives the same answers")


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="what", required=True)
    for name in ("facts", "check"):
        sub.add_parser(name).add_argument("image", type=Path, nargs="?")
    sub.add_parser("build").add_argument("out", type=Path)
    sub.add_parser("try")
    sub.add_parser("ghidra")
    sub.add_parser("commands").add_argument("folder")
    judged = sub.add_parser("judge")
    judged.add_argument("reads", type=Path, nargs=2)
    judged.add_argument("--image", type=Path, help="the firmware's program, if it isn't to come from the dump")
    args = p.parse_args()
    if args.what == "facts":
        words = dspdis.program(args.image)
        print("\n".join(facts(words, follow(words))))
    elif args.what == "check":
        check(args.image)
    elif args.what in ("build", "try"):
        code = compile_arm()
        if code is None:
            raise SystemExit("this needs a clang that knows the ARM: ROMCOPY_CC names another one")
        blob, chip = pack(code), Chip()
        # the very bytes that would go to the phone are tried first
        got = read(run(blob, chip, result_size()))
        if not got.done or got.words != expected():
            raise SystemExit(f"it fails against the made-up ROM: stage {got.stage}, {ERRORS.get(got.error, 'other words')}")
        print(f"{len(code):,} bytes for the ARM and {UPLOADED:,} words for the DSP brought all {got.copied:,} words of the made-up chip; "
              f"registers written: {' '.join(f'{at:#x}' for at in sorted(chip.written))}")
        if args.what == "build":
            args.out.write_bytes(blob)
            print(f"{args.out}: {len(blob):,} bytes")
    elif args.what == "ghidra":
        in_ghidra()
    elif args.what == "commands":
        for command in commands(args.folder):
            print(re.sub(r" (?=fdl|read_mem|write_data)", " \\\\\n    ", " ".join(command)) + "\n")
    else:
        bad = judge(*(path.read_bytes() for path in args.reads), dspdis.program(args.image))
        for what in bad:
            print(f"bad: {what}")
        if bad:
            raise SystemExit(1)
        print("the two reads are the same, and good")


if __name__ == "__main__":
    main()
