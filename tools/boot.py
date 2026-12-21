#!/usr/bin/env python3
"""The boot path as a run takes it: when each function of the ledger's boot,
paging and LZMA modules first runs, from reset to the first task, and the memory
map on the way (docs/BOOT.md).

usage: .venv/bin/python -I tools/boot.py [CASE] [--map] [--calls]

CASE changes what the hardware shows the firmware at reset (CASES). It ends at
the first task, or once it has gone around a loop for good. The emulator runs
all of it: nothing here touches a phone.

One line per function: the emulated time in blocks (options.BLOCKS_PER_MS), the
address with its program in front, and the name. --map adds the translation
table at the places in MAPS: virtual range, physical start, access and cache
bits (Range) and what kind of entry maps it. --calls, which is slower, adds what each function
was given in r0 to r3 on that first run, the block it came back in, what it left
in r0, and the first registers it and what it calls read (R) and wrote (W).
"""
import argparse
import contextlib
import hashlib
import io
import struct
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import arm_exc  # noqa: E402
import battery  # noqa: E402
import emu  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

RTC = "2026-10-27T10:09:00"
MODULES = {"boot", "paging", "lzma"}
# steps of the path that other modules own: the scatter-loads, the C library's
# and the kernel's part, the power chip's clocks and the wait for a computer
OTHER_STEPS = {0x000007f0, 0x00010954, 0x00010d5c, 0x00016868, 0x00026cb4, 0x0001a630, 0x040000c4, 0x04009d88, 0x0001a628,
               0x00018fc6, 0x0400beca, 0x0001ab9a, 0x040263cc, 0x04081168, 0x040313f0, 0x0001ac40}
THREAD_SHELL = 0x040313f0           # where the scheduler sends a new thread first
FIRST_TASK = 0x00016450             # the function of the first thread to run, hisr0
MAPS = {(emu.MAIN_PROGRAM, 0x00000988), ("boot1", emu.IRAM_BASE + 0x8c84), (emu.MAIN_PROGRAM, 0x040000c4),
        (emu.MAIN_PROGRAM, THREAD_SHELL)}
MAX_BLOCKS = {"secure": 40_000_000}
LOOP_BLOCKS = 10_000_000            # a case that doesn't boot is stopped after this
POLL_LIMIT = 2_000_000              # reads of one register in a loop: a download waits 0.5 s for its host

UARTS = (0x83000000, 0x84000000)
UART_RX, UART_COUNT = 0x04, 0x0c
HOST_BYTE = 0x7e                    # what a download tool sends: the start of a frame
MAGIC = 0x20                        # the boot header's first word, in the flash
HASHED_WORDS = 0x24                 # how many words the boot ROM hashes, in the flash
REQUEST = 0x82001568                # PMIC: the firmware asks for a mode after a restart
KEYPAD_SCAN = 1_000                 # blocks
LATE_KEY = 14_000                   # a block after the boot ROM has left
VECTOR = 0x20500164                 # where the boot ROM goes when bit 2 is set
LEAVE = emu.IRAM_BASE + 0x14        # bootrom:0x40000014, a place of its own to send it to
RESTART_IMAGE = 0x00038354, 0x2c    # in the flash; the firmware copies it to RESTART_AT
RESTART_AT = 0x40002000
FUSE_SECURE, FUSE_HASH = 2, range(9, 14)
SHOWN = 8                           # how many register accesses of a call --calls prints

CASES = {
    "normal": "what the phone shows when it is switched on",
    "strap": "bit 1 of 0x205000e0 is clear",
    "key": "the key at index 0 is held from the start",
    "late-key": "the key at index 0 is held once the boot ROM has left",
    "uart": "a computer on the first UART answers with 0x7e",
    "blank": "the flash has no boot header",
    "vector": "bit 2 of 0x205000e0 is set, with an address in 0x20500164",
    "sram": "internal SRAM still holds the firmware's restart image",
    "request": "the PMIC holds the request for download mode",
    "secure": "the secure-boot fuses are set, with the hash of this flash",
    "tampered": "the secure-boot fuses are set, with another hash",
}


def boot_hash(flash):
    """The fuse words of a flash image: SHA-1 of its start with the bytes of
    each word swapped, and bit 31 set, which marks a programmed word."""
    size = 4 * struct.unpack_from("<I", flash, HASHED_WORDS)[0]
    words = struct.unpack_from(f"<{size // 4}I", flash)
    digest = hashlib.sha1(struct.pack(f">{len(words)}I", *words)).digest()
    return [word | 1 << 31 for word in struct.unpack("<5I", digest)]


@dataclass
class Range:
    """Neighbouring addresses that a translation table maps in the same way."""
    virtual: int
    size: int
    physical: int           # of the first address; of the lowest frame if paged; None if nothing is there
    kind: str
    access: int             # 3 read and write, 0 read-only (the firmware sets the CPU's R bit)
    cache: int              # 3 cached, 2 cached for reads, 1 writes buffered, 0 neither
    pages: int = None       # of a region that pages come and go in: how many are there

    def text(self):
        to = "-" if self.physical is None else f"0x{self.physical:08x}"
        entry = self.kind if self.pages is None else f"{self.pages} pages of {self.kind}"
        return (f"0x{self.virtual:08x}-0x{self.virtual + self.size - 1:08x} {to:<10} "
                f"{self.access:02b} {self.cache:02b} {entry}")


def ranges(first_level, second_level):
    """What a translation table maps, in order. first_level has its 4,096
    words; second_level gives the words of a table from its address and their
    number. Neighbours alike that follow each other in physical memory are one
    range. So is a region that pages come and go in, whose pages are read-only
    or missing."""
    found = []

    def add(new):
        last = found[-1] if found else None
        if last and (last.virtual + last.size, last.kind, last.access) == (new.virtual, new.kind, new.access):
            if new.pages is not None and last.pages is not None:
                last.size += new.size
                last.pages += new.pages
                if new.pages:
                    last.physical = min(p for p in (last.physical, new.physical) if p is not None)
                    last.cache = new.cache
                return
            if new.pages is last.pages and new.cache == last.cache and last.physical + last.size == new.physical:
                last.size += new.size
                return
        found.append(new)

    for mb, word in enumerate(first_level):
        virtual, kind = mb << 20, word & 3
        if kind == 2:
            add(Range(virtual, 1 << 20, word & 0xfff00000, "section", word >> 10 & 3, word >> 2 & 3))
        elif kind:
            count, name, table = (256, "4 KB", word & 0xfffffc00) if kind == 1 else (1024, "1 KB", word & 0xfffff000)
            step = (1 << 20) // count
            for i, page in enumerate(second_level(table, count)):
                at = virtual + i * step
                if not page & 3:
                    add(Range(at, step, None, name, 0, 0, 0))
                    continue
                size = {1: 1 << 16, 2: 1 << 12, 3: 1 << 10}[page & 3]
                access = page >> 4 & 3
                add(Range(at, step, (page & -size) + (at & size - 1), name, access, page >> 2 & 3,
                          None if access else 1))
    return found


@dataclass
class Step:
    """The first run of a function, and with --calls what it did."""
    block: int
    program: str
    address: int
    name: str
    args: tuple = ()
    back: tuple = ()        # where it returns to: address, sp
    end: int = None         # the block that began there
    result: int = None
    accesses: dict = field(default_factory=dict)    # in order, each once

    def text(self):
        line = f"{self.block:>9} {place(self.program, self.address):<18} {self.name}"
        if not self.args:
            return line
        shown = list(self.accesses)[:SHOWN]
        more = [f"+{len(self.accesses) - SHOWN}"] if len(self.accesses) > SHOWN else []
        end = "no return" if self.end is None else f"{self.result:#x} in {self.end}"
        return " ".join([f"{line}({', '.join(f'{a:#x}' for a in self.args)}) -> {end}", *shown, *more])


class BootRun(emu.Machine):
    """A run that notes when the watched functions first run."""

    def __init__(self, args, case, watched, maps=(), calls=False):
        self.steps, self.maps = [], []
        self.with_calls, self.open = calls, []
        super().__init__(args)
        self.lcdc.max_frames = 0
        self.watched, self.want_maps = watched, maps
        getattr(self, "case_" + case.replace("-", "_"), lambda: None)()
        for address in {a for _, a in watched} | {a for _, a in maps} | {FIRST_TASK, emu.FIRST_STAGE_END}:
            self.uc.hook_add(UC_HOOK_CODE, self._guard(self.reached), begin=address, end=address)

    def reached(self, uc, address, size, _):
        place = self.running(address), address
        if place in self.watched:
            step = Step(self.nblocks, *place, self.watched.pop(place))
            self.steps.append(step)
            if self.with_calls:
                step.args = tuple(self.reg(r) for r in (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1,
                                                        arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3))
                step.back = self.reg(arm.UC_ARM_REG_LR) & ~1, self.reg(arm.UC_ARM_REG_SP)
                self.open.append(step)
        if place in self.want_maps:
            self.want_maps = self.want_maps - {place}
            self.maps.append((*place, self.map()))
        if place == (emu.MAIN_PROGRAM, FIRST_TASK):
            self.stop("the first task")

    def _on_block(self, uc, addr, size, user):
        super()._on_block(uc, addr, size, user)
        for step in [s for s in self.open if s.back[0] == addr and s.back[1] == self.reg(arm.UC_ARM_REG_SP)]:
            step.end, step.result = self.nblocks, self.reg(arm.UC_ARM_REG_R0)
            self.open.remove(step)

    def _mmio_read(self, uc, offset, size, base):
        value = super()._mmio_read(uc, offset, size, base)
        self.accessed(f"R{base + offset:08x}={value:x}")
        return value

    def _mmio_write(self, uc, offset, size, value, base):
        self.accessed(f"W{base + offset:08x}={value:x}")
        super()._mmio_write(uc, offset, size, value, base)

    def accessed(self, text):
        for step in self.open:
            step.accesses[text] = None

    def map(self):
        def words(address, count):
            return struct.unpack(f"<{count}I", self.uc.mem_read(address, 4 * count))
        if not arm_exc.cp15(self.uc, 1) & 1:
            return []
        return ranges(words(arm_exc.cp15(self.uc, 2) & 0xffffc000, 4096), words)

    def case_strap(self):
        def write(value):
            self.on_remap(value)
            self.regs[emu.REMAP_REG] &= ~2
        self.regs[emu.REMAP_REG] &= ~2
        self.write_handlers[emu.REMAP_REG] = write

    def case_key(self, after=0):
        # a stage clears the key-down bits when it sets up the keypad, and the
        # real controller, which scans, sets them again as long as a key is held
        name = next(name for name, i in self.keypad.index.items() if i == 0)

        def scan():
            if name in self.keypad.slots:
                self.keypad.raw |= 1 << self.keypad.slots.index(name)
            else:
                self.keypad.press(name)
            if self.first_stage:
                self.schedule(KEYPAD_SCAN, scan)
        self.schedule(after or KEYPAD_SCAN, scan)

    def case_late_key(self):
        self.case_key(LATE_KEY)

    def case_uart(self):
        waiting = []
        base = UARTS[0]
        self.write_handlers[base] = lambda value: waiting.append(HOST_BYTE)
        self.read_handlers[base + UART_COUNT] = lambda: len(waiting) & 0xff
        self.read_handlers[base + UART_RX] = lambda: waiting.pop(0) if waiting else 0

    def case_blank(self):
        self.flash[MAGIC:MAGIC + 4] = b"\xff" * 4

    def case_vector(self):
        self.regs[emu.REMAP_REG] |= 4
        self.regs[VECTOR] = LEAVE | 1

    def case_sram(self):
        source, size = RESTART_IMAGE
        self.uc.mem_write(RESTART_AT, bytes(self.flash[source:source + size]))

    def case_request(self):
        self.regs[REQUEST] = 0x15

    def fuses(self, words):
        table = {**battery.EFUSE, FUSE_SECURE: 3, **dict(zip(FUSE_HASH, words))}
        self.read_handlers[battery.EFUSE_DATA] = \
            lambda: table.get(self.regs.get(battery.EFUSE_BLOCK, 0) & 0xffff, 0)

    def case_secure(self):
        self.fuses(boot_hash(bytes(self.flash)))

    def case_tampered(self):
        self.fuses([word ^ 1 for word in boot_hash(bytes(self.flash))])


def watched(rows, modules=MODULES, others=OTHER_STEPS):
    """The functions of some modules and at some addresses of the main program:
    (program, address) -> name."""
    found = {}
    for row in rows:
        program, _, address = row.address.rpartition(":")
        place = program or emu.MAIN_PROGRAM, int(address, 16)
        if row.kind != "label" and row.name and (row.module in modules
                                                 or place[0] == emu.MAIN_PROGRAM and place[1] in others):
            found[place] = row.name
    return found


def run(case, functions, maps=(), calls=False):
    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args(["--rtc-time", RTC, "--out", out, "--poll-limit", str(POLL_LIMIT),
                                   "--max-blocks", str(MAX_BLOCKS.get(case, LOOP_BLOCKS)),
                                   *(["--slow"] if calls else [])])
        with contextlib.redirect_stdout(io.StringIO()):
            machine = BootRun(args, case, dict(functions), frozenset(maps), calls)
            machine.run()
    if machine.failed:
        raise SystemExit(f"{case}: the emulator failed: {machine.stop_reason}")
    return machine


def place(program, address):
    return f"{'' if program == emu.MAIN_PROGRAM else program + ':'}0x{address:08x}"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("case", nargs="?", default="normal", choices=CASES)
    p.add_argument("--map", action="store_true")
    p.add_argument("--calls", action="store_true")
    args = p.parse_args()
    machine = run(args.case, watched(ledger.load()), MAPS if args.map else (), args.calls)
    print(f"{args.case}: {CASES[args.case]}")
    for step in machine.steps:
        print(step.text())
    print(f"{machine.nblocks:>9} stopped: {machine.stop_reason}")
    for program, address, table in machine.maps:
        print(f"\nthe memory map at {place(program, address)}:" + ("" if table else " translation is off"))
        for part in table:
            print("  " + part.text())


if __name__ == "__main__":
    main()
