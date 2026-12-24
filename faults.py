"""Explains why the phone hangs: the firmware's assertions and CPU faults, and
endless waits for hardware, each as a short report in OUT/fault.txt.

The firmware ends every failed check and every CPU fault it can't serve in one
function, ASSERT below, which writes up what happened and stops the phone. The
emulator sees it start and reports then, with the task and the calls that led
there. docs/HARDWARE.md, "Assertions and faults", has the firmware's side.

Everything here only reads, so a run is the same with a report as without.
"""
import bisect
import collections
import csv
import dataclasses
import re
from pathlib import Path
from typing import NamedTuple

import threadx

# The firmware's assertion: message, file and line in r0 to r2, text or 0 each.
ASSERT = 0x00011e76
ASSERT_WITHOUT_TEXT = 0x000120f0    # zeroes them and goes on there
ASSERT_AT = 0x00013b08              # calls it, for the checks that have a text
ASSERT_CALLERS = ASSERT_WITHOUT_TEXT, ASSERT_AT
# The messages it gets for a CPU fault: undefined instruction, software
# interrupt, prefetch abort, data abort.
CPU_FAULTS = 0x00013bd4, 0x00013bf4, 0x00013c0c, 0x00013c2c
ABORT_VECTORS = 0x00027070, 0x00027168      # which page code in, and can fail at it

MAX_REPORTS = 10            # in one run, and of assertions looked at inside one: it can fail in itself for ever
MAX_FRAMES = 32
MAX_FUNCTION = 0x2000       # how far back from a place its function's start is looked for
MAX_STACK = 0x1000          # how far up the stack, when it isn't a task's
MAX_SCAN = 0x400            # the same, for a return address that isn't where it should be
MAX_TEXT = 200

# Peripherals (docs/HARDWARE.md): first address, size, name.
BLOCKS = [(0x20100000, 0x10000, "DMA controller"), (0x20200000, 0x12000, "JPEG decoder"),
          (0x20400000, 0x1000, "bus monitor"), (0x20500000, 0x1000, "AHB control"),
          (0x20700000, 0x1000, "SD host controller"), (0x20800000, 0x1000, "parallel LCD bus"),
          (0x20a00000, 0x1000, "SPI flash controller"), (0x20d00000, 0x1000, "LCD controller"),
          (0x20e00000, 0x1000, "LZMA decompressor"), (0x30000000, 0x10000, "DSP shared memory"),
          (0x69000000, 0x1000, "SPI1, the LCD's bus"), (0x80000000, 0x2000, "interrupt controller"),
          (0x81000000, 0x2000, "timers"), (0x81003000, 0x1000, "system counter"),
          (0x82000000, 0x1000, "ADI, the bus to the PMIC"), (0x82001000, 0x1000, "PMIC"),
          (0x82002000, 0x1000, "eFuse"), (0x82003000, 0x1000, "voice-band codec"),
          (0x83000000, 0x1000, "UART 0"), (0x84000000, 0x1000, "UART 1"),
          (0x87000000, 0x1000, "keypad"), (0x8a000000, 0x1000, "GPIO"), (0x8a001000, 0x1000, "digital EIC"),
          (0x8a002000, 0x1000, "audio control"), (0x8b000000, 0x1000, "global registers"),
          (0x90000000, 0x100000, "USB controller"), (0x98000000, 0x1000, "image rotator")]
REGISTERS = {0x20a00010: "status", 0x82000004: "FIFO status", 0x8200000c: "data read",
             0x82001020: "interrupt sources",
             0x82001050: "watchdog interrupt", 0x82001094: "32 kHz calibration busy",
             0x820010a8: "32 kHz calibration done", 0x820011b0: "RTC interrupt enable",
             0x820011b4: "RTC interrupt status", 0x82001200: "EIC inputs", 0x8200134c: "ADC result",
             0x8200135c: "ADC done", 0x820013d4: "audio codec power", 0x8200155c: "charger status",
             0x82001588: "power control's write protection", 0x87000008: "raw interrupt",
             **{bank + offset: name for bank in (0x80000000, 0x80001000)
                for offset, name in ((0, "masked status"), (4, "raw status"))}}
ADI = range(0x82000000, 0x82001000)
PMIC = range(0x82001000, 0x82002000)
INTERRUPTS = range(0x80000000, 0x80002000)


def register_name(address):
    """What a peripheral register is, as far as it is known."""
    block = next((name for base, size, name in BLOCKS if base <= address < base + size), "unknown peripheral")
    register = REGISTERS.get(address & ~3)
    return f"{block}: {register}" if register else block


class Read(NamedTuple):
    """A place that reads a peripheral register, and what it got."""
    register: int
    value: int
    pc: int
    sp: int


class WaitWatch:
    """Recognises a loop that waits for hardware and never ends.

    A task that waits in a loop keeps the CPU from sleeping, and most of what
    is read from the peripherals meanwhile is the same few registers, by the
    same instructions at the same depth of the stack, always with the same
    value. The reads are sampled, a few in a row at a time, for which `next` is
    the block to call sample() from. After WAIT_BLOCKS without sleep they are
    judged together. Interrupts and more urgent tasks may run in between: they
    are the rest. Nothing but its length tells a loop that never ends from one
    with a time limit."""

    PERIOD = 8009           # blocks; a prime, so as not to run in step with a loop
    BURST = 32              # reads in a row: one alone would be the first after a pause
    # started by a cable that looks like a PC's, the phone waits 15 s for it, and is awake for 17 s
    WAIT_BLOCKS = 30_000 * 4000
    LONG_BLOCKS = 3000 * 4000   # worth a report when the run ends in the wait
    MIN_SAMPLES = 50
    # a read is part of the loop from this share of the samples on, and
    # together they must be at least the second
    SHARE, TOGETHER = 0.02, 0.75

    def __init__(self):
        self.next = self.taken = 0
        self.start = None       # the block of the first sample since the CPU slept
        self.seen = collections.Counter()

    def slept(self):
        self.start = None

    def sample(self, block, read):
        """Take a Read; the Reads of the loop, most frequent first, if this
        one belongs to a loop that has gone on for WAIT_BLOCKS, else None."""
        self.taken += 1
        if self.taken == self.BURST:
            self.next, self.taken = block + self.PERIOD, 0
        if self.start is None:
            self.start = block
            self.seen.clear()
        self.seen[read] += 1
        if block - self.start < self.WAIT_BLOCKS:
            return None
        loop = self.loop()
        if not loop:
            self.start = None       # busy, but not waiting
            return None
        return loop if read in loop else None

    def unfinished(self, block):
        """The Reads of a loop that has gone on for LONG_BLOCKS at the end of
        the run, or None."""
        return self.loop() if self.start is not None and block - self.start >= self.LONG_BLOCKS else None

    def loop(self):
        """The Reads that make up a loop, most frequent first; None when what
        was read since the CPU slept isn't one."""
        total = sum(self.seen.values())
        loop = [r for r, n in self.seen.most_common(round(1 / self.SHARE)) if n >= self.SHARE * total]
        if total < self.MIN_SAMPLES or sum(self.seen[r] for r in loop) < self.TOGETHER * total:
            return None
        return loop


def waited_for(loop):
    """The registers the Reads of a loop are about, as [(register, value)]:
    those of the bus to the PMIC are left out when it was only the way to a
    register behind it, and those of the interrupt controller come last."""
    found = list(dict.fromkeys((r.register, r.value) for r in loop))
    if any(register in PMIC for register, _ in found):
        found = [f for f in found if f[0] not in ADI]
    return sorted(found, key=lambda f: f[0] in INTERRUPTS)


class Frame(NamedTuple):
    at: int                 # the call, or where the innermost function is
    function: int | None    # where the function starts
    sure: bool              # False: guessed from what is on the stack


class Code:
    """Finds the calls that led to a place. Addresses of code have bit 0 set
    for Thumb, as in lr. There is no frame pointer to follow, so the size of a
    function's frame is read from its first instructions, and a return address
    counts only if a call is right before it."""

    def __init__(self, read):
        """read(address, size): the bytes there, or fewer."""
        self.read = read
        self.starts = []        # where functions are known to start, in order

    def number(self, address, size):
        raw = self.read(address, size)
        return int.from_bytes(raw, "little") if len(raw) == size else 0

    def follow(self, target):
        """Where a call of target ends up: past the veneers that only jump on."""
        for _ in range(4):
            if target & 1:
                if self.number(target - 1, 2) != 0x4778:        # bx pc
                    break
                target += 3
            elif self.number(target, 4) == 0xe51ff004:          # ldr pc, [pc, #-4]
                target = self.number(target + 4, 4)
            else:
                break
        return target

    def call_before(self, ret):
        """(address of the call, function it calls or None if a register says)
        of the call that returns to ret, or None when there is none."""
        if ret & 1:
            end = ret - 1
            first, second = self.number(end - 4, 2), self.number(end - 2, 2)
            if first & 0xf800 == 0xf000 and second & 0xe800 == 0xe800:
                offset = (first & 0x7ff) << 12 | (second & 0x7ff) << 1
                target = end + offset - (offset >> 22 << 23) & 0xffffffff
                return end - 4, self.follow(target | 1 if second & 0x1000 else target & ~3)
            return (end - 2, None) if second & 0xff87 == 0x4780 else None       # blx to a register
        if ret & 2 or not ret:
            return None
        code = self.number(ret - 4, 4)
        offset = (code & 0xffffff) << 2
        target = ret + 4 + offset - (offset >> 25 << 26) & 0xffffffff
        if code >> 25 == 0x7d:                                  # blx to an address
            return ret - 4, self.follow(target + (code >> 23 & 2) | 1)
        if code >> 24 & 15 == 11 and code >> 28 != 15:          # bl
            return ret - 4, self.follow(target)
        if code >> 28 != 15 and (code & 0x0ffffff0 == 0x012fff30 or self.number(ret - 8, 4) == 0xe1a0e00f):
            return ret - 4, None                                # blx to a register; mov lr, pc before a jump
        return None

    def prologue(self, pc):
        """(start, saved, size) of the function pc is in, from the nearest push
        of lr before it: how far from sp lr is saved, and how much stack the
        function has taken; both None if that isn't a constant or if the
        function is known to start behind the push. None when no start is
        found."""
        thumb, width = pc & 1, 2 if pc & 1 else 4
        at = pc & ~(width - 1)
        first = max(at - MAX_FUNCTION, 0)
        raw = self.read(first, at - first)
        if len(raw) < at - first:
            return None
        code = memoryview(raw).cast("H" if thumb else "I")

        def pushed(c, lr):
            """How many registers c pushes, with lr among them or not."""
            if thumb:
                return (c & 0x1ff).bit_count() if c & 0xff00 == (0xb500 if lr else 0xb400) else 0
            if c == 0xe52de004:                                 # str lr, [sp, #-4]!
                return int(lr)
            return (c & 0xffff).bit_count() if c >> 16 == 0xe92d and bool(c & 1 << 14) == lr else 0
        i = next((i for i in reversed(range(len(code))) if pushed(code[i], True)), None)
        known = self.starts[bisect.bisect_right(self.starts, at) - 1] if self.starts else -1
        if known >= first and (i is None or known > first + width * i):
            return known | thumb, None, None
        if i is None:
            return None
        taken = 0
        for c in code[i + 1:]:
            if thumb and c & 0xff80 == 0xb080:                  # sub sp, #n
                taken += 4 * (c & 0x7f)
            elif not thumb and c & 0xfffff000 == 0xe24dd000:    # sub sp, sp, #n
                turn = 2 * (c >> 8 & 15)
                taken += ((c & 0xff) >> turn | (c & 0xff) << 32 - turn) & 0xffffffff
            elif thumb and c & 0xff87 == 0x4485:                # add sp, a register
                taken = None
                break
        above = pushed(code[i - 1], False) if i else 0          # arguments, pushed first
        start = first + width * (i - bool(above)) | thumb
        if taken is None:
            return start, None, None
        count = pushed(code[i], True)
        # lr is the last of the registers in a push, but for pc in ARM code
        saved = taken + 4 * (count - 1 - (not thumb and code[i] >> 16 == 0xe92d and code[i] >> 15 & 1))
        return start, saved, taken + 4 * (count + above)

    def inside(self, target, pc):
        """Whether pc is in the function that starts at target, as far as the
        code shows: no other function begins between them."""
        if target is None or (target ^ pc) & 1 or not 0 <= pc - target < MAX_FUNCTION:
            return False
        found = self.prologue(pc)
        return not found or found[0] <= target + 0x20

    def pushed_lr(self, target, pc):
        """Whether the function that starts at target has pushed lr before pc."""
        found = self.prologue(pc)
        return bool(found and found[1] is not None and found[0] >= target)

    def calls(self, pc, sp, lr, word, entered=False):
        """The Frames from pc outwards. word(address): the word on the stack
        there, None where the stack ends. entered: pc is a function's first
        instruction, so that lr is where it returns to; so it is where there
        is no code at all, after a call of a wrong address."""
        frames, sure = [], True
        at = pc & ~1
        entered = entered or not self.read(at, 2)
        while len(frames) < MAX_FRAMES:
            found = None
            if not frames:
                call = self.call_before(lr)
                if call and (entered or self.inside(call[1], pc) and not self.pushed_lr(call[1], pc)):
                    found = pc if entered else call[1], lr, sp, True
            start, ret, next_sp, next_sure = found or self.caller(pc, sp, word)
            frames.append(Frame(at, start, sure))
            if ret is None:
                break
            at, sure = self.call_before(ret)[0], next_sure
            pc, sp = ret, next_sp
        return frames

    def caller(self, pc, sp, word):
        """(start of pc's function, its return address, sp in the caller, sure)"""
        start, saved, size = self.prologue(pc) or (None, None, None)
        if saved is not None:
            ret = word(sp + saved)
            call = ret and self.call_before(ret)
            # another target than start: it was jumped to from the one that was called
            if call:
                return call[1] if self.inside(call[1], pc) else start, ret, sp + size, True
        guess = None
        for at in range(sp, sp + MAX_SCAN, 4):
            ret = word(at)
            if ret is None:
                break
            call = self.call_before(ret)
            if call and self.inside(call[1], pc):
                return call[1], ret, at + 4, True
            if call and not guess:
                guess = start, ret, at + 4, False
        return guess or (start, None, sp, False)


class Symbols:
    """The names in the ledger (symbols/README.md)."""

    def __init__(self, folder):
        self.names = {}
        self.functions = []     # where those of the main program start, in order
        for path in sorted(Path(folder).glob("*.csv")):
            with open(path, newline="", encoding="utf-8") as file:
                for row in csv.DictReader(file):
                    if row.get("name"):
                        self.names[row["address"]] = row["name"]
                    if row.get("kind") in ("arm", "thumb") and ":" not in row["address"]:
                        self.functions.append(int(row["address"], 16))
        self.functions.sort()

    def show(self, function, prefix=""):
        """A function's name and address; prefix is of a program other than the main one."""
        if function is None:
            return "a function whose start wasn't found"
        address = f"{prefix}0x{function & ~1:08x}"
        name = self.names.get(address)
        return f"{name} ({address})" if name else f"function {address}"


class Cpu(NamedTuple):
    """Where the CPU was; bit 0 of pc is set in Thumb code."""
    pc: int
    sp: int
    lr: int


class Fault(NamedTuple):
    """An exception the CPU raised, and what was in it right before."""
    what: str               # as arm_exc.py describes it
    cpu: Cpu
    registers: tuple        # r0 to r12

    def __str__(self):
        abort = re.fullmatch(r"data abort pc (\w+) far (\w+) fsr (\w+)( write)?", self.what)
        if not abort:
            return self.what
        pc, address, status, write = abort.groups()
        return f"data abort at 0x{pc}, which {'wrote' if write else 'read'} 0x{address}, status {status}"


@dataclasses.dataclass
class Report:
    title: str
    lines: list
    inside: int = 0         # how many more assertions failed before this one was dealt with

    def text(self):
        more = [f"  and {self.inside} more failed while the firmware dealt with it"] if self.inside else []
        return "\n".join([*self.lines, *more]) + "\n"


def text_at(look, pointer):
    """The string at pointer on one line, None if there is none."""
    if threadx.RAM <= pointer < threadx.RAM + len(look.ram):
        raw = look.ram[pointer - threadx.RAM:pointer - threadx.RAM + MAX_TEXT]
    else:
        raw = look.names.read(pointer, MAX_TEXT) if pointer else b""
    text = " ".join(raw.split(b"\0")[0].decode("latin-1").split())
    return text if text and text.isascii() and text.isprintable() else None


def task_of(look):
    """The task that ran at a threadx.Snapshot, or None, and how to say it."""
    if not look.running:
        return None, "none, the kernel isn't running yet"
    try:
        current, depth = look.word(threadx.CURRENT), look.word(threadx.SYSTEM_STATE)
        task = look.task(current, True) if current else None
    except threadx.Damaged as e:
        return None, f"unknown: {e}"
    id = "" if not task or task.id is None else f"id {threadx.show_id(task.id)}, "
    shown = f"{task.name} ({id}priority {task.priority})" if task else "none, all wait"
    if depth:
        shown = f"none, an interrupt handler; interrupted: {shown}"
    return task, shown


class Explainer:
    """Writes the reports of a machine's run."""

    def __init__(self, code, symbols, out, log=print):
        """code: a Code; symbols: the folder of the ledger; out: the file."""
        self.code, self.folder, self.out, self.log = code, symbols, out, log
        self.symbols = None
        self.reports = []
        self.last = None        # (block, sp) of the last assertion
        out.unlink(missing_ok=True)

    def wanted(self, block, sp):
        """Whether to report the assertion that starts at this block, with sp;
        counts those that are too many."""
        # the native hook may stop at this block, which then starts again
        again = self.last and self.last[1] == sp and block - self.last[0] <= 2
        self.last = block, sp
        if again:
            return False
        if len(self.reports) < MAX_REPORTS and (not self.reports or self.reports[-1].inside < MAX_REPORTS):
            return True
        self.reports[-1].inside += 1
        return False

    def assertion(self, look, block, cpu, r0, r1, r2, fault=None):
        """The firmware's assertion starts, with these registers. fault: the
        last Fault before it, which it may be about."""
        message, file = text_at(look, r0), text_at(look, r1)
        rows = [("message", message or "none: the firmware leaves it out here"),
                ("file", file or "none"), ("line", r2 if file else "none")]
        title = f"assertion: {message}" + (f" ({file}:{r2})" if file else "") if message else None
        if fault and r0 in CPU_FAULTS:
            rows += self.cause(fault)
            self.add(f"CPU fault: {fault}", rows, look, block, fault.cpu, False)
        else:
            self.add(title, rows, look, block, cpu, True, fault=fault)

    @staticmethod
    def cause(fault):
        return [("cause", fault),
                ("registers", " ".join(f"r{i}={v:08x}" for i, v in enumerate(fault.registers)))]

    def wait(self, look, block, cpu, registers, ms, prefix="", ended=False):
        """A loop reads these [(register, value)] for ever, or still does when
        the run has ended. Returns why the run ends, as stopped() does."""
        shown = [f"0x{r:08x} ({register_name(r)}), always 0x{v:x}" for r, v in registers]
        rows = [("register", shown[0]), *(("and", s) for s in shown[1:])]
        if ms:
            rows.append(("waited", f"{ms} ms"))
        r, v = registers[0]
        kind = "the run ended in a wait" if ended else "endless wait"
        return self.add(f"{kind} for register 0x{r:08x} ({register_name(r)})", rows, look, block, cpu, False, prefix)

    def stopped(self, look, block, cpu, reason, prefix=""):
        """The run ends here because the phone can't go on. Returns why: the
        reason given, or the assertion whose end this is."""
        return self.add(reason, [], look, block, cpu, False, prefix)

    def frames(self, look, task, cpu, entered=False):
        """The calls that led to where cpu is, as far as the stack goes."""
        end = cpu.sp + MAX_STACK
        if task:
            start = look.word(task.address + 0x0c)
            if start <= cpu.sp < start + task.stack:
                end = start + task.stack

        def word(address):
            try:
                return look.word(address) if address < end else None
            except threadx.Damaged:
                return None
        return self.code.calls(cpu.pc, cpu.sp, cpu.lr, word, entered)

    def add(self, title, rows, look, block, cpu, entered, prefix="", fault=None):
        """Write a report; its title. What goes wrong inside the assertion
        itself is part of the report before: its title then."""
        if self.symbols is None:
            self.symbols = Symbols(self.folder)
        self.code.starts = [] if prefix else self.symbols.functions
        task, shown = task_of(look)
        frames = self.frames(look, task, cpu, entered)
        if entered:             # from the failed check on
            while len(frames) > 1 and (frames[0].at == ASSERT or (frames[0].function or 0) & ~1 in ASSERT_CALLERS):
                frames.pop(0)
        # not in the boot ROM's code, which has other things at that address
        if self.reports and not prefix and any((f.function or 0) & ~1 == ASSERT for f in frames):
            self.reports[-1].inside += entered
            self.write()
            return self.reports[-1].title
        if title is None:
            title = f"assertion in {self.symbols.show(frames[0].function, prefix)}, called at 0x{frames[0].at:08x}"
        before = []
        if fault and frames[-1].function in ABORT_VECTORS:
            rows = rows + self.cause(fault)
            before = self.frames(look, task, fault.cpu)

        def show(frames):
            return [f"    0x{f.at:08x} in {self.symbols.show(f.function, prefix)}{'' if f.sure else ' ?'}"
                    for f in frames]
        lines = [title, f"  {'at':<10} {look.ms} ms, block {block}",
                 *(f"  {name:<10} {value}" for name, value in [*rows, ("task", shown)]),
                 "  calls, the innermost first:", *show(frames)]
        if before:
            lines += ["  which was for the fault in:", *show(before)]
        if not all(f.sure for f in frames + before):
            lines.append("  ?: guessed from what is on the stack, and so may be the next lines")
        self.reports.append(Report(title, lines))
        self.log(self.reports[-1].text())
        self.write()
        return title

    def write(self):
        self.out.write_text("\n".join(r.text() for r in self.reports), encoding="utf-8")
