#!/usr/bin/env python3
"""What the drivers and the interrupt handlers do in a run: which functions of
the ledger's driver modules it calls, with what, what they give back and which
registers they read and write (docs/DRIVERS.md).

usage: .venv/bin/python -I tools/drivers.py [RUN ...] [--module NAME,...]
       .venv/bin/python -I tools/drivers.py --lines [RUN ...]

A RUN is a scenario of tests/regress.py, an extra run of tools/coverage.py or a
case below (CASES), which raises an interrupt line that no device model raises,
with the registers its handler looks at set as the device would (default: every
case). The emulator runs all of it: nothing here touches a phone.

One line per function: its address and name, how often it ran, its arguments
r0 to r3 and its result the first time, and the registers that it, or what it
calls, read (R) and wrote (W) in its first runs (FIRST), with the first value,
and which of the other functions it called.
A function whose return was not seen has "no return": it never came back, or
another one did it for it.

--lines lists the interrupt lines instead: each record of the two tables, IRQ
and FIQ, whose handler is set at the end of a run, the handlers, and how often
each of them ran in these runs; then the defaults and the replaced handlers.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import io
import os
import struct
import sys
import tempfile
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import adi  # noqa: E402
import arm_exc  # noqa: E402
import coverage  # noqa: E402
import eic  # noqa: E402
import emu  # noqa: E402
import irq  # noqa: E402
import ledger  # noqa: E402
import lzma_engine  # noqa: E402
import options  # noqa: E402
import regress  # noqa: E402
import returns  # noqa: E402
import sdcard  # noqa: E402
import simcard  # noqa: E402
import usbhost  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

MODULES = {"adc", "adi", "audio", "battery", "busmon", "clock", "dma", "dsp", "efuse", "eic", "flash", "fm", "gea",
           "gpio", "i2c", "irq", "jpeg", "keypad", "lcd", "lights", "lzma", "pmic", "power", "pwm", "rtc", "sdio", "sim",
           "spi", "timer", "uart", "usb"}
# the drivers' own tasks, which the ledger has in the module "tasks"
TASKS = {0x04008b24: "usb", 0x04025d82: "rtc", 0x0402cd44: "dsp", 0x0403bf04: "keypad", 0x0403d89a: "audio",
         0x04067098: "audio"}
FIRST = 3           # how many runs of a function are followed
COUNTED = 200       # and counted, with who called them: some run a million times
SHOWN = 8           # how many registers of a function are printed
DEEP = 0x2000       # a function's own stack and that of what it calls, at most
MS = options.BLOCKS_PER_MS

IRQ_TABLE, FIQ_TABLE, RECORDS = 0x042f90f0, 0x042f9660, 0x3a
RECORD = struct.Struct("<6I")               # line, bank, bit, handler, callback, default
DEFERRED_TABLE = 0x0430c618                 # by the record's index
DEFERRED = struct.Struct("<5I")             # deferred part, argument, *priority, next in the list, runs
IRQ_DISPATCH = 0x00011464
IRQ_CALL, FIQ_CALL = 0x000114c2, 0x000115b8     # where the dispatchers call a handler, with the line in r0

FIQ_VECTOR = 0x1c
BORROWED = 0x00018c68       # os_signal_receive: a thread that comes here makes the calls of a case first
READY = 9_000               # ms: the home screen is there
CASE_MS = 14_000
RTC = "2026-10-29T09:00:05"
CARD_OPERATE, CARD_STATE = 0x04025b44, 0x04025b28
HARMLESS = 0x0402a38a       # a function that returns 0, to be a driver's callback
USB_KIND_START, USB_KIND_STOP, DISK_CLASS = 0x0403b6da, 0x0403b734, 8
LZMA, GEA = 0x20e00000, 0x8d101000
BUS_MONITOR = 0x20400000
QUEUE, TRACE_SETTING = 0x040e33c4, 0x04318720   # a queue that a key press uses; whether the log is on
GPIO_PINS = 40, 41          # two inputs that the phone doesn't use
UNUSED = 13, 19                                 # a line and a FIQ without a handler
GEA_STATE, DSP_STATE, LZMA_CALLBACKS = 0x043027d0, 0x042f9e8c, 0x04360494
ALARM_CLEAR = 0x00022c5c                        # in the alarm's handler, where it clears the interrupt

ARGUMENTS = tuple(getattr(arm, f"UC_ARM_REG_R{n}") for n in range(4))
HANDLER = {"IRQ": arm.UC_ARM_REG_R2, "FIQ": arm.UC_ARM_REG_R1}     # what the dispatchers call it from
KEPT = tuple(getattr(arm, f"UC_ARM_REG_{name}") for name in (*(f"R{n}" for n in range(13)), "LR", "CPSR"))

CASES = {
    "headset": "a headset goes in and out: line 11",
    "eic": "the UARTs are opened as nothing opens them, to wake the chip, and closed: line 0",
    "gpio": "two pins change, one of them with a debounce: line 10",
    "sim": "a test card is in the SIM slot: line 17",
    "sim-retry": "one that uses the inverse convention, and is silent after its first command: line 17",
    "sim-dma": "one that offers a faster rate, for which the driver uses the DMA: lines 17 and 31",
    "sdio": "a test card is in the slot for memory cards; it is written and read: line 40",
    "usb": "the simulated computer is plugged in, and opens both serial ports: line 37",
    "usb-disk": "the same, and the phone is made a disk: line 37",
    "gea": "the ciphering block is done: line 23",
    "lzma": "the LZMA engine interrupts instead of being waited for: line 45",
    "timers": "timers 1, 2 and 5 run out: FIQ 5 and lines 6 and 9",
    "alarm": "the ms counter reaches its alarm: FIQ 24",
    "dsp": "the DSP says how long the chip may sleep: FIQ 21",
    "dsp-assert": "the DSP reports an assertion of its own: FIQ 21",
    "uart": "the phone opens its serial ports on the UARTs, and a computer asks something at each: lines 18, 19 and 31",
    "assertion": "the same, with the log on, and an assertion: its menu lists the tasks on the second UART",
    "bus-monitor": "an address that the bus monitor watches is written: FIQ 27",
    "dma": "the drivers that no run has using the DMA send by it, and a picture is rotated: line 31",
    "none": "an interrupt whose line is gone when the firmware looks",
    "unhandled": "a line and a FIQ without a handler interrupt",
}
OPTIONS = {
    "uart": ["--serial-ports"],
    "assertion": ["--serial-ports", "--force", f"1200:{TRACE_SETTING}=1,{READY}:{QUEUE}={0xf0000000}",
                  "--keys", f"{READY + 500}:select"],
}


@dataclass
class Call:
    """A run of a function: what it got, touched and gave back."""
    sp: int
    back: int
    args: tuple
    result: int = None
    touched: dict = field(default_factory=dict)     # "R" or "W" and the address -> the first value
    calls: dict = field(default_factory=dict)       # the followed functions that it called itself, in order


@dataclass
class Function:
    address: int
    name: str
    runs: int = 0
    calls: list = field(default_factory=list)

    def text(self):
        first = self.calls[0]
        touched = {}
        for call in self.calls:
            touched = {**call.touched, **touched}
        shown = [f"{key}={value:x}" for key, value in list(touched.items())[:SHOWN]]
        more = [f"+{len(touched) - SHOWN}"] if len(touched) > SHOWN else []
        called = [name for name in dict.fromkeys(name for call in self.calls for name in call.calls.values())]
        if called:
            more.append("calls " + ", ".join(called[:SHOWN]) + (f" +{len(called) - SHOWN}" if len(called) > SHOWN else ""))
        end = "no return" if first.result is None else f"{first.result:#x}"
        return " ".join([f"0x{self.address:08x} {self.name} x{self.runs}{'+' * (self.runs == COUNTED)}"
                         f"({', '.join(f'{a:#x}' for a in first.args)}) -> {end}", *shown, *more])


def innermost(open_calls, sp):
    """The open calls whose stack holds sp: what runs now, runs for them. An
    interrupt and another thread have stacks of their own."""
    return [call for _, call in open_calls if 0 <= call.sp - sp < DEEP]


class DriverRun(coverage.Recorder):
    """A run that follows some functions."""

    def __init__(self, args, functions):
        args.trace_limit = 1        # so that every register access comes through Python,
        args.trace_after = 1 << 62  # with nothing written of it
        super().__init__(args)
        self.functions, self.open = functions, []
        self.hooks = {address: self.uc.hook_add(UC_HOOK_CODE, self._guard(self.entered), begin=address, end=address)
                      for address in functions}
        self.back = set()       # where functions return to, watched from the first time on
        # the native hook that notes the blocks keeps where the boot is to itself
        self.uc.hook_add(UC_HOOK_CODE, self._guard(lambda uc, address, *_: self.running(address)),
                         begin=emu.FIRST_STAGE_END, end=emu.FIRST_STAGE_END)
        self.lines = collections.Counter()      # ("IRQ" or "FIQ", line, handler) -> how often it was called
        for kind, address in (("IRQ", IRQ_CALL), ("FIQ", FIQ_CALL)):
            self.uc.hook_add(UC_HOOK_CODE, self._guard(partial(self.dispatched, kind)), begin=address, end=address)

    def entered(self, uc, address, size, _):
        if self.first_stage or self.rom_at_zero:    # other code, at the same addresses
            return
        function = self.functions[address]
        function.runs += 1
        sp = self.reg(arm.UC_ARM_REG_SP)
        for caller in innermost(self.open, sp)[-1:]:
            caller.calls[address] = function.name
        if function.runs > FIRST:
            if function.runs == COUNTED:
                self.uc.hook_del(self.hooks.pop(address))
            return
        call = Call(sp, self.reg(arm.UC_ARM_REG_LR) & ~1, tuple(map(self.reg, ARGUMENTS)))
        function.calls.append(call)
        self.open.append((function, call))
        if call.back not in self.back:
            self.back.add(call.back)
            self.uc.hook_add(UC_HOOK_CODE, self._guard(self.returned), begin=call.back, end=call.back)
            self.uc.ctl_remove_cache(call.back, call.back + 4)      # Unicorn hooks no code it has translated

    def dispatched(self, kind, uc, address, size, _):
        self.lines[kind, self.reg(arm.UC_ARM_REG_R0), self.reg(HANDLER[kind]) & ~1] += 1

    def returned(self, uc, address, size, _):
        if not self.open:
            return
        sp = self.reg(arm.UC_ARM_REG_SP)
        for pair in [p for p in self.open if (p[1].back, p[1].sp) == (address, sp)]:
            pair[1].result = self.reg(arm.UC_ARM_REG_R0)
            self.open.remove(pair)

    # a register of the power chip is read in steps over the ADI (adi.py): only
    # that register is noted
    def _mmio_read(self, uc, offset, size, base):
        value = super()._mmio_read(uc, offset, size, base)
        address = base + offset
        if address == adi.RD_DATA:
            self.touched("R", adi.ANA_BASE + (self.regs.get(adi.RD_CMD, 0) & 0xfff), value & 0xffff)
        elif address != adi.FIFO_STS:
            self.touched("R", address, value)
        return value

    def _mmio_write(self, uc, offset, size, value, base):
        if base + offset != adi.RD_CMD:
            self.touched("W", base + offset, value)
        super()._mmio_write(uc, offset, size, value, base)

    def touched(self, how, address, value):
        if self.open:
            for call in innermost(self.open, self.reg(arm.UC_ARM_REG_SP)):
                call.touched.setdefault(f"{how}{address:08x}", value)


class CaseRun(DriverRun):
    """A run with one of the cases: it plays the part of the hardware that no
    device model does, and has the firmware's own functions called where no
    run of the phone calls them."""

    def __init__(self, args, functions, case):
        super().__init__(args, functions)
        self.wanted, self.borrowed = collections.deque(), None
        self.modelled = set()
        self.uc.hook_add(UC_HOOK_CODE, self._guard(self.borrow), begin=BORROWED, end=BORROWED)
        getattr(self, "case_" + case.replace("-", "_"))()

    # what the firmware is made to call

    def call(self, address, *args, then=None):
        """Has the next thread that waits for a signal call a function first,
        and passes what it returned to then."""
        self.wanted.append((address, args, then))

    def borrow(self, uc, address, size, _):
        sp = self.reg(arm.UC_ARM_REG_SP)
        if self.borrowed:
            if self.borrowed[0] != sp:
                return
            self.returned(uc, address, size, None)      # while r0 is still the result
            _, kept, then = self.borrowed
            self.borrowed = None
            result = self.reg(arm.UC_ARM_REG_R0)
            for register, value in zip(KEPT, kept):
                uc.reg_write(register, value)
            if then:
                then(result)
        if self.wanted:
            function, args, then = self.wanted.popleft()
            self.borrowed = sp, [self.reg(register) for register in KEPT], then
            for register, value in zip(ARGUMENTS, args):
                uc.reg_write(register, value)
            uc.reg_write(arm.UC_ARM_REG_LR, BORROWED | 1)
            uc.reg_write(arm.UC_ARM_REG_PC, function | 1)

    def at(self, ms, action, *args):
        self.schedule(ms * MS - self.nblocks, lambda: action(*args))

    # interrupts

    def line(self, line, on=True):
        self.intc.set_line(line, on)
        self.clock.deadline = 0

    def fiq(self, line, on=True):
        self.intc.set_fiq(line, on)
        self.clock.deadline = 0

    def service(self, reason, pc):
        pc = super().service(reason, pc)
        cpsr = self.reg(arm.UC_ARM_REG_CPSR)
        if self.stop_reason or not self.intc.fiq_pending():
            return pc
        if cpsr & arm_exc.CPSR_F:
            self.clock.deadline = self.nblocks + 1      # look again soon
            return pc
        self.uc.reg_write(arm.UC_ARM_REG_CPSR, cpsr & ~0x3f | arm_exc.MODE_FIQ | arm_exc.CPSR_I | arm_exc.CPSR_F)
        self.uc.reg_write(arm.UC_ARM_REG_SPSR, cpsr)
        self.uc.reg_write(arm.UC_ARM_REG_LR, (pc & ~1) + 4)
        return FIQ_VECTOR

    def on_write(self, address, action):
        """Calls action(value) at a write to a register, after its model."""
        before = self.write_handlers.get(address)

        def written(value):
            if before:
                before(value)
            action(value)
        self.write_handlers[address] = written

    def pending(self, status, clear, bits, line):
        """Sets the bits of a status register and the line; the handler's
        write of ones to the register clear takes both back."""
        def cleared(value):
            self.regs[status] &= ~value
            self.line(line, self.regs[status] != 0)
        if (status, clear) not in self.modelled:
            self.modelled.add((status, clear))
            self.on_write(clear, cleared)
        self.regs[status] = bits
        self.line(line)

    # the cases

    def case_headset(self):
        self.at(READY, self.switch, "headset", True)
        self.at(READY + 2_000, self.switch, "headset", False)

    def case_eic(self):
        def start_bit(line, _):     # shorter than the handler takes to look
            self.eic.wake.set_level(line, False)
            self.eic.wake.set_level(line, True)

        def start(memory):          # 115,200 baud, 8 bits, one stop bit; 1 for waking the chip, and which line
            for port, which, line in (0, 1, eic.UART_0), (1, 1, eic.UART_1), (0, 4, eic.UART_0_OTHER):
                self.uc.mem_write(memory, struct.pack("<2H8I", 1, 1, 115_200, 0, 0, 3, 1, 0, 1, which))
                self.call(0x000203f6, port, memory, HARMLESS | 1, then=partial(start_bit, line))
                self.call(0x000204fc, port)
                memory += 0x24
        self.call(0x0400bb6e, 3 * 0x24, then=start)

    def case_gpio(self):
        quick, slow = GPIO_PINS     # the first by its rising edge, the other by both

        def change(pin, delay):
            return lambda _: self.schedule(delay * MS, lambda: self.gpio.set_input(pin, True))
        for pin in GPIO_PINS:
            self.call(0x00015f42, pin)
        self.call(0x00015f76, quick, 4)
        self.call(0x0001619a, quick, 0, 0, HARMLESS | 1, then=change(quick, 1))
        self.call(0x00015f76, slow, 3)
        self.call(0x0001619a, slow, 1, 50, HARMLESS | 1, then=change(slow, 500))

    def case_sim(self):
        self.sim.insert(simcard.TestCard())

    def case_sim_dma(self):
        self.sim.insert(simcard.TestCard(fast=True))

    def case_sim_retry(self):
        # it reads as another byte first, so the driver has to turn its reading of
        # the bits around; then it answers one command and no more
        card, answer = simcard.TestCard(inverse=True), simcard.TestCard.answer
        card.answer = lambda *command: answer(card, *command) if len(card.commands) == 1 else b""
        self.sim.insert(card)

    def case_sdio(self):
        self.sdio.insert(sdcard.TestCard())
        write, read, size, sectors = 2, 1, 4, 3

        def start(memory):          # writes some sectors and reads them to the place behind
            there = memory + 0x3f & ~0x1f
            back, asked = there + sectors * sdcard.SECTOR, there + 2 * sectors * sdcard.SECTOR
            self.uc.mem_write(there, bytes(range(256)) * 2 * sectors)
            for what, buffer in ((write, there), (read, back)):
                self.uc.mem_write(asked, struct.pack("<3I", 8, sectors, buffer))
                asked += 12
            for what, place in ((write, asked - 24), (read, asked - 12), (size, asked)):
                self.call(CARD_OPERATE, 0, what, place)
            self.call(CARD_STATE, 0)
        self.at(READY, lambda: self.call(0x0400bb6e, 2 * sectors * sdcard.SECTOR + 0x100, then=start))

    def computer(self):
        computer = super().computer()
        computer.then = self.talk
        return computer

    def talk(self, computer):
        """What the computer does with each kind of interface, once the phone
        is configured. Only how much came back is noted: never what."""
        for interface in computer.interfaces:
            yield from (self.talk_disk if interface.kind == DISK_CLASS else self.talk_serial)(computer, interface)

    def talk_serial(self, computer, interface):
        yield from computer.ask(0x21, 0x22, interface.receiving << 8 | 1)       # open the port: 0x04063e98
        yield from computer.send(interface.receiving, b"AT\r")
        with contextlib.suppress(usbhost.Silent):
            answer = yield from computer.receive(interface.sending, 64, ms=500)
            computer.log(f"interface {interface.number} answered {len(answer)} bytes")

    def talk_disk(self, computer, interface):
        """The commands that every computer starts with, none of which reads a sector."""
        volumes = yield from computer.ask(0xa1, 0xfe, 0, interface.number, 1)
        computer.log(f"{volumes[0] + 1} volumes")
        for tag, (command, length) in enumerate(((0x12, 36), (0x00, 0), (0x03, 18)), 1):    # what it is, ready, why not
            block = struct.pack("<4s2I3B", b"USBC", tag, length, 0x80, 0, 6) + bytes((command, 0, 0, 0, length, 0))
            yield from computer.send(interface.receiving, block.ljust(31, b"\0"))
            data = (yield from computer.receive(interface.sending, length)) if length else b""
            mark, answered, _, failed = struct.unpack("<4s2IB", (yield from computer.receive(interface.sending, 13)))
            computer.log(f"disk command {command:02x}: {len(data)} bytes, {'failed' if failed else 'done'}"
                         f"{'' if answered == tag else ', a wrong number'}{'' if mark == b'USBS' else ', a wrong mark'}")

    def case_usb(self):
        self.at(READY, self.switch, "computer", True)
        self.at(READY + 4_000, self.switch, "computer", False)

    def case_usb_disk(self):
        """Nothing in the menus starts the disk, so its own function does."""
        self.at(READY, self.switch, "computer", True)
        self.at(READY + 1_500, self.call, USB_KIND_STOP, 2)
        self.at(READY + 2_000, self.call, USB_KIND_START, 1)
        self.at(READY + 4_500, self.switch, "computer", False)

    def case_gea(self):
        self.regs[GEA + 0x34] = 0x12345678

        def start(memory):          # as a user of the block would, of which this firmware has none
            self.uc.mem_write(GEA_STATE, struct.pack("<3I", 1, 1, memory))
            self.on_write(GEA + 0x20, lambda _: self.line(23, False))
            self.call(0x0001155a, 23, then=lambda _: self.line(23))
        self.call(0x0400bb6e, 16, then=start)

    def case_lzma(self):
        # 0x00022770 keeps a callback in a table that the handler doesn't look
        # at; without one in its own the handler raises an assertion
        def done(_):
            self.uc.mem_write(LZMA_CALLBACKS, struct.pack("<I", HARMLESS | 1))
            self.regs[LZMA + 0x08] |= 1             # as 0x00022678 would, which no code asks for that
            self.lzma.raw |= lzma_engine.INT_DONE
            self.lzma.update_line()
            self.clock.deadline = 0
        self.call(0x0001155a, 45, then=done)

    def case_timers(self):
        timer = self.timers[1]
        timer.update_line = lambda: self.fiq(5, bool(timer.raw and timer.reg(irq.INT) & irq.INT_EN))
        self.call(0x000115e4, 5)        # the firmware never turns this one on
        for number in (1, 2, 5):
            self.call(0x00020168, number, 20, 0, HARMLESS | 1)

    def case_alarm(self):
        def armed(_):
            self.schedule(100 * MS, lambda: self.fiq(24))
            self.uc.hook_add(UC_HOOK_CODE, self._guard(lambda *_: self.fiq(24, False)), begin=ALARM_CLEAR, end=ALARM_CLEAR)
        self.call(0x00022ce6)
        self.call(0x00022c96, 100, HARMLESS | 1, 0, then=armed)

    def dsp_word(self, what, argument):
        state = struct.unpack("<I", self.uc.mem_read(DSP_STATE + 8, 4))[0]
        self.regs[state + 0x10 & ~3] = argument << 16 | what
        self.on_write(0x8b000160, lambda value: value & 8 and self.fiq(21, False))
        self.fiq(21)

    def case_dsp(self):
        self.at(READY, self.dsp_word, 5, 100)

    def case_dsp_assert(self):
        self.at(READY, self.dsp_word, 0xffff, 42)

    def case_uart(self):
        """An AT command at the first, and at the second the version and the
        same command in a packet."""
        self.at(READY, self.uarts.give, 0, b"AT\r")
        self.at(READY + 500, self.uarts.give, 1, diagnostic_packet(1, 0))
        self.at(READY + 1_000, self.uarts.give, 1, diagnostic_packet(2, 0x68, b"AT\r"))

    def case_assertion(self):
        self.at(READY + 4_000, self.uarts.give, 1, b"6\n")

    def case_bus_monitor(self):
        def hit(_):
            self.regs[BUS_MONITOR] |= 1 << 31
            self.regs[BUS_MONITOR + 0x20], self.regs[BUS_MONITOR + 0x24] = GEA, 1
            self.on_write(BUS_MONITOR, lambda value: value >> 29 & 1 and self.fiq(27, False))
            self.fiq(27)

        def start(memory):
            self.uc.mem_write(memory, struct.pack("<4I", GEA, GEA + 4, 0, 0))
            self.call(0x0001552c, 1, memory, HARMLESS | 1, then=hit)
        self.call(0x0400bb6e, 0x10, then=start)

    def case_dma(self):
        """The second serial port, the panel's bus and the USB each send 64
        bytes, and the rotator turns a picture of 8 by 4 dots made of them."""
        def start(memory):
            self.uc.mem_write(memory, bytes(range(1, 65)) + bytes(64) + struct.pack("<2H8I", 1, 1, 115_200, 0, 0, 3, 1, 0, 0, 0))
            self.call(0x000203f6, 1, memory + 0x80, HARMLESS | 1)
            self.call(0x0400598a, 1, then=partial(serial, memory))

        def serial(memory, channel):
            self.call(0x00015c04, channel, 2, HARMLESS | 1)
            self.call(0x000205e4, 1, memory, 64, channel)
            self.call(0x04078432, 1, memory, 64)
            self.call(0x04007d5e, memory, 64)
            self.uc.mem_write(memory + 0xc0, struct.pack("<2H8I", 8, 4, 5, 0, memory, 0, 0, memory + 64, 0, 0))
            self.call(0x080848ee, memory + 0xc0)
        self.call(0x0400bb6e, 0x100, then=start)

    def case_none(self):
        self.at(READY, self.line, 10)
        self.uc.hook_add(UC_HOOK_CODE, self._guard(lambda *_: self.intc.set_line(10, False)),
                         begin=IRQ_DISPATCH, end=IRQ_DISPATCH)

    def case_unhandled(self):
        self.call(0x0001155a, UNUSED[0], then=lambda _: self.line(UNUSED[0]))
        self.call(0x000115e4, UNUSED[1], then=lambda _: self.fiq(UNUSED[1]))


def diagnostic_packet(number, command, data=b""):
    """A packet for the diagnostic port (0x0403bdb0): its number, its size, the
    command and a byte for what kind of it, between two 0x7e."""
    packet = struct.pack("<IHBB", number, 8 + len(data), command, 0) + data
    return b"\x7e" + packet.replace(b"\x7d", b"\x7d\x5d").replace(b"\x7e", b"\x7d\x5e") + b"\x7e"


def watched(rows, modules=MODULES):
    """The functions of some modules in the main program: address -> name."""
    return {int(row.address, 16): row.name for row in rows
            if row.kind != "label" and row.name and ":" not in row.address
            and TASKS.get(int(row.address, 16), row.module) in modules}


def run(name, names, prepare=lambda machine: None):
    """The run of that name with the functions followed: (the machine at its
    end, the functions that ran by address). prepare gets the machine first."""
    functions = {address: Function(address, title) for address, title in names.items()}
    with tempfile.TemporaryDirectory() as out:
        case = name in CASES
        args = options.parse_args([*(["--rtc-time", RTC, "--max-blocks", str(CASE_MS * MS)] if case
                                     else returns.arguments(name)), *OPTIONS.get(name, ()), "--out", out])
        with contextlib.redirect_stdout(io.StringIO()):
            machine = CaseRun(args, functions, name) if case else DriverRun(args, functions)
            prepare(machine)
            machine.run()
        machine.usb_lines = (Path(out) / "usb.log").read_text().splitlines()
    if machine.failed:
        raise SystemExit(f"{name}: the emulator failed: {machine.stop_reason}")
    return machine, {a: f for a, f in functions.items() if f.runs}


def handlers(machine):
    """The records of the two tables that have a handler or a callback at the
    end of a run: ("IRQ" or "FIQ", line, handler, callback, deferred part)."""
    def words(address, record):
        return record.unpack(machine.uc.mem_read(address, record.size))
    found = []
    for kind, table in (("IRQ", IRQ_TABLE), ("FIQ", FIQ_TABLE)):
        for i in range(RECORDS):
            line, _, _, handler, callback, _ = words(table + i * RECORD.size, RECORD)
            deferred = words(DEFERRED_TABLE + i * DEFERRED.size, DEFERRED)[0] if kind == "IRQ" else 0
            if handler or callback:
                found.append((kind, line, handler & ~1, callback & ~1, deferred & ~1))
    return found


def report(name, names, lines):
    machine, functions = run(name, names)
    return (machine.stop_reason, machine.usb_lines + [functions[a].text() for a in sorted(functions)],
            handlers(machine) if lines else [], machine.lines)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    known = [*CASES, *regress.SCENARIOS, *coverage.EXTRA]
    p.add_argument("runs", nargs="*", metavar="RUN", help=", ".join(known))
    p.add_argument("--module", type=lambda text: set(text.split(",")), default=MODULES)
    p.add_argument("--lines", action="store_true")
    args = p.parse_args()
    runs = args.runs or list(CASES)
    for name in runs:
        if name not in known:
            p.error(f"no run is called {name!r}")
    rows = ledger.load()
    names = {} if args.lines else watched(rows, args.module)
    titles = {int(row.address, 16): row.name for row in rows if ":" not in row.address}
    found, counts = set(), collections.Counter()
    with concurrent.futures.ProcessPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) // 2)) as pool:
        for name, (stop, texts, lines, called) in zip(runs, pool.map(report, runs, [names] * len(runs),
                                                                     [args.lines] * len(runs))):
            found.update(lines)
            for key, count in called.items():
                counts[key, name] += count
            if not args.lines:
                print(f"{name}: {CASES.get(name, 'a run of tools/coverage.py')}; stopped: {stop}", *texts, "", sep="\n")
    if args.lines:
        def title(address):
            return f"0x{address:08x} {titles.get(address, '')}".strip() if address else "-"
        for kind, line, handler, callback, deferred in sorted(found):
            ran = [f"{name} {count}" for (key, name), count in counts.items() if key == (kind, line, handler)]
            print(f"{kind} {line:>2} {title(handler)}, deferred {title(deferred)}, callback {title(callback)}:"
                  f" {', '.join(ran) or 'no run'}")
        for key in sorted({key for key, _ in counts} - {f[:3] for f in found}):
            ran = [f"{name} {count}" for (other, name), count in counts.items() if other == key]
            print(f"{key[0]} {key[1]:>2} {title(key[2])}, not in the table at the end: {', '.join(ran)}")


if __name__ == "__main__":
    main()
