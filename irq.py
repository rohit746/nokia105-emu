"""Interrupt controller (two banks) and the six general-purpose timers.

INTC layout, from the firmware's IRQ dispatcher (flash 0x11464/0x1666e),
which reads its status words through a pointer table at 0x42f90d8:
  bank 0 at 0x80000000, bank 1 at 0x80001000
  +0x00 IRQ status (raw & enable)    +0x20 FIQ status
  +0x04 IRQ raw                      +0x24 FIQ raw
  +0x08 IRQ enable (read, write 1 to set)      +0x28 the same for FIQs
  +0x0c IRQ disable (write 1 to clear)         +0x2c
The driver turns a line off on the one side when it turns it on on the other
(flash 0x166d6, 0x167bc). The one FIQ that a model raises is the alarm of the ms
counter (counter.py); tools/drivers.py plays the others.
Interrupt number = 32 * bank + bit. Bank 1 bit 4 means "power-chip
interrupt": the dispatcher then reads 0x82001020 over the ADI.

Timers, from fpdoom's lcd_setup_timer (lcd_mono.h):
  timer i at 0x81000000 | (i / 3) << 12 | (i % 3) << 5
  timers 0, 1, 3, 4 count at 32768 Hz; 2 and 5 at 26 MHz
  +0x00 load  +0x04 value  +0x08 ctl (bit 7 run, bit 6 periodic)
  +0x0c int: bit 0 enable, bit 1 raw, bit 2 masked, write bit 3 to clear
  IRQ line: i + 4, observed for timers 0, 1, 2 and 5 (flash 0x174fa registers
  their lines); 3 and 4 from the firmware's names of the lines (flash 0x2a1b0).
The firmware sets up all six (flash 0x1ed34), but starts only 0, 1 and 2, so
lines 7 to 9 never come. It does turn line 9 on (docs/HARDWARE.md, "Timers").
"""
from functools import partial

from arm_exc import CPSR_F, CPSR_I

INTC_BANKS = (0x80000000, 0x80001000)
IRQ_STS, IRQ_RAW, IRQ_EN, IRQ_DIS = 0x00, 0x04, 0x08, 0x0c
FIQ_STS, FIQ_EN, FIQ_DIS = 0x20, 0x28, 0x2c

TIMER_BASES = (0x81000000, 0x81000020, 0x81000040, 0x81001000, 0x81001020, 0x81001040)
TIMER_HZ = (32768, 32768, 26_000_000, 32768, 32768, 26_000_000)
TIMER_LINE = (4, 5, 6, 7, 8, 9)
LOAD, VALUE, CTL, INT = 0x00, 0x04, 0x08, 0x0c
CTL_RUN, CTL_PERIODIC = 0x80, 0x40
INT_EN, INT_RAW, INT_STS, INT_CLR = 1, 2, 4, 8


class Intc:
    def __init__(self, machine):
        self.m = machine
        self.raw = [0, 0]
        self.en = [0, 0]
        self.fiqs = [0, 0]      # the lines that ask for a FIQ, by bank
        self.fiq_en = [0, 0]
        self.delivered = {}     # line -> how often the CPU took an IRQ while it was up
        self.fiqs_delivered = {}

    def registers(self):
        reads, writes = {}, {}
        for bank, base in enumerate(INTC_BANKS):
            for off in (IRQ_STS, IRQ_RAW, IRQ_EN, FIQ_STS, FIQ_EN):
                reads[base + off] = partial(self.read, bank, off)
            for off in (IRQ_EN, IRQ_DIS, FIQ_EN, FIQ_DIS):
                writes[base + off] = partial(self.write, bank, off)
        return reads, writes

    def pending(self):
        return bool(self.raw[0] & self.en[0] or self.raw[1] & self.en[1])

    def set_line(self, n, level):
        bank, bit = divmod(n, 32)
        if level:
            self.raw[bank] |= 1 << bit
        else:
            self.raw[bank] &= ~(1 << bit)
        self.update()

    def update(self):
        """Tell the block hook which interrupts wait for the CPU to take them."""
        self.m.clock.pending = (CPSR_I if self.pending() else 0) | (CPSR_F if self.fiq_pending() else 0)

    def fiq_pending(self):
        return any(raw & on for raw, on in zip(self.fiqs, self.fiq_en))

    def set_fiq(self, n, level):
        bank, bit = divmod(n, 32)
        self.fiqs[bank] = self.fiqs[bank] & ~(1 << bit) | bool(level) << bit
        self.update()

    def read(self, bank, off):
        if off == FIQ_STS:
            return self.fiqs[bank] & self.fiq_en[bank]
        if off == FIQ_EN:
            return self.fiq_en[bank]
        if off == IRQ_STS:
            return self.raw[bank] & self.en[bank]
        if off == IRQ_RAW:
            return self.raw[bank]
        return self.en[bank]

    def write(self, bank, off, value):
        if off == IRQ_EN:
            self.en[bank] |= value
        elif off == IRQ_DIS:
            self.en[bank] &= ~value
        elif off == FIQ_EN:
            self.fiq_en[bank] |= value
        elif off == FIQ_DIS:
            self.fiq_en[bank] &= ~value
        self.update()

    def note_delivery(self, fiq=False):
        raw, enabled, delivered = (self.fiqs, self.fiq_en, self.fiqs_delivered) if fiq else (self.raw, self.en, self.delivered)
        for bank in (0, 1):
            pend = raw[bank] & enabled[bank]
            for bit in range(32):
                if pend >> bit & 1:
                    n = 32 * bank + bit
                    delivered[n] = delivered.get(n, 0) + 1


class Timer:
    def __init__(self, machine, index):
        self.m = machine
        self.i = index
        self.base = TIMER_BASES[index]
        self.hz = TIMER_HZ[index]
        self.start = None     # block count when started
        self.load = 0
        self.raw = False
        self.fires = 0

    def reg(self, off):
        return self.m.regs.get(self.base + off, 0)

    def registers(self):
        return ({self.base + VALUE: self.value, self.base + INT: self.read_int},
                {self.base + CTL: lambda v: self.m.timer_ctl(self.i, v), self.base + INT: self.on_int})

    def ticks_since(self, block):
        return (self.m.nblocks - block) * self.hz // (1000 * self.m.blocks_per_ms)

    def blocks_for(self, ticks):
        return max(1, ticks * 1000 * self.m.blocks_per_ms // self.hz)

    def value(self):
        if self.start is None:
            return self.reg(VALUE)
        elapsed = self.ticks_since(self.start)
        if self.reg(CTL) & CTL_PERIODIC and self.load:
            return self.load - elapsed % (self.load + 1)
        return max(0, self.load - elapsed)

    def expiry_block(self):
        if self.start is None:
            return None
        return self.start + self.blocks_for(self.load + 1)

    def on_ctl(self, value):
        if value & CTL_RUN:
            if self.start is None:
                self.start = self.m.nblocks
                self.load = self.reg(LOAD)
        else:
            if self.start is not None:
                self.m.regs[self.base + VALUE] = self.value()
            self.start = None

    def on_int(self, value):
        if value & INT_CLR:
            self.raw = False
        self.m.regs[self.base + INT] = value & INT_EN
        self.update_line()

    def read_int(self):
        en = self.reg(INT) & INT_EN
        return en | (INT_RAW if self.raw else 0) | (INT_STS if self.raw and en else 0)

    def tick(self):
        """Called when nblocks reaches expiry_block()."""
        self.raw = True
        self.fires += 1
        if self.reg(CTL) & CTL_PERIODIC:
            self.start = self.expiry_block()
        else:
            self.start = None
        self.update_line()

    def update_line(self):
        self.m.intc.set_line(TIMER_LINE[self.i], self.raw and self.reg(INT) & INT_EN)
