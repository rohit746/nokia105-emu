"""The bus monitor, 0x20400000: watches the writes to a range of addresses, and
interrupts as a FIQ, line 27, when one brings a value of a certain range
(drivers: flash 0x0001aea0 sets it up, 0x0001ae1c takes the interrupt, 0x0001ae62
switches it off):
  +0x00  bit 0 on, bit 28 the interrupt on, write 1 to bit 29 to clear it
         bit 31 it interrupts
  +0x04  what to watch for: bit 0 always, the kind from bit 1 on, more in bits 4, 5, 16 and 17
  +0x08 / +0x0c  the first and the last address
  +0x14 / +0x18  the lowest and the highest value
  +0x10 / +0x1c  always 0
  +0x20 / +0x24  the address of the hit, and what was written
Observed: layer 1 sets it up at the end of its start (kern 0x0402f544), once in every
run, to stop the phone when the word at +0x23e of the memory shared with the
DSP, the place in the ring of 26 frames that the DSP is at, becomes no place
in it. It writes 3 to +0x04, the word's address to both of the addresses, and 0,
26, 0xffffffff and 0 from +0x10 on. Nothing else uses the block, so that is all
that is known of the settings.
Inferred from that: that the kind 1 is a write, that +0x14 and +0x18 are the
wrong values' range, as the right ones, 0 to 25, must not be a hit, and that a
halfword is compared as a number, wherever in the bus's word it goes by. From
the handler: what bits 28, 29 and 31 do.

Decisions here: the first hit stays until it is cleared, and others until then
are lost; bit 29 reads 0; the address is compared as the CPU or the DSP gives
it, so a word that is written at +0x23c isn't one at +0x23e. Which of the buses
bits 2 to 5 of 0x205000b0 choose carries whose writes isn't known: the writes of
both count.

It sees the DSP's writes (dsp.py), the ARM's to the memory they share
(dspmem.c), and those to the registers that come to Python (Machine._mmio_write).
Other settings and places are said in unmodelled.log.
"""
import dsp

BASE = 0x20400000
CONTROL, KIND, FIRST, LAST, ZERO_1, LOWEST, HIGHEST, ZERO_2, HIT_ADDRESS, HIT_VALUE = (BASE + 4 * n for n in range(10))
ON, INT_ON, INT_CLEAR, INT = 1 << 0, 1 << 28, 1 << 29, 1 << 31      # of CONTROL
WRITES = 3                      # the one value of KIND that the firmware has
FIQ_LINE = 27


class BusMonitor:
    def __init__(self, machine):
        self.m = machine
        self.watched = range(0)     # the addresses, while it is on
        self.raw = False
        self.hit = 0, 0             # the address and the value

    def registers(self):
        return ({CONTROL: self.control, HIT_ADDRESS: lambda: self.hit[0], HIT_VALUE: lambda: self.hit[1]},
                {CONTROL: self.on_control, **dict.fromkeys(range(KIND, HIT_ADDRESS, 4), lambda _: self.plan())})

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def control(self):
        return self.reg(CONTROL) & ~(INT_CLEAR | INT) | (INT if self.interrupts() else 0)

    def interrupts(self):
        return self.raw and bool(self.reg(CONTROL) & INT_ON)

    def on_control(self, value):
        if value & INT_CLEAR:
            self.raw = False
        self.m.intc.set_fiq(FIQ_LINE, self.interrupts())
        self.plan()

    def plan(self):
        """Watch the addresses that the settings say, from now on."""
        self.watched = range(0)
        if self.reg(CONTROL) & ON:
            kind, zero_1, zero_2 = map(self.reg, (KIND, ZERO_1, ZERO_2))
            if kind != WRITES or zero_1 or zero_2:
                self.m.unmodelled(f"the bus monitor is to watch for the kind {kind:#x}, with {zero_1:#x} and {zero_2:#x}: it sees nothing")
            else:
                self.watched = range(self.reg(FIRST), self.reg(LAST) + 1)
        shared = range(max(self.watched.start, dsp.SHARED), min(self.watched.stop, dsp.SHARED + dsp.SIZE))
        if shared != self.watched:
            self.m.unmodelled(f"the bus monitor watches {self.watched[0]:#010x} to {self.watched[-1]:#010x}: "
                              "it sees no writes to the RAM there, nor to registers that C answers for")
        self.m.dsp.watch(shared, self.wrote)

    def wrote(self, addr, value):
        """A write to one of the addresses went by on the bus."""
        if not self.raw and self.reg(LOWEST) <= value <= self.reg(HIGHEST):
            self.raw = True
            self.hit = addr, value
            self.m.intc.set_fiq(FIQ_LINE, self.interrupts())
