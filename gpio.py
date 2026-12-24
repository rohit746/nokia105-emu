"""The GPIO block (0x8a000000): the chip's 76 pins, and interrupt line 10.

Banks of 16 pins, 0x80 apart, five of them; pin n is bit n % 16 of bank n / 16
(flash 0x1e7a8). A bank's registers, from the firmware's functions for one pin
(flash 0x1e804..0x1ec18) and named as in Linux's driver for later chips of the
family, gpio-sprd.c, which has the same offsets:
  +0x00 data: the level of a pin, driven if it is an output
  +0x04 data mask: which bits of the data register work
  +0x08 direction, 1 = output
  +0x0c 1 = the interrupt is for a level, 0 = for an edge
  +0x10 1 = for both edges
  +0x14 the level or edge: 1 = high, rising
  +0x18 interrupt enable    +0x1c raw status    +0x20 masked status
  +0x24 write 1 to clear
  +0x28 input enable (Linux): only the FM tuner's test (kern 0x401776c)
        writes it, and no run gets there; not modelled
The five kinds of interrupt that flash 0x1eaca sets are 1 = high level, 2 = low
level, 3 = both edges, 4 = rising edge, 5 = falling edge.

That a pin whose mask is 0 reads as 0 and keeps what it drives is inferred. The
firmware never looks: it sets the mask when it sets a pin up (flash 0x16be0), and
raises an assertion when it uses one without (flash 0x15eae, 0x15eee).

Pins: 0 is the torch (lights.py) and 3 says which LCD panel is fitted, by a level
that the panel's driver adds to the panel's number (kern 0x4060c9c); the number
of the panel here (--lcd-id) is one with a 0. docs/HARDWARE.md has the others.

This firmware never lets a pin interrupt: the only way to 0x1619a (flash), which
does, is kern 0x4000a8c with an input that is a pin, and the five inputs it is
called for (kern 0x4016a68) are lines of the EICs.
"""
from functools import partial

GPIO_BASE = 0x8a000000
PINS, BANK_PINS, BANK_SIZE = 76, 16, 0x80
DATA, DMSK, DIR, IS, IBE, IEV, IE, RIS, MIS, IC = 0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24
IRQ_LINE = 10


def place(pin):
    """(bank, bit) of a pin."""
    return pin // BANK_PINS, 1 << pin % BANK_PINS


class Gpio:
    def __init__(self, machine, changed=lambda: None):
        self.m = machine
        self.changed = changed          # called when a pin drives another level
        banks = range((PINS + BANK_PINS - 1) // BANK_PINS)
        self.inputs = [0 for _ in banks]    # what is outside gives the pins
        self.latch = [0 for _ in banks]     # what the firmware wrote for them
        self.seen = [0 for _ in banks]      # their levels when last looked at
        self.edges = [0 for _ in banks]     # the edges that wait to be cleared

    def reg(self, bank, off):
        return self.m.regs.get(GPIO_BASE + bank * BANK_SIZE + off, 0)

    def registers(self):
        reads, writes = {}, {}
        for bank in range(len(self.latch)):
            base = GPIO_BASE + bank * BANK_SIZE
            reads |= {base + DATA: partial(self.data, bank), base + RIS: partial(self.raw, bank),
                      base + MIS: partial(self.masked, bank)}
            writes |= {base + DATA: partial(self.on_data, bank), base + IC: partial(self.on_clear, bank)}
            writes |= {base + off: lambda _, b=bank: self.update(b) for off in (DMSK, DIR, IS, IBE, IEV, IE)}
        return reads, writes

    # pins

    def levels(self, bank):
        out = self.reg(bank, DIR)
        return self.latch[bank] & out | self.inputs[bank] & ~out

    def drives(self, pin):
        """Whether a pin is an output that is high."""
        bank, bit = place(pin)
        return bool(self.latch[bank] & self.reg(bank, DIR) & bit)

    def set_input(self, pin, level):
        """What is outside pulls a pin high or low."""
        bank, bit = place(pin)
        self.inputs[bank] = self.inputs[bank] | bit if level else self.inputs[bank] & ~bit
        self.update(bank)

    # registers

    def data(self, bank):
        return self.levels(bank) & self.reg(bank, DMSK)

    def on_data(self, bank, value):
        mask = self.reg(bank, DMSK)
        self.latch[bank] = self.latch[bank] & ~mask | value & mask
        self.update(bank)

    def raw(self, bank):
        by_level = self.reg(bank, IS)
        return self.edges[bank] & ~by_level | ~(self.levels(bank) ^ self.reg(bank, IEV)) & by_level

    def masked(self, bank):
        return self.raw(bank) & self.reg(bank, IE)

    def on_clear(self, bank, value):
        self.m.regs[GPIO_BASE + bank * BANK_SIZE + IC] = 0
        self.edges[bank] &= ~value
        self.update(bank)

    def update(self, bank):
        """A level or a setting changed."""
        now, before = self.levels(bank), self.seen[bank]
        self.seen[bank] = now
        wanted = self.reg(bank, IBE) | ~(now ^ self.reg(bank, IEV))
        self.edges[bank] |= (now ^ before) & wanted & ~self.reg(bank, IS)
        self.m.intc.set_line(IRQ_LINE, any(self.masked(b) for b in range(len(self.latch))))
        if now != before:
            self.changed()
