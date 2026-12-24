"""The PMIC's watchdog, 0x82001040..0x82001070, counted down at 32768 Hz
(drivers: flash 0x20c00 and 0x20cc0; the first stage's, 0x2bcc and 0x2d68):
  +0x00 / +0x04  time to load, low and high half; the low one, which both
                 drivers write last, loads it
  +0x08          control: bit 0 interrupt, bit 1 runs, bit 3 restarts the chip
                 at 0; the firmware's driver also sets bit 2, which it never
                 looks at (what it does is not known)
  +0x0c          write 1 to bit 0 to clear the interrupt
  +0x10          bit 0 interrupt; bit 4 a load is under way (the first stage
                 waits for it to end; here it ends at once)
  +0x20          lock: the others take a write only after 0xe551 here
  +0x2c / +0x30  the count at which it interrupts, low and high half
Observed: the firmware unlocks, writes and locks it, in that order, in every
run. Inferred from its code: everything else. The counts come out right as
32 kHz ticks: 0x9ffff is 20 s, and the watch over the tasks (kern 0x403c046)
loads 8 s, by ms * 1000 / 30, every 3 s.

The firmware restarts the phone by letting it run out: flash 0x17950 loads
0x50 ticks, 2.4 ms, and goes into an endless loop. The interrupt would be bit 3
of the PMIC's sources (line 67 in the table at 0x42f90f0), but the firmware
leaves it off there and gives it no handler; bit 0 above shows it all the same.
"""
from functools import partial

BASE = 0x82001040
LOAD_LO, LOAD_HI, CTRL, INT_CLR, INT_RAW, LOCK, IRQ_LO, IRQ_HI = (
    BASE + off for off in (0x00, 0x04, 0x08, 0x0c, 0x10, 0x20, 0x2c, 0x30))
UNLOCK = 0xe551
CTRL_INT, CTRL_RUN, CTRL_RESTART = 1 << 0, 1 << 1, 1 << 3
INT = 1 << 0
HZ = 32768


class Watchdog:
    def __init__(self, machine):
        self.m = machine
        self.planned = []       # the machine's events for what happens next
        self.reset()

    def reset(self):
        """As after power-on, or a reset through 0x82001414."""
        self.values = dict.fromkeys((LOAD_LO, LOAD_HI, CTRL, IRQ_LO, IRQ_HI), 0)
        self.unlocked = False
        self.raw = 0
        self.left = 0           # ticks left at block `since`, or now while it stands
        self.since = None       # None while it stands
        self.plan()

    def registers(self):
        return {}, {LOCK: self.on_lock, INT_CLR: self.on_clear,
                    **{a: partial(self.on_write, a) for a in self.values}}

    def analog_reads(self):
        return {INT_RAW: lambda: self.raw, LOCK: lambda: int(self.unlocked), INT_CLR: lambda: 0,
                **{a: partial(self.read, a) for a in self.values}}

    def read(self, addr):
        return self.values[addr]

    def on_lock(self, value):
        self.unlocked = value & 0xffff == UNLOCK

    def on_clear(self, value):
        if self.unlocked:
            self.raw &= ~value

    def on_write(self, addr, value):
        if not self.unlocked:
            return
        ticks = self.ticks()
        self.values[addr] = value & 0xffff
        if addr == LOAD_LO:
            ticks = self.pair(LOAD_LO, LOAD_HI)
        self.left = ticks
        self.since = self.m.nblocks if self.values[CTRL] & CTRL_RUN else None
        self.plan()

    def pair(self, lo, hi):
        return self.values[hi] << 16 | self.values[lo]

    def ticks(self):
        """What the counter stands at now."""
        if self.since is None:
            return self.left
        return max(0, self.left - (self.m.nblocks - self.since) * HZ // (1000 * self.m.blocks_per_ms))

    def plan(self):
        """Schedule what happens if it goes on like this, instead of what was
        planned: a stale event would end the CPU's sleep."""
        for event in self.planned:
            self.m.cancel(event)
        self.planned = []
        if self.since is None:
            return
        for at, what in ((self.pair(IRQ_LO, IRQ_HI), self.interrupt), (0, self.expire)):
            if self.left >= at:
                blocks = (self.left - at) * 1000 * self.m.blocks_per_ms // HZ
                self.planned.append(self.m.schedule(max(1, blocks), what))

    def interrupt(self):
        if self.values[CTRL] & CTRL_INT:
            self.raw |= INT

    def expire(self):
        if self.values[CTRL] & CTRL_RESTART:
            self.m.restart()
