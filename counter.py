"""The ms counter and its alarm, 0x81003000 (drivers: flash 0x00022c60 to
0x00022ce6 for the alarm, 0x000176b6 reads the counter):
  +0x00  the alarm's time, in ms of the counter; read back by 0x00022c96
  +0x04  counts at 32768 Hz
  +0x08  the alarm's interrupt: bit 0 enable, write 1 to bit 3 to clear it
         read as in the timers' register, bit 1 raw and bit 2 masked
  +0x0c  counts ms
  It interrupts as a FIQ, line 24.
Observed: the firmware sets the alarm 6 s ahead every 3 s (0x0403c000), having
turned it off and cleared it (0x00022ce6), in every run. Inferred from its
code: what the bits do, and that the alarm goes off when the counter comes to
the time, not as long as it is past it: the handler (0x00022c48) clears the
interrupt and leaves the alarm on with the old time, which would bring it back
at once. Bits 1 and 2 are inferred from the timers, whose bits 0 and 3 are the
same; the firmware never looks at them. That a time which passes while the
alarm is off is forgotten is a decision here: 0x00022c96 turns it on without
clearing it first. The 32768 Hz are a guess from the boot ROM's waits.

The firmware reads the counters so often that blockclock.c answers for them
(use_native), and counts how often; what is left of the page comes to Python.
"""
import ctypes
import sys
from functools import partial
from pathlib import Path

import unicorn.arm_const as arm
from unicorn.unicorn_py3.unicorn import uclib

LIB = Path(__file__).resolve().parent / ("libblockclock.dylib" if sys.platform == "darwin" else "libblockclock.so")

BASE = 0x81003000
SIZE = 0x1000               # of the register page
TIME, TICKS, INT, MS = (BASE + off for off in (0x00, 0x04, 0x08, 0x0c))
COUNTERS = TICKS, MS        # those that blockclock.c answers for
INT_EN, INT_RAW, INT_STS, INT_CLR = 1, 2, 4, 8
FIQ_LINE = 24
HZ = 32768
COUNTED = 0x10              # bytes of the page that the native handler has counts for

READ = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint, ctypes.c_void_p)
WRITE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint, ctypes.c_uint64, ctypes.c_void_p)


class Page(ctypes.Structure):
    """struct counter_page in blockclock.c, with counts per byte address."""
    _fields_ = [("clock", ctypes.c_void_p), ("read", READ),
                ("reads", ctypes.c_uint32 * COUNTED), ("first_pc", ctypes.c_uint32 * COUNTED),
                ("last_read", ctypes.c_uint32 * COUNTED), ("pc_id", ctypes.c_int32)]


class Counter:
    def __init__(self, machine):
        self.m = machine
        self.page = None
        self.raw = False
        self.rings = 0          # how often the alarm went off
        self.planned = None     # the machine's event for the next time

    def use_native(self, uc, read, write):
        """Map the page: the counters are answered by blockclock.c, the other
        reads and all writes by read(uc, offset, size, _) and write(uc, offset,
        size, value, _)."""
        if not LIB.exists():
            raise SystemExit(f"{LIB.name} not found: run `make` in {LIB.parent} first")
        self._lib = ctypes.CDLL(str(LIB))
        self.page = Page(clock=ctypes.addressof(self.m.clock), read=READ(read), pc_id=arm.UC_ARM_REG_PC)
        self._write = WRITE(write)
        err = uclib.uc_mmio_map(uc._uch, BASE, SIZE, ctypes.cast(self._lib.counter_read, ctypes.c_void_p),
                                ctypes.c_void_p(ctypes.addressof(self.page)),
                                ctypes.cast(self._write, ctypes.c_void_p), None)
        if err:
            raise SystemExit(f"uc_mmio_map failed: error {err}")

    def registers(self):
        return ({TICKS: self.ticks, MS: self.ms, TIME: partial(self.reg, TIME), INT: self.read_int},
                {TIME: lambda _: self.plan(), INT: self.on_int})

    def stats(self):
        """Access counts of the native handler, as Machine.stats has them:
        address -> [reads, writes, first pc, last write, last read]."""
        p = self.page
        return {BASE + off: [n, 0, p.first_pc[off], None, p.last_read[off]]
                for off, n in enumerate(p.reads) if n} if p else {}

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def ticks(self):
        return self.m.nblocks * HZ // (1000 * self.m.blocks_per_ms)

    def ms(self):
        return self.m.nblocks // self.m.blocks_per_ms

    def read_int(self):
        on = self.reg(INT) & INT_EN
        return on | (INT_RAW if self.raw else 0) | (INT_STS if self.raw and on else 0)

    def on_int(self, value):
        if value & INT_CLR:
            self.raw = False
        self.m.regs[INT] = value & INT_EN
        self.update_line()
        self.plan()

    def update_line(self):
        self.m.intc.set_fiq(FIQ_LINE, self.raw and self.reg(INT) & INT_EN)

    def plan(self):
        """Schedule the next time the counter comes to the alarm's, instead of
        what was planned: a stale event would end the CPU's sleep."""
        if self.planned:
            self.m.cancel(self.planned)
            self.planned = None
        if self.reg(INT) & INT_EN:
            now = self.ms()
            ahead = (self.reg(TIME) - now - 1) % (1 << 32) + 1      # one that is past comes when the counter is round
            self.planned = self.m.schedule((now + ahead) * self.m.blocks_per_ms - self.m.nblocks, self.ring)

    def ring(self):
        self.planned = None
        self.raw = True
        self.rings += 1
        self.update_line()
        self.plan()
