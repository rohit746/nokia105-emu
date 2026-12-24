"""The debounced inputs: the EIC (external interrupt controller) that is in the
chip twice, and the 16 lines of the digital one (0x8a001000).

Both have the same registers, as the driver (kern 0x403e1f6..0x403e6a8) treats
them alike: the one on the main chip and that of the PMIC (0x82001200, in
pmic.py):
  +0x00 level, of the lines whose bit is set in +0x04 (kern 0x403e292)
  +0x14 polarity   +0x18 enable   +0x1c raw   +0x20 masked   +0x24 clear
  +0x28 trigger: write a line's bit to have it looked at (kern 0x403e3b6)
  +0x40 + 4n: line n: low 12 bits how many ms it has to keep the level,
        bit 14 whether it has to (kern 0x403e6a8, 0x403e580)
The handlers (kern 0x403e3d2, 0x403e4b0) go through the pending lines: turn one
off, call its callback with the level, which has the opposite level wait
next, clear it, turn it on and trigger it again. So a line interrupts once
for each trigger, when it has kept the level of its polarity for its time;
that the time is in ms is inferred, from 50 for the power key and 200 for the
charger and the headset.

They are the first two of five in the firmware's table of controllers (flash
0x2d108); 0x8a001080, a0 and c0, of 8 lines each, are of another kind.

The digital one interrupts on INTC line 11 (handler kern 0x403e444). Its lines,
from the kernel's input table (RAM 0x430a060, 16 bytes per id: id, type 2 = EIC,
active level at +8, line at +0xa):
  line 1  headset detect (input id 0x11), active low: low = plugged in
          (kern 0x4000996 sets the state the status bar shows, 0x430a620)
Other lines read 0. Bit 20 of 0x8b000068 resets it (flash 0x1cd86).
"""
from functools import partial

DATA, MASK, IEV, IE, RIS, MIS, CLR, TRIG, TIME = 0x00, 0x04, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x40
LINES = 16
TIME_MS, TIME_ON = 0xfff, 1 << 14

EIC_BASE = 0x8a001000
IRQ_LINE = 11
HEADSET = 1 << 1


class Eic:
    """One of the two. inputs() gives the levels of the lines now, and
    changed() is called when what interrupts may have changed."""

    def __init__(self, machine, base, inputs, changed):
        self.m = machine
        self.base = base
        self.inputs = inputs
        self.changed = changed
        self.latched = 0        # lines that have interrupted
        self.armed = 0          # lines triggered, which have yet to
        self.due = {}           # line -> the event when it will have kept its level

    def reg(self, off):
        return self.m.regs.get(self.base + off, 0)

    def registers(self):
        reads = {
            DATA: lambda: self.inputs() & self.reg(MASK),
            RIS: lambda: self.latched,
            MIS: self.masked,
            # what they read isn't known, and the firmware only sets more bits
            CLR: lambda: 0,
            TRIG: lambda: 0,
        }
        writes = {
            **{off: lambda v: self.update() for off in (MASK, IEV, IE)},
            CLR: self.on_clear,
            TRIG: self.on_trigger,
            **{TIME + 4 * n: partial(self.on_time, n) for n in range(LINES)},
        }
        return tuple({self.base + off: handler for off, handler in table.items()} for table in (reads, writes))

    def reset(self):
        for off in (MASK, IEV, IE, *range(TIME, TIME + 4 * LINES, 4)):
            self.m.regs[self.base + off] = 0
        self.latched = self.armed = 0
        self.update()

    def masked(self):
        return self.latched & self.reg(IE)

    def on_clear(self, value):
        self.latched &= ~value
        self.update()

    def on_trigger(self, value):
        self.armed |= value & 0xffff
        self.update()

    def on_time(self, line, value):
        self.stop_waiting(line)     # to start again with the new time
        self.update()

    def stop_waiting(self, line):
        event = self.due.pop(line, None)
        if event:
            self.m.cancel(event)

    def update(self):
        self.look()
        self.changed()

    def look(self):
        """Start or stop the time that the triggered lines have to keep the
        level of their polarity."""
        waiting = self.armed & ~(self.inputs() ^ self.reg(IEV))
        for line in range(LINES):
            if not waiting >> line & 1:
                self.stop_waiting(line)
            elif line not in self.due:
                time = self.reg(TIME + 4 * line)
                ms = time & TIME_MS if time & TIME_ON else 0
                if ms:
                    self.due[line] = self.m.schedule(ms * self.m.blocks_per_ms, partial(self.kept, line))
                else:
                    self.latch(line)

    def kept(self, line):
        del self.due[line]
        self.latch(line)
        self.update()

    def latch(self, line):
        self.armed &= ~(1 << line)
        self.latched |= 1 << line


class DigitalEic(Eic):
    def __init__(self, machine, headset):
        super().__init__(machine, EIC_BASE, lambda: 0 if self.headset else HEADSET,
                         lambda: machine.intc.set_line(IRQ_LINE, self.masked()))
        self.headset = headset

    def set_headset(self, plugged):
        self.headset = plugged
        self.update()
