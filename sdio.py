"""The SD host controller (0x20700000, INTC line 40), and the slot where a
memory card plugs in.

It is laid out as the SD Association's host controller standard has it. What the
driver does with each register (kern 0x408016c..0x4080f42) fits that:
  +0x00 where the DMA moves data to or from     +0x04 size and number of blocks
  +0x08 the command's argument
  +0x0c the command: bit 0 the DMA moves the data    bit 1 the blocks are counted
        bit 2 a CMD12 follows by itself    bit 4 data comes from the card
        bit 5 many blocks    bits 16, 17 the answer: none, 136 bits, 48, 48 and
        the card may be busy    bit 21 data follows    bits 24 to 29 the number
  +0x10 to +0x1c the answer, without its first and last byte
  +0x24 the lines: bits 20 to 23 are high while the card isn't busy
  +0x28 bits 1 and 5: 4 or 8 lines for data    bit 2 fast mode
  +0x2c bit 0 the clock, bit 1 it is steady, bit 2 it reaches the card
        bits 8 to 15 divide it by twice as much    bits 24 to 26 reset all, the
        command's part or the data's, and clear themselves
  +0x30 what happened, write 1 to clear    +0x34 what may show there
  +0x38 what raises the line
        bit 0 the command is done    bit 1 the data is    bit 3 the DMA stopped
        where +0x04 says and goes on when +0x00 is written
        bit 15 an error, one of the high half    bit 16 no answer came
  +0x1fc which slot interrupts; it has one register for all
registers/sdio.csv has the others.

The other errors, a wrong checksum or data that doesn't come, never happen here.
A slot without a card doesn't tell: the driver finds out by a command that gets
no answer (user 0x80ec154). The phone has no slot, but its firmware tries.

Card: anything with these, given to Sdio.insert().
  command(number, argument)   its answer without the first and last byte, bytes,
                              or None if it gives none
  read(length)    the next bytes of what a command asked for
  write(data)     takes the next ones
"""
from functools import partial

SDIO_BASE = 0x20700000
ADDRESS, BLOCKS, ARGUMENT, COMMAND, ANSWER, STATE, HOST, CLOCK, STATUS, SHOWN, RAISED, SLOTS = (
    SDIO_BASE + off for off in (0x00, 0x04, 0x08, 0x0c, 0x10, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38, 0x1fc))
IRQ_LINE = 40
AHB_RESET = 1 << 8          # of 0x20500040 (kern 0x4080392)
BY_DMA, COUNTED, STOP_AFTER, FROM_CARD = 1 << 0, 1 << 1, 1 << 2, 1 << 4
NO_ANSWER, LONG, SHORT, SHORT_BUSY = range(4)       # bits 16, 17 of COMMAND
WITH_DATA = 1 << 21
LINES_4, LINES_8 = 1 << 1, 1 << 5
CLOCK_ON, CLOCK_STEADY, CLOCK_TO_CARD = 1 << 0, 1 << 1, 1 << 2
RESET_ALL, RESET_COMMAND, RESET_DATA = 1 << 24, 1 << 25, 1 << 26
COMMAND_DONE, DATA_DONE, DMA_STOPPED, ERROR, TIMEOUT = 1 << 0, 1 << 1, 1 << 3, 1 << 15, 1 << 16
DATA_LINES_HIGH = 0xf << 20
SOURCE_HZ = 48_000_000      # all that the driver asks for (kern 0x4080ce8)
COMMAND_BITS, TIMEOUT_BITS = 48, 64
ANSWER_BITS = {NO_ANSWER: 0, LONG: 136, SHORT: 48, SHORT_BUSY: 48}
BLOCK_EXTRA_BITS = 18       # start, checksum and stop on each line
STOP_TRANSMISSION = 12


class Sdio:
    def __init__(self, machine):
        self.m = machine
        self.card = None
        self.happened = 0
        self.lines = 1
        self.answer = 0             # the last one that came, its last byte lowest
        self.running = None         # the event that ends what goes on
        self.moving = None          # the rest of the data: (command, bytes), while the DMA waits

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def registers(self):
        return ({**{ANSWER + 4 * n: partial(self.answer_word, n) for n in range(4)},
                 STATE: lambda: DATA_LINES_HIGH, CLOCK: self.read_clock, STATUS: self.status, SLOTS: self.slots},
                {ADDRESS: self.on_address, COMMAND: self.on_command, HOST: self.on_host, CLOCK: self.on_clock,
                 STATUS: self.on_clear, SHOWN: lambda _: self.update(), RAISED: lambda _: self.update()})

    def insert(self, card):
        """Put a card in, or take it out with None."""
        self.card = card

    # interrupts

    def happens(self, what):
        self.happened |= what & self.reg(SHOWN)
        self.update()

    def update(self):
        self.m.intc.set_line(IRQ_LINE, self.happened & self.reg(RAISED))

    def status(self):
        return self.happened | (ERROR if self.happened >> 16 else 0)

    def on_clear(self, value):
        self.happened &= ~value
        self.update()

    def slots(self):
        return int(bool(self.happened & self.reg(RAISED)))

    # clock and resets

    def read_clock(self):
        value = self.reg(CLOCK) & ~CLOCK_STEADY
        return value | CLOCK_STEADY if value & CLOCK_ON else value

    def on_clock(self, value):
        self.m.regs[CLOCK] = value & ~(RESET_ALL | RESET_COMMAND | RESET_DATA)
        if value & RESET_ALL:
            self.reset()
        elif value & (RESET_COMMAND | RESET_DATA):
            self.stop()

    def on_reset(self, blocks):
        """The chip resets some of the blocks on this bus (syscon.py)."""
        if blocks & AHB_RESET:
            self.reset()

    def reset(self):
        self.stop()
        for register in (ADDRESS, BLOCKS, ARGUMENT, COMMAND, HOST, CLOCK, SHOWN, RAISED):
            self.m.regs[register] = 0
        self.happened, self.lines, self.answer = 0, 1, 0
        self.update()

    def stop(self):
        if self.running:
            self.m.cancel(self.running)
        self.running = self.moving = None

    def on_host(self, value):
        self.lines = 8 if value & LINES_8 else 4 if value & LINES_4 else 1

    def after(self, bits, callback, *args):
        """Has something happen after some periods of the card's clock."""
        def happen():
            self.running = None
            callback(*args)
        periods = bits * max(1, 2 * (self.reg(CLOCK) >> 8 & 0xff))
        self.running = self.m.schedule(max(1, periods * 1000 * self.m.blocks_per_ms // SOURCE_HZ), happen)

    # commands and data

    def on_command(self, command):
        self.stop()
        clocked = CLOCK_ON | CLOCK_TO_CARD
        if self.reg(CLOCK) & clocked != clocked:
            return
        kind = command >> 16 & 3
        answer = self.card.command(command >> 24 & 0x3f, self.reg(ARGUMENT)) if self.card else None
        if kind != NO_ANSWER and answer is None:
            self.after(COMMAND_BITS + TIMEOUT_BITS, self.happens, TIMEOUT)
        else:
            self.after(COMMAND_BITS + ANSWER_BITS[kind], self.answered, command, answer)

    def answer_word(self, n):
        return self.answer >> 32 * n & 0xffffffff

    def answered(self, command, answer):
        kind = command >> 16 & 3
        if kind != NO_ANSWER:
            words = int.from_bytes(answer, "big")
            self.answer = words if kind == LONG else self.answer >> 32 << 32 | words       # a short one is in the first
        if command & WITH_DATA:
            blocks = self.reg(BLOCKS)
            size = 0x1000 if blocks >> 15 & 1 else blocks & 0xfff
            if command & BY_DMA and size:
                self.move(command, size * (blocks >> 16 if command & COUNTED else 1))
            else:
                self.m.unmodelled("SD host: data without the DMA")
        self.happens(COMMAND_DONE)
        if kind == SHORT_BUSY:
            self.happens(DATA_DONE)

    def move(self, command, left):
        """The next data, up to an address where the DMA stops."""
        blocks = self.reg(BLOCKS)
        boundary = 0x1000 << (blocks >> 12 & 7)
        length = min(left, boundary - self.reg(ADDRESS) % boundary)
        size = 0x1000 if blocks >> 15 & 1 else blocks & 0xfff
        bits = length * 8 // self.lines + -(-length // size) * BLOCK_EXTRA_BITS
        self.after(bits, self.moved, command, length, left - length)

    def moved(self, command, length, left):
        address = self.reg(ADDRESS)
        if command & FROM_CARD:
            self.m.uc.mem_write(address, self.card.read(length))
        else:
            self.card.write(self.m.read_span(address, length))
        self.m.regs[ADDRESS] = address + length
        if left:
            self.moving = command, left
            self.happens(DMA_STOPPED)
            return
        if command & STOP_AFTER:
            self.card.command(STOP_TRANSMISSION, 0)
        self.happens(DATA_DONE)

    def on_address(self, value):
        if self.moving:
            moving, self.moving = self.moving, None
            self.move(*moving)
