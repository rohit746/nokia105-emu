"""The image rotator (0x98000400): works out the transfers with which a channel of
the DMA controller turns a picture, a list that the channel reads from the block's
own registers. docs/HARDWARE.md, "Image rotator", has the evidence for each.

  +0x00 source, +0x04 target: where the pictures are
  +0x08 size: height in bits 0-11, width in 12-23; 24-25 how much a dot has: 1, 2
        or 4 bytes. Two bytes are also a pair of Cb and Cr
  +0x0c control: bit 0 the pair is one of 4:2:2, bits 1-2 the angle, bit 3 starts
  +0x10 how many dots a line of the whole source has
  +0x14 where in it the part to turn starts: x in bits 0-11, y in 12-23
  +0x20 a transfer for the channel, as its registers +0x10 to +0x3c

The driver (flash 0x22af4 to 0x22c1a) resets the block, ties a channel to its request
line, writes the registers and starts. It then waits for the channel's interrupt at
the end of the list. The block has none of its own, and no register is read for a
status.

Inferred, as no code shows it: that the block gives a transfer for each line of the
target, one after the other at the same address, and all for one request. The
result is the same however the hardware divides the picture.
"""
import dma

BASE = 0x98000400
SOURCE, TARGET, SIZE, CONTROL, LINE, OFFSET = (BASE + off for off in (0x00, 0x04, 0x08, 0x0c, 0x10, 0x14))
TRANSFER = BASE + 0x20
START, PAIRS_422 = 1 << 3, 1 << 0
# bits 1 and 2 of CONTROL, by what the picture looks like afterwards
RIGHT, LEFT, HALF, MIRROR = range(4)        # turned by 90, 270 or 180 degrees clockwise; left and right swapped
RESET = 1 << 12                             # bit of 0x20501040 (syscon.py)
WORDS = 12                                  # of a transfer
SAME = TRANSFER                             # where the next transfer is


def step(source, target):
    """The register with how far the addresses go for each element (dma.py)."""
    def field(value):
        return abs(value) | (0x8000 if value < 0 else 0)
    return field(target) << 16 | field(source)


def transfers(source, target, size, control, line, offset):
    """The words of each transfer for what the registers say, or None if it isn't
    known."""
    height, width, kind = size & 0xfff, size >> 12 & 0xfff, size >> 24 & 3
    angle, pairs = control >> 1 & 3, control & PAIRS_422
    if not (width and height) or kind == 3 or pairs and angle not in (RIGHT, LEFT):
        return None
    dot, row = 1 << kind, line << kind
    # The colour of 4:2:2 has half the columns and all lines, before and after: its
    # height is given halved, every other line is left out and every column is there twice
    down, twice = (2 * row, 2) if pairs else (row, 1)
    first = source + (offset & 0xfff) * dot + (offset >> 12 & 0xfff) * down
    last_line, last_dot = (height - 1) * down, (width - 1) * dot
    # where the first line of the target starts, how far its dots are apart, and its lines
    start, along, across, count, lines = {
        RIGHT: (last_line, -down, dot, height, width),
        LEFT: (last_dot, down, -dot, height, width),
        HALF: (last_line + last_dot, -dot, -down, width, height),
        MIRROR: (last_dot, -dot, down, width, height)}[angle]
    if abs(along) > 0x7fff:
        return None
    length, lines = count * dot, lines * twice
    form = dma.THE_LIST << 20 | kind << 24 | kind << 26 | length
    return [(first + start + n // twice * across, target + n * length, form | (dma.LIST_END if n == lines - 1 else 0),
             length, length, step(along, dot), 0, 0, SAME, 0, 0, 0) for n in range(lines)]


class Rotator:
    def __init__(self, machine, log=lambda line: None):
        self.m = machine
        self.log = log
        self.todo = []                      # transfers, the next one last
        self.transfer = (0,) * WORDS        # what the channel reads
        self.pictures = 0

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def registers(self):
        reads = {TRANSFER + 4 * n: lambda n=n: self.transfer[n] for n in range(1, WORDS)}
        return {TRANSFER: self.next_transfer, **reads}, {CONTROL: self.on_control}

    def on_reset(self, value):
        """The bits that 0x20501040 sets. The driver resets the block before each
        picture and never clears the start bit, so this has to."""
        if value & RESET:
            self.stop()
            for addr in (SOURCE, TARGET, SIZE, CONTROL, LINE, OFFSET):
                self.m.regs[addr] = 0

    def stop(self):
        self.todo, self.transfer = [], (0,) * WORDS
        self.m.dma.request(dma.ROTATOR, False)

    def on_control(self, value):
        if not value & START:
            return
        source, target, size, line, offset = map(self.reg, (SOURCE, TARGET, SIZE, LINE, OFFSET))
        what = (f"{size >> 12 & 0xfff}x{size & 0xfff} from {source:08x} to {target:08x}, form {size >> 24 & 3}, "
                f"line {line}, offset {offset:06x}, control {value:x}")
        self.stop()
        self.todo = transfers(source, target, size, value, line, offset)
        if not self.todo:
            self.m.unmodelled(f"image rotator: {what}")
            return
        self.todo.reverse()
        self.pictures += 1
        self.log(f"rotate {self.pictures}: {what}")
        self.m.dma.request(dma.ROTATOR, True)

    def next_transfer(self):
        """The channel reads the first word of the next one."""
        if self.todo:
            self.transfer = self.todo.pop()
            if not self.todo:
                self.m.dma.request(dma.ROTATOR, False)
        return self.transfer[0]
