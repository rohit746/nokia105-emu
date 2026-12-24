"""The DMA controller (0x20100000, INTC line 31): 27 channels that move data
between memory and the devices, each time a device's request line asks.

Register layout as in Linux's sprd-dma driver, as far as the firmware's driver
(flash 0x1d4c8..0x1dbb6) shows the same; docs/HARDWARE.md, "DMA controller", has
who uses it. The firmware counts the channels from 1, and here they count from 0:
  global +0x10   channels with an interrupt that is enabled (ISR flash 0x1d55c)
  channel n at 0x20101000 + 0x40 * n; 0 to 17 are the standard ones, 18 to 26 the
  full ones, with more registers and other fields (flash 0x1d62c, 0x1d98a):
    +0x00 pause: bit 0 request, bit 16 paused (polled by flash 0x1d7ac)
    +0x04 bit 0 asks by software. Only from Linux: the firmware just clears it
    +0x08 config: bit 0 enable, bit 4 list, bits 16-17 priority (not modelled)
    +0x0c interrupts: enable bits 0-3 (fragment, block, transaction, list), raw
          status 8-11, masked status 16-19, write-1 clear 24-27. The SPI driver
          waits for bit 10 with all four off (kern 0x407861e), so
          bits 8-11 are the raw ones
    +0x10 source, +0x14 destination
    +0x18 standard: bits 0-16 bytes in a fragment, 20 one address is fixed, 21
          which (1: the destination), 24-25 how much a request moves, 26-27
          the order of bytes, 28-29 and 30-31 width of destination and source
          full: 0-16 the same, 20-21 how much a request moves, 24-25 and 26-27
          the widths, and from Linux 19: the last of a list
    +0x1c standard: bytes in all, and while it runs those left (flash 0x1db8c);
          full: bytes in a block
    full ones only: +0x20 bytes in all, +0x24 how far the addresses go for each
          element: bits 0-14 and 16-30, with a sign in 15 and 31; +0x30 list;
          +0x34, +0x38, +0x3c more steps, which the firmware leaves 0 (not modelled)
  0x20102000 + 4 * line: which channel (from 1) a request line starts, 0 for none

A channel moves a fragment when its line asks for one, and waits until it does
again. The end clears the enable bit: after each block the audio driver rewrites
+0x08 twice with the value it reads (flash 0x1d770, 0x1d794) before the write that
restarts the channel (flash 0x1d884). Enabling a channel again goes on where it
was, as the driver's own way to resume needs it (flash 0x1d7ac): inferred.

A list (bit 4 of +0x08) is a chain of transfers for a full channel. Each is
loaded from the address in +0x30 into +0x10 to +0x3c, the next one's address with
it. That is Linux's; the firmware has one list, which the image rotator gives
(flash 0x22b0a, rotator.py), so its code doesn't show the form. It is loaded at the first
request, not when the channel is enabled: the rotator starts after its channel.

Devices: request(line, on) holds a line high or low. While it is high, the
channel tied to it moves a fragment at a time, and its reads and writes reach the
device as the CPU's do. A device with a clock of its own can take all there is at
once instead, and say when it will be through (feeds): the codec does. The time a
fragment takes isn't known; here it is one block.
"""
from functools import partial
from typing import NamedTuple

from unicorn import UcError

DMA_BASE = 0x20100000
DMA_INT_STS = DMA_BASE + 0x10
CH_BASE = DMA_BASE + 0x1000
CH_STRIDE = 0x40
CHANNELS = 27
FIRST_FULL = 18
PAUSE, REQ, CFG, INTC, SRC, DST, FRAG, BLK = 0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c
TOTAL, STEP, LIST, MORE_STEPS = 0x20, 0x24, 0x30, (0x34, 0x38, 0x3c)
PAUSE_REQ, PAUSE_DONE = 1 << 0, 1 << 16
REQ_NOW = 1 << 0
CFG_EN, CFG_LIST = 1 << 0, 1 << 4
FIXED, FIXED_DST, LIST_END = 1 << 20, 1 << 21, 1 << 19
LENGTH = 0x1ffff
INT_FRAG, INT_BLK, INT_TRSC, INT_LIST = 1 << 0, 1 << 1, 1 << 2, 1 << 3
INT_ALL = 0xf
INT_RAW_SHIFT, INT_STS_SHIFT, INT_CLR_SHIFT = 8, 16, 24
IRQ_LINE = 31
DEVICES = 0x20000000    # the first address that isn't plain memory (emu.py, MMIO_REGIONS)
# what one request moves
A_FRAGMENT, A_BLOCK, ALL, THE_LIST = range(4)

ROUTES = DMA_BASE + 0x2000
LINES = 32
# The request lines the firmware ties a channel to
UART0_SEND, UART0_RECEIVE, UART1_SEND, UART1_RECEIVE = 0, 1, 2, 3   # kern 0x402a210, 0x402a236
PCM_SEND, PCM_RECEIVE = 4, 5                                        # kern 0x40656ac
SIM_SEND, SIM_RECEIVE = 6, 7                                        # kern 0x4007830
# the codec's FIFOs at 0x82003008, 0x8200300c, 0x82003000 and 0x82003004
RECORD_0, RECORD_1, PLAY_0, PLAY_1 = 8, 9, 10, 11                   # kern 0x40791de, 0x4079556
USB_ENDPOINT_0 = 12                                                 # to 17 for 5, kern 0x4007b74
SPI0_SEND, SPI0_RECEIVE, SPI1_SEND, SPI1_RECEIVE = 18, 19, 20, 21   # kern 0x4077f50
ROTATOR = 26                                                        # flash 0x22b0a
# Nothing in the emulator holds these up: what a UART or an SPI port gets is gone at once.
# SPI1 asks by itself (lcd.py)
ALWAYS = UART0_SEND, UART1_SEND, SPI0_SEND


class Shape(NamedTuple):
    """What a transfer looks like, out of +0x18 and +0x24."""
    fragment: int       # bytes
    amount: int         # A_FRAGMENT to THE_LIST: what a request moves
    widths: tuple       # of the source and the destination, in bytes
    steps: tuple        # how far their addresses go for each element
    order: int          # of the bytes: see reorder()


def signed(field):
    """A step: 15 bits and a sign."""
    return -(field & 0x7fff) if field & 0x8000 else field & 0x7fff


def shape(full, frag, step):
    if full:
        return Shape(frag & LENGTH, frag >> 20 & 3, (1 << (frag >> 26 & 3), 1 << (frag >> 24 & 3)),
                     (signed(step & 0xffff), signed(step >> 16)), 0)
    widths = 1 << (frag >> 30), 1 << (frag >> 28 & 3)
    fixed = frag & FIXED and (2 if frag & FIXED_DST else 1)
    steps = 0 if fixed == 1 else widths[0], 0 if fixed == 2 else widths[1]
    # there are no blocks: more than a fragment is everything
    return Shape(frag & LENGTH, A_FRAGMENT if not frag >> 24 & 3 else ALL, widths, steps, frag >> 26 & 3)


def reorder(data, order):
    """The bytes of each word turned around (1), those of each half (2), or the
    halves (3), as in Linux; the USB's and SPI's drivers use 1 for words and 2
    for halves (kern 0x4007c9c, 0x407861e)."""
    if not order:
        return data
    pattern = {1: (3, 2, 1, 0), 2: (1, 0, 3, 2), 3: (2, 3, 0, 1)}[order]
    words = data.ljust(len(data) + 3 & ~3, b"\0")
    return bytes(words[at + i] for at in range(0, len(words), 4) for i in pattern)[:len(data)]


class Dma:
    def __init__(self, machine):
        self.m = machine
        self.raw = [0] * CHANNELS       # raw interrupt bits per channel
        self.src = [0] * CHANNELS       # where a channel is: set by a write, moved by a transfer
        self.dst = [0] * CHANNELS
        self.left = [0] * CHANNELS      # bytes to go
        self.begun = [False] * CHANNELS     # a list's current transfer is loaded
        self.asked = [False] * CHANNELS     # by software
        self.event = [None] * CHANNELS  # what a channel has scheduled: it is under way
        self.tied = {}                  # request line -> channel
        self.lines = dict.fromkeys(ALWAYS, True)
        self.feeds = {}     # line -> function(data): takes all, gives the block when it is through
        self.blocks = 0

    def reg(self, ch, off):
        return self.m.regs.get(CH_BASE + CH_STRIDE * ch + off, 0)

    def put(self, ch, off, value):
        self.m.regs[CH_BASE + CH_STRIDE * ch + off] = value

    def registers(self):
        reads, writes = {DMA_INT_STS: self.read_status}, {}
        for ch in range(CHANNELS):
            base = CH_BASE + CH_STRIDE * ch
            reads[base + PAUSE] = partial(self.read_pause, ch)
            reads[base + INTC] = partial(self.read_intc, ch)
            total = TOTAL if ch >= FIRST_FULL else BLK
            reads[base + total] = partial(self.read_left, ch)
            for off, handler in ((PAUSE, self.on_pause), (REQ, self.on_request), (CFG, self.on_cfg),
                                 (INTC, self.on_intc), (SRC, self.on_source), (DST, self.on_target),
                                 (FRAG, self.on_new), (total, self.on_total)):
                writes[base + off] = partial(handler, ch)
            if ch >= FIRST_FULL:
                writes[base + LIST] = partial(self.on_new, ch)
        for line in range(LINES):
            writes[ROUTES + 4 * line] = partial(self.on_tie, line)
        return reads, writes

    # interrupts

    def read_intc(self, ch):
        enable, raw = self.reg(ch, INTC) & INT_ALL, self.raw[ch]
        return enable | raw << INT_RAW_SHIFT | (raw & enable) << INT_STS_SHIFT

    def read_status(self):
        return sum(1 << ch for ch in range(CHANNELS) if self.raw[ch] & self.reg(ch, INTC))

    def on_intc(self, ch, value):
        self.raw[ch] &= ~(value >> INT_CLR_SHIFT)
        self.put(ch, INTC, value & INT_ALL)
        self.update_line()

    def update_line(self):
        self.m.intc.set_line(IRQ_LINE, self.read_status())

    # what a channel is to do

    def on_source(self, ch, value):
        self.src[ch] = value

    def on_target(self, ch, value):
        self.dst[ch] = value

    def on_new(self, ch, value):
        self.begun[ch] = False

    def on_total(self, ch, value):
        self.left[ch] = value if ch >= FIRST_FULL else value & LENGTH

    def read_left(self, ch):
        return self.left[ch]

    def shape(self, ch):
        return shape(ch >= FIRST_FULL, self.reg(ch, FRAG), self.reg(ch, STEP))

    # what starts and stops it

    def read_pause(self, ch):
        v = self.reg(ch, PAUSE)
        return v | PAUSE_DONE if v & PAUSE_REQ else v & ~PAUSE_DONE

    def on_pause(self, ch, value):
        self.go_on(ch)

    def on_request(self, ch, value):
        self.put(ch, REQ, 0)
        self.asked[ch] = bool(value & REQ_NOW)
        self.go_on(ch)

    def on_cfg(self, ch, value):
        if value & CFG_EN:
            self.go_on(ch)
        else:
            self.stop(ch)

    def on_tie(self, line, value):
        if 0 < value <= CHANNELS:
            self.tied[line] = value - 1
            self.go_on(value - 1)
        else:
            self.tied.pop(line, None)

    def request(self, line, on):
        """A device asks for data, or for its own to be taken, or no more."""
        self.lines[line] = bool(on)
        if on and line in self.tied:
            self.go_on(self.tied[line])

    def stop(self, ch):
        self.asked[ch] = False
        self.event[ch] = None

    def runs(self, ch):
        return bool(self.reg(ch, CFG) & CFG_EN) and not self.reg(ch, PAUSE) & PAUSE_REQ

    def go_on(self, ch):
        """Have a channel move something, if it runs, is wanted and isn't at it already."""
        if self.event[ch] or not self.runs(ch) or not (self.left[ch] or self.reg(ch, CFG) & CFG_LIST):
            return
        lines = [line for line, tied in self.tied.items() if tied == ch]
        wanted = [line for line in lines if self.lines.get(line)]
        if not wanted and not self.asked[ch]:
            if not any(line in self.lines for line in lines):
                self.m.unmodelled(f"DMA channel {ch} from {self.src[ch]:08x} to {self.dst[ch]:08x} waits for "
                                  + (f"request line {lines[0]}" if lines else "a request, with no line tied to it"))
            return
        feed = next((self.feeds[line] for line in wanted if line in self.feeds), None)
        if feed:
            due = feed(self.fetch(ch, self.shape(ch), self.left[ch]))
            self.later(ch, max(1, due - self.m.nblocks), self.fed)
        else:
            self.later(ch, 1, self.serve)

    def later(self, ch, delay, what):
        def then():
            if self.event[ch] is then:      # not stopped since
                self.event[ch] = None
                what(ch)
        self.event[ch] = then
        self.m.schedule(delay, then)

    # what it does

    def fed(self, ch):
        self.left[ch] = 0
        self.done(ch, INT_FRAG | INT_BLK | INT_TRSC)

    def serve(self, ch):
        """One request."""
        if not self.runs(ch):
            return              # paused since
        self.asked[ch] = False
        try:
            while self.move(ch):
                pass
        except UcError as err:
            self.m.unmodelled(f"DMA channel {ch} from {self.src[ch]:08x} to {self.dst[ch]:08x}: {err}")
            return
        self.go_on(ch)

    def move(self, ch):
        """What one request moves of the current transfer; whether it goes on
        with the next in the list."""
        listed = self.reg(ch, CFG) & CFG_LIST
        if listed and ch < FIRST_FULL:
            self.m.unmodelled(f"DMA channel {ch}: a list for a standard channel")
            self.put(ch, CFG, self.reg(ch, CFG) & ~CFG_EN)
            return False
        if listed and not self.begun[ch]:
            self.load(ch)
            self.begun[ch] = True
        what = self.shape(ch)
        if ch >= FIRST_FULL and any(self.reg(ch, off) for off in MORE_STEPS):
            self.m.unmodelled(f"DMA channel {ch}: steps after each fragment or block")
        block = self.reg(ch, BLK) & LENGTH if ch >= FIRST_FULL else 0
        # a length of 0 is taken for all there is: no code shows what it does
        size = min({A_FRAGMENT: what.fragment, A_BLOCK: block}.get(what.amount) or self.left[ch], self.left[ch])
        self.copy(ch, what, size)
        self.left[ch] -= size
        if self.left[ch]:
            whole_blocks = block and (self.reg(ch, TOTAL) - self.left[ch]) % block == 0
            self.raise_interrupts(ch, INT_FRAG | INT_BLK if whole_blocks else INT_FRAG)
            return False
        self.begun[ch] = False
        ended = INT_FRAG | INT_BLK | INT_TRSC
        if not listed:
            self.done(ch, ended)
            return False
        if self.reg(ch, FRAG) & LIST_END or not self.reg(ch, LIST):
            self.done(ch, ended | INT_LIST)
            return False
        self.raise_interrupts(ch, ended)
        return what.amount == THE_LIST

    def load(self, ch):
        """The next transfer of a list, into the channel's registers."""
        at = self.reg(ch, LIST)
        for off in range(SRC, CH_STRIDE, 4):
            self.put(ch, off, int.from_bytes(self.m.uc.mem_read(at + off - SRC, 4), "little"))
        self.src[ch], self.dst[ch], self.left[ch] = (self.reg(ch, off) for off in (SRC, DST, TOTAL))

    def fetch(self, ch, what, size):
        """Bytes from the source, an element of its width at a time: a device
        sees every one of them."""
        width, step = what.widths[0], what.steps[0]
        if step == width and self.src[ch] < DEVICES:
            data = self.m.uc.mem_read(self.src[ch], size)
            self.src[ch] += size
        else:
            data = bytearray()
            for _ in range(0, size, width):
                data += self.m.uc.mem_read(self.src[ch], width)
                self.src[ch] = self.src[ch] + step & 0xffffffff
        return reorder(bytes(data[:size]), what.order)

    def copy(self, ch, what, size):
        data = self.fetch(ch, what, size)
        for at in range(0, len(data), what.widths[1]):
            self.m.uc.mem_write(self.dst[ch], data[at:at + what.widths[1]])
            self.dst[ch] = self.dst[ch] + what.steps[1] & 0xffffffff

    def raise_interrupts(self, ch, kinds):
        self.raw[ch] |= kinds
        self.update_line()

    def done(self, ch, kinds):
        self.blocks += 1
        self.put(ch, CFG, self.reg(ch, CFG) & ~CFG_EN)
        self.raise_interrupts(ch, kinds)
