"""SPI1 controller (0x69000000) and the ST7735-style LCD panel behind it, and the
LCD controller (LCDC, 0x20d00000), which composes the pictures for it.

SPI1, with the offsets and bits of Linux's spi-sprd driver as far as the
firmware's (flash 0x21fd4..0x2218e, kern 0x4077738..0x4078f38) shows the same:
  +0x00 TXD      data in and out
  +0x08 CTL0     bits 2-6 the bits in a word, 0 for 32; bits 8-11 the chip selects,
                 of which bit 8 is the panel's, low when chosen
  +0x0c CTL1     bit 12 receives, 13 sends
  +0x10 CTL2     bit 6 has the DMA serve the port (kern 0x4078432)
  +0x18 CTL4     bit 9 receives as many words as bits 0-8 say, without sending
  +0x20 INT_EN, +0x24 INT_CLR, +0x28 INT_RAW: bit 8 all sent, bit 9 all received
  +0x34 STS2     bit 5 RX FIFO empty, bit 7 TX FIFO empty, bit 8 busy
  +0x4c CTL7     bits 3-5 the mode, 0 for plain SPI; bit 7 the LCDC sends
  +0x54 CTL8     bit 15: 0 command, 1 data; bits 0-3 and +0x58 how many words a
                 transfer sends
  +0x5c, +0x60   the same for receiving
  +0x64 CTL12    bit 0 starts receiving, bit 1 sending
The clock's divider, the levels of the FIFOs and the gap between words have
nothing to do here, as a transfer takes no time (registers/spi.csv).

The panel answers the ID reads (0xda/0xdb/0xdc) and draws pixel data
written after RAMWR into a 128x160 RGB565 framebuffer, saved as PNG.

The LCDC (layout from fpdoom's lcdc_base_t) puts its image layer and three OSD
layers together, over a colour. The picture goes to the panel, by way of SPI1's
TXD, or to memory (kern 0x407df5c). What a layer's control word means is from the
driver (kern 0x40223f8..0x40230cc) and from the code that draws the same layers
with the CPU (kern 0x407d378, 0x407ea78):
  bit 0 on, 1 one colour is clear, 2-3 the strength is each dot's (0) or the
  layer's (1), 4-7 the format, 8-9 the order of the bytes, 13-14 that of the
  image layer's U and V, 10-12 turned (not modelled), 16 the dots are multiplied
  by their strength already, and their top byte says how much shows through
The driver's formats (kern 0x4001068) are the numbers here.
"""
from array import array
import functools
import struct
import zlib

from PIL import Image, ImageChops
from unicorn import UcError

import dma
from jpeg_hw import rgb565

SPI1_BASE = 0x69000000
SPI1_IRQ_LINE = 26          # by the firmware's name for it (flash 0x2a1b0); no handler is ever set
TXD, CTL0, CTL1, CTL2, CTL4 = 0x00, 0x08, 0x0c, 0x10, 0x18
INT_EN, INT_CLR, INT_RAW, INT_MASKED, STS2 = 0x20, 0x24, 0x28, 0x2c, 0x34
CTL7, CTL8, CTL10, CTL12 = 0x4c, 0x54, 0x5c, 0x64

CTL0_CS0 = 1 << 8
CTL1_RECEIVE, CTL1_SEND = 1 << 12, 1 << 13
CTL2_DMA = 1 << 6
CTL4_START = 1 << 9
INT_TX_END, INT_RX_END = 1 << 8, 1 << 9
STS2_RXF_EMPTY, STS2_TXF_EMPTY = 1 << 5, 1 << 7
CTL7_MODE, CTL7_LCDC = 7 << 3, 1 << 7
CTL8_DATA = 1 << 15
CTL12_RECEIVE, CTL12_SEND = 1 << 0, 1 << 1

WIDTH, HEIGHT = 128, 160

CASET, RASET, RAMWR, MADCTL, COLMOD = 0x2a, 0x2b, 0x2c, 0x36, 0x3a
TEOFF, TEON = 0x34, 0x35
READ_ID = {0xda: 0, 0xdb: 1, 0xdc: 2}


@functools.cache
def rgb888_table():
    """RGB565 value -> its three RGB888 bytes."""
    return [bytes((v >> 8 & 0xf8 | v >> 13, v >> 3 & 0xfc | v >> 9 & 3, v << 3 & 0xf8 | v >> 2 & 7))
            for v in range(1 << 16)]


class Panel:
    def __init__(self, panel_id, log):
        self.id_bytes = panel_id.to_bytes(3, "big")
        self.log = log
        self.fb = array("H", bytes(WIDTH * HEIGHT * 2))
        self.cmd = None
        self.args = []
        self.x0, self.x1, self.y0, self.y1 = 0, WIDTH - 1, 0, HEIGHT - 1
        self.x = self.y = 0
        self.pending = None   # high byte of a pixel split over 8-bit writes
        self.pixels = 0
        self.dirty = False
        self.te_on = False      # tearing-effect (frame sync) output enabled
        # the firmware draws before it ever moves the reset line, so the panel runs from the start
        self.held = False

    def hold(self, held):
        """The reset line: while it is held the panel takes nothing, and after
        it the window is the whole screen again. What it showed stays."""
        if held and not self.held:
            self.log("lcd reset")
            self.cmd, self.args, self.pending, self.te_on = None, [], None, False
            self.x0, self.x1, self.y0, self.y1 = 0, WIDTH - 1, 0, HEIGHT - 1
            self.x = self.y = 0
        self.held = held

    def command(self, cmd):
        if self.held:
            return
        self.cmd, self.args, self.pending = cmd, [], None
        if cmd == RAMWR:
            self.x, self.y = self.x0, self.y0
        elif cmd in (TEON, TEOFF):
            self.te_on = cmd == TEON
        self.log(f"lcd cmd {cmd:02x}")

    def data(self, value, bits):
        if self.held:
            return
        if self.cmd == RAMWR:
            if bits >= 16:
                self.pixel(value & 0xffff)
            elif self.pending is None:
                self.pending = value & 0xff
            else:
                self.pixel(self.pending << 8 | (value & 0xff))
                self.pending = None
            return
        self.args.append(value & 0xff)
        if self.cmd in (CASET, RASET) and len(self.args) == 4:
            lo, hi = self.args[0] << 8 | self.args[1], self.args[2] << 8 | self.args[3]
            if self.cmd == CASET:
                self.x0, self.x1 = lo, hi
            else:
                self.y0, self.y1 = lo, hi
        if len(self.args) <= 4:
            self.log(f"lcd data {value & 0xffff:04x} (cmd {self.cmd if self.cmd is not None else -1:02x})")

    def pixel(self, rgb565):
        if self.x < WIDTH and self.y < HEIGHT:
            self.fb[self.y * WIDTH + self.x] = rgb565
            self.dirty = True
        self.pixels += 1
        self.x += 1
        if self.x > self.x1:
            self.x = self.x0
            self.y = self.y + 1 if self.y < self.y1 else self.y0

    def reply(self, cmd):
        i = READ_ID.get(cmd)
        return self.id_bytes[i] if i is not None and not self.held else 0

    def stream(self, values):
        """Pixels arriving after RAMWR from the LCDC, a whole frame at a time."""
        if self.cmd != RAMWR:
            self.log(f"lcd: {len(values)} streamed pixels outside RAMWR (cmd {self.cmd})")
            return
        w = self.x1 - self.x0 + 1
        for i in range(0, len(values), w):
            if self.y < HEIGHT:
                n = min(w, WIDTH - self.x0, len(values) - i)
                start = self.y * WIDTH + self.x0
                self.fb[start:start + n] = values[i:i + n]
            self.y = self.y + 1 if self.y < self.y1 else self.y0
        self.pixels += len(values)
        self.dirty = True

    def save_png(self, path):
        table = rgb888_table()
        rows = bytearray()
        for at in range(0, WIDTH * HEIGHT, WIDTH):
            rows.append(0)      # PNG row filter: none
            rows += b"".join([table[v] for v in self.fb[at:at + WIDTH]])

        def chunk(kind, body):
            c = kind + body
            return struct.pack(">I", len(body)) + c + struct.pack(">I", zlib.crc32(c))
        png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0))
        png += chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")
        path.write_bytes(png)
        self.dirty = False


class Spi1:
    """The port: what the CPU writes to TXD, or the LCDC streams there, goes to
    the panel if the settings let it. A transfer takes no time."""

    def __init__(self, machine, panel):
        self.m = machine
        self.panel = panel
        self.to_send = 0        # words that a transfer still sends
        self.to_receive = 0     # and those it receives
        self.received = []      # words that wait in the FIFO
        self.raw = 0            # interrupts

    def reg(self, off):
        return self.m.regs.get(SPI1_BASE + off, 0)

    def registers(self):
        reads = {TXD: self.read_txd, INT_RAW: lambda: self.raw, INT_MASKED: self.masked, STS2: self.status,
                 # requests are over at once, so nothing of them is left to read
                 INT_CLR: lambda: 0, CTL12: lambda: 0}
        writes = {TXD: self.on_txd, INT_EN: lambda v: self.update_line(), INT_CLR: self.on_clear,
                  CTL2: lambda v: self.ask_dma(), CTL4: self.on_receive, CTL12: self.on_request}
        return tuple({SPI1_BASE + off: handler for off, handler in table.items()} for table in (reads, writes))

    # interrupts

    def masked(self):
        return self.raw & self.reg(INT_EN)

    def raise_interrupt(self, bit):
        self.raw |= bit
        self.update_line()

    def on_clear(self, value):
        self.raw &= ~value
        self.update_line()

    def update_line(self):
        self.m.intc.set_line(SPI1_IRQ_LINE, self.masked())

    def ask_dma(self):
        on = self.reg(CTL2) & CTL2_DMA
        self.m.dma.request(dma.SPI1_SEND, on)
        self.m.dma.request(dma.SPI1_RECEIVE, on and self.received)

    # transfers

    def width(self):
        """Bits in a word."""
        return self.reg(CTL0) >> 2 & 0x1f or 32

    def selected(self):
        return not self.reg(CTL0) & CTL0_CS0

    def counted(self):
        """Whether the port sends only as many words as it was asked to: in the
        modes for a panel. In mode 0 a word goes out as it comes (kern 0x4078176)."""
        return bool(self.reg(CTL7) & CTL7_MODE)

    def count(self, high):
        return (self.reg(high) & 0xf) << 16 | self.reg(high + 4) & 0xffff

    def on_request(self, value):
        if value & CTL12_SEND:
            self.to_send = self.count(CTL8)
        if value & CTL12_RECEIVE:
            self.to_receive = self.count(CTL10)
            if not value & CTL12_SEND:
                self.receive(self.to_receive)

    def on_receive(self, value):
        """Words without sending any, as mode 0 does it (kern 0x40781c4)."""
        if value & CTL4_START:
            self.to_receive = value & 0x1ff
            self.receive(self.to_receive)

    def receive(self, count):
        for _ in range(count):
            self.take(self.panel.reply(self.panel.cmd) if self.selected() else 0)

    def take(self, word):
        if not self.to_receive or not self.reg(CTL1) & CTL1_RECEIVE:
            return
        self.received.append(word)
        self.to_receive -= 1
        if not self.to_receive:
            self.raise_interrupt(INT_RX_END)
        self.ask_dma()

    def read_txd(self):
        word = self.received.pop(0) if self.received else 0
        self.ask_dma()
        return word

    def status(self):
        return STS2_TXF_EMPTY | (0 if self.received else STS2_RXF_EMPTY)

    def sent(self, words):
        if self.counted():
            self.to_send = max(0, self.to_send - words)
        if not self.to_send:
            self.raise_interrupt(INT_TX_END)

    def on_txd(self, value):
        if self.counted() and not self.to_send or not self.reg(CTL1) & CTL1_SEND:
            self.panel.log(f"spi: {value:#x} written, but nothing is to be sent")
            return
        bits = self.width()
        word = value & (1 << bits) - 1
        if self.selected():
            word = self.send(word, bits)
        self.take(word)
        self.sent(1)

    def send(self, word, bits):
        """A word to the panel; what comes back for it."""
        if self.reg(CTL8) & CTL8_DATA:
            self.panel.data(word, bits)
            return word
        # a wider word is a command and room for the answer: only reads come so
        # (flash 0x2210a, observed)
        spare = max(0, bits - 8)
        command = word >> spare
        if spare and command in READ_ID:
            return command << spare | self.panel.reply(command) << spare - 8
        self.panel.command(command)
        return word

    def stream(self, pixels):
        """RGB565 pixels from the LCDC. The count is in bytes then, and the
        width 16 bits all the same (flash 0x2213a, observed)."""
        count = min(len(pixels), self.to_send // 2)
        if not self.reg(CTL7) & CTL7_LCDC or count < len(pixels):
            self.panel.log(f"spi: a picture of {len(pixels)} pixels, but {count} are to be sent")
        if self.reg(CTL7) & CTL7_LCDC and self.selected() and self.reg(CTL8) & CTL8_DATA and count:
            self.panel.stream(pixels[:count])
        self.sent(2 * count)


LCDC_BASE = 0x20d00000
LCDC_CTRL = 0x00
DISP_SIZE, LCM_START, LCM_SIZE, BG_COLOR = 0x04, 0x08, 0x0c, 0x10
IMG_LAYER, OSD_LAYERS = 0x20, (0x50, 0x80, 0xb0)
# offsets within a layer's registers; the image layer has the first six only, and
# a second address where OSD layer 1 has that of the strengths (registers/lcd.csv)
L_CTRL, L_ADDR, L_ADDR_2, L_SIZE, L_PITCH, L_PLACE, L_ALPHA, L_GREY, L_KEY = (
    0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20)
LAYER_ENABLE, LAYER_COLOR_KEY, LAYER_PREMULTIPLIED = 1 << 0, 1 << 1, 1 << 16
LAYER_NOT_DONE = 0x1c00 | 1 << 15       # bits 10-12 turn a layer; 15 is unknown
PIXEL_ALPHA, BLOCK_ALPHA = 0, 1         # bits 2 and 3
CAP_CTRL, CAP_BASE, CAP_START, CAP_SIZE, CAP_PITCH = 0xe0, 0xe4, 0xe8, 0xec, 0xf0
CAP_ENABLE, CAP_PREMULTIPLIED, CAP_NOT_DONE = 1 << 0, 1 << 16, 0x700 | 1 << 15    # as the layers' 16, 10-12 and 15
Y2R_CTRL, Y2R_CONTRAST, Y2R_SATURATION, Y2R_BRIGHTNESS = 0x100, 0x104, 0x108, 0x10c
Y2R_ONE = 0x40              # of the contrast and the saturation
IRQ_EN, IRQ_CLR, IRQ_STATUS, IRQ_RAW = 0x110, 0x114, 0x118, 0x11c

CTRL_REFRESH = 1 << 3
IRQ_REFRESH_DONE = 1 << 0
# Raw bit 1 is taken to be the panel's tearing-effect (frame sync) input:
# before a refresh kern 0x40220ec (type 3) polls it every 10 ms for up to
# 2 s, also when the boot-time init never sent TEON (0x35). A 60 Hz panel
# pulses at least once per poll, so it always reads as pending; it is
# left off the interrupt line.
IRQ_TE = 1 << 1
# INTC line: its handler (kern 0x4021fe8) masks bit 22 and reads IRQ_STATUS;
# the UI waits on "LCD ASYNC OPERATION SEMAPHORE" for it
LCDC_IRQ_LINE = 22
YUV422, YUV420, YUV400, RGB888, RGB666, RGB565, RGB555, GREY = range(8)
WIDTHS = {YUV422: 1, YUV420: 1, YUV400: 1, RGB888: 4, RGB565: 2, RGB555: 2, GREY: 1}     # bytes a dot
RAW_MODES = {RGB888: "BGRX", RGB565: "BGR;16", RGB555: "BGR;15"}    # of Pillow
CAP_FORMATS = {0: RGB888, 2: RGB565}    # bits 1 and 2 of CAP_CTRL
# For each order of the bytes the places in a word of its first byte, second and
# so on: the controller takes the top one first, and 1 and 2 turn the bytes and
# the halves around (the firmware sets 0 for 32 bits, 1 for 8 and 2 for 16)
ORDERS = {0: (3, 2, 1, 0), 1: (0, 1, 2, 3), 2: (1, 0, 3, 2)}


def pair(value):
    """The two numbers of a register with a size or a place."""
    return value & 0xfff, value >> 16 & 0xfff


def reorder(data, order, width):
    """Bytes as they lie in memory to elements of that width, the low byte
    first, one after the other; or back."""
    places = ORDERS[order]
    places = [place for at in range(0, 4, width) for place in reversed(places[at:at + width])]
    if places == [0, 1, 2, 3]:
        return data
    out = bytearray(len(data))
    for i, place in enumerate(places):
        out[i::4] = data[place::4]
    return bytes(out)


def rgb(value):
    return value >> 16 & 0xff, value >> 8 & 0xff, value & 0xff


class Lcdc:
    def __init__(self, machine, spi, frames_dir, max_frames=300):
        self.m = machine
        self.spi = spi
        self.raw = 0
        self.frames_dir = frames_dir
        self.max_frames = max_frames
        self.refreshes = 0
        self.saved = 0
        self.last_frame = None
        self.warned = set()
        self.on_colours()

    def reg(self, off):
        return self.m.regs.get(LCDC_BASE + off, 0)

    def registers(self):
        return ({LCDC_BASE + IRQ_RAW: self.read_raw, LCDC_BASE + IRQ_STATUS: self.read_status},
                {LCDC_BASE + LCDC_CTRL: self.on_ctrl, LCDC_BASE + IRQ_CLR: self.on_clr,
                 LCDC_BASE + IRQ_EN: lambda v: self.update_line(),
                 **{LCDC_BASE + off: lambda v: self.on_colours()
                    for off in (Y2R_CTRL, Y2R_CONTRAST, Y2R_SATURATION, Y2R_BRIGHTNESS)}})

    def read_raw(self):
        return self.raw | IRQ_TE

    def read_status(self):
        return self.raw & self.reg(IRQ_EN)

    def on_clr(self, value):
        self.raw &= ~value
        self.m.regs[LCDC_BASE + IRQ_CLR] = 0
        self.update_line()

    def update_line(self):
        self.m.intc.set_line(LCDC_IRQ_LINE, self.raw & self.reg(IRQ_EN))

    def on_ctrl(self, value):
        if value & CTRL_REFRESH:
            self.m.regs[LCDC_BASE + LCDC_CTRL] = value & ~CTRL_REFRESH
            self.refresh()

    def on_colours(self):
        """What becomes of a YUV picture's Y and of its U and V."""
        contrast, saturation = (self.reg(off) & 0xff for off in (Y2R_CONTRAST, Y2R_SATURATION))
        brightness = (self.reg(Y2R_BRIGHTNESS) & 0x1ff ^ 0x100) - 0x100
        self.luma = [max(0, min(255, y * contrast // Y2R_ONE + brightness)) for y in range(256)]
        self.chroma = [max(0, min(255, (c - 128) * saturation // Y2R_ONE + 128)) for c in range(256)]

    def warn(self, what):
        if what not in self.warned:
            self.warned.add(what)
            self.spi.panel.log(f"lcdc: {what}")

    def refresh(self):
        """Put the layers together, the image layer at the bottom, and send the
        picture to the panel or to memory."""
        picture = Image.new("RGB", pair(self.reg(DISP_SIZE)), rgb(self.reg(BG_COLOR)))
        for base in (IMG_LAYER, *OSD_LAYERS):
            if self.reg(base + L_CTRL) & LAYER_ENABLE:
                self.draw(picture, base)
        if self.reg(CAP_CTRL) & CAP_ENABLE:
            self.capture(picture)
        elif (self.reg(CAP_BASE) << 2) == SPI1_BASE + TXD:
            (x, y), (w, h) = pair(self.reg(LCM_START)), pair(self.reg(LCM_SIZE))
            self.spi.stream(array("H", rgb565(picture.crop((x, y, x + w, y + h)))))
        else:
            self.warn(f"a picture for {self.reg(CAP_BASE) << 2:#x} not handled")
        self.raw |= IRQ_REFRESH_DONE
        self.refreshes += 1
        self.save_frame()
        self.update_line()

    def draw(self, picture, base):
        osd = base != IMG_LAYER
        ctrl, address, size, pitch, place = (self.reg(base + off) for off in (L_CTRL, L_ADDR, L_SIZE, L_PITCH, L_PLACE))
        second = 0 if osd else self.reg(base + L_ADDR_2)
        alpha, grey, key = (self.reg(base + off) if osd else 0 for off in (L_ALPHA, L_GREY, L_KEY))
        fmt, order, size = ctrl >> 4 & 0xf, ctrl >> 8 & 3, pair(size)
        name = f"layer +{base:#x}"
        if fmt not in WIDTHS or order not in ORDERS or ctrl & LAYER_NOT_DONE or osd and fmt <= YUV400:
            self.warn(f"{name}: control {ctrl:#x} not handled")
            return
        width = WIDTHS[fmt]
        try:
            data = self.rows(address << 2, pitch & 0xfff, *size, width, order)
            if fmt in RAW_MODES:
                dots = Image.frombytes("RGB", size, data, "raw", RAW_MODES[fmt])
            elif fmt == GREY:
                dots = Image.new("RGB", size, rgb(grey))
            else:
                dots = self.from_yuv(fmt, data, second << 2, pitch & 0xfff, *size, ctrl >> 13 & 3)
        except UcError:
            self.warn(f"{name}: a picture at {address << 2:#x} unreadable")
            return
        strength = {RGB888: lambda: data[3::4], GREY: lambda: data}.get(fmt)
        strength = strength and Image.frombytes("L", size, strength())
        mask = None
        if osd and ctrl & LAYER_PREMULTIPLIED and fmt == RGB888:
            # the top byte is how much of what is below shows
            below = picture.crop((*pair(place), pair(place)[0] + size[0], pair(place)[1] + size[1]))
            dots = ImageChops.add(ImageChops.multiply(below, Image.merge("RGB", [strength] * 3)), dots)
        elif osd and ctrl >> 2 & 3 == BLOCK_ALPHA:
            mask = Image.new("L", size, alpha & 0xff)
        elif osd and ctrl >> 2 & 3 == PIXEL_ALPHA and strength:
            mask = strength
        elif osd:
            self.warn(f"{name}: control {ctrl:#x}, its alpha not handled")
        if osd and ctrl & LAYER_COLOR_KEY:
            # the key has 8 bits a colour, a 16-bit dot the top ones of them
            clear = Image.new("RGB", (1, 1), rgb(key))
            if fmt == RGB565:
                clear = Image.frombytes("RGB", (1, 1), rgb565(clear), "raw", RAW_MODES[RGB565])
            differ = ImageChops.difference(dots, clear.resize(size)).split()
            shown = ImageChops.lighter(ImageChops.lighter(*differ[:2]), differ[2]).point([0] + [255] * 255)
            mask = ImageChops.multiply(mask, shown) if mask else shown
        picture.paste(dots, pair(place), mask)

    def rows(self, address, pitch, w, h, width, order):
        """A picture's bytes without what lies between its lines."""
        line = w * width + 3 & ~3
        rows = (reorder(bytes(self.m.uc.mem_read(address + pitch * width * y, line)), order, width)[:w * width]
                for y in range(h))
        return b"".join(rows)

    def from_yuv(self, fmt, luma, address, pitch, w, h, order):
        """Two planes, Y and then U and V in turn, with half the columns, and
        half the lines too in 4:2:0. The formula is that of JPEG (inferred)."""
        luma = Image.frombytes("L", (w, h), luma).point(self.luma)
        if fmt == YUV400:
            return luma.convert("RGB")
        if order not in ORDERS:
            self.warn(f"the image layer's U and V in order {order} not handled")
            order = 1
        half = w // 2, h // 2 if fmt == YUV420 else h
        u, v = Image.frombytes("LA", half, self.rows(address, pitch, 2 * half[0], half[1], 1, order)).split()
        return Image.merge("YCbCr", (luma, *(c.point(self.chroma).resize((w, h), Image.NEAREST) for c in (u, v)))).convert("RGB")

    def capture(self, picture):
        """Write a part of the picture to memory."""
        ctrl = self.reg(CAP_CTRL)
        address, pitch = self.reg(CAP_BASE) << 2, self.reg(CAP_PITCH) & 0xfff
        (x, y), (w, h) = pair(self.reg(CAP_START)), pair(self.reg(CAP_SIZE))
        fmt, order = CAP_FORMATS.get(ctrl >> 1 & 3), ctrl >> 3 & 3
        if fmt is None or order not in ORDERS or ctrl & CAP_NOT_DONE:
            self.warn(f"a picture to memory with control {ctrl:#x} not handled")
            return
        picture = picture.crop((x, y, x + w, y + h))
        if fmt == RGB565:
            data = rgb565(picture)
        else:       # nothing shows through a whole picture; the CPU sets the same (kern 0x407fafc)
            red, green, blue = picture.split()
            top = Image.new("L", picture.size, 0 if ctrl & CAP_PREMULTIPLIED else 255)
            data = Image.merge("RGBA", (blue, green, red, top)).tobytes()
        width, line = WIDTHS[fmt], w * WIDTHS[fmt]
        for row in range(h):
            dots = data[row * line:(row + 1) * line].ljust(line + 3 & ~3, b"\0")
            self.m.uc.mem_write(address + pitch * width * row, reorder(dots, order, width)[:line])

    def save_frame(self):
        fb = self.spi.panel.fb.tobytes()
        if fb == self.last_frame:
            return
        self.last_frame = fb
        if self.saved < self.max_frames:
            self.saved += 1
            self.frames_dir.mkdir(exist_ok=True)
            self.spi.panel.save_png(self.frames_dir / f"frame_{self.saved:04d}.png")
            print(f"[block {self.m.nblocks}] lcd: new frame {self.saved} (refresh {self.refreshes})")
