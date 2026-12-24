"""SC6531E picture block (0x20200000 and 0x20210000): JPEG decoder and colour
converter. docs/HARDWARE.md, "JPEG decoder", has the evidence for each register.

The firmware reads the headers of a JPEG itself and hands the block the tables,
the kind of sampling and the coded picture. The decoder writes the picture as a
plane of Y and one of CbCr, a band of rows at a time, into one of two pairs of
buffers. The model takes the coded picture apart with the Huffman tables of the
registers, up to where the data goes, and has Pillow do the rest: it puts the
same coefficients into a baseline JPEG of its own.

The converter takes such a picture, or one of 16 or 32 bits, cuts a rectangle
out, scales it and writes it in another format.

Not modelled: making a JPEG, the dithering of RGB565, and the exact filter of the
scaler, whose coefficients at 0x20200200 and 0x20200300 aren't used.
"""
import functools
import io
import re

from PIL import Image, ImageFile

ImageFile.LOAD_TRUNCATED_IMAGES = True

BASE = CTRL = 0x20200000
CTRL_CONVERT = 1 << 1
CTRL_DONE = 1 << 7                  # the tables can be written
SIZE = 0x2020000c
INT_STS, INT_EN, INT_CLR = 0x20200020, 0x20200024, 0x20200028
OUT_Y, OUT_C = 0x20200040, 0x20200044       # the converter's input
OUT_Y2, OUT_C2 = 0x20200048, 0x2020004c     # OUT_Y2: also the converter's plane of Cr
SCAN, SCAN2 = 0x20200050, 0x20200054        # the converter's output
BUSY = 0x20200068
QTAB = 0x20200300
SYMBOLS = 0x20202000

# interrupts of line 38, bits of INT_STS
INT_CONVERTED = 1 << 4
INT_STREAM_USED = 1 << 7            # the buffer of the coded picture is used up
INT_BAND = 1 << 9                   # a buffer with a band is full
INT_STREAM_BAD = 1 << 13
IRQ_LINE = 38
# writing a bit resets a part of the chip (AHB global registers)
RESET_CONVERTER, RESET_DECODER = 3 << 1, 1 << 3     # bits of 0x20501040 (syscon.py)

# the decoder
MODE, MODE_ENCODE = 0x20210000, 1 << 12
GRID = 0x20210004                   # MCUs in a row, rows of them, kind of sampling
START = 0x20210400                  # words in the buffer, bit 31: go on with SCAN, 30: with SCAN2
STREAM_WORDS = 0x20210404           # taken from the buffer; writing bit 31 forgets the stream
STREAM_SKIP = 0x20210408            # bits to skip from bit 24 on, bit 0 skips them
STREAM_STATE = 0x20210418
STREAM_READY = 1 << 31              # it is set up
STREAM_WAITING = 8                  # words between memory and the decoder, bits 0 to 3
DECODE = 0x20210800
DECODE_BAD = 1 << 30
PREDICTORS = (0x20210870, 0x20210874, 0x20210878)
MCU_COUNT = 0x2021087c              # how many to decode
RESTART, NO_RESTART = 0x20210880, 0x3ffff
DC_LENGTHS, AC_LENGTHS = 0x20210884, 0x20210888     # luma in the high half
DC_CODES = (0x2021088c, 0x202108cc)                 # luma, chroma
AC_CODES = (0x2021090c, 0x2021094c)

# the bands
SCALE = 0x20211800                  # bits 12 and 13: halve the picture so often
PROGRESS = 0x20211808               # (MCU row << 16) | MCU column
BAND_MCUS = 0x2021180c
BAND_SEL = 0x20211810               # which pair of buffers is free: 1 = (OUT_Y, OUT_C), 2 = the other
SEL_DONE = 1 << 2                   # reads 1 once the picture is done
BAND_START = 0x20211818

# kind of sampling -> how many blocks of Y an MCU has: across, down
SAMPLING = {0: (2, 2), 1: (4, 1), 2: (1, 1), 3: (2, 1), 4: (1, 1), 5: (1, 2), 6: (1, 4)}
GRAY = 4

# the converter
OUT_FMT, OUT_SIZE = 0x20200008, 0x20200010
ORDER = 0x20200064                  # of the bytes: bits 0 and 1 of the input, 2 and 3 of the output
CONVERT = 0x20200130
CONVERT_START, CONVERT_SLICES, CONVERT_CUT = 1 << 0, 1 << 2, 1 << 3
SRC_XY, SRC_SIZE = 0x20200134, 0x20200138
LINES = 0x2020013c                  # of the slice, and from bit 16 on: written since the reset
YCC422, YCC420, RGB565, RGB32, Y_ONLY, YCC420_3 = "YCbCr 4:2:2", "YCbCr 4:2:0", "RGB565", "RGB32", "Y", "Y, Cb, Cr 4:2:0"
INPUTS = {0: YCC422, 1: YCC420, 2: Y_ONLY, 3: YCC420_3, 4: RGB32, 5: RGB565}    # OUT_FMT bits 4 to 6
OUTPUTS = {0: YCC422, 1: YCC420, 2: RGB565, 3: RGB32}                           # bits 0 and 1
ORDERS = {RGB565: 2, RGB32: 0}      # the order that the driver sets for a format, 1 for the others

ZIGZAG = [  # zigzag index -> natural (row-major) index
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5,
    12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63]

# The DC tables (BITS, HUFFVAL) of the JPEG for Pillow: those of JPEG Annex K
STD_DC_LUMA = ([0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0], list(range(12)))
STD_DC_CHROMA = ([0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0], list(range(12)))


def bitrev6(i):
    return int(f"{i:06b}"[::-1], 2)


def quant_table(regs, table):
    """Natural-order quantization table from the registers: 32 words of two
    entries, entry i for the coefficient bitrev6(i)."""
    entries = []
    for w in range(32):
        word = regs.get(QTAB + 0x80 * table + 4 * w, 0)
        entries += [word & 0xffff, word >> 16]
    return [entries[bitrev6(k)] for k in range(64)]


# Huffman tables

class StreamError(ValueError):
    """The coded picture, or a table, is damaged."""


class NeedData(Exception):
    """The coded picture goes on behind the data there is."""


def code_ranges(valid, last):
    """The codes of each length 1 to 16 as (length, first code, how many).
    valid has a bit for each length that there is, 1 in bit 15; last the last
    code of each. Codes of a length follow those of the one before."""
    out, first = [], 0
    for length, code in enumerate(last, 1):
        if valid >> (16 - length) & 1:
            if not first <= code < (1 << length) - 1:     # a JPEG has no code of ones alone
                raise StreamError(f"no Huffman code of {length} bits can end with {code:#x}")
            out.append((length, first, code - first + 1))
            first = code + 1
        first <<= 1
    return out


def dc_place(length):
    """Where the symbols of the DC codes of a length start: each length has
    room for all of its codes, but no more than there are symbols, 12."""
    return sum(min(1 << n, 12) for n in range(1, length))


def huffman_table(regs, kind, chroma):
    """((length, symbol), ...) in the order of the codes, as the decoder has it."""
    symbol = [regs.get(SYMBOLS + 4 * i, 0) >> (16 * (kind == "dc") + 8 * chroma) & 0xff for i in range(162)]
    valid = regs.get(DC_LENGTHS if kind == "dc" else AC_LENGTHS, 0) >> (0 if chroma else 16) & 0xffff
    words = [regs.get((DC_CODES if kind == "dc" else AC_CODES)[chroma] + 4 * i, 0) for i in range(16)]
    out = []
    for length, first, count in code_ranges(valid, [w & 0xffff if kind == "dc" else w >> 8 & 0xffff for w in words]):
        place = dc_place(length) if kind == "dc" else words[length - 1] & 0xff
        if place + count > len(symbol):
            raise StreamError(f"{count} codes of {length} bits have no room for their symbols")
        out += [(length, s) for s in symbol[place:place + count]]
    return tuple(out)


@functools.lru_cache(maxsize=16)
def lookup(table):
    """What the next 16 bits start with: (length, symbol), or None for no code."""
    out = []
    for entry in table:
        out += [entry] * (1 << 16 - entry[0])
    return out + [None] * ((1 << 16) - len(out))


def segment(table):
    """The table as a JPEG has it: how many codes of each length, the symbols."""
    lengths = [length for length, _ in table]
    return [lengths.count(n) for n in range(1, 17)], [symbol for _, symbol in table]


def dc_codes(bits):
    """The code of each DC symbol, as a string, in a table with 0, 1, 2..."""
    out, code = [], 0
    for length, count in enumerate(bits, 1):
        for _ in range(count):
            out.append(f"{code:0{length}b}")
            code += 1
        code <<= 1
    return out


STD_DC_CODES = dc_codes(STD_DC_LUMA[0]), dc_codes(STD_DC_CHROMA[0])
MARKER = re.compile(rb"\xff+([\x01-\xfe])")


class Stream:
    """The coded picture. mcu() takes it apart, one MCU after the other: the
    list mcus has each as bits for a JPEG with the DC tables of Annex K,
    without restarts, whose predictors start at 0."""

    def __init__(self, tables, components, predictors, restart):
        self.dc, self.ac = [[lookup(t) for t in pair] for pair in tables]
        self.components = components    # of the blocks of an MCU: 0 Y, 1 Cb, 2 Cr
        self.predictors, self.restart = list(predictors), restart
        self.written = [0, 0, 0]        # the predictors of the JPEG
        self.raw, self.parts, self.starts, self.ended = b"", [""], [0], False
        self.part, self.at = 0, 0       # the next bit
        self.since = 0                  # MCUs since a restart
        self.restarted = False
        self.mcus = []

    def feed(self, data):
        self.raw += data
        parts, start, self.starts = [], 0, [0]
        for marker in MARKER.finditer(self.raw):
            parts.append(self.raw[start:marker.start()])
            start = marker.end()
            self.starts.append(start)
            if not 0xd0 <= marker[1][0] <= 0xd7:
                self.ended = True
                break
        if not self.ended:      # a marker may be cut in two
            parts.append(self.raw[start:].rstrip(b"\xff"))
        self.parts = [bin(int.from_bytes(b"\x01" + p.replace(b"\xff\x00", b"\xff"), "big"))[3:] for p in parts]

    def skip(self, bits):
        self.at += bits

    def place(self):
        """The byte of the data with the next bit, and which of its bits that is."""
        byte, bit = divmod(self.at, 8)
        start = self.starts[self.part]
        place = start + byte
        for before, pair in enumerate(re.finditer(b"\xff\x00", self.raw[start:])):
            if pair.start() - before >= byte:
                break
            place += 1      # the 0 behind 0xff is not of the picture
        return place, bit

    def mcu(self):
        """Take the next MCU apart, or raise and stay before it."""
        part, at, since, predictors = self.part, self.at, self.since, self.predictors[:]
        rest = self.parts[part][at:at + 8]
        open_end = part == len(self.parts) - 1 and not self.ended
        # Before a marker, ones fill the byte. A slice may start in the middle
        # of an interval, which the driver doesn't tell: the first marker says so
        filled = len(rest) < 8 and "0" not in rest
        restart = (self.restart and filled and part + 1 < len(self.parts) and
                   (since == self.restart or not self.restarted))
        if restart:
            part, at, since, predictors = part + 1, 0, 0, [0, 0, 0]
            open_end = part == len(self.parts) - 1 and not self.ended
        elif self.restart and since == self.restart:
            raise NeedData if filled and open_end else StreamError("a restart is missing")
        if part == len(self.parts):
            raise StreamError("the data ends too early")
        written, out, bits = self.written[:], [], self.parts[part]

        def symbol(table, at, most):
            """Where the bits behind the next symbol start, and the symbol."""
            code = table[int(bits[at:at + 16].ljust(16, "1"), 2)]
            if code and code[1] > most or not code and at + 16 <= len(bits):
                raise StreamError("bits that are no code")
            if code and at + code[0] + (code[1] & 15) <= len(bits):
                return at + code[0], code[1]
            raise NeedData if open_end else StreamError("the data ends too early")

        for component in self.components:
            chroma = component > 0
            at, size = symbol(self.dc[chroma], at, 11)
            if size:
                value = bits[at:at + size]
                predictors[component] += int(value, 2) - (0 if value[0] == "1" else (1 << size) - 1)
            difference = predictors[component] - written[component]
            written[component] = predictors[component]
            start = at = at + size
            size = abs(difference).bit_length()
            if size >= len(STD_DC_CODES[chroma]):
                raise StreamError(f"a DC difference of {size} bits")
            out.append(STD_DC_CODES[chroma][size])
            if size:
                out.append(f"{difference if difference > 0 else difference + (1 << size) - 1:0{size}b}")
            k = 1
            while k < 64:
                at, value = symbol(self.ac[chroma], at, 255)
                at += value & 15
                if not value:       # the rest is 0
                    break
                k += (value >> 4) + 1
            if k > 64:
                raise StreamError("a block with more than 64 coefficients")
            out.append(bits[start:at])
        self.part, self.at, self.since = part, at, since + 1
        self.restarted = self.restarted or bool(restart)
        self.predictors, self.written = predictors, written
        self.mcus.append("".join(out))


def build_jpeg(width, height, sampling, gray, qtabs, ac_tables, bits):
    def seg(marker, body):
        return bytes([0xff, marker]) + (len(body) + 2).to_bytes(2, "big") + body
    out = b"\xff\xd8"
    for t, q in enumerate(qtabs[:1 if gray else 2]):
        out += seg(0xdb, bytes([t]) + bytes(min(255, q[ZIGZAG[z]]) for z in range(64)))
    h, v = sampling
    components = [(1, h << 4 | v, 0)] + ([] if gray else [(2, 0x11, 1), (3, 0x11, 1)])
    out += seg(0xc0, bytes([8]) + height.to_bytes(2, "big") + width.to_bytes(2, "big") +
               bytes([len(components)]) + b"".join(map(bytes, components)))
    for t, (dc, ac) in enumerate(zip((STD_DC_LUMA, STD_DC_CHROMA), map(segment, ac_tables))):
        for kind, (counts, symbols) in ((t, dc), (0x10 | t, ac)):
            out += seg(0xc4, bytes([kind]) + bytes(counts) + bytes(symbols))
    out += seg(0xda, bytes([len(components)]) + b"".join(bytes([c, t * 0x11]) for c, _, t in components) +
               bytes([0, 63, 0]))
    bits += "1" * (-len(bits) % 8)
    scan = int("1" + bits, 2).to_bytes(len(bits) // 8 + 1, "big")[1:]
    return out + scan.replace(b"\xff", b"\xff\x00") + b"\xff\xd9"


class JpegDecoder:
    def __init__(self, machine, log):
        self.m = machine
        self.log_op = log
        self.int_raw = 0
        self.converts = 0
        self.decodes = 0
        self.reset_converter()
        self.clear()

    def reset_converter(self):
        self.lines = 0          # that it wrote
        self.source = None      # what it had of a picture in slices, in RGB

    def clear(self):
        """Forget the picture that is being decoded."""
        self.fed, self.skipped = [], 0  # what came before there is a stream
        self.buffer = 0, 0, 0   # in use: whether it is the second, its address, and where in the data it starts
        self.stream = None
        self.asked = False      # for more data
        self.bad = False
        self.allowed = 0        # MCUs that the firmware lets it decode
        self.pos = 0            # MCUs written
        self.rows = 0           # of MCUs in planes
        self.planes = None      # (Y, CbCr)
        self.free = 0           # pairs of buffers it may write to
        self.last = 0           # the one it wrote to last
        self.m.regs[PROGRESS] = 0

    def registers(self):
        return {
            # waited for after bit 4 of CTRL, which opens the tables
            CTRL: lambda: self.reg(CTRL) | CTRL_DONE,
            BAND_SEL: lambda: self.reg(BAND_SEL) & ~SEL_DONE | (SEL_DONE if self.done() else 0),
            DECODE: lambda: self.reg(DECODE) & ~DECODE_BAD | (DECODE_BAD if self.bad else 0),
            INT_STS: lambda: self.int_raw,
            STREAM_WORDS: lambda: self.position()[0],
            STREAM_STATE: lambda: self.position()[1],
            BUSY: lambda: 0,    # what it does takes no time
            LINES: lambda: self.reg(LINES) & ~(0xfff << 16) | self.lines << 16,
        }, {
            STREAM_WORDS: self.on_stream_words,
            STREAM_SKIP: self.on_skip,
            START: self.on_start,
            DECODE: self.on_decode,
            BAND_SEL: self.on_band_sel,
            BAND_START: lambda v: self.run(),
            INT_CLR: self.on_int_clr,
            INT_EN: lambda v: self.update_line(),
            CONVERT: self.on_convert,
        }

    def log(self, line):
        self.log_op(f"jpeg {line}")

    def reg(self, a):
        return self.m.regs.get(a, 0)

    # interrupts

    def interrupt(self, bit):
        self.int_raw |= bit
        self.update_line()

    def on_int_clr(self, value):
        self.int_raw &= ~value
        self.m.regs[INT_CLR] = 0
        self.update_line()

    def update_line(self):
        self.m.intc.set_line(IRQ_LINE, self.int_raw & self.reg(INT_EN))

    def on_reset(self, value):
        """The bits that 0x20501040 sets."""
        if value & RESET_CONVERTER:
            self.reset_converter()
            # the driver sets the bit for slices, but nothing else clears it (0x0405a394)
            self.m.regs[CONVERT] = self.m.regs[LINES] = 0
            self.on_int_clr(INT_CONVERTED)
        if value & RESET_DECODER:
            self.clear()
            self.on_int_clr(INT_STREAM_USED | INT_BAND | INT_STREAM_BAD)

    # the decoder

    def on_stream_words(self, value):
        if value >> 31:
            self.clear()

    def on_skip(self, value):
        if value & 1:
            if self.stream:
                self.stream.skip(value >> 24)
            else:
                self.skipped += value >> 24

    def on_start(self, value):
        for bit, address in ((31, self.reg(SCAN)), (30, self.reg(SCAN2))):
            if value >> bit & 1:
                before = sum(map(len, self.fed)) + (len(self.stream.raw) if self.stream else 0)
                self.buffer = bit == 30, address, before
                self.fed.append(bytes(self.m.uc.mem_read(address, 4 * (value & 0xfffff))))
                self.asked = False
        self.run()

    def position(self):
        """STREAM_WORDS and STREAM_STATE, from which the driver works out where
        in the file the next slice starts (0x0827ef30): it goes back from the
        words taken by those that wait, in STREAM_STATE, two more, the bytes
        in bits 8 and 9 and one with the bits left, 32 less bits 12 to 16. A 0
        behind 0xff doesn't count. The buffer is the last one, as the driver
        counts one more for each interrupt that made it give another."""
        if not self.stream or not self.done():
            return 0, STREAM_READY | STREAM_WAITING
        second, address, start = self.buffer
        place, bit = self.stream.place()
        size = len(self.stream.raw) - start
        words = count = 0
        # no more than the buffer has, if the driver can say so little
        while count <= 8 or count <= 4 * (STREAM_WAITING + 2) and 4 * words < size:
            words += 1
            data = self.stream.raw[place:start + 4 * words]
            if 4 * words > size:
                data += bytes(self.m.uc.mem_read(address + size, 4 * words - size))
            count = len(data) - data.count(b"\xff\x00")
        waiting, odd = divmod(count - 1, 4)
        return words, STREAM_READY | (24 + bit) << 12 | odd << 8 | second << 4 | waiting - 2

    def on_decode(self, value):
        if value & 1:
            self.allowed += self.reg(MCU_COUNT) & 0xfffff
            self.run()

    def on_band_sel(self, value):
        self.free = value & 3
        self.run()

    def grid(self):
        """MCUs in a row, rows of them, and the kind of sampling."""
        value = self.reg(GRID)
        return value & 0x3ff, value >> 12 & 0x3ff, value >> 24 & 7

    def done(self):
        columns, rows, _ = self.grid()
        return 0 < columns * rows <= self.pos

    def run(self):
        """Go on as far as the data, the MCUs that were asked for and the free
        buffers allow."""
        while self.allowed and self.free and not self.bad and self.reg(BAND_START) & 1 and not self.done():
            if self.reg(MODE) & MODE_ENCODE:
                self.m.unmodelled("the picture block makes a JPEG")
                self.allowed = 0
                return
            try:
                if not self.band():
                    return
            except StreamError as e:
                self.log(f"decode failed: {e}")
                self.bad = True
                self.interrupt(INT_STREAM_BAD)

    def band(self):
        """Write the next band, or return False when it has to wait."""
        columns, rows, kind = self.grid()
        if not columns * rows:
            return False
        if kind not in SAMPLING:
            raise StreamError(f"kind {kind} of sampling")
        # The driver may ask for one MCU more than its buffer has rows for
        # (0x0827ed94): a band is whole rows
        count = min((self.reg(BAND_MCUS) & 0xffff) // columns * columns, columns * rows - self.pos)
        if not 0 < count <= self.allowed or not self.decode(self.pos + count):
            return False
        width = self.width(columns, kind)
        first, last = self.pos // columns, -(-(self.pos + count) // columns)
        if last > self.rows:
            self.render()
        # one after the other, when both are free
        pair = 1 if self.free & 1 and not (self.free & 2 and self.last == 1) else 2
        y_out, c_out = (OUT_Y, OUT_C) if pair == 1 else (OUT_Y2, OUT_C2)
        height = 8 * SAMPLING[kind][1] >> self.shift()
        chroma = width * self.chroma_height(kind)
        luma, colour = self.planes
        self.m.uc.mem_write(self.reg(y_out), luma[first * height * width:last * height * width])
        if colour:
            self.m.uc.mem_write(self.reg(c_out), colour[first * chroma:last * chroma])
        self.free &= ~pair
        self.last = pair
        self.pos += count
        self.allowed -= count
        self.m.regs[PROGRESS] = self.pos // columns << 16 | self.pos % columns
        self.log(f"band rows {first * height}-{last * height} -> Y {self.reg(y_out):08x} C {self.reg(c_out):08x}, "
                 f"sel {pair}, progress {self.pos} MCUs{' (done)' if self.done() else ''}")
        self.interrupt(INT_BAND)
        return True

    def shift(self):
        return self.reg(SCALE) >> 12 & 3

    def width(self, columns, kind):
        """The dots in a line of the output, for which SIZE has the same."""
        width = columns * 8 * SAMPLING[kind][0] >> self.shift()
        if width != self.reg(SIZE) & 0xfff or width < 2:
            raise StreamError(f"{columns} MCUs of kind {kind} aren't {self.reg(SIZE) & 0xfff} dots")
        return width

    def chroma_height(self, kind):
        """The lines of CbCr that a row of MCUs gives: as many as of Y, or half
        when the picture has fewer of them. There is one pair for two dots of
        a line, whatever the picture has."""
        v = SAMPLING[kind][1]
        return (8 * v >> self.shift()) // (1 if v == 1 else 2)

    def decode(self, wanted):
        """Take the coded picture apart; whether so many MCUs are there. It
        looks ahead as far as it can, but an error counts when it is reached."""
        columns, rows, kind = self.grid()
        if self.stream is None:
            regs = self.m.regs
            h, v = SAMPLING[kind]
            chroma = kind != GRAY
            tables = [[huffman_table(regs, k, c) for c in ((0, 1) if chroma else (0,))] for k in ("dc", "ac")]
            self.ac_tables = tables[1]
            restart = self.reg(RESTART)
            predictors = [(self.reg(a) & 0xffff ^ 0x8000) - 0x8000 for a in PREDICTORS]
            self.stream = Stream(tables, [0] * (h * v) + [1, 2] * chroma, predictors,
                                 0 if restart == NO_RESTART else restart)
            self.stream.skip(self.skipped)
        if self.fed:
            self.stream.feed(b"".join(self.fed))
            self.fed = []
        try:
            while len(self.stream.mcus) < columns * rows:
                self.stream.mcu()
        except NeedData:
            if len(self.stream.mcus) < wanted:
                if not self.asked:
                    self.asked = True
                    self.interrupt(INT_STREAM_USED)
                return False
        except StreamError:
            if len(self.stream.mcus) < wanted:
                raise
        for address, value in zip(PREDICTORS, self.stream.predictors):
            self.m.regs[address] = value & 0xffff
        return True

    def render(self):
        """The planes of the rows whose MCUs are there."""
        columns, rows, kind = self.grid()
        h, v = SAMPLING[kind]
        self.rows = len(self.stream.mcus) // columns
        width, height = 8 * h * columns, 8 * v * self.rows
        jpeg = build_jpeg(width, height, (h, v), kind == GRAY, [quant_table(self.m.regs, t) for t in (0, 1)],
                          self.ac_tables, "".join(self.stream.mcus[:self.rows * columns]))
        image = Image.open(io.BytesIO(jpeg))
        s = self.shift()
        small = (width >> s, height >> s)
        if kind == GRAY:
            self.planes = (image if not s else image.resize(small, Image.BOX)).tobytes(), b""
        else:
            image.draft("YCbCr", image.size)
            image = image.convert("YCbCr")
            y = image.getchannel(0)
            # the colours by way of RGB, with its rounding: the regression
            # references are made like that
            _, cb, cr = image.convert("RGB").convert("YCbCr").split()
            size = small[0] // 2, self.rows * self.chroma_height(kind)
            self.planes = ((y if not s else y.resize(small, Image.BOX)).tobytes(),
                           Image.merge("LA", [c.resize(size, Image.BOX) for c in (cb, cr)]).tobytes())
        self.decodes += 1
        self.log(f"decode {self.decodes}: {small[0]}x{small[1]} of {rows} rows of MCUs, sampling {(h, v)}, "
                 f"{len(self.stream.raw)} bytes")

    # the converter

    def on_convert(self, value):
        if not value & CONVERT_START:
            return
        # The driver never takes this bit back before it sets other bits for
        # the next picture (0x040594d0), so it must do so itself
        self.m.regs[CONVERT] = value & ~CONVERT_START
        if not self.reg(CTRL) & CTRL_CONVERT:
            return
        given, wanted, order = self.reg(OUT_FMT) >> 4 & 7, self.reg(OUT_FMT) & 3, self.reg(ORDER)
        source, target = INPUTS.get(given), OUTPUTS[wanted]
        if source is None or (order & 3, order >> 2 & 3) != (ORDERS.get(source, 1), ORDERS.get(target, 1)):
            self.m.unmodelled(f"the picture block converts format {given} to {target} with bytes in order {order & 0xf:#x}")
            return
        (width, height), size = self.pair(SIZE), self.pair(OUT_SIZE)
        (x, y), (w, h) = self.pair(SRC_XY), self.pair(SRC_SIZE)
        if not value & CONVERT_CUT:
            x, y, w, h = 0, 0, width, height
        lines = self.reg(LINES) & 0xfff if value & CONVERT_SLICES else h
        if not all((width, height, w, h, lines, *size)):
            self.log("a picture without dots")
            return
        # a slice starts at the top of the buffer, and y is a place in it
        image = self.read_image(source, width, y + lines).crop((x, y, x + w, y + lines))
        if value & CONVERT_SLICES:
            first, image = self.lines, self.slice(image, h, size, 2 if target == YCC420 else 1)
        else:
            first = 0
            if image.size != size:
                image = image.resize(size, Image.BILINEAR)
        if image:
            self.write_image(target, image)
        self.converts += 1
        self.lines = first + (image.height if image else 0)
        self.log(f"convert {self.converts}: {source} {w}x{lines}+{x}+{y} -> {target} lines {first}-{self.lines} of "
                 f"{size[0]}x{size[1]} at {self.reg(SCAN):08x}")
        self.interrupt(INT_CONVERTED)

    def slice(self, image, height, size, unit):
        """The next lines of a picture that comes in slices, a multiple of
        unit: those for which it has all that they are made of, or if there
        are none, those whose place it has. None if it has too little for a
        line. height is that of all slices together."""
        if self.source:
            whole = Image.new("RGB", (image.width, self.source.height + image.height))
            whole.paste(self.source, (0, 0))
            whole.paste(image, (0, self.source.height))
            image = whole
        self.source = image
        w, h = size
        step, have, first = height / h, image.height, self.lines
        for last in (int((have - max(1, step)) / step + 0.5), int(have / step)):
            last = h if have >= height else min(h, last // unit * unit)
            if last > first:
                return image.resize((w, last - first), Image.BILINEAR,
                                    (0, first * step, image.width, min(last * step, have)))
        return None

    def pair(self, address):
        """The two numbers of a register with a size or a place."""
        value = self.reg(address)
        return value & 0xfff, value >> 16 & 0xfff

    def read_image(self, source, w, h):
        """The converter's input, in RGB."""
        def plane(address, mode, w, h, raw=None):
            size = w * h * {"L": 1, "LA": 2, "BGR;16": 2, "BGRX": 4}[raw or mode]
            return Image.frombytes(mode, (w, h), bytes(self.m.uc.mem_read(self.reg(address), size)), "raw", raw or mode)
        if source == RGB565:
            return plane(OUT_Y, "RGB", w, h, "BGR;16")
        if source == RGB32:
            return plane(OUT_Y, "RGB", w, h, "BGRX")
        luma = plane(OUT_Y, "L", w, h)
        if source == Y_ONLY:
            return luma.convert("RGB")
        size = w // 2, h if source == YCC422 else h // 2
        cb, cr = ((plane(OUT_C, "L", *size), plane(OUT_Y2, "L", *size)) if source == YCC420_3
                  else plane(OUT_C, "LA", *size).split())
        return Image.merge("YCbCr", (luma, cb.resize((w, h)), cr.resize((w, h)))).convert("RGB")

    def write_image(self, target, image):
        if target == RGB32:
            red, green, blue = image.split()
            data = Image.merge("RGBA", (blue, green, red, Image.new("L", image.size))).tobytes()
        elif target == RGB565:
            data = rgb565(image)
        else:
            y, cb, cr = image.convert("YCbCr").split()
            w, h = image.size
            size = w // 2, h if target == YCC422 else h // 2
            data = y.tobytes()
            if all(size):       # the last line alone has none
                self.m.uc.mem_write(self.reg(SCAN2), Image.merge(
                    "LA", (cb.resize(size, Image.BOX), cr.resize(size, Image.BOX))).tobytes())
        self.m.uc.mem_write(self.reg(SCAN), data)


def rgb565(image):
    """The image in 16 bits a dot, the low byte first."""
    red, green, blue = (channel.tobytes() for channel in image.split())
    out = bytearray(2 * len(red))
    out[0::2] = bytes((g << 3 & 0xe0) | b >> 3 for g, b in zip(green, blue))
    out[1::2] = bytes((r & 0xf8) | g >> 5 for r, g in zip(red, green))
    return bytes(out)
