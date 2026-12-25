"""The fonts of the resource image, files of the format "sfon": characters as
dots in two or three sizes, and the tables of an OpenType font that say which
glyph a character has and how the script joins them. docs/RESOURCES.md has the
format, tools/resources.py uses this.

Font.decode(data) reads one and encode() makes its bytes again, the glyphs from
their dots. The tables GDEF, GSUB and GPOS are OpenType's own and stay as they are.
"""
import struct
from dataclasses import dataclass

from pictures import need, split_runs, strict

PLAIN, GREY = 0, 2          # how the dots of a size are kept: a bit each, or 12 levels in runs
LEVELS = 12
# how strong the levels are, of 255: the firmware's code at 0x0810264c looks them up at 0x08154bf0
STRENGTHS = 0, 16, 32, 48, 64, 96, 128, 160, 192, 224, 240, 255
FULL_RUN, CLEAR_RUN, RUN, SINGLE = 0xc, 0xd, 0xe, 0xf      # the four bits before how many
LONGEST = 15


@dataclass
class Glyph:
    """One character in one size: how far it moves on, where its dots start
    (left of the pen, above the line) and the rows of dots, 0 to 1 or 0 to 11."""
    advance: int
    left: int
    top: int
    width: int
    rows: list


@dataclass
class Size:
    """The glyphs of one size. usual has what most glyphs have, which those
    then leave out: advance, left, width, top, height."""
    size: int
    box: tuple              # two bytes, the size of the em in dots both times
    usual: tuple
    ascent: int
    line: int
    kind: int
    glyphs: dict            # glyph number -> Glyph

    HEAD = struct.Struct(">BxBB12x5BBBBII")
    FIELDS = 0x08, 0x10, 0x40, 0x20, 0x80       # the bit of a glyph's first byte for each of usual
    PACKED = 0x04

    @classmethod
    def decode(cls, data):
        need(len(data) >= 0x22, "a size of a font ends early")
        size, *numbers, count, start = cls.HEAD.unpack_from(data)
        box, usual, (ascent, line, kind) = tuple(numbers[:2]), tuple(numbers[2:7]), numbers[7:]
        need(start == cls.HEAD.size and kind in (PLAIN, GREY), "a size of a font of another kind")
        ranges = struct.unpack_from(">H", data, start)[0]
        table = struct.unpack_from(f">{3 * ranges}H", data, start + 2)
        ends, starts, firsts = (table[ranges * i:ranges * (i + 1)] for i in range(3))
        numbers = [n for a, b in zip(starts, ends) for n in range(a, b + 1)]
        need(len(numbers) == count, "a font's ranges have another number of glyphs")
        places = struct.unpack_from(f">{count}I", data, start + 2 + 6 * ranges)
        found = cls(size, box, usual, ascent, line, kind, {})
        for number, at in zip(numbers, places):
            found.glyphs[number] = found.read(data, start + at)
        coded = found.encode()
        rest = data[len(coded):]
        need(data.startswith(coded) and len(rest) < 4 and not any(rest), "a size of a font that isn't made as the others are")
        return found

    def read(self, data, at):
        flags, values = data[at], []
        at += 1
        for bit, usual in zip(self.FIELDS, self.usual):
            values.append(data[at] if flags & bit else usual)
            at += bool(flags & bit)
        advance, left, width, top, height = values
        need(not flags & 0x03 and bool(flags & self.PACKED) <= (self.kind == GREY), "a glyph of another kind")
        if self.kind == PLAIN:
            across = (width + 7) // 8
            lines = [data[at + across * y:at + across * (y + 1)] for y in range(height)]
            rows = [[line[x >> 3] >> (7 - (x & 7)) & 1 for x in range(width)] for line in lines]
        elif flags & self.PACKED:
            size = struct.unpack_from(">H", data, at)[0]
            dots = unpack(data[at + 2:at + 2 + size], width * height)
            rows = [dots[width * y:width * (y + 1)] for y in range(height)]
        else:
            need(not width * height, "a glyph without its dots")
            rows = [[] for _ in range(height)]
        return Glyph(advance, left - (left >> 7 << 8), top - (top >> 7 << 8), width, rows)

    def write(self, glyph):
        values = glyph.advance, glyph.left & 255, glyph.width, glyph.top & 255, len(glyph.rows)
        flags, out = 0, bytearray()
        for bit, usual, value in zip(self.FIELDS, self.usual, values):
            if value != usual:
                flags |= bit
                out.append(value)
        if self.kind == PLAIN:
            for row in glyph.rows:
                across = (glyph.width + 7) // 8
                out += int("0" + "".join(map(str, row)) + "0" * (across * 8 - glyph.width), 2).to_bytes(across, "big")
        elif glyph.width and glyph.rows:
            flags |= self.PACKED
            coded = pack([dot for row in glyph.rows for dot in row])
            out += struct.pack(">H", len(coded)) + coded
        return bytes((flags,)) + out

    def encode(self):
        ranges = []
        for number in self.glyphs:
            if ranges and ranges[-1][1] + 1 == number:
                ranges[-1][1] = number
            else:
                ranges.append([number, number])
        count = len(self.glyphs)
        table, first = [], 0
        for a, b in ranges:
            table.append((b, a, first))
            first += b - a + 1
        out = bytearray(self.HEAD.pack(self.size, *self.box, *self.usual, self.ascent, self.line, self.kind, count,
                                       self.HEAD.size))
        columns = [value for column in zip(*table) for value in column]
        out += struct.pack(f">{1 + len(columns)}H", len(ranges), *columns)
        glyphs, places, at = bytearray(), [], 2 + 6 * len(ranges) + 4 * count
        for glyph in self.glyphs.values():
            places.append(at + len(glyphs))
            glyphs += self.write(glyph)
        return bytes(out + struct.pack(f">{count}I", *places) + glyphs)


def unpack(data, count):
    """The dots of a glyph in 12 levels, from numbers of four bits, the high
    one first."""
    numbers = [number for byte in data for number in (byte >> 4, byte & 15)]
    dots, at = [], 0
    while len(dots) < count:
        need(at < len(numbers) and numbers[at] >= LEVELS, "a glyph's runs are broken")
        what = numbers[at]
        at += 1
        if what == SINGLE:
            while at < len(numbers) and numbers[at] < LEVELS and len(dots) < count:
                dots.append(numbers[at])
                at += 1
        else:
            need(at + (what == RUN) < len(numbers), "a glyph's runs end early")
            level = {FULL_RUN: LEVELS - 1, CLEAR_RUN: 0}.get(what)
            dots += [numbers[at + 1] if level is None else level] * numbers[at]
            at += 1 + (level is None)
    need(len(dots) == count, "a glyph has more dots than its size")
    return dots


def pack(dots):
    numbers, at = [], 0
    for differ, equal in split_runs(dots, LONGEST):
        if differ:
            if not numbers or not singles:
                numbers.append(SINGLE)
            numbers += dots[at:at + differ]
            at += differ
        singles = not equal
        if equal:
            level = dots[at]
            numbers += {0: [CLEAR_RUN, equal], LEVELS - 1: [FULL_RUN, equal]}.get(level, [RUN, equal, level])
            at += equal
    numbers += [0] * (1 + (len(numbers) + 1) % 2)       # a zero ends them
    return bytes(a << 4 | b for a, b in zip(numbers[::2], numbers[1::2]))


@dataclass
class Characters:
    """The table cmap: one of the format 4 for Unicode. segments are (first,
    last, delta, offset), numbers the list that offsets point into. search
    are the three numbers for a search by halves, which aren't those that
    OpenType asks for. behind is a number after the table; what it says is open."""
    search: tuple
    segments: list
    numbers: list
    behind: int

    HEAD = struct.pack(">2H2HI", 0, 1, 3, 1, 12)

    @classmethod
    def decode(cls, data):
        need(data[:12] == cls.HEAD and data[12:14] == b"\0\4", "a cmap of another kind")
        size = struct.unpack_from(">H", data, 14)[0]
        count = struct.unpack_from(">H", data, 18)[0] // 2
        need(size + 14 <= len(data) and size >= 16 + 8 * count, "a cmap ends early")
        ends = struct.unpack_from(f">{count}H", data, 26)
        starts, deltas, offsets = (struct.unpack_from(f">{count}H", data, 28 + 2 * count * i) for i in (1, 2, 3))
        at = 28 + 8 * count
        found = cls(struct.unpack_from(">3H", data, 20), list(zip(starts, ends, deltas, offsets)),
                    list(struct.unpack_from(f">{(12 + size - at) // 2}H", data, at)),
                    struct.unpack_from(">H", data, 12 + size)[0])
        coded = found.encode()
        rest = data[len(coded):]
        need(data.startswith(coded) and not any(rest), "a cmap that isn't made as the others are")
        return found

    def encode(self):
        count = len(self.segments)
        starts, ends, deltas, offsets = zip(*self.segments)
        body = struct.pack(f">{5 + 4 * count + len(self.numbers)}H", 2 * count, *self.search, *ends, 0, *starts, *deltas, *offsets, *self.numbers)
        return self.HEAD + struct.pack(">3H", 4, 6 + len(body), 0) + body + struct.pack(">H", self.behind)

    def glyphs(self):
        """Character -> glyph number."""
        found, count = {}, len(self.segments)
        for i, (first, last, delta, offset) in enumerate(self.segments):
            for character in range(first, last + 1):
                if offset:
                    at = offset // 2 + character - first - (count - i)
                    number = self.numbers[at] if at < len(self.numbers) else 0
                    number = number and number + delta & 0xffff
                else:
                    number = character + delta & 0xffff
                if number and character != 0xffff:
                    found[character] = number
        return found


@dataclass
class Font:
    script: str             # OpenType's tag, four letters
    flags: int
    characters: Characters
    tables: dict            # "GDEF", "GSUB", "GPOS" -> its bytes
    sizes: list

    MAGIC = b"sfon"
    HEAD = struct.Struct(">4sI4s4H5I")
    TABLES = "GDEF", "GSUB", "GPOS"

    @classmethod
    @strict
    def decode(cls, data):
        need(len(data) > cls.HEAD.size and data[:4] == cls.MAGIC, "no font")
        _, one, script, three, count, version, flags, *places = cls.HEAD.unpack_from(data)
        need((one, three, version) == (1, 3, 1) and not places[4], "a font of another version")
        need(count, "a font without sizes")
        sizes = struct.unpack_from(f">{count}I", data, cls.HEAD.size)
        starts = sorted({place for place in (*places[:4], *sizes) if place}) + [len(data)]
        part = {a: data[a:b] for a, b in zip(starts, starts[1:])}
        tables = {}
        for name, place in zip(cls.TABLES, places[1:4]):
            if place:
                need(part[place][:2] == b"\0\1", "a font's table of another version")
                tables[name] = part[place]
        font = cls(script.decode("ascii"), flags, Characters.decode(part[places[0]]), tables,
                   [Size.decode(part[place]) for place in sizes])
        need(font.encode() == data, "a font that isn't made as the others are")
        return font

    def encode(self):
        body, places = bytearray(), {}
        start = self.HEAD.size + 4 * len(self.sizes)
        parts = [("cmap", self.characters.encode()), *self.tables.items(),
                 *((i, size.encode()) for i, size in enumerate(self.sizes))]
        for name, data in parts:
            if isinstance(name, int):
                body += bytes(-(start + len(body)) % 4)
            places[name] = start + len(body)
            body += data
        return (self.HEAD.pack(self.MAGIC, 1, self.script.encode("ascii"), 3, len(self.sizes), 1, self.flags,
                               *(places.get(name, 0) for name in ("cmap", *self.TABLES)), 0)
                + struct.pack(f">{len(self.sizes)}I", *(places[i] for i in range(len(self.sizes)))) + body)
