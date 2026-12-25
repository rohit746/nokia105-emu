"""The pictures of the resource image: each format as an object with the parts
of a picture, which gives its dots and makes its bytes again. docs/RESOURCES.md
and docs/DECODERS.md have the formats, tools/resources.py uses this.

decode(data) returns one of them, and its encode() gives data back, from the
dots but for two formats: the GIF in an SGIF and the scan of an SJPG are kept
as they are coded.

Dots are rows of (red, green, blue, strength), 8 bits each; strength 0 is clear.
"""
import functools
import io
import struct
from dataclasses import dataclass

from PIL import Image

CLEAR = 0, 0, 0, 0
# strengths that take four bits (ABM kinds S and T): the firmware's code at 0x04068c68 looks them up
HALF_STRENGTHS = 2, 4, 8, 16, 32, 48, 64, 80, 102, 124, 146, 168, 190, 212, 234, 254
LONGEST = 255               # a run's count is a byte


class FormatError(ValueError):
    """Data that isn't what the format allows."""


def need(condition, what):
    if not condition:
        raise FormatError(what)


def strict(read):
    """A decoder that says FormatError too when a number in the data leads out of it."""
    @functools.wraps(read)
    def wrapped(*args):
        try:
            return read(*args)
        except (IndexError, struct.error, UnicodeError) as e:
            raise FormatError(f"broken data: {e}") from e
    return wrapped


def dot_565(value):
    return (value >> 8 & 0xf8, value >> 3 & 0xfc, value << 3 & 0xf8)


def split_runs(dots, longest=LONGEST, rest=True):
    """How the packers of this firmware's files split dots: a list of (how
    many that differ, how many equal ones after them). Equal ones count from
    three on, or up to the end. What is left of a run longer than longest is
    looked at again with what follows, unless rest is False."""
    pairs, i, end = [], 0, len(dots)
    while i < end:
        j = i
        while True:
            k = j + 1
            while k < end and dots[k] == dots[j]:
                k += 1
            if k - j >= 3 or k == end:
                break
            j = k
        differ, equal = j - i, k - j
        while differ > longest:
            pairs.append((longest, 0))
            differ -= longest
        while equal > longest:
            pairs.append((differ, longest))
            differ, equal = 0, equal - longest
            if rest and equal < 3 and k < end:
                break
        else:
            pairs.append((differ, equal))
            equal = 0
        i = k - equal
    return pairs


def join_runs(pairs, values):
    """The dots of a line and how many of the values they took."""
    dots, at = [], 0
    for differ, equal in pairs:
        dots += values[at:at + differ]
        at += differ
        if equal:
            dots += values[at:at + 1] * equal
            at += 1
    return dots, at


def read_pairs(data, at, lines):
    """The pairs of each line, which a pair of zeros ends, and where they end."""
    found = []
    for _ in range(lines):
        line = []
        while True:
            need(at + 2 <= len(data), "the runs end early")
            pair = data[at], data[at + 1]
            at += 2
            if pair == (0, 0):
                break
            line.append(pair)
        found.append(line)
    return found, at


def unpack_dots(data, bits, count):
    """count numbers of so many bits, from the lowest bit of a byte up."""
    need(len(data) * 8 >= bits * count, "the dots end early")
    value, mask = int.from_bytes(data, "little"), (1 << bits) - 1
    text = bin(value | 1 << len(data) * 8)[3:]
    end = len(text)
    dots = [int(text[end - (i + 1) * bits:end - i * bits], 2) for i in range(count)]
    need(all(dot <= mask for dot in dots), "a dot is too large")
    return dots, value >> bits * count


def pack_dots(dots, bits):
    text = "".join(format(dot, f"0{bits}b") for dot in reversed(dots))
    return int(text or "0", 2).to_bytes((len(dots) * bits + 7) // 8, "little")


def swap_words(data):
    out = bytearray(data)
    out[::2], out[1::2] = data[1::2], data[::2]
    return bytes(out)


def picture_dots(data):
    """The dots of a GIF's first picture or a JPEG."""
    with Image.open(io.BytesIO(data)) as image:
        dots = image.convert("RGBA")
    flat = list(zip(*[iter(dots.tobytes())] * 4))
    return [flat[y * dots.width:(y + 1) * dots.width] for y in range(dots.height)]


@dataclass
class Abm:
    """Dots by number with a palette, plain (P, Q, S) or in runs (R, T, U).
    margins are the clear lines and columns around the dots: top, left, bottom, right."""
    letter: str
    width: int
    height: int
    opaque: int             # how many colours are opaque, with the clear one, 0, among them
    margins: tuple
    colours: list           # from number 1 on: 16 bits, or 24 for Q and U
    strengths: list         # of the last colours: a byte, or four bits for S and T
    lines: list             # the dots inside the margins, by colour number

    MAGIC = b"ABM"
    WIDE, HALF, RUNS = "QU", "ST", "RTU"

    @property
    def bits(self):
        return max(1, len(self.colours).bit_length())

    @classmethod
    def decode(cls, data):
        picture, end = cls.read(data)
        need(end == len(data), "an ABM with something behind it")
        return picture

    @classmethod
    def read(cls, data):
        """The picture that data starts with, and where it ends."""
        need(len(data) >= 16 and data[:3] == cls.MAGIC and chr(data[3]) in "PQRSTU", "no ABM")
        letter = chr(data[3])
        width, height, opaque, through = struct.unpack_from(">4H", data, 4)
        top, left, bottom, right = margins = tuple(data[12:16])
        need(opaque and left + right <= width and top + bottom <= height, "an ABM's numbers don't fit")
        count, at = opaque - 1 + through, 16
        if letter in cls.WIDE:
            colours = [int.from_bytes(data[at + 3 * i:at + 3 * i + 3], "little") for i in range(count)]
            at += 3 * count
        else:
            colours = list(struct.unpack_from(f">{count}H", data, at))
            at += 2 * count
        if letter in cls.HALF:
            strengths = [data[at + i // 2] >> (0 if i & 1 else 4) & 15 for i in range(through)]
            at += (through + 1) // 2
        else:
            strengths = list(data[at:at + through])
            at += through
        at += at & 1
        picture = cls(letter, width, height, opaque, margins, colours, strengths, [])
        across, down = width - left - right, height - top - bottom
        if letter in cls.RUNS:
            size = struct.unpack_from("<I", data, at)[0]
            pairs, end = read_pairs(data, at + 4, down)
            need(end == at + 4 + size, "an ABM's runs have another size")
            values = sum(differ + bool(equal) for line in pairs for differ, equal in line)
            packed = data[end:end + (values * picture.bits + 7) // 8]
            dots, left_over = unpack_dots(packed, picture.bits, values)
            taken = 0
            for line in pairs:
                row, used = join_runs(line, dots[taken:taken + sum(d + 1 for d, _ in line)])
                need(len(row) == across, "a line of an ABM has another length")
                picture.lines.append(row)
                taken += used
        else:
            size = (across * down * picture.bits + 15) // 16 * 2
            need(at + size <= len(data), "an ABM ends early")
            packed = swap_words(data[at:at + size])
            dots, left_over = unpack_dots(packed, picture.bits, across * down)
            picture.lines = [dots[across * y:across * (y + 1)] for y in range(down)]
        coded = picture.encode()
        need(not left_over and data.startswith(coded), "an ABM that isn't made as the others are")
        return picture, len(coded)

    def encode(self):
        out = bytearray(self.MAGIC + self.letter.encode())
        out += struct.pack(">4H4B", self.width, self.height, self.opaque, len(self.strengths), *self.margins)
        for colour in self.colours:
            out += colour.to_bytes(3, "little") if self.letter in self.WIDE else colour.to_bytes(2, "big")
        if self.letter in self.HALF:
            for i in range(0, len(self.strengths), 2):
                out.append(self.strengths[i] << 4 | (self.strengths[i + 1:i + 2] or [0])[0])
        else:
            out += bytes(self.strengths)
        if len(out) & 1:
            out.append(0xff)
        if self.letter in self.RUNS:
            runs, values = bytearray(), []
            for line in self.lines:
                at = 0
                for differ, equal in split_runs(line):
                    runs += bytes((differ, equal))
                    values += line[at:at + differ + bool(equal)]
                    at += differ + equal
                runs += bytes(2)
            out += struct.pack("<I", len(runs)) + runs + pack_dots(values, self.bits)
            if len(values) * self.bits % 16 == 0:
                out += bytes(2)         # the packer's last word, with no dot in it
        else:
            packed = pack_dots([dot for line in self.lines for dot in line], self.bits)
            out += swap_words(packed + bytes(len(packed) & 1))
        return bytes(out)

    def palette(self):
        found = [CLEAR]
        for i, colour in enumerate(self.colours):
            dot = ((colour >> 16, colour >> 8 & 255, colour & 255) if self.letter in self.WIDE else dot_565(colour))
            through = i + 1 - self.opaque
            strength = 255 if through < 0 else self.strengths[through]
            found.append((*dot, HALF_STRENGTHS[strength] if through >= 0 and self.letter in self.HALF else strength))
        return found

    def dots(self):
        top, left, bottom, right = self.margins
        palette = self.palette()
        clear = [CLEAR] * self.width
        return ([clear] * top + [[CLEAR] * left + [palette[dot] for dot in line] + [CLEAR] * right for line in self.lines]
                + [clear] * bottom)


@dataclass
class Sabm:
    """A picture that fills a larger place. how: 1 repeats it, 2 repeats its
    lines and stretches the middle column, 4 the other way round, 8 stretches
    the middle of both. first and last are the two bytes around the one that
    says whether an ABM follows or plain dots of 32 bits, lowest byte blue."""
    how: int
    first: int
    last: int
    width: int
    height: int
    picture: object         # an Abm, or the dots as rows of 32-bit numbers

    MAGIC = b"sabm"

    @classmethod
    def decode(cls, data):
        need(len(data) > 12 and data[:4] == cls.MAGIC and data[6] < 2, "no sabm")
        how, first, coded, last, width, height = struct.unpack_from(">4B2H", data, 4)
        if coded:
            picture = Abm.decode(data[12:])
            need((picture.width, picture.height) == (width, height), "a sabm and its picture differ in size")
        else:
            need(len(data) == 12 + 4 * width * height, "a sabm has another size")
            picture = [list(struct.unpack_from(f"<{width}I", data, 12 + 4 * width * y)) for y in range(height)]
        return cls(how, first, last, width, height, picture)

    def encode(self):
        coded = isinstance(self.picture, Abm)
        head = self.MAGIC + struct.pack(">4B2H", self.how, self.first, coded, self.last, self.width, self.height)
        return head + (self.picture.encode() if coded else
                       b"".join(struct.pack(f"<{self.width}I", *line) for line in self.picture))

    def dots(self):
        if isinstance(self.picture, Abm):
            return self.picture.dots()
        return [[(dot >> 16 & 255, dot >> 8 & 255, dot & 255, dot >> 24) for dot in line] for line in self.picture]


@dataclass
class Movie:
    """SMOVARGB: several Abm, each for the same time in ms."""
    time: int
    pictures: list

    MAGIC = b"SMOVARGB"

    @classmethod
    def decode(cls, data):
        need(len(data) > 16 and data[:8] == cls.MAGIC and not any(data[12:16]), "no SMOVARGB")
        time, count = struct.unpack_from(">2H", data, 8)
        need(count and len(data) >= 16 + 4 * count, "an SMOVARGB ends early")
        starts = [*struct.unpack_from(f">{count}I", data, 16), len(data)]
        movie = cls(time, [Abm.read(data[a:b])[0] for a, b in zip(starts, starts[1:])])
        need(movie.encode() == data, "an SMOVARGB that isn't made as the others are")
        return movie

    @property
    def width(self):
        return self.pictures[0].width

    @property
    def height(self):
        return self.pictures[0].height

    def encode(self):
        coded = [picture.encode() for picture in self.pictures]
        coded = [data + bytes(-len(data) % 4) for data in coded]
        at, starts = 16 + 4 * len(coded), []
        for data in coded:
            starts.append(at)
            at += len(data)
        return (self.MAGIC + struct.pack(">2H4x", self.time, len(coded)) + struct.pack(f">{len(coded)}I", *starts)
                + b"".join(coded))

    def dots(self):
        return self.pictures[0].dots()


@dataclass
class Bitmap:
    """A Windows bitmap of 16 bits whose lines are in runs, a compression of
    this firmware: 0x1000 beside the usual 3. lines are in the file's order,
    the lowest first."""
    width: int
    height: int
    dots_per_metre: tuple
    lines: list

    MAGIC = b"BM"
    HEAD = struct.Struct("<2sI4xIIiiHHIIii8x3I")
    PACKED = 0x1003
    MASKS = 0xf800, 0x07e0, 0x001f

    @staticmethod
    def pack_lines(lines):
        out = bytearray()
        for line in lines:
            at = 0
            for differ, equal in split_runs(line):
                count = differ + bool(equal)
                out += struct.pack(f"<2B{count}H", differ, equal, *line[at:at + count])
                at += differ + equal
            out += bytes(2)
        return bytes(out)

    @staticmethod
    def unpack_lines(data, at, width, height):
        """The lines from at on, and where they end."""
        lines = []
        for _ in range(height):
            line = []
            while True:
                need(at + 2 <= len(data), "a bitmap ends early")
                differ, equal = data[at], data[at + 1]
                at += 2
                if not differ and not equal:
                    break
                count = differ + bool(equal)
                need(at + 2 * count <= len(data), "a bitmap ends early")
                line += join_runs([(differ, equal)], list(struct.unpack_from(f"<{count}H", data, at)))[0]
                at += 2 * count
            need(len(line) == width, "a line of a bitmap has another length")
            lines.append(line)
        return lines, at

    @classmethod
    def decode(cls, data):
        need(len(data) > cls.HEAD.size and data[:2] == cls.MAGIC, "no bitmap")
        _, size, start, _, width, height, _, bits, packing, _, *per_metre = cls.HEAD.unpack_from(data)[:12]
        need((size, start, bits, packing) == (len(data), cls.HEAD.size, 16, cls.PACKED) and height > 0,
             "a bitmap of another kind")
        bitmap = cls(width, height, tuple(per_metre), cls.unpack_lines(data, start, width, height)[0])
        need(bitmap.encode() == data, "a bitmap that isn't made as the others are")
        return bitmap

    def encode(self):
        out = self.pack_lines(self.lines)
        return self.HEAD.pack(self.MAGIC, self.HEAD.size + len(out), self.HEAD.size, 40, self.width, self.height, 1, 16,
                              self.PACKED, len(out), *self.dots_per_metre, *self.MASKS) + out

    def dots(self):
        return [[(*dot_565(dot), 255) for dot in line] for line in reversed(self.lines)]


@dataclass
class CK:
    """A Windows bitmap of 8 bits with a palette, plain, in which colour number 0 is clear (0x040311fc).
    The image has none; tools/resource_runs.py has the firmware draw made-up ones. lines are in the
    file's order, the lowest first."""
    width: int
    height: int
    colours: list           # (red, green, blue)
    lines: list             # colour numbers
    dots_per_metre: tuple = (0, 0)

    MAGIC = b"CK"
    HEAD = struct.Struct("<2sI4xIIiiHHIIii2I")

    @classmethod
    def decode(cls, data):
        need(len(data) > cls.HEAD.size and data[:2] == cls.MAGIC, "no CK")
        _, size, start, head, width, height, planes, bits, packing, _, *per_metre, count, _ = cls.HEAD.unpack_from(data)
        count = count or 256
        need((size, start, head, planes, bits, packing) == (len(data), cls.HEAD.size + 4 * count, 40, 1, 8, 0)
             and 0 < width <= 1024 and 0 < height <= 1024 and count <= 256, "a CK of another kind")
        colours = [tuple(data[at:at + 3][::-1]) for at in range(cls.HEAD.size, start, 4)]
        across = width + 3 & ~3
        need(size == start + across * height, "a CK has another size")
        picture = cls(width, height, colours, [list(data[at:at + width]) for at in range(start, size, across)], tuple(per_metre))
        need(picture.encode() == data, "a CK that isn't made as others are")
        return picture

    def encode(self):
        start = self.HEAD.size + 4 * len(self.colours)
        dots = b"".join(bytes(line) + bytes(-len(line) % 4) for line in self.lines)
        return (self.HEAD.pack(self.MAGIC, start + len(dots), start, 40, self.width, self.height, 1, 8, 0, len(dots),
                               *self.dots_per_metre, len(self.colours), 0)
                + b"".join(bytes((blue, green, red, 0)) for red, green, blue in self.colours) + dots)

    def dots(self):
        return [[(*self.colours[dot], 255) if dot else CLEAR for dot in line] for line in reversed(self.lines)]


@dataclass
class Frame:
    """One of the pictures of a VM. flags is the word in front of its place: the top bit says that it is
    plain and leaves out no colour; what the others are nothing asks."""
    lines: list             # 16 bits a dot, the lowest first
    flags: int = 0

    PLAIN = 1 << 31


@dataclass
class VM:
    """Several bitmaps of 16 bits in one (0x04030f50): the head of a bitmap, a list of where each is, and
    their lines, packed as in a Bitmap or plain. A packed one that isn't the first leaves the dots of the
    colour key as they were. The image has none; tools/resource_runs.py has made-up ones drawn."""
    width: int
    height: int
    key: tuple              # red, green and blue of the colour that is left out
    frames: list
    dots_per_metre: tuple = (0, 0)

    MAGIC = b"VM"
    HEAD = struct.Struct("<2sI4sIIiiHHIIii8x3I")
    PACKING, MASKS = 3, Bitmap.MASKS

    @classmethod
    def decode(cls, data):
        need(len(data) > cls.HEAD.size + 4 and data[:2] == cls.MAGIC, "no VM")
        _, size, key, table, head, width, height, planes, bits, packing, _, *per_metre = cls.HEAD.unpack_from(data)[:13]
        need((size, table, head, planes, bits, packing) == (len(data), cls.HEAD.size, 40, 1, 16, cls.PACKING)
             and 0 < width <= 1024 and 0 < height <= 1024 and not key[3], "a VM of another kind")
        count = struct.unpack_from("<I", data, table)[0]
        need(1 < count <= (size - table) // 8, "a VM has at least two pictures")
        frames = []
        for flags, at in struct.iter_unpack("<2I", data[table + 4:table + 4 + 8 * count]):
            if flags & Frame.PLAIN:
                across = 2 * width + 3 & ~3
                lines = [list(struct.unpack_from(f"<{width}H", data, at + across * y)) for y in range(height)]
            else:
                lines, _ = Bitmap.unpack_lines(data, at, width, height)
            frames.append(Frame(lines, flags))
        picture = cls(width, height, tuple(key[2::-1]), frames, tuple(per_metre))
        need(picture.encode() == data, "a VM that isn't made as others are")
        return picture

    def encode(self):
        coded = [b"".join(struct.pack(f"<{self.width}H", *line) + bytes(self.width % 2 * 2) for line in frame.lines)
                 if frame.flags & Frame.PLAIN else Bitmap.pack_lines(frame.lines) for frame in self.frames]
        coded = [data + bytes(-len(data) % 4) for data in coded]
        at, table = self.HEAD.size + 4 + 8 * len(coded), struct.pack("<I", len(coded))
        for frame, data in zip(self.frames, coded):
            table += struct.pack("<2I", frame.flags, at)
            at += len(data)
        return (self.HEAD.pack(self.MAGIC, at, bytes(self.key[::-1]) + b"\0", self.HEAD.size, 40, self.width, self.height, 1, 16,
                               self.PACKING, 0, *self.dots_per_metre, *self.MASKS) + table + b"".join(coded))

    def frame_dots(self, which):
        frame, (red, green, blue) = self.frames[which], self.key
        key = red >> 3 << 11 | green >> 2 << 5 | blue & 31      # of blue the lowest bits, not the highest (0x0405abe0)
        clear = which and not frame.flags & Frame.PLAIN
        return [[CLEAR if clear and dot == key else (*dot_565(dot), 255) for dot in line] for line in reversed(frame.lines)]

    def dots(self):
        return self.frame_dots(0)


@dataclass
class Gif:
    """SGIF: a header and a GIF, kept as it is coded."""
    pictures: int
    height: int
    width: int
    coded: bytes

    MAGIC = b"SGIF"

    @classmethod
    def decode(cls, data):
        need(len(data) > 12 and data[:4] == cls.MAGIC and data[10:16] == b"\0\0GIF8", "no SGIF")
        return cls(*struct.unpack_from(">3H", data, 4), data[12:])

    def encode(self):
        return self.MAGIC + struct.pack(">3H2x", self.pictures, self.height, self.width) + self.coded

    def file(self):
        return self.coded

    def dots(self):
        return picture_dots(self.file())


@dataclass
class Jpeg:
    """SJPG: a header and the scan of a JPEG, kept as it is coded. The firmware
    puts the rest before it (0x0407cc78): one pair of Cb and Cr for two dots of
    a line, the Huffman tables of the standard and its example of quantisation,
    scaled as is usual for QUALITIES. One number of these differs, ODD."""
    height: int
    width: int
    components: int
    quality: int
    coded: bytes

    MAGIC = b"SJPG"
    QUALITIES = 40, 50, 70, 85, 95
    ODD = 3, 41, 18         # the quality, where in the luma table as a JPEG has it, and the number

    @classmethod
    def decode(cls, data):
        need(len(data) > 12 and data[:4] == cls.MAGIC, "no SJPG")
        picture = cls(*struct.unpack_from(">4H", data, 4), data[12:])
        need(picture.components == 3 and picture.quality < 5, "an SJPG that the firmware refuses")
        return picture

    def encode(self):
        return self.MAGIC + struct.pack(">4H", self.height, self.width, self.components, self.quality) + self.coded

    def file(self):
        """A JPEG: the head of an empty one of that size and the scan."""
        out = io.BytesIO()
        Image.new("RGB", (self.width, self.height)).save(out, "JPEG", quality=self.QUALITIES[self.quality], subsampling="4:2:2")
        head = bytearray(out.getvalue())
        if self.quality == self.ODD[0]:
            head[head.index(b"\xff\xdb") + 5 + self.ODD[1]] = self.ODD[2]
        start = head.index(b"\xff\xda")
        return bytes(head[:start + 2 + int.from_bytes(head[start + 2:start + 4], "big")]) + self.coded + b"\xff\xd9"

    def dots(self):
        return picture_dots(self.file())


@dataclass
class Drawn:
    """A picture that code draws, by its name (0x081ecf40)."""
    name: str

    MAGIC = b"user"
    width = height = 1      # what the table of the pictures has for it

    @classmethod
    def decode(cls, data):
        need(len(data) > 13 and data[:12] == cls.MAGIC + bytes(8) and data.find(0, 12) == len(data) - 1,
             "no picture that code draws")
        return cls(data[12:-1].decode("ascii"))

    def encode(self):
        return self.MAGIC + bytes(8) + self.name.encode("ascii") + b"\0"


FORMATS = Movie, Abm, Sabm, Gif, Jpeg, Drawn, Bitmap, CK, VM


@strict
def decode(data):
    for format_ in FORMATS:
        if data.startswith(format_.MAGIC):
            return format_.decode(data)
    raise FormatError("a picture of no known format")
