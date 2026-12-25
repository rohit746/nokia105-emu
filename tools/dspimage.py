"""The DSP's programs, a stream inside the kernel at 0x0409b0d4 (docs/FORMATS.md).

    image = Image.decode(lzma_engine.decode(stream, size)[2])
    image.programs[1].code              # what the DSP runs: 16-bit words, as bytes
    image.programs[1].tables            # what it gets one by one once it runs (0x0402ed60)
    stream = lzma_pack.pack(image.encode(), lzma_pack.DSP)

The head has five programs, each a number and a size in words (0x0402fa7e). The first two are
there, one for each kind of chip that 0x0402f68a tells apart; of the others the size is as
small as their number and nothing follows for them. In a program the tables start behind two
marks (0x0402f5c0): how many words, and the words, up to the end. The code itself is a
matter of the DSP track.
"""
import struct
from dataclasses import dataclass

HEAD = struct.Struct("<10I")
MARK = struct.pack("<2H", 0x5a5a, 0xa5a5)
EMPTY = 0x10                # a size below this is that of a program that isn't there


class FormatError(ValueError):
    """Bytes that aren't such an image."""


@dataclass
class Program:
    code: bytes
    tables: list            # bytes each; None where a program has no mark

    @classmethod
    def decode(cls, data):
        at = next((at for at in range(0, len(data) - 3, 2) if data[at:at + 4] == MARK), None)
        if at is None:
            return cls(data, None)
        tables, place = [], at + 4
        while place < len(data):
            size = 2 * struct.unpack_from("<H", data, place)[0]
            if place + 2 + size > len(data):
                raise FormatError("a table runs past the end of its program")
            tables.append(data[place + 2:place + 2 + size])
            place += 2 + size
        return cls(data[:at], tables)

    def encode(self):
        if self.tables is None:
            return self.code
        return self.code + MARK + b"".join(struct.pack("<H", len(table) // 2) + table for table in self.tables)


@dataclass
class Image:
    programs: dict          # number -> Program; None for one that isn't there

    @classmethod
    def decode(cls, data):
        if len(data) < HEAD.size:
            raise FormatError("the image ends in its head")
        head, programs, at = HEAD.unpack_from(data), {}, HEAD.size
        for number, words in zip(head[::2], head[1::2]):
            if words < EMPTY:
                if words != number:
                    raise FormatError(f"program {number} has {words} words")
                programs[number] = None
                continue
            programs[number] = Program.decode(data[at:at + 2 * words])
            at += 2 * words
        if at != len(data) or len(programs) != 5:
            raise FormatError(f"the programs take {at} bytes of {len(data)}")
        return cls(programs)

    def encode(self):
        coded = {number: program.encode() if program else b"" for number, program in self.programs.items()}
        head = [value for number, data in coded.items() for value in (number, len(data) // 2 or number)]
        return HEAD.pack(*head) + b"".join(coded.values())
