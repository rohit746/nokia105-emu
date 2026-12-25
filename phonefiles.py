"""The formats of the files that only this firmware has, on a card or in the phone's own memory
(docs/FORMATS.md, "Files"). They hold what the owner chose or received: never print one of a
real phone. All of it is inferred, from the functions that write and read them.

    picture = DatedPicture.decode(data)         # wallpaper.dat, and pictures that were made smaller
    CONTACT_FILE.read(data)                     # as records.py's layouts
"""
import re
import struct
from dataclasses import dataclass

from records import FILE_NAME, U32, Layout, Raw, Text


@dataclass
class DatedPicture:
    """Dots or a JPEG that the phone made of another file, and behind them 11 bytes that say
    which one it was: its size, and when it was written (0x08057e1e, 0x081d3510). 0x08058308
    looks at them to see whether the file is still the same."""
    picture: bytes
    size: int
    written: tuple          # year, month, day, hour, minute, second

    TAIL = struct.Struct(">IH5B")

    @classmethod
    def decode(cls, data):
        if len(data) < cls.TAIL.size:
            raise ValueError("no picture with a date behind it")
        size, *written = cls.TAIL.unpack(data[-cls.TAIL.size:])
        return cls(data[:-cls.TAIL.size], size, tuple(written))

    def encode(self):
        return self.picture + self.TAIL.pack(self.size, *self.written)


def read_rows(layout, data):
    """The entries of a file that has nothing but them."""
    if len(data) % layout.size:
        raise ValueError(f"entries of {layout.size} bytes don't fill {len(data)}")
    return [layout.read(data[at:at + layout.size]) for at in range(0, len(data), layout.size)]


def write_rows(layout, rows):
    return b"".join(map(layout.write, rows))


# envset.ini, a name for each tone of the profiles that is a file (0x081ae2a4, 0x081ae4ac), and
# <number>_Ring.ini of an alarm, one such name (0x08017478)
TONE_FILE = Layout(("path", FILE_NAME))

# <number>_Ring.ini, _Photo.ini and _GROUP.ini of a contact or a group (0x0803210a, 0x08032198)
CONTACT_FILE = Layout(("unknown_0", U32), ("length", U32), ("path", Text(256)), ("unknown_208", Raw(8)))


def read_sizes(data):
    """RUNNING_NV_INFO.txt (0x08000cda): {name: bytes}, the last for all together."""
    found = {}
    for line in data.split(b"\r\n")[:-1]:
        name, size = re.fullmatch(rb"(.*?)  (\d+)\0*", line, re.S).groups()
        found[name.decode("ascii")] = int(size)
    return found


def write_sizes(sizes):
    return b"".join(name.encode("ascii") + b"  " + str(size).encode("ascii").ljust(10, b"\0") + b"\r\n"
                    for name, size in sizes.items())


def read_samples(data):
    """What the tests of the sound write (0x0404293c, 0x0822c53a): 16 bits a sample, nothing in front."""
    return list(struct.unpack(f"<{len(data) // 2}h", data))


def write_samples(samples):
    return struct.pack(f"<{len(samples)}h", *samples)
