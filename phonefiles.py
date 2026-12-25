"""The formats of the files that only this firmware has, on a card or in the phone's own memory
(docs/FORMATS.md, "Files"). They hold what the owner chose or received: never print one of a
real phone. All of it is inferred, from the functions that write and read them.

    picture = DatedPicture.decode(data)         # wallpaper.dat, and pictures that were made smaller
    CONTACT_FILE.read(data)                     # as records.py's layouts
    read_rows(LISTED_FILE, data)                # a file that has only entries
    read_settings(data)                         # messages with settings
"""
import re
import struct
from dataclasses import dataclass

from records import CLOCK, FILE_NAME, U8, U16, U32, Bytes, Layout, Many, Raw, Text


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


# VIRTUALARRAY_ and a number: the files of a long list. Only 0x0804987a makes such an array, with entries of
# 0x224 bytes, and all of them are lists of files and folders (0x0802813e)
A_FILE, A_FOLDER, NOT_THIS = 1, 2, 3        # kinds of an entry; the last is the folder that is left out
FILE_DATE = Layout(("day", U8), ("month", U8), ("year", U16))
LISTED_FILE = Layout(
    ("path", FILE_NAME), ("date", FILE_DATE), ("unknown_206", U16), ("time", Layout(*CLOCK)), ("unknown_20b", U8),
    ("date_2", FILE_DATE), ("unknown_210", U16), ("time_2", Layout(*CLOCK)), ("unknown_215", Raw(3)), ("size", U32),
    ("unknown_21c", U32), ("kind", U32))


class Counted:
    """Characters of 8 bits, and behind the room for them how many there are."""

    def __init__(self, room):
        self.room, self.size = room, room + 2

    def read(self, data):
        return data[:min(U16.read(data[self.room:]), self.room)].decode("latin-1")

    def write(self, value):
        data = value.encode("latin-1")
        if len(data) > self.room:
            raise ValueError(f"{len(data)} characters, and there is room for {self.room}")
        return data.ljust(self.room, b"\0") + U16.write(len(data))


# cmspushmsg.dat: up to five notes about MMS (0x0820d3c8). Nothing in the firmware makes one; what it shows and
# asks for is named here (0x0820d290, 0x0820efe4, 0x0820f1d2), the rest nothing looks at
NOTE = Layout(
    ("unknown_0", Raw(0x34)), ("first_line", Counted(514)), ("unknown_238", Raw(0x204)), ("subject", Text(101, U16, last=True)),
    ("sim", U32), ("place", U32), ("time", U32), ("sender", Bytes(40)), ("unread", U8), ("mark", U8), ("unknown_53e", U16),
    ("box", U32), ("unknown_544", Raw(12)))
NO_NOTE = 0xffffffff        # the place of a note that isn't there
NOTES = Layout(("count", U8), ("unknown_1", Raw(3)), ("notes", Many(NOTE, 5)))

# cmsotapath.ini: up to five messages with settings, each a head and one or more sets of settings, the next
# one as long as the word at the end of the one before isn't 0 (0x0820d798). The file is read back only when
# every message has one set (0x0820f6fc)
SETTINGS_HEAD = Layout(
    ("mark", U8), ("unknown_1", Raw(3)), ("box", U32), ("unread", U8), ("unknown_9", Raw(3)), ("sim", U32), ("kind", U32),
    ("unknown_14", U32), ("shown", U8), ("sender", Bytes(41)), ("used", U16), ("time", U32))
SETTINGS = Layout(
    ("kind", U32), ("unknown_4", Raw(8)), ("port", U32), ("name", Counted(50)), ("proxy", Counted(22)), ("address_2", Counted(16)),
    ("user", Counted(34)), ("password", Counted(22)), ("access_point", Counted(102)), ("page", Counted(514)),
    ("unknown_316", Raw(0x9b2)), ("bookmark", Counted(50)), ("bookmark_page", Counted(514)), ("next", U32))
A_BOOKMARK = 2              # the kind of a set that has only the bookmark's two


def read_settings(data):
    """[(head, [the sets of settings])] of cmsotapath.ini."""
    found, at = [], 0

    def take(layout):
        nonlocal at
        if at + layout.size > len(data):
            raise ValueError("a message with settings ends early")
        at += layout.size
        return layout.read(data[at - layout.size:at])
    while at < len(data):
        head, sets = take(SETTINGS_HEAD), [take(SETTINGS)]
        while sets[-1]["next"]:
            sets.append(take(SETTINGS))
        found.append((head, sets))
    return found


def write_settings(messages):
    for _, sets in messages:
        if not sets or sets[-1]["next"] or not all(one["next"] for one in sets[:-1]):
            raise ValueError("next has to be 0 in the last set of a message, and only there")
    return b"".join(SETTINGS_HEAD.write(head) + b"".join(map(SETTINGS.write, sets)) for head, sets in messages)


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
