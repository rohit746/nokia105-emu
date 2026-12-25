"""The formats of the tables that describe the phone's interface: dial codes,
windows, menus, the classes of the applets, and the theme's styles and places.

Each class is one record. read(memory, address) makes it from the firmware and
pack() gives back the bytes it was made of. memory is a uiflow.Memory. Texts,
images and colours stay numbers of the resources (bit 30, the module and the
place in it). docs/INTERFACE.md says what is known of each field, with the
firmware addresses behind it. Nothing here holds anything of the firmware.
"""
import struct
from dataclasses import dataclass
from typing import NamedTuple

NOTHING = 1 << 30 | 1           # the text, image or key that stands for none

# the tables of the handlers that read a window's tags: the first tag, where, how many
TAG_TABLES = (0xf000, 0x0829c7e0, 0x29), (0xf100, 0x082c3f8c, 0x16), (0xe000, 0x0829c928, 0x15)
# those that the parser 0x081ac038 reads itself, whatever these tables say
TAG_INLINE = {0xf018: 1, 0xe002: 1, 0xf01f: 1, 0xe003: 1, 0xf01d: 0, 0xf01e: 3, 0xe005: 3}
END, END_OLD = 0xf029, 0xefff

FUNCTION, WINDOW_ID, TITLE, SOFTKEYS, FLAGS = 0xf001, 0xf002, 0xf01f, 0xf01e, 0xf018
MENU_PLACED, MENU = 0xf003, 0xf004
LEVEL, STATUS_BAR, NO_STATUS_BAR, LAYER, DIRECTIONS = 0xf000, 0xf01d, 0xf027, 0xf015, 0xf028

# tag -> (type of the control it makes, the place of the control's id among its words)
CONTROLS = {0xf003: (0x3eb, 1), 0xf004: (0x3eb, 1), 0xf005: (0x3ec, 1), 0xf006: (0x3ed, 1), 0xf007: (0x3ee, 0),
            0xf008: (0x3e9, 1), 0xf009: (0x3e8, 1), 0xf00a: (0x3e8, 1), 0xf00b: (0x3e8, 1), 0xf00c: (0x3e8, 1),
            0xf00d: (0x3e8, 2), 0xf00e: (0x3e8, 0), 0xf00f: (0x3e8, 0), 0xf010: (0x3e8, 0), 0xf011: (0x3e8, 0),
            0xf012: (0x3e8, 0), 0xf013: (0x3e8, 0), 0xf014: (0x3ea, 0), 0xf016: (0x3f0, 1), 0xf017: (0x3f2, 1),
            0xf019: (0x3f3, 2), 0xf01a: (0x3f4, 0), 0xf01b: (0x3f5, 0), 0xf01c: (0x3f6, 2), 0xf022: (0x3fc, 0),
            0xf023: (0x3fd, 1), 0xf024: (0x3fe, 0), 0xf025: (0x3ff, 0), 0xf026: (0x400, 0),
            # inside a form: the last word is the form around it (0xf10e has one more behind that)
            0xf100: (0x3ee, 1), 0xf101: (0x3e8, 2), 0xf102: (0x3e8, 2), 0xf103: (0x3e8, 2), 0xf104: (0x3e8, 2),
            0xf105: (0x3e8, 3), 0xf106: (0x3e8, 1), 0xf107: (0x3e8, 1), 0xf108: (0x3e8, 1), 0xf109: (0x3ea, 2),
            0xf10a: (0x3f0, 2), 0xf10b: (0x3f2, 2), 0xf10c: (0x3f3, 1), 0xf10d: (0x3fc, 1), 0xf10e: (0x3fe, 1),
            0xf10f: (0x3fd, 2), 0xf110: (0x3e9, 2), 0xf111: (0x3f8, 3), 0xf113: (0x3e8, 1), 0xf114: (0x3e8, 1),
            0xf115: (0x3e8, 1),
            # at a fixed place: the first four words are its rectangle
            0xe006: (0x3e9, 5), 0xe007: (0x3e8, 5), 0xe008: (0x3e8, 5), 0xe009: (0x3e8, 5), 0xe00a: (0x3e8, 5),
            0xe00b: (0x3e8, 4), 0xe00c: (0x3e8, 4), 0xe00d: (0x3f0, 7), 0xe00e: (0x3ee, 5), 0xe00f: (0x3ea, 5),
            0xe010: (0x3f2, 8), 0xe011: (0x3f3, 5), 0xe012: (0x3f4, 4), 0xe013: (0x3eb, 5), 0xe014: (0x3eb, 0)}
CONTROL_NAMES = {0x3e8: "edit", 0x3e9: "list", 0x3ea: "picture", 0x3eb: "menu", 0x3ec: "message", 0x3ed: "progress",
                 0x3ee: "text", 0x3f0: "label", 0x3f2: "button", 0x3f3: "0x3f3", 0x3f4: "icons", 0x3f5: "rich text",
                 0x3f6: "tabs", 0x3f8: "soft keys", 0x3fc: "setting", 0x3fd: "form", 0x3fe: "own drawing",
                 0x3ff: "0x3ff", 0x400: "0x400"}

MODULES = 64                                    # 0x08000a0c asserts a smaller number


def label(number):
    """An id of a window, a control, a group or an item as text: its module and
    its number in it, both in hexadecimal, as 26:0001; below 0x10000 the number."""
    return f"{number >> 16:02x}:{number & 0xffff:04x}" if number >> 16 else f"{number:04x}"


def words(memory, address, count):
    raw = memory.read(address, 4 * count)
    if raw is None:
        raise ValueError(f"no {count} words at 0x{address:08x}")
    return struct.unpack(f"<{count}I", raw)


def text(memory, address):
    """The bytes up to a zero."""
    for size in range(1, 257):
        raw = memory.read(address, size)
        if raw is None:
            break
        if raw[-1] == 0:
            return raw[:-1].decode("ascii")
    raise ValueError(f"no text at 0x{address:08x}")


class Record:
    """One of a fixed size: FORMAT, with the fields in its order."""

    @classmethod
    def length(cls):
        return struct.calcsize(cls.FORMAT)

    @classmethod
    def unpack(cls, address, raw):
        return cls(address, *struct.unpack(cls.FORMAT, raw))

    @classmethod
    def read(cls, memory, address):
        raw = memory.read(address, cls.length())
        if raw is None:
            raise ValueError(f"no {cls.__name__} at 0x{address:08x}")
        return cls.unpack(address, raw)

    @classmethod
    def table(cls, memory, address, count):
        return [cls.read(memory, address + i * cls.length()) for i in range(count)]

    def pack(self):
        names = list(self.__dataclass_fields__)[1:]
        return struct.pack(self.FORMAT, *(getattr(self, name) for name in names))


# dial codes

@dataclass(frozen=True)
class DialCode(Record):
    """0x0818d1d0 finds the code, 0x0818d2a2 calls the function by the number."""
    FORMAT = "<4I"
    address: int
    text: int           # where its characters are
    number: int         # by which it is called: the first record with it
    kind: int           # what the search hands out beside the number
    function: int


@dataclass(frozen=True)
class LanguageCode(Record):
    """0x0818d14a finds the code, 0x0818d1a4 sets the language."""
    FORMAT = "<2I"
    address: int
    text: int
    language: int       # 0x5b when the phone doesn't have it


# windows

@dataclass(frozen=True)
class TagHandler(Record):
    FORMAT = "<2I"
    address: int
    function: int
    words: int


def tag_words(memory):
    """tag -> how many words follow it"""
    found = {}
    for first, address, count in TAG_TABLES:
        for i, handler in enumerate(TagHandler.table(memory, address, count)):
            if handler.function:
                found[first + i] = handler.words
    return {**found, **TAG_INLINE}


class Tag(NamedTuple):
    tag: int
    words: tuple


class Control(NamedTuple):
    kind: int
    id: int
    tag: Tag


@dataclass(frozen=True)
class Window:
    """A stream of tags that makes a window, or adds controls to one."""
    address: int
    tags: tuple
    end: int

    @classmethod
    def read(cls, memory, address, counts):
        tags, at = [], address
        for _ in range(256):
            tag, = words(memory, at, 1)
            if tag in (END, END_OLD):
                return cls(address, tuple(tags), tag)
            if tag not in counts:
                raise ValueError(f"0x{at:08x}: no tag 0x{tag:x}")
            tags.append(Tag(tag, words(memory, at + 4, counts[tag])))
            at += 4 + 4 * counts[tag]
        raise ValueError(f"0x{address:08x}: no end")

    def pack(self):
        flat = [word for tag in self.tags for word in (tag.tag, *tag.words)] + [self.end]
        return struct.pack(f"<{len(flat)}I", *flat)

    def first(self, tag):
        """The words of the first tag of a kind, or None."""
        return next((t.words for t in self.tags if t.tag == tag), None)

    def _one(self, tag):
        found = self.first(tag)
        return found[0] if found else None

    @property
    def id(self):
        return self._one(WINDOW_ID)

    @property
    def function(self):
        """Without the Thumb bit."""
        found = self._one(FUNCTION)
        return found and found & ~1

    @property
    def title(self):
        return self._one(TITLE)

    @property
    def softkeys(self):
        """The texts of the left, middle and right key, or None."""
        return self.first(SOFTKEYS)

    @property
    def menus(self):
        """The groups of items its menus begin with."""
        return tuple(t.words[0] for t in self.tags if t.tag in (MENU, MENU_PLACED))

    @property
    def controls(self):
        return tuple(Control(CONTROLS[t.tag][0], t.words[CONTROLS[t.tag][1]], t) for t in self.tags if t.tag in CONTROLS)


def find_windows(memory, ranges, counts, is_function):
    """The windows in some ranges of (first, last) addresses: every stream at a
    word's address that ends, names a window and names a function of it."""
    found = {}
    for at, last in ranges:
        while at <= last:
            tag = memory.word(at)
            if tag in counts:
                try:
                    window = Window.read(memory, at, counts)
                except ValueError:
                    window = None
                if window and window.id is not None and window.function and is_function(window.first(FUNCTION)[0]):
                    found[at] = window
                    at += len(window.pack())
                    continue
            at += 4
    return found


# menus

@dataclass(frozen=True)
class MenuItem(Record):
    """0x040340ac finds it in its group by its id."""
    FORMAT = "<10I"
    address: int
    id: int
    word_4: int
    left: int           # the soft keys' texts while the menu is on it
    middle: int
    right: int
    text: int
    image: int
    icon: int
    word_20: int
    group: int          # the group it opens, 0 for none


@dataclass(frozen=True)
class MenuGroup(Record):
    """0x08000a22 finds it by the module and the place in the module's table."""
    FORMAT = "<6I2H"
    address: int
    items_address: int
    style: int
    title: int
    image_c: int
    image_10: int
    image_14: int
    count: int
    half_1a: int

    def items(self, memory):
        return MenuItem.table(memory, self.items_address, self.count)

    def valid(self, module):
        """Whether it can be a group of the module: a record is this or no longer part of the table."""
        own = 0x4000, 0x4000 | module
        return (1 <= self.count <= 200 and self.style <= 11 and 0x4000 <= self.title >> 16 < 0x4000 | MODULES
                and all(v >> 16 in own for v in (self.image_c, self.image_10, self.image_14)))


def read_groups(memory, address, module):
    """place in the table -> MenuGroup, and the raw empty records before the
    first: a table has no count, and ends where a record can't be a group."""
    found, place, empty = {}, 0, 0
    while True:
        raw = memory.read(address + place * MenuGroup.length(), MenuGroup.length())
        if raw is None:
            break
        if not any(raw) and place == empty:
            empty += 1
            place += 1
            continue
        group = MenuGroup.unpack(address + place * MenuGroup.length(), raw)
        if not group.valid(module) or memory.read(group.items_address, group.count * MenuItem.length()) is None:
            break
        found[place] = group
        place += 1
    return found, empty


# applets

@dataclass(frozen=True)
class AppletClasses(Record):
    """What a module gives 0x08000eac: its applets."""
    FORMAT = "<2I"
    address: int
    records: int
    count: int


@dataclass(frozen=True)
class AppletClass(Record):
    """0x040278b8 finds it by its id."""
    FORMAT = "<4I"
    address: int
    id: int
    name: int           # where its name in 16-bit characters is
    size: int           # of its object
    function: int       # that makes the object


# theme

@dataclass(frozen=True)
class ItemStyle(Record):
    """What an item of a list shows in each of its six places (0x04011146)."""
    FORMAT = "<6I6IIhhII"
    address: int
    kind_0: int         # of text (0x0401120a), by the place
    kind_1: int
    kind_2: int
    kind_3: int
    kind_4: int
    kind_5: int
    flags_0: int
    flags_1: int
    flags_2: int
    flags_3: int
    flags_4: int
    flags_5: int
    layout: int         # where the places are
    main: int           # the place whose text scrolls
    second: int         # the place whose text may take more lines, -1 for none
    word_38: int
    word_3c: int

    @property
    def kinds(self):
        return self.kind_0, self.kind_1, self.kind_2, self.kind_3, self.kind_4, self.kind_5

    @property
    def flags(self):
        return self.flags_0, self.flags_1, self.flags_2, self.flags_3, self.flags_4, self.flags_5


class Rectangle(NamedTuple):
    left: int
    top: int
    right: int
    bottom: int


@dataclass(frozen=True)
class ItemLayout:
    """The height of a list's item and eight rectangles in it: those of its
    six places, and two more (0x04011186)."""
    address: int
    height: int
    places: tuple

    SIZE = 66

    @classmethod
    def read(cls, memory, address):
        raw = memory.read(address, cls.SIZE)
        if raw is None:
            raise ValueError(f"no layout at 0x{address:08x}")
        height, *rest = struct.unpack("<33h", raw)
        return cls(address, height, tuple(Rectangle(*rest[i:i + 4]) for i in range(0, 32, 4)))

    def pack(self):
        return struct.pack("<33h", self.height, *(n for place in self.places for n in place))


@dataclass(frozen=True)
class LayoutPair(Record):
    """An item's layouts: when the list isn't on it and when it is."""
    FORMAT = "<2I"
    address: int
    normal: int
    chosen: int


@dataclass(frozen=True)
class Numbers:
    """A row of plain numbers, all of one size."""
    address: int
    format: str
    values: tuple

    @classmethod
    def read(cls, memory, address, format, count):
        raw = memory.read(address, struct.calcsize(format) * count)
        if raw is None:
            raise ValueError(f"no table at 0x{address:08x}")
        return cls(address, format, struct.unpack(f"<{count}{format}", raw))

    def pack(self):
        return struct.pack(f"<{len(self.values)}{self.format}", *self.values)


# lists whose lines have a function each

@dataclass(frozen=True)
class ListLine(Record):
    """A line of a list like Settings: shown when its first function says 1,
    and the second is called when it is chosen. A word 0xff ends the table."""
    FORMAT = "<5I"
    address: int
    shown: int
    image: int
    text: int
    word_c: int
    function: int

    END = 0xff


def read_lines(memory, address):
    """The lines of a table, up to its end."""
    found = []
    while memory.word(address) != ListLine.END:
        found.append(ListLine.read(memory, address))
        address += ListLine.length()
    return found


@dataclass(frozen=True)
class Shortcut(Record):
    """An entry that the Go to list can have, for 0x08220070."""
    FORMAT = "<2I"
    address: int
    text: int
    function: int
