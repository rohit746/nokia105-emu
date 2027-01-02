"""What is on the phone's screen, read from its RAM: the open windows, their
controls, and what a menu or a list holds and is on.

The firmware keeps an object for each window and control behind its table of
handles (0x0435c980), and the windows in the order in which they lie
(0x0432cf78). Reading them changes nothing, so a run goes on as if nobody had
looked. Texts are numbers of the resources here; what somebody typed or the
phone has stored is only said to be there, never read.

read(address, size) -> bytes is all that this needs of a phone.
"""
import struct
from typing import NamedTuple

HANDLES, PLACES, PLACE = 0x0435c980, 1024, 12       # 0x0403d078
ORDER, FOCUSED = 0x0432cf78, 0x042fbeb8             # 0x04029e24 and 0x0402822c
RAM = range(0x04000000, 0x04400000)
WINDOW, CONTROL = 2, 3                              # types of an object: 0x0403ce08
EDIT, LIST, MENU, SOFTKEYS, TITLE = 0x3e8, 0x3e9, 0x3eb, 0x3f8, 0x3f9
TEXT, STRING = 1, 3                                 # what a place of a list's line has: a number, a text
LINE, LINE_PLACES, LINE_PLACE = 0x3c, 6, 32
MOST = 64                                           # of anything in a chain: more is a broken one
OWN = 1 << 30                                       # in a text's number: the phone's own pack


class Item(NamedTuple):
    id: int
    shown: bool
    grey: bool


class Menu(NamedTuple):
    group: int              # of docs/interface/menus.csv; None for a menu that code puts together
    items: tuple            # Items, those that don't show too
    at: int                 # which of those that show it is on
    ordered: bool = False   # the window has its own order for them, which isn't read here

    @property
    def shown(self):
        return [item for item in self.items if item.shown]

    @property
    def on(self):
        """The id of the item that it is on, or None."""
        return self.shown[self.at].id if not self.ordered and self.at < len(self.shown) else None


class Line(NamedTuple):
    text: int               # the number of its first text, 0 for one that isn't of the resources
    function: int           # the word kept with the line, if it is a function, else 0


class Lines(NamedTuple):
    lines: tuple
    at: int

    @property
    def on(self):
        return self.lines[self.at] if self.at < len(self.lines) else None


class Edit(NamedTuple):
    kind: int
    filled: bool


class Control(NamedTuple):
    type: int
    id: int
    holds: object = None    # Menu, Lines, Edit, or the numbers of a title's or the soft keys' texts


class Window(NamedTuple):
    id: int
    function: int
    controls: tuple = ()
    inside: tuple = ()      # the ids of the windows that are its children

    def held(self, kind):
        """What its first control of a type holds."""
        return next((c.holds for c in self.controls if c.type == kind and c.holds), None)


class Screen(NamedTuple):
    windows: tuple          # Windows from the one in focus down; a child comes before its parent

    @property
    def front(self):
        return self.windows[0]


class Reader:
    def __init__(self, read):
        self.read = read

    def words(self, address, count):
        return struct.unpack(f"<{count}I", self.read(address, 4 * count))

    def word(self, address):
        return self.words(address, 1)[0]

    def half(self, address):
        return struct.unpack("<H", self.read(address, 2))[0]

    def objects(self):
        """handle -> (type, address), in the table's order."""
        places = self.words(HANDLES, PLACES * PLACE // 4)[::PLACE // 4]
        found = {}
        for n, address in enumerate(places):
            if address in RAM:
                kind, handle = self.words(address, 2)
                if handle & 0xffff == n and kind in (WINDOW, CONTROL):
                    found[handle] = kind, address
        return found

    def chain(self, first, link):
        found = []
        while first in RAM and first not in found and len(found) < MOST:
            found.append(first)
            first = self.word(first + link)
        return found

    def parent(self, window):
        """The handle that the node above a window's has: 0x04029e0a."""
        node = self.word(window + 0x30)
        above = self.word(node + 8) if node in RAM else 0
        return self.word(above) if above in RAM else 0

    def screen(self):
        objects = self.objects()
        controls = {}
        for handle, (kind, address) in objects.items():
            if kind == CONTROL:
                controls.setdefault(self.word(address + 0x10), []).append(address)
        order, at = [], self.word(FOCUSED)
        while objects.get(at, (0,))[0] == WINDOW and at not in order and len(order) < MOST:
            order.append(at)
            at = self.parent(objects[at][1])
        for link in self.chain(self.word(ORDER), 8):
            handle = self.word(self.word(link) + 4)
            if handle in objects and handle not in order:
                order.append(handle)
        inside = {}
        for handle, (kind, address) in objects.items():
            if kind == WINDOW:
                inside.setdefault(self.parent(address), []).append(self.word(address + 0x10))
        return Screen(tuple(self.window(objects[handle][1], controls.get(handle, ()))._replace(inside=tuple(sorted(inside.get(handle, ()))))
                            for handle in order))

    def window(self, address, controls):
        return Window(self.word(address + 0x10), self.word(self.word(address + 0xc)) & ~1,
                      tuple(sorted((self.control(c) for c in controls), key=lambda c: (c.type, c.id))))

    def control(self, address):
        kind, held, ident = self.word(address + 8), self.word(address + 0xc), self.word(address + 0x14)
        read = {MENU: self.menu, LIST: self.lines, EDIT: self.edit, SOFTKEYS: self.softkeys, TITLE: self.title}.get(kind)
        return Control(kind, ident, read(held) if read and held in RAM else None)

    def menu(self, held):
        """As 0x080090f6 and 0x08009bae have it: the group it shows, and which of its items."""
        if not self.read(held + 0x54, 1)[0]:
            return self.made(held)
        record, group, states = self.words(held + 0xcc, 4)[0], self.word(held + 0xd0), self.word(held + 0xd8)
        state = next((s for s in self.chain(states, 0x20) if self.word(s) == group), None)
        if not state or not record:
            return None
        items = self.word(record)
        functions = self.word(held + 0x200 + 4 * self.word(held + 0xc8))
        count = self.half(record + 0x18)
        flags = self.read(state + 0x24, 4 * count)
        return Menu(group, tuple(Item(self.word(items + 0x28 * n), bool(flags[4 * n + 1]), bool(flags[4 * n]))
                                 for n in range(count)), self.half(held + 0x62), functions in RAM and self.word(functions + 0x68) != 0)

    def made(self, held):
        """A menu without a group, as 0x08009544 has it: a node for the level it is on, and one for each item."""
        level = self.word(held + 0xf0)
        items = []
        for node in self.chain(self.word(level + 0x34), 0x3c) if level in RAM else ():
            shown, grey = self.read(node, 2)
            items.append(Item(self.word(node + 0x14), bool(shown), bool(grey)))
        return Menu(None, tuple(items), self.half(held + 0x62)) if items else None

    def lines(self, held):
        """0x0819d1f8, 0x0819cfe6 and 0x0819d7d0."""
        count, at, first = self.half(held + 0x1a2), self.half(held + 0x1a6), self.word(held + 0x1b4)
        return Lines(tuple(self.line(first + LINE * n) for n in range(count)) if first in RAM else (), at)

    def line(self, address):
        record, data = self.words(address + 0x2c, 2)
        text = 0
        if record in RAM:
            places = self.words(record, LINE_PLACES * LINE_PLACE // 4)
            text = next((places[n] & ~OWN for n in range(0, len(places), LINE_PLACE // 4)
                         if places[n + 3] == TEXT and places[n] & 0xffff), 0)
        return Line(text, data & ~1 if data & 1 and is_code(data) else 0)

    def edit(self, held):
        return Edit(self.word(held + 0xc0), self.half(held + 0x98) > 0)

    def softkeys(self, held):
        return tuple(self.word(held + at) & ~OWN for at in (0x70, 0x94, 0xb8))

    def title(self, held):
        return self.word(held + 0x60) & ~OWN


def is_code(address):
    return 0 <= address - 0x08000000 < 3 << 20 or 0 <= address - 0x04000000 < 1 << 20
