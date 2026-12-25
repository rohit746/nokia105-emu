#!/usr/bin/env python3
"""The tables that describe the phone's interface, read from the firmware: its
dial codes, windows, menus, lists and the looks of its lists. docs/INTERFACE.md
says what they are and what is known of them.

usage: .venv/bin/python -I tools/interface.py check     compare docs/interface/ with the firmware
       .venv/bin/python -I tools/interface.py counts    how many of each there are
       .venv/bin/python -I tools/interface.py write     make docs/interface/ again
       .venv/bin/python -I tools/interface.py window ID [ID ...]
                 what is known of a window: 26:0001, or 0x51

From Python, without a dump:

    import interface
    ui = interface.load()
    ui.windows[0x51]            # its rows: function, title, soft keys, menus, who opens it
    ui.items[0x2]               # the items of a menu's group: text, soft keys, where they lead
    ui.lines[interface.number("12:00d3")]       # the lines of a list: text, function
    ui.codes                    # the dial codes and what they do
    ui.names[0x080e995a]        # the ledger's name of a function

Texts and images are numbers of the resources; ids are those of the firmware.
check needs the dump (docs/DUMPING.md), not Ghidra. write needs a build that
make tracks keeps too (tools/below_l2.py), for the functions to look through.

What leads where is inferred: tools/uiflow.py follows the code of a window for
each item of its menu, so an item can have more windows than one state of the
phone shows. Nothing in docs/interface/ is of the firmware but addresses,
numbers and the codes one dials.
"""
import argparse
import collections
import concurrent.futures
import csv
import io
import os
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import ledger  # noqa: E402
import options  # noqa: E402
import segments  # noqa: E402
import uiflow  # noqa: E402
import uitables  # noqa: E402

FOLDER = ROOT / "docs" / "interface"
CODE = "ps", "kern", "kern_data", "user", "iram0"      # nothing writes these once they are loaded
TABLES = "kern", "kern_data", "user"                # where windows are

# dial codes: 0x0818d1d0 and 0x0818d14a have where they are and how many
DIAL_CODES, DIAL_COUNT = 0x08115c70, 31
LANGUAGE_CODES, LANGUAGE_COUNT, LANGUAGE_RUN = 0x08115e60, 34, 0x0818d1a4
LANGUAGES = {1, 6, 16, 23, *range(27, 35), 69}      # that the phone has: 0x0818f560 asks (docs/RESOURCES.md)
# codes that code compares by itself (0x08014554, 0x040357e6): the function
# that compares, the one that does it, and what the latter gets by the code
COMPARED = ((0x0818fca4, 0x0821efc8), (0x08014522, 0x08187394), (0x080b45b4, 0x080b45a8), (0x080544c0, 0x08229ca2),
            (0x08014446, None), (0x08014554, 0x0804b638), (0x0819105a, 0x0817d8ca), (0x0403546e, None),
            (0x0403571c, 0x08187394))
BY_LETTER = {0x0403571c: ("*#06#",)}        # compares letter by letter, so no text of it is in the firmware
CODE_BEGINS, BEGINS = 0x0403546e, "how the code begins; "       # PINs and stars follow
MESSAGES_OF_CHOICE = 0xe000, 0xe004, 0xfa16, 0xfa1b     # left key, chosen, and the two keys themselves

# windows: who takes a table, and which argument it is
OPENERS = {0x04029648: 0, 0x04029670: 0, 0x040296d6: 1, 0x0402961a: 1, 0x0806bce8: 0, 0x0818683a: 2, 0x0804c1e6: 0,
           0x080536e6: 0, 0x081ac172: 1}
MADE_BY_CODE = 0x0402729a       # takes a record: the id at 8, the function at 12
# tables that only add controls to a window: the calculator's, by the screen's direction (0x0820963e)
ADDED = {0x0811db8c: 0x11 << 16 | 1, 0x0811dba4: 0x11 << 16 | 1}

# menus: a module's table, as the functions in REGISTERS give it to 0x08000a0c
GROUPS = {0x00: 0x0829b78c, 0x02: 0x082abc18, 0x06: 0x082aabf0, 0x0b: 0x0811e244, 0x0f: 0x082a0a50, 0x11: 0x0811dcb4,
          0x12: 0x0811de90, 0x14: 0x082a9b10, 0x15: 0x082a9d38, 0x1c: 0x082c4dd4, 0x21: 0x0812d3f0, 0x24: 0x0813aa14,
          0x26: 0x0811ae7c}
REGISTER_GROUPS = 0x08000a0c
CHOICE = 0x080090f6             # writes the group and the item that a menu is on
BY_CODE = {0x0a: 0x0825a3d8, 0x0b: 0x0825a582, 0x0c: 0x0825a636}    # menus that 0x0825a748 opens, and their windows' functions
# lists: tables of lines with who reads them, and what code adds line by line
LINES = {0x042fc8e8: (0x0801a82c, 0x12 << 16 | 0xd3), 0x042fc938: (0x0801a352, 0x12 << 16 | 0xd4),
         0x04304780: (0x080a6946, 0x26 << 16 | 0x5a), 0x0430492c: (0x080aabc6, 0x27 << 16 | 0x2c),
         0x043065f8: (0x080e99ec, 0x26 << 16 | 0x51)}
SHORTCUTS, SHORTCUT_COUNT, SHORTCUT_LIST = 0x04304840, 28, 0x9a
LINE_FUNCTION = 0x0819d372      # (list, line, *function)
LINE_ADDERS = 0x08222eb6, 0x0822520a    # the functions that add a line with a text are between these

# applets: a module's classes, as the functions in REGISTERS give them to 0x08000eac
CLASSES = {0x00: 0x08112518, 0x04: 0x082a6e18, 0x0b: 0x081179dc, 0x0d: 0x0829d5f0}
REGISTER_CLASSES = 0x08000eac
REGISTERS = (0x0400f902, 0x080011c4, 0x080262bc, 0x08043ba0, 0x0804b7bc, 0x08067d10, 0x0808ceb4, 0x0808cec8, 0x0808e3b4,
             0x080b2b14, 0x080eaa18, 0x081b972a, 0x082096e4, 0x0820a150, 0x0820a34c, 0x08217234, 0x08259e08)

# theme: base, how many; the readers are in symbols/theme.csv
COLOURS, STYLES = (0x04096618, 55), (0x040972c8, 41)
STYLE_FLAGS, LAYOUTS = (0x04097d08, 41), (0x040971a8, 36)
LIST_COLOURS, LIST_FONTS = (0x04097dac, 11), (0x0409719c, 10)

NEVER = {0x000120f0}            # an assertion doesn't come back
# modules of the ledger whose functions say nothing of where an item leads
PLUMBING = {"window", "control", "menu", "list", "popup", "text", "resource", "libc", "clib", "os", "edit", "softkey",
            "theme", "draw", "image", "nv", "fault", "runtime", "veneer"}


class WindowRow(NamedTuple):
    window: str         # its id
    table: str          # where its table is; empty for one that code makes
    function: str
    title: str          # texts, by their numbers
    left: str
    middle: str
    right: str
    menus: str          # the groups its menus begin with
    controls: str       # type:id of the others
    opened_by: str      # the functions that open it
    opens: str          # the windows that its function may open
    reached: str        # "", or what keeps it from being seen


class ItemRow(NamedTuple):
    group: str
    item: str
    style: str          # of the group
    text: str
    left: str
    middle: str
    right: str
    icon: str
    submenu: str        # the group it opens
    windows: str        # the functions of the windows that show it
    told_by: str        # the functions that tell it from the others
    opens: str          # windows
    calls: str          # what is called for it alone
    note: str


class LineRow(NamedTuple):
    list: str           # the control's id
    line: str
    text: str
    function: str       # called when it is chosen
    shown: str          # the function that says whether it shows, for a line of a table
    made_by: str        # the table's address, or the function that adds the line
    opens: str


class CodeRow(NamedTuple):
    code: str
    kind: str           # code, language, or compared
    number: str
    group: str          # what the search hands out beside the number
    function: str
    opens: str
    note: str


FILES = {"windows.csv": WindowRow, "menus.csv": ItemRow, "lists.csv": LineRow, "dial-codes.csv": CodeRow}


def number(text):
    """An id as the files and the commands have it."""
    if ":" in text:
        module, place = text.split(":")
        return int(module, 16) << 16 | int(place, 16)
    return int(text, 16)


def hexes(values):
    return " ".join(f"0x{v:08x}" for v in values)


def labels(values):
    return " ".join(uitables.label(v) for v in values)


def text_number(value):
    """A text's or an image's number as module:place, empty for none."""
    return "" if value in (None, uitables.NOTHING) or not value & 0xffff else uitables.label(value & ~(1 << 30))


# the catalogue without a dump

class Interface:
    """docs/interface/ by id: windows, items and lines are lists of rows."""

    def __init__(self, tables, rows=()):
        self.tables = tables
        self.windows, self.items, self.lines = (collections.defaultdict(list) for _ in range(3))
        for row in tables["windows.csv"]:
            if row.window:
                self.windows[number(row.window)].append(row)
        for row in tables["menus.csv"]:
            self.items[number(row.group)].append(row)
        for row in tables["lists.csv"]:
            self.lines[number(row.list)].append(row)
        self.codes = tables["dial-codes.csv"]
        self.names = {int(r.address, 16): r.name for r in rows if r.name and ":" not in r.address}

    def leads(self, window):
        """The windows that a window leads to, by its function, its menus and
        its lists, of those the tables tell."""
        found, groups, todo = set(), set(), []
        for row in self.windows.get(window, ()):
            found |= {number(w) for w in row.opens.split()}
            todo += map(number, row.menus.split())
            for control in row.controls.split():
                for line in self.lines.get(number(control.partition("=")[2]), ()):
                    found |= {number(w) for w in line.opens.split()}
        while todo:
            group = todo.pop()
            if group not in groups:
                groups.add(group)
                for item in self.items[group]:
                    found |= {number(w) for w in item.opens.split()}
                    todo += map(number, item.submenu.split())
        return found


def load(folder=FOLDER, rows=None):
    tables = {}
    for name, kind in FILES.items():
        with (folder / name).open(newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            if tuple(next(reader)) != kind._fields:
                raise SystemExit(f"{folder / name}: not the columns {', '.join(kind._fields)}")
            tables[name] = [kind(*row) for row in reader]
    return Interface(tables, ledger.load() if rows is None else rows)


def render(kind, rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(kind._fields)
    writer.writerows(rows)
    return out.getvalue()


# the firmware

class Firmware:
    """The dump's tables, and the code to follow."""

    def __init__(self, parts, rows, listed=()):
        """listed: functions that count as what an item leads to whatever
        module the ledger has them in, so that a new name changes no row."""
        self.listed = set(listed)
        self.parts = {s.name: s for s in parts}
        self.memory = uiflow.Memory([(s.address, s.data) for s in parts])
        self.fixed = uiflow.Memory([(s.address, s.data) for s in parts if s.name in CODE])
        self.module = {int(r.address, 16): r.module for r in rows if ":" not in r.address and r.kind != "label"}
        self.counts = uitables.tag_words(self.memory)
        self.windows = uitables.find_windows(
            self.memory, [(s.address, s.address + len(s.data) - 4) for s in parts if s.name in TABLES], self.counts,
            self.is_code)
        self.added = {at: uitables.Window.read(self.memory, at, self.counts) for at in ADDED}
        self.groups, self.empty = {}, {}
        for module, at in GROUPS.items():
            found, self.empty[module] = uitables.read_groups(self.memory, at, module)
            self.groups.update({module << 16 | place: group for place, group in found.items()})
        self.items = {group: record.items(self.memory) for group, record in self.groups.items()}
        self.codes = uitables.DialCode.table(self.memory, DIAL_CODES, DIAL_COUNT)
        self.languages = uitables.LanguageCode.table(self.memory, LANGUAGE_CODES, LANGUAGE_COUNT)
        self.lines = {at: uitables.read_lines(self.memory, at) for at in LINES}
        self.shortcuts = uitables.Shortcut.table(self.memory, SHORTCUTS, SHORTCUT_COUNT)
        self.asked, self.looking, self.looked = {}, None, {}
        self.classes = {at: uitables.AppletClasses.read(self.memory, at) for at in CLASSES.values()}

    def is_code(self, pointer):
        """Whether a word can be the address of a Thumb function."""
        return pointer & 1 and any(s.address <= pointer < s.address + len(s.data)
                                   for s in map(self.parts.get, ("ps", "kern", "user")))

    # flow

    def flow(self, models=None, follow=lambda call, depth: False, watch=frozenset()):
        never = dict.fromkeys(NEVER, lambda regs, memory: NotImplemented)
        return uiflow.Flow(self.fixed, {**never, **(models or {})}, follow, watch=watch)

    def in_user(self, address):
        return 0x08000000 <= address < 0x08500000

    def opened(self, calls):
        """The ids of the windows that some calls open, in their order."""
        found = {}
        for call in calls:
            window = self.windows.get(call.args[OPENERS[call.target]]) if call.target in OPENERS else None
            if window:
                found.setdefault(window.id)
        return tuple(found)

    def opens(self, function):
        """What a function may open, with what it calls and what these call."""
        if function in self.looked:
            return self.looked[function]
        if self.looking is None:        # one for all: it keeps what it found of each function
            self.looking = self.flow(follow=lambda call, depth: depth < 2 and self.in_user(call.target)
                                     and call.target not in OPENERS)
        return self.opened(self.looking.run(function).calls)

    def makes(self, function, tables):
        """Of some tables: those that a function hands on, else those whose address it makes."""
        found = self.flow(watch=tables).run(function)
        handed = {a for call in found.calls for a in call.args if a in tables}
        return handed, set(found.made)

    def made(self, function):
        """(id, function) of the windows that a function makes without a table."""
        flow, found = self.flow(), {}

        def note(regs, memory):
            at = regs[0]
            words = [flow.load(memory, at + 4 * i, 4) for i in (2, 3)] if at else [None, None]
            found.setdefault(tuple(words))
            flow.forget(regs, memory)
        flow.models[MADE_BY_CODE] = note
        flow.run(function)
        return list(found)

    def choice(self, function, group, item):
        """What a window's function does when its menu is on an item: the
        functions that tell it apart, and the calls after that."""
        def chosen(regs, memory):
            for at, value in ((regs[1], group), (regs[2], item)):
                uiflow.Flow.store(memory, at, uiflow.Chosen(value), 4)

        def follow(call, depth):
            if depth >= 3 or not self.in_user(call.target) or call.target in OPENERS:
                return False
            return any(isinstance(a, uiflow.Chosen) for a in call.args) or self.asks(call.target) or (call.after and depth < 1)
        flow = self.flow({CHOICE: chosen}, follow)
        calls, told = {}, {}
        for message in MESSAGES_OF_CHOICE:
            found = flow.run(function, (0x1000001, message))
            calls.update(dict.fromkeys(call for call in found.calls if call.after))
            told.update(dict.fromkeys(found.told))
        return tuple(told), tuple(calls)

    def asks(self, function):
        """Whether a function asks itself which item a menu is on."""
        if function not in self.asked:
            self.asked[function] = any(call.target == CHOICE for call in self.flow().run(function).calls)
        return self.asked[function]

    def list_lines(self, function):
        """(list, text, function) of the lines that a function adds to a list."""
        found, spare = {}, uiflow.STACK + 4      # a place that no code uses, for the last text
        flow = self.flow()
        real = flow.call

        def call(site, to, regs, memory, *rest):
            if to is not None and LINE_ADDERS[0] < flow.target(to)[0] < LINE_ADDERS[1]:
                texts = [a for a in regs[1:4] if a is not None and a >> 30 == 1 and a & 0xffff > 1]
                if texts and regs[0]:
                    memory[spare] = 4, texts[0]
            return real(site, to, regs, memory, *rest)

        def note(regs, memory):
            at = flow.load(memory, regs[2], 4) if regs[2] else None
            text = memory.get(spare)
            if at and at & 1 and self.in_user(at) and regs[0]:
                found.setdefault((regs[0], text and text[1], at & ~1))
        flow.call, flow.models[LINE_FUNCTION] = call, note
        flow.run(function)
        return list(found)

    def compared(self, function):
        """The codes that a function compares with a text it is given."""
        if function in BY_LETTER:
            return BY_LETTER[function]
        found = {}
        for call in self.flow().run(function).calls:
            for at in call.args[:2]:
                if at and at & 1 << 30 == 0 and at > uitables.MODULES and self.fixed.read(at, 1) in (b"*", b"#"):
                    found.setdefault(uitables.text(self.fixed, at))
        return tuple(found)

    # rows

    def window_rows(self, openers):
        """openers: a window's table -> the functions that open it; the last
        rows are those of the windows that code makes, by openers[None]: the
        function that makes them -> [(id, function)]."""
        found = []
        for at, window in sorted({**self.windows, **self.added}.items()):
            by = sorted(openers.get(at, ()))
            opens = [w for w in (self.opens(window.function) if window.function else ()) if w != window.id]
            others = [c for c in window.controls if c.tag.tag not in (uitables.MENU, uitables.MENU_PLACED)]
            found.append(WindowRow(
                uitables.label(window.id if window.id is not None else ADDED[at]), f"0x{at:08x}",
                hexes([window.function] if window.function else ()), text_number(window.title),
                *map(text_number, window.softkeys or (None,) * 3), labels(window.menus),
                " ".join(f"{c.kind:x}={uitables.label(c.id)}" for c in others), hexes(by), labels(sorted(opens)), ""))
        for maker, made in sorted(openers.get(None, {}).items()):
            for ident, function in made:
                opens = self.opens(function & ~1) if function else ()
                group = [g for g, f in BY_CODE.items() if function and f == function & ~1]
                found.append(WindowRow("" if ident is None else uitables.label(ident), "",
                                       hexes([function & ~1] if function else ()), "", "", "", "", labels(group), "",
                                       f"0x{maker:08x}", labels(sorted(w for w in opens if w != ident)), ""))
        return with_reach(found)

    def group_windows(self):
        """group -> the functions of the windows that show it, through the
        items that open another."""
        found = collections.defaultdict(set)
        for window in self.windows.values():
            for group in window.menus:
                found[group].add(window.function)
        for group, function in BY_CODE.items():
            found[group].add(function)
        todo = list(found)
        while todo:
            group = todo.pop()
            for item in self.items[group]:
                if item.group and not found[group] <= found[item.group]:
                    found[item.group] |= found[group]
                    todo.append(item.group)
        return found

    def item_rows(self, windows=None, groups=None):
        """The rows of some groups, or of all."""
        windows, found = windows or self.group_windows(), []
        for group in sorted(self.groups) if groups is None else groups:
            functions = sorted(windows.get(group, ()))
            # what a window does for an item that isn't there it does for all
            common = {f: {(c.site, c.target, c.args) for c in self.choice(f, group, 0x3ffff)[1]} for f in functions}
            for item in self.items[group]:
                told, calls = {}, {}
                for function in functions:
                    who, after = self.choice(function, group, item.id)
                    told.update(dict.fromkeys(who))
                    calls.update(dict.fromkeys(c for c in after if (c.site, c.target, c.args) not in common[function]))
                own = [c.target for c in calls if c.function in told and c.target not in OPENERS and c.target not in told
                       and c.target not in NEVER and (c.target in self.listed or self.module.get(c.target) not in PLUMBING)]
                opens = self.opened(calls)
                note = "" if functions else "no window shows the group"
                if functions and not told:
                    note = "the window doesn't ask for the item"
                elif functions and not (opens or own or item.group):
                    note = "handled in place"
                found.append(ItemRow(
                    uitables.label(group), uitables.label(item.id), str(self.groups[group].style), text_number(item.text),
                    *map(text_number, (item.left, item.middle, item.right, item.icon)),
                    uitables.label(item.group) if item.group else "", hexes(functions), hexes(sorted(told)),
                    labels(sorted(opens)), hexes(sorted(set(own))), note))
        return found

    def line_rows(self, fillers):
        """fillers: the functions that add lines to a list by code."""
        found = []

        def add(control, line, text, function, shown, made_by):
            found.append(LineRow(uitables.label(control), str(line), text_number(text), f"0x{function:08x}", shown, made_by,
                                 labels(sorted(self.opens(function)))))
        for at, lines in self.lines.items():
            for i, line in enumerate(lines):
                add(LINES[at][1], i, line.text, line.function & ~1, f"0x{line.shown & ~1:08x}", f"0x{at:08x}")
        for i, line in enumerate(self.shortcuts):
            add(SHORTCUT_LIST, i, line.text, line.function & ~1, "", f"0x{SHORTCUTS:08x}")
        for function in sorted(fillers):
            for i, (control, text, target) in enumerate(self.list_lines(function)):
                add(control, i, text, target, "", f"0x{function:08x}")
        return found

    def code_rows(self):
        found, first = [], {}
        for code in self.codes:
            runs = first.setdefault(code.number, code.function)
            found.append(CodeRow(uitables.text(self.memory, code.text), "code", str(code.number), str(code.kind),
                                 f"0x{runs & ~1:08x}", labels(sorted(self.opens(runs & ~1))), ""))
        seen = {row.code for row in found}
        for code in self.languages:
            text = uitables.text(self.memory, code.text)
            note = "another code comes first" if text in seen else "" if code.language in LANGUAGES else "no language of this phone"
            seen.add(text)
            found.append(CodeRow(text, "language", str(code.language), "", f"0x{LANGUAGE_RUN:08x}", "", note))
        for compares, runs in COMPARED:
            for text in self.compared(compares):
                note = (BEGINS if compares == CODE_BEGINS else "") + f"compared by 0x{compares:08x}" + (
                    "; another code comes first" if text in seen else "")
                found.append(CodeRow(text, "compared", "", "", f"0x{runs or compares:08x}",
                                     labels(sorted(self.opens(runs))) if runs else "", note))
        return found

    # writing back

    def round_trips(self):
        """kind -> [(address, whether pack() gives back the bytes there)]"""
        found = collections.defaultdict(list)

        def add(kind, records):
            raw = b"".join(r.pack() for r in records)
            found[kind].append((records[0].address, bool(records) and raw == self.memory.read(records[0].address, len(raw))))
        add("dial codes", self.codes)
        add("dial codes", self.languages)
        for window in (*self.windows.values(), *self.added.values()):
            add("windows", [window])
        for _, at, count in uitables.TAG_TABLES:
            add("window tags", uitables.TagHandler.table(self.memory, at, count))
        for module in GROUPS:
            groups = [g for ident, g in sorted(self.groups.items()) if ident >> 16 == module]
            add("menu groups", groups)
        for items in {g.items_address: self.items[ident] for ident, g in self.groups.items()}.values():
            add("menu items", items)
        for lines in self.lines.values():
            add("lists", lines)
        add("lists", self.shortcuts)
        for record in self.classes.values():
            add("applets", [record])
            add("applets", uitables.AppletClass.table(self.memory, record.records, record.count))
        for table in self.theme():
            add("theme", table)
        return found

    def theme(self):
        """The tables of the looks of lists, each a list of records."""
        memory = self.memory
        pairs = uitables.LayoutPair.table(memory, *LAYOUTS)
        layouts = sorted({at for pair in pairs for at in (pair.normal, pair.chosen)})
        return [[uitables.Numbers.read(memory, COLOURS[0], "I", COLOURS[1])],
                uitables.ItemStyle.table(memory, *STYLES),
                [uitables.Numbers.read(memory, STYLE_FLAGS[0], "I", STYLE_FLAGS[1])],
                pairs, *([uitables.ItemLayout.read(memory, at)] for at in layouts),
                [uitables.Numbers.read(memory, LIST_COLOURS[0], "H", LIST_COLOURS[1])],
                [uitables.Numbers.read(memory, LIST_FONTS[0], "B", LIST_FONTS[1])]]


def with_reach(rows):
    """The rows with what keeps a window from being seen: no code opens it, or
    only the functions of windows that nothing opens."""
    shut = {row.table for row in rows if row.table and not row.opened_by}
    while True:
        alive = {row.function for row in rows if row.table not in shut or not row.table}
        behind = {row.function for row in rows if row.table in shut} - alive
        more = {row.table for row in rows if row.table and row.table not in shut and set(row.opened_by.split()) <= behind}
        if not more:
            break
        shut |= more
    return [row._replace(reached="nothing opens it" if not row.opened_by else "only a window that nothing opens does")
            if row.table in shut and row.table else row for row in rows]


# measuring with the build that make tracks keeps

def searched(functions, parts, rows):
    """What some functions do with the tables of windows and with lists:
    (function, tables handed on, tables made, windows made by code, lines)."""
    firmware = Firmware(parts, rows)
    tables = frozenset({*firmware.windows, *firmware.added})
    return [(f, *firmware.makes(f, tables), firmware.made(f), firmware.list_lines(f)) for f in functions]


def search(parts, rows):
    """(openers, fillers) as window_rows() and line_rows() take them, from
    every function of the build that make tracks keeps."""
    import below_l2
    import tracks
    text = below_l2.newest()
    if not text:
        raise SystemExit("no build is kept: run make tracks first")
    known = {int(r.address, 16) for r in rows if ":" not in r.address and r.kind == "thumb"}
    functions = sorted({f for f in {*tracks.parse_stats(text).bodies, *known} if 0x04000000 <= f < 0x08500000})
    handed, made, code, fillers = (collections.defaultdict(set) for _ in range(4))
    jobs = max(1, (os.cpu_count() or 2) // 2)
    with concurrent.futures.ProcessPoolExecutor(jobs) as pool:
        parts_of = [functions[i::8 * jobs] for i in range(8 * jobs)]
        for part in pool.map(searched, parts_of, [parts] * len(parts_of), [rows] * len(parts_of)):
            for function, given, seen, windows, lines in part:
                for at in given:
                    handed[at].add(function)
                for at in seen:
                    made[at].add(function)
                if windows:
                    code[function] = windows
                if lines:
                    fillers[function] = lines
    openers = {at: handed.get(at) or by for at, by in made.items()}
    return {**openers, None: dict(code)}, set(fillers)


def known_openers(ui):
    """The same as search() from docs/interface/, without looking for more."""
    openers, code = collections.defaultdict(set), collections.defaultdict(list)
    for row in ui.tables["windows.csv"]:
        by = [int(a, 16) for a in row.opened_by.split()]
        if row.table:
            openers[int(row.table, 16)].update(by)
        else:
            code[by[0]].append((number(row.window) if row.window else None, int(row.function, 16) | 1 if row.function else None))
    fillers = {int(row.made_by, 16) for row in ui.tables["lists.csv"]} - {*LINES, SHORTCUTS}
    return {**openers, None: dict(code)}, fillers


def look(functions, parts, rows):
    firmware = Firmware(parts, rows)
    return {function: firmware.opens(function) for function in functions}


def look_ahead(firmware, parts, rows):
    """What the windows' functions open, found side by side: most of the work."""
    functions = sorted({w.function for w in firmware.windows.values()})
    jobs = max(1, min(6, (os.cpu_count() or 2) // 2))
    with concurrent.futures.ProcessPoolExecutor(jobs) as pool:
        # neighbours call the same functions, which a process follows once
        size = -(-len(functions) // jobs)
        some = [functions[i:i + size] for i in range(0, len(functions), size)]
        for found in pool.map(look, some, [parts] * len(some), [rows] * len(some)):
            firmware.looked.update(found)


def measure(firmware, openers, fillers):
    return {"windows.csv": firmware.window_rows(openers), "menus.csv": firmware.item_rows(),
            "lists.csv": firmware.line_rows(fillers), "dial-codes.csv": firmware.code_rows()}


# checking

HANDLERS = {"windows.csv": ("function", "opened_by"), "menus.csv": ("windows", "told_by", "calls"),
            "lists.csv": ("function", "shown", "made_by"), "dial-codes.csv": ("function",)}


def without_name(tables, names, tables_too=True):
    """The functions, and the windows' tables, that have no name in the ledger."""
    found = {}
    for file, fields in HANDLERS.items():
        for row in tables[file]:
            for field in fields:
                for address in getattr(row, field).split():
                    if int(address, 16) not in names:
                        found.setdefault(address, f"{file}: {address} has no name in the ledger")
            if tables_too and file == "windows.csv" and row.table and int(row.table, 16) not in names:
                found.setdefault(row.table, f"{file}: the table at {row.table} has no name in the ledger")
    return list(found.values())


def differences(kept, measured):
    found = []
    for file, rows in measured.items():
        have = kept[file]
        if have != rows:
            gone = [row for row in have if row not in set(rows)]
            new = [row for row in rows if row not in set(have)]
            found.append(f"{file}: {len(gone)} rows aren't what the firmware has, {len(new)} are missing"
                         + "".join(f"\n  {mark} {','.join(row)}" for mark, some in (("-", gone), ("+", new)) for row in some[:3]))
    return found


def wrong_openers(firmware, openers):
    """The functions of the table of windows that don't open what it says."""
    tables, found = frozenset({*firmware.windows, *firmware.added}), []
    by = collections.defaultdict(set)
    for at, functions in openers.items():
        if at is not None:
            for function in functions:
                by[function].add(at)
    for function, wanted in sorted(by.items()):
        handed, made = firmware.makes(function, tables)
        found += [f"0x{function:08x} doesn't open the window at 0x{at:08x}" for at in sorted(wanted - handed - made)]
    for function, windows in openers[None].items():
        if sorted(firmware.made(function), key=str) != sorted(windows, key=str):
            found.append(f"0x{function:08x} doesn't make the windows that docs/interface/windows.csv says")
    return found


def wrong_places(firmware):
    """What the code registers but this file doesn't name, or the other way
    round, and the tags whose function makes another control than CONTROLS says."""
    wanted = {(REGISTER_GROUPS, *pair) for pair in GROUPS.items()} | {(REGISTER_CLASSES, *pair) for pair in CLASSES.items()}
    calls = {(c.target, *c.args[:2]) for f in REGISTERS for c in firmware.flow().run(f).calls
             if c.target in (REGISTER_GROUPS, REGISTER_CLASSES)}
    found = [f"0x{target:08x} is given the module 0x{module or 0:02x} with 0x{at or 0:08x} " + where
             for some, where in ((calls - wanted, "only by the code"), (wanted - calls, "only by tools/interface.py"))
             for target, module, at in sorted(some, key=str)]
    for first, at, count in uitables.TAG_TABLES:
        for i, handler in enumerate(uitables.TagHandler.table(firmware.memory, at, count)):
            if handler.function:
                kind = control_of(firmware, handler.function & ~1)
                if kind != uitables.CONTROLS.get(first + i, (PARTS.get(first + i),))[0]:
                    found.append(f"the tag 0x{first + i:x} makes a control 0x{kind or 0:x}")
    return found


CONTROL_CREATE = 0x04028ad0     # takes a record whose second word is the type
PARTS = {0xf01d: 0x3f7, 0xf01f: 0x3f9, 0xe003: 0x3f9, 0xf021: 0x3fa}    # the status bar, the title and a tip, without an id


def control_of(firmware, function):
    """The type of the control that a tag's function makes, or None."""
    flow, kinds = firmware.flow(), []

    def note(regs, memory):
        kinds.append(flow.load(memory, regs[0] + 4, 4) if regs[0] else None)
        flow.forget(regs, memory)
    flow.models[CONTROL_CREATE] = note
    flow.run(function)
    return kinds[0] if kinds else None


def makers(firmware):
    """The functions that docs/interface/ doesn't list: of the windows' tags, and of the applets."""
    memory = firmware.memory
    return ([h.function & ~1 for _, at, n in uitables.TAG_TABLES for h in uitables.TagHandler.table(memory, at, n) if h.function],
            [c.function & ~1 for r in firmware.classes.values() for c in uitables.AppletClass.table(memory, r.records, r.count)])


def count(firmware, tables, names):
    """The lines of the counts: kind, tables, entries, entries with a function, of them named, round trips."""
    trips = firmware.round_trips()
    windows = [row for row in tables["windows.csv"] if row.table]
    coded = [row for row in tables["windows.csv"] if not row.table]
    lines, items = tables["lists.csv"], tables["menus.csv"]
    fixed = [row for row in lines if int(row.made_by, 16) in {*LINES, SHORTCUTS}]

    def named(rows, field):
        some = [row for row in rows if getattr(row, field)]
        return len(some), sum(all(int(a, 16) in names for a in getattr(row, field).split()) for row in some)
    tags, classes = makers(firmware)

    def trip(kind):
        some = trips[kind]
        return f"{sum(ok for _, ok in some)} of {len(some)}"
    theme = firmware.theme()
    entries = sum(len(t[0].values) if isinstance(t[0], uitables.Numbers) else len(t) for t in theme)
    return [["", "tables", "entries", "with a function", "named", "round trips"],
            ["dial codes", 2, len(firmware.codes) + len(firmware.languages),
             *named([r for r in tables["dial-codes.csv"] if r.kind != "compared"], "function"), trip("dial codes")],
            ["window tags", len(uitables.TAG_TABLES), len(tags), len(tags), sum(f in names for f in tags), trip("window tags")],
            ["windows", len(windows), len(windows), *named(windows, "function"), trip("windows")],
            ["menu groups", len(GROUPS), len(firmware.groups), "", "", trip("menu groups")],
            ["menu items", len({g.items_address for g in firmware.groups.values()}), len(items),
             *named(items, "told_by"), trip("menu items")],
            ["lists", len(LINES) + 1, len(fixed), *named(fixed, "function"), trip("lists")],
            ["applets", 2 * len(CLASSES), len(classes), len(classes), sum(f in names for f in classes), trip("applets")],
            ["theme", len(theme), entries, "", "", trip("theme")],
            ["windows made by code", "", len(coded), *named(coded, "function"), ""],
            ["list lines added by code", "", len(lines) - len(fixed),
             *named([row for row in lines if row not in set(fixed)], "function"), ""],
            ["dial codes in code", "", sum(r.kind == "compared" for r in tables["dial-codes.csv"]),
             *named([r for r in tables["dial-codes.csv"] if r.kind == "compared"], "function"), ""]]


def show(ui, ident):
    """What is known of a window, in lines."""
    def name(addresses):
        return ", ".join(ui.names.get(int(a, 16), a) for a in addresses.split()) or "-"
    lines = []
    for row in ui.windows.get(ident, ()):
        lines += [f"window {row.window}: {name(row.function)}" + (f" ({row.reached})" if row.reached else ""),
                  f"  table {row.table or '-'}; title {row.title or '-'}; soft keys {row.left or '-'}, {row.middle or '-'}, {row.right or '-'}",
                  f"  opened by {name(row.opened_by)}", f"  its function opens {row.opens or '-'}; controls {row.controls or '-'}"]
        for group in row.menus.split():
            for item in ui.items[number(group)]:
                leads = [f"menu {item.submenu}"] * bool(item.submenu) + [f"window {w}" for w in item.opens.split()] + \
                    [ui.names.get(int(a, 16), a) for a in item.calls.split()]
                lines.append(f"  {group} {item.item} text {item.text or '-'}: {', '.join(leads) or item.note or '-'}")
        for control in row.controls.split():
            for line in ui.lines.get(number(control.partition("=")[2]), ()):
                lines.append(f"  line {line.line} text {line.text or '-'}: {name(line.function)}")
    return lines or [f"no window {uitables.label(ident)}"]


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("command", choices=("check", "counts", "write", "window"))
    p.add_argument("ids", nargs="*", metavar="ID")
    args = p.parse_args()
    rows = ledger.load()
    names = {int(r.address, 16): r.name for r in rows if r.name and ":" not in r.address}
    if args.command == "window":
        ui = load(rows=rows)
        print("\n".join(line for text in args.ids for line in show(ui, number(text))))
        return
    parts = segments.load(options.default_dump())
    if args.command == "write":
        firmware = Firmware(parts, rows)
        look_ahead(firmware, parts, rows)
        tables = measure(firmware, *search(parts, rows))
        FOLDER.mkdir(exist_ok=True)
        for file, kind in FILES.items():
            (FOLDER / file).write_text(render(kind, tables[file]), encoding="utf-8")
        print(f"{', '.join(f'{len(tables[file])} rows in {file}' for file in FILES)}")
        print("\n".join(without_name(tables, names)))
        return
    ui = load(rows=rows)
    firmware = Firmware(parts, rows, {int(a, 16) for row in ui.tables["menus.csv"] for a in row.calls.split()})
    if args.command == "check":
        openers, fillers = known_openers(ui)
        look_ahead(firmware, parts, rows)
        found = wrong_openers(firmware, openers) + wrong_places(firmware)
        found += differences(ui.tables, measure(firmware, openers, fillers)) + without_name(ui.tables, names)
        found += [f"0x{f:08x}, of a tag or an applet, has no name in the ledger" for some in makers(firmware) for f in some if f not in names]
        found += [f"{kind}: the bytes at 0x{at:08x} don't come back" for kind, trips in firmware.round_trips().items()
                  for at, ok in trips if not ok]
        ledger.stop_on(found and [*found, "tools/interface.py write makes docs/interface/ again"])
        print("docs/interface/ is what the firmware has, and every handler has a name")
    import tracks
    head, *lines = count(firmware, ui.tables, names)
    print("\n".join(tracks.table(head, lines)))


if __name__ == "__main__":
    main()
