#!/usr/bin/env python3
"""Tests of the tables of the interface (tools/uitables.py, uiflow.py,
interface.py, uirun.py, uiwindow.py). They need no dump: the tables and the code here are
made up, and docs/interface/ is only compared with the ledger.

usage: .venv/bin/python -I tests/test_interface.py   (make unit)
"""
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import interface  # noqa: E402
import tracks  # noqa: E402
import uiflow  # noqa: E402
import uirun  # noqa: E402
import uitables as t  # noqa: E402
import uiwindow  # noqa: E402
from uiflow import Chosen, Flow, Memory  # noqa: E402

RES = 1 << 30                   # what a text's or a picture's number has set
BASE = 0x50000000               # where nothing of the phone is
F, G = BASE + 0x1000, BASE + 0x2000     # functions that are only called
PUSH, POP, RETURN = 0xb510, 0xbd10, 0x4770      # push {r4, lr}; pop {r4, pc}; bx lr


def words(*values):
    return struct.pack(f"<{len(values)}I", *values)


def bl(at, to, arm=False):
    """A call from at; one of ARM code if arm."""
    away = to - ((at + 4) & ~3 if arm else at + 4) & 0x7fffff
    return struct.pack("<2H", 0xf000 | away >> 12, (0xe800 if arm else 0xf800) | away >> 1 & 0x7ff)


def code(at, *parts):
    """Halfwords, bytes as they are, and a call for (function,) or (function, arm)."""
    out = b""
    for part in parts:
        out += struct.pack("<H", part) if isinstance(part, int) else part if isinstance(part, bytes) else bl(at + len(out), *part)
    return at, out


def run(*parts, args=(), more=(), **options):
    flow = Flow(Memory([code(BASE, *parts), *more]), **options)
    return flow.run(BASE, args)


def called(found, function):
    return [call.args[0] for call in found.calls if call.target == function]


class Records(unittest.TestCase):
    """uitables: what is read, and that pack() gives it back."""

    def back(self, kind, raw, *args):
        record = kind.read(Memory([(BASE, raw)]), BASE, *args)
        self.assertEqual(record.pack(), raw)
        self.assertRaises(ValueError, kind.read, Memory([(BASE, raw[:-1])]), BASE, *args)
        return record

    def test_words(self):
        """Every record of words, each field with another number."""
        for kind, size in ((t.DialCode, 4), (t.LanguageCode, 2), (t.TagHandler, 2), (t.MenuItem, 10), (t.AppletClasses, 2),
                           (t.AppletClass, 4), (t.LayoutPair, 2), (t.ListLine, 5), (t.Shortcut, 2)):
            with self.subTest(kind.__name__):
                record = self.back(kind, words(*range(1, size + 1)))
                self.assertEqual([getattr(record, name) for name in record.__dataclass_fields__], [BASE, *range(1, size + 1)])

    def test_item(self):
        text, group = RES | 0x0b << 16 | 0x42, 0x26 << 16 | 4
        item = self.back(t.MenuItem, words(3, 0, RES | 7, t.NOTHING, RES | 8, text, 0, 0, 0, group))
        self.assertEqual((item.id, item.left, item.right, item.text, item.group), (3, RES | 7, RES | 8, text, group))

    def test_group(self):
        own = RES | 0x0b << 16
        group = self.back(t.MenuGroup, words(BASE, 3, own | 1, RES, own, RES | 2) + struct.pack("<2H", 7, 9))
        self.assertEqual((group.style, group.count, group.half_1a), (3, 7, 9))
        self.assertTrue(group.valid(0x0b))
        self.assertFalse(group.valid(0x0c))         # a picture of another module

    def test_style_and_layout(self):
        style = self.back(t.ItemStyle, words(*range(12)) + struct.pack("<IhhII", 5, 1, -1, 0, 0))
        self.assertEqual((style.kinds, style.flags), (tuple(range(6)), tuple(range(6, 12))))
        self.assertEqual((style.layout, style.main, style.second), (5, 1, -1))
        layout = self.back(t.ItemLayout, struct.pack("<33h", 20, *range(-4, 28)))
        self.assertEqual((layout.height, len(layout.places), layout.places[1]), (20, 8, (0, 1, 2, 3)))

    def test_numbers(self):
        self.assertEqual(self.back(t.Numbers, struct.pack("<3H", 1, 2, 0xffff), "H", 3).values, (1, 2, 0xffff))

    def test_table(self):
        found = t.Shortcut.table(Memory([(BASE, words(1, 2, 3, 4))]), BASE, 2)
        self.assertEqual([(s.address, s.text) for s in found], [(BASE, 1), (BASE + 8, 3)])

    def test_lines_end(self):
        line = words(F | 1, 0, RES | 5, 0, G | 1)
        found = t.read_lines(Memory([(BASE, line * 2 + words(0xff) + line)]), BASE)
        self.assertEqual(b"".join(r.pack() for r in found), line * 2)
        self.assertEqual(t.read_lines(Memory([(BASE, words(0xff))]), BASE), [])
        self.assertRaises(ValueError, t.read_lines, Memory([(BASE, line)]), BASE)       # no end

    def test_text(self):
        memory = Memory([(BASE, b"*#0#\0x")])
        self.assertEqual(t.text(memory, BASE), "*#0#")
        self.assertEqual(t.text(memory, BASE + 4), "")
        self.assertRaises(ValueError, t.text, memory, BASE + 5)

    def test_label(self):
        for value, text in ((0x51, "0051"), (0x26 << 16 | 1, "26:0001"), (0x100000f, "100:000f")):
            self.assertEqual(t.label(value), text)
            self.assertEqual(interface.number(text), value)
        self.assertEqual(interface.number("0x51"), 0x51)


class Groups(unittest.TestCase):
    ITEMS = BASE + 0x100

    def group(self, count=1, title=RES | 1, items=ITEMS):
        return words(items, 3, title, RES, RES, RES) + struct.pack("<2H", count, 0)

    def read(self, table):
        return t.read_groups(Memory([(BASE, table), (self.ITEMS, bytes(80))]), BASE, 2)

    def test_table(self):
        """Empty records before the first count as places; the first that can't be a group ends it."""
        found, empty = self.read(bytes(28) + self.group() + self.group(2) + self.group(0) + self.group())
        self.assertEqual((list(found), empty), ([1, 2], 1))
        self.assertEqual(len(found[2].items(Memory([(self.ITEMS, bytes(80))]))), 2)

    def test_ends(self):
        for bad in (self.group(title=5), self.group(items=BASE + 0x9000), self.group(3), bytes(28)):
            with self.subTest(bad.hex()):
                self.assertEqual(list(self.read(self.group() + bad + self.group())[0]), [0])


COUNTS = {t.FUNCTION: 1, t.WINDOW_ID: 1, t.TITLE: 1, t.SOFTKEYS: 3, t.MENU: 2, t.MENU_PLACED: 4, 0xe006: 6}


class Windows(unittest.TestCase):
    STREAM = words(t.TITLE, RES | 9, t.WINDOW_ID, 0x51, t.FUNCTION, F | 1, t.SOFTKEYS, 1, 2, 3, t.MENU, 0x0b << 16 | 1, 0x77,
                   0xe006, 0, 1, 2, 3, 0, 0x88, t.END)

    def read(self, raw):
        return t.Window.read(Memory([(BASE, raw)]), BASE, COUNTS)

    def test_fields(self):
        window = self.read(self.STREAM + words(0xf001))
        self.assertEqual(window.pack(), self.STREAM)
        self.assertEqual((window.id, window.function, window.title, window.softkeys, window.menus),
                         (0x51, F, RES | 9, (1, 2, 3), (0x0b << 16 | 1,)))
        self.assertEqual([(c.kind, c.id) for c in window.controls], [(0x3eb, 0x77), (0x3e9, 0x88)])

    def test_old_end_comes_back(self):
        raw = words(t.WINDOW_ID, 1, t.END_OLD)
        self.assertEqual(self.read(raw).pack(), raw)

    def test_absent(self):
        window = self.read(words(t.END))
        self.assertEqual((window.id, window.function, window.title, window.softkeys, window.menus, window.controls),
                         (None, None, None, None, (), ()))

    def test_wrong(self):
        self.assertRaisesRegex(ValueError, "no tag 0xf0ff", self.read, words(0xf0ff, 0, t.END))
        self.assertRaisesRegex(ValueError, "no 1 words", self.read, words(t.WINDOW_ID, 1))
        self.assertRaisesRegex(ValueError, "no end", self.read, words(t.WINDOW_ID, 1) * 256)

    def test_find(self):
        """Only streams with an id and with a function, and none that begins inside another."""
        no_function = words(t.WINDOW_ID, 4, t.END)
        no_code = words(t.WINDOW_ID, 4, t.FUNCTION, 8, t.END)
        raw = words(7) + self.STREAM + no_function + no_code + self.STREAM
        found = t.find_windows(Memory([(BASE, raw)]), [(BASE, BASE + len(raw) - 4)], COUNTS, lambda pointer: pointer == F | 1)
        second = 4 + len(self.STREAM + no_function + no_code)
        self.assertEqual(list(found), [BASE + 4, BASE + second])


class FlowTest(unittest.TestCase):
    """uiflow: paths of small programs."""

    def test_sums(self):
        """What the code says is known: a small number, a shift, a literal, the stack."""
        found = run(PUSH, 0x2003, 0x0200, 0x3004, (F,),             # movs r0, #3; lsls r0, #8; adds r0, #4
                    0x4803, 0x9000, 0x9900, 0x0008, (F,), POP,      # ldr r0, [pc, #12]; str, ldr by sp; movs r0, r1
                    0, words(0x12345678))
        self.assertEqual(called(found, F), [0x304, 0x12345678])
        self.assertEqual(found.returned, (None,))

    def test_known_branch(self):
        """One way if both values are known."""
        found = run(PUSH, 0x2801, 0xd002, 0x2005, (F,), (G,), POP, args=(1,))      # cmp r0, #1; beq to the second call
        self.assertEqual((called(found, F), called(found, G)), ([], [1]))

    def test_unknown_branch(self):
        """Both ways if not, and an equal one says what the value is."""
        found = run(PUSH, 0x2801, 0xd002, (F,), POP, (G,), POP)     # cmp r0, #1; beq to the second call
        self.assertEqual((called(found, F), called(found, G)), ([None], [1]))

    def test_call_between(self):
        """A compare says nothing after a call."""
        found = run(PUSH, 0x2801, (F,), 0xd000, POP, (G,), POP, args=(2,))      # cmp r0, #1; f; beq to the second call
        self.assertEqual(called(found, G), [None])

    def test_two_values_meet(self):
        """Two compares that jump to one place: it is followed with each value."""
        found = run(PUSH, 0x2805, 0xd002, 0x2806, 0xd000, POP, (F,), POP)       # cmp #5; beq; cmp #6; beq to the call
        self.assertEqual(sorted(called(found, F)), [5, 6])

    def test_loop(self):
        """A long loop ends: what changes in it becomes unknown."""
        found = run(PUSH, 0x2400, 0x3401, 0x0020, (F,), 0x2cc8, 0xd1f9, 0x0020, (G,), POP, steps=200)
        # movs r4, #0; r4 += 1; f(r4); until r4 == 200; g(r4)
        self.assertEqual(called(found, F), [1, 2, 3, 4, 5, None])
        self.assertEqual(called(found, G), [200])

    def test_out_of_steps(self):
        """What a function returns is unknown if not all of its paths were followed."""
        parts = 0x2007, RETURN
        self.assertEqual(run(*parts).returned, (7,))
        self.assertIn(None, run(*parts, steps=1).returned)

    def switch(self, *parts, **options):
        """A call of the switch helper through a veneer, with the cases 0, 1 and any other."""
        veneer = BASE + 0x100, words(uiflow.VENEER, tracks.SWITCH8)
        return run(PUSH, *parts, (BASE + 0x100, True), bytes([2, 2, 5, 8]),
                   0x2001, (F,), 0x2002, (F,), 0x2003, (F,), POP, more=[veneer], **options)

    def test_switch(self):
        # each case goes on into the next one
        self.assertEqual(called(self.switch(0x2301), F), [2, 3])
        self.assertEqual(called(self.switch(0x2309), F), [3])
        self.assertEqual(sorted(called(self.switch(0x0000), F)), [1, 2, 3])        # r3 unknown

    def test_veneer(self):
        veneer = BASE + 0x100, words(uiflow.VENEER, G | 1)
        self.assertEqual(called(run(PUSH, 0x2004, (BASE + 0x100, True), POP, more=[veneer]), G), [4])

    def test_chosen(self):
        """What comes after the compare of the choice is told apart, what comes before isn't."""
        found = run(PUSH, (F,), 0x2c02, 0xd101, (G,), POP, args=(1,))       # r4 is no choice
        self.assertEqual((found.told, [c.after for c in found.calls]), ((), [False, False]))
        found = run(PUSH, 0x0004, (F,), 0x2c02, 0xd101, (G,), POP, args=(Chosen(2),))       # movs r4, r0; f; cmp r4, #2; bne
        self.assertEqual(found.told, (BASE,))
        self.assertEqual([(c.target, c.after) for c in found.calls], [(F, False), (G, True)])
        self.assertEqual(called(run(PUSH, 0x0004, 0x2c02, 0xd101, (G,), POP, args=(Chosen(3),)), G), [])

    def test_follow(self):
        """A function that is looked into: its calls and what it returns."""
        inner = code(F, PUSH, (G,), 0x2009, POP)
        parts = PUSH, (F,), (G + 0x100,), POP
        self.assertEqual(called(run(*parts, more=[inner]), G), [])
        found = run(*parts, more=[inner], follow=lambda call, depth: call.target == F)
        self.assertEqual((called(found, G), called(found, G + 0x100)), ([None], [9]))

    def test_function_that_calls_itself(self):
        found = run(PUSH, (BASE,), 0x2005, POP, follow=lambda call, depth: depth < 3)
        self.assertEqual((called(found, BASE), found.returned), ([None], (5,)))

    def test_never_returns(self):
        found = run(PUSH, (F,), (G,), POP, models={F: lambda regs, memory: NotImplemented})
        self.assertEqual([c.target for c in found.calls], [F])

    def test_watch(self):
        self.assertEqual(run(0x4800, RETURN, words(0x1234), watch=frozenset({0x1234, 0x5678})).made, (0x1234,))

    def test_memory(self):
        memory = Memory([(BASE, b"\1\2\3\4\5"), (BASE + 8, b"\6")])
        self.assertEqual((memory.half(BASE), memory.word(BASE)), (0x0201, int.from_bytes(b"\1\2\3\4", "little")))
        self.assertEqual((memory.word(BASE + 4), memory.read(BASE + 8, 1), memory.half(BASE + 8)), (None, b"\6", None))


WINDOW = interface.CHOICE + 0x202       # a window's function near the one that says where a menu is
OPEN = next(f for f, place in interface.OPENERS.items() if place == 0 and f > WINDOW)
TABLE = 7                               # where a window's table is, as the code has it


class Leads(unittest.TestCase):
    """interface.Firmware: where the items of a menu lead."""

    def firmware(self, *parts):
        firmware = interface.Firmware.__new__(interface.Firmware)
        firmware.fixed = Memory([code(WINDOW, *parts)])
        tag = t.Tag
        firmware.windows = {TABLE: t.Window(TABLE, (tag(t.WINDOW_ID, (0x51,)),), t.END),
                            8: t.Window(8, (tag(t.FUNCTION, (WINDOW | 1,)), tag(t.MENU, (1, 0x77))), t.END)}
        firmware.asked, firmware.module, firmware.listed = {}, {}, set()

        def item(ident, group=0):
            return t.MenuItem(0, ident, 0, 0, 0, 0, RES | ident, 0, 0, 0, group)
        firmware.groups = dict.fromkeys((1, 2, 3), SimpleNamespace(style=3))
        firmware.items = {1: [item(2), item(3), item(4, 2)], 2: [item(5)], 3: [item(6)], **dict.fromkeys(interface.BY_CODE, ())}
        return firmware

    # asks with two places of the stack, and opens a window for the item 2
    ASKS = (PUSH, 0xb082, 0xa900, 0xaa01, (interface.CHOICE,), 0x9801, 0x2802, 0xd102, 0x2000 | TABLE, (OPEN,), 0xb002, POP)

    def test_choice(self):
        firmware = self.firmware(*self.ASKS)
        told, calls = firmware.choice(WINDOW, 1, 2)
        self.assertEqual((told, firmware.opened(calls)), ((WINDOW,), (0x51,)))
        self.assertEqual(firmware.choice(WINDOW, 1, 3), ((WINDOW,), ()))

    def test_rows(self):
        rows = {row.item: row for row in self.firmware(*self.ASKS).item_rows()}
        self.assertEqual({item: (row.opens, row.note) for item, row in rows.items()},
                         {"0002": ("0051", ""), "0003": ("", "handled in place"), "0004": ("", ""),
                          "0005": ("", "handled in place"), "0006": ("", "no window shows the group")})
        self.assertEqual((rows["0004"].submenu, rows["0002"].windows), ("0002", f"0x{WINDOW:08x}"))

    def test_window_that_does_not_ask(self):
        """What it does whatever the item is leads nowhere."""
        rows = self.firmware(PUSH, 0x2000 | TABLE, (OPEN,), POP).item_rows(groups=[1])
        self.assertEqual({(row.opens, row.told_by, row.note) for row in rows}, {("", "", "the window doesn't ask for the item")})


def window_row(table, function, opened_by):
    return interface.WindowRow("0001", table, function, *[""] * 6, opened_by, "", "")


class Catalogue(unittest.TestCase):
    def test_reach(self):
        """Nothing opens b; c is only opened by b's function; d by b's and a's."""
        rows = [window_row("a", "1", "9"), window_row("b", "2", ""), window_row("c", "3", "2"), window_row("d", "4", "1 2"),
                window_row("e", "5", "3"), window_row("", "6", "2")]
        self.assertEqual([row.reached for row in interface.with_reach(rows)],
                         ["", "nothing opens it", "only a window that nothing opens does", "",
                          "only a window that nothing opens does", ""])

    def test_function_of_two_windows(self):
        """One of them is opened, so what the function opens is too."""
        rows = [window_row("a", "1", "9"), window_row("b", "1", ""), window_row("c", "3", "1")]
        self.assertEqual([row.reached for row in interface.with_reach(rows)], ["", "nothing opens it", ""])

    def test_differences(self):
        kept, now = {"a.csv": [("1", "2"), ("3", "4")]}, {"a.csv": [("1", "2"), ("3", "5")]}
        self.assertEqual(interface.differences(kept, kept), [])
        self.assertEqual(interface.differences(kept, now),
                         ["a.csv: 1 rows aren't what the firmware has, 1 are missing\n  - 3,4\n  + 3,5"])

    def test_text_number(self):
        for value, text in ((None, ""), (t.NOTHING, ""), (RES, ""), (RES | 0x0b << 16 | 0x42, "0b:0042"), (RES | 0x38d, "038d")):
            self.assertEqual(interface.text_number(value), text)

    def test_other_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "interface"
            shutil.copytree(interface.FOLDER, folder)
            path = folder / "lists.csv"
            path.write_text(path.read_text(encoding="utf-8").replace("made_by", "made", 1), encoding="utf-8")
            self.assertRaisesRegex(SystemExit, "not the columns", interface.load, folder, [])


class Kept(unittest.TestCase):
    """docs/interface/ and the ledger."""

    @classmethod
    def setUpClass(cls):
        cls.ui = interface.load()

    def test_every_handler_has_a_name(self):
        self.assertEqual(interface.without_name(self.ui.tables, self.ui.names), [])

    def test_a_missing_name_is_found(self):
        function = self.ui.codes[0].function
        names = {at: name for at, name in self.ui.names.items() if at != int(function, 16)}
        self.assertEqual(len([line for line in interface.without_name(self.ui.tables, names) if function in line]), 1)

    def test_form(self):
        """As write leaves them."""
        for file, kind in interface.FILES.items():
            self.assertEqual((interface.FOLDER / file).read_text(encoding="utf-8"), interface.render(kind, self.ui.tables[file]))

    def test_ids(self):
        """Every window that something leads to, every menu and every submenu is there."""
        for row in (*self.ui.tables["windows.csv"], *self.ui.tables["menus.csv"], *self.ui.tables["lists.csv"], *self.ui.codes):
            for window in row.opens.split():
                self.assertIn(interface.number(window), self.ui.windows, row)
        for groups in ({row.menus for row in self.ui.tables["windows.csv"]}, {row.submenu for row in self.ui.tables["menus.csv"]}):
            for group in " ".join(groups).split():
                self.assertIn(interface.number(group), self.ui.items)

    def test_leads(self):
        """Through a window's own function, a submenu, and a list."""
        tables = {"windows.csv": [interface.WindowRow("0001", "", "", "", "", "", "", "0005", "3e9=0007", "", "0002", "")],
                  "menus.csv": [interface.ItemRow("0005", "0001", *[""] * 6, "0006", "", "", "0003", "", ""),
                                interface.ItemRow("0006", "0001", *[""] * 6, "0005", "", "", "0004", "", "")],
                  "lists.csv": [interface.LineRow("0007", "0", "", "", "", "", "0008")], "dial-codes.csv": []}
        ui = interface.Interface(tables)
        self.assertEqual((ui.leads(1), ui.leads(9)), ({2, 3, 4, 8}, set()))

    def test_show(self):
        ident = interface.number(next(row.window for row in self.ui.tables["windows.csv"] if row.menus and row.table))
        self.assertTrue(interface.show(self.ui, ident)[0].startswith(f"window {t.label(ident)}: "))
        self.assertEqual(interface.show(self.ui, 0xfffff), ["no window 0f:ffff"])


class Runs(unittest.TestCase):
    """uirun: what is asked of the emulator."""

    def test_codes(self):
        def row(text, kind="code", note=""):
            return interface.CodeRow(text, kind, "", "", "0x10", "", note)
        ui = SimpleNamespace(codes=[row("*#1#"), row("*#2"), row("*#1#", "language"), row("#PW#"), row("*#3#", "compared"),
                                    row("**4*", "compared", interface.BEGINS)])
        jobs = {job.name: [key for _, key in job.keys] for job in uirun.code_jobs(ui, ())}
        self.assertEqual(list(jobs), ["*#1#", "*#2", "*#3#", "**4*"])
        self.assertEqual([keys[-1] for keys in jobs.values()], ["#", "call", "call", "call"])
        self.assertEqual("".join(jobs["**4*"][:-1]), "**4*1234*1234*1234#")
        self.assertEqual([job.name for job in uirun.code_jobs(ui, ["*#2"])], ["*#2"])

    def test_items(self):
        """An item is chosen in the window that shows its group, also through another group."""
        window = interface.WindowRow("0001", "0x20", "0x30", "", "", "", "", "0005", "", "", "", "")
        opened = window._replace(window="0002", table="0x24", function="0x34", menus="")
        items = [interface.ItemRow("0005", "0001", *[""] * 6, "0006", "", "", "", "", ""),
                 interface.ItemRow("0006", "0003", *[""] * 6, "", "", "", "0002", "0x40", "")]
        ui = interface.Interface({"windows.csv": [window, opened], "menus.csv": items, "lists.csv": [], "dial-codes.csv": []})
        job, = uirun.item_jobs(ui, ())
        self.assertEqual((job.table, job.choice, sorted(job.expected)), (0x20, (6, 3), [0x34, 0x40]))
        self.assertEqual([job.table for job in uirun.window_jobs(ui, {2})], [0x24])


class OwnWindow(unittest.TestCase):
    """uiwindow: calls the firmware from Python, and compares the messages."""

    class Phone(uiwindow.Program):
        """Its registers and its stack, without a processor."""
        functions = {"add": F | 1, "many": G}

        def __init__(self):
            self.frames, self.scripts, self.regs, self.stack = [], [], {uiwindow.SP: 0x1000}, {}
            self.uc = SimpleNamespace(reg_write=self.regs.__setitem__, mem_write=self.stack.__setitem__)

        def reg(self, register):
            return self.regs.get(register, 0)

    def start(self, generator, kept):
        phone = self.Phone()
        phone.frames.append(uiwindow.Frame(generator, 0x1000, BASE, kept))
        phone.go_on(None)
        return phone

    def test_calls(self):
        """The arguments go into four registers and then onto the stack, which
        stays a multiple of 8; what the function returned goes to the generator."""
        got = []

        def window():
            got.append((yield "add", 1, -2))
            got.append((yield "many", 1, 2, 3, 4, 5, 6, 7))
            return 9
        phone = self.start(window(), None)
        self.assertEqual([phone.reg(r) for r in uiwindow.REGISTERS[:2]], [1, 0xfffffffe])
        self.assertEqual((phone.reg(uiwindow.PC), phone.reg(uiwindow.LR)), (F | 1, uirun.RECEIVE | 1))
        phone.go_on(30)
        self.assertEqual((phone.reg(uiwindow.SP), phone.stack[0x1000 - 16]), (0x1000 - 16, words(5, 6, 7)))
        phone.go_on(40)
        self.assertEqual((got, phone.frames), ([30, 40], []))
        self.assertEqual([phone.reg(r) for r in (uiwindow.REGISTERS[0], uiwindow.PC, uiwindow.SP)], [9, BASE, 0x1000])

    def test_script(self):
        """A thread that a script borrowed gets all its registers back."""
        def script():
            yield "add", 7
        kept = list(range(100, 100 + len(uirun.KEPT)))
        phone = self.start(script(), kept)
        self.assertEqual(phone.reg(uiwindow.REGISTERS[0]), 7)
        phone.go_on(0)
        self.assertEqual([phone.reg(r) for r in uirun.KEPT], kept)

    def test_order(self):
        """The first step that is missing, or not after the one before it."""
        steps = ("opens", [("list", 1), (5, 2)]), ("key", [(5, 3)]), ("closes", [(5, 4)])
        log = [("bar", 1), ("list", 1), (5, 2), (5, 9), (5, 3), (5, 4)]
        self.assertIsNone(uiwindow.missing(log, steps))
        self.assertEqual(uiwindow.missing([log[2], log[1], *log[3:]], steps), "opens")
        self.assertEqual(uiwindow.missing([log[4], *log[:4], log[5]], steps), "key")
        self.assertEqual(uiwindow.missing(log[:-1], steps), "closes")
        self.assertEqual(uiwindow.missing([], steps), "opens")

    def test_types(self):
        """Who gets a type's messages: the function at 0x14 of the type's own."""
        at = uiwindow.CONTROL_TYPES
        types = b"".join(words(0x3e8 + i, 0, 0, BASE + 32 * i) for i in range(uiwindow.TYPES))
        functions = b"".join(words(*[0] * 5, F + 16 * i | 1, 0, 0) for i in range(uiwindow.TYPES))
        parts = SimpleNamespace(address=at, data=types), SimpleNamespace(address=BASE, data=functions)
        self.assertEqual(uiwindow.message_functions(parts), {F + 16 * i: 0x3e8 + i for i in range(uiwindow.TYPES)})


if __name__ == "__main__":
    unittest.main()
