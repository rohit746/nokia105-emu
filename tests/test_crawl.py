#!/usr/bin/env python3
"""Tests of the menu crawler (tools/crawl.py, screens.py, reach.py). They need
no dump: the phone, its RAM and its code are made up here, and the tables of
docs/crawl/ are only compared with those of docs/interface/.

usage: .venv/bin/python -I tests/test_crawl.py   (make unit)
"""
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import crawl  # noqa: E402
import interface  # noqa: E402
import reach  # noqa: E402
import screens  # noqa: E402
import starts  # noqa: E402
from screens import EDIT, LIST, MENU, SOFTKEYS, Control, Edit, Item, Line, Lines, Menu, Screen, Window  # noqa: E402

ID = interface.number
BASE = 0x50000000               # where nothing of the phone is
MENU_LINE, OTHER_LINE = ID("26:0003"), ID("26:0004")
KEYS = Control(SOFTKEYS, 0xdc, (1, 0x38d, 0x393))


def menu(group, *shown, at=0, hidden=()):
    return Control(MENU, 0x89, Menu(group, tuple(Item(n, n not in hidden, False) for n in shown), at))


def lines(*some, at=0, ident=0x51):
    return Control(LIST, ident, Lines(tuple(some), at))


def screen(*windows):
    """Of (id, controls) from the front."""
    return Screen(tuple(Window(ident, BASE + ident, tuple(controls)) for ident, controls in windows))


class Paths(unittest.TestCase):
    def test_words(self):
        self.assertEqual(crawl.words("downx3 select #! . *"),
                         [("down", False, 3), ("select", False, 1), ("#", True, 1), (".", False, 1), ("*", False, 1)])
        self.assertEqual(crawl.words(crawl.typed("*#06#")), [(key, False, 1) for key in "*#06#"])

    def test_what_is_no_key(self):
        for path in ("dwon", "select x3", "downx", "12", "!"):
            with self.assertRaises(ValueError, msg=path):
                crawl.words(path)

    def test_every_key_to_try_is_one(self):
        home = screen((1, [KEYS]))
        for keys in crawl.general(home, True) + [keys for _, keys in crawl.dialled(interface.load())]:
            crawl.words(keys)


class Choices(unittest.TestCase):
    """What there is to try on a screen, and what a key chooses there."""

    def test_a_menu_is_gone_through(self):
        shown = screen((2, [menu(3, 5, 6, 7, hidden=(6,), at=1), KEYS]))
        self.assertEqual(crawl.places(crawl.cursor(shown)), 2)
        self.assertEqual(crawl.chosen(shown), ("item", 3, 7))       # the second that shows
        self.assertNotIn("select", crawl.general(shown, False))     # that is tried on each item

    def test_a_menu_in_an_order_of_its_own(self):
        control = menu(3, 5, 6)
        shown = screen((2, [control._replace(holds=control.holds._replace(ordered=True))]))
        self.assertEqual(crawl.chosen(shown), ())                   # only the phone can tell

    def test_a_list(self):
        some = [Line(MENU_LINE, BASE), Line(0, 0), Line(OTHER_LINE, 0)]
        self.assertEqual(crawl.places(Lines(tuple(some), 0)), 3)
        self.assertEqual(crawl.chosen(screen((2, [lines(*some)]))), ("line", 0x51, MENU_LINE, BASE, 0))
        stored = Lines((Line(0, 0),) * 500, 0)
        self.assertEqual(crawl.places(stored), crawl.FEW)           # 500 messages are like a few

    def test_an_empty_menu_is_like_none(self):
        self.assertIn("select", crawl.general(screen((2, [lines()])), False))

    def test_an_edit_box_is_filled_first(self):
        empty, filled = (screen((2, [Control(EDIT, 9, Edit(1, full))])) for full in (False, True))
        self.assertEqual(crawl.general(empty, False)[:len(crawl.TYPED)], list(crawl.TYPED))
        self.assertFalse(set(crawl.TYPED) & set(crawl.general(filled, False)))

    def test_a_place_known_from_before(self):
        """Only what may lead on is tried again."""
        for shown in (screen((2, [KEYS])), screen((2, [menu(3, 5, 6)])), screen((2, [Control(EDIT, 9, Edit(1, False))]))):
            brief, whole = crawl.general(shown, False, True), crawl.general(shown, False)
            self.assertLess(set(brief), set(whole))
            self.assertIn("lsoft", brief)


class Back(unittest.TestCase):
    """Whether a menu is opened again after a choice in it, since a switch may have another text now."""

    def test_at_once_or_after_a_note(self):
        opener, note = screen((2, [KEYS]), (1, [])), Control(SOFTKEYS, 0xdc, (0, 0, 0))
        self.assertEqual(crawl.back_at(opener, opener), ())
        self.assertEqual(crawl.back_at(opener, screen((0x13, [note]), (2, [KEYS]), (1, []))), (".",))
        for other in (screen((0x13, [KEYS]), (2, [KEYS])), screen((0x13, [note]), (3, [KEYS])), screen((0x13, [note]))):
            self.assertIsNone(crawl.back_at(opener, other))        # a question, a note somewhere else, and one over nothing

    def test_two_steps_are_two_in_a_path(self):
        result = crawl.Result("rightx2 select; .; lsoft", (), None, "", b"", frozenset())
        self.assertEqual(crawl.way(("up",), result), ("up", "rightx2 select", ".", "lsoft"))


class Recognising(unittest.TestCase):
    def same(self, a, b):
        return crawl.place(a) == crawl.place(b)

    def test_the_cursor_makes_no_other_place(self):
        self.assertTrue(self.same(screen((2, [menu(3, 5, 6)])), screen((2, [menu(3, 5, 6, at=1)]))))
        self.assertTrue(self.same(screen((2, [lines(Line(7, 0), Line(8, 0)), KEYS])),
                                  screen((2, [lines(Line(7, 0), Line(8, 0), at=1), Control(SOFTKEYS, 0xdc, (4, 5, 0x393))]))))

    def test_a_marked_line_does(self):
        self.assertFalse(self.same(*(screen((2, [lines(Line(7, 0)), Control(SOFTKEYS, 0xdc, (1, mark, back))]))
                                     for mark, back in ((ID("28:0001"), 0x38e), (ID("28:0002"), 0x3d9)))))

    def test_what_it_holds_does(self):
        here = screen((2, [menu(3, 5, 6)]))
        self.assertFalse(self.same(here, screen((2, [menu(3, 5, 6, hidden=(6,))]))))
        self.assertFalse(self.same(here, screen((2, [menu(4, 5, 6)]))))
        self.assertFalse(self.same(screen((2, [lines(Line(7, 0))])), screen((2, [lines(Line(8, 0))]))))
        self.assertFalse(self.same(screen((2, [Control(EDIT, 9, Edit(1, False))])), screen((2, [Control(EDIT, 9, Edit(1, True))]))))

    def test_how_much_is_stored_hardly_does(self):
        few, many = (screen((2, [lines(*[Line(0, 0)] * n)])) for n in (3, 300))
        self.assertTrue(self.same(few, many))
        self.assertFalse(self.same(few, screen((2, [lines()]))))

    def test_what_lies_below_does(self):
        question = 0x13, [KEYS]
        self.assertFalse(self.same(screen(question, (2, [])), screen(question, (3, []))))
        # the same window for each of three games, over the main menu
        self.assertFalse(self.same(screen(question, (2, [menu(3, 5, 6)])), screen(question, (2, [menu(3, 5, 6, at=1)]))))
        self.assertFalse(self.same(*(screen(question, (2, [lines(Line(7, 0), Line(8, 0), at=n)])) for n in (0, 1))))
        # but not for each of the messages
        self.assertTrue(self.same(*(screen(question, (2, [lines(Line(0, 0), Line(0, 0), at=n)])) for n in (0, 1))))
        # what lies deeper doesn't count, unless the window below can't tell
        deep = [screen(question, (2, [menu(3, 5, 6)]), (deeper, [])) for deeper in (3, 4)]
        self.assertTrue(self.same(*deep))
        typing = [screen(question, (2, [Control(EDIT, 9, Edit(1, True))]), (deeper, [])) for deeper in (3, 4)]
        self.assertFalse(self.same(*typing))
        parent = Window(ID("06:0011"), BASE + 2, (), (ID("06:0016"),))
        inbox, sent = (Screen((Window(ID("06:000b"), BASE + 4), parent._replace(inside=(child,)))) for child in (ID("06:0016"), ID("06:0017")))
        self.assertFalse(self.same(inbox, sent))


class Fake:
    """A phone made of places: name -> {keys: name}, with a menu of as many items in each."""

    def __init__(self, places):
        self.places, self.runs = places, []

    def screen(self, name):
        return screen((name, [menu(name, 1)]))

    def __call__(self, paths):
        self.runs.append([path for path, _ in paths])
        found = []
        for path, known in paths:
            at = 0
            for keys in path:
                at = self.places[at][keys]
            found.append([crawl.Result(keys, (), None if to is None else self.screen(to), "powered off" if to is None else "",
                                       crawl.packed({to or 0}), frozenset()) for keys, to in self.places[at].items()
                          if not known or keys == "select"])
        return found


class Crawl(unittest.TestCase):
    ROUND = {0: {"up": 1, "down": 2, "select": 0}, 1: {"up": 3, "select": 2}, 2: {"up": 3}, 3: {"select": 0, "end": None}}

    def test_each_place_once_by_the_shortest_path(self):
        fake = Fake(self.ROUND)
        visits, steps = crawl.crawl(fake, fake.screen(0))
        self.assertEqual([v.path for v in visits], [(), ("up",), ("down",), ("up", "up")])
        self.assertEqual(fake.runs, [[()], [("up",), ("down",)], [("up", "up")]])
        self.assertEqual(len(steps), sum(map(len, self.ROUND.values())))
        self.assertEqual([r.end for _, r in steps if r.end], ["powered off"])

    def test_the_same_each_time(self):
        first, second = (crawl.crawl(Fake(self.ROUND), Fake(self.ROUND).screen(0)) for _ in range(2))
        self.assertEqual(first, second)

    def test_no_deeper_than_asked(self):
        fake = Fake({n: {"up": n + 1} for n in range(50)})
        self.assertEqual(len(crawl.crawl(fake, fake.screen(0), deepest=5)[0]), 6)
        self.assertEqual(len(crawl.crawl(fake, fake.screen(0), deepest=0)[0]), 1)

    def test_not_every_state_of_a_window(self):
        """Ticks in a list make a new state each, and any number of them would do."""
        class Ticks(Fake):
            def screen(self, name):
                return screen((9, [lines(*(Line(n + 1, 0) for n in range(name)))]))
        fake = Ticks({n: {"up": n + 1, "down": n + 100} for n in range(1000)})
        self.assertEqual(len(crawl.crawl(fake, fake.screen(0))[0]), 1 + crawl.STATES)

    def test_known_places_are_passed_through(self):
        """What lies behind a place that another crawl saw is found all the same."""
        fake = Fake({0: {"select": 1, "up": 2}, 1: {"select": 3}, 2: {}, 3: {"up": 0}})
        known = {crawl.place(fake.screen(n)) for n in (0, 1)}
        visits, _ = crawl.crawl(fake, fake.screen(0), known)
        self.assertEqual([(v.path, v.known) for v in visits], [((), False), (("select",), True), (("up",), False), (("select", "select"), False)])
        visits, _ = crawl.crawl(fake, fake.screen(0), known, through=False)         # from the place where something happens
        self.assertEqual([v.path for v in visits], [(), ("up",)])


class Processes(unittest.TestCase):
    def test_results_keep_their_order(self):
        with tempfile.TemporaryDirectory() as folder:
            works = [lambda n=n: time.sleep((5 - n) / 50) or n for n in range(5)]
            self.assertEqual(crawl.side_by_side(works, folder, 3), list(range(5)))

    def test_one_that_fails_is_told(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(SystemExit) as told:
            crawl.side_by_side([lambda: 1 // 0], folder)
        self.assertIn("ZeroDivisionError", str(told.exception))


class Resuming(unittest.TestCase):
    """What a run keeps, and what it does again."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out, self.done, self.stop = Path(folder.name) / "crawl", [], None
        self.starts = {name: starts.Start(name) for name in "abc"}

        def start(name, home, functions, known, jobs):
            if name == self.stop:
                raise KeyboardInterrupt
            self.done.append((name, len(known)))
            return [crawl.Visit((), screen((ord(name), [])))], [], frozenset({BASE})
        for name, made in (("STARTS", self.starts), ("run_start", start), ("made_up_home", lambda: b""), ("dump_state", lambda: {}),
                           ("build", lambda: SimpleNamespace(bodies={BASE: [(BASE, BASE + 9)]})), ("print", lambda *_, **__: None)):
            patch = mock.patch.object(crawl, name, made, create=True)
            patch.start()
            self.addCleanup(patch.stop)

    def run_(self, *names):
        del self.done[:]
        crawl.run_all(names, self.out, 1)
        return self.done

    def test_it_goes_on_after_a_stop(self):
        self.stop = "b"
        with self.assertRaises(KeyboardInterrupt):
            self.run_()
        self.stop = None
        self.assertEqual(self.run_(), [("b", 1), ("c", 2)])         # with what a had found
        self.assertEqual(self.run_(), [])
        self.assertEqual(list(crawl.load(self.out)), list("abc"))

    def test_some_again(self):
        self.run_()
        self.assertEqual([name for name, _ in self.run_("b")], ["b"])

    def test_a_start_that_changed(self):
        """It is done again, and so are those after it, which may have looked only briefly at what it knew."""
        self.run_()
        self.starts["b"] = starts.Start("b", items={1: dict(on=1)})
        self.assertEqual([name for name, _ in self.run_()], ["b", "c"])

    def test_another_crawler_begins_again(self):
        self.run_()
        with mock.patch.object(crawl, "INPUTS", crawl.INPUTS[1:]):
            self.assertEqual(len(self.run_()), 3)

    def test_a_file_that_was_being_written(self):
        """It is there whole or not at all."""
        self.run_()
        whole = crawl.kept("a", self.out).read_bytes()
        with mock.patch.object(crawl.os, "replace", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            crawl.keep(crawl.kept("a", self.out), "half")
        self.assertEqual(crawl.kept("a", self.out).read_bytes(), whole)

    def test_a_start_says_all_that_it_is(self):
        """Its key is made of its text, which mustn't differ from run to run, as the address of a function does."""
        for name, start in starts.STARTS.items():
            self.assertNotIn(" at 0x", repr(start), name)


class Comparing(unittest.TestCase):
    """crawl.py same."""
    F, G = BASE, BASE + 0x10

    def crawl_(self, ran, to=1):
        result = crawl.Result("up", (), screen((to, [])), "", crawl.packed(ran), frozenset())
        return {"a": ([crawl.Visit((), screen((0, [])))], [((), result)], frozenset(ran))}

    def test_the_same(self):
        self.assertEqual(list(reach.differences(self.crawl_({self.F}), self.crawl_({self.F}))), [])

    def test_another_screen_or_function(self):
        one = self.crawl_({self.F})
        for other in (self.crawl_({self.F}, 2), self.crawl_({self.G}), {**one, "b": one["a"]}):
            self.assertTrue(list(reach.differences(one, other)))

    def test_another_build(self):
        """It has given a piece of F to G, so only H tells whether the same ran."""
        h = BASE + 0x40
        old = {self.F: [(self.F, self.F + 3), (self.F + 8, self.F + 9)], self.G: [(self.G, self.G + 3)], h: [(h, h + 3)]}
        new = {self.F: [(self.F, self.F + 3)], self.G: [(self.G, self.G + 3), (self.F + 8, self.F + 9)], h: [(h, h + 3)]}
        told = reach.alike(old, new)
        self.assertEqual(told, {h})
        self.assertEqual(list(reach.differences(self.crawl_({self.F, h}), self.crawl_({self.G, h}), told)), [])
        self.assertTrue(list(reach.differences(self.crawl_({self.F, h}), self.crawl_({self.G}), told)))


class Ram:
    """The objects of the window manager in made-up RAM, as Reader takes them."""

    def __init__(self):
        self.bytes, self.next, self.handles = {}, screens.RAM.start + 0x100, 0

    def put(self, address, value, size=4):
        for n, byte in enumerate(value.to_bytes(size, "little")):
            self.bytes[address + n] = byte

    def take(self, size):
        self.next += size + 15 & ~15
        return self.next - (size + 15 & ~15)

    def read(self, address, size):
        return bytes(self.bytes.get(address + n, 0) for n in range(size))

    def new(self, kind, size):
        at, handle = self.take(size), 0x01000000 + (self.handles << 16) | self.handles
        self.put(screens.HANDLES + screens.PLACE * self.handles, at)
        self.put(at, kind)
        self.put(at + 4, handle)
        self.handles += 1
        return at, handle

    def window(self, ident, function, parent=0):
        at, handle = self.new(screens.WINDOW, 0x34)
        info, node = self.take(0x60), self.take(12)
        for place, value in ((at + 0xc, info), (at + 0x10, ident), (at + 0x30, node), (info, function | 1), (node, handle)):
            self.put(place, value)
        if parent:
            above = self.take(12)
            self.put(above, parent)
            self.put(node + 8, above)
        return at, handle

    def order(self, *windows):
        links = [self.take(12) for _ in windows]
        self.put(screens.ORDER, links[0])
        for n, (link, window) in enumerate(zip(links, windows)):
            self.put(link, window)
            self.put(link + 8, links[(n + 1) % len(links)])         # a ring

    def control(self, window, kind, ident, size=0x240):
        at, _ = self.new(screens.CONTROL, 0x1c)
        held = self.take(size)
        for place, value in ((at + 8, kind), (at + 0xc, held), (at + 0x10, window), (at + 0x14, ident)):
            self.put(place, value)
        return held


class Reading(unittest.TestCase):
    def setUp(self):
        self.ram = Ram()

    def read(self):
        return screens.Reader(self.ram.read).screen()

    def test_windows_in_their_order(self):
        home, _ = self.ram.window(1, 0x081854c6)
        front, handle = self.ram.window(ID("26:0001"), 0x080e99ec)
        self.ram.order(front, home)
        self.ram.put(screens.FOCUSED, handle)
        self.assertEqual([(w.id, w.function) for w in self.read().windows], [(ID("26:0001"), 0x080e99ec), (1, 0x081854c6)])

    def test_a_child_comes_before_its_parent(self):
        parent, handle = self.ram.window(ID("06:0011"), BASE + 2)
        _, child = self.ram.window(ID("06:0016"), BASE + 4, handle)
        self.ram.order(parent)
        self.ram.put(screens.FOCUSED, child)
        found = self.read().windows
        self.assertEqual([w.id for w in found], [ID("06:0016"), ID("06:0011")])
        self.assertEqual(found[1].inside, (ID("06:0016"),))

    def test_a_menu(self):
        window, handle = self.ram.window(2, 0x0808d930)
        self.ram.order(window)
        self.ram.put(screens.FOCUSED, handle)
        held, record, items, state = self.ram.control(handle, MENU, 0x89), *(self.ram.take(0x80) for _ in range(3))
        for at, value, size in ((held + 0x54, 1, 1), (held + 0x62, 1, 2), (held + 0xcc, record, 4), (held + 0xd0, ID("06:0003"), 4),
                                (held + 0xd8, state, 4), (record, items, 4), (record + 0x18, 3, 2), (state, ID("06:0003"), 4)):
            self.ram.put(at, value, size)
        for n, (ident, shown, grey) in enumerate(((0x21, 1, 0), (0x24, 0, 0), (0xf7, 1, 1))):
            self.ram.put(items + 0x28 * n, ident)
            self.ram.put(state + 0x24 + 4 * n, grey, 1)
            self.ram.put(state + 0x25 + 4 * n, shown, 1)
        found = self.read().front.held(MENU)
        self.assertEqual(found, Menu(ID("06:0003"), (Item(0x21, True, False), Item(0x24, False, False), Item(0xf7, True, True)), 1))
        self.assertEqual(found.on, 0xf7)

    def test_a_menu_made_by_code(self):
        window, handle = self.ram.window(ID("24:0001"), 0x080b1fd0)
        self.ram.order(window)
        self.ram.put(screens.FOCUSED, handle)
        held, level = self.ram.control(handle, MENU, 7), self.ram.take(0x44)
        self.ram.put(held + 0xf0, level)
        self.ram.put(held + 0x62, 1, 2)
        before = level + 0x34
        for ident, shown, grey in ((3, 1, 0), (4, 0, 0), (5, 1, 1)):
            node = self.ram.take(0x44)
            self.ram.put(before, node)
            self.ram.put(node, shown | grey << 8, 2)
            self.ram.put(node + 0x14, ident)
            before = node + 0x3c
        found = self.read()
        self.assertEqual(found.front.held(MENU), Menu(None, (Item(3, True, False), Item(4, False, False), Item(5, True, True)), 1))
        self.assertEqual(crawl.chosen(found), ("made", 7, 5))

    def test_a_list(self):
        window, handle = self.ram.window(2, 0x080e99ec)
        self.ram.order(window)
        self.ram.put(screens.FOCUSED, handle)
        held, first = self.ram.control(handle, LIST, ID("26:0051")), self.ram.take(0x100)
        self.ram.put(held + 0x1a2, 3, 2)
        self.ram.put(held + 0x1b4, first)
        made = ((((4, 0x40000000 | OTHER_LINE), (1, 0x40000000 | MENU_LINE)), 0x0821f7a4 | 1), (((3, screens.RAM.start),), 0), (((1, 0x40000000 | OTHER_LINE),), 77))
        for n, (places, data) in enumerate(made):
            record = self.ram.take(0xc0)
            self.ram.put(first + 0x3c * n + 0x2c, record)
            self.ram.put(first + 0x3c * n + 0x30, data)
            for i, (kind, value) in enumerate(places):
                self.ram.put(record + 32 * i, value)
                self.ram.put(record + 32 * i + 12, kind)
        # a picture is no text, a text of the owner's isn't read, and a number is no function
        self.assertEqual(self.read().front.held(LIST), Lines((Line(MENU_LINE, 0x0821f7a4), Line(0, 0), Line(OTHER_LINE, 0)), 0))

    def test_what_is_broken_ends(self):
        window, handle = self.ram.window(2, 0x0808d930)
        self.ram.put(screens.ORDER, screens.RAM.start + 0x40)
        self.ram.put(screens.RAM.start + 0x40, window)
        self.ram.put(screens.RAM.start + 0x48, screens.RAM.start + 0x40)
        self.assertEqual(len(self.read().windows), 1)


class WhichLine(unittest.TestCase):
    """Which row of docs/interface/lists.csv a line is."""

    def row(self, line, text, function):
        return interface.LineRow("26:0051", str(line), text, f"0x{function:08x}", "", "", "")

    def test_by_its_text(self):
        row = self.row(4, "26:0003", BASE)
        self.assertTrue(reach.is_line(row, ("line", ID("26:0051"), MENU_LINE, BASE, 1)))       # some before it may be hidden
        for other in ((ID("26:0052"), MENU_LINE, BASE, 4), (ID("26:0051"), OTHER_LINE, BASE, 4), (ID("26:0051"), MENU_LINE, BASE + 2, 4)):
            self.assertFalse(reach.is_line(row, ("line", *other)))

    def test_by_its_function(self):
        """If no other line of the list calls it, its text doesn't matter."""
        chosen = "line", ID("26:0051"), OTHER_LINE, BASE, 1
        self.assertEqual([reach.is_line(self.row(4, "26:0003", BASE), chosen, only) for only in (False, True)], [False, True])

    def test_by_its_place(self):
        """Alarms are lines with the same text in the table, and with their times on the screen."""
        rows = [self.row(n, "26:0003", BASE) for n in range(3)]
        self.assertEqual([reach.is_line(row, ("line", ID("26:0051"), 0, BASE, 1)) for row in rows], [False, True, False])

    def test_a_text_that_the_table_does_not_know(self):
        for text in ("", "2fff:ff3c"):
            self.assertTrue(reach.is_line(self.row(5, text, BASE), ("line", ID("26:0051"), OTHER_LINE, BASE, 0)))


CODE = BASE + 0x1000               # made-up functions: address -> halfwords


def bl(at, to):
    away = to - at - 4 & 0x7fffff
    return [0xf000 | away >> 12, 0xf800 | away >> 1 & 0x7ff]


class Graph(unittest.TestCase):
    """main calls old, old names menu's table, menu can be opened by dead too."""
    MAIN, OLD, DEAD, MENU, TABLE = (CODE + 0x100 * n for n in range(5))

    def setUp(self):
        code = bytearray(0x500)

        def put(at, *half):
            struct.pack_into(f"<{len(half)}H", code, at - CODE, *half)
        put(self.MAIN, *bl(self.MAIN, self.OLD), 0x4770)
        put(self.OLD, 0x4801, 0x4770, 0, 0)                         # ldr r0, [pc, #4]
        struct.pack_into("<I", code, self.OLD + 8 - CODE, self.TABLE)
        put(self.DEAD, *bl(self.DEAD, self.MENU), 0x4770)
        put(self.MENU, 0x4770)
        bodies = {self.MAIN: [(self.MAIN, self.MAIN + 5)], self.OLD: [(self.OLD, self.OLD + 3)],
                  self.DEAD: [(self.DEAD, self.DEAD + 5)], self.MENU: [(self.MENU, self.MENU + 1)]}
        window = SimpleNamespace(table=f"0x{self.TABLE:08x}", function=f"0x{self.MENU:08x}", opened_by="")
        ui = SimpleNamespace(tables={"windows.csv": [window]}, names={})
        self.graph = reach.Graph(bodies, [SimpleNamespace(address=CODE, data=bytes(code))], ui)

    def barrier(self, at, to):
        return reach.Barrier("old", at and f"0x{at:08x}", f"0x{to:08x}", "", "")

    def test_a_way(self):
        self.assertEqual(self.graph.ways(self.MENU, {self.MAIN}), (set(), [self.MAIN, self.OLD, self.MENU]))

    def test_nothing_leads_there(self):
        self.assertEqual(self.graph.ways(self.OLD, {self.DEAD}), (set(), None))

    def test_barriers(self):
        for at in (self.MAIN, 0):
            self.assertEqual(self.graph.ways(self.MENU, {self.MAIN}, [self.barrier(at, self.OLD)]), ({"old"}, None))
        # one that isn't on every way leaves the other
        met, way = self.graph.ways(self.MENU, {self.MAIN, self.DEAD}, [self.barrier(self.MAIN, self.OLD)])
        self.assertEqual(way, [self.DEAD, self.MENU])


class Tables(unittest.TestCase):
    """docs/crawl/ beside docs/interface/, and what is made of it."""

    def test_the_tables(self):
        rows = [reach.read(name, kind) for name, kind in (("reached.csv", reach.Target), ("barriers.csv", reach.Barrier), ("functions.csv", reach.Ran))]
        self.assertEqual(list(reach.table_problems(interface.load(), rows[0], rows[1], reach.all_of(rows[2]))), [])

    def test_what_is_wrong_is_told(self):
        ui, targets = interface.load(), reach.read("reached.csv", reach.Target)
        barriers, functions = reach.read("barriers.csv", reach.Barrier), reach.all_of(reach.read("functions.csv", reach.Ran))
        there, gone = (next(n for n, t in enumerate(targets) if bool(t.path) == way) for way in (True, False))
        for n, changes in ((there, dict(path="")), (there, dict(reason="hidden-always")), (there, dict(start="nowhere")),
                           (gone, dict(reason="")), (gone, dict(reason="made-up")), (gone, dict(what="06:9999/06:0001"))):
            wrong = [*targets[:n], targets[n]._replace(**changes), *targets[n + 1:]]
            self.assertTrue(list(reach.table_problems(ui, wrong, barriers, functions)), changes)
        for more in (reach.Barrier("spare", "", "0x08000000", "why", "evidence"), barriers[0]._replace(evidence="")):
            self.assertTrue(list(reach.table_problems(ui, targets, [*barriers, more], functions)), more)

    def test_the_sample(self):
        self.assertEqual(reach.sample(list(range(100)), 4), [0, 25, 50, 75])
        self.assertEqual(reach.sample([1, 2], 4), [1, 2])

    def test_modules(self):
        rows = reach.by_module(range(6), {0, 1}, {1, 2, 3}, lambda f: "ab"[f > 2])
        self.assertEqual(rows, [reach.Module("a", "3", "2", "1"), reach.Module("b", "3", "0", "1")])

    def test_what_ran_first(self):
        fake = Fake({0: {"up": 1, "down": 2}, 1: {"up": 1}, 2: {}})
        crawls = {"one": (*crawl.crawl(fake, fake.screen(0)), frozenset({0, 9})), "two": (*crawl.crawl(fake, fake.screen(0)), frozenset({7}))}
        places, ran = reach.found_places(crawls)
        self.assertEqual([(p.start, p.path, p.functions, p.new) for p in places], [("one", "", "2", "2"), ("one", "up", "1", "1"), ("one", "down", "1", "1")])
        self.assertEqual(ran, [reach.Ran("one", "", "00000000 00000009"), reach.Ran("one", "up", "00000001"),
                               reach.Ran("one", "down", "00000002"), reach.Ran("two", "", "00000007")])


if __name__ == "__main__":
    unittest.main()
