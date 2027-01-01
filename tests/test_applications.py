#!/usr/bin/env python3
"""Tests of tools/applications.py, which need no dump: the list is made from made-up tables, and
docs/applications.csv is only compared with docs/interface/ and the ledger.

usage: .venv/bin/python -I tests/test_applications.py   (make unit)
"""
import re
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import applications as a  # noqa: E402
import interface  # noqa: E402
import ledger  # noqa: E402

WINDOW, LINE, ITEM, CODE, SIGNAL = (0x50000000 + 16 * n for n in range(1, 6))


def window(ident, function, table="0x50001000", controls="", menus="", opened_by=""):
    return interface.WindowRow(ident, table, function and f"0x{function:08x}", "", "", "", "", menus, controls, opened_by, "", "")


def made_up():
    """An interface with a window, a line of its list, an item of its menu and a code."""
    item = interface.ItemRow("12:0006", "12:0002", "1", "", "", "", "", "", "", f"0x{WINDOW:08x}", f"0x{WINDOW:08x}", "",
                             f"0x{ITEM:08x}", "")
    line = interface.LineRow("12:0009", "0", "12:0004", f"0x{LINE:08x}", "", "", "")
    code = interface.CodeRow("*#1#", "code", "1", "5", f"0x{CODE:08x}", "", "")
    return interface.Interface({"windows.csv": [window("12:0001", WINDOW, controls="3e9=12:0009", menus="12:0006")],
                                "menus.csv": [item], "lists.csv": [line], "dial-codes.csv": [code]})


class List(unittest.TestCase):
    def test_every_way_in_is_there_once(self):
        found = a.entry_points(made_up(), [(0x901, 0x904, SIGNAL), (0x910, 0x910, SIGNAL)], [(0x8001, WINDOW)])
        self.assertEqual({f: (" ".join(kinds), " ".join(by)) for f, (kinds, by) in found.items()}, {
            WINDOW: ("window applet", "12:0001 0x8001"), ITEM: ("item", "12:0006/12:0002"), LINE: ("line", "12:0009/12:0004"),
            CODE: ("code", "*#1#"), SIGNAL: ("signal", "0x901-0x904 0x910")})

    def test_a_first_way_for_each_kind(self):
        ui = made_up()
        ways = {f: a.first_way(f, kinds, by, ui) for f, (kinds, by) in a.entry_points(ui, [(0x901, 0x904, SIGNAL)], []).items()}
        self.assertEqual(ways, {
            WINDOW: "open 12:0001; s; R", LINE: f"open 12:0001; call 0x{LINE:08x}; s",
            ITEM: "open 12:0001@0x50001000; choose 12:0006/12:0002; s", CODE: "dial *#1#", SIGNAL: "signal 0x901"})

    def test_the_old_list_keeps_its_ways_and_loses_what_is_gone(self):
        row = SimpleNamespace(module="calendar", name="calendar_window")
        gone = a.Entry("torch", "0x50000099", "line", "", "s", "ran")
        old = [a.Entry("torch", f"0x{WINDOW:08x}", "window", "12:0001", "s; s", "ran; s: opens 12:0001"), gone]
        found = {e.function: e for e in a.listed(made_up(), {WINDOW: row}, [], [], old)}
        self.assertNotIn(gone.function, found)
        kept = found[f"0x{WINDOW:08x}"]
        self.assertEqual((kept.application, kept.way, kept.shows), ("clock and calendar", "s; s", "ran; s: opens 12:0001"))

    def test_the_applications_by_module_and_name(self):
        def of(module, name):
            return a.application(SimpleNamespace(module=module, name=name))
        self.assertEqual([of("push", "x"), of("settings", "settings_tones_window"), of("settings", "settings_date_set"),
                          of("popup", "x"), a.application(None)], ["messages", a.AUDIO, "settings", a.SHARED, a.SHARED])


class Result(unittest.TestCase):
    def test_only_what_a_step_adds(self):
        steps = [("open 12:0001", {"texts": ["12:0004"], "reads": []}), ("s", {}), ("call 0x1 2", {"gives": ["0x1"], "opens": ["12:0002"]})]
        self.assertEqual(a.result(("", 2, steps)), "ran; open: texts 12:0004; call: gives 0x1, opens 12:0002")

    def test_many_are_counted(self):
        numbers = [f"{n:04x}" for n in range(a.MOST["texts"] + 3)]
        self.assertTrue(a.said({"texts": numbers}).endswith(f"{numbers[a.MOST['texts'] - 1]} and 3 more"))

    def test_a_phone_that_stopped(self):
        self.assertEqual(a.result(("powered off", 0, [])), "did not run; the phone stopped: powered off")


class Steps(unittest.TestCase):
    def test_an_argument_that_is_made_up(self):
        memory = {}
        phone = SimpleNamespace(free=0x1000, uc=SimpleNamespace(mem_write=lambda at, data: memory.update({at: data})))
        self.assertEqual(a.Phone.argument(phone, "0x12"), 0x12)
        self.assertEqual(memory, {})
        outer = a.Phone.argument(phone, "{0x8:[7],0xc:'ab'}")
        words = memory[outer]
        self.assertEqual(words[:8], bytes(8))
        inner, text = (int.from_bytes(words[n:n + 4], "little") for n in (8, 12))
        self.assertEqual((memory[inner], memory[text]), (b"\7\0\0\0" + bytes(a.ZEROS), b"a\0b\0" + bytes(a.ZEROS)))
        ends = sorted((at, at + len(data)) for at, data in memory.items())
        self.assertTrue(all(end <= at for (_, end), (at, _) in zip(ends, ends[1:])), "they lie over each other")

    def test_what_a_check_does_again(self):
        entries = [a.Entry("torch", f"0x{n:08x}", "line", "", "s", "ran") for n in range(a.EVERY + 3)]
        self.assertEqual(a.to_repeat(entries, set()), [entries[0], entries[a.EVERY]])
        before = {*entries[:2], entries[2]._replace(way="d"), *entries[3:]}
        self.assertEqual(a.to_repeat(entries, before), [entries[0], entries[2], entries[a.EVERY]])


class File(unittest.TestCase):
    """docs/applications.csv as it is."""

    def test_it_has_the_entry_points_of_the_interface(self):
        entries, ui = a.load(), interface.load()
        ours = {int(e.function, 16) for e in entries if set(e.kinds.split()) - {"signal", "applet"}}
        self.assertEqual(ours, set(a.entry_points(ui, [], [])))

    def test_what_it_names_is_in_the_ledger(self):
        rows = {r.address for r in ledger.load()}
        named = {at for e in a.load() for at in [e.function, *re.findall(r"\b(?:call |by |@)(0x[0-9a-f]{8})\b", f"{e.by}; {e.way}")]}
        self.assertEqual(sorted(named - rows), [])

    def test_each_is_explained_and_its_run_went_in(self):
        rows = {r.address: r for r in ledger.load()}
        self.assertEqual([e.function for e in a.load() if rows[e.function].level not in a.LEVELS], [])
        self.assertEqual([e.function for e in a.load() if not e.shows.startswith("ran")], [])


if __name__ == "__main__":
    unittest.main()
