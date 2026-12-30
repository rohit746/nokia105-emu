#!/usr/bin/env python3
"""Tests of what changes the firmware (tools/patch.py) with made-up resources and code. They need no dump;
the function in C needs a clang that knows the ARM, and is left out without one. tools/patch.py check
does the whole with yours.

usage: .venv/bin/python -I tests/test_patch.py   (make unit)
"""
import contextlib
import datetime
import functools
import struct
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import dsprom  # noqa: E402
import flashimage  # noqa: E402
import lcd  # noqa: E402
import patch  # noqa: E402
import pictures  # noqa: E402
import resources  # noqa: E402
import test_flashmap  # noqa: E402
import unicorn  # noqa: E402
import unicorn.arm_const as arm  # noqa: E402

RED, SOFT, CLEAR = (248, 0, 0, 255), (0, 252, 0, 128), (9, 9, 9, 0)
BASE, STACK, STOP = 64 << 10, 128 << 10, 192 << 10
REGISTERS = [getattr(arm, f"UC_ARM_REG_R{n}") for n in range(13)]


def machine(code, at=BASE):
    uc = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    uc.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    uc.mem_map(BASE, 192 << 10)
    uc.mem_write(at, code)
    return uc


def found():
    """Resources with a module of three texts and a picture."""
    module = resources.Module(texts=[["one", "two", "three"], ["eins", "zwei", "drei"]],
                              pictures=[resources.Picture(0x316, patch.abm([[RED, CLEAR], [CLEAR, SOFT]]))])
    return resources.Resources(1, "v", "c", [resources.Module(), module], None, ["English", "German"], [])


class Resource(unittest.TestCase):
    def test_a_text(self):
        its = found()
        patch.text_set(its, resources.number(1, 1), "another one that is longer")
        self.assertEqual(its.modules[1].texts, [["one", "another one that is longer", "three"], ["eins", "zwei", "drei"]])

    def test_a_picture_keeps_its_kind(self):
        its = found()
        patch.picture_set(its, resources.number(1, 0), [[SOFT, RED], [RED, RED]])
        self.assertEqual(its.modules[1].pictures[0].kind, 0x316)
        self.assertEqual(its.modules[1].pictures[0].picture.dots(), [[SOFT, RED], [RED, RED]])

    def test_refuses(self):
        its = found()
        for number in (resources.number(1, 3), resources.number(0, 0), resources.number(9, 0), resources.number(1, 0) - 1):
            with self.assertRaisesRegex(SystemExit, "no 0x.* among the texts"):
                patch.text_set(its, number, "x")
        with self.assertRaisesRegex(SystemExit, "has 2 by 2 dots"):
            patch.picture_set(its, resources.number(1, 0), [[RED]])


class Abm(unittest.TestCase):
    def test_there_and_back(self):
        rows = [[CLEAR] * 4, [CLEAR, SOFT, RED, CLEAR], [CLEAR, CLEAR, RED, CLEAR]]
        picture = pictures.Abm.decode(patch.abm(rows).encode())
        clear = (0, 0, 0, 0)
        self.assertEqual(picture.dots(), [[dot if dot[3] else clear for dot in row] for row in rows])
        self.assertEqual((picture.margins, picture.opaque, picture.strengths), ((1, 1, 0, 1), 2, [128]))

    def test_our_picture(self):
        rows = patch.wheel(*patch.ICON_SIZE)
        self.assertEqual((len(rows[0]), len(rows)), patch.ICON_SIZE)
        self.assertGreater(len(patch.abm(rows).encode()), 1000)

    def test_too_many_colours(self):
        for rows in ([[(8 * x, 4 * y, 0, 255) for x in range(32)] for y in range(9)], [[CLEAR]]):
            with self.assertRaisesRegex(SystemExit, "1 to 255 colours"):
                patch.abm(rows)


class Jump(unittest.TestCase):
    def test_arrives_with_every_register(self):
        there = BASE + 0x8000
        for at, thumb in ((BASE, True), (BASE + 2, True), (BASE, False)):
            with self.subTest(at=at, thumb=thumb):
                uc = machine(patch.jump(at, thumb, there), at)
                for n, register in enumerate(REGISTERS):
                    uc.reg_write(register, 100 + n)
                uc.reg_write(arm.UC_ARM_REG_LR, 0x1234)
                uc.emu_start(at | thumb, there, count=20)
                self.assertEqual(uc.reg_read(arm.UC_ARM_REG_PC), there)
                self.assertFalse(uc.reg_read(arm.UC_ARM_REG_CPSR) & 0x20)
                self.assertEqual([uc.reg_read(register) for register in REGISTERS], [100 + n for n in range(13)])
                self.assertEqual(uc.reg_read(arm.UC_ARM_REG_LR), 0x1234)


class Function(unittest.TestCase):
    PAGE = 0x1000

    def replace(self, name, code=b"ours!"):
        rows = [types.SimpleNamespace(address=f"0x{at:08x}", kind=kind, name=its) for at, kind, its in (
            (patch.USER + 0x10, "thumb", "old"), (patch.USER + 0x30, "thumb", "short"), (patch.USER + 0x38, "arm", "next"),
            (patch.USER + 0x34, "label", "data"), (0x04000000, "arm", "kernels"))]
        image = types.SimpleNamespace(user=bytes(range(256)) * 20, parts=[{"page": self.PAGE}])
        before = image.user
        with mock.patch.object(patch.ledger, "load", lambda: rows):
            return image, before, patch.function_replace(image, name, code)

    def test_ours_gets_a_page_of_its_own(self):
        image, before, place = self.replace("old")
        self.assertEqual(place, patch.USER + 2 * self.PAGE)
        self.assertEqual(image.user[2 * self.PAGE:], b"ours!\0\0\0")
        self.assertEqual(image.user[0x10:0x1c], patch.jump(patch.USER + 0x10, True, place))
        self.assertEqual(image.user[:0x10] + image.user[0x1c:len(before)], before[:0x10] + before[0x1c:])

    def test_refuses(self):
        for name, why in (("short", "too short"), ("kernels", "no function of user"), ("data", "no function of user"), ("none", "no function")):
            with self.assertRaisesRegex(SystemExit, why):
                self.replace(name)


@functools.cache
def compiled():
    with contextlib.redirect_stderr(None):
        return dsprom.compile_arm(patch.SOURCE, ())


class WeekDate(unittest.TestCase):
    def setUp(self):
        if compiled() is None:
            self.skipTest("no clang for the ARM")
        self.uc = machine(compiled())

    def call(self, day, room=30):
        self.uc.mem_write(STOP, b"\xaa" * 16)
        self.uc.mem_write(STACK, struct.pack("<2I", STOP, room))
        for register, value in zip((*REGISTERS[:4], arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR),
                                   (day.year, day.month, day.day, ord("."), STACK, STOP)):
            self.uc.reg_write(register, value)
        self.uc.emu_start(BASE, STOP, count=1000)
        self.assertEqual(self.uc.reg_read(arm.UC_ARM_REG_PC), STOP)
        return self.uc.reg_read(REGISTERS[0]), bytes(self.uc.mem_read(STOP, 16))

    def test_against_python(self):
        days = [datetime.date(year, 1, 1) + datetime.timedelta(day) for year in range(1980, 2128) for day in (*range(-5, 5), 58, 59, 60, 200)]
        for day in days:
            self.assertEqual(self.call(day), (1, patch.week_date(day.strftime("%d.%m.%Y")).encode() + b"\0" + b"\xaa" * 5), day)

    def test_no_room(self):
        self.assertEqual(self.call(datetime.date(2026, 1, 1), 10), (0, b"\xaa" * 16))


class Changed(unittest.TestCase):
    """What the made-up flash of tests/test_flashmap.py says of its size."""

    @classmethod
    def setUpClass(cls):
        flash = bytes(test_flashmap.made_up().data)
        cls.flash = flashimage.Image.decode(flash).encode(flash)

    def test_growth(self):
        self.assertIn("; the image ends +0 bytes further", patch.growth(self.flash, self.flash))
        image = flashimage.Image.decode(self.flash)
        page = image.parts[0]["page"]
        image.user = image.user.ljust(-(-len(image.user) // page) * page, b"\0") + b"more"
        built = image.encode(self.flash)
        before, after = patch.sizes(self.flash), patch.sizes(built)
        self.assertEqual(len(after.streams["user"]), len(before.streams["user"]) + 1)
        self.assertEqual(after.end - before.end, before.free - after.free)
        self.assertRegex(patch.growth(self.flash, built), r"^user \+\d+ bytes: \d+ pages grew, the most by \d+ and 1 more; the image ends \+")

    def test_filled_up(self):
        image, page = flashimage.Image.decode(self.flash), 0x10000
        image.parts = [{**part, "page": page} for part in image.parts]
        flash = image.encode(self.flash)
        self.assertGreater(patch.sizes(flash).free, 40 * page)
        self.assertLess(patch.sizes(patch.filled_up(flash)).free, page * 9 // 8 + 100)

    def test_a_longer_kernel_is_one(self):
        self.assertEqual(len(flashimage.Image.decode(patch.longer_kernel(self.flash)).kernel),
                         len(flashimage.Image.decode(self.flash).kernel) + 4)

    def test_another_key(self):
        built = patch.own_key(self.flash)
        differ = [at for at, (a, b) in enumerate(zip(built, self.flash)) if a != b]
        self.assertEqual((min(differ), len(differ)), (0x2dc + 4, 256))


class Screens(unittest.TestCase):
    """problems() with made-up screens."""
    DATE, WEEK = "01.01.2023", "2022-W52-7"

    def shown(self, *names):
        home, menu = [7] * (lcd.WIDTH * lcd.HEIGHT), [5] * (lcd.WIDTH * lcd.HEIGHT)
        texts = [self.WEEK if "function" in names else self.DATE, patch.TEXT if "string" in names else patch.OLD_TEXT]
        if "function" in names:
            home[70 * lcd.WIDTH + 20:70 * lcd.WIDTH + 40] = [1] * 20
        if "string" in names:
            menu[15 * lcd.WIDTH + 20:15 * lcd.WIDTH + 40] = [1] * 20
        if "image" in names:
            for y, row in enumerate(patch.wheel(*patch.ICON_SIZE)):
                for x, (red, green, blue, strength) in enumerate(row):
                    if strength == 255:
                        menu[(100 + y) * lcd.WIDTH + 40 + x] = red >> 3 << 11 | green >> 2 << 5 | blue >> 3
        return patch.Shown(home, menu, texts, {})

    def problems(self, **others):
        runs = {name: self.shown(*names) for name, names in patch.RUNS.items()} | {"filled up": self.shown(*patch.CHANGES)}
        plain = others.pop("unchanged", self.shown())
        return patch.problems(plain, runs | others)

    def test_right_ones(self):
        self.assertEqual(self.problems(), [])

    def test_an_effect_that_is_missing_or_was_there_before(self):
        for name in patch.CHANGES:
            with self.subTest(name=name):
                self.assertTrue(self.problems(**{name: self.shown()}))
                self.assertTrue(self.problems(unchanged=self.shown(name)))
        self.assertTrue(self.problems(all=self.shown("string", "image")))

    def test_a_dot_elsewhere(self):
        for name in (*patch.RUNS, "filled up"):
            for screen in ("home", "menu"):
                with self.subTest(name=name, screen=screen):
                    shown = self.shown(*patch.RUNS.get(name, patch.CHANGES))
                    getattr(shown, screen)[-1] = 3
                    self.assertTrue(self.problems(**{name: shown}))

    def test_no_date(self):
        self.assertEqual(self.problems(unchanged=self.shown()._replace(texts=[])), ["the unchanged phone shows no date"])


if __name__ == "__main__":
    unittest.main()
