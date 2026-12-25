#!/usr/bin/env python3
"""Tests of the resource image (tools/resources.py, pictures.py, fonts.py).
They need no dump: every picture, glyph, text and sound here is made up.

usage: .venv/bin/python -I tests/test_resources.py   (make unit)
"""
import contextlib
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import fonts  # noqa: E402
import pictures  # noqa: E402
import resources  # noqa: E402
from pictures import Abm, Bitmap, Drawn, FormatError, Gif, Jpeg, Movie, Sabm  # noqa: E402

RED, GREEN = 0xf800, 0x07e0


def hexed(text):
    return bytes.fromhex(text)


def small(letter="P", **changes):
    """A picture of 4 by 3 with a clear line at the top and a clear column at the right."""
    values = dict(letter=letter, width=4, height=3, opaque=2, margins=(1, 0, 0, 1), colours=[RED, GREEN], strengths=[0x80],
                  lines=[[1, 2, 1], [0, 0, 0]])
    return Abm(**{**values, **changes})


# what small() is, worked out by hand: its head, the two colours, the strength and
# the byte that evens it out
SMALL = "41424d50 0004 0003 0002 0001 01000001 f800 07e0 80 ff"


def coded_file(kind):
    out = io.BytesIO()
    Image.new("RGB", (8, 8), (255, 0, 0)).save(out, kind, **({"quality": 70, "subsampling": "4:2:2"} if kind == "JPEG" else {}))
    return out.getvalue()


def small_jpeg():
    data = coded_file("JPEG")
    scan = data.index(b"\xff\xda")
    return Jpeg(8, 8, 3, 2, data[scan + 2 + int.from_bytes(data[scan + 2:scan + 4], "big"):-2])


class Runs(unittest.TestCase):
    def test_split(self):
        """Equal dots count from three on, or up to the end of the line."""
        for dots, pairs in (([1, 1, 1], [(0, 3)]), ([1, 1, 2, 3], [(3, 1)]), ([1, 2, 2], [(1, 2)]), ([5], [(0, 1)]),
                            ([1, 2, 2, 2, 3], [(1, 3), (0, 1)]), ([4] * 300, [(0, 255), (0, 45)]), ([], [])):
            with self.subTest(dots[:5]):
                self.assertEqual(pictures.split_runs(dots), pairs)

    def test_split_of_many_that_differ(self):
        dots = [i % 2 for i in range(300)]
        pairs = pictures.split_runs(dots)
        self.assertEqual(sum(map(sum, pairs)), 300)
        self.assertLessEqual(max(map(max, pairs)), 255)

    def test_what_is_left_of_a_long_run(self):
        """Fewer than three go with what follows, as the fonts have it."""
        self.assertEqual(pictures.split_runs([0] * 17 + [1, 2], 15), [(0, 15), (3, 1)])
        self.assertEqual(pictures.split_runs([0] * 18 + [1, 2], 15), [(0, 15), (0, 3), (1, 1)])
        self.assertEqual(pictures.split_runs([0] * 17, 15), [(0, 15), (0, 2)])

    def test_dots(self):
        self.assertEqual(pictures.pack_dots([1, 2, 3, 0, 1], 2), hexed("39 01"))
        self.assertEqual(pictures.unpack_dots(hexed("39 01"), 2, 5), ([1, 2, 3, 0, 1], 0))


class Pictures(unittest.TestCase):
    def same(self, picture, expected=None):
        data = picture.encode()
        if expected:
            self.assertEqual(data.hex(), hexed(expected).hex())
        self.assertEqual(pictures.decode(data), picture)
        return data

    def test_plain(self):
        """Six dots of two bits from the lowest up, 1 2 1 0 0 0 = 0x0019, high byte first."""
        self.same(small(), SMALL + "0019")

    def test_dots_and_margins(self):
        red, green, clear = (0xf8, 0, 0, 255), (0, 0xfc, 0, 0x80), pictures.CLEAR
        self.assertEqual(small().dots(), [[clear] * 4, [red, green, red, clear], [clear] * 4])

    def test_runs(self):
        """2 that differ and 1, then 3 equal ones: 8 bytes of runs, and four dots, low byte first."""
        self.same(small("R"), SMALL.replace("4d50", "4d52") + "08000000 0201 0000 0003 0000 19")

    def test_a_word_too_many(self):
        """Eight dots of two bits fill a word, after which the packer adds another."""
        data = self.same(small("R", width=8, height=1, margins=(0,) * 4, lines=[[1, 2] * 4]))
        self.assertEqual(data[-8:], hexed("0701 0000 9999 0000"))

    def test_every_kind(self):
        for letter in "PQRSTU":
            with self.subTest(letter):
                colours = [0x123456, 0x654321] if letter in "QU" else [RED, GREEN]
                self.same(small(letter, colours=colours, strengths=[9]))
        self.assertEqual(small("S", strengths=[9]).palette()[2][3], pictures.HALF_STRENGTHS[9])
        self.assertEqual(small("Q", colours=[0x123456, 0]).palette()[1], (0x12, 0x34, 0x56, 255))

    def test_filling(self):
        same = Sabm(1, 1, 0, 4, 3, small())
        self.same(same, "7361626d 01 01 01 00 0004 0003" + SMALL + "0019")
        dots = Sabm(8, 0, 0, 2, 1, [[0xff112233, 0]])
        self.same(dots, "7361626d 08 00 00 00 0002 0001 332211ff 00000000")
        self.assertEqual(dots.dots(), [[(0x11, 0x22, 0x33, 0xff), (0, 0, 0, 0)]])

    def test_movie(self):
        """Its pictures start at whole words."""
        full = small(margins=(0,) * 4, lines=[[1] * 4] * 3)
        data = self.same(Movie(24, [full, small()]))
        self.assertEqual(len(full.encode()) % 4, 2)
        self.assertEqual(data[:24], b"SMOVARGB" + hexed("0018 0002 00000000 00000018 00000034"))
        self.assertEqual(data[0x32:0x37], b"\0\0ABM")

    def test_bitmap(self):
        """Lines from the lowest up: a run, then two that differ."""
        bitmap = Bitmap(3, 2, (0, 0), [[RED] * 3, [RED, GREEN, RED]])
        data = self.same(bitmap)
        self.assertEqual(data[66:], hexed("0003 00f8 0000 0201 00f8 e007 00f8 0000"))
        self.assertEqual(struct.unpack_from("<I", data, 30)[0], 0x1003)
        self.assertEqual([dot[1] for dot in bitmap.dots()[0]], [0, 0xfc, 0])

    def test_kept_as_coded(self):
        gif = Gif(1, 8, 8, coded_file("GIF"))
        self.same(gif)
        self.assertEqual(gif.dots()[0][0], (255, 0, 0, 255))
        jpeg = small_jpeg()
        self.same(jpeg)
        with Image.open(io.BytesIO(coded_file("JPEG"))) as whole:
            self.assertEqual(jpeg.dots()[0][0][:3], whole.convert("RGB").getpixel((0, 0)))
        self.same(Drawn("SOME_NAME"))

    def test_the_odd_number(self):
        """The firmware's table for quality 3 has 18 where the usual one has 21."""
        def table(quality):
            with Image.open(io.BytesIO(Jpeg(8, 8, 3, quality, small_jpeg().coded).file())) as image:
                return list(image.quantization[0])
        usual = io.BytesIO()
        Image.new("RGB", (8, 8)).save(usual, "JPEG", quality=85)
        with Image.open(usual) as image:
            differ = [(i, a, b) for i, (a, b) in enumerate(zip(image.quantization[0], table(3))) if a != b]
        self.assertEqual(differ, [(2 * 8 + 6, 21, 18)])         # in the third row

    def test_refuses(self):
        good, runs = small().encode(), small("R").encode()
        for what, data in (("nothing", b""), ("another mark", b"ABCD" + good[4:]), ("a cut one", good[:-1]), ("more", good + b"\0"),
                           ("a cut run", runs[:-3]), ("a line too long", runs.replace(hexed("0201"), hexed("0202"))),
                           ("a line too short", runs.replace(hexed("0003"), hexed("0002"))),
                           ("margins too wide", good[:13] + b"\5" + good[14:]),
                           ("a cut bitmap", Bitmap(1, 1, (0, 0), [[0]]).encode()[:-1]), ("a quality of 5", b"SJPG" + struct.pack(">4H", 8, 8, 3, 5) + b"x")):
            with self.subTest(what), self.assertRaises(FormatError):
                pictures.decode(data)


def glyph(rows, **changes):
    return fonts.Glyph(**{**dict(advance=5, left=0, top=2, width=len(rows[0]) if rows else 0, rows=rows), **changes})


def small_font():
    plain = fonts.Size(12, (12, 12), (5, 0, 3, 2, 2), 10, 14, fonts.PLAIN,
                       {1: glyph([[1, 0, 1], [0, 1, 0]]), 2: glyph([[1] * 9], left=-1), 7: glyph([], top=-3)})
    grey = fonts.Size(16, (16, 16), (6, 0, 4, 3, 2), 13, 19, fonts.GREY,
                      {1: glyph([[0, 0, 0, 5], [11, 11, 11, 11]]), 2: glyph([], width=4, advance=6)})
    characters = fonts.Characters((8, 1, 0), [(0x41, 0x42, 0, 4), (0xffff, 0xffff, 1, 0)], [1, 7], 8)
    return fonts.Font("test", 0x800, characters, {"GSUB": hexed("00010000 0a0b")}, [plain, grey])


class Fonts(unittest.TestCase):
    def test_glyphs(self):
        """A glyph leaves out what the size says of most of them."""
        size = small_font().sizes[0]
        self.assertEqual(size.write(size.glyphs[1]), hexed("00 a0 40"))
        # left, width, top as usual, height; nine dots take two bytes
        self.assertEqual(size.write(size.glyphs[2]), hexed("d0 ff 09 01 ff80"))
        self.assertEqual(size.write(size.glyphs[7]), hexed("e0 00 fd 00"))

    def test_levels(self):
        """Three times 0, a 5 on its own, four times 11, the end, and half a byte to fill."""
        self.assertEqual(fonts.pack([0, 0, 0, 5, 11, 11, 11, 11]), hexed("d3 f5 c4 00"))
        self.assertEqual(fonts.pack([5] * 3), hexed("e3 50"))
        for dots in ([0] * 40 + [3, 3, 4], [1, 2] * 20, [11], [7] * 15 + [0] * 2 + [7]):
            with self.subTest(dots[:4]):
                self.assertEqual(fonts.unpack(fonts.pack(dots), len(dots)), dots)

    def test_a_font(self):
        font = small_font()
        data = font.encode()
        self.assertEqual(fonts.Font.decode(data), font)
        self.assertEqual(data[:20], b"sfon" + hexed("00000001") + b"test" + hexed("0003 0002 0001 0800"))
        self.assertEqual(font.characters.glyphs(), {0x41: 1, 0x42: 7})

    def test_ranges(self):
        """Glyphs 1, 2 and 7: the last numbers, the first ones and where they are in the list."""
        self.assertEqual(small_font().sizes[0].encode()[32:46], hexed("0002 0002 0007 0001 0007 0000 0002"))

    def test_refuses(self):
        data = small_font().encode()
        for what, broken in (("another mark", b"sfnt" + data[4:]), ("another version", data[:7] + b"\2" + data[8:]), ("a cut one", data[:-2]),
                             ("something behind", data + b"\0")):
            with self.subTest(what), self.assertRaises(FormatError):
                fonts.Font.decode(broken)
        for coded in (hexed("d2 00"), hexed("50"), hexed("f1")):
            with self.subTest(coded.hex()), self.assertRaises(FormatError):
                fonts.unpack(coded, 3)


def made_up():
    """An image with something of every kind."""
    first = resources.Module(
        pictures=[resources.Picture(0x316, small()), resources.Picture(0x108, Gif(1, 4, 8, b"GIF8 and more")),
                  resources.Picture(0x420, Drawn("NAME"))],
        animations=[resources.Picture(0x303, Movie(24, [small(), small()]))],
        sounds=[resources.Data(0, b"MThd!")],
        texts=[["", "one", "two", "one"], ["", "\u0906\u0907", "caf\xe9", "\x80 first"]],
        others=[resources.Data(0, b"\0"), resources.Data(0, b"12345678")],
        colours=[(RED, 1), (0, 1)], rectangles=[((1, 2, 3, 4), 1)])
    second = resources.Module(fonts=[(0, [0, 0]), (1, [1, 0])], files=[small_font(), small_font()])
    second.files[1].script = "more"
    logo = resources.Picture(1, Bitmap(3, 1, (0, 0), [[RED] * 3]))
    return resources.Resources(0x10003, "1.0", "SOMEBODY", [resources.Module(), first, second], logo, ["some", "other"],
                               [resources.Name(0, 1, 0, "A_PICTURE"), resources.Name(6, 1, 1, "BLACK")])


class ResourceImage(unittest.TestCase):
    def setUp(self):
        self.resources = made_up()
        self.data, self.writer = resources.encode(self.resources)

    def words(self, at, count=1):
        return struct.unpack_from(f"<{count}I", self.data, at)

    def module(self, i):
        return 0x140 + self.words(0x140 + 0x14 + 4 * i)[0]

    def test_there_and_back(self):
        found = resources.decode(self.data)
        for name in ("version", "pack_version", "customer", "logo", "languages", "names"):
            self.assertEqual(getattr(found, name), getattr(self.resources, name), name)
        for one, other in zip(found.modules, self.resources.modules, strict=True):
            for name in (*resources.TABLES, "files"):
                self.assertEqual(getattr(one, name), getattr(other, name), name)
        self.assertEqual(resources.encode(found)[0], self.data)

    def test_every_byte_has_a_name(self):
        self.assertEqual(sum(size for _, size in self.writer.spans), len(self.data))

    def test_heads(self):
        self.assertEqual(self.data[:16], b"sres0001" + hexed("10000000 03000100"))
        self.assertEqual(self.data[0x140:0x150], b"tres0001" + hexed("10000000 00000000"))
        at, size = self.words(16, 2)
        self.assertEqual((at, size), (0x140, self.words(0x150)[0]))
        self.assertEqual([self.data[0x11c + 12 * i:][:4] for i in range(3)], [b"logo", b"lang", b"cscs"])
        self.assertEqual(self.words(0x120)[0], at + size)
        self.assertEqual(self.words(self.module(0), 24), (96, 0, 0) * 8)        # an empty module

    def test_a_table_of_pictures(self):
        base = self.module(1)
        at, count, size = self.words(base, 3)
        sizes, places = self.words(base + at, 2)
        self.assertEqual((at, count, sizes, places), (96, 3, 104, 140))
        self.assertEqual(self.data[base + sizes:][:24], struct.pack("<2H2I", 4, 3, 0x316, 24)
                         + struct.pack("<2H2I", 4, 8, 0x108, 25))               # of the GIF, height and width
        _, second, third = self.words(base + places, 3)
        self.assertEqual(self.data[base + second:base + third], self.resources.modules[1].pictures[1].picture.encode() + b"\xad" * 3)

    def test_filling(self):
        base = self.module(1)
        for type_, value in ((2, 0xcd), (5, 0xcd)):
            at, _, _ = self.words(base + 12 * type_, 3)
            kind, size, place = self.words(base + at, 3)
            self.assertEqual(self.data[base + place + size:][:-size % 4], bytes([value]) * (-size % 4))

    def test_texts(self):
        """Equal texts are there once in a language, and their size counts in words."""
        base = self.module(1)
        at = self.words(base + 36)[0]
        (lists, size), (others, _) = self.words(base + at, 2), self.words(base + at + 8, 2)
        places = self.words(base + lists, 4)
        self.assertEqual((others - lists, size, places[1] - places[0], places[3]), (16, 3, 4, places[1]))
        self.assertEqual([self.data[base + place:][:4] for place in places[:3]], [bytes(4), b"one\0", b"two\0"])

    def test_how_a_text_is_kept(self):
        for text, data in (("caf\xe9", b"caf\xe9\0"), ("", b"\0"), ("\u0906", hexed("80 00 0200 0609")),
                           ("\x80", hexed("80 00 0200 8000")), ("\x82a", hexed("80 00 0400 8200 6100")), ("a\x80", b"a\x80\0")):
            with self.subTest(text):
                self.assertEqual(resources.encode_text(text), data)
                self.assertEqual(resources.decode_text(data, 0), text)
        for data in (b"\x81a\0", b"abc", hexed("80 00 0400 0609")):
            with self.subTest(data), self.assertRaises(FormatError):
                resources.decode_text(data, 0)

    def test_fonts_are_shared(self):
        places = self.writer.places
        self.assertEqual(places["fonts", 2, 0, 0], places["fonts", 2, 1, 1])
        self.assertNotEqual(places["fonts", 2, 0, 0], places["fonts", 2, 1, 0])
        self.assertEqual(self.data[places["fonts", 2, 0, 0]:][:4], b"sfon")

    def test_places(self):
        for (name, module, i, *language), at in self.writer.places.items():
            if name == "pictures":
                self.assertTrue(self.data[at:].startswith(self.resources.modules[module].pictures[i].picture.encode()))
            elif name == "texts":
                self.assertEqual(resources.decode_text(self.data, at), self.resources.modules[module].texts[language[0]][i])

    def test_numbers(self):
        self.assertEqual(resources.number(2, 0), 0x40020001)

    def test_refuses(self):
        base = self.module(1)
        at = self.words(base)[0]
        for what, place, value in (("another image", 0, 0), ("a pack outside", 16, 1 << 30), ("another pack", 0x148, 0),
                                   ("texts as words", 0x14c, 1 << 16), ("a table outside", base, 1 << 30),
                                   ("another size of a picture", base + at + 8, 5), ("a picture outside", base + at + 16, 1 << 30)):
            with self.subTest(what), self.assertRaises(FormatError):
                broken = bytearray(self.data)
                struct.pack_into("<I", broken, place, value)
                resources.decode(bytes(broken))

    def run_tool(self, function, **changes):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as said:
            image = Path(folder) / "image"
            image.write_bytes(changes.pop("data", self.data))
            function(SimpleNamespace(**{**dict(image=image, dump=None, out=Path(folder) / "out"), **changes}))
            return said.getvalue(), {str(path.relative_to(folder)): path.read_bytes() for path in Path(folder).rglob("*") if path.is_file()}

    def test_check(self):
        said, _ = self.run_tool(resources.check)
        self.assertIn(f"{len(self.data)} bytes, all the same, {len(self.data)} of them named", said)

    def test_check_notices_a_difference(self):
        """A filling that the writer doesn't make, which decode() doesn't look at."""
        at = self.writer.places["pictures", 1, 2] - 1
        broken = bytearray(self.data)
        broken[at] = 0
        with self.assertRaisesRegex(SystemExit, f"0x{at:06x}"):
            self.run_tool(resources.check, data=bytes(broken))

    def test_extract(self):
        self.resources.modules[1].pictures[1].picture = Gif(1, 8, 8, coded_file("GIF"))
        self.data = resources.encode(self.resources)[0]
        _, files = self.run_tool(resources.extract)
        self.assertEqual(files["out/sounds/40010001.mid"], b"MThd!")
        self.assertEqual(files["out/texts.csv"].decode().splitlines()[2], "0x40010002,one,\u0906\u0907")
        self.assertEqual([name for name in files if "/others/" in name], ["out/others/40010002.bin"])
        with Image.open(io.BytesIO(files["out/pictures/40010001.png"])) as image:
            self.assertEqual((image.size, image.getpixel((1, 1))), ((4, 3), (0, 0xfc, 0, 0x80)))
        self.assertTrue({"out/logo.png", "out/names.csv", "out/values.csv", "out/fonts/01-more-16.png"} <= set(files))

    def test_extract_only_where_git_ignores_it(self):
        for folder, right in (("out/resources", True), ("docs/resources", False), ("dump", True), (".", False)):
            self.assertEqual(resources.ignored(ROOT / folder), right, folder)
        with self.assertRaisesRegex(SystemExit, "not ignored"):
            self.run_tool(resources.extract, out=ROOT / "docs" / "resources")
        self.assertFalse((ROOT / "docs" / "resources").exists())


if __name__ == "__main__":
    unittest.main()
