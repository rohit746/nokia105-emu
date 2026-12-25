#!/usr/bin/env python3
"""Tests of the pictures and packs of resources that this phone has none of (tools/pictures.py,
tools/filepack.py), with made-up contents. tools/resource_runs.py compares the same with the
firmware's own code.

usage: .venv/bin/python -I tests/test_filepack.py   (make unit)
"""
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import filepack  # noqa: E402
import pictures  # noqa: E402
import resources  # noqa: E402
from pictures import CK, CLEAR, VM, FormatError, Frame  # noqa: E402

RED = 0xf800


def small():
    return CK(3, 2, [(1, 2, 3), (4, 5, 6), (7, 8, 9)], [[0, 1, 2], [2, 2, 0]])


def several():
    lines = [[RED, RED, RED], [1, 2, RED]]
    return VM(3, 2, (255, 0, 0), [Frame(lines, 7), Frame(lines), Frame(lines, Frame.PLAIN)])


class Bitmaps(unittest.TestCase):
    def test_there_and_back(self):
        for picture in (small(), several(), CK(4, 1, [(0, 0, 0)] * 256, [[255, 0, 1, 2]])):
            self.assertEqual(pictures.decode(picture.encode()), picture)

    def test_a_ck(self):
        data = small().encode()
        self.assertEqual((data[:2], struct.unpack_from("<2I", data, 0x0a), len(data)), (b"CK", (54 + 12, 40), 54 + 12 + 8))
        self.assertEqual(data[54:62], bytes([3, 2, 1, 0, 6, 5, 4, 0]))
        self.assertEqual(data[-8:], bytes([0, 1, 2, 0, 2, 2, 0, 0]))
        self.assertEqual(small().dots(), [[(7, 8, 9, 255)] * 2 + [CLEAR], [CLEAR, (4, 5, 6, 255), (7, 8, 9, 255)]])

    def test_a_vm(self):
        picture, data = several(), several().encode()
        table, = struct.unpack_from("<I", data, 0x0a)
        self.assertEqual(struct.unpack_from("<2I", data, table), (3, 7))
        first, last = struct.unpack_from("<I", data, table + 8)[0], struct.unpack_from("<I", data, table + 24)[0]
        self.assertEqual(data[first:first + 6], bytes([0, 3, 0, 0xf8, 0, 0]))
        self.assertEqual(data[last:last + 8], bytes([0, 0xf8] * 3 + [0, 0]))
        self.assertEqual([picture.frame_dots(n)[1][0] for n in range(3)], [(0xf8, 0, 0, 255), CLEAR, (0xf8, 0, 0, 255)])

    def test_the_blue_of_the_key(self):
        """The firmware takes its lowest five bits (0x0405abe0)."""
        lines = [[5, 0x20 >> 3]]
        self.assertEqual(VM(2, 1, (0, 0, 0x25), [Frame(lines)] * 2).frame_dots(1)[0][0], CLEAR)

    def test_what_is_none(self):
        for picture in (small(), several()):
            data = picture.encode()
            for broken in (data[:-1], data[:40], data + b"\0", data[:0x1c] + b"\1" + data[0x1d:]):
                self.assertRaises(FormatError, pictures.decode, broken)


class Packs(unittest.TestCase):
    def pack(self):
        texts = {0: ["one", "\u0928", "one", ""], 90: ["x", "y", "z", "z"]}
        return filepack.Pack([None, filepack.Module([resources.Picture(1, small())], [resources.Picture(1, several())],
                                                    [resources.Data(5, b"made up")], texts), filepack.Module(texts={3: ["a"]})])

    def test_there_and_back(self):
        pack = self.pack()
        data = filepack.encode(pack)
        self.assertEqual(filepack.decode(data), pack)
        pack.unknown_4, pack.modules[1].unknown_5c = b"\1" * 260, b"\2" * 24
        self.assertEqual(filepack.decode(filepack.encode(pack)), pack)

    def test_where_the_code_looks(self):
        """As 0x04011812 and those behind it read it."""
        data = filepack.encode(self.pack())
        start, = struct.unpack_from("<I", data)
        self.assertEqual(start, 0x10c)
        places = struct.unpack_from("<64I", data, start + 4)
        self.assertEqual([bool(place) for place in places[:4]], [False, True, True, False])
        module = start + places[1]
        self.assertEqual([struct.unpack_from("<I", data, module + at)[0] for at in (0x30, 0x3c, 0x48, 0x54)], [1, 1, 1, 4])
        texts = module + struct.unpack_from("<I", data, module + 0x50)[0]
        language, words = struct.unpack_from("<IH", data, texts)
        first, second, third, _ = struct.unpack_from("<4I", data, module + language)
        self.assertEqual((first, first == third, words), (language + 16, True, 4))
        self.assertEqual(data[module + first:][:4] + data[module + second:][:6], b"one\0\x80\0\2\0\x28\x09")

    def test_what_is_none(self):
        data = filepack.encode(self.pack())
        for broken in (data[:-8], b"\0" + data[1:], data[:0x108] + b"\x20" + data[0x109:], b""):
            self.assertRaises(FormatError, filepack.decode, broken)
        self.assertRaises(FormatError, filepack.encode, filepack.Pack([None]))


if __name__ == "__main__":
    unittest.main()
