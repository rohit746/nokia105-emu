#!/usr/bin/env python3
"""Tests of the formats of the phone's own files (phonefiles.py), with made-up contents.

usage: .venv/bin/python -I tests/test_phonefiles.py   (make unit)
"""
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import phonefiles  # noqa: E402
import records  # noqa: E402
from phonefiles import CONTACT_FILE, TONE_FILE, DatedPicture  # noqa: E402

PATH = "D:\\Tones\\made up.mp3"


class Files(unittest.TestCase):
    def test_a_picture_with_a_date(self):
        data = b"dots" + bytes.fromhex("00012345 07ea 0c 19 0d 1e 3b")
        picture = DatedPicture.decode(data)
        self.assertEqual((picture.picture, picture.size, picture.written), (b"dots", 74565, (2026, 12, 25, 13, 30, 59)))
        self.assertEqual(picture.encode(), data)
        self.assertRaises(ValueError, DatedPicture.decode, data[-10:])

    def test_names_of_tones(self):
        """One behind the other, as many as there are."""
        rows = [TONE_FILE.make(path=PATH), TONE_FILE.make(), TONE_FILE.make(path="E:\\x.mid")]
        data = phonefiles.write_rows(TONE_FILE, rows)
        self.assertEqual((TONE_FILE.size, len(data)), (0x202, 3 * 0x202))
        self.assertEqual(phonefiles.read_rows(TONE_FILE, data), rows)
        self.assertRaises(ValueError, phonefiles.read_rows, TONE_FILE, data[:-1])

    def test_a_contacts_file(self):
        self.assertEqual(CONTACT_FILE.size, 0x210)
        data = CONTACT_FILE.write(CONTACT_FILE.make(length=len(PATH), path=PATH))
        self.assertEqual(data[4:8] + data[8:12], bytes([len(PATH), 0, 0, 0]) + "D:".encode("utf-16-le"))
        self.assertEqual(records.irregular(CONTACT_FILE.read(data)), 0)

    def test_any_bytes_come_back(self):
        rnd = random.Random(193)
        for layout in (TONE_FILE, CONTACT_FILE):
            for _ in range(20):
                data = rnd.randbytes(layout.size)
                self.assertEqual(layout.write(layout.read(data)), data)

    def test_the_sizes_of_the_storage(self):
        sizes = {"SOME APP": 12, "TOTAL NV SIZE:": 4096}
        data = phonefiles.write_sizes(sizes)
        self.assertEqual(data[:22], b"SOME APP  12" + bytes(8) + b"\r\n")
        self.assertEqual(phonefiles.read_sizes(data), sizes)

    def test_samples(self):
        self.assertEqual(phonefiles.write_samples([1, -2]), bytes.fromhex("0100feff"))
        self.assertEqual(phonefiles.read_samples(bytes.fromhex("0100feff")), [1, -2])


if __name__ == "__main__":
    unittest.main()
