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
from phonefiles import CONTACT_FILE, LISTED_FILE, NOTES, SETTINGS, SETTINGS_HEAD, TONE_FILE, DatedPicture  # noqa: E402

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
        for layout in (TONE_FILE, CONTACT_FILE, LISTED_FILE, NOTES, SETTINGS_HEAD, SETTINGS):
            for _ in range(20):
                data = rnd.randbytes(layout.size)
                self.assertEqual(layout.write(layout.read(data)), data)

    def test_a_long_list(self):
        file = dict(path="E:\\made up", date=dict(day=1, month=2, year=0x304), time=dict(second=5, minute=6, hour=7),
                    date_2=dict(day=8), time_2=dict(hour=9), size=10, kind=phonefiles.A_FOLDER)
        rows = [LISTED_FILE.make(**file), LISTED_FILE.make(kind=phonefiles.A_FILE)]
        data = phonefiles.write_rows(LISTED_FILE, rows)
        self.assertEqual((len(data), phonefiles.read_rows(LISTED_FILE, data)), (2 * 0x224, rows))
        self.assertEqual({n: b for n, b in enumerate(data[0x200:0x224], 0x200) if b},
                         {0x200: 10, 0x202: 1, 0x203: 2, 0x204: 4, 0x205: 3, 0x208: 5, 0x209: 6, 0x20a: 7, 0x20c: 8, 0x214: 9,
                          0x218: 10, 0x220: 2})

    def test_notes_about_mms(self):
        data = NOTES.write(NOTES.make(count=1, notes=[dict(place=phonefiles.NO_NOTE), dict(
            first_line="made up", subject="Hi", sim=1, place=2, time=3, sender="5550100", unread=4, mark=5, box=6)]))
        self.assertEqual((len(data), data[0], data[4 + 0x50c:][:4]), (0x1a94, 1, b"\xff" * 4))
        note = data[0x550:]         # as the code counts, from the count of notes on
        self.assertEqual((note[0x38:0x3f], note[0x23a], note[0x440:0x444], note[0x50a]), (b"made up", 7, b"H\0i\0", 2))
        self.assertEqual([note[at] for at in (0x50c, 0x510, 0x514, 0x540, 0x541, 0x544)], [1, 2, 3, 4, 5, 6])
        self.assertEqual(note[0x518:0x520], b"5550100\0")

    def test_settings_that_came_as_a_message(self):
        head = SETTINGS_HEAD.make(unread=1, sim=2, sender="5550100", used=3, time=4)
        first = SETTINGS.make(name="Made up", proxy="10.0.0.1", port=80, user="u", password="p", access_point="net", page="a.example",
                              next=1)
        second = SETTINGS.make(kind=phonefiles.A_BOOKMARK, bookmark="Made up", bookmark_page="b.example")
        messages = [(head, [first, second]), (head, [second])]
        data = phonefiles.write_settings(messages)
        self.assertEqual((len(data), phonefiles.read_settings(data)), (2 * 0xf4c + 0xf04, messages))
        self.assertEqual({at: data[at] for at in (8, 0xc, 0x19, 0x42, 0x44, 0x48 + 0xc, 0x58, 0x8a, 0x8c, 0xb6, 0xda, 0xf2, 0x15a)},
                         {8: 1, 0xc: 2, 0x19: 0x35, 0x42: 3, 0x44: 4, 0x54: 80, 0x58: 0x4d, 0x8a: 7, 0x8c: 0x31, 0xb6: 0x75, 0xda: 0x70,
                          0xf2: 0x6e, 0x15a: 0x61})
        self.assertEqual((data[0xf4c + 0xcc8], data[0xf4c + 0xcfa], data[0xf4c + 0xcfc]), (0x4d, 7, 0x62))
        self.assertRaises(ValueError, phonefiles.read_settings, data[:-1])
        self.assertRaises(ValueError, phonefiles.write_settings, [(head, [second, second])])
        self.assertRaises(ValueError, phonefiles.write_settings, [(head, [first])])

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
