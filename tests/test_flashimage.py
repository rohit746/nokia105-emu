#!/usr/bin/env python3
"""Tests of what takes the firmware in the flash apart and builds it again
(tools/flashimage.py), of the encoder of its LZMA streams (tools/lzma_pack.py) and of
the DSP's image (tools/dspimage.py). They need no dump: the flash is the made-up one
of tests/test_flashmap.py. tools/flashimage.py check does the same with yours.

usage: .venv/bin/python -I tests/test_flashimage.py   (make unit)
"""
import hashlib
import random
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import dspimage  # noqa: E402
import flashimage  # noqa: E402
import flashmap  # noqa: E402
import lzma_engine  # noqa: E402
import lzma_pack  # noqa: E402
import test_flashmap  # noqa: E402
from flashimage import Image, pack  # noqa: E402


def mixed(seed, size):
    """Bytes with runs, repeats and zeros, as code and tables have them."""
    rnd, out = random.Random(seed), bytearray()
    while len(out) < size:
        kind = rnd.randrange(4)
        if kind == 0:
            out += rnd.randbytes(rnd.randrange(1, 40))
        elif kind == 1:
            out += bytes(rnd.randrange(1, 700))
        elif kind == 2 and out:
            at = rnd.randrange(len(out))
            out += out[at:at + rnd.randrange(2, 300)]
        else:
            out += bytes([rnd.randrange(256)]) * rnd.randrange(1, 30)
    return bytes(out[:size])


class Linker(unittest.TestCase):
    """pack(), and flashmap.unpack() as the way back."""

    def test_there_and_back(self):
        for seed in range(30):
            data = mixed(seed, 1 + seed * 97)
            self.assertEqual(flashmap.unpack(pack(data), 0, len(data)), (data, len(pack(data))))
        self.assertEqual(pack(b""), b"")

    def test_its_choices(self):
        # a literal, then zeros; a literal and a copy of 4 from 1 back; the nearest of two that are as long
        self.assertEqual(pack(b"\7\0\0"), bytes([0x22, 7]))
        self.assertEqual(pack(b"\7" * 5), bytes([0x2a, 7, 1]))
        self.assertEqual(pack(b"abcXabcYabc")[-3:], bytes([0x1a, ord("Y"), 4]))

    def test_zeros_before_a_copy_that_is_no_longer(self):
        self.assertEqual(pack(b"\1\0\0\0" * 2), bytes([0x32, 1, 0x29, 4]))
        self.assertEqual(pack(bytes(300)), bytes([0x01, 255, 0x01, 45]))     # 255 at most, and no copy instead

    def test_many_literals(self):
        data = random.Random(1).randbytes(600)
        self.assertEqual(flashmap.unpack(pack(data), 0, 600)[0], data)


class Lzma(unittest.TestCase):
    def back(self, data, *settings):
        stream = lzma_pack.pack(data, *settings)
        result, left, out = lzma_engine.decode(stream + b"\0\0\0", len(data))
        self.assertEqual(out, data)
        self.assertLessEqual(left, 4)
        return stream

    def test_there_and_back(self):
        for seed in range(12):
            data = mixed(100 + seed, 1 + 700 * seed)
            self.back(data)
            self.back(data, lzma_pack.DSP)

    def test_the_header(self):
        stream = self.back(b"made up " * 20)
        self.assertEqual(lzma_pack.HEADER.unpack(stream[:13]), (0x5a, 1 << 24, 160))
        self.assertEqual(lzma_pack.HEADER.unpack(self.back(b"made up", lzma_pack.DSP)[:13]), (0x5a, 1 << 18, 7))

    def test_the_same_bytes_as_ever(self):
        """The streams of the firmware come back only from these very choices, so they mustn't change."""
        streams = b"".join(lzma_pack.pack(mixed(seed, 4096), how) for seed in range(8) for how in (lzma_pack.FLASH, lzma_pack.DSP))
        self.assertEqual(hashlib.sha256(streams).hexdigest()[:16], "57153e005fbaff71")


class TheImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.flash = bytes(test_flashmap.made_up().data)
        cls.image = Image.decode(cls.flash)
        cls.built = cls.image.encode(cls.flash)

    def test_what_was_built_has_the_same_parts(self):
        again = Image.decode(self.built)
        for name in ("code", "loaded", "chips", "layouts", "key", "secure", "user", "rsrc", "kernel", "places"):
            self.assertEqual(getattr(again, name), getattr(self.image, name), name)
        self.assertEqual(again.encode(self.built), self.built)

    def test_the_storage_stays(self):
        start = self.image.layouts[0]["parameters"]
        self.assertEqual(self.built[start:], self.flash[start:])
        backup = slice(0x58, 0x78)
        self.assertEqual(self.built[backup], self.flash[backup])

    def test_a_change_moves_what_is_behind_it(self):
        image = Image.decode(self.flash)
        image.user = image.user[:100] + random.Random(3).randbytes(3000) + image.user[3100:]
        built = image.encode(self.flash)
        found, before = flashmap.derive(built), flashmap.derive(self.built)
        self.assertGreater(found["kern"][0], before["kern"][0])
        self.assertEqual(Image.decode(built).user, image.user)
        self.assertEqual(Image.decode(built).kernel, self.image.kernel)

    def test_no_room(self):
        image = Image.decode(self.flash)
        image.kernel = random.Random(4).randbytes(4 << 20)
        image.kernel_part = {**image.kernel_part, "unpacked": len(image.kernel)}
        with self.assertRaisesRegex(ValueError, "than there is room for"):
            image.encode(self.flash)

    def test_more_than_the_phone_has_addresses_for(self):
        for name, (size, most) in self.image.rooms().items():
            image = Image.decode(self.flash)
            setattr(image, name, bytes(most + 1))
            with self.assertRaisesRegex(ValueError, f"{name} has {most + 1} bytes, and the phone takes {most} at most"):
                image.encode(self.flash)

    def test_every_header_comes_back(self):
        rnd = random.Random(5)
        for name, layout in vars(flashimage).items():
            if isinstance(layout, flashimage.Layout):
                data = rnd.randbytes(layout.size)
                self.assertEqual(layout.write(layout.read(data)), data, name)

    def test_the_copy_of_the_identities(self):
        numbers = [f"a{n}23456789012345" for n in range(4)]
        data = flashimage.IMEI_BACKUP.write({"numbers": numbers})
        self.assertEqual((len(data), data[:2]), (flashmap.IMEI_BACKUP, bytes([0x0a, 0x32])))
        self.assertEqual(flashimage.IMEI_BACKUP.read(data)["numbers"], numbers)

    def test_tags(self):
        self.assertEqual(flashimage.Tag().read(b"LIAT"), "TAIL")
        self.assertEqual(flashimage.Tag(8).write("ABCDEFGH"), b"DCBAHGFE")
        self.assertRaises(ValueError, flashimage.Tag().write, "LONGER")

    def test_a_table_of_a_wrong_size(self):
        self.assertRaises(ValueError, flashimage.read_table, flashimage.LOAD, bytes(17))


class Dsp(unittest.TestCase):
    TABLES = [b"ab", b"", b"cdefgh"]

    def image(self):
        code = b"\1\2" * 20
        return dspimage.Image({1: dspimage.Program(code, self.TABLES), 2: dspimage.Program(code * 2, None), 3: None, 4: None, 5: None})

    def test_there_and_back(self):
        data = self.image().encode()
        found = dspimage.Image.decode(data)
        self.assertEqual(found, self.image())
        self.assertEqual(found.encode(), data)
        self.assertEqual(struct.unpack_from("<10I", data), (1, 29, 2, 40, 3, 3, 4, 4, 5, 5))

    def test_items_of_the_storage(self):
        """A phone's own program, item 4, and its tables, item 8."""
        program = dspimage.Program(b"\1\2" * 9, self.TABLES, dspimage.END + b"more")
        self.assertEqual(dspimage.Program.decode(program.encode()), program)
        patch = dspimage.Patch(self.TABLES)
        data = patch.encode()
        self.assertEqual((data[-4:], dspimage.Patch.decode(data)), (bytes.fromhex("a5a55a5a"), patch))
        self.assertEqual(program.encode()[18 + 4:-8], data[:-4])
        self.assertRaises(dspimage.FormatError, dspimage.Patch.decode, data[:-2])
        self.assertRaises(dspimage.FormatError, dspimage.Patch.decode, b"")

    def test_refuses(self):
        data = self.image().encode()
        for bad in (data[:-2], data + b"\0\0", data[:30]):
            self.assertRaises(dspimage.FormatError, dspimage.Image.decode, bad)
        program = dspimage.Program(b"", self.TABLES).encode()
        self.assertRaises(dspimage.FormatError, dspimage.Program.decode, program[:-2])


if __name__ == "__main__":
    unittest.main()
