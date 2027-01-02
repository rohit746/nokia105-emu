#!/usr/bin/env python3
"""Tests of the files that tools/media_runs.py makes for the firmware's decoders, and of what it
expects of them. They need no dump; the tool itself does the whole with yours (make media).

usage: .venv/bin/python -I tests/test_media.py   (make unit)
"""
import io
import math
import struct
import sys
import unittest
import wave
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import media_runs as media  # noqa: E402


class Pictures(unittest.TestCase):
    def setUp(self):
        self.image = media.picture(37, 23)

    def read(self, data):
        with Image.open(io.BytesIO(data)) as opened:
            return opened.format, opened.convert("RGB")

    def test_our_bmp_is_read_back_by_pillow(self):
        for bits, packed in (4, False), (8, True):
            kind, found = self.read(media.bmp(self.image, bits, packed))
            self.assertEqual((kind, found.size), ("BMP", self.image.size))
            wanted = self.image.quantize(1 << bits).convert("RGB")
            self.assertEqual(found.tobytes(), wanted.tobytes(), f"{bits} bits")

    def test_our_bmp_of_16_bits_has_5_for_each_colour(self):
        _, found = self.read(media.bmp(self.image, 16))
        for a, b in zip(found.get_flattened_data(), self.image.get_flattened_data()):
            self.assertEqual([v >> 3 for v in a], [v >> 3 for v in b])

    def test_our_bmp_of_32_bits_has_a_plain_head(self):
        data = media.bmp(self.image, 32)
        self.assertEqual(struct.unpack_from("<I", data, 14)[0], 40)
        self.assertEqual(self.read(data)[1].tobytes(), self.image.tobytes())

    def test_a_run_ends_where_the_dots_change(self):
        self.assertEqual(list(media.runs([5, 5, 5, 1, 2, 3, 3, 3])), [[5, 5, 5], [1, 2, 3], [3, 3]])
        self.assertEqual(list(media.runs([1, 2])), [[1], [2]])

    def test_a_wbmp_has_its_size_in_bytes_of_7_bits(self):
        data = media.wbmp(Image.new("L", (200, 3), 255))
        self.assertEqual(data[:5], bytes([0, 0, 0x81, 0x48, 3]))
        self.assertEqual(data[5:], bytes([0xff] * 75))

    def test_the_dither_goes_by_the_line_of_the_file(self):
        grey = Image.new("RGB", (4, 4), (100, 100, 100))
        plain, turned = list(media.dithered(grey, range(4))), list(media.dithered(grey, range(3, -1, -1)))
        self.assertNotEqual(plain, turned)
        self.assertEqual([plain[4 * y:4 * y + 4] for y in range(4)], [turned[4 * y:4 * y + 4] for y in range(3, -1, -1)])
        for r, g, b in plain:
            self.assertIn((r, g, b), {(r, g, b) for r in (12, 13) for g in (24, 25, 26) for b in (12, 13)})

    def test_the_lines_of_a_file(self):
        self.assertEqual(list(media.lines_of_file("BMP", 3)), [2, 1, 0])
        self.assertEqual(list(media.lines_of_file("GIF", 3)), [0, 1, 2])
        self.assertEqual(media.lines_of_file("GIF with lines in turn", 9), [0, 5, 3, 6, 2, 7, 4, 8, 1])

    def test_blue_leaks_into_green(self):
        found = list(media.of_bmp("BMP of 16 bits", Image.new("RGB", (1, 1), (0, 8, 0x80))))
        self.assertEqual(found, [(0, 3, 16)])
        self.assertEqual(list(media.of_bmp("BMP of 24 bits", self.image)), [])


class Sounds(unittest.TestCase):
    def test_adpcm_there_and_back(self):
        sides = media.tone(8000, 440, 200), media.tone(8000, 300, 200)
        data, heard = media.ima_encode(sides[:1], 256)
        self.assertEqual(media.ima_decode(data, 256), heard[0])
        self.assertEqual(len(heard[0]) % media.ima_samples(256, 1), 0)
        self.assertLess(max(abs(a - b) for a, b in zip(heard[0][40:], sides[0][40:])), 800)
        both, two = media.ima_encode(sides, 512)
        self.assertEqual(len(both) % 512, 0)
        self.assertEqual([len(side) for side in two], [len(two[0])] * 2)

    def test_a_step_stays_in_the_table(self):
        self.assertEqual(media.ima_next(0, 0, 0), (0, 0))
        self.assertEqual(media.ima_next(15, -32768, 88), (-32768, 88))
        self.assertEqual(media.ima_next(7, 32767, 88), (32767, 88))

    def test_our_wav_is_read_back(self):
        samples = media.tone(22050, 1000, 20)
        with wave.open(io.BytesIO(media.wav(1, 1, 22050, 16, 2, struct.pack(f"<{len(samples)}h", *samples)))) as found:
            self.assertEqual(found.getparams()[:4], (1, 2, 22050, len(samples)))
            self.assertEqual(list(struct.unpack(f"<{len(samples)}h", found.readframes(len(samples)))), samples)

    def test_a_midi_file(self):
        data = media.midi([(69, 480)])
        self.assertEqual(data[:14], b"MThd" + struct.pack(">I3H", 6, 0, 1, 480))
        size, = struct.unpack_from(">I", data, 18)
        self.assertEqual((len(data) - 22, data[-3:]), (size, b"\xff\x2f\x00"))
        self.assertIn(bytes([0, 0x90, 69, 100, 0x83, 0x60, 0x80, 69, 0]), data)

    def test_how_loud_a_pitch_is(self):
        both = [a + b for a, b in zip(media.tone(8000, 440, 200, 1000), media.tone(8000, 880, 200, 300))]
        for pitch, wanted in (440, 1000), (880, 300), (660, 0):
            self.assertAlmostEqual(media.loudness(both, pitch, 8000), wanted, delta=3)

    def test_our_frames_of_mp3_have_the_length_that_their_head_says(self):
        for kilobits, size in (32, 104), (128, 417), (320, 1044):
            frames = media.mp3(3, kilobits)
            self.assertEqual([len(f) for f in frames], [size] * 3)
            self.assertEqual(frames[0][:2], bytes([0xff, 0xfb]))
            self.assertEqual([int.from_bytes(f[4:6], "big") >> 7 for f in frames], [0, media.LENT, 2 * media.LENT])
            self.assertEqual(frames[2][6:36], bytes(30))
            for frame in frames:                            # no other head inside
                self.assertFalse(any(a == 0xff and b >= 0xe0 for a, b in zip(frame[2:], frame[3:])))
        self.assertEqual(media.mp3(1, 128)[0][2] >> 4, 9)

    def test_the_bytes_of_a_pair_change_places(self):
        self.assertEqual(media.swapped(b"abcde"), b"badce")
        self.assertEqual(media.swapped(media.swapped(b"abcd")), b"abcd")

    def test_the_place_of_a_piece(self):
        self.assertEqual(media.place_of([3, 4], [1, 2, 3, 4, 3, 4]), 2)
        self.assertEqual(media.place_of([6], [1, 2, 6]), 2)
        self.assertIsNone(media.place_of([4, 5], [1, 2, 3, 4]))
        self.assertIsNone(media.place_of([], [1]))

    def test_the_pitch_of_a_tone(self):
        for pitch in 440, 880:
            found = media.pitch_of(media.tone(32000, pitch, 100), 32000)
            self.assertAlmostEqual(found, pitch, delta=pitch / 200)


class Arithmetic(unittest.TestCase):
    def test_the_filter_keeps_high_tones_only(self):
        b, a = media.high_pass(300, 8000)
        low, high = (list(media.filtered(media.tone(8000, pitch, 100), b, a))[200:] for pitch in (50, 2000))
        self.assertLess(max(low), 8000 * 0.04)
        self.assertGreater(max(high), 8000 * 0.98)

    def test_the_transform_finds_a_wave(self):
        points = 16
        numbers = [part for n in range(points) for part in (math.cos(2 * math.pi * 3 * n / points), math.sin(2 * math.pi * 3 * n / points))]
        found = media.transform(numbers, points)
        self.assertEqual([round(v, 6) + 0.0 for v in found], [1.0 if i == 6 else 0.0 for i in range(2 * points)])


if __name__ == "__main__":
    unittest.main()
