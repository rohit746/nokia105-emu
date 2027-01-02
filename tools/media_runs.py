#!/usr/bin/env python3
"""The firmware's own decoders of pictures and sounds, on files made here (docs/DECODERS.md).

usage: .venv/bin/python -I tools/media_runs.py [CASE ...] [--module NAME,...] [--out DIR]

Each case boots the phone in the emulator, borrows one of its threads, as
tools/drivers.py does, puts a file of ours into its memory and calls what its
applications call. What comes out is compared with what we, or Pillow, make of
the same file (CASES). Without a CASE it runs all of them; it ends with an
error when something differs.

--module lists what the functions of these modules of the ledger got, gave
back and called in the cases, as tools/drivers.py does for the drivers.
--out keeps the files of ours, and what the phone played of them.

Nothing here comes from the firmware: the pictures are gradients with a disc,
the sounds are tones.
"""
import argparse
import cmath
import concurrent.futures
import contextlib
import io
import math
import random
import shutil
import struct
import sys
import tempfile
import wave
from functools import partial
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import drivers  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import resource_runs  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402

CASES = {
    "pictures": "BMP, WBMP, GIF and JPEG files through the decoder that the applications use",
    "jpeg": "JPEG files of each kind through the library in software, which takes the progressive ones, and through the block",
    "shrink": "JPEG files made smaller, or coded again, by the library in software",
    "wav": "WAV files, plain and ADPCM, through the sound service: the samples that come out of the decoder",
    "mp3": "the heads of MP3 frames of every rate: what the firmware reads out of them; the DSP decodes the rest",
    "control": "pause, go on, go to a place, progress and stop, on noise in a WAV file: the samples say where it is",
    "frames": "whole MP3 frames through the sound service, the DSP played here: what it is handed, and its samples on their way out",
    "recorder": "a tone through the encoder of the recorder, which writes ADPCM: our decoder gets it back",
    "midi": "a MIDI file through the same: the pitch of its notes",
    "voice": "a tone through parts of the library for the voice of a call, against the same arithmetic here",
}
ALLOC, FREE, SLEEP = 0x0400bb6e, 0x0400bd3e, 0x00019da8
HEAD_READ, DECODER_OPEN, DECODER_RUN, DECODER_CLOSE = 0x080b9c6e, 0x080b99de, 0x080b9a76, 0x080b9bd4
JPEG_DECODE, JPEG_SHRINK = 0x080cc3b4, 0x080cc148
SOUND_CREATE, SOUND_FIND, SOUND_COMMAND = 0x04014660, 0x040151da, 0x040149ec
SOUND_CLOSE = 0x040143fc
PLAY, PAUSE, GO_ON, STOP, GO_TO, INFO, PROGRESS = 1, 3, 4, 5, 8, 0xa, 0xb       # commands of 0x040149ec
MP3_HEAD = 0x08273db0
# the DSP as the decoder of MP3: the two orders that the ARM sends it, and the two answers it takes
DSP_READY_ASKED, DSP_FRAME_ASKED, DSP_READY, DSP_FRAME_DONE = 0x08244a6c, 0x08244a8e, 0x08084b7c, 0x08084b90
DSP_FRAME, DSP_SAMPLES = 0x40019000, 0x40019e00         # the memory that both reach: three numbers and the frame; the samples
ADPCM_START, ADPCM_RATE, ADPCM_ENCODE, ADPCM_HEAD = 0x0826613a, 0x0826615a, 0x08265fe8, 0x082661e8
RX_MEMORY, RX_OPEN, RX_RUN = 0x04090778, 0x040903ac, 0x04090984        # ARM code, unlike the others
BIQUAD_OPEN, BIQUAD, CLIP, FFT, FFT_BACK = 0x04089fb8, 0x04081428, 0x0408ad60, 0x0408a34c, 0x0408a724
WAV_SAMPLES = 0x0820363c                # what the WAV decoder calls with each piece: left, right, how many
FRAMES = 15                             # MP3 frames in a run: each leaves an order that the DSP would take, and after some 35 the queue is full
PIECE = 160                             # samples in one
MIDI_KIND, WAV_KIND, MP3_KIND = 0, 5, 6              # kinds of a sound's file (0x0400ea06)
KINDS = {"BMP": 2, "WBMP": 3, "GIF": 4, "JPEG": 5}     # what 0x080b9c6e calls a picture
RGB565 = 8                              # the format of 0x080cc3b4's target
QUALITIES = 30, 50, 75, 90, 100         # what 0x08264aa8 makes of the numbers 0 to 4
MEAN = 12                               # how far the brightness of a picture that was made smaller may be away, on average
LIBRARY = 16                            # how far apart the colours of a JPEG in passes may be: Pillow's transform is another
NEAR = 32                               # how far apart the colours of a JPEG from the block may be


# our files

def picture(width, height, seed=66):
    """A picture of our own: gradients, a few upright lines and a disc."""
    rnd, image = random.Random(seed), Image.new("RGB", (width, height))
    lines = {rnd.randrange(width) // 2: tuple(rnd.randrange(256) for _ in range(3)) for _ in range(3)}
    for y in range(height):
        for x in range(width):
            dot = x * 255 // max(1, width - 1), y * 255 // max(1, height - 1), 255 - (x + y) * 255 // (width + height)
            if (2 * x - width) ** 2 + (2 * y - height) ** 2 < (min(width, height) // 2) ** 2:
                dot = 230, 60, 40
            image.putpixel((x, y), lines.get(x // 2, dot))
    return image


def coded(image, kind, **settings):
    out = io.BytesIO()
    image.save(out, kind, **settings)
    return out.getvalue()


def runs(row):
    """A line in pieces: dots that are equal, or three that aren't."""
    while row:
        count = next((i for i, dot in enumerate(row) if dot != row[0]), len(row))
        if count == 1 and len(row) >= 3 and row[1] != row[2]:
            count = 3
        yield row[:count]
        row = row[count:]


def bmp(image, bits, packed=False):
    """A BMP of 4 bits, of 16 (5 for each colour), or of 8 in runs, which Pillow doesn't write, or of 32, which it
    writes with one head or another, by its version."""
    across, down = image.size
    if bits == 16:
        palette, dots = b"", [r >> 3 << 10 | g >> 3 << 5 | b >> 3 for r, g, b in image.convert("RGB").get_flattened_data()]
    elif bits == 32:
        palette, dots = b"", [r << 16 | g << 8 | b for r, g, b in image.convert("RGB").get_flattened_data()]
    else:
        few = image.quantize(1 << bits)
        colours = few.getpalette("RGB") + [0] * (3 << bits)
        palette = b"".join(bytes([*colours[3 * i:3 * i + 3][::-1], 0]) for i in range(1 << bits))
        dots = list(few.get_flattened_data())
    data = bytearray()
    for y in range(down - 1, -1, -1):
        row = dots[y * across:(y + 1) * across]
        if packed:
            for run in runs(row):       # those that differ get a zero to an even end
                data += bytes([len(run), run[0]] if len(set(run)) == 1 else [0, len(run), *run, 0])
            data += bytes([0, 0])
        else:
            line = (struct.pack(f"<{across}{'H' if bits == 16 else 'I'}", *row) if bits in (16, 32) else
                    bytes(a << 4 | b for a, b in zip(row[::2], [*row[1::2], 0])))
            data += line + bytes(-len(line) % 4)
    if packed:
        data += bytes([0, 1])
    start = 54 + len(palette)
    return (struct.pack("<2sI4xI", b"BM", start + len(data), start)
            + struct.pack("<3I2H6I", 40, across, down, 1, bits, int(packed), len(data), 0, 0, 0, 0) + palette + data)


def wbmp(image):
    """A picture of black and white as WAP pages had them: the kind 0, two sizes of 7 bits a byte, the dots."""
    image = image.convert("1")
    return b"\0\0" + b"".join((bytes([n >> 7 | 0x80]) if n >> 7 else b"") + bytes([n & 0x7f]) for n in image.size) + image.tobytes()


def tone(rate, pitch, ms, peak=8000):
    return [round(peak * math.sin(2 * math.pi * pitch * n / rate)) for n in range(rate * ms // 1000)]


def wav(tag, channels, rate, bits, block, data, extra=b""):
    head = struct.pack("<2H2I2H", tag, channels, rate, rate * block // (1 if tag == 1 else ima_samples(block, channels)), block, bits) + extra
    chunks = b"fmt " + struct.pack("<I", len(head)) + head + b"data" + struct.pack("<I", len(data)) + data
    return b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks


IMA_INDEX = -1, -1, -1, -1, 2, 4, 6, 8
IMA_STEPS = [7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
             130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060,
             1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484,
             7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767]


def ima_samples(block, channels):
    """The samples of a channel in a block: one in the head, two in each byte behind it."""
    return (block - 4 * channels) * 2 // channels + 1


def ima_next(code, before, index):
    """(sample, index) after a code of 4 bits, as the IMA's recommendation has it."""
    step = IMA_STEPS[index]
    change = (step >> 3) + (step if code & 4 else 0) + (step >> 1 if code & 2 else 0) + (step >> 2 if code & 1 else 0)
    return (max(-0x8000, min(0x7fff, before - change if code & 8 else before + change)),
            max(0, min(88, index + IMA_INDEX[code & 7])))


def ima_encode(sides, block):
    """(the blocks of an IMA ADPCM file, the samples that it stands for) of one or two lists of samples."""
    count, out, index, heard = ima_samples(block, len(sides)), bytearray(), [0] * len(sides), [[] for _ in sides]
    for start in range(0, len(sides[0]) - count + 1, count):
        codes = []
        for c, side in enumerate(sides):
            before = side[start]
            out += struct.pack("<hBx", before, index[c])
            heard[c].append(before)
            row = []
            for wanted in side[start + 1:start + count]:
                code = min(range(16), key=lambda k: abs(ima_next(k, before, index[c])[0] - wanted))
                before, index[c] = ima_next(code, before, index[c])
                row.append(code)
                heard[c].append(before)
            codes.append([row[i] | row[i + 1] << 4 for i in range(0, len(row), 2)])
        for i in range(0, len(codes[0]), 4):        # four bytes of each side in turn
            for row in codes:
                out += bytes(row[i:i + 4])
    return bytes(out), heard


def ima_decode(data, block):
    """The samples of the whole blocks of one side."""
    out = []
    for start in range(0, len(data) - block + 1, block):
        sample, index = struct.unpack_from("<hB", data, start)
        out.append(sample)
        for byte in data[start + 4:start + block]:
            for code in byte & 15, byte >> 4:
                sample, index = ima_next(code, sample, index)
                out.append(sample)
    return out


LENT = 31                               # bytes more that each of our MP3 frames says it has in those before it


def mp3(count, kilobits=128, seed=66):
    """Frames of MPEG 1, layer III at 44100 Hz, two sides: a head, 32 bytes of side information and noise. The first 9
    bits of the side information, main_data_begin, say how many bytes of a frame's data lie in those before it: LENT more
    in each. The ARM reads nothing but that and the head, so the rest need not decode."""
    rnd, size = random.Random(seed), 144_000 * kilobits // 44100
    index = (32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320).index(kilobits) + 1
    return [bytes([0xff, 0xfb, index << 4, 0x40]) + struct.pack(">H", LENT * n << 7) + bytes(30)
            + bytes(rnd.randrange(0x80) for _ in range(size - 36)) for n in range(count)]


def swapped(data):
    """Bytes with the two of each pair the other way round, as the DSP takes them."""
    return b"".join(data[i:i + 2][::-1] for i in range(0, len(data), 2))


def place_of(piece, samples):
    """Where a piece of noise is in all of it, or None."""
    return next((i for i in range(len(samples) - len(piece) + 1) if samples[i:i + len(piece)] == piece), None) if piece else None


def midi(notes, program=80, ticks=480):
    """A MIDI file of one track at 120 beats a minute: notes one after the other, each (key, ticks it sounds)."""
    def length(n):
        return (bytes([n >> 7 | 0x80]) if n >> 7 else b"") + bytes([n & 0x7f])
    track = bytes([0, 0xff, 0x51, 3]) + (500_000).to_bytes(3, "big") + bytes([0, 0xc0, program])
    for key, long in notes:
        track += bytes([0, 0x90, key, 100]) + length(long) + bytes([0x80, key, 0])
    track += bytes([0, 0xff, 0x2f, 0])
    return b"MThd" + struct.pack(">I3H", 6, 0, 1, ticks) + b"MTrk" + struct.pack(">I", len(track)) + track


# what should come out

DITHER = 0x5140, 0x3726, 0x4051, 0x2637         # the tables at 0x082c46c0 and 0x081508e0: four bits for each dot


def dithered(image, order):
    """A picture in 16 bits as the decoders of BMP and GIF make it (0x082350d8, 0x080eff86). order has for each
    line which one of its file it is: that, not its place, says what is added to it."""
    for i, (r, g, b) in enumerate(image.convert("RGB").get_flattened_data()):
        add = DITHER[order[i // image.width] & 3] >> 4 * (i % image.width & 3) & 15
        yield r + add - (r >> 5) >> 3, g + (add >> 1) - (g >> 6) >> 2, b + add - (b >> 5) >> 3


def rgb565(data):
    return [(w >> 11, w >> 5 & 0x3f, w & 0x1f) for w, in struct.iter_unpack("<H", data)]


def of_bmp(what, image):
    """What the decoder of BMP makes of two kinds in its own ways: of 16 bits the highest bit of blue comes into the
    lowest of green (0x082358d8 takes 0x7ff0 for the upper two colours, where 0x7fe0 would be theirs); of one in
    runs the dither starts again with each run, and has one line of its table for all (0x08235d20)."""
    dots = list(image.get_flattened_data())
    if "16 bits" in what:
        yield from ((r >> 3, g >> 3 << 1 | b >> 7, b >> 3) for r, g, b in dots)
    for y in range(image.height) if "in runs" in what else ():
        for run in runs(dots[y * image.width:(y + 1) * image.width]):
            for i, (r, g, b) in enumerate(run):
                add = DITHER[image.height & 3] >> 4 * (i & 3) & 15
                yield r + add - (r >> 5) >> 3, g + (add >> 1) - (g >> 6) >> 2, b + add - (b >> 5) >> 3


def lines_of_file(what, height):
    """For each line of a picture, which one of its file it is: a BMP has the lowest line first, and a GIF may
    have every eighth first, then those between."""
    if what.startswith("BMP"):
        return range(height - 1, -1, -1)
    if "in turn" in what:
        file = [*range(0, height, 8), *range(4, height, 8), *range(2, height, 4), *range(1, height, 2)]
        return [file.index(y) for y in range(height)]
    return range(height)


def high_pass(pitch, rate):
    """(b, a) of a Butterworth filter of the second order: y[n] = b x[n...] - a[1:] y[n - 1...]."""
    w = math.tan(math.pi * pitch / rate)
    scale = 1 + math.sqrt(2) * w + w * w
    return (1 / scale, -2 / scale, 1 / scale), (1, 2 * (w * w - 1) / scale, (1 - math.sqrt(2) * w + w * w) / scale)


def filtered(samples, b, a):
    x1 = x2 = y1 = y2 = 0
    for x in samples:
        y = b[0] * x + b[1] * x1 + b[2] * x2 - a[1] * y1 - a[2] * y2
        x1, x2, y1, y2 = x, x1, y, y1
        yield max(-0x8000, min(0x7fff, y))


def transform(numbers, points):
    """The Fourier transform of complex numbers, divided by how many there are."""
    given = [complex(*numbers[2 * n:2 * n + 2]) for n in range(points)]
    found = [sum(v * cmath.exp(-2j * math.pi * k * n / points) for n, v in enumerate(given)) / points for k in range(points)]
    return [part for v in found for part in (v.real, v.imag)]


def far(drawn, image):
    """The largest difference of a colour, of 255, between dots in 16 bits and a picture."""
    return max(max(abs((r << 3) - a), abs((g << 2) - b), abs((v << 3) - c))
               for (r, g, v), (a, b, c) in zip(drawn, image.convert("RGB").get_flattened_data(), strict=True))


def mean(drawn, image):
    """The mean difference of a colour between the same."""
    each = [abs(a - b) for (r, g, v), dot in zip(drawn, image.convert("RGB").get_flattened_data(), strict=True)
            for a, b in zip((r << 3, g << 2, v << 3), dot)]
    return sum(each) / len(each)


def pitch_of(samples, rate):
    """The pitch of a note: where the samples are most like themselves a little later."""
    def alike(lag):
        return sum(a * b for a, b in zip(samples, samples[lag:len(samples) // 2 + lag]))
    lags = range(rate // 1500, rate // 200)
    found = {lag: alike(lag) for lag in lags}
    best = max(found.values())
    first = next(lag for lag in lags if found[lag] > 0.9 * best and found[lag] >= max(found.get(lag - 1, 0), found.get(lag + 1, 0)))
    before, here, after = found.get(first - 1, found[first]), found[first], found.get(first + 1, found[first])
    bend = before - 2 * here + after
    return rate / (first + ((before - after) / 2 / bend if bend else 0))        # between the samples


def loudness(samples, pitch, rate):
    """The peak of the part of some samples that has one pitch."""
    return 2 * abs(sum(v * cmath.exp(-2j * math.pi * pitch * n / rate) for n, v in enumerate(samples))) / len(samples)


class MediaRun(drivers.CaseRun):
    def __init__(self, args, case, followed, counts, keep):
        self.media, self.counts, self.keep, self.room = case, counts, keep, None
        super().__init__(args, {a: drivers.Function(a, n) for a, n in followed.items()}, "script")

        self.sides = [], []
        self.uc.hook_add(UC_HOOK_CODE, self._guard(self.samples_given), begin=WAV_SAMPLES, end=WAV_SAMPLES)

    case_script, words = resource_runs.CallRun.case_script, resource_runs.CallRun.words

    def samples_given(self, uc, address, size, _):
        """What the WAV decoder makes, on its way to the phone's output."""
        if self.first_stage or self.rom_at_zero:
            return
        left, right, count = map(self.reg, drivers.ARGUMENTS[:3])
        for side, at in zip(self.sides, (left, right)):
            side += struct.unpack(f"<{count}h", self.read(at, 2 * count))

    def script(self):
        self.room = yield ALLOC | 1, 0x200
        yield from getattr(self, "run_" + self.media)()

    def put(self, name, data):
        """Our file in the phone's memory: its address."""
        if self.keep:
            (self.keep / name.replace(" ", "-").replace(":", "")).write_bytes(data)
        at = yield ALLOC | 1, len(data)
        if not at:
            raise SystemExit(f"no memory for {name}")
        self.uc.mem_write(at, data)
        return at

    def read(self, address, size):
        return bytes(self.uc.mem_read(address, size))

    # pictures

    def run_pictures(self):
        image = picture(64, 48)
        few = image.quantize(64)
        files = {
            "BMP of 24 bits": coded(image, "BMP"), "BMP of 32 bits": bmp(image, 32),
            "BMP of 8 bits": coded(few, "BMP"), "BMP of 4 bits": bmp(image, 4), "BMP of 16 bits": bmp(image, 16), "BMP of 8 bits in runs": bmp(image, 8, True),
            "BMP of 1 bit": coded(image.convert("1"), "BMP"), "BMP of an odd width": coded(picture(37, 23), "BMP"),
            "GIF": coded(few, "GIF", interlace=0), "GIF with lines in turn": coded(few, "GIF", interlace=1),
            "GIF of 2 colours": coded(image.convert("1"), "GIF"),
            "WBMP": wbmp(image), "WBMP of an odd width": wbmp(picture(37, 23)), "JPEG": coded(image, "JPEG", quality=92),
            "JPEG in passes": coded(image, "JPEG", quality=92, progressive=True)}
        for what, data in files.items():
            yield from self.decode(what, data)
        for what in "BMP of 24 bits", "GIF", "JPEG":
            yield from self.decode(what, files[what], (32, 24))
        frames = [picture(64, 48, seed).quantize(32) for seed in (5, 6, 7)]
        yield from self.play_frames(frames, [70, 120, 200])

    def open_picture(self, what, data):
        """Has the decoder look at a file: reads its head and opens it."""
        room, kind = self.room, what.split()[0]
        source = yield from self.put(f"{what}.{kind.lower()}", data)
        self.uc.mem_write(room, struct.pack("<2I", source, len(data)) + bytes(0x1f8))
        result = yield HEAD_READ | 1, 0, room, room + 0x20, room + 0x60, room + 0x10
        head = result, *struct.unpack("<Bx2H2xI", self.read(room + 0x20, 12))
        self.uc.mem_write(room, struct.pack("<2I", source, len(data)) + bytes(0x1f8))
        yield DECODER_OPEN | 1, 0, room + 0x10, room
        return source, head, self.words(room + 0x10, 1)[0]

    def shown(self, decoder, target, size, part):
        """Has an open decoder draw its next picture: (result, dots, how long it stays in ms)."""
        room, (across, down) = self.room, size
        self.uc.mem_write(room + 0x80, struct.pack("<4x2I2H8x4H", target, 2 * across * down, across, down, 0, 0, *part) + bytes(32))
        result = yield DECODER_RUN | 1, 1, decoder, 0, room + 0x80, room + 0x100
        time, = self.words(room + 0x104, 1)
        return result, rgb565(self.read(target, 2 * across * down)), time

    def decode(self, what, data, size=None):
        kind = what.split()[0]
        image = picture(37, 23).convert("1") if what == "WBMP of an odd width" else picture(64, 48).convert("1")
        if kind != "WBMP":
            with Image.open(io.BytesIO(data)) as opened:
                image = opened.convert("RGB")
        full, size = image.size, size or image.size
        source, head, decoder = yield from self.open_picture(what, data)
        self.counts.add("heads read", head == (0, 1, *full, KINDS[kind]), f"{what}: {head}")
        target = yield ALLOC | 1, 2 * size[0] * size[1]
        # the part that is wanted: a JPEG's by its size, the others' by its last column and line
        part = full if kind == "JPEG" else (full[0] - 1, full[1] - 1)
        result, drawn, _ = yield from self.shown(decoder, target, size, part)
        if size != full:
            small = image.resize(size, Image.BOX)
            away = mean(drawn, small)
            self.counts.add(f"smaller ones, within {MEAN} of 255 on average", not result and away <= MEAN, f"{what}: {result}, {away:.1f}")
        elif kind == "JPEG":
            self.counts.add(f"pictures, no colour over {NEAR} of 255 away", not result and far(drawn, image) <= NEAR,
                            f"{what}: {result}, {far(drawn, image)}")
        else:
            wanted = list(of_bmp(what, image)) or list(dithered(image, lines_of_file(what, full[1])))
            self.counts.add("pictures, every dot", not result and drawn == wanted,
                            f"{what}: {result}, {sum(a != b for a, b in zip(drawn, wanted))} dots of {len(wanted)}")
        yield DECODER_CLOSE | 1, 0, decoder, 0
        for memory in source, target:
            yield FREE | 1, memory

    def play_frames(self, frames, times):
        """An animation: each call gives its next picture and how long that stays, and after the last the first again."""
        size = frames[0].size
        data = coded(frames[0], "GIF", save_all=True, append_images=frames[1:], duration=times, loop=0)
        _, _, decoder = yield from self.open_picture("GIF that moves", data)
        target = yield ALLOC | 1, 2 * size[0] * size[1]
        with Image.open(io.BytesIO(data)) as opened:
            for i in range(len(frames) + 1):
                opened.seek(i % len(frames))
                result, drawn, time = yield from self.shown(decoder, target, size, (size[0] - 1, size[1] - 1))
                away = far(drawn, opened)
                self.counts.add("pictures of an animation, with their time", (result, time) == (0, times[i % len(frames)]) and away <= LIBRARY,
                                f"{i}: {result}, {time} ms, {away}")
        yield DECODER_CLOSE | 1, 0, decoder, 0

    def run_jpeg(self):
        memory, size = (yield ALLOC | 1, 384 << 10), 384 << 10
        image = picture(96, 64)
        files = {
            **{f"{'in passes ' * late}{mode}": coded(image, "JPEG", quality=90, subsampling=mode, progressive=bool(late))
               for late in (0, 1) for mode in ("4:2:0", "4:2:2", "4:4:4") if late or mode != "4:4:4"},
            "with restarts": coded(image, "JPEG", quality=90, subsampling="4:2:0", restart_marker_blocks=2),
            "in passes grey": coded(image.convert("L"), "JPEG", quality=90, progressive=True),
            "in passes of an odd size": coded(picture(75, 41), "JPEG", quality=75, progressive=True)}
        for what, data in files.items():
            with Image.open(io.BytesIO(data)) as opened:
                shown = opened.convert("RGB")
            across, down = shown.size
            source, target = (yield from self.put(f"{what}.jpg", data)), (yield ALLOC | 1, 2 * across * down)
            request = struct.pack("<2I6H5I", source, len(data), 0, 0, across, down, across, down, memory, size, target,
                                  2 * across * down, 0) + struct.pack("<I", RGB565)
            self.uc.mem_write(self.room, request + bytes(0x100 - len(request)))
            result = yield JPEG_DECODE | 1, self.room, self.room + 0x80
            drawn = rgb565(self.read(target, 2 * across * down))
            away = far(drawn, shown)
            if "passes" in what:
                self.counts.add(f"JPEGs by the library, no colour over {LIBRARY} of 255 away", not result and away <= LIBRARY,
                                f"{what}: {result}, {away}")
            else:
                self.counts.add(f"JPEGs by the block, no colour over {NEAR} of 255 away", not result and away <= NEAR,
                                f"{what}: {result}, {away}")
            for at in source, target:
                yield FREE | 1, at

    def run_shrink(self):
        size = 320 << 10
        memory, target, room = (yield ALLOC | 1, size), (yield ALLOC | 1, 0x8000), self.room
        image = picture(96, 64)
        source = yield from self.put("large.jpg", coded(image, "JPEG", quality=92))
        length = len(coded(image, "JPEG", quality=92))
        for (across, down), level in (((96, 64), 4), ((48, 32), 3), ((60, 40), 2), ((24, 16), 1), ((31, 21), 0)):
            # the 1s at the end have the library do it, and not the block
            self.uc.mem_write(room, struct.pack("<2I8x2H2I4I16x2I", source, length, across, down, level, 0, memory, size,
                                                target, 0x8000, 1, 1).ljust(0x100, b"\0"))
            result = yield JPEG_SHRINK | 1, room, room + 0x80
            width, height, at, made = struct.unpack("<2H2I", self.read(room + 0x80, 12))
            what = f"{across} by {down}, quality {level}: {result}, {width} by {height}, {made} bytes"
            across, down = across & ~1, down & ~1       # it makes even sizes only
            if result or not 0 < made <= 0x8000:
                self.counts.add("JPEGs made", False, what)
                continue
            data = self.read(at, made)
            if self.keep:
                (self.keep / f"made-{across}-{level}.jpg").write_bytes(data)
            usual = coded(image, "JPEG", quality=QUALITIES[level])
            with Image.open(io.BytesIO(data)) as opened, Image.open(io.BytesIO(usual)) as like:
                self.counts.add("JPEGs made, their size and their tables for the quality", (opened.size, opened.quantization)
                                == ((across, down), like.quantization), what)
                pairs = zip(opened.convert("L").get_flattened_data(), image.resize((across, down), Image.BOX).convert("L").get_flattened_data())
                away = sum(abs(a - b) for a, b in pairs) / across / down
            self.counts.add(f"JPEGs made, their brightness within {MEAN} of 255 on average", away <= MEAN, f"{what}: {away:.1f}")

    # sounds

    def open_sound(self, name, kind, data):
        """Gives the sound service a file in memory, as the applications do: the sound, which plays again and again."""
        source, room = (yield from self.put(name, data)), self.room
        self.uc.mem_write(room, struct.pack("<5I", 0x64, 1, 0, 0, drivers.HARMLESS | 1).ljust(0x80, b"\0")
                          + struct.pack("<4I", 2, kind, source, len(data)).ljust(0x80, b"\0"))
        number = yield SOUND_CREATE | 1, room, room + 0x80
        return (yield SOUND_FIND | 1, number)

    def command(self, sound, *words):
        """One command of an application to a sound: 1 is yes."""
        self.uc.mem_write(self.room, struct.pack(f"<{len(words)}I", *words).ljust(0x100, b"\0"))
        return (yield SOUND_COMMAND | 1, sound, self.room, self.room + 0x80) & 0xff

    def play(self, name, kind, data, ms):
        """Has the sound service play a file for so long."""
        sound = yield from self.open_sound(name, kind, data)
        played = yield from self.command(sound, PLAY)
        yield SLEEP | 1, ms
        yield SOUND_CLOSE | 1, sound
        return played

    def run_control(self):
        """Noise is at no two places the same, so the samples that the decoder gives say where in the file it is."""
        rate, rnd = 8000, random.Random(66)
        noise = [rnd.randrange(-3000, 3000) for _ in range(3 * rate)]
        data, heard, add = wav(1, 1, rate, 16, 2, struct.pack(f"<{len(noise)}h", *noise)), self.sides[0], self.counts.add
        told = yield ALLOC | 1, 0x200
        sound = yield from self.open_sound("noise.wav", WAV_KIND, data)
        played = yield from self.command(sound, PLAY)
        yield SLEEP | 1, 1300
        paused = yield from self.command(sound, PAUSE)
        first, before = place_of(heard[:PIECE], noise), len(heard)
        yield SLEEP | 1, 300
        add("play and pause", (played, paused, first, len(heard)) == (1, 1, 0, before) and before, f"{played} {paused} {first} {before} {len(heard)}")
        self.uc.mem_write(told, bytes(0x200))
        answer = yield from self.command(sound, PROGRESS, told)
        seconds, gone, size, here = self.words(told, 4)     # of what was heard, which is less than what was decoded
        add("progress: seconds and bytes", (answer, seconds, gone, size, here) == (1, 3, 1, 2 * len(noise), 2 * rate),
            f"{answer} {seconds} {gone} {size} {here}")
        self.uc.mem_write(told, bytes(0x200))
        answer = yield from self.command(sound, INFO, told)
        found = self.words(told, 5)
        add("what the file is: bytes, seconds, rate, sides, bits a second", (answer, found) == (1, (len(data), 3, rate, 1, 16 * rate)), f"{answer} {found}")
        heard.clear()
        answer = yield from self.command(sound, GO_ON)
        yield SLEEP | 1, 200
        add("go on, where it was", answer == 1 and place_of(heard[:PIECE], noise) == before, f"{answer} {place_of(heard[:PIECE], noise)} for {before}")
        target = 2 * rate
        answer = yield from self.command(sound, GO_TO, 2 * target)
        heard.clear()
        yield SLEEP | 1, 200
        at = next((i for i in range(len(heard)) if heard[i:] == noise[target:target + len(heard) - i]), None)
        add("go to a place", answer == 1 and at is not None and at <= 2 * PIECE and len(heard) > rate // 10, f"{answer} {at} of {len(heard)}")
        answer = yield from self.command(sound, STOP)
        before = len(heard)
        yield SLEEP | 1, 200
        add("stop", (answer, len(heard)) == (1, before), f"{answer} {before} {len(heard)}")
        yield SOUND_CLOSE | 1, sound

    def run_frames(self):
        """The DSP's side is played here: it says that it is ready, and for each frame gives a piece of a tone."""
        made, orders, add = mp3(FRAMES + 1), [], self.counts.add
        frames = made[:-1]      # the last of a file may be dropped: the sound ends when the queue of frames is empty (0x08244228)
        self.uc.mem_map(DSP_FRAME, 0x2000)

        def frame_asked(uc, address, size, _):
            orders.append([self.reg(r) for r in drivers.ARGUMENTS])
        self.uc.hook_add(UC_HOOK_CODE, self._guard(lambda *_: orders.append(None)), begin=DSP_READY_ASKED, end=DSP_READY_ASKED)
        self.uc.hook_add(UC_HOOK_CODE, self._guard(frame_asked), begin=DSP_FRAME_ASKED, end=DSP_FRAME_ASKED)
        sound = yield from self.open_sound("frames.mp3", MP3_KIND, b"".join(made))
        played = yield from self.command(sound, PLAY)
        sides, got = [tone(44100, pitch, 1000, 3000) for pitch in (440, 880)], 0
        for _ in range(400):
            yield SLEEP | 1, 2
            if not orders:
                continue
            order = orders.pop(0)
            if order is None:
                yield (DSP_READY | 1,)
                continue
            yield SLEEP | 1, 1
            memory, frame = self.read(DSP_FRAME, 7 + len(frames[got])), frames[got]
            numbers = len(frame), LENT * (got + 1), 128     # the second is the next frame's
            add("MP3 frames, whole in the DSP's memory", (struct.unpack("<3H", memory[:6]), swapped(memory[6:])[:len(frame)])
                == (numbers, frame) and tuple(order[1:]) == numbers, f"{got}: {order} {memory[:12].hex()}")
            at = 1152 * got
            self.uc.mem_write(DSP_SAMPLES, b"".join(struct.pack("<1152h", *side[at:at + 1152]) for side in sides))
            yield DSP_FRAME_DONE | 1, 0, 2 * 2 * 1152          # in bytes
            got += 1
            if got == len(frames):
                break
        yield SLEEP | 1, 300
        add("plays", played == 1 and got == len(frames), f"{played} {got}")
        yield SOUND_CLOSE | 1, sound

    def run_wav(self):
        high, low = tone(22050, 1000, 300), tone(22050, 600, 300)
        bytes_of = [v + 0x8000 >> 8 for v in high], [v + 0x8000 >> 8 for v in low]
        pairs = [v for pair in zip(high, low) for v in pair]
        block = 256
        one, one_heard = ima_encode([high], block)
        two, two_heard = ima_encode([high, low], 2 * block)
        files = {
            "16 bits": (wav(1, 1, 22050, 16, 2, struct.pack(f"<{len(high)}h", *high)), [high, high]),
            "16 bits of two sides": (wav(1, 2, 22050, 16, 4, struct.pack(f"<{len(pairs)}h", *pairs)), [high, low]),
            "8 bits": (wav(1, 1, 22050, 8, 1, bytes(bytes_of[0])), [[(v << 8) - 0x8000 for v in bytes_of[0]]] * 2),
            "8 bits of two sides": (wav(1, 2, 22050, 8, 2, bytes(v for pair in zip(*bytes_of) for v in pair)),
                                    [[(v << 8) - 0x8000 for v in side] for side in bytes_of]),
            "ADPCM": (wav(0x11, 1, 22050, 4, block, one, struct.pack("<2H", 2, ima_samples(block, 1))), one_heard * 2),
            "ADPCM of two sides": (wav(0x11, 2, 22050, 4, 2 * block, two, struct.pack("<2H", 2, ima_samples(2 * block, 2))), two_heard)}
        for what, (data, wanted) in files.items():
            if "ADPCM" in what:         # it hands on only whole pieces, so the end of the file is lost (0x08258478)
                wanted = [side[:len(side) // PIECE * PIECE] for side in wanted]
            for side in self.sides:
                side.clear()
            played = yield from self.play(f"{what}.wav", WAV_KIND, data, 700)
            right = played == 1 and all(got and got == side * (len(got) // len(side)) for got, side in zip(self.sides, wanted))
            self.counts.add("WAV files, every sample", right, f"{what}: {played}, {[len(s) for s in self.sides]} for {[len(s) for s in wanted]}")

    def run_mp3(self):
        """Layer III of MPEG 1, 2 and 2.5, with their numbers as the standards have them."""
        source = yield ALLOC | 1, 16
        low = 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160
        high = 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320
        for version, rates, kilobits in ((3, (44100, 48000, 32000), high), (2, (22050, 24000, 16000), low), (0, (11025, 12000, 8000), low)):
            samples = 1152 if version == 3 else 576
            for i, bits in enumerate(kilobits, 1):
                for j, rate in enumerate(rates):
                    for more in 0, 1:
                        self.uc.mem_write(source, bytes([0xff, 0xe0 | version << 3 | 1 << 1 | 1, i << 4 | j << 2 | more << 1, 0x40]))
                        result = yield MP3_HEAD | 1, source, 4, self.room
                        found = self.words(self.room, 9)
                        wanted = rate, samples, 1000 * bits, samples // 8 * 1000 * bits // rate + more
                        self.counts.add("heads of MP3 frames", (result, found[4], found[5], found[6], found[8]) == (0, *wanted),
                                        f"{version} {bits} {rate} {more}: {result}, {found} for {wanted}")

    def run_recorder(self):
        rate, samples = 16000, tone(16000, 700, 500)
        source, target = (yield ALLOC | 1, 2 * PIECE), (yield ALLOC | 1, 0x200)
        yield (ADPCM_START | 1,)
        yield ADPCM_RATE | 1, rate
        data = b""
        for i in range(0, len(samples) - PIECE + 1, PIECE):
            self.uc.mem_write(source, struct.pack(f"<{PIECE}h", *samples[i:i + PIECE]))
            self.uc.mem_write(self.room, bytes(4))
            yield ADPCM_ENCODE | 1, source, PIECE, target, self.room
            data += self.read(target, struct.unpack("<H", self.read(self.room, 2))[0])
        yield ADPCM_HEAD | 1, target, self.room
        head = self.read(target, struct.unpack("<H", self.read(self.room, 2))[0])
        tag, channels, found, _, block, bits = struct.unpack_from("<2H2I2H", head, 20)
        self.counts.add("its head", (head[:4], head[8:16], tag, channels, found, bits, len(head)) == (b"RIFF", b"WAVEfmt ", 0x11, 1, rate, 4, 60),
                        head.hex())
        heard = ima_decode(data, block)
        each = [abs(a - b) for a, b in zip(heard[20:], samples[20:])]       # it starts with the smallest step
        self.counts.add("its samples, within 2% of the peak on average", len(heard) > len(samples) - 2 * ima_samples(block, 1)
                        and sum(each) < 160 * len(each), f"{len(heard)} of {len(samples)}, {sum(each) / len(each):.0f}")

    def run_voice(self):
        room, counts = self.room, self.counts
        sound = [a + b for a, b in zip(tone(8000, 1000, 40, 9000), tone(8000, 120, 40, 9000))]
        source, target = (yield ALLOC | 1, 0x800), (yield ALLOC | 1, 0x800)

        def put(samples, form="h"):
            self.uc.mem_write(source, struct.pack(f"<{len(samples)}{form}", *samples))

        def taken(count, at=target, form="h"):
            return list(struct.unpack(f"<{count}{form}", self.read(at, struct.calcsize(form) * count)))
        # the whole receiving side, as T_LVVE opens it, with everything off as it is at first
        self.uc.mem_write(room, struct.pack("<I2H", 0, 8, 0))
        result = yield RX_MEMORY, 0, room + 0x20, room
        for i in range(4):
            size, = self.words(room + 0x20 + 12 * i, 1)
            if size:
                self.uc.mem_write(room + 0x28 + 12 * i, struct.pack("<I", (yield ALLOC | 1, size)))
        self.uc.mem_write(room + 0x10, bytes(4))
        opened = yield RX_OPEN, room + 0x10, room + 0x20, room
        put(sound)
        ran = yield RX_RUN, self.words(room + 0x10, 1)[0], source, room + 0x80, target, len(sound)
        counts.add("the receiving side with all off gives back what it got", (result, opened, ran) == (0, 0, 0) and taken(len(sound)) == sound,
                   f"{result} {opened} {ran}")
        # a high-pass filter of 300 Hz, its numbers with 30 bits behind the point
        b, a = high_pass(300, 8000)
        self.uc.mem_write(room, struct.pack("<5i", *(round(v * 2 ** 30) for v in b[::-1]), *(round(-v * 2 ** 30) for v in a[:0:-1])))
        self.uc.mem_write(room + 0x40, bytes(0x40))
        yield BIQUAD_OPEN, room + 0x20, room + 0x40, room
        put(sound)
        yield BIQUAD, room + 0x20, source, source, len(sound)
        away = max(abs(x - y) for x, y in zip(taken(len(sound), source), filtered(sound, b, a)))
        counts.add("its filter, within 2", away <= 2, f"{away:.1f}")
        put(sound)
        yield CLIP, source, target, 5000, len(sound)
        counts.add("its limit, every sample", taken(len(sound)) == [max(-5000, min(5000, v)) for v in sound], "")
        for points in 64, 128:
            numbers = [v << 12 for n in range(points) for v in (sound[n], sound[n + 100])]
            put(numbers, "i")
            yield FFT, source, target, points
            found, wanted = taken(2 * points, form="i"), transform(numbers, points)
            away = max(abs(x - y) for x, y in zip(found, wanted))
            counts.add("its transform, within a thousandth of the largest", away < max(map(abs, wanted)) / 1000, f"{points}: {away:.0f}")
            put(found, "i")
            yield FFT_BACK, source, target, points
            away = max(abs(x - y) for x, y in zip(taken(2 * points, form="i"), numbers))
            counts.add("and back, the same", away < max(map(abs, numbers)) / 1000, f"{points}: {away:.0f}")

    def run_midi(self):
        yield from self.play("notes.mid", MIDI_KIND, midi([(69, 480), (81, 480)]), 1300)


def run(case, names, keep):
    counts = resource_runs.Counts()
    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args(["--rtc-time", drivers.RTC, "--max-blocks", str(60_000 * drivers.MS), "--out", out])
        with contextlib.redirect_stdout(io.StringIO()):
            machine = MediaRun(args, case, names, counts, keep)
            machine.run()
        if machine.failed or not machine.done:
            raise SystemExit(f"{case}: {machine.stop_reason}")
        sound = Path(out) / "audio.wav"
        if case == "midi":
            check_notes(sound, counts)
        if case == "frames":
            check_both(sound, counts)
        if keep and case in ("midi", "wav", "frames"):
            shutil.copy(sound, keep / f"{case}-played.wav")
    return [*counts.lines(), *(f.text() for f in machine.functions.values() if f.runs)], bool(counts.differ)


def played(path):
    """(rate, the samples of the left side from the first that can be heard) of what the phone played."""
    with wave.open(str(path)) as file:
        left = [v for v, _ in struct.iter_unpack("<2h", file.readframes(file.getnframes()))]
        return file.getframerate(), left[next((i for i, v in enumerate(left) if abs(v) > 20), 0):]


def check_notes(path, counts):
    """The pitch of the two notes of run_midi(): an A and the one above it."""
    rate, left = played(path)
    for at, wanted in (0.1, 440), (0.6, 880):
        start = int(at * rate)
        pitch = pitch_of(left[start:start + rate // 10], rate)
        counts.add("notes, their pitch within 1%", abs(pitch - wanted) < wanted / 100, f"{pitch:.1f} for {wanted}")


def check_both(path, counts):
    """The speaker gets the mean of the two sides of run_frames(), so both their tones, and no other."""
    rate, left = played(path)
    heard = {pitch: loudness(left[rate // 20:rate // 20 + rate // 5], pitch, rate) for pitch in (440, 880, 660, 1760)}
    counts.add("both sides in what the speaker gets", min(heard[440], heard[880]) > 20 * max(heard[660], heard[1760], 1),
               ", ".join(f"{pitch} Hz: {found:.0f}" for pitch, found in heard.items()))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("cases", nargs="*", metavar="CASE", help=", ".join(CASES))
    p.add_argument("--module", type=lambda text: set(text.split(",")), default=set())
    p.add_argument("--out", type=Path, help="keep the files here")
    args = p.parse_args()
    for case in args.cases:
        if case not in CASES:
            p.error(f"no case is called {case!r}")
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
    names = drivers.watched(ledger.load(), args.module) if args.module else {}
    differs = False
    with concurrent.futures.ProcessPoolExecutor(max_workers=4) as pool:
        cases = args.cases or list(CASES)
        for case, (lines, wrong) in zip(cases, pool.map(partial(run, names=names, keep=args.out), cases)):
            print(f"{case}: {CASES[case]}", *lines, sep="\n")
            differs = differs or wrong
    if differs:
        raise SystemExit("something differs")


if __name__ == "__main__":
    main()
