#!/usr/bin/env python3
"""The decoders of tools/resources.py against the firmware's own code, which
runs in the emulator on the dump's resource image (docs/RESOURCES.md).

usage: .venv/bin/python -I tools/resource_runs.py [RUN ...]

calls     a thread of the firmware is borrowed, as in tools/drivers.py, to call
          what finds the entries (each picture, animation, sound and other
          entry, each text in each language) and what draws the pictures, for
          every one that fits into the memory it gives
others    a run of tools/drivers.py, "tour" or "language 7", in which every
          text it asks for is compared, and every glyph it draws: the record
          it makes of one, and the dots on the target of the plain ones

Without a RUN: calls, tour, language 2, language 7. What it prints are counts,
and the numbers of what differs.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import io
import struct
import sys
import tempfile
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import drivers  # noqa: E402
import fonts  # noqa: E402
import options  # noqa: E402
import pictures  # noqa: E402
import resources  # noqa: E402
import returns  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

RUNS = "calls", "tour", "language 2", "language 7"
MAPPED = 0x08500000                     # where the image is
ALLOC = 0x0400bb6e
PACK_FIND, TEXT_FIND, DATA_GET = 0x0401354c, 0x0401232c, 0x04013012
PICTURE_FIND, ANIMATION_FIND = 0x04012eec, 0x04012dc6
DRAW, DRAW_FILLING = 0x0405b090, 0x081ebe5c     # an image; one that fills a place ("sabm")
OPEN, DRAW_NEXT, CLOSE = 0x0405b3a0, 0x0405b5f0, 0x0405b584      # an animation
MAKE_JPEG = 0x0407cc78
TEXT_GET = 0x04013224
GLYPH_GET, GLYPH_DRAW, GREY_DRAW = 0x08272cf0, 0x08100d2c, 0x08101984    # a record; onto 16 bits
WORDS, BYTES = (2, 32), (0, 16)         # a target: format and bits
ROOM = 128 * 161 * 4                    # of the target
NEAR = 32                               # how far apart the colours of a GIF or JPEG may be


def same(drawn, dots, bits):
    """Whether the drawn dots are these. A clear dot leaves the target as it was, 0."""
    if bits == 32:
        return all(a == b if b >> 24 else not a >> 24 for a, b in zip(drawn, (
            strength << 24 | r << 16 | g << 8 | b for row in dots for r, g, b, strength in row), strict=True))
    return drawn == tuple(r >> 3 << 11 | g >> 2 << 5 | b >> 3 for row in dots for r, g, b, _ in row)


def far(drawn, dots):
    """The largest difference of a colour, of 255, between 16-bit dots and what they should be."""
    return max(max(abs((dot >> 8 & 0xf8) - r), abs((dot >> 3 & 0xfc) - g), abs((dot << 3 & 0xf8) - b))
               for dot, (r, g, b, _) in zip(drawn, (dot for row in dots for dot in row), strict=True))


class Counts(collections.Counter):
    def __init__(self):
        super().__init__()
        self.differ = []

    def add(self, what, right, which):
        self[what, bool(right)] += 1
        if not right:
            self.differ.append(f"{what}: {which}")

    def lines(self):
        names = dict.fromkeys(what for what, _ in self)
        return [f"  {what}: {self[what, True]} the same, {self[what, False]} not" for what in names] + [
            f"    differs: {text}" for text in self.differ[:20]]


class CallRun(drivers.CaseRun):
    """script is a generator of the calls to make: each yields an address and
    its arguments and gets the result."""

    def __init__(self, args, image, counts):
        self.image, self.counts = image, counts
        super().__init__(args, {}, "script")

    def case_script(self):
        self.done, steps = False, self.script()

        def step(result=None):
            try:
                address, *arguments = steps.send(result)
            except StopIteration:
                self.done = True
                self.stop("the script is done")
            else:
                self.call(address & ~1, *arguments, then=step, thumb=bool(address & 1))
        self.at(drivers.READY, step)

    def words(self, address, count):
        return struct.unpack(f"<{count}I", self.uc.mem_read(address, 4 * count))

    def script(self):
        found, counts = resources.decode(self.image), self.counts
        _, writer = resources.encode(found)
        places, pack_at = writer.places, struct.unpack_from("<I", self.image, resources.HEAD.size)[0]
        pack = yield PACK_FIND | 1, 1
        room = yield ALLOC | 1, 0x100
        target = yield ALLOC | 1, ROOM
        if not room or not target:
            raise SystemExit("no memory for the target")

        def place(address):
            return address - MAPPED
        for (name, module, index, *language), at in places.items():
            if name == "fonts":
                continue
            number = module << 16 | index + 1
            if name == "texts":
                address = yield TEXT_FIND | 1, pack, number, language[0]
                counts.add("a text found", place(address) == at, f"{number:08x} {language[0]}")
            elif name in ("pictures", "animations"):
                address = yield (PICTURE_FIND if name == "pictures" else ANIMATION_FIND) | 1, number, 0, room, pack_at
                data = getattr(found.modules[module], name)[index].picture.encode()
                counts.add(f"{name} found", (place(address), self.words(room, 1)[0]) == (at, len(data)), f"{number:08x}")
            else:
                yield DATA_GET | 1, pack, number, 0, room, resources.TABLES.index(name)
                entry = getattr(found.modules[module], name)[index]
                kind, size, address = self.words(room, 3)
                counts.add(f"{name} found", (kind, size, place(address)) == (entry.kind, len(entry.data), at), f"{number:08x}")
        for m, module in enumerate(found.modules):
            for i, entry in enumerate(module.animations):
                yield from self.play(entry.picture, places["animations", m, i], room, target, f"{resources.number(m, i):08x}")
            for i, entry in enumerate(module.pictures):
                yield from self.draw(entry.picture, places["pictures", m, i], room, target, f"{resources.number(m, i):08x}")
                if isinstance(entry.picture, pictures.Jpeg):
                    size = yield MAKE_JPEG, MAPPED + places["pictures", m, i], len(entry.picture.encode()), target, ROOM
                    made = pictures.picture_dots(bytes(self.uc.mem_read(target, size)))
                    counts.add("JPEGs made of an SJPG", made == entry.picture.dots(), f"{resources.number(m, i):08x}")
        # the head it makes for each quality, of a picture that is made up
        for quality in range(len(pictures.Jpeg.QUALITIES)):
            picture = pictures.Jpeg(8, 8, 3, quality, bytes(8))
            self.uc.mem_write(room, picture.encode())
            size = yield MAKE_JPEG, room, len(picture.encode()), target, ROOM
            with Image.open(io.BytesIO(self.uc.mem_read(target, size))) as made, Image.open(io.BytesIO(picture.file())) as ours:
                counts.add("tables of a JPEG", made.quantization == ours.quantization, f"quality {quality}")
        logo = found.logo.picture
        yield from self.draw(logo, struct.unpack_from("<4s2I", self.image, 0x11c)[1], room, target, "logo")

    def draw(self, picture, at, room, target, which):
        """Has the firmware draw a picture of the image into a cleared target
        of its size: 32 bits with strengths where its code does that, else 16."""
        kind = type(picture).__name__
        if isinstance(picture, pictures.Drawn):
            return
        flat = isinstance(picture, (pictures.Gif, pictures.Jpeg, pictures.Bitmap))
        format_, bits = BYTES if flat else WORDS
        across, down, dots = picture.width, picture.height, picture.dots()
        if isinstance(picture, pictures.Sabm) and across * down == 1:       # it draws nothing into a place of one dot
            across, down, dots = 4, 4, [dots[0] * 4] * 4
        if across * down * bits // 8 > ROOM:
            self.counts.add(f"{kind} drawn", False, f"{which}: too large for the target")
            return
        self.uc.mem_write(target, bytes(across * down * bits // 8))
        address, size = MAPPED + at, len(picture.encode())
        if isinstance(picture, pictures.Sabm):
            self.uc.mem_write(room, struct.pack("<4h", 0, 0, across - 1, down - 1))
            yield DRAW_FILLING, 1, address, size, room, 0, 0, across, down, target
        else:
            self.uc.mem_write(room, struct.pack("<2I4H3I", address, size, 0, 0, across - 1, down - 1, 0, 0, 0)
                              + bytes(4) + struct.pack("<I4H", room + 0x40, 0, 0, across - 1, down - 1)
                              + bytes(20) + struct.pack("<2I2HI", 0, format_, across, down, target))
            result = yield DRAW, room, room + 0x20
            if result:
                self.counts.add(f"{kind} drawn", False, f"{which}: result {result}")
                return
        drawn = struct.unpack(f"<{across * down}{'H' if flat else 'I'}", self.uc.mem_read(target, across * down * bits // 8))
        if flat and not isinstance(picture, pictures.Bitmap):       # dithered, or another inverse transform
            self.counts.add(f"{kind} drawn, up to {NEAR} of 255 apart", far(drawn, dots) <= NEAR, f"{which}: {far(drawn, dots)}")
        else:
            self.counts.add(f"{kind} drawn", same(drawn, dots, bits), which)

    def play(self, movie, at, room, target, which):
        """Has it draw each picture of an animation and say how long it stays."""
        corners = 0, 0, movie.width - 1, movie.height - 1
        self.uc.mem_write(room, struct.pack("<2I4H", MAPPED + at, len(movie.encode()), *corners))
        result = yield OPEN, room, room + 0x20
        handle = self.words(room + 0x20, 1)[0]
        for i, picture in enumerate(movie.pictures):
            if result:
                break
            self.uc.mem_write(target, bytes(4 * movie.width * movie.height))
            self.uc.mem_write(room, struct.pack("<I4HI4H4I", handle, *corners, room + 0x40, *corners, i, 0, 0, 0)
                              + bytes(0x40 - 40) + struct.pack("<2I2HI", 0, WORDS[0], movie.width, movie.height, target))
            result = yield DRAW_NEXT, room, room + 0x60
            shown, time = struct.unpack("<2H", self.uc.mem_read(room + 0x60, 4))
            drawn = self.words(target, movie.width * movie.height)
            self.counts.add("pictures of a Movie drawn", (shown, time) == (i, movie.time)
                            and same(drawn, picture.dots(), 32), f"{which} {i}: {shown}, {time} ms")
        if result:
            self.counts.add("pictures of a Movie drawn", False, f"{which}: result {result}")
        yield CLOSE, handle


class WatchRun(drivers.DriverRun):
    """A run of the phone in which what it finds and draws is compared."""

    def __init__(self, args, image, counts):
        super().__init__(args, {})
        self.counts, self.pending_returns, self.returns = counts, [], set()
        self.found = resources.decode(image)
        _, writer = resources.encode(self.found)
        self.files = {}                 # where each font begins -> it
        for (name, module, i, *language), at in writer.places.items():
            if name == "fonts":
                self.files[at] = self.found.modules[module].files[self.found.modules[module].fonts[i][1][language[0]]]
        self.image, self.language = image, None
        for address, handler in ((TEXT_FIND, self.text_found), (TEXT_GET, self.text_asked),
                                 (GLYPH_GET, self.glyph_asked), (GLYPH_DRAW, self.glyph_drawn),
                                 (GREY_DRAW, self.grey_drawn)):
            self.uc.hook_add(UC_HOOK_CODE, self._guard(self.entry(handler)), begin=address, end=address)

    def entry(self, handler):
        """handler gets the arguments, and what it returns runs when the function does."""
        def entered(uc, address, size, _):
            if self.first_stage or self.rom_at_zero:
                return
            sp, back = self.reg(arm.UC_ARM_REG_SP), self.reg(arm.UC_ARM_REG_LR) & ~1
            then = handler(*map(self.reg, drivers.ARGUMENTS), sp)
            if then:
                self.pending_returns.append((back, sp, then))
                if back not in self.returns:
                    self.returns.add(back)
                    self.uc.hook_add(UC_HOOK_CODE, self._guard(self.returning), begin=back, end=back)
                    self.uc.ctl_remove_cache(back, back + 4)
        return entered

    def returning(self, uc, address, size, _):
        sp = self.reg(arm.UC_ARM_REG_SP)
        for one in [one for one in self.pending_returns if one[:2] == (address, sp)]:
            self.pending_returns.remove(one)
            one[2]()

    def read(self, layout, address):
        return struct.unpack(layout, self.uc.mem_read(address, struct.calcsize(layout)))

    def text_found(self, pack, number, language, _, sp):
        self.language = language

    def text_asked(self, number, window, out, _, sp):
        def answered():
            module, index = number >> 16 & 0x3fff, (number & 0xffff) - 1
            if self.reg(arm.UC_ARM_REG_R0) == 0 or index < 0:
                return
            at, length = self.read("<IH", out)
            # one of 16-bit characters stays where it is, in pages that Unicorn reads only for the CPU
            data = self.image[at - MAPPED:][:2 * length] if at >= MAPPED else bytes(self.uc.mem_read(at, 2 * length))
            text = data.decode("utf-16-le", "surrogatepass")
            right = self.found.modules[module].texts[self.language][index] == text
            self.counts.add(f"a text asked for, language {self.language}", right, f"{number:08x}")
        return answered

    def glyph_asked(self, font, number, size, out, sp):
        def answered():
            glyph = self.glyph(out)
            if glyph:
                script, wanted, record = glyph
                self.counts.add(f"a glyph's record, {script}", wanted == record, f"glyph {number} at {size}")
        return answered

    def glyph(self, record):
        """(script, what the font has, what the record says) of a glyph whose
        dots are still in the image: advance, left, top, width, height."""
        number, kind, _, left, top, width, height, advance, _, _, dots = self.read("<3H2h5HI", record)
        at = dots - MAPPED
        start = max((place for place in self.files if place <= at), default=None)
        if start is None or not 0 <= at < len(self.image):
            return None
        font = self.files[start]
        for size in font.sizes:
            glyph = size.glyphs.get(number)
            said = advance, left, top, width, height
            if glyph and said == (glyph.advance, glyph.left, glyph.top, glyph.width, len(glyph.rows)):
                self.glyph_read = glyph
                return font.script, True, True
        return font.script, True, False

    def glyph_drawn(self, surface, record, x, y, sp):
        glyph = self.glyph(record)
        flags, colour = self.read("<IH2x", sp)
        if not glyph or not glyph[2] or flags & 0x600:          # slanted or thickened
            return None
        one, script = self.glyph_read, glyph[0]

        def answered():
            dots, across = self.read("<IH", surface)
            left, top, right, bottom = self.read("<4h", surface + 0x14)
            at_x, at_y = x - (x >> 31 << 32) + one.left, y - (y >> 31 << 32) - one.top
            for dy, row in enumerate(one.rows):
                for dx, dot in enumerate(row):
                    if dot and left <= at_x + dx <= right and top <= at_y + dy <= bottom:
                        place = dots + 2 * ((at_y + dy) * across + at_x + dx)
                        if self.read("<H", place)[0] != colour:
                            self.counts.add(f"a glyph drawn, {script}", False, f"{dx} {dy} of one at {x} {y}")
                            return
            self.counts.add(f"a glyph drawn, {script}", True, "")
        return answered

    def grey_drawn(self, surface, record, x, y, sp):
        """The firmware has unpacked the runs of such a glyph into a byte a
        dot, its strength: one of the fonts has it so."""
        number, _, _, _, _, width, height = self.read("<3H2h2H", record)
        dots = self.read("<I", record + 0x14)[0]
        drawn = bytes(self.uc.mem_read(dots, width * height))
        same = [font.script for font in self.files.values() for size in font.sizes if size.kind == fonts.GREY
                and number in size.glyphs and len(size.glyphs[number].rows) == height and size.glyphs[number].width == width
                and bytes(fonts.STRENGTHS[dot] for row in size.glyphs[number].rows for dot in row) == drawn]
        self.counts.add(f"a glyph in levels unpacked{', ' + same[0] if same else ''}", same, f"glyph {number} at {x} {y}")


def run(name):
    counts = Counts()
    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args([*(["--rtc-time", drivers.RTC, "--max-blocks", str(60_000 * drivers.MS)]
                                     if name == "calls" else returns.arguments(name)), "--out", out])
        image = (args.dump / "unpacked" / "rsrc.bin").read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            machine = (CallRun if name == "calls" else WatchRun)(args, image, counts)
            machine.run()
    if machine.failed or name == "calls" and not machine.done:
        raise SystemExit(f"{name}: {machine.stop_reason}")
    return name, counts.lines(), bool(counts.differ)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("runs", nargs="*", metavar="RUN")
    args = p.parse_args()
    differs = False
    with concurrent.futures.ProcessPoolExecutor(max_workers=len(RUNS)) as pool:
        for name, lines, wrong in pool.map(run, args.runs or RUNS):
            print(name, *lines, sep="\n")
            differs = differs or wrong
    if differs:
        raise SystemExit("something differs")




if __name__ == "__main__":
    main()
