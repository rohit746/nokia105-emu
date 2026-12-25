#!/usr/bin/env python3
"""The decoders of tools/resources.py against the firmware's own code, which
runs in the emulator on the dump's resource image (docs/RESOURCES.md).

usage: .venv/bin/python -I tools/resource_runs.py [RUN ...]

calls     a thread of the firmware is borrowed, as in tools/drivers.py, to call
          what finds the entries (each picture, animation, sound and other
          entry, each text in each language) and what draws the pictures, for
          every one that fits into the memory it gives
made up   the same thread reads what the phone has none of: a pack of the second
          format, with everything the code looks for in one, bitmaps of the kinds CK and VM,
          and the DSP's own program and tables, items 4 and 8
others    a run of tools/drivers.py, "tour" or "language 7", in which every
          text it asks for is compared, and every glyph it draws: the record
          it makes of one, and the dots on the target of the plain ones

Without a RUN: calls, made up, tour, language 2, language 7. What it prints are counts,
and the numbers of what differs.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import io
import random
import struct
import sys
import tempfile
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import drivers  # noqa: E402
import dspimage  # noqa: E402
import filepack  # noqa: E402
import fonts  # noqa: E402
import options  # noqa: E402
import pictures  # noqa: E402
import resources  # noqa: E402
import returns  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

RUNS = "calls", "made up", "tour", "language 2", "language 7"
MAPPED = 0x08500000                     # where the image is
ALLOC = 0x0400bb6e
PACK_FIND, TEXT_FIND, DATA_GET = 0x0401354c, 0x0401232c, 0x04013012
PICTURE_FIND, ANIMATION_FIND = 0x04012eec, 0x04012dc6
DRAW, DRAW_FILLING = 0x0405b090, 0x081ebe5c     # an image; one that fills a place ("sabm")
OPEN, DRAW_NEXT, CLOSE = 0x0405b3a0, 0x0405b5f0, 0x0405b584      # an animation
MAKE_JPEG = 0x0407cc78
TEXT_GET = 0x04013224
GLYPH_GET, GLYPH_DRAW, GREY_DRAW = 0x08272cf0, 0x08100d2c, 0x08101984    # a record; onto 16 bits
RESOURCE_READ = 0x040115ec              # void (file, *to, offset, size, source), for a pack's file
RESOURCE_ALLOC = 0x040117ae             # void *(source, size)
PACK_READS = 0x04011812, 0x040118d4, 0x040119c4, 0x04011ac8, 0x04011b84     # the modules, then each kind
PACK_LOAD = 0x04012064                  # makes the record of an image, 0, an animation, 1, or a sound, 2
WORDS, BYTES = (2, 32), (0, 16)         # a target: format and bits
ROOM = 128 * 161 * 4                    # of the target
DSP_TABLES, DSP_PROGRAM = 0x0402f5c0, 0x0433012c     # finds the tables; how many words, the program, and the same of them
NV_SIZE, NV_READ = 0x0400d8e0, 0x0400d9b6
FILE = 0x193                            # the handle of a made-up pack's file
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
        exact = isinstance(picture, (pictures.Bitmap, pictures.CK))
        flat = exact or isinstance(picture, (pictures.Gif, pictures.Jpeg))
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
        if flat and not exact:      # dithered, or another inverse transform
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


def made_up_pictures(rnd):
    """Pictures of the kinds that the image has none of, and which way each is made: [(what, picture)]."""
    colours = [tuple(rnd.randrange(256) for _ in range(3)) for _ in range(256)]
    found = []
    for width, height, count in (8, 5, 256), (13, 9, 7), (30, 3, 2):
        lines = [[rnd.randrange(count) for _ in range(width)] for _ in range(height)]
        found.append((f"CK of {count} colours", pictures.CK(width, height, colours[:count], lines)))
    for width, height in (8, 5), (13, 9):
        key, few = (0xf8, 0x54, 0x25), [rnd.randrange(1 << 16) for _ in range(3)] + [0xf8 >> 3 << 11 | 0x54 >> 2 << 5 | 0x05]
        frames = [pictures.Frame([[rnd.choice(few) for _ in range(width)] for _ in range(height)], flags)
                  for flags in (0, 0, pictures.Frame.PLAIN, 0)]
        found.append((f"VM of {width} by {height}", pictures.VM(width, height, key, frames)))
    return found


def made_up_pack(rnd):
    shown = [resources.Picture(1, picture) for _, picture in made_up_pictures(rnd)[:3]]
    texts = {language: [f"text {n % 5} of {language}" if n % 3 else "\u0928\u092e " + str(n) for n in range(9)]
             for language in range(filepack.LANGUAGES)}
    sounds = [resources.Data(kind, rnd.randbytes(size)) for kind, size in ((0, 40), (5, 17), (8, 3))]
    return filepack.Pack([filepack.Module(shown, shown[1:2], sounds, texts), None, filepack.Module(shown[:1], [], sounds[:1], {
        language: texts[language][:2] for language in texts})])


class MadeUpRun(CallRun):
    """Has the firmware read what tools/pictures.py and tools/filepack.py made up."""

    def script(self):
        rnd, counts = random.Random(193), self.counts
        room = yield ALLOC | 1, 0x100
        target = yield ALLOC | 1, ROOM
        memory = yield ALLOC | 1, 0x1000
        for what, picture in made_up_pictures(rnd):
            self.uc.mem_write(memory, picture.encode())
            if isinstance(picture, pictures.VM):
                yield from self.play_frames(picture, memory, room, target, what)
            else:
                yield from self.draw(picture, memory - MAPPED, room, target, what)
        yield from self.read_pack(made_up_pack(rnd), room)
        yield from self.find_tables(rnd, memory)

    def find_tables(self, rnd, memory):
        """Where the firmware finds the tables of a program with and without an end mark, and of item 8,
        whose size and bytes it gets from us."""
        tables = [rnd.randbytes(2 * n) for n in (3, 1, 7)]
        program, patch = dspimage.Program(bytes(24), tables), dspimage.Patch(tables[::-1])
        ended = dspimage.Program(bytes(24), tables, dspimage.END + bytes(6))
        asked = []

        def nv_size(uc, address, size, _):
            if not self.first_stage and not self.rom_at_zero and self.reg(arm.UC_ARM_REG_R0) == 8 and asked:
                uc.reg_write(arm.UC_ARM_REG_R0, len(asked[0]))
                uc.reg_write(arm.UC_ARM_REG_PC, self.reg(arm.UC_ARM_REG_LR))

        def nv_read(uc, address, size, _):
            if not self.first_stage and not self.rom_at_zero and self.reg(arm.UC_ARM_REG_R0) == 8 and asked:
                uc.mem_write(self.reg(arm.UC_ARM_REG_R2), asked.pop())
                uc.reg_write(arm.UC_ARM_REG_R0, 0)
                uc.reg_write(arm.UC_ARM_REG_PC, self.reg(arm.UC_ARM_REG_LR))
        for address, handler in ((NV_SIZE, nv_size), (NV_READ, nv_read)):
            self.uc.hook_add(UC_HOOK_CODE, self._guard(handler), begin=address, end=address)
            self.uc.ctl_remove_cache(address, address + 4)      # it ran before
        for what, made in (("a program", program), ("a program with an end", ended), ("item 8", patch)):
            data = made.encode()
            if type(made).decode(data) != made:
                raise SystemExit(f"tools/dspimage.py doesn't read {what} back")
            self.uc.mem_write(memory, data)
            asked[:] = [data] if made is patch else []
            self.uc.mem_write(DSP_PROGRAM, struct.pack("<2I", len(data) // 2, memory))
            yield (DSP_TABLES | 1,)
            size, at = self.words(DSP_PROGRAM + 8, 2)
            self.counts.add("tables for the DSP found", bytes(self.uc.mem_read(at, size)) == dspimage.write_tables(made.tables), what)

    def play_frames(self, picture, memory, room, target, what):
        corners, size = (0, 0, picture.width - 1, picture.height - 1), 2 * picture.width * picture.height
        self.uc.mem_write(room, struct.pack("<2I4H", memory, len(picture.encode()), *corners))
        yield OPEN, room, room + 0x20
        handle = self.words(room + 0x20, 1)[0]
        for i in range(len(picture.frames)):
            self.uc.mem_write(target, bytes(size))
            self.uc.mem_write(room, struct.pack("<I4HI4H4I", handle, *corners, room + 0x40, *corners, i, 0, 0, 0)
                              + bytes(0x40 - 40) + struct.pack("<2I2HI", 0, BYTES[0], picture.width, picture.height, target))
            result = yield DRAW_NEXT, room, room + 0x60
            drawn = struct.unpack(f"<{size // 2}H", self.uc.mem_read(target, size))
            self.counts.add("pictures of a VM drawn", not result and same(drawn, picture.frame_dots(i), 16), f"{what}, {i}")
        yield CLOSE, handle

    def read_pack(self, pack, room):
        """The firmware reads a pack's file by RESOURCE_READ: here that gets the bytes of ours. The memory for
        it would come from a heap that nothing in this firmware makes (0x042fa1cc+0xc): here from the usual one."""
        writer, counts = filepack.write(pack), self.counts
        data, read = bytes(writer.data), set()

        def resource_read(uc, address, size, _):
            if self.first_stage or self.rom_at_zero or self.reg(arm.UC_ARM_REG_R0) != FILE:
                return
            to, offset, length = map(self.reg, drivers.ARGUMENTS[1:4])
            if offset + length > len(data):
                counts.add("reads of a pack inside it", False, f"{offset:#x} {length:#x}")
                length = 0
            uc.mem_write(to, data[offset:offset + length])
            read.add((offset, length))
            uc.reg_write(arm.UC_ARM_REG_PC, self.reg(arm.UC_ARM_REG_LR))
        self.uc.hook_add(UC_HOOK_CODE, self._guard(resource_read), begin=RESOURCE_READ, end=RESOURCE_READ)

        def resource_alloc(uc, address, size, _):
            if not self.first_stage and not self.rom_at_zero:
                uc.reg_write(arm.UC_ARM_REG_R0, self.reg(arm.UC_ARM_REG_R1))
                uc.reg_write(arm.UC_ARM_REG_PC, ALLOC | 1)
        self.uc.hook_add(UC_HOOK_CODE, self._guard(resource_alloc), begin=RESOURCE_ALLOC, end=RESOURCE_ALLOC)
        record = yield ALLOC | 1, 92
        self.uc.mem_write(record, struct.pack("<2I16xI", 9, 1, FILE).ljust(0x54, b"\0")[:0x54] + b"\1" + bytes(7))
        for reads in PACK_READS:
            yield reads | 1, record
        modules, = self.words(record + 0x14, 1)
        counts.add("modules of a pack counted", modules == len(pack.modules), modules)
        for m, module in enumerate(pack.modules):
            if module is None:
                continue
            for kind, name in enumerate(("pictures", "animations", "sounds")):
                for i, entry in enumerate(getattr(module, name)):
                    made = yield PACK_LOAD | 1, record, m << 16 | i + 1, 0, kind
                    wanted = entry.data if name == "sounds" else entry.picture.encode()
                    _, _, _, _, _, at, sound, size = self.words(made, 8)
                    counts.add(f"{name} of a pack loaded", bytes(self.uc.mem_read(at, size)) == wanted
                               and (name != "sounds" or sound == entry.kind), f"{m} {i}")
            # 0x04011b84 keeps what it read of the texts of one language: which module, how long, the texts, their places
            node = self.words(record + 0x2c, 1)[0]
            kept = next((words for words in self.kept_texts(node) if words[0] == m), None)
            language = self.asked_language(read, pack, m, writer)
            for i, text in enumerate(module.texts[language] if language is not None else []):
                first, at = self.words(kept[4], 1)[0], self.words(kept[4] + 4 * i, 1)[0]
                coded = resources.encode_text(text)
                counts.add("texts of a pack read", bytes(self.uc.mem_read(kept[3] + at - first, len(coded))) == coded, f"{m} {i}")
            counts.add("languages of a pack found", language is not None and kept is not None, m)

    def kept_texts(self, node):
        """The records of the list that 0x04011b84 makes: rings of a record's address, the node before and the next."""
        at = node
        while at:
            record, _, after = self.words(at, 3)
            yield self.words(record, 5)
            at = after if after != node else 0

    @staticmethod
    def asked_language(read, pack, module, writer):
        """The language whose places the firmware read."""
        base = filepack.HEAD.size + struct.unpack_from("<I", writer.data, filepack.HEAD.size + 4 + 4 * module)[0]
        table = base + struct.unpack_from("<I", writer.data, base + 0x50)[0]
        count = len(pack.modules[module].texts[0])
        for language in pack.modules[module].texts:
            place = base + struct.unpack_from("<I", writer.data, table + filepack.LANGUAGE.size * language)[0]
            if (place, 4 * count) in read:
                return language
        return None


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


CALLS = {"calls": CallRun, "made up": MadeUpRun}


def run(name):
    counts = Counts()
    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args([*(["--rtc-time", drivers.RTC, "--max-blocks", str(60_000 * drivers.MS)]
                                     if name in CALLS else returns.arguments(name)), "--out", out])
        image = (args.dump / "unpacked" / "rsrc.bin").read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            machine = CALLS.get(name, WatchRun)(args, image, counts)
            machine.run()
    if machine.failed or name in CALLS and not machine.done:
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
