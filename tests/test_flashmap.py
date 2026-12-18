#!/usr/bin/env python3
"""Tests of the map of the flash (tools/flashmap.py). They need no dump: the
flash here is made up, with the firmware's structures at the places the
firmware has them and contents of our own. The last test checks the map's
evidence against your dump, if there is one.

usage: .venv/bin/python -I tests/test_flashmap.py   (make unit)
"""
import lzma
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import flashmap  # noqa: E402
import lzma_engine  # noqa: E402
import options  # noqa: E402
import segments  # noqa: E402

R = flashmap.Range
TAG = 0x5a5a1234            # made up: the tag that ends both image headers


def data(seed, size):
    """Bytes in which no two follow each other twice, so that standard LZMA
    and Spreadtrum's variant agree (see tests/test_units.py, Lzma)."""
    return bytes((seed + i) % 256 for i in range(size))


def lzma_stream(raw):
    """An LZMA stream with its size in the header, cut where the decoder stops."""
    stream = bytearray(lzma.compress(raw, format=lzma.FORMAT_ALONE))
    stream[5:13] = len(raw).to_bytes(8, "little")
    _, left, out = lzma_engine.decode(bytes(stream), len(raw))
    assert out == raw
    return bytes(stream[:len(stream) - left])


def literals(raw):
    """raw in the linker's compression, as literals only: a token of 0x01 has
    one literal (the next byte has the count + 1) and no zeros."""
    out = bytearray()
    for i in range(0, len(raw), 200):
        chunk = raw[i:i + 200]
        out += bytes([0x00, len(chunk) + 1, 0x00]) + chunk     # count in the next byte, length 0 likewise
    return bytes(out)


def ldr_pc(at, target):
    return flashmap.LDR_PC | (target - at - 8)


class Flash:
    """A made-up flash, built object by object; ranges has where each is."""

    def __init__(self):
        self.data = bytearray(b"\xff" * flashmap.SIZE)
        self.ranges = {}

    def put(self, at, raw, name=None):
        self.data[at:at + len(raw)] = raw
        if name:
            self.ranges[name] = (at, at + len(raw))
        return at + len(raw)

    def word(self, at, value):
        struct.pack_into("<I", self.data, at, value)

    def words(self, at, values, name=None):
        return self.put(at, struct.pack(f"<{len(values)}I", *values), name)


def layouts(image, param, fixed, product, nv, sectors, sector):
    first = [1, sectors, 0, sector, 0, nv, flashmap.SIZE, fixed, product, -1, -1, 0, -1, param, image, param, 0]
    big = 0x10000      # the other layout, for sectors of 64 KB
    second = [1, 5, 0, big, 0, flashmap.SIZE - 5 * big, flashmap.SIZE, flashmap.SIZE - 6 * big, flashmap.SIZE - 6 * big + 0x7c00,
              -1, -1, 0, -1, flashmap.SIZE - 7 * big, image, 0, 0]
    return struct.pack("<34I", *(v & 0xffffffff for v in first + second))


def chips(layout, count):
    """count entries naming the two layouts, then one all zero."""
    out = b""
    for i in range(count):
        out += struct.pack("<8I", 0xc8 + i, 9, 0, 0, 0, 0, layout + flashmap.LAYOUT_ENTRY * (i % 2), 0)
    return out + bytes(flashmap.CHIP_ENTRY)


def made_up():
    """A flash with every structure derive() follows, and its map."""
    f = Flash()
    image, sector = 0x00010400, 0x8000
    nv = flashmap.SIZE - 13 * sector
    fixed, product, param = nv - sector, nv - 0x400, nv - 2 * sector
    the_layouts = layouts(image, param, fixed, product, nv, 13, sector)

    # the first stage
    key, literals_at = 0x2dc, 0x2dc + flashmap.KEY
    f.words(0, [ldr_pc(4 * i, literals_at + 4 * i) for i in range(8)], "boot1_vectors")
    f.words(literals_at, [0x4000 + 4 * i for i in range(8)], "boot1_vector_targets")
    f.put(flashmap.BOOT_HEADER, bytes(flashmap.BOOT_TAIL) + struct.pack("<I", TAG), "boot_header")
    f.put(flashmap.BOOT_HEADER + flashmap.BOOT_TAIL + 4, data(2, flashmap.IMEI_BACKUP), "imei_backup")
    f.ranges["boot_key_fill"] = (flashmap.BOOT_HEADER + flashmap.BOOT_TAIL + 4 + flashmap.IMEI_BACKUP, key)
    f.put(key, data(1, flashmap.KEY), "boot_key")
    f.word(flashmap.KEY_ARGUMENT, flashmap.MOV_R3 | 0xf00 | key >> 2)      # 0xb7 rotated right by 30
    boot_chips = literals_at + 0x20
    layout_at = f.put(boot_chips, chips(boot_chips + 27 * 0x20, 26), "boot1_chip_table")
    code = f.put(layout_at, the_layouts, "boot1_flash_layout")
    f.word(flashmap.BOOT_SCATTER, flashmap.ADD_R0_PC | 0x2c)
    base = flashmap.BOOT_SCATTER + 8 + 0x2c
    sizes = {"psram": 0x100, "psram_data": 0x38, "iram0": 0x100, "iram0_data": 0x14, "iram3": 0x6000}
    destinations = {name: segments.split(address)[1] for name, address, *_ in segments.PROGRAMS["boot1"]}
    table = 0x4ccc
    entries, source = [], table + 7 * 16 + 0x40
    f.ranges["boot1_code"] = (code, table)
    f.ranges["boot1_constants"] = (table + 7 * 16, source)
    for name, size in sizes.items():
        raw = data(len(entries), size)
        if name == "iram3":
            raw = bytearray(raw)
            struct.pack_into("<I", raw, flashmap.BOOT_CHIP_TABLE_LITERAL - destinations["iram3"], boot_chips)
        f.put(source, bytes(raw), f"boot1_{name}")
        entries.append((source, destinations[name], size, flashmap.BOOT_COPY))
        source += size
    packed = literals(data(9, 0x3f4))
    end = f.put(source, packed + bytes(-len(packed) % 4))
    f.ranges["boot1_iram9"] = (source, end)
    f.word(flashmap.BOOT_HEADER + 4, end // 4)
    entries.append((source, destinations["iram9"], 0x3f4, flashmap.BOOT_UNPACK))
    entries.append((end, destinations["iram0"] + 0xd7c, 0x100, flashmap.BOOT_CLEAR))
    f.words(base, [table - base, table + 16 * len(entries) - base])
    f.words(table, [v for entry in entries for v in entry], "boot1_scatter_table")
    f.ranges["boot1_fill"] = (end, image - 0x400)

    # in front of the image
    f.put(image - 0x400, data(3, 0x200), "secure_header")
    f.put(image - 0x200, data(4, 0x200), "image_signature")

    # the firmware: vectors, chips, layout, image header, scatter-load
    chip_at = image + 0x64
    f.words(image, [ldr_pc(image + 4 * i, image + 0x20 + 4 * i) for i in range(8)])
    f.ranges["vectors"] = (image, chip_at)
    f.put(chip_at, chips(flashmap.LAYOUT, 26), "chip_table")
    header = f.put(flashmap.LAYOUT, the_layouts, "flash_layout")
    f.word(flashmap.IMAGE_HEADER_LITERAL, header)
    f.ranges["image_header"] = (header, header + flashmap.IMAGE_HEADER)
    f.word(header + flashmap.IMAGE_TAIL, TAG)
    f.word(flashmap.SCATTER, flashmap.ADD_R0_PC | 0x2c)
    base = flashmap.SCATTER + 8 + 0x2c
    table = 0x2d748
    source = table + 5 * 16 + 0x20
    f.ranges["ps"] = (header + flashmap.IMAGE_HEADER, table)
    f.ranges["ps_constants"] = (table + 5 * 16, source)
    main = {name: address for name, address, *_ in segments.SEGMENTS}
    entries = []
    kern_data = bytearray(data(5, 0x4100))
    struct.pack_into("<I", kern_data, flashmap.CHIP_TABLE_LITERAL - main["kern_data"], chip_at)
    source = f.put(source, bytes(kern_data), "kern_data")
    entries.append((source - len(kern_data), main["kern_data"], len(kern_data), flashmap.COPY))
    packed = literals(data(6, 0x500))
    end = f.put(source, packed + bytes(-len(packed) % 4))
    f.ranges["kern_data2"] = (source, end)
    entries.append((source, main["kern_data2"], 0x500, flashmap.UNPACK))
    for name, size in (("iram0", 0x2f0), ("iram2", 0x2c)):
        f.put(end, data(size, size), name)
        entries.append((end, main[name], size, flashmap.COPY))
        end += size
    entries.append((end, 0x04309190, 0x100, flashmap.CLEAR))
    f.words(base, [table - base, table + 16 * len(entries) - base])
    f.words(table, [v for entry in entries for v in entry], "segments_table")

    # the MMI container: user and rsrc in pages of 64 bytes, then the kernel's
    mmi, page = end, 64
    at = mmi + flashmap.CONTAINER
    descriptors = []
    for part, count in (("user", 5), ("rsrc", 3)):
        start, offsets, streams = at, [], b""
        for i in range(count):
            offsets.append(flashmap.PAGES_HEADER + len(streams))
            stream = lzma_stream(data(16 * i + count, page if i + 1 < count else 40))
            streams += stream + b"\0" * (-len(stream) % 4)
        f.words(start, [0x1111, 0, flashmap.PAGES_HEADER + len(streams), count], f"{part}_pages_header")
        f.put(start + flashmap.PAGES_HEADER, streams, f"{part}_pages")
        at = f.words(start + flashmap.PAGES_HEADER + len(streams), offsets, f"{part}_page_table")
        descriptors.append((start - mmi, at - start))
    f.words(mmi, [0x2222, 0, at - mmi, 2], "mmi_container")
    for i, (offset, size) in enumerate(descriptors):
        f.words(at + flashmap.DESCRIPTOR * i, [0x3333, i, offset, size, page])
    f.ranges["mmi_descriptors"] = (at, at + 2 * flashmap.DESCRIPTOR)
    kern = at + 2 * flashmap.DESCRIPTOR
    stream = lzma_stream(data(77, 100))
    padded = len(stream) + 3 & ~3
    f.put(kern + flashmap.CONTAINER, stream)
    f.ranges["kern"] = (kern + flashmap.CONTAINER, kern + flashmap.CONTAINER + padded)
    descriptor = kern + flashmap.CONTAINER + padded
    f.words(kern, [0x2222, 0, descriptor - kern, 1], "kern_container")
    f.words(descriptor, [0x4444, 0, flashmap.CONTAINER, len(stream), 100, 0, 0, 0, 0, 0], "kern_descriptor")
    image_end = descriptor + flashmap.KERN_DESCRIPTOR
    f.word(image - 0x200 + flashmap.SIGNED_SIZE, image_end - image)
    f.word(header + 8, kern - image)
    f.word(header + 12, mmi - image)

    # the saved state, and nothing in between
    f.ranges["free"] = (image_end, param)
    f.put(param, data(8, 0x100))
    f.ranges["param_sector"] = (param, fixed)
    f.put(fixed, struct.pack("<I5H", 0, 1, 2, 0xabab, 0, 0xffff))     # a header, an item of 2 bytes to a word, the end
    f.ranges["fixed_nv"] = (fixed, product)
    f.ranges["product_info"] = (product, nv)
    f.ranges["running_nv"] = (nv, flashmap.SIZE)
    return f


def map_of(found):
    """The map of a made-up flash: every range derive() finds."""
    return [R(start, end, flashmap.KIND[name], name, "made up")
            for name, (start, end) in sorted(found.items(), key=lambda item: item[1])]


class Coverage(unittest.TestCase):
    def ranges(self):
        return [R(0, 0x100, "boot", "a", "x"), R(0x100, 0x300, "free", "b", "x"), R(0x300, 0x400, "unknown", "c", "x")]

    def test_covers(self):
        self.assertEqual(flashmap.problems(self.ranges(), 0x400), [])

    def test_gap_and_overlap(self):
        a, b, c = self.ranges()
        self.assertEqual(flashmap.problems([a, b._replace(start=0x110), c], 0x400),
                         ["b: starts at 0x110, after a gap from 0x100 to 0x110"])
        self.assertEqual(flashmap.problems([a, b._replace(start=0xf0), c], 0x400),
                         ["b: starts at 0xf0, after an overlap from 0xf0 to 0x100"])
        self.assertEqual(flashmap.problems([a, b], 0x400), ["the map ends at 0x300, not at the flash's end 0x400"])

    def test_kinds_names_and_evidence(self):
        a, b, c = self.ranges()
        self.assertEqual(flashmap.problems([a, b._replace(kind="rest", name="a"), c._replace(evidence="")], 0x400),
                         ["a: unknown kind 'rest'", "a: named twice", "c: no evidence"])
        self.assertIn("0x0: the name 'A' is not lower case letters, digits and _",
                      flashmap.problems([a._replace(name="A"), b, c], 0x400))
        self.assertIn("a: ends at 0x0, not after its start 0x0", flashmap.problems([a._replace(end=0), b, c], 0x400))

    def test_counts(self):
        self.assertEqual(flashmap.named(self.ranges()), 0x300)
        self.assertEqual(flashmap.by_kind(self.ranges())["free"], 0x200)
        self.assertEqual(list(flashmap.by_kind(self.ranges())), list(flashmap.KINDS))

    def test_load(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "map.csv"
            path.write_text('start,end,kind,name,evidence\n0x0,0x100,boot,a,x\n0x100,0x300,free,b,"x, y"\n')
            self.assertEqual(flashmap.load(path), [R(0, 0x100, "boot", "a", "x"), R(0x100, 0x300, "free", "b", "x, y")])
            path.write_text("start,end\n")
            with self.assertRaisesRegex(SystemExit, "the first line"):
                flashmap.load(path)

    def test_the_map(self):
        """docs/flash-map.csv covers the flash."""
        self.assertEqual(flashmap.problems(flashmap.load()), [])


class Unpack(unittest.TestCase):
    def test_tokens(self):
        # 2 literals and 3 zeros; 1 literal and 2 + 2 bytes from 2 back; counts in the next bytes: 255 zeros
        stream = bytes([0x33, 7, 8, 0x2a, 9, 2, 0x00, 1, 255])
        out, end = flashmap.unpack(stream, 0, 5 + 5 + 255)
        self.assertEqual(out, bytes([7, 8, 0, 0, 0, 9, 0, 9, 0, 9]) + bytes(255))
        self.assertEqual(end, len(stream))

    def test_exact_size(self):
        """A stream must decode to the size its table gives, not past it."""
        with self.assertRaisesRegex(flashmap.Wrong, "decodes to 10 bytes, not 9"):
            flashmap.unpack(bytes([0x33, 7, 8, 0x2a, 9, 2]), 0, 9)

    def test_back_too_far(self):
        with self.assertRaisesRegex(flashmap.Wrong, "before the start"):
            flashmap.unpack(bytes([0x19, 5]), 0, 4)

    def test_runs_out(self):
        for stream in (bytes([0x04, 1]), bytes([0x14, 1, 2, 3])):     # literals, then a length, past the end
            with self.assertRaisesRegex(flashmap.Wrong, "past the end"):
                flashmap.unpack(stream, 0, 8)


class Derive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.flash = made_up()

    def test_finds_every_range(self):
        self.assertEqual(flashmap.derive(bytes(self.flash.data)), self.flash.ranges)

    def test_verify(self):
        found = flashmap.derive(bytes(self.flash.data))
        ranges = map_of(found)
        self.assertEqual(flashmap.verify(ranges, bytes(self.flash.data)), [])
        moved = [r._replace(end=r.end + 4) if r.name == "kern" else r for r in ranges]
        self.assertIn(f"kern: the map has {found['kern'][0]:#x}-{found['kern'][1] + 4:#x}, the dump "
                      f"{found['kern'][0]:#x}-{found['kern'][1]:#x}", flashmap.verify(moved, bytes(self.flash.data)))
        renamed = [r._replace(name="core") if r.name == "kern" else r for r in ranges]
        self.assertIn(f"kern: {found['kern'][0]:#x}-{found['kern'][1]:#x} is in the dump, not in the map",
                      flashmap.verify(renamed, bytes(self.flash.data)))

    def test_erased(self):
        ranges = map_of(flashmap.derive(bytes(self.flash.data)))
        data = bytearray(self.flash.data)
        start, end = self.flash.ranges["free"]
        data[end - 1] = 0
        self.assertEqual(flashmap.verify(ranges, bytes(data)), [f"free: {start:#x}-{end:#x} is not all erased"])

    def test_kinds(self):
        """A range's kind is checked, and erased by what it is, not by its kind in the map."""
        ranges = [r._replace(kind="unknown") if r.name == "free" else r for r in map_of(self.flash.ranges)]
        ranges.append(R(flashmap.SIZE, flashmap.SIZE, "unknown", "more", "x"))
        data = bytearray(self.flash.data)
        start, end = self.flash.ranges["free"]
        data[start] = 0
        self.assertEqual(flashmap.verify(ranges, bytes(data)),
                         ["free: the kind is unknown, not free", f"free: {start:#x}-{end:#x} is not all erased",
                          "more: the kind is unknown, not a known one"])

    def test_fixed_nv(self):
        ranges = map_of(flashmap.derive(bytes(self.flash.data)))
        data = bytearray(self.flash.data)
        start, end = self.flash.ranges["fixed_nv"]
        data[start + 12:start + 14] = b"\xaa\xaa"      # no end: the chain runs out of the area
        self.assertEqual(flashmap.verify(ranges, bytes(data)), [f"fixed_nv: no chain of items ends in {start:#x}-{end:#x}"])

    def wrong(self, change):
        data = bytearray(self.flash.data)
        change(data)
        return flashmap.verify(map_of(self.flash.ranges), bytes(data))

    def test_broken_page(self):
        start = self.flash.ranges["user_pages"][0]
        [found] = self.wrong(lambda data: data.__setitem__(slice(start + 13, start + 20), bytes(7)))
        self.assertRegex(found, "^the dump: the stream at 0x[0-9a-f]+ decodes to")

    def test_table_and_end(self):
        header = self.flash.ranges["user_pages_header"][0]
        [found] = self.wrong(lambda data: struct.pack_into("<I", data, header + 12, 6))
        self.assertRegex(found, "^the dump: the pages at 0x[0-9a-f]+: their table ends at")
        signature = self.flash.ranges["image_signature"][0]
        [found] = self.wrong(lambda data: struct.pack_into("<I", data, signature + flashmap.SIGNED_SIZE, 4))
        self.assertRegex(found, "^the dump: the image ends at")

    def test_layouts_agree(self):
        start = self.flash.ranges["boot1_flash_layout"][0]
        [found] = self.wrong(lambda data: data.__setitem__(start + 4, 12))
        self.assertEqual(found, f"the dump: the first stage's layout at {start:#x} differs from the firmware's")

    def test_descriptors(self):
        mmi = self.flash.ranges["mmi_container"][0]
        [found] = self.wrong(lambda data: struct.pack_into("<I", data, mmi + 12, 1))
        self.assertEqual(found, f"the dump: the container at {mmi:#x} doesn't have 2 descriptors")

    def test_tags(self):
        header = self.flash.ranges["image_header"][0]
        [found] = self.wrong(lambda data: struct.pack_into("<I", data, header + flashmap.IMAGE_TAIL, 0))
        self.assertEqual(found, f"the dump: the image header at {header:#x} doesn't end with the boot header's tag")

    def test_boot_header_slot_and_count(self):
        """The key sits 0x284 bytes after boot_header, and boot_header's word count ends at boot1_iram9."""
        [found] = self.wrong(lambda data: struct.pack_into("<I", data, flashmap.BOOT_HEADER + 4, 4))
        self.assertRegex(found, r"^the dump: the boot header's word count ends at 0x10, not at boot1_iram9 ")
        [found] = self.wrong(lambda data: struct.pack_into("<I", data, flashmap.KEY_ARGUMENT, flashmap.MOV_R3 | 0xf00 | 0xb8))
        self.assertEqual(found, "the dump: the key at 0x2e0 is not 0x284 bytes after the boot header at 0x58")

    def test_no_content_in_messages(self):
        """Messages hold addresses and sizes: none of the bytes changed."""
        start = self.flash.ranges["free"][0]
        found = self.wrong(lambda data: data.__setitem__(slice(start, start + 4), b"\x9a\x9b\x9c\x9d"))
        self.assertTrue(found)
        self.assertFalse(any("9a" in f or "9b9c" in f for f in found))
        table = self.flash.ranges["boot1_scatter_table"][0]
        [found] = self.wrong(lambda data: struct.pack_into("<I", data, table + 12, 0x9a9b9c9d))      # a handler
        self.assertEqual(found, f"the dump: the entry at {table:#x} has another handler")


class Measure(unittest.TestCase):
    def test_measure(self):
        """The Bytes track counts only a map that the dump bears out."""
        import tempfile
        flash = made_up()
        ranges = map_of(flashmap.derive(bytes(flash.data)))
        with tempfile.TemporaryDirectory() as tmp:
            dump, path = Path(tmp), Path(tmp) / "map.csv"
            (dump / "flash.bin").write_bytes(bytes(flash.data))
            lines = ["start,end,kind,name,evidence"] + [f"{r.start:#x},{r.end:#x},{r.kind},{r.name},x" for r in ranges]
            path.write_text("\n".join(lines) + "\n")
            self.assertEqual(flashmap.measure(dump, path), flashmap.SIZE)
            path.write_text("\n".join(lines[:-1]) + "\n")
            with self.assertRaisesRegex(SystemExit, "doesn't hold"):
                flashmap.measure(dump, path)


class Dump(unittest.TestCase):
    @unittest.skipUnless((options.default_dump() / "flash.bin").is_file(), "no dump")
    def test_evidence(self):
        """The map agrees with your dump (CI has none)."""
        self.assertEqual(flashmap.verify(flashmap.load(), (options.default_dump() / "flash.bin").read_bytes()), [])


if __name__ == "__main__":
    unittest.main()
