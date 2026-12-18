#!/usr/bin/env python3
"""The map of the flash: every byte of it in a named range (docs/FLASH.md).

usage: python3 tools/flashmap.py               check the map, and its evidence
                                               against the dump when there is one
       python3 tools/flashmap.py --dump DIR    the same with another dump

docs/flash-map.csv has one range per line: start, end (the byte after it),
kind, name and evidence, sorted. The map is right when its ranges cover the
flash from 0 to its end with no gap and no overlap, and when what the dump
shows agrees: derive() follows the container from the firmware's own tables,
the way its loaders do, and every range it finds must be in the map with the
same bounds. Its messages hold addresses and sizes, nothing of the dump.
"""
import argparse
import csv
import re
import struct
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import segments  # noqa: E402

MAP = ROOT / "docs" / "flash-map.csv"
SIZE = 0x400000
FIELDS = ["start", "end", "kind", "name", "evidence"]
KINDS = {"boot": "the first boot stage, run from the flash",
         "code": "the firmware's code and constants, run from the flash",
         "image": "copied as it is to RAM at boot",
         "compressed": "a compressed stream, decoded to RAM",
         "header": "a header, descriptor, key or signature of the container",
         "table": "a table that a loader reads",
         "storage": "the phone's saved state: settings, messages, calibration",
         "free": "erased, and nothing reads it",
         "padding": "erased, up to an object at a fixed or aligned address",
         "unknown": "nothing shows yet what it is"}
NAME = re.compile(r"[a-z][a-z0-9_]*")
# the kind of each range, by its name: derive() finds every one of them
KIND = {**dict.fromkeys(["boot1_vectors", "boot1_vector_targets", "boot1_code", "boot1_constants"], "boot"),
        **dict.fromkeys(["vectors", "ps", "ps_constants"], "code"),
        **dict.fromkeys(["boot1_psram", "boot1_psram_data", "boot1_iram0", "boot1_iram0_data", "boot1_iram3",
                         "kern_data", "iram0", "iram2"], "image"),
        **dict.fromkeys(["boot1_iram9", "kern_data2", "user_pages", "rsrc_pages", "kern"], "compressed"),
        **dict.fromkeys(["boot_header", "boot_key", "secure_header", "image_signature", "image_header", "mmi_container",
                         "user_pages_header", "rsrc_pages_header", "mmi_descriptors", "kern_container",
                         "kern_descriptor"], "header"),
        **dict.fromkeys(["boot1_chip_table", "boot1_flash_layout", "boot1_scatter_table", "chip_table", "flash_layout",
                         "segments_table", "user_page_table", "rsrc_page_table"], "table"),
        **dict.fromkeys(["imei_backup", "param_sector", "fixed_nv", "product_info", "running_nv"], "storage"),
        "free": "free",
        **dict.fromkeys(["boot_key_fill", "boot1_fill"], "padding")}
ERASED = 0xff

# Where derive() starts; docs/FLASH.md says what each is.
BOOT_HEADER = 0x00000020        # the boot ROM checks its first word
BOOT_SCATTER = 0x000007f0       # the first stage's scatter-load
BOOT_COPY, BOOT_UNPACK, BOOT_CLEAR = 0x00000888, 0x0000082c, 0x000008b0
KEY_ARGUMENT = 0x000013f0       # mov r3, #key: the key's address, for the check of the image
LAYOUT = 0x000107c4             # the flash layout the firmware uses
IMAGE_HEADER_LITERAL = 0x00014804
SCATTER = 0x00010954            # the firmware's scatter-load
COPY, UNPACK, CLEAR = 0x000109ec, 0x00010990, 0x00010a14
CHIP_TABLE_LITERAL = 0x040c489c     # in kern_data, which the scatter-load copies
BOOT_CHIP_TABLE_LITERAL = segments.split("boot1:0x40008cd8")[1]     # in the first stage's iram3

LAYOUT_ENTRY, CHIP_ENTRY = 0x44, 0x20
SIGNATURE, SIGNED_SIZE = 0x200, 0x88    # the block before the image; where in it the image's size is
SECURE_HEADER = 0x200
IMAGE_HEADER, IMAGE_TAIL = 0x80, 0x7c   # the image header's size; where its last tag is
BOOT_TAIL = 0x34                        # the same tag in the boot header
IMEI_BACKUP, BSC_SLOT = 4 * 8, 0x284    # four 8-byte NV items (user 0x0800ada8); area to boot_key (user 0x080c996c)
CONTAINER, PAGES_HEADER = 0x10, 0x10    # header sizes
DESCRIPTOR, KERN_DESCRIPTOR = 0x14, 0x28
VECTORS = 8
LDR_PC = 0xe59ff000                     # ldr pc, [pc, #imm]
ADD_R0_PC = 0xe28f0000                  # add r0, pc, #imm
MOV_R3 = 0xe3a03000                     # mov r3, #imm
KEY = 4 + 256                           # exponent and a 2048-bit modulus


class Range(NamedTuple):
    start: int
    end: int
    kind: str
    name: str
    evidence: str

    @property
    def size(self):
        return self.end - self.start


def load(path=MAP):
    with open(path, newline="") as f:
        rows = list(csv.reader(f))
    if rows[0] != FIELDS:
        raise SystemExit(f"{path}: the first line must be {','.join(FIELDS)}")
    return [Range(int(start, 16), int(end, 16), kind, name, evidence) for start, end, kind, name, evidence in rows[1:]]


def problems(ranges, size=SIZE):
    """What is wrong with the map itself: gaps, overlaps, kinds and names."""
    found, at, names = [], 0, set()
    for r in ranges:
        if r.start != at:
            found.append(f"{r.name or '?'}: starts at {r.start:#x}, after "
                         f"{'a gap' if r.start > at else 'an overlap'} from {min(at, r.start):#x} to {max(at, r.start):#x}")
        if r.end <= r.start:
            found.append(f"{r.name or '?'}: ends at {r.end:#x}, not after its start {r.start:#x}")
        if r.kind not in KINDS:
            found.append(f"{r.name or '?'}: unknown kind {r.kind!r}")
        if not NAME.fullmatch(r.name):
            found.append(f"{r.start:#x}: the name {r.name!r} is not lower case letters, digits and _")
        elif r.name in names:
            found.append(f"{r.name}: named twice")
        if not r.evidence:
            found.append(f"{r.name or '?'}: no evidence")
        names.add(r.name)
        at = max(at, r.end)
    if at != size:
        found.append(f"the map ends at {at:#x}, not at the flash's end {size:#x}")
    return found


def by_kind(ranges):
    """kind -> bytes, in the order of KINDS."""
    totals = dict.fromkeys(KINDS, 0)
    for r in ranges:
        totals[r.kind] = totals.get(r.kind, 0) + r.size
    return totals


def named(ranges):
    """The bytes in a range whose kind is known."""
    return sum(r.size for r in ranges if r.kind != "unknown")


# the dump

class Wrong(Exception):
    """What the dump shows disagrees with what derive() expects."""


class Flash:
    def __init__(self, data):
        self.data = data

    def word(self, address):
        if not 0 <= address <= len(self.data) - 4:
            raise Wrong(f"a word at {address:#x}, outside the flash")
        return struct.unpack_from("<I", self.data, address)[0]

    def words(self, address, n):
        return [self.word(address + 4 * i) for i in range(n)]

    def erased(self, start, end):
        return self.data[start:end].count(ERASED) == end - start


def unpack(data, at, size):
    """The linker's compression (the first stage's 0x0000082c and the
    firmware's 0x00010990 decode it): (what it decodes to, where it ends).
    A token byte: the low 3 bits are 1 + the literals that follow, the high 4
    a length; 0 in either means the next byte has it. Bit 3 set: the length + 2
    bytes from as far back as the next byte says, else the length in zeros."""
    out = bytearray()
    try:
        while len(out) < size:
            token = data[at]
            at += 1
            literals = token & 7
            if not literals:
                literals, at = data[at], at + 1
            length = token >> 4
            if not length:
                length, at = data[at], at + 1
            if at + literals - 1 > len(data):
                raise IndexError
            out += data[at:at + literals - 1]
            at += literals - 1
            if token & 8:
                back, at = data[at], at + 1
                if not 0 < back <= len(out):
                    raise Wrong(f"a reference before the start of the output, at {at - 1:#x}")
                for _ in range(length + 2):
                    out.append(out[-back])
            else:
                out += bytes(length)
    except IndexError:
        raise Wrong(f"the stream runs past the end, at {at:#x}") from None
    if len(out) != size:
        raise Wrong(f"the stream that ends at {at:#x} decodes to {len(out)} bytes, not {size}")
    return bytes(out), at


def lzma_end(data, at, size, limit):
    """Where a stream in Spreadtrum's LZMA variant ends, which must decode to
    size bytes from data[at:limit]."""
    import lzma_engine
    rc, left, out = lzma_engine.decode(data[at:limit], size)
    if len(out) != size:
        raise Wrong(f"the stream at {at:#x} decodes to {len(out)} bytes, not {size}")
    return limit - left


def word_aligned(flash, end, limit=None, fill=0):
    """The end of a stream, with the bytes that fill it to a word: zeros from
    the linker, erased bytes in the container."""
    padded = end + 3 & ~3
    if flash.data[end:padded].strip(bytes([fill])) or (limit is not None and padded != limit):
        raise Wrong(f"the stream that ends at {end:#x} is not filled up to {limit or padded:#x}")
    return padded


def pc_relative(flash, address):
    """Where `add r0, pc, #imm` at address points."""
    instruction = flash.word(address)
    if instruction & 0xfffff000 != ADD_R0_PC:
        raise Wrong(f"no add r0, pc, #imm at {address:#x}")
    return address + 8 + rotated(instruction)


def rotated(instruction):
    """The immediate of an ARM data processing instruction."""
    value, rotation = instruction & 0xff, (instruction >> 8 & 0xf) * 2
    return (value >> rotation | value << (32 - rotation)) & 0xffffffff


def scatter(flash, load, handlers, names, found, prefix=""):
    """The ranges of a scatter-load table: the table, what it copies and what it
    decodes, named after where they go (tools/segments.py). Returns where the
    table starts and where the first thing it loads from starts."""
    base = pc_relative(flash, load)
    first, last = (base + offset for offset in flash.words(base, 2))
    copy, decode, clear = handlers
    sources = []
    for at in range(first, last, 16):
        source, destination, size, handler = flash.words(at, 4)
        if handler == clear:
            continue
        name = names.get(destination)
        if name is None:
            raise Wrong(f"the entry at {at:#x} loads to where tools/segments.py names nothing")
        if handler == copy:
            end = source + size
        elif handler == decode:
            out, end = unpack(flash.data, source, size)
            end = word_aligned(flash, end)
        else:
            raise Wrong(f"the entry at {at:#x} has another handler")
        found[prefix + name] = (source, end)
        sources.append(source)
    found[f"{prefix}scatter_table" if prefix else "segments_table"] = (first, last)
    return first, last, min(sources)


def vectors(flash, at):
    """(start, end) of the literals the 8 vectors at an address load pc from."""
    targets = []
    for i in range(VECTORS):
        instruction = flash.word(at + 4 * i)
        if instruction & 0xfffff000 == LDR_PC:
            targets.append(at + 4 * i + 8 + (instruction & 0xfff))
    if not targets:
        raise Wrong(f"no vectors at {at:#x}")
    return min(targets), max(targets) + 4


def chip_table(flash, at):
    """(end, layout entries named): the table of flash chips, entries of 0x20
    bytes up to one all zero, each with the address of its layout at +0x18."""
    layouts = set()
    while any(flash.words(at, CHIP_ENTRY // 4)):
        layouts.add(flash.word(at + 0x18))
        at += CHIP_ENTRY
    return at + CHIP_ENTRY, layouts


def layout_entries(layouts, start):
    """How many layout entries of 0x44 bytes from start the chip table names."""
    if not layouts or min(layouts) != start or any((a - start) % LAYOUT_ENTRY for a in layouts):
        raise Wrong(f"the chip table names layouts that are no entries from {start:#x}")
    return (max(layouts) - start) // LAYOUT_ENTRY + 1


def pages(flash, header, end, page):
    """The pages of a part of the MMI container: their header, the streams
    and the table of where each starts, which ends the part at end."""
    data_size, count = flash.words(header + 8, 2)
    table = header + data_size
    if table + 4 * count != end:
        raise Wrong(f"the pages at {header:#x}: their table ends at {table + 4 * count:#x}, not at {end:#x}")
    offsets = flash.words(table, count)
    for i, offset in enumerate(offsets):
        start, limit = header + offset, header + offsets[i + 1] if i + 1 < count else table
        if not header + PAGES_HEADER <= start < limit:
            raise Wrong(f"page {i} of {header:#x} starts at {start:#x}, out of order")
        stream_end = lzma_end(flash.data, start, page if i + 1 < count else lzma_size(flash, start), limit)
        if limit - stream_end > 3 or flash.data[stream_end:limit].strip(b"\0\xff"):
            raise Wrong(f"page {i} of {header:#x} ends at {stream_end:#x}, short of the next at {limit:#x}")
    return (header, header + PAGES_HEADER), (header + PAGES_HEADER, table), (table, end)


def lzma_size(flash, at):
    """The size an LZMA stream says it decodes to (its header: properties,
    dictionary size, then 8 bytes of size)."""
    return struct.unpack_from("<Q", flash.data, at + 5)[0]


def derive(data):
    """name -> (start, end) of the ranges that the firmware's own tables and
    headers show, as its loaders find them. Raises Wrong if something there
    disagrees with how docs/FLASH.md says it is made."""
    flash, found = Flash(data), {}

    # the first stage: vectors, header, IMEI backup, key, chip table, layout, its scatter-load
    found["boot1_vectors"] = (0, 4 * VECTORS)
    found["boot1_vector_targets"] = vectors(flash, 0)
    after_header = BOOT_HEADER + BOOT_TAIL + 4
    found["boot_header"] = (BOOT_HEADER, after_header)
    key_argument = flash.word(KEY_ARGUMENT)
    if key_argument & 0xfffff000 != MOV_R3:
        raise Wrong(f"no mov r3, #imm at {KEY_ARGUMENT:#x}")
    key = rotated(key_argument)
    if key - after_header != BSC_SLOT:
        raise Wrong(f"the key at {key:#x} is not {BSC_SLOT:#x} bytes after the boot header at {after_header:#x}")
    found["imei_backup"] = (after_header, after_header + IMEI_BACKUP)
    found["boot_key_fill"] = (after_header + IMEI_BACKUP, key)
    found["boot_key"] = (key, key + KEY)
    boot1 = {}      # where the first stage's segments are -> their names
    for name, address, *_ in segments.PROGRAMS["boot1"]:
        program, number = segments.split(address)
        if program == "boot1":
            boot1[number] = name
    table, table_end, first_source = scatter(flash, BOOT_SCATTER, (BOOT_COPY, BOOT_UNPACK, BOOT_CLEAR), boot1, found, "boot1_")
    hashed_end = flash.word(BOOT_HEADER + 4) * 4
    if hashed_end != found["boot1_iram9"][1]:
        raise Wrong(f"the boot header's word count ends at {hashed_end:#x}, not at boot1_iram9 {found['boot1_iram9'][1]:#x}")
    iram3 = next(number for number, name in boot1.items() if name == "iram3")
    boot_chips = flash.word(found["boot1_iram3"][0] + BOOT_CHIP_TABLE_LITERAL - iram3)
    end, layouts = chip_table(flash, boot_chips)
    found["boot1_chip_table"] = (boot_chips, end)
    n = layout_entries(layouts, end)
    found["boot1_flash_layout"] = (end, end + n * LAYOUT_ENTRY)
    found["boot1_code"] = (end + n * LAYOUT_ENTRY, table)
    found["boot1_constants"] = (table_end, first_source)
    found["boot1_fill"] = (found["boot1_iram9"][1], None)      # up to the secure header, below

    # the firmware: its scatter-load, chip table, layout and image header
    main = {address: name for name, address, *_ in segments.SEGMENTS}
    table, table_end, first_source = scatter(flash, SCATTER, (COPY, UNPACK, CLEAR), main, found)
    kern_data = found["kern_data"][0]
    kern_data_address = next(address for address, name in main.items() if name == "kern_data")
    chips = flash.word(kern_data + CHIP_TABLE_LITERAL - kern_data_address)
    end, layouts = chip_table(flash, chips)
    found["chip_table"] = (chips, end)
    if end != LAYOUT:
        raise Wrong(f"the chip table ends at {end:#x}, not at the layout {LAYOUT:#x}")
    n = layout_entries(layouts, LAYOUT)
    found["flash_layout"] = (LAYOUT, LAYOUT + n * LAYOUT_ENTRY)
    boot_layout = found["boot1_flash_layout"]
    if data[slice(*boot_layout)] != data[LAYOUT:LAYOUT + n * LAYOUT_ENTRY]:
        raise Wrong(f"the first stage's layout at {boot_layout[0]:#x} differs from the firmware's")
    layout = flash.words(LAYOUT, LAYOUT_ENTRY // 4)
    sectors, sector, nv, flash_end, fixed, product, param, image = (layout[i] for i in (1, 3, 5, 6, 7, 8, 13, 14))
    found["vectors"] = (image, chips)
    literals = vectors(flash, image)
    if not image + 4 * VECTORS <= literals[0] < literals[1] <= chips:
        raise Wrong(f"the vectors at {image:#x} load pc from outside {image:#x}-{chips:#x}")
    header = flash.word(IMAGE_HEADER_LITERAL)
    found["image_header"] = (header, header + IMAGE_HEADER)
    if flash.word(header + IMAGE_TAIL) != flash.word(BOOT_HEADER + BOOT_TAIL):
        raise Wrong(f"the image header at {header:#x} doesn't end with the boot header's tag")
    found["ps"] = (header + IMAGE_HEADER, table)
    found["ps_constants"] = (table_end, first_source)

    # what is in front of the image, and its end
    found["secure_header"] = (image - SIGNATURE - SECURE_HEADER, image - SIGNATURE)
    found["image_signature"] = (image - SIGNATURE, image)
    found["boot1_fill"] = (found["boot1_fill"][0], image - SIGNATURE - SECURE_HEADER)
    image_end = image + flash.word(image - SIGNATURE + SIGNED_SIZE)

    # the containers: the kernel's, and the MMI's with user and rsrc in pages
    kern, mmi = (image + offset for offset in flash.words(header + 8, 2))
    found["kern_container"] = (kern, kern + CONTAINER)
    for container, number in ((kern, 1), (mmi, 2)):
        if flash.word(container + 12) != number:
            raise Wrong(f"the container at {container:#x} doesn't have {number} descriptors")
    descriptor = kern + flash.word(kern + 8)
    offset, packed, unpacked = flash.words(descriptor + 8, 3)
    stream = kern + offset
    end = word_aligned(flash, lzma_end(data, stream, unpacked, stream + packed), descriptor, ERASED)
    found["kern"] = (stream, end)
    found["kern_descriptor"] = (descriptor, descriptor + KERN_DESCRIPTOR)
    if descriptor + KERN_DESCRIPTOR != image_end:
        raise Wrong(f"the image ends at {image_end:#x}, the kernel's descriptor at {descriptor + KERN_DESCRIPTOR:#x}")
    found["mmi_container"] = (mmi, mmi + CONTAINER)
    descriptors = mmi + flash.word(mmi + 8)
    found["mmi_descriptors"] = (descriptors, descriptors + 2 * DESCRIPTOR)
    if descriptors + 2 * DESCRIPTOR != kern:
        raise Wrong(f"the MMI container's descriptors end at {descriptors + 2 * DESCRIPTOR:#x}, not at the kernel's {kern:#x}")
    for i, part in enumerate(("user", "rsrc")):
        offset, size, page = flash.words(descriptors + DESCRIPTOR * i + 8, 3)
        ranges = pages(flash, mmi + offset, mmi + offset + size, page)
        for suffix, bounds in zip(("pages_header", "pages", "page_table"), ranges):
            found[f"{part}_{suffix}"] = bounds
    if found["user_pages_header"][0] != mmi + CONTAINER:
        raise Wrong(f"the user pages don't follow the MMI container's header at {mmi:#x}")

    # erased, then the saved state, as the layout has it
    found["free"] = (image_end, param)
    if flash_end != len(data) or flash_end - nv != sectors * sector:
        raise Wrong(f"the running NV {nv:#x}-{flash_end:#x} is not {sectors} sectors of {sector:#x} to the end")
    if fixed - param != sector or nv - fixed != sector:
        raise Wrong(f"the parameter sector {param:#x} and the fixed NV {fixed:#x} are not a sector each")
    found["param_sector"] = (param, fixed)
    found["fixed_nv"] = (fixed, product)
    found["product_info"] = (product, nv)
    found["running_nv"] = (nv, flash_end)
    return found


def nv_items(flash, start, end):
    """Whether the fixed NV is a chain of items, each a 16-bit id and length
    and the data, to a word, from start + 4 up to the id 0xffff, in the area."""
    at = start + 4
    while at + 4 <= end:
        item, size = struct.unpack_from("<HH", flash.data, at)
        if item == 0xffff:
            return True
        at = at + 4 + size + 3 & ~3
    return False


def verify(ranges, data):
    """What is wrong with the map, by the dump: derive()'s ranges, erased ones,
    and the fixed NV's chain of items. Messages carry no content."""
    try:
        found = derive(data)
    except Wrong as e:
        return [f"the dump: {e}"]
    flash, by_name, wrong = Flash(data), {r.name: r for r in ranges}, []
    for name, (start, end) in found.items():
        r = by_name.get(name)
        if r is None:
            wrong.append(f"{name}: {start:#x}-{end:#x} is in the dump, not in the map")
        elif (r.start, r.end) != (start, end):
            wrong.append(f"{name}: the map has {r.start:#x}-{r.end:#x}, the dump {start:#x}-{end:#x}")
    for r in ranges:
        if KIND.get(r.name) != r.kind:
            wrong.append(f"{r.name}: the kind is {r.kind}, not {KIND.get(r.name, 'a known one')}")
        if KIND.get(r.name) in ("free", "padding") and not flash.erased(r.start, r.end):
            wrong.append(f"{r.name}: {r.start:#x}-{r.end:#x} is not all erased")
        if r.name == "fixed_nv" and not nv_items(flash, r.start, r.end):
            wrong.append(f"{r.name}: no chain of items ends in {r.start:#x}-{r.end:#x}")
    return wrong


def measure(dump, path=MAP):
    """The bytes in a range of a known kind, the Bytes track: only when the map
    covers the flash and the dump bears it out."""
    ranges, flash = load(path), (dump / "flash.bin").read_bytes()
    found = problems(ranges, len(flash)) + verify(ranges, flash)
    if found:
        raise SystemExit("\n".join([f"{path} doesn't hold:", *found]))
    return named(ranges)


def report(ranges):
    lines = [f"{len(ranges)} ranges, {named(ranges):,} of {SIZE:,} bytes named ({100 * named(ranges) / SIZE:.2f}%)"]
    for kind, size in by_kind(ranges).items():
        lines.append(f"  {kind:10} {size:>9,}  {KINDS[kind]}")
    lines += [f"  unknown: {r.start:#010x}-{r.end:#010x} {r.name} ({r.size:,} bytes)" for r in ranges if r.kind == "unknown"]
    return "\n".join(lines)


def main():
    import options
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("--dump", type=Path, default=options.default_dump(), metavar="DIR")
    args = p.parse_args()
    ranges = load()
    found = problems(ranges)
    flash = args.dump / "flash.bin"
    if flash.is_file():
        found += verify(ranges, flash.read_bytes())
    print(report(ranges))
    if found:
        raise SystemExit("\n".join(found))
    print(f"the ranges cover the flash; {'their evidence holds in ' + str(flash) if flash.is_file() else 'no dump: evidence not checked'}")


if __name__ == "__main__":
    main()
