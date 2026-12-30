#!/usr/bin/env python3
"""The firmware in the flash, taken apart and built again: the first boot stage, the image
header, the scatter-load tables, both containers with their pages, and the compressed
streams (docs/FLASH.md). nvstore.py does the same for the storage behind it.

    image = Image.decode(flash)         # the 4 MB
    image.user                          # what the 717 pages decode to, as one piece
    flash = image.encode(flash)         # built from the parts: every size, place and table is worked out anew

usage: .venv/bin/python -I tools/flashimage.py check [--dump DIR]
                                         build the flash of the dump again and compare (make image)

What encode() can't make is the signature. The first stage asks for it only when the fuses say so
(docs/PATCHING.md, which has the way to a changed image that starts). The code is one run of bytes for
each segment. check prints sizes and yes or no, nothing of the firmware.
"""
import argparse
import concurrent.futures
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dspimage  # noqa: E402
import flashmap  # noqa: E402
import lzma_engine  # noqa: E402
import lzma_pack  # noqa: E402
from records import U8, U16, U32, Bytes, Digits, Layout, Many, Raw  # noqa: E402


class Tag:
    """A name of 4, 8 or 16 characters in words that have their first character highest."""

    def __init__(self, size=4):
        self.size = size

    def read(self, data):
        return "".join(data[at:at + 4][::-1].decode("latin-1") for at in range(0, self.size, 4))

    def write(self, value):
        data = value.encode("latin-1")
        if len(data) != self.size:
            raise ValueError(f"{self.size} characters are needed, not {len(data)}")
        return b"".join(data[at:at + 4][::-1] for at in range(0, self.size, 4))


# the headers. Fields without a function in docs/FLASH.md have their names from what they hold

BOOT_HEADER = Layout(
    ("mark", U32),              # the boot ROM compares it (bootrom:0x000020b8)
    ("words", U32),             # of the first stage, for the boot ROM's hash
    ("tag", Tag()), ("interface", Tag()),
    ("maker", U32), ("kind", U32), ("capacity", U32),       # the three numbers of the flash chip, as in CHIP
    ("size", U32),              # of the flash
    ("unknown_20", Raw(16)), ("unknown_30", U32), ("end", Tag()))
IMAGE_HEADER = Layout(
    ("name", Tag(8)),
    ("kernel", U32), ("mmi", U32),      # where the containers start, from the image's start
    ("blank", Raw(0x6c)),               # erased
    ("end", Tag()))
CHIP = Layout(
    ("maker", U16), ("kind", U16), ("capacity", U16),       # what the chip answers (0x040c486c)
    ("unknown_6", U16), ("unknown_8", U16),
    ("quad_on", U16), ("quad_off", U16), ("quad_program", U16), ("quad_read", U16),     # commands of the chip
    ("suspend", U16), ("resume", U16),                      # commands (0x040c3fbc, 0x040c4072)
    ("unknown_16", U8), ("unknown_17", U8),
    ("layout", U32), ("functions", U32))                    # addresses
FLASH_LAYOUT = Layout(          # 0x040c4152 takes all of them
    ("kind", U32), ("sectors", U32), ("unknown_8", U32), ("sector", U32), ("base", U32),
    ("running_nv", U32), ("end", U32), ("fixed_nv", U32), ("product_info", U32),
    ("unknown_24", U32), ("unknown_28", U32), ("unknown_2c", U32), ("unknown_30", U32),
    ("parameters", U32), ("image", U32), ("area", U32), ("area_size", U32))
LOAD = Layout(("source", U32), ("target", U32), ("size", U32), ("function", U32))
SECURE_HEADER = Layout(
    ("name", Bytes(16)), ("version", U32), ("count", U32), ("zero", Raw(8)),
    ("parts", Many(Layout(("name", Tag()), ("kind", U32), ("number", U32), ("zero", U32)), 2)),
    ("rest", Raw(0x1c0)))       # zeros
SIGNATURE = Layout(
    ("mark", U32), ("signature", Raw(128)), ("zero", U32),
    ("size", U32),              # of the image, which this block is in front of
    ("zeros", Raw(20)), ("blank", Raw(0x160)))
KEY = Layout(("exponent", U32), ("modulus", Raw(256)))      # high byte first, both
CONTAINER = Layout(("tag", Tag()), ("zero", U32), ("size", U32), ("count", U32))
PART = Layout(("tag", Tag()), ("name", Tag()), ("start", U32), ("size", U32), ("page", U32))
KERNEL_PART = Layout(
    ("tag", Tag()), ("name", Tag()), ("start", U32), ("size", U32), ("unpacked", U32),
    ("unknown_14", U32), ("unknown_18", U32), ("zero", Raw(12)))
IMEI_BACKUP = Layout(("numbers", Many(Digits(8), 4)))       # as the NV items 5, 0x179, 0x186 and 0x1e4 have them
PAGES = Layout(("tag", Tag()), ("zero", U32), ("size", U32), ("count", U32))


def read_table(layout, data):
    if len(data) % layout.size:
        raise ValueError(f"{len(data)} bytes are no table of entries of {layout.size}")
    return [layout.read(data[at:at + layout.size]) for at in range(0, len(data), layout.size)]


def write_table(layout, rows):
    return b"".join(map(layout.write, rows))


# the linker's compression (0x0000082c, 0x00010990); flashmap.unpack() is the way back

FARTHEST, LONGEST, LITERALS = 255, 255, 254


def pack(data):
    """data in the linker's compression, with the linker's own choices: at each byte zeros, if
    there are some and nothing before is longer, or the longest of what came before from
    three bytes on, the nearest one of equals; else a literal."""
    out, waiting, at = bytearray(), bytearray(), 0

    def token(length, back=None):
        nonlocal waiting
        literals = len(waiting) + 1
        short = literals if literals < 8 else 0
        out.append(short | (length if length < 16 else 0) << 4 | (8 if back else 0))
        out.extend([literals] * (not short) + [length] * (not 0 < length < 16) + list(waiting) + ([back] if back else []))
        waiting = bytearray()

    while at < len(data):
        zeros = 0
        while zeros < LONGEST and data[at + zeros:at + zeros + 1] == b"\0":
            zeros += 1
        back, length = longest(data, at)
        if zeros and (length <= zeros or length < 3):
            token(zeros)
            at += zeros
        elif length >= 3:
            token(length - 2, back)
            at += length
        else:
            waiting.append(data[at])
            at += 1
            if len(waiting) == LITERALS:
                token(0)
    if waiting:
        token(0)
    return bytes(out)


def longest(data, at):
    """(how far back, how long) the longest of what came before is, or (0, 0)."""
    found, best, end = 0, 0, min(len(data) - at, LONGEST)
    for back in range(1, min(FARTHEST, at) + 1):
        if best and data[at + best - back] != data[at + best:at + best + 1][0]:
            continue
        length = 0
        while length < end and data[at + length] == data[at + length - back]:
            length += 1
        if length > best:
            found, best = back, length
            if best == end:
                break
    return found, best


def filled(data, value=0):
    """data up to a whole word."""
    return data + bytes([value]) * (-len(data) % 4)


def unpack_stream(data, at):
    size = flashmap.lzma_size(flashmap.Flash(data), at)
    return lzma_engine.decode(data[at:], size)[2]


# the parts in pages

def read_pages(data):
    """What the pages of a part of the MMI container decode to, as one piece, and its header."""
    header = PAGES.read(data[:PAGES.size])
    places = struct.unpack_from(f"<{header['count']}I", data, header["size"])
    return b"".join(unpack_stream(data, place) for place in places), header


PACKERS = 4                 # beside other work on the machine


def write_pages(contents, header, page):
    out, places = bytearray(PAGES.size), []
    with concurrent.futures.ThreadPoolExecutor(PACKERS) as pool:       # the encoder is in C, so they do run side by side
        for stream in pool.map(lzma_pack.pack, (contents[at:at + page] for at in range(0, len(contents), page))):
            places.append(len(out))
            out += filled(stream)
    out[:PAGES.size] = PAGES.write({**header, "size": len(out), "count": len(places)})
    return bytes(out) + struct.pack(f"<{len(places)}I", *places)


# the whole

CODE = ("boot1_vectors", "boot1_vector_targets", "boot1_code", "boot1_constants", "vectors", "ps", "ps_constants")
STAGES = {"boot1_scatter_table": ("boot1_psram", "boot1_psram_data", "boot1_iram0", "boot1_iram0_data", "boot1_iram3", "boot1_iram9"),
          "segments_table": ("kern_data", "kern_data2", "iram0", "iram2")}      # what each table loads, in order
PACKED = {"boot1_iram9", "kern_data2"}
LARGEST = {"user": 0x500000, "rsrc": 0x400000}      # the regions at 0x00028ab4 have no more addresses for them


@dataclass
class Image:
    """places: where the parts that code refers to by address are. code: name -> bytes of what
    runs in the flash. loaded: name -> what a scatter-load puts into RAM. The headers and
    tables are Values as records.py has them."""
    places: dict
    code: dict
    loaded: dict
    tables: dict            # name -> entries of LOAD
    chips: dict             # "boot1_chip_table", "chip_table" -> CHIP: the same chips, with each stage's addresses
    layouts: list           # FLASH_LAYOUT, the same in both
    boot: dict
    key: dict
    secure: dict
    signature: dict
    header: dict
    containers: dict        # "kernel", "mmi" -> CONTAINER
    parts: list             # PART of user and rsrc
    kernel_part: dict
    pages: list             # PAGES of user and rsrc
    user: bytes
    rsrc: bytes
    kernel: bytes

    @classmethod
    def decode(cls, flash):
        found = flashmap.derive(flash)

        def at(name):
            return flash[slice(*found[name])]
        loaded = {name: at(name) for names in STAGES.values() for name in names}
        tables = {name: read_table(LOAD, at(name)) for name in STAGES}
        for table, names in STAGES.items():
            for name, entry in zip(names, tables[table]):
                if name in PACKED:
                    loaded[name] = flashmap.unpack(flash, found[name][0], entry["size"])[0]
        parts = read_table(PART, at("mmi_descriptors"))
        mmi = found["mmi_container"][0]
        (user, user_pages), (rsrc, rsrc_pages) = (read_pages(flash[mmi + p["start"]:mmi + p["start"] + p["size"]]) for p in parts)
        return cls(
            places={name: found[name][0] for name in (*CODE, *STAGES, "boot_header", "boot_key", "boot1_chip_table", "chip_table",
                                                      "secure_header", "image_signature", "image_header")},
            code={name: at(name) for name in CODE}, loaded=loaded, tables=tables,
            chips={name: read_table(CHIP, at(name)) for name in ("boot1_chip_table", "chip_table")}, layouts=read_table(FLASH_LAYOUT, at("flash_layout")),
            boot=BOOT_HEADER.read(at("boot_header")), key=KEY.read(at("boot_key")),
            secure=SECURE_HEADER.read(at("secure_header")), signature=SIGNATURE.read(at("image_signature")),
            header=IMAGE_HEADER.read(at("image_header")),
            containers={name: CONTAINER.read(at(f"{part}_container")) for name, part in (("kernel", "kern"), ("mmi", "mmi"))},
            parts=parts, kernel_part=KERNEL_PART.read(at("kern_descriptor")), pages=[user_pages, rsrc_pages],
            user=user, rsrc=rsrc, kernel=unpack_stream(flash, found["kern"][0]))

    def rooms(self):
        """name -> (how many bytes the part has, how many it can have) where it is decoded to. The code that unpacks
        the kernel has its size as a constant and stops at a larger one (iram:0x400001a0)."""
        return {"user": (len(self.user), LARGEST["user"]), "rsrc": (len(self.rsrc), LARGEST["rsrc"]),
                "kernel": (len(self.kernel), self.kernel_part["unpacked"])}

    def encode(self, flash):
        """The 4 MB: the firmware from these parts, the storage and the IMEI backup from flash."""
        for name, (size, most) in self.rooms().items():
            if size > most:
                raise ValueError(f"{name} has {size} bytes, and the phone takes {most} at most")
        limit = self.layouts[0]["parameters"]
        backup = slice(self.places["boot_header"] + BOOT_HEADER.size, self.places["boot_header"] + BOOT_HEADER.size + flashmap.IMEI_BACKUP)
        out = bytearray(b"\xff" * limit + flash[limit:])
        out[backup] = flash[backup]

        def put(place, data, end=None):
            if place + len(data) > (limit if end is None else end):
                raise ValueError(f"what starts at {place:#x} needs {len(data)} bytes, more than there is room for")
            out[place:place + len(data)] = data
            return place + len(data)

        for name, data in self.code.items():
            put(self.places[name], data)
        secure, block, header = (self.places[name] for name in ("secure_header", "image_signature", "image_header"))
        for table, constants, chips, end in (("boot1_scatter_table", "boot1_constants", "boot1_chip_table", secure),
                                             ("segments_table", "ps_constants", "chip_table", limit)):
            place = self.places[constants] + len(self.code[constants])
            loads, moved = [dict(entry) for entry in self.tables[table]], {}
            for name, entry in zip(STAGES[table], loads):
                data = self.loaded[name]
                moved[entry["source"]], entry["source"], entry["size"] = place, place, len(data)
                place = put(place, filled(pack(data)) if name in PACKED else data, end)
            for entry in loads[len(STAGES[table]):]:        # memory that is cleared: the source says nothing
                entry["source"] = moved.get(entry["source"], entry["source"])
            put(self.places[table], write_table(LOAD, loads))
            if table == "boot1_scatter_table":
                words = place // 4      # of the first stage, for its header
            put(self.places[chips], write_table(CHIP, self.chips[chips]) + write_table(FLASH_LAYOUT, self.layouts))

        # both containers: the MMI's, then the kernel's; their descriptors are behind them
        start = self.layouts[0]["image"]
        mmi = place
        body, parts = b"", []
        for part, contents, pages in zip(self.parts, (self.user, self.rsrc), self.pages, strict=True):
            data = write_pages(contents, pages, part["page"])
            parts.append({**part, "start": CONTAINER.size + len(body), "size": len(data)})
            body += data
        size = CONTAINER.size + len(body)
        kernel = put(mmi, CONTAINER.write({**self.containers["mmi"], "size": size, "count": len(parts)}) + body
                     + write_table(PART, parts))
        stream = lzma_pack.pack(self.kernel)
        body = filled(stream, 0xff)
        part = {**self.kernel_part, "start": CONTAINER.size, "size": len(stream), "unpacked": len(self.kernel)}
        end = put(kernel, CONTAINER.write({**self.containers["kernel"], "size": CONTAINER.size + len(body), "count": 1}) + body
                  + KERNEL_PART.write(part))

        put(self.places["boot_header"], BOOT_HEADER.write({**self.boot, "words": words}))
        put(self.places["boot_key"], KEY.write(self.key))
        put(secure, SECURE_HEADER.write(self.secure))
        put(block, SIGNATURE.write({**self.signature, "size": end - start}))
        put(header, IMAGE_HEADER.write({**self.header, "kernel": kernel - start, "mmi": mmi - start}))
        return bytes(out)


def first_difference(a, b):
    return next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))


def check(flash):
    """The Image of the flash, which has to be the same when it is built again."""
    image = Image.decode(flash)
    built = image.encode(flash)
    if built != flash:
        at = first_difference(built, flash)
        name = next(r.name for r in flashmap.load() if r.start <= at < r.end)
        raise SystemExit(f"the flash built again differs from {at:#x} on, in {name}")
    return image


DSP_STREAM = 0x0409b0d4 - 0x04000000        # where it starts in the kernel


def check_dsp(kernel):
    """The DSP's programs, whose stream in the kernel has to be the same again."""
    stream = kernel[DSP_STREAM:]
    image = dspimage.Image.decode(unpack_stream(stream, 0))
    if not stream.startswith(lzma_pack.pack(image.encode(), lzma_pack.DSP)):
        raise SystemExit("the stream of the DSP's programs built again differs")
    return image


def main():
    import options
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", choices=["check"])
    p.add_argument("--dump", type=Path, default=options.default_dump())
    args = p.parse_args()
    image = check((args.dump / "flash.bin").read_bytes())
    print(f"the firmware built again from its parts is the same, byte for byte: {image.pages[0]['count']} and "
          f"{image.pages[1]['count']} pages, a kernel of {len(image.kernel):,} bytes, "
          f"{len(PACKED)} parts in the linker's compression, and their headers and tables")
    programs = [p for p in check_dsp(image.kernel).programs.values() if p]
    print(f"so are the {len(programs)} programs of the DSP, with {len(programs[0].tables)} tables each, and their stream in the kernel")


if __name__ == "__main__":
    main()
