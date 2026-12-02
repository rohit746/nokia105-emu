#!/usr/bin/env python3
"""Put the unpacked firmware in one ELF, with the ledger's names, so that a
tool that opens one file (REA, Ghidra) sees all of it.

usage: mkelf.py OUT.elf [--dump DIR] [--symbols DIR]

The segments come from DIR/unpacked (docs/DUMPING.md). The ELF holds
firmware: keep it out of git.

A byte's file offset is its address, because REA reads an address that
does not start a function as a file offset. Two things cannot be there,
and an address in them must never land in some other function:
  - the first 0x40 bytes of ps, the exception vectors, whose place in the
    file the ELF header takes;
  - IRAM, at 1 GB.
They follow the tables at SPARE, where the phone has no memory, so REA
answers "not found" instead. The gaps are holes: the file looks 140 MB
large and takes 6 MB of disk.
"""
import argparse
import struct
import sys
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
import ledger  # noqa: E402
import options  # noqa: E402

EM_ARM = 40
ET_EXEC, PT_LOAD = 2, 1
PF_X, PF_W, PF_R = 1, 2, 4
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB = 1, 2, 3
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
SHN_ABS = 0xfff1
STB_LOCAL, STB_GLOBAL = 0, 1
STT_NOTYPE, STT_FUNC = 0, 2
EHDR, PHDR, SHDR, SYM = "<16sHHIIIIIHHHHHH", "<8I", "<10I", "<IIIBBH"
PHDR_SIZE, SHDR_SIZE, SYM_SIZE = map(struct.calcsize, (PHDR, SHDR, SYM))

VECTORS_END = 0x40          # past the ELF header, and the vectors with the image header behind them
SPARE = 0x00400000          # past the flash at 0, before the PSRAM
AT_ADDRESS = 0x10000000     # addresses below this are file offsets


class Segment(NamedTuple):
    name: str
    address: int
    flags: int
    data: bytes


# name, address, flags, file; the evidence is in docs/HARDWARE.md, "Firmware segments"
SEGMENTS = [("ps", 0x00000000, PF_R | PF_X, "ps.bin"),
            ("kern", 0x04000000, PF_R | PF_X, "kern.bin"),
            ("kern_data", 0x040c0800, PF_R | PF_X, "init1_040c0800.bin"),
            ("kern_data2", 0x042f8b08, PF_R | PF_W, "init1_042f8b08.bin"),
            ("user", 0x08000000, PF_R | PF_X, "user.bin"),
            ("rsrc", 0x08500000, PF_R, "rsrc.bin"),
            ("iram0", 0x40000000, PF_R | PF_X, "init1_40000000.bin"),
            ("iram2", 0x40002000, PF_R | PF_X, "init1_40002000.bin")]


def load(dump):
    folder = dump / "unpacked"
    missing = [file for *_, file in SEGMENTS if not (folder / file).is_file()]
    if missing:
        raise SystemExit(f"{folder} lacks {', '.join(missing)}: docs/DUMPING.md says how to unpack the firmware")
    return [Segment(name, address, flags, (folder / file).read_bytes()) for name, address, flags, file in SEGMENTS]


class Strings(bytearray):
    """A string table."""

    def __init__(self):
        super().__init__(b"\0")

    def put(self, text):
        self.extend(text.encode() + b"\0")
        return len(self) - len(text) - 1


def split_vectors(segments):
    """The segments, with what the ELF header would hide cut off."""
    for s in segments:
        if s.address < VECTORS_END:
            yield s._replace(name=f"{s.name}_vectors", data=s.data[:VECTORS_END - s.address])
            s = s._replace(address=VECTORS_END, data=s.data[VECTORS_END - s.address:])
        if s.data:
            yield s


def symbol_table(segments, rows):
    """(symbols, names, how many are local) of the ledger's rows. Labels are
    local: Ghidra takes a global symbol for a place to disassemble."""
    strings, tables = Strings(), {STB_LOCAL: [bytes(SYM_SIZE)], STB_GLOBAL: []}

    def add(name, value, bind, kind):
        section = next((i for i, s in enumerate(segments, 1) if s.address <= value < s.address + len(s.data)), SHN_ABS)
        tables[bind].append(struct.pack(SYM, strings.put(name), value, 0, bind << 4 | kind, 0, section))

    for row in rows:
        _, address = row.key
        if row.kind == "label":
            if row.name:
                add(row.name, address, STB_LOCAL, STT_NOTYPE)
            continue
        thumb = row.kind == "thumb"
        add("$t" if thumb else "$a", address, STB_LOCAL, STT_NOTYPE)
        add(row.name or f"fn_{address:08x}", address | thumb, STB_GLOBAL, STT_FUNC)
    local, others = tables.values()
    return b"".join(local + others), bytes(strings), len(local)


def build(segments, rows=()):
    """The ELF as a list of (file offset, bytes)."""
    segments = list(split_vectors(segments))
    strings, at = Strings(), SPARE
    pieces, programs, sections = [], [], [bytes(SHDR_SIZE)]

    def spare(data):
        nonlocal at
        offset = at
        pieces.append((offset, data))
        at += len(data) + 3 & ~3
        return offset

    for s in segments:
        offset = s.address
        if VECTORS_END <= s.address < AT_ADDRESS:
            pieces.append((offset, s.data))
        else:
            offset = spare(s.data)
        size = len(s.data)
        programs.append(struct.pack(PHDR, PT_LOAD, offset, s.address, s.address, size, size, s.flags, 4))
        flags = SHF_ALLOC | SHF_WRITE * bool(s.flags & PF_W) | SHF_EXECINSTR * bool(s.flags & PF_X)
        sections.append(struct.pack(SHDR, strings.put(s.name), SHT_PROGBITS, flags, s.address, offset, size, 0, 0, 4, 0))

    symbols, names, local = symbol_table(segments, rows)
    n = len(sections)
    sections.append(struct.pack(SHDR, strings.put(".symtab"), SHT_SYMTAB, 0, 0, spare(symbols), len(symbols),
                                n + 1, local, 4, SYM_SIZE))
    sections.append(struct.pack(SHDR, strings.put(".strtab"), SHT_STRTAB, 0, 0, spare(names), len(names), 0, 0, 1, 0))
    name = strings.put(".shstrtab")
    sections.append(struct.pack(SHDR, name, SHT_STRTAB, 0, 0, spare(bytes(strings)), len(strings), 0, 0, 1, 0))
    program_table, section_table = spare(b"".join(programs)), spare(b"".join(sections))
    pieces.append((0, struct.pack(EHDR, b"\x7fELF\1\1\1", ET_EXEC, EM_ARM, 1, 0, program_table, section_table, 0x05000000,
                                  struct.calcsize(EHDR), PHDR_SIZE, len(programs), SHDR_SIZE, len(sections), n + 2)))
    pieces.sort()
    for (a, data), (b, _) in zip(pieces, pieces[1:]):
        if a + len(data) > b:
            raise SystemExit(f"two segments want file offset {b:#x}")
    return pieces


def write(path, pieces):
    with path.open("wb") as f:
        for offset, data in pieces:
            f.seek(offset)
            f.write(data)


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("out", type=Path)
    p.add_argument("--dump", type=Path, default=options.default_dump(), metavar="DIR",
                   help="directory of the dump (default: $NOKIA_DUMP, ./dump or ../dump)")
    p.add_argument("--symbols", type=Path, default=ledger.SYMBOLS, metavar="DIR", help="the ledger (default: symbols)")
    args = p.parse_args()
    rows = [row for row in ledger.load(args.symbols) if row.program == ledger.MAIN]
    write(args.out, build(load(args.dump), rows))
    print(f"{args.out}: {len(SEGMENTS)} segments, {len(rows)} rows of the ledger")


if __name__ == "__main__":
    main()
