"""The unpacked firmware: the files of DIR/unpacked (docs/DUMPING.md) and
where the phone has them, and the programs that run before it or in its place
at the same addresses."""
from typing import NamedTuple

PF_X, PF_W, PF_R = 1, 2, 4      # as in an ELF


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


class Program(NamedTuple):
    """Code at addresses that other code has too: a Ghidra program of its own."""
    name: str       # in Ghidra, and the prefix of its addresses in the ledger
    parts: list     # its segments
    shared: list    # the names of those that are the main program's, which counts them
    blank: list     # (name, address, size) of memory that is cleared


# program -> its segments: name, address as in the ledger, flags, file, where in
# it and size (None: all). An address without a prefix is the main program's: the
# flash that calls the rest. The evidence is in docs/HARDWARE.md, "Boot stages".
# iram is what the main program has there too, but analyses without the blocks
# that run in it, as its numbers have always been made.
PROGRAMS = {
    "bootrom": [("rom", "bootrom:0x00000000", PF_R | PF_X, "bootrom.bin", 0, 0x16000),
                ("iram", "bootrom:0x40000004", PF_R | PF_X, "bootrom.bin", 0x2c10, 0x20)],
    "boot1": [("flash", "0x00000000", PF_R | PF_X, "unpacked/ps.bin", 0, 0x4e6c),
              ("psram", "boot1:0x04230450", PF_R | PF_X, "unpacked/init_04230450.bin", 0, 0x1414),
              ("psram_data", "boot1:0x04231864", PF_R | PF_W, "unpacked/init_04230450.bin", 0x1414, 0x38),
              ("iram0", "boot1:0x40000000", PF_R | PF_X, "unpacked/init_40000000.bin", 0, 0xd68),
              ("iram0_data", "boot1:0x40000d68", PF_R | PF_W, "unpacked/init_40000000.bin", 0xd68, 0x14),
              ("iram3", "boot1:0x40003000", PF_R | PF_X, "unpacked/init_40003000.bin", 0, 0x6000),
              ("iram9", "boot1:0x40009000", PF_R | PF_W, "unpacked/init_40003000.bin", 0x6000, 0x3f4)],
    "iram": [("ps", "0x00000000", PF_R | PF_X, "unpacked/ps.bin", 0, None),
             ("iram0", "iram:0x40000000", PF_R | PF_X, "unpacked/init1_40000000.bin", 0, 0x2f0),
             ("iram2", "iram:0x40002000", PF_R | PF_X, "unpacked/init1_40002000.bin", 0, 0x2c)]}
# program -> memory its stage clears: name, address, size
CLEARED = {
    "bootrom": [("bss", "bootrom:0x40000024", 0x1d88)],
    "boot1": [("psram_bss", "boot1:0x0423189c", 0x4b84), ("iram0_bss", "boot1:0x40000d7c", 0x2220),
              ("iram9_bss", "boot1:0x400093f4", 0x884)],
    "iram": [("iram0_bss", "iram:0x400002f0", 0x1000)]}


def split(address):
    """(program, number) of an address as in the ledger."""
    program, _, number = address.rpartition(":")
    return program, int(number, 16)


def shared(program):
    """The names of a program's segments that are the main program's."""
    return [name for name, address, *_ in PROGRAMS.get(program, ()) if not split(address)[0]]


def programs(dump):
    """Those programs, read from the dump."""
    missing = sorted({file for rows in PROGRAMS.values() for *_, file, _, _ in rows if not (dump / file).is_file()})
    if missing:
        raise SystemExit(f"{dump} lacks {', '.join(missing)}: docs/DUMPING.md says how to get them")
    found = []
    for program, rows in PROGRAMS.items():
        parts = []
        for name, address, flags, file, at, size in rows:
            data = (dump / file).read_bytes()[at:][:size]
            if size and len(data) != size:
                raise SystemExit(f"{dump / file} ends before {at + size:#x}")
            parts.append(Segment(name, split(address)[1], flags, data))
        found.append(Program(program, parts, shared(program), [(name, split(address)[1], size) for name, address, size in CLEARED[program]]))
    return found
