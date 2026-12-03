"""The unpacked firmware: the files of DIR/unpacked (docs/DUMPING.md) and
where the phone has them."""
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
