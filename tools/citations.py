#!/usr/bin/env python3
"""The firmware addresses cited in the repository, which must all be in the
symbol ledger. symbols/README.md has the rule for what counts as one.

usage: python3 tools/citations.py         list the cited addresses without a row
       python3 tools/citations.py --all   list every cited address
"""
import argparse
import collections
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledger  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FLASH_WINDOW = 0x10000000       # the same flash again, as the bus shows it
FLASH = range(0x00000000, 0x00400000)
# where firmware code and data can be: every register is somewhere else
MEMORY = [FLASH,
          range(0x04000000, 0x04400000),    # PSRAM
          range(0x08000000, 0x09000000),    # user and rsrc, paged in
          range(FLASH_WINDOW, FLASH_WINDOW + len(FLASH)),
          range(0x40000000, 0x40010000)]    # internal SRAM
SMALL = 0x10000                 # below this a number is rarely an address
# numbers in those ranges that aren't addresses, unless a memory's name is before them
NUMBERS = {0x00000001: "a chip ID word (emu.py)",
           0x00000002: "what the remap register holds at reset (emu.py)",
           0x00001000: "a size",
           0x00010000: "a size",
           0x00010003: "the version of the resource image (docs/RESOURCES.md)",
           0x00012000: "a size (tools/progress.py)",
           0x00016000: "the size of the boot ROM",
           0x0001ffff: "a mask",
           0x0003ffff: "a mask",
           0x000fffff: "a mask",
           0x00093b04: "the size of bss (tools/tracks.py)",
           0x000f1f05: "what the keypad driver writes (keypad.py)",
           0x00100000: "a size",
           0x00100002: "an error that the settings of diverts keep (symbols/settings.csv)",
           0x00112233: "an ID in the log (docs/DRIVERS.md)",
           **dict.fromkeys((0x00100002, 0x00100003, 0x00100005, 0x00100006, 0x00100007, 0x00100008, 0x0010000c, 0x0010000d,
                            0x00200000, 0x00200002, 0x00200004, 0x00200006, 0x00200009, 0x0020000a, 0x00300000,
                            0x00300001, 0x00300002, 0x00300003),
                           "what a request of messages (0x10...), services (0x20...) or networks (0x30...) gives back (symbols/sms.csv, ss.csv, network.csv)"),
           0x08096000: "the same", 0x08096001: "the same", 0x08096003: "the same", 0x08096004: "the same",
           0x10011001: "the mark of a picture's buffer that is locked (0x04059d18)",
           0x400003f0: "a message's id (adi.py)",
           0x400003f1: "a message's id (adi.py)",
           0x40004000: "where DUMPING.md loads the dumping tool's program"}
# its addresses are made up, so only one after a memory's name counts
MADE_UP = "tests/test_units.py"
# what tools/tracks.py measures and writes: the computed calls it found, not
# citations; the errors Ghidra notes, which it checks; and the calls of the log
# and of the assertions that tools/driver_ids.py finds. tools/messages.py check
# compares every address in the two tables of messages with the firmware,
# tools/nv_items.py check the functions of every NV item, and
# tools/veneers.py check every one in the ledger's veneers. In docs/applications.csv
# most numbers are arguments of calls, and tests/test_applications.py looks for the
# functions that it names in the ledger. The offsets in the
# resource image that tools/resources.py writes are none, and docs/crawl/ has
# what tools/crawl.py came by, which its check goes to again
MEASURED = {"docs/computed-calls.csv", "docs/errors.csv", "docs/driver-ids.csv", "docs/messages.csv", "docs/queues.csv",
            "docs/nv-items.csv", "docs/applications.csv", "docs/resources.csv", "docs/crawl/functions.csv", "docs/crawl/places.csv", "docs/crawl/reached.csv",
            "symbols/veneer.csv"}

CITATION = re.compile(r"""
    (?: \b(?P<memory>flash|kern|kernel|user|ram|iram) [\s`#*]+     # kern `0x402b476`, also over a line's end
      | \b(?P<program>[a-z][a-z0-9_]*) :                           # bootrom:0x00000000
      | (?<![0-9a-z_]) )
    0x(?P<digits>[0-9a-f_]+) (?P<masked>x*) (?:[ul]*) (?![0-9a-z_])
    """, re.VERBOSE | re.IGNORECASE)


class Citation(NamedTuple):
    address: str    # as in the ledger; as written, if digits are left out
    file: str
    line: int
    full: bool = True


def in_text(text, file=""):
    """The firmware addresses cited in a file."""
    for m in CITATION.finditer(text):
        digits, line = m["digits"].replace("_", ""), text.count("\n", 0, m.start("digits")) + 1
        if m["masked"]:
            if m["memory"]:
                yield Citation(f"0x{m['digits']}{m['masked']}", file, line, False)
            continue
        value = int(digits, 16)
        program = m["program"] if len(digits) == 8 else None
        if file == MADE_UP and not m["memory"]:
            continue
        if program:
            yield Citation(f"{program.lower()}:0x{value:08x}", file, line)
            continue
        if not any(value in memory for memory in MEMORY):
            continue
        if not m["memory"] and (value in NUMBERS or (value < SMALL and len(digits) != 8)):
            continue
        if value >= FLASH_WINDOW and value - FLASH_WINDOW in FLASH:
            value -= FLASH_WINDOW
        yield Citation(f"0x{value:08x}", file, line)


def in_repository(root=ROOT):
    """The same for every text file that git has or would add."""
    names = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                           check=True, capture_output=True, text=True).stdout.split("\0")
    for name in sorted(set(filter(None, names)) - MEASURED):
        path = root / name
        data = path.read_bytes() if path.is_file() else b""
        if b"\0" not in data:
            yield from in_text(data.decode(errors="replace"), name)


def problems(citations, rows):
    """What is wrong with the citations, given the ledger's rows."""
    known, found = {row.address for row in rows}, collections.defaultdict(list)
    for c in citations:
        if not c.full:
            found[f"{c.address} is not written in full"].append(c)
        elif c.address not in known:
            found[f"{c.address} has no row in the ledger"].append(c)
    return [f"{what}: {places(cited)}" for what, cited in sorted(found.items())]


def places(citations):
    return ", ".join(dict.fromkeys(f"{c.file}:{c.line}" for c in citations))


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("--all", action="store_true", help="list every cited address")
    args = p.parse_args()
    cited = list(in_repository())
    if args.all:
        by_address = collections.defaultdict(list)
        for c in cited:
            by_address[c.address].append(c)
        for address, where in sorted(by_address.items()):
            print(f"{address}  {places(where)}")
        return
    ledger.stop_on(problems(cited, ledger.load()))
    print(f"{len({c.address for c in cited})} cited addresses are in the ledger")


if __name__ == "__main__":
    main()
