"""Where the firmware's computed calls go, as the emulator runs it: off
unless asked for (emu.py --calls, tools/coverage.py --calls).

A computed branch goes where a register or memory says: `blx` or `bx` to a
register, a `mov`, `add` or other data operation into pc, an `ldr` into pc or
an `ldm` with pc in its list. Returns are left out: `bx lr`, `mov pc, lr`, a
load of pc from the stack and what returns from an exception (with S or ^).
It is a call when lr is then the address right after it: `blx`, or a branch
after `mov lr, pc`, which is what Ghidra counts as a computed call.

A block's last instruction is the branch, and the next block of the same CPU
mode is where it went, as tools/coverage.py has it for calls: an exception in
between runs in another mode. A block that goes on in the middle of the one
before (after a data abort) or right behind it went nowhere.

Only addresses are noted, nothing that was read or written.
"""
import collections

LR, SP, PC = 14, 13, 15


def computed(code, thumb):
    """Whether an instruction is a computed branch other than a return. code:
    its bytes as a little-endian number, a halfword for Thumb, a word for
    ARM."""
    if thumb:
        rm = code >> 3 & 15
        if code & 0xff80 == 0x4780:             # blx rm
            return True
        if code & 0xff80 == 0x4700:             # bx rm
            return rm != LR
        if code & 0xff87 in (0x4687, 0x4487):   # mov pc, rm; add pc, rm
            return rm != LR or code & 0xff00 == 0x4400
        return False                            # pop {pc} returns
    if code >> 28 == 0xf:                       # blx to an address, and what isn't ARMv5
        return False
    rn, rd = code >> 16 & 15, code >> 12 & 15
    if code & 0x0ffffff0 == 0x012fff30:         # blx rm
        return True
    if code & 0x0ffffff0 == 0x012fff10:         # bx rm
        return code & 15 != LR
    if code >> 26 & 3 == 0 and rd == PC and not code & 0x01900000 == 0x01000000:   # a data operation into pc
        if code & 1 << 20:                      # subs pc, lr: an exception returns
            return False
        return code & 0x0fffffff != 0x01a0f00e  # mov pc, lr
    if code >> 26 & 3 == 1 and code & 1 << 20 and rd == PC:    # ldr pc
        return rn != SP
    if code >> 25 & 7 == 4 and code & 1 << 20 and code & 1 << PC:   # ldm with pc
        return rn != SP and not code & 1 << 22
    return False


class CallLog:
    """(program, site, 1 for Thumb, program, target, 1 for Thumb) -> how
    many times: the program of the site, and of the target."""

    def __init__(self, read):
        """read(address, size): the bytes there now, or fewer."""
        self.read = read
        self.last = {}          # CPU mode -> (program, start, end, 1 for Thumb) of the block before
        self.known = {}         # (program, address, 1 for Thumb) -> whether it is a computed branch
        self.found = collections.Counter()

    def block(self, mode, program, addr, thumb, size, lr):
        """A block starts to run, with lr as it is then."""
        last = self.last.get(mode)
        self.last[mode] = program, addr, addr + size, thumb
        if last is None:
            return
        was, start, end, was_thumb = last
        if start <= addr <= end or lr != end | was_thumb:
            return
        width = 2 if was_thumb else 4
        site = end - width
        key = was, site, was_thumb
        if key not in self.known:
            code = self.read(site, width)
            self.known[key] = len(code) == width and computed(int.from_bytes(code, "little"), was_thumb)
        if self.known[key]:
            self.found[was, site, was_thumb, program, addr, thumb] += 1

    def interrupted(self, mode):
        """An exception came before the block of that mode ran."""
        self.last.pop(mode, None)

    def lines(self, prefix=lambda program: ""):
        """Sorted, one line for each site and target: site, 1 for Thumb, target,
        1 for Thumb, how many times; each address with its program's prefix."""
        return [f"{prefix(program)}{site:08x} {thumb} {prefix(to)}{target:08x} {to_thumb} {n}\n"
                for (program, site, thumb, to, target, to_thumb), n in sorted(self.found.items())]
