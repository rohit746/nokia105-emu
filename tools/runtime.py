#!/usr/bin/env python3
"""The compiler's runtime and the C library: what each helper the ledger names
must do, and a check that the firmware's code does it.

usage: .venv/bin/python -I tools/runtime.py check
           run every helper of symbols/runtime.csv and symbols/libc.csv in the
           CPU, on inputs chosen here, and compare with what its name says
       .venv/bin/python -I tools/runtime.py find FILE
           try every behaviour on each function in FILE (one address a line,
           as tools/tracks.py functions writes them, then ARM or Thumb) and
           print those that match

Needs dump/unpacked (docs/DUMPING.md). A helper runs alone: the main
program's segments are mapped as they are loaded, with a stack and buffers
of our own, and it starts with lr at an address where the run stops. What it
reads and writes besides is what it does. The inputs are made up here, and
nothing of the firmware is printed.

A name of the ARM run-time ABI (__aeabi_...) or of the C library means the
behaviour is all of that function's: every input checked gives what the
function must give, in the registers and memory it must. A descriptive name
says what the checks show, no more; _boot1 and _2 at its end name another
copy of the same helper (spec_of()). setjmp and longjmp are checked
together. docs/HARDWARE.md, "The compiler's runtime and the C library",
says more.
"""
import argparse
import ctypes
import math
import random
import struct
import sys
from pathlib import Path

from unicorn import Uc, UcError, UC_ARCH_ARM, UC_HOOK_MEM_WRITE, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6,
                               UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_SP)
from unicorn.unicorn_py3.unicorn import uclib

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import ledger  # noqa: E402
import options  # noqa: E402
import segments  # noqa: E402

MODULES = "runtime", "libc"         # the ledger's files of helpers
STACK, STACK_SIZE = 0x70000000, 0x10000
BUFFERS, BUFFERS_SIZE = 0x60000000, 0x10000
RETURN = 0x7f000000                 # lr: the helper's return ends the run
STEPS = 200_000                     # no helper takes as many on these inputs
ARGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
SAVED = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10,
         UC_ARM_REG_R11]
_WRITE_REGS = (ctypes.c_int * 15)(*ARGS, *SAVED, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR)
_READ_REGS = (ctypes.c_int * 15)(*ARGS, *SAVED, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_CPSR)
_ZERO_BUFFERS = bytes(BUFFERS_SIZE)
PARTNERS = {}           # name -> (address, 1 for Thumb) of the helpers checked with another (check())
M32, M64 = (1 << 32) - 1, (1 << 64) - 1
Z, C = 1 << 30, 1 << 29             # flags of the CPSR
SEED = 24


class Wrong(Exception):
    """The helper did something its name says it doesn't."""


class CPU:
    """A CPU with some segments in memory, to run one function at a time."""

    def __init__(self, parts):
        self.parts = parts
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        mapped = []
        for s in parts:
            start, end = s.address & ~0xfff, (s.address + len(s.data) + 0xfff) & ~0xfff
            for lo, hi in mapped:       # segments that share a page
                if start < hi and lo < end:
                    start = max(start, hi)
            if start < end:
                self.uc.mem_map(start, end - start)
                mapped.append((start, end))
            self.uc.mem_write(s.address, s.data)
        for start, end in mapped:       # what can't be written needs no reset
            if not any(s.flags & segments.PF_W and start < s.address + len(s.data) and s.address < end for s in parts):
                self.uc.mem_protect(start, end - start, UC_PROT_READ | UC_PROT_EXEC)
        for address, size in (STACK, STACK_SIZE), (BUFFERS, BUFFERS_SIZE), (RETURN, 0x1000):
            self.uc.mem_map(address, size)
        self.calls, self.stores, self._dirty = 0, [], False
        self._uch = self.uc._uch
        self._vals = (ctypes.c_uint32 * 15)()
        base = ctypes.addressof(self._vals)
        self._ptrs = (ctypes.c_void_p * 15)(*(base + 4 * i for i in range(15)))
        self.uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, access, address, size, value, data: self.stores.append((address, size)))

    def reset(self):
        """Memory that can be written as loaded, and the buffers cleared."""
        if not self._dirty:
            return
        for s in self.parts:
            if s.flags & segments.PF_W:
                self.uc.mem_write(s.address, s.data)
        self.uc.mem_write(BUFFERS, _ZERO_BUFFERS)
        self._dirty = False

    def call(self, address, thumb, *args, until=None, sp=STACK + STACK_SIZE - 0x100, lr=None, saved=None,
             keeps=True, writes=()):
        """(r0, r1, r2, r3, the flags) after the function at address returned
        to lr, or reached until. Raises Wrong if it doesn't, or if it broke
        the procedure call standard: a return to lr in the caller's state,
        ARM or Thumb (lr alternates unless given), with sp as it was; with
        keeps, sp and r4 to r11 (saved: their values, else made up) as they
        were wherever it stops; or if it stored anywhere but in writes,
        (start, end) ranges, or the stack below sp."""
        self.calls += 1
        self._dirty = True
        lr = RETURN | self.calls & 1 if lr is None else lr
        until = lr & ~1 if until is None else until
        saved = list(saved) if saved is not None else [(0x4b1d0000 + 0x01010101 * i) ^ self.calls for i in range(8)]
        vals = self._vals
        nargs = len(args)
        vals[0] = args[0] & M32 if nargs > 0 else 0
        vals[1] = args[1] & M32 if nargs > 1 else 0
        vals[2] = args[2] & M32 if nargs > 2 else 0
        vals[3] = args[3] & M32 if nargs > 3 else 0
        vals[4:12] = saved
        vals[12] = sp
        vals[13] = lr
        vals[14] = 0x13 | (0x20 if thumb else 0)     # supervisor
        err = uclib.uc_reg_write_batch(self._uch, _WRITE_REGS, self._ptrs, 15)
        if err:
            raise UcError(err)
        self.stores = []
        try:
            self.uc.emu_start(address | thumb, until, count=STEPS)
        except UcError as e:
            raise Wrong(f"stopped: {e}") from None
        err = uclib.uc_reg_read_batch(self._uch, _READ_REGS, self._ptrs, 15)
        if err:
            raise UcError(err)
        pc, cpsr = vals[13], vals[14]
        if pc != until:
            raise Wrong("did not return" if until == lr & ~1 else f"did not reach {until:#x}")
        returned = until == lr & ~1
        if returned or keeps:
            same(vals[12], sp, "sp")
        if returned:
            same(cpsr >> 5 & 1, lr & 1, "Thumb as the caller")
        if keeps:
            same(list(vals[4:12]), saved, "r4 to r11")
        if self.stores:
            allowed = [*writes, (STACK, sp)]
            for at, size in self.stores:
                if not any(lo <= at and at + size <= hi for lo, hi in allowed):
                    raise Wrong(f"stored {size} bytes at {at:#x}, where it may not")
        return [vals[0], vals[1], vals[2], vals[3], cpsr & 0xf0000000]

    def write(self, address, data):
        self._dirty = True
        self.uc.mem_write(address, bytes(data))

    def read(self, address, size):
        return bytes(self.uc.mem_read(address, size))


def main_parts(dump):
    """The main program's segments, as tools/segments.py loads them."""
    return segments.load(dump)


# what the helpers must do

def s32(x):
    x &= M32
    return x - (1 << 32) if x >> 31 else x


def s64(x):
    x &= M64
    return x - (1 << 64) if x >> 63 else x


def quotient(a, b):
    """C's division: towards zero."""
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q


def same(got, want, what):
    if got != want:
        raise Wrong(f"{what}: {got!r} instead of {want!r}")


def pairs32(rnd, n=200):
    """Divisions to try: the edges and random ones, never by 0."""
    edges = [0, 1, 2, 3, 7, 10, 0xff, 0x10000, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, M32]
    found = [(a, b) for a in edges for b in edges if b]
    for _ in range(n):
        a = rnd.getrandbits(rnd.choice((4, 16, 31, 32)))
        b = rnd.getrandbits(rnd.choice((1, 3, 8, 16, 24, 31, 32))) or 1
        found.append((a, b))
    return found


def uidivmod(cpu, at, thumb, rnd):
    for a, b in pairs32(rnd):
        r0, r1, *_ = cpu.call(at, thumb, a, b)
        same((r0, r1), (a // b, a % b), f"{a:#x} / {b:#x}")


def idivmod(cpu, at, thumb, rnd):
    for a, b in pairs32(rnd):
        a, b = s32(a), s32(b)
        if a == -1 << 31 and b == -1:
            continue            # not a number C has
        q = quotient(a, b)
        r0, r1, *_ = cpu.call(at, thumb, a, b)
        same((s32(r0), s32(r1)), (q, a - q * b), f"{a} / {b}")


def pairs64(rnd, n=200):
    edges = [0, 1, 2, 10, M32, 1 << 32, (1 << 32) + 1, 1 << 63, M64, M64 - 1, 0x7fffffffffffffff]
    found = [(a, b) for a in edges for b in edges if b]
    for _ in range(n):
        a = rnd.getrandbits(rnd.choice((16, 32, 48, 63, 64)))
        b = rnd.getrandbits(rnd.choice((3, 16, 31, 33, 48, 64))) or 1
        found.append((a, b))
    return found


def uldivmod(cpu, at, thumb, rnd):
    for a, b in pairs64(rnd):
        r0, r1, r2, r3, _ = cpu.call(at, thumb, a, a >> 32, b, b >> 32)
        same((r0 | r1 << 32, r2 | r3 << 32), (a // b, a % b), f"{a:#x} / {b:#x}")


def ldivmod(cpu, at, thumb, rnd):
    for a, b in pairs64(rnd):
        a, b = s64(a), s64(b)
        if a == -1 << 63 and b == -1:
            continue
        q = quotient(a, b)
        r0, r1, r2, r3, _ = cpu.call(at, thumb, a, a >> 32 & M32, b, b >> 32 & M32)
        same((s64(r0 | r1 << 32), s64(r2 | r3 << 32)), (q, a - q * b), f"{a} / {b}")


# memory and strings: buffers at different alignments, with a guard around them

A, B = BUFFERS + 0x1000, BUFFERS + 0x4000
GUARD = 0xee


def lengths(rnd, top=300):
    """Lengths of every residue mod 4 and 8: an ABI function named for an
    alignment (__aeabi_memcpy4) takes it of its pointers, not of the length."""
    return [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 100, 255, 256, 257] + \
        [rnd.randrange(0, top) for _ in range(40)]


def offsets(align):
    return [(0, 0), (4, 8), (8, 0)] if align > 1 else [(0, 0), (1, 3), (2, 0), (3, 1), (0, 2), (1, 1), (4, 4)]


def copier(align, returns):
    """memcpy: n bytes from r1 to r0; with returns, r0 comes back."""
    def check(cpu, at, thumb, rnd):
        for n in lengths(rnd):
            for so, do in offsets(align):
                cpu.reset()
                src = rnd.randbytes(n + 16)
                cpu.write(B, src)
                cpu.write(A, bytes([GUARD]) * (n + 32))
                r0, *_ = cpu.call(at, thumb, A + do, B + so, n, writes=[(A + do, A + do + n)])
                same(cpu.read(A, n + 32), bytes([GUARD]) * do + src[so:so + n] + bytes([GUARD]) * (32 - do),
                     f"copy of {n} from +{so} to +{do}")
                if returns:
                    same(r0, A + do, "what it returns")
    return check


def mover(align, returns):
    """memmove: as memcpy, also where the two overlap."""
    copy = copier(align, returns)

    def check(cpu, at, thumb, rnd):
        copy(cpu, at, thumb, rnd)
        for n in lengths(rnd, 200):
            for shift in (-8, -4, 4, 8) if align > 1 else (-9, -4, -1, 1, 3, 8):
                cpu.reset()
                old = rnd.randbytes(512)
                cpu.write(A, old)
                r0, *_ = cpu.call(at, thumb, A + 128 + shift, A + 128, n, writes=[(A + 128 + shift, A + 128 + shift + n)])
                want = bytearray(old)
                want[128 + shift:128 + shift + n] = old[128:128 + n]
                same(cpu.read(A, 512), bytes(want), f"move of {n} by {shift}")
                if returns:
                    same(r0, A + 128 + shift, "what it returns")
    return check


def setter(align, order, returns, word=False):
    """memset: order says which of r1 and r2 are the length (n) and the byte
    (c); without c the byte is 0 (memclr). With word, c is a word of four
    such bytes."""
    def check(cpu, at, thumb, rnd):
        for n in lengths(rnd):
            for off, _ in offsets(align):
                c = 0 if "c" not in order else rnd.choice((0, 1, 0x5a, 0xff, rnd.randrange(256)))
                cpu.reset()
                cpu.write(A, bytes([GUARD]) * (n + 32))
                high = rnd.choice((0, M32 & ~0xff, rnd.getrandbits(24) << 8))      # the byte of an int, -1 too
                given = c * 0x01010101 if word else c | high
                values = dict(n=n, c=given)
                r0, *_ = cpu.call(at, thumb, A + off, *(values[k] for k in order), writes=[(A + off, A + off + n)])
                same(cpu.read(A, n + 32), bytes([GUARD]) * off + bytes([c]) * n + bytes([GUARD]) * (32 - off),
                     f"set of {n} at +{off} to {c:#x}")
                if returns:
                    same(r0, A + off, "what it returns")
    return check


def sign(x):
    x = s32(x)
    return (x > 0) - (x < 0)


def cmp(a, b):
    return (a > b) - (a < b)


def memcmp(cpu, at, thumb, rnd):
    for n in lengths(rnd, 100):
        for ao, bo in offsets(1):
            x = rnd.randbytes(n)
            y = bytearray(x)
            if n and rnd.random() < 0.8:
                y[rnd.randrange(n)] = rnd.randrange(256)
            if n > 2 and rnd.random() < 0.3:
                y[rnd.randrange(n)] = 0
            cpu.reset()
            cpu.write(A + ao, x + b"\x01")
            cpu.write(B + bo, bytes(y) + b"\x02")
            r0, *_ = cpu.call(at, thumb, A + ao, B + bo, n)
            same(sign(r0), cmp(x, bytes(y)), f"compare {n}")


def text(rnd, n):
    """Bytes without a 0, high bit set too."""
    return bytes(rnd.randrange(1, 256) for _ in range(n))


def strings(rnd):
    """Two strings that differ, or not, in all the ways."""
    for _ in range(150):
        x = text(rnd, rnd.randrange(0, 40))
        y, how = bytearray(x), rnd.random()
        if how < 0.4 and y:
            y[rnd.randrange(len(y))] = rnd.randrange(1, 256)
        elif how < 0.6:
            y = y[:rnd.randrange(len(y) + 1)]
        elif how < 0.7:
            y += text(rnd, rnd.randrange(1, 5))
        yield x, bytes(y)


def strlen(cpu, at, thumb, rnd):
    for n in lengths(rnd, 200):
        for off, _ in offsets(1):
            cpu.reset()
            cpu.write(A + off, text(rnd, n) + b"\0" + text(rnd, 8))
            r0, *_ = cpu.call(at, thumb, A + off)
            same(r0, n, f"length of {n} at +{off}")


def strcmp(cpu, at, thumb, rnd):
    for i, (x, y) in enumerate(strings(rnd)):
        ao, bo = offsets(1)[i % 7]
        cpu.reset()
        cpu.write(A + ao, x + b"\0" + text(rnd, 4))
        cpu.write(B + bo, y + b"\0" + text(rnd, 4))
        r0, *_ = cpu.call(at, thumb, A + ao, B + bo)
        same(sign(r0), cmp(x, y), f"compare {len(x)} with {len(y)}")


def strncmp(cpu, at, thumb, rnd):
    for i, (x, y) in enumerate(strings(rnd)):
        ao, bo = offsets(1)[i % 7]
        n = rnd.choice((0, 1, len(x), len(y), len(x) + 1, rnd.randrange(50)))
        cpu.reset()
        cpu.write(A + ao, x + b"\0" + text(rnd, 4))
        cpu.write(B + bo, y + b"\0" + text(rnd, 4))
        r0, *_ = cpu.call(at, thumb, A + ao, B + bo, n)
        same(sign(r0), cmp((x + b"\0")[:n].split(b"\0")[0], (y + b"\0")[:n].split(b"\0")[0]),
             f"compare {n} of {len(x)} and {len(y)}")


def strcpy(cpu, at, thumb, rnd):
    for n in lengths(rnd, 120):
        for so, do in offsets(1):
            s = text(rnd, n)
            cpu.reset()
            cpu.write(B + so, s + b"\0" + text(rnd, 8))
            cpu.write(A, bytes([GUARD]) * (n + 40))
            r0, *_ = cpu.call(at, thumb, A + do, B + so, writes=[(A + do, A + do + n + 1)])
            same(cpu.read(A, n + 40), bytes([GUARD]) * do + s + b"\0" + bytes([GUARD]) * (39 - do), f"copy of {n}")
            same(r0, A + do, "what it returns")


def strncpy(cpu, at, thumb, rnd):
    for n in lengths(rnd, 80):
        for size in (0, n // 2, n, n + 1, n + 9):
            s = text(rnd, n)
            cpu.reset()
            cpu.write(B, s + b"\0" + text(rnd, 16))
            cpu.write(A, bytes([GUARD]) * (n + 40))
            r0, *_ = cpu.call(at, thumb, A, B, size, writes=[(A, A + size)])
            same(cpu.read(A, n + 40), (s + bytes(size))[:size] + bytes([GUARD]) * (n + 40 - size), f"copy of {n} into {size}")
            same(r0, A, "what it returns")


def strcat(cpu, at, thumb, rnd):
    for n in lengths(rnd, 60):
        x, y = text(rnd, rnd.randrange(0, 40)), text(rnd, n)
        cpu.reset()
        cpu.write(A, x + b"\0" + bytes([GUARD]) * (n + 40))
        cpu.write(B, y + b"\0" + text(rnd, 8))
        r0, *_ = cpu.call(at, thumb, A, B, writes=[(A + len(x), A + len(x) + n + 1)])
        same(cpu.read(A, len(x) + n + 9), x + y + b"\0" + bytes([GUARD]) * 8, f"{len(x)} and {n}")
        same(r0, A, "what it returns")


def finder(last):
    """strchr, or strrchr with last."""
    def check(cpu, at, thumb, rnd):
        for _ in range(150):
            s = text(rnd, rnd.randrange(0, 50))
            c = rnd.choice([*s, 0, rnd.randrange(1, 256)]) if s else rnd.choice((0, 0x41))
            cpu.reset()
            cpu.write(A, s + b"\0" + bytes([c or 1]) * 4)
            r0, *_ = cpu.call(at, thumb, A, c | rnd.getrandbits(24) << 8)     # the char of an int
            i = (s + b"\0").rfind(bytes([c])) if last else (s + b"\0").find(bytes([c]))
            same(r0, 0 if i < 0 else A + i, f"{c:#x} in {len(s)}")
    return check


# floating point, as IEEE 754 has it, rounded to nearest

def f2b(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def b2f(x):
    return struct.unpack("<f", struct.pack("<I", x & M32))[0]


def d2b(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def b2d(x):
    return struct.unpack("<d", struct.pack("<Q", x & M64))[0]


def single(x):
    """x rounded to a single, as bits; overflow to infinity."""
    try:
        return f2b(x)
    except OverflowError:
        return f2b(math.copysign(math.inf, x))


def singles(rnd, n=300):
    """Bits of singles: the edges (zeros, the smallest, the largest, infinities)
    and random ones, normal and subnormal."""
    edges = [0, 0x80000000, 1, 0x80000001, 0x007fffff, 0x00800000, 0x3f800000, 0xbf800000, 0x40000000, 0x3fc00000,
             0x7f7fffff, 0xff7fffff, 0x7f800000, 0xff800000, 0x4b000000, 0x4effffff, 0x4f000000, 0xcf000000, 0x3effffff]
    return edges + [rnd.getrandbits(32) & ~(0xff << 23) | rnd.choice((rnd.randrange(1, 255), rnd.randrange(100, 160))) << 23
                    for _ in range(n)]


def doubles(rnd, n=300):
    edges = [0, 1 << 63, 1, 0x000fffffffffffff, 0x0010000000000000, 0x3ff0000000000000, 0xbff0000000000000,
             0x7fefffffffffffff, 0x7ff0000000000000, 0xfff0000000000000, 0x41dfffffffc00000, 0x41e0000000000000,
             0xc1e0000000000000, 0x3fe0000000000000, 0x4330000000000000]
    return edges + [rnd.getrandbits(64) & ~(0x7ff << 52) | rnd.choice((rnd.randrange(1, 2047), rnd.randrange(1000, 1100))) << 52
                    for _ in range(n)]


def tiny(rnd, wide, n=60):
    """Bits of subnormal numbers and of the smallest normal ones, of both signs."""
    bits = 52 if wide else 23
    return [rnd.getrandbits(bits) | rnd.choice((0, 1 << bits)) | rnd.choice((0, 1 << (63 if wide else 31))) for _ in range(n)]


def isnan_bits(bits, wide):
    return (bits >> 52 & 0x7ff == 0x7ff and bits & (1 << 52) - 1) if wide else (bits >> 23 & 0xff == 0xff and bits & 0x7fffff)


def same_float(got, want, wide, what):
    """The same bits, or both a NaN."""
    if not (got == want or isnan_bits(got, wide) and isnan_bits(want, wide)):
        raise Wrong(f"{what}: {got:#x} instead of {want:#x}")


def ieee(op, x, y):
    """op on two floats as IEEE 754 defines it, with infinities and NaNs."""
    try:
        return op(x, y)
    except ZeroDivisionError:
        if math.isnan(x) or x == 0:
            return math.nan
        return math.copysign(math.inf, x) * math.copysign(1, y)
    except OverflowError:
        return math.inf


OPS = {"add": lambda x, y: x + y, "sub": lambda x, y: x - y, "mul": lambda x, y: x * y, "div": lambda x, y: x / y}


def operate(name, x, y):
    """name of OPS, or r and one of them for its operands the other way."""
    return ieee(OPS[name[1:]], y, x) if name.startswith("r") else ieee(OPS[name], x, y)


def flush(bits, wide):
    """Bits of a subnormal number made a zero of its sign."""
    if wide:
        return bits & 1 << 63 if bits >> 52 & 0x7ff == 0 else bits
    return bits & 1 << 31 if bits >> 23 & 0xff == 0 else bits


def fop(name, flushed=False):
    """__aeabi_f<name>: singles in r0 and r1, one in r0. flushed: a subnormal
    number in or out counts as a zero of its sign."""
    def check(cpu, at, thumb, rnd):
        values, small = singles(rnd), tiny(rnd, False)
        for i in range(700):
            a, b = rnd.choice(values), rnd.choice(values)
            if i < 40:
                b = a ^ rnd.choice((0, 0x80000000, 1))      # cancellation and equal values
            elif i < 140:
                a, b = rnd.choice(small), rnd.choice((rnd.choice(small), b))
            r0, *_ = cpu.call(at, thumb, a, b)
            x, y = (b2f(flush(v, False) if flushed else v) for v in (a, b))
            want = single(operate(name, x, y))
            same_float(r0, flush(want, False) if flushed else want, False, f"{a:#x} {name} {b:#x}")
    return check


def dop(name, flushed=False):
    """__aeabi_d<name>: doubles in r0:r1 and r2:r3, one in r0:r1."""
    def check(cpu, at, thumb, rnd):
        values, small = doubles(rnd), tiny(rnd, True)
        for i in range(700):
            a, b = rnd.choice(values), rnd.choice(values)
            if i < 40:
                b = a ^ rnd.choice((0, 1 << 63, 1))
            elif i < 140:
                a, b = rnd.choice(small), rnd.choice((rnd.choice(small), b))
            r0, r1, *_ = cpu.call(at, thumb, a, a >> 32, b, b >> 32)
            x, y = (b2d(flush(v, True) if flushed else v) for v in (a, b))
            want = d2b(operate(name, x, y))
            same_float(r0 | r1 << 32, flush(want, True) if flushed else want, True, f"{a:#x} {name} {b:#x}")
    return check


def to_float(wide, signed):
    """__aeabi_[u]i2f and __aeabi_[u]i2d."""
    def check(cpu, at, thumb, rnd):
        for x in [0, 1, M32, 0x7fffffff, 0x80000000, 0x80000001, 0x00ffffff, 0x01000001, 0x01000003, 0x7fffffc0] + \
                [rnd.getrandbits(32) >> rnd.randrange(32) for _ in range(300)]:
            r0, r1, *_ = cpu.call(at, thumb, x)
            value = s32(x) if signed else x
            if wide:
                same_float(r0 | r1 << 32, d2b(float(value)), True, f"{value}")
            else:
                same_float(r0, single(float(value)), False, f"{value}")
    return check


def to_int(wide, signed):
    """__aeabi_f2[u]iz and __aeabi_d2[u]iz: towards zero, for what fits."""
    def check(cpu, at, thumb, rnd):
        values = doubles(rnd) if wide else singles(rnd)
        lo, hi = (-1 << 31, 1 << 31) if signed else (0, 1 << 32)
        tried = 0
        for bits in values + [d2b(v) if wide else f2b(v) for v in
                              (0.5, -0.5, 1.5, -1.5, 2147483520.0, -2147483648.0, 4294967040.0, 123456.75, -99.99)]:
            x = b2d(bits) if wide else b2f(bits)
            if math.isnan(x) or math.isinf(x) or not lo <= math.trunc(x) < hi:
                continue        # what C leaves undefined
            r0, *_ = cpu.call(at, thumb, bits, bits >> 32 if wide else 0)
            same(s32(r0) if signed else r0, math.trunc(x), f"{x!r}")
            tried += 1
        if tried < 100:
            raise Wrong("too few inputs")
    return check


def f2d(flushed=False):
    def check(cpu, at, thumb, rnd):
        for bits in singles(rnd) + tiny(rnd, False):
            r0, r1, *_ = cpu.call(at, thumb, bits)
            same_float(r0 | r1 << 32, d2b(b2f(flush(bits, False) if flushed else bits)), True, f"{bits:#x}")
    return check


def d2f(flushed=False):
    def check(cpu, at, thumb, rnd):
        near = [d2b(b2f(b)) + rnd.randrange(-(1 << 30), 1 << 30) for b in tiny(rnd, False)]     # about subnormal singles
        for bits in doubles(rnd) + near + [d2b(1 + 2 ** -24), d2b(1 + 2 ** -24 + 2 ** -40), d2b(3.4028235e38 * 1.0000001)]:
            r0, *_ = cpu.call(at, thumb, bits, bits >> 32)
            want = single(b2d(flush(bits, True) if flushed else bits))
            same_float(r0, flush(want, False) if flushed else want, False, f"{bits:#x}")
    return check


def compare_values(rnd, wide):
    values = (doubles if wide else singles)(rnd) + tiny(rnd, wide, 30)
    nan = [0x7ff8000000000000, 0x7ff0000000000001, 0xfff8000000000000] if wide else [0x7fc00000, 0x7f800001, 0xffc00000]
    for i in range(500):
        a = rnd.choice(values + nan)
        b = rnd.choice((a, a ^ (1 << (63 if wide else 31)), rnd.choice(values), rnd.choice(nan)))
        yield a, b


def relation(a, b, wide, flushed):
    """-1, 0, 1, or None when unordered."""
    x, y = ((b2d if wide else b2f)(flush(v, wide) if flushed else v) for v in (a, b))
    if math.isnan(x) or math.isnan(y):
        return None
    return cmp(x, y)


def args(a, b, wide):
    """r0 to r3: two doubles, or two singles and two words that must stay."""
    return (a, a >> 32, b, b >> 32) if wide else (a, b, a ^ 0x5a5a5a5a, b ^ 0xa5a5a5a5)


def flags_compare(wide, reverse, flushed=False, keeps=True):
    """__aeabi_c[fd][r]cmple and cmpeq: the flags as a CMP of x with y would
    set Z and C, unordered: C set, Z clear; r0 to r3 kept. Without keeps,
    an infinity or a NaN may change them."""
    def check(cpu, at, thumb, rnd):
        for a, b in compare_values(rnd, wide):
            r = relation(b, a, wide, flushed) if reverse else relation(a, b, wide, flushed)
            given = args(a, b, wide)
            *regs, flags = cpu.call(at, thumb, *given)
            want = (C if r in (0, 1, None) else 0) | (Z if r == 0 else 0)
            same(flags & (Z | C), want, f"flags of {a:#x} and {b:#x}")
            if keeps or all(math.isfinite((b2d if wide else b2f)(v)) for v in (a, b)):
                same(regs, [v & M32 for v in given], "r0 to r3 kept")
    return check


def bool_compare(wide, holds, flushed=False):
    """__aeabi_[fd]cmp<holds>: 1 in r0 if the relation holds, else 0."""
    def check(cpu, at, thumb, rnd):
        for a, b in compare_values(rnd, wide):
            r0, *_ = cpu.call(at, thumb, *args(a, b, wide))
            same(r0, int(holds(relation(a, b, wide, flushed))), f"{a:#x} and {b:#x}")
    return check


HOLDS = {"eq": lambda r: r == 0, "lt": lambda r: r == -1, "le": lambda r: r in (-1, 0), "ge": lambda r: r in (0, 1),
         "gt": lambda r: r == 1, "un": lambda r: r is None}


def lmul(cpu, at, thumb, rnd):
    for a, b in pairs64(rnd):
        r0, r1, *_ = cpu.call(at, thumb, a, a >> 32, b, b >> 32)
        same(r0 | r1 << 32, a * b & M64, f"{a:#x} * {b:#x}")


def shift(how):
    def check(cpu, at, thumb, rnd):
        for n in range(64):
            for _ in range(4):
                x = rnd.getrandbits(64)
                r0, r1, *_ = cpu.call(at, thumb, x, x >> 32, n)
                want = {"lsl": x << n & M64, "lsr": x >> n, "asr": s64(x) >> n & M64}[how]
                same(r0 | r1 << 32, want, f"{x:#x} by {n}")
    return check


def mul64(signed, accumulate=False):
    """32 by 32 bits to 64: r0 times r1 in r0:r1; or r0:r1 plus r2 times r3."""
    def check(cpu, at, thumb, rnd):
        for a, b in pairs32(rnd):
            c, d = rnd.getrandbits(32), rnd.getrandbits(32)
            if accumulate:
                r0, r1, *_ = cpu.call(at, thumb, a, b, c, d)
                want = ((a | b << 32) + c * d) & M64
            else:
                r0, r1, *_ = cpu.call(at, thumb, a, b)
                want = (s32(a) * s32(b) if signed else a * b) & M64
            same(r0 | r1 << 32, want, f"{a:#x} and {b:#x}")
    return check


def memchr(cpu, at, thumb, rnd):
    for _ in range(150):
        s = rnd.randbytes(rnd.randrange(0, 60))
        c = rnd.choice([*s, rnd.randrange(256)]) if s else 7
        n = rnd.choice((len(s), rnd.randrange(len(s) + 1)))
        cpu.reset()
        cpu.write(A, s + bytes([c]) * 8)
        r0, *_ = cpu.call(at, thumb, A, c | rnd.getrandbits(24) << 8, n)
        i = s[:n].find(bytes([c]))
        same(r0, 0 if i < 0 else A + i, f"{c:#x} in {n}")


def strstr(cpu, at, thumb, rnd):
    for _ in range(300):
        letters = rnd.choice((b"ab", b"abc", bytes(range(0x80, 0x84)), bytes(range(1, 256))))
        hay = bytes(rnd.choice(letters) for _ in range(rnd.randrange(0, 80)))
        start = rnd.randrange(len(hay) + 1)
        found = hay[start:start + rnd.randrange(0, 25)]
        near = bytearray(found)
        if near:
            near[-1] = near[-1] % 255 + 1       # all but its last letter
        needle = rnd.choice((found, bytes(near), b"a" * rnd.randrange(1, 12) + b"b",       # a repeated prefix
                             bytes(rnd.choice(letters) for _ in range(rnd.randrange(1, 20)))))
        cpu.reset()
        cpu.write(A, hay + b"\0")
        cpu.write(B, needle + b"\0")
        r0, *_ = cpu.call(at, thumb, A, B)
        i = hay.find(needle)
        same(r0, 0 if i < 0 else A + i, f"{len(needle)} in {len(hay)}")


# the linker's scatter-load: a table of what to load, and a handler for each

def compressed(rnd, size):
    """(bytes, a stream of them in the linker's compression), as
    tools/flashmap.py unpack() decodes it: tokens of literals, then zeros or a
    copy of what came before, with their counts in the token or the bytes
    after it."""
    out, stream = bytearray(), bytearray()
    while len(out) < size:
        literals = rnd.randbytes(min(rnd.choice((0, 1, 2, 5, 6, 7, 30)), size - len(out)))
        left = size - len(out) - len(literals)
        copy = left >= 2 and len(out) + len(literals) > 0 and rnd.random() < 0.5
        length = min(rnd.choice((2, 3, 16, 17, 40)), left) if copy else min(rnd.choice((0, 1, 15, 16, 40)), left)
        count, value = len(literals) + 1, length - 2 if copy else length
        stream.append((count if count <= 7 else 0) | (8 if copy else 0) | (value << 4 if 1 <= value <= 15 else 0))
        stream += bytes([count] if count > 7 else []) + bytes([] if 1 <= value <= 15 else [value]) + literals
        out += literals
        if copy:
            back = rnd.randrange(1, min(255, len(out)) + 1)
            stream.append(back)
            for _ in range(length):
                out.append(out[-back])
        else:
            out += bytes(length)
    return bytes(out), bytes(stream)


def decompress(cpu, at, thumb, rnd):
    """A handler: r0 the stream, r1 where to, r2 how many bytes it decodes to."""
    for size in [1, 2, 7, 64, 255, 256, 1000] + [rnd.randrange(1, 3000) for _ in range(30)]:
        out, stream = compressed(rnd, size)
        cpu.reset()
        cpu.write(B, stream)
        cpu.write(A, bytes([GUARD]) * (size + 16))
        cpu.call(at, thumb, B, A, size, keeps=False, writes=[(A, A + size)])
        same(cpu.read(A, size + 16), out + bytes([GUARD]) * 16, f"{size} bytes")


def loader(clears):
    """A handler: copies (or with clears, clears) r2 bytes, a multiple of 4,
    from r0 to r1, both at a word's address. A handler of the scatter-load
    needn't keep r4 to r11."""
    def check(cpu, at, thumb, rnd):
        for n in sorted({n & ~3 for n in lengths(rnd)}):
            src = rnd.randbytes(n)
            cpu.reset()
            cpu.write(B, src)
            cpu.write(A, bytes([GUARD]) * (n + 16))
            cpu.call(at, thumb, B, A, n, keeps=False, writes=[(A, A + n)])
            same(cpu.read(A, n + 16), (bytes(n) if clears else src) + bytes([GUARD]) * 16, f"{n} bytes")
    return check


def scatter_load(cpu, at, thumb, rnd):
    """For each entry of its table (source, destination, size, handler) it
    calls the handler with them, then calls on at the end. The table is
    between the two offsets 0x34 bytes after its start (its first
    instruction, add r0, pc, #0x2c, says where), from there; the call on is
    the bl 0x1c bytes after its start. The handlers here, ours, four of
    them, store at the destination the source, the size and which they are."""
    base = at + 0x34
    bl = int.from_bytes(cpu.read(at + 0x1c, 4), "little")
    if bl >> 24 != 0xeb:
        raise Wrong("no bl where the table's end goes on")
    on = at + 0x1c + 8 + ((bl & 0xffffff) - (bl & 0x800000) * 2) * 4
    stub, table, out = BUFFERS + 0x8000, BUFFERS + 0x9000, BUFFERS + 0xa000
    for n in (0, 1, 2, 5, 17):
        cpu.reset()
        for k in range(4):      # str r0, [r1]; str r2, [r1, #4]; mov r3, #k; str r3, [r1, #8]; bx lr
            cpu.write(stub + 32 * k, struct.pack("<5I", 0xe5810000, 0xe5812004, 0xe3a03000 | k, 0xe5813008, 0xe12fff1e))
        which = [rnd.randrange(4) for _ in range(n)]
        entries = [(rnd.getrandbits(32), out + 12 * i, rnd.getrandbits(16), stub + 32 * which[i]) for i in range(n)]
        cpu.write(table, b"".join(struct.pack("<4I", *e) for e in entries))
        old = cpu.read(base, 8)
        cpu.write(base, struct.pack("<2I", (table - base) & M32, (table + 16 * n - base) & M32))
        try:
            cpu.call(at, thumb, until=on, keeps=False, writes=[(out, out + 12 * n)])
        finally:
            cpu.write(base, old)
        same(cpu.read(out, 12 * n + 4), b"".join(struct.pack("<3I", source, size, which[i])
                                               for i, (source, _, size, _) in enumerate(entries)) + bytes(4), f"{n} entries")


# setjmp and longjmp, checked together: the ledger's other one is in PARTNERS

CONTEXT = 0x2c      # what setjmp saves: eleven words; longjmp reads them back from there down


def jumps(cpu, at, thumb, rnd, setjmp=None, longjmp=None):
    """setjmp(env) returns 0 and keeps r4 to r11 and sp; longjmp(env, value)
    then goes on where setjmp returned to, with value in r0, 1 for 0, and the
    sp and r4 to r11 setjmp had."""
    setjmp, longjmp = setjmp or (at, thumb), longjmp or (at, thumb)
    for value in (0, 1, 2, 0x7fffffff, M32, rnd.getrandbits(32)):
        cpu.reset()
        envs = []           # two live at once: each its own buffer, stack, registers and return
        for k, env in enumerate((A, A + 0x100)):
            saved, sp = [rnd.getrandbits(32) for _ in SAVED], STACK + STACK_SIZE - 0x100 - 0x400 * k - 8 * rnd.randrange(16)
            back = RETURN + 0x40 * k | k        # one caller ARM, the other Thumb
            r0, *_ = cpu.call(*setjmp, env, sp=sp, saved=saved, lr=back, writes=[(env, env + CONTEXT)])
            same(r0, 0, "what setjmp returns")
            envs.append((env, saved, sp, back))
        for env, saved, sp, back in envs[::-1]:
            r0, *_ = cpu.call(*longjmp, env, value, sp=STACK + 0x800, lr=RETURN + 0x100, until=back & ~1,
                              saved=[0xdead0000 + i for i in range(8)], keeps=False)
            same(r0, value or 1, "what setjmp returns the second time")
            same([cpu.uc.reg_read(r) for r in SAVED] + [cpu.uc.reg_read(UC_ARM_REG_SP)], saved + [sp],
                 "what longjmp brings back")
            same(cpu.uc.reg_read(UC_ARM_REG_CPSR) >> 5 & 1, back & 1, "Thumb as setjmp's caller")


def setjmp(cpu, at, thumb, rnd):
    if "longjmp" not in PARTNERS:
        raise Wrong("needs the ledger's longjmp")
    jumps(cpu, at, thumb, rnd, longjmp=PARTNERS["longjmp"])


def longjmp(cpu, at, thumb, rnd):
    if "setjmp" not in PARTNERS:
        raise Wrong("needs the ledger's setjmp")
    jumps(cpu, at, thumb, rnd, setjmp=PARTNERS["setjmp"])


def switch8(cpu, at, thumb, rnd):
    """The switch helper (docs/HARDWARE.md, "Where functions start"): called
    with lr just past a byte n (Thumb, so lr is odd), it jumps, in Thumb, to
    lr + 2 x the byte that follows for case r3, or for case n when r3 >= n."""
    table = BUFFERS + 0x3000
    for n in (0, 1, 3, 10, 255):
        offsets = [rnd.randrange(1, 256) for _ in range(n + 1)]
        cpu.reset()
        cpu.write(table, bytes([n, *offsets]))
        for case in sorted({0, n // 2, n - 1, n, n + 1, 0x7fffffff, M32} - {-1}):
            to = table + 2 * offsets[min(case, n)]       # lr + 2 x offset, without the Thumb bit
            cpu.call(at, thumb, 0, 0, 0, case, lr=table + 1 | 1, until=to)
            same(cpu.uc.reg_read(UC_ARM_REG_CPSR) >> 5 & 1, 1, f"Thumb at case {case} of {n}")


# which helper each name is

SPECS = {
    "__aeabi_uidivmod": uidivmod,
    "__aeabi_idivmod": idivmod,
    "__aeabi_uldivmod": uldivmod,
    "__aeabi_ldivmod": ldivmod,
    "__aeabi_memcpy": copier(1, False),
    "__aeabi_memcpy4": copier(4, False),
    "__aeabi_memmove": mover(1, False),
    "__aeabi_memmove4": mover(4, False),
    "__aeabi_memset": setter(1, "nc", False),
    "__aeabi_memclr": setter(1, "n", False),
    "__aeabi_memclr4": setter(4, "n", False),
    "memset_word": setter(1, "nc", False, True),
    "memset4_word": setter(4, "nc", False, True),
    "memcpy": copier(1, True),
    "memmove": mover(1, True),
    "memset": setter(1, "cn", True),
    "memcmp": memcmp,
    "strlen": strlen,
    "strcmp": strcmp,
    "strncmp": strncmp,
    "strcpy": strcpy,
    "strncpy": strncpy,
    "strcat": strcat,
    "strchr": finder(False),
    "strrchr": finder(True),
    **{f"__aeabi_f{op}": fop(op) for op in ("add", "sub", "rsub", "mul", "div", "rdiv")},
    **{f"__aeabi_d{op}": dop(op) for op in ("add", "sub", "rsub", "mul", "div", "rdiv")},
    "__aeabi_i2f": to_float(False, True),
    "__aeabi_ui2f": to_float(False, False),
    "__aeabi_i2d": to_float(True, True),
    "__aeabi_ui2d": to_float(True, False),
    "__aeabi_f2iz": to_int(False, True),
    "__aeabi_d2iz": to_int(True, True),
    "__aeabi_f2d": f2d(),
    "__aeabi_d2f": d2f(),
    "__aeabi_lmul": lmul,
    "__aeabi_llsl": shift("lsl"),
    "__aeabi_llsr": shift("lsr"),
    "__aeabi_lasr": shift("asr"),
    "mul_u32_wide": mul64(False),
    "mul_s32_wide": mul64(True),
    "mla_u32_wide": mul64(False, True),
    "memchr": memchr,
    "strstr": strstr,
    **{f"__aeabi_c{w}{r}cmp{k}": flags_compare(w == "d", r == "r") for w in "fd" for r in ("", "r") for k in ("le", "eq")
       if not (r and k == "eq")},
    **{f"__aeabi_{w}cmp{h}": bool_compare(w == "d", HOLDS[h]) for w in "fd" for h in HOLDS},
    # the flags of __aeabi_c[fd][r]cmple, subnormal numbers taken for zeros, and r0 to r3 kept only when both are finite
    **{f"{w}{r}cmp_flags_ftz": flags_compare(w == "d", r == "r", True, False) for w in "fd" for r in ("", "r")},
    "switch8": switch8,
    "segments_load": scatter_load,
    "setjmp": setjmp,
    "longjmp": longjmp,
    "segment_copy": loader(False),
    "segment_clear": loader(True),
    "segment_decompress": decompress,
    "__aeabi_f2uiz": to_int(False, False),
    "__aeabi_d2uiz": to_int(True, False),
    # the same, with subnormal numbers in and out taken for zeros
    **{f"f{op}_ftz": fop(op, True) for op in ("add", "sub", "rsub", "mul", "div", "rdiv")},
    **{f"d{op}_ftz": dop(op, True) for op in ("add", "sub", "rsub", "mul", "div", "rdiv")},
    "f2d_ftz": f2d(True),
    "d2f_ftz": d2f(True),
}


def behaves(cpu, address, thumb, spec, seed=SEED):
    """None if the function at address does what spec says, else why not."""
    cpu.reset()
    try:
        SPECS[spec](cpu, address, thumb, random.Random(f"{seed} {spec}"))
    except Wrong as e:
        return str(e)
    return None


def helpers(rows):
    """The ledger's helpers: rows of MODULES that are functions."""
    return [row for row in rows if row.module in MODULES and row.kind != "label"]


def spec_of(name):
    """The behaviour a name of the ledger stands for: its own, or that of the
    name it copies (the first boot stage's own copy, _boot1, or a second
    copy, _2)."""
    for suffix in ("_boot1", "_2"):
        if name.endswith(suffix) and name[:-len(suffix)] in SPECS:
            return name[:-len(suffix)]
    return name if name in SPECS else None


def check(parts, rows):
    """Lines that say what is wrong with the helpers of the ledger. Each runs
    in a CPU of its own: what one did to the CPU's state can't change what
    another does."""
    found = []
    PARTNERS.update({row.name: (row.key[1], int(row.kind == "thumb")) for row in helpers(rows)})
    for row in helpers(rows):
        spec = spec_of(row.name)
        if spec is None:
            found.append(f"{row.address} {row.name}: no behaviour in tools/runtime.py")
            continue
        cpu = CPU(parts)
        why = behaves(cpu, row.key[1], int(row.kind == "thumb"), spec)
        if why:
            found.append(f"{row.address} {row.name}: {why}")
    return found


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", choices=("check", "find"))
    p.add_argument("file", nargs="?", type=Path)
    p.add_argument("--dump", type=Path, default=None, help="the dump (default: as emu.py finds it)")
    args = p.parse_args()
    parts = main_parts(args.dump or options.default_dump())
    if args.command == "check":
        rows = helpers(ledger.load())
        found = check(parts, rows)
        print("\n".join(found) or f"{len(rows)} helpers do what their names say")
        sys.exit(1 if found else 0)
    PARTNERS.update({row.name: (row.key[1], int(row.kind == "thumb")) for row in helpers(ledger.load())})
    for line in args.file.read_text().split("\n"):
        if not line.strip():
            continue
        address, mode = line.split()[:2]
        cpu = CPU(parts)        # code that sets up the MMU, say, leaves the CPU unlike the phone's
        matches = [spec for spec in SPECS if behaves(cpu, int(address, 16), int(mode.lower().startswith("t")), spec) is None]
        if matches:
            print(address, mode, " ".join(matches), flush=True)


if __name__ == "__main__":
    main()
