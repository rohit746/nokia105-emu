"""What Ghidra's analysis leaves undefined in the firmware, and the functions
in it that something shows to be code. tools/tracks.py builds with them.

A function in a gap needs a reason (docs/HARDWARE.md, "Code in the gaps"):
  veneer    an ARM `ldr pc, [pc, #-4]` that nobody called (where it jumps to is
            then a call of it)
  table     a pointer to it next to another pointer to code in its mode, at the
            same stride
  prologue  it pushes lr, calls known functions only, and no instruction
            right before it goes on into it
  pointer   it pushes lr, and a word somewhere points to it
  whole     it starts right after the end of a function known, in its mode,
            calls known functions only, and is all of what it spans
For each, every instruction it reaches decodes in its mode, lies all in the
gap and outside the copied images, ends in a return or in a function known,
lands on no data and on no instruction of another mode or in the middle of
one, on no byte that the runs of tests/regress.py read as data, runs into no
code that ran (but may jump to it), loads no instruction relative to pc (nor
one of another found with it), and every direct call goes to a known function.
A word below 0x10000 is no pointer. A function that another one's flow reaches
is part of that one and not a function; what is left has to hold again.
"""
import bisect
import calendar
import collections
import ctypes
import math
import struct
import sys
import unicodedata
from pathlib import Path
from typing import NamedTuple

import capstone
from capstone import arm as A

sys.path.insert(0, str(Path(__file__).resolve().parent))
import segments  # noqa: E402

CODE = "ps", "kern", "kern_data", "user"   # the segments with code of the main program
VENEER = 0xe51ff004             # ldr pc, [pc, #-4]
STRIDES = range(4, 36, 4)       # how far apart the pointers of a table can be
NUMBERS = 0x10000               # a word below is as likely a number as a pointer
FLOW_LIMIT = 0x4000             # instructions of one function at most


class Listing(NamedTuple):
    """What Ghidra has: instruction -> (size, 1 for Thumb), data -> size, the
    functions, the instructions in none, undefined address -> where
    something refers to it from, and whether that reads it, the undefined
    addresses a function's flow goes to, and the defined data addresses that
    nothing in the project refers to."""
    code: dict
    data: dict
    functions: set
    loose: set = frozenset()
    refs: dict = {}
    flows: set = frozenset()
    unreferenced_data: frozenset = frozenset()


def parse(text):
    """The listing tools/ghidra/Grow.java writes (text or GRW1/GRW2 binary)."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        return parse_bin(text)
    code, data, functions, loose, refs, flows, unref = {}, {}, set(), set(), collections.defaultdict(list), set(), set()
    _int = int
    for line in text.splitlines():
        f = line.split("\t")
        what = f[0]
        if what == "code":
            addr = _int(f[1], 16)
            code[addr] = _int(f[2]), _int(f[3])
            if len(f) > 4 and f[4] == "0":
                loose.add(addr)
        elif what == "data":
            addr = _int(f[1], 16)
            data[addr] = _int(f[2])
            if len(f) > 3 and f[3] == "0":
                unref.add(addr)
        elif what == "function":
            functions.add(_int(f[1], 16))
        elif what == "ref":
            refs[_int(f[1], 16)].append((_int(f[2], 16), f[3] == "1"))
        elif what == "flow":
            flows.add(_int(f[1], 16))
    return Listing(code, data, functions, loose, dict(refs), flows, frozenset(unref))


def parse_bin(raw):
    """The GRW1/GRW2 binary listing tools/ghidra/Grow.java writes with 'bin'."""
    mv = memoryview(raw)
    magic = mv[:4]
    if magic not in (b"GRW1", b"GRW2"):
        return parse(bytes(mv).decode())
    n_code, n_data, n_fn, n_flow, n_ref = struct.unpack_from("<5I", mv, 4)
    off = 24
    code, loose = {}, set()
    end = off + 8 * n_code
    for addr, size, thumb, owned in struct.iter_unpack("<IBBBx", mv[off:end]):
        code[addr] = size, thumb
        if not owned:
            loose.add(addr)
    off = end
    unref = set()
    if magic == b"GRW2":
        end = off + 12 * n_data
        data = {}
        for addr, size, has_ref in struct.iter_unpack("<IIB3x", mv[off:end]):
            data[addr] = size
            if not has_ref:
                unref.add(addr)
    else:
        end = off + 8 * n_data
        data = dict(struct.iter_unpack("<II", mv[off:end]))
    off = end
    end = off + 4 * n_fn
    functions = set(struct.unpack_from(f"<{n_fn}I", mv, off)) if n_fn else set()
    off = end
    end = off + 4 * n_flow
    flows = set(struct.unpack_from(f"<{n_flow}I", mv, off)) if n_flow else set()
    off = end
    end = off + 12 * n_ref
    refs = collections.defaultdict(list)
    for to, from_, reads in struct.iter_unpack("<IIB3x", mv[off:end]):
        refs[to].append((from_, bool(reads)))
    return Listing(code, data, functions, loose, dict(refs), flows, frozenset(unref))


class Units:
    """Which defined thing, if any, holds an address."""

    def __init__(self, units):
        self.starts = sorted(units)
        self.units = units
        self.ends = [a + (s[0] if isinstance(s, tuple) else s) for a, s in ((a, units[a]) for a in self.starts)]

    def at(self, address):
        """The start of the unit that holds address, or None."""
        i = bisect.bisect(self.starts, address) - 1
        if i >= 0 and address < self.ends[i]:
            return self.starts[i]
        return None

    def overlapping(self, start, end, skip=None):
        """Starts of every unit (other than skip) overlapping [start, end)."""
        starts, ends = self.starts, self.ends
        n = len(starts)
        i = bisect.bisect(starts, start) - 1
        if i < 0:
            i = 0
        found = []
        while i < n and starts[i] < end:
            if ends[i] > start and starts[i] != skip:
                found.append(starts[i])
            i += 1
        return found

    def overlaps(self, start, end, skip=None):
        """Whether any unit (other than the one starting at skip) overlaps [start, end)."""
        starts, ends = self.starts, self.ends
        n = len(starts)
        i = bisect.bisect(starts, start) - 1
        if i < 0:
            i = 0
        while i < n and starts[i] < end:
            if ends[i] > start and starts[i] != skip:
                return True
            i += 1
        return False


def gaps(parts, listing, names=CODE):
    """(start, end) of the bytes neither code nor data, in the segments named."""
    defined = []
    for start, size in listing.code.items():
        defined.append((start, start + size[0]))
    for start, size in listing.data.items():
        defined.append((start, start + size))
    defined.sort()
    found = []
    for s in parts:
        if s.name not in names:
            continue
        end = s.address + len(s.data)
        at = s.address
        i = bisect.bisect(defined, (at, at)) - 1
        i = max(i, 0)
        while at < end:
            while i < len(defined) and defined[i][1] <= at:
                i += 1
            if i < len(defined) and defined[i][0] <= at:
                at = defined[i][1]
                continue
            stop = min(defined[i][0], end) if i < len(defined) else end
            found.append((at, stop))
            at = stop
    return found


_MISSING = object()


class _Shift:
    __slots__ = ("type", "value")

    def __init__(self, t, v):
        self.type, self.value = t, v


_NO_SHIFT = _Shift(0, 0)


class _Mem:
    __slots__ = ("base", "index", "disp", "lshift")

    def __init__(self, b, i, d, l):
        self.base, self.index, self.disp, self.lshift = b, i, d, l


class _Op:
    __slots__ = ("type", "access", "subtracted", "reg", "imm", "mem", "shift")

    def __init__(self, t, acc, sub, reg, imm, mem, sh):
        self.type, self.access, self.subtracted = t, acc, sub
        self.reg, self.imm, self.mem, self.shift = reg, imm, mem, sh


class _Insn:
    __slots__ = ("id", "address", "size", "mnemonic", "cc", "update_flags", "writeback",
                 "operands", "_regs", "_writes_pc", "_is_newer", "_image", "_thumb")

    def __init__(self, iid, addr, size, mnem, cc, uf, wb, ops, regs, wpc, is_newer, image=None, thumb=0):
        self.id, self.address, self.size, self.mnemonic = iid, addr, size, mnem
        self.cc, self.update_flags, self.writeback = cc, uf, wb
        self.operands, self._regs, self._writes_pc = ops, regs, wpc
        self._is_newer, self._image, self._thumb = is_newer, image, thumb

    def regs_access(self):
        if self._regs is _MISSING:
            self._regs = self._image._compute_regs(self.address, self._thumb)
        if self._regs is None:
            raise capstone.CsError(1)
        return self._regs


def _bind_capstone():
    """Direct ctypes bindings to libcapstone's cs_disasm_iter / cs_regs_access,
    avoiding per-instruction cs_malloc/cs_free and full cs_detail copy_ctypes."""
    try:
        cs_lib = capstone._cs
        cs_insn_t = capstone._cs_insn
        cs_malloc = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_size_t)(
            ctypes.cast(cs_lib.cs_malloc, ctypes.c_void_p).value)
        cs_free = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)(
            ctypes.cast(cs_lib.cs_free, ctypes.c_void_p).value)
        cs_disasm_iter = ctypes.CFUNCTYPE(
            ctypes.c_bool, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_uint64), ctypes.c_void_p
        )(ctypes.cast(cs_lib.cs_disasm_iter, ctypes.c_void_p).value)
        cs_regs_access = ctypes.CFUNCTYPE(
            ctypes.c_int, ctypes.c_size_t, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8)
        )(ctypes.cast(cs_lib.cs_regs_access, ctypes.c_void_p).value)
        return cs_insn_t, cs_malloc, cs_free, cs_disasm_iter, cs_regs_access
    except Exception:
        return None


_FAST_CS = _bind_capstone()


class Image:
    """The bytes of some segments, and their instructions."""

    def __init__(self, parts):
        self.parts = sorted(parts, key=lambda s: s.address)
        self.starts = [s.address for s in self.parts]
        self.decoders = {}
        self._decoded = {}
        self._words_cache = {}
        self._iter_insns = {}
        for thumb, mode in ((1, capstone.CS_MODE_THUMB), (0, capstone.CS_MODE_ARM)):
            cs = capstone.Cs(capstone.CS_ARCH_ARM, mode)
            cs.detail = True
            self.decoders[thumb] = cs
        if _FAST_CS is not None:
            cs_insn_t, cs_malloc, _, _, _ = _FAST_CS
            self._bufs = {s.address: (ctypes.c_char * len(s.data)).from_buffer_copy(s.data)
                          for s in self.parts if s.flags & segments.PF_X}
            self._ptrs = {a: ctypes.addressof(b) for a, b in self._bufs.items()}
            self._raw_insns = {}
            self._raw_objs = {}
            self._raw_arms = {}
            for thumb, cs in self.decoders.items():
                ptr = cs_malloc(cs.csh)
                self._iter_insns[thumb] = ptr
                raw_ptr = ctypes.cast(ptr, ctypes.POINTER(cs_insn_t))
                self._raw_insns[thumb] = raw_ptr
                raw_obj = raw_ptr.contents
                self._raw_objs[thumb] = raw_obj
                self._raw_arms[thumb] = raw_obj.detail.contents.arch.arm
            self._code_ptr = ctypes.c_void_p()
            self._size_t = ctypes.c_size_t()
            self._addr_c = ctypes.c_uint64()
            self._code_ptr_ref = ctypes.byref(self._code_ptr)
            self._size_t_ref = ctypes.byref(self._size_t)
            self._addr_c_ref = ctypes.byref(self._addr_c)
            self._rr = (ctypes.c_uint16 * 64)()
            self._rw = (ctypes.c_uint16 * 64)()
            self._rrc = ctypes.c_uint8()
            self._rwc = ctypes.c_uint8()
            self._rrc_ref = ctypes.byref(self._rrc)
            self._rwc_ref = ctypes.byref(self._rwc)
            self._rr_ptr = ctypes.addressof(self._rr)
            self._rw_ptr = ctypes.addressof(self._rw)

    def __del__(self):
        if _FAST_CS is not None:
            cs_free = _FAST_CS[2]
            for ptr in getattr(self, "_iter_insns", {}).values():
                if ptr:
                    cs_free(ptr, 1)

    def segment(self, address):
        i = bisect.bisect(self.starts, address) - 1
        if i >= 0 and address < self.parts[i].address + len(self.parts[i].data):
            return self.parts[i]
        return None

    def read(self, address, size):
        s = self.segment(address)
        if s is None:
            return b""
        return s.data[address - s.address:][:size]

    def word(self, address):
        data = self.read(address, 4)
        return struct.unpack("<I", data)[0] if len(data) == 4 else None

    def _compute_regs(self, address, thumb):
        s = self.segment(address)
        if s is None or _FAST_CS is None:
            return None
        off = address - s.address
        data_len = min(4, len(s.data) - off)
        _, _, _, cs_disasm_iter, cs_regs_access = _FAST_CS
        self._code_ptr.value = self._ptrs[s.address] + off
        self._size_t.value = data_len
        self._addr_c.value = address
        csh = self.decoders[thumb].csh
        ip = self._iter_insns[thumb]
        if not cs_disasm_iter(csh, self._code_ptr_ref, self._size_t_ref, self._addr_c_ref, ip):
            return None
        st = cs_regs_access(csh, ip, self._rr_ptr, self._rrc_ref, self._rw_ptr, self._rwc_ref)
        return (tuple(self._rr[:self._rrc.value]), tuple(self._rw[:self._rwc.value])) if st == capstone.CS_ERR_OK else None

    def decode(self, address, thumb, need_regs=True):
        """The instruction there, or None."""
        key = (address, thumb)
        ins = self._decoded.get(key, _MISSING)
        if ins is not _MISSING:
            return ins
        s = self.segment(address)
        if s is None or not s.flags & segments.PF_X:
            ins = None
        else:
            off = address - s.address
            data = s.data[off:off + 4]
            if not armv5(data, thumb):
                ins = None
            elif _FAST_CS is not None:
                _, _, _, cs_disasm_iter, cs_regs_access = _FAST_CS
                self._code_ptr.value = self._ptrs[s.address] + off
                self._size_t.value = len(data)
                self._addr_c.value = address
                csh = self.decoders[thumb].csh
                ip = self._iter_insns[thumb]
                if cs_disasm_iter(csh, self._code_ptr_ref, self._size_t_ref, self._addr_c_ref, ip):
                    raw = self._raw_objs[thumb]
                    arm = self._raw_arms[thumb]
                    ops = []
                    wpc = False
                    raw_ops = arm.operands
                    for i in range(arm.op_count):
                        o = raw_ops[i]
                        ot = o.type
                        sh = _NO_SHIFT if (o.shift.type == 0 and o.shift.value == 0) else _Shift(o.shift.type, o.shift.value)
                        if ot == A.ARM_OP_REG:
                            r = o.value.reg
                            if r == A.ARM_REG_PC and o.access & capstone.CS_AC_WRITE:
                                wpc = True
                            ops.append(_Op(ot, o.access, o.subtracted, r, 0, None, sh))
                        elif ot == A.ARM_OP_IMM:
                            ops.append(_Op(ot, o.access, o.subtracted, 0, o.value.imm, None, sh))
                        elif ot == A.ARM_OP_MEM:
                            m = o.value.mem
                            ops.append(_Op(ot, o.access, o.subtracted, 0, 0, _Mem(m.base, m.index, m.disp, m.lshift), sh))
                        else:
                            ops.append(_Op(ot, o.access, o.subtracted, 0, 0, None, sh))
                    if need_regs:
                        st = cs_regs_access(csh, ip, self._rr_ptr, self._rrc_ref, self._rw_ptr, self._rwc_ref)
                        regs = (tuple(self._rr[:self._rrc.value]), tuple(self._rw[:self._rwc.value])) if st == capstone.CS_ERR_OK else None
                    else:
                        regs = _MISSING
                    mnem = raw.mnemonic.decode("ascii")
                    ins = _Insn(raw.id, raw.address, raw.size, mnem,
                                arm.cc, arm.update_flags, arm.writeback, tuple(ops), regs, wpc,
                                mnem.split(".")[0] in NEWER, self, thumb)
                else:
                    ins = None
            else:
                ins = next(self.decoders[thumb].disasm(data, address, 1), None)
        self._decoded[key] = ins
        return ins


# what the ARM926EJ-S doesn't have, though capstone decodes it: Thumb-2 and the
# instructions that came with ARMv6 and later
NEWER = {"movw", "movt", "ldrex", "ldrexb", "ldrexh", "ldrexd", "strex", "strexb", "strexh", "strexd", "clrex",
         "rev", "rev16", "revsh", "rbit", "sxtb", "sxth", "uxtb", "uxth", "sxtab", "sxtah", "uxtab", "uxtah",
         "sxtb16", "uxtb16", "ubfx", "sbfx", "bfi", "bfc", "dmb", "dsb", "isb", "sev", "wfe", "wfi", "yield", "nop",
         "cps", "cpsie", "cpsid", "setend", "srsda", "srsdb", "srsia", "srsib", "rfeda", "rfedb", "rfeia", "rfeib",
         "pkhbt", "pkhtb", "sel", "ssat", "usat", "ssat16", "usat16", "mls", "umaal", "udiv", "sdiv"}


def armv5(data, thumb):
    """Whether the bytes begin with an instruction of the ARM926EJ-S (ARMv5TE)."""
    if len(data) < (2 if thumb else 4):
        return False
    if not thumb:
        word = struct.unpack_from("<I", data)[0]
        return word >> 28 != 0xf or word >> 25 == 0x7d         # blx to an address is the only unconditional one
    half = struct.unpack_from("<H", data)[0]
    if half >> 11 == 0b11110:           # the first half of bl or blx, and its second
        if len(data) < 4:
            return False
        second = struct.unpack_from("<H", data, 2)[0]
        return second >> 11 == 0b11111 or (second >> 11 == 0b11101 and not second & 1)
    if half >> 11 in (0b11101, 0b11111) or half >> 8 == 0xde:      # a second half alone, undefined
        return False
    if half >> 12 == 0xb and half >> 8 not in (0xb0, 0xb4, 0xb5, 0xbc, 0xbd, 0xbe):    # cbz, it, rev, cps, ...
        return False
    if half >> 8 == 0x47:               # bx, blx: the low bits are zero
        return not half & 7 and half != 0x47f8
    if half >> 10 == 0b010001 and half >> 8 != 0x47 and not half & 0xc0:     # add, cmp, mov of two low registers
        return False
    return True


class Flow(NamedTuple):
    ok: bool
    instructions: dict      # address -> size
    calls: set              # (target, 1 for Thumb)
    why: str
    literals: list = []     # (address, size) of what it loads relative to pc
    joins: list = []        # where it goes into code of a function known
    cleared: list = []      # (address, size) of unreferenced data / loose code covered


def writes_pc(ins):
    wpc = getattr(ins, "_writes_pc", None)
    if wpc is not None:
        return wpc
    return any(op.type == A.ARM_OP_REG and op.reg == A.ARM_REG_PC and op.access & capstone.CS_AC_WRITE
               for op in ins.operands)


def shared_epilogue(image, listing, address, thumb, code, ran, limit=16):
    """Whether address, which ran, is a shared epilogue that a function in a
    gap may fall into: it is owned code of a known function (not a function
    start), nothing in the listing or runs falls into it, and from there it
    only adjusts sp or branches unconditionally through owned code straight to
    a return."""
    if address in listing.functions or address in listing.loose:
        return False
    if code.at(address) != address or listing.code[address][1] != thumb:
        return False
    if code.at(address - 1) is not None or (ran is not None and ran.at(address - 1) is not None):
        return False
    at, seen = address, set()
    for _ in range(limit):
        if at in seen or at not in listing.code or at in listing.loose or listing.code[at][1] != thumb:
            return False
        seen.add(at)
        ins = image.decode(at, thumb, need_regs=False)
        if ins is None or ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
            return False
        if _is_return(ins):
            return True
        if ins.id == A.ARM_INS_B:
            at = ins.operands[0].imm
        elif (ins.id == A.ARM_INS_ADD and ins.operands and ins.operands[0].type == A.ARM_OP_REG
              and ins.operands[0].reg == A.ARM_REG_SP and ins.operands[-1].type == A.ARM_OP_IMM):
            at += ins.size
        else:
            return False
    return False


def pushed_entry(image, listing, address, thumb, code):
    """Whether address in owned code (not a function start) starts a separate
    function that another jumped to: it pushes lr and no instruction right
    before it in the listing falls through into it."""
    if address in listing.functions or address in listing.loose:
        return False
    if code.at(address) != address or listing.code[address][1] != thumb or not pushes_lr(image, address, thumb):
        return False
    prev = code.at(address - 1)
    if prev is None:
        return True
    ins = image.decode(prev, listing.code[prev][1], need_regs=False)
    return ins is not None and ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID) and (
        ins.id in (A.ARM_INS_B, A.ARM_INS_BX) or writes_pc(ins))


def flow(image, listing, entry, thumb, helpers=frozenset(), code=None, data=None, read=frozenset(), switches=None,
         ran=None, avoid=None, noreturn=frozenset(), clearable=None, far_jumps=frozenset()):
    """Every instruction a function that starts there reaches, and what it
    calls. A call of one of the helpers jumps by the table behind it and
    doesn't come back: switches has site -> (table, its size, the cases), as
    tools/tracks.py finds them, and a call of a helper elsewhere ends the
    search. read: the bytes that are read as data; ran: Units of the code
    that ran; avoid: Units of where no code is looked for; noreturn: functions
    whose unconditional calls don't come back; clearable: Units of unreferenced
    data that a sound flow may clear; far_jumps: labels that a Thumb bl jumps
    to inside the same function."""
    switches = switches or {}
    code = code or Units(listing.code)
    data = data or Units(listing.data)
    if not thumb and image.word(entry) == VENEER:     # it goes where the word behind it says
        target = image.word(entry + 4)
        if read.intersection(range(entry, entry + 8)):
            return Flow(False, {}, set(), f"read as data at {entry:#010x}")
        if avoid is not None and avoid.overlaps(entry, entry + 8):
            return Flow(False, {}, set(), f"overlaps what is defined, or a copied image, at {entry:#010x}")
        cleared = set()
        for c in code.overlapping(entry, entry + 8):
            if c == entry and c in listing.loose and listing.code[c] == (4, 0):
                continue
            if c >= entry + 4 and c in listing.loose and (ran is None or not ran.overlaps(c, c + listing.code[c][0])):
                cleared.add((c, listing.code[c][0]))
                continue
            return Flow(False, {}, set(), f"overlaps what is defined, or a copied image, at {entry:#010x}")
        for d in data.overlapping(entry, entry + 4):
            if clearable is not None and clearable.at(d) == d:
                cleared.add((d, listing.data[d]))
                continue
            return Flow(False, {}, set(), f"overlaps what is defined, or a copied image, at {entry:#010x}")
        return Flow(target is not None, {entry: 4}, {(target & ~1, target & 1)} if target else set(), "", [(entry + 4, 4)],
                    [], sorted(cleared))
    seen, calls, todo, literals, joins, cleared = {}, set(), [(entry, False)], [], [], set()
    while todo:
        address, falls = todo.pop()
        if falls and ran is not None and ran.at(address) is not None:
            if not shared_epilogue(image, listing, address, thumb, code, ran):
                return Flow(False, seen, calls, f"runs into code that ran at {address:#010x}")
        if address in seen:
            continue
        held = code.at(address)
        same_loose = False
        if held is not None:
            if falls and address in listing.functions:
                return Flow(False, seen, calls, f"runs into the function at {address:#010x}")
            if held != address or listing.code[held][1] != thumb:
                if held in listing.loose and (ran is None or not ran.overlaps(held, held + listing.code[held][0])):
                    cleared.add((held, listing.code[held][0]))
                else:
                    return Flow(False, seen, calls, f"lands in an instruction at {address:#010x}")
            elif address not in listing.loose:
                joins.append(address)
                continue            # it joins a function known; code in none is its own
            else:
                same_loose = True
        elif data.at(address) is not None:
            d = data.at(address)
            if clearable is not None and clearable.at(address) == d:
                cleared.add((d, listing.data[d]))
            else:
                return Flow(False, seen, calls, f"lands in data at {address:#010x}")
        ins = image.decode(address, thumb, need_regs=False)
        if ins is None or (getattr(ins, "_is_newer", None) if getattr(ins, "_is_newer", None) is not None else ins.mnemonic.split(".")[0] in NEWER) or (thumb and ins.size == 4 and ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX)):
            return Flow(False, seen, calls, f"no instruction at {address:#010x}")
        sz = ins.size
        if read and (address in read or address + 1 in read or (sz == 4 and (address + 2 in read or address + 3 in read))):
            return Flow(False, seen, calls, f"read as data at {address:#010x}")
        end_addr = address + sz
        if avoid is not None and avoid.overlaps(address, end_addr):
            return Flow(False, seen, calls, f"overlaps what is defined, or a copied image, at {address:#010x}")
        skip = held if same_loose else None
        if code.overlaps(address, end_addr, skip=skip):
            for c in code.overlapping(address, end_addr, skip=skip):
                if c in listing.loose and (ran is None or not ran.overlaps(c, c + listing.code[c][0])):
                    cleared.add((c, listing.code[c][0]))
                else:
                    return Flow(False, seen, calls, f"overlaps what is defined, or a copied image, at {address:#010x}")
        if data.overlaps(address, end_addr):
            for d in data.overlapping(address, end_addr):
                if clearable is not None and clearable.at(d) == d:
                    cleared.add((d, listing.data[d]))
                else:
                    return Flow(False, seen, calls, f"overlaps what is defined, or a copied image, at {address:#010x}")
        seen[address] = ins.size
        literal = loads_literal(ins, thumb)
        if literal:
            literals.append((address, *literal))
        if len(seen) > FLOW_LIMIT:
            return Flow(False, seen, calls, "too long")
        after = address + ins.size
        conditional = ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
        if ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
            target = ins.operands[0]
            if target.type == A.ARM_OP_IMM:
                to_thumb = thumb if ins.id == A.ARM_INS_BL else 1 - thumb
                if ins.id == A.ARM_INS_BL and thumb and target.imm in far_jumps:
                    todo.append((target.imm, False))
                    if conditional:
                        todo.append((after, True))
                    continue
                if target.imm in helpers:
                    if address not in switches:
                        return Flow(False, seen, calls, f"a switch with no table at {address:#010x}")
                    table, size, cases = switches[address]
                    literals.append((address, table, size))     # the table is data
                    todo += [(case, False) for case in cases]
                    continue
                calls.add((target.imm, to_thumb))
                if not conditional and target.imm in noreturn:
                    continue
            todo.append((after, True))
        elif ins.id == A.ARM_INS_B:
            todo.append((ins.operands[0].imm, False))
            if conditional:
                todo.append((after, True))
        elif ins.id == A.ARM_INS_BX or (ins.id in (A.ARM_INS_POP, A.ARM_INS_LDM) and writes_pc(ins)):
            if conditional:         # a return, or a jump where a register says
                todo.append((after, True))
        elif writes_pc(ins) or (ins.operands and ins.operands[0].type == A.ARM_OP_REG and ins.operands[0].reg == A.ARM_REG_PC
                                and ins.id not in (A.ARM_INS_CMP, A.ARM_INS_CMN, A.ARM_INS_TST, A.ARM_INS_TEQ)):
            if address in switches:
                table, size, cases = switches[address]
                literals.append((address, table, size))
                todo += [(case, False) for case in cases]
                continue
            return Flow(False, seen, calls, f"jumps where it computes at {address:#010x}")
        else:
            todo.append((after, True))
    mine = Units(seen)
    for address, at, size in literals:     # what it loads is data, not its code or other code
        if image.segment(at) is None or any(mine.at(b) is not None or code.at(b) is not None
                                            for b in range(at, at + size)):
            return Flow(False, seen, calls, f"loads code as data at {address:#010x}")
    return Flow(True, seen, calls, "", [(at, size) for _, at, size in literals], joins, sorted(cleared))


SIZES = {"ldr": 4, "ldrh": 2, "ldrsh": 2, "ldrb": 1, "ldrsb": 1, "ldrd": 8}
_LIT_IDS = {A.ARM_INS_LDR: 4, A.ARM_INS_LDRH: 2, A.ARM_INS_LDRSH: 2,
            A.ARM_INS_LDRB: 1, A.ARM_INS_LDRSB: 1, A.ARM_INS_LDRD: 8}


def loads_literal(ins, thumb):
    """(address, size) that a load relative to pc reads, or None."""
    size = _LIT_IDS.get(ins.id)
    if size is None:
        return None
    for op in ins.operands:
        if op.type == A.ARM_OP_MEM and op.mem.base == A.ARM_REG_PC and op.mem.index == 0:
            base = (ins.address + 4) & ~3 if thumb else ins.address + 8
            return base + op.mem.disp, size
    return None


def without(gap, avoid):
    """The pieces of a gap outside some ranges."""
    pieces = [gap]
    for x, y in avoid:
        pieces = [part for a, b in pieces for part in ((a, min(b, x)), (max(a, y), b)) if part[0] < part[1]]
    return pieces


def read_as_data(reads, blocks):
    """The bytes of a program that the runs read by instructions that read
    nothing of it that ran: one that copies or checks code is no evidence.
    reads: (program, instruction, address, size); blocks: the program's
    (address, thumb, size, called)."""
    return {byte for address, size in data_reads(reads, blocks) for byte in range(address, address + size)}


def data_reads(reads, blocks):
    """(address, size) of what read_as_data() has, as it is read."""
    ran = merged((address, address + size) for address, _, size, _ in blocks)
    starts = [a for a, _ in ran]

    def executed(address):
        i = bisect.bisect(starts, address) - 1
        return i >= 0 and address < ran[i][1]
    readers = collections.defaultdict(list)
    for who, pc, address, size in reads:
        readers[who, pc].append((address, size))
    found = set()
    for places in readers.values():
        if not any(executed(byte) for address, size in places for byte in range(address, address + size)):
            found.update(places)
    return found


LOADS = {A.ARM_INS_LDR: A.ARM_INS_STR, A.ARM_INS_LDRB: A.ARM_INS_STRB, A.ARM_INS_LDRH: A.ARM_INS_STRH}


def copy_load(image, address, thumb):
    """Whether the instruction there loads what the next one stores
    elsewhere, as a copy does, on the same condition: ldm rA!, {list} then
    stm rB!, {the same list}, or ldr rX, [rA], #n then str rX, [rB], #n of
    the same size."""
    ins = image.decode(address, thumb)
    after = ins and image.decode(address + ins.size, thumb)
    if not ins or not after or ins.cc != after.cc or writes_pc(ins):
        return False
    if ins.id == A.ARM_INS_LDM and after.id == A.ARM_INS_STM:
        return (ins.writeback and after.writeback and ins.operands[0].reg != after.operands[0].reg and
                [op.reg for op in ins.operands[1:]] == [op.reg for op in after.operands[1:]])
    if LOADS.get(ins.id) == after.id and len(ins.operands) == len(after.operands) == 3:
        (rx, at, step), (ry, to, by) = ins.operands, after.operands
        return (rx.reg == ry.reg and at.type == to.type == A.ARM_OP_MEM and at.mem.base != to.mem.base and
                step.type == by.type == A.ARM_OP_IMM and step.imm and
                (-step.imm if step.subtracted else step.imm) == (-by.imm if by.subtracted else by.imm))
    return False


LOAD_MANY = {A.ARM_INS_LDM, A.ARM_INS_LDMDA, A.ARM_INS_LDMDB, A.ARM_INS_LDMIB, A.ARM_INS_POP}


def reads_memory(ins):
    """Whether an instruction reads memory: a load of many registers, or one
    with an operand in memory that it reads (ldr and its kinds, swp, ldc)."""
    return ins.id in LOAD_MANY or any(op.type == A.ARM_OP_MEM and op.access & capstone.CS_AC_READ for op in ins.operands)


def copy_reads(image, reads, blocks):
    """(address, size) of what the runs read by copies: from where a read
    says it was made to the end of the block that ran there, every load is
    a copy_load() (a read notes where the emulator last knew pc, which can
    be before the load in its block). reads
    as coverage.runs() has them; blocks: the main program's that ran,
    (address, thumb, size, called)."""
    ran = sorted((address, address + size, thumb) for address, thumb, size, _ in blocks)
    starts = [a for a, _, _ in ran]
    copies, found = {}, set()

    def copy(pc):
        i = bisect.bisect(starts, pc) - 1
        while i >= 0 and not ran[i][0] <= pc < ran[i][1]:
            i -= 1
        if i < 0:
            return False
        at, end, thumb = pc, ran[i][1], ran[i][2]
        loads = 0
        while at < end:
            ins = image.decode(at, thumb)
            if ins is None:
                return False
            if reads_memory(ins):
                if not copy_load(image, at, thumb):
                    return False
                loads += 1
            at += ins.size
        return loads > 0
    for _, pc, address, size in reads:
        if pc not in copies:
            copies[pc] = copy(pc)
        if copies[pc]:
            found.add((address, size))
    return sorted(found)


def merged(ranges):
    """Overlapping or touching (start, end) as one."""
    found = []
    for a, b in sorted(ranges):
        if found and a <= found[-1][1]:
            found[-1] = found[-1][0], max(found[-1][1], b)
        else:
            found.append((a, b))
    return found


def pushes_lr(image, address, thumb):
    if thumb:
        data = image.read(address, 2)
        return len(data) == 2 and data[1] == 0xb5
    word = image.word(address)
    return word is not None and word & 0xffff4000 == 0xe92d4000


def starts_text(image, address):
    """Whether four printable characters or more and a zero begin there: a
    pointer to them is one to a string, not to code."""
    data = image.read(address, 64)
    end = data.find(0)
    return end >= 4 and all(32 <= c < 127 or c in (9, 10, 13) for c in data[:end])


class Finder:
    """The functions in the gaps (and loose code), and why each is one."""

    def __init__(self, parts, listing, helpers=frozenset(), avoid=(), sources=None, read=frozenset(), switches=None,
                 ran=(), image=None, noreturn=frozenset(), protected=(), far_jumps=frozenset()):
        """avoid: (start, end) where no code is looked for. sources: the
        segments whose words can be pointers (all but resources). read: the
        bytes read as data (read_as_data()). helpers, switches, noreturn,
        far_jumps: as flow() has them. ran: (address, size) of the blocks that
        ran. protected: (start, end) of explicit data never to clear."""
        self.image = image if image is not None else Image(parts)
        self.ran = Units({a: b - a for a, b in merged((a, a + n) for a, n in ran)})
        self.avoid = Units({a: b - a for a, b in merged(avoid)})
        self.protected = Units({a: b - a for a, b in merged(protected)})
        self.switches = switches or {}
        self.read = frozenset(read)
        self.listing = listing
        self.helpers = frozenset(helpers)
        self.noreturn = frozenset(noreturn)
        self.far_jumps = frozenset(far_jumps)
        self.code, self.data = Units(listing.code), Units(listing.data)
        clearable = {}
        for addr in listing.unreferenced_data:
            size = listing.data.get(addr)
            if size is None or self.avoid.overlaps(addr, addr + size) or self.protected.overlaps(addr, addr + size):
                continue
            if self.read and self.read.intersection(range(addr, addr + size)):
                continue
            clearable[addr] = size
        self.clearable = Units(clearable) if clearable else None
        self.cleared = []
        self.gaps = [piece for gap in gaps(parts, listing) for piece in without(gap, avoid)]
        self.gap_starts = [a for a, _ in self.gaps]
        self.sources = [s for s in parts if sources is None or s.name in sources]
        self.words = collections.defaultdict(list)     # value -> where it is, outside code
        code_starts = self.code.starts
        code_ends = self.code.ends
        n_code = len(code_starts)
        words = self.words
        unpack_from = struct.unpack_from
        for s in self.sources:
            base = s.address
            data = s.data
            seg_end = base + len(data)
            ci = max(bisect.bisect(code_starts, base) - 1, 0)
            at = base
            while at < seg_end:
                while ci < n_code and code_ends[ci] <= at:
                    ci += 1
                if ci < n_code and code_starts[ci] <= at:
                    at = code_ends[ci]
                    continue
                stop = min(code_starts[ci], seg_end) if ci < n_code else seg_end
                aligned = at + ((base - at) & 3)
                n_words = (stop - aligned) // 4
                if n_words > 0:
                    off = aligned - base
                    if n_words == 1:
                        value = unpack_from("<I", data, off)[0]
                        if value >= NUMBERS:
                            words[value].append(aligned)
                    else:
                        for i, value in enumerate(unpack_from(f"<{n_words}I", data, off)):
                            if value >= NUMBERS:
                                words[value].append(aligned + 4 * i)
                # also check any word starting at aligned + 4*n_words that straddles into code
                # (original code checked every 4-byte aligned offset `at` where code.at(at) is None)
                rem = aligned + 4 * n_words
                if rem < stop and rem + 4 <= seg_end:
                    value = unpack_from("<I", data, rem - base)[0]
                    if value >= NUMBERS:
                        words[value].append(rem)
                at = stop

    def in_gap(self, address):
        i = bisect.bisect(self.gap_starts, address) - 1
        return i >= 0 and address < self.gaps[i][1]

    def in_search(self, address):
        if self.in_gap(address):
            return True
        if address in self.listing.loose and self.avoid.at(address) is None:
            seg = self.image.segment(address)
            return seg is not None and seg.name in CODE
        return False

    def candidates(self):
        """(address, thumb) -> the evidence there is before checking the flow."""
        found = {}
        flows = frozenset(self.listing.flows)
        for start, end in self.gaps:
            last, after = self.code.at(start - 1), self.code.at(end)
            if start not in flows and last is not None and last not in self.listing.loose and self.ends(last) and \
                    (after is None or after in self.listing.loose or after in self.listing.functions):
                thumb = self.listing.code[last][1]      # right after the end of a function's code, in its mode,
                at = start + (-start & (1 if thumb else 3))     # and fewer than 4 zeros; not in the middle of one
                while at < min(end, start + 4) and not any(self.image.read(at, 2 if thumb else 4)):
                    at += 2 if thumb else 4
                if at < min(end, start + 4) and at not in flows:
                    found.setdefault((at, thumb), "start")
            buf = self.image.read(start, end - start)
            if not buf:
                continue
            off = start & 1
            n_half = (len(buf) - off) // 2
            if n_half > 0:
                base = start + off
                for i, half in enumerate(struct.unpack_from(f"<{n_half}H", buf, off)):
                    if half >> 8 == 0xb5:
                        found[base + 2 * i, 1] = "prologue"
            off = -start & 3
            n_word = (len(buf) - off) // 4
            if n_word > 0:
                base = start + off
                for i, word in enumerate(struct.unpack_from(f"<{n_word}I", buf, off)):
                    if word == VENEER:
                        found[base + 4 * i, 0] = "veneer"     # where it goes is called by it; flow() checks the word
                    elif word & 0xffff4000 == 0xe92d4000:
                        found[base + 4 * i, 0] = "prologue"
        for addr in sorted(self.listing.loose):
            if self.avoid.at(addr) is not None:
                continue
            seg = self.image.segment(addr)
            if seg is None or seg.name not in CODE:
                continue
            _, thumb = self.listing.code[addr]
            if not thumb and self.image.word(addr) == VENEER:
                found[addr, 0] = "veneer"
            elif pushes_lr(self.image, addr, thumb):
                found[addr, thumb] = "prologue"
        return found

    def ends(self, address):
        """Whether the instruction there ends a function: a branch that is
        always taken, bx, a pop or ldm of pc, or mov pc, lr. A jump that pc
        computes is none: what follows can be its cases."""
        ins = self.image.decode(address, self.listing.code[address][1])
        return ins is not None and ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID) and (
            ins.id in (A.ARM_INS_B, A.ARM_INS_BX) or ins.id in (A.ARM_INS_POP, A.ARM_INS_LDM) and writes_pc(ins) or
            ins.id == A.ARM_INS_MOV and writes_pc(ins) and ins.operands[1].type == A.ARM_OP_REG and
            ins.operands[1].reg == A.ARM_REG_LR)

    def pointed_to(self, address, thumb):
        return self.words.get(address | thumb, [])

    def in_table(self, places, known):
        """Whether one of the places of a pointer has another pointer to a known
        function (address, 1 for Thumb) at the same stride before or after it."""
        for at in places:
            for stride in STRIDES:
                for other in (at - stride, at + stride):
                    word = self.image.word(other)
                    if word is not None and word >= NUMBERS and (word & ~1, word & 1) in known and \
                            self.code.at(other) is None:
                        return True
        return False

    def after_code(self, address, thumb):
        """Whether what is right before it in the gap or loose code is an
        instruction that goes on into it: the function may start there, or before."""
        for size in (2, 4) if thumb else (4,):
            at = address - size
            if not (self.in_gap(at) or at in self.listing.loose) or self.image.read(at, size) == bytes(size):
                continue
            ins = self.image.decode(at, thumb)
            if ins is None or ins.size != size or ins.mnemonic.split(".")[0] in NEWER:
                continue
            unconditional = ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID)
            if not (unconditional and (ins.id in (A.ARM_INS_B, A.ARM_INS_BX) or writes_pc(ins))):
                return True
        return False

    def functions(self):
        """address -> (1 for Thumb, evidence) of the new functions."""
        candidates = self.candidates()
        for value, places in self.words.items():
            address, thumb = value & ~1, value & 1
            if (thumb or not address & 3) and (address, thumb) not in candidates and self.in_search(address) and \
                    self.image.segment(address).name in CODE:
                candidates[address, thumb] = "table"
        known = {(address, self.listing.code.get(address, (0, 0))[1]) for address in self.listing.functions}
        flows, todo = {}, sorted(candidates)
        while todo:                         # and what they call in the gaps or loose code
            c = todo.pop()
            flows[c] = f = flow(self.image, self.listing, *c, self.helpers, self.code, self.data, self.read, self.switches,
                                 self.ran, self.avoid, self.noreturn, self.clearable, self.far_jumps)
            for call in sorted(f.calls) if f.ok else ():
                if call not in known and call not in candidates:
                    if self.in_search(call[0]):
                        candidates[call] = "call"
                        todo.append(call)
                    elif pushed_entry(self.image, self.listing, *call, self.code):
                        candidates[call] = "pushed"
                        flows[call] = Flow(True, {}, set(), "")
        # those whose calls all go to known functions or to others of them
        sound = {c for c, f in flows.items() if f.ok}
        while True:
            unsound = {c for c in sound if any(call not in known and call not in sound for call in flows[c].calls)}
            if not unsound:
                break
            sound -= unsound
        accepted = {}
        pairs = set(known)
        called_by = collections.Counter()
        places_cache, after_cache = {}, {}
        for being_whole in (False, True):       # being whole counts only once all other evidence is in
            changed = True
            while changed:
                changed = False
                for c in sorted(sound):
                    address, thumb = c
                    if address in accepted:
                        continue
                    reasons = [r for r in self._reasons(c, candidates[c], flows, pairs, called_by, places_cache, after_cache)
                               if being_whole or r != "whole"]
                    if not reasons:
                        continue
                    accepted[address] = thumb, reasons[0]
                    pairs.add(c)
                    for call in flows[c].calls:
                        called_by[call] += 1
                    changed = True
        while True:                 # what still holds without those dropped
            accepted = self.alone(accepted, flows)
            pairs = known | {(a, t) for a, (t, _) in accepted.items()}
            called_by = collections.Counter(call for a, (t, _) in accepted.items() for call in flows[a, t].calls)
            held = {}
            for a, (t, was) in accepted.items():
                c = (a, t)
                was_known = c in known
                if not was_known:
                    pairs.discard(c)
                self_call = 1 if c in flows[c].calls else 0
                if self_call:
                    called_by[c] -= 1
                reasons = self._reasons(c, candidates[c], flows, pairs, called_by, places_cache, after_cache)
                if not was_known:
                    pairs.add(c)
                if self_call:
                    called_by[c] += 1
                if reasons and all(call in pairs for call in flows[c].calls):
                    held[a] = t, was if was in reasons else reasons[0]
            if held == accepted:
                self.cleared = sorted({item for a, (t, _) in accepted.items() for item in flows[a, t].cleared})
                return accepted
            accepted = held

    def _leaf_partitions(self, known):
        """Uncalled leaf functions that cleanly partition a gap between owned
        code (or its literal pool) and an owned function (or its literal pool)
        with every byte accounted for by sound flows in the surrounding mode."""
        flows_set = frozenset(self.listing.flows)
        accepted, cleared = {}, set()
        known = set(known)
        while True:
            added = False
            for start, end in self.gaps:
                if start in accepted or start in flows_set or not any(self.image.read(start, end - start)):
                    continue
                q = end
                while q < end + 64 and self.data.at(q) is not None:
                    d = self.data.at(q)
                    q = d + self.listing.data[d]
                cb = self.code.at(q)
                if cb is None or cb in self.listing.loose or cb not in self.listing.functions:
                    continue
                p = start
                while p > start - 64 and self.data.at(p - 1) is not None:
                    p = self.data.at(p - 1)
                ca = self.code.at(p - 1)
                if ca is None or ca in self.listing.loose:
                    continue
                if p == start and not self.ends(ca):
                    continue
                t1, t2 = self.listing.code[ca][1], self.listing.code[cb][1]
                modes = (t1,) if t1 == t2 else (t1, t2)
                for thumb in modes:
                    if (thumb == 0 and ((start & 3) or (end & 3))) or (thumb == 1 and ((start & 1) or (end & 1))):
                        continue
                    cur, part, part_clear, ok = start, [], set(), True
                    while cur < end:
                        if end - cur < 4 and not any(self.image.read(cur, end - cur)):
                            cur = end
                            break
                        f = flow(self.image, self.listing, cur, thumb, self.helpers, self.code, self.data, self.read,
                                 self.switches, self.ran, self.avoid, self.noreturn, self.clearable, self.far_jumps)
                        if not f.ok or not f.instructions or any(call not in known for call in f.calls):
                            ok = False
                            break
                        if min(f.instructions) < cur:
                            ok = False
                            break
                        last_end = max(ia + isz for ia, isz in f.instructions.items())
                        if last_end > end or not _whole_in_gap(self.image, f):
                            ok = False
                            break
                        in_gap_lits = [la + lsz for la, lsz in f.literals if cur <= la < end]
                        cov_end = max([last_end, *in_gap_lits])
                        if cov_end > end or not any(self.image.read(cur, last_end - cur)):
                            ok = False
                            break
                        if len(f.instructions) == 1:
                            ins0 = self.image.decode(cur, thumb, need_regs=False)
                            if ins0 is None or ins0.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID) or \
                                    ins0.id not in (A.ARM_INS_BX, A.ARM_INS_B, A.ARM_INS_POP):
                                ok = False
                                break
                        part.append((cur, thumb))
                        part_clear.update(f.cleared)
                        cur = cov_end
                        if cur < end and thumb == 1 and (cur & 3) == 2 and self.image.read(cur, 2) == b"\x00\x00":
                            cur += 2
                    if ok and part and cur == end:
                        for addr, th in part:
                            accepted[addr] = th, "leaf"
                            known.add((addr, th))
                        cleared.update(part_clear)
                        added = True
                        break
            if not added:
                break
        return accepted, sorted(cleared)

    def _reasons(self, c, evidence, flows, pairs, called_by, places_cache, after_cache):
        """Why c is a function, with precomputed pairs and caller counts."""
        address, thumb = c
        places = places_cache.get(c)
        if places is None:
            text = starts_text(self.image, address | thumb) or self.data.at(address | thumb) is not None
            places = [] if text else self.pointed_to(address, thumb)
            places_cache[c] = places
        if evidence == "prologue" and c not in after_cache:
            after_cache[c] = self.after_code(address, thumb)
        holds = {"veneer": evidence == "veneer",
                 "table": bool(places) and self.in_table(places, pairs),
                 "call": called_by.get(c, 0) > 0,
                 "pointer": evidence == "prologue" and bool(places),
                 "prologue": evidence == "prologue" and not after_cache[c] and
                 any(call in pairs for call in flows[c].calls),
                 "whole": evidence == "start" and bool(flows[c].calls) and all(call in pairs for call in flows[c].calls) and
                 whole(self.image, flows[c])}
        return [reason for reason, holding in holds.items() if holding]

    def alone(self, accepted, flows):
        """Without those that another one's flow reaches, or that overlap one
        in another way. Where one that is a function only for being whole
        meets one with other evidence, the whole one gives way."""
        owner = {}
        for address, (thumb, _) in accepted.items():
            for at, size in flows[address, thumb].instructions.items():
                for byte in range(at, at + size):
                    owner.setdefault(byte, set()).add((address, at))

        def losers(parties):
            weak = {a for a in parties if accepted[a][1] == "whole"}
            return weak if weak and len(parties - weak) < 2 else parties     # two with other evidence: all of them
        dropped = set()
        for address, (thumb, _) in accepted.items():     # loads as data what another one runs
            for at, size in flows[address, thumb].literals:
                for byte in range(at, at + size):
                    if byte in owner:
                        dropped |= losers({address} | {start for start, _ in owner[byte]})
        for address in accepted:
            starts = {start for start, at in owner.get(address, ()) if start != address}
            if starts:
                weak = losers({address} | starts)
                dropped |= {address} if address in weak else weak     # inside another one
        for byte, held in owner.items():
            if len({at for _, at in held}) > 1:     # two decodings of the same bytes
                dropped |= losers({start for start, _ in held})
        return {address: v for address, v in accepted.items() if address not in dropped}


def contradicted(listing, ran, read):
    """(address, size) of what the analysis made that the runs contradict:
    data over bytes that ran (ran), and code in no function, a guess of the
    analysis, over bytes read as data (read, as read_as_data() has them)."""
    found = [(address, size) for address, size in listing.data.items() if ran.intersection(range(address, address + size))]
    found += [(address, listing.code[address][0]) for address in listing.loose
              if read.intersection(range(address, address + listing.code[address][0]))]
    return sorted(found)


def whole(image, f):
    """Whether a flow is all of what it spans: from its entry to the end of
    its last instruction, every byte is one of its instructions or of what
    they load, or one of fewer than 4 zeros up to a word; and it reaches
    nothing before its entry."""
    if not f.instructions:
        return False
    start = next(iter(f.instructions))      # its entry, which flow() takes first
    end = max(at + size for at, size in f.instructions.items())
    if min([*f.instructions, *f.joins]) < start:
        return False                        # it goes back before its start, into its own code or another's
    held, at = merged((at, at + size) for at, size in [*f.instructions.items(), *f.literals]), start
    for a, b in held:
        if b <= start:
            continue
        if a > at and (a - at >= 4 or a & 3 or any(image.read(at, a - at))):
            return False
        at = max(at, b)
        if at >= end:
            return True
    return at >= end


def blocked_flows(image, listing, clearable, helpers=frozenset(), read=frozenset(), switches=None, ran=None,
                  avoid=None, noreturn=frozenset(), far_jumps=frozenset()):
    """(clear, resume) for existing functions whose flow hits unreferenced
    analysis data in clearable: clear is [(address, size)], resume is
    [(target, thumb, from_address)]."""
    if clearable is None:
        return [], []
    code, data = Units(listing.code), Units(listing.data)
    known = {(address, listing.code.get(address, (0, 0))[1]) for address in listing.functions}
    clear, resume = set(), []
    for addr, (size, thumb) in sorted(listing.code.items()):
        if addr in listing.loose:
            continue
        after = addr + size
        if clearable.at(after) is None:
            continue
        ins = image.decode(addr, thumb, need_regs=False)
        if ins is None:
            continue
        unconditional = ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID)
        if unconditional and (ins.id in (A.ARM_INS_B, A.ARM_INS_BX, A.ARM_INS_BL, A.ARM_INS_BLX) or writes_pc(ins)):
            continue
        f = flow(image, listing, after, thumb, helpers, code, data, read, switches, ran, avoid, noreturn, clearable, far_jumps)
        if f.ok and f.cleared and all(call in known for call in f.calls):
            clear.update(f.cleared)
            resume.append((after, thumb, addr))
    return sorted(clear), sorted(resume)


def _whole_in_gap(image, f):
    """Like whole(), except branches to already-owned code outside the gap
    (tail calls or shared tails in f.joins) may lie before f's entry."""
    if not f.instructions:
        return False
    start = next(iter(f.instructions))
    end = max(at + size for at, size in f.instructions.items())
    if min(f.instructions) < start:
        return False
    held, at = merged((at, at + size) for at, size in [*f.instructions.items(), *f.literals]), start
    for a, b in held:
        if b <= start:
            continue
        if a > at and (a - at >= 4 or a & 3 or any(image.read(at, a - at))):
            return False
        at = max(at, b)
        if at >= end:
            return True
    return at >= end


def leaf_partitions(parts, listing, helpers=frozenset(), avoid=(), read=frozenset(), switches=None,
                    ran=(), image=None, noreturn=frozenset(), protected=(), far_jumps=frozenset()):
    """(found, clear) for uncalled leaf functions partitioning gaps between
    owned code and owned functions after all stronger Finder rounds finish."""
    f = Finder(parts, listing, helpers, avoid, (), read, switches, ran,
               image=image, noreturn=noreturn, protected=protected, far_jumps=far_jumps)
    known = {(addr, listing.code.get(addr, (0, 0))[1]) for addr in listing.functions}
    return f._leaf_partitions(known)


def in_function_code(image, parts, listing, bodies, helpers=frozenset(), read=frozenset(), switches=None, ran=None,
                     avoid=None, noreturn=frozenset(), far_jumps=frozenset()):
    """[(address, size, thumb, fn)] for unreachable code gaps strictly inside
    an owned function: Thumb unconditional branch trampolines targeting owned
    instructions of the same function, matching Thumb returns after final
    calls, Thumb veneers into ARM, ARM pipeline-delay NOPs after
    `add pc, pc, ...`, and unreachable ARM blocks whose sound flow stays
    entirely inside the gap and joins owned code of the function or returns."""
    code, data = Units(listing.code), Units(listing.data)
    owner = _owner_map(bodies)
    known = {(addr, listing.code.get(addr, (0, 0))[1]) for addr in listing.functions}
    flows_set = frozenset(listing.flows)
    ran_u = Units({a: b - a for a, b in merged((a, a + n) for a, n in ran)}) if ran else None
    avoid_u = Units({a: b - a for a, b in merged(avoid)}) if avoid else None
    found = []
    for start, end in gaps(parts, listing):
        # A Thumb branch may be the last halfword after a padded pool.
        # Require a word-aligned branch and a validated data prefix:
        # zero alignment or the exact end of a referenced ASCII string.
        if (2 < end - start <= 32 and not (end - 2) & 3 and data.at(start - 1) is not None
                and listing.code.get(end, (0, 0))[1] == 1 and start not in flows_set):
            prefix = image.read(start, end - start - 2)
            aligned = len(prefix) < 4 and not any(prefix)
            last = end - 6
            referenced = (last >= start and any(site in listing.code and site not in listing.loose
                                               for site, _ in listing.refs.get(last, ())))
            if aligned or (referenced and prefix[-1] == 0 and all(32 <= c < 127 for c in prefix[-4:-1])):
                start = end - 2
        if start in flows_set or (avoid_u is not None and avoid_u.overlaps(start, end)):
            continue
        if read and read.intersection(range(start, end)):
            continue
        ca, cb = code.at(start - 1), code.at(end)
        size = end - start
        if ca is not None and ca not in listing.loose and size == 2 and listing.code[ca] == (4, 1):
            # An unreachable return after a call. Require the exact frame
            # saved on entry, with PC substituted for LR.
            entry = owner(ca)
            if entry is not None and listing.code.get(entry) == (2, 1):
                push, pop = (struct.unpack("<H", image.read(x, 2))[0] for x in (entry, start))
                prev = image.decode(ca, 1, need_regs=False)
                if (push & 0xff00 == 0xb500 and pop == push + 0x800 and prev is not None and
                        prev.id in (A.ARM_INS_BL, A.ARM_INS_BLX) and cb in listing.functions):
                    found.append((start, 2, 1, entry))
                    continue
        if (ca is None or cb is None) and size in (2, 4) and not start & 1:
            # Thumb branch islands can sit on either side of an in-line
            # pool. Require both nearest instructions and every target
            # to belong to the same function, even across the pool.
            i = bisect.bisect_left(code.starts, start)
            if not 0 < i < len(code.starts):
                continue
            ca, cb = code.starts[i - 1:i + 1]
            if cb - ca > 1024 or listing.code[ca][1] != 1:
                continue
        if ca is None or cb is None or ca in listing.loose or cb in listing.loose:
            continue
        fn = owner(ca)
        if fn is None or fn != owner(cb):
            continue
        thumb = listing.code[ca][1]
        if listing.code[cb][1] != thumb:
            continue
        if thumb == 1:
            if (start & 1) or (size & 1):
                continue
            raw = image.read(start, size)
            ok = True
            for off in range(0, size, 2):
                half = struct.unpack_from("<H", raw, off)[0]
                if (half & 0xf800) != 0xe000:
                    ok = False
                    break
                disp = half & 0x7ff
                if disp & 0x400:
                    disp -= 0x800
                tgt = start + off + 4 + 2 * disp
                if tgt not in listing.code or tgt in listing.loose or listing.code[tgt][1] != 1 or owner(tgt) != fn:
                    ok = False
                    break
            if ok:
                for off in range(0, size, 2):
                    found.append((start + off, 2, 1, fn))
        else:
            # Thumb return veneer inside ARM code. ADR to the next
            # aligned instruction, BX through the same low register.
            if size == 4 and not start & 3:
                adr, bx = struct.unpack("<HH", image.read(start, 4))
                if adr & 0xf8ff == 0xa000 and bx == 0x4700 + ((adr >> 8) & 7) * 8:
                    found.append((start, 4, 1, fn))
                    continue
            if (start & 3) or (size & 3):
                continue
            if size == 4 and image.word(start) == 0xe1a00000:
                prev = image.decode(ca, 0, need_regs=False)
                if prev is not None and prev.id == A.ARM_INS_ADD and len(prev.operands) >= 2 and \
                        prev.operands[0].type == A.ARM_OP_REG and prev.operands[0].reg == A.ARM_REG_PC and \
                        prev.operands[1].type == A.ARM_OP_REG and prev.operands[1].reg == A.ARM_REG_PC:
                    found.append((start, 4, 0, fn))
                    continue
            if not any(image.read(start, size)):
                continue
            f = flow(image, listing, start, 0, helpers, code, data, read, switches, ran_u, avoid_u, noreturn,
                     None, far_jumps)
            if f.ok and f.instructions and all(call in known for call in f.calls) and \
                    min(f.instructions) == start and max(ia + isz for ia, isz in f.instructions.items()) == end and \
                    len(f.instructions) * 4 == size and \
                    all(j in listing.functions or owner(j) == fn for j in f.joins):
                found.append((start, size, 0, fn))
    return sorted(found)


def plan(found, data=(), targets=(), inside=(), clear=(), resume=(), infunc=()):
    """The lines tools/ghidra/Grow.java reads: what to clear first ((address,
    size), contradicted() or unreferenced data under a sound flow), the
    functions found, (address, thumb, from_address) where an existing function
    resumes after cleared data, (address, size, thumb, fn) of unreachable code
    strictly inside an owned function, (address, size, kind) of data, (site, 1
    for Thumb, target, 1 for Thumb) of computed calls (tools/indirect.py,
    from_the_code()), and (place, function) of places in a function where no
    function starts."""
    return "".join([*(f"clear\t{address:#x}\t{size}\n" for address, size in sorted(clear)),
                    *(f"{'leaf' if reason == 'leaf' else 'entry'}\t{address:#x}\t{thumb}\n"
                      for address, (thumb, reason) in sorted(found.items())),
                    *(f"resume\t{address:#x}\t{thumb}\t{source:#x}\n" for address, thumb, source in sorted(resume)),
                    *(f"infunc\t{address:#x}\t{size}\t{thumb}\t{fn:#x}\n" for address, size, thumb, fn in sorted(infunc)),
                    *(f"data\t{address:#x}\t{size}\t{kind}\n" for address, size, kind in sorted(data)),
                    *(f"target\t{site:#x}\t{thumb}\t{to:#x}\t{to_thumb}\n" for site, thumb, to, to_thumb in sorted(targets)),
                    *(f"inside\t{place:#x}\t{function:#x}\n" for place, function in sorted(inside))])


FILL = 16                       # bytes of 0xff in a row at least, to be fill
PAD = 4                         # zeros fewer than this, up to the next unit's alignment, are padding
MAX_ENTRIES = 0x10000           # entries of a bounded data table, at most
MAX_COPY = 0x100000             # bytes of a constant-length copy, at most
WHOLE_KINDS = frozenset({"table", "copy", "descriptor", "wintab"})

_LOAD_SIZES = {A.ARM_INS_LDR: 4, A.ARM_INS_LDRH: 2, A.ARM_INS_LDRSH: 2, A.ARM_INS_LDRB: 1, A.ARM_INS_LDRSB: 1}
_BELOW_U = {A.ARM_CC_LO: (True, 0), A.ARM_CC_LS: (True, 1), A.ARM_CC_HS: (False, 0), A.ARM_CC_HI: (False, 1)}
_BELOW_LOOP = {**_BELOW_U, A.ARM_CC_LT: (True, 0), A.ARM_CC_LE: (True, 1), A.ARM_CC_GE: (False, 0), A.ARM_CC_GT: (False, 1),
               A.ARM_CC_NE: (True, 0), A.ARM_CC_EQ: (False, 0)}


def _strip_zext(v, indirect):
    if v.what == "zext":
        return _strip_zext(v.a, indirect)
    if v.what == "sum":
        return indirect.plus(_strip_zext(v.a, indirect), _strip_zext(v.b, indirect))
    if v.what == "shift":
        return indirect.shifted(_strip_zext(v.a, indirect), v.b)
    if v.what == "product":
        return indirect.Value("product", _strip_zext(v.a, indirect), _strip_zext(v.b, indirect))
    if v.what == "rshift":
        return indirect.Value("rshift", _strip_zext(v.a, indirect), v.b)
    return v


def _make_data_slicer(indirect):
    """Slicer subclass that also tracks zero-extensions (uint8/uint16 loop
    counters), right shifts, and ARM scaled add/rsb multiplies."""
    def zext_width(v):
        return v.b if v.what == "zext" else 32

    def step1_of(v):
        parts, _ = indirect.terms(v)
        return next((t for t in parts if t.what == "step1"), None)

    def one_of_data(values, at, reg):
        widths = [zext_width(v) for v in values if indirect.looped(v)]
        unwrapped = frozenset(_strip_zext(v, indirect) for v in values)
        start = frozenset(v for v in unwrapped if not indirect.looped(v))
        if len(start) < len(unwrapped):
            if not start:
                return next(iter(unwrapped)) if len(unwrapped) == 1 else indirect.Value("cycle")
            loop = [v for v in unwrapped if indirect.looped(v)]
            if all(v == indirect.Value("cycle") for v in loop):
                return one_of_data(start, at, reg)
            if all(v.what == "sum" and {v.a.what, v.b.what} == {"cycle", "const"} for v in loop):
                deltas = {v.b.a if v.a.what == "cycle" else v.a.a for v in loop}
                if deltas == {1}:
                    return indirect.plus(one_of_data(start, at, reg),
                                         indirect.Value("step1", min(widths) if widths else 32, (at, reg)))
                return indirect.plus(one_of_data(start, at, reg), indirect.Value("step"))
        # Collapse {start_const, start_const + step1 + delta} just as indirect.one_of does for Value("step")
        if len(start) > 1 and any(step1_of(v) is not None for v in start):
            step_nodes = {step1_of(v) for v in start if step1_of(v) is not None}
            if len(step_nodes) == 1:
                step_node = next(iter(step_nodes))
                bases = {tuple(sorted(t for t in indirect.terms(v)[0] if t != step_node)) for v in start}
                if len(bases) == 1:
                    no_step = [indirect.terms(v)[1] for v in start if step_node not in indirect.terms(v)[0]]
                    offset = min(no_step) if no_step else min(indirect.terms(v)[1] for v in start)
                    total = indirect.const(offset)
                    for t in next(iter(bases)):
                        total = indirect.plus(total, t)
                    return indirect.plus(total, step_node)
        return indirect.one_of(unwrapped)

    class DataSlicer(indirect.Slicer):
        def one(self, at, reg, depth):
            if reg == A.ARM_REG_SP:
                return indirect.Value("sp")
            if depth >= indirect.DEPTH:
                return indirect.Value("unknown", "too deep")
            return one_of_data(self.origins(at, reg, depth + 1), at, reg)

        def value(self, at, ins, reg, depth):
            ops, name = ins.operands, ins.id
            if name == A.ARM_INS_LSR and len(ops) in (2, 3) and ops[-1].type == A.ARM_OP_IMM:
                sh = ops[-1].imm
                src_reg = ops[-2].reg if len(ops) == 3 else ops[0].reg
                # Collapse Thumb/ARM zero-extension idiom `lsl rX, rY, #16/#24; ...; lsr rX, rX, #16/#24`
                # in one step (even across unrelated instructions) so loop-carried counters don't cycle.
                if sh in (16, 24):
                    cur = at
                    for _ in range(6):
                        preds = self.f.before.get(cur, ())
                        if len(preds) != 1:
                            break
                        p = next(iter(preds))
                        pins = self.f.decode(p)
                        if pins is None or pins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                            break
                        if (pins.id == A.ARM_INS_LSL and len(pins.operands) in (2, 3)
                                and pins.operands[0].type == A.ARM_OP_REG and pins.operands[0].reg == src_reg
                                and pins.operands[-1].type == A.ARM_OP_IMM and pins.operands[-1].imm == sh):
                            orig_op = pins.operands[-2] if len(pins.operands) == 3 else pins.operands[0]
                            ppreds = self.f.before.get(p, ())
                            if orig_op.type == A.ARM_OP_REG and len(ppreds) == 1:
                                pp = next(iter(ppreds))
                                ppins = self.f.decode(pp)
                                if (ppins is not None and ppins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID)
                                        and indirect.writes(ppins, orig_op.reg)
                                        and ppins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX)):
                                    return indirect.Value("zext", self.value(pp, ppins, orig_op.reg, depth), 32 - sh)
                            return indirect.Value("zext", self.operand(p, orig_op, depth), 32 - sh)
                        if indirect.writes(pins, src_reg) or pins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                            break
                        cur = p
                src = self.operand(at, ops[-2], depth) if len(ops) == 3 else self.one(at, ops[0].reg, depth)
                if src.what == "const":
                    return indirect.const(src.a >> sh)
                if src.what == "shift" and src.b == sh and sh in (16, 24):
                    return indirect.Value("zext", src.a, 32 - sh)
                return indirect.Value("rshift", src, sh)
            if name == A.ARM_INS_AND and len(ops) in (2, 3):
                x = self.one(at, ops[0].reg, depth) if len(ops) == 2 else self.operand(at, ops[1], depth)
                y = self.operand(at, ops[-1], depth)
                if x.what == "const" and y.what == "const":
                    return indirect.const(x.a & y.a)
                if y.what == "const" and y.a in (0xff, 0xffff):
                    return indirect.Value("zext", x, 8 if y.a == 0xff else 16)
            if name == A.ARM_INS_RSB and len(ops) == 3:
                x, y = self.operand(at, ops[1], depth), self.operand(at, ops[2], depth)
                if x.what == "const" and y.what == "const":
                    return indirect.const(y.a - x.a)
                if y.what == "shift" and y.a == x:
                    return indirect.Value("product", x, indirect.const((1 << y.b) - 1))
            if name == A.ARM_INS_ADD and len(ops) == 3:
                x, y = self.operand(at, ops[1], depth), self.operand(at, ops[2], depth)
                if y.what == "shift" and y.a == x:
                    return indirect.Value("product", x, indirect.const(1 + (1 << y.b)))
                if x.what == "product" and y.what == "shift" and y.a == x.a and x.b.what == "const":
                    return indirect.Value("product", x.a, indirect.const(x.b.a + (1 << y.b)))
            return super().value(at, ins, reg, depth)

    return DataSlicer


def _owner_map(bodies):
    """Lookup instruction address -> function entry from bodies."""
    ranges = sorted((first, last, entry) for entry, body in bodies.items() for first, last in body)
    starts = [r[0] for r in ranges]

    def owner(address):
        i = bisect.bisect(starts, address) - 1
        return ranges[i][2] if i >= 0 and address <= ranges[i][1] else None
    return owner


def _veneer_targets(image, parts):
    """Veneer address -> target address (without Thumb bit) for every ARM veneer."""
    code = struct.pack("<I", VENEER)
    out = {}
    for s in parts:
        raw, at = s.data, 0
        while (at := raw.find(code, at)) >= 0:
            if not at & 3:
                addr = s.address + at
                target = image.word(addr + 4)
                if target is not None:
                    out[addr] = target & ~1
                at += 4
            else:
                at += 4 - (at & 3)
    return out


def _data_functions(image, listing, bodies):
    """Functions whose owned instructions load a non-code address in CODE
    segments (literal pool or adr)."""
    code_u = Units(listing.code)
    owner = _owner_map(bodies)
    found = set()
    for addr, (_, thumb) in listing.code.items():
        if addr in listing.loose:
            continue
        ins = image.decode(addr, thumb, need_regs=False)
        if ins is None:
            continue
        val = None
        lit = loads_literal(ins, thumb)
        if lit and lit[1] == 4:
            val = image.word(lit[0])
        elif ins.id == A.ARM_INS_ADR and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_IMM:
            base = (addr + 4) & ~3 if thumb else addr + 8
            val = base + ins.operands[1].imm
        if val is not None and val >= NUMBERS:
            seg = image.segment(val)
            if seg is not None and seg.name in CODE and code_u.at(val) is None:
                fn = owner(addr)
                if fn is not None:
                    found.add(fn)
    return sorted(found)


def _has_unbounded(v):
    """Whether v itself (outside an atomic load) contains unknown/several/cycle/step."""
    if v.what in ("unknown", "several", "cycle", "step", "step1"):
        return True
    if v.what == "load":
        return False
    return (isinstance(v.a, tuple) and hasattr(v.a, "what") and _has_unbounded(v.a)) or (
        isinstance(v.b, tuple) and hasattr(v.b, "what") and _has_unbounded(v.b))


def _extract_table_expr(v, indirect):
    """If v is fixed_offset + index * scale (optionally right-shifted first),
    return (index, scale, offset, rshift)."""
    v = _strip_zext(v, indirect)
    pts, off = indirect.terms(v)
    if len(pts) != 1:
        return None
    idx, scale, rsh = pts[0], 1, 0
    while idx.what in ("shift", "product"):
        if idx.what == "shift":
            scale, idx = scale << idx.b, idx.a
        elif idx.b.what == "const":
            scale, idx = scale * idx.b.a, idx.a
        elif idx.a.what == "const":
            scale, idx = scale * idx.a.a, idx.b
        else:
            break
    if idx.what == "rshift":
        rsh, idx = idx.b, idx.a
    if rsh == 0:
        ip, ik = indirect.terms(idx)
        if len(ip) == 1:
            idx, off = ip[0], (off + scale * ik) & 0xffffffff
    return idx, scale, off, rsh


def _is_return(ins):
    if ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
        return False
    if ins.id == A.ARM_INS_BX and ins.operands and ins.operands[0].type == A.ARM_OP_REG and ins.operands[0].reg == A.ARM_REG_LR:
        return True
    if ins.id in (A.ARM_INS_POP, A.ARM_INS_LDM) and writes_pc(ins):
        return True
    return (ins.id == A.ARM_INS_MOV and writes_pc(ins) and len(ins.operands) == 2 and
            ins.operands[1].type == A.ARM_OP_REG and ins.operands[1].reg == A.ARM_REG_LR)


def _in_code_seg(image, address):
    s = image.segment(address)
    return s is not None and s.name in CODE


def _fits_code_seg(image, code_u, start, size):
    if start < NUMBERS or size <= 0:
        return False
    s = image.segment(start)
    return s is not None and s.name in CODE and start + size <= s.address + len(s.data) and not code_u.overlaps(start, start + size)


def _bsearch_tables(image, f, slicer, code_u, indirect):
    """Tables read inside a binary search (lo = 0, hi = N - 1 or N, mid = (lo + hi) >> 1)
    where lo/hi are initialised before entering the loop. Supports arbitrary
    affine strides (including non-power-of-2 via add/lsl/mul), both ARM and
    Thumb, and distinguishes half-open [0, hi) (`mov hi, mid`) from inclusive
    [0, hi] (`sub hi, mid, #1`)."""
    found = []
    for at in sorted(f.code):
        ins = f.decode(at)
        if ins is None or ins.id not in (A.ARM_INS_ASR, A.ARM_INS_LSR):
            continue
        ops = ins.operands
        if len(ops) in (2, 3) and ops[-1].type == A.ARM_OP_IMM and ops[-1].imm == 1:
            mid_reg = ops[0].reg
            sum_reg = ops[-2].reg if len(ops) == 3 else ops[0].reg
        elif (len(ops) == 2 and ops[1].type == A.ARM_OP_REG
              and ops[1].shift.type in (A.ARM_SFT_ASR, A.ARM_SFT_LSR) and ops[1].shift.value == 1):
            mid_reg = ops[0].reg
            sum_reg = ops[1].reg
        else:
            continue
        # Walk back up to 3 straight-line instructions to find `add sum_reg, r_lo, r_hi`
        # (skipping optional signed-division fix `add r, r, r, lsr #31`).
        cur, lo_reg, hi_reg, add_at = at, None, None, None
        for _ in range(3):
            ps = f.before.get(cur, ())
            if len(ps) != 1:
                break
            p = next(iter(ps))
            pins = f.decode(p)
            if pins is None:
                break
            if pins.id == A.ARM_INS_ADD and len(pins.operands) == 3 and pins.operands[0].reg == sum_reg:
                op1, op2 = pins.operands[1], pins.operands[2]
                if op1.type == A.ARM_OP_REG and op2.type == A.ARM_OP_REG:
                    if op1.reg == sum_reg and op2.reg == sum_reg and op2.shift.type == A.ARM_SFT_LSR and op2.shift.value == 31:
                        cur = p
                        continue
                    if op2.shift.type == A.ARM_SFT_INVALID:
                        lo_reg, hi_reg, add_at = op1.reg, op2.reg, p
                        break
            elif (pins.id == A.ARM_INS_ADD and len(pins.operands) == 2
                  and pins.operands[0].reg == sum_reg and pins.operands[1].type == A.ARM_OP_REG):
                lo_reg, hi_reg, add_at = sum_reg, pins.operands[1].reg, p
                break
            break
        if lo_reg is None or hi_reg is None:
            continue
        lo_vals = {indirect.number(v, image) for v in slicer.origins(add_at, lo_reg, 0) if not indirect.looped(v)}
        hi_vals = {indirect.number(v, image) for v in slicer.origins(add_at, hi_reg, 0) if not indirect.looped(v)}
        lo_vals.discard(None)
        hi_vals.discard(None)
        if len(lo_vals) != 1 or len(hi_vals) != 1:
            continue
        lo0, hi0 = next(iter(lo_vals)), next(iter(hi_vals))
        if lo0 > hi0:
            lo0, hi0 = hi0, lo0
            lo_reg, hi_reg = hi_reg, lo_reg
        if not (lo0 == 0 and 0 < hi0 < MAX_ENTRIES):
            continue
        exclusive = False
        inclusive = False
        for a2 in sorted(f.code):
            i2 = f.decode(a2)
            if i2 is None:
                continue
            if (i2.id in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(i2.operands) == 2
                    and i2.operands[0].reg == hi_reg and i2.operands[1].type == A.ARM_OP_REG
                    and i2.operands[1].reg == mid_reg):
                exclusive = True
            if (i2.id in (A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(i2.operands) >= 2
                    and i2.operands[0].reg == hi_reg and i2.operands[-1].type == A.ARM_OP_IMM
                    and i2.operands[-1].imm == 1):
                inclusive = True
        n = hi0 if (exclusive and not inclusive) else hi0 + 1
        # Walk forward up to 15 straight-line instructions from mid computation,
        # tracking affine (scale, const_off) for mid_reg = (1, 0).
        env = {mid_reg: (1, 0)}
        cur = at + ins.size
        for _ in range(15):
            if cur not in f.code:
                break
            cins = f.decode(cur)
            if cins is None or cins.id in (A.ARM_INS_B, A.ARM_INS_BL, A.ARM_INS_BLX):
                break
            ops2, iid = cins.operands, cins.id

            def eval_reg(reg, shift=_NO_SHIFT):
                v = env.get(reg)
                if v is None:
                    c = indirect.number(slicer.one(cur, reg, 0), image)
                    if c is not None:
                        v = (0, c & 0xffffffff)
                if v is None:
                    return None
                if shift.type == A.ARM_SFT_LSL and shift.value:
                    return (v[0] << shift.value, (v[1] << shift.value) & 0xffffffff)
                if shift.type != A.ARM_SFT_INVALID and shift.value:
                    return None
                return v

            def eval_op(op):
                if op.type == A.ARM_OP_IMM:
                    return (0, op.imm & 0xffffffff)
                if op.type == A.ARM_OP_REG:
                    return eval_reg(op.reg, op.shift)
                return None

            if iid in _LOAD_SIZES and len(ops2) >= 2 and ops2[1].type == A.ARM_OP_MEM:
                mem = ops2[1].mem
                if mem.base not in (A.ARM_REG_PC, A.ARM_REG_SP):
                    be = eval_reg(mem.base)
                    if mem.index:
                        ie = eval_reg(mem.index, ops2[1].shift if ops2[1].shift.type == A.ARM_SFT_LSL
                                      else _Shift(A.ARM_SFT_LSL, mem.lshift) if mem.lshift else _NO_SHIFT)
                        if be is not None and ie is not None:
                            be = (be[0] - ie[0], (be[1] - ie[1]) & 0xffffffff) if ops2[1].subtracted else (
                                be[0] + ie[0], (be[1] + ie[1]) & 0xffffffff)
                        else:
                            be = None
                    if be is not None and be[0] > 0:
                        base_val = (be[1] + mem.disp) & 0xffffffff
                        scale = be[0]
                        size = n * scale
                        if _fits_code_seg(image, code_u, base_val, size):
                            found.append((base_val, base_val + size, n, scale))
                            break
                env.pop(ops2[0].reg, None)
            elif iid == A.ARM_INS_ADD and len(ops2) in (2, 3) and ops2[0].type == A.ARM_OP_REG:
                x = eval_op(ops2[0] if len(ops2) == 2 else ops2[1])
                y = eval_op(ops2[-1])
                if x is not None and y is not None:
                    env[ops2[0].reg] = (x[0] + y[0], (x[1] + y[1]) & 0xffffffff)
                else:
                    env.pop(ops2[0].reg, None)
            elif iid == A.ARM_INS_RSB and len(ops2) == 3 and ops2[0].type == A.ARM_OP_REG:
                x, y = eval_op(ops2[1]), eval_op(ops2[2])
                if x is not None and y is not None:
                    env[ops2[0].reg] = (y[0] - x[0], (y[1] - x[1]) & 0xffffffff)
                else:
                    env.pop(ops2[0].reg, None)
            elif iid == A.ARM_INS_LSL and len(ops2) in (2, 3) and ops2[0].type == A.ARM_OP_REG and ops2[-1].type == A.ARM_OP_IMM:
                x = eval_op(ops2[-2] if len(ops2) == 3 else ops2[0])
                if x is not None:
                    env[ops2[0].reg] = (x[0] << ops2[-1].imm, (x[1] << ops2[-1].imm) & 0xffffffff)
                else:
                    env.pop(ops2[0].reg, None)
            elif iid == A.ARM_INS_MUL and len(ops2) in (2, 3) and ops2[0].type == A.ARM_OP_REG:
                x, y = eval_op(ops2[-2]), eval_op(ops2[-1])
                if x is not None and y is not None and (x[0] == 0 or y[0] == 0):
                    c, v = (x[1], y) if x[0] == 0 else (y[1], x)
                    env[ops2[0].reg] = (v[0] * c, (v[1] * c) & 0xffffffff)
                else:
                    env.pop(ops2[0].reg, None)
            elif iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops2) == 2 and ops2[0].type == A.ARM_OP_REG:
                x = eval_op(ops2[1])
                if x is not None:
                    env[ops2[0].reg] = x
                else:
                    env.pop(ops2[0].reg, None)
            else:
                try:
                    for r in cins.regs_access()[1]:
                        env.pop(r, None)
                except Exception:
                    pass
            cur += cins.size
    return found


def _forward_cmp_tables(image, f, slicer, fn, code_u, indirect, cmps):
    """For each unsigned cmp+branch (`cmp r, N; blo/bls/bhs/bhi`), walk forward
    along the in-bounds side with a symbolic register environment tracking the
    bounded index Var in [0, n-1]. Any memory load or returned pointer that
    evaluates to `base + Var * scale` (or `base + (Var >> rsh) * scale` with
    aligned offset) proves a bounded table."""
    # Symbolic affine expression in Var (which takes values 0..n-1):
    # (scale, rsh, const_off) representing `const_off + (Var >> rsh) * scale`,
    # or (0, 0, c) for a plain constant c.
    def c_expr(val):
        return (0, 0, val & 0xffffffff)

    def add_expr(a, b):
        if a is None or b is None:
            return None
        sa, ra, ca = a
        sb, rb, cb = b
        if sa == 0:
            return (sb, rb, (ca + cb) & 0xffffffff)
        if sb == 0:
            return (sa, ra, (ca + cb) & 0xffffffff)
        if ra == rb:
            return (sa + sb, ra, (ca + cb) & 0xffffffff)
        return None

    def sub_expr(a, b):
        if a is None or b is None:
            return None
        sb, rb, cb = b
        return add_expr(a, (-sb, rb, (-cb) & 0xffffffff))

    def shl_expr(a, s):
        if a is None:
            return None
        sa, ra, ca = a
        return (sa << s, ra, (ca << s) & 0xffffffff)

    def mul_expr(a, b):
        if a is None or b is None:
            return None
        if a[0] == 0:
            return (b[0] * a[2], b[1], (b[2] * a[2]) & 0xffffffff)
        if b[0] == 0:
            return (a[0] * b[2], a[1], (a[2] * b[2]) & 0xffffffff)
        return None

    def lsr_expr(a, s):
        if a is None or s <= 0:
            return a
        sa, ra, ca = a
        if sa == 0:
            return c_expr(ca >> s)
        # Only valid when sa == 1, ra == 0, ca >= 0 (no wrap) and ca % (1 << s) == 0
        if sa == 1 and ra == 0 and (ca & 0x80000000) == 0 and (ca & ((1 << s) - 1)) == 0:
            return (1, s, ca >> s)
        return None

    def eval_op(env, at, op):
        if op.type == A.ARM_OP_IMM:
            return c_expr(op.imm)
        if op.type != A.ARM_OP_REG:
            return None
        if op.reg == A.ARM_REG_PC:
            v = c_expr((at + 4) & ~3 if f.code[at][1] else at + 8)
        else:
            v = env.get(op.reg)
        if v is None:
            return None
        if op.shift.type == A.ARM_SFT_LSL and op.shift.value:
            return shl_expr(v, op.shift.value)
        if op.shift.type == A.ARM_SFT_LSR and op.shift.value:
            return lsr_expr(v, op.shift.value)
        if op.shift.type != A.ARM_SFT_INVALID and op.shift.value:
            return None
        return v

    def record_expr(expr, n, acc_sz, is_ptr, out, base_expr=None):
        if expr is None:
            return
        scale, rsh, start = expr
        if scale <= 0:
            return
        if is_ptr and (scale < 2 or start & (min(scale, 4) - 1)):
            return
        count = ((n - 1) >> rsh) + 1 if rsh > 0 else n
        size = count * scale if is_ptr else (count - 1) * scale + acc_sz
        if 0 < count <= MAX_ENTRIES and _fits_code_seg(image, code_u, start, size):
            rec_base = base_expr[2] if (base_expr is not None and base_expr[0] == scale and base_expr[1] == rsh
                                        and 0 <= start - base_expr[2] < scale) else start
            out.append((start, start + size, rec_base, count, scale))

    found = []
    for cat, cnxt, br, _lhs, rhs in cmps:
        if br is None or br.cc not in _BELOW_U:
            continue
        cins = f.decode(cat)
        cmp_reg = cins.operands[0].reg
        taken, eq = _BELOW_U[br.cc]
        below = br.operands[0].imm if taken else cnxt + br.size
        out_edge = cnxt + br.size if taken else br.operands[0].imm
        if below == out_edge or below not in f.code:
            continue
        n = rhs + eq
        if not 0 < n <= MAX_ENTRIES:
            continue

        # Build initial env at `below`: cmp_reg = Var (1, 0, 0).
        # Also walk back 1..4 straight-line instructions before `cat` to link
        # `cmp_reg = r_orig + k` -> `r_orig = Var - k`!
        env = {cmp_reg: (1, 0, 0)}
        tracked_reg, tracked_off = cmp_reg, 0
        cur = cat
        for _ in range(5):
            preds = f.before.get(cur, ())
            if len(preds) != 1:
                break
            p = next(iter(preds))
            pins = f.decode(p)
            if pins is None or pins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                break
            if pins.id in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(pins.operands) in (2, 3) and pins.operands[0].reg == tracked_reg:
                src_op = pins.operands[0] if len(pins.operands) == 2 else pins.operands[1]
                k_op = pins.operands[-1]
                k_val = (k_op.imm & 0xffffffff) if k_op.type == A.ARM_OP_IMM else (
                    indirect.number(slicer.one(p, k_op.reg, 0), image) if k_op.type == A.ARM_OP_REG else None)
                if src_op.type == A.ARM_OP_REG and k_val is not None:
                    if pins.id in (A.ARM_INS_SUB, A.ARM_INS_SUBS):
                        k_val = (-k_val) & 0xffffffff
                    tracked_off = (tracked_off - k_val) & 0xffffffff
                    tracked_reg = src_op.reg
                    env.setdefault(tracked_reg, (1, 0, tracked_off))
                    cur = p
                    continue
            if pins.id in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(pins.operands) == 2 and pins.operands[0].reg == tracked_reg and pins.operands[1].type == A.ARM_OP_REG:
                tracked_reg = pins.operands[1].reg
                env.setdefault(tracked_reg, (1, 0, tracked_off))
                cur = p
                continue
            # Preserve any constant register loaded just before cmp
            if pins.id == A.ARM_INS_LDR and len(pins.operands) >= 2 and pins.operands[1].type == A.ARM_OP_MEM and pins.operands[1].mem.base == A.ARM_REG_PC:
                lit = loads_literal(pins, f.code[p][1])
                if lit and lit[1] == 4:
                    w = image.word(lit[0])
                    if w is not None:
                        env.setdefault(pins.operands[0].reg, c_expr(w))
            if any(op.type == A.ARM_OP_REG and op.reg == tracked_reg and op.access & 2 for op in pins.operands):
                break
            cur = p

        # Forward walk from `below` (unconditional steps + at most one branch split, max 50 steps)
        todo = [(below, env, 0, frozenset())]
        while todo:
            at, e, steps, visited = todo.pop()
            if steps > 50 or at in visited or at not in f.code:
                continue
            visited = visited | {at}
            ins = f.decode(at)
            if ins is None:
                continue
            # Stop on calls
            if ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                continue
            thumb = f.code[at][1]
            # Handle unconditional/conditional branches
            if ins.id == A.ARM_INS_B:
                if ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                    todo.append((ins.operands[0].imm, e, steps + 1, visited))
                elif ins.cc == A.ARM_CC_NE and ins.operands[0].imm > at:
                    # e.g. `adds r4, r0, r1; bne ok; blx assert; ok: ...`: follow non-null jump over assert
                    nxt_ins = f.decode(at + ins.size)
                    if nxt_ins is not None and nxt_ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX) and at + ins.size + nxt_ins.size == ins.operands[0].imm:
                        todo.append((ins.operands[0].imm, dict(e), steps + 1, visited))
                    else:
                        todo.append((at + ins.size, dict(e), steps + 1, visited))
                        # Also follow bne of a single-value check `cmp r_var, #K; bne tgt` (0 < K < n - 1),
                        # where the != K arm still spans [0, n - 1].
                        preds_b = f.before.get(at, ())
                        if len(preds_b) == 1 and ins.operands[0].imm != out_edge and n >= 3:
                            ci_b = f.decode(next(iter(preds_b)))
                            if ci_b is not None and ci_b.id == A.ARM_INS_CMP and len(ci_b.operands) == 2 and \
                                    ci_b.operands[0].type == A.ARM_OP_REG and ci_b.operands[1].type == A.ARM_OP_IMM and \
                                    e.get(ci_b.operands[0].reg) == (1, 0, 0) and 0 < ci_b.operands[1].imm < n - 1:
                                todo.append((ins.operands[0].imm, dict(e), steps + 1, visited))
                else:
                    # Only continue along fallthrough (e.g. past a null-pointer or bitmask guard),
                    # never jump into another conditional branch arm.
                    todo.append((at + ins.size, dict(e), steps + 1, visited))
                continue
            if _is_return(ins):
                record_expr(e.get(A.ARM_REG_R0), n, 0, True, found)
                continue
            if ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                # Conditional non-branch instruction: clobber its destination registers safely
                ne = dict(e)
                try:
                    for r in ins.regs_access()[1]:
                        ne.pop(r, None)
                except Exception:
                    pass
                todo.append((at + ins.size, ne, steps + 1, visited))
                continue

            ne = dict(e)
            ops, iid = ins.operands, ins.id
            if iid in _LOAD_SIZES and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM:
                mem = ops[1].mem
                dst = ops[0].reg
                if mem.base == A.ARM_REG_PC and not mem.index:
                    lit = loads_literal(ins, thumb)
                    w = image.word(lit[0]) if lit and lit[1] == 4 and iid == A.ARM_INS_LDR else None
                    if w is not None:
                        ne[dst] = c_expr(w)
                    else:
                        ne.pop(dst, None)
                elif mem.base != A.ARM_REG_SP:
                    base_e = ne.get(mem.base)
                    addr_e = base_e
                    if mem.index:
                        idx_e = ne.get(mem.index)
                        lsl = ops[1].shift.value if ops[1].shift.type == A.ARM_SFT_LSL else mem.lshift
                        if idx_e is not None and lsl:
                            idx_e = shl_expr(idx_e, lsl)
                        addr_e = sub_expr(base_e, idx_e) if ops[1].subtracted else add_expr(base_e, idx_e)
                    if addr_e is not None and mem.disp:
                        record_expr(add_expr(addr_e, c_expr(mem.disp)), n, _LOAD_SIZES[iid], False, found, base_expr=addr_e)
                    else:
                        record_expr(addr_e, n, _LOAD_SIZES[iid], False, found)
                    ne.pop(dst, None)
                else:
                    ne.pop(dst, None)
            elif iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2 and ops[0].type == A.ARM_OP_REG:
                v = eval_op(e, at, ops[1])
                if v is not None:
                    ne[ops[0].reg] = v
                else:
                    ne.pop(ops[0].reg, None)
            elif iid == A.ARM_INS_ADR and len(ops) == 2 and ops[0].type == A.ARM_OP_REG:
                base = (at + 4) & ~3 if thumb else at + 8
                ne[ops[0].reg] = c_expr(base + ops[1].imm)
            elif iid in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG:
                x = eval_op(e, at, ops[0] if len(ops) == 2 else ops[1])
                y = eval_op(e, at, ops[-1])
                v = add_expr(x, y) if iid == A.ARM_INS_ADD else sub_expr(x, y)
                if v is not None:
                    ne[ops[0].reg] = v
                else:
                    ne.pop(ops[0].reg, None)
            elif iid == A.ARM_INS_LSL and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG and ops[-1].type == A.ARM_OP_IMM:
                x = eval_op(e, at, ops[-2] if len(ops) == 3 else ops[0])
                v = shl_expr(x, ops[-1].imm)
                if v is not None:
                    ne[ops[0].reg] = v
                else:
                    ne.pop(ops[0].reg, None)
            elif iid == A.ARM_INS_LSR and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG and ops[-1].type == A.ARM_OP_IMM:
                x = eval_op(e, at, ops[-2] if len(ops) == 3 else ops[0])
                v = lsr_expr(x, ops[-1].imm)
                if v is not None:
                    ne[ops[0].reg] = v
                else:
                    ne.pop(ops[0].reg, None)
            elif iid == A.ARM_INS_MUL and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG:
                x = eval_op(e, at, ops[-2])
                y = eval_op(e, at, ops[-1])
                v = mul_expr(x, y)
                if v is not None:
                    ne[ops[0].reg] = v
                else:
                    ne.pop(ops[0].reg, None)
            elif iid == A.ARM_INS_CMP:
                # A second compare on a value derived from Var (other than a null check `cmp ptr, #0`)
                # narrows or shifts to a different sub-range, handled by its own entry in cmps.
                if ops and ops[0].type == A.ARM_OP_REG:
                    ev = e.get(ops[0].reg)
                    is_null_chk = len(ops) == 2 and ops[1].type == A.ARM_OP_IMM and ops[1].imm == 0
                    if ev is not None and ev[0] != 0 and not is_null_chk:
                        continue
            else:
                try:
                    for r in ins.regs_access()[1]:
                        ne.pop(r, None)
                except Exception:
                    pass
            if not writes_pc(ins) and iid != A.ARM_INS_BX:
                todo.append((at + ins.size, ne, steps + 1, visited))
    return found


def _cmp_branch(f, cat, max_skip=4):
    """Find the conditional branch following a cmp at cat, skipping up to
    max_skip straight-line non-flag-updating instructions."""
    ins = f.decode(cat)
    if ins is None:
        return None, None
    cur, prev = cat + ins.size, cat
    for _ in range(max_skip + 1):
        if f.before.get(cur) != {prev}:
            return None, None
        bi = f.decode(cur)
        if bi is None:
            return None, None
        if bi.id == A.ARM_INS_B:
            return cur, bi
        if (bi.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID) or bi.update_flags
                or bi.id in (A.ARM_INS_BL, A.ARM_INS_BLX, A.ARM_INS_BX,
                             A.ARM_INS_CMP, A.ARM_INS_CMN, A.ARM_INS_TST, A.ARM_INS_TEQ)
                or writes_pc(bi)):
            return None, None
        prev, cur = cur, cur + bi.size
    return None, None


def _merge_overlapping(ranges):
    """Strictly overlapping (start, end) as one, keeping touching objects separate."""
    found = []
    for a, b in sorted(ranges):
        if found and a < found[-1][1]:
            found[-1] = found[-1][0], max(found[-1][1], b)
        else:
            found.append((a, b))
    return found


def bounded_tables(image, listing, bodies, jumps=None, funcs=None):
    """Tables in CODE segments whose bounds the code proves: direct unsigned
    cmp+branch (including right-shifted index and returned entry pointers),
    conditional ARM loads, counting loops (including uint8/uint16 counters),
    and binary searches. Returns (merged_ranges, table_records) where each
    record is (fn, start, count, stride)."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}
    spans = []
    records = []

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    def const_op(slicer, at, op):
        if op.type == A.ARM_OP_IMM:
            return op.imm & 0xffffffff
        if op.type == A.ARM_OP_REG:
            return indirect.number(slicer.one(at, op.reg, 0), image)
        return None

    for fn in _data_functions(image, listing, bodies):
        f = get_func(fn)
        slicer = DataSlicer(image, f, fn)
        after = collections.defaultdict(set)
        for to, froms in f.before.items():
            for q in froms:
                after[q].add(to)

        # Binary search tables
        for a, b, n, sc in _bsearch_tables(image, f, slicer, code_u, indirect):
            spans.append((a, b))
            records.append((fn, a, n, sc))

        # Self-indexed asserted tables: `ldr r1, [base, id*stride]; cmp r1, id; beq ok; bl/blx assert`
        aux_slicer = DataSlicer(image, f, fn)
        for cat in sorted(f.code):
            ci = f.decode(cat)
            if ci is None or ci.id != A.ARM_INS_CMP or len(ci.operands) != 2:
                continue
            cnxt, br = _cmp_branch(f, cat, max_skip=2)
            if br is None or br.cc != A.ARM_CC_EQ:
                continue
            fall = cnxt + br.size
            fi = f.decode(fall)
            if fi is None or fi.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or fall + fi.size != br.operands[0].imm:
                continue
            aux_slicer.seen = 0
            op0 = _strip_zext(aux_slicer.operand(cat, ci.operands[0], 0), indirect)
            op1 = _strip_zext(aux_slicer.operand(cat, ci.operands[1], 0), indirect)
            for lv, iv in ((op0, op1), (op1, op0)):
                if lv.what == "load" and lv.b in (2, 4):
                    ex = _extract_table_expr(lv.a, indirect)
                    if ex is not None and ex[0] == iv and ex[3] == 0 and ex[1] >= 4:
                        _, stride, base, _ = ex
                        fmt = "<H" if lv.b == 2 else "<I"
                        n = 0
                        while n < MAX_ENTRIES:
                            raw = image.read(base + n * stride, lv.b)
                            if len(raw) != lv.b or struct.unpack(fmt, raw)[0] != n:
                                break
                            n += 1
                        if n >= 4 and _fits_code_seg(image, code_u, base, n * stride):
                            spans.append((base, base + n * stride))
                            records.append((fn, base, n, stride))

        # In-function constant-base pointer-stepping loops (step-up with step1 and countdown)
        ptr_steps = []
        for inc_at in sorted(f.code):
            ins = f.decode(inc_at)
            if ins is None or ins.id not in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS):
                continue
            if len(ins.operands) not in (2, 3) or ins.operands[-1].type != A.ARM_OP_IMM:
                continue
            sr = ins.operands[0].reg if len(ins.operands) == 2 else ins.operands[1].reg
            step = ins.operands[-1].imm
            if ins.operands[0].reg == sr and 1 <= step <= 64:
                aux_slicer.seen = 0
                origs = aux_slicer.origins(inc_at, sr, 0)
                if not any(indirect.looped(v) for v in origs):
                    continue
                nl = [indirect.number(v, image) for v in origs if not indirect.looped(v)]
                nl = [x for x in nl if x is not None and x >= NUMBERS and _in_code_seg(image, x)]
                if len(set(nl)) == 1:
                    ptr_steps.append((nl[0], step if ins.id == A.ARM_INS_ADD else -step, inc_at))
        if ptr_steps:
            for cat in sorted(f.code):
                ci = f.decode(cat)
                if ci is None or ci.id != A.ARM_INS_CMP or len(ci.operands) != 2 or ci.operands[0].type != A.ARM_OP_REG:
                    continue
                cnxt, br = _cmp_branch(f, cat, max_skip=2)
                if br is None:
                    continue
                aux_slicer.seen = 0
                rhs = const_op(aux_slicer, cat, ci.operands[1])
                if rhs is None or rhs > MAX_ENTRIES:
                    continue
                if br.cc in _BELOW_LOOP:
                    aux_slicer.seen = 0
                    lhs = _strip_zext(aux_slicer.one(cat, ci.operands[0].reg, 0), indirect)
                    lp, lk = indirect.terms(lhs)
                    if len(lp) == 1 and lp[0].what == "step1" and lk in (0, 1):
                        _, eq = _BELOW_LOOP[br.cc]
                        n = rhs + eq
                        inc_at_c = lp[0].b[0]
                        if 0 < n <= MAX_ENTRIES:
                            for base, st, pinc in ptr_steps:
                                if abs(pinc - inc_at_c) <= 12:
                                    lo_a = base if st > 0 else base + (n - 1) * st
                                    sz = n * abs(st)
                                    if _fits_code_seg(image, code_u, lo_a, sz):
                                        spans.append((lo_a, lo_a + sz))
                                        records.append((fn, lo_a, n, abs(st)))
                if rhs == 0 and br.cc in (A.ARM_CC_NE, A.ARM_CC_GT):
                    body_start = br.operands[0].imm
                    if not (body_start < cat and body_start in f.code):
                        continue
                    dec_at = dec_reg = None
                    cur = cat
                    for _ in range(6):
                        preds = f.before.get(cur, ())
                        if len(preds) != 1:
                            break
                        p = next(iter(preds))
                        pi = f.decode(p)
                        if pi is not None and pi.id in (A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(pi.operands) in (2, 3) and pi.operands[-1].type == A.ARM_OP_IMM and pi.operands[-1].imm == 1:
                            sr = pi.operands[0].reg if len(pi.operands) == 2 else pi.operands[1].reg
                            if pi.operands[0].reg == sr:
                                dec_at, dec_reg = p, sr
                                break
                        cur = p
                    if dec_at is None:
                        continue
                    ext_preds = [q for node in f.code if body_start <= node <= cat for q in f.before.get(node, ()) if q < body_start or q > cnxt]
                    init_n = None
                    if len(ext_preds) == 1:
                        p = ext_preds[0]
                        for _ in range(18):
                            pi = f.decode(p)
                            if pi is None:
                                break
                            if pi.id in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(pi.operands) == 2 and pi.operands[0].reg == dec_reg and pi.operands[1].type == A.ARM_OP_IMM:
                                init_n = pi.operands[1].imm
                                break
                            if pi.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                                break
                            ps = f.before.get(p, ())
                            if len(ps) != 1:
                                break
                            p = next(iter(ps))
                    if init_n is not None and 0 < init_n <= MAX_ENTRIES:
                        for base, st, pinc in ptr_steps:
                            if body_start <= pinc < cat:
                                lo_a = base if st > 0 else base + (init_n - 1) * st
                                sz = init_n * abs(st)
                                if _fits_code_seg(image, code_u, lo_a, sz):
                                    spans.append((lo_a, lo_a + sz))
                                    records.append((fn, lo_a, init_n, abs(st)))

        # Collect table accesses: memory loads, and returned &table[idx] pointers
        accesses = []   # (at, acc_sz, idx, scale, first, rsh, cc, is_ptr)
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None:
                continue
            if ins.id in _LOAD_SIZES and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_MEM:
                mem = ins.operands[1].mem
                if mem.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                    continue
                val = slicer.value(at, ins, ins.operands[0].reg, 0)
                vals = val.a if val.what == "several" else (val,)
                for lv in vals:
                    if lv.what != "load":
                        continue
                    ex = _extract_table_expr(lv.a, indirect)
                    if ex is not None:
                        accesses.append((at, lv.b, ex[0], ex[1], ex[2], ex[3], ins.cc, False))
            elif _is_return(ins):
                for rv in slicer.origins(at, A.ARM_REG_R0, 0):
                    ex = _extract_table_expr(rv, indirect)
                    if ex is not None and ex[1] >= 2 and ex[3] == 0:
                        accesses.append((at, ex[1], ex[0], ex[1], ex[2], 0, ins.cc, True))
        if not accesses:
            continue

        # Collect cmp (+ optional branch) instructions
        cmps = []
        for at in sorted(f.code):
            ins = f.decode(at)
            if (ins is None or ins.id != A.ARM_INS_CMP or ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
                    or len(ins.operands) != 2 or ins.operands[0].type != A.ARM_OP_REG):
                continue
            rhs = const_op(slicer, at, ins.operands[1])
            if rhs is None or rhs > MAX_ENTRIES:
                continue
            lhs = _strip_zext(slicer.one(at, ins.operands[0].reg, 0), indirect)
            nxt, br = _cmp_branch(f, at)
            if br is not None:
                cmps.append((at, nxt, br, lhs, rhs))
            else:
                cmps.append((at, None, None, lhs, rhs))

        # Forward symbolic walk from every unsigned cmp+branch (`cmp r, N; blo/bls/bhs/bhi`)
        for a, b, rec_base, n, sc in _forward_cmp_tables(image, f, slicer, fn, code_u, indirect, cmps):
            spans.append((a, b))
            records.append((fn, rec_base, n, sc))

        dom_cache = {}

        def dominates(cnxt, below, target_at):
            key = (cnxt, below)
            seen = dom_cache.get(key)
            if seen is None:
                todo, seen = [fn], set()
                while todo:
                    x = todo.pop()
                    if x not in seen:
                        seen.add(x)
                        for t in after[x]:
                            if (x, t) != (cnxt, below):
                                todo.append(t)
                dom_cache[key] = seen
            return target_at not in seen

        loop_cache = {}

        def in_loop(in_side, cnxt, target_at):
            key = (in_side, cnxt)
            seen = loop_cache.get(key)
            if seen is None:
                todo, seen = [in_side], set()
                while todo:
                    x = todo.pop()
                    if x not in seen:
                        seen.add(x)
                        if x != cnxt:
                            todo.extend(after[x])
                loop_cache[key] = seen
            return target_at in seen

        def reaches(src, dst, stop=None):
            todo, seen = [src], set()
            while todo:
                x = todo.pop()
                if x == stop:
                    continue
                if x == dst:
                    return True
                if x not in seen:
                    seen.add(x)
                    todo.extend(after[x])
            return False

        for at, acc_sz, idx, scale, first, rsh, acc_cc, is_ptr in accesses:
            # 1. Conditional ARM load directly after cmp
            if not is_ptr and rsh == 0 and acc_cc in (A.ARM_CC_LO, A.ARM_CC_LS) and not _has_unbounded(idx):
                idx_parts, idx_k = indirect.terms(idx)
                cur = at
                for _ in range(10):
                    preds = f.before.get(cur, ())
                    if len(preds) != 1:
                        break
                    p = next(iter(preds))
                    pins = f.decode(p)
                    if pins is None:
                        break
                    if pins.id == A.ARM_INS_CMP and len(pins.operands) == 2 and pins.operands[0].type == A.ARM_OP_REG:
                        rhs = const_op(slicer, p, pins.operands[1])
                        if rhs is not None and rhs <= MAX_ENTRIES:
                            lhs = _strip_zext(slicer.one(p, pins.operands[0].reg, 0), indirect)
                            lparts, lk = indirect.terms(lhs)
                            if lparts == idx_parts:
                                n = rhs + (1 if acc_cc == A.ARM_CC_LS else 0)
                                start = (first + scale * ((idx_k - lk) & 0xffffffff)) & 0xffffffff
                                size = (n - 1) * scale + acc_sz if n > 0 else 0
                                if 0 < n <= MAX_ENTRIES and _fits_code_seg(image, code_u, start, size):
                                    spans.append((start, start + size))
                                    records.append((fn, start, n, scale))
                        break
                    if pins.update_flags or pins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                        break
                    cur = p

            # 2. Counting loop (step +1, optional uint8/uint16 zero-extension)
            if not is_ptr and rsh == 0 and idx.what == "step1":
                width, (inc_at, _) = idx.a, idx.b
                for cat, cnxt, br, lhs, rhs in cmps:
                    if br is None or br.cc not in _BELOW_LOOP:
                        continue
                    lparts, lk = indirect.terms(lhs)
                    if lparts != [idx] or lk not in (0, 1):
                        continue
                    taken, eq = _BELOW_LOOP[br.cc]
                    in_side = br.operands[0].imm if taken else cnxt + br.size
                    out_side = cnxt + br.size if taken else br.operands[0].imm
                    if in_side == out_side:
                        continue
                    n = rhs + eq
                    if not (0 < n <= MAX_ENTRIES and n <= (1 << width) - 1):
                        continue
                    if (in_loop(in_side, cnxt, at) and reaches(at, cat)
                            and not (reaches(at, inc_at, cnxt) and reaches(inc_at, at, cnxt))):
                        size = (n - 1) * scale + acc_sz
                        if _fits_code_seg(image, code_u, first, size):
                            spans.append((first, first + size))
                            records.append((fn, first, n, scale))
                continue

            # 3. Direct unsigned-compare bound (including rshift)
            if _has_unbounded(idx):
                continue
            idx_parts, idx_k = indirect.terms(idx)
            for cat, cnxt, br, lhs, rhs in cmps:
                if br is None or br.cc not in _BELOW_U:
                    continue
                lparts, lk = indirect.terms(lhs)
                if lparts != idx_parts:
                    continue
                taken, eq = _BELOW_U[br.cc]
                below = br.operands[0].imm if taken else cnxt + br.size
                out = cnxt + br.size if taken else br.operands[0].imm
                if below == out or not dominates(cnxt, below, at):
                    continue
                n_raw = rhs + eq
                if not 0 < n_raw <= MAX_ENTRIES:
                    continue
                if rsh > 0:
                    if idx_k != 0 or (lk & ((1 << rsh) - 1)) != 0:
                        continue
                    lo_val = (-lk) & 0xffffffff
                    if lo_val & 0x80000000:
                        continue
                    n = ((n_raw - 1) >> rsh) + 1
                    start = (first + scale * (lo_val >> rsh)) & 0xffffffff
                else:
                    n = n_raw
                    start = (first + scale * ((idx_k - lk) & 0xffffffff)) & 0xffffffff
                if is_ptr and start & (min(scale, 4) - 1):
                    continue
                size = n * scale if is_ptr else (n - 1) * scale + acc_sz
                if 0 < n <= MAX_ENTRIES and _fits_code_seg(image, code_u, start, size):
                    spans.append((start, start + size))
                    records.append((fn, start, n, scale))

    return _merge_overlapping(spans), sorted(set(records))


def copied_objects(image, parts, listing, bodies, jumps=None, copy_fns=None, funcs=None):
    """(start, end) of constant-length copies from CODE segments: direct calls
    (or veneer calls) to copy_fns (address -> tuple of source registers, length
    in r2), and inline ldm loads from a constant address."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}
    owner = _owner_map(bodies)

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    spans = []
    if copy_fns:
        targets = dict(copy_fns)
        for v, t in _veneer_targets(image, parts).items():
            if t in targets:
                targets[v] = targets[t]
        for addr, (_, thumb) in listing.code.items():
            if addr in listing.loose:
                continue
            ins = image.decode(addr, thumb, need_regs=False)
            if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
                continue
            src_regs = targets.get(ins.operands[0].imm)
            if not src_regs:
                continue
            fn = owner(addr)
            if fn is None:
                continue
            f = get_func(fn)
            slicer = DataSlicer(image, f, fn)
            length = indirect.number(slicer.one(addr, A.ARM_REG_R2, 0), image)
            if length is not None and 0 < length <= MAX_COPY:
                for reg in src_regs:
                    for src in indirect.numbers(slicer.origins(addr, reg, 0), image):
                        if _fits_code_seg(image, code_u, src, length):
                            spans.append((src, src + length))
            elif length is None:
                # Equality-narrowed arm copies (`cmp r, #K; beq/bne` -> constant r2 and src)
                for cat in sorted(f.code):
                    if not (addr - 64 <= cat < addr):
                        continue
                    ci = f.decode(cat)
                    if ci is None or ci.id != A.ARM_INS_CMP or len(ci.operands) != 2 or ci.operands[0].type != A.ARM_OP_REG or ci.operands[1].type != A.ARM_OP_IMM:
                        continue
                    cnxt, br = _cmp_branch(f, cat, max_skip=1)
                    if br is None or br.cc not in (A.ARM_CC_EQ, A.ARM_CC_NE):
                        continue
                    eq_edge = br.operands[0].imm if br.cc == A.ARM_CC_EQ else cnxt + br.size
                    cur, env = eq_edge, {ci.operands[0].reg: ci.operands[1].imm}
                    for _ in range(15):
                        if cur == addr:
                            ln = env.get(A.ARM_REG_R2)
                            if ln is not None and 0 < ln <= MAX_COPY:
                                for reg in src_regs:
                                    src = env.get(reg)
                                    if src is not None and _fits_code_seg(image, code_u, src, ln):
                                        spans.append((src, src + ln))
                            break
                        if cur not in f.code:
                            break
                        x = f.decode(cur)
                        if x is None or x.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                            break
                        if x.id == A.ARM_INS_B:
                            if x.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                                cur = x.operands[0].imm
                                continue
                            break
                        ops = x.operands
                        if x.id == A.ARM_INS_LDR and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM and ops[1].mem.base == A.ARM_REG_PC:
                            lit = loads_literal(x, f.code[cur][1])
                            w = image.word(lit[0]) if lit and lit[1] == 4 else None
                            if w is not None:
                                env[ops[0].reg] = w
                            else:
                                env.pop(ops[0].reg, None)
                        elif x.id in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2:
                            if ops[1].type == A.ARM_OP_IMM:
                                env[ops[0].reg] = ops[1].imm
                            elif ops[1].type == A.ARM_OP_REG and ops[1].reg in env:
                                env[ops[0].reg] = env[ops[1].reg]
                            else:
                                env.pop(ops[0].reg, None)
                        elif x.id == A.ARM_INS_LSL and len(ops) in (2, 3) and ops[-1].type == A.ARM_OP_IMM:
                            sr = ops[-2].reg if len(ops) == 3 else ops[0].reg
                            if sr in env:
                                env[ops[0].reg] = (env[sr] << ops[-1].imm) & 0xffffffff
                            else:
                                env.pop(ops[0].reg, None)
                        elif x.id in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(ops) in (2, 3) and ops[-1].type == A.ARM_OP_IMM:
                            sr = ops[0].reg if len(ops) == 2 else ops[1].reg
                            if sr in env:
                                env[ops[0].reg] = ((env[sr] + ops[-1].imm) if x.id == A.ARM_INS_ADD else (env[sr] - ops[-1].imm)) & 0xffffffff
                            else:
                                env.pop(ops[0].reg, None)
                        cur += x.size
    # Inline ldm from a constant address in CODE segments
    ldm_spans = []
    for fn in _data_functions(image, listing, bodies):
        f = get_func(fn)
        slicer = DataSlicer(image, f, fn)
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id != A.ARM_INS_LDM or not ins.operands or ins.operands[0].reg == A.ARM_REG_SP:
                continue
            base = indirect.number(slicer.one(at, ins.operands[0].reg, 0), image)
            nbytes = 4 * (len(ins.operands) - 1)
            if base is not None and _fits_code_seg(image, code_u, base, nbytes):
                ldm_spans.append((base, base + nbytes))
    return sorted(set(spans) | set(merged(ldm_spans)))


def registered_tables(image, parts, listing, bodies, jumps, specs, funcs=None):
    """(start, end) of tables registered by calls to specs:
    [(fn_addr, ptr_reg, count_reg, elem_size)]."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}
    owner = _owner_map(bodies)

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    by_fn = {fn_addr: (ptr_reg, count_reg, elem_size) for fn_addr, ptr_reg, count_reg, elem_size in specs}
    for v, t in _veneer_targets(image, parts).items():
        if t in by_fn:
            by_fn[v] = by_fn[t]
    spans = []
    for addr, (_, thumb) in listing.code.items():
        if addr in listing.loose:
            continue
        ins = image.decode(addr, thumb, need_regs=False)
        if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
            continue
        spec = by_fn.get(ins.operands[0].imm)
        if spec is None:
            continue
        fn = owner(addr)
        if fn is None:
            continue
        ptr_reg, count_reg, elem_size = spec
        slicer = DataSlicer(image, get_func(fn), fn)
        ptr = indirect.number(slicer.one(addr, ptr_reg, 0), image)
        cnt = indirect.number(slicer.one(addr, count_reg, 0), image)
        if ptr is not None and cnt is not None and 0 < cnt <= MAX_ENTRIES and _fits_code_seg(image, code_u, ptr, cnt * elem_size):
            spans.append((ptr, ptr + cnt * elem_size))
    return sorted(set(spans))


def follow_fixed_descriptors(image, code_u, tables, ptr_off, target_size):
    """Follow pointer words at +ptr_off in each (base, count, stride) table to
    fixed-size objects of target_size bytes."""
    spans = []
    for base, count, stride in tables:
        for i in range(count):
            ptr = image.word(base + i * stride + ptr_off)
            if ptr is not None and _fits_code_seg(image, code_u, ptr, target_size):
                spans.append((ptr, ptr + target_size))
    return sorted(set(spans))


def paired_descriptors(image, code_u, records, ptr_off, count_off, count_size, elem_size):
    """For each descriptor record address, read a pointer at +ptr_off and a
    count (2 or 4 bytes) at +count_off, returning (ptr, ptr + count * elem_size)."""
    fmt = "<H" if count_size == 2 else "<I"
    spans = []
    for rec in records:
        ptr = image.word(rec + ptr_off)
        raw = image.read(rec + count_off, count_size)
        if ptr is None or len(raw) != count_size:
            continue
        cnt = struct.unpack(fmt, raw)[0]
        size = cnt * elem_size
        if 0 < size <= MAX_COPY and _fits_code_seg(image, code_u, ptr, size):
            spans.append((ptr, ptr + size))
    return sorted(set(spans))


def bitmap_table_range(image, code_u, first_level, data_base, elem_size):
    """For 4-byte (u16 base_index, u16 16-bit bitmask) first-level tables
    [(base, count)], return [(data_base, data_base + max_entries * elem_size)]."""
    mx = 0
    for base, count in first_level:
        for i in range(count):
            raw = image.read(base + 4 * i, 4)
            if len(raw) != 4:
                continue
            idx, mask = struct.unpack("<HH", raw)
            if mask:
                mx = max(mx, idx + mask.bit_count())
    size = mx * elem_size
    if size > 0 and _fits_code_seg(image, code_u, data_base, size):
        return [(data_base, data_base + size)]
    return []


def count_prefixed_subtables(image, code_u, index_base, index_count, index_stride, off_field, off_scale, sub_base, elem_size):
    """For a bounded index table whose entries hold a u16 offset into sub_base,
    where each subtable starts with a u16 count followed by count * elem_size
    bytes, return the subtable spans."""
    spans = []
    for i in range(index_count):
        raw_off = image.read(index_base + i * index_stride + off_field, 2)
        if len(raw_off) != 2:
            continue
        sub = sub_base + struct.unpack("<H", raw_off)[0] * off_scale
        raw_cnt = image.read(sub, 2)
        if len(raw_cnt) != 2:
            continue
        cnt = struct.unpack("<H", raw_cnt)[0]
        size = 2 + cnt * elem_size
        if cnt <= MAX_ENTRIES and _fits_code_seg(image, code_u, sub, size):
            spans.append((sub, sub + size))
    return sorted(set(spans))


def walk_tagged(image, start, word_counts, terminators, limit=1024, *, layout=None):
    """Byte length of a 32-bit tagged record stream at start: each tag is a
    word followed by word_counts[tag] payload words, ending after a word in
    terminators; None if an unknown tag or segment end is reached."""
    if start < NUMBERS or start & 3 or not _in_code_seg(image, start):
        return None
    at = start
    for _ in range(limit):
        tag = image.word(at)
        if tag is None:
            return None
        if layout is not None:
            layout.append((at - start, tag))
        if tag in terminators:
            return at + 4 - start
        n = word_counts.get(tag)
        if n is None:
            return None
        at += 4 * (1 + n)
    return None


def matching_tagged_tables(image, parts, code_u, layouts):
    """Require the complete sequence of tag words at the same payload
    offsets as a passed stream, including its terminator. Skip short
    or repetitive layouts. Payloads need not match."""
    by_first = collections.defaultdict(set)
    for layout in layouts:
        if len(layout) >= 5 and len({tag for _, tag in layout[:-1]}) >= 3:
            by_first[layout[0][1]].add(layout)
    spans = set()
    for part in parts:
        if part.name not in CODE:
            continue
        for first, patterns in by_first.items():
            key = struct.pack("<I", first)
            pos = part.data.find(key)
            while pos >= 0:
                start = part.address + pos
                if not start & 3:
                    for pattern in patterns:
                        size = pattern[-1][0] + 4
                        if _fits_code_seg(image, code_u, start, size) and all(
                                image.word(start + off) == tag for off, tag in pattern):
                            spans.add((start, start + size))
                pos = part.data.find(key, pos + 1)
    return sorted(spans)


def window_streams(image, parts, listing, counts):
    """Recognize a window by its handler, ID and complete tagged stream.
    The optional leading mode is a separate tag with one argument."""
    if any(counts.get(tag) != 1 for tag in (0xf000, 0xf001, 0xf002)):
        return []
    code_u = Units(listing.code)
    spans = []
    key = struct.pack("<I", 0xf001)
    for part in parts:
        if part.name not in CODE:
            continue
        pos = part.data.find(key)
        while pos >= 0:
            start = part.address + pos
            pos = part.data.find(key, pos + 1)
            if start & 3 or image.word(start + 8) != 0xf002:
                continue
            handler, ident = image.word(start + 4), image.word(start + 12)
            if handler is None or ident is None or not 0 < ident < (64 << 16):
                continue
            entry = handler & ~1
            if entry not in listing.functions or entry not in listing.code or entry in listing.loose:
                continue
            if listing.code[entry][1] != (handler & 1):
                continue
            if start >= part.address + 8 and image.word(start - 8) == 0xf000:
                if image.word(start - 4) <= 3:
                    start -= 8
            layout = []
            size = walk_tagged(image, start, counts, {0xf029}, layout=layout)
            kinds = {tag for _, tag in layout[:-1] if tag != 0xf000}
            if size and len(kinds) >= 3 and _fits_code_seg(image, code_u, start, size):
                spans.append((start, start + size))
    return spans


def tagged_tables(image, parts, listing, bodies, jumps, specs, funcs=None):
    """(start, end) of tagged streams passed to functions in specs:
    [(fn_addr, ptr_reg, word_counts, terminators)], including 1-2 hop
    parameter-forwarding wrappers, RAM-global handoffs and other streams
    with matching layouts."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}
    owner = _owner_map(bodies)

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    veneers = _veneer_targets(image, parts)
    by_fn = {fn_addr: (ptr_reg, word_counts, terminators) for fn_addr, ptr_reg, word_counts, terminators in specs}
    for v, t in veneers.items():
        if t in by_fn:
            by_fn[v] = by_fn[t]

    # Collect call sites to tagged functions, and also discover 1-2 hop parameter
    # wrappers and RAM globals read into tagged call arguments.
    ram_globals = {}  # glob_addr -> (word_counts, terminators)
    for _ in range(2):
        new_fn = {}
        for addr, (_, thumb) in listing.code.items():
            if addr in listing.loose:
                continue
            ins = image.decode(addr, thumb, need_regs=False)
            if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
                continue
            spec = by_fn.get(ins.operands[0].imm)
            if spec is None:
                continue
            fn = owner(addr)
            if fn is None:
                continue
            ptr_reg, word_counts, terminators = spec
            f = get_func(fn)
            slicer = DataSlicer(image, f, fn)
            spills = _prologue_param_spills(f, fn)
            for orig in slicer.origins(addr, ptr_reg, 0):
                if fn not in by_fn:
                    pidx = _resolve_param(f, orig, spills, indirect)
                    if pidx is not None and 0 <= pidx < 4:
                        new_fn[fn] = (_ARG_REGS[pidx], word_counts, terminators)
                if orig.what == "load" and orig.b == 4:
                    g = indirect.number(orig.a, image)
                    if g is not None and not _in_code_seg(image, g) and 0x04000000 <= g < 0x05000000:
                        ram_globals.setdefault(g, (word_counts, terminators))
        if not new_fn:
            break
        for wfn, wspec in new_fn.items():
            by_fn[wfn] = wspec
            for v, t in veneers.items():
                if t == wfn:
                    by_fn[v] = wspec

    spans = []
    layouts = set()

    def record(v, counts, terms):
        layout = []
        size = walk_tagged(image, v, counts, terms, layout=layout)
        if size is not None and _fits_code_seg(image, code_u, v, size):
            spans.append((v, v + size))
            layouts.add(tuple(layout))

    # Trace writers to any RAM global passed to a tagged caller (both constant
    # ROM pointers stored directly and wrapper functions storing a parameter).
    if ram_globals:
        glob_wrappers = {}
        for fn in _data_functions(image, listing, bodies):
            f = get_func(fn)
            has_str = any(f.decode(at) is not None and f.decode(at).id == A.ARM_INS_STR for at in f.code)
            if not has_str:
                continue
            slicer = DataSlicer(image, f, fn)
            spills = None
            for at in sorted(f.code):
                ins = f.decode(at)
                if ins is None or ins.id != A.ARM_INS_STR or len(ins.operands) < 2 or ins.operands[1].type != A.ARM_OP_MEM:
                    continue
                mem = ins.operands[1].mem
                if mem.base == A.ARM_REG_SP or mem.index:
                    continue
                base = indirect.number(slicer.one(at, mem.base, 0), image)
                if base is None:
                    continue
                g = (base + mem.disp) & 0xffffffff
                g_spec = ram_globals.get(g)
                if g_spec is None:
                    continue
                wc, terms = g_spec
                val_reg = ins.operands[0].reg
                for orig in slicer.origins(at, val_reg, 0):
                    v = indirect.number(orig, image)
                    if v is not None and _in_code_seg(image, v):
                        record(v, wc, terms)
                    elif fn not in by_fn:
                        if spills is None:
                            spills = _prologue_param_spills(f, fn)
                        pidx = _resolve_param(f, orig, spills, indirect)
                        if pidx is not None and 0 <= pidx < 4:
                            glob_wrappers[fn] = (_ARG_REGS[pidx], wc, terms)
        for wfn, wspec in glob_wrappers.items():
            by_fn[wfn] = wspec
            for v, t in veneers.items():
                if t == wfn:
                    by_fn[v] = wspec

    for addr, (_, thumb) in listing.code.items():
        if addr in listing.loose:
            continue
        ins = image.decode(addr, thumb, need_regs=False)
        if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
            continue
        spec = by_fn.get(ins.operands[0].imm)
        if spec is None:
            continue
        fn = owner(addr)
        if fn is None:
            continue
        ptr_reg, word_counts, terminators = spec
        slicer = DataSlicer(image, get_func(fn), fn)
        for v in indirect.numbers(slicer.origins(addr, ptr_reg, 0), image):
            record(v, word_counts, terminators)
    spans.extend(matching_tagged_tables(image, parts, code_u, layouts))
    return sorted(set(spans))


_SENTINEL_VALS = frozenset({0, 0xff, 0xffff, 0xffffffff, 0xfe, 0xfffe})
_STORE_SIZES = {A.ARM_INS_STR: 4, A.ARM_INS_STRH: 2, A.ARM_INS_STRB: 1, A.ARM_INS_STRD: 8}
_STORE_MANY = {A.ARM_INS_STM, A.ARM_INS_STMDA, A.ARM_INS_STMDB, A.ARM_INS_STMIB}


def _reaches(after, src, dst, avoid_edge=None):
    todo, seen = [src], set()
    while todo:
        x = todo.pop()
        if x == dst:
            return True
        if x not in seen:
            seen.add(x)
            for t in after[x]:
                if avoid_edge is not None and (x, t) == avoid_edge:
                    continue
                todo.append(t)
    return False


def _cycle_cut(after, br_at, cont_edge, exit_edge, inc_at):
    """Whether (br_at, cont_edge) is a required gate on every cycle through
    inc_at, cont_edge reaches inc_at, and exit_edge strictly leaves the loop."""
    if exit_edge == cont_edge or _reaches(after, exit_edge, inc_at):
        return False
    todo, seen = list(after[inc_at]), set()
    while todo:
        x = todo.pop()
        if x == inc_at:
            return False
        if x not in seen:
            seen.add(x)
            for t in after[x]:
                if (x, t) != (br_at, cont_edge):
                    todo.append(t)
    return _reaches(after, cont_edge, inc_at)


def sentinel_tables(image, parts, listing, bodies, jumps=None, copy_fns=None, funcs=None):
    """Tables in CODE segments scanned by a step-1 counting loop starting at 0
    with no constant counter bound, whose proven loop-exiting check (cycle-cut
    for the increment) compares either a loaded field against a canonical
    sentinel or n bytes via a compare function (memcmp/strncmp) against a
    constant or stack-copied ROM sentinel. Returns (merged_spans, records)."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    memcpy_fns, memcmp_fns = set(), set()
    if copy_fns:
        veneers = _veneer_targets(image, parts)
        for addr, regs in copy_fns.items():
            (memcmp_fns if len(regs) == 2 else memcpy_fns).add(addr)
        for v, t in veneers.items():
            if t in memcmp_fns:
                memcmp_fns.add(v)
            elif t in memcpy_fns:
                memcpy_fns.add(v)

    spans, records = [], []
    for fn in _data_functions(image, listing, bodies):
        f = get_func(fn)
        slicer = DataSlicer(image, f, fn)
        after = collections.defaultdict(set)
        for to, froms in f.before.items():
            for q in froms:
                after[q].add(to)

        step_loads, memcmp_sites, stack_inits = [], [], {}
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None:
                continue
            if ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX) and ins.operands and ins.operands[0].type == A.ARM_OP_IMM:
                tgt = ins.operands[0].imm
                if tgt in memcpy_fns:
                    dst = slicer.one(at, A.ARM_REG_R0, 0)
                    src = indirect.number(slicer.one(at, A.ARM_REG_R1, 0), image)
                    ln = indirect.number(slicer.one(at, A.ARM_REG_R2, 0), image)
                    if src is not None and ln is not None and 0 < ln <= 4096:
                        pts, off = indirect.terms(dst)
                        if pts == [indirect.Value("sp")]:
                            stack_inits[off] = (src, ln)
                elif tgt in memcmp_fns:
                    memcmp_sites.append(at)
            elif ins.id in _LOAD_SIZES and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_MEM:
                mem = ins.operands[1].mem
                if mem.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                    continue
                val = slicer.value(at, ins, ins.operands[0].reg, 0)
                vals = val.a if val.what == "several" else (val,)
                for lv in vals:
                    if lv.what != "load":
                        continue
                    ex = _extract_table_expr(lv.a, indirect)
                    if ex is not None and ex[0].what == "step1" and ex[3] == 0:
                        step_loads.append((at, lv.b, ex[0], ex[1], ex[2], lv))

        if not step_loads and not memcmp_sites:
            continue

        # Any step1 counter compared directly to a constant has a counting bound, not a sentinel bound.
        bounded_step1s = set()
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id != A.ARM_INS_CMP or len(ins.operands) != 2 or ins.operands[0].type != A.ARM_OP_REG:
                continue
            op1 = ins.operands[1]
            rhs = (op1.imm & 0xffffffff) if op1.type == A.ARM_OP_IMM else (
                indirect.number(slicer.one(at, op1.reg, 0), image) if op1.type == A.ARM_OP_REG else None)
            if rhs is None or rhs > MAX_ENTRIES:
                continue
            lhs = _strip_zext(slicer.one(at, ins.operands[0].reg, 0), indirect)
            lparts, _ = indirect.terms(lhs)
            if len(lparts) == 1 and lparts[0].what == "step1":
                bounded_step1s.add(lparts[0])

        # 1. Direct field sentinel checks
        for _, acc_sz, idx, scale, first, lv in step_loads:
            if idx in bounded_step1s:
                continue
            inc_at = idx.b[0]
            for cat in sorted(f.code):
                cins = f.decode(cat)
                if (cins is None or cins.id != A.ARM_INS_CMP or cins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
                        or len(cins.operands) != 2 or cins.operands[0].type != A.ARM_OP_REG):
                    continue
                nxt, br = _cmp_branch(f, cat)
                if br is None or br.cc not in (A.ARM_CC_EQ, A.ARM_CC_NE):
                    continue
                op1 = cins.operands[1]
                rhs = (op1.imm & 0xffffffff) if op1.type == A.ARM_OP_IMM else (
                    indirect.number(slicer.one(cat, op1.reg, 0), image) if op1.type == A.ARM_OP_REG else None)
                if rhs not in _SENTINEL_VALS:
                    continue
                if _strip_zext(slicer.one(cat, cins.operands[0].reg, 0), indirect) != lv:
                    continue
                exit_e, cont_e = (br.operands[0].imm, nxt + br.size) if br.cc == A.ARM_CC_EQ else (nxt + br.size, br.operands[0].imm)
                if not _cycle_cut(after, nxt, cont_e, exit_e, inc_at):
                    continue
                same = [x[4] for x in step_loads if x[2] == idx and x[3] == scale]
                rec_base = min(same)
                if first - rec_base >= scale:
                    rec_base = first
                fmt = {1: "<B", 2: "<H", 4: "<I"}[acc_sz]
                sent_val = rhs & ((1 << (8 * acc_sz)) - 1)
                cnt = None
                for i in range(MAX_ENTRIES):
                    raw = image.read(first + i * scale, acc_sz)
                    if len(raw) != acc_sz:
                        break
                    if struct.unpack(fmt, raw)[0] == sent_val:
                        cnt = i
                        break
                if cnt is not None and cnt > 0:
                    n = cnt + 1
                    size = n * scale
                    if _fits_code_seg(image, code_u, rec_base, size):
                        spans.append((rec_base, rec_base + size))
                        records.append((fn, rec_base, n, scale))

        # 2. memcmp/strncmp sentinel checks
        for mat in memcmp_sites:
            nbytes = indirect.number(slicer.one(mat, A.ARM_REG_R2, 0), image)
            if nbytes is None or not 0 < nbytes <= 64:
                continue
            r0v = slicer.one(mat, A.ARM_REG_R0, 0)
            r1v = slicer.one(mat, A.ARM_REG_R1, 0)
            for tab_v, sent_v in ((r0v, r1v), (r1v, r0v)):
                ex = _extract_table_expr(tab_v, indirect)
                if ex is None or ex[0].what != "step1" or ex[3] != 0:
                    continue
                idx, scale, first, _ = ex
                if idx in bounded_step1s:
                    continue
                sent_addr = indirect.number(sent_v, image)
                if sent_addr is None:
                    pts, off = indirect.terms(sent_v)
                    if pts == [indirect.Value("sp")] and off in stack_inits:
                        s_src, s_ln = stack_inits[off]
                        if s_ln >= nbytes:
                            sent_addr = s_src
                if sent_addr is None:
                    continue
                sent_bytes = image.read(sent_addr, nbytes)
                if len(sent_bytes) != nbytes:
                    continue
                cat = mat + f.decode(mat).size
                cins = f.decode(cat)
                if (cins is None or cins.id != A.ARM_INS_CMP or len(cins.operands) != 2
                        or cins.operands[0].type != A.ARM_OP_REG or cins.operands[0].reg != A.ARM_REG_R0
                        or cins.operands[1].type != A.ARM_OP_IMM or cins.operands[1].imm != 0):
                    continue
                nxt, br = _cmp_branch(f, cat)
                if br is None or br.cc not in (A.ARM_CC_EQ, A.ARM_CC_NE):
                    continue
                exit_e, cont_e = (br.operands[0].imm, nxt + br.size) if br.cc == A.ARM_CC_EQ else (nxt + br.size, br.operands[0].imm)
                if not _cycle_cut(after, nxt, cont_e, exit_e, idx.b[0]):
                    continue
                cnt = None
                for i in range(MAX_ENTRIES):
                    raw = image.read(first + i * scale, nbytes)
                    if len(raw) != nbytes:
                        break
                    if raw == sent_bytes:
                        cnt = i
                        break
                if cnt is not None and cnt > 0:
                    n = cnt + 1
                    size = n * scale
                    if _fits_code_seg(image, code_u, first, size):
                        spans.append((first, first + size))
                        records.append((fn, first, n, scale))

    # 3. Global-handoff sentinel tables: a small scanner loops over `[G] + step1*stride`
    #    with a proven cycle-cut sentinel check, and another function stores constant
    #    CODE pointers or return values of a getter into `[G]`.
    veneers = _veneer_targets(image, parts)
    global_sent = {}
    for fn in bodies:
        f = get_func(fn)
        if len(f.code) > 120:
            continue
        slicer = DataSlicer(image, f, fn)
        g_loads = []
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id not in _LOAD_SIZES or len(ins.operands) < 2 or ins.operands[1].type != A.ARM_OP_MEM:
                continue
            m = ins.operands[1].mem
            if m.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                continue
            val = slicer.value(at, ins, ins.operands[0].reg, 0)
            for lv in _unpack_several(val):
                if lv.what != "load":
                    continue
                pts, off = indirect.terms(_strip_zext(lv.a, indirect))
                ld_pts = [t for t in pts if t.what == "load" and t.b == 4]
                ot_pts = [t for t in pts if not (t.what == "load" and t.b == 4)]
                if len(ld_pts) != 1 or len(ot_pts) != 1:
                    continue
                ga = indirect.number(ld_pts[0].a, image)
                if ga is None:
                    continue
                idx, sc = ot_pts[0], 1
                while idx.what in ("shift", "product"):
                    if idx.what == "shift":
                        sc <<= idx.b
                        idx = idx.a
                    elif idx.b.what == "const":
                        sc *= idx.b.a
                        idx = idx.a
                    elif idx.a.what == "const":
                        sc *= idx.a.a
                        idx = idx.b
                    else:
                        break
                if idx.what == "step1" and sc >= 2 and 0 <= off < sc:
                    g_loads.append((at, lv.b, idx, sc, ga, off, lv))
        if not g_loads:
            continue
        after = collections.defaultdict(set)
        for to, froms in f.before.items():
            for q in froms:
                after[q].add(to)
        for _, acc_sz, idx, sc, ga, off, lv in g_loads:
            inc_at = idx.b[0]
            for cat in sorted(f.code):
                ci = f.decode(cat)
                if ci is None or ci.id != A.ARM_INS_CMP or len(ci.operands) != 2 or ci.operands[0].type != A.ARM_OP_REG:
                    continue
                cnxt, br = _cmp_branch(f, cat)
                if br is None or br.cc not in (A.ARM_CC_EQ, A.ARM_CC_NE):
                    continue
                op1 = ci.operands[1]
                rhs = (op1.imm & 0xffffffff) if op1.type == A.ARM_OP_IMM else (
                    indirect.number(slicer.one(cat, op1.reg, 0), image) if op1.type == A.ARM_OP_REG else None)
                if rhs not in _SENTINEL_VALS:
                    continue
                if _strip_zext(slicer.one(cat, ci.operands[0].reg, 0), indirect) != lv:
                    continue
                exit_e, cont_e = (br.operands[0].imm, cnxt + br.size) if br.cc == A.ARM_CC_EQ else (cnxt + br.size, br.operands[0].imm)
                if _cycle_cut(after, cnxt, cont_e, exit_e, inc_at):
                    global_sent[ga] = (sc, off, acc_sz, rhs & ((1 << (8 * acc_sz)) - 1))

    if global_sent:
        for fn in bodies:
            f = get_func(fn)
            has_g = False
            for at in f.code:
                ins = f.decode(at)
                lit = loads_literal(ins, f.code[at][1]) if ins is not None else None
                if lit and lit[1] == 4:
                    w = image.word(lit[0])
                    if w is not None and any(abs(w - ga) <= 0x100 for ga in global_sent):
                        has_g = True
                        break
            if not has_g:
                continue
            slicer = DataSlicer(image, f, fn)
            for at in sorted(f.code):
                ins = f.decode(at)
                if ins is None or ins.id != A.ARM_INS_STR or len(ins.operands) < 2 or ins.operands[1].type != A.ARM_OP_MEM:
                    continue
                m = ins.operands[1].mem
                if m.base in (A.ARM_REG_PC, A.ARM_REG_SP) or m.index != 0:
                    continue
                ba = indirect.number(slicer.one(at, m.base, 0), image)
                if ba is None:
                    continue
                ga = (ba + m.disp) & 0xffffffff
                if ga not in global_sent:
                    continue
                sc, foff, acc_sz, sval = global_sent[ga]
                fmt = {1: "<B", 2: "<H", 4: "<I"}[acc_sz]
                sv = slicer.one(at, ins.operands[0].reg, 0)
                cand_ptrs = set()
                for sub in _unpack_several(sv):
                    c = indirect.number(sub, image)
                    if c is not None and _in_code_seg(image, c):
                        cand_ptrs.add(c)
                    elif sub.what == "returned":
                        cal = f.decode(sub.a)
                        if cal is not None and cal.operands and cal.operands[0].type == A.ARM_OP_IMM:
                            tgt = veneers.get(cal.operands[0].imm, cal.operands[0].imm)
                            if tgt in bodies:
                                tf = get_func(tgt)
                                ts = DataSlicer(image, tf, tgt)
                                for rat in sorted(tf.code):
                                    rins = tf.decode(rat)
                                    if rins is not None and _is_return(rins):
                                        cand_ptrs.update(indirect.numbers(ts.origins(rat, A.ARM_REG_R0, 0), image))
                for p in sorted(cand_ptrs):
                    if not _in_code_seg(image, p):
                        continue
                    cnt = None
                    for i in range(MAX_ENTRIES):
                        raw = image.read(p + i * sc + foff, acc_sz)
                        if len(raw) != acc_sz:
                            break
                        if struct.unpack(fmt, raw)[0] == sval:
                            cnt = i
                            break
                    if cnt is not None and cnt > 0:
                        size = (cnt + 1) * sc
                        if _fits_code_seg(image, code_u, p, size):
                            spans.append((p, p + size))
                            records.append((fn, p, cnt + 1, sc))

    return _merge_overlapping(spans), sorted(set(records))


def paired_from_tables(image, parts, listing, bodies, jumps, table_records, copy_fns, funcs=None):
    """For bounded tables whose entries hold both a pointer and a count loaded
    and passed to a copy/compare function in the same function, bound every
    referenced target object."""
    if not table_records or not copy_fns:
        return []
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    targets = dict(copy_fns)
    for v, t in _veneer_targets(image, parts).items():
        if t in targets:
            targets[v] = targets[t]
    by_fn = collections.defaultdict(list)
    for fn, base, count, stride in table_records:
        by_fn[fn].append((base, count, stride))

    spans = []
    for fn, recs in sorted(by_fn.items()):
        f = get_func(fn)
        slicer = DataSlicer(image, f, fn)
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
                continue
            sregs = targets.get(ins.operands[0].imm)
            if not sregs:
                continue
            lv = _strip_zext(slicer.one(at, A.ARM_REG_R2, 0), indirect)
            elem_sz = 1
            while lv.what in ("shift", "product"):
                if lv.what == "shift":
                    elem_sz <<= lv.b
                    lv = lv.a
                elif lv.b.what == "const":
                    elem_sz *= lv.b.a
                    lv = lv.a
                elif lv.a.what == "const":
                    elem_sz *= lv.a.a
                    lv = lv.b
                else:
                    break
            len_loads = [x for x in (lv.a if lv.what == "several" else (lv,)) if x.what == "load" and x.b in (2, 4)]
            if not len_loads:
                continue
            for sreg in sregs:
                pv = _strip_zext(slicer.one(at, sreg, 0), indirect)
                ptr_loads = [x for x in (pv.a if pv.what == "several" else (pv,)) if x.what == "load" and x.b == 4]
                for pl in ptr_loads:
                    pex = _extract_table_expr(pl.a, indirect)
                    if pex is None or pex[3] != 0:
                        continue
                    for ll in len_loads:
                        lex = _extract_table_expr(ll.a, indirect)
                        if lex is None or lex[3] != 0 or pex[0] != lex[0] or pex[1] != lex[1]:
                            continue
                        stride = pex[1]
                        for base, count, rstride in recs:
                            if rstride != stride:
                                continue
                            poff, coff = pex[2] - base, lex[2] - base
                            if 0 <= poff < stride and 0 <= coff < stride:
                                spans += paired_descriptors(
                                    image, code_u, [base + i * stride for i in range(count)],
                                    poff, coff, ll.b, elem_sz)
    return sorted(set(spans))


def ram_init_tables(image, parts, listing, bodies, jumps=None, funcs=None):
    """Tables whose (pointer, count) descriptor in RAM is filled with constants
    by an init function (`str const, [r0, #off]`) and immediately read by a
    step-1 counting loop in the caller (with no intervening overwrite)."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}
    owner = _owner_map(bodies)

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    # 1. Identify small init functions writing single constants into [param(0) + off]
    init_writers = {}
    for fn in _data_functions(image, listing, bodies):
        f = get_func(fn)
        if len(f.code) > 60:
            continue
        slicer = DataSlicer(image, f, fn)
        writes = collections.defaultdict(set)
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id not in (A.ARM_INS_STR, A.ARM_INS_STRH, A.ARM_INS_STRB):
                continue
            if len(ins.operands) < 2 or ins.operands[1].type != A.ARM_OP_MEM:
                continue
            mem = ins.operands[1].mem
            if mem.index != 0 or mem.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                continue
            pts, off = indirect.terms(_strip_zext(slicer.one(at, mem.base, 0), indirect))
            if pts == [indirect.Value("param", 0)]:
                val = indirect.number(slicer.one(at, ins.operands[0].reg, 0), image)
                writes[(off + mem.disp) & 0xffffffff].add(val)
        clean = {o: next(iter(vs)) for o, vs in writes.items() if len(vs) == 1 and next(iter(vs)) is not None}
        if len(clean) >= 2 and any(v >= NUMBERS and _in_code_seg(image, v) for v in clean.values()):
            init_writers[fn] = clean
    if not init_writers:
        return []

    init_all = dict(init_writers)
    for v, t in _veneer_targets(image, parts).items():
        if t in init_writers:
            init_all[v] = init_writers[t]

    # 2. Check callers of init functions that loop over [struct + p_off] up to [struct + c_off]
    spans = []
    for addr, (_, thumb) in sorted(listing.code.items()):
        if addr in listing.loose:
            continue
        ins = image.decode(addr, thumb, need_regs=False)
        if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
            continue
        w = init_all.get(ins.operands[0].imm)
        if w is None:
            continue
        caller = owner(addr)
        if caller is None:
            continue
        f = get_func(caller)
        slicer = DataSlicer(image, f, caller)
        r0 = indirect.number(slicer.one(addr, A.ARM_REG_R0, 0), image)
        if r0 is None:
            continue
        # Reject any offset overwritten directly by the caller
        clobbered = set()
        for sat in sorted(f.code):
            si = f.decode(sat)
            if si is None or si.id not in _STORE_SIZES or len(si.operands) < 2 or si.operands[1].type != A.ARM_OP_MEM:
                continue
            mem = si.operands[1].mem
            if mem.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                continue
            for bv in indirect.numbers(slicer.origins(sat, mem.base, 0), image):
                clobbered.add((bv + mem.disp - r0) & 0xffffffff)
        for lat in sorted(f.code):
            li = f.decode(lat)
            if li is None or li.id not in _LOAD_SIZES or len(li.operands) < 2 or li.operands[1].type != A.ARM_OP_MEM:
                continue
            mem = li.operands[1].mem
            if mem.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                continue
            val = slicer.value(lat, li, li.operands[0].reg, 0)
            vals = val.a if val.what == "several" else (val,)
            for lv in vals:
                if lv.what != "load":
                    continue
                pts, off = indirect.terms(_strip_zext(lv.a, indirect))
                loads_in = [t for t in pts if t.what == "load"]
                others = [t for t in pts if t.what != "load"]
                if len(loads_in) != 1 or len(others) != 1:
                    continue
                ld_addr = indirect.number(loads_in[0].a, image)
                if ld_addr is None:
                    continue
                poff = (ld_addr - r0) & 0xffffffff
                if poff not in w or poff in clobbered:
                    continue
                ptr_val = w[poff]
                if not _in_code_seg(image, ptr_val):
                    continue
                idx, sc = others[0], 1
                while idx.what in ("shift", "product"):
                    if idx.what == "shift":
                        sc <<= idx.b
                        idx = idx.a
                    elif idx.b.what == "const":
                        sc *= idx.b.a
                        idx = idx.a
                    elif idx.a.what == "const":
                        sc *= idx.a.a
                        idx = idx.b
                    else:
                        break
                if idx.what != "step1" or not (0 <= off < sc):
                    continue
                for cat in sorted(f.code):
                    ci = f.decode(cat)
                    if ci is None or ci.id != A.ARM_INS_CMP or len(ci.operands) != 2:
                        continue
                    nxt, br = _cmp_branch(f, cat)
                    if br is None or br.cc not in _BELOW_LOOP:
                        continue
                    op0 = _strip_zext(slicer.operand(cat, ci.operands[0], 0), indirect)
                    op1 = _strip_zext(slicer.operand(cat, ci.operands[1], 0), indirect)
                    for iv, cv in ((op0, op1), (op1, op0)):
                        ip, ik = indirect.terms(iv)
                        if ip == [idx] and ik in (0, 1) and cv.what == "load":
                            c_addr = indirect.number(cv.a, image)
                            if c_addr is None:
                                continue
                            coff = (c_addr - r0) & 0xffffffff
                            if coff not in w or coff in clobbered:
                                continue
                            cnt_val = w[coff]
                            if 0 < cnt_val <= MAX_ENTRIES and _fits_code_seg(image, code_u, ptr_val, cnt_val * sc):
                                spans.append((ptr_val, ptr_val + cnt_val * sc))
    return sorted(set(spans))


def _is_ram_readonly(image, listing, bodies, jumps, start, end, funcs):
    """Whether no owned instruction in any function loading an address near
    [start, end) stores to [start, end) (proving an initialized writable-RAM
    descriptor keeps its flash-loaded constant value)."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_starts = sorted(listing.code)
    owner = _owner_map(bodies)
    lo, hi = start - 0x1000, end + 0x1000
    near_fns = set()
    for addr, (_, thumb) in listing.code.items():
        if addr in listing.loose:
            continue
        ins = image.decode(addr, thumb, need_regs=False)
        if ins is None:
            continue
        val = None
        lit = loads_literal(ins, thumb)
        if lit and lit[1] == 4:
            val = image.word(lit[0])
        elif ins.id == A.ARM_INS_ADR and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_IMM:
            val = (((addr + 4) & ~3) if thumb else addr + 8) + ins.operands[1].imm
        if val is not None and lo <= val < hi:
            fn = owner(addr)
            if fn is not None:
                near_fns.add(fn)

    def mentions_near(v):
        if v.what == "load":
            return False
        if v.what == "const":
            return lo <= v.a < hi
        return (isinstance(v.a, tuple) and hasattr(v.a, "what") and mentions_near(v.a)) or (
            isinstance(v.b, tuple) and hasattr(v.b, "what") and mentions_near(v.b))

    def mentions_close(v):
        if v.what == "load":
            return False
        if v.what == "const":
            return start - 0x40 <= v.a < end
        return (isinstance(v.a, tuple) and hasattr(v.a, "what") and mentions_close(v.a)) or (
            isinstance(v.b, tuple) and hasattr(v.b, "what") and mentions_close(v.b))

    for fn in near_fns:
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps or {}, (), code_starts)
        slicer = DataSlicer(image, f, fn)
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None:
                continue
            if ins.id in _STORE_SIZES and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_MEM:
                mem = ins.operands[1].mem
                if mem.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                    continue
                sz = _STORE_SIZES[ins.id]
                for orig in slicer.origins(at, mem.base, 0):
                    if not mentions_near(orig):
                        continue
                    c = indirect.number(orig, image)
                    if c is None or mem.index:
                        if mentions_close(orig):
                            return False
                        continue
                    w_start = (c + mem.disp) & 0xffffffff
                    if w_start < end and w_start + sz > start:
                        return False
            elif ins.id in _STORE_MANY and ins.operands and ins.operands[0].reg != A.ARM_REG_SP:
                sz = 4 * (len(ins.operands) - 1)
                for orig in slicer.origins(at, ins.operands[0].reg, 0):
                    if not mentions_near(orig):
                        continue
                    c = indirect.number(orig, image)
                    if c is None:
                        if mentions_close(orig):
                            return False
                        continue
                    if c - sz < end and c + sz > start:
                        return False
    return True


def command_tables(image, code_u, base, count):
    """Validate the indexed command records and their counted argument trees.
    The caller supplies the observed ID run. The empty record after it is
    corroboration only and is never included in the object."""
    if not _fits_code_seg(image, code_u, base, count * 16) or image.read(base + count * 16, 16) != bytes(16):
        return []
    spans = {(base, base + count * 16)}

    def add(addr, size):
        if not _fits_code_seg(image, code_u, addr, size):
            return False
        spans.add((addr, addr + size))
        return True

    def string(desc):
        if not add(desc, 8):
            return False
        size, ptr = struct.unpack("<II", image.read(desc, 8))
        if not 0 < size <= 4096 or not add(ptr, size + 1):
            return False
        text = image.read(ptr, size + 1)
        return text[-1] == 0 and all(32 <= c < 127 for c in text[:-1])

    for index in range(count):
        ident, modes, name, n, args = struct.unpack("<HHIII", image.read(base + 16 * index, 16))
        if ident != index or not 0 < modes < 16 or not string(name):
            return []
        if not n and not args:
            continue
        if not add(args, 8 * n):
            return []
        for kind, length, ptr in struct.iter_unpack("<HHI", image.read(args, 8 * n)):
            if kind == 3 and not length and not ptr:
                continue
            if kind not in (1, 2) or not add(ptr, length * 8):
                return []
            if kind == 1:
                if any(lo > hi for lo, hi in struct.iter_unpack("<ii", image.read(ptr, 8 * length))):
                    return []
            elif not all(string(ptr + i * 8) for i in range(length)):
                return []
    return sorted(spans)


def shaping_tables(image, code_u, classes, transitions, substitutions):
    """Thai shaping. Follow the next-state byte from state zero over the
    input alphabet. The second byte selects an action, never a state."""
    if not _fits_code_seg(image, code_u, classes, 92) or set(image.read(classes, 92)) != set(range(19)):
        return []
    spans = [(classes, classes + 92)]
    todo, seen = [0], set()
    while todo:
        state = todo.pop()
        if state in seen:
            continue
        seen.add(state)
        row = transitions + 38 * state
        if not _fits_code_seg(image, code_u, row, 38):
            return []
        cells = image.read(row, 38)
        if max(cells[1::2]) > 8:
            return []
        todo.extend(cells[::2])
        spans.append((row, row + 38))
    # Three font modes, one halfword per input in the action's range.
    for addr, columns in substitutions:
        if _fits_code_seg(image, code_u, addr, 3 * 2 * columns):
            spans.append((addr, addr + 3 * 2 * columns))
    return merged(spans)


def quantizer_tables(image, code_u, divisors, multipliers, shifts, levels):
    """Each JPEG quality level has three parallel 8x8 arrays. Require every
    multiplier to be the normalized fixed-point reciprocal of its divisor."""
    spans = []
    for addr, width in ((divisors, 1), (multipliers, 2), (shifts, 1)):
        size = width * 64 * levels
        if not _fits_code_seg(image, code_u, addr, size):
            return []
        spans.append((addr, addr + size))
    n = 64 * levels
    factors = struct.unpack(f"<{n}H", image.read(multipliers, 2 * n))
    for q, factor, shift in zip(image.read(divisors, n), factors, image.read(shifts, n)):
        if not q or not 11 <= shift <= 19 or not 2048 <= factor < 4096 or factor != ((1 << shift) + q // 2) // q:
            return []
    return spans


def calendar_table(image, code_u, base, years):
    """One packed pair of solar-term days per month, starting in January."""
    size = 12 * years
    if not _fits_code_seg(image, code_u, base, size):
        return []
    for pair in image.read(base, size):
        if not (3 <= 15 - (pair >> 4) <= 9 and 18 <= 15 + (pair & 15) <= 24):
            return []
    return [(base, base + size)]


def cluster_tables(image, code_u, classes, transitions, columns, joiners):
    """Myanmar and Khmer cluster boundaries. The low half of a character
    property selects a column. Negative signed-byte transitions stop scanning."""
    if not _fits_code_seg(image, code_u, classes, 96 * 4):
        return []
    alphabet = {word & 0xffff for word, in struct.iter_unpack("<I", image.read(classes, 96 * 4))}
    alphabet.update(joiners)
    if alphabet != set(range(columns)):
        return []
    spans = [(classes, classes + 96 * 4)]
    todo, seen = [0], set()
    while todo:
        state = todo.pop()
        if state in seen:
            continue
        seen.add(state)
        row = transitions + columns * state
        if not _fits_code_seg(image, code_u, row, columns):
            return []
        spans.append((row, row + columns))
        todo.extend(x for x in image.read(row, columns) if x < 128)
    # A skipped internal state still has a physical slot when its
    # complete row independently matches the transition alphabet.
    for state in set(range(max(seen))) - seen:
        row = transitions + columns * state
        if not _fits_code_seg(image, code_u, row, columns):
            continue
        values = set(image.read(row, columns))
        if values <= seen | {254, 255} and len(values & seen) >= 2 and 255 in values:
            spans.append((row, row + columns))
    return merged(spans)


def transform_tables(image, code_u, window, rotations, stages, n):
    """Validate the mirrored halfword window, Q15 real transform rotations
    and the two radix-four stages of the 64- or 128-point transform."""
    spans = []
    if _fits_code_seg(image, code_u, window, 4 * n):
        weights = struct.unpack(f"<{2*n}h", image.read(window, 4 * n))
        ramp = weights[:3 * n // 4]
        if (weights == weights[::-1] and ramp[0] >= 0 and all(a < b for a, b in zip(ramp, ramp[1:]))
                and all(x == 32767 for x in weights[len(ramp):n])):
            spans.append((window, window + 4 * n))

    def match(addr, pairs):
        size = 8 * len(pairs)
        if _fits_code_seg(image, code_u, addr, size) and list(struct.iter_unpack("<ii", image.read(addr, size))) == pairs:
            spans.append((addr, addr + size))

    angles = [math.pi * i / n for i in range(n // 2)]
    match(rotations, [(round(32767 * math.cos(a)), round(32767 * math.sin(a))) for a in angles])
    pairs = []
    for groups in (n // 16, n // 4):
        for i in range(groups):
            for harmonic in (2, 1, 3):
                angle = math.pi * i * harmonic / (2 * groups)
                sine = math.sin(angle)
                pairs.append((round((math.cos(angle) - sine) * (1 << 30)), round(sine * (1 << 30))))
    match(stages, pairs)
    return spans


def scaler_tables(image, code_u, ratios, thresholds, banks, limit):
    """Check the complete ordered set of reduced ratios against Q16 thresholds.
    Each bank is addressed by the unreduced row number, including holes."""
    pairs = [(m, n) for m in range(2, limit + 1) for n in range(1, m) if math.gcd(m, n) == 1]
    pairs.sort(key=lambda pair: (pair[1] << 16) // pair[0])
    size = 2 * len(pairs)
    if not (_fits_code_seg(image, code_u, ratios, size) and _fits_code_seg(image, code_u, thresholds, size * 2)):
        return []
    if list(struct.iter_unpack("BB", image.read(ratios, size))) != pairs:
        return []
    if any(image.word(thresholds + 4 * i) != (n << 16) // m for i, (m, n) in enumerate(pairs)):
        return []
    spans = [(ratios, ratios + size)]
    for n, base in banks:
        rows = {m for m, numerator in pairs if numerator == n}
        if not rows:
            continue
        length = 3 * n * (max(rows) - n)
        if not _fits_code_seg(image, code_u, base, length):
            continue
        for m in range(n + 1, max(rows) + 1):
            row = image.read(base + 3 * n * (m - n - 1), 3 * n)
            if m in rows:
                if any(sum(triple) not in (255, 256) for triple in struct.iter_unpack("BBB", row)):
                    break
            elif any(row):
                break
        else:
            spans.append((base, base + length))
            # An unreduced 6/15 bank repeats the two phases of 2/5
            # after the initial edge correction. Verify every triple,
            # the intervening empty row and the exact phase repetitions.
            if n == 6 and max(rows) == 13 and limit >= 15 and _fits_code_seg(image, code_u, base, length + 36):
                tail = base + length
                extra = image.read(tail + 18, 18)
                if (not any(image.read(tail, 18)) and extra[3:12] == extra[9:18] and
                        extra[:3] != extra[6:9] and all(sum(t) == 256 for t in struct.iter_unpack("BBB", extra))):
                    spans.append((tail, tail + 36))
    return spans


def terminated_records(image, code_u, base, stride, *, key_offset=0, key_size=2, end_key=0, fill=0):
    """A sequence ending at the first matching key. Require the rest of
    that record to be uniformly filled before including the entire slot."""
    if base is None or not _fits_code_seg(image, code_u, base, stride):
        return []
    key_end = key_offset + key_size
    if not 0 <= key_offset < key_end <= stride:
        return []
    for i in range(MAX_ENTRIES):
        size = stride * (i + 1)
        record = image.read(base + i * stride, stride)
        if len(record) != stride:
            break
        if int.from_bytes(record[key_offset:key_end], "little") == end_key:
            tail = record[:key_offset] + record[key_end:]
            if i and tail == bytes([fill]) * len(tail) and _fits_code_seg(image, code_u, base, size):
                return [(base, base + size)]
            break
    return []


def indexed_record_tables(image, code_u, index, stride):
    """Walk the initialized (halfword key, word pointer at +4) directory.
    Each selected table is scanned by its first halfword until a zero key."""
    spans = set()
    for i in range(MAX_ENTRIES):
        entry = image.read(index + 8 * i, 8)
        if len(entry) != 8:
            return []
        key, base = struct.unpack("<H2xI", entry)
        if not key:
            return sorted(spans)
        spans.update(terminated_records(image, code_u, base, stride))
    return []


def literal_base(image, listing, site):
    """The word an owned literal load reads, if present."""
    if site not in listing.code or site in listing.loose:
        return None
    _, thumb = listing.code[site]
    ins = image.decode(site, thumb, need_regs=False)
    if ins is None or ins.id != A.ARM_INS_LDR:
        return None
    literal = loads_literal(ins, thumb)
    return image.word(literal[0]) if literal else None


def tag_banks(image, listing, guard, primary, alternate):
    """Two contiguous banks of four-character tags. The unsigned index
    limit must agree with the distance between the two loaded bases."""
    if guard not in listing.code or guard in listing.loose:
        return []
    ins = image.decode(guard, listing.code[guard][1], need_regs=False)
    if ins is None or ins.id != A.ARM_INS_CMP or len(ins.operands) != 2 or ins.operands[1].type != A.ARM_OP_IMM:
        return []
    count = ins.operands[1].imm
    first = literal_base(image, listing, primary)
    second = literal_base(image, listing, alternate)
    if first is None or not 0 < count <= MAX_ENTRIES or second != first + 4 * count:
        return []
    tags = image.read(first, count * 8)
    if len(tags) != count * 8 or not all(32 <= c < 127 for c in tags[:count * 4]):
        return []
    for i in range(count * 4, len(tags), 4):
        tag = tags[i:i + 4]
        if any(tag) and not all(32 <= c < 127 for c in tag):
            return []
    return [(first, first + len(tags))]


def format_prefixes(image, listing, code_u, sites):
    """Each alternative has its own Thumb ADR. Require successive word
    slots holding an empty prefix followed by short terminated prefixes."""
    slots = []
    for site in sites:
        if listing.code.get(site) != (2, 1) or site in listing.loose:
            return []
        op = struct.unpack("<H", image.read(site, 2))[0]
        start = ((site + 4) & ~3) + (op & 255) * 4
        if op >> 11 != 20 or not _fits_code_seg(image, code_u, start, 4):
            return []
        text = image.read(start, 4).rstrip(b"\0")
        if bool(slots) != bool(text) or len(text) > 2 or not all(32 <= c < 127 for c in text):
            return []
        if slots and start != slots[-1] + 4:
            return []
        slots.append(start)
    return [(slots[0], slots[-1] + 4)] if len(slots) >= 2 else []


def four_char_tags(image, code_u, table):
    """74 pointers to consecutive NUL-terminated four-character tags."""
    if table is None or not _fits_code_seg(image, code_u, table, 74 * 4):
        return []
    first = image.word(table)
    if not _fits_code_seg(image, code_u, first, 74 * 5):
        return []
    for i in range(74):
        start = first + i * 5
        if image.word(table + 4 * i) != start:
            return []
        tag = image.read(start, 5)
        if tag[4] or not all(32 <= c < 127 for c in tag[:4]):
            return []
    return [(first, first + 74 * 5)]


def inverse_alphabet(image, code_u, base, latin=None):
    """The primary alphabet precedes the escape map. Reconstruct the
    full reverse lookup after it, including duplicates and missing codes."""
    if base is None or not _fits_code_seg(image, code_u, base - 128, 384):
        return []
    inverse = bytearray(b" " * 128)
    for index, char in enumerate(image.read(base - 128, 128)):
        if char < 128 and char != 32:
            inverse[char] = index
    if len(set(inverse)) < 64 or inverse != image.read(base + 128, 128):
        return []
    spans = [(base + 128, base + 256)]
    if latin is not None and _fits_code_seg(image, code_u, latin, 256):
        # Restore the three GSM positions transliterated in the primary
        # map before inverting the Latin-1 repertoire.
        restored = {36: ord("¤"), 64: ord("¡"), 96: ord("¿")}
        reverse = bytearray(b" " * 256)
        for index, char in enumerate(image.read(base - 128, 128)):
            value = restored.get(index, char)
            if value != 32:
                reverse[value] = index
        if image.read(latin, 256) == reverse:
            spans.append((latin, latin + 256))
    return spans


def profile_arrays(image, code_u, base):
    """Each type-one profile gives the size including a four-byte header.
    The second halfword in that header counts only the payload bytes."""
    if base is None or not _fits_code_seg(image, code_u, base, 12 * 44):
        return []
    spans = []
    for row in range(base, base + 12 * 44, 44):
        size, start = image.word(row + 36), image.word(row + 40)
        if image.word(row) != 1 or size < 8 or size % 4 or start % 4:
            return []
        if not _fits_code_seg(image, code_u, start, size):
            return []
        if struct.unpack("<HH", image.read(start, 4)) != (1, size - 4):
            return []
        spans.append((start, start + size))
    return spans


def dispatch_group(image, listing, code_u, group, records):
    """Follow the group's pointer and count. The keys must agree with
    the separate 20-row allocation table in order, including the last."""
    if group is None or records is None or not _fits_code_seg(image, code_u, group, 4):
        return []
    header = image.word(group)
    if not _fits_code_seg(image, code_u, header, 8) or image.word(header + 4) != 20:
        return []
    table = image.word(header)
    if not _fits_code_seg(image, code_u, table, 20 * 12) or not _fits_code_seg(image, code_u, records, 20 * 16):
        return []
    for i in range(20):
        row = table + i * 12
        if image.word(row) != image.word(records + i * 16) or image.word(row + 8) != 0:
            return []
        if not _function_pointer(listing, image.word(row + 4)):
            return []
    return [(table, table + 20 * 12)]


def method_vectors(image, listing, code_u, records):
    """Twenty allocation records point to vectors of 35 methods. Slots 15
    through 20 are either all absent or all function pointers."""
    if records is None or not _fits_code_seg(image, code_u, records, 20 * 16):
        return []
    spans = []
    for row in range(records, records + 20 * 16, 16):
        start = image.word(row + 12)
        if start % 4 or not _fits_code_seg(image, code_u, start, 35 * 4):
            return []
        methods = struct.unpack("<35I", image.read(start, 35 * 4))
        if row == records:
            endpoints = methods[0], methods[-1]
        elif (methods[0], methods[-1]) != endpoints:
            return []
        required = methods if any(methods[15:21]) else methods[:15] + methods[21:]
        if not all(_function_pointer(listing, value) for value in required):
            return []
        spans.append((start, start + 35 * 4))
    return spans


def _inside_rect(screen, rect):
    x, y, right, bottom = rect
    return screen[0] <= x < right <= screen[2] and screen[1] <= y < bottom <= screen[3]


def vector_fill(image, listing, code_u, directory, limits):
    """Cross-check a family of null-word runs separately from its methods.
    Measure to a change of word value, then require independent anchors."""
    vectors = method_vectors(image, listing, code_u, directory)
    if not vectors or len(limits) != 2 or any(a is None for a in limits):
        return []
    anchors = {a for a, _ in vectors}
    if len(anchors) != 20:
        return []
    if anchors.intersection(limits) or len(set(limits)) != 2:
        return []
    anchors.update(limits)
    runs = []
    for i, (start, end) in enumerate(vectors):
        key = image.word(directory + 16 * i)
        methods = struct.unpack("<35I", image.read(start, end - start))
        full = 1000 <= key <= 1012 and len(set(methods)) == 35 and 0 not in methods
        if not full:
            if image.word(end) == 0:
                return []
            continue
        stop = end
        while stop - end < 17 * 4 and image.word(stop) == 0:
            stop += 4
        if (stop - end < 12 or stop not in anchors or not image.word(stop)
                or not _fits_code_seg(image, code_u, end, stop - end)
                or any(listing.refs.get(a) for a in range(end, stop))):
            return []
        runs.append((end, stop))
    return runs if len(runs) == 8 and set(limits) <= {b for _, b in runs} else []


def division_seeds(image, code_u, base):
    """Negative indexing from the PC-relative base by the normalized
    significand's top seven bits. Check the midpoint reciprocal to 1%."""
    if not _fits_code_seg(image, code_u, base, 64):
        return []
    values = image.read(base, 64)
    if any(a >= b for a, b in zip(values, values[1:])):
        return []
    if any(abs((2 * i + 1) * v - 32768) * 100 > 32768 for i, v in enumerate(reversed(values), 64)):
        return []
    return [(base, base + 64)]


def mask_words(image, code_u, base, offset, width):
    """All masks from zero through width bits. Require the progression to stop."""
    if base is None or not 0 < width < 31:
        return []
    start = base + offset
    size = 4 * (width + 1)
    if start & 3 or not _fits_code_seg(image, code_u, start, size):
        return []
    if any(image.word(start + 4 * i) != (1 << i) - 1 for i in range(width + 1)):
        return []
    following = image.word(start + size)
    if following is None or following == (1 << (width + 1)) - 1:
        return []
    return [(start, start + size)]


def _function_pointer(listing, value):
    if value is None or value < NUMBERS:
        return False
    target = value & ~1
    return (target in listing.functions and target in listing.code and
            target not in listing.loose and listing.code[target][1] == (value & 1))


def callback_words(image, listing, code_u, pieces):
    """Aligned function pointers in runs with three distinct targets.
    Check each word independently. A null or a mode mismatch ends the run."""
    def pointer(at):
        if not _fits_code_seg(image, code_u, at, 4):
            return None
        value = image.word(at)
        return value if _function_pointer(listing, value) else None

    end = 0
    matched = False
    for lo, hi in pieces:
        for at in range((lo + 3) & ~3, hi - 3, 4):
            if at >= end:
                if pointer(at) is None:
                    continue
                end = at
                while pointer(end - 4) is not None:
                    end -= 4
                targets = set()
                while (value := pointer(end)) is not None:
                    targets.add(value)
                    end += 4
                matched = len(targets) >= 3
            if matched:
                yield at


def driver_records(image, listing, code_u, directory):
    """Follow the six directory entries to their headers, configuration
    blocks and callback vectors. Each extent is independent of the others."""
    if directory is None:
        return []
    spans = []
    for index in range(6):
        header = image.word(directory + index * 44 + 20)
        if header is None or not _fits_code_seg(image, code_u, header, 32):
            return []
        config = image.word(header + 20)
        vector = image.word(header + 24)
        if not _fits_code_seg(image, code_u, config, 24) or not _fits_code_seg(image, code_u, vector, 68):
            return []
        if not _function_pointer(listing, image.word(vector + 64)):
            return []
        following = image.word(vector + 68)
        if following is None or (following & 1 and following - 1 in listing.code):
            return []
        for off in range(0, 68, 4):
            value = image.word(vector + off)
            if off in (36, 40):
                if value != 0:
                    return []
            elif not (value >= NUMBERS and value & 1 and value - 1 in listing.code and listing.code[value - 1][1]
                      and value - 1 not in listing.loose):
                return []
        spans.extend(((header, header + 32), (config, config + 24), (vector, vector + 68)))
    return spans


def drawing_masks(image, code_u, base, alternate):
    """Both drawing paths use a one-based width and inclusive radius bounds."""
    if base is None or base != alternate or base & 3:
        return []
    masks = []
    for width in range(1, 6):
        ptr = image.word(base + 4 * (width - 1))
        side = 2 * (width // 2) + 1
        size = 4 * side * side
        if ptr is None or ptr & 3 or not _fits_code_seg(image, code_u, ptr, size):
            return []
        masks.append((ptr, ptr + size))
    # Width one reads a single word. Extend it only when it independently
    # matches the two loop-bounded 3 by 3 masks, including their peak.
    first = masks[0][0]
    if _fits_code_seg(image, code_u, first, 36):
        squares = [struct.unpack("<9I", image.read(ptr, 36)) for ptr, _ in masks[:3]]
        peak = squares[1][4]
        for square in squares:
            corner, edge = square[:2]
            if not (0 < corner < edge < peak and
                    square == (corner, edge, corner, edge, peak, edge, corner, edge, corner)):
                break
        else:
            masks[0] = first, first + 36
    return masks


def coefficient_banks(image, code_u, bases):
    """Four signed halfword sequences with a shared index. Each rounded
    value constrains the initial amplitude to an interval. Require a common
    amplitude within each bank through index 30, but none through 31."""
    count = 31
    size = 2 * count
    if len(bases) != 4 or bases[0] is None or bases[0] & 1:
        return []
    spans = []
    for i, (base, power) in enumerate(zip(bases, (-2, 4, 1, -3))):
        if base != bases[0] + i * size or not _fits_code_seg(image, code_u, base, size):
            return []
        raw = image.read(base, size + 2)
        if len(raw) != size + 2:
            return []
        lo, hi = 0, math.inf
        for j, (value,) in enumerate(struct.iter_unpack("<h", raw)):
            magnitude = value if power > 0 else -value
            scale = 10 ** (3 * abs(power) * j / 160)
            lo = max(lo, (magnitude - 0.5) * scale)
            hi = min(hi, (magnitude + 0.5) * scale)
            if j < count and (magnitude <= 0 or lo >= hi):
                return []
        if lo <= hi:  # The next sample could still belong to the sequence.
            return []
        spans.append((base, base + size))
    return spans


def shape_tables(image, code_u, count_at, base):
    """Each directory row names a counted array of drawing operations.
    Only polygon operations describe another counted array of point pairs."""
    if count_at is None or base is None or not _fits_code_seg(image, code_u, count_at, 4):
        return []
    count = image.word(count_at)
    if not 0 < count <= MAX_ENTRIES or not _fits_code_seg(image, code_u, base, count * 16):
        return []
    rows = range(base, base + count * 16, 16)
    operations = paired_descriptors(image, code_u, rows, 8, 4, 4, 12)
    spans = set(operations)
    for start, end in operations:
        for op in range(start, end, 12):
            if struct.unpack("<H", image.read(op, 2))[0] != 1:
                continue
            header = image.word(op + 8)
            if not _fits_code_seg(image, code_u, header, 8):
                continue
            points = paired_descriptors(image, code_u, [header], 4, 0, 4, 4)
            if points:
                spans.add((header, header + 8))
                spans.update(points)
    return sorted(spans)


def text_markers(image, listing, code_u, first, second):
    """Matching markers after two identical three-instruction ARM functions.
    Derive both ends from their common fill character and closing delimiter."""
    if image.read(first, 12) != image.read(second, 12):
        return []
    markers = []
    spans = []
    for fn in (first, second):
        if fn not in listing.functions or any(listing.code.get(a) != (4, 0) or a in listing.loose
                                             for a in range(fn, fn + 12, 4)):
            return []
        start = fn + 12
        raw = image.read(start, 256)
        if len(raw) < 11 or not raw[8:9].isalpha() or raw[9:10].isalnum():
            return []
        end = 10
        while end < len(raw) and raw[end] == raw[9]:
            end += 1
        if end - 9 < 10 or end == len(raw) or raw[end:end + 1].isalnum():
            return []
        if not all(33 <= c < 127 for c in raw[:end + 1]) or not _fits_code_seg(image, code_u, start, end + 1):
            return []
        markers.append(raw[:end + 1])
        spans.append((start, start + end + 1))
    a, b = markers
    if a[:8] != b[:8] or a[8] == b[8] or a[9] != b[9] or a[-1] != b[-1] or spans[0][1] > second:
        return []
    return spans


def literal_tables(image, listing, code_u, specs, slices=(), copies=(), pairs=()):
    """Fixed layouts identified by their consumer's literal load. The
    independent index bounds for each site are in docs/HARDWARE.md."""
    def span(site, first, count, stride, offset=0):
        base = literal_base(image, listing, site)
        if base is None or first < 0 or count <= 0 or stride <= 0:
            return None
        start, size = base + offset + first * stride, count * stride
        if image.segment(base) is image.segment(start) and _fits_code_seg(image, code_u, start, size):
            return start, start + size
        return None

    spans = []
    for site, count, stride in specs:
        if region := span(site, 0, count, stride):
            spans.append(region)
    for spec in slices:
        if region := span(*spec):
            spans.append(region)
    # Both arrays must fit independently. Leave any gap between them alone.
    for site, left, right, count, stride in pairs:
        a = span(site, 0, count, stride, left)
        b = span(site, 0, count, stride, right)
        if a and b and a[1] <= b[0]:
            spans.extend((a, b))
    for site, original, count, stride in copies:
        dest = span(site, 0, count, stride)
        src = span(original, 0, count, stride)
        if not dest or not src or (dest[0] < src[1] and src[0] < dest[1]):
            continue
        size = count * stride
        if image.read(dest[0], size) == image.read(src[0], size):
            spans.append(dest)
    return spans


def power_config(image, code_u, base, callback):
    """Three fixed-capacity groups of 24-byte records. The callback field
    independently fixes the combined extent. Each group's end ID equals
    its capacity, and all unused slots must be zero."""
    if base is None or not _fits_code_seg(image, code_u, base, 0x360 + 4):
        return []
    if image.word(base + 0x360) != callback:
        return []
    pos = base
    for capacity in (6, 18, 12):
        group = image.read(pos, capacity * 24)
        ids = [item for item, in struct.iter_unpack("<I20x", group)]
        if capacity not in ids:
            return []
        stop = ids.index(capacity)
        if any(item >= capacity for item in ids[:stop]) or any(group[(stop + 1) * 24:]):
            return []
        pos += len(group)
    return [(base, pos + 4)]


def power_levels(image, code_u, start):
    """Pairs of increasing thresholds, a reserved byte and a percentage.
    Both keys must terminate together within the consumer's ten-row limit."""
    if start is None:
        return []
    previous = (-1, -1)
    for i in range(10):
        a = start + i * 6
        if not _fits_code_seg(image, code_u, a, 6):
            break
        low, high, reserved, percent = struct.unpack("<HHBB", image.read(a, 6))
        if reserved or percent > 100:
            break
        if low == high == 0xffff:
            return [(start, a + 6)] if i and percent == 100 else []
        if not previous[0] < low < high < 0xffff or high <= previous[1]:
            break
        previous = low, high
    return []


def short_names(image, code_u, first, stride, count):
    """Check a run of consecutive terminated names, even if individual
    names are too short to be identified outside the pointer array."""
    names = []
    for i in range(count):
        at = first + i * stride
        start = image.word(at)
        if start is None or code_u.overlaps(at, at + 4):
            return []
        if names and start == names[-1][0] and names[-1][1] == start + 1:
            continue  # repeated pointer to the same empty name
        if names and start != names[-1][1]:
            return []
        for length in range(513):
            if not _fits_code_seg(image, code_u, start + length, 1):
                return []
            c = image.read(start + length, 1)[0]
            if c == 0:
                names.append((start, start + length + 1))
                break
            if not 32 <= c < 127:
                return []
        else:
            return []
    return [(a, b) for a, b in names if b - a <= 3]


def clock_tables(image, code_u, base):
    """The clock getter returns a four-pointer descriptor. The valid
    level range bounds the one-based frequency rows. The key-to-level
    map has a sentinel of its own."""
    if base is None or not _fits_code_seg(image, code_u, base, 16):
        return []
    rates, dividers, mapping, limits = struct.unpack("<4I", image.read(base, 16))
    if not _fits_code_seg(image, code_u, limits, 10):
        return []
    low, high = struct.unpack("<2I", image.read(limits, 8))
    if not 1 <= low <= high <= MAX_ENTRIES or not _fits_code_seg(image, code_u, rates, 12 * high):
        return []
    spans = [(rates, rates + 12 * high), (limits, limits + 10)]
    # Active levels encode the frequency divisor minus one in the high
    # byte. Check the highest CPU rate against every rounded MHz value.
    if low == 2 and high == 5 and _fits_code_seg(image, code_u, dividers, high * 4):
        peak = image.word(rates + (high - 1) * 12)
        if peak > 0 and image.word(dividers) == 0 and all(
                image.word(dividers + 4 * i) >> 8 == high - i - 1 and
                image.word(rates + 12 * i) == (peak // ((high - i) * 1000000)) * 1000000
                for i in range(low - 1, high)):
            spans.append((dividers, dividers + high * 4))
    for start, end in terminated_records(image, code_u, mapping, 8, key_size=4, end_key=0xffff):
        if all(low <= image.word(a + 4) <= high for a in range(start, end - 8, 8)):
            spans.append((start, end))
    return spans


def bidi_tables(image, code_u, transitions, actions, columns, seeds):
    """Close the set of byte states from the initial paragraph directions.
    The companion action table has a halfword at the same cell index."""
    if transitions is None or actions is None:
        return []
    seen, pending = set(), set(seeds)
    while pending:
        state = pending.pop()
        seen.add(state)
        start = transitions + state * columns
        if not _fits_code_seg(image, code_u, start, columns):
            return []
        pending.update(set(image.read(start, columns)) - seen)
    if seen != set(range(len(seen))):
        return []
    cells = len(seen) * columns
    if not (_fits_code_seg(image, code_u, transitions, cells) and _fits_code_seg(image, code_u, actions, cells * 2)):
        return []
    if transitions < actions + 2 * cells and actions < transitions + cells:
        return []
    for value, in struct.iter_unpack("<H", image.read(actions, 2 * cells)):
        if value >> 9 or (value & 15) not in (0, 1, 2, 3, 4, 15) or (value >> 4 & 15) not in (0, 1, 2, 3, 4, 15):
            return []
    return [(transitions, transitions + cells), (actions, actions + 2 * cells)]


def input_map_tails(image, code_u, bases, capacity, substitutions=None):
    """The selector steps by capacity pairs. Its non-null returns must
    form one regularly spaced set of slots. Keep the existing sentinel
    tables and define only verified unused pairs in those slots."""
    starts = sorted(bases - {0})
    size = capacity * 4
    if len(starts) < 3 or any(b - a != size for a, b in zip(starts, starts[1:])):
        return []
    tails = []
    all_keys = set()
    for base in starts:
        if not _fits_code_seg(image, code_u, base, size):
            return []
        slot = image.read(base, size)
        keys = set()
        for i, (key, value) in enumerate(struct.iter_unpack("<HH", slot)):
            if key == 0xffff:
                used = (i + 1) * 4
                if not i or value or any(slot[used:]):
                    return []
                if used < size:
                    tails.append((base + used, base + size))
                break
            if not key or key in keys:
                return []
            keys.add(key)
        else:
            return []
        all_keys.update(keys)
    # A separate substitution lookup uses the same fixed-size slots.
    # Unlike the selector maps, it has sequential output values and
    # repeated input keys, so it cannot be included in the scan above.
    if (len(starts) == 7 and capacity == 50 and substitutions == starts[-1] + size
            and _fits_code_seg(image, code_u, substitutions, size)):
        slot = image.read(substitutions, size)
        pairs = list(struct.iter_unpack("<HH", slot))
        if (pairs[36] == (0xffff, 0) and not any(slot[37 * 4:])
                and len({key for key, _ in pairs[:36]} & all_keys) >= 8
                and all(key != 0xffff and value == 0xe100 + i
                        for i, (key, value) in enumerate(pairs[:36]))):
            tails.append((substitutions + 37 * 4, substitutions + size))
    return tails


def menu_group_tables(image, code_u, base, module, ram_items, rec_size, ptr_off, style_off, count_off, elem_size):
    """Follow counted item arrays. Define the records themselves only
    with a known module and matching resource fields. Module zero starts
    with two empty slots and can reference the initialized item array."""
    spans = []
    leading = 0
    for i in range(256):
        ent = base + i * rec_size
        if not _fits_code_seg(image, code_u, ent, rec_size):
            break
        raw = image.read(ent, rec_size)
        if not any(raw) and (i == 0 or (module == 0 and i == leading == 1)):
            leading += 1
            continue
        ptr = struct.unpack_from("<I", raw, ptr_off)[0]
        style = struct.unpack_from("<I", raw, style_off)[0]
        count = struct.unpack_from("<H", raw, count_off)[0]
        known = module is not None and 0 <= module < 64 and rec_size == 28
        if not 1 <= count <= 200 or style > 11 or (style == 11 and not known):
            break
        length = count * elem_size
        in_code = _fits_code_seg(image, code_u, ptr, length)
        if known:
            title, *other = (v >> 16 for v in struct.unpack_from("<4I", raw, 8))
            local = (0x4000, 0x4000 | module)
            if any(v not in local for v in other):
                break
            if title not in local or style == 11:
                # Require item-level confirmation for shared titles and
                # for the additional style found in module 11.
                if not in_code or elem_size != 40 or not 0x4000 <= title < 0x4040:
                    break
                if not all(image.word(at) >> 16 == module and image.word(at + 20) >> 16 == title
                           for at in range(ptr, ptr + length, elem_size)):
                    break
        if in_code:
            spans.append((ptr, ptr + length))
        elif module != 0 or (ptr, count) not in ram_items:
            break
        if not known:
            continue
        if i == leading and leading:
            spans.append((base, ent))
        spans.append((ent, ent + rec_size))
    return spans


def _resolve_descriptors(image, parts, listing, bodies, jumps, descriptors, table_records, funcs):
    """Evaluate descriptor specifications (registered, fixed, returned_fixed,
    paired, menu_groups, bitmap, count_prefixed, struct_header, ro_ram) into (start, end) spans."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    spans = []

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    for key, parse_table in (("commands", command_tables), ("shaping", shaping_tables),
                             ("quantizers", quantizer_tables), ("calendar", calendar_table),
                             ("clusters", cluster_tables), ("transforms", transform_tables),
                             ("scaler", scaler_tables), ("indexed_records", indexed_record_tables)):
        for spec in descriptors.get(key, ()):
            spans += parse_table(image, code_u, *spec)

    spans += literal_tables(image, listing, code_u, descriptors.get("literal_tables", ()),
                            slices=descriptors.get("literal_slices", ()),
                            copies=descriptors.get("literal_copies", ()),
                            pairs=descriptors.get("literal_pairs", ()))
    for site, before, after in descriptors.get("callback_slots", ()):
        header = literal_base(image, listing, site)
        if not header or not _fits_code_seg(image, code_u, header, 4 * (3 + before + after)):
            continue
        slot = header + 4 * (1 + before)
        pointers = [image.word(slot + 4 * i) for i in range(-before, after + 1) if i]
        if (image.word(slot) == image.word(slot + 4 * (after + 1)) == 0
                and all(_function_pointer(listing, x) for x in pointers)
                and pointers == sorted(set(pointers))):
            spans.append((slot, slot + 4))
    for site, dest in descriptors.get("id_triples", ()):
        src = literal_base(image, listing, site)
        if not src or not all(_fits_code_seg(image, code_u, a, 12) for a in (src, dest)):
            continue
        first, middle, last = struct.unpack("<3I", image.read(src, 12))
        if (first >> 16 == middle >> 16 == last >> 16 and len({first, middle, last}) == 3
                and struct.unpack("<3I", image.read(dest, 12)) == (first, first, last)):
            spans.append((dest, dest + 12))
    for site, count, stride in descriptors.get("row_limits", ()):
        second = literal_base(image, listing, site)
        size = count * stride
        if not second or not _fits_code_seg(image, code_u, second - size - 4, 2 * size + 4):
            continue
        first = second - size
        # The two banks use the same consecutive resource IDs. Check the
        # separate aligned word against the last zero-based row number.
        resource = image.word(first + 4)
        if (image.word(first - 4) == count - 1 and resource and
                all(image.word(base + i * stride + 4) == resource + i
                    for base in (first, second) for i in range(count))):
            spans.append((first - 4, first))
    for site, offset, dest, size in descriptors.get("replicas", ()):
        base = literal_base(image, listing, site)
        if base is None or not _fits_code_seg(image, code_u, base + offset, size):
            continue
        src = base + offset
        if abs(dest - src) < size or not _fits_code_seg(image, code_u, dest, size):
            continue
        if image.read(src, size) == image.read(dest, size):
            spans.append((dest, dest + size))
    for directory, command, result in descriptors.get("address_pair", ()):
        base = image.word(directory)
        if (base is not None and _fits_code_seg(image, code_u, directory, 8)
                and _fits_code_seg(image, code_u, base, 8) and image.word(directory + 4) == base + 4
                and image.word(base) == command and image.word(base + 4) == result):
            spans.append((base, base + 8))
    for short_site, long_site in descriptors.get("fixed_factors", ()):
        short = literal_base(image, listing, short_site)
        long = literal_base(image, listing, long_site)
        if short is None or long != short + 4 or not _fits_code_seg(image, code_u, short, 12):
            continue
        a, b, x, y = struct.unpack("<HHII", image.read(short, 12))
        if a == b == (x + 0x8000) >> 16 and x == y and x & 0xffff:
            spans.append((short, short + 12))
    for site in descriptors.get("empty_prefixes", ()):
        if listing.code.get(site) != (2, 1) or site in listing.loose:
            continue
        op = struct.unpack("<H", image.read(site, 2))[0]
        slot = ((site + 4) & ~3) + (op & 255) * 4
        if op >> 8 == 0xa1 and _fits_code_seg(image, code_u, slot, 4) and image.word(slot) == 0:
            spans.append((slot, slot + 1))
    for site, offset, count in descriptors.get("end_pairs", ()):
        base = literal_base(image, listing, site)
        if base is None or not _fits_code_seg(image, code_u, base + offset, (count + 1) * 8):
            continue
        first = base + offset
        last = first + count * 8
        if (all(image.word(a) != 0xffffffff for a in range(first, last, 8)) and
                image.word(last) == image.word(last + 4) == 0xffffffff):
            spans.append((last, last + 8))
    for site in descriptors.get("power_levels", ()):
        directory = literal_base(image, listing, site)
        if directory is not None and image.word(directory + 24) == 1:
            spans += power_levels(image, code_u, image.word(directory + 36))
    for site, count in descriptors.get("halfword_switch", ()):
        # A guarded inline table of forward displacements, in halfwords.
        first = site + 14
        if (listing.code.get(site) == (2, 1) and site not in listing.loose and
                _fits_code_seg(image, code_u, first, 2 * count) and
                struct.unpack("<H", image.read(site, 2))[0] == 0x2b00 + count):
            owner = _owner_map(bodies)
            fn = owner(site)
            targets = [first + 2 + 2 * d for d, in struct.iter_unpack("<H", image.read(first, 2 * count))]
            if fn is not None and all(listing.code.get(a, (0, 0))[1] and a not in listing.loose
                                      and owner(a) == fn for a in targets):
                spans.append((first, first + count * 2))
    for site in descriptors.get("module_records", ()):
        header = literal_base(image, listing, site)
        if header is None or not _fits_code_seg(image, code_u, header, 8):
            continue
        start, count = image.word(header), image.word(header + 4)
        if count == 1 and _fits_code_seg(image, code_u, start, 24) and _function_pointer(listing, image.word(start + 12)):
            spans.append((start, start + 24))
    for sites in descriptors.get("format_prefixes", ()):
        spans += format_prefixes(image, listing, code_u, sites)
    for site, offset, width in descriptors.get("mask_words", ()):
        spans += mask_words(image, code_u, literal_base(image, listing, site), offset, width)
    for site in descriptors.get("compressed_stream", ()):
        header = literal_base(image, listing, site)
        if header is None or not _fits_code_seg(image, code_u, header, 36):
            continue
        start, length = image.word(header + 28), image.word(header + 32)
        if length > 4 and _fits_code_seg(image, code_u, start, length):
            spans.append((start, start + length))
    for site, offset in descriptors.get("payloads", ()):
        base = literal_base(image, listing, site)
        if base is None or not _fits_code_seg(image, code_u, base, offset + 8):
            continue
        start, length = image.word(base + offset), image.word(base + offset + 4)
        if start and length and _fits_code_seg(image, code_u, start, length):
            spans.append((start, start + length))
    for site in descriptors.get("four_char_tags", ()):
        spans += four_char_tags(image, code_u, literal_base(image, listing, site))
    for site, latin in descriptors.get("inverse_alphabet", ()):
        spans += inverse_alphabet(image, code_u, literal_base(image, listing, site), literal_base(image, listing, latin))
    for site in descriptors.get("profile_directory", ()):
        spans += profile_arrays(image, code_u, literal_base(image, listing, site))
    for group, records in descriptors.get("dispatch_group", ()):
        directory = literal_base(image, listing, records)
        spans += dispatch_group(image, listing, code_u, literal_base(image, listing, group), directory)
        spans += method_vectors(image, listing, code_u, directory)
    for base in descriptors.get("division_seeds", ()):
        spans += division_seeds(image, code_u, base)
    for site in descriptors.get("driver_directory", ()):
        spans += driver_records(image, listing, code_u, literal_base(image, listing, site))
    for sites in descriptors.get("drawing_masks", ()):
        spans += drawing_masks(image, code_u, *(literal_base(image, listing, site) for site in sites))
    for sites in descriptors.get("coefficient_banks", ()):
        spans += coefficient_banks(image, code_u, [literal_base(image, listing, site) for site in sites])
    for count_site, base_site in descriptors.get("shape_directory", ()):
        spans += shape_tables(image, code_u, literal_base(image, listing, count_site),
                              literal_base(image, listing, base_site))
    for spec in descriptors.get("text_markers", ()):
        spans += text_markers(image, listing, code_u, *spec)
    for next_site, action_site, columns, seeds in descriptors.get("bidi", ()):
        transitions = literal_base(image, listing, next_site)
        actions = literal_base(image, listing, action_site)
        spans += bidi_tables(image, code_u, transitions, actions, columns, seeds)
    for site, stride in descriptors.get("zero_key", ()):
        spans += terminated_records(image, code_u, literal_base(image, listing, site), stride)
    for site, callback in descriptors.get("power_config", ()):
        spans += power_config(image, code_u, literal_base(image, listing, site), callback)
    for site in descriptors.get("clock_tables", ()):
        spans += clock_tables(image, code_u, literal_base(image, listing, site))
    if descriptors.get("registered"):
        spans += registered_tables(image, parts, listing, bodies, jumps, descriptors["registered"], funcs=funcs)

    for fn_set, ptr_off, target_size in descriptors.get("fixed_from_tables", ()):
        tabs = [(base, count, stride) for fn, base, count, stride in table_records if fn in fn_set]
        spans += follow_fixed_descriptors(image, code_u, tabs, ptr_off, target_size)

    def returned_numbers(fn):
        f = get_func(fn)
        slicer = DataSlicer(image, f, fn)
        vals = set()
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is not None and _is_return(ins):
                vals.update(indirect.numbers(slicer.origins(at, A.ARM_REG_R0, 0), image))
        return vals

    for fn, capacity, site in descriptors.get("input_maps", ()):
        if fn in bodies:
            spans += input_map_tails(image, code_u, returned_numbers(fn), capacity, literal_base(image, listing, site))

    ram_items = set()
    for ptr_fn, count_fn in descriptors.get("ram_menu_items", ()):
        if ptr_fn in bodies and count_fn in bodies:
            for ptr in returned_numbers(ptr_fn):
                segment = image.segment(ptr)
                if segment and segment.name == "kern_data2":
                    for count in returned_numbers(count_fn):
                        if ptr + count * 40 <= segment.address + len(segment.data):
                            ram_items.add((ptr, count))

    for fn in descriptors.get("menu_lists", ()):
        if fn in bodies:
            for base in returned_numbers(fn):
                spans += terminated_records(image, code_u, base, 4, key_offset=2, end_key=0xffff, fill=0xff)

    for fn, target_size in descriptors.get("returned_fixed", ()):
        if fn in bodies:
            for v in returned_numbers(fn):
                if _fits_code_seg(image, code_u, v, target_size):
                    spans.append((v, v + target_size))
                elif (v & ~1) in bodies:
                    for dv in returned_numbers(v & ~1):
                        if _fits_code_seg(image, code_u, dv, target_size):
                            spans.append((dv, dv + target_size))

    for addr, ptr_off, count_off, count_size, elem_size in descriptors.get("ro_ram", ()):
        desc_end = addr + max(ptr_off + 4, count_off + count_size)
        if _is_ram_readonly(image, listing, bodies, jumps, addr, desc_end, funcs):
            spans += paired_descriptors(image, code_u, [addr], ptr_off, count_off, count_size, elem_size)

    for fn, data_base, elem_size in descriptors.get("bitmap", ()):
        first_level = sorted({(base, count) for tfn, base, count, stride in table_records if tfn == fn and stride == 4})
        spans += bitmap_table_range(image, code_u, first_level, data_base, elem_size)

    for fn, index_base, off_field, off_scale, sub_base, elem_size in descriptors.get("count_prefixed", ()):
        for tfn, base, count, stride in table_records:
            if tfn == fn and base == index_base:
                spans += count_prefixed_subtables(image, code_u, base, count, stride, off_field, off_scale, sub_base, elem_size)

    for header, header_size, fields in descriptors.get("headers", ()):
        if _fits_code_seg(image, code_u, header, header_size):
            spans.append((header, header + header_size))
        for ptr_off, count_off, count_size, elem_size in fields:
            spans += paired_descriptors(image, code_u, [header], ptr_off, count_off, count_size, elem_size)

    for reg_fn, ptr_reg, rec_size, ptr_off, style_off, count_off, elem_size in descriptors.get("menu_groups", ()):
        by_fn = {reg_fn: ptr_reg}
        for v, t in _veneer_targets(image, parts).items():
            if t == reg_fn:
                by_fn[v] = ptr_reg
        owner = _owner_map(bodies)
        for addr, (_, thumb) in listing.code.items():
            if addr in listing.loose:
                continue
            ins = image.decode(addr, thumb, need_regs=False)
            if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
                continue
            preg = by_fn.get(ins.operands[0].imm)
            if preg is None:
                continue
            fn = owner(addr)
            if fn is None:
                continue
            slicer = DataSlicer(image, get_func(fn), fn)
            ptr = indirect.number(slicer.one(addr, preg, 0), image)
            if ptr is None or not _in_code_seg(image, ptr):
                continue
            module = indirect.number(slicer.one(addr, A.ARM_REG_R0, 0), image)
            spans += menu_group_tables(image, code_u, ptr, module, ram_items, rec_size, ptr_off, style_off,
                                       count_off, elem_size)

    return sorted(set(spans))


_ARG_REGS = (A.ARM_REG_R0, A.ARM_REG_R1, A.ARM_REG_R2, A.ARM_REG_R3)
_CALLEE_SAVED = frozenset({
    A.ARM_REG_R4, A.ARM_REG_R5, A.ARM_REG_R6, A.ARM_REG_R7,
    A.ARM_REG_R8, A.ARM_REG_R9, A.ARM_REG_R10, A.ARM_REG_R11,
})


def _unpack_several(v):
    return v.a if v.what == "several" else (v,)


def _prologue_param_spills(f, fn):
    """Map sp offsets to parameter indices (0..3) when fn starts with
    `push {r0..r3, ...}` + optional `sub sp, #frame` and never overwrites
    those stack slots."""
    ins0 = f.decode(fn)
    if ins0 is None or ins0.id != A.ARM_INS_PUSH:
        return {}
    pushed = [op.reg for op in ins0.operands if op.type == A.ARM_OP_REG]
    param_pos = {idx * 4: _ARG_REGS.index(r) for idx, r in enumerate(pushed) if r in _ARG_REGS}
    if not param_pos:
        return {}
    frame, cur = 0, fn + ins0.size
    for _ in range(4):
        ins = f.decode(cur)
        if ins is None or ins.id in (A.ARM_INS_B, A.ARM_INS_BL, A.ARM_INS_BLX):
            break
        if (ins.id == A.ARM_INS_SUB and ins.operands and ins.operands[0].type == A.ARM_OP_REG
                and ins.operands[0].reg == A.ARM_REG_SP and ins.operands[-1].type == A.ARM_OP_IMM):
            frame += ins.operands[-1].imm
        cur += ins.size
    slots = {off + frame: pidx for off, pidx in param_pos.items()}
    for at in f.code:
        ins = f.decode(at)
        if ins is not None and ins.id in _STORE_SIZES and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_MEM:
            m = ins.operands[1].mem
            if m.base == A.ARM_REG_SP and m.index == 0:
                slots.pop(m.disp, None)
    return slots


def _resolve_param(f, v, spills, indirect):
    """Resolve Value('param', i) or an unmodified prologue stack spill to 0..3."""
    v = _strip_zext(v, indirect)
    if v.what == "param" and 0 <= v.a < 4:
        return v.a
    if v.what == "stack":
        ins = f.decode(v.a)
        if ins is not None and ins.id == A.ARM_INS_LDR and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_MEM:
            m = ins.operands[1].mem
            if m.base == A.ARM_REG_SP and m.index == 0 and m.disp in spills:
                return spills[m.disp]
    if v.what == "load" and v.b == 4:
        pts, off = indirect.terms(v.a)
        if pts == [indirect.Value("sp")] and off in spills:
            return spills[off]
    return None


def _resolve_param_scaled(f, v, spills, indirect):
    """Resolve `param(i) * k` (for shift or constant multiply) -> (i, k) or None."""
    v = _strip_zext(v, indirect)
    k = 1
    while v.what in ("shift", "product"):
        if v.what == "shift":
            k <<= v.b
            v = v.a
        elif v.b.what == "const":
            k *= v.b.a
            v = v.a
        elif v.a.what == "const":
            k *= v.a.a
            v = v.b
        else:
            break
    p = _resolve_param(f, v, spills, indirect)
    return (p, k) if p is not None else None


def interprocedural_tables(image, parts, listing, bodies, jumps=None, copy_fns=None, table_records=(), funcs=None):
    """Objects in CODE segments bounded across one or two call edges:
    - callees that copy or loop over a pointer parameter (constant or parameter count),
    - JPEG-style Huffman callees copying 17-byte bit-counts + sum(bits[1..16]) values,
    - range-descriptor callees checking `u16 lo <= x <= u16 hi` and indexing `ptr[(x-lo)*scale]`,
    - callers copying a constant length from a callee returning pointers loaded from a
      table indexed by a field of another bounded table."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}
    owner = _owner_map(bodies)
    veneers = _veneer_targets(image, parts)

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    memcpy_only = {}
    if copy_fns:
        for fn_a, regs in copy_fns.items():
            if len(regs) == 1:
                memcpy_only[fn_a] = regs[0]
        for v, t in veneers.items():
            if t in memcpy_only:
                memcpy_only[v] = memcpy_only[t]

    # Index direct callsites passing at least one CODE-segment pointer
    callsites = collections.defaultdict(list)
    callers_by_callee = collections.defaultdict(list)
    for addr, (_, thumb) in listing.code.items():
        if addr in listing.loose:
            continue
        ins = image.decode(addr, thumb, need_regs=False)
        if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
            continue
        tgt = veneers.get(ins.operands[0].imm, ins.operands[0].imm)
        if tgt not in bodies:
            continue
        fn = owner(addr)
        if fn is not None:
            callers_by_callee[tgt].append((fn, addr))

    for fn in _data_functions(image, listing, bodies):
        f = get_func(fn)
        s = DataSlicer(image, f, fn)
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
                continue
            tgt = veneers.get(ins.operands[0].imm, ins.operands[0].imm)
            if tgt not in bodies or (copy_fns and tgt in copy_fns):
                continue
            vals, has_ptr = {}, False
            for i, r in enumerate(_ARG_REGS):
                v = indirect.number(s.one(at, r, 0), image)
                if v is not None:
                    vals[i] = v
                    if v >= NUMBERS and _in_code_seg(image, v) and code_u.at(v) is None:
                        has_ptr = True
            if has_ptr:
                callsites[tgt].append((fn, at, vals))

    spans = []

    # 1. Callee copies, indexed/pointer-stepping loops, and JPEG Huffman tables
    for callee, sites in sorted(callsites.items()):
        f = get_func(callee)
        slicer = DataSlicer(image, f, callee)
        spills = _prologue_param_spills(f, callee)
        specs = set()
        fixed_copy_17 = set()

        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
                continue
            sreg = memcpy_only.get(ins.operands[0].imm)
            if sreg is None:
                continue
            p_idx = _resolve_param(f, slicer.one(at, sreg, 0), spills, indirect)
            if p_idx is None:
                continue
            lv = slicer.one(at, A.ARM_REG_R2, 0)
            c_len = indirect.number(lv, image)
            if c_len is not None and 0 < c_len <= MAX_COPY:
                specs.add(("fixed_copy", p_idx, c_len))
                if c_len == 17:
                    fixed_copy_17.add(p_idx)
            else:
                cp = _resolve_param_scaled(f, lv, spills, indirect)
                if cp is not None and cp[0] != p_idx:
                    specs.add(("param_copy", p_idx, cp[0], cp[1]))

        # Detect JPEG-style Huffman callee: fixed 17-byte copy from param(bp),
        # loop summing ldrb [bp, 1..16], and second memcpy from param(vp) of that sum.
        if fixed_copy_17:
            has_sum16 = False
            for cat in sorted(f.code):
                ci = f.decode(cat)
                if ci is None or ci.id != A.ARM_INS_CMP or len(ci.operands) != 2:
                    continue
                _, br = _cmp_branch(f, cat)
                if br is not None and br.cc in (A.ARM_CC_LE, A.ARM_CC_LS) and ci.operands[1].type == A.ARM_OP_IMM and ci.operands[1].imm == 16:
                    has_sum16 = True
                    break
            if has_sum16:
                for at in sorted(f.code):
                    ins = f.decode(at)
                    if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
                        continue
                    sreg = memcpy_only.get(ins.operands[0].imm)
                    if sreg is None:
                        continue
                    vp = _resolve_param(f, slicer.one(at, sreg, 0), spills, indirect)
                    if vp is not None and vp not in fixed_copy_17 and indirect.number(slicer.one(at, A.ARM_REG_R2, 0), image) is None:
                        for bp in fixed_copy_17:
                            specs.add(("huffman", bp, vp))

        # Indexed step1 loads over param(p)
        step_loads = []
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id not in _LOAD_SIZES or len(ins.operands) < 2 or ins.operands[1].type != A.ARM_OP_MEM:
                continue
            m = ins.operands[1].mem
            if m.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                continue
            val = slicer.value(at, ins, ins.operands[0].reg, 0)
            for lv in _unpack_several(val):
                if lv.what != "load":
                    continue
                pts, off = indirect.terms(_strip_zext(lv.a, indirect))
                p_idxs, others = [], []
                for t in pts:
                    pi = _resolve_param(f, t, spills, indirect)
                    if pi is not None:
                        p_idxs.append(pi)
                    else:
                        others.append(t)
                if len(p_idxs) != 1 or len(others) != 1:
                    continue
                idx, sc = others[0], 1
                while idx.what in ("shift", "product"):
                    if idx.what == "shift":
                        sc <<= idx.b
                        idx = idx.a
                    elif idx.b.what == "const":
                        sc *= idx.b.a
                        idx = idx.a
                    elif idx.a.what == "const":
                        sc *= idx.a.a
                        idx = idx.b
                    else:
                        break
                if idx.what == "step1" and 0 <= off < sc:
                    step_loads.append((at, lv.b, p_idxs[0], idx, sc, off))

        # Pointer-stepping param(p) += stride in lockstep with a step1 counter
        ptr_steps = []
        for inc_at in sorted(f.code):
            ins = f.decode(inc_at)
            if ins is None or ins.id != A.ARM_INS_ADD or len(ins.operands) not in (2, 3) or ins.operands[-1].type != A.ARM_OP_IMM:
                continue
            sr = ins.operands[0].reg if len(ins.operands) == 2 else ins.operands[1].reg
            if ins.operands[0].reg != sr or not 1 <= ins.operands[-1].imm <= 64:
                continue
            origs = slicer.origins(inc_at, sr, 0)
            if not any(indirect.looped(v) for v in origs):
                continue
            nl = [_resolve_param(f, v, spills, indirect) for v in origs if not indirect.looped(v)]
            nl = [x for x in nl if x is not None]
            if len(set(nl)) == 1:
                ptr_steps.append((nl[0], ins.operands[-1].imm, inc_at))

        for cat in sorted(f.code):
            ci = f.decode(cat)
            if ci is None or ci.id != A.ARM_INS_CMP or len(ci.operands) != 2 or ci.operands[0].type != A.ARM_OP_REG:
                continue
            cnxt, br = _cmp_branch(f, cat)
            if br is None or br.cc not in _BELOW_LOOP:
                continue
            lhs = _strip_zext(slicer.one(cat, ci.operands[0].reg, 0), indirect)
            lp, lk = indirect.terms(lhs)
            if len(lp) != 1 or lp[0].what != "step1" or lk not in (0, 1):
                continue
            idx = lp[0]
            taken, eq = _BELOW_LOOP[br.cc]
            in_side = br.operands[0].imm if taken else cnxt + br.size
            out_side = cnxt + br.size if taken else br.operands[0].imm
            if in_side == out_side:
                continue
            rhs_op = ci.operands[1]
            c_rhs = (rhs_op.imm & 0xffffffff) if rhs_op.type == A.ARM_OP_IMM else (
                indirect.number(slicer.one(cat, rhs_op.reg, 0), image) if rhs_op.type == A.ARM_OP_REG else None)
            p_rhs = _resolve_param(f, slicer.operand(cat, rhs_op, 0), spills, indirect) if c_rhs is None else None
            if c_rhs is None and p_rhs is None:
                continue
            for _, _, ptr_p, lidx, sc, _ in step_loads:
                if lidx != idx:
                    continue
                if c_rhs is not None and 0 < c_rhs + eq <= MAX_ENTRIES:
                    specs.add(("fixed_loop", ptr_p, c_rhs + eq, sc))
                elif p_rhs is not None and p_rhs != ptr_p and eq == 0:
                    specs.add(("param_loop", ptr_p, p_rhs, sc))
            for ptr_p, stride, pinc in ptr_steps:
                if abs(pinc - idx.b[0]) <= 8:
                    if c_rhs is not None and 0 < c_rhs + eq <= MAX_ENTRIES:
                        specs.add(("fixed_loop", ptr_p, c_rhs + eq, stride))
                    elif p_rhs is not None and p_rhs != ptr_p and eq == 0:
                        specs.add(("param_loop", ptr_p, p_rhs, stride))

        for sp in specs:
            kind = sp[0]
            for _, _, vals in sites:
                if kind == "huffman":
                    _, bp_i, vp_i = sp
                    bp, vp = vals.get(bp_i), vals.get(vp_i)
                    if bp is not None and vp is not None and _fits_code_seg(image, code_u, bp, 17):
                        tot = sum(image.read(bp, 17)[1:17])
                        spans.append((bp, bp + 17))
                        if 0 < tot <= 256 and _fits_code_seg(image, code_u, vp, tot):
                            spans.append((vp, vp + tot))
                    continue
                p, sz = None, 0
                if kind == "fixed_copy":
                    _, pi, ln = sp
                    p, sz = vals.get(pi), ln
                elif kind == "param_copy":
                    _, pi, ci_, elem = sp
                    p, c = vals.get(pi), vals.get(ci_)
                    sz = c * elem if (c is not None and 0 < c <= MAX_ENTRIES) else 0
                elif kind == "fixed_loop":
                    _, pi, n, sc = sp
                    p, sz = vals.get(pi), n * sc
                elif kind == "param_loop":
                    _, pi, ci_, sc = sp
                    p, c = vals.get(pi), vals.get(ci_)
                    sz = c * sc if (c is not None and 0 < c <= MAX_ENTRIES) else 0
                if p is not None and sz > 0 and _fits_code_seg(image, code_u, p, sz):
                    spans.append((p, p + sz))

    # 2. Range-descriptor callees: `u16 lo = [d+lo_o]; u16 hi = [d+hi_o]; if lo <= x <= hi: [*(d+ptr_o) + (x-lo)*sc]`
    range_callees = {}
    for fn in bodies:
        f = get_func(fn)
        code_list = sorted(f.code)
        if len(code_list) < 8:
            continue
        for i in range(len(code_list) - 6):
            ins0 = f.decode(code_list[i])
            if ins0 is None or ins0.id != A.ARM_INS_LDRH or len(ins0.operands) < 2 or ins0.operands[1].type != A.ARM_OP_MEM:
                continue
            m0 = ins0.operands[1].mem
            if m0.base in (A.ARM_REG_PC, A.ARM_REG_SP) or m0.index != 0:
                continue
            win = [f.decode(code_list[i + k]) for k in range(min(14, len(code_list) - i))]
            r_lo, base_r = ins0.operands[0].reg, m0.base
            for j in range(1, len(win) - 6):
                wj, wj1 = win[j], win[j + 1]
                if not (wj and wj.id == A.ARM_INS_CMP and len(wj.operands) == 2
                        and wj.operands[0].type == A.ARM_OP_REG and wj.operands[0].reg == r_lo
                        and wj.operands[1].type == A.ARM_OP_REG
                        and wj1 and wj1.id == A.ARM_INS_B and wj1.cc == A.ARM_CC_HI):
                    continue
                r_x = wj.operands[1].reg
                i3, i4, i5, i6, i7 = win[j + 2:j + 7]
                if (i3 and i3.id == A.ARM_INS_LDRH and len(i3.operands) >= 2 and i3.operands[1].type == A.ARM_OP_MEM
                        and i3.operands[1].mem.base == base_r and i3.operands[1].mem.index == 0
                        and i4 and i4.id == A.ARM_INS_CMP and len(i4.operands) == 2
                        and i4.operands[0].reg == i3.operands[0].reg and i4.operands[1].reg == r_x
                        and i5 and i5.id == A.ARM_INS_LDR and i5.cc == A.ARM_CC_HS
                        and len(i5.operands) >= 2 and i5.operands[1].type == A.ARM_OP_MEM
                        and i5.operands[1].mem.base == base_r and i5.operands[1].mem.index == 0
                        and i6 and i6.id == A.ARM_INS_SUB and i6.cc == A.ARM_CC_HS
                        and i7 and i7.id in _LOAD_SIZES and i7.cc == A.ARM_CC_HS
                        and len(i7.operands) >= 2 and i7.operands[1].type == A.ARM_OP_MEM):
                    slicer = DataSlicer(image, f, fn)
                    spills = _prologue_param_spills(f, fn)
                    pidx = _resolve_param(f, slicer.one(code_list[i], base_r, 0), spills, indirect)
                    if pidx is not None:
                        lsl = i7.operands[1].shift.value if i7.operands[1].shift.type == A.ARM_SFT_LSL else i7.operands[1].mem.lshift
                        range_callees[fn] = (m0.disp, i3.operands[1].mem.disp, i5.operands[1].mem.disp, 1 << lsl, pidx)
                        break
            if fn in range_callees:
                break

    def collect_const_args(target_fn, pidx, depth=0):
        res = set()
        if depth > 2:
            return res
        for caller, call_at in callers_by_callee.get(target_fn, ()):
            cf = get_func(caller)
            cs = DataSlicer(image, cf, caller)
            cspills = _prologue_param_spills(cf, caller)
            for orig in cs.origins(call_at, _ARG_REGS[pidx], 0):
                for sub in _unpack_several(orig):
                    c = indirect.number(sub, image)
                    if c is not None and c >= NUMBERS and _in_code_seg(image, c):
                        res.add(c)
                    else:
                        cp = _resolve_param(cf, sub, cspills, indirect)
                        if cp is not None:
                            res.update(collect_const_args(caller, cp, depth + 1))
        return res

    for fn, (lo_o, hi_o, ptr_o, sc, pidx) in range_callees.items():
        for d in sorted(collect_const_args(fn, pidx)):
            raw_lo, raw_hi, ptr = image.read(d + lo_o, 2), image.read(d + hi_o, 2), image.word(d + ptr_o)
            if len(raw_lo) == 2 and len(raw_hi) == 2 and ptr is not None:
                lo, hi = struct.unpack("<H", raw_lo)[0], struct.unpack("<H", raw_hi)[0]
                if lo <= hi and hi - lo < MAX_ENTRIES:
                    sz = (hi - lo + 1) * sc
                    if _fits_code_seg(image, code_u, ptr, sz):
                        spans.append((ptr, ptr + sz))
                    dsz = max(lo_o + 2, hi_o + 2, ptr_o + 4)
                    if _fits_code_seg(image, code_u, d, dsz):
                        spans.append((d, d + dsz))

    # 3. Return-to-copy: caller copies const_len from callee's returned pointer,
    #    where callee indexes a pointer table by values loaded from a bounded table
    if memcpy_only and table_records:
        ret_table_by_fn = {}
        for tfn, base, count, stride in table_records:
            tf = get_func(tfn)
            ts = DataSlicer(image, tf, tfn)
            for at in sorted(tf.code):
                ins = tf.decode(at)
                if ins is not None and _is_return(ins):
                    for rv in ts.origins(at, A.ARM_REG_R0, 0):
                        for sub in _unpack_several(rv):
                            ex = _extract_table_expr(sub, indirect)
                            if ex is not None and ex[2] == base and ex[1] == stride:
                                ret_table_by_fn[tfn] = (base, count, stride)

        ret_copy_len = collections.defaultdict(set)
        for addr, (_, thumb) in listing.code.items():
            if addr in listing.loose:
                continue
            ins = image.decode(addr, thumb, need_regs=False)
            if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
                continue
            sreg = memcpy_only.get(ins.operands[0].imm)
            if sreg is None:
                continue
            fn = owner(addr)
            if fn is None:
                continue
            f = get_func(fn)
            s = DataSlicer(image, f, fn)
            ln = indirect.number(s.one(addr, A.ARM_REG_R2, 0), image)
            if ln is None or not 0 < ln <= MAX_COPY:
                continue
            sv = s.one(addr, sreg, 0)
            if sv.what == "returned":
                ci = f.decode(sv.a)
                if ci is not None and ci.operands and ci.operands[0].type == A.ARM_OP_IMM:
                    tgt = veneers.get(ci.operands[0].imm, ci.operands[0].imm)
                    ret_copy_len[tgt].add(ln)

        for callee, lns in sorted(ret_copy_len.items()):
            if len(lns) != 1 or callee not in bodies:
                continue
            copy_len = next(iter(lns))
            idx_vals = set()
            for caller, call_at in callers_by_callee.get(callee, ()):
                cf = get_func(caller)
                cs = DataSlicer(image, cf, caller)
                r0v = cs.one(call_at, A.ARM_REG_R0, 0)
                if r0v.what == "load" and r0v.b in (1, 2, 4):
                    pts, off = indirect.terms(r0v.a)
                    if len(pts) == 1 and pts[0].what == "returned":
                        ci = cf.decode(pts[0].a)
                        if ci is not None and ci.operands and ci.operands[0].type == A.ARM_OP_IMM:
                            src_fn = veneers.get(ci.operands[0].imm, ci.operands[0].imm)
                            if src_fn in ret_table_by_fn:
                                tb, tc, ts = ret_table_by_fn[src_fn]
                                if 0 <= off < ts:
                                    fmt = {1: "<B", 2: "<H", 4: "<I"}[r0v.b]
                                    for i in range(tc):
                                        raw = image.read(tb + i * ts + off, r0v.b)
                                        if len(raw) == r0v.b:
                                            idx_vals.add(struct.unpack(fmt, raw)[0])
            if not idx_vals:
                continue
            cf = get_func(callee)
            cs = DataSlicer(image, cf, callee)
            for at in sorted(cf.code):
                ins = cf.decode(at)
                if ins is None or not _is_return(ins):
                    continue
                for rv in cs.origins(at, A.ARM_REG_R0, 0):
                    for sub in _unpack_several(rv):
                        if sub.what == "load" and sub.b == 4:
                            ex = _extract_table_expr(sub.a, indirect)
                            if ex is not None and ex[0] == indirect.Value("param", 0) and ex[3] == 0:
                                _, stride, first, _ = ex
                                for idx in idx_vals:
                                    ptr = image.word(first + idx * stride)
                                    if ptr is not None and _fits_code_seg(image, code_u, ptr, copy_len):
                                        spans.append((ptr, ptr + copy_len))

    return sorted(set(spans))


def switch_paired_tables(image, parts, listing, bodies, jumps=None, funcs=None):
    """Tables whose (pointer, count) pair is set per arm of a switch:
    1) A switch helper returning r0=ptr and storing count to *[param(0)],
       whose caller runs a step1 counting loop over ret_ptr + step1 * stride.
    2) An in-function switch whose arms assign (ptr_loc, count_loc) (register
       or [sp, #off]) before merging into a step1 counting loop over
       ptr_loc + step1 * stride bounded by count_loc."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}
    veneers = _veneer_targets(image, parts)

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    def _step_env(f, at, ins, env):
        ne = dict(env)
        ops, iid = ins.operands, ins.id
        if iid == A.ARM_INS_LDR and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM and ops[1].mem.base == A.ARM_REG_PC:
            lit = loads_literal(ins, f.code[at][1])
            w = image.word(lit[0]) if lit and lit[1] == 4 else None
            if w is not None:
                ne[ops[0].reg] = w
            else:
                ne.pop(ops[0].reg, None)
        elif iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2 and ops[0].type == A.ARM_OP_REG:
            if ops[1].type == A.ARM_OP_IMM:
                ne[ops[0].reg] = ops[1].imm
            elif ops[1].type == A.ARM_OP_REG and ops[1].reg in ne:
                ne[ops[0].reg] = ne[ops[1].reg]
            else:
                ne.pop(ops[0].reg, None)
        elif iid in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG:
            src = ops[0] if len(ops) == 2 else ops[1]
            k = ops[-1]
            if src.type == A.ARM_OP_REG and src.reg in ne and k.type == A.ARM_OP_IMM:
                v = ne[src.reg]
                ne[ops[0].reg] = (v + k.imm) & 0xffffffff if iid == A.ARM_INS_ADD else (v - k.imm) & 0xffffffff
            else:
                ne.pop(ops[0].reg, None)
        elif iid == A.ARM_INS_STR and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM and ops[1].mem.base == A.ARM_REG_SP and ops[1].mem.index == 0:
            slot = ("sp", ops[1].mem.disp)
            if ops[0].reg in ne:
                ne[slot] = ne[ops[0].reg]
            else:
                ne.pop(slot, None)
        elif iid not in (A.ARM_INS_CMP, A.ARM_INS_TST, A.ARM_INS_STR, A.ARM_INS_STRH, A.ARM_INS_STRB):
            try:
                for r in ins.regs_access()[1]:
                    ne.pop(r, None)
            except Exception:
                pass
        return ne

    def _loc_of(f, v, indirect_):
        v = _strip_zext(v, indirect_)
        if v.what == "stack":
            ins = f.decode(v.a)
            if ins is not None and ins.id in _LOAD_SIZES and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_MEM:
                m = ins.operands[1].mem
                if m.base == A.ARM_REG_SP and m.index == 0:
                    return ("sp", m.disp)
        if v.what == "load":
            pts, off = indirect_.terms(v.a)
            if pts == [indirect_.Value("sp")]:
                return ("sp", off)
        return None

    def _find_var_loops(f, slicer):
        """Find counting loops whose base is a stack/reg location and whose
        bound is a stack/reg location: returns [(ptr_loc, cnt_loc, stride, load_at)]."""
        loops = []
        # First collect `cmp idx, cnt_loc; blo/blt/bls` where idx is step1 or a stack-spilled +1 counter
        cmps_var = []   # (cat, cnxt, br, idx_val, cloc)
        for cat in sorted(f.code):
            ci = f.decode(cat)
            if ci is None or ci.id != A.ARM_INS_CMP or len(ci.operands) != 2 or ci.operands[0].type != A.ARM_OP_REG:
                continue
            cnxt, br = _cmp_branch(f, cat)
            if br is None or br.cc not in _BELOW_LOOP:
                continue
            slicer.seen = 0
            rhs_v = slicer.operand(cat, ci.operands[1], 0)
            cloc = _loc_of(f, rhs_v, indirect)
            if cloc is None:
                continue
            slicer.seen = 0
            lhs = _strip_zext(slicer.one(cat, ci.operands[0].reg, 0), indirect)
            lp, lk = indirect.terms(lhs)
            idx_val = None
            if len(lp) == 1 and lp[0].what == "step1" and lk in (0, 1):
                idx_val = lp[0]
            elif lhs.what == "several" and any(x.what == "sum" and x.b == indirect.Value("const", 1) for x in lhs.a):
                idx_val = lhs
            if idx_val is not None:
                cmps_var.append((cat, cnxt, br, idx_val, cloc))
        if not cmps_var:
            return loops
        idx_set = {x[3] for x in cmps_var}
        step_loads = []
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None or ins.id not in _LOAD_SIZES or len(ins.operands) < 2 or ins.operands[1].type != A.ARM_OP_MEM:
                continue
            m = ins.operands[1].mem
            if m.base in (A.ARM_REG_PC, A.ARM_REG_SP):
                continue
            slicer.seen = 0
            val = slicer.value(at, ins, ins.operands[0].reg, 0)
            for lv in _unpack_several(val):
                if lv.what != "load":
                    continue
                pts, off = indirect.terms(_strip_zext(lv.a, indirect))
                idx_terms, base_terms = [], []
                for t in pts:
                    idx, sc = t, 1
                    while idx.what in ("shift", "product"):
                        if idx.what == "shift":
                            sc <<= idx.b
                            idx = idx.a
                        elif idx.b.what == "const":
                            sc *= idx.b.a
                            idx = idx.a
                        elif idx.a.what == "const":
                            sc *= idx.a.a
                            idx = idx.b
                        else:
                            break
                    if idx in idx_set:
                        idx_terms.append((idx, sc))
                    else:
                        base_terms.append(t)
                if len(idx_terms) == 1:
                    idx, sc = idx_terms[0]
                    if sc >= 2:
                        ploc = _loc_of(f, base_terms[0], indirect) if (len(base_terms) == 1 and 0 <= off < sc) else None
                        if ploc is None and len(base_terms) == 0 and off >= NUMBERS and _in_code_seg(image, off):
                            preds = f.before.get(at, ())
                            if len(preds) == 1:
                                pi = f.decode(next(iter(preds)))
                                if pi is not None and pi.id == A.ARM_INS_ADD and len(pi.operands) in (2, 3):
                                    for op in pi.operands[1:]:
                                        if op.type == A.ARM_OP_REG and op.reg in _CALLEE_SAVED:
                                            ploc = op.reg
                                            break
                        if ploc is not None:
                            step_loads.append((at, idx, sc, ploc))
        for _, _, _, idx, cloc in cmps_var:
            for lat, lidx, sc, ploc in step_loads:
                if lidx == idx and ploc != cloc:
                    loops.append((ploc, cloc, sc, lat))
        return loops

    # 1. Switch helpers returning (r0=ptr, *[param(0)]=count)
    helpers = {}
    for fn in bodies:
        f = get_func(fn)
        init_env, out_reg, cur, sw_at = {}, A.ARM_REG_R0, fn, None
        for _ in range(15):
            ins = f.decode(cur)
            if ins is None:
                break
            if cur in jumps and len(jumps[cur]) >= 4:
                sw_at = cur
                break
            ops, iid = ins.operands, ins.id
            if iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2:
                if ops[1].type == A.ARM_OP_IMM:
                    init_env[ops[0].reg] = ops[1].imm
                elif ops[1].type == A.ARM_OP_REG:
                    if ops[1].reg == out_reg:
                        out_reg = ops[0].reg
                    elif ops[1].reg in init_env:
                        init_env[ops[0].reg] = init_env[ops[1].reg]
            elif iid in (A.ARM_INS_B, A.ARM_INS_BL, A.ARM_INS_BLX):
                break
            cur += ins.size
        if sw_at is None:
            continue
        pairs = set()
        for target in sorted(set(jumps[sw_at])):
            todo = [(target, dict(init_env), None, 0, frozenset())]
            while todo:
                at, env, sc, steps, vis = todo.pop()
                if steps > 40 or at in vis or at not in f.code:
                    continue
                vis = vis | {at}
                ins = f.decode(at)
                if ins is None:
                    continue
                ops, iid = ins.operands, ins.id
                if _is_return(ins):
                    p = env.get(A.ARM_REG_R0)
                    if p is not None and sc is not None and 0 < sc <= 256 and _in_code_seg(image, p):
                        pairs.add((p, sc))
                    continue
                if iid == A.ARM_INS_B:
                    if ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                        todo.append((ops[0].imm, env, sc, steps + 1, vis))
                    else:
                        todo.append((ops[0].imm, dict(env), sc, steps + 1, vis))
                        todo.append((at + ins.size, dict(env), sc, steps + 1, vis))
                    continue
                if iid in (A.ARM_INS_BL, A.ARM_INS_BLX):
                    continue
                nsc = sc
                if iid in (A.ARM_INS_STR, A.ARM_INS_STRH, A.ARM_INS_STRB) and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM:
                    if ops[1].mem.base == out_reg and ops[1].mem.disp == 0 and ops[0].reg in env:
                        nsc = env[ops[0].reg]
                ne = _step_env(f, at, ins, env)
                todo.append((at + ins.size, ne, nsc, steps + 1, vis))
        if len(pairs) >= 4:
            helpers[fn] = sorted(pairs)

    spans = []

    # Verify each helper's stride from a caller's step1 counting loop
    if helpers:
        for fn in bodies:
            f = get_func(fn)
            hcalls = []
            for at in sorted(f.code):
                ins = f.decode(at)
                if ins is not None and ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX) and ins.operands and ins.operands[0].type == A.ARM_OP_IMM:
                    tgt = veneers.get(ins.operands[0].imm, ins.operands[0].imm)
                    if tgt in helpers:
                        hcalls.append((at, tgt))
            if not hcalls:
                continue
            slicer = DataSlicer(image, f, fn)
            vloops = _find_var_loops(f, slicer)
            for call_at, hfn in hcalls:
                slicer.seen = 0
                r0_pts, r0_off = indirect.terms(slicer.one(call_at, A.ARM_REG_R0, 0))
                if r0_pts != [indirect.Value("sp")]:
                    continue
                cnt_slot = ("sp", r0_off)
                # Find stack slot where return value r0 is stored immediately after call
                ptr_slot = None
                cur = call_at + f.decode(call_at).size
                for _ in range(4):
                    ni = f.decode(cur)
                    if ni is None:
                        break
                    if ni.id == A.ARM_INS_STR and len(ni.operands) >= 2 and ni.operands[0].reg == A.ARM_REG_R0 and ni.operands[1].type == A.ARM_OP_MEM and ni.operands[1].mem.base == A.ARM_REG_SP:
                        ptr_slot = ("sp", ni.operands[1].mem.disp)
                        break
                    cur += ni.size
                for ploc, cloc, sc, _ in vloops:
                    if cloc == cnt_slot and (ptr_slot is None or ploc == ptr_slot):
                        for p, c in helpers[hfn]:
                            if _fits_code_seg(image, code_u, p, c * sc):
                                spans.append((p, p + c * sc))

    # 2. In-function switches assigning (ptr_loc, cnt_loc) consumed by post-switch step1 loops
    for fn in _data_functions(image, listing, bodies):
        f = get_func(fn)
        sw_sites = [at for at in sorted(f.code) if at in jumps and len(jumps[at]) >= 4]
        if not sw_sites:
            continue
        slicer = DataSlicer(image, f, fn)
        vloops = _find_var_loops(f, slicer)
        if not vloops:
            continue
        after = collections.defaultdict(set)
        for to, froms in f.before.items():
            for q in froms:
                after[q].add(to)
        # Include intra-function Thumb far jumps (`bl` targeting an address inside f.code)
        for at in f.code:
            ins = f.decode(at)
            if ins is not None and ins.id == A.ARM_INS_BL and ins.operands and ins.operands[0].type == A.ARM_OP_IMM and ins.operands[0].imm in f.code:
                after[at].add(ins.operands[0].imm)
        for sw_at in sw_sites:
            # Count how many distinct switch arms reach each post-switch node before the first external call
            merge_hits = collections.Counter()
            arm_order = {}
            for target in sorted(set(jumps[sw_at])):
                todo, seen = [(target, 0)], set()
                while todo:
                    at, st = todo.pop()
                    if st > 60 or at in seen or at not in f.code:
                        continue
                    seen.add(at)
                    merge_hits[at] += 1
                    arm_order[at] = min(arm_order.get(at, st), st)
                    ins = f.decode(at)
                    if ins is None:
                        continue
                    if ins.id == A.ARM_INS_B:
                        todo.append((ins.operands[0].imm, st + 1))
                        if ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                            todo.append((at + ins.size, st + 1))
                    elif ins.id == A.ARM_INS_BL and ins.operands and ins.operands[0].type == A.ARM_OP_IMM and ins.operands[0].imm in f.code:
                        todo.append((ins.operands[0].imm, st + 1))
                    elif ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) and not _is_return(ins):
                        todo.append((at + ins.size, st + 1))
            # Pick the earliest node reached by the most switch arms that also reaches a variable loop
            candidates = [(cnt, -arm_order[at], at) for at, cnt in merge_hits.items()
                          if cnt >= 4 and at != sw_at and any(_reaches(after, at, lat) for _, _, _, lat in vloops)]
            if not candidates:
                continue
            _, _, merge_at = max(candidates)
            rel_loops = [(pl, cl, sc) for pl, cl, sc, lat in vloops if _reaches(after, merge_at, lat)]
            if not rel_loops:
                continue
            # Ensure neither ptr_loc nor cnt_loc is overwritten unconditionally along merge_at -> loop
            for target in sorted(set(jumps[sw_at])):
                todo = [(target, {}, 0, frozenset())]
                while todo:
                    at, env, steps, vis = todo.pop()
                    if steps > 60 or at in vis or at not in f.code:
                        continue
                    if at == merge_at:
                        for pl, cl, sc in rel_loops:
                            p, c = env.get(pl), env.get(cl)
                            if p is not None and c is not None and 0 < c <= 256 and _in_code_seg(image, p):
                                if _fits_code_seg(image, code_u, p, c * sc):
                                    spans.append((p, p + c * sc))
                        continue
                    vis = vis | {at}
                    ins = f.decode(at)
                    if ins is None:
                        continue
                    ops, iid = ins.operands, ins.id
                    if iid == A.ARM_INS_B:
                        if ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                            todo.append((ops[0].imm, env, steps + 1, vis))
                        else:
                            todo.append((ops[0].imm, dict(env), steps + 1, vis))
                            todo.append((at + ins.size, dict(env), steps + 1, vis))
                        continue
                    if iid == A.ARM_INS_BL and ops and ops[0].type == A.ARM_OP_IMM and ops[0].imm in f.code:
                        todo.append((ops[0].imm, env, steps + 1, vis))
                        continue
                    if iid in (A.ARM_INS_BL, A.ARM_INS_BLX) or _is_return(ins):
                        continue
                    ne = _step_env(f, at, ins, env)
                    todo.append((at + ins.size, ne, steps + 1, vis))

    return sorted(set(spans))


def _clamp_functions(image, listing, bodies, jumps, funcs, indirect):
    """Detect pure leaf functions clamping r0 into [lo, hi] (e.g. calendar day/month/year)."""
    DataSlicer = _make_data_slicer(indirect)
    code_starts = sorted(listing.code)
    clamps = {}
    for fn, body in bodies.items():
        if sum(b - a + 1 for a, b in body) > 48:
            continue
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, body, jumps, (), code_starts)
        if len(f.code) > 20:
            continue
        slicer = DataSlicer(image, f, fn)
        lo = hi = None
        has_call = False
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is None:
                continue
            if ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                has_call = True
                break
            if ins.id == A.ARM_INS_CMP and len(ins.operands) == 2 and ins.operands[0].type == A.ARM_OP_REG and ins.operands[0].reg == A.ARM_REG_R0:
                op1 = ins.operands[1]
                rhs = (op1.imm & 0xffffffff) if op1.type == A.ARM_OP_IMM else (
                    indirect.number(slicer.one(at, op1.reg, 0), image) if op1.type == A.ARM_OP_REG else None)
                nxt = at + ins.size
                br = f.decode(nxt)
                if rhs is None or br is None or br.id != A.ARM_INS_B:
                    continue
                after_br = f.decode(nxt + br.size)
                if after_br is None or after_br.id not in (A.ARM_INS_MOV, A.ARM_INS_MOVS) or after_br.operands[0].reg != A.ARM_REG_R0:
                    continue
                a1 = after_br.operands[1]
                val = (a1.imm & 0xffffffff) if a1.type == A.ARM_OP_IMM else (
                    indirect.number(slicer.one(nxt + br.size, a1.reg, 0), image) if a1.type == A.ARM_OP_REG else None)
                if val is None:
                    continue
                if br.cc == A.ARM_CC_LS and val == rhs:
                    hi = rhs
                elif br.cc == A.ARM_CC_HS and val == rhs:
                    lo = rhs
                elif br.cc == A.ARM_CC_NE and rhs == 0 and val == 1:
                    lo = 1
        if not has_call and lo is not None and hi is not None and 0 <= lo < hi <= 0x10000:
            clamps[fn] = (lo, hi)
    return clamps


def interval_tables(image, parts, listing, bodies, jumps=None, funcs=None):
    """Tables bounded by integer intervals [lo, hi] seeded from:
    - calls to leaf clamping functions (preserving callee-saved registers),
    - chained ARM `cmp rA, N; [addls/subls;] cmpls ...; bhi/bls/beq` checks,
    - `ldrb` + lower-bound cmp + `tst #0x80; beq` character range guards
      (including inner fixed-count glyph/block loops),
    - signed non-negative upper bounds (`cmp r, N; bge` + `cmp r, M; bgt` with r >= 0),
    propagated through affine arithmetic, signed `/2`, and ARM magic `/5`."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}
    veneers = _veneer_targets(image, parts)

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    clamps = _clamp_functions(image, listing, bodies, jumps, funcs, indirect)

    # Interval representation: (lo, hi, stride) with Python arbitrary-precision ints.
    # Constants have stride == 0 (lo == hi).
    def i_add(a, b):
        if a is None or b is None:
            return None
        lo1, hi1, s1 = a
        lo2, hi2, s2 = b
        if s1 == 0:
            return (lo1 + lo2, hi1 + hi2, s2)
        if s2 == 0:
            return (lo1 + lo2, hi1 + hi2, s1)
        return None

    def i_sub(a, b):
        if a is None or b is None:
            return None
        lo1, hi1, s1 = a
        lo2, hi2, s2 = b
        if s2 == 0:
            return (lo1 - lo2, hi1 - hi2, s1)
        if s1 == 0:
            return (lo1 - hi2, lo1 - lo2, s2)
        return None

    def i_shl(a, sh):
        if a is None or sh < 0 or sh > 24:
            return None
        return (a[0] << sh, a[1] << sh, a[2] << sh)

    def i_div_pos(a, d):
        if a is None or d <= 0 or a[0] < 0:
            return None
        qlo, qhi = a[0] // d, a[1] // d
        qs = a[2] // d if (a[2] > 0 and a[2] % d == 0) else 1
        return (qlo, qhi, 0 if qlo == qhi else qs)

    def i_eval_op(env, op):
        if op.type == A.ARM_OP_IMM:
            return (op.imm, op.imm, 0)
        if op.type != A.ARM_OP_REG:
            return None
        v = env.get(op.reg)
        if v is None:
            return None
        if op.shift.type == A.ARM_SFT_LSL and op.shift.value:
            return i_shl(v, op.shift.value)
        if op.shift.type == A.ARM_SFT_LSR and op.shift.value:
            if op.shift.value == 31 and v[0] >= 0:
                return (0, 0, 0)
            if v[2] == 0:
                c = (v[0] & 0xffffffff) >> op.shift.value
                return (c, c, 0)
            return None
        if op.shift.type == A.ARM_SFT_ASR and op.shift.value:
            return i_div_pos(v, 1 << op.shift.value)
        if op.shift.type != A.ARM_SFT_INVALID and op.shift.value:
            return None
        return v

    def i_signed_add(vx, vy):
        if vx is None or vy is None:
            return None
        if vx[2] > 0 and vy[2] == 0 and vy[0] >= 0x80000000 and vx[0] < 0x100000:
            vy = (vy[0] - 0x100000000, vy[1] - 0x100000000, 0)
        elif vy[2] > 0 and vx[2] == 0 and vx[0] >= 0x80000000 and vy[0] < 0x100000:
            vx = (vx[0] - 0x100000000, vx[1] - 0x100000000, 0)
        return i_add(vx, vy)

    def inner_loop_size(f, start_at, ptr_reg, slicer):
        """If straight-line code after start_at runs a fixed counting loop reading
        bytes via [ptr_reg], #1 (or [ptr_reg, zigzag[k]]) up to constant K, return K."""
        cur = start_at
        for _ in range(36):
            ins = f.decode(cur)
            if ins is None:
                break
            if ins.id == A.ARM_INS_CMP and len(ins.operands) == 2 and ins.operands[1].type == A.ARM_OP_IMM:
                k = ins.operands[1].imm
                if 1 <= k <= 256:
                    cnxt, br = _cmp_branch(f, cur)
                    if br is not None and br.cc == A.ARM_CC_LO and br.operands[0].imm < cur:
                        # Confirm a byte load through ptr_reg exists inside the loop [br_tgt .. cnxt]
                        tgt = br.operands[0].imm
                        p = tgt
                        while p < cnxt:
                            li = f.decode(p)
                            if li is None:
                                break
                            if li.id == A.ARM_INS_LDRB and len(li.operands) >= 2 and li.operands[1].type == A.ARM_OP_MEM:
                                m = li.operands[1].mem
                                if m.base == ptr_reg:
                                    # Either post-index [ptr_reg], #1 (reads k sequential bytes)
                                    # or indexed by a k-byte table [tab, idx] whose values all lie in 0..k-1
                                    if m.index == 0 and len(li.operands) == 3 and li.operands[2].type == A.ARM_OP_IMM and li.operands[2].imm == 1:
                                        return k
                                    if m.index != 0:
                                        iv = slicer.one(p, m.index, 0)
                                        if iv.what == "load" and iv.b == 1:
                                            ex = _extract_table_expr(iv.a, indirect)
                                            if ex is not None and ex[1] == 1:
                                                raw = image.read(ex[2], k)
                                                if len(raw) == k and max(raw) < k:
                                                    return k
                            p += li.size
            if ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                cur += ins.size
                continue
            if ins.id == A.ARM_INS_B:
                if ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                    cur = ins.operands[0].imm
                    continue
                cur += ins.size
                continue
            cur += ins.size
        return None

    spans = []
    for fn in _data_functions(image, listing, bodies):
        f = get_func(fn)
        slicer = DataSlicer(image, f, fn)
        seeds = []   # (start_at, init_env, allow_inner_loop)

        # Seed 1: calls to leaf clamp functions
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is not None and ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX) and ins.operands and ins.operands[0].type == A.ARM_OP_IMM:
                tgt = veneers.get(ins.operands[0].imm, ins.operands[0].imm)
                if tgt in clamps:
                    lo, hi = clamps[tgt]
                    seeds.append((at + ins.size, {A.ARM_REG_R0: (lo, hi, 1)}, False))

        # Seed 2: chained ARM compares & single shifted compares:
        #   e.g. `add r0, r8, #0x2d0; cmp r0, #0x384; addls r0, sb, #0x2d0; cmpls r0, #0x384; ...; bhi out`
        #   or   `cmp r8, #4; cmpls r0, #3; beq ok`
        code_list = sorted(f.code)
        for i, at in enumerate(code_list):
            ins = f.decode(at)
            if ins is None or ins.id != A.ARM_INS_CMP or ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                continue
            if len(ins.operands) != 2 or ins.operands[0].type != A.ARM_OP_REG or ins.operands[1].type != A.ARM_OP_IMM:
                continue
            n0 = ins.operands[1].imm
            if not 0 < n0 <= MAX_ENTRIES:
                continue
            # Check if preceded by `add r0, rSrc, #k` (straight-line)
            def _reg_with_shift(cmp_at, reg):
                preds = f.before.get(cmp_at, ())
                if len(preds) == 1:
                    pi = f.decode(next(iter(preds)))
                    if pi is not None and pi.id == A.ARM_INS_ADD and len(pi.operands) == 3 and pi.operands[0].reg == reg and pi.operands[2].type == A.ARM_OP_IMM:
                        return pi.operands[1].reg, pi.operands[2].imm
                return reg, 0

            r0, k0 = _reg_with_shift(at, ins.operands[0].reg)
            # Walk forward through chained `addls`/`cmpls`
            chained = [(r0, -k0, n0 - k0)]
            j = i + 1
            cur_add = None
            while j < len(code_list):
                nj = f.decode(code_list[j])
                if nj is None:
                    break
                if nj.id == A.ARM_INS_ADD and nj.cc == A.ARM_CC_LS and len(nj.operands) == 3 and nj.operands[2].type == A.ARM_OP_IMM:
                    cur_add = (nj.operands[0].reg, nj.operands[1].reg, nj.operands[2].imm)
                    j += 1
                    continue
                if nj.id == A.ARM_INS_CMP and nj.cc == A.ARM_CC_LS and len(nj.operands) == 2 and nj.operands[0].type == A.ARM_OP_REG and nj.operands[1].type == A.ARM_OP_IMM:
                    nm = nj.operands[1].imm
                    if nm <= MAX_ENTRIES:
                        rr = nj.operands[0].reg
                        if cur_add and cur_add[0] == rr:
                            chained.append((cur_add[1], -cur_add[2], nm - cur_add[2]))
                        else:
                            chained.append((rr, 0, nm))
                    cur_add = None
                    j += 1
                    continue
                break
            if j < len(code_list):
                # Allow 1 scheduled non-flag insn before branch
                bj, br = _cmp_branch(f, code_list[j - 1], max_skip=2)
                if br is not None:
                    if br.cc == A.ARM_CC_HI and (len(chained) > 1 or k0 > 0):
                        env = {r: (lo, hi, 1) for r, lo, hi in chained}
                        seeds.append((bj + br.size, env, True))
                    elif br.cc == A.ARM_CC_EQ and len(chained) >= 2:
                        # `cmp r8, #4; cmpls r0, #3; beq ok`: at `ok`, r8 in [0, 4] and r0 == 3
                        env = {chained[0][0]: (chained[0][1], chained[0][2], 1)}
                        seeds.append((br.operands[0].imm, env, True))

        # Seed 3: `ldrb rX, [...]; cmp rX, #lo; bls skip; tst rX, #0x80; ...; beq ok`
        for i, at in enumerate(code_list):
            ins = f.decode(at)
            if ins is None or ins.id != A.ARM_INS_LDRB or len(ins.operands) < 2:
                continue
            r = ins.operands[0].reg
            if i + 3 >= len(code_list):
                continue
            c1, b1, t1 = f.decode(code_list[i + 1]), f.decode(code_list[i + 2]), f.decode(code_list[i + 3])
            if not (c1 and c1.id == A.ARM_INS_CMP and len(c1.operands) == 2 and c1.operands[0].reg == r and c1.operands[1].type == A.ARM_OP_IMM
                    and b1 and b1.id == A.ARM_INS_B and b1.cc in (A.ARM_CC_LS, A.ARM_CC_LO)
                    and t1 and t1.id == A.ARM_INS_TST and len(t1.operands) == 2 and t1.operands[0].reg == r and t1.operands[1].type == A.ARM_OP_IMM):
                continue
            mask = t1.operands[1].imm
            if mask <= 0 or (mask & (mask - 1)) != 0 or mask > 0x80:
                continue
            lo = c1.operands[1].imm + (1 if b1.cc == A.ARM_CC_LS else 0)
            hi = mask - 1
            if not (0 < lo <= hi):
                continue
            # Follow optional eq-predicated arithmetic on r ending in `beq merge` (where the skip path sets r=0)
            env_r = (lo, hi, 1)
            cur = code_list[i + 4] if i + 4 < len(code_list) else None
            merge = None
            for _ in range(6):
                if cur is None or cur not in f.code:
                    break
                ci = f.decode(cur)
                if ci is None:
                    break
                if ci.id == A.ARM_INS_B and ci.cc == A.ARM_CC_EQ:
                    merge = ci.operands[0].imm
                    break
                if ci.cc != A.ARM_CC_EQ:
                    break
                if ci.id == A.ARM_INS_SUB and len(ci.operands) == 3 and ci.operands[0].reg == r and ci.operands[1].reg == r and ci.operands[2].type == A.ARM_OP_IMM:
                    env_r = i_sub(env_r, (ci.operands[2].imm, ci.operands[2].imm, 0))
                elif ci.id == A.ARM_INS_AND and len(ci.operands) == 3 and ci.operands[0].reg == r and ci.operands[2].reg == r and ci.operands[2].shift.type == A.ARM_SFT_LSL:
                    env_r = i_shl(env_r, ci.operands[2].shift.value)
                cur += ci.size
            if merge is not None and env_r is not None and env_r[0] >= 0:
                # Check if the skip path at b1 sets r = 0 and falls into merge -> extends lo to 0
                sk = f.decode(b1.operands[0].imm)
                if sk and sk.id in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and sk.operands[0].reg == r and sk.operands[1].type == A.ARM_OP_IMM and sk.operands[1].imm == 0 and b1.operands[0].imm + sk.size == merge:
                    env_r = (0, env_r[1], env_r[2])
                seeds.append((merge, {r: env_r}, True))

        # Seed 4: Signed non-negative upper bound `cmp r, #N; bgt/bge out` where r is
        # proven non-negative (from `cmp sb, #0; ble` + `cmp sb, fp, asr #1; bge` + positive div)
        for i, at in enumerate(code_list):
            ins = f.decode(at)
            if ins is None or ins.id != A.ARM_INS_CMP or ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                continue
            if len(ins.operands) != 2 or ins.operands[0].type != A.ARM_OP_REG or ins.operands[1].type != A.ARM_OP_IMM:
                continue
            r, bound = ins.operands[0].reg, ins.operands[1].imm
            if not 0 < bound <= MAX_ENTRIES:
                continue
            cnxt, br = _cmp_branch(f, at, max_skip=2)
            if br is None or br.cc not in (A.ARM_CC_GT, A.ARM_CC_GE):
                continue
            # Check if a preceding `cmp r, N2; bge` existed and r is guaranteed non-negative
            # Specifically: `cmp r, #0x800; bgt hi_arm` right after `cmp r, #0x1000; bge out`
            # where r came from positive dividend/divisor in fn (e.g. `cmp x, #0; ble` earlier)
            if br.cc == A.ARM_CC_GT and i >= 2:
                prev_cmp = f.decode(code_list[i - 2]) if i >= 2 else None
                prev_br = f.decode(code_list[i - 1]) if i >= 1 else None
                if prev_br and prev_br.id == A.ARM_INS_B and prev_br.cc == A.ARM_CC_GE:
                    # Find the cmp feeding prev_br
                    pc_at = None
                    for back in range(1, 5):
                        if i - 1 - back >= 0:
                            pi = f.decode(code_list[i - 1 - back])
                            if pi and pi.id == A.ARM_INS_CMP and len(pi.operands) == 2 and pi.operands[0].reg == r and pi.operands[1].type == A.ARM_OP_IMM:
                                pc_at = pi
                                break
                    if pc_at is not None and pc_at.operands[1].imm == 2 * bound:
                        # Check that fn guards its input positive (`cmp rX, #0; ble`)
                        has_pos_guard = any(
                            (gi := f.decode(ga)) is not None and gi.id == A.ARM_INS_CMP
                            and len(gi.operands) == 2 and gi.operands[1].type == A.ARM_OP_IMM and gi.operands[1].imm == 0
                            and (gb := _cmp_branch(f, ga, max_skip=1)[1]) is not None and gb.cc in (A.ARM_CC_LE, A.ARM_CC_LT)
                            for ga in code_list[:i]
                        )
                        if has_pos_guard:
                            seeds.append((cnxt + br.size, {r: (0, bound, 1)}, False))

        # Forward interval propagation from every seed
        for start_at, init_env, allow_inner in seeds:
            todo = [(start_at, dict(init_env), 0, frozenset())]
            while todo:
                at, e, steps, vis = todo.pop()
                if steps > 130 or at in vis or at not in f.code:
                    continue
                vis = vis | {at}
                ins = f.decode(at)
                if ins is None:
                    continue
                ops, iid = ins.operands, ins.id
                if iid in (A.ARM_INS_BL, A.ARM_INS_BLX):
                    ne = {r: v for r, v in e.items() if r in _CALLEE_SAVED}
                    for k, v in e.items():
                        if isinstance(k, tuple):
                            ne[k] = v
                    tgt = veneers.get(ops[0].imm, ops[0].imm) if ops and ops[0].type == A.ARM_OP_IMM else None
                    if tgt in clamps:
                        lo, hi = clamps[tgt]
                        ne[A.ARM_REG_R0] = (lo, hi, 1)
                    todo.append((at + ins.size, ne, steps + 1, vis))
                    continue
                if iid == A.ARM_INS_B:
                    if ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                        todo.append((ops[0].imm, e, steps + 1, vis))
                    else:
                        todo.append((ops[0].imm, dict(e), steps + 1, vis))
                        todo.append((at + ins.size, dict(e), steps + 1, vis))
                    continue
                if _is_return(ins):
                    continue
                if ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                    ne = dict(e)
                    try:
                        for r in ins.regs_access()[1]:
                            ne.pop(r, None)
                    except Exception:
                        pass
                    todo.append((at + ins.size, ne, steps + 1, vis))
                    continue

                ne = dict(e)
                th = f.code[at][1]
                if iid in _LOAD_SIZES and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM:
                    m, dst = ops[1].mem, ops[0].reg
                    if m.base == A.ARM_REG_PC and not m.index:
                        lit = loads_literal(ins, th)
                        w = image.word(lit[0]) if lit and lit[1] == 4 and iid == A.ARM_INS_LDR else None
                        if w is not None:
                            ne[dst] = (w, w, 0)
                        else:
                            ne.pop(dst, None)
                    elif m.base == A.ARM_REG_SP and not m.index:
                        sv = e.get(("sp", m.disp))
                        if sv is not None:
                            ne[dst] = sv
                            # If loaded pointer is a strided table pointer, check inner loop!
                            if allow_inner and sv[2] >= 2 and _in_code_seg(image, sv[0] & 0xffffffff):
                                il = inner_loop_size(f, at + ins.size, dst, slicer)
                                if il is not None and il <= sv[2]:
                                    lo_u, hi_u = sv[0] & 0xffffffff, sv[1] & 0xffffffff
                                    sz = (hi_u - lo_u) + il
                                    if lo_u < hi_u and sz <= MAX_COPY and _fits_code_seg(image, code_u, lo_u, sz):
                                        spans.append((lo_u, lo_u + sz))
                        else:
                            ne.pop(dst, None)
                    else:
                        be = ne.get(m.base)
                        ae = be
                        if m.index:
                            ie = ne.get(m.index)
                            lsl = ops[1].shift.value if ops[1].shift.type == A.ARM_SFT_LSL else m.lshift
                            if ie is not None and lsl:
                                ie = i_shl(ie, lsl)
                            ae = i_sub(be, ie) if ops[1].subtracted else i_add(be, ie)
                        if ae is not None and m.disp:
                            ae = i_add(ae, (m.disp, m.disp, 0))
                        if ae is not None and ae[2] > 0:
                            lo_u, hi_u = ae[0] & 0xffffffff, ae[1] & 0xffffffff
                            sz = (hi_u - lo_u) + _LOAD_SIZES[iid]
                            if lo_u < hi_u and sz <= MAX_COPY and _fits_code_seg(image, code_u, lo_u, sz):
                                spans.append((lo_u, lo_u + sz))
                        ne.pop(dst, None)
                elif iid == A.ARM_INS_STR and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM and ops[1].mem.base == A.ARM_REG_SP and ops[1].mem.index == 0:
                    slot = ("sp", ops[1].mem.disp)
                    if ops[0].reg in e:
                        ne[slot] = e[ops[0].reg]
                    else:
                        ne.pop(slot, None)
                elif iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2 and ops[0].type == A.ARM_OP_REG:
                    v = i_eval_op(e, ops[1])
                    if v is not None:
                        ne[ops[0].reg] = v
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG:
                    op_x = ops[0] if len(ops) == 2 else ops[1]
                    vx = i_eval_op(e, op_x)
                    vy = i_eval_op(e, ops[-1])
                    # Handle `add r0, r8, r8, lsl #2` (5 * r8) when both operands derive from the same reg!
                    if (iid == A.ARM_INS_ADD and len(ops) == 3 and ops[1].type == A.ARM_OP_REG
                            and ops[2].type == A.ARM_OP_REG and ops[1].reg == ops[2].reg and ops[1].reg in e):
                        base_v = e[ops[1].reg]
                        mul_k = 1 + (1 << ops[2].shift.value if ops[2].shift.type == A.ARM_SFT_LSL else 1)
                        v = (base_v[0] * mul_k, base_v[1] * mul_k, base_v[2] * mul_k)
                    else:
                        v = i_signed_add(vx, vy) if iid == A.ARM_INS_ADD else i_sub(vx, vy)
                    if v is not None:
                        ne[ops[0].reg] = v
                        # If we just formed a strided pointer in a reg, check inner fixed-count loop
                        if allow_inner and v[2] >= 2 and _in_code_seg(image, v[0] & 0xffffffff):
                            il = inner_loop_size(f, at + ins.size, ops[0].reg, slicer)
                            if il is not None and il <= v[2]:
                                lo_u, hi_u = v[0] & 0xffffffff, v[1] & 0xffffffff
                                sz = (hi_u - lo_u) + il
                                if lo_u < hi_u and sz <= MAX_COPY and _fits_code_seg(image, code_u, lo_u, sz):
                                    spans.append((lo_u, lo_u + sz))
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid == A.ARM_INS_RSB and len(ops) == 3 and ops[0].type == A.ARM_OP_REG:
                    vx = i_eval_op(e, ops[1])
                    vy = i_eval_op(e, ops[2])
                    v = i_sub(vy, vx)
                    if v is not None:
                        ne[ops[0].reg] = v
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid == A.ARM_INS_LSL and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG:
                    if len(ops) == 2 and ops[1].type == A.ARM_OP_REG and ops[1].shift.type == A.ARM_SFT_LSL:
                        vx, sh = e.get(ops[1].reg), ops[1].shift.value
                    elif ops[-1].type == A.ARM_OP_IMM:
                        src = ops[-2] if len(ops) == 3 else ops[0]
                        vx, sh = e.get(src.reg), ops[-1].imm
                    else:
                        vx, sh = None, 0
                    if vx is not None and sh == 16 and -32768 <= vx[0] and vx[1] <= 32767:
                        nxt_i = f.decode(at + ins.size)
                        if nxt_i and nxt_i.id == A.ARM_INS_ASR and len(nxt_i.operands) >= 2 and nxt_i.operands[0].reg == ops[0].reg:
                            n_sh = (nxt_i.operands[1].shift.value if len(nxt_i.operands) == 2 and nxt_i.operands[1].type == A.ARM_OP_REG and nxt_i.operands[1].shift.type == A.ARM_SFT_ASR
                                    else (nxt_i.operands[-1].imm if nxt_i.operands[-1].type == A.ARM_OP_IMM else 0))
                            if n_sh == 16:
                                ne[ops[0].reg] = vx
                                todo.append((at + ins.size + nxt_i.size, ne, steps + 2, vis))
                                continue
                    v = i_shl(vx, sh) if sh else None
                    if v is not None:
                        ne[ops[0].reg] = v
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid == A.ARM_INS_LSR and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG:
                    if len(ops) == 2 and ops[1].type == A.ARM_OP_REG and ops[1].shift.type == A.ARM_SFT_LSR:
                        vx, sh = e.get(ops[1].reg), ops[1].shift.value
                    elif ops[-1].type == A.ARM_OP_IMM:
                        src = ops[-2] if len(ops) == 3 else ops[0]
                        vx, sh = e.get(src.reg), ops[-1].imm
                    else:
                        vx, sh = None, 0
                    if vx is not None and sh == 31 and vx[0] >= 0:
                        ne[ops[0].reg] = (0, 0, 0)
                    elif vx is not None and vx[2] == 0 and sh:
                        c = (vx[0] & 0xffffffff) >> sh
                        ne[ops[0].reg] = (c, c, 0)
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid == A.ARM_INS_ASR and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG:
                    if len(ops) == 2 and ops[1].type == A.ARM_OP_REG and ops[1].shift.type == A.ARM_SFT_ASR:
                        vx, sh = e.get(ops[1].reg), ops[1].shift.value
                    elif ops[-1].type == A.ARM_OP_IMM:
                        src = ops[-2] if len(ops) == 3 else ops[0]
                        vx, sh = e.get(src.reg), ops[-1].imm
                    else:
                        vx, sh = None, 0
                    v = i_div_pos(vx, 1 << sh) if sh else None
                    if v is not None:
                        ne[ops[0].reg] = v
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid == A.ARM_INS_SMULL and len(ops) == 4:
                    # ARM magic signed division: `smull rLo, rHi, M, x` (e.g. M=0x66666667 -> x * 2 / 5)
                    r_lo, r_hi = ops[0].reg, ops[1].reg
                    va, vb = e.get(ops[2].reg), e.get(ops[3].reg)
                    ne.pop(r_lo, None)
                    ne.pop(r_hi, None)
                    for mc, xv in ((va, vb), (vb, va)):
                        if mc is not None and mc[2] == 0 and (mc[0] & 0xffffffff) == 0x66666667 and xv is not None and xv[0] >= 0:
                            # hi = floor(x * 0x66666667 / 2^32) == floor(2 * x / 5) for 0 <= x < 2^30
                            lo_q = (xv[0] * 0x66666667) >> 32
                            hi_q = (xv[1] * 0x66666667) >> 32
                            ne[r_hi] = (lo_q, hi_q, 1 if hi_q > lo_q else 0)
                else:
                    try:
                        for r in ins.regs_access()[1]:
                            ne.pop(r, None)
                    except Exception:
                        pass
                if not writes_pc(ins) and iid != A.ARM_INS_BX:
                    todo.append((at + ins.size, ne, steps + 1, vis))

    # 1-hop interprocedural bounded-shift callees:
    # A callee whose entry shifts param(0) right by `s` (`asrs/lsrs r, r0, #s`) and indexes
    # a ROM table, called exclusively by a caller that restricts `r0` to `[0, (1<<k)-1]`.
    callers_of = collections.defaultdict(list)
    owner = _owner_map(bodies)
    for addr, (_, thumb) in listing.code.items():
        if addr in listing.loose:
            continue
        ins = image.decode(addr, thumb, need_regs=False)
        if ins is None or ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) or not ins.operands or ins.operands[0].type != A.ARM_OP_IMM:
            continue
        tgt = veneers.get(ins.operands[0].imm, ins.operands[0].imm)
        if tgt in bodies:
            fn = owner(addr)
            if fn is not None:
                callers_of[tgt].append((fn, addr))

    for callee in _data_functions(image, listing, bodies):
        sites = callers_of.get(callee)
        if not sites:
            continue
        cf = get_func(callee)
        # Check if callee's first few instructions shift r0 right by `sh >= 16`
        sh = None
        cur = callee
        for _ in range(4):
            ins = cf.decode(cur)
            if ins is None:
                break
            ops = ins.operands
            if ins.id in (A.ARM_INS_ASR, A.ARM_INS_LSR) and len(ops) in (2, 3) and ops[0].type == A.ARM_OP_REG:
                if len(ops) == 3 and ops[1].type == A.ARM_OP_REG and ops[1].reg == A.ARM_REG_R0 and ops[2].type == A.ARM_OP_IMM and ops[2].imm >= 16:
                    sh = ops[2].imm
                    break
            cur += ins.size
        if sh is None:
            continue
        # Verify every call site across all callers proves r0 in [0, hi] via forward
        # signed-interval propagation from caller entry.
        def _s32(x):
            x &= 0xffffffff
            return x - 0x100000000 if x & 0x80000000 else x

        def _caller_r0_bounds(caller_fn, call_addrs):
            f = get_func(caller_fn)
            if len(f.code) > 80:
                return None
            # State: (pc, env_dict, last_cmp) where env maps reg -> (lo, hi) signed int
            # (or None for unknown), and last_cmp is (reg, rhs_val) for r0 comparisons.
            S32_MIN, S32_MAX = -0x80000000, 0x7fffffff
            # Pre-compute constant registers or evaluate them symbolically along paths
            todo = [(caller_fn, {A.ARM_REG_R0: (S32_MIN, S32_MAX)}, None, 0, frozenset())]
            reached = {}
            while todo:
                at, env, lcmp, steps, vis = todo.pop()
                if steps > 60 or at not in f.code or at in vis:
                    continue
                vis = vis | {at}
                ins = f.decode(at)
                if ins is None:
                    continue
                ops, iid = ins.operands, ins.id
                if iid in (A.ARM_INS_BL, A.ARM_INS_BLX):
                    if at in call_addrs:
                        iv = env.get(A.ARM_REG_R0)
                        if iv is None:
                            return None
                        prev = reached.get(at)
                        reached[at] = iv if prev is None else (min(prev[0], iv[0]), max(prev[1], iv[1]))
                    continue
                if _is_return(ins):
                    continue
                if iid == A.ARM_INS_B:
                    tgt = ops[0].imm
                    if ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                        todo.append((tgt, env, None, steps + 1, vis))
                        continue
                    fall = at + ins.size
                    t_env, f_env = dict(env), dict(env)
                    if lcmp is not None:
                        creg, cval = lcmp
                        iv = env.get(creg)
                        if iv is not None:
                            lo, hi = iv
                            if ins.cc == A.ARM_CC_EQ:
                                t_iv = (cval, cval) if lo <= cval <= hi else None
                                f_iv = (lo + 1, hi) if lo == cval else ((lo, hi - 1) if hi == cval else (lo, hi))
                            elif ins.cc == A.ARM_CC_NE:
                                f_iv = (cval, cval) if lo <= cval <= hi else None
                                t_iv = (lo + 1, hi) if lo == cval else ((lo, hi - 1) if hi == cval else (lo, hi))
                            elif ins.cc == A.ARM_CC_GE:
                                t_iv = (max(lo, cval), hi) if hi >= cval else None
                                f_iv = (lo, min(hi, cval - 1)) if lo < cval else None
                            elif ins.cc == A.ARM_CC_LT:
                                t_iv = (lo, min(hi, cval - 1)) if lo < cval else None
                                f_iv = (max(lo, cval), hi) if hi >= cval else None
                            elif ins.cc == A.ARM_CC_HS and cval >= 0 and lo >= 0:
                                t_iv = (max(lo, cval), hi) if hi >= cval else None
                                f_iv = (lo, min(hi, cval - 1)) if lo < cval else None
                            elif ins.cc == A.ARM_CC_LO and cval >= 0 and lo >= 0:
                                t_iv = (lo, min(hi, cval - 1)) if lo < cval else None
                                f_iv = (max(lo, cval), hi) if hi >= cval else None
                            else:
                                t_iv, f_iv = iv, iv
                            if t_iv is not None and t_iv[0] <= t_iv[1]:
                                t_env[creg] = t_iv
                                todo.append((tgt, t_env, None, steps + 1, vis))
                            if f_iv is not None and f_iv[0] <= f_iv[1]:
                                f_env[creg] = f_iv
                                todo.append((fall, f_env, None, steps + 1, vis))
                            continue
                    todo.append((tgt, t_env, None, steps + 1, vis))
                    todo.append((fall, f_env, None, steps + 1, vis))
                    continue

                ne = dict(env)
                new_cmp = None
                if iid == A.ARM_INS_CMP and len(ops) == 2 and ops[0].type == A.ARM_OP_REG:
                    r0 = ops[0].reg
                    rv = ops[1].imm if ops[1].type == A.ARM_OP_IMM else (env[ops[1].reg][0] if ops[1].type == A.ARM_OP_REG and ops[1].reg in env and env[ops[1].reg][0] == env[ops[1].reg][1] else None)
                    if rv is not None:
                        new_cmp = (r0, _s32(rv))
                elif iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2:
                    if ops[1].type == A.ARM_OP_IMM:
                        c = _s32(ops[1].imm)
                        ne[ops[0].reg] = (c, c)
                    elif ops[1].type == A.ARM_OP_REG and ops[1].reg in env:
                        ne[ops[0].reg] = env[ops[1].reg]
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid == A.ARM_INS_LSL and len(ops) in (2, 3) and ops[-1].type == A.ARM_OP_IMM:
                    sr = ops[1].reg if len(ops) == 3 else ops[0].reg
                    s = ops[-1].imm
                    iv = env.get(sr)
                    if iv is not None and iv[0] == iv[1]:
                        c = _s32((iv[0] << s) & 0xffffffff)
                        ne[ops[0].reg] = (c, c)
                    elif iv is not None and s == 1:
                        # Track `lsls r, #1` followed immediately by `lsrs r, #1` (clear sign bit)
                        nxt_i = f.decode(at + ins.size)
                        if (nxt_i is not None and nxt_i.id == A.ARM_INS_LSR and len(nxt_i.operands) in (2, 3)
                                and nxt_i.operands[0].reg == ops[0].reg
                                and (nxt_i.operands[1].reg if len(nxt_i.operands) == 3 else nxt_i.operands[0].reg) == ops[0].reg
                                and nxt_i.operands[-1].type == A.ARM_OP_IMM and nxt_i.operands[-1].imm == 1):
                            if iv[1] < 0:
                                ne[ops[0].reg] = (iv[0] + 0x80000000, iv[1] + 0x80000000)
                            elif iv[0] >= 0:
                                ne[ops[0].reg] = iv
                            else:
                                ne[ops[0].reg] = (0, S32_MAX)
                            todo.append((at + ins.size + nxt_i.size, ne, None, steps + 2, vis | {at + ins.size}))
                            continue
                        ne[ops[0].reg] = (S32_MIN, S32_MAX)
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid == A.ARM_INS_LSR and len(ops) in (2, 3) and ops[-1].type == A.ARM_OP_IMM:
                    sr = ops[1].reg if len(ops) == 3 else ops[0].reg
                    s = ops[-1].imm
                    iv = env.get(sr)
                    if iv is not None and iv[0] == iv[1]:
                        c = _s32((iv[0] & 0xffffffff) >> s)
                        ne[ops[0].reg] = (c, c)
                    elif iv is not None and iv[0] >= 0:
                        ne[ops[0].reg] = (iv[0] >> s, iv[1] >> s)
                    elif s >= 1:
                        ne[ops[0].reg] = (0, (0xffffffff >> s))
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid in (A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(ops) in (2, 3):
                    a_op = ops[0] if len(ops) == 2 else ops[1]
                    b_op = ops[-1]
                    a_iv = env.get(a_op.reg) if a_op.type == A.ARM_OP_REG else None
                    b_iv = (b_op.imm, b_op.imm) if b_op.type == A.ARM_OP_IMM else env.get(b_op.reg)
                    if a_iv is not None and b_iv is not None:
                        # Unsigned-base subtraction `0x80000000 - x` for `0 < x <= 0x7fffffff`
                        if a_iv == (S32_MIN, S32_MIN) and b_iv[0] >= 1 and b_iv[1] <= S32_MAX:
                            ne[ops[0].reg] = (0x80000000 - b_iv[1], 0x80000000 - b_iv[0])
                        else:
                            lo_d, hi_d = a_iv[0] - b_iv[1], a_iv[1] - b_iv[0]
                            if S32_MIN <= lo_d and hi_d <= S32_MAX:
                                ne[ops[0].reg] = (lo_d, hi_d)
                            else:
                                ne.pop(ops[0].reg, None)
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid == A.ARM_INS_ADD and len(ops) in (2, 3):
                    a_op = ops[0] if len(ops) == 2 else ops[1]
                    b_op = ops[-1]
                    a_iv = env.get(a_op.reg) if a_op.type == A.ARM_OP_REG else None
                    b_iv = (b_op.imm, b_op.imm) if b_op.type == A.ARM_OP_IMM else env.get(b_op.reg)
                    if a_iv is not None and b_iv is not None:
                        lo_s, hi_s = a_iv[0] + b_iv[0], a_iv[1] + b_iv[1]
                        if S32_MIN <= lo_s and hi_s <= S32_MAX:
                            ne[ops[0].reg] = (lo_s, hi_s)
                        else:
                            ne.pop(ops[0].reg, None)
                    else:
                        ne.pop(ops[0].reg, None)
                elif iid not in (A.ARM_INS_PUSH, A.ARM_INS_STR, A.ARM_INS_STRH, A.ARM_INS_STRB):
                    try:
                        for r in ins.regs_access()[1]:
                            ne.pop(r, None)
                    except Exception:
                        pass
                todo.append((at + ins.size, ne, new_cmp, steps + 1, vis))
            if set(reached) != set(call_addrs):
                return None
            lo = min(v[0] for v in reached.values())
            hi = max(v[1] for v in reached.values())
            return (lo, hi)

        by_caller = collections.defaultdict(set)
        for cfn, cat_call in sites:
            by_caller[cfn].add(cat_call)
        lo_all, hi_all = None, None
        ok = True
        for cfn, caddrs in by_caller.items():
            iv = _caller_r0_bounds(cfn, caddrs)
            if iv is None or iv[0] < 0 or iv[1] < (1 << sh):
                ok = False
                break
            lo_all = iv[0] if lo_all is None else min(lo_all, iv[0])
            hi_all = iv[1] if hi_all is None else max(hi_all, iv[1])
        if not ok or lo_all is None or (hi_all >> sh) > MAX_ENTRIES:
            continue
        # Propagate r0 in [lo_all, hi_all] through callee (straight-line, first 20 insns)
        e, cur = {A.ARM_REG_R0: (lo_all, hi_all, 1)}, callee
        for _ in range(20):
            ins = cf.decode(cur)
            if ins is None or ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX, A.ARM_INS_B) or _is_return(ins):
                break
            ops, iid = ins.operands, ins.id
            th = cf.code[cur][1]
            if iid in _LOAD_SIZES and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM:
                m, dst = ops[1].mem, ops[0].reg
                if m.base == A.ARM_REG_PC and not m.index:
                    lit = loads_literal(ins, th)
                    w = image.word(lit[0]) if lit and lit[1] == 4 and iid == A.ARM_INS_LDR else None
                    if w is not None:
                        e[dst] = (w, w, 0)
                    else:
                        e.pop(dst, None)
                elif m.base != A.ARM_REG_SP:
                    be = e.get(m.base)
                    ae = be
                    if m.index:
                        ie = e.get(m.index)
                        lsl = ops[1].shift.value if ops[1].shift.type == A.ARM_SFT_LSL else m.lshift
                        if ie is not None and lsl:
                            ie = i_shl(ie, lsl)
                        ae = i_sub(be, ie) if ops[1].subtracted else i_add(be, ie)
                    if ae is not None and m.disp:
                        ae = i_add(ae, (m.disp, m.disp, 0))
                    if ae is not None and ae[2] > 0:
                        lo_u, hi_u = ae[0] & 0xffffffff, ae[1] & 0xffffffff
                        sz = (hi_u - lo_u) + _LOAD_SIZES[iid]
                        if lo_u < hi_u and sz <= MAX_COPY and _fits_code_seg(image, code_u, lo_u, sz):
                            spans.append((lo_u, lo_u + sz))
                    e.pop(dst, None)
                else:
                    e.pop(dst, None)
            elif iid in (A.ARM_INS_ASR, A.ARM_INS_LSR) and len(ops) == 3 and ops[2].type == A.ARM_OP_IMM:
                v = i_div_pos(e.get(ops[1].reg), 1 << ops[2].imm)
                if v is not None:
                    e[ops[0].reg] = v
                else:
                    e.pop(ops[0].reg, None)
            elif iid == A.ARM_INS_LSL and len(ops) == 3 and ops[2].type == A.ARM_OP_IMM:
                v = i_shl(e.get(ops[1].reg), ops[2].imm)
                if v is not None:
                    e[ops[0].reg] = v
                else:
                    e.pop(ops[0].reg, None)
            elif iid in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(ops) in (2, 3):
                op_x = ops[0] if len(ops) == 2 else ops[1]
                vx, vy = i_eval_op(e, op_x), i_eval_op(e, ops[-1])
                v = i_signed_add(vx, vy) if iid == A.ARM_INS_ADD else i_sub(vx, vy)
                if v is not None:
                    e[ops[0].reg] = v
                else:
                    e.pop(ops[0].reg, None)
            elif iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2:
                v = i_eval_op(e, ops[1])
                if v is not None:
                    e[ops[0].reg] = v
                else:
                    e.pop(ops[0].reg, None)
            cur += ins.size

    return _merge_overlapping(spans)


def flex_dfa_tables(image, listing, bodies, jumps=None, funcs=None):
    """Auto-detect Flex-generated DFA scanners (7 tables: yy_ec, yy_meta,
    yy_accept, yy_base, yy_def, yy_nxt, yy_chk) and bound every table by exact
    DFA reachability from the scanner's start states."""
    import indirect
    DataSlicer = _make_data_slicer(indirect)
    code_u = Units(listing.code)
    code_starts = sorted(listing.code)
    jumps = jumps or {}
    funcs = funcs if funcs is not None else {}

    def get_func(fn):
        f = funcs.get(fn)
        if f is None:
            f = funcs[fn] = indirect.Function(image, listing.code, bodies[fn], jumps, (), code_starts)
        return f

    spans = []
    for fn in _data_functions(image, listing, bodies):
        f = get_func(fn)
        code_list = sorted(f.code)
        slicer = DataSlicer(image, f, fn)
        yy_base = yy_chk = yy_def = yy_nxt = yy_meta = yy_ec = yy_accept = None
        n_accept = jam_base = None
        for i in range(len(code_list) - 6):
            ins0 = f.decode(code_list[i])
            if ins0 is None or ins0.id != A.ARM_INS_LDRH or len(ins0.operands) < 2 or ins0.operands[1].type != A.ARM_OP_MEM:
                continue
            m0 = ins0.operands[1].mem
            if not m0.index:
                continue
            b_val = indirect.number(slicer.one(code_list[i], m0.base, 0), image)
            if b_val is None or not _in_code_seg(image, b_val):
                continue
            win = [(code_list[i + k], f.decode(code_list[i + k])) for k in range(min(10, len(code_list) - i))]
            chk_at = next((a for a, x in win[1:] if x and x.id == A.ARM_INS_LDRH and len(x.operands) >= 2 and x.operands[1].type == A.ARM_OP_MEM and x.operands[1].mem.index), None)
            if chk_at is None:
                continue
            ci_idx = next(k for k, (a, _) in enumerate(win) if a == chk_at)
            if ci_idx + 2 >= len(win):
                continue
            cmp_ins, bne_ins = win[ci_idx + 1][1], win[ci_idx + 2][1]
            if not (cmp_ins and cmp_ins.id == A.ARM_INS_CMP and bne_ins and bne_ins.id == A.ARM_INS_B and bne_ins.cc == A.ARM_CC_NE):
                continue
            chk_base = indirect.number(slicer.one(chk_at, win[ci_idx][1].operands[1].mem.base, 0), image)
            if chk_base is None or chk_base == b_val or not _in_code_seg(image, chk_base):
                continue
            fail = bne_ins.operands[0].imm
            if fail not in f.code or fail >= code_list[i]:
                continue
            cur = fail
            for _ in range(12):
                if cur >= code_list[i]:
                    break
                fx = f.decode(cur)
                if fx is None:
                    break
                if fx.id == A.ARM_INS_LDRH and len(fx.operands) >= 2 and fx.operands[1].type == A.ARM_OP_MEM and fx.operands[1].mem.index:
                    v = indirect.number(slicer.one(cur, fx.operands[1].mem.base, 0), image)
                    if v and _in_code_seg(image, v):
                        yy_def = v
                elif fx.id == A.ARM_INS_CMP and len(fx.operands) == 2:
                    v = indirect.number(slicer.operand(cur, fx.operands[1], 0), image)
                    if v and 10 < v < 4096:
                        n_accept = v
                elif fx.id == A.ARM_INS_LDR and len(fx.operands) >= 2 and fx.operands[1].type == A.ARM_OP_MEM and fx.operands[1].mem.index:
                    v = indirect.number(slicer.one(cur, fx.operands[1].mem.base, 0), image)
                    if v and _in_code_seg(image, v):
                        yy_meta = v
                cur += fx.size
            cur = win[ci_idx + 2][0] + bne_ins.size
            loop_top = None
            for _ in range(14):
                mx = f.decode(cur)
                if mx is None:
                    break
                if mx.id == A.ARM_INS_LDRH and len(mx.operands) >= 2 and mx.operands[1].type == A.ARM_OP_MEM and mx.operands[1].mem.index:
                    v = indirect.number(slicer.one(cur, mx.operands[1].mem.base, 0), image)
                    if v and v != b_val and _in_code_seg(image, v):
                        yy_nxt = v
                elif mx.id == A.ARM_INS_CMP and len(mx.operands) == 2:
                    v = indirect.number(slicer.operand(cur, mx.operands[1], 0), image)
                    if v and 10 < v < 16384:
                        jam_base = v
                if mx.id == A.ARM_INS_B and mx.cc == A.ARM_CC_NE:
                    loop_top = mx.operands[0].imm
                    break
                cur += mx.size
            if loop_top and loop_top in f.code and loop_top < fail:
                cur = loop_top
                for _ in range(10):
                    lx = f.decode(cur)
                    if lx is None:
                        break
                    if lx.id == A.ARM_INS_LDR and len(lx.operands) >= 2 and lx.operands[1].type == A.ARM_OP_MEM and lx.operands[1].mem.index:
                        v = indirect.number(slicer.one(cur, lx.operands[1].mem.base, 0), image)
                        if v and _in_code_seg(image, v):
                            yy_ec = v
                    elif lx.id == A.ARM_INS_LDRH and len(lx.operands) >= 2 and lx.operands[1].type == A.ARM_OP_MEM and lx.operands[1].mem.index:
                        v = indirect.number(slicer.one(cur, lx.operands[1].mem.base, 0), image)
                        if v and _in_code_seg(image, v):
                            yy_accept = v
                    cur += lx.size
            if all(x is not None for x in (b_val, chk_base, yy_def, yy_nxt, yy_meta, yy_ec, yy_accept, n_accept, jam_base)):
                yy_base, yy_chk = b_val, chk_base
                break
        if yy_base is None:
            continue
        start_states = {1}
        for at in sorted(f.code):
            ins = f.decode(at)
            if ins is not None and ins.id == A.ARM_INS_STR and len(ins.operands) >= 2 and ins.operands[1].type == A.ARM_OP_MEM:
                if ins.operands[1].mem.disp == 4 and ins.operands[1].mem.base != A.ARM_REG_SP:
                    for v in indirect.numbers(slicer.origins(at, ins.operands[0].reg, 0), image):
                        if 0 < v < n_accept:
                            start_states.add(v)
        ec = [image.word(yy_ec + 4 * i) for i in range(256)]
        if any(x is None or x > 255 for x in ec):
            continue
        n_ec = max(ec) + 1
        meta = [image.word(yy_meta + 4 * i) for i in range(n_ec)]
        if any(x is None or x >= n_ec for x in meta):
            continue
        seen = set(start_states)
        q = list(seen)
        max_state = max_accept = max_idx = 0
        while q:
            st = q.pop()
            if st > n_accept + 16:
                continue
            raw_b, raw_d = image.read(yy_base + 2 * st, 2), image.read(yy_def + 2 * st, 2)
            if len(raw_b) != 2 or len(raw_d) != 2:
                continue
            base, dfn = struct.unpack("<H", raw_b)[0], struct.unpack("<H", raw_d)[0]
            max_state = max(max_state, st)
            if st < n_accept:
                max_accept = max(max_accept, st)
            if dfn > 0 and dfn not in seen:
                seen.add(dfn)
                q.append(dfn)
            for c in range(n_ec):
                cur_s, cur_c = st, c
                for _ in range(32):
                    rb = image.read(yy_base + 2 * cur_s, 2)
                    if len(rb) != 2:
                        break
                    b = struct.unpack("<H", rb)[0]
                    idx = b + cur_c
                    max_idx = max(max_idx, idx)
                    rc = image.read(yy_chk + 2 * idx, 2)
                    if len(rc) != 2:
                        break
                    if struct.unpack("<H", rc)[0] == cur_s:
                        rn = image.read(yy_nxt + 2 * idx, 2)
                        if len(rn) == 2:
                            nxt = struct.unpack("<H", rn)[0]
                            if nxt > 0 and nxt not in seen:
                                seen.add(nxt)
                                q.append(nxt)
                        break
                    rd = image.read(yy_def + 2 * cur_s, 2)
                    if len(rd) != 2:
                        break
                    cur_s = struct.unpack("<H", rd)[0]
                    max_state = max(max_state, cur_s)
                    if cur_s >= n_accept:
                        cur_c = meta[cur_c]
        for base_a, sz in (
            (yy_ec, 256 * 4),
            (yy_meta, n_ec * 4),
            (yy_accept, (max_accept + 1) * 2),
            (yy_base, (max_state + 1) * 2),
            (yy_def, (max_state + 1) * 2),
            (yy_nxt, (max_idx + 1) * 2),
            (yy_chk, (max_idx + 1) * 2),
        ):
            if _fits_code_seg(image, code_u, base_a, sz):
                spans.append((base_a, base_a + sz))
    return sorted(set(spans))


def _build_standard_patterns():
    """Standard published tables computed from their specifications (no firmware
    bytes): FIPS-197 AES S-box / InvS-box / GF(2^8) Rcon[255], ARM RVCT C
    locale __rt_ctype_table (257 B), and ITU-T T.81 Annex K JPEG Huffman tables."""
    def gf_mul(a, b):
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xff
            if hi:
                a ^= 0x1b
            b >>= 1
        return p

    def gf_inv(a):
        if a == 0:
            return 0
        r, base, exp = 1, a, 254
        while exp:
            if exp & 1:
                r = gf_mul(r, base)
            base = gf_mul(base, base)
            exp >>= 1
        return r

    sbox = bytearray(256)
    inv_sbox = bytearray(256)
    for i in range(256):
        x = gf_inv(i)
        s = x ^ ((x << 1) | (x >> 7)) ^ ((x << 2) | (x >> 6)) ^ ((x << 3) | (x >> 5)) ^ ((x << 4) | (x >> 4)) ^ 0x63
        s &= 0xff
        sbox[i] = s
        inv_sbox[s] = i

    rcon = bytearray(255)
    rcon[0] = 0x8d
    v = 1
    for i in range(1, 255):
        rcon[i] = v
        v = gf_mul(v, 2)

    ctype = bytearray(257)
    for c in range(256):
        m = 0
        if 9 <= c <= 13 or c == 32:
            m |= 0x01  # __S
        if (33 <= c <= 47) or (58 <= c <= 64) or (91 <= c <= 96) or (123 <= c <= 126):
            m |= 0x02  # __P
        if c == 32:
            m |= 0x04  # __B
        if 0x61 <= c <= 0x7a:
            m |= 0x08  # __L
        if 0x41 <= c <= 0x5a:
            m |= 0x10  # __U
        if 0x30 <= c <= 0x39:
            m |= 0x20  # __N
        if c <= 0x1f or c == 0x7f:
            m |= 0x40  # __C
        if (0x41 <= c <= 0x46) or (0x61 <= c <= 0x66):
            m |= 0x80  # __X
        ctype[c + 1] = m

    # ITU-T T.81 Annex K standard JPEG DC & AC Huffman tables (bits[17] + huffval)
    dc_vals = bytes(range(12))
    k3_dc = bytes((0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0)) + dc_vals
    k4_dc = bytes((0, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0)) + dc_vals
    k5_ac = bytes((0, 0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d)) + bytes((
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
        0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
        0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
        0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
        0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
        0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
        0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
        0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
        0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
        0xf9, 0xfa,
    ))
    k6_ac = bytes((0, 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77)) + bytes((
        0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
        0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
        0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
        0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
        0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
        0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
        0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
        0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
        0xf9, 0xfa,
    ))
    zigzag = [8 * row + (diagonal - row) for diagonal in range(15)
              for row in (range(8) if diagonal % 2 else reversed(range(8)))
              if 0 <= diagonal - row < 8]
    return (
        (bytes(sbox), 0),
        (bytes(inv_sbox), 0),
        (bytes(rcon), 0),
        (bytes(ctype), 0),
        (k3_dc, 0),
        (k4_dc, 0),
        (k5_ac, 256 - 162),  # libjpeg JHUFF_TBL fixed 256-byte huffval zero tail
        (k6_ac, 256 - 162),
        # Separate count and value pointers. Require the complete padded array.
        (k5_ac[17:] + bytes(94), 0),
        (k6_ac[17:] + bytes(94), 0),
        (bytes(calendar.monthrange(y, m)[1] for y in (2001, 2000) for m in range(1, 13)), 0),
        (bytes((16384 + i - 1) // i for i in range(128, 256)), 0),  # normalized reciprocal seeds
        # JPEG natural order with all sixteen guards, in both storage widths.
        (struct.pack("<80I", *zigzag, *([63] * 16)), 0),
        (bytes(zigzag + [63] * 16), 0),
        # Three Tamil split vowel signs, with one reserved unit per row.
        (b"".join(unicodedata.normalize("NFD", chr(c)).encode("utf-16le").ljust(6, b"\0")
                  for c in (0x0bca, 0x0bcb, 0x0bcc)), 0),
        # Canonical Sinhala vowel-sign decompositions, three UTF-16
        # code units per slot, padded only within each slot.
        (b"".join(unicodedata.normalize("NFD", chr(c)).encode("utf-16le").ljust(6, b"\0")
                  for c in (0x0dda, 0x0ddc, 0x0ddd, 0x0dde)), 0),
    )


_STANDARD_PATTERNS = _build_standard_patterns()
_USB_SUB_TYPES = frozenset({2, 4, 5, 6, 7, 9, 11, 0x21, 0x22, 0x24, 0x25})


def _usb_descriptor_len(image, addr):
    """Exact byte length of a standard USB 2.0 descriptor at addr, or None."""
    hdr = image.read(addr, 4)
    if len(hdr) < 4:
        return None
    blen, btype = hdr[0], hdr[1]
    if btype == 2 and blen == 9:
        total = struct.unpack_from("<H", hdr, 2)[0]
        if not 9 <= total <= 512:
            return None
        raw = image.read(addr, total)
        if len(raw) != total:
            return None
        off = 0
        while off < total:
            if off + 2 > total:
                return None
            sl, st = raw[off], raw[off + 1]
            if sl < 2 or off + sl > total or st not in _USB_SUB_TYPES:
                return None
            off += sl
        return total
    if btype == 1 and blen == 18:
        raw = image.read(addr, 18)
        if len(raw) == 18 and struct.unpack_from("<H", raw, 2)[0] in (0x0100, 0x0110, 0x0200, 0x0201) \
                and raw[7] in (8, 16, 32, 64):
            return 18
    if btype == 3 and 4 <= blen <= 254 and not (blen & 1):
        raw = image.read(addr, blen)
        if len(raw) != blen:
            return None
        if blen == 4 and raw[2] == 0x09 and raw[3] == 0x04:
            return 4
        if blen >= 6 and all(raw[i + 1] == 0 and 32 <= raw[i] < 127 for i in range(2, blen, 2)):
            return blen
    return None


def _code_computed_ptrs(image, listing, bodies):
    """Code-segment addresses materialized by owned functions via PC-relative
    ldr/adr and optional immediate add/sub adjustments within a basic block."""
    ptrs = set()
    for blist in bodies.values():
        for lo, hi in blist:
            a, reg_val = lo, {}
            while a <= hi:
                entry = listing.code.get(a)
                if entry is not None and a not in listing.loose:
                    sz, th = entry
                    ins = image.decode(a, th, need_regs=False)
                    if ins is not None:
                        ops = ins.operands
                        if ins.id == A.ARM_INS_LDR and len(ops) >= 2 and ops[0].type == A.ARM_OP_REG and \
                                ops[1].type == A.ARM_OP_MEM and ops[1].mem.base == A.ARM_REG_PC and not ops[1].mem.index:
                            pc = (a + 4) & ~3 if th else a + 8
                            w = image.word(pc + ops[1].mem.disp)
                            if w is not None:
                                reg_val[ops[0].reg] = w
                                if w >= NUMBERS and _in_code_seg(image, w):
                                    ptrs.add(w)
                        elif ins.id == A.ARM_INS_ADR and len(ops) >= 2 and ops[0].type == A.ARM_OP_REG and ops[1].type == A.ARM_OP_IMM:
                            pc = (a + 4) & ~3 if th else a + 8
                            w = pc + ops[1].imm
                            reg_val[ops[0].reg] = w
                            if w >= NUMBERS and _in_code_seg(image, w):
                                ptrs.add(w)
                        elif ins.id in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(ops) in (2, 3) and \
                                ops[0].type == A.ARM_OP_REG and ops[-1].type == A.ARM_OP_IMM:
                            src = ops[1].reg if len(ops) == 3 and ops[1].type == A.ARM_OP_REG else ops[0].reg
                            if src in reg_val or (not th and src == A.ARM_REG_PC):
                                delta = ops[-1].imm if ins.id == A.ARM_INS_ADD else -ops[-1].imm
                                base = a + 8 if src == A.ARM_REG_PC else reg_val[src]
                                w = (base + delta) & 0xffffffff
                                reg_val[ops[0].reg] = w
                                if w >= NUMBERS and _in_code_seg(image, w):
                                    ptrs.add(w)
                            else:
                                reg_val.pop(ops[0].reg, None)
                        elif ins.id in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2 and ops[0].type == A.ARM_OP_REG:
                            if ops[1].type == A.ARM_OP_REG and ops[1].reg in reg_val:
                                reg_val[ops[0].reg] = reg_val[ops[1].reg]
                            else:
                                reg_val.pop(ops[0].reg, None)
                        elif ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
                            for r in (A.ARM_REG_R0, A.ARM_REG_R1, A.ARM_REG_R2, A.ARM_REG_R3, A.ARM_REG_R12):
                                reg_val.pop(r, None)
                        elif ins.id == A.ARM_INS_B:
                            reg_val.clear()
                        elif ops and ops[0].type == A.ARM_OP_REG:
                            reg_val.pop(ops[0].reg, None)
                    a += sz
                else:
                    reg_val.clear()
                    a += 2
    return ptrs


def standard_tables(image, parts, listing, bodies=None, code_ptrs=None):
    """(start, end) of objects in CODE segments whose exact content matches a
    standard published format (AES S-box/InvS-box/Rcon, ARM RVCT ctype table,
    ITU-T T.81 JPEG Annex K Huffman tables, USB 2.0 descriptors, and the
    512-byte Spreadtrum SPRD-SECUREFLAG header, month lengths, reciprocal seeds)."""
    code_u = Units(listing.code)
    spans = []
    for s in parts:
        if s.name not in CODE:
            continue
        buf = s.data
        for pat, zero_tail in _STANDARD_PATTERNS:
            pos = 0
            while (pos := buf.find(pat, pos)) >= 0:
                addr = s.address + pos
                size = len(pat)
                if zero_tail and pos + size + zero_tail <= len(buf) and not any(buf[pos + size:pos + size + zero_tail]):
                    size += zero_tail
                if _fits_code_seg(image, code_u, addr, size):
                    spans.append((addr, addr + size))
                pos += 1
        # Spreadtrum 512-byte SPRD-SECUREFLAG header immediately before 0x524c56ff VLR block
        pos = 0
        while (pos := buf.find(b"SPRD-SECUREFLAG\x00", pos)) >= 0:
            addr = s.address + pos
            if not (addr & 0x1ff) and pos + 0x204 <= len(buf) and buf[pos + 0x20:pos + 0x24] == b"CODE" and \
                    buf[pos + 0x30:pos + 0x34] == b"VLR:" and not any(buf[pos + 0x40:pos + 0x200]) and \
                    struct.unpack_from("<I", buf, pos + 0x200)[0] == 0x524c56ff and _fits_code_seg(image, code_u, addr, 0x200):
                spans.append((addr, addr + 0x200))
            pos += 0x200
    # USB 2.0 standard descriptors at code-computed pointers, plus immediately adjacent descriptors
    if code_ptrs is None and bodies:
        code_ptrs = _code_computed_ptrs(image, listing, bodies)
    if code_ptrs:
        seen_usb = set()
        for addr in sorted(code_ptrs):
            if addr in seen_usb:
                continue
            sz = _usb_descriptor_len(image, addr)
            if sz is None or not _fits_code_seg(image, code_u, addr, sz):
                continue
            cur = addr
            while cur not in seen_usb:
                dsz = _usb_descriptor_len(image, cur)
                if dsz is None or not _fits_code_seg(image, code_u, cur, dsz):
                    break
                seen_usb.add(cur)
                spans.append((cur, cur + dsz))
                nxt = cur + dsz
                # Allow 0..3 zero alignment bytes between adjacent descriptors
                if _usb_descriptor_len(image, nxt) is not None:
                    cur = nxt
                else:
                    aligned = (nxt + 3) & ~3
                    if aligned > nxt and not any(image.read(nxt, aligned - nxt)) and _usb_descriptor_len(image, aligned) is not None:
                        cur = aligned
                    else:
                        break
    return sorted(set(spans))


def whole_strings(image, parts, listing, code_ptrs, table_spans, sources=None):
    """[(start, end, kind)] of NUL-terminated UTF-16LE ('wstring') or ASCII
    ('cstring') strings referenced by code-computed pointers or by 4-byte
    aligned pointers inside defined data, initialized kernel data or newly
    bounded tables. Allow replacement of small (<= 8 B) conflicting stub
    data units wholly inside."""
    code_u = Units(listing.code)
    defined = Units(listing.data)
    data_ptrs = set()
    for s in parts:
        if sources is not None and s.name not in sources:
            continue
        buf = s.data[:len(s.data) & ~3]
        for i, (w,) in enumerate(struct.iter_unpack("<I", buf)):
            if w < NUMBERS or not _in_code_seg(image, w):
                continue
            at = s.address + 4 * i
            if not code_u.overlaps(at, at + 4) and (defined.at(at) is not None or s.name in ("kern_data", "kern_data2")):
                data_ptrs.add(w)
    for a, b in table_spans:
        at = (a + 3) & ~3
        while at + 4 <= b:
            w = image.word(at)
            if w is not None and w >= NUMBERS and _in_code_seg(image, w):
                data_ptrs.add(w)
            at += 4

    def check_stubs(addr, end):
        ds = defined.at(addr)
        if ds is not None and ds < addr:
            return False
        de = defined.at(end - 1)
        if de is not None and de + listing.data[de] > end:
            return False
        for d in defined.overlapping(addr, end):
            if listing.data[d] > 8 and addr not in code_ptrs:
                return False
        return True

    found = []
    for ptrs, min_ascii in ((code_ptrs, 2), (data_ptrs - code_ptrs, 3)):
        for addr in sorted(ptrs):
            if code_u.at(addr) is not None:
                continue
            seg = image.segment(addr)
            if seg is None or seg.name not in CODE:
                continue
            seg_end = seg.address + len(seg.data)
            if not (addr & 1):
                # The wide-string appender receives complete CR/LF
                # and LF/LF separators via code references.
                separator = addr in code_ptrs and image.read(addr, 6) in (b"\r\0\n\0\0\0", b"\n\0\n\0\0\0")
                p, limit = addr, min(addr + 512, seg_end - 1)
                ok = True
                while p < limit:
                    if code_u.at(p) is not None or code_u.at(p + 1) is not None:
                        ok = False
                        break
                    b2 = image.read(p, 2)
                    if b2 == b"\x00\x00":
                        p += 2
                        break
                    if b2[1] != 0 or not (32 <= b2[0] < 127 or separator):
                        ok = False
                        break
                    p += 2
                else:
                    ok = False
                if ok and p - addr >= 6 and check_stubs(addr, p):
                    found.append((addr, p, "wstring"))
                    continue
            p, limit = addr, min(addr + 2048, seg_end)
            ok = True
            while p < limit:
                if code_u.at(p) is not None:
                    ok = False
                    break
                c = image.read(p, 1)[0]
                if c == 0:
                    p += 1
                    break
                if not (32 <= c < 127 or c in (9, 10, 13)):
                    ok = False
                    break
                p += 1
            else:
                ok = False
            if ok and p - addr >= min_ascii + 1 and check_stubs(addr, p):
                found.append((addr, p, "cstring"))
    return sorted(set(found), key=lambda x: (-(x[1] - x[0]), x[0]))


def data(parts, listing, accesses=(), avoid=(), sources=None, image=None, copies=(),
         bodies=None, jumps=None, copy_fns=None, descriptors=None, tagged=None, clear_out=None, infunc=()):
    """(address, size, kind) of the data in the gaps that something shows to
    be data (docs/HARDWARE.md, "Data in the gaps"). accesses: (address,
    size) that the runs read as data (data_reads()); copies: what they read
    by copies (copy_reads()). sources: the segments whose references count
    (all but resources). bodies, jumps, copy_fns, descriptors, tagged: inputs
    for bounding whole data objects from code, copies, descriptors and formats.
    clear_out: optional list receiving (address, size) of unexecuted loose code
    cleared under proven whole data objects."""
    image = image if image is not None else Image(parts)
    code, defined = Units(listing.code), Units(listing.data)
    owned_code = Units({a: v for a, v in listing.code.items() if a not in listing.loose}) if clear_out is not None else code
    counted = [(s.address, s.address + len(s.data)) for s in parts if sources is None or s.name in sources]
    flows = sorted(listing.flows)       # a gap a function's flow goes into may be code: none of it is data
    avoid = merged(avoid)
    avoid_u = Units({a: b - a for a, b in avoid})
    cuts = [a for a, _ in avoid]
    all_gaps = gaps(parts, listing)
    flow_gaps = Units({a: b - a for a, b in all_gaps if bisect.bisect_left(flows, a) != bisect.bisect_left(flows, b)})
    pieces = [piece for gap in all_gaps if bisect.bisect_left(flows, gap[0]) == bisect.bisect_left(flows, gap[1])
              for piece in without(gap, avoid[max(bisect.bisect(cuts, gap[0]) - 1, 0):bisect.bisect_left(cuts, gap[1])])]
    starts = [a for a, _ in pieces]

    def gap_of(address):
        i = bisect.bisect(starts, address) - 1
        return pieces[i] if i >= 0 and address < pieces[i][1] else None
    taken, found, accepted_whole = set(), [], []
    cleared_loose = set()

    def take(address, size, kind):
        gap = gap_of(address)
        if size > 0 and gap and address + size <= gap[1] and not taken.intersection(range(address, address + size)):
            taken.update(range(address, address + size))
            found.append((address, size, kind))

    def has_undefined(start, end):
        i = bisect.bisect(starts, start) - 1
        if i < 0:
            i = 0
        while i < len(starts) and starts[i] < end:
            if pieces[i][1] > start:
                return True
            i += 1
        return False

    def take_whole(address, size, kind, allow_straddle=True):
        end = address + size
        if not _fits_code_seg(image, owned_code, address, size):
            return False
        if avoid_u.overlaps(address, end) or flow_gaps.overlaps(address, end):
            return False
        loose_hit = [c for c in code.overlapping(address, end) if c in listing.loose] if clear_out is not None else []
        if any(avoid_u.overlaps(c, c + listing.code[c][0]) for c in loose_hit):
            return False
        d_start = defined.at(address)
        d_end = defined.at(end - 1)
        straddles = (d_start is not None and d_start < address) or (d_end is not None and d_end + listing.data[d_end] > end)
        if not has_undefined(address, end) and not loose_hit:
            return False
        overlap = taken.intersection(range(address, end))
        # A registration count can include reserved indices. Do not extend
        # a shorter table from an overlapping descriptor alone.
        if overlap and kind == "descriptor":
            return False
        # A code-referenced string can contain a previously defined suffix.
        # Keep larger units intact and claim only pieces before or around them.
        preserve = kind in ("cstring", "wstring") and any(
            listing.data[d] > 8 for d in defined.overlapping(address, end))
        if straddles or overlap or preserve:
            if (not allow_straddle and (straddles or overlap)) or loose_hit or len(overlap) == size:
                return False
            # A previous object may cover only part of this independently
            # bounded range. Keep both it and all existing units intact.
            # A terminated string type would read through the preserved unit.
            piece_kind = "string_part" if preserve else kind
            existing = [(d, d + listing.data[d]) for d in defined.overlapping(address, end)]
            existing.extend((a, a + 1) for a in overlap)
            added_any = False
            for sa, sb in without((address, end), merged(existing)):
                gap = gap_of(sa)
                if gap and sb <= gap[1]:
                    taken.update(range(sa, sb))
                    found.append((sa, sb - sa, piece_kind))
                    added_any = True
            return added_any
        for c in loose_hit:
            cleared_loose.add((c, listing.code[c][0]))
        taken.update(range(address, end))
        found.append((address, size, kind))
        accepted_whole.append((address, end))
        return True

    if bodies:
        nl_listing = listing._replace(code={a: v for a, v in listing.code.items() if a not in listing.loose}) if clear_out is not None else listing
        funcs = {}
        table_spans, table_records = bounded_tables(image, nl_listing, bodies, jumps, funcs=funcs)
        sent_spans, sent_records = sentinel_tables(image, parts, nl_listing, bodies, jumps, copy_fns=copy_fns, funcs=funcs)
        int_spans = interval_tables(image, parts, nl_listing, bodies, jumps, funcs=funcs)
        sw_spans = switch_paired_tables(image, parts, nl_listing, bodies, jumps, funcs=funcs)
        dfa_spans = flex_dfa_tables(image, nl_listing, bodies, jumps, funcs=funcs)
        table_records = sorted(set(table_records) | set(sent_records))
        for a, b in _merge_overlapping([*table_spans, *sent_spans, *int_spans, *sw_spans, *dfa_spans]):
            take_whole(a, b - a, "table")
        desc_spans = paired_from_tables(image, parts, nl_listing, bodies, jumps, table_records, copy_fns, funcs=funcs)
        desc_spans += ram_init_tables(image, parts, nl_listing, bodies, jumps, funcs=funcs)
        desc_spans += interprocedural_tables(image, parts, nl_listing, bodies, jumps, copy_fns=copy_fns,
                                             table_records=table_records, funcs=funcs)
        if descriptors:
            desc_spans += _resolve_descriptors(image, parts, nl_listing, bodies, jumps, descriptors, table_records, funcs)
        for a, b in sorted(set(desc_spans), key=lambda r: (-(r[1] - r[0]), r[0])):
            take_whole(a, b - a, "descriptor")
        for _, records in (descriptors or {}).get("dispatch_group", ()):
            directory = literal_base(image, nl_listing, records)
            for sites in descriptors.get("vector_limits", ()):
                limits = [literal_base(image, nl_listing, site) for site in sites]
                for a, b in vector_fill(image, nl_listing, owned_code, directory, limits):
                    take(a, b - a, "fill")
        for site, size, following in (descriptors or {}).get("halfword_maps", ()):
            base = literal_base(image, nl_listing, site)
            other = literal_base(image, nl_listing, following)
            if base and other == base + size + 1 and not other & 1 and image.read(other - 1, 1) == bytes(1):
                take(other - 1, 1, "padding")
        for base in (descriptors or {}).get("division_seeds", ()):
            if (base % 4 == 1 and image.read(base - 1, 1) == bytes(1)
                    and division_seeds(image, owned_code, base)):
                take(base - 1, 1, "padding")
        for site, dest, width in (descriptors or {}).get("constant_copies", ()):
            value = literal_base(image, nl_listing, site)
            if value and width in (2, 4) and not dest % width and value < 1 << (8 * width):
                if image.read(dest, width) == value.to_bytes(width, "little"):
                    take(dest, width, "literal")
        for site, length in (descriptors or {}).get("comparison_strings", ()):
            if nl_listing.code.get(site) != (2, 1) or site in nl_listing.loose:
                continue
            op = int.from_bytes(image.read(site, 2), "little")
            base = ((site + 4) & ~3) + (op & 255) * 4
            if (op >> 8 == 0xa1 and image.read(base + length, 4) == bytes(4)
                    and image.read(site - 2, 2) == struct.pack("<H", 0x2200 | length)):
                take(base + length, 1, "string_part")
        for base, count in (descriptors or {}).get("token_groups", ()):
            if _fits_code_seg(image, owned_code, base, count * 4) and all(
                    all(32 <= c < 127 for c in image.read(a, 2)) and image.read(a + 2, 2) == bytes(2)
                    for a in range(base, base + count * 4, 4)):
                take(base, 3, "cstring")
        # Isolated zero runs. Check both transitions in the image and
        # recompute both endpoints without looking up any gap length.
        for vectors, site in (descriptors or {}).get("vector_trailer", ()):
            end = literal_base(image, nl_listing, site)
            start = vectors + 8 * 4 + 8 * 4 + 8 * 4  # vectors, target words, ARM instructions
            if end != start + 4 or vectors not in listing.functions or vectors + 64 not in listing.functions:
                continue
            branch = image.decode(start - 4, 0, need_regs=False)
            if (branch and branch.id == A.ARM_INS_MOV and branch.operands[0].reg == A.ARM_REG_PC
                    and branch.operands[1].type == A.ARM_OP_REG
                    and all(_function_pointer(nl_listing, image.word(vectors + 32 + 4 * i)) for i in range(8))
                    and all(listing.code.get(a) == (4, 0) for a in range(start - 32, start, 4))
                    and image.read(start - 1, 1) != bytes(1)
                    and image.read(start, 4) == bytes(4) and image.read(end, 1) != bytes(1)):
                take(start, 4, "fill")
        for site, add, directory in (descriptors or {}).get("state_trailer", ()):
            offset = literal_base(image, nl_listing, site)
            record = literal_base(image, nl_listing, directory)
            if offset and record and nl_listing.code.get(add) == (2, 1):
                state = offset + add + 4
                if (image.word(record + 4) == state + 10 and image.read(state, 10) == bytes(10)
                        and image.read(state + 10, 1) != bytes(1)):
                    take(state + 8, 2, "fill")
        # A window can begin with an ID and a flag before the callback.
        for site in (descriptors or {}).get("extra_window", ()):
            counts = descriptors.get("window_counts", {})
            size = walk_tagged(image, site, counts, {0xf029})
            if (size and size >= 24 and image.word(site) == 0xf002 and image.word(site + 8) == 0xf027
                    and image.word(site + 12) == 0xf001 and _function_pointer(nl_listing, image.word(site + 16))):
                take_whole(site, size, "wintab")
        # Preserve prior partial reads. Only fill missing fields where
        # the complete table has an independent count and stride.
        partial = (descriptors or {}).get("partial_tables", ())
        for a, b in literal_tables(image, nl_listing, owned_code, (), slices=partial):
            take_whole(a, b - a, "table")
        for left, right in (descriptors or {}).get("rectangles", ()):
            base = literal_base(image, nl_listing, left)
            if not base or base != literal_base(image, nl_listing, right) or not _fits_code_seg(image, owned_code, base, 32):
                continue
            screen, repeat, inset, following = struct.iter_unpack("<4H", image.read(base, 32))
            if screen == repeat and _inside_rect(screen, inset) and not _inside_rect(screen, following):
                take_whole(base, 24, "table")
        for left, middle, right, resource in (descriptors or {}).get("resource_runs", ()):
            base = literal_base(image, nl_listing, left)
            if (not base or base != literal_base(image, nl_listing, middle)
                    or base != literal_base(image, nl_listing, right)
                    or not _fits_code_seg(image, owned_code, base, 80)):
                continue
            ids = struct.unpack("<20I", image.read(base, 80))
            if (ids[:17] == (ids[18],) * 17 and ids[17] == image.word(resource) != ids[18]
                    and ids[17] >> 16 == ids[18] >> 16 != ids[19] >> 16):
                take_whole(base, 19 * 4, "table")
        # The index check, base separation and contents independently
        # bound these banks even where a previous table covers a suffix.
        for spec in (descriptors or {}).get("tag_banks", ()):
            for a, b in tag_banks(image, nl_listing, *spec):
                take_whole(a, b - a, "table")
        if tagged:
            for a, b in tagged_tables(image, parts, nl_listing, bodies, jumps, tagged, funcs=funcs):
                take_whole(a, b - a, "wintab")
        if descriptors and "window_counts" in descriptors:
            for a, b in window_streams(image, parts, nl_listing, descriptors["window_counts"]):
                take_whole(a, b - a, "wintab")
        for a, b in copied_objects(image, parts, nl_listing, bodies, jumps, copy_fns, funcs=funcs):
            take_whole(a, b - a, "copy")
        code_ptrs = _code_computed_ptrs(image, listing, bodies)
        for a, b in standard_tables(image, parts, nl_listing, bodies=bodies, code_ptrs=code_ptrs):
            take_whole(a, b - a, "standard")
        copies_by_start = {a: n for a, n, kind in found if kind == "copy"}
        for a, b, skind in whole_strings(image, parts, listing, code_ptrs, accepted_whole, sources=sources):
            # A fixed-length comparison or copy can omit the terminator.
            # Preserve the copied prefix and record just the trailing NUL.
            if skind == "cstring" and a in code_ptrs and copies_by_start.get(a) == b - a - 1:
                take(b - 1, 1, "string_part")
            else:
                take_whole(a, b - a, skind, allow_straddle=False)
        for spec in (descriptors or {}).get("short_names", ()):
            for a, b in short_names(image, code, *spec):
                take(a, b - a, "cstring" if b > a + 1 else "string_part")
        for at in callback_words(image, listing, code, pieces):
            take(at, 4, "pointers")
        if clear_out is not None and cleared_loose:
            clear_out.extend(sorted(cleared_loose))

    # A pair of PC-relative loads can refer to the same literal even
    # when neither reference was retained in the listing.
    for address, left, right in (descriptors or {}).get("shared_literals", ()):
        if left == right:
            continue
        for site in (address - left, address - right):
            if listing.code.get(site) != (4, 0) or site in listing.loose:
                break
            ins = image.decode(site, 0, need_regs=False)
            if ins is None or loads_literal(ins, 0) != (address, 4):
                break
        else:
            take(address, 4, "literal")

    # A self-relative word naming a separately called ARM entry.
    for address, call in (descriptors or {}).get("relative_entry", ()):
        offset = image.word(address)
        if offset is None or call not in listing.code or call in listing.loose:
            continue
        target = (address + offset) & 0xffffffff
        ins = image.decode(call, listing.code[call][1], need_regs=False)
        if (target in listing.functions and listing.code.get(target) == (4, 0)
                and ins is not None and ins.id == A.ARM_INS_BLX and ins.operands[0].type == A.ARM_OP_IMM
                and ins.operands[0].imm == target):
            take(address, 4, "literal")

    # An unreferenced pool word can be checked against other loads of
    # the same pointer, or two independent transforms of a coefficient.
    for address, first, second in (descriptors or {}).get("pool_pointer", ()):
        word = image.word(address)
        neighbors = [image.word(address + i) for i in (-8, -4, 4, 8)]
        if (word and word == literal_base(image, listing, first) == literal_base(image, listing, second)
                and all(listing.data.get(address + i) == 4 for i in (-8, -4, 4, 8))
                and None not in neighbors and min(neighbors) < word < max(neighbors)
                and max(neighbors) - min(neighbors) == 32):
            take(address, 4, "literal")
    for address, negative, half in (descriptors or {}).get("pool_factor", ()):
        word = image.word(address)
        if (word and word < 0x80000000 and literal_base(image, listing, negative) == (1 << 32) - word
                and literal_base(image, listing, half) == word >> 1):
            take(address, 4, "literal")

    # A literal load establishes its entire width even if an existing
    # data unit already covers a suffix. Keep that unit intact.
    for address, refs in listing.refs.items():
        gap = gap_of(address)
        if gap is None or address in taken:
            continue
        for at, _ in refs:
            if at not in listing.code or at in listing.loose or not any(a <= at < b for a, b in counted):
                continue
            thumb = listing.code[at][1]
            ins = image.decode(at, thumb, need_regs=False)
            lit = loads_literal(ins, thumb) if ins is not None else None
            if not lit or lit[0] != address or not _fits_code_seg(image, code, address, lit[1]):
                continue
            stop = address + lit[1]
            if not avoid_u.overlaps(address, stop) and not flow_gaps.overlaps(address, stop):
                take(address, min(stop, gap[1]) - address, "literal")

    read = {b for a, n in accesses for b in range(a, a + n) if gap_of(b) and b not in taken}
    copied = {b for a, n in copies for b in range(a, a + n) if gap_of(b) and b not in taken} - read
    for kind, bytes_ in (("read", read), ("copied", copied)):     # what the runs read, in the gaps
        for address, end in merged((b, b + 1) for b in bytes_):
            while address < end:                                    # each gap's part on its own
                stop = min(end, gap_of(address)[1])
                take(address, stop - address, kind)
                address = stop
    for address in sorted(listing.refs):
        refs = [(at, reads) for at, reads in listing.refs[address] if any(a <= at < b for a, b in counted)]
        if not refs or address < NUMBERS and not any(reads for _, reads in refs):
            continue                # none, or a number more likely
        gap = gap_of(address)
        if gap is None:
            continue
        taking = [at for at, reads in refs if not reads]  # what takes its address; a read is no text
        if not taking:
            continue
        text = image.read(address, gap[1] - address)
        if not address & 1:
            i, limit = 0, len(text) - 1
            while i < limit and text[i + 1] == 0 and 32 <= text[i] < 127:
                i += 2
            if i >= 4 and i < limit and text[i] == 0 and text[i + 1] == 0:
                take(address, i + 2, "unicode")       # before text: its first letter ends in 0
                continue
        end = text.find(0)
        if end > 0 and all(32 <= c < 127 or c in (9, 10, 13) for c in text[:end]) and \
                (end > 1 or any(at in listing.code for at in taking)):     # one letter: code has to take it
            take(address, end + 1, "string")
            continue
        if not address & 3 and any(at in listing.code for at in taking):   # code takes it, not a guess of Ghidra's
            n = 0
            while n + 4 <= len(text) and (word := struct.unpack_from("<I", text, n)[0]) >= NUMBERS and image.segment(word & ~1):
                n += 4
            take(address, n, "pointers")
    # A branch recovered after an inline pool also establishes the
    # alignment boundary for the zero fill at the end of that pool.
    for branch, size, thumb, _ in infunc:
        gap = gap_of(branch)
        if (gap and thumb and not branch & 3 and branch + size == gap[1] and
                0 < branch - gap[0] < PAD and defined.at(gap[0] - 1) is not None and
                not any(image.read(gap[0], branch - gap[0]))):
            take(gap[0], branch - gap[0], "padding")
    # A terminated wide string establishes halfword alignment even
    # where its first code unit is not on a word boundary.
    wide = {a for a, _, kind in found if kind == "wstring"}
    # Two equal odd-sized maps with independent starts can have a
    # single alignment byte between them.
    maps = {(a, n) for a, n, kind in found if kind == "descriptor" and n > 1 and n % 2 and not a & 1}
    for a, n in maps:
        if (a + n + 1, n) in maps and image.read(a + n, 1) == bytes(1):
            take(a + n, 1, "padding")
    # The final quartet of four-character wide names in the user
    # image ends two bytes short of the segment's word boundary.
    for part in parts:
        end = part.address + len(part.data)
        if part.name == "user" and not end & 3 and len(part.data) >= 42 and part.data[-2:] == bytes(2):
            if all(listing.data.get(a) == 10 and image.read(a + 8, 2) == bytes(2)
                   and all(32 <= c < 127 for c in struct.unpack("<4H", image.read(a, 8)))
                   for a in range(end - 42, end - 2, 10)):
                take(end - 2, 2, "padding")
    for start, end in pieces:
        text = image.read(start, end - start)
        between = all(code.at(b) is not None or defined.at(b) is not None or b in taken for b in (start - 1, end))
        aligned = 4 if listing.code.get(end, (0, 0))[1] == 0 else 2     # a Thumb instruction aligns to a halfword
        if end in wide:
            aligned = 2
        if end - start < min(end & -end, PAD) and not end & aligned - 1 and not any(text) and between:
            take(start, end - start, "padding")         # up to the next unit, at its alignment
        elif taken.intersection(range(start, end)):
            # check untaken sub-pieces left after a whole object took part of the gap
            for a, b in without((start, end), merged((t, t + 1) for t in taken if start <= t < end)):
                sub = image.read(a, b - a)
                sub_between = all(code.at(x) is not None or defined.at(x) is not None or x in taken for x in (a - 1, b))
                sub_aligned = 2 if b in wide or listing.code.get(b, (0, 0))[1] else 4
                if b - a < min(b & -b, PAD) and not b & sub_aligned - 1 and not any(sub) and sub_between:
                    take(a, b - a, "padding")
        at = 0
        while (at := text.find(b"\xff" * FILL, at)) >= 0:
            n = len(text[at:]) - len(text[at:].lstrip(b"\xff"))
            for a, b in without((start + at, start + at + n), merged((t, t + 1) for t in taken if start + at <= t < start + at + n)):
                if b - a >= FILL:
                    take(a, b - a, "fill")
            at += n
    return sorted(found)
