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
import collections
import ctypes
import struct
import sys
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
    something refers to it from, and whether that reads it, and the undefined
    addresses a function's flow goes to."""
    code: dict
    data: dict
    functions: set
    loose: set = frozenset()
    refs: dict = {}
    flows: set = frozenset()


def parse(text):
    """The listing tools/ghidra/Grow.java writes (text or GRW1 binary)."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        return parse_bin(text)
    code, data, functions, loose, refs, flows = {}, {}, set(), set(), collections.defaultdict(list), set()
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
            data[_int(f[1], 16)] = _int(f[2])
        elif what == "function":
            functions.add(_int(f[1], 16))
        elif what == "ref":
            refs[_int(f[1], 16)].append((_int(f[2], 16), f[3] == "1"))
        elif what == "flow":
            flows.add(_int(f[1], 16))
    return Listing(code, data, functions, loose, dict(refs), flows)


def parse_bin(raw):
    """The GRW1 binary listing tools/ghidra/Grow.java writes with 'bin'."""
    mv = memoryview(raw)
    if mv[:4] != b"GRW1":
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
    return Listing(code, data, functions, loose, dict(refs), flows)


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


def writes_pc(ins):
    wpc = getattr(ins, "_writes_pc", None)
    if wpc is not None:
        return wpc
    return any(op.type == A.ARM_OP_REG and op.reg == A.ARM_REG_PC and op.access & capstone.CS_AC_WRITE
               for op in ins.operands)


def flow(image, listing, entry, thumb, helpers=frozenset(), code=None, data=None, read=frozenset(), switches=None,
         ran=None, avoid=None):
    """Every instruction a function that starts there reaches, and what it
    calls. A call of one of the helpers jumps by the table behind it and
    doesn't come back: switches has call -> (table, its size, the cases), as
    tools/tracks.py finds them, and a call of a helper elsewhere ends the
    search. read: the bytes that are read as data; ran: Units of the code
    that ran; avoid: Units of where no code is looked for."""
    switches = switches or {}
    code = code or Units(listing.code)
    data = data or Units(listing.data)
    if not thumb and image.word(entry) == VENEER:     # it goes where the word behind it says
        target = image.word(entry + 4)
        if read.intersection(range(entry, entry + 8)):
            return Flow(False, {}, set(), f"read as data at {entry:#010x}")
        if any(code.at(b) is not None or b < entry + 4 and data.at(b) is not None or avoid is not None and
               avoid.at(b) is not None for b in range(entry, entry + 8)):      # the word behind it is data
            return Flow(False, {}, set(), f"overlaps what is defined, or a copied image, at {entry:#010x}")
        return Flow(target is not None, {entry: 4}, {(target & ~1, target & 1)} if target else set(), "", [(entry + 4, 4)])
    seen, calls, todo, literals, joins = {}, set(), [(entry, False)], [], []
    while todo:
        address, falls = todo.pop()
        if falls and ran is not None and ran.at(address) is not None:
            return Flow(False, seen, calls, f"runs into code that ran at {address:#010x}")
        if address in seen:
            continue
        held = code.at(address)
        if held is not None:
            if falls and address in listing.functions:
                return Flow(False, seen, calls, f"runs into the function at {address:#010x}")
            if held != address or listing.code[held][1] != thumb:
                return Flow(False, seen, calls, f"lands in an instruction at {address:#010x}")
            if address not in listing.loose:
                joins.append(address)
                continue            # it joins a function known; code in none is its own
        elif data.at(address) is not None:
            return Flow(False, seen, calls, f"lands in data at {address:#010x}")
        ins = image.decode(address, thumb, need_regs=False)
        if ins is None or (getattr(ins, "_is_newer", None) if getattr(ins, "_is_newer", None) is not None else ins.mnemonic.split(".")[0] in NEWER) or (thumb and ins.size == 4 and ins.id not in (A.ARM_INS_BL, A.ARM_INS_BLX)):
            return Flow(False, seen, calls, f"no instruction at {address:#010x}")
        sz = ins.size
        if read and (address in read or address + 1 in read or (sz == 4 and (address + 2 in read or address + 3 in read))):
            return Flow(False, seen, calls, f"read as data at {address:#010x}")
        end_addr = address + sz
        if code.overlaps(address, end_addr, skip=held) or data.overlaps(address, end_addr) or (
                avoid is not None and avoid.overlaps(address, end_addr)):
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
                if target.imm in helpers:
                    if address not in switches:
                        return Flow(False, seen, calls, f"a switch with no table at {address:#010x}")
                    table, size, cases = switches[address]
                    literals.append((address, table, size))     # the table is data
                    todo += [(case, False) for case in cases]
                    continue
                calls.add((target.imm, to_thumb))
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
            return Flow(False, seen, calls, f"jumps where it computes at {address:#010x}")
        else:
            todo.append((after, True))
    mine = Units(seen)
    for address, at, size in literals:     # what it loads is data, not its code or other code
        if image.segment(at) is None or any(mine.at(b) is not None or code.at(b) is not None
                                            for b in range(at, at + size)):
            return Flow(False, seen, calls, f"loads code as data at {address:#010x}")
    return Flow(True, seen, calls, "", [(at, size) for _, at, size in literals], joins)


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
    """The functions in the gaps, and why each is one."""

    def __init__(self, parts, listing, helpers=frozenset(), avoid=(), sources=None, read=frozenset(), switches=None,
                 ran=(), image=None):
        """avoid: (start, end) where no code is looked for. sources: the
        segments whose words can be pointers (all but resources). read: the
        bytes read as data (read_as_data()). helpers, switches: as flow() has
        them. ran: (address, size) of the blocks that ran."""
        self.image = image if image is not None else Image(parts)
        self.ran = Units({a: b - a for a, b in merged((a, a + n) for a, n in ran)})
        self.avoid = Units({a: b - a for a, b in merged(avoid)})
        self.switches = switches or {}
        self.read = frozenset(read)
        self.listing = listing
        self.helpers = frozenset(helpers)
        self.code, self.data = Units(listing.code), Units(listing.data)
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
        """Whether what is right before it in the gap is an instruction that
        goes on into it: the function may start there, or before."""
        for size in (2, 4) if thumb else (4,):
            at = address - size
            if not self.in_gap(at) or self.image.read(at, size) == bytes(size):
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
            if (thumb or not address & 3) and (address, thumb) not in candidates and self.in_gap(address) and \
                    self.image.segment(address).name in CODE:
                candidates[address, thumb] = "table"
        known = {(address, self.listing.code.get(address, (0, 0))[1]) for address in self.listing.functions}
        flows, todo = {}, sorted(candidates)
        while todo:                         # and what they call in the gaps
            c = todo.pop()
            flows[c] = f = flow(self.image, self.listing, *c, self.helpers, self.code, self.data, self.read, self.switches,
                                 self.ran, self.avoid)
            for call in sorted(f.calls) if f.ok else ():
                if call not in known and call not in candidates and self.in_gap(call[0]):
                    candidates[call] = "call"
                    todo.append(call)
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
                return accepted
            accepted = held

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


def plan(found, data=(), targets=(), inside=(), clear=()):
    """The lines tools/ghidra/Grow.java reads: what to clear first ((address,
    size), contradicted()), the functions found, (address, size, kind) of
    data, (site, 1 for Thumb, target, 1 for Thumb) of computed calls
    (tools/indirect.py, from_the_code()), and (place, function) of places in
    a function where no function starts."""
    return "".join([*(f"clear\t{address:#x}\t{size}\n" for address, size in sorted(clear)),
                    *(f"entry\t{address:#x}\t{thumb}\n" for address, (thumb, _) in sorted(found.items())),
                    *(f"data\t{address:#x}\t{size}\t{kind}\n" for address, size, kind in sorted(data)),
                    *(f"target\t{site:#x}\t{thumb}\t{to:#x}\t{to_thumb}\n" for site, thumb, to, to_thumb in sorted(targets)),
                    *(f"inside\t{place:#x}\t{function:#x}\n" for place, function in sorted(inside))])


FILL = 16                       # bytes of 0xff in a row at least, to be fill
PAD = 4                         # zeros fewer than this, up to the next unit's alignment, are padding


def data(parts, listing, accesses=(), avoid=(), sources=None, image=None, copies=()):
    """(address, size, kind) of the data in the gaps that something shows to
    be data (docs/HARDWARE.md, "Data in the gaps"). accesses: (address,
    size) that the runs read as data (data_reads()); copies: what they read
    by copies (copy_reads()). sources: the segments whose references count
    (all but resources)."""
    image = image if image is not None else Image(parts)
    code, defined = Units(listing.code), Units(listing.data)
    counted = [(s.address, s.address + len(s.data)) for s in parts if sources is None or s.name in sources]
    flows = sorted(listing.flows)       # a gap a function's flow goes into may be code: none of it is data
    avoid = merged(avoid)
    cuts = [a for a, _ in avoid]
    pieces = [piece for gap in gaps(parts, listing) if bisect.bisect_left(flows, gap[0]) == bisect.bisect_left(flows, gap[1])
              for piece in without(gap, avoid[max(bisect.bisect(cuts, gap[0]) - 1, 0):bisect.bisect_left(cuts, gap[1])])]
    starts = [a for a, _ in pieces]

    def gap_of(address):
        i = bisect.bisect(starts, address) - 1
        return pieces[i] if i >= 0 and address < pieces[i][1] else None
    taken, found = set(), []

    def take(address, size, kind):
        gap = gap_of(address)
        if size > 0 and gap and address + size <= gap[1] and not taken.intersection(range(address, address + size)):
            taken.update(range(address, address + size))
            found.append((address, size, kind))
    read = {b for a, n in accesses for b in range(a, a + n) if gap_of(b)}
    copied = {b for a, n in copies for b in range(a, a + n) if gap_of(b)} - read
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
    for start, end in pieces:
        text = image.read(start, end - start)
        between = all(code.at(b) is not None or defined.at(b) is not None for b in (start - 1, end))
        aligned = 4 if listing.code.get(end, (0, 0))[1] == 0 else 2     # a Thumb instruction aligns to a halfword
        if end - start < min(end & -end, PAD) and not end & aligned - 1 and not any(text) and between:
            take(start, end - start, "padding")         # up to the next unit, at its alignment
        at = 0
        while (at := text.find(b"\xff" * FILL, at)) >= 0:
            n = len(text[at:]) - len(text[at:].lstrip(b"\xff"))
            for a, b in without((start + at, start + at + n), merged((t, t + 1) for t in taken if start + at <= t < start + at + n)):
                if b - a >= FILL:
                    take(a, b - a, "fill")
            at += n
    return sorted(found)
