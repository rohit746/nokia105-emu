"""The computed calls of the main program: what each one's target is made
of, its kind, and whether the project has its targets or why it can't.

A computed call is an instruction that Ghidra gives the flow of a computed
call (tools/ghidra/Stats.java counts them): a `blx` to a register, or a `bx`,
`mov` or `ldr` into pc right after `mov lr, pc`. Where it goes is in a
register, or in memory, only when it runs.

Slicer.origins() follows the register back through the code of the call's
function, along every path, to the instructions that set it, and says what
it is made of (Value):
  const     a number
  param     a register the function was called with (r0 to r3)
  returned  what a call before it returned (r0), by the call
  stack     a word loaded from the stack, by the instruction that loads it
            and the register; sp: the stack pointer itself
  load      the word at an address made of other values
  sum, shift, product   of other values
  several   one of several values, by the path taken
  unknown   anything else, and why
kind() sorts the calls by that, and root() by where it begins, which is the
reason a target is not known before it runs (docs/HARDWARE.md, "Computed
calls").
"""
import argparse
import bisect
import collections
import csv
import io
import itertools
import sys
from pathlib import Path
from typing import NamedTuple

from capstone import arm as A

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gaps  # noqa: E402
import segments  # noqa: E402

DEPTH = 8               # values made of values, at most
LIMIT = 20000           # instructions looked at for one call, at most
ARGS = {A.ARM_REG_R0: 0, A.ARM_REG_R1: 1, A.ARM_REG_R2: 2, A.ARM_REG_R3: 3}
CLOBBERED = set(ARGS) | {A.ARM_REG_R12, A.ARM_REG_LR}      # what a call leaves undefined
SWITCHED = {A.ARM_REG_R3, A.ARM_REG_R12, A.ARM_REG_LR}     # what the switch helper writes (tools/tracks.py, SWITCH8)
LOADS = {A.ARM_INS_LDR: 4, A.ARM_INS_LDRH: 2, A.ARM_INS_LDRSH: 2, A.ARM_INS_LDRB: 1, A.ARM_INS_LDRSB: 1}
FIXED = "ps", "kern", "kern_data", "user", "iram0"     # segments that nothing writes once loaded
RAM = (0x04000000, 0x04400000), (0x40000000, 0x40010000)     # PSRAM and internal SRAM
KINDS = "field", "table", "global", "parameter", "returned", "stack", "constant", "mixed", "loose", "other"
ROOTS = {"parameter": "from a parameter the callers pass",
         "returned": "from what a call returns",
         "stack": "from the stack of its function",
         "global": "from memory at a fixed address that is written at run time",
         "caller": "from a register its function never sets, as its callers leave it",
         "several": "from one of several of these, by the path taken",
         "combined": "from several of these at once",
         "loose": "in code that no function has: the analysis's guess, which never ran",
         "elsewhere": "it ran, only into another program, where no reference can go"}
INDEXES = ROOTS.keys() - {"loose", "elsewhere"}     # where the index of a table may begin (symbols/bounds.csv)


class Value(NamedTuple):
    what: str
    a: object = None
    b: object = None


def const(value):
    return Value("const", value & 0xffffffff)


def plus(x, y):
    """x + y, with the constants added up and put last."""
    if x.what == "const":
        x, y = y, x
    if y.what == "const":
        if x.what == "const":
            return const(x.a + y.a)
        if x.what == "sum" and x.b.what == "const":
            return plus(x.a, const(x.b.a + y.a))
        if y.a == 0:
            return x
    return Value("sum", x, y)


def shifted(v, n):
    if v.what == "several" and all(x.what == "const" for x in v.a):      # one of several numbers
        return Value("several", frozenset(const(x.a << n) for x in v.a))
    return const(v.a << n) if v.what == "const" else Value("shift", v, n)


def looped(v):
    """Whether a value is made of itself: a register that a loop advances."""
    if v.what == "cycle":
        return True
    return any(isinstance(x, Value) and looped(x) for x in (v.a, v.b)) or (
        v.what == "several" and any(looped(x) for x in v.a))


def one_of(values):
    """One value of several. A register that a loop advances from where it
    starts is its start plus a step, as an index; one that a loop loads from
    itself is a walk from its start, as along a list."""
    start = frozenset(v for v in values if not looped(v))
    if len(start) < len(values):
        if not start:           # the loop's start is further out
            return Value("cycle")
        loop = [v for v in values if looped(v)]
        if all(v == Value("cycle") for v in loop):          # the loop leaves it as it is
            return one_of(start)
        if all(v.what == "sum" and {v.a.what, v.b.what} == {"cycle", "const"} for v in loop):
            return plus(one_of(start), Value("step"))
        if all(v.what == "load" for v in loop):
            return Value("walk", one_of(start))
        return Value("unknown", "a loop")
    walks = {v.a.a if v.what == "load" and v.a.what == "walk" else
             terms(v.a)[0][0].a if v.what == "load" and len(terms(v.a)[0]) == 1 and terms(v.a)[0][0].what == "walk"
             else None for v in start}
    if len(start) > 1 and len(walks - {None}) == 1 and all(
            v in walks or v.what == "load" for v in start):       # where a list starts, and its next nodes
        first = next(iter(walks - {None}))
        if first in start:
            return Value("walk", first)
    if len(start) > 1 and any(Value("step") in terms(v)[0] for v in start):     # where a loop starts, and later
        bases = {tuple(sorted(t for t in terms(v)[0] if t != Value("step"))) for v in start}
        if len(bases) == 1:
            offset = min(terms(v)[1] for v in start if Value("step") not in terms(v)[0]) if any(
                Value("step") not in terms(v)[0] for v in start) else min(terms(v)[1] for v in start)
            total = const(offset)
            for t in next(iter(bases)):
                total = plus(total, t)
            return plus(total, Value("step"))
    return next(iter(start)) if len(start) == 1 else Value("several", start)


def load(address, size):
    """The word at address. At one of several addresses that are no index,
    it is one of several words, each classified on its own."""
    parts, offset = terms(address)
    several = [t for t in parts if t.what == "several"]
    if len(several) != 1 or (index_like(several[0]) and len(parts) > 1):
        return Value("load", address, size)
    rest = const(offset)
    for t in parts:
        if t is not several[0]:
            rest = plus(rest, t)
    return Value("several", frozenset(load(plus(rest, x), size) for x in several[0].a))


def terms(v):
    """(the parts of a sum that are not constants, the constants added up)."""
    found, offset, todo = [], 0, [v]
    while todo:
        x = todo.pop()
        if x.what == "sum":
            todo += [x.a, x.b]
        elif x.what == "const":
            offset += x.a
        else:
            found.append(x)
    return found, offset & 0xffffffff


class Function:
    """The instructions of a function and what comes before each."""

    def __init__(self, image, code, body, jumps=None, calls=(), code_starts=None):
        """code: address -> (size, 1 for Thumb) of instructions, at least of
        this function; body: its [(first, last address)]; jumps: instruction
        -> where else it goes (the cases of a switch, a computed jump), which
        for a call is instead of what follows it; calls: the computed calls,
        which go on after themselves too."""
        self.image, self.calls, self.jumps = image, calls if isinstance(calls, (set, frozenset)) else set(calls), jumps or {}
        if code_starts is not None:
            self.code = {}
            for first, last in body:
                lo = bisect.bisect_left(code_starts, first)
                hi = bisect.bisect_right(code_starts, last)
                for i in range(lo, hi):
                    at = code_starts[i]
                    self.code[at] = code[at]
        else:
            self.code = {at: code[at] for first, last in body for at in range(first, last + 1) if at in code}
        self.decoded = {}
        self.before = collections.defaultdict(set)
        jumps = jumps or {}
        for at, (size, thumb) in self.code.items():
            ins = self.decode(at)
            if ins is None:
                continue
            after = jumps[at] if at in jumps and ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX) else \
                [at + size] if at in self.calls else successors(ins, at + size) + list(jumps.get(at, ()))
            for to in after:
                if to in self.code:
                    self.before[to].add(at)

    def decode(self, at):
        if at not in self.decoded:
            size, thumb = self.code.get(at, (0, 0))
            ins = self.image.decode(at, thumb) if size else None
            self.decoded[at] = ins if ins is not None and ins.size == size else None
        return self.decoded[at]


def clobbered(f, at, ins):
    """The registers a call at at leaves undefined: a bl or blx with cases
    (Function's jumps) is a switch by the helper, which jumps to one of them
    and writes only SWITCHED; any other call, CLOBBERED."""
    if at in f.jumps and at not in f.calls and ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
        return SWITCHED
    return CLOBBERED


def successors(ins, after):
    """Where an instruction goes on to, within its function."""
    conditional = ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
    if ins.id == A.ARM_INS_B:
        return [ins.operands[0].imm, after] if conditional else [ins.operands[0].imm]
    if ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX):
        return [after]
    if gaps.writes_pc(ins) or ins.id == A.ARM_INS_BX:
        return [after] if conditional else []
    return [after]


def writes(ins, reg):
    try:
        return reg in ins.regs_access()[1]
    except Exception:           # capstone has no access for a few
        return any(op.type == A.ARM_OP_REG and op.reg == reg and op.access & 2 for op in ins.operands)


# whether a condition holds, by the flags N, Z, C and V
HOLDS = {A.ARM_CC_EQ: lambda n, z, c, v: z, A.ARM_CC_NE: lambda n, z, c, v: not z,
         A.ARM_CC_HS: lambda n, z, c, v: c, A.ARM_CC_LO: lambda n, z, c, v: not c,
         A.ARM_CC_MI: lambda n, z, c, v: n, A.ARM_CC_PL: lambda n, z, c, v: not n,
         A.ARM_CC_VS: lambda n, z, c, v: v, A.ARM_CC_VC: lambda n, z, c, v: not v,
         A.ARM_CC_HI: lambda n, z, c, v: c and not z, A.ARM_CC_LS: lambda n, z, c, v: not c or z,
         A.ARM_CC_GE: lambda n, z, c, v: n == v, A.ARM_CC_LT: lambda n, z, c, v: n != v,
         A.ARM_CC_GT: lambda n, z, c, v: not z and n == v, A.ARM_CC_LE: lambda n, z, c, v: z or n != v}


NOT = {a: b for x, y in [(A.ARM_CC_EQ, A.ARM_CC_NE), (A.ARM_CC_HS, A.ARM_CC_LO), (A.ARM_CC_MI, A.ARM_CC_PL),
                         (A.ARM_CC_VS, A.ARM_CC_VC), (A.ARM_CC_HI, A.ARM_CC_LS), (A.ARM_CC_GE, A.ARM_CC_LT),
                         (A.ARM_CC_GT, A.ARM_CC_LE)] for a, b in ((x, y), (y, x))}


TOGETHER = {(a, b): any(HOLDS[a](*f) and HOLDS[b](*f) for f in itertools.product((False, True), repeat=4))
            for a in HOLDS for b in HOLDS}


def together(a, b):
    """Whether two conditions can hold at once, on the same flags."""
    return TOGETHER.get((a, b), True)


def pc_value(at, thumb):
    return (at + 4) & ~3 if thumb else at + 8


class Slicer:
    """What the registers hold at a place in a function."""

    def __init__(self, image, function, entry):
        self.image, self.f, self.entry = image, function, entry
        self.seen = 0
        self.known, self.busy = {}, set()

    def origins(self, at, reg, depth=0, cc=None):
        """The values reg can have right before the instruction at at. cc:
        the condition the instruction at at runs on, if any: an instruction
        before it on the same condition, with the flags unchanged between
        them, runs too."""
        key = at, reg, cc
        if key in self.known:
            return self.known[key]
        if key in self.busy:
            return {Value("cycle")}
        self.busy.add(key)
        found, todo, visited = set(), [w for q in self.f.before.get(at, ()) for w in self.way(q, at, cc)], set()
        if at == self.entry:
            found.add(self.at_entry(reg))
        elif not todo:
            found.add(Value("unknown", "no way in"))
        while todo:
            q, now = todo.pop()
            if (q, now) in visited:
                continue
            visited.add((q, now))
            self.seen += 1
            if self.seen > LIMIT:
                found.add(Value("unknown", "too far"))
                break
            ins = self.f.decode(q)
            if ins is None:
                found.add(Value("unknown", "no instruction"))
                continue
            call = ins.id in (A.ARM_INS_BL, A.ARM_INS_BLX) or q in self.f.calls
            flags = call or ins.update_flags or ins.id == A.ARM_INS_MSR       # it may change the flags
            if now is not None and not flags and not together(ins.cc, now):     # it doesn't run when the call does
                todo += [w for p in self.f.before.get(q, ()) for w in self.way(p, q, now)]
                continue
            # it runs whenever the call does when, had it not, the flags would say no
            conditional = ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
            always = not conditional or (now is not None and not together(now, NOT.get(ins.cc)))   # else the old value may stay
            if flags:
                now = ins.cc if conditional and always and not call else None     # it ran: its condition held
            if call and reg in clobbered(self.f, q, ins):
                found.add(Value("unknown", "a switch") if q in self.f.jumps and q not in self.f.calls else
                          Value("returned", q) if reg == A.ARM_REG_R0 else Value("unknown", "clobbered by a call")
                          if reg in ARGS else Value("unknown", "a scratch register after a call"))
                if always:
                    continue
            elif writes(ins, reg):
                found.add(self.value(q, ins, reg, depth))
                if always:
                    continue
            if q == self.entry:
                found.add(self.at_entry(reg))
            elif not self.f.before.get(q):
                found.add(Value("unknown", "no way in"))
            todo += [w for p in self.f.before.get(q, ()) for w in self.way(p, q, now)]
        self.busy.discard(key)
        if not any(looped(v) for v in found):      # else it holds only inside the loop
            self.known[key] = found
        return found

    def way(self, p, q, now):
        """[(p, the condition that holds on the flags after p)] when p goes
        on to q, which holds now: what the branch at p says, if it says one
        that can hold with now; [] if it can't."""
        ins = self.f.decode(p)
        edge = None
        if ins is not None and ins.cc in NOT and p not in self.f.calls:
            fall = p + ins.size
            if ins.id == A.ARM_INS_B and ins.operands[0].imm != fall:
                edge = ins.cc if q == ins.operands[0].imm else NOT[ins.cc]
            elif (gaps.writes_pc(ins) or ins.id == A.ARM_INS_BX) and q == fall and fall not in self.f.jumps.get(p, ()):
                edge = NOT[ins.cc]
        if edge is None or now is None:
            return [(p, now if edge is None else edge)]
        return [(p, now)] if together(now, edge) else []

    def at_entry(self, reg):
        return Value("param", ARGS[reg]) if reg in ARGS else Value("unknown", "a register at the entry")

    def one(self, at, reg, depth):
        """The value of reg before at: one of several if the paths differ."""
        if reg == A.ARM_REG_SP:
            return Value("sp")
        if depth >= DEPTH:
            return Value("unknown", "too deep")
        return one_of(self.origins(at, reg, depth + 1))

    def operand(self, at, op, depth):
        if op.type == A.ARM_OP_IMM:
            return const(op.imm)
        if op.type != A.ARM_OP_REG:
            return Value("unknown", "an operand")
        v = const(pc_value(at, self.f.code[at][1])) if op.reg == A.ARM_REG_PC else self.one(at, op.reg, depth)
        if op.shift.type == A.ARM_SFT_INVALID or not op.shift.value:
            return v
        if op.shift.type == A.ARM_SFT_LSL:
            return shifted(v, op.shift.value)
        return Value("unknown", "a shift")

    def value(self, at, ins, reg, depth):
        """What an instruction that writes reg puts there."""
        ops, name, thumb = ins.operands, ins.id, self.f.code[at][1]
        if name in LOADS and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM and ops[1].mem.base == reg != ops[0].reg:
            if (len(ops) == 3 and ops[2].type != A.ARM_OP_IMM) or (len(ops) == 2 and ops[1].mem.index):
                return Value("unknown", "a step by a register")
            step = ops[2].imm if len(ops) == 3 else ops[1].mem.disp
            negative = ops[2].subtracted if len(ops) == 3 else ops[1].subtracted
            return plus(self.one(at, reg, depth), const(-step if negative else step))      # written back
        if name in LOADS and len(ops) >= 2 and ops[1].type == A.ARM_OP_MEM and ops[0].reg == reg:
            mem = ops[1].mem
            if mem.base == A.ARM_REG_PC and not mem.index:
                literal = gaps.loads_literal(ins, thumb)
                if not literal or name != A.ARM_INS_LDR:
                    return Value("unknown", "a literal")
                s = self.image.segment(literal[0])
                word = self.image.word(literal[0])
                if s is not None and s.name in FIXED and not s.flags & segments.PF_W and word is not None:
                    return const(word)
                return Value("load", const(literal[0]), 4)          # memory that may be written
            if mem.base == A.ARM_REG_SP:
                return Value("stack", at, reg)
            base = const(pc_value(at, thumb)) if mem.base == A.ARM_REG_PC else self.one(at, mem.base, depth)
            if mem.index and ops[1].subtracted:
                return Value("unknown", "a negative index")
            if not mem.index:
                return load(plus(base, const(mem.disp)), LOADS[name])
            if ops[1].shift.type not in (A.ARM_SFT_INVALID, A.ARM_SFT_LSL):
                return Value("unknown", "a shift")
            lsl = ops[1].shift.value if ops[1].shift.type == A.ARM_SFT_LSL else mem.lshift
            index = self.one(at, mem.index, depth)
            index = shifted(index, lsl) if lsl else index
            bases = base.a if base.what == "several" else (base,)        # each base with the index
            loads = {load(plus(plus(b, const(mem.disp)), index), LOADS[name]) for b in bases}
            return loads.pop() if len(loads) == 1 else Value("several", frozenset(loads))
        if name == A.ARM_INS_POP or (name == A.ARM_INS_LDM and ops[0].reg == A.ARM_REG_SP):
            return Value("stack", at, reg)
        if name == A.ARM_INS_LDM and reg == ops[0].reg and reg not in [op.reg for op in ops[1:]]:   # written back
            return plus(self.one(at, reg, depth), const(4 * (len(ops) - 1)))
        if name == A.ARM_INS_LDM and reg in [op.reg for op in ops[1:]]:
            index = [op.reg for op in ops[1:]].index(reg)
            return load(plus(self.one(at, ops[0].reg, depth), const(4 * index)), 4)
        if name in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ops) == 2:
            return self.operand(at, ops[1], depth)
        if name in (A.ARM_INS_MVN,) and len(ops) == 2 and ops[1].type == A.ARM_OP_IMM:
            return const(~ops[1].imm)
        if name == A.ARM_INS_ADR:          # relative to pc
            return const(pc_value(at, thumb) + ops[1].imm)
        if name in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_SUBS) and len(ops) in (2, 3):
            x = self.one(at, ops[0].reg, depth) if len(ops) == 2 else self.operand(at, ops[1], depth)
            y = self.operand(at, ops[-1], depth)
            if name in (A.ARM_INS_SUB, A.ARM_INS_SUBS):
                y = const(-y.a) if y.what == "const" else Value("unknown", "a difference")
            return plus(x, y)
        if name in (A.ARM_INS_LSL,) and len(ops) in (2, 3) and ops[-1].type == A.ARM_OP_IMM:
            return shifted(self.operand(at, ops[-2], depth) if len(ops) == 3 else self.one(at, ops[0].reg, depth),
                           ops[-1].imm)
        if name in (A.ARM_INS_MUL,):
            return Value("product", *(self.operand(at, op, depth) for op in ops[-2:]))
        return Value("unknown", ins.mnemonic.split(".")[0])


def target_of(ins):
    """(register, None) of a call to a register; (None, ins) of a load into pc."""
    if ins.id in (A.ARM_INS_BLX, A.ARM_INS_BX) and ins.operands[0].type == A.ARM_OP_REG:
        return ins.operands[0].reg, None
    if ins.id in (A.ARM_INS_MOV, A.ARM_INS_MOVS) and len(ins.operands) == 2 and ins.operands[1].type == A.ARM_OP_REG:
        return ins.operands[1].reg, None
    if ins.id == A.ARM_INS_LDR and ins.operands[1].type == A.ARM_OP_MEM:
        return None, ins
    return None, None


def values(image, code, bodies, address, function, jumps=None, calls=(), func=None):
    """What the target of the computed call at address can be. jumps, calls:
    as Function has them."""
    size, thumb = code.get(address, (0, 0))
    ins = image.decode(address, thumb) if size else None
    if function is None:
        return {Value("unknown", "in no function")}
    if ins is None:
        return {Value("unknown", "no instruction")}
    f = func if func is not None else Function(image, code, bodies[function], jumps, calls)
    slicer = Slicer(image, f, function)
    reg, load = target_of(ins)
    if reg is not None:
        return slicer.origins(address, reg, cc=None if ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID) else ins.cc)
    if load is not None:
        return {slicer.value(address, load, A.ARM_REG_PC, 0)}
    return {Value("unknown", ins.mnemonic)}


# targets the code holds

def numbers(found, image):
    """The numbers among the values a target can be: a constant, or the word
    at a fixed address in code that nothing writes."""
    out = set()
    for v in found:
        if v.what == "several":
            out |= numbers(v.a, image)
        elif v.what == "const":
            out.add(v.a)
        elif v.what == "load" and v.b == 4:
            base, index, offset = parts_of(v.a)
            s = image.segment(offset) if base is None and index is None else None
            word = image.word(offset) if s is not None and s.name in FIXED and not s.flags & segments.PF_W else None
            if word is not None:
                out.add(word)
    return out


def goes(image, word, thumb, interworks, fits):
    """(target, 1 for Thumb) of a call in the mode thumb to word, or None if
    no function may start there: blx, bx and ldr pc (interworks) take Thumb
    from the word's low bit, mov stays in the mode it is in. A target is code
    of FIXED that decodes, and fits(address, thumb, size of its instruction)."""
    to, to_thumb = (word & ~1, word & 1) if interworks else (word & ~1 if thumb else word, thumb)
    s, there = image.segment(to), image.decode(to, to_thumb)
    if (s is not None and s.name in FIXED and s.flags & segments.PF_X and not s.flags & segments.PF_W
            and (to_thumb or not to & 3) and there is not None and fits(to, to_thumb, there.size)):
        return to, to_thumb
    return None


def pushed(image, listing, address, thumb):
    """Whether a function may start at code that the listing (gaps.parse())
    gives another function: it saves lr first, as a function does, and no
    instruction runs into it from before. A function doesn't run into its
    own push, and doesn't branch to it either (tools/tracks.py,
    tail_calls()): it is there only by a jump that goes to another
    function, as a switch Ghidra recovers from a jump by a table does."""
    ins = image.decode(address, thumb)
    if (ins is None or ins.id != A.ARM_INS_PUSH or ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
            or A.ARM_REG_LR not in [op.reg for op in ins.operands]):
        return False
    for before in (address - 4, address - 2):
        size, mode = listing.code.get(before, (0, 0))
        if before + size != address:
            continue
        p = image.decode(before, mode)
        if p is None or p.size != size:
            return False
        ends = p.id == A.ARM_INS_B or p.id == A.ARM_INS_BX or (gaps.writes_pc(p) and p.id not in (A.ARM_INS_BL, A.ARM_INS_BLX))
        if not ends or p.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
            return False
    return True


def from_the_code(image, calls, targets, code, bodies, jumps=None, fits=lambda address, thumb, size: True, bounded=None):
    """(site, 1 for Thumb, target, 1 for Thumb) of where the computed calls go
    by their code (goes()): of a call with no target in the project, each
    number its target can be (numbers()); of any call, each entry of a table
    it loads its target from whose bounds its code proves (entries()), when
    every entry that is not 0 is a target. bounded: call -> the number of
    entries of its table, as symbols/bounds.csv gives it, for a call whose
    code shows no bound."""
    found, bounded = set(), bounded or {}
    code_starts = sorted(code)
    call_set = set(calls)
    funcs = {}
    for address, (thumb, function) in sorted(calls.items()):
        if function is None:
            continue
        ins = image.decode(address, thumb)
        if ins is None:
            continue
        interworks = ins.id in (A.ARM_INS_BLX, A.ARM_INS_BX, A.ARM_INS_LDR)
        f = funcs.get(function)
        if f is None:
            f = funcs[function] = Function(image, code, bodies[function], jumps, call_set, code_starts)
        made = values(image, code, bodies, address, function, jumps, call_set, func=f)
        words = set() if any(t[1] for t in targets.get(address, ())) else numbers(made, image)
        found |= {(address, thumb, *t) for t in (goes(image, w, thumb, interworks, fits) for w in words) if t}
        for words in entries(image, code, bodies, function, made, jumps, call_set, func=f, n=bounded.get(address)):
            to = [goes(image, w, thumb, interworks, fits) for w in words if w]
            if to and all(to):
                found |= {(address, thumb, *t) for t in to}
    return sorted(found)


# a branch on the flags of cmp x, #n without sign, by its condition: (whether
# x is below n where it is taken, 1 if x may be n there)
BELOW = {A.ARM_CC_LO: (True, 0), A.ARM_CC_LS: (True, 1), A.ARM_CC_HS: (False, 0), A.ARM_CC_HI: (False, 1)}
SET = "param", "stack", "returned"      # values that name where they are set
MOST = 1024                             # entries of a table, at most (tools/ledger.py, load_bounds())


def tables(found, image):
    """(index, scale, address of entry 0) of each table of words at a fixed
    address that the values load from: the index without what it is
    multiplied by, nor a constant added to it. entries() checks that the
    entries the bound lets it take lie in code nothing writes."""
    out = set()
    for v in found:
        if v.what == "several":
            out |= tables(v.a, image)
        elif v.what == "load" and v.b == 4:
            base, index, offset = parts_of(v.a)
            if base is None and index is not None:
                scale = 1
                while index.what in ("shift", "product"):
                    if index.what == "shift":
                        scale, index = scale << index.b, index.a
                    elif index.b.what == "const":
                        scale, index = scale * index.b.a, index.a
                    elif index.a.what == "const":
                        scale, index = scale * index.a.a, index.b
                    else:
                        break
                parts, k = terms(index)             # index + k: where index is entry 0
                if len(parts) == 1:
                    index, offset = parts[0], (offset + scale * k) & 0xffffffff
                out.add((index, scale, offset))
    return out


def bound(f, slicer, entry, index, reads):
    """(n, k) if index + k is below n wherever the instructions at reads read
    the table; the smallest n of several such, or None. The bound is a cmp of
    index + k with n and a branch on it without sign (BELOW), each on the
    only way from the one before them back to where index is set (the entry,
    for a parameter), so that it judges the index just set. Every way from
    there to a read, or to an instruction that makes what it reads of index
    (fed()) other than an unconditional one of that line, passes the branch
    on the side where index + k is below n."""
    if index.what not in SET or not reads:
        return None
    at_set = entry if index.what == "param" else index.a
    if index.what == "param" and f.before.get(entry):
        return None                             # the entry is no place the index is set once
    after = collections.defaultdict(set)
    for to, froms in f.before.items():
        for q in froms:
            after[q].add(to)
    made = set()
    for at in reads:
        more = fed(f, slicer, at, index, at_set)
        if more is None:
            return None
        made |= more
    found = []
    for at in sorted(f.code):
        ins = f.decode(at)
        if (ins is None or ins.id != A.ARM_INS_CMP or ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
                or len(ins.operands) != 2 or ins.operands[0].type != A.ARM_OP_REG or ins.operands[1].type != A.ARM_OP_IMM):
            continue
        branch, next_ = f.decode(at + ins.size), at + ins.size
        if (branch is None or branch.id != A.ARM_INS_B or branch.cc not in BELOW or f.before.get(next_) != {at}
                or straight(f, at_set, at) is None):
            continue        # the branch takes its flags from the cmp, on the index just set
        parts, k = terms(slicer.one(at, ins.operands[0].reg, 0))
        taken, equal = BELOW[branch.cc]
        below = branch.operands[0].imm if taken else next_ + branch.size
        if parts != [index] or below == (next_ + branch.size if taken else branch.operands[0].imm):
            continue
        todo, seen = sorted(after[at_set]) if at_set != entry else [entry], set()      # the ways that do not pass below
        while todo:
            q = todo.pop()
            if q not in seen:
                seen.add(q)
                todo += [t for t in after[q] if (q, t) != (next_, below)]
        line = {x for x in straight(f, at_set, at) if f.decode(x).cc in (A.ARM_CC_AL, A.ARM_CC_INVALID)}
        if not seen & (set(reads) | (made - line)):         # what the line always makes is of the index just set
            found.append(((ins.operands[1].imm & 0xffffffff) + equal, k))
    return min(found) if found else None


def straight(f, first, last):
    """The instructions from first to last if they run in one line: each
    after first, up to last, has only the one before it before it; else
    None."""
    at, line = first, {first}
    while at != last:
        size = f.code.get(at, (0, 0))[0]
        if not size or at > last or f.before.get(at + size) != {at}:
            return None
        at += size
        line.add(at)
    return line


def holds(v, x):
    """Whether the value v is made of x."""
    return v == x or (v.what == "several" and any(holds(y, x) for y in v.a)) or any(
        isinstance(y, Value) and holds(y, x) for y in (v.a, v.b))


def fed(f, slicer, at, index, at_set):
    """The instructions that put a value made of index into a register that
    the instruction at at reads, and those that feed them, as far back as
    at_set; None if it can't be told."""
    out, todo = set(), [at]
    while todo:
        x = todo.pop()
        ins = f.decode(x)
        try:
            regs = ins.regs_access()[0]
        except Exception:
            return None
        for reg in regs:
            if reg in (A.ARM_REG_PC, A.ARM_REG_SP) or not holds(slicer.one(x, reg, 0), index):
                continue
            back, seen = list(f.before.get(x, ())), set()
            while back:
                q = back.pop()
                if q in seen:
                    continue
                seen.add(q)
                i = f.decode(q)
                if i is None:
                    return None
                if ((i.id in (A.ARM_INS_BL, A.ARM_INS_BLX) or q in f.calls) and reg in clobbered(f, q, i)) or writes(i, reg):
                    if q != at_set and q not in out:
                        out.add(q)
                        todo.append(q)
                    if i.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID):
                        continue
                back += f.before.get(q, ())
    return out


def reads(f, slicer, table, image):
    """The instructions of f that load a word of table (tables()) into a
    register."""
    out = []
    for at in sorted(f.code):
        ins = f.decode(at)
        if ins is None or ins.id not in (A.ARM_INS_LDR, A.ARM_INS_LDM, A.ARM_INS_POP):
            continue
        try:
            written = ins.regs_access()[1]
        except Exception:
            written = [op.reg for op in ins.operands if op.type == A.ARM_OP_REG]
        if any(table in tables({slicer.value(at, ins, reg, 0)}, image) for reg in written if reg != A.ARM_REG_SP):
            out.append(at)
    return out


def entries(image, code, bodies, function, found, jumps=None, calls=(), func=None, n=None):
    """The words of each table the values found load from (tables()) whose
    bounds bound() proves, in code nothing writes, at most MOST of each.
    n: the bound symbols/bounds.csv gives, of the one table there is, when
    the code proves none: its first n entries."""
    found = sorted(tables(found, image))
    f = (func if func is not None else Function(image, code, bodies[function], jumps, calls)) if found else None
    slicer = Slicer(image, f, function) if found else None
    out = []
    for index, scale, first in found:
        n_k = bound(f, slicer, function, index, reads(f, slicer, (index, scale, first), image))
        if n_k is None and n is not None and len(found) == 1:
            n_k = n, 0
        if n_k is None or not 0 < n_k[0] <= MOST:
            continue
        n, k = n_k
        at = [(first + scale * ((x - k) & 0xffffffff)) & 0xffffffff for x in range(n)]
        s = [image.segment(a) for a in at]
        if all(x is not None and x.name in FIXED and not x.flags & segments.PF_W and not a & 3
               and image.word(a) is not None for x, a in zip(s, at)):
            out.append([image.word(a) for a in at])
    return out


# kinds and reasons

def index_like(v):
    return v.what in ("shift", "product", "step") or (v.what == "several" and all(index_like(x) or x.what == "const" for x in v.a))


def parts_of(address):
    """(base, index, offset) of an address: what it is made of."""
    terms, offset = [], 0
    todo = [address]
    while todo:
        v = todo.pop()
        if v.what == "sum":
            todo += [v.a, v.b]
        elif v.what == "const":
            offset += v.a
        else:
            terms.append(v)
    index = [t for t in terms if index_like(t)]
    bases = [t for t in terms if not index_like(t)]
    if not index and len(bases) == 2:       # base + register: which is which is open, the second is taken
        index = bases[1:]
        bases = bases[:1]
    if len(bases) > 1 or len(index) > 1:
        return Value("unknown", "an address of many parts"), None, offset & 0xffffffff
    return (bases[0] if bases else None), (index[0] if index else None), offset & 0xffffffff


def shape(v):
    """The kind of one value a target can be."""
    if v.what == "const":
        return "constant"
    if v.what in ("param", "returned", "stack"):
        return {"param": "parameter"}.get(v.what, v.what)
    if v.what == "load":
        base, index, _ = parts_of(v.a)
        if index is not None:
            return "table"
        return "global" if base is None else "field" if base.what != "unknown" else "other"
    if v.what == "several":
        kinds = {shape(x) for x in v.a}
        return kinds.pop() if len(kinds) == 1 else "mixed"
    return "other"


def kind(found):
    """The kind of a computed call, from the values its target can be."""
    if Value("unknown", "in no function") in found:
        return "loose"
    kinds = {shape(v) for v in found}
    return kinds.pop() if len(kinds) == 1 else "mixed"


def number(v, image):
    """The number v is when it is made of constants and of words of code
    nothing writes, else None."""
    if v.what == "const":
        return v.a
    if v.what == "sum" or v.what == "product":
        x, y = number(v.a, image), number(v.b, image)
        if v.what == "product" and 0 in (x, y):
            return 0
        return None if x is None or y is None else (x + y if v.what == "sum" else x * y) & 0xffffffff
    if v.what == "shift":
        x = number(v.a, image)
        return None if x is None else (x << v.b) & 0xffffffff
    if v.what == "load" and v.b == 4:
        at = number(v.a, image)
        s = image.segment(at) if at is not None else None
        if s is not None and s.name in FIXED and not s.flags & segments.PF_W:
            return image.word(at)
    return None


def made_of(parts, image):
    """Where a value that its parts make together begins: a part from
    outside its function (a key of ROOTS) makes it so; else as one of
    them."""
    roots = {root(x, image)[0] for x in parts}
    outside = roots & ROOTS.keys()
    if outside:
        return outside.pop() if len(outside) == 1 else "combined"
    return root(Value("several", frozenset(parts)), image)[0]


def root(v, image):
    """(where a value begins: a key of ROOTS, constant, rom or None if it is
    not known; the fixed address it is loaded from, or None)."""
    if v.what == "const":
        return "constant", None
    if v.what in ("param", "returned", "stack", "sp"):
        return {"param": "parameter", "sp": "stack"}.get(v.what, v.what), None
    if v == Value("unknown", "clobbered by a call"):       # r1 to r3 as the call leaves them
        return "returned", None
    if v == Value("unknown", "a register at the entry"):
        return "caller", None
    if v.what in ("shift", "walk"):
        return root(v.a, image)
    if v.what == "load" and table_at(v.a, image) is not None:      # a table in fixed code, by one index or more
        return "table", table_at(v.a, image)
    if v.what == "load" and parts_of(v.a)[0] == Value("unknown", "an address of many parts"):
        return made_of(terms(v.a)[0], image), None
    if v.what == "sum":
        return made_of(terms(v)[0], image), None
    if v.what == "product":
        parts = [x for x in (v.a, v.b) if x.what != "const"]
        return (made_of(parts, image) if parts and number(v, image) != 0 else "constant"), None
    if v.what == "load":
        base, index, offset = parts_of(v.a)
        address = number(v.a, image)
        if (base is not None and index is not None and not index_like(index)
                and (number(base, image) is None) != (number(index, image) is None)):
            start, other = (base, index) if number(base, image) is not None else (index, base)
            at = (number(start, image) + offset) & 0xffffffff
            if other.what == "load" and table_at(other.a, image) is not None and written(at, image):
                return "global", at         # memory written at run time, at an offset a table's entry gives
            return None, None               # of two registers, one a number of code nothing writes: a start or an offset
        if address is not None:             # an address that code nothing writes makes
            base, index, offset = None, None, address
        elif base is not None and index is not None and number(base, image) is not None:
            base, offset = None, (number(base, image) + offset) & 0xffffffff
        if base is None:
            s = image.segment(offset)
            fixed = s is not None and s.name in FIXED
            if index is None:
                return ("rom" if fixed else "global"), offset
            return ("table" if fixed else "global"), offset
        if index is None and base.what == "load" and table_at(base.a, image) is not None and written(offset, image):
            return "global", offset         # memory written at run time, at an offset a table's entry gives
        return root(base, image) if index is None else (made_of([base, index], image), None)
    if v.what == "several":
        roots = {root(x, image)[0] for x in v.a}
        other = roots - ROOTS.keys()            # a way that is still open
        if other:
            return (other.pop() if len(other) == 1 else None), None
        return (roots.pop() if len(roots) == 1 else "several"), None
    return None, None


def tabled(found, image):
    """Whether one of the values is made of a word of a table in code
    nothing writes, at any depth, and of nothing else from outside that
    code (by_tables()): then the table's entries can give the target."""
    def walk(v):
        if not isinstance(v, Value):
            return False
        if v.what == "several":
            return any(walk(x) for x in v.a)
        if v.what == "load" and table_at(v.a, image) is not None:
            return True
        return walk(v.a) or walk(v.b)
    return any(walk(v) and by_tables(v, image) for v in found)


def by_tables(v, image):
    """Whether v is known once the entries of the tables in code nothing
    writes that it reads are: a number of such code (number()), or made of
    those entries and such numbers. A word read from memory that is
    written at run time, at an address the entries only index (a table in
    memory, not code), or from what a call returned, the stack or a
    parameter, is not: its root is where the target begins."""
    if v.what == "const":
        return True
    if v.what in ("sum", "product"):
        return by_tables(v.a, image) and by_tables(v.b, image)
    if v.what == "shift":
        return by_tables(v.a, image)
    if v.what == "several":
        return all(by_tables(x, image) for x in v.a)
    if v.what != "load":
        return False
    if table_at(v.a, image) is not None:        # an entry: its index is the bound's
        return True
    parts, offset = folded(v.a, image)
    s = image.segment(offset)
    fixed = s is not None and s.name in FIXED and not s.flags & segments.PF_W
    if not parts or all(index_like(x) for x in parts):
        return fixed and not parts      # a fixed address, or a table, in memory that is written: no
    if written(offset, image):
        return False                    # memory that is written, at an offset the parts give
    return all(by_tables(x, image) for x in parts)


def written(address, image):
    """Whether an address is in memory that may be written at run time, as
    root() takes it: a segment not in FIXED, or one that is written, or
    PSRAM or internal SRAM that no segment holds. Any other number is no
    such address: an offset, the flash (also as the bus shows it again) or
    the paged-in code."""
    s = image.segment(address)
    if s is not None:
        return s.name not in FIXED or bool(s.flags & segments.PF_W)
    return any(start <= address < end for start, end in RAM)


def folded(address, image):
    """(the parts of an address that are no number, all the rest added up):
    terms() with the numbers that code nothing writes makes (number())."""
    parts, offset = terms(address)
    rest = []
    for x in parts:
        n = number(x, image)
        if n is None:
            rest.append(x)
        else:
            offset += n
    return rest, offset & 0xffffffff


def table_at(address, image):
    """Where a table in fixed code starts that address indexes, or None."""
    parts, offset = folded(address, image)
    s = image.segment(offset)
    if parts and all(index_like(x) for x in parts) and s is not None and s.name in FIXED:
        return offset
    return None


def describe(v):
    """A value in words, without what the firmware holds."""
    if v.what == "const":
        return "a constant"
    if v.what == "param":
        return f"r{v.a} as the callers pass it"
    if v.what == "returned":
        return "what a call returned"
    if v.what == "stack":
        return "a word from its stack"
    if v.what == "sp":
        return "its stack"
    if v.what == "load":
        base, index, offset = parts_of(v.a)
        where = "an offset from " if offset and base is not None else ""
        of = "memory at a fixed address" if base is None else describe(base)
        return f"the word at {where}{of}" + (f", indexed by {describe(index)}" if index is not None else "")
    if v.what == "shift":
        return f"{describe(v.a)} times {1 << v.b}"
    if v.what == "product":
        return f"{describe(v.a)} times {describe(v.b)}"
    if v.what == "sum":
        return f"{describe(v.a)} plus {describe(v.b)}"
    if v.what == "several":
        words = sorted({describe(x) for x in v.a})
        return words[0] if len(words) == 1 else "one of: " + "; ".join(words)
    if v.what == "step":
        return "a step a loop advances it by"
    if v.what == "walk":
        return f"what a loop reaches from {describe(v.a)}"
    if v.what == "cycle":
        return "unknown (a loop)"
    return f"unknown ({v.a})"


class Call(NamedTuple):
    address: int
    segment: str
    kind: str
    targets: int            # in the project, to the start of a function
    status: str             # targets, reason or open
    reason: str             # a key of ROOTS, or why it is open
    detail: str             # the target in words, or empty
    at: object              # the fixed address it is loaded from, or None


def measure(image, calls, targets, code, bodies, ran=(), jumps=None, memory=(), away=(), hand=None):
    """Each computed call, as a Call. calls: address -> (1 for Thumb,
    function or None); targets: address -> [(target, 1 if a function, 1 for
    Thumb)]; code, bodies: as Function has them; ran: (address, size) of the
    blocks that ran; jumps: as Function has them; memory: (address, size) of
    memory that is not in image; away: the calls that ran only into another
    program; hand: call -> (entries, reason) of symbols/bounds.csv, one of
    them None. A fixed address is in the record only when it lies in one of
    the two. A reason there (one of INDEXES) is the reason of a call that
    would else be open as a table. A line of no computed call, a reason that
    no such call takes, or a bound of a call whose code proves one, that
    isn't of one table, or whose entries aren't all its targets, stops it."""
    ran = gaps.Units({a: b - a for a, b in gaps.merged((a, a + n) for a, n in ran)})
    memory = gaps.Units(dict(memory))
    code_starts = sorted(code)
    call_set = set(calls)
    funcs = {}
    found, applied = [], set()
    for address, (thumb, function) in sorted(calls.items()):
        segment = image.segment(address)
        f = None
        if function is not None:
            f = funcs.get(function)
            if f is None:
                f = funcs[function] = Function(image, code, bodies[function], jumps, call_set, code_starts)
        made = values(image, code, bodies, address, function, jumps, call_set, func=f)
        what = kind(made)
        known = [t for t in targets.get(address, ()) if t[1]]
        if known:
            found.append(Call(address, segment.name if segment else "", what, len(known), "targets", "", "", None))
            n = (hand or {}).get(address, (None, None))[0]
            if (n is not None and len(tables(made, image)) == 1     # no bound in the code, and the line's entries are targets
                    and not entries(image, code, bodies, function, made, jumps, call_set, func=f)):
                words = [w for ws in entries(image, code, bodies, function, made, jumps, call_set, func=f, n=n)
                         for w in ws if w]
                if words and {w & ~1 for w in words} <= {t[0] for t in known}:
                    applied.add(address)
            continue
        if address in away:
            found.append(Call(address, segment.name, what, 0, "reason", "elsewhere", "", None))
            continue
        if ran.at(address) is not None:
            found.append(Call(address, segment.name, what, 0, "open", "ran", "it ran, and the project has no target of it", None))
            continue
        where, at = (root(one_of(made), image) if what != "loose" else ("loose", None))
        if at is not None and image.segment(at) is None and memory.at(at) is None:
            at = None
        detail = describe(one_of(made)) if what != "loose" else ""
        if where != "loose" and tabled(made, image):      # its entries can be read
            where = "table"
        if where in ROOTS:
            found.append(Call(address, segment.name, what, 0, "reason", where, detail, at))
        elif where == "table" and (hand or {}).get(address, (None, None))[1] in INDEXES:
            found.append(Call(address, segment.name, what, 0, "reason", hand[address][1], detail, at))
            applied.add(address)
        else:
            found.append(Call(address, segment.name, what, 0, "open", where or "unknown", detail, at))
    wrong = sorted(set(hand or {}) - applied)
    if wrong:
        raise SystemExit("symbols/bounds.csv: a line that no call takes (a bound of one table the code doesn't "
                         "bound, whose entries are its targets, or a reason of INDEXES for a call left open as a "
                         "table): " + ", ".join(f"0x{a:08x}" for a in wrong))
    return found


def summary(found):
    """What docs/tracks.json holds of them."""
    kinds = collections.defaultdict(collections.Counter)
    for c in found:
        kinds[c.kind][c.segment] += 1
    return dict(kinds={k: dict(sorted(kinds[k].items())) for k in KINDS if k in kinds},
                targets=sum(c.status == "targets" for c in found),
                reasons=dict(sorted(collections.Counter(c.reason for c in found if c.status == "reason").items())),
                open=dict(sorted(collections.Counter(c.reason for c in found if c.status == "open").items())))


HEADER = "address", "segment", "kind", "status", "targets", "reason", "detail", "at"


def render(found):
    """docs/computed-calls.csv: one line for each computed call. Addresses,
    kinds and words only: nothing that the firmware holds."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(HEADER)
    for c in found:
        writer.writerow([f"0x{c.address:08x}", c.segment, c.kind, c.status, c.targets, c.reason, c.detail,
                         "" if c.at is None else f"0x{c.at:08x}"])
    return out.getvalue()


def check(text):
    """The rows of docs/computed-calls.csv with neither targets nor a reason."""
    return [row for row in csv.DictReader(io.StringIO(text))
            if not (row["status"] == "targets" and int(row["targets"]) > 0)
            and not (row["status"] == "reason" and row["reason"] in ROOTS)]


def main():
    p = argparse.ArgumentParser(description="Check that every computed call has targets or a reason.")
    p.add_argument("command", choices=["check"])
    p.add_argument("file", nargs="?", type=Path, default=Path(__file__).resolve().parent.parent / "docs" / "computed-calls.csv")
    args = p.parse_args()
    text = args.file.read_text()
    left = check(text)
    for row in left:
        print(row["address"], row["segment"], row["kind"], row["status"], row["reason"])
    print(f"{len(text.splitlines()) - 1} computed calls, {len(left)} with neither targets nor a reason")
    sys.exit(1 if left else 0)


if __name__ == "__main__":
    main()
