"""Every place in the firmware's code that reads or writes the memory shared
with the DSP, for tools/mailbox.py.

A pointer into that memory begins as a number in the code, or as a word that
the firmware keeps (0x042fc3e8, 0x042f9e94). Finder looks for the functions
that hold one, runs each of them on what is known of its registers and its
stack, along every way through it, and goes on where a pointer goes: into the
functions it is given to, back to the callers of one that returns it, and to
those that read it from where another put it.

A value is (number, whether something unknown was added to it, the arguments of
the function that it was made of, a bit for each), so an entry of a ring is
(where the ring starts, True, 0). Two ways that meet with different pointers go
on with the lower one and True.
"""
import bisect
import collections
import struct
from typing import NamedTuple

import driver_ids
import faults
import tracks

SHARED = 0x30000000, 0x30002000         # 0x04009b08 clears so much of it
WINDOW = 0x40019000, 0x4001b000         # the DSP's own memory, while bit 19 of 0x8b0001a0 opens it (0x04067550)
STACK = 0xe0000000                      # where a function's stack pointer begins, for us
RAM = 0x042f8b08, 0x04400000
PLACES = SHARED, WINDOW, RAM, (STACK - 0x10000, STACK + 0x10000)
ANY = 0, True, 0
NEAR = 0x1000                           # how far from its literal a function reaches a kept word
# what no register shows, as it comes by a structure of another task's: the loads that give a pointer
HANDED = {0x04067496: 0, 0x040674e8: 0, 0x04067526: 1, 0x04067532: 2}       # instruction -> register: WINDOW
# and calls by a function that was kept: who keeps it is 0x081fe772
KEPT_CALLS = {0x0405118a: 0x081fe26c | 1, 0x040511a8: 0x081fe244 | 1}
LIMIT = 200000                          # instructions looked at for one function, at most
SP, LR, PC = 13, 14, 15
SEGMENTS = "ps", "kern", "kern_data", "user", "iram0"


class Access(NamedTuple):
    """One instruction that reads or writes the memory, or a call that is
    given a pointer into it."""
    at: int             # the instruction
    how: str            # "R", "W" or "call"
    place: int          # the address
    loose: bool         # whether something unknown is added to it
    size: int           # bytes; 0 for a call
    value: object       # what is written; for a call (what it calls, which argument, r0 to r3)
    via: int            # the arguments of its function that the pointer came by, a bit for each
    given: tuple        # the pointers the function was given: ((argument, value), ...)


def inside(address, areas=(SHARED, WINDOW)):
    return any(first <= address < end for first, end in areas)


def number(n):
    return n, False, 0


def plus(a, b):
    return a[0] + b[0] & 0xffffffff, a[1] or b[1], a[2] | b[2]


def minus(a, b):
    return a[0] - b[0] & 0xffffffff, a[1] or b[1], a[2] | b[2]


def meet(a, b):
    """What a register holds where two ways meet."""
    if a == b:
        return a
    if any(first <= a[0] < end and first <= b[0] < end for first, end in PLACES):
        return min(a[0], b[0]), a[1] or b[1] or a[0] != b[0], a[2] | b[2]
    for x in (a, b):
        if inside(x[0]):
            return x[0], True, x[2]
    return ANY


def shift(v, n):
    return v[0] << n & 0xffffffff, v[1], v[2]


class State:
    """The registers, and the words that a function keeps on its stack."""
    __slots__ = "regs", "stack"

    def __init__(self, regs, stack):
        self.regs, self.stack = regs, stack

    def copy(self):
        return State(list(self.regs), dict(self.stack))

    def join(self, other):
        """Whether joining other changed this one."""
        changed = False
        for i, (a, b) in enumerate(zip(self.regs, other.regs)):
            m = meet(a, b)
            if m != a:
                self.regs[i], changed = m, True
        for at, b in other.stack.items():
            a = self.stack.get(at)
            m = b if a is None and inside(b[0]) else ANY if a is None else meet(a, b)
            if a != m and not (a is None and m == ANY):
                self.stack[at], changed = m, True
        for at in self.stack.keys() - other.stack.keys():
            a = self.stack[at]
            if not a[1] and not inside(a[0]):
                self.stack[at], changed = ANY, True
        return changed


class Run:
    """One function, with what is known of its arguments."""

    def __init__(self, finder, start, thumb, given):
        self.finder, self.code, self.start, self.thumb, self.given = finder, finder.code, start, thumb, given
        self.found, self.result, self.seen = {}, None, 0
        regs = [ANY] * 16
        regs[SP] = number(STACK)
        stack = {}
        for where, value in given:
            value = *value, 1 << where
            if where < 4:
                regs[where] = value
            else:
                stack[STACK + 4 * (where - 4)] = value
        self.states = {start: State(regs, stack)}
        self.go()

    def go(self):
        work = [self.start]
        while work and self.seen < LIMIT:
            pc = work.pop()
            state = self.states[pc].copy()
            while True:
                self.seen += 1
                after = (self.thumb_step if self.thumb else self.arm_step)(pc, state)
                if pc in HANDED:
                    state.regs[HANDED[pc]] = WINDOW[0], True, 0
                if len(after) == 1 and after[0] not in self.states and self.seen < LIMIT:
                    pc = after[0]
                    self.states[pc] = state.copy()
                    continue
                for to in after:
                    old = self.states.get(to)
                    if old is None:
                        self.states[to] = state.copy()
                        work.append(to)
                    elif old.join(state):
                        work.append(to)
                break

    # memory

    def note(self, at, how, address, size, value=None):
        self.found[at, how, address] = Access(at, how, address[0], address[1], size, value, address[2], self.given)

    def read(self, pc, state, address, size, signed=False):
        """What a load gives."""
        at, loose, via = address
        if inside(at):
            self.note(pc, "R", address, size)
            return ANY
        if STACK - 0x10000 <= at < STACK + 0x10000:
            return state.stack.get(at, ANY) if not loose else ANY
        if size == 4:
            self.finder.readers[address[:2]].add(self.key)
            kept = self.finder.keeps.get(address[:2])
            if kept is not None:
                return *kept, 0
        if not loose and not RAM[0] <= at < RAM[1] and size == 4:
            word = self.code.read(at, size)
            if len(word) == size:
                return number(int.from_bytes(word, "little"))
        return ANY

    def write(self, pc, state, address, size, value):
        at, loose, via = address
        if inside(at):
            self.note(pc, "W", address, size, value)
        if STACK - 0x10000 <= at < STACK + 0x10000:
            if not loose:
                state.stack[at] = value
        elif inside(value[0]) and size == 4 and not inside(at):
            self.finder.keep(address[:2], value[:2], pc)

    @property
    def key(self):
        return self.start | self.thumb, self.given

    def call(self, pc, state, target):
        """A call of target, None if a register says which: the arguments it
        gets, and what it leaves."""
        arguments = [(n, state.regs[n]) for n in range(4)]
        sp = state.regs[SP]
        if not sp[1]:
            arguments += [(4 + n, state.stack.get(sp[0] + 4 * n, ANY)) for n in range(4)]
        given = tuple((n, v[:2]) for n, v in arguments if inside(v[0]))
        shown = tuple(state.regs[:4])
        for n, v in arguments:
            if inside(v[0]):
                self.found[pc, n, v] = Access(pc, "call", v[0], v[1], 0, (target, n, shown), v[2], self.given)
        words = {n: state.stack.get(v[0]) for n, v in arguments if STACK - 0x10000 <= v[0] < STACK + 0x10000 and not v[1]}
        self.finder.called[pc, target].add((shown, words.get(0)))
        result = self.finder.result(target, given, self.key) if target is not None else ANY
        state.regs[:4] = [result, ANY, ANY, ANY]
        state.regs[12] = state.regs[LR] = ANY

    def ends(self, state):
        value = state.regs[0]
        self.result = value if self.result is None else meet(self.result, value)

    # Thumb

    def thumb_step(self, pc, state):
        """Runs an instruction: where it goes on."""
        c, regs = self.code.number(pc, 2), state.regs
        if c >> 12 == 0b1101:
            if c >> 8 & 15 >= 14:
                return []
            return [pc + 2, pc + 4 + 2 * ((c & 0xff) - ((c & 0x80) << 1))]
        if c >> 11 == 0b11100:
            return self.jump(pc, state, pc + 4 + 2 * ((c & 0x7ff) - ((c & 0x400) << 1)))
        if c >> 11 == 0b11110:
            called = self.code.call_before(pc + 5)
            if not called:
                return []
            if called[1] == tracks.SWITCH8:
                regs[3] = regs[12] = regs[LR] = ANY
                return [pc + 4 + 2 * n for n in self.code.read(pc + 5, self.code.number(pc + 4, 1) + 1)]
            self.call(pc, state, called[1])
            return [] if called[1] & ~1 in self.finder.noreturn else [pc + 4]
        if c >> 7 == 0b010001111:
            v = regs[c >> 3 & 15]
            self.call(pc, state, KEPT_CALLS.get(pc) or (
                self.code.follow(v[0]) if not v[1] and self.code.read(v[0] & ~1, 2) else None))
            return [pc + 2]
        if c >> 7 == 0b010001110 or c >> 8 == 0b10111101:           # bx, pop {pc}
            self.ends(state)
            return []
        d, s, m = c & 7, c >> 3 & 7, c >> 6 & 7
        if c >> 13 == 0:
            kind, n = c >> 11 & 3, c >> 6 & 31
            if kind == 0:
                regs[d] = shift(regs[s], n)
            elif kind == 3:
                b = number(m) if c >> 10 & 1 else regs[m]
                regs[d] = (minus if c >> 9 & 1 else plus)(regs[s], b)
            else:
                a = regs[s]
                regs[d] = number(a[0] >> n) if not a[1] and kind == 1 and n else ANY
        elif c >> 13 == 1:
            d, n = c >> 8 & 7, number(c & 0xff)
            kind = c >> 11 & 3
            if kind != 1:
                regs[d] = n if kind == 0 else (plus if kind == 2 else minus)(regs[d], n)
        elif c >> 10 == 0b010000:
            self.logic(regs, c >> 6 & 15, d, s)
        elif c >> 10 == 0b010001:
            kind, d, s = c >> 8 & 3, c & 7 | c >> 4 & 8, c >> 3 & 15
            if kind != 1:
                b = number(pc + 4) if s == PC else regs[s]
                value = b if kind == 2 else plus(regs[d], b)
                if d == PC:
                    return self.table(pc, state) if kind == 0 else []
                regs[d] = value
        elif c >> 11 == 0b01001:
            regs[c >> 8 & 7] = self.read(pc, state, number((pc + 4 & ~3) + 4 * (c & 0xff)), 4)
        elif c >> 12 == 0b0101:
            kind, address = c >> 9 & 7, plus(regs[s], regs[m])
            size = (4, 2, 1, 1, 4, 2, 1, 2)[kind]
            if kind < 3:
                self.write(pc, state, address, size, regs[d])
            else:
                regs[d] = self.read(pc, state, address, size)
        elif c >> 13 == 0b011 or c >> 12 == 0b1000:
            size = 2 if c >> 12 == 8 else 1 if c >> 12 & 1 else 4
            address = plus(regs[s], number((c >> 6 & 31) * size))
            if c >> 11 & 1:
                regs[d] = self.read(pc, state, address, size)
            else:
                self.write(pc, state, address, size, regs[d])
        elif c >> 12 == 0b1001:
            address = plus(regs[SP], number(4 * (c & 0xff)))
            if c >> 11 & 1:
                regs[c >> 8 & 7] = self.read(pc, state, address, 4)
            else:
                self.write(pc, state, address, 4, regs[c >> 8 & 7])
        elif c >> 12 == 0b1010:
            regs[c >> 8 & 7] = plus(regs[SP] if c >> 11 & 1 else number(pc + 4 & ~3), number(4 * (c & 0xff)))
        elif c >> 8 == 0b10110000:
            regs[SP] = (minus if c & 0x80 else plus)(regs[SP], number(4 * (c & 0x7f)))
        elif c >> 9 == 0b1011010:
            self.store_many(pc, state, SP, [n for n in range(8) if c >> n & 1] + [LR] * (c >> 8 & 1), True, True)
        elif c >> 9 == 0b1011110:
            self.load_many(pc, state, SP, [n for n in range(8) if c >> n & 1], True)
        elif c >> 12 == 0b1100:
            names = [n for n in range(8) if c >> n & 1]
            if c >> 11 & 1:
                self.load_many(pc, state, c >> 8 & 7, names, not c >> (c >> 8 & 7) & 1)
            else:
                self.store_many(pc, state, c >> 8 & 7, names, False, True)
        return [pc + 2]

    @staticmethod
    def logic(regs, kind, d, s):
        a, b = regs[d], regs[s]
        if kind in (8, 10, 11):                                         # tst, cmp, cmn
            return
        known = not a[1] and not b[1]
        if kind == 9:                                                   # rsbs rd, rs, #0
            regs[d] = minus(number(0), b)
        elif kind == 15:                                                # mvns
            regs[d] = number(~b[0] & 0xffffffff) if not b[1] else ANY
        elif kind == 12 and inside(a[0]) | inside(b[0]):                # orrs, to add an offset
            regs[d] = plus(a, b)
        elif known and kind in (0, 1, 2, 12, 13, 14):
            n = b[0] & 31
            regs[d] = number({0: a[0] & b[0], 1: a[0] ^ b[0], 2: a[0] << n & 0xffffffff, 12: a[0] | b[0],
                       13: a[0] * b[0] & 0xffffffff, 14: a[0] & ~b[0]}[kind])
        elif kind == 13:
            x, k = (a, b) if a[1] else (b, a)
            regs[d] = (x[0] * k[0] & 0xffffffff, True, 0) if not k[1] else ANY
        else:
            regs[d] = ANY

    def table(self, pc, state):
        """add pc, rX behind ldrh: the cases of a switch written out in the
        function, as many as the cmp before it says."""
        for at in range(pc - 2, pc - 24, -2):
            c = self.code.number(at, 2)
            if c >> 11 == 0b00101:
                n = (c & 0xff) + 1
                raw = struct.unpack(f"<{n}H", self.code.read(pc + 2, 2 * n))
                return [pc + 4 + 2 * x for x in raw if x < 0x1000]
        return []

    # both

    def jump(self, pc, state, to):
        """A jump: into the function, or a call at its end."""
        if abs(to - self.start) <= faults.MAX_FUNCTION and (to not in self.finder.known or to == self.start):
            return [to]
        target = self.code.follow(to | self.thumb)
        self.call(pc, state, target)
        self.ends(state)
        return []

    def store_many(self, pc, state, base, names, before, back):
        regs = state.regs
        at = minus(regs[base], number(4 * len(names))) if before else regs[base]
        for i, n in enumerate(names):
            self.write(pc, state, plus(at, number(4 * i)), 4, regs[n])
        if back:
            regs[base] = at if before else plus(at, number(4 * len(names)))

    def load_many(self, pc, state, base, names, back):
        regs = state.regs
        at = regs[base]
        for i, n in enumerate(names):
            regs[n] = self.read(pc, state, plus(at, number(4 * i)), 4)
        if back:
            regs[base] = plus(at, number(4 * len(names)))

    # ARM

    def arm_step(self, pc, state):
        c, regs = self.code.number(pc, 4), state.regs
        always, here = c >> 28 == 14, number(pc + 8)
        if c >> 28 == 15 and c >> 25 != 0x7d:
            return [pc + 4]                                             # pld
        if c >> 28 == 15 or c >> 24 & 15 == 11:
            called = self.code.call_before(pc + 4)
            before = state.copy() if not always else None
            self.call(pc, state, called and called[1])
            if before:
                state.join(before)
            return [] if always and called and called[1] and called[1] & ~1 in self.finder.noreturn else [pc + 4]
        if c >> 24 & 15 == 10:
            to = pc + 8 + (((c & 0xffffff) - ((c & 0x800000) << 1)) << 2)
            return self.jump(pc, state, to) if always else [pc + 4, *self.jump(pc, state.copy(), to)]
        if c & 0x0ffffff0 == 0x012fff30:
            self.call(pc, state, None)
            return [pc + 4]
        if c & 0x0ffffff0 == 0x012fff10:
            self.ends(state)
            return [] if always else [pc + 4]
        old = list(regs)
        n, d, m = c >> 16 & 15, c >> 12 & 15, c & 15

        def of(r):
            return here if r == PC else old[r]
        kind = c >> 25 & 7
        written = []
        if kind in (0, 1) and (kind == 1 or c & 0x90 != 0x90):
            what, sets = c >> 21 & 15, c >> 20 & 1
            if kind == 1:
                turn = c >> 7 & 30
                b = number(((c & 0xff) >> turn | (c & 0xff) << 32 - turn) & 0xffffffff)
            elif c >> 4 & 1 or c >> 5 & 3:
                b = ANY
            else:
                b = shift(of(m), c >> 7 & 31)
            if what not in (8, 9, 10, 11):
                a = of(n)
                regs[d] = {4: lambda: plus(a, b), 2: lambda: minus(a, b), 3: lambda: minus(b, a), 13: lambda: b,
                           12: lambda: plus(a, b) if inside(a[0]) or inside(b[0]) else ANY,
                           15: lambda: number(~b[0] & 0xffffffff) if not b[1] else ANY}.get(what, lambda: ANY)()
                written = [d]
            elif not sets:                                              # mrs, msr, smul and so on
                regs[d], written = ANY, [d]
        elif kind == 0 and c & 0x60 == 0:                               # mul, swp
            for r in (n, d):
                regs[r] = ANY
            written = [n]
        elif kind in (0, 2, 3):                                         # one register to or from memory
            if kind == 3 and c >> 4 & 1:
                return [pc + 4]
            if kind == 0:
                size, load = {1: (2, c >> 20 & 1), 2: (1 if c >> 20 & 1 else 8, not c >> 20 & 1 or 1),
                              3: (2 if c >> 20 & 1 else 8, c >> 20 & 1)}[c >> 5 & 3]
                b = number(c >> 4 & 0xf0 | c & 15) if c >> 22 & 1 else of(m)
            else:
                size, load = 1 if c >> 22 & 1 else 4, c >> 20 & 1
                b = number(c & 0xfff) if kind == 2 else shift(of(m), c >> 7 & 31) if not c >> 5 & 3 else ANY
            moved = (plus if c >> 23 & 1 else minus)(of(n), b)
            address = moved if c >> 24 & 1 else of(n)
            if load:
                regs[d], written = self.read(pc, state, address, size), [d]
            else:
                self.write(pc, state, address, size, of(d))
            if not c >> 24 & 1 or c >> 21 & 1:
                regs[n] = moved
        elif kind == 4:
            names = [r for r in range(16) if c >> r & 1]
            up, first = c >> 23 & 1, c >> 24 & 1
            low = of(n) if up else minus(of(n), number(4 * len(names)))
            low = plus(low, number(4)) if up == first else low
            for i, r in enumerate(names):
                address = plus(low, number(4 * i))
                if c >> 20 & 1:
                    regs[r] = self.read(pc, state, address, 4)
                    written.append(r)
                else:
                    self.write(pc, state, address, 4, of(r))
            if c >> 21 & 1:
                regs[n] = (plus if up else minus)(of(n), number(4 * len(names)))
        if PC in written:
            if kind == 1 or kind == 0:
                self.ends(state)
            else:
                self.ends(state)
            return [] if always else [pc + 4]
        if not always:
            for r in range(16):
                regs[r] = meet(regs[r], old[r])
        return [pc + 4]


class Finder:
    """All of it, for the parts of the firmware (tools/segments.py)."""

    def __init__(self, parts, rows, noreturn=()):
        self.parts, self.noreturn = parts, set(noreturn)
        self.code = faults.Code(self.bytes_at)
        functions = driver_ids.Functions(self.code, rows)
        self.rows, self.starts, self.known = functions.rows, functions.starts, set(functions.starts)
        self.ends = {}      # segment -> where its code ends; behind it lies data
        for part in parts:
            inside_it = [a for a in self.starts if part.address <= a < part.address + len(part.data)]
            if inside_it:
                self.ends[part.name] = min(inside_it[-1] + faults.MAX_FUNCTION, part.address + len(part.data))
        self.keeps, self.readers = {}, collections.defaultdict(set)
        self.kept_at = collections.defaultdict(set)     # word -> where the code puts a pointer there
        self.called = collections.defaultdict(set)      # (call, target) -> {(r0 to r3, the word r0 points at)}
        self.contexts = collections.defaultdict(set)    # function -> {what it is given}
        self.runs, self.waits, self.work = {}, collections.defaultdict(set), []
        self.literals, self.built, self.calls = collections.defaultdict(set), set(), collections.defaultdict(set)
        self.index()

    def bytes_at(self, address, size):
        for part in self.parts:
            if part.address <= address < part.address + len(part.data):
                return part.data[address - part.address:][:size]
        return b""

    def is_code(self, address):
        return any(p.name in SEGMENTS and p.address <= address < self.ends[p.name] for p in self.parts)

    def index(self):
        """What the code loads as a literal or makes of a small number, and
        what it calls, each with where."""
        for part in self.parts:
            if part.name == "kern_data2":
                for at in range(0, len(part.data) - 3, 4):
                    word = struct.unpack_from("<I", part.data, at)[0]
                    if inside(word):
                        self.keeps[part.address + at, False] = word, False
            if part.name not in SEGMENTS:
                continue
            halves = struct.unpack(f"<{len(part.data) // 2}H", part.data[:len(part.data) & ~1])
            for i, c in enumerate(halves):
                pc = part.address + 2 * i
                if c >> 11 == 0b01001:
                    self.literals[self.code.number((pc + 4 & ~3) + 4 * (c & 0xff), 4)].add(pc | 1)
                elif c >> 11 == 0b00100:                                # movs, and lsls of it soon after
                    r, n = c >> 8 & 7, c & 0xff
                    for later in halves[i + 1:i + 40]:
                        if later >> 11 == 0 and later >> 3 & 7 == r and inside(n << (later >> 6 & 31)):
                            self.built.add(pc | 1)
                elif c >> 11 == 0b11110 and i + 1 < len(halves) and halves[i + 1] & 0xe800 == 0xe800:
                    called = self.code.call_before(pc + 5)
                    if called and called[1]:
                        self.calls[called[1] & ~1].add(pc | 1)
                elif c >> 11 == 0b11100:                                # a jump at a function's end
                    self.calls[pc + 4 + 2 * ((c & 0x7ff) - ((c & 0x400) << 1))].add(pc | 1)
            for i, (c,) in enumerate(struct.iter_unpack("<I", part.data[:len(part.data) & ~3])):
                pc = part.address + 4 * i
                if c & 0x0f7f0000 == 0x051f0000 and c >> 28 != 15:
                    self.literals[self.code.number(pc + 8 + (c & 0xfff if c >> 23 & 1 else -(c & 0xfff)), 4)].add(pc)
                elif c >> 21 & 0x7f == 0x1d and c >> 28 != 15:
                    turn = c >> 7 & 30
                    if inside(((c & 0xff) >> turn | (c & 0xff) << 32 - turn) & 0xffffffff):
                        self.built.add(pc)
                elif c >> 25 == 0x7d or c >> 24 & 15 == 11 and c >> 28 != 15:
                    called = self.code.call_before(pc + 4)
                    if called and called[1]:
                        self.calls[called[1] & ~1].add(pc)
        self.sorted = sorted(self.literals)

    def owner(self, place):
        """(start, 1 for Thumb) of the function a place is in, and its row."""
        found = self.code.prologue(place)
        start = found[0] & ~1 if found else place & ~1
        before = bisect.bisect_right(self.starts, start) - 1
        known = self.starts[before] if before >= 0 else -1
        if start not in self.calls and start - known <= (driver_ids.LATE_PUSH if found else faults.MAX_FUNCTION):
            start = known
        row = self.rows.get(start)
        return start, row.kind == "thumb" if row else bool(place & 1), row

    def holders(self, at):
        """The functions of the ledger that a place is in: the one it is after,
        or, if that has no row, those whose way comes by."""
        start, _, row = self.owner(at | 1)
        return {start} if row else {key[0] & ~1 for key, run in self.runs.items()
                                    if at in run.states and key[0] & ~1 in self.rows} or {start}

    def want(self, places):
        """Has the functions run that these places are in."""
        for place in filter(self.is_code, places):
            start, thumb, row = self.owner(place)
            if row or self.code.prologue(place):        # else it is Thumb code or data that looks like ARM code
                self.ask(start, int(thumb), ())
            before = bisect.bisect_right(self.starts, start) - 1
            if not row and before >= 0 and start - self.starts[before] <= faults.MAX_FUNCTION:
                known = self.starts[before]             # the push that owner() found can be one inside of it
                self.ask(known, int(self.rows[known].kind == "thumb"), ())

    def ask(self, start, thumb, given):
        key = start | thumb, given
        if key not in self.runs:
            self.runs[key] = None
            self.work.append(key)
        return key

    def result(self, target, given, caller):
        """What a function returns if that is a pointer. One that gets no
        pointer runs only when something else asks for it."""
        if not self.is_code(target):
            return ANY
        key = self.ask(target & ~1, target & 1, given) if given else (target, given)
        self.contexts[target].add(given)
        self.waits[key].add(caller)
        run = self.runs.get(key)
        value = run.result if run else None
        return (*value[:2], 0) if value and inside(value[0]) else ANY

    def keep(self, address, value, pc):
        """A pointer is put into a word of memory."""
        self.kept_at[address].add(pc)
        old = self.keeps.get(address)
        new = value if old is None else meet((*old, 0), (*value, 0))[:2]
        if new != old and RAM[0] <= address[0] < RAM[1]:
            self.keeps[address] = new
            self.readers_of(address)
            self.work += self.readers[address]

    def readers_of(self, address):
        """Has the functions run that hold a literal near a kept word."""
        first = bisect.bisect_left(self.sorted, address[0] - NEAR)
        last = bisect.bisect_right(self.sorted, address[0])
        for literal in self.sorted[first:last]:
            self.want(self.literals[literal])

    def find(self):
        """{(instruction, how, place)} of every access: [Access]"""
        self.want(self.built)
        self.want(place | 1 for place in HANDED)
        for literal in self.sorted:
            if inside(literal):
                self.want(self.literals[literal])
        for address in list(self.keeps):
            self.readers_of(address)
        while self.work:
            key = self.work.pop()
            before = self.runs.get(key)
            run = Run(self, key[0] & ~1, key[0] & 1, key[1])
            self.runs[key] = run
            old = before.result if before else None
            if run.result != old and run.result and inside(run.result[0]):
                self.work += self.waits[key]
                if not key[1]:                      # and those that nothing has asked for yet
                    self.want(self.calls[key[0] & ~1])
        found = [a for run in self.runs.values() for a in run.found.values()]
        used = {(key, n) for key, run in self.runs.items() for a in run.found.values()
                if a.how != "call" for n in range(8) if a.via >> n & 1}
        while True:         # what a function hands on to one that uses it, it uses too
            more = {(key, n) for key, run in self.runs.items() for a in run.found.values()
                    if a.how == "call" and self.uses(a, used) for n in range(8) if a.via >> n & 1} - used
            if not more:
                break
            used |= more
        return sorted((a for a in found if a.how != "call" or self.uses(a, used)),
                      key=lambda a: (a.at, a.how, a.place, a.loose, a.given))

    def uses(self, access, used):
        """Whether what a call hands over is used there."""
        target, n, _ = access.value
        return target is not None and any(
            ((target, given), n) in used for given in self.contexts[target]
            if (n, (access.place, access.loose)) in given)

    def unknown(self):
        """The calls that may hand a pointer to a function that a register names."""
        return sorted({a.at for run in self.runs.values() for a in run.found.values()
                       if a.how == "call" and a.value[0] is None})
