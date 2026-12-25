"""Follows Thumb code of the main program along its paths, without running the
phone, to see which functions it calls with what: tools/interface.py asks it
what a window does with a menu's item.

Values are numbers where the code says them, and None where it doesn't. A
branch on something unknown is followed both ways, so what comes out is what
the code may do (inferred), not what it does in one state of the phone. A
number marked as Chosen keeps the mark through sums and copies, and the first
compare or switch on it is where the code tells the choices apart.
"""
import struct
from typing import NamedTuple

SWITCH8 = 0x040c3310                # the switch helper: the case in r3, its table behind the call
STACK = 0x70000000                  # where the stack of a followed call begins; no memory of the phone is there
STEPS = 20000                       # instructions of one function, on all its paths together
ROUNDS = 4                          # of a loop with what the code says; from then on what changes in it is unknown
VENEER = 0xe51ff004                 # ldr pc, [pc, #-4]
MASK = 0xffffffff
UNKNOWN = None, None               # the flags: the two values compared, and the first one's register if a cmp set them


class Chosen(int):
    """A number that comes from the choice."""


class Call(NamedTuple):
    site: int
    target: int
    args: tuple         # r0 to r3, None where unknown
    function: int       # that makes the call
    after: bool         # the code has told the choice apart before


class Found(NamedTuple):
    calls: tuple        # Call, in the order they were first met
    returned: tuple     # the values of r0 it may return, None for an unknown one
    told: tuple         # the functions that compare the choice, in that order
    made: tuple         # the watched numbers that the function's own code makes, by a load, a sum or a copy


def signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


class Flow:
    """image: an object with half(address) and word(address), None outside.
    models: function -> model(args, memory), which returns r0 and may write
    memory: a function that isn't followed. follow(call, depth): whether to
    look into a called function too. watch: numbers to look out for."""

    def __init__(self, image, models=None, follow=lambda call, depth: False, steps=STEPS, watch=frozenset()):
        self.image, self.models, self.follow, self.steps = image, models or {}, follow, steps
        self.kept, self.targets, self.watch = {}, {}, watch
        self.ops = image.ops        # address -> the halfword there, of the code that was followed

    def target(self, address):
        """Where a call goes, past veneers: (address, 1 for Thumb)."""
        found = self.targets.get(address)
        if found is None:
            thumb, at = address & 1, address & ~1
            while not thumb and self.image.word(at) == VENEER:
                to = self.image.word(at + 4)
                thumb, at = to & 1, to & ~1
            found = self.targets[address] = at, thumb
        return found

    def run(self, function, args=(), memory=None, depth=0):
        """What the function does with the arguments: Found."""
        args = tuple(args) + (None,) * (4 - len(args))
        key = function, tuple((a, isinstance(a, Chosen)) for a in args), depth if memory is None else None
        if memory is None and key in self.kept:
            return self.kept[key]
        self.kept[key] = Found((), (None,), (), ())      # a function that calls itself
        found = self._run(function & ~1, args, dict(memory or {}), depth)
        if memory is None:
            self.kept[key] = found
        else:
            del self.kept[key]
        return found

    def _run(self, function, args, memory, depth):
        calls, returned, told, seen, steps = {}, {}, {}, set(), 0
        made, ops = {}, self.ops
        loops = {}          # where a jump back goes -> [how often, the registers, the stack]
        regs = [*args, *[None] * 9, STACK - depth * 0x10000, None, None]
        todo = [(function, regs, UNKNOWN, memory, False)]
        while todo:
            pc, regs, flags, memory, after = todo.pop()
            while steps < self.steps:
                steps += 1
                op = ops.get(pc)
                if op is None:
                    op = ops[pc] = self.image.half(pc)
                    if op is None:
                        break
                now = pc
                pc += 2
                top = op >> 11
                if top < 3:                                     # shifts by a number
                    shift, value = op >> 6 & 31, regs[op >> 3 & 7]
                    result = self.shifted(value, top, shift or (32 if top else 0))
                    regs[op & 7] = result
                    flags = result, 0
                elif top == 3:                                  # adds, subs of a register or a small number
                    a, n = regs[op >> 3 & 7], op >> 6 & 7
                    b = n if op >> 10 & 1 else regs[n]
                    regs[op & 7] = self.sum(a, b, op >> 9 & 1)
                    flags = (a, b) if op >> 9 & 1 else (regs[op & 7], 0)
                    if regs[op & 7] in self.watch:
                        made[regs[op & 7]] = 1
                elif top < 8:                                   # movs, cmp, adds, subs of 8 bits
                    r, n = op >> 8 & 7, op & 255
                    if top == 4:
                        regs[r] = n
                        flags = n, 0
                    elif top == 5:
                        flags = regs[r], n, r
                    else:
                        a = regs[r]
                        regs[r] = self.sum(a, n, top == 7)
                        flags = (a, n) if top == 7 else (regs[r], 0)
                        if regs[r] in self.watch:
                            made[regs[r]] = 1
                elif top == 8 and not op >> 10 & 1:             # two low registers
                    flags = self.logic(op >> 6 & 15, op & 7, op >> 3 & 7, regs, flags)
                elif top == 8:                                  # high registers and bx
                    kind, d, s = op >> 8 & 3, op & 7 | op >> 4 & 8, op >> 3 & 15
                    b = (now + 4) & ~1 if s == 15 else regs[s]
                    if kind == 0:
                        regs[d] = self.sum(regs[d], b, 0) if d != 15 else None
                        if d == 15:
                            break
                    elif kind == 1:
                        flags = regs[d], b, d
                    elif kind == 2:
                        if d == 15:
                            returned[regs[0]] = 1
                            break
                        regs[d] = b
                    elif op >> 7 & 1:                           # blx to a register
                        self.call(now, b, regs, memory, depth, function, after, calls, told)
                    else:
                        if s == 14 or b is None:
                            returned[regs[0]] = 1
                        else:
                            self.call(now, b, regs, memory, depth, function, after, calls, told)
                            returned[regs[0]] = 1
                        break
                elif top == 9:
                    value = regs[op >> 8 & 7] = self.image.word((now + 4 & ~3) + (op & 255) * 4)
                    if value in self.watch:
                        made[value] = 1
                elif top < 12:                                  # an offset in a register
                    a = self.sum(regs[op >> 3 & 7], regs[op >> 6 & 7], 0)
                    kind = op >> 9 & 7
                    if kind < 3:
                        self.store(memory, a, regs[op & 7], 4 if kind == 0 else 2 if kind == 1 else 1)
                    else:
                        size = {3: 1, 4: 4, 5: 2, 6: 1, 7: 2}[kind]
                        value = self.load(memory, a, size)
                        regs[op & 7] = signed(value, size * 8) & MASK if kind in (3, 7) and value is not None else value
                elif top < 18:                                  # an offset in the instruction
                    size = {12: 4, 13: 4, 14: 1, 15: 1, 16: 2, 17: 2}[top]
                    a = self.sum(regs[op >> 3 & 7], (op >> 6 & 31) * size, 0)
                    if top & 1:
                        regs[op & 7] = self.load(memory, a, size)
                    else:
                        self.store(memory, a, regs[op & 7], size)
                elif top == 18:
                    self.store(memory, regs[13] + (op & 255) * 4, regs[op >> 8 & 7], 4)
                elif top == 19:
                    regs[op >> 8 & 7] = self.load(memory, regs[13] + (op & 255) * 4, 4)
                elif top == 20:
                    regs[op >> 8 & 7] = (now + 4 & ~3) + (op & 255) * 4
                elif top == 21:
                    regs[op >> 8 & 7] = regs[13] + (op & 255) * 4
                elif top in (22, 23):
                    if op >> 8 == 0xb0:
                        regs[13] += (op & 127) * (-4 if op >> 7 & 1 else 4)
                    elif op >> 9 == 0x5a:                       # push
                        names = [r for r in range(8) if op >> r & 1] + ([14] if op >> 8 & 1 else [])
                        regs[13] -= 4 * len(names)
                        for i, r in enumerate(names):
                            self.store(memory, regs[13] + 4 * i, regs[r], 4)
                    elif op >> 9 == 0x5e:                       # pop
                        for r in range(8):
                            if op >> r & 1:
                                regs[r] = self.load(memory, regs[13], 4)
                                regs[13] += 4
                        if op >> 8 & 1:
                            returned[regs[0]] = 1
                            break
                    else:
                        break
                elif top in (24, 25):                           # several words
                    r = op >> 8 & 7
                    a = regs[r]
                    for i in range(8):
                        if op >> i & 1:
                            if top == 24:
                                self.store(memory, a, regs[i], 4)
                            else:
                                regs[i] = self.load(memory, a, 4)
                            a = self.sum(a, 4, 0)
                    if top == 24 or not op >> r & 1:
                        regs[r] = a
                elif top in (26, 27):
                    cond = op >> 8 & 15
                    if cond > 13:
                        break
                    to = pc + 2 + signed(op & 255, 8) * 2
                    taken = self.holds(cond, flags)
                    if any(isinstance(v, Chosen) for v in flags[:2]):
                        after = True
                        told.setdefault(function, 1)
                    if taken is None:
                        if to < now:
                            self.widen(loops, to, regs, memory)
                        other = list(regs)
                        if cond == 0 and len(flags) == 3 and flags[0] is None:
                            other[flags[2]] = flags[1]
                        key = to, tuple(other), after, frozenset(memory.items())
                        if key not in seen:
                            seen.add(key)
                            todo.append((to, other, flags, dict(memory), after))
                        if cond == 1 and len(flags) == 3 and flags[0] is None:
                            regs[flags[2]] = flags[1]
                    elif taken:
                        if to < now:
                            self.widen(loops, to, regs, memory)
                            key = to, tuple(regs), after, frozenset(memory.items())
                            if key in seen:
                                break
                            seen.add(key)
                        pc = to
                elif top == 28:
                    pc = now + 4 + signed(op & 0x7ff, 11) * 2
                    if pc < now:
                        self.widen(loops, pc, regs, memory)
                    key = pc, tuple(regs), after, frozenset(memory.items())
                    if key in seen:
                        break
                    seen.add(key)
                elif top == 30:
                    low = self.image.half(pc)
                    if low is None or low >> 11 not in (29, 31):
                        break
                    pc += 2
                    to = pc + (signed(op & 0x7ff, 11) << 12) + ((low & 0x7ff) << 1) & MASK
                    to = to & ~3 if low >> 11 == 29 else to | 1
                    if self.target(to)[0] == SWITCH8:
                        pc, cases = self.switch(pc, regs[3])
                        if isinstance(regs[3], Chosen):
                            after = True
                            told.setdefault(function, 1)
                        for case in cases:
                            key = case, tuple(regs), after, frozenset(memory.items())
                            if key not in seen:
                                seen.add(key)
                                todo.append((case, list(regs), flags, dict(memory), after))
                        if pc is None:
                            break
                        continue
                    if not self.call(now, to, regs, memory, depth, function, after, calls, told):
                        break
                    flags = UNKNOWN
                else:
                    break
        if steps >= self.steps:         # not all of its paths
            returned[None] = 1
        return Found(tuple(calls), tuple(returned), tuple(told), tuple(made))

    @staticmethod
    def widen(loops, to, regs, memory):
        """After some rounds of a loop, what differs between them is unknown."""
        kept = loops.get(to)
        if kept is None:
            loops[to] = [1, list(regs), dict(memory)]
            return
        kept[0] += 1
        if kept[0] > ROUNDS:
            for r in range(13):
                if regs[r] != kept[1][r]:
                    regs[r] = kept[1][r] = None
            for at in [at for at, value in memory.items() if kept[2].get(at) != value]:
                del memory[at]
                kept[2].pop(at, None)

    def switch(self, at, index):
        """(where it goes on, or None, and the cases if the index is unknown)"""
        count, = self.image.read(at, 1)
        steps = self.image.read(at + 1, count + 1)
        if index is not None:
            return at + 2 * steps[min(index, count)], ()
        return None, sorted({at + 2 * step for step in steps})

    def call(self, site, to, regs, memory, depth, function, after, calls, told):
        """Notes a call and does to the registers what one does; False if it never returns."""
        result = None
        goes_on = True
        if to is not None:
            target, thumb = self.target(to)
            call = Call(site, target, tuple(regs[:4]), function, after)
            calls.setdefault(call)
            model = self.models.get(target)
            if model:
                result = model(regs, memory)
                goes_on = result is not NotImplemented
            else:
                if thumb and self.follow(call, depth):
                    found = self.run(target, regs[:4], None if not self.points(regs) else memory, depth + 1)
                    for inner in found.calls:
                        calls.setdefault(inner._replace(after=inner.after or after))
                    for f in found.told:
                        told.setdefault(f, 1)
                    if len(found.returned) == 1:
                        result = found.returned[0]
                self.forget(regs, memory)
        regs[0:4] = [result, None, None, None]
        regs[12] = None
        return goes_on

    @staticmethod
    def points(regs):
        return any(r is not None and STACK - 0x100000 < r <= STACK for r in regs[:4])

    @staticmethod
    def forget(regs, memory):
        """The four words at each place of the stack that a call was given may be others."""
        for r in regs[:4]:
            if r is not None and STACK - 0x100000 < r <= STACK:
                for i in range(16):
                    memory.pop(r + i, None)

    @staticmethod
    def store(memory, at, value, size):
        """Kept only for the stack, by the place's first byte, with its size."""
        if at is None or not STACK - 0x100000 < at <= STACK:
            return
        for i in range(1, 4):
            memory.pop(at + i if i < size else None, None)
        if value is None:
            memory.pop(at, None)
        else:
            memory[at] = size, value

    def load(self, memory, at, size):
        if at is None:
            return None
        if STACK - 0x100000 < at <= STACK:
            kept = memory.get(at)
            if not kept or kept[0] < size:
                return None
            value = kept[1]
            if size == 4 or value < 1 << 8 * size:
                return value
            return value & (1 << 8 * size) - 1
        if size == 4:
            return None if at & 3 else self.image.word(at)
        half = self.image.half(at & ~1)
        return half if half is None or size == 2 else half >> 8 * (at & 1) & 255

    @staticmethod
    def sum(a, b, minus):
        if a is None or b is None:
            return None
        value = (a - b if minus else a + b) & MASK
        return Chosen(value) if isinstance(a, Chosen) or isinstance(b, Chosen) else value

    @staticmethod
    def shifted(value, kind, by):
        if value is None:
            return None
        if kind == 0:
            result = value << by & MASK
        elif kind == 1:
            result = value >> by
        else:
            result = signed(value, 32) >> by & MASK
        return Chosen(result) if isinstance(value, Chosen) else result

    def logic(self, kind, d, s, regs, flags):
        a, b = regs[d], regs[s]
        if kind == 10:
            return a, b, d
        if kind in (8, 11):                     # tst, cmn
            return (a & b if a is not None and b is not None and kind == 8 else None), 0
        result = None
        if kind == 1 and d == s:
            result = 0
        elif b is not None and kind == 9:
            result = -b & MASK
        elif b is not None and kind == 15:
            result = ~b & MASK
        elif a is not None and b is not None:
            if kind in (2, 3, 4):
                result = self.shifted(a, kind - 2, min(b & 255, 32))
            elif kind in (0, 1, 12, 13, 14):
                result = {0: a & b, 1: a ^ b, 12: a | b, 13: a * b & MASK, 14: a & ~b & MASK}[kind]
            if result is not None and (isinstance(a, Chosen) or isinstance(b, Chosen)):
                result = Chosen(result)
        regs[d] = result
        return result, 0

    @staticmethod
    def holds(cond, flags):
        """Whether a condition holds after a compare of two values; None if unknown."""
        if flags[0] is None or flags[1] is None:
            return None
        a, b = flags[0], flags[1]
        x, y = signed(a, 32), signed(b, 32)
        return {0: a == b, 1: a != b, 2: a >= b, 3: a < b, 4: signed(a - b & MASK, 32) < 0,
                5: signed(a - b & MASK, 32) >= 0, 6: False, 7: True, 8: a > b, 9: a <= b,
                10: x >= y, 11: x < y, 12: x > y, 13: x <= y}[cond]


class Memory:
    """The image of some segments: (address, bytes) that nothing writes."""

    def __init__(self, parts):
        self.parts = [(address, address + len(data), data) for address, data in parts]
        self.ops = {}

    def read(self, at, size):
        for start, end, data in self.parts:
            if start <= at and at + size <= end:
                return data[at - start:at - start + size]
        return None

    def half(self, at):
        raw = self.read(at, 2)
        return raw and struct.unpack("<H", raw)[0]

    def word(self, at):
        raw = self.read(at, 4)
        return raw and struct.unpack("<I", raw)[0]
