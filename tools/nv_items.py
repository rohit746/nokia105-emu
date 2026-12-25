#!/usr/bin/env python3
"""Who reads and writes the items of the phone's NV: docs/nv-items.csv, and
whether nvstore.py stores items as the firmware does (docs/FLASH.md, "Saved
state").

usage: .venv/bin/python -I tools/nv_items.py check
           compare the catalogue and nvstore.py with the firmware, your dump and
           runs of the phone (make storage); under a minute
       .venv/bin/python -I tools/nv_items.py write
           put what the firmware's code says into the catalogue's columns
           readers and writers, and what the runs show into seen; the other
           columns are written by hand
       .venv/bin/python -I tools/nv_items.py counts
           how many items have an owner
       .venv/bin/python -I tools/nv_items.py user
           the items that hold what the owner wrote, received or did

The code is searched for the calls of the functions that take an item (TAKES).
The number is mostly a constant right before the call; where it is worked out
or comes from a table, COMPUTED says which items the function can mean, and why.

Your dump holds your messages, contacts, serial number and IMEI: numbers of
items, sizes, counts and yes or no are all that this prints of it.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import csv
import functools
import hashlib
import io
import struct
import sys
import tempfile
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import coverage  # noqa: E402
import driver_ids  # noqa: E402
import emu  # noqa: E402
import faults  # noqa: E402
import ledger  # noqa: E402
import nvstore  # noqa: E402
import options  # noqa: E402
import regress  # noqa: E402
import savedphone  # noqa: E402
import segments  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

READ, WRITE = "readers", "writers"
ITEM, CODE, RANGE = "item", "code", "range"

# An app's items have codes: the app's group in the high halfword, and which of its items. The
# groups follow each other from item 700 on, each as long as the app says at the start, with a
# table of the items' sizes, or of those that this function writes (user 0x08000b0a).
FIRST_APP_ITEM, GROUP_REGISTER, GROUPS = 700, 0x08000b0a, 0x40

# a function that takes an item -> what it does and how it is told which: in r0, by its number or
# its code, by the first and the last in r0 and r1, or none: always the one that is here
TAKES = {
    0x0400d9b6: (READ, ITEM), 0x0400d8e0: (READ, ITEM), 0x0400d808: (READ, ITEM), 0x04032882: (READ, ITEM),
    0x04033934: (READ, ITEM), 0x04033884: (READ, ITEM), 0x04033898: (READ, ITEM),
    0x0400d8d4: (READ, 1), 0x0400d8d8: (READ, 2), 0x0400d8d0: (READ, 3), 0x0400d8dc: (READ, 4),
    0x0400da46: (WRITE, ITEM), 0x040325c8: (WRITE, ITEM), 0x040326ee: (WRITE, ITEM), 0x04032694: (WRITE, ITEM),
    0x040339a2: (WRITE, ITEM), 0x04033a04: (WRITE, ITEM), 0x04033a2c: (WRITE, ITEM), 0x0400db64: (WRITE, RANGE),
    0x0807d7f0: (READ, ITEM), 0x0807d810: (WRITE, ITEM), 0x08037276: (READ, ITEM),
    0x08000b32: (READ, CODE), 0x08000bc2: (WRITE, CODE)}

# functions whose items are any: they pass on a number from outside, or go through all
ANY = {0x040034a6: "a diagnostic packet names the item", 0x0823011a: "the AT command +SNVM names the item, from 600 on",
       0x0400d5b6: "the cache writes out what waits", 0x0400d972: "for nv_item_read", 0x0400ddae: "copies the fixed NV",
       0x040328d0: "T_EFS does what a request says"}
RESET = 0x0818fe18      # restoring the factory settings deletes 0xf5 to 0x176 and every app's items

EACH_SIM = "the first for SIM 1, the second for SIM 2"
IDENTITY = (5, 0x179)
PROFILES, ALARMS, RADIO, GAMES = (0xd9d, 0xda1), (0xd32, 0xd47), (0x4ed, 0x514), (0xd4b, 0xd4d)
MESSAGES, LONG_MESSAGES, CONTACTS = (0x2ee, 0x4e1), (0x4e2, 0x4eb), (0x547, 0xd16)
CALLS, FAVOURITES, OLD_NUMBERS = (0x51b, 0x51e), (0x537, 0x546), (0xf5, 0x16c)

# a function with calls whose item is no constant -> the items, as (first, last) or alone, why, and
# those it writes if they are others
COMPUTED = {
    0x000120fa: ([(0x19a, 0x19e)], "counts from 0x19a until 0x19f"),
    0x000119b0: ([(0x19a, 0x19e)], "counts from 0x19a until 0x19f"),
    0x00012568: ([(0x19a, 0x19f)], "0x19a and the last digit of a number that 0x000119b0 makes from the five it reads"),
    0x0402cb14: ([*IDENTITY], "either of two constants"),
    0x0800adec: ([5, 0x179, 0x186, 0x1e4], "the table at 0x08117038"),
    0x0807d832: ([*IDENTITY], EACH_SIM), 0x0807d88a: ([*IDENTITY], EACH_SIM), 0x08043270: ([*IDENTITY], EACH_SIM),
    0x080434dc: ([*IDENTITY], EACH_SIM),
    0x0807ff7e: ([9, 0x17a, 0x1d6, 0x1d7, 0x1ec, 0x1ed], EACH_SIM, [0x1d6, 0x1d7, 0x1ec, 0x1ed]),
    0x081a24ec: ([9, 0x17a], EACH_SIM), 0x081d964c: ([9], "0x0807ff6c for SIM 1"), 0x081f7482: ([9, 0x17a], EACH_SIM),
    0x08080254: ([(0x1d9, 0x1da)], EACH_SIM), 0x0808031a: ([(0x1d9, 0x1da)], EACH_SIM),
    0x08080396: ([0x11, 0x189], EACH_SIM), 0x080803b4: ([0x11, 0x189], EACH_SIM),
    0x080803e0: ([(0x1d6, 0x1d7)], EACH_SIM), 0x08080418: ([(0x1d6, 0x1d7)], EACH_SIM),
    0x08080446: ([(0x1ec, 0x1ed)], EACH_SIM), 0x0808047e: ([(0x1ec, 0x1ed)], EACH_SIM),
    0x08080284: ([(0x2d, 0xf4)], "0x2d and the message's place, of 200"),
    0x0808035c: ([(0x2d, 0xf4)], "0x2d and the message's place, of 200"),
    0x0800c0ba: ([OLD_NUMBERS], "0xf5, 0x159 or 0x163, the SIM's half of 100, 10 or 10, and the place in it"),
    0x0800c2ca: ([OLD_NUMBERS], "as 0x0800c0ba"), 0x0800c636: ([OLD_NUMBERS], "as 0x0800c0ba"),
    0x0800d216: ([(0x182, 0x183)], EACH_SIM), 0x0800d28e: ([(0x182, 0x183)], EACH_SIM),
    0x080efee8: ([(0x1a5, 0x1a8)], "0x1a4 and a number from 1 to 4"),
    0x080eff34: ([(0x1a5, 0x1a8)], "0x1a4 and a number from 1 to 4"),
    0x08036fda: ([MESSAGES], "number 0x18 of group 0x6 and the message's place, of 500"),
    0x0803700e: ([MESSAGES], "number 0x18 of group 0x6 and the message's place, of 500"),
    0x08037044: ([MESSAGES], "from number 0x18 of group 0x6 on"),
    0x0803712e: ([LONG_MESSAGES], "number 0x20c of group 0x6 and the place, up to the group's end"),
    0x08037164: ([LONG_MESSAGES], "number 0x20c of group 0x6 and the place, up to the group's end"),
    0x08037190: ([LONG_MESSAGES], "from number 0x20c of group 0x6 on, below 10"),
    0x080371c8: ([LONG_MESSAGES], "from number 0x20c of group 0x6 on"),
    0x081d5936: ([0x4ec], "the first of group 0x7"), 0x081d66fa: ([0x4ec], "the first of group 0x7"),
    0x081d5c78: ([RADIO], "number 0x1 of group 0x7 and the station's place, of 40"),
    0x081d61c4: ([RADIO], "number 0x1 of group 0x7 and the station's place, of 40"),
    0x08026680: ([CALLS], "number 0x6 of group 0xb and a number below 4"),
    0x08026706: ([CALLS], "number 0x6 of group 0xb and a number below 4"),
    0x08032e60: ([CONTACTS], "number 0x27 of group 0xd and the contact's number, from 1 to 2000"),
    0x08032f4c: ([CONTACTS], "number 0x27 of group 0xd and the contact's number, from 1 to 2000"),
    0x08032ebe: ([FAVOURITES], "number 0x18 of group 0xd and a number below 16"),
    0x08032fe4: ([FAVOURITES], "number 0x18 of group 0xd and a number below 16"),
    0x08033060: ([FAVOURITES], "number 0x18 of group 0xd and a number below 16"),
    0x08050396: ([(0x526, 0x52d)], "number 0x7 of group 0xd and a number below 8"),
    0x08050440: ([(0x526, 0x52d)], "number 0x7 of group 0xd and a number below 8"),
    0x0825c4fc: ([(0x52f, 0x536)], "number 0x10 of group 0xd and a number, up to the items of another size"),
    0x0825c520: ([(0x52f, 0x536)], "number 0x10 of group 0xd and a number, up to the items of another size"),
    **dict.fromkeys([0x08014d08, 0x0801565e, 0x080159ca, 0x08014e4e, 0x080178c6, 0x08017942, 0x08017a12, 0x08017c44,
                     0x08017d8c, 0x08017eae, 0x0801912a], ([ALARMS], "number 0x1 of group 0x12 and the alarm's place, of 22")),
    **dict.fromkeys([0x08053560, 0x080535a8, 0x0805360a, 0x08053732, 0x08053958, 0x080b36e8, 0x080b3728, 0x080b3764,
                     0x080b37a0, 0x080b37e0, 0x08228fd2, 0x0822901c], ([GAMES], "the running game's code, by 0x08053f20")),
    0x08053e76: ([(0xd4a, 0xd4d)], "the whole group of 4"), 0x08053ee0: ([(0xd4a, 0xd4d)], "the whole group of 4"),
    **dict.fromkeys([0x081ad458, 0x081ad58c, 0x081ad6aa, 0x081ad896, 0x081ad912, 0x081adafa, 0x081ae524, 0x081ae5ca,
                     0x081ae664, 0x081ae6b2, 0x081d9476], ([PROFILES], "number 0x49 of group 0x26 and the profile, of 5")),
    0x08042f40: ([0xd2e], "number 0x17 of group 0xf, kept on the stack"),
    # one constant that the search loses, in a register it doesn't follow or on a way it can't tell
    0x0806e510: ([0x1b9], "kept in r9"), 0x081a1d4c: ([0x1f0, 0x1f1], "kept over the switch of the command"),
    0x080b21a0: ([0xd50], "number 0x1 of group 0x24"), 0x081ca3e8: ([0x2ed], "number 0x17 of group 0x6"),
    0x08205304: ([0xd1d], "number 0x6 of group 0xf"),
    # one of several constants, by the way taken
    0x0801848e: ([0xd32], "number 0x1 of group 0x12 and its argument, which is 0"),
    0x0804cbd0: ([(0xd6d, 0xd6e)], "either of two"), 0x08191078: ([(0xd6d, 0xd6e)], "either of two"),
    0x0819200a: ([(0xd59, 0xd5a)], "either of two"), 0x081951a8: ([0xd58, 0xd70], "either of two"),
    0x081d7fc6: ([0xd86, 0xd88], "either of two"), 0x0804b804: ([0x2bf, 0xd6f, 0xd71], "one of three"),
}

COLUMNS = nvstore.Row._fields
REGISTERS = arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3
FREE = "free_numbers"       # the name of the row behind the last app's items
RUNS = "app radio", "app calls", "contacts menu", "messages options", "settings wallpaper"    # beside the scenarios


# the firmware

def expand(items):
    """{item} of items as COMPUTED has them."""
    return {i for x in items for i in (range(x[0], x[1] + 1) if isinstance(x, tuple) else (x,))}


class Firmware:
    def __init__(self, parts, rows):
        def read(address, size):
            for part in parts:
                if part.address <= address < part.address + len(part.data):
                    return part.data[address - part.address:][:size]
            return b""
        self.code, self.problems = faults.Code(read), []
        functions, known, sites = driver_ids.Functions(self.code, rows), {}, collections.defaultdict(list)
        for part in parts:
            if part.name in driver_ids.CODE:
                for at, target in driver_ids.calls(self.code, part.data, part.address, {*TAKES, GROUP_REGISTER}):
                    start = functions.at(at)[0]
                    if start not in known:
                        known[start] = driver_ids.constants(self.code, start, at & 1)
                    sites[target].append((start, at & ~1, known[start].get(at & ~1, (None,) * 3)))
        self.groups = self.read_groups(read, sites.pop(GROUP_REGISTER, []))
        self.users = {READ: collections.defaultdict(set), WRITE: collections.defaultdict(set)}
        self.computed = set()       # the functions of COMPUTED with such a call
        self.coded = set()          # the items used by their code, whose size the app's table says
        for target, found in sites.items():
            for start, at, registers in found:
                self.call(target, start, at, registers)

    def read_groups(self, read, sites):
        """group -> (first item, how many, where the sizes are)"""
        told = {}
        for start, at, (group, sizes, count, *_) in sites:
            if None in (group, sizes, count):
                self.problems.append(f"0x{at:08x} registers a group that isn't constant")
            else:
                told[group] = count, sizes
        groups, first = {}, FIRST_APP_ITEM
        for group in range(GROUPS):
            if group in told:
                groups[group] = first, *told[group]
                first += told[group][0]
        self.end, self.read = first, read
        return groups

    def item_of(self, code):
        """The item an app's code means, or None."""
        first, count, _ = self.groups.get(code >> 16, (0, 0, 0))
        return first + (code & 0xffff) if code & 0xffff < count else None

    def size(self, item):
        """What the app's table says of an item's size, or None if no function goes by it."""
        if item not in self.coded:
            return None
        for first, count, sizes in self.groups.values():
            if first <= item < first + count:
                return struct.unpack("<H", self.read(sizes + 2 * (item - first), 2))[0]
        return None

    def call(self, target, start, at, registers):
        """Note what a call of a function of TAKES says."""
        does, how = TAKES[target]
        value = how if isinstance(how, int) else registers[0]
        if value is not None and how == CODE:
            value = self.item_of(value)
        if start == RESET:
            return
        if value is None or how == RANGE and registers[1] is None:
            if start in ANY or start in TAKES:
                return
            if start not in COMPUTED:
                self.problems.append(f"0x{at:08x} in 0x{start:08x}: the item isn't constant, and COMPUTED lacks the function")
                return
            self.computed.add(start)
            read, _, *write = COMPUTED[start]
            items = expand(write[0] if write and does == WRITE else read)
        else:
            items = range(value, min(registers[1], nvstore.LAST_ITEM) + 1) if how == RANGE else (value,)
        for item in items:
            self.users[does][item].add(start)
        self.coded |= set(items if how == CODE else ())


@functools.cache
def firmware(dump):
    return Firmware(segments.load(dump), ledger.load())


# the runs

class Watch:
    """The items a run reads and writes, and whether nvstore.py, told of the same requests, has
    the same bytes in the running NV as the flash all along."""
    PC = {0x0400d9b6: READ, 0x0400da46: WRITE}

    def __init__(self, machine, replay=True):
        self.machine, self.items = machine, {READ: collections.defaultdict(set), WRITE: collections.defaultdict(set)}
        self.model, self.step, self.phase, self.fresh = None, None, 0, False
        self.wrong, self.writes, self.cleanings, self.stored = [], 0, 0, set()
        for address, does in self.PC.items():
            self.on(address, partial(self.used, does))
        self.on(0x040339a2, lambda item, data, size, _: self.stored.add((item, size)))
        self.on(0x04033a5c, lambda item, size, data, _: self.stored.add((item, size)))
        if replay:
            for address, what in ((0x0403374e, self.opened), (0x040339a2, self.written), (0x04033a5c, self.written_in),
                                  (0x04033a2c, self.dropped), (0x04033aae, self.asked), (0x04033bbc, self.stepped),
                                  (0x04033174, self.cleaned)):
                self.on(address, what)

    def on(self, address, what):
        def run(uc, *_):
            what(*map(self.machine.reg, REGISTERS))
        self.machine.uc.hook_add(UC_HOOK_CODE, self.machine._guard(run), begin=address, end=address)

    def used(self, does, item, *_):
        self.items[does][item & 0xffff].add((self.machine.reg(arm.UC_ARM_REG_LR) & ~1) - 4)

    # what the firmware is about to do, done with nvstore.py

    def flash(self):
        return bytes(self.machine.flash)[nvstore.RUNNING:nvstore.FLASH_SIZE]

    def bytes_at(self, address, size):
        if address >= emu.FLASH_BASE:
            return bytes(self.machine.flash)[address - emu.FLASH_BASE:][:size]
        return bytes(self.machine.uc.mem_read(address, size))

    def compare(self, when):
        if self.model and self.model.to_bytes() != self.flash():
            self.wrong.append(when)

    def opened(self, *_):
        self.model, self.fresh = nvstore.RunningNV(self.flash()), True
        self.model.start()

    def written(self, item, data, size, _, sector=None):
        if self.fresh:
            self.compare("start")
            self.fresh = False
        self.model.write(item, self.bytes_at(data, size), sector)
        self.writes += 1

    def written_in(self, item, size, data, sector):
        self.written(item, data, size, 0, self.model.sectors[sector])

    def dropped(self, item, *_):
        self.model.delete(item)

    def cleaned(self, sector, *_):
        self.model.clean(self.model.sectors[sector])

    def asked(self, *_):
        self.compare("writes")
        if self.model.due():
            self.step, self.phase = self.model.cleaning(self.model.worst()), 2
            next(self.step)
            self.cleanings += 1

    def stepped(self, *_):
        """One step of the firmware's cleaning, which writes the mark of the finished copy only
        with the step that erases the sector."""
        if not self.phase:
            return
        self.compare("cleaning")
        if self.phase == 2:
            if next(self.step) == "copied":
                self.model.spare.mark |= 0xff
                self.phase = 3
        elif self.phase == 3:
            n = self.model.spare.mark >> 8
            self.model.spare.mark = n << 8 | ~n & 0xff
            next(self.step)
            self.phase = 4
        elif next(self.step) == "done":
            self.phase = 0


def disagrees(wrong):
    return f"nvstore.py has other bytes than the flash after: {', '.join(sorted(set(wrong)))}"


def blocks(ms):
    return ["--max-blocks", str(ms * options.BLOCKS_PER_MS)]


def started(ms, pressed=""):
    """The options of a run of the made-up phone."""
    return ["--rtc-time", coverage.EXTRA_RTC, "--keys", pressed, *blocks(ms)]


def run_phone(arguments, state=None, replay=True, more=lambda machine, watch: None):
    """(the Watch, the machine) of a run; state: the flash to start from."""
    with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()):
        out = Path(out)
        if state is not None:
            args = options.parse_args(arguments)
            phone = savedphone.SavedPhone(out / "phone", args.dump / "flash.bin", log=lambda _: None)
            phone.save(state)
            arguments = [*arguments, "--state", str(phone.path)]
        machine = emu.Machine(options.parse_args([*arguments, "--out", str(out)]))
        watch = Watch(machine, replay)
        more(machine, watch)
        machine.run()
        if machine.failed:
            raise SystemExit(f"the emulator failed: {machine.stop_reason}")
        if replay:
            watch.compare("end")
        return watch, machine


def runs():
    """name -> the options of the runs from the dump."""
    found = {name: ["--rtc-time", s["rtc"], "--keys", s["keys"], *blocks(s["ms"]), *s.get("args", [])]
             for name, s in regress.SCENARIOS.items()}
    return {**found, **{name: started(coverage.EXTRA_MS, coverage.EXTRA[name]) for name in RUNS}}


def from_dump(name):
    """(name, the items it used and the calls, what went wrong, writes, cleanings) of a run from the dump."""
    watch, _ = run_phone(runs()[name])
    return name, watch.items, watch.wrong, watch.writes, watch.cleanings


# a phone with nothing of its owner

MADE_UP = {5: "1111111111111119", 0x179: "2222222222222229", 0x186: "3333333333333339", 0x1e4: "4444444444444449"}


def made_up(flash):
    """A Storage with the firmware of a flash and nothing of its owner: a new running NV without
    items, which the phone fills from the fixed one at its first start, and made-up identities."""
    storage = nvstore.Storage(flash)
    for item, value in MADE_UP.items():
        storage.fixed.write(item, bytes.fromhex(value))
    storage.product.data[:] = nvstore.ProductInfo(b"\xff" * nvstore.PRODUCT_SIZE).data
    storage.product["magic"] = nvstore.ProductInfo.MAGIC
    storage.product["stations"] = bytes(4)
    storage.running = nvstore.RunningNV.make()
    return storage


def keys(text, start=10000, gap=900):
    """--keys of words: a key's letter or digit, how often (dx3) and the ms until the next (s:1500)."""
    names = {"s": "select", "d": "down", "u": "up", "l": "left", "r": "right", "L": "lsoft", "R": "rsoft", "e": "end",
             "c": "call"}
    out, at = [], start
    for word in text.split():
        word, _, wait = word.partition(":")
        key, _, times = word.partition("x")
        for _ in range(int(times or 1)):
            out.append(f"{at}:{names.get(key, key)}")
            at += int(wait or gap)
    return ",".join(out), at + 1500


SETTINGS = "s:1500 dx2 l s:1500 "
# what is done on that phone, from its home screen -> the items that this changes
DONE = {
    "a contact is added": ("s:1500 u s:1500 dx3 s:1500 s:1500 2:1500 3:1500 s:1500 5x3 1 2 3 s:1500 s:1500", {0x547}),
    "a message is saved": ("s:1500 s:1500 s:1500 2:1500 3:1500 4:1500 L:1500 d s:1500", {0x2ee}),
    "a reminder is added": ("s:1500 d s:1500 L:1500 s:1500 s:1500 2:1500 3:1500 s:1500 s:1500 s:1500 s:1500", {0xd31, 0xd3c}),
    "112 is called": ("1x2 2 c:6000 e:3000", {0x51a, 0x51b}),
    "a number is screened": (SETTINGS + "dx4 s:1500 d s:1500 L:1500 s:1500 5x3 1 s:1500 s:1500", {0x52e}),
    "a list for messages is made": ("s:1500 s:1500 dx4 s:1500 s:1500 s:1500 2:1500 s:1500 s:1500", {0x2ed}),
    "the radio looks for stations": ("s:1500 l s:3000 s:9000 s:3000", {0x4ec, 0x4ed}),
    "Silent is chosen": (SETTINGS + "dx2 s:1500 d s:1500 s:1500 s:1500", {0xd9b, 0xdae}),
    "a welcome note is written": (SETTINGS + "dx5 s:1500 dx3 s:1500 2:1500 L:1500 s:1500", {0xdab}),
    "a ringing tone is chosen": (SETTINGS + "s:1200 s:1500 d:1200 s:1500", {0xd9d}),
    "a wallpaper is chosen": (SETTINGS + "d s:1500 s:1500 d s:1500 s:1500", {0xd96}),
    "the standby screen is turned off": (SETTINGS + "d s:1500 dx2 s:1500 d s:1500", {0xd97}),
    "the notifications are turned off": (SETTINGS + "d s:1500 dx3 s:1500 d s:1500", {0xd98}),
    "the time is shown in 24 hours": (SETTINGS + "dx3 s:1500 s:1500 d s:1500 u s:1500", {0xdac}),
    "the clock is hidden": (SETTINGS + "dx3 s:1500 dx2 s:1500 d s:1500", {0xd8c}),
    "the network may not set the clock": (SETTINGS + "dx3 s:1500 dx3 s:1500 d s:1500", {0xd8b}),
    "automatic redial is turned on": (SETTINGS + "dx4 s:1500 s:1500 u s:1500", {0xd91}),
    "a language is chosen": (SETTINGS + "dx5 s:1500 s:1500 dx2 s:1500", {0xdaa}),
    "the keys lock by themselves": (SETTINGS + "dx5 s:1500 d s:1500 s:1500 u s:1500 s:1500", {0xda6}),
    "the start-up tone is turned off": (SETTINGS + "dx5 s:1500 dx2 s:1500 d s:1500", {0xda8}),
    "the phone asks for its code": (SETTINGS + "dx6 s:1500 s:1500 1 2 3 4 5 s:1500 u s:1500", {0xd94}),
    "options of Go to are chosen": (SETTINGS + "dx7 s:1500 s:1500 s R:1500 s:1500", {0xdaf, 0xdb0}),
    "contacts are shown by name only": ("s:1500 u s:1500 dx5 s:1500 s:1500 d s:1500", {0x524}),
    "a favourite is chosen": ("s:1500 u s:1500 dx3 s:1500 s:1500 2:1500 3:1500 s:1500 5x3 s:1500 s:2500 e:2500"
                              " s:1500 u s:1500 d s:1500 s:1500 s:1500 s:1500 s:1500", {0x526, 0x52f}),
    "Snake is played": ("s:1500 d r s:4000 s:3000 s:3000 e:2000", {0xd4f, 0xd50, 0xd52}),
    "Tetris is played": ("s:1500 dx2 r s:4000 s:2000 s:2000 s:2000 dx9:200 s:1000 dx20:300 R:2000 e:2000", {0xd4e}),
    "the racing game is played": ("s:1500 dx3 l s:4000 s:2000 s:2000 s:2000", {0xd4d}),
    "Doodle is played": ("s:1500 dx3 s:4000 s:2000 s:2000 s:2000", {0xd4b}),
    "Crossy is played": ("s:1500 dx3 r s:4000 s:2000 s:2000 s:2000", {0xd4c}),
}


def home(flash):
    """The made-up phone's flash once it was started for the first time and is on its home screen."""
    pressed, ms = keys("s:3000 R:1500 R:1500 e:1500")
    _, machine = run_phone(started(ms, pressed), made_up(flash).to_flash())
    return bytes(machine.flash)[:nvstore.FLASH_SIZE]


def do(name, flash):
    """(the items used and the calls, the problems) when something of DONE is done on the phone of home()."""
    pressed, ms = keys(DONE[name][0])
    before = nvstore.Storage(flash).running.items()
    watch, machine = run_phone(started(ms, pressed), flash)
    after = nvstore.Storage(bytes(machine.flash)[:nvstore.FLASH_SIZE]).running.items()
    missing = {item for item in DONE[name][1] if after.get(item) in (None, before.get(item))}
    return watch.items, [f"when {name}, item {item:#x} stays as it was" for item in sorted(missing)] + \
        [f"when {name}, {disagrees(watch.wrong)}"] * bool(watch.wrong)


KEPT = 0xdab                # the welcome note: the phone reads it at every start and leaves it as it is


def keeps(flash):
    """The problems when the phone starts, twice, from storage in which nvstore.py changed an item."""
    storage = nvstore.Storage(flash)
    size = len(storage.running.read(KEPT))
    note = struct.pack("<H", 7) + "made up".encode("utf-16-le")
    storage.running.write(KEPT, note.ljust(size, b"\0"))
    flash, wanted, problems = storage.to_flash(), storage.running.items(), []
    for start in ("first", "second"):
        watch, machine = run_phone(started(12000), flash)
        flash = bytes(machine.flash)[:nvstore.FLASH_SIZE]
        found = nvstore.Storage(flash).running.items()
        if found.get(KEPT) != wanted[KEPT]:
            problems.append(f"after the {start} start from storage of nvstore.py, item {KEPT:#x} isn't what it wrote")
        if wanted.keys() - found.keys():
            problems.append(f"after the {start} start from storage of nvstore.py, items are gone")
        if KEPT not in watch.items[READ]:
            problems.append(f"the {start} start doesn't read item {KEPT:#x}")
    return problems


CUTS = "begun", "moved", "copied", "erased", "moved back", "done"


def cut(name, flash):
    """The problems when the phone starts after its power went off in a cleaning, at one of CUTS:
    the flash as a cleaning of nvstore.py has it then. The phone has to end with every item, and
    with the bytes that nvstore.py's start() has."""
    running = nvstore.RunningNV(flash[nvstore.RUNNING:])
    wanted, seen = running.items(), collections.Counter()
    for step in running.cleaning(running.worst()):
        step = "moved back" if step == "moved" and seen["erased"] else step
        seen[step] += 1
        if step == name and seen[step] == (5 if "moved" in step else 1):
            break
    flash = flash[:nvstore.RUNNING] + running.to_bytes()

    def compare(machine, watch):        # nvstore.py's start() is compared before the first write
        watch.on(0x0405f69e, lambda *_: watch.compare("start"))
    watch, machine = run_phone(started(3000), flash, more=compare)
    found = nvstore.Storage(bytes(machine.flash)[:nvstore.FLASH_SIZE]).running.items()
    lost = [item for item in wanted if item not in found]
    return [f"after a cleaning cut off when {name}: {len(lost)} items are gone"] * bool(lost) + \
        [f"after a cleaning cut off when {name}, {disagrees(watch.wrong)}"] * bool(watch.wrong)


def falls_back(flash):
    """The problems when the phone starts after its power went off in a cleaning before the copy was
    complete, while an item of the copy had been written anew to a sector before that one: the old
    record, which the cleaning left in its place, comes last and counts again."""
    storage, notes = nvstore.Storage(flash), {}
    running = storage.running
    for text in ("old", "new"):
        notes[text] = struct.pack("<H", 3) + text.encode("utf-16-le") + bytes(len(running.read(KEPT)) - 8)
    running.write(KEPT, notes["old"], running.sectors[-1])
    for _ in running.cleaning(running.sectors[-1]):
        if running.places[KEPT] in running.spare.records:
            break
    running.write(KEPT, notes["new"], next(s for s in running.sectors[1:-1] if s.room > 0x1000))
    watch, machine = run_phone(started(9000), storage.to_flash())
    found = nvstore.Storage(bytes(machine.flash)[:nvstore.FLASH_SIZE]).running.read(KEPT)
    return ["an item changed in a cleaning that was cut off no longer falls back"] * (found != notes["old"]) + \
        [f"when an item falls back, {disagrees(watch.wrong)}"] * bool(watch.wrong)


# the catalogue

def functions_text(functions):
    return " ".join(f"0x{f:08x}" for f in sorted(functions))


def derived(row, found, column):
    """The functions the code has for a row's items."""
    return set().union(*(found.users[column].get(item, ()) for item in range(row.first, row.last + 1)))


def observed(row, seen):
    """Whether a run read or wrote one of the row's items."""
    return any(seen[column].get(item) for column in (READ, WRITE) for item in range(row.first, row.last + 1))


def problems_in(rows, last=nvstore.LAST_ITEM):
    """What is wrong with the catalogue by itself."""
    following = 1
    for row in rows:
        what = f"{row.first:#x}-{row.last:#x}"
        if row.first != following or row.last < row.first:
            yield f"{what} should start at {following:#x}: every item is in one row"
        following = row.last + 1
        if not row.owner:
            yield f"{what} has no owner: say {nvstore.OWNERLESS}"
        if row.holds not in nvstore.HOLDS:
            yield f"{what} holds {row.holds!r}, which is none of {', '.join(nvstore.HOLDS)}"
        if row.seen not in ("", "observed", "inferred"):
            yield f"{what} is {row.seen!r}"
        if row.owner == nvstore.OWNERLESS and (row.readers or row.writers):
            yield f"{what} has functions, so it has an owner"
        if row.fixed not in ("yes", ""):
            yield f"{what}: fixed is {row.fixed!r}"
    if following != last + 1:
        yield f"the last row ends at {following - 1:#x}, not at {last:#x}"


def against_firmware(rows, found):
    yield from found.problems
    yield from (f"COMPUTED has 0x{f:08x}, which has no such call" for f in sorted(COMPUTED.keys() - found.computed))
    for row in rows:
        for column in (READ, WRITE):
            told, code = getattr(row, column), functions_text(derived(row, found, column))
            if told != code:
                yield f"{row.first:#x}: the {column} are {code or 'none'}, not {told or 'none'}"
        sizes = {found.size(item) for item in range(row.first, row.last + 1)}
        if row.size and sizes - {None} and sizes != {int(row.size)}:
            yield f"{row.first:#x}: the app's table says {sizes.pop()} bytes, not {row.size}"


def against_dump(rows, flash):
    storage, sizes = nvstore.Storage(flash), {}
    for name, (address, data) in storage.areas().items():
        same = flash[address:address + len(data)] == data
        print(f"{name}: {'the same bytes' if same else 'OTHER bytes'} after parsing and writing")
        if not same:
            yield f"nvstore.py doesn't give the {name} back"
    if storage.to_flash() != flash:
        yield "nvstore.py changes something else of the flash"
    kept = sum(r.checksum is not None for s in storage.running.sectors for r in s.records)
    print(f"records of the running NV: {sum(len(s.records) for s in storage.running.sectors)}, {kept} with a wrong checksum")
    fixed, running = storage.fixed.items(), storage.running.items()
    for row in rows:
        for item in range(row.first, row.last + 1):
            if (item in fixed) != (row.fixed == "yes"):
                yield f"{item:#x}: the fixed NV {'has' if item in fixed else 'lacks'} it"
            for found in (fixed, running):
                if item in found and row.size != str(len(found[item])):
                    yield f"{item:#x} has {len(found[item])} bytes, not {row.size or 'unknown'}"
    for name, found in (("fixed NV", fixed), ("running NV", running)):
        without = [item for item in found if nvstore.row(item).owner == nvstore.OWNERLESS]
        print(f"{name}: {len(found)} items, {len(found) - len(without)} with an owner, {len(without)} unknown")
    if nvstore.RunningNV(nvstore.RunningNV.make(running).to_bytes()).items() != running:
        yield "a new running NV of the same items doesn't have them all"


def run_all(rows, flash):
    """(the items the runs from the dump read and wrote, all problems)"""
    seen = {READ: collections.defaultdict(set), WRITE: collections.defaultdict(set)}
    problems, writes, cleanings = [], 0, 0
    with concurrent.futures.ProcessPoolExecutor(max_workers=JOBS) as pool:
        base = pool.submit(home, flash)
        dumped = [pool.submit(from_dump, name) for name in runs()]
        start = base.result()
        done = [pool.submit(do, name, start) for name in DONE]
        others = [*(pool.submit(cut, name, start) for name in CUTS), pool.submit(keeps, start), pool.submit(falls_back, start)]

        def note(items):
            for column, found in items.items():
                for item, calls in found.items():
                    seen[column][item] |= calls
        for future in dumped:
            name, items, wrong, wrote, cleaned = future.result()
            note(items)
            if wrong:
                problems.append(f"{name}: {disagrees(wrong)}")
            writes, cleanings = writes + wrote, cleanings + cleaned
        for future in done:
            items, wrong = future.result()
            note(items)
            problems += wrong
        for future in others:
            problems += future.result()
    print(f"{len(dumped)} runs from the dump wrote {writes} records and cleaned {cleanings} sectors;"
          f" the made-up phone did {len(DONE)} things, started from {len(CUTS)} cut-off cleanings and kept an item of nvstore.py")
    return seen, problems


JOBS = 6                    # beside other work on the machine


def render(rows):
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows(
        [COLUMNS, *((f"0x{r.first:04x}", f"0x{r.last:04x}", *r[2:]) for r in rows)])
    return out.getvalue()


def counts(rows):
    lines = []
    for name, which in (("numbers up to the last app's", lambda r: r.name != FREE), ("in the fixed NV", lambda r: r.fixed)):
        chosen = [r for r in rows if which(r)]
        total = sum(r.last - r.first + 1 for r in chosen)
        without = sum(r.last - r.first + 1 for r in chosen if r.owner == nvstore.OWNERLESS)
        lines.append(f"{name}: {total} items, {total - without} with an owner, {without} unknown")
    held = collections.Counter()
    for r in rows:
        if r.name != FREE:
            held[r.holds] += r.last - r.first + 1
    return [*lines, "what they hold: " + ", ".join(f"{n} {what}" for what, n in sorted(held.items()))]


def digest(flash):
    return hashlib.sha256(flash).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["check", "write", "counts", "user"])
    command = p.parse_args().command
    rows = nvstore.catalogue()
    if command == "counts":
        print("\n".join(counts(rows)))
        return
    if command == "user":
        for row in rows:
            if row.holds == "user":
                print(f"{row.first:#x}-{row.last:#x}: {row.last - row.first + 1} of {row.size or 'unknown'} bytes,"
                      f" {row.name or 'unnamed'}, {row.owner}")
        return
    dump = options.default_dump()
    flash = (dump / "flash.bin").read_bytes()
    before = digest(flash)
    found = firmware(dump)
    seen, problems = run_all(rows, flash)
    if command == "write":
        rows = [r._replace(readers=functions_text(derived(r, found, READ)), writers=functions_text(derived(r, found, WRITE)))
                for r in rows]
        rows = [r._replace(seen="" if not (r.readers or r.writers) else "observed" if observed(r, seen) else "inferred")
                for r in rows]
        nvstore.CATALOGUE.write_text(render(rows), encoding="utf-8")
        nvstore.catalogue.cache_clear()
    problems = [*problems_in(rows), *against_firmware(rows, found), *against_dump(rows, flash), *problems]
    problems += [f"{r.first:#x} is marked {r.seen or 'nothing'}, but the runs {'use' if observed(r, seen) else 'do not use'} it"
                 for r in rows if (r.readers or r.writers) and (r.seen == "observed") != observed(r, seen)]
    if digest((dump / "flash.bin").read_bytes()) != before:
        problems.append("the dump was changed")
    print(*counts(rows), sep="\n")
    ledger.stop_on(problems)
    print("docs/nv-items.csv and nvstore.py agree with the firmware, the dump and the runs")


if __name__ == "__main__":
    main()
