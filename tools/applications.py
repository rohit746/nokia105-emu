#!/usr/bin/env python3
"""The entry points of the applications, docs/applications.csv: each function
through which the phone gets into one, a run that goes in there, and what that
run shows (docs/APPLICATIONS.md).

usage: .venv/bin/python -I tools/applications.py check            what make applications does, below
       .venv/bin/python -I tools/applications.py counts           entry points by application and level
       .venv/bin/python -I tools/applications.py run [WHAT ...]   run some and print what they show
           --screens DIR    save the screen after each step: keep them here
       .venv/bin/python -I tools/applications.py write [WHAT ...] run all, or some, and write the file again

WHAT is an application, a module of the ledger or the address of a function.

An entry point is the function of a window, what an item of a menu, a line of a
list or a dial code calls, what makes an applet, or what the applications'
thread calls with a signal. docs/interface/ has the first five; the signals'
table and what it leads to are read from the firmware and a phone that has started.

A way in is a list of steps, each done STEP_MS after the one before, on a phone
that is on its home screen and has made-up messages, contacts, calls and so on:

    open 12:0003            opens a window by its table, with the argument 0; "open 12:0003@0x0829c168" for
                            one of several tables; "open 12:0003 0x100" with an argument
    call 0x0801aa88 1 2     has the applications' thread call a function
                            an argument of open or call can be the address of something made up: [1,2,[3]] of words,
                            {0x224:1} of words at these offsets, 'a.txt' of a text, each with zeros behind it
    choose 26:0004/0001     the select key, while 0x080090f6 says that the menu is on this item; "choose 26:0004/0001 L"
                            with another key
    dial *#06#              types a code; a c at the end is the call key
    signal 0xa116           gives the signal to the function that its range has, with 64 bytes of 0 behind its head
    s d u l r L R e c 0-9   a key as in nv_items.keys: select, arrows, soft keys, end, call
    card                    first of all: a phone with the made-up card, registered with the made-up network
    ring, sms               somebody calls the phone, or sends it a message: after card
    wait                    does nothing for a step

What a run shows is what it does and a run without the steps doesn't: windows
it opens, NV items it writes and reads, and the texts it takes, by their numbers.
None of it is of the firmware. Each run is a copy of one phone that has started;
what these do to its storage is thrown away.

check, part of make test, compares the list with the interface's tables and the
firmware, wants each function at L2 or L3 in the ledger with a way in on which
it runs, and does every EVERY-th of these again, and all of those that changed since
origin/main, to compare what they show; --all does all.
"""
import argparse
import ast
import collections
import concurrent.futures
import contextlib
import csv
import functools
import io
import itertools
import os
import pickle
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tests")]
import cell_runs  # noqa: E402
import coverage  # noqa: E402
import emu  # noqa: E402
import interface  # noqa: E402
import ledger  # noqa: E402
import nv_items  # noqa: E402
import options  # noqa: E402
import records  # noqa: E402
import savedphone  # noqa: E402
import segments  # noqa: E402
import uirun  # noqa: E402
import user_records  # noqa: E402
from unicorn import UC_HOOK_CODE, UcError  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

FILE = ROOT / "docs" / "applications.csv"
SIGNALS, SIGNAL_COUNT = 0x0829b4b4, 0x57       # the ranges of signals, which 0x040207e0 goes through; 0x081a4b70 says how many
STEP_MS = 1500
ZEROS = 0x80                    # behind each part of a made-up argument
EVERY = 8
LEVELS = "L2", "L3"

# application -> the ledger's modules whose functions are its entry points; the first column of the file
APPLICATIONS = {
    "phone book": ("phonebook", "contacts"),
    "messages": ("messages", "push"),
    "calls": ("call", "calls", "dialer", "dial", "sos"),
    "settings": ("settings", "profile"),
    "clock and calendar": ("alarm", "calendar", "rtc"),
    "radio": ("radio",),
    "torch": ("torch",),
    "games": ("games", "tetris", "snake", "doodle", "crossy", "racing", "funbox"),
    "SIM": ("sim", "pin", "stk"),
    "tools": ("calculator", "files", "usb", "pay"),
    "home": ("home", "statusbar", "power"),
    "factory and engineering": ("engineering", "factory", "at", "pc"),
}
SHARED = "shared"               # popups and the like, which belong to none
TONES = re.compile(r"settings_(old_)?((message|alarm|key|file)_)?(tone|ring|volume|sound)")      # those of the settings that are about sound
AUDIO = "audio and ringtones"


class Entry(NamedTuple):
    application: str
    function: str
    kinds: str          # window, item, line, code, applet, signal
    by: str             # the windows, items and so on that lead to it
    way: str            # steps, with "; " between them
    shows: str          # by a run of these steps


# the list

def application(row):
    if row is None:
        return SHARED
    if row.module in ("settings", "sound") and (row.module == "sound" or TONES.match(row.name)):
        return AUDIO
    return next((name for name, modules in APPLICATIONS.items() if row.module in modules), SHARED)


@functools.cache
def signal_table():
    """[(first, last, the object whose first word is the function)], from the dump: the phone pages it in when it needs it."""
    part = next(s for s in segments.load(options.default_dump()) if s.address <= SIGNALS < s.address + len(s.data))
    return [struct.unpack_from("<HHI", part.data, SIGNALS - part.address + 8 * n) for n in range(SIGNAL_COUNT)]


def entry_points(ui, signals, applets):
    """function -> (kinds, by) in the order of docs/interface/. signals: (first, last, function); applets: (id, function)."""
    found = collections.defaultdict(lambda: ({}, {}))

    def add(function, kind, by):
        kinds, leads = found[function]
        kinds[kind] = leads[by] = None
    for row in ui.tables["windows.csv"]:
        if row.function:
            add(int(row.function, 16), "window", row.window or f"made by {row.opened_by}")
    for row in ui.tables["menus.csv"]:
        for function in row.calls.split():
            add(int(function, 16), "item", f"{row.group}/{row.item}")
    for row in ui.tables["lists.csv"]:
        add(int(row.function, 16), "line", f"{row.list}/{row.text}")
    for row in ui.codes:
        add(int(row.function, 16), "code", row.code)
    for ident, function in applets:
        add(function, "applet", f"0x{ident:x}")
    for first, last, function in signals:
        add(function, "signal", f"0x{first:x}" + (f"-0x{last:x}" if last > first else ""))
    return found


def first_way(function, kinds, by, ui):
    """A way in that needs nothing but docs/interface/."""
    at = f"0x{function:08x}"
    if "window" in kinds:
        rows = [r for r in ui.tables["windows.csv"] if r.function == at]
        row = next((r for r in rows if r.table), None)
        if row:
            several = sum(1 for r in ui.tables["windows.csv"] if r.window == row.window) > 1
            return f"open {row.window}{'@' + row.table if several else ''}; s; R"
        return f"call {rows[0].opened_by.split()[0]}; s; R"
    if "line" in kinds:
        line = next(r for r in ui.tables["lists.csv"] if r.function == at)
        shown = next((r.window for r in ui.tables["windows.csv"] if r.table and f"3e9={line.list}" in r.controls.split()), None)
        return (f"open {shown}; " if shown else "") + f"call {at}; s"
    if "item" in kinds:
        row = next(r for r in ui.tables["menus.csv"] if at in r.calls.split())
        window = uirun.item_jobs(ui, {interface.number(row.group)})
        job = next((j for j in window if function in j.expected and j.choice == (interface.number(row.group), interface.number(row.item))), None)
        if job:
            shown = next(r for r in ui.tables["windows.csv"] if r.table and int(r.table, 16) == job.table)
            return f"open {shown.window}@{shown.table}; choose {row.group}/{row.item}; s"
        return f"call {at}"
    if "code" in kinds:
        row = next(r for r in ui.codes if r.function == at)
        typed = row.code + ("1234*1234*1234#" if row.note.startswith(interface.BEGINS) else "")
        return f"dial {typed}" + ("" if row.kind == "code" and typed.endswith("#") else "c")
    if "signal" in kinds:
        return f"signal {next(iter(by)).split('-')[0]}"
    return "wait"


# the phone

def stored():
    """The made-up records of user_records.SHOWS that go together: item -> fields."""
    shows, taken = user_records.SHOWS, {}
    for name in ("messages", "a template", "a broadcast", "a list of people", "the counts of messages", "the call log", "a group",
                 "a favourite", "screened numbers", "a reminder", "radio stations", "the SOS message", "the SOS numbers",
                 "the results of Snake"):
        taken.update(shows[name].items)
    sent = shows["a sent message"].items[0x2ee], shows["a draft"].items[0x2ee]
    return {**taken, 0x2f0: sent[0], 0x2f1: sent[1]}


TEXT, READS, WRITES, DELETES, NOTE = 0x04013224, 0x0400d9b6, 0x0400da46, 0x0400db64, 0x081d88f8
CREATE = 0x040271dc             # every window is made here: a record with the id at 8


class Phone(uirun.Phone):
    """A phone that notes what it does."""
    called = answers = None         # what a step calls, and the stack pointer from its start to its end

    def begin(self, ui, function):
        self.called, self.answers, self.ran, self.noted = None, None, 0, collections.defaultdict(dict)
        self.ids = {int(r.table, 16): r.window for r in ui.tables["windows.csv"] if r.table}
        self.kept = []
        r0, r1 = arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1

        def note(at, take):
            self.kept.append(self.uc.hook_add(UC_HOOK_CODE, self._guard(lambda *_: take()), begin=at, end=at))

        def item(kind, first=r0, last=None):
            for n in range(self.reg(first), (self.reg(last) if last else self.reg(first)) + 1)[:8]:
                self.noted[kind][f"0x{n:x}"] = None

        def text():
            number = self.reg(r0) & ~(1 << 30)
            if number & 0xffff > 1:
                self.noted["texts"][interface.uitables.label(number)] = None

        def made():
            window = self.word(self.reg(r0) + 8)        # its id, or where its table is
            self.noted["opens"][self.ids.get(window) or interface.uitables.label(window)] = None

        def entered():
            self.ran += 1
        note(READS, lambda: item("reads"))
        note(WRITES, lambda: item("writes"))
        note(DELETES, lambda: item("deletes", r0, r1))
        note(TEXT, text)
        note(CREATE, made)
        if function:
            note(function, entered)
        self.uc.ctl_flush_tb()      # code that was translated before has no hooks

    def borrow(self, uc, address, size, _):
        """As in uirun, and notes what a call gave back."""
        sp = self.reg(arm.UC_ARM_REG_SP)
        if self.answers == sp and sp in self.borrowed:
            self.answers = None
            self.noted["gives"][f"0x{self.reg(arm.UC_ARM_REG_R0):x}"] = None
        ahead = self.wanted[:1]
        super().borrow(uc, address, size, _)
        if ahead and self.wanted[:1] != ahead and ahead[0][0] == self.called:       # else it was a WAKE
            self.called, self.answers = None, sp

    def choose(self, group, number, key="select"):
        """A key while the menu is on an item."""
        def answer(uc, *_):
            for register, value in zip((arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2), (group, number)):
                uc.mem_write(self.reg(register), struct.pack("<I", value))
            uc.reg_write(arm.UC_ARM_REG_PC, self.reg(arm.UC_ARM_REG_LR))
        hook = self.uc.hook_add(UC_HOOK_CODE, self._guard(answer), begin=interface.CHOICE, end=interface.CHOICE)
        self.press(key)
        self.at(600, self.uc.hook_del, hook)

    def press(self, key):
        self.keypad.press(key)
        self.at(uirun.KEY_MS, self.keypad.release, key)

    def far_end(self):
        """The far end of the applications' stack, which nothing else gets to."""
        task = next(t for t in self.look(self.nblocks).tasks() if t.id == uirun.APPLICATIONS)
        return self.word(task.address + 0x0c) + 0x10

    def argument(self, text):
        """What an argument of a step stands for: a number, or the address of what is written out."""
        def place(value):
            if isinstance(value, int):
                return value
            if isinstance(value, str):
                data = value.encode("utf-16-le")
            else:
                words = value if isinstance(value, dict) else {4 * n: v for n, v in enumerate(value)}
                data = bytearray(max(words, default=0) + 4)
                for at, word in words.items():
                    struct.pack_into("<I", data, at, place(word) & 0xffffffff)
            at, self.free = self.free, self.free + len(data) + ZEROS
            self.uc.mem_write(at, bytes(data) + bytes(ZEROS))
            return at
        return place(ast.literal_eval(text))

    def signal(self, number, function):
        """Hands a signal to the function that an object of its range has (0x040207e0)."""
        at_end = self.far_end()
        self.uc.mem_write(at_end, struct.pack("<2H3I", number, 0x50, 0, 0, 0x13) + bytes(64))
        for first, last, at in signal_table():
            if first <= number <= last and at and self.word(at) & ~1 == function:
                return self.call(function, at, number, at_end + 0x10)
        raise ValueError(f"nothing gives 0x{number:x} to 0x{function:08x}")

    def word(self, at):
        return struct.unpack("<I", self.uc.mem_read(at, 4))[0]


KEYS = {"s": "select", "d": "down", "u": "up", "l": "left", "r": "right", "L": "lsoft", "R": "rsoft", "e": "end", "c": "call",
        **{d: d for d in "0123456789*#"}}


def do_step(phone, step, tables, function):
    """Starts a step, and says how long it takes."""
    verb, _, rest = step.partition(" ")
    words = rest.split()
    phone.free = phone.far_end() + 0x80
    if verb in ("open", "call", "signal"):      # the messages it leaves in the queue wait for the next signal (docs/UI-CORE.md)
        phone.at(100, phone.call, uirun.WAKE)
    if verb == "open":
        name, _, table = words[0].partition("@")
        at = int(table, 16) if table else tables[name]
        phone.call(uirun.OPEN, at, phone.argument(words[1]) if len(words) > 1 else 0)
    elif verb == "call":
        phone.called = int(words[0], 0)
        phone.call(*map(phone.argument, words))
    elif verb == "choose":
        phone.choose(*(interface.number(w) for w in words[0].split("/")), *(KEYS[w] for w in words[1:]))
    elif verb == "dial":
        for i, key in enumerate(words[0]):
            phone.at(uirun.STEP_MS * i, phone.press, KEYS[key])
        return uirun.STEP_MS * len(words[0]) + STEP_MS
    elif verb == "signal":
        phone.signal(int(words[0], 0), function)
    elif verb in KEYS:
        phone.press(KEYS[verb])
    elif verb == "ring":
        phone.ring(user_records.SENT.digits)
        return 4 * STEP_MS
    elif verb == "sms":
        phone.centre.send("+15550100123", "Made-up one")
        return 6 * STEP_MS
    elif verb != "wait":
        raise ValueError(f"no step {step!r}")
    return STEP_MS


def do(phone, entry, ui, screens=None):
    """What happens on a way in: (how it ended, how often the function ran, what it showed in each step)."""
    tables = {r.window: int(r.table, 16) for r in reversed(ui.tables["windows.csv"]) if r.table}
    function = int(entry.function, 16) if entry.function else 0
    phone.begin(ui, function)
    steps, logs = [s for s in entry.way.split("; ") if s != "card"], []
    phone.stop_reason = None
    for n, step in enumerate(steps):
        ms = do_step(phone, step, tables, function)
        phone.at(ms, phone.stop, "step")
        phone.run_events()
        phone.update_deadline()
        phone.loop(phone._resume_pc())
        logs.append((step, dict(phone.noted)))
        phone.noted = collections.defaultdict(dict)
        if screens:
            phone.panel.save_png(screens / f"{entry.function}-{n}.png")
        if phone.stop_reason != "step":
            return phone.stop_reason, phone.ran, logs
        phone.stop_reason = None
    return "", phone.ran, logs


def started(card, out):
    more = ("--sim-card", "--cell", "-60") if card else ()
    saved = savedphone.SavedPhone(out / "phone", options.default_dump() / "flash.bin", log=lambda _: None)
    saved.save(user_records.written(stored(), home()))
    phone = Phone(options.parse_args(["--rtc-time", coverage.EXTRA_RTC, "--keys", "", "--out", str(out), *more, "--state", str(saved.path)]))
    ms = uirun.HOME_MS
    if card:
        pressed, ms = nv_items.keys(cell_runs.PIN + "19000", ms)
        for at, key in (part.split(":") for part in pressed.split(",")):
            phone.at(int(at), phone.press, key)
    phone.at(ms, phone.stop, "home")
    phone.loop()
    if phone.stop_reason != "home":
        raise SystemExit(f"the emulator failed: {phone.stop_reason}")
    return phone


# what the phone does by itself meanwhile, and when a window closes over its home screen: the torch's, whose own text
# and id aren't part of it
QUIET, OWN = ("wait" + "; wait" * 7, "open 11:0025; R" + "; wait" * 8), {"11:0025", "03d9"}


def run(entries, screens=None):
    """For each way in: (how it ended, how often the function ran, what it showed in each step)."""
    found, ui = [None] * len(entries), interface.load()
    with tempfile.TemporaryDirectory() as tmp:
        for card in (False, True):
            places = [n for n, e in enumerate(entries) if e.way.startswith("card; ") == card]
            some = [entries[n] for n in places]
            if not some:
                continue
            out = Path(tmp) / str(card)
            out.mkdir()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                phone = started(card, out)
            quiet = [Entry("", "", "", "", way, "") for way in QUIET]
            results = copies(phone, [*quiet, *some], ui, out, screens)
            known = {(kind, x) for _, _, logs in results[:len(quiet)] for _, log in logs for kind, xs in log.items() for x in xs} - {
                (kind, x) for kind in MOST for x in OWN}
            for n, (end, ran, logs) in zip(places, results[len(quiet):]):
                seen, steps = set(known), []
                for step, log in logs:
                    new = {kind: [x for x in xs if (kind, x) not in seen] for kind, xs in log.items()}
                    seen |= {(kind, x) for kind, xs in new.items() for x in xs}
                    steps.append((step, new))
                found[n] = end, ran, steps
    return found


@functools.cache
def home():
    """The flash of the made-up phone. A process of its own makes it, so that this one starts only phones to copy."""
    with concurrent.futures.ProcessPoolExecutor(1) as pool:
        return pool.submit(nv_items.home, (options.default_dump() / "flash.bin").read_bytes()).result()


def copies(phone, entries, ui, out, screens):
    """What each entry's way does, in a copy of the phone each, side by side."""
    active, results, waiting = {}, {}, list(enumerate(entries))
    while waiting or active:
        while waiting and len(active) < max(1, (os.cpu_count() or 2) // 2):
            n, entry = waiting.pop(0)
            path = out / f"{n}.result"
            sys.stdout.flush()
            pid = os.fork()
            if not pid:
                try:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        result = do(phone, entry, ui, entry.function and screens)
                except (Exception, UcError) as e:
                    result = f"failed: {e!r}", 0, []
                path.write_bytes(pickle.dumps(result))
                os._exit(0)
            active[pid] = n, path
        pid, _ = os.wait()
        n, path = active.pop(pid)
        results[n] = pickle.loads(path.read_bytes()) if path.exists() else ("the process ended", 0, [])
    return [results[n] for n in range(len(entries))]


MOST = {"gives": 1, "opens": 8, "writes": 8, "deletes": 4, "reads": 6, "texts": 10}


def said(log):
    """What a step showed, as the file has it."""
    return ", ".join(f"{kind} {' '.join(log[kind][:most])}" + (f" and {len(log[kind]) - most} more" if len(log[kind]) > most else "")
                     for kind, most in MOST.items() if log.get(kind))


# the file

def load(path=FILE):
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        if tuple(next(reader)) != Entry._fields:
            raise SystemExit(f"{path}: not the columns {', '.join(Entry._fields)}")
        return [Entry(*row) for row in reader]


def save(entries, path=FILE):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(Entry._fields)
        writer.writerows(entries)


def ledger_rows():
    return {int(r.address, 16): r for r in ledger.load() if ":" not in r.address}


def firmware_applets(rows):
    firmware = interface.Firmware(segments.load(options.default_dump()), rows)
    tables = interface.uitables
    return [(c.id, c.function & ~1) for record in firmware.classes.values()
            for c in tables.AppletClass.table(firmware.memory, record.records, record.count)]


def phone_signals():
    """(first, last, function) of each range of signals that has a function once the phone has started."""
    with tempfile.TemporaryDirectory() as tmp:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            phone = started(False, Path(tmp))
        return [(first, last, phone.word(at) & ~1) for first, last, at in signal_table() if at and phone.word(at)]


def listed(ui, rows, signals, applets, old=()):
    """Every entry point, sorted by application and address, with the way and what it shows as the old list has them."""
    kept, found = {e.function: e for e in old}, []
    for function, (kinds, by) in entry_points(ui, signals, applets).items():
        name = f"0x{function:08x}"
        was = kept.get(name)
        found.append(Entry(application(rows.get(function)), name, " ".join(kinds), " ".join(by),
                           was.way if was else first_way(function, kinds, by, ui), was.shows if was else ""))
    order = [*APPLICATIONS, AUDIO, SHARED]
    return sorted(found, key=lambda e: (order.index(e.application), e.function))


def wanted(entries, rows, what):
    return [e for e in entries if not what or {e.application, e.function, rows[int(e.function, 16)].module
                                                if int(e.function, 16) in rows else ""} & set(what)]


def counts(entries, rows):
    """A line for each application."""
    yield f"{'':26}{'entries':>8}{'windows':>8}{'below L2':>9}{'L2':>5}{'L3':>5}{'ran':>5}"
    for name in [*APPLICATIONS, AUDIO, SHARED, ""]:
        some = [e for e in entries if not name or e.application == name]
        level = collections.Counter(getattr(rows.get(int(e.function, 16)), "level", "") for e in some)
        yield (f"{name or 'all':26}{len(some):8}{sum('window' in e.kinds for e in some):8}"
               f"{len(some) - level['L2'] - level['L3']:9}{level['L2']:5}{level['L3']:5}{sum(bool(e.shows) for e in some):5}")


CODE = re.compile(r" \(0x[0-9a-f]{8}\)|(, called| at| in)+ 0x[0-9a-f]{8}")       # where in the firmware: fault.txt is for that


def result(found):
    """A run as the file has it: that the function ran, and what each step showed that none before it did."""
    end, ran, steps = found
    shown = [f"{step.split()[0]}: {said(log)}" for step, log in steps if said(log)]
    return "; ".join(["ran" if ran else "did not run", *shown, *([f"the phone stopped: {CODE.sub('', end)}"] if end else [])])


def to_repeat(entries, was):
    """Every EVERY-th entry, and those that the list before, was, doesn't have like this; without a list before, no more."""
    return [e for n, e in enumerate(entries) if not n % EVERY or was and e not in was]


def on_main():
    """The entries as origin/main has them; none before it had the file."""
    was = subprocess.run(["git", "-C", str(ROOT), "show", f"origin/main:{FILE.relative_to(ROOT)}"], capture_output=True, text=True)
    return set(itertools.starmap(Entry, itertools.islice(csv.reader(io.StringIO(was.stdout)), 1, None)))


def check(entries, rows, ui, everything):
    problems = [f"{e.function} ({e.application}) is below L2" for e in entries
                if getattr(rows.get(int(e.function, 16)), "level", "") not in LEVELS]
    problems += [f"{e.function} ({e.application}): its run didn't show that it ran" for e in entries if not e.shows.startswith("ran")]
    now = listed(ui, rows, phone_signals(), firmware_applets(rows.values()), entries)
    if now != entries:
        problems += [f"docs/applications.csv: {'not the order, or ' if set(now) == set(entries) else ''}other entry points than the"
                     f" firmware's: {', '.join(sorted({e.function for e in set(now) ^ set(entries)})[:8])}"]
    again = entries if everything else to_repeat(entries, on_main())
    found = list(map(result, run(again)))
    problems += [f"{e.function}: `{e.way}` shows `{now}`, not `{e.shows}`" for e, now in zip(again, found) if now != e.shows]
    ledger.stop_on(problems)
    print(f"all {len(entries)} entry points are at L2 or L3, and {len(again)} of their runs showed the same again")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("check", "counts", "run", "write"))
    p.add_argument("what", nargs="*")
    p.add_argument("--all", action="store_true")
    p.add_argument("--way", help="run: this instead of the way in the file")
    p.add_argument("--screens", type=Path, metavar="DIR")
    args = p.parse_args()
    rows, ui = ledger_rows(), interface.load()
    entries = load() if FILE.exists() else []
    if args.command == "counts":
        print("\n".join(counts(entries, rows)))
    elif args.command == "check":
        check(entries, rows, ui, args.all)
    else:
        if args.command == "write":
            entries = listed(ui, rows, phone_signals(), firmware_applets(rows.values()), entries)
        some = wanted(entries, rows, args.what)
        if args.way:
            some = [e._replace(way=args.way) for e in some]
        if args.screens:
            args.screens.mkdir(parents=True, exist_ok=True)
        found = list(map(result, run(some, args.screens)))
        if args.command == "run":
            for e, now in zip(some, found):
                print(f"{e.function} {ui.names.get(int(e.function, 16), '')} `{e.way}`: {now}")
            return
        shown = dict(zip((e.function for e in some), found))
        save([e._replace(shows=shown.get(e.function, e.shows)) for e in entries])
        print("\n".join(counts(load(), rows)))


if __name__ == "__main__":
    main()
