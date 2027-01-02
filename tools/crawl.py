#!/usr/bin/env python3
"""Goes through the phone's menus by itself, in the emulator: presses keys,
recognises the screens it has seen, and notes for each path the screen that it
comes to and the functions that run (docs/CRAWL.md).

usage: .venv/bin/python -I tools/crawl.py run                 from every start that isn't done yet (make crawl-all: with write)
       .venv/bin/python -I tools/crawl.py run START ...       from these again
       .venv/bin/python -I tools/crawl.py write               docs/crawl/ from what run kept
       .venv/bin/python -I tools/crawl.py check               docs/crawl/ against the tables, the code and some paths (make crawl)
       .venv/bin/python -I tools/crawl.py same DIR            whether two crawls, out/crawl and DIR, found the same
       .venv/bin/python -I tools/crawl.py show START [PATH]   what is on the screen at the end of a path
           --jobs N        how many phones at once: half of this computer's processors
           --out DIR       where run keeps all that it finds: out/crawl
           --picture FILE  show: save that screen: keep it here

    .venv/bin/python -I tools/crawl.py show bare "select; downx2 select"

A path has steps, with a ";" between them. A step has keys, by the names of --keys, x3 for three
times and ! for held long, and "." only waits. After a step the phone goes on until its screen
stays the same.

run keeps what it finds from a start (tools/starts.py) when that is done, so after a stop it goes on with the next one. If what a
start depends on has changed since, the crawler, the emulator, the dump, the start or one before it, it is done again.

The phone is one with nothing of its owner (nv_items.home): what is stored on it, its card and its network are made up.
Every step is taken in a copy of the running phone, a process of its own, that is thrown away; the dump is only
read, and run checks that. The same start gives the same result every time.
"""
import argparse
import bisect
import collections
import contextlib
import ctypes
import hashlib
import io
import os
import pickle
import re
import struct
import sys
import tempfile
import time
import traceback
from array import array
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tests")]
import coverage  # noqa: E402
import interface  # noqa: E402
import ledger  # noqa: E402
import nv_items  # noqa: E402
import options  # noqa: E402
import savedphone  # noqa: E402
import screens  # noqa: E402
import segments  # noqa: E402
import starts  # noqa: E402
import uiflow  # noqa: E402
import uirun  # noqa: E402
import uitables  # noqa: E402
import user_records  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

OUT = ROOT / "out" / "crawl"
STARTS = starts.STARTS
JOBS = max(1, (os.cpu_count() or 2) // 2)
PAGED = 0x08000000
ANSWERED = 0x0800913e       # the end of 0x080090f6, which tells a window which item its menu is on
SPARE = screens.RAM.stop - 16        # for two words, in a copy of the phone that ends there
HIDE, GREY = 0x08009bae, 0x08009b5a     # (control, group, item, on)
BLOCK_L1 = 2048             # entries of the recorder's small table: tracehook.c

# ---- paths

KEYS = {"up", "down", "left", "right", "select", "lsoft", "rsoft", "call", "end", *"0123456789*#"}
WORD = re.compile(r"(\.|[a-z]+|[0-9*#])(!?)(?:x(\d+))?")
HOLD_MS, LONG_MS, KEY_GAP, CURSOR_GAP = 120, 2200, 250, 300
WAKES = "5"
LOOK_MS, FIRST_LOOK, LAST_LOOK, WAIT_MS = 300, 900, 6000, 4000


def words(path):
    """The keys of a path: (key, held long, how often) for each word; "." only waits."""
    found = []
    for word in path.split():
        m = WORD.fullmatch(word)
        if not m or m[1] != "." and m[1] not in KEYS:
            raise ValueError(f"{word!r} is no key")
        found.append((m[1], bool(m[2]), int(m[3] or 1)))
    return found


def joined(*paths):
    return " ".join(p for p in paths if p)


def joined_steps(*steps):
    return "; ".join(steps)


def way(path, result):
    """The path that a Result of a step from the end of a path is at the end of."""
    return (*path, *result.keys.split("; "))


def typed(text):
    return " ".join(text)


# ---- what there is to try

# what is typed into an empty box: the code for the settings as it is at first, a number, the PIN, letters
TYPED = ("1 2 3 4 5", "5 5 5 0 1 0 7", "1 2 3 4", "2 3")
# the keys tried in any place but on an item, and those in a menu or a list
GENERAL = "lsoft", "select", "rsoft", "call", "up", "down", "left", "right", "5", "#", "*", ".", "end"
IN_A_LIST = "lsoft", "rsoft", "call", "left", "5"
# and held long on the home screen
HOLDS = tuple(f"{key}!" for key in "1234567890*#") + ("up!", "end!", "call!", "select!")
CODES_AT_ONCE = 12
STATES = 6                  # of a window at one place that are looked at: 28 entries to tick have more than there is time for
FEW = 8                     # lines that are only a stored text, of which some are tried


def cursor(screen):
    """The menu or the list that the arrow keys move in, or None."""
    for window in screen.windows[:1]:
        return window.held(screens.MENU) or window.held(screens.LIST)


def places(held):
    """How many items there are to go through."""
    if isinstance(held, screens.Menu):
        return len(held.shown)
    if held is None:
        return 0
    known = [n for n, line in enumerate(held.lines) if line.text or line.function]
    return max(known[-1] + 1 if known else 0, min(FEW, len(held.lines)))


def chosen(screen):
    """What the select key chooses here."""
    held = cursor(screen)
    if isinstance(held, screens.Menu) and held.on is not None:
        if held.group is None:
            return "made", next(c.id for c in screen.front.controls if c.type == screens.MENU), held.on
        return "item", held.group, held.on
    if isinstance(held, screens.Lines) and held.on:
        ident = next(c.id for c in screen.front.controls if c.type == screens.LIST)
        return "line", ident, held.on.text, held.on.function, held.at
    return ()


def general(screen, home, known=False):
    """The keys to try in any place of a screen; known: only what can lead on, for a place that another crawl looked at."""
    held, front = cursor(screen), screen.front
    if held and places(held):
        return ["lsoft"] if known else [*IN_A_LIST, *(HOLDS if home else ())]
    edit = front.held(screens.EDIT)
    found = list(GENERAL)
    if edit and not edit.filled:
        found = [*TYPED, *found]
    elif edit:
        found = ["5", *(k for k in found if k != "5")]
    if known:
        found = [keys for keys in found if keys in ("lsoft", "select", "rsoft", *TYPED)]
    return [*found, *(HOLDS if home else ())]


# ---- recognising

def content(window):
    found = []
    for c in window.controls:
        held = c.holds
        if isinstance(held, screens.Menu):
            held = held.group, tuple(held.items)
        elif isinstance(held, screens.Lines):
            held = tuple(line for line in held.lines if line.text or line.function), min(3, len(held.lines))
        elif c.type == screens.SOFTKEYS and held and (window.held(screens.MENU) or window.held(screens.LIST)):
            held = held[2]      # the others follow the item that it is on; this one turns from Back to Done once a line is marked
        if c.type in (screens.MENU, screens.LIST, screens.EDIT, screens.SOFTKEYS, screens.TITLE):
            found.append((c.type, c.id, held))
    return window.id, window.function, tuple(found)


def came_from(window):
    """Which entry of its menu or list a window below was left on, if it isn't something stored."""
    held = window.held(screens.MENU) or window.held(screens.LIST)
    if isinstance(held, screens.Menu):
        return held.at
    line = held and held.on
    return (line.text, line.function) if line and (line.text or line.function) else None


def below(screen):
    """The windows that count as where the one in front was opened: the next one, and those under it as long as that isn't
    enough to tell by: it has others inside, as the boxes of messages, or is a box to type in, which serves many."""
    found = []
    for window in screen.windows[1:]:
        found.append(window)
        if not window.inside and not window.held(screens.EDIT):
            break
    return found


def place(screen):
    """What makes a screen the same place as another: the window in front with what it holds, and where it was opened, by
    which entry. What lies deeper doesn't count: a question about a contact is the same wherever the contacts were opened."""
    return content(screen.front), tuple((w.id, w.function, w.inside, came_from(w)) for w in below(screen))


def back_at(opener, screen):
    """The steps after which the phone is back at a screen, from the one that a choice led to: none, or a wait for a note
    that closes by itself, one without soft keys. None if it goes on somewhere else."""
    if place(screen) == place(opener):
        return ()
    note = not any(key & 0xffff > 1 for key in screen.front.held(screens.SOFTKEYS) or ())
    return (".",) if note and screen.windows[1:2] and screen.windows[1].id == opener.front.id else None


# ---- the phone

class Phone(coverage.Recorder, uirun.Phone):
    """The emulated phone: records what runs, can be made to press keys and be looked at."""

    def __init__(self, args):
        super().__init__(args)
        # what is paged in isn't at its address for the emulator, and nothing writes it: from the firmware's image
        paged = uiflow.Memory([(s.address, s.data) for s in segments.load(args.dump)])
        self.reader = screens.Reader(lambda address, size: paged.read(address, size) if address >= PAGED
                                     else bytes(self.uc.mem_read(address, size)))
        self.passed = set()     # the windows seen on the way
        self.asked = []         # (group, item) that windows were told their menu is on
        self.hidden = set()     # (group, item, who, how): items that code hides or greys
        for address, action in ((ANSWERED, self.on_answer), (HIDE, lambda: self.on_hide("hidden", 0)),
                                (GREY, lambda: self.on_hide("grey", 1))):
            self.uc.hook_add(UC_HOOK_CODE, self._guard(lambda uc, at, size, _, action=action: action()), begin=address, end=address)

    def on_answer(self):
        self.asked.append(tuple(struct.unpack("<I", self.uc.mem_read(self.reg(r), 4))[0]
                                for r in (arm.UC_ARM_REG_R5, arm.UC_ARM_REG_R6)))

    def on_hide(self, how, value):
        group, item, on, back = (self.reg(r) for r in (arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3, arm.UC_ARM_REG_LR))
        if on == value:
            self.hidden.add((group, item, back & ~1, how))

    def autosave(self):
        """Nothing of a copy of the phone is kept."""

    def clear_blocks(self):
        t = self._trace
        if t.blocks_cap:
            ctypes.memset(t.blocks, 0, t.blocks_cap * 12)
            t.blocks_len = 0
        if t.block_l1:
            ctypes.memset(t.block_l1, 0, BLOCK_L1 * 12)

    def taken(self):
        """The addresses of the blocks of the main program that ran since the last time."""
        t = self._trace
        if not t.blocks_cap:
            return set()
        raw = ctypes.string_at(t.blocks, t.blocks_cap * 12)
        found = {address for address, _, program, _, _, used in struct.iter_unpack("<IIBBBB", raw) if used and not program}
        self.clear_blocks()
        return found

    def go(self, ms):
        self.at(ms, self.stop, "")
        self.stop_reason = None
        self.run_events()
        self.update_deadline()
        self.loop(self._resume_pc())
        if self.stop_reason:
            raise Stopped(self.stop_reason)

    def press(self, key, hold=HOLD_MS, gap=KEY_GAP):
        if key != ".":
            self.keypad.press(key)
            self.at(hold, self.keypad.release, key)
        self.go(max(gap, hold + 50))

    def screen(self):
        return self.reader.screen()

    def settle(self):
        """Go on until the screen stays the same."""
        self.go(FIRST_LOOK - KEY_GAP)
        seen, spent = self.look(), FIRST_LOOK
        while spent < LAST_LOOK:
            self.go(LOOK_MS)
            now, spent = self.look(), spent + LOOK_MS
            if now == seen:
                break
            seen = now

    def look(self):
        screen = self.screen()
        self.passed.update((w.id, w.function) for w in screen.windows)
        return [content(w) for w in screen.windows[:2]], len(screen.windows)

    def keys(self, path):
        """Press the keys of a step, one after the other, on a phone whose screen is on."""
        all_words = words(path)
        if self.lights.backlight() is None and any(key != "." for key, *_ in all_words):
            self.press(WAKES)       # while the screen is dark, a key does nothing else
            self.settle()
        for key, long, times in all_words:
            for _ in range(times):
                self.press(key, LONG_MS if long else HOLD_MS, WAIT_MS if key == "." else KEY_GAP)
        if all_words:
            self.settle()


class Stopped(Exception):
    pass


class Result(NamedTuple):
    """What a step did."""
    keys: str               # or two steps, with "; " between them
    chosen: tuple           # what it chose: chosen(), or ("code", what was dialled)
    screen: object          # the Screen it led to; None when the phone stopped
    end: str                # why it stopped
    packed: bytes           # the functions that ran, four bytes each: a crawl keeps many thousand of these
    passed: frozenset       # (id, function) of the windows seen on the way
    hidden: frozenset = frozenset()     # (group, item, function, how) that code hid or greyed

    @property
    def ran(self):
        return frozenset(array("I", self.packed))


def packed(functions):
    return array("I", sorted(functions)).tobytes()


# ---- running

class Functions:
    """Which function a block belongs to, from the bodies of a build."""

    def __init__(self, bodies):
        self.ranges = sorted((first, last, entry) for entry, body in bodies.items() for first, last in body)
        self.starts = [first for first, *_ in self.ranges]

    def of(self, blocks):
        found = set()
        for address in blocks:
            n = bisect.bisect(self.starts, address) - 1
            if n >= 0 and address <= self.ranges[n][1]:
                found.add(self.ranges[n][2])
        return frozenset(found)


def forked(work, folder):
    """Start work() in a copy of this process; gives the pid and where its result will be."""
    path = Path(tempfile.mktemp(dir=folder))
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        return pid, path
    status = 1
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            result = work()
        path.write_bytes(pickle.dumps(result))
        status = 0
    except BaseException:
        path.write_bytes(pickle.dumps(Failure(traceback.format_exc())))
    finally:
        os._exit(status)


class Failure(NamedTuple):
    text: str


def result_of(path):
    if not path.exists():
        raise SystemExit("a run ended without a result")
    result = pickle.loads(path.read_bytes())
    path.unlink()
    if isinstance(result, Failure):
        raise SystemExit(result.text)
    return result


def dialled(ui):
    """(code, its keys) of every dial code that can be typed; those that don't act by themselves also with the call key."""
    found = []
    for job in uirun.code_jobs(ui, ()):
        path = typed(key for _, key in job.keys)
        found.append((job.name, path))
        if not path.endswith("call"):
            found.append((job.name, joined(path, "call")))
    return found


def side_by_side(works, folder, jobs=JOBS):
    """The results of the works, in their order, at most so many at once."""
    results, active, waiting = [None] * len(works), {}, list(enumerate(works))
    while waiting or active:
        while waiting and len(active) < jobs:
            n, work = waiting.pop(0)
            pid, path = forked(work, folder)
            active[pid] = n, path
        pid, _ = os.wait()
        n, path = active.pop(pid)
        results[n] = result_of(path)
    return results


class Runner:
    """Takes steps from the end of paths, each in a copy of one started phone."""

    def __init__(self, phone, functions, folder, jobs=JOBS, codes=()):
        """codes: (what one dials, its keys) to try from the start too."""
        self.phone, self.functions, self.folder, self.jobs, self.codes = phone, functions, folder, jobs, codes
        self.start = phone.screen()

    def __call__(self, paths):
        works, owners = [], []
        for n, (path, known) in enumerate(paths):
            works.append(lambda path=path, known=known: self.expand(path, known))
            owners.append(n)
            for first in range(0, 0 if path else len(self.codes), CODES_AT_ONCE):
                some = self.codes[first:first + CODES_AT_ONCE]
                works.append(lambda some=some: [self.step(keys, choice=("code", code)) for code, keys in some])
                owners.append(n)
        found = [[] for _ in paths]
        for n, results in zip(owners, side_by_side(works, self.folder, self.jobs)):
            found[n] += results
        return found

    def step(self, keys, before="", choice=()):
        phone = self.phone

        def work():
            phone.passed.clear()
            phone.asked.clear()
            phone.hidden.clear()
            phone.clear_blocks()
            screen, end = None, ""
            try:
                for some in keys.split("; "):
                    phone.keys(some)
                screen = phone.screen()
            except Stopped as stop:
                end = str(stop)
            hidden = frozenset((g, i, next(iter(self.functions.of([back])), 0), how) for g, i, back, how in phone.hidden)
            return phone.asked[:1], screen, end, packed(self.functions.of(phone.taken())), frozenset(phone.passed), hidden
        if keys.split()[-1] == "select" and len(keys.split()) == 1:
            choice = chosen(phone.screen())
        pid, path = forked(work, self.folder)
        os.waitpid(pid, 0)
        asked, *rest = result_of(path)
        held = cursor(phone.screen()) if keys == "select" else None
        if isinstance(held, screens.Menu) and held.group is not None:
            asked = asked or self.item_on()
            choice = ("item", *asked[0]) if asked else choice        # the phone knows best
        return Result(joined(before, keys), choice, *rest)

    def item_on(self):
        """What the phone's own function says that the menu is on, for a window that doesn't ask."""
        menu = next(c for c in self.phone.screen().front.controls if c.type == screens.MENU)

        def work():
            self.phone.asked.clear()
            self.phone.call(interface.CHOICE, menu.id, SPARE, SPARE + 4)
            self.phone.go(KEY_GAP)
            return self.phone.asked[-1:]
        pid, path = forked(work, self.folder)
        os.waitpid(pid, 0)
        return result_of(path)

    def mover(self, count):
        """The key that goes to the next item: the right one where a menu has columns."""
        def work():
            before = screens_at(cursor(self.phone.screen()))
            self.phone.press("right")
            return screens_at(cursor(self.phone.screen())) != before
        if count < 2:
            return "down"
        pid, path = forked(work, self.folder)
        os.waitpid(pid, 0)
        return "right" if result_of(path) else "down"

    def expand(self, path, known):
        phone, opener = self.phone, None
        for keys in path:
            opener = phone.screen()
            phone.keys(keys)
        screen = phone.screen()
        held, home = cursor(screen), not path
        found = [self.step(keys) for keys in general(screen, home, known)]
        count = places(held)
        move, moved, left, been = self.mover(count), 0, "", {screens_at(held)}
        for _ in range(count):
            now = phone.screen()
            keys = f"{move}x{moved}" if moved > 1 else move if moved else ""
            result = self.step("select", keys)
            found.append(result)
            back = back_at(opener, result.screen) if path and result.screen and not known else None
            if back is not None:            # look at the menu again: a switch has another text now
                found.append(self.step(joined_steps("select", *back, path[-1]), keys))
            softkeys = now.front.held(screens.SOFTKEYS)
            if moved and softkeys != left and softkeys and softkeys[0]:
                found.append(self.step("lsoft", keys))
            left = softkeys
            phone.press(move)
            moved += 1
            at = screens_at(cursor(phone.screen()))
            if at in been:
                break
            been.add(at)
        return found


def screens_at(held):
    return held.at if held else None


class Visit(NamedTuple):
    path: tuple
    screen: object
    known: bool = False


def crawl(run, start, known=(), deepest=25, through=True, say=lambda text: None):
    """Goes to every place once, nearest first. run([(path, known)]) gives the Results of the steps from the end of
    each path. The Visits, and (path, Result) of every step. known: places that another crawl looked at, where only
    the keys that may lead on are tried, or none unless through; the start itself is looked at whole."""
    visits, steps, seen, states = [Visit((), start)], [], {place(start)}, collections.Counter()
    frontier = visits[:]
    for depth in range(deepest):
        if not frontier:
            break
        say(f"{depth} steps from the start: {len(frontier)} new places, {sum(v.known for v in frontier)} known from before")
        found = []
        for visit, results in zip(frontier, run([(v.path, v.known) for v in frontier])):
            for result in results:
                steps.append((visit.path, result))
                here = result.screen and place(result.screen)
                if here and here not in seen:
                    seen.add(here)
                    window = result.screen.front.id, result.screen.front.function, here[1]
                    states[window] += 1
                    if (through or here not in known) and states[window] <= STATES:
                        found.append(Visit(way(visit.path, result), result.screen, here in known))
        visits += found
        frontier = found
    return visits, steps


# ---- starting

def started(start, flash, folder):
    """The Phone at the beginning of a crawl."""
    saved = savedphone.SavedPhone(folder / "phone", options.default_dump() / "flash.bin", log=lambda _: None)
    saved.save(user_records.written(start.items, flash) if start.items else flash)
    phone = Phone(options.parse_args(["--rtc-time", coverage.EXTRA_RTC, "--keys", "", "--out", str(folder), "--state", str(saved.path),
                                      "--max-blocks", str(10 ** 12), *start.options]))
    if start.before:
        start.before(phone)
    pressed, end = nv_items.keys(start.keys, uirun.HOME_MS)
    for ms, key in (part.split(":") for part in filter(None, pressed.split(","))):
        if key == ".":
            continue
        phone.at(int(ms), phone.keypad.press, key)
        phone.at(int(ms) + uirun.KEY_MS, phone.keypad.release, key)
    phone.at(end if start.keys else uirun.HOME_MS, phone.stop, "started")
    phone.loop()
    if phone.stop_reason != "started":
        raise SystemExit(f"the emulator failed: {phone.stop_reason}")
    return phone


def label(screen):
    return "/".join(uitables.label(w.id) for w in screen.windows[:3]) if screen else "-"


def build():
    """What tools/ghidra/Stats.java says of the main program, from a build that make tracks keeps: of those that have every
    function of the ledger the one with the fewest. Other worktrees keep theirs there too, with functions of their own."""
    import below_l2
    import buildcache
    wanted = {row.key[1] for row in ledger.load() if row.program == ledger.MAIN and row.kind != "label"}
    start, found = f"prog-{ledger.MAIN}-", []
    for path in sorted(buildcache.folder().glob(f"{start}*.json")):
        text = buildcache.load_program(ledger.MAIN, path.stem.removeprefix(start))
        if text:
            stats = below_l2.tracks.parse_stats(text)
            if wanted <= stats.bodies.keys():
                found.append(stats)
    if not found:
        raise SystemExit("no build with the functions of this ledger is kept: run make tracks first")
    return min(found, key=lambda stats: (len(stats.bodies), sorted(stats.bodies)))


def run_start(name, home, functions, known, jobs):
    """(visits, steps, functions that ran before the first step) of a crawl from one of STARTS."""
    start, began = STARTS[name], time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        with contextlib.redirect_stdout(io.StringIO()):
            phone = started(start, home, Path(tmp))
        before = functions.of(phone.taken())
        runner = Runner(phone, functions, tmp, jobs, dialled(interface.load()) if start.codes else ())
        visits, steps = crawl(runner, runner.start, known, start.deepest, not start.event,
                              say=lambda text: print(f"{name}, {time.monotonic() - began:4.0f} s: {text}", flush=True))
    print(f"{name}: {len(visits)} places, {len(steps)} steps in {time.monotonic() - began:.0f} s", flush=True)
    return visits, steps, before


def dump_state():
    """What the dump's files are, to see that no run changes them."""
    folder = options.default_dump()
    return {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in ("flash.bin", "bootrom.bin")}


def made_up_home():
    """The flash of a phone with nothing of its owner, on its home screen."""
    return nv_items.home((options.default_dump() / "flash.bin").read_bytes())


# ---- what a run keeps

INPUTS = "crawl", "screens", "uirun", "coverage", "interface", "uitables", "uiflow", "user_records", "nv_items", "segments"     # of tools/


def keys():
    """start -> a digest of all that its result depends on: the emulator, the crawler, the dump, the start itself and
    those before it."""
    import buildcache
    digest = buildcache.Digest("crawl 1")
    digest.files("emulator", ROOT, [*ROOT.glob("*.py"), *ROOT.glob("*.c")])
    digest.files("tools", ROOT, [*(ROOT / "tools" / f"{name}.py" for name in INPUTS), *(ROOT / "docs" / "interface").glob("*.csv")])
    digest.add("dump", repr(dump_state()))
    digest.add("unicorn", buildcache.unicorn_version())
    found = {}
    for name, start in STARTS.items():
        digest.add(name, repr(start))
        found[name] = digest.sha.hexdigest()
    return found


def kept(name, out):
    return out / f"{name.replace(' ', '-')}.pkl"


def keep(path, what):
    """Write a file whole or not at all, whenever the run is stopped."""
    part = path.with_suffix(".part")
    part.write_bytes(pickle.dumps(what))
    os.replace(part, path)


def load(out):
    """start -> what run_start() found, of those that are kept there."""
    return {name: pickle.loads(kept(name, out).read_bytes()) for name in STARTS if kept(name, out).exists()}


def opened(out, wanted, again=()):
    """Get a folder ready to go on in, and what about.pkl there says: bodies, those of the functions that its results are
    told by, and keys, that of each start it has. Results that have another key than is wanted are deleted, and so are those to do again."""
    out.mkdir(parents=True, exist_ok=True)
    about = pickle.loads((out / "about.pkl").read_bytes()) if (out / "about.pkl").exists() else {}
    had = about.get("keys", {})
    there = {name: key for name, key in had.items() if key == wanted.get(name) and name not in again and kept(name, out).exists()}
    for name in STARTS.keys() - there.keys():
        kept(name, out).unlink(missing_ok=True)
    if not there:
        about = dict(bodies={entry: sorted(body) for entry, body in build().bodies.items()})
    about["keys"] = there
    keep(out / "about.pkl", about)
    return about


def run_all(names, out, jobs):
    """Crawls from every start that the folder has no result of yet, in the order of STARTS, or from these starts again. A start
    that comes later looks only briefly at places that those before it saw."""
    dump, wanted = dump_state(), keys()
    about = opened(out, wanted, names)
    functions, home, known = Functions(about["bodies"]), made_up_home(), set()
    for name in STARTS:
        if name in about["keys"]:
            found = pickle.loads(kept(name, out).read_bytes())
            print(f"{name}: {len(found[0])} places, {len(found[1])} steps are there already", flush=True)
        else:
            found = run_start(name, home, functions, known, jobs)
            keep(kept(name, out), found)
            about["keys"][name] = wanted[name]
            keep(out / "about.pkl", about)
        known |= {place(v.screen) for v in found[0]}
    if dump_state() != dump:
        raise SystemExit("the dump changed: that must never happen")
    print("the dump is as it was")


def look_at(name, path, home, picture=None):
    """The Screen at the end of a path, and why the phone stopped if it did."""
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
        phone = started(STARTS[name], home, Path(tmp))
        try:
            for keys in filter(None, path.split("; ")):
                phone.keys(keys)
        except Stopped as stop:
            return None, str(stop)
        if picture:
            phone.panel.save_png(picture)
        return phone.screen(), ""


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("run", "write", "check", "same", "show"))
    p.add_argument("names", nargs="*", metavar="NAME")
    p.add_argument("--jobs", type=int, default=JOBS, help=f"runs side by side (default: {JOBS}, half of this computer's processors)")
    p.add_argument("--out", type=Path, default=OUT, metavar="DIR", help="where all that a crawl found is kept (default: out/crawl)")
    p.add_argument("--picture", type=Path, metavar="FILE", help="show: save the screen there")
    args = p.parse_args()
    if args.command == "run":
        unknown = set(args.names) - set(STARTS)
        if unknown:
            p.error(f"unknown start {', '.join(sorted(unknown))}: there are {', '.join(STARTS)}")
        run_all(args.names, args.out, args.jobs)
    elif args.command == "show":
        if len(args.names) not in (1, 2) or args.names[0] not in STARTS:
            p.error("show takes a start and a path")
        screen, end = look_at(args.names[0], args.names[1] if len(args.names) > 1 else "", made_up_home(), args.picture)
        print(end or described(screen, interface.load()))
    elif args.command == "same":
        if len(args.names) != 1:
            p.error("same takes the folder of another crawl")
        import reach
        reach.same(args.out, Path(args.names[0]))
    else:
        import reach
        (reach.write if args.command == "write" else reach.check)(args)


def described(screen, ui):
    return "\n".join(f"{uitables.label(w.id)} {ui.names.get(w.function, '')}\n" +
                     "\n".join(f"    {c.type:x} {uitables.label(c.id)} {c.holds if c.holds is not None else ''}" for c in w.controls)
                     for w in screen.windows)


if __name__ == "__main__":
    import crawl            # so that what is kept can be read by others
    crawl.main()
