#!/usr/bin/env python3
"""Whether the emulator does what docs/interface/ says: opens windows, dials
codes and chooses items of menus, each from the home screen, and says whether
the function that the tables name ran.

usage: .venv/bin/python -I tools/uirun.py windows [ID ...]    all, or some: 26:0001
       .venv/bin/python -I tools/uirun.py codes [CODE ...]
       .venv/bin/python -I tools/uirun.py items [GROUP ...]
           --failed     list only those that didn't
           --screens DIR    save the screen at the end of each: keep them here

It needs the dump (docs/DUMPING.md); nothing touches a phone. A window is opened by the
firmware's own function for that, which the thread of the applications is made
to call, so it gets none of the data that its opener would hand it: some
windows show nothing then, and a few fail. An item is chosen by the select key
while the function that says which item a menu is on answers with it; one that
needs a file, a SIM or an entry does nothing here. Both are said as they are.
"""
import argparse
import collections
import contextlib
import io
import os
import pickle
import struct
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tests")]
import coverage  # noqa: E402
import emu  # noqa: E402
import interface  # noqa: E402
import options  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

RECEIVE = 0x00018c68            # os_signal_receive: a thread that comes here makes the calls first
APPLICATIONS = 0x15             # the number of T_P_APP, with which it waits there
WAKE = 0x0400e34c               # sends it a signal that carries nothing
OPEN = 0x04029648               # window_open_from_table
HOME_MS = 10_000                # the home screen is there
WINDOW_MS, ITEM_MS, CODE_MS = 4_500, 5_500, 9_000
KEY_MS, STEP_MS = 120, 250
KEPT = tuple(getattr(arm, f"UC_ARM_REG_{name}") for name in (*(f"R{n}" for n in range(13)), "LR", "CPSR"))


class Job(NamedTuple):
    name: str
    expected: tuple             # functions, one of which has to run
    ms: int
    table: int = 0              # of the window to open first
    keys: tuple = ()            # (ms after the home screen, key)
    choice: tuple = ()          # (group, item) that its menu says it is on


class Phone(emu.Machine):
    """A machine whose applications can be made to call a function."""

    def __init__(self, args):
        super().__init__(args)
        self.wanted, self.borrowed, self.woken, self.kept = [], {}, True, []
        self.uc.hook_add(UC_HOOK_CODE, self._guard(self.borrow), begin=RECEIVE, end=RECEIVE)

    def call(self, function, *args):
        self.wanted.append((function, args))
        self.woken = False

    def borrow(self, uc, address, size, _):
        sp = self.reg(arm.UC_ARM_REG_SP)
        if sp in self.borrowed:
            for register, value in zip(KEPT, self.borrowed.pop(sp)):
                uc.reg_write(register, value)
        here = self.reg(arm.UC_ARM_REG_R0) == APPLICATIONS
        if not self.wanted or (self.woken and not here):
            return
        function, args = self.wanted.pop(0) if here else (WAKE, ())
        self.woken = True
        self.borrowed[sp] = [self.reg(register) for register in KEPT]
        for register, value in zip(KEPT, args):
            uc.reg_write(register, value)
        uc.reg_write(arm.UC_ARM_REG_LR, RECEIVE | 1)
        uc.reg_write(arm.UC_ARM_REG_PC, function | 1)

    def at(self, ms, action, *args):
        self.schedule(ms * emu.BLOCKS_PER_MS, lambda: action(*args))

    def do(self, job):
        """How the run of a job ended, and which of its functions ran."""
        ran = set()
        for address in job.expected:
            self.kept.append(self.uc.hook_add(UC_HOOK_CODE, lambda uc, at, *_: ran.add(at), begin=address, end=address))
        if job.choice:
            def answer(uc, address, size, _):
                for register, value in zip((arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2), job.choice):
                    uc.mem_write(self.reg(register), struct.pack("<I", value))
                uc.reg_write(arm.UC_ARM_REG_PC, self.reg(arm.UC_ARM_REG_LR))
            self.kept.append(self.uc.hook_add(UC_HOOK_CODE, self._guard(answer), begin=interface.CHOICE, end=interface.CHOICE))
        if job.table:
            self.at(50, self.call, OPEN, job.table, 0)
        for ms, key in job.keys:
            self.at(ms, self.keypad.press, key)
            self.at(ms + KEY_MS, self.keypad.release, key)
        self.at(job.ms, self.stop, "")
        self.stop_reason = None
        self.run_events()
        self.update_deadline()
        self.loop(self._resume_pc())
        return self.stop_reason, sorted(ran)


def run(jobs, screens=None):
    """job's name -> (how it ended, the functions that ran): each in a copy of
    one phone that has started."""
    found, active, waiting = {}, {}, list(jobs)
    with tempfile.TemporaryDirectory() as tmp:
        args = options.parse_args(["--rtc-time", coverage.EXTRA_RTC, "--keys", "", "--out", tmp,
                                   "--max-blocks", str(60_000 * options.BLOCKS_PER_MS)])
        with contextlib.redirect_stdout(io.StringIO()):
            phone = Phone(args)
            phone.schedule(HOME_MS * emu.BLOCKS_PER_MS, lambda: phone.stop("home"))
            phone.loop()
        if phone.stop_reason != "home":
            raise SystemExit(f"the emulator failed: {phone.stop_reason}")
        while waiting or active:
            while waiting and len(active) < max(1, (os.cpu_count() or 2) // 2):
                job = waiting.pop(0)
                path = Path(tmp) / f"{len(waiting)}.result"
                sys.stdout.flush()
                pid = os.fork()
                if not pid:
                    try:
                        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                            result = phone.do(job)
                            if screens:
                                phone.panel.save_png(screens / f"{job.name.replace(' ', '-').replace(':', '-').replace('*', 's')}.png")
                    except Exception as e:
                        result = f"failed: {e!r}", []
                    path.write_bytes(pickle.dumps(result))
                    os._exit(0)
                active[pid] = job, path
            pid, _ = os.wait()
            job, path = active.pop(pid)
            found[job.name] = pickle.loads(path.read_bytes()) if path.exists() else ("the process ended", [])
    return found


def window_jobs(ui, ids):
    return [Job(f"{row.window} {row.table}", (int(row.function, 16),), WINDOW_MS, int(row.table, 16))
            for row in ui.tables["windows.csv"]
            if row.table and row.function and (not ids or interface.number(row.window) in ids)]


def code_jobs(ui, codes):
    """The dialer looks for a code after each #; one that doesn't end with it,
    or that only 0x08014554 knows, needs the call key."""
    found, seen = [], set()
    for row in ui.codes:
        if row.code in seen or set(row.code) - set("0123456789*#") or (codes and row.code not in codes):
            continue
        seen.add(row.code)
        typed = row.code + ("1234*1234*1234#" if row.note.startswith(interface.BEGINS) else "")
        keys = [(100 + STEP_MS * i, key) for i, key in enumerate(typed)]
        if row.kind != "code" or not typed.endswith("#"):
            keys.append((500 + STEP_MS * len(typed), "call"))
        found.append(Job(row.code, (int(row.function, 16),), CODE_MS, keys=tuple(keys)))
    return found


def item_jobs(ui, groups):
    """Each item that leads somewhere, once in each window's function that shows its group."""
    tables = collections.defaultdict(dict)      # group -> the function of a window -> its table
    for row in ui.tables["windows.csv"]:
        todo, seen = [interface.number(g) for g in row.menus.split()] if row.table else [], set()
        while todo:
            group = todo.pop()
            if group not in seen:
                seen.add(group)
                tables[group].setdefault(int(row.function, 16), int(row.table, 16))
                todo += [interface.number(item.submenu) for item in ui.items[group] if item.submenu]
    found = []
    for group, items in ui.items.items():
        for item in items if not groups or group in groups else ():
            for function, table in tables[group].items():
                opened = [int(row.function, 16) for w in item.opens.split() for row in ui.windows[interface.number(w)] if row.function]
                expected = tuple({*opened, *(int(a, 16) for a in item.calls.split())} - {function})
                if expected:
                    found.append(Job(f"{item.group} {item.item} 0x{function:08x}", expected, ITEM_MS, table,
                                     ((WINDOW_MS - 1_000, "select"),), (group, interface.number(item.item))))
    return found


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", choices=("windows", "codes", "items"))
    p.add_argument("some", nargs="*")
    p.add_argument("--failed", action="store_true")
    p.add_argument("--screens", type=Path, metavar="DIR")
    args = p.parse_args()
    ui = interface.load()
    if args.what == "codes":
        jobs = code_jobs(ui, args.some)
    else:
        some = {interface.number(text) for text in args.some}
        jobs = (window_jobs if args.what == "windows" else item_jobs)(ui, some)
    if args.screens:
        args.screens.mkdir(parents=True, exist_ok=True)
    found = run(jobs, args.screens)
    for job in jobs:
        end, ran = found[job.name]
        said = ", ".join(ui.names.get(a, f"0x{a:08x}") for a in ran or job.expected)
        if not (args.failed and ran):
            print(f"{job.name}: {said} {'ran' if ran else 'did not run'}" + (f"; the phone stopped: {end}" if end else ""))
    print(f"{sum(bool(ran) for _, ran in found.values())} of {len(jobs)} ran what the tables say; "
          f"the phone stopped in {sum(bool(end) for end, _ in found.values())}")


if __name__ == "__main__":
    main()
