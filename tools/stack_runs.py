#!/usr/bin/env python3
"""What the protocol stack's functions do while the unmodified firmware uses
the made-up network (docs/STACK.md): which of them run, with what, what they
give back and which others they call.

usage: .venv/bin/python -I tools/stack_runs.py [RUN ...] [--module NAME,...] [--counts]

    RUN        a part of a run's name; the runs are those of tools/cell_runs.py,
               tools/message_runs.py and tools/call_runs.py (default: all)
    --module   the modules to follow (default: the ten of the stack)
    --counts   how many functions of each module ran, instead of the functions

One line per function: its address and name, how often it ran, its arguments
r0 to r3 the first time, every result it gave in its first runs (FIRST), and
which of the other functions it called itself. An argument past those that the
function has is whatever was in the register. "no return": it never came back
while the run lasted, or another one did it for it.

The phone has nothing of its owner and everything it meets is made up, so the
numbers are too. Nothing leaves the emulator.
"""
import argparse
import bisect
import collections
import concurrent.futures
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import call_runs  # noqa: E402
import cell_runs  # noqa: E402
import drivers  # noqa: E402
import ledger  # noqa: E402
import message_runs  # noqa: E402
import nv_items  # noqa: E402
import options  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

MODULES = ("mn", "cc", "ss", "sms", "cbs", "network", "mm", "rr", "rrc", "dl")
RUNS = {**cell_runs.RUNS, **message_runs.RUNS, **call_runs.RUNS}
FIRST = 30          # how many runs of a function are followed
SHOWN = 12          # how many results, and how many calls, are printed


class Follower:
    """Follows some functions of a phone: address -> drivers.Function. starts:
    where all functions start, sorted, to tell which one a call comes from."""

    def __init__(self, phone, functions, starts):
        self.phone, self.functions, self.starts, self.open, self.back = phone, functions, starts, [], set()
        for address in functions:
            self.watch(address, self.entered)

    def watch(self, address, action):
        self.phone.uc.hook_add(UC_HOOK_CODE, self.phone._guard(action), begin=address, end=address)

    def entered(self, uc, address, *_):
        function, sp = self.functions[address], self.phone.reg(arm.UC_ARM_REG_SP)
        function.runs += 1
        call = drivers.Call(sp, self.phone.reg(arm.UC_ARM_REG_LR) & ~1, tuple(map(self.phone.reg, drivers.ARGUMENTS)))
        caller = self.caller(call)
        if caller:
            caller.calls[address] = function.name
        if function.runs > FIRST:
            return
        function.calls.append(call)
        self.open.append((function, call))
        if call.back not in self.back:
            self.back.add(call.back)
            self.watch(call.back, self.returned)
            uc.ctl_remove_cache(call.back, call.back + 4)       # Unicorn hooks no code it has translated

    def caller(self, call):
        """The open run that made a call itself: the call returns into its
        code, or it ended with a jump there and left the return to it. None
        when that one isn't followed."""
        inside = self.starts[bisect.bisect_right(self.starts, call.back) - 1]
        near = drivers.innermost(self.open, call.sp)
        return next((c for f, c in reversed(self.open) if any(c is n for n in near)
                     and (f.address == inside or (c.back, c.sp) == (call.back, call.sp))), None)

    def returned(self, uc, address, *_):
        sp = self.phone.reg(arm.UC_ARM_REG_SP)
        for pair in [p for p in self.open if (p[1].back, p[1].sp) == (address, sp)]:
            pair[1].result = self.phone.reg(arm.UC_ARM_REG_R0)
            self.open.remove(pair)


def text(function):
    """What one function did, as a line."""
    def some(found):
        found = list(dict.fromkeys(found))
        return ", ".join(found[:SHOWN]) + (f" +{len(found) - SHOWN}" if len(found) > SHOWN else "")
    results = some("no return" if call.result is None else f"{call.result:#x}" for call in function.calls)
    called = some(f"{name} {address:08x}" for call in function.calls for address, name in call.calls.items())
    return (f"0x{function.address:08x} {function.name} x{function.runs}({', '.join(f'{a:#x}' for a in function.calls[0].args)})"
            f" -> {results}" + (f"; calls {called}" if called else ""))


def followed(name, flash, names, starts):
    """(the problems, the functions that ran by address) of one run."""
    functions = {address: drivers.Function(address, title) for address, title in names.items()}
    it = RUNS[name]

    def before(phone):
        it.before(phone)
        phone.follower = Follower(phone, functions, starts)
    problems, *_ = cell_runs.run(name, flash, None, {name: it._replace(before=before)})
    return problems, {address: f for address, f in functions.items() if f.runs}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("runs", nargs="*", metavar="RUN")
    p.add_argument("--module", type=lambda given: given.split(","), default=MODULES)
    p.add_argument("--counts", action="store_true")
    args = p.parse_args()
    wanted = [name for name in RUNS if not args.runs or any(part in name for part in args.runs)]
    if not wanted:
        p.error(f"the runs are: {'; '.join(RUNS)}")
    rows = ledger.load()
    names = drivers.watched(rows, set(args.module))
    modules = {int(row.address, 16): row.module for row in rows if ":" not in row.address}
    starts = sorted(int(row.address, 16) for row in rows if row.kind != "label" and ":" not in row.address)
    flash, wrong, ran = (options.default_dump() / "flash.bin").read_bytes(), [], collections.defaultdict(set)
    with concurrent.futures.ProcessPoolExecutor(max_workers=nv_items.JOBS) as pool:
        home = pool.submit(nv_items.home, flash).result()
        for name, job in {name: pool.submit(followed, name, home, names, starts) for name in wanted}.items():
            problems, functions = job.result()
            wrong += problems
            for address in functions:
                ran[modules[address]].add(address)
            if not args.counts:
                print(f"{name}:", *(text(functions[address]) for address in sorted(functions)), "", sep="\n", flush=True)
    if args.counts:
        for module in args.module:
            print(f"{module:8} {len(ran[module]):4} of {sum(modules[a] == module for a in names):4} ran")
    ledger.stop_on(wrong)


if __name__ == "__main__":
    main()
