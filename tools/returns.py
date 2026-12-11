#!/usr/bin/env python3
"""Check that no run returns from a function symbols/noreturn.csv marks.

usage: .venv/bin/python -I tools/returns.py

Runs every scenario and extra run (tools/coverage.py) twice. The first time
notes where each marked function of the main program was entered from: the
return address in lr. The second time also watches those addresses, and a
return is the run reaching one with the sp the function was entered with
(returned()). Through a veneer lr and sp stay as the call left them. Code
after a call that a jump reaches, or that another stack runs, is no return.
Prints the functions, how often each was entered and from how many places,
and every return; exits 1 on a return.
"""
import concurrent.futures
import contextlib
import io
import sys
import tempfile
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import coverage  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import regress  # noqa: E402


def returned(events):
    """The returns among events, in the order a run made them: ("enter",
    function, lr, sp) when a marked function is entered, ("at", address,
    sp) when the run reaches a watched address. A return is a run reaching
    lr without its Thumb bit with the sp of an entry before it: (function,
    the return address)."""
    waiting, found = {}, []
    for event in events:
        if event[0] == "enter":
            _, function, lr, sp = event
            waiting.setdefault((lr & ~1, sp), set()).add(function)
        else:
            found += [(function, event[1]) for function in sorted(waiting.pop((event[1], event[2]), ()))]
    return found


def arguments(name):
    """The emulator's arguments of a scenario or an extra run, as
    tools/coverage.py runs them."""
    if name in regress.SCENARIOS:
        sc = regress.SCENARIOS[name]
        return ["--rtc-time", sc["rtc"], "--keys", sc["keys"],
                "--max-blocks", str(sc["ms"] * options.BLOCKS_PER_MS), *sc.get("args", [])]
    return ["--rtc-time", coverage.EXTRA_RTC, "--keys", coverage.EXTRA[name],
            "--max-blocks", str(coverage.EXTRA_MS * options.BLOCKS_PER_MS)]


def run(name, functions, watched=()):
    """The events of a run (returned()) with hooks on functions and watched."""
    events = []

    def enter(uc, address, size, _):
        events.append(("enter", address, uc.reg_read(UC_ARM_REG_LR), uc.reg_read(UC_ARM_REG_SP)))

    def at(uc, address, size, _):
        events.append(("at", address, uc.reg_read(UC_ARM_REG_SP)))

    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args([*arguments(name), "--out", out])
        with contextlib.redirect_stdout(io.StringIO()):
            machine = coverage.Recorder(args)
            for address in functions:
                machine.uc.hook_add(UC_HOOK_CODE, enter, begin=address, end=address)
            for address in watched:
                machine.uc.hook_add(UC_HOOK_CODE, at, begin=address, end=address)
            machine.run()
    if machine.failed:
        raise SystemExit(f"{name}: the emulator failed: {machine.stop_reason}")
    expected = regress.SCENARIOS[name].get("stop", "block budget") if name in regress.SCENARIOS else ""
    if not machine.stop_reason.startswith(expected):
        raise SystemExit(f"{name}: the emulator stopped early: {machine.stop_reason}")
    return events


def both(name, functions):
    """A run's events, with the places its first run entered from watched."""
    first = run(name, functions)
    return run(name, functions, sorted({lr & ~1 for _, _, lr, _ in first}))


def main():
    rows = ledger.load()
    functions = sorted(int(m.address, 16) for m in ledger.load_noreturn(rows) if ":" not in m.address)
    names = [*regress.SCENARIOS, *coverage.EXTRA]
    with concurrent.futures.ProcessPoolExecutor() as pool:
        runs = list(pool.map(both, names, [functions] * len(names)))
    found = []
    for function in functions:
        entries = [e for events in runs for e in events if e[0] == "enter" and e[1] == function]
        print(f"0x{function:08x}: entered {len(entries):,} times, from {len({e[2] & ~1 for e in entries}):,} places")
    for name, events in zip(names, runs):
        found += [f"{name}: 0x{function:08x} returned to 0x{to:08x}" for function, to in returned(events)]
    print("\n".join(found) or f"no run of {len(names)} returned from one")
    sys.exit(1 if found else 0)


if __name__ == "__main__":
    main()
