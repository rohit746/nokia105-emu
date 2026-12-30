#!/usr/bin/env python3
"""What the unmodified firmware does with the made-up network of cell.py and
network.py (docs/NETWORK.md): finds its cells, registers, is called, moves on to
the cell that is louder, and says goodbye.

usage: .venv/bin/python -I tools/cell_runs.py check             all of RUNS (make cell)
       .venv/bin/python -I tools/cell_runs.py show [NAME ...]   what went by in them, step by step
           --screens DIR   save every screen of each run there: keep them here

It runs the phone with nothing of its owner (nv_items.home) and the made-up SIM
card, so all that it shows and sends is made up, and nothing leaves the
emulator. Each run has keys, the steps that have to go by in this order, texts
that the phone has to draw, and what has to be so at the end.
"""
import argparse
import concurrent.futures
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import cell  # noqa: E402
import gsm  # noqa: E402
import interface  # noqa: E402
import lcd  # noqa: E402
import ledger  # noqa: E402
import nv_items  # noqa: E402
import options  # noqa: E402
import simcard  # noqa: E402
import user_records  # noqa: E402

IMSI = simcard.SUBSCRIBER.imsi
PIN = "1:400 2:400 3:400 4:400 s:"
CARD_KEY, CARD_PLACE = "3f00/7f20/6f20", "3f00/7f20/6f7e"       # the key for the air, and where it was: 51.011 10.3.3, 10.3.17
BARS, BARS_LINE, LIT = range(3, 18, 3), 23, 180                 # where the five bars stand on the home screen


def bars(phone):
    """How many of the signal's bars are lit on the screen."""
    table = lcd.rgb888_table()
    return sum(min(table[phone.panel.fb[BARS_LINE * lcd.WIDTH + x]]) > LIT for x in BARS)


def in_ms(phone, ms, action):
    phone.schedule(ms * options.BLOCKS_PER_MS, action)


def louder(phone, dbm, place=0):
    phone.network.cells[place].level = dbm - cell.LEVELS[0] << 4


def page(phone):
    phone.network.page(IMSI)


REGISTERS = ("phone CHANNEL REQUEST", "network IMMEDIATE ASSIGNMENT", "phone LOCATION UPDATING REQUEST",
             "network AUTHENTICATION REQUEST", "phone AUTHENTICATION RESPONSE", "network CIPHERING MODE COMMAND", "phone CIPHERING MODE COMPLETE",
             "network LOCATION UPDATING ACCEPT", "phone TMSI REALLOCATION COMPLETE", "network MM INFORMATION",
             "network CHANNEL RELEASE")
ANSWERS = ("network PAGING REQUEST TYPE 1", "phone CHANNEL REQUEST", "phone PAGING RESPONSE", "network CIPHERING MODE COMMAND",
           "phone CIPHERING MODE COMPLETE", "network CHANNEL RELEASE")
NAME, REFUSED = "Made-up Net", "Emerg. call only"


class Run(NamedTuple):
    keys: str
    steps: tuple                                    # what has to go by, in this order
    done: object                                    # the phone at the end -> what is wrong with it, or None
    texts: tuple = ()                               # what it has to draw
    never: tuple = ()                               # steps that must not go by
    before: object = lambda phone: None             # what is done to the phone and its network first
    card: tuple = ("--sim-card",)
    who: simcard.Subscriber = simcard.SUBSCRIBER    # who is on the card
    level: int = -60                                # dBm
    items: dict = {}                                # what is in its storage at first: user_records.Show
    more: tuple = ()                                # other options of the emulator


def is_registered(phone, by=0, lit=5):
    """What is wrong with a phone that ought to be registered, on the screen, on the card and in the network."""
    member, card = phone.network.members[IMSI], phone.sim.card
    place = bytes(card.files[CARD_PLACE].data)
    if not member.registered or member.cell is not phone.network.cells[by]:
        return "the network doesn't have it"
    if place[:9] != bytes.fromhex(member.tmsi) + phone.network.area.pack() or place[10]:
        return "the card doesn't say that it registered, and where"
    if bytes(card.files[CARD_KEY].data) != member.key + bytes([member.sequence]):
        return "the card has another key for the air than the network"
    if bars(phone) != lit:
        return f"{bars(phone)} bars are lit"
    return None


def isnt_registered(phone):
    return "the network has it" if phone.network.members[IMSI].registered else None


def moved(phone):
    """It answered through the second cell, though it registered with the first."""
    if not phone.network.cells[1].clock or phone.network.answered_by is not phone.network.cells[1]:
        return "it wasn't the other cell that it answered"
    return is_registered(phone)


def weaker_and_weaker(phone):
    louder(phone, -110, 1)
    phone.lit = {}
    for n, level in enumerate((-60, -97, -100, -106)):
        in_ms(phone, 25_000 + 15_000 * n, lambda level=level: louder(phone, level))
        in_ms(phone, 25_000 + 15_000 * n + 14_000, lambda level=level: phone.lit.update({level: bars(phone)}))


def note_who_answers(phone):
    answered = phone.network.answered
    phone.network.answered_by = None

    def note(connection):
        phone.network.answered_by = connection.channel.cell
        answered(connection)
    phone.network.answered = note


def soon_full(phone):
    """The numbers of the cell's frames begin again while the phone registers."""
    phone.network.cells[0].begins = cell.HYPERFRAME - round(14_500 * 26 / 120)


RUNS = {
    "the phone registers": Run(PIN + "19000 s:2500", REGISTERS, is_registered, (NAME,)),
    "it is called, and answers": Run(
        PIN + "21000 s:2500", (*REGISTERS, *ANSWERS), is_registered, (NAME,), before=lambda phone: in_ms(phone, 23_000, lambda: page(phone))),
    "its cell gets weak, so it goes to the other": Run(
        PIN + "38000 s:2500", (*REGISTERS, *ANSWERS), moved, (NAME,),
        before=lambda phone: (note_who_answers(phone), in_ms(phone, 23_000, lambda: louder(phone, -98)), in_ms(phone, 42_000, lambda: page(phone)))),
    "the bars follow the level": Run(
        PIN + "26000 " + "R:15000 " * 4, REGISTERS,
        lambda phone: None if phone.lit == {-60: 5, -97: 3, -100: 2, -106: 1} else f"the bars by level are {phone.lit}",
        before=weaker_and_weaker),
    "the frames' numbers begin again meanwhile": Run(
        PIN + "19000 s:2500", (*REGISTERS, *ANSWERS), is_registered, (NAME,),
        before=lambda phone: (soon_full(phone), in_ms(phone, 21_000, lambda: page(phone)))),
    "a card with another key": Run(
        PIN + "15000 s:2500", (*REGISTERS[:5], "network AUTHENTICATION REJECT", "network CHANNEL RELEASE"), isnt_registered,
        (REFUSED,), never=("network LOCATION UPDATING ACCEPT",), who=simcard.Subscriber(IMSI, b"another made-up!")),
    "a card that the network doesn't know": Run(
        PIN + "15000 s:2500", (*REGISTERS[:3], "network LOCATION UPDATING REJECT", "network CHANNEL RELEASE"), isnt_registered,
        (REFUSED,), never=("network AUTHENTICATION REQUEST",), who=simcard.Subscriber("001010000000002", b"whose is it?????")),
    "no card": Run("s:12000 s:2500", (), isnt_registered, never=("phone CHANNEL REQUEST",), card=()),
}


def went_by(log):
    """The steps in a network's log: who, and what, without the bytes."""
    return [" ".join(re.split(r"\s{2,}", line)[:2]) for line in log]


def run(name, flash, screens=None, runs=RUNS):
    """(the problems, the network's log, how many bars are lit at the end)"""
    it, log, end = runs[name], [], []

    def prepare(phone):
        write = phone.network.log
        phone.network.log = lambda line: (write(line), log.append((phone.nblocks // options.BLOCKS_PER_MS, line)))
        if phone.sim.card:
            phone.sim.card.subscriber = it.who
            phone.sim.card.files["3f00/7f20/6f07"] = simcard.new_files(it.who)["3f00/7f20/6f07"]
        it.before(phone)

    def done(phone):
        end.extend((it.done(phone), bars(phone), phone.dsp.reported, phone.network.summary()))
        if screens:
            shutil.copytree(phone.args.out / "frames", screens / re.sub("[^A-Za-z0-9]+", "-", name), dirs_exist_ok=True)
    texts = user_records.drawn(user_records.Show(it.items, it.keys, ()), flash, interface.load(),
                               (*it.card, "--cell", str(it.level), *it.more), prepare, done)
    wrong, lit, reported, _ = end
    drawn, steps = " ".join(" ".join(texts).split()), went_by(line for _, line in log)
    problems = [f"{name}: the phone doesn't show {text!r}" for text in it.texts if text not in drawn]
    problems += [f"{name}: {step} went by" for step in it.never if step in steps]
    if wrong:
        problems.append(f"{name}: {wrong}")
    if reported:
        problems.append(f"{name}: the DSP says: {'; '.join(reported)}")
    rest = iter(steps)
    for step in it.steps:
        if step not in rest:
            problems.append(f"{name}: no {step} after the steps before it")
            break
    return problems, log, lit


def main(runs=RUNS, do=run, doc=__doc__):
    p = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["check", "show"])
    p.add_argument("names", nargs="*", metavar="NAME", help="some of the runs, by a part of their names")
    p.add_argument("--screens", type=Path, metavar="DIR")
    args = p.parse_args()
    names = [name for name in runs if not args.names or any(part in name for part in args.names)]
    if not names:
        p.error(f"the runs are: {'; '.join(runs)}")
    flash, problems, found = (options.default_dump() / "flash.bin").read_bytes(), [], {}
    with concurrent.futures.ProcessPoolExecutor(max_workers=nv_items.JOBS) as pool:
        home = pool.submit(nv_items.home, flash).result()
        for name, job in {name: pool.submit(do, name, home, args.screens) for name in names}.items():
            wrong, *found[name] = job.result()
            problems += wrong
    if args.command == "show":
        for name, (log, lit) in found.items():
            print(f"{name}:", *(f"  {ms:6d} ms  {line}" for ms, line in log), f"  {lit} bars", sep="\n")
    ledger.stop_on(problems)
    print(f"the phone did {len(names)} things with the made-up network, {sum(len(log) for log, _ in found.values())} steps in all")


if __name__ == "__main__":
    main()
