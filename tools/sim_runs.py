#!/usr/bin/env python3
"""What the unmodified firmware does with the made-up SIM card of simcard.py
(docs/SIM.md): asks for its PIN, shows and writes its phone book and messages,
and opens its menu.

usage: .venv/bin/python -I tools/sim_runs.py check     all of RUNS (make sim), and docs/sim-commands.csv against them
       .venv/bin/python -I tools/sim_runs.py write     the first columns of docs/sim-commands.csv from the runs
           --screens DIR   save every screen of each run there: keep them here

It runs the phone with nothing of its owner (nv_items.home), so all that it
shows is made up. Each run has keys, texts that the phone has to draw, and what has to be on the card at the end.
"""
import argparse
import collections
import concurrent.futures
import csv
import io
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import interface  # noqa: E402
import ledger  # noqa: E402
import nv_items  # noqa: E402
import options  # noqa: E402
import simcard  # noqa: E402
import user_records  # noqa: E402

COMMANDS = ROOT / "docs" / "sim-commands.csv"
COLUMNS = "file", "commands", "answers", "what", "note"
CONTACTS, MESSAGES, CENTRE = "3f00/7f10/6f3a", "3f00/7f10/6f3c", "3f00/7f10/6f42"
JOBS = nv_items.JOBS


def code(digits):
    """Its keys, and OK."""
    return " ".join(f"{digit}:400" for digit in digits) + " s:4000 "


RIGHT = "1:400 2:400 3:400 4:400 s:4000 "
HOME = "1:400 2:400 3:400 4:400 s:19000 s:1000 "      # the card is read while the screen goes dark; the first key wakes it
SETTINGS = "s:1500 dx2 l s:1500 "
CONTACT = "2:1500 3:1500 s:2000 5x3:600 0:600 1:600 0:600 7:600 s:3500 "       # Ad, 5550107


class Run(NamedTuple):
    starts: tuple                               # the keys of each start; each is a new phone with the same card
    texts: tuple                                # what the last one has to draw
    kept: object = lambda card: True            # what has to be on the card then


def contact(card, name, number):
    return simcard.entry(name, number) in bytes(card.files[CONTACTS].data)


RUNS = {
    "a wrong PIN and the right one": Run(
        (code("1111") + RIGHT,), ("Enter PIN code. 3 tries left.", "Code error", "Enter PIN code. 2 tries left.", "Code accepted"),
        lambda card: card.pins[1].given and card.pins[1].tries == 3),
    "the PUK": Run(
        (code("1111") * 3 + code("11111111") + code("4321") * 2 + code("12345678") + code("4321") * 2,),
        ("1 try left.", "Enter PUK code. 10 tries left.", "Enter PUK code. 9 tries left.", "Enter new PIN code:",
         "Verify new PIN code:", "Code accepted"),
        lambda card: card.pins[1].code == simcard.typed("4321") and card.pins[1].puk_tries == 10),
    "the phone book": Run(
        (HOME + "s:1500 u s:1500 s:2000 dx3 s:2000",), ("Asha Made-Up", "+15550100102", "आशा", "Chitra Test", "5550104")),
    "a contact saved on the card, and read back by another phone": Run(
        (HOME + "s:1500 u s:1500 dx3:1000 s:2000 d:1000 s:2000 " + CONTACT, HOME + "s:1500 u s:1500 s:2000 s:2000"),
        ("Ad", "5550107"), lambda card: contact(card, "Ad", "5550107")),
    "a contact deleted": Run(
        (HOME + "s:1500 u s:1500 dx4:900 s:2000 s:2000 s:2000 s:3000",), ("Deleted",),
        lambda card: not contact(card, *simcard.CONTACTS[0]) and contact(card, *simcard.CONTACTS[1])),
    "messages read, and one deleted": Run(
        (HOME + "s:1500 s:1500 d:1500 s:2000 s:3000 R:2000 d:1500 s:4000 L:2000 s:2000 s:4000",),
        ("A second message,", "Hello from the SIM", "Delete message?", "Deleted"),
        lambda card: [card.files[MESSAGES].data[176 * n] for n in range(3)] == [0, 1, 0]),
    "the centre for messages": Run(
        (HOME + "s:1500 s:1500 dx8:1200 s:2000 d:1000 s:2000 R:700 8:1500 s:4000",), (simcard.CENTRE, "Centre number saved"),
        lambda card: simcard.number_bytes("+15550100198")[:8] in bytes(card.files[CENTRE].data)),
    "the card's menu": Run(
        (HOME + "s:1500 dx4 s:2500 s:4000 s:4000 d:1500 s:4000 2:1500 2:1500 s:4000 s:4000 d:1500 s:3000 d:1500 s:4000 s:3000",),
        ("Made-up SIM", "A made-up card for the emulator.", "Your name?", "Hello, aa!", "Colours", "You picked Green.")),
    "the PIN changed": Run(
        (HOME + SETTINGS + "dx6 s:1500 dx4 s:2000 d:1200 s:2000 " + code("1234") + code("4321") * 2, code("4321")),
        ("Code accepted",), lambda card: card.pins[1].code == simcard.typed("4321")),
    "the PIN switched off, so the next start doesn't ask": Run(
        (HOME + SETTINGS + "dx6 s:1500 s:2000 d:1500 s:3000 " + RIGHT, "s:1500"), ("Messages",),
        lambda card: not card.pins[1].on),
    "the PIN switched on again": Run(
        (HOME + SETTINGS + "dx6 s:1500 s:2000 d:1500 s:3000 " + RIGHT,
         SETTINGS + "dx6 s:1500 s:2000 u:1500 s:3000 " + RIGHT), ("PIN request", "Done"),
        lambda card: card.pins[1].on),
    "the PIN2 changed": Run(
        (HOME + SETTINGS + "dx6 s:1500 dx4 s:2000 d:1200 d:1200 s:2000 " + code("5678") + code("4321") * 2,),
        ("Enter PIN2 code. 3 tries left.", "PIN code changed"), lambda card: card.pins[2].code == simcard.typed("4321")),
    "fixed dialling": Run(
        (HOME + SETTINGS + "dx4 s:1500 dx5:1000 s:2000 u:1000 s:2000 " + code("5678"),
         HOME + "5x3:600 0 1 0 5 c:5000 e:2000 5x3:600 0 1 0 9 c:4000"),
        ("Call not allowed", "Made-up fixed"), lambda card: not card.files[CONTACTS].valid),
}


def run(name, flash, screens=None):
    """(the problems, what the phone asked the card)"""
    it, found, asked, card = RUNS[name], [], [], None
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "card.json"

        def done(phone):
            nonlocal card
            card = phone.sim.card
            if screens:
                shutil.copytree(phone.args.out / "frames", screens / re.sub("[^A-Za-z0-9]+", "-", name) / str(n),
                                dirs_exist_ok=True)
        for n, keys in enumerate(it.starts, 1):
            found = user_records.drawn(user_records.Show({}, keys, ()), flash, interface.load(), ("--sim-card", str(path)),
                                       lambda phone: setattr(phone.sim.card, "log", asked.append), done)
        again = simcard.Card(path)
    texts = " ".join(" ".join(found).split())
    problems = [f"{name}: the phone doesn't show {text!r}" for text in it.texts if text not in texts]
    if not it.kept(card):
        problems.append(f"{name}: the card isn't as it has to be after it")
    if again.kept() != card.kept():
        problems.append(f"{name}: the file doesn't have what the card has")
    return problems, [(e.file, e.name, e.status.hex()) for e in asked if e != "reset"]


def rows_of(asked):
    """file -> (its commands, their answers) as docs/sim-commands.csv has them. The
    commands that are about no file are under their name."""
    seen = collections.defaultdict(lambda: (set(), set()))
    for file, command, status in asked:
        about = file if command.split()[0] in ("SELECT", "READ", "UPDATE", "GET", "INVALIDATE", "REHABILITATE", "SEEK") else command
        commands, answers = seen[about]
        commands.add(command)
        answers.add(f"{status[:2]}xx" if status[:2] in ("9f", "91") else status)
    return {about: ("; ".join(sorted(c)), " ".join(sorted(a))) for about, (c, a) in sorted(seen.items())}


def table():
    with open(COMMANDS, newline="") as f:
        return {row["file"]: row for row in csv.DictReader(f)}


def render(rows):
    out = io.StringIO()
    writer = csv.DictWriter(out, COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["check", "write"])
    p.add_argument("--screens", type=Path, metavar="DIR")
    args = p.parse_args()
    flash = (options.default_dump() / "flash.bin").read_bytes()
    problems, asked = [], []
    with concurrent.futures.ProcessPoolExecutor(max_workers=JOBS) as pool:
        home = pool.submit(nv_items.home, flash).result()
        for job in [pool.submit(run, name, home, args.screens) for name in RUNS]:
            wrong, came = job.result()
            problems += wrong
            asked += came
    seen, listed = rows_of(asked), table() if COMMANDS.exists() else {}
    if args.command == "write":
        COMMANDS.write_text(render([dict.fromkeys(COLUMNS, "") | listed.get(about, {}) | dict(file=about, commands=c, answers=a)
                                    for about, (c, a) in seen.items()]))
    else:
        problems += [f"docs/sim-commands.csv: {about}: the runs have {seen.get(about)}, the file {found}"
                     for about in sorted(seen.keys() | listed.keys())
                     if seen.get(about) != (found := (listed[about]["commands"], listed[about]["answers"]) if about in listed else None)]
        problems += [f"docs/sim-commands.csv: {about}: no note says why the card answers {row['answers']}"
                     for about, row in listed.items() if row["answers"][0] == "6" or "9404" in row["answers"] if not row["note"]]
    ledger.stop_on(problems)
    print(f"the phone did {len(RUNS)} things with the made-up card, and sent {len(asked)} commands, about {len(seen)} files and others")


if __name__ == "__main__":
    main()
