#!/usr/bin/env python3
"""Whether records.py reads and writes the owner's records as the phone does
(docs/RECORDS.md).

usage: .venv/bin/python -I tools/user_records.py check     all of it (make records); about a minute
       .venv/bin/python -I tools/user_records.py counts    the fields of each kind, and your dump's records

check compares docs/records.csv and the catalogue with the layouts, and the alphabet of
short messages with the firmware's. It takes every record of your dump apart
and puts it together again, the deleted ones too. Then it writes records with
made-up contents into the storage of a phone with nothing of its owner (nv_items.home), starts it and
reads the texts that it draws, and lets it save long messages, to compare how it splits them.

Your dump holds your messages, contacts, call log and codes: names of kinds,
counts and yes or no are all that this prints of it.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import csv
import io
import re
import struct
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import coverage  # noqa: E402
import emu  # noqa: E402
import interface  # noqa: E402
import ledger  # noqa: E402
import nv_items  # noqa: E402
import nvstore  # noqa: E402
import options  # noqa: E402
import records  # noqa: E402
import savedphone  # noqa: E402
import segments  # noqa: E402
import uirun  # noqa: E402
from records import Phone, split  # noqa: E402
from unicorn import UC_HOOK_CODE, UcError  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

FIELDS = ROOT / "docs" / "records.csv"
COLUMNS = "records", "offset", "size", "field", "what", "seen", "evidence"
ALPHABET, ALPHABET_MORE = 0x0829a23c, 0x0829a33c        # 128 characters of 16 bits each
DRAWN = 0x080560f6      # in the function that draws a line; the text is behind the pointer at sp + 4
JOBS = 6                # beside other work on the machine


# docs/records.csv

def table(path=FIELDS):
    with open(path, newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def is_unknown(field):
    return field.rsplit(".", 1)[-1].startswith(records.UNKNOWN)


def against_layouts(lines):
    """What is wrong with docs/records.csv: every field of every kind is in one line."""
    told = collections.defaultdict(list)
    for line in lines:
        what = f"{line['records']}: {line['field']}"
        if tuple(line) != COLUMNS:
            yield f"docs/records.csv: the first line should be {','.join(COLUMNS)}"
            return
        for name in line["records"].split():
            told[name].append((int(line["offset"], 16), int(line["size"]), line["field"]))
        if is_unknown(line["field"]) != (line["seen"] == ""):
            yield f"{what} is {line['seen'] or 'neither observed nor inferred'}"
        if line["seen"] not in ("", "observed", "inferred"):
            yield f"{what} is {line['seen']!r}"
        if line["seen"] and not line["what"]:
            yield f"{what} says nothing"
        if not re.fullmatch(r"0x[0-9a-f]{8}( 0x[0-9a-f]{8})*", line["evidence"]):
            yield f"{what} cites no address"
    kinds = {k.name: k for k in records.KINDS_OF_ITEMS}
    yield from (f"docs/records.csv has {name}, which records.py lacks" for name in sorted(told.keys() - kinds.keys()))
    for name, kind in kinds.items():
        if told[name] != list(records.fields(kind.layout)):
            yield f"docs/records.csv and records.py have other fields for {name}"


def against_catalogue(rows):
    """The kinds have the names, the items and the sizes of docs/nv-items.csv, and every row of the owner's
    data has a kind."""
    kinds = {(k.first, k.last): k for k in records.KINDS_OF_ITEMS}
    for row in rows:
        kind = kinds.pop((row.first, row.last), None)
        size = "" if kind and kind.layout.open else str(kind.layout.size) if kind else None      # an open one has no size of its own
        if kind and (kind.name, size) != (row.name, row.size):
            yield f"{row.first:#x} is {row.name} of {row.size or 'any'} bytes, not {kind.name} of {size or 'any'}"
        if row.holds == "user" and not kind:
            yield f"{row.first:#x}: records.py has no kind for {row.name}"
    yield from (f"docs/nv-items.csv has no row {first:#x}-{last:#x}" for first, last in kinds)


def against_alphabet(read):
    def characters(address):
        return read(address, 256).decode("utf-16-le")
    if characters(ALPHABET) != records.GSM:
        yield "the firmware has another alphabet for messages than records.py"
    # a place without a character is a space there, and so is the page break
    ours = "".join(" " if n in (10, 27) else records.GSM_MORE.get(n, " ") for n in range(128))
    if characters(ALPHABET_MORE) != ours:
        yield "the firmware has another second table for messages than records.py"


# your dump: counts only

class Count(NamedTuple):
    live: int
    deleted: int
    same: int           # come back from read() and write()
    irregular: int      # have bytes that no value stands for


def counted(running):
    """name -> Count of the records of a RunningNV, the deleted ones too."""
    found = collections.defaultdict(lambda: [0, 0, 0, 0])
    names = {k.name for k in records.KINDS_OF_ITEMS}
    for sector in running.sectors:
        for record in sector.records:
            kind = records.of(record.item) if 0 < record.item <= nvstore.LAST_ITEM else None
            if kind is None or kind.name not in names:
                continue
            count = found[kind.name]
            count[0 if record.counts else 1] += 1
            if len(record.data) == kind.layout.size or kind.layout.open and len(record.data) > kind.layout.size:
                values = kind.read(record.data)
                count[2] += kind.write(values) == record.data
                count[3] += records.irregular(values) > 0
    return {name: Count(*count) for name, count in found.items()}


def summary(lines, counts):
    """A line for each kind that has something of the owner or that the dump has: its fields and records."""
    named, unknown = collections.Counter(), collections.Counter()
    for line in lines:
        for name in line["records"].split():
            (unknown if is_unknown(line["field"]) else named)[name] += 1
    yield f"{'kind':24}{'named':>7}{'unknown':>9}{'records':>9}{'deleted':>9}{'the same':>10}"
    for kind in records.KINDS_OF_ITEMS:
        n = counts.get(kind.name, Count(0, 0, 0, 0))
        yield f"{kind.name:24}{named[kind.name]:7}{unknown[kind.name]:9}{n.live:9}{n.deleted:9}{n.same:10}"
    yield (f"{len(records.KINDS_OF_ITEMS)} kinds, {len(lines)} fields, {sum(is_unknown(x['field']) for x in lines)} of them"
           f" unknown; {sum(c.live for c in counts.values())} records and {sum(c.deleted for c in counts.values())}"
           f" deleted ones, {sum(c.same for c in counts.values())} the same after reading and writing")


def against_dump(counts):
    """The phone leaves no bytes that no field stands for; the factory left some behind a name."""
    factory = {row.name for row in nvstore.catalogue() if row.fixed}
    for name, n in counts.items():
        if n.same != n.live + n.deleted:
            yield f"{n.live + n.deleted - n.same} records of {name} in the dump don't come back the same"
        if n.irregular and name not in factory:
            yield f"{n.irregular} records of {name} in the dump have bytes that no field stands for"


# the made-up phone

class Show(NamedTuple):
    """Records, what is done to see them, and the texts that the phone has to draw then."""
    items: dict         # item -> the fields of its record that aren't zero
    keys: str           # as nv_items.keys has them; with uirun.HOME_MS, the home screen, before the first
    texts: tuple
    window: str = ""    # opened first, for what no menu leads to
    before: tuple = ()  # functions to call before that


def digits(n):
    return n % 10 << 4 | n // 10


def came(text, number="+15550100123", reference=1):
    """The Packets of a message that was received."""
    time = bytes(map(digits, (22, 12, 31, 18, 45, 0))) + b"\x22"
    kind = 0x91 if number.startswith("+") else 0x81
    return [p._replace(kind=records.DELIVER, first=p.first & records.HEADER | 4, validity=b"", times=(time,),
                       address=Phone(number.lstrip("+"), kind)) for p in split(text, reference)]


def message(packet, state):
    written = dict(year=22, month=12, day=31, hour=18, minute=45) if state > records.UNREAD else {}
    return dict(packet=packet, state=state, reference=0xff if packet.kind == records.DELIVER else packet.reference,
                written=written)


def places(first, entries):
    return dict(enumerate(entries, first))


LONG = "This made-up text is longer than one message, so it comes in parts. " * 5 + "Made-up end."
HINDI = "\u0928\u092e\u0942\u0928\u093e"
CONTACTS = {0x547: dict(number=1, storage=1, number_kind=1, phone=Phone.of("+15550100126"), name="Asha Made-Up"),
            0x548: dict(number=2, storage=1, number_kind=1, phone=Phone("5550102"), name=HINDI)}
CALLS = [dict(has_number=1, number="5550102", plan=1, times=[725000000], durations=[65], times_count=1, log=records.DIALLED),
         dict(has_number=1, number="15550100127", type=1, plan=1, times=[724900000, 724910000], times_count=2,
              log=records.MISSED),
         dict(has_number=1, number="5550104", plan=1, times=[724800000], durations=[10], times_count=1, log=records.RECEIVED),
         dict(emergency=1, has_number=1, number="112", plan=1, times=[724700000], times_count=1, log=records.DIALLED)]
LOG = {0x51a: dict(count=4), **places(0x51b, [dict(calls=CALLS), {}, {}, {}]), 0x516: dict(seconds=65),
       0x517: dict(seconds=3675), 0x518: dict(seconds=10), 0x519: dict(seconds=3665), **CONTACTS}
MONDAY = dict(year=2023, month=1, day=2)
SUNDAY = dict(year=2023, month=1, day=1)
ALARMS = [dict(used=1, on=1, kind=records.RINGS, time=dict(hour=6, minute=45), repeat=2, days=0x3e, next=MONDAY),
          *(dict(used=1, kind=records.RINGS, time=dict(hour=9)) for _ in range(9)),
          dict(used=1, on=1, kind=records.REMINDS, first=SUNDAY, time=dict(hour=20, minute=15), next=SUNDAY, last=SUNDAY)]
MESSAGES, SETTINGS, SENT = "s:1500 s:1500 ", nv_items.SETTINGS, Phone("5550101", 0x81)
GAMES = "s:1500 dx3 "
SHOWS = {
    "messages": Show({0x2ee: message(came("Made-up one")[0], records.READ),
                      0x2ef: message(came(HINDI, "5550103")[0], records.UNREAD)},
                     MESSAGES + "d s:2000 s:2500 R:2000 d s:2500", ("Made-up one", HINDI, "+15550100123", "5550103")),
    "a long message": Show(places(0x2ee, [message(p, records.READ) for p in came(LONG, reference=7)]),
                           MESSAGES + "d s:2000 s:2500 dx30:200", ("This made-up text", "Made-up end.")),
    "a sent message": Show({0x2ee: message(split("Made-up sent", address=SENT)[0], records.SENT)},
                           MESSAGES + "dx2 s:2000 s:2500", ("Made-up sent", "5550101")),
    "a draft": Show(places(0x2ee, [message(p, records.UNSENT) for p in split("Made-up draft")]),
                    MESSAGES + "dx3 s:2000 s:2500", ("Made-up draft",)),
    "a template": Show({0x2dd: dict(templates=[dict(text="Made-up template")])}, "d s", ("Made-up template",), "06:0008"),
    "a broadcast": Show({0x4e2: dict(text="Made-up broadcast", time=dict(hour=9, minute=5),
                                     date=dict(day=30, month=12, year=2022)), 0x2e5: dict(counts=[1])},
                        "d s d", ("Made-up broadcast", "30.12.2022"), "06:0048"),
    "a list of people": Show({0x2ed: dict(count=1, lists=[dict(members_count=1, name="Friends", members=[
                                  dict(number="5550108", name="Made-up Ben")])])},
                             MESSAGES + "dx4 s:2000 s:2000 s:1500 s:1500", ("Friends", "Made-up Ben")),
    "the counts of messages": Show({0x2ec: dict(sent=12, received=34)}, "d s", ("12", "34"), "06:006f"),
    "contacts": Show(CONTACTS, "s:1500 u s:1500 s:2000 s:2000", ("Asha Made-Up", HINDI, "+15550100126")),
    "a group": Show({0x537: dict(used=1, name="Made-up group")}, "d", ("Made-up group",), "0d:000d"),
    "a favourite": Show({**CONTACTS, 0x526: dict(used=1, contact=1, storage=1)}, "s:1500 u s:1500 d s:2000 s:2000",
                        ("Asha Made-Up",)),
    "screened numbers": Show({0x52e: dict(count=2, numbers=["5550106", "5550107"])}, "s:1500 u s:1500 dx6 s:2000",
                             ("5550106", "5550107")),
    "the call log": Show(LOG, "s:1500 u l s:2000 s:2000 R:1500 d s:2000 R:1500 d s:2000 d", (HINDI, "+15550100127", "5550104", "Emergency call")),
    "the times of calls": Show(LOG, "d d d", ("00:01:05", "00:00:10", "01:01:05"), "0b:003f"),
    "an alarm": Show({0xd31: dict(alarms=ALARMS), 0xd73: {}, 0xd74: {}}, "R:2000 s:2000", ("06:45",)),
    "a reminder": Show({0xd31: dict(alarms=ALARMS), 0xd3c: dict(text="Made-up reminder")}, "s:1500 d s:1500 L:1500 d s:2000",
                       ("Made-up reminder", "08:15")),
    "radio stations": Show({0x4ed: dict(name="Made-up FM", frequency=9870), 0x4ee: dict(frequency=10150)},
                           "s:1500 l s:3000 s:2000 d s:2000 s:2000", ("Made-up FM", "101.50 MHz")),
    "the welcome note": Show({0xdab: dict(text="Made-up welcome")}, SETTINGS + "dx5 s:1500 dx3 s:2000", ("Made-up welcome",)),
    "a profile": Show({0xd9f: dict(name="Made-up mode", own=1, ringing_way=4, ringing_volume=3, ringing_tone=dict(tone=3)),
                       0xd9b: dict(profile=2)}, SETTINGS + "dx2 s:2000", ("Made-up mode",)),
    "the SOS message": Show({0xd89: dict(text="Made-up call for help")}, "d s", ("Made-up call for help",), "26:0142"),
    "the SOS numbers": Show({0xd8a: dict(numbers=["5550110", "5550111"])}, "s d", ("5550110",), "26:013f"),
    "the SIM's name": Show({0xd8f: dict(name="Made-up SIM")}, "s", ("Made-up SIM",), "26:0033"),
    "the blacklist": Show({0xd7b: dict(count=1, entries=[dict(name="Made-up Cal", number="5550112")])}, "d s d",
                          ("Made-up Cal", "5550112"), "26:0122", (0x0818f5ec, 0x08190c1c)),
    "the whitelist": Show({0xd7f: dict(count=1, entries=[dict(name="Made-up Dev", number="5550113")])}, "d s d",
                          ("Made-up Dev", "5550113"), "26:012a", (0x0818f5b0, 0x08190e86)),
    "the results of Snake": Show({0xd51: dict(scores=[[123, 50, 4, 3, 2], [77]])}, "d d", ("123", "77"), "24:0003"),
    "the results of Doodle": Show({0xd4b: dict(used=1, sound=1, scores=[321, 54, 7], trials=3)},
                                  GAMES + "s:4000 dx3 s:2000 dx3 s:2000", ("Classic Game: 321", "Jungle Game: 54", "Space Game: 7")),
    "the results of the racing game": Show({0xd4d: dict(used=1, sound=1, scores=[321], trials=2)},
                                           GAMES + "l s:4000 s:2000 d s:2000 dx3", ("321",)),
    "the free games of Tetris": Show({0xd4e: dict(used=1, sound=1, trials=4)}, "s:1500 dx2 r s:4000 d",
                                     ("Play 4 free",)),
}


def written(items, flash):
    """The flash with records of these fields."""
    storage = nvstore.Storage(flash)
    for item, values in items.items():
        kind = records.of(item)
        storage.running.write(item, kind.write(kind.make(**values)))
    return storage.to_flash()


def drawn(show, flash, ui, more=(), prepare=lambda phone: None, done=lambda phone: None):
    """The texts that the made-up phone draws after the keys. more: options of the emulator;
    prepare and done get the phone before and after."""
    texts = []
    with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        common = ["--rtc-time", coverage.EXTRA_RTC, "--keys", "", "--out", out]
        saved = savedphone.SavedPhone(Path(out) / "phone", options.default_dump() / "flash.bin", log=lambda _: None)
        saved.save(written(show.items, flash))
        phone = uirun.Phone(options.parse_args([*common, *more, "--state", str(saved.path)]))
        prepare(phone)

        def draws(uc, *_):
            place, = struct.unpack("<I", uc.mem_read(phone.reg(arm.UC_ARM_REG_SP) + 4, 4))
            text, size = struct.unpack("<IH", uc.mem_read(place, 6))
            if 0 < size < 2000:
                with contextlib.suppress(UcError):      # a few point to a text that isn't paged in
                    texts.append(bytes(uc.mem_read(text, 2 * size)).decode("utf-16-le", "replace").split("\0")[0])
        phone.uc.hook_add(UC_HOOK_CODE, phone._guard(draws), begin=DRAWN, end=DRAWN)
        start = uirun.HOME_MS
        if show.window:
            windows = {r.window: int(r.table, 16) for r in ui.tables["windows.csv"] if r.table}
            for n, function in enumerate((*show.before, None)):
                call = (function,) if function else (uirun.OPEN, windows[show.window], 0)
                phone.at(start + 300 * n, phone.call, *call)
            start += 300 * len(show.before) + 1500
        pressed, end = nv_items.keys(show.keys, start)
        for ms, key in (part.split(":") for part in pressed.split(",")):
            phone.at(int(ms), phone.keypad.press, key)
            phone.at(int(ms) + uirun.KEY_MS, phone.keypad.release, key)
        phone.at(end, phone.stop, "shown")
        phone.loop()
        done(phone)
    if phone.stop_reason != "shown":
        raise SystemExit(f"the emulator failed: {phone.stop_reason}")
    return texts


def shows(name, flash):
    """The problems with one of SHOWS."""
    show = SHOWS[name]
    found = " ".join(" ".join(drawn(show, flash, interface.load())).split())      # a longer text comes as lines
    return [f"{name}: the phone doesn't show {text!r}" for text in show.texts if text not in found]


# how the phone splits a text: typed on it, saved as a draft and read again

PAIR = "2:260 3:260 "                                   # two letters, a and d
SIGN = "L:1200 s:1200 d:700 s:1200 dx3:400 "            # the list of signs, on its fourth line: the first is the pound
EURO, RUPEE = SIGN + "r:400 s:1200 ", SIGN + "rx4:400 s:1200 "
TYPED = {
    "a sign of two codes that no longer fits a part": PAIR * 76 + EURO + PAIR * 10,
    "a sign that makes the text one of 16 bits": PAIR * 4 + "2:260 " + RUPEE + PAIR * 33,
    "a text that just fits one message": PAIR * 79 + EURO,
    "one of 16 bits that just fits": PAIR * 34 + "2:260 " + RUPEE,
}


def splits(name, flash):
    pressed, ms = nv_items.keys(MESSAGES + "s:1500 " + TYPED[name] + "L:1500 d s:1500")
    _, machine = nv_items.run_phone(nv_items.started(ms, pressed), flash, replay=False)
    items = nvstore.Storage(bytes(machine.flash)[:nvstore.FLASH_SIZE]).running.items()
    kind = records.of(0x2ee)
    packets = [kind.read(items[item])["packet"] for item in range(0x2ee, 0x2f8) if item in items]
    if not packets:
        return [f"{name}: the phone saved nothing"]
    [(text, _)] = records.whole(packets)
    ours = split(text or "", packets[0].part[0] if packets[0].part else 1)
    same = [(p.text, p.header, p.coding) for p in ours] == [(p.text, p.header, p.coding) for p in packets]
    return [] if same else [f"{name}: the phone splits it in another way"]


def check(dump):
    flash, lines = (dump / "flash.bin").read_bytes(), table()
    parts = segments.load(dump)

    def read(address, size):
        part = next(p for p in parts if p.address <= address < p.address + len(p.data))
        return part.data[address - part.address:][:size]
    counts = counted(nvstore.Storage(flash).running)
    print(*summary(lines, counts), sep="\n")
    problems = [*against_layouts(lines), *against_catalogue(nvstore.catalogue()), *against_alphabet(read), *against_dump(counts)]
    with concurrent.futures.ProcessPoolExecutor(max_workers=JOBS) as pool:
        home = pool.submit(nv_items.home, flash).result()
        for job in [*(pool.submit(splits, name, home) for name in TYPED), *(pool.submit(shows, name, home) for name in SHOWS)]:
            problems += job.result()
    ledger.stop_on(problems)
    print(f"the made-up phone shows what records.py wrote, {len(SHOWS)} times, and splits {len(TYPED)} texts as it does")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["check", "counts"])
    if p.parse_args().command == "check":
        check(options.default_dump())
        return
    flash = (options.default_dump() / "flash.bin").read_bytes()
    print(*summary(table(), counted(nvstore.Storage(flash).running)), sep="\n")


if __name__ == "__main__":
    main()
