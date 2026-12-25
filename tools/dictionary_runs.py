#!/usr/bin/env python3
"""The parser of tools/dictionaries.py against the firmware's own text input, which
runs in the emulator on the dump's dictionaries (docs/RESOURCES.md).

usage: .venv/bin/python -I tools/dictionary_runs.py [LANGUAGE ...]

typed     keys are pressed in a message with the dictionary on, 1 to 7 for a
          word and then * for each further one: the word that the phone shows. It
          also says which bytes of the dictionary's head nothing read
calls     a thread of the firmware is borrowed, as in tools/drivers.py, to call
          0x0816e528, which finds the words for some keys: for each row of up to three
          keys, and for a row that takes each step of each state
entries   which entries of the resources 0x082773ec asks for, for every number
          of a language, and whether the firmware takes the dictionary that it
          never asks for

Without a LANGUAGE: English, Hindi, Bengali. What it prints are counts, and the keys of what differs.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import io
import itertools
import os
import random
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dictionaries  # noqa: E402
import drivers  # noqa: E402
import options  # noqa: E402
import resources  # noqa: E402
from resource_runs import ALLOC, Counts  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

FIND, LOAD, CHECK = 0x0816e528, 0x082773ec, 0x08161258      # a word; the parts; whether a dictionary is one
LANGUAGE_GET, OTHER_FIND, PARTS = 0x081d4f02, 0x08000aec, 0x043079a8
ASKED = LOAD + 0x16                     # behind the call of LANGUAGE_GET
PRESENT, PRESENTS = 0x042fa2a8, 0xb4    # a flag for each language
TEXT_ON, NUMBER, CAPITAL = 0x18, 0x7e, 0x40     # of the input's record; of a key in its row
FOUR_READ, BYTES_AT = 0x08160054, 0x0815f808    # what reads a dictionary: the next four bits, and bytes at an offset
WINDOW = 0x1b8, 0x1c0                   # where the next four bits are, in the input's record: the sum of two
REFUSED = 0x28
CHOICES = {"English": 1, "Hindi": 2, "Bengali": 3}      # how far down in the menu "Dictionary"
MENU = "10000:select,12500:select,14000:select,16000:lsoft,17000:down,17500:down,18000:down,18500:select"
READY, PRESS = 26_000, 350              # ms: the message waits for keys; from one key to the next
CALLS = 6                               # processes for the calls of a language
TYPED, SHOWN = 60, 8                    # so many rows are typed, with so many words of each at most


def dictionary_of(image, language):
    """(the number of its first part, the dictionary): the first one of the language."""
    entries = resources.decode(image).modules[0].others
    for first, _, data in dictionaries.parts(entries):
        found = dictionaries.Dictionary.decode(data)
        if dictionaries.LANGUAGES[found.language] == language:
            return first, found
    raise SystemExit(f"the image has no dictionary for {language}")


def rows_of(dictionary):
    """Every row of up to three keys, and the shortest one that takes each step of each state."""
    keys = range(len(dictionary.keys))
    rows = dict.fromkeys(row for n in (1, 2, 3) for row in itertools.product(keys, repeat=n))
    states, seen = collections.deque([((0, 0), ())]), {(0, 0)}
    while states:
        state, row = states.popleft()
        for key, step in dictionary.blocks[state[0]][state[1]].items():
            rows[(*row, key)] = None
            after = dictionaries.follow(state, step)
            if after not in seen:
                seen.add(after)
                states.append((after, (*row, key)))
    return list(rows)


def key_name(key):
    return str((key + 1) % 10)


class InputRun(drivers.CaseRun):
    """A message with a dictionary on. What is typed goes in as keys; script() then has the calls."""

    def __init__(self, args, dictionary, counts, part=None):
        self.dictionary, self.counts, self.part, self.input, self.opened = dictionary, counts, part, None, None
        self.done, self.asked = False, []
        super().__init__(args, {}, "script")

    def case_script(self):
        for address, handler in ((FIND, self.found), (LOAD, self.loaded), (OTHER_FIND, self.other), (ASKED, self.language)):
            self.uc.hook_add(UC_HOOK_CODE, self._guard(handler), begin=address, end=address)
        self.forced, self.read = None, set()
        if self.part is None:
            for address, handler in ((FOUR_READ, self.four_read), (BYTES_AT, self.bytes_read)):
                self.uc.hook_add(UC_HOOK_CODE, self._guard(handler), begin=address, end=address)
        else:
            self.script = self.entry_script() if self.part == "entries" else self.call_script()
            self.at(READY + 1000, self.step)

    def found(self, *_):
        self.input = self.input or self.reg(arm.UC_ARM_REG_R0)

    def loaded(self, *_):
        self.opened = self.reg(arm.UC_ARM_REG_R0)

    def other(self, *_):
        self.asked.append(self.reg(arm.UC_ARM_REG_R0) & 0xffff)

    def language(self, uc, *_):
        if self.forced is not None:
            uc.reg_write(arm.UC_ARM_REG_R0, self.forced)

    def four_read(self, *_):
        record = self.reg(arm.UC_ARM_REG_R0)
        self.read.add(sum(struct.unpack("<I", self.uc.mem_read(record + at, 4))[0] for at in WINDOW) // 2)

    def bytes_read(self, *_):
        size, at = self.reg(arm.UC_ARM_REG_R1), self.reg(arm.UC_ARM_REG_R2)
        self.read.update(range(at, at + size))

    def step(self, result=None):
        try:
            address, *arguments = self.script.send(result)
        except StopIteration:
            self.done = True
            self.stop("the script is done")
        else:
            self.call(address & ~1, *arguments, then=self.step, thumb=bool(address & 1))

    def half(self, address):
        return struct.unpack("<H", self.uc.mem_read(address, 2))[0]

    def text(self, address, length):
        return bytes(self.uc.mem_read(address, 2 * length)).decode("utf-16-le")

    # calls

    def call_script(self):
        room = yield ALLOC | 1, 0x100
        if not room or not self.input:
            raise SystemExit("no memory, or no input")
        complete, parent, count, keys, word = room, room + 4, room + 8, room + 0x10, room + 0x40
        for i, row in list(enumerate(rows_of(self.dictionary)))[self.part::CALLS]:
            capitals = (0,) if i % 2 else ()
            wanted = self.dictionary.words(row, capitals)
            self.uc.mem_write(keys, bytes(key | CAPITAL * (place in capitals) for place, key in enumerate(row)))
            found = []
            for number in range(1, dictionaries.WORDS + 2):
                if not (yield FIND, self.input, number, len(row), len(row), complete, parent, word, count, keys, CAPITAL):
                    break
                found.append(self.text(word, len(row)))
                if number == len(wanted):               # and the number it says itself
                    if self.half(count) != number:
                        found.append(None)
                    break
            self.counts.add("rows of keys looked up", found == wanted, "".join(map(key_name, row)))
            self.counts["words found by a call", True] += sum(a == b for a, b in zip(found, wanted))

    # entries

    def entry_script(self):
        """Every language, first with the flags of the phone, then as if it had a dictionary for each."""
        named = {entry for first, count, _ in self.whole for entry in range(first, first + count)}
        flags, kept = bytes(self.uc.mem_read(PRESENT, PRESENTS)), bytes(self.uc.mem_read(PARTS, 0x800))
        for name, value in (("asked for", flags), ("asked for if every language is there", b"\1" * PRESENTS)):
            self.uc.mem_write(PRESENT, value)
            found = {}
            for language in range(0x100):
                record = struct.unpack("<I", self.uc.mem_read(self.opened + TEXT_ON, 4))[0]
                self.uc.mem_write(record + 2, bytes([language]))        # so that it looks for no method
                self.asked, self.forced = [], language
                yield LOAD | 1, self.opened
                if entries := sorted(named & set(self.asked)):
                    found[language] = entries
            self.told.append(f"  {name}: " + "; ".join(f"{entries[0]} to {entries[-1]} for {language:#x}"
                                                        for language, entries in found.items()))
        self.uc.mem_write(PRESENT, flags)
        self.uc.mem_write(PARTS, kept)
        self.forced = None
        # each English one in the place of the first, as the firmware checks a dictionary when it opens it
        for first, count, data in self.whole:
            if struct.unpack_from("<H", data, 0x36)[0] != self.dictionary.language:
                continue
            places = []
            for entry in range(first, first + count):
                room = yield ALLOC | 1, 0x10
                yield OTHER_FIND | 1, resources.OWN | entry, room
                places.append(struct.unpack("<3I", self.uc.mem_read(room, 12))[2])
            self.uc.mem_write(PARTS + 4, struct.pack(f"<{count}I", *places))
            result = yield CHECK, self.input, 3, 0
            self.told.append(f"  the dictionary from entry {first} on: 0x08161258 returns {result:#x}")
        self.uc.mem_write(PARTS, kept)

    # typed

    def shown(self, row, number):
        """The word at the end of the text, and which one of the list it is."""
        text, codes, _, _, end, length = struct.unpack("<2I4H", self.uc.mem_read(self.input, 16))
        start = end - len(row)
        codes = self.uc.mem_read(codes + start, len(row))
        capitals = [i for i, code in enumerate(codes) if code & CAPITAL]
        words = self.dictionary.words(row, capitals)
        right = (length, self.half(self.input + NUMBER)) == (len(row), number) and self.text(text + 2 * start, length) == \
            words[number - 1]
        self.counts.add("words shown for typed keys", right, f"{''.join(map(key_name, row))}, word {number}")


def typed_rows(dictionary):
    """Rows of keys that have words, from 1 to 7 keys, always the same ones. A row with a key that only
    has signs isn't taken: such a key ends a word."""
    choose, rows = random.Random(196), []
    letters = [key for key in range(len(dictionary.keys)) if key not in dictionary.punctuation]
    while len(rows) < TYPED:
        row = tuple(choose.choice(letters) for _ in range(1 + len(rows) % 7))
        if dictionary.words(row):
            rows.append(row)
    return rows


def run(job):
    language, part = job
    image = (options.default_dump() / "unpacked" / "rsrc.bin").read_bytes()
    _, dictionary = dictionary_of(image, language)
    counts, now, keys, looks = Counts(), READY, [], []
    keys = [MENU, *(f"{20_000 + 500 * i}:down" for i in range(CHOICES[language])), "22500:select"]
    if part is None:
        for row in typed_rows(dictionary):
            presses = [*map(key_name, row), *["*"] * (min(SHOWN, len(dictionary.words(row))) - 1)]
            for i, press in enumerate(presses):
                keys.append(f"{now}:{press}")
                now += PRESS
                if i >= len(row) - 1:
                    looks.append((now - 20, row, i - len(row) + 2))
            keys.append(f"{now}:down")          # which ends the word
            now += 2 * PRESS
    else:
        keys.append(f"{READY}:4")
    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args(["--rtc-time", drivers.RTC, "--keys", ",".join(keys), "--out", out,
                                   "--max-blocks", str((now + 1000 if part is None else 90_000) * drivers.MS)])
        with contextlib.redirect_stdout(io.StringIO()):
            machine = InputRun(args, dictionary, counts, part)
            machine.whole, machine.told = dictionaries.parts(resources.decode(image).modules[0].others), []
            for at, row, number in looks:
                machine.at(at, machine.shown, row, number)
            machine.run()
    if part is None:
        unread = [at for at in range(0x20, dictionaries.HEAD.size) if at not in machine.read]
        machine.told.append("  bytes of the head that nothing read, behind the copyright line: "
                            + " ".join(f"{at:#x}" for at in unread))
    if machine.failed or part is not None and not machine.done:
        raise SystemExit(f"{language}: {machine.stop_reason}")
    return dict(counts), counts.differ, machine.told


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("languages", nargs="*", metavar="LANGUAGE", choices=[[], *CHOICES])
    args = p.parse_args()
    languages, differs = args.languages or list(CHOICES), False
    jobs = [(language, part) for language in languages for part in (None, *range(CALLS))] + [("English", "entries")]
    with concurrent.futures.ProcessPoolExecutor(max_workers=max(1, os.cpu_count() - 2)) as pool:
        found = dict(zip(jobs, pool.map(run, jobs)))
    for language in languages:
        total = Counts()
        for (one, _), (counts, wrong, _) in found.items():
            if one == language:
                total.update(counts)
                total.differ += wrong
        print(language, *total.lines(), *found[language, None][2], sep="\n")
        differs = differs or bool(total.differ)
    print("entries", *found["English", "entries"][2], sep="\n")
    if differs:
        raise SystemExit("something differs")


if __name__ == "__main__":
    main()
