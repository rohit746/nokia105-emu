#!/usr/bin/env python3
"""The messages between the phone's tasks: who sends which signal into which
queue, traced in the emulator and compared with docs/queues.csv and
docs/messages.csv (docs/MESSAGES.md).

usage: .venv/bin/python -I tools/messages.py trace
           what the runs of RUNS put into queues and took out, one line for each
           queue, signal and thread: how often, and the call that sent it
       .venv/bin/python -I tools/messages.py check
           compare the two files with those runs and with the firmware: every
           message seen has a row and every row marked observed was seen; every
           call that sends and every call that creates a queue is listed; the
           handlers are those of the firmware's own tables
       .venv/bin/python -I tools/messages.py table
           the two files as the table of queues in docs/MESSAGES.md

The first two need dump/unpacked (docs/DUMPING.md) and take under a minute. Only
the signal's number is read of a message, never what it carries.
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
import ledger  # noqa: E402
import options  # noqa: E402
import regress  # noqa: E402
import segments  # noqa: E402
import threadx  # noqa: E402
import tracks  # noqa: E402
from unicorn import UC_HOOK_BLOCK  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

QUEUES, MESSAGES = ROOT / "docs" / "queues.csv", ROOT / "docs" / "messages.csv"
OBSERVED, INFERRED = "observed", "inferred"
INTERRUPT, SETUP = "interrupt", "set-up"    # senders that are no thread
NOBODY = "-"                                # a signal that is handled, but no call was found that sends it
ANY = "*"                                   # a sender that passes on numbers from outside

SIGNAL_SEND = 0x00019340                    # os_signal_send: every signal goes into its queue here
QUEUE_CREATE, QUEUE_SEND, QUEUE_RECEIVE = 0x0405c9fc, 0x0405cdec, 0x0405cb80
CREATE = 0x00018da0, 0x00019492, 0x0001970a     # a thread with its queue
# calls of SIGNAL_SEND that no message goes through: the callbacks of two services
# (docs/MESSAGES.md) for subscribers that give none of their own. No task
# subscribes to service 2, and all that subscribe to the keypad's give one.
UNUSED = {0x0403befe, 0x0403f1d6}
# the extra runs of tools/coverage.py in which a message is seen that the scenarios lack
EXTRA = ("app calls", "app clock", "app radio", "app messages", "app settings", "settings wallpaper", "call dial")

# Where the firmware lists the handlers of a task's signals. A table is either
# pairs of a number and a function, or all numbers and then, elsewhere, a
# function for each: one after the other for every state the task can be in.
NO_HANDLER = {0, 0x081fef02, 0x0402cfb0}    # nothing, and what does nothing


class Table(NamedTuple):
    numbers: int                            # where they are; below 0x10000, the first of numbers in a row
    count: int
    functions: int = None                   # None: pairs
    states: int = 1
    width: int = 4                          # of a number, in bytes


TABLES = {"Q_P_MN": Table(0x0829ab2c, 305, 0x0829aff0),
          "Q_P_NVSMS": Table(0x0811d7e0, 7, 0x0811d7fc, 2),
          "Q_P_RRC": Table(0x040a1408, 82),
          "Q_P_processMM": Table(0x082a8050, 48),
          "Q_P_CC": Table(0x082a7f90, 24),
          "Q_P_DL": Table(0x082a8264, 13),
          "Q_P_SCT": Table(0x043039c4, 5),
          "Q_P_LAYER1": Table(0x0c01, 105, 0x04099150, 9),
          "Q_P_CALIBRATION": Table(0x0409a780, 35, 0x0409a7c8, 10, 2)}
# the handlers of T_P_MN that look a signal up again, by the state of what it is about
BY_STATE = {0x081f49f4: Table(0x0811c878, 52, 0x0811c948, 9),       # the network
            0x080706fc: Table(0x082a7934, 43, 0x082a79e0, 8),       # a call, asked by a task
            0x0807083c: Table(0x082a7934, 43, 0x082a79e0, 8),       # a call, told by T_P_CC
            0x081f985a: Table(0x0811d714, 17, 0x0811d758, 2),       # supplementary services
            0x080749e6: Table(0x0811d110, 31, 0x0811d18c, 5),       # SMS
            0x08079bf8: Table(0x082a7f40, 6, 0x082a7f58, 2)}        # cell broadcast


class Message(NamedTuple):
    """A row of docs/messages.csv."""
    queue: str
    signal: str     # four hexadecimal digits, or ANY
    name: str
    sender: str
    seen: str
    sent_at: str    # the calls that send it
    handler: str    # the functions it goes to


class QueueRow(NamedTuple):
    """A row of docs/queues.csv."""
    queue: str
    task: str
    id: str
    capacity: str
    seen: str
    created_at: str     # the calls that create it
    entry: str          # the task's function
    takes: str


# the runs

class Tracer(emu.Machine):
    """A run that counts what goes into queues and what comes out."""

    def __init__(self, args):
        self._skip_outputs = True
        super().__init__(args)
        self.lcdc.max_frames = 0
        self.sent = collections.Counter()       # (queue, signal, sender, call) -> how often
        self.received = collections.Counter()   # (queue, signal, receiver) -> how often
        self.queues = {}                        # name -> capacity
        self.signal_calls = {}                  # caller() -> the call of SIGNAL_SEND it is in
        self.takings = {}                       # (stack pointer, return address) -> queue, where the message goes
        self.returns = set()
        for address, seen in ((SIGNAL_SEND, self.on_signal), (QUEUE_CREATE, self.on_create), (QUEUE_SEND, self.on_send),
                              (QUEUE_RECEIVE, self.on_receive)):
            self.watch(address, seen)

    def watch(self, address, seen):
        """Calls seen whenever a block starts at address. A block hook, unlike a
        code hook, leaves the blocks and so the clock as they are."""
        self.uc.hook_add(UC_HOOK_BLOCK, self._guard(lambda uc, address, size, user: seen(address)),
                         begin=address, end=address)

    def word(self, address):
        return struct.unpack("<I", self.uc.mem_read(address, 4))[0]

    def text(self, pointer):
        in_ram = emu.PSRAM_BASE <= pointer < emu.PSRAM_BASE + emu.PSRAM_SIZE
        raw = bytes(self.uc.mem_read(pointer, threadx.MAX_NAME)) if in_ram else \
            self.kernel_names.read(pointer, threadx.MAX_NAME)
        return raw.split(b"\0")[0].decode("latin-1")

    def thread(self):
        """Who runs: a thread's name, INTERRUPT or SETUP."""
        state = self.word(threadx.SYSTEM_STATE)
        if state:
            return SETUP if state == threadx.INITIALIZING else INTERRUPT
        return self.text(self.word(self.word(threadx.CURRENT) + 0x28))

    def caller(self):
        """Who runs, for signal_calls: an interrupt that sends a signal of its
        own may come while the thread it stopped is about to send one."""
        return self.word(threadx.CURRENT), bool(self.word(threadx.SYSTEM_STATE))

    def queue(self, address):
        return self.text(self.word(address + 4))

    def signal(self, pointer):
        """The number of the signal whose address is at pointer."""
        return self.word(self.word(pointer)) & 0xffff

    def on_signal(self, address):
        self.signal_calls[self.caller()] = (self.reg(arm.UC_ARM_REG_LR) & ~1) - 4

    def on_create(self, address):
        name, words, size = self.reg(arm.UC_ARM_REG_R1), self.reg(arm.UC_ARM_REG_R2), self.word(self.reg(arm.UC_ARM_REG_SP))
        self.queues[self.text(name)] = size // (4 * words)

    def on_send(self, address):
        queue, signal = self.reg(arm.UC_ARM_REG_R0), self.signal(self.reg(arm.UC_ARM_REG_R1))
        call = self.signal_calls.pop(self.caller(), None)
        self.sent[self.queue(queue), signal, self.thread(), call] += 1

    def on_receive(self, address):
        back = self.reg(arm.UC_ARM_REG_LR) & ~1
        self.takings[self.reg(arm.UC_ARM_REG_SP), back] = self.reg(arm.UC_ARM_REG_R0), self.reg(arm.UC_ARM_REG_R1)
        if back not in self.returns:
            self.returns.add(back)
            self.watch(back, self.on_received)

    def on_received(self, address):
        call = self.takings.pop((self.reg(arm.UC_ARM_REG_SP), address), None)
        if call and not self.reg(arm.UC_ARM_REG_R0):        # status 0: there was a message
            self.received[self.queue(call[0]), self.signal(call[1]), self.thread()] += 1


def runs():
    """name -> the options of every run."""
    found = {}
    for name, sc in regress.SCENARIOS.items():
        found[name] = ["--rtc-time", sc["rtc"], "--keys", sc["keys"],
                       "--max-blocks", str(sc["ms"] * options.BLOCKS_PER_MS), *sc.get("args", [])]
    for name in EXTRA:
        found[name] = ["--rtc-time", coverage.EXTRA_RTC, "--keys", coverage.EXTRA[name],
                       "--max-blocks", str(coverage.EXTRA_MS * options.BLOCKS_PER_MS)]
    return found


def run(arguments):
    """What a run sent and received, and its queues."""
    with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()):
        machine = Tracer(options.parse_args([*arguments, "--out", out]))
        machine.run()
        if machine.failed:
            raise SystemExit(f"the emulator failed: {machine.stop_reason}")
        return machine.sent, machine.received, machine.queues


def run_all():
    sent, received, queues = collections.Counter(), collections.Counter(), {}
    with concurrent.futures.ProcessPoolExecutor() as pool:
        for one_sent, one_received, one_queues in pool.map(run, runs().values()):
            sent += one_sent
            received += one_received
            queues.update(one_queues)
    return sent, received, queues


# the firmware

def word(parts, address, size=4):
    s = next(s for s in parts if s.address <= address < s.address + len(s.data))
    return int.from_bytes(s.data[address - s.address:address - s.address + size], "little")


def arm_branches(parts):
    """(address, target) of everything that is an ARM branch or call, or looks like one."""
    for s in parts:
        if s.flags & segments.PF_X:
            for at in range(0, len(s.data) - 3, 4):
                code = int.from_bytes(s.data[at:at + 4], "little")
                if code >> 25 & 7 == 5 and code >> 28 == 14:
                    offset = (code & 0xffffff) - (code >> 23 & 1) * 0x1000000
                    yield s.address + at, s.address + at + 8 + 4 * offset


def calls_of(parts, functions):
    """The addresses of the calls of any of some Thumb functions, through a veneer too."""
    targets = {t for f in functions for t in (f, *tracks.veneers(parts, f | 1))}
    return {a for _, a, target, _ in tracks.thumb_calls(parts) if target in targets} | \
        {a for a, target in arm_branches(parts) if target in targets}


def jumps(parts, calls):
    """Those of some calls that are ARM branches without a link: the function ends
    there, so what it goes on in returns to whoever called it."""
    return {a for a, _ in arm_branches(parts) if a in calls and not word(parts, a) >> 24 & 1}


def table_handlers(parts, table):
    """number -> its functions in a table, in every state, without those that do nothing."""
    found = {}
    for i in range(table.count):
        if table.functions is None:
            number, functions = word(parts, table.numbers + 8 * i), [word(parts, table.numbers + 8 * i + 4)]
        else:
            number = table.numbers + i if table.numbers < 0x10000 else \
                word(parts, table.numbers + table.width * i, table.width)
            functions = [word(parts, table.functions + 4 * (state * table.count + i)) for state in range(table.states)]
        found[number] = sorted({f & ~1 for f in functions} - NO_HANDLER)
    found.pop(0, None)      # unused places
    return found


def handlers(parts):
    """(queue, number) -> the functions the firmware's tables have for it."""
    found = {}
    for queue, table in TABLES.items():
        for number, functions in table_handlers(parts, table).items():
            found[queue, number] = functions
    by_state = {f: table_handlers(parts, table) for f, table in BY_STATE.items()}
    for (queue, number), functions in found.items():
        if queue == "Q_P_MN" and functions and functions[0] in by_state:
            found[queue, number] = by_state[functions[0]].get(number, [])
    return found


# the files

def read(path, row):
    with open(path, newline="") as f:
        head, *rows = csv.reader(f)
    if tuple(head) != row._fields:
        raise SystemExit(f"{path.name}: its first line should be {','.join(row._fields)}")
    return [row(*r) for r in rows]


def addresses(text):
    return {int(a, 16) for a in text.split(";") if a}


def table(queues, messages):
    """Every queue with who sends into it, in Markdown."""
    lines = ["| Queue | Task that takes from it | Signals | Seen | Senders, observed | Senders, inferred |", "|---|---|---|---|---|---|"]
    for q in queues:
        own = [m for m in messages if m.queue == q.queue]
        seen = {m.sender for m in own if m.seen == OBSERVED}
        inferred = {m.sender for m in own if m.seen == INFERRED} - seen - {NOBODY}
        takes = q.task if q.takes == "signals" else f"{q.task}: {q.takes}"
        cells = [f"`{q.queue}`", takes, len({m.signal for m in own}) or "", len({m.signal for m in own if m.seen == OBSERVED}) or "",
                 ", ".join(sorted(seen)), ", ".join(sorted(inferred))]
        lines.append("| " + " | ".join(map(str, cells)) + " |")
    return "\n".join(lines) + "\n"


def problems_in(queues, messages, known):
    """What is wrong with the files by themselves; known: the ledger's addresses."""
    names = {q.queue for q in queues}
    for what, rows, key in (("queues.csv", queues, lambda q: q.queue), ("messages.csv", messages, lambda m: m[:2] + m[3:5])):
        keys = [key(r) for r in rows]
        if keys != sorted(keys):
            yield f"{what} isn't sorted"
        yield from (f"{what} has {k} twice" for k, n in collections.Counter(keys).items() if n > 1)
        yield from (f"{what}: {key(r)} is {r.seen!r}" for r in rows if r.seen not in (OBSERVED, INFERRED))
    called = collections.defaultdict(set)
    for m in messages:
        place = f"{m.queue} {m.signal}"
        called[place].add(m.name)
        if m.queue not in names:
            yield f"{place}: queues.csv doesn't have the queue"
        if not re.fullmatch(r"[0-9a-f]{4}", m.signal) and m.signal != ANY:
            yield f"{place} is no signal"
        if not re.fullmatch(r"\w+", m.name):
            yield f"{place} has no name"
        if (m.sender == NOBODY) != (not m.sent_at):
            yield f"{place}: a sender and a call belong together"
        if m.queue not in TABLES:
            yield from (f"{place}: 0x{a:08x} has no row in the ledger" for a in sorted(addresses(m.handler) - known))
    yield from (f"{place} has several names: {', '.join(sorted(n))}" for place, n in called.items() if len(n) > 1)
    entries = {q.queue: q.entry for q in queues}
    for q in queues:
        yield from (f"{q.queue}: 0x{a:08x} has no row in the ledger" for a in sorted(addresses(q.entry) - known))
        if q.takes.startswith("as ") and entries.get(q.takes[3:]) != q.entry:
            yield f"{q.queue} is no queue {q.takes}: their tasks run different functions"


def problems_with_runs(queues, messages, sent, received, there, calls=frozenset(), jumps=frozenset()):
    """Where the files and the runs differ. A run takes the call from the return
    address. For one of the jumps that is a call of something else, so it is
    enough that the row has a jump and that no other of the calls was seen."""
    listed = {q.queue: q for q in queues}
    for name, capacity in sorted(there.items()):
        if name not in listed:
            yield f"queue {name} of the runs isn't in queues.csv"
        elif int(listed[name].capacity) != capacity:
            yield f"queue {name} has room for {capacity}, not {listed[name].capacity}"
    yield from (f"queue {q.queue} is {q.seen}: it is {'not ' * (q.queue not in there)}in the runs"
                for q in queues if (q.seen == OBSERVED) != (q.queue in there))
    seen = collections.defaultdict(set)
    for queue, signal, sender, call in sent:
        seen[queue, f"{signal:04x}", sender].add(call)
    rows = {(m.queue, m.signal, m.sender): m for m in messages if m.seen == OBSERVED}
    for key in sorted(seen.keys() | rows.keys()):
        if key not in rows:
            yield f"{' '.join(key)} was seen, but has no row that says so"
        elif key not in seen:
            yield f"{' '.join(key)} is marked observed, but wasn't seen"
        else:
            listed_calls = addresses(rows[key].sent_at)
            wrong = seen[key] - listed_calls
            if listed_calls & jumps:
                wrong &= calls
            if wrong:
                yield f"{' '.join(key)} was sent from {', '.join(f'0x{a:08x}' for a in sorted(wrong))}"
    for queue, signal, receiver in sorted(received):
        if queue in listed and receiver != listed[queue].task:
            yield f"{queue} {signal:04x} was taken by {receiver}, not {listed[queue].task}"


def problems_with_firmware(queues, messages, parts):
    """Where the files and the firmware's code and tables differ."""
    for what, functions, listed in (("sends", [SIGNAL_SEND], [m.sent_at for m in messages]),
                                    ("creates a queue", CREATE, [q.created_at for q in queues])):
        there, rows = calls_of(parts, functions) - UNUSED, set().union(*map(addresses, listed))
        yield from (f"0x{a:08x} {what}, but no row has it" for a in sorted(there - rows))
        yield from (f"0x{a:08x} is in a row, but nothing there {what}" for a in sorted(rows - there))
    tables, rows = handlers(parts), collections.defaultdict(set)
    for m in messages:
        if m.queue in TABLES and m.signal != ANY:
            rows[m.queue, int(m.signal, 16)].add(m.handler)
    for key in sorted(tables.keys() | rows.keys()):
        place, right = f"{key[0]} {key[1]:04x}", ";".join(f"0x{a:08x}" for a in tables.get(key, ()))
        if key not in rows:
            if right:
                yield f"{place} has a handler, but no row"
        elif rows[key] != {right}:
            yield f"{place}: its handlers are {right or 'none'}"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("trace", "check", "table"))
    args = p.parse_args()
    if args.command == "table":
        print(table(read(QUEUES, QueueRow), read(MESSAGES, Message)), end="")
        return
    parts = segments.load(options.default_dump())
    sent, received, there = run_all()
    if args.command == "trace":
        for (queue, signal, sender, call), n in sorted(sent.items()):
            print(f"{n:>5} {queue} <- {signal:04x} {sender} 0x{call:08x}")
        for (queue, signal, receiver), n in sorted(received.items()):
            print(f"{n:>5} {queue} -> {signal:04x} {receiver}")
        return
    queues, messages = read(QUEUES, QueueRow), read(MESSAGES, Message)
    known = {int(r.address, 16) for r in ledger.load() if ":" not in r.address}
    calls = calls_of(parts, [SIGNAL_SEND])
    ledger.stop_on([*problems_in(queues, messages, known),
                    *problems_with_runs(queues, messages, sent, received, there, calls, jumps(parts, calls)),
                    *problems_with_firmware(queues, messages, parts)])
    print(f"{len(queues)} queues and {len(messages)} messages, {sum(m.seen == OBSERVED for m in messages)} of them observed, "
          "agree with the runs and the firmware")


if __name__ == "__main__":
    main()
