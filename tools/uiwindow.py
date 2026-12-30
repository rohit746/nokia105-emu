#!/usr/bin/env python3
"""A window of our own on the firmware's window manager, as docs/UI-CORE.md
describes it: opens one with a list, one with an edit box and one with a text,
gives them keys and closes them again, and checks that what comes back is what
the document says.

usage: .venv/bin/python -I tools/uiwindow.py [--log]
           --log            list every message that the windows' function and the controls got
           --screens DIR    save the screen before each key: only the texts below are on it

The firmware makes the windows and controls, orders and paints them, and sends
the messages. The windows' function alone is ours, and it is Python: it stands
at an address in the memory the firmware gave for it, where the emulator hands
over (window, message, argument), and it is a generator that yields the calls
it makes, (function, arguments), and gets what each returns.

It needs the dump (docs/DUMPING.md); nothing touches a phone.
"""
import argparse
import contextlib
import io
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tests")]
import coverage  # noqa: E402
import emu  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import tracks  # noqa: E402
import uirun  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

RETURN = struct.pack("<H", 0x4770)      # bx lr, what stands at the function's address
# (ms after the home screen, key): to the second line, choose it, type two letters, give them, delete them and go
# back; to the third line, choose it, scroll the text, go back, and once more
KEYS = tuple((400 + 450 * i, key) for i, key in enumerate(
    ("down", "select", "2", "3", "select", "rsoft", "rsoft", "rsoft", "down", "select", "down", "rsoft", "rsoft")))
OWN_MS = KEYS[-1][0] + 900
REGISTERS = tuple(getattr(arm, f"UC_ARM_REG_R{n}") for n in range(4))
SP, LR, PC = arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_PC

LIST, EDIT, TEXT = 0x7101, 0x7201, 0x7301           # ids of our windows
LIST_CONTROL, EDIT_CONTROL, TEXT_CONTROL = 0x7102, 0x7202, 0x7302
NO_TEXT, SELECT_TEXT, BACK_TEXT = 0x40000000 + 1, 0x40000000 + 0x38f, 0x40000000 + 0x38e     # of the common module
LINES = "Alpha", "Beta", "Gamma"
LONG = "One line of a text that is too long for a line, so the text box makes several of it. " * 5

# a window's table: tags with their words
LEVEL, FUNCTION, ID, TEXT_BOX, LIST_BOX, EDIT_BOX, STATUS_BAR, SOFT_KEYS, TITLE, END = (
    0xf000, 0xf001, 0xf002, 0xf007, 0xf008, 0xf009, 0xf01d, 0xf01e, 0xf01f, 0xf029)

OPENED, BACK, CHOSEN, KEY_BACK = 0xf021, 0xe002, 0xe004, 0xfa17

CONTROL_TYPES, TYPES, MESSAGE = 0x0409a388, 20, 0x14     # the type, its name, its size, its functions; which of them
NAMES = {0x3e8: "edit box", 0x3e9: "list", 0x3ea: "picture", 0x3ed: "bar", 0x3ee: "text box", 0x3f7: "status bar",
         0x3f8: "soft keys", 0x3f9: "title", 0x3fb: "input method"}


def each(message, *who):
    return [(one, message) for one in who]


def opened(own, control, *inner):
    """A window opens: its controls first, then its function, which gives the focus."""
    return [*each(0xf030, "status bar", "soft keys", "title", control), (own, 0xf021), *inner]


def painted(own, *controls):
    """The function paints between 0xf027 and 0xf028; the controls paint themselves after its 0xf025."""
    return [(own, 0xf027), (own, 0xf025), ("status bar", 0xf036), (own, 0xe100), (own, 0xe101),
            *each(0xf036, "soft keys", "title", *controls), (own, 0xf028)]


def key(number, *who):
    return each(0xfa00 | number, *who)


# what docs/UI-CORE.md says comes, in this order; between two of the steps other messages may come
STEPS = (
    ("the window below loses the focus", each(0xf034, "status bar", "picture", "soft keys")),
    ("the list's window opens", opened(LIST, "list", ("list", 0xf032), (LIST, 0x3)) + painted(LIST, "list")),
    ("down goes to the list, which moves", key(2, "list") + [(LIST, 0xe014), (LIST, 0x30), ("list", 0xfb02), (LIST, 0xfb02)]),
    ("select goes to the list, which tells the window", key(0x1b, "list") + [(LIST, 0xe004)]),
    ("the window that opens over it takes the focus",
     [(LIST, 0xf023), *each(0xf034, "list", "title", "soft keys", "status bar")]
     + opened(EDIT, "edit box", ("edit box", 0xf032), ("input method", 0xf030), ("input method", 0xf032), ("edit box", 0x3), (EDIT, 0x3))
     + painted(EDIT, "edit box", "input method")),
    ("a letter goes to the input method, which gives it to the box", key(9, "input method") + [("edit box", 0x70), (EDIT, 0xe030)]),
    ("select goes past both to the window", key(0x1b, "edit box") + [(EDIT, 0xe004)]),
    ("back deletes a letter", key(0x17, "input method", "edit box") + [(EDIT, 0xe030)]),
    ("back in an empty box tells the window, which closes",
     key(0x17, "input method", "edit box") + [(EDIT, 0xe002), (EDIT, 0xf022)]
     + each(0xf031, "input method", "edit box", "title", "soft keys", "status bar")),
    ("the window below has the focus again",
     [(LIST, 0xf024), *each(0xf035, "status bar", "soft keys", "title", "list")] + painted(LIST, "list")),
    ("down to the last line", key(2, "list") + [(LIST, 0xe012), (LIST, 0x30)]),
    ("the text's window opens", opened(TEXT, "text box", ("bar", 0xf030), ("text box", 0xf032), (TEXT, 0x3))
     + painted(TEXT, "text box", "bar")),
    ("the text box scrolls and leaves back to the window", key(2, "text box")),
    ("the text's window closes", key(0x17, "text box") + [(TEXT, 0xe002), (TEXT, 0xf022)]),
    ("the list's window closes", key(0x17, "list") + [(LIST, 0xe002), (LIST, 0xf022)]),
    ("the window below has the focus again", each(0xf035, "soft keys", "picture", "status bar")),
)
SEEN = {"lines": 3, "first": 0, "chosen": [1, 2], "typed": "ad", "open": [0, 0, 0]}


def missing(log, steps):
    """The first step that doesn't come after those before it; None if all come."""
    at = 0
    for name, messages in steps:
        while log[at:at + len(messages)] != messages:
            at += 1
            if at >= len(log):
                return name
        at += len(messages)
    return None


@dataclass
class Frame:
    """A generator that runs in the thread of the applications."""
    generator: object
    sp: int             # where the stack was
    back: int           # where the thread goes on when it ends
    kept: list | None   # the registers to put back then; None for a function that was called
    below: int = 0      # the stack during its call


class Program(uirun.Phone):
    """A phone with functions of its own. A script and a window's function are
    generators: each yields (name in the ledger, *arguments) and gets what the
    function returns."""

    def __init__(self, args):
        super().__init__(args)
        self.frames, self.scripts = [], []
        self.functions = {row.name: int(row.address, 16) | (row.kind == "thumb") for row in ledger.load()
                          if row.name and ":" not in row.address and row.kind != "label"}

    def script(self, generator):
        self.scripts.append(generator)
        self.call(uirun.WAKE)       # so that the thread comes to its queue

    def borrow(self, uc, address, size, _):
        """At os_signal_receive, where our calls return to as well."""
        if self.frames and self.reg(SP) == self.frames[-1].below:
            self.go_on(self.reg(REGISTERS[0]))
        elif self.scripts and not self.frames and self.reg(REGISTERS[0]) == uirun.APPLICATIONS:
            self.frames.append(Frame(self.scripts.pop(0), self.reg(SP), uirun.RECEIVE | 1,
                                     [self.reg(register) for register in uirun.KEPT]))
            self.go_on(None)
        else:
            super().borrow(uc, address, size, _)

    def stand_at(self, address, function):
        """Puts function(window, message, argument) at an address of the memory."""
        def entered(uc, *_):
            self.frames.append(Frame(function(*map(self.reg, REGISTERS[:3])), self.reg(SP), self.reg(LR), None))
            self.go_on(None)
        self.uc.mem_write(address, RETURN)
        self.watch(address, entered)

    def watch(self, address, entered):
        """Unicorn hooks no code that it has translated already: for the
        firmware's own code this has to come before the phone starts."""
        self.kept.append(self.uc.hook_add(UC_HOOK_CODE, self._guard(entered), begin=address, end=address))

    def go_on(self, result):
        frame, uc = self.frames[-1], self.uc
        try:
            name, *arguments = frame.generator.send(result)
        except StopIteration as end:
            self.frames.pop()
            uc.reg_write(SP, frame.sp)
            for register, value in zip(uirun.KEPT, frame.kept or [end.value or 0]):
                uc.reg_write(register, value)
            uc.reg_write(PC, frame.back)
            return
        words = [argument & 0xffffffff for argument in arguments]
        frame.below = frame.sp - (4 * len(words[4:]) + 7 & ~7)
        uc.mem_write(frame.below, struct.pack(f"<{len(words[4:])}I", *words[4:]))
        uc.reg_write(SP, frame.below)
        for register, value in zip(REGISTERS, words):
            uc.reg_write(register, value)
        uc.reg_write(LR, uirun.RECEIVE | 1)
        uc.reg_write(PC, self.functions[name])

    def words(self, address, count=1):
        found = struct.unpack(f"<{count}I", self.uc.mem_read(address, 4 * count))
        return found if count > 1 else found[0]

    def text(self, address, length):
        return bytes(self.uc.mem_read(address, 2 * length)).decode("utf-16-le")


def message_functions(parts):
    """The function that gets a type's messages -> the type, from the firmware's
    table of control types."""
    def words(address, count):
        part = next(p for p in parts if p.address <= address < p.address + len(p.data))
        return struct.unpack_from(f"<{count}I", part.data, address - part.address)
    found = {}
    for i in range(TYPES):
        kind, _, _, functions = words(CONTROL_TYPES + 16 * i, 4)
        found[words(functions + MESSAGE, 1)[0] & ~1] = kind
    return found


class Example:
    """The three windows, and what they saw."""

    def __init__(self, phone):
        self.phone = phone
        self.log = []           # (id of the window or kind of control, message)
        self.seen = {}          # what the calls gave back
        self.handles = {}
        self.function = None    # where the windows' function stands
        for address, kind in message_functions(tracks.main_program(options.default_dump()).parts).items():
            phone.watch(address, lambda *_, kind=kind: self.control_message(kind))

    def memory(self, data):
        """Memory of the phone's heap with some bytes in it: a generator's part."""
        address = yield "mem_alloc", len(data)
        self.phone.uc.mem_write(address, data)
        return address

    def table(self, own, title, *controls):
        """The table of a window: the tags every window here has, and its controls."""
        return (LEVEL, 0, FUNCTION, self.function | 1, ID, own, STATUS_BAR, SOFT_KEYS, SELECT_TEXT, NO_TEXT, BACK_TEXT,
                TITLE, title, *controls, END)

    def open(self):
        """The script: memory for our function, tables and texts, then the first window."""
        self.function = yield from self.memory(bytes(16))
        self.phone.stand_at(self.function, self.window)
        self.texts = []
        for text in (*LINES, LONG):
            self.texts.append((yield from self.memory(text.encode("utf-16-le"))))
        self.tables = {}
        for own, controls in ((LIST, (LIST_BOX, 3, LIST_CONTROL)), (EDIT, (EDIT_BOX, 20, EDIT_CONTROL)),
                              (TEXT, (TEXT_BOX, TEXT_CONTROL))):
            words = self.table(own, NO_TEXT, *controls)
            self.tables[own] = yield from self.memory(struct.pack(f"<{len(words)}I", *words))
        self.handles[LIST] = yield "window_open_from_table", self.tables[LIST], 0

    def control_message(self, kind):
        if not self.function:
            return      # the phone still starts
        message = self.phone.reg(REGISTERS[1])
        self.log.append((NAMES.get(kind, hex(kind)), message))

    def window(self, own, message, argument):
        """The function of all three windows: 1 for a message it handled, else 0."""
        self.log.append((own, message))
        if message == OPENED:
            yield from {LIST: self.list_opened, EDIT: self.edit_opened, TEXT: self.text_opened}[own]()
            return 1
        if message in (BACK, KEY_BACK):
            yield "window_close", own
            return 1
        if own == LIST and message == CHOSEN:
            index = yield "list_index_get", LIST_CONTROL
            self.seen.setdefault("chosen", []).append(index)
            other = (TEXT, EDIT)[index % 2]
            self.handles[other] = yield "window_open_from_table", self.tables[other], 0
            return 1
        if own == EDIT and message == CHOSEN:
            place = yield from self.memory(bytes(8))
            yield "edit_text_get", EDIT_CONTROL, place
            address, length = self.phone.words(place, 2)
            self.seen["typed"] = self.phone.text(address, length & 0xffff)
            return 1
        return 0

    def list_opened(self):
        yield "list_lines_max_set", LIST_CONTROL, len(LINES), 0
        for text, address in zip(LINES, self.texts):
            yield "list_line_string_add", LIST_CONTROL, address, len(text), SELECT_TEXT, NO_TEXT, BACK_TEXT
        yield "window_focus_set", LIST, LIST_CONTROL
        self.seen["lines"] = yield "list_count_get", LIST_CONTROL
        self.seen["first"] = yield "list_index_get", LIST_CONTROL

    def edit_opened(self):
        yield "edit_input_methods_set", EDIT_CONTROL, 0x10, 0x10
        yield "window_focus_set", EDIT, EDIT_CONTROL

    def text_opened(self):
        yield "textbox_text_set", TEXT_CONTROL, self.texts[-1], len(LONG), 0
        yield "window_focus_set", TEXT, TEXT_CONTROL

    def end(self):
        """The second script: which of the windows are still open."""
        self.seen["open"] = []
        for handle in self.handles.values():
            self.seen["open"].append((yield "window_is_open", handle))


def run(screens=None):
    """The example in one phone that has started."""
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
        phone = Program(options.parse_args(["--rtc-time", coverage.EXTRA_RTC, "--keys", "", "--out", tmp,
                                            "--max-blocks", str(60_000 * options.BLOCKS_PER_MS)]))
        example = Example(phone)
        phone.schedule(uirun.HOME_MS * emu.BLOCKS_PER_MS, lambda: phone.stop("home"))
        phone.loop()
        if phone.stop_reason != "home":
            raise SystemExit(f"the emulator failed: {phone.stop_reason}")
        phone.at(20, phone.script, example.open())
        phone.at(OWN_MS - 100, phone.script, example.end())
        for i, (ms, _) in enumerate((*KEYS, (OWN_MS, "")) if screens else ()):
            phone.at(ms - 10, phone.panel.save_png, screens / f"{i:02}.png")
        result = phone.do(uirun.Job("example", (), OWN_MS, keys=KEYS))
    if result[0]:
        raise SystemExit(f"the emulator failed: {result[0]}")
    return example


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("--log", action="store_true")
    p.add_argument("--screens", type=Path)
    args = p.parse_args()
    if args.screens:
        args.screens.mkdir(parents=True, exist_ok=True)
    example = run(args.screens and args.screens.resolve())
    if args.log:
        for own, message in example.log:
            print(own if isinstance(own, str) else f"window {own:#x}", f"{message:#x}")
    step = missing(example.log, STEPS)
    if step:
        raise SystemExit(f"not as the document says: {step}")
    if example.seen != SEEN:
        raise SystemExit(f"not as the document says: {example.seen} instead of {SEEN}")
    print(f"{len(example.handles)} windows: {len(example.log)} messages in the order of docs/UI-CORE.md, {example.seen}")


if __name__ == "__main__":
    main()
