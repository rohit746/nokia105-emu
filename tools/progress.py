#!/usr/bin/env python3
"""Progress page: how much of the hardware the firmware uses is emulated.

usage: .venv/bin/python -I tools/progress.py            (make progress)
           measure with your dump, write docs/progress.json
       .venv/bin/python -I tools/progress.py --regress  (make test)
           also verify the regression references in the same run
       .venv/bin/python -I tools/progress.py render DIR
           write the page to DIR; needs no dump, GitHub does it on every push

Measuring runs the scenarios of tests/regress.py and notes every peripheral
register the firmware touches, the ones a device model works with, and the
interrupt lines. A register is
  modelled  when a device model handles its reads or writes, sets its value
            or reads what the firmware wrote to it;
  proven    when registers/*.csv has a proof that it is plain storage;
  unseen    otherwise: it reads back what was written, and nobody has
            looked yet whether that is right.
A register is accounted for when it is modelled or proven. A proof of one that
a model handles is an error, and so is one without an address or a reason
(tools/storage.py).
docs/progress.json holds addresses and counts, nothing of the firmware
itself. Rendering adds the registers that the source as it is now handles and
the proofs it has, so a new one shows up even before the next measurement.

The page also shows every track of issue #5, from docs/tracks.json, which
tools/tracks.py measures.
"""
import argparse
import bisect
import collections
import concurrent.futures
import contextlib
import ctypes
import hashlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import adi  # noqa: E402
import emu  # noqa: E402
import formats  # noqa: E402
import irq  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import regress  # noqa: E402
import sfc  # noqa: E402
import storage  # noqa: E402

DATA = ROOT / "docs" / "progress.json"
TRACKS = ROOT / "docs" / "tracks.json"
SOCIAL_PREVIEW = ROOT / "docs" / "screenshots" / "social-preview.png"
GOOGLE_SITE_VERIFICATION = "google86c38e2155397371.html"
REPO = os.environ.get("GITHUB_REPOSITORY", "rohit746/nokia105-emu")
PAGE_TITLE = "nokia105-emu — Nokia 105 (TA-1423, SC6531E) Emulator & Reverse Engineering Progress"
PAGE_DESCRIPTION = (
    "Live emulation and reverse-engineering progress for nokia105-emu: a Python and Unicorn emulator "
    "for the Nokia 105 (2022, TA-1423) Series 30+ feature phone running UNISOC / Spreadtrum SC6531E "
    "(ARM926EJ-S, MOCOR / ThreadX) firmware."
)
DOCS = [
    ("README.md", "README"),
    ("docs/DUMPING.md", "Dumping firmware"),
    ("docs/HARDWARE.md", "SC6531E hardware"),
    ("docs/BOOT.md", "Boot sequence"),
    ("docs/FLASH.md", "NOR flash & NV storage"),
    ("docs/FORMATS.md", "Data formats"),
    ("docs/DRIVERS.md", "Drivers"),
    ("docs/MESSAGES.md", "ThreadX messages"),
    ("docs/DECODERS.md", "Image & voice decoders"),
    ("docs/RESOURCES.md", "Resource image"),
    ("docs/INTERFACE.md", "Series 30+ interface"),
    ("symbols/README.md", "Symbol ledger"),
]
MODELLED, PROVEN, UNSEEN = "modelled", "proven", "unseen"
# what the page calls them; the first of them that holds is a register's state
STATES = {MODELLED: "modelled", PROVEN: "proven storage", UNSEEN: "not yet looked at"}
ACCOUNTED = (MODELLED, PROVEN)
# shared RAM rather than registers
DSP_RAM = range(0x30000000, 0x30010000)

# The blocks the registers belong to. Anything else is an
# unidentified block, listed per 4 KB.
BLOCKS = [(0x20000000, 0x1000, "PSRAM controller"),
          (0x20100000, 0x3000, "DMA controller"),
          (0x20200000, 0x12000, "JPEG decoder"),
          (0x20400000, 0x1000, "Bus monitor"),
          (0x20500000, 0x3000, "AHB global registers"),
          (0x20700000, 0x1000, "SD host controller"),
          (0x20800000, 0x1000, "Parallel LCD bus"),
          (0x20a00000, 0x1000, "SPI flash controller"),
          (0x20d00000, 0x1000, "LCD controller"),
          (0x20e00000, 0x1000, "LZMA decompressor"),
          (0x69000000, 0x1000, "SPI1 (LCD panel)"),
          (0x80000000, 0x2000, "Interrupt controller"),
          (0x81000000, 0x3000, "Timers"),
          (0x81003000, 0x1000, "System counter"),
          (0x82000000, 0x1000, "ADI bus"),
          (0x82001000, 0x1000, "PMIC"),
          (0x82002000, 0x1000, "eFuse"),
          (0x82003000, 0x1000, "Voice-band codec"),
          (0x83000000, 0x1000, "UART 0"),
          (0x84000000, 0x1000, "UART 1"),
          (0x87000000, 0x1000, "Keypad"),
          (0x88002000, 0x1000, "FM tuner"),
          (0x89000000, 0x1000, "SIM interface"),
          (0x8a000000, 0x1000, "GPIO"),
          (0x8a001000, 0x1000, "Digital EIC"),
          (0x8a002000, 0x1000, "Audio analogue"),
          (0x8b000000, 0x3000, "APB global registers"),
          (0x8c000000, 0x1000, "Pin mux"),
          (0x8d000000, 0x1000, "FM tuner"),
          (0x8d200000, 0x1000, "Clock sources"),
          (0x8f000000, 0x1000, "PCM port"),
          (0x90000000, 0x100000, "USB"),
          (0x98000000, 0x1000, "Image rotator")]
BLOCK_STARTS = [start for start, _, _ in BLOCKS]

# The firmware's names for the interrupt lines (flash 0x2a1b0)
IRQ_NAMES = dict(enumerate(
    "SPECIAL SOFT COMMRX COMMTX TIMER0 TIMER1 TIMER2 TIMER3 TIMER4 TIMER5 GPIO EIC KPD I2C0 I2C1 - "
    "AUD SIM0 UART0 UART1 - DSP LCDC GEA SYST SPI0 SPI1 BM0 CM42ARM2 CM42ARM1 CM42ARM0 DMA - - VBC "
    "ADI ANA USB DCAM IIS SDIO ARM7 ARM7_TMR - FM ZIP0 RF_MASTER SFC ARM7_WDG MIDI".split()))


def block_of(addr):
    """(name, whether it is identified) of the block a register is in."""
    i = bisect.bisect(BLOCK_STARTS, addr) - 1
    if i >= 0:
        start, size, name = BLOCKS[i]
        if addr < start + size:
            return name, True
    return f"Unidentified {addr & ~0xfff:#010x}", False


# measuring

class Watched(dict):
    """Machine.regs, noting which registers the device models use: those in
    who."""
    # the machine's own storage behind every register
    STORAGE = {"_mmio_read", "_mmio_write"}

    def __init__(self, regs):
        super().__init__(regs)
        self.who = set(regs)    # values given at power-on
        self.passed_on = None   # analog register the ADI only passes on

    def _note_code(self, addr, code):
        if code.co_name not in self.STORAGE:
            self.who.add(addr)

    def used(self, addr, frame):
        if addr == self.passed_on:
            return
        self._note_code(addr, frame.f_code)

    def get(self, addr, default=None):
        if addr not in self.who and addr != self.passed_on:
            self._note_code(addr, sys._getframe(1).f_code)
        return dict.get(self, addr, default)

    def __getitem__(self, addr):
        if addr not in self.who and addr != self.passed_on:
            self._note_code(addr, sys._getframe(1).f_code)
        return dict.__getitem__(self, addr)

    def __setitem__(self, addr, value):
        if addr not in self.who and addr != self.passed_on:
            self._note_code(addr, sys._getframe(1).f_code)
        dict.__setitem__(self, addr, value)


def handled(machine):
    """Registers the source accounts for: address -> MODELLED with a
    handler, PROVEN with only a proof."""
    found = dict.fromkeys(storage.addresses(storage.read()), PROVEN)
    found |= {addr: MODELLED for table in (machine.read_handlers, machine.write_handlers, machine.adi.readers)
              for addr in table if addr not in DSP_RAM}
    if machine.sfc.page:
        for off in (sfc.SOFT_REQ, sfc.TBUF_CLR, sfc.INT_CLR):
            found[sfc.SFC_BASE + off] = MODELLED
    return found


@contextlib.contextmanager
def watching():
    """Patch the interrupt controller and the ADI bus to note what is used;
    gives (lines enabled, lines a model drives, analog registers read)."""
    enabled, driven, analog = set(), set(), collections.Counter()
    write, set_line, read_data = irq.Intc.write, irq.Intc.set_line, adi.Adi.read_data

    def watch_write(self, bank, off, value):
        write(self, bank, off, value)
        enabled.update(32 * bank + bit for bit in range(32) if self.en[bank] >> bit & 1)

    def watch_set_line(self, n, level):
        driven.add(n)
        set_line(self, n, level)

    def watch_read_data(self):
        regs = self.m.regs
        addr = adi.ANA_BASE + (dict.get(regs, adi.RD_CMD, 0) & 0xfff)
        analog[addr] += 1
        if isinstance(regs, Watched) and addr not in self.readers:
            regs.passed_on = addr
        try:
            return read_data(self)
        finally:
            if isinstance(regs, Watched):
                regs.passed_on = None

    irq.Intc.write, irq.Intc.set_line, adi.Adi.read_data = watch_write, watch_set_line, watch_read_data
    try:
        yield enabled, driven, analog
    finally:
        irq.Intc.write, irq.Intc.set_line, adi.Adi.read_data = write, set_line, read_data


def measure(args, log=None):
    """Run the machine; what it used, and why it stopped. With log given, write
    output and report to log (for regression checks) while still taking the
    measurement before report()'s memory reads run."""
    out = log if log is not None else io.StringIO()
    snap = {}
    with watching() as (enabled, driven, analog), contextlib.redirect_stdout(out), \
            (contextlib.redirect_stderr(out) if log is not None else contextlib.nullcontext()):
        machine = emu.Machine(args)
        regs = machine.regs = Watched(machine.regs)
        sfc_used = set()
        if machine.sfc.page:
            orig_exec = machine.sfc.execute
            orig_reg, orig_set = machine.sfc.reg, machine.sfc.set_reg

            def watch_reg(off):
                sfc_used.add(sfc.SFC_BASE + (off & ~3))
                return orig_reg(off)

            def watch_set(off, value):
                sfc_used.add(sfc.SFC_BASE + (off & ~3))
                return orig_set(off, value)

            def watch_exec():
                sfc_used.add(sfc.SFC_BASE + sfc.SOFT_REQ)
                sfc_used.add(sfc.SFC_BASE + sfc.STATUS)
                res = orig_exec()
                if len(sfc_used) >= 18:
                    machine.sfc.reg, machine.sfc.set_reg = orig_reg, orig_set
                return res

            machine.sfc.reg, machine.sfc.set_reg = watch_reg, watch_set
            machine.sfc._execute = ctypes.CFUNCTYPE(None)(machine._guard(watch_exec))
            machine.sfc.page.execute = ctypes.cast(machine.sfc._execute, ctypes.c_void_p).value

        def snapshot():
            accesses = collections.Counter(analog)
            for addr, (reads, writes, *_) in machine.accesses().items():
                if addr not in DSP_RAM:
                    accesses[addr & ~3] += reads + writes
            p = machine.sfc.page
            if p:
                if any(p.writes[sfc.TBUF_CLR:sfc.TBUF_CLR + 4]):
                    for off in (*range(sfc.CMD, sfc.CMD + 48, 4), *range(sfc.TYPE_INFO, sfc.TYPE_INFO + 12, 4)):
                        sfc_used.add(sfc.SFC_BASE + off)
                if any(p.writes[sfc.INT_CLR:sfc.INT_CLR + 4]):
                    sfc_used.add(sfc.SFC_BASE + sfc.STATUS)
            regs.who |= sfc_used
            snap.update(stop=machine.stop_reason, failed=machine.failed, accesses=dict(accesses),
                        used=dict.fromkeys(regs.who & accesses.keys(), MODELLED),
                        handled=handled(machine), enabled=sorted(enabled), driven=sorted(driven))

        if log is not None:
            orig_report = machine.report

            def report_after_snapshot():
                snapshot()
                orig_report()

            machine.report = report_after_snapshot
        else:
            machine.report = snapshot   # its memory dumps would count as accesses
        machine.run()
        if not snap:
            snapshot()
        snap["stop"] = machine.stop_reason
        snap["failed"] = machine.failed
    return snap


def measure_scenario(name):
    sc = regress.SCENARIOS[name]
    with tempfile.TemporaryDirectory() as out:
        run = measure(options.parse_args(["--rtc-time", sc["rtc"], "--keys", sc["keys"], "--out", out,
                                          "--max-blocks", str(sc["ms"] * options.BLOCKS_PER_MS),
                                          *sc.get("args", [])]))
    if run["failed"] or not run["stop"].startswith(sc.get("stop", "block budget")):
        raise SystemExit(f"{name}: the emulator stopped early: {run['stop']}")
    return run


def regress_scenario(name):
    """Run one regression scenario while also measuring registers and interrupts."""
    sc = regress.SCENARIOS[name]
    folder = regress.OUT / name
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    args = options.parse_args(["--rtc-time", sc["rtc"], "--keys", sc["keys"], "--out", str(folder),
                               "--max-blocks", str(sc["ms"] * options.BLOCKS_PER_MS),
                               *sc.get("args", [])])
    start = time.monotonic()
    with open(folder / "run.log", "w") as log:
        measured = measure(args, log=log)
    wall = time.monotonic() - start
    failure = "ended with exit status 1" if measured["failed"] else None
    run = regress.Run.from_output(folder, sc["ms"], sc.get("stop", "block budget"), failure)
    return run, wall, measured


def check_and_measure():
    """Run all regression scenarios once, verify them against their references,
    and return the merged progress measurement (or None if any scenario failed)."""
    names = list(regress.SCENARIOS)
    results = {}
    with concurrent.futures.ProcessPoolExecutor() as pool:
        futures = {name: pool.submit(regress_scenario, name) for name in names}
        for name in names:
            sc = regress.SCENARIOS[name]
            try:
                results[name] = futures[name].result(timeout=regress.TIMEOUT_S)
            except concurrent.futures.TimeoutError:
                run = regress.Run.from_output(regress.OUT / name, sc["ms"], sc.get("stop", "block budget"),
                                              f"was still running after {regress.TIMEOUT_S} s")
                results[name] = (run, float(regress.TIMEOUT_S), None)
    failed, measured = False, []
    for name in names:
        run, wall, stats = results[name]
        sc = regress.SCENARIOS[name]
        problems = [run.failure] if run.failure else list(regress.check(run, sc["checks"]))
        ref_folder = regress.REFERENCE / name
        if run.failure:
            pass
        elif not (ref_folder / "run.json").exists():
            problems.append("no reference yet: record one with make test-update")
        else:
            problems += regress.compare(run, regress.Run.from_reference(ref_folder, run.ms))
        failed |= bool(problems)
        status = "FAIL" if problems else "ok"
        print(f"{name:6} {status:8} "
              f"{len(run.frames)} screens, {regress.seconds(run.ms)} emulated in {wall:.1f} s: {sc['about']}")
        for problem in problems:
            print(f"       {problem}")
        if stats is not None:
            measured.append(stats)
    return None if failed else merge(measured)


def merge(runs):
    """One measurement out of several runs."""
    accesses, used, now = collections.Counter(), {}, {}
    enabled, driven = set(), set()
    for run in runs:
        accesses.update(run["accesses"])
        used.update(run["used"])
        now.update(run["handled"])
        enabled.update(run["enabled"])
        driven.update(run["driven"])
    data = dict(source=source_digest(), scenarios={n: sc["about"] for n, sc in regress.SCENARIOS.items()},
                interrupts=dict(enabled=sorted(enabled), driven=sorted(driven & enabled)),
                registers={f"{a:08x}": [accesses[a], used.get(a, "")] for a in sorted(accesses)})
    return dict(summary=summary(data, now), **data)


def measure_all():
    with concurrent.futures.ProcessPoolExecutor() as pool:
        return merge(pool.map(measure_scenario, regress.SCENARIOS))


def source_digest():
    """Hash of what decides the numbers: the modules a headless run loads,
    the native helpers and the scenarios."""
    files = {Path(m.__file__).resolve() for m in list(sys.modules.values()) if getattr(m, "__file__", None)}
    files = {f for f in files if f.parent == ROOT and f.suffix == ".py"}
    files |= {*ROOT.glob("*.c"), *(ROOT / "third_party").glob("*.h"), ROOT / "tests" / "regress.py"}
    return hash_files(files)


def tracks_digest():
    """The same for docs/tracks.json: also how it is measured, and the ledger."""
    tools = ROOT / "tools"
    files = {tools / name for name in ("buildcache.py", "coverage.py", "dsp_extract.py", "flashmap.py", "gaps.py", "headless.py",
                                       "indirect.py", "segments.py", "tracks.py")}
    files |= {tools / "ghidra" / name for name in ("Build.java", "Grow.java", "Returns.java", "Session.java", "Stats.java")}
    files |= {*(ROOT / "symbols").glob("*.csv")}
    files |= {ROOT / "docs" / "flash-map.csv", ROOT / "docs" / "errors.csv"}
    return hash_files(files, source_digest())


def hash_files(files, start=""):
    digest = hashlib.sha256(start.encode())
    for f in sorted(files, key=lambda f: f.name):
        digest.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
    return digest.hexdigest()[:16]


def dump_json(data):
    """JSON with one register per line, for readable diffs."""
    registers = ",\n".join(f"    {json.dumps(a)}: {json.dumps(v)}" for a, v in data["registers"].items())
    head = json.dumps({k: v for k, v in data.items() if k != "registers"}, indent=2)
    return f'{head[:-2]},\n  "registers": {{\n{registers}\n  }}\n}}\n'


# counting

def states(data, now):
    """Registers touched: address -> (state, accesses)."""
    out = {}
    for text, (accesses, used) in data["registers"].items():
        addr = int(text, 16)
        both = {used, now.get(addr, "")}
        out[addr] = (next((s for s in STATES if s in both), UNSEEN), accesses)
    return out


def storage_problems(data, now):
    """What is wrong with registers/*.csv: also the rows for registers that a
    model handles, in the measurement or in the source as it is."""
    handled = now | {addr: state for addr, (state, _) in states(data, now).items()}
    return storage.problems(storage.read(), {row.address for row in ledger.load()},
                            {addr: state for addr, state in handled.items() if state == MODELLED})


def summary(data, now):
    regs = states(data, now).values()
    return dict(registers=len(regs), modelled=sum(s == MODELLED for s, _ in regs),
                proven=sum(s == PROVEN for s, _ in regs),
                accesses=sum(n for _, n in regs), modelled_accesses=sum(n for s, n in regs if s == MODELLED),
                interrupts=len(data["interrupts"]["enabled"]), driven=len(data["interrupts"]["driven"]))


def accounted(s):
    """How many registers of a summary are in a final state."""
    return s["modelled"] + s["proven"]


def by_block(data, now):
    """block -> [(register, state, accesses)], identified blocks first."""
    blocks = collections.defaultdict(list)
    for addr, (state, accesses) in states(data, now).items():
        blocks[block_of(addr)].append((addr, state, accesses))
    return {name: regs for (name, _), regs in
            sorted(blocks.items(), key=lambda b: (not b[0][1], -len(b[1]), b[0][0]))}


class Track(NamedTuple):
    """One track of issue #5. Without a part it has no number yet."""
    track: str
    counts: str
    part: int | None = None
    whole: int | None = None
    note: str = ""


def track_rows(found, s):
    """The tracks, from docs/tracks.json and the summary of the registers."""
    works, missing = features()
    return [
        Track("Bytes", "bytes of the flash in a named range of a known kind", found.get("named"), found["flash"]),
        Track("Code discovery", "bytes of ps, kern and user that Ghidra has defined as code or data",
              found["defined"], found["size"]),
        Track("Understanding", "functions with a name, a module and evidence level L1 or above in the ledger",
              sum(n for level, n in found["levels"].items() if level != "L0"), found["functions"]),
        Track("Execution", "functions with a block that ran in the scenarios", found["executed"], found["functions"]),
        Track("Registers", "registers touched in the scenarios that are modelled or proven to be storage",
              accounted(s), s["registers"]),
        Track("Interrupts", "enabled interrupt lines with a model", s["driven"], s["interrupts"]),
        Track("DSP", "words disassembled", note=f"{found['dsp_words']:,} words of the program extracted, none disassembled "
              "(#50); the mask ROM is not in a dump (#48)"),
        Track("Data formats", "formats in docs/formats.csv with a parser that builds the same bytes again and a test", *formats.count(formats.load())),
        Track("Features", "menu items, dial codes and services that work",
              note=f"no list of them yet; the README names {len(works)} things that work and {len(missing)} that don't"),
        Track("Fidelity", "screens, sound and timing like the phone's", note="not compared yet (#14)")]


def track_number(row):
    if row.part is None:
        return "not measured"
    return f"{percent(row.part, row.whole):.1f}% ({row.part:,} / {row.whole:,})"


def handled_now():
    """handled() of the source as it is, on a machine with an empty dump."""
    with tempfile.TemporaryDirectory() as tmp:
        dump = Path(tmp)
        (dump / "bootrom.bin").write_bytes(bytes(4))
        (dump / "flash.bin").write_bytes(b"\xff" * 0x400000)
        args = options.parse_args(["--dump", tmp, "--out", str(dump / "out"), "--trace-limit", "1"])
        with contextlib.redirect_stdout(io.StringIO()):
            machine = emu.Machine(args)
        for log in (machine.trace, machine.errors, machine.unmodelled_log, machine.flash_log,
                    machine.lcd_log, machine.g2d_log, machine.exc_log, machine.uarts):
            log.close()
        return handled(machine)


def history():
    """Summaries of the measurements committed so far, newest first:
    [(date, commit, summary)], without those that changed no number."""
    rows = []
    path = DATA.relative_to(ROOT).as_posix()
    try:
        log = subprocess.run(["git", "-C", str(ROOT), "log", "--first-parent", "--reverse", "--format=%H %cs",
                              "--", path], check=True, capture_output=True, text=True).stdout
        commits = [line.split() for line in log.splitlines() if line.strip()]
        if not commits:
            return []
        specs = "".join(f"{commit}:{path}\n" for commit, _ in commits).encode()
        raw = subprocess.run(["git", "-C", str(ROOT), "cat-file", "--batch"], input=specs,
                             check=True, capture_output=True).stdout
        pos = 0
        for commit, date in commits:
            nl = raw.find(b"\n", pos)
            if nl < 0:
                break
            header = raw[pos:nl].decode()
            pos = nl + 1
            parts = header.split()
            if len(parts) < 3 or parts[1] == "missing":
                continue
            size = int(parts[2])
            body = raw[pos:pos + size]
            pos += size + 1
            with contextlib.suppress(ValueError, KeyError):
                # no register was proven to be storage before the first proof was counted
                row = {"proven": 0, **json.loads(body)["summary"]}
                if not rows or rows[-1][2] != row:
                    rows.append((date, commit, row))
    except (OSError, subprocess.CalledProcessError):
        pass                    # not a git checkout
    return rows[::-1]


def features():
    """What works and what doesn't, from the README's Status lists."""
    status = re.search(r"^## Status\n(.*?)^## ", (ROOT / "README.md").read_text(), re.M | re.S).group(1)
    works, _, missing = status.partition("Doesn't work (yet):")
    return [[re.split(r": |\. | \(", " ".join(item.split()))[0].replace("`", "").rstrip(".")
             for item in re.findall(r"^- (.*(?:\n  .*)*)", part, re.M)] for part in (works, missing)]


# rendering

def percent(part, whole):
    return 100 * part / whole if whole else 0


def bars(s):
    """(label, part, whole) of the headline numbers."""
    return [("Registers accounted for", accounted(s), s["registers"]),
            ("Register accesses that reach a model", s["modelled_accesses"], s["accesses"]),
            ("Enabled interrupts with a model", s["driven"], s["interrupts"])]


def counts(s):
    """state -> how many registers of a summary have it"""
    known = {state: s[state] for state in ACCOUNTED}
    return known | {UNSEEN: s["registers"] - sum(known.values())}


def svg(s):
    """The headline numbers as a picture for the README; the registers by state."""
    rows, n = [], counts(s)
    for i, (label, part, whole) in enumerate(bars(s)):
        y = 22 + 42 * i + 26 * (i > 0)      # below the first bar is what its colours mean
        rows.append(f'<text x="0" y="{y}">{label}</text>'
                    f'<text x="640" y="{y}" text-anchor="end">{part:,} / {whole:,} ({percent(part, whole):.0f}%)</text>'
                    f'<rect class="unseen" x="0" y="{y + 7}" width="640" height="8" rx="4"/>')
        x = 0
        for state, size in [(state, n[state]) for state in ACCOUNTED] if i == 0 else [(MODELLED, part)]:
            width = 6.4 * percent(size, whole)
            rows.append(f'<rect class="{state}" x="{x:.1f}" y="{y + 7}" width="{width:.1f}" height="8" rx="{4 if i else 0}"/>')
            x += width
    for x, state in zip((0, 150, 310), (*ACCOUNTED, UNSEEN)):
        rows.append(f'<rect class="{state}" x="{x}" y="41" width="10" height="10" rx="2"/>'
                    f'<text class="key" x="{x + 16}" y="50">{n[state]:,} {STATES[state]}</text>')
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 156" width="640" height="156" role="img" '
            'aria-label="Emulation progress"><style>text{font:14px system-ui,sans-serif;fill:#1f2328}.key{font-size:13px}'
            '.unseen{fill:#d8dee4}.modelled{fill:#1a7f37}.proven{fill:#0969da}'
            '@media(prefers-color-scheme:dark){text{fill:#e6edf3}'
            '.unseen{fill:#30363d}.modelled{fill:#2ea043}.proven{fill:#4493f8}}</style>'
            + "".join(rows) + '</svg>\n')


CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1f2328;--dim:#59636e;--line:#d8dee4;--modelled:#1a7f37;--warn:#bf8700;--proven:#0969da;--unseen:#d0d7de}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--dim:#9198a1;--line:#30363d;--modelled:#2ea043;--warn:#d29922;--proven:#4493f8;--unseen:#3d444d}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:0 auto;padding:16px 16px 48px}
a{color:inherit}h1{margin:8px 0 0}h2{margin:36px 0 8px;font-size:18px}p,small{color:var(--dim)}p{margin:6px 0}
.tiles{display:flex;flex-wrap:wrap;gap:16px 40px;margin:20px 0}.tiles b{display:block;font-size:28px}.tiles span{color:var(--dim);font-size:14px}
.warn{border-left:3px solid var(--warn);padding-left:10px}
.key{display:flex;flex-wrap:wrap;gap:4px 18px;font-size:14px;margin:8px 0}.key i{display:inline-block;margin-right:6px}
.row{display:grid;grid-template-columns:170px 1fr 70px;gap:12px;padding:5px 0;border-top:1px solid var(--line);font-size:14px}
.row>:last-child{text-align:right;font-variant-numeric:tabular-nums}
.cells{display:flex;flex-wrap:wrap;gap:2px;align-content:flex-start;padding-top:5px}
i{width:10px;height:10px;border-radius:2px;background:var(--unseen)}i.modelled{background:var(--modelled)}i.proven{background:var(--proven)}
.cells i:hover{outline:2px solid var(--fg)}
.lines span{display:inline-block;margin:0 6px 6px 0;padding:1px 8px;border:1px solid var(--line);border-radius:6px;font-size:14px;color:var(--dim)}
.lines .on{border-color:var(--modelled);color:var(--fg)}
.lists{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:0 32px}ul{margin:4px 0;padding-left:0;list-style:none}
li{padding-left:22px;position:relative}li::before{position:absolute;left:0}.yes li::before{content:"\\2713";color:var(--modelled)}.no li::before{content:"\\2013";color:var(--dim)}
table{border-collapse:collapse;font-size:14px}td,th{padding:4px 18px 4px 0;text-align:left;border-top:1px solid var(--line);font-variant-numeric:tabular-nums}
.runs li{padding-left:0}.scroll{overflow-x:auto}
@media(max-width:560px){.row{grid-template-columns:1fr 60px}.cells{grid-column:1/-1;grid-row:2}}
"""


def tracks_section(found, s):
    esc = html.escape
    rows = "".join(f"<tr><td>{esc(row.track)}</td><td>{track_number(row)}</td><td>{esc(row.note or row.counts)}</td></tr>"
                   for row in track_rows(found, s))
    ledger = ", ".join(f"{level} {n:,}" for level, n in found["levels"].items())
    programs = "".join(
        f"<tr><td>{esc(name)}</td><td>{percent(p['defined'], p['size']):.1f}% ({p['defined']:,} / {p['size']:,} bytes)</td>"
        f"<td>{p['functions']:,}</td><td>{percent(p['executed'], p['functions']):.1f}% ({p['executed']:,})</td>"
        f"<td>{p['blocks_outside']:,} of {p['blocks']:,}</td></tr>" for name, p in found["programs"].items())
    note = ('<p class="warn">Measured with another version of the emulator, the tools or the ledger: registers and '
            'interrupts are current, the other numbers are not.</p>') if found["source"] != tracks_digest() else ""
    return f"""<h2>Reverse engineering</h2>
<p>The tracks of <a href="https://github.com/{REPO}/issues/5">the roadmap</a>, each with its own number and its own 100%.</p>
{note}<div class="scroll"><table><tr><th>Track</th><th>Number</th><th></th></tr>{rows}</table></div>
<p>Defined does not mean understood: it is where Ghidra's analysis sees code or data. The functions are Ghidra's too,
so their number moves as false ones are removed and missing ones found; code it has not found is not among them, and
{found["blocks_outside"]:,} of the {found["blocks"]:,} blocks that ran are in none of them. A function counts as run
when a part of it did. Functions in the ledger by evidence level: {ledger}.</p>
<p>The boot ROM, the first boot stage and the firmware's internal SRAM are programs of their own, counted in the
same way. Their numbers are not added to those above.</p>
<div class="scroll"><table><tr><th>Program</th><th>Defined</th><th>Functions</th><th>Run</th><th>Blocks in none of them</th></tr>{programs}</table></div>
"""


def site_url(repo=REPO):
    owner, _, name = repo.partition("/")
    return f"https://{owner}.github.io/{name}/" if name else f"https://github.com/{repo}/"


def last_commit_date():
    try:
        date = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%cs"],
                              check=True, capture_output=True, text=True).stdout.strip()
        return date or None
    except (OSError, subprocess.CalledProcessError):
        return None


def robots_txt(url=None):
    url = url or site_url()
    return f"User-agent: *\nAllow: /\n\nSitemap: {url}sitemap.xml\n"


def sitemap_xml(url=None, lastmod=None):
    url = url or site_url()
    mod = f"\n    <lastmod>{html.escape(lastmod)}</lastmod>" if lastmod else ""
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f'  <url>\n    <loc>{html.escape(url)}</loc>{mod}\n  </url>\n'
            '</urlset>\n')


def page(data, now, past, stale, found):
    esc = html.escape
    s = summary(data, now)
    repo = f"https://github.com/{REPO}"
    url = site_url()
    image = f"{url}social-preview.png"
    ld_json = json.dumps({
        "@context": "https://schema.org",
        "@type": "SoftwareSourceCode",
        "name": "nokia105-emu",
        "description": PAGE_DESCRIPTION,
        "url": url,
        "codeRepository": repo,
        "image": image,
        "programmingLanguage": ["Python", "C"],
        "license": f"{repo}/blob/main/LICENSE",
        "keywords": [
            "Nokia 105", "TA-1423", "SC6531E", "UNISOC", "Spreadtrum",
            "Series 30+", "MOCOR", "ThreadX", "ARM926EJ-S", "Unicorn",
            "feature phone emulator", "reverse engineering",
        ],
    }).replace("</", "<\\/")
    tiles = "".join(f"<div><b>{percent(part, whole):.0f}%</b><span>{label}<br>{part:,} of {whole:,}</span></div>"
                    for label, part, whole in bars(s))
    rows = []
    for name, regs in by_block(data, now).items():
        cells = "".join(f'<i class="{state}" title="{addr:#010x}: {STATES[state]}, {n:,} accesses"></i>' for addr, state, n in regs)
        done = sum(state in ACCOUNTED for _, state, _ in regs)
        rows.append(f'<div class="row"><div>{esc(name)}</div><div class="cells">{cells}</div><div>{done}/{len(regs)}</div></div>')
    lines = "".join(f'<span class="{"on" if n in data["interrupts"]["driven"] else ""}">'
                    f'{"✓" if n in data["interrupts"]["driven"] else "–"} {n} {esc(IRQ_NAMES.get(n, "?"))}</span>'
                    for n in data["interrupts"]["enabled"])
    works, missing = ("".join(f"<li>{esc(item)}</li>" for item in items) for items in features())
    table = "".join(f'<tr><td>{date}</td><td><a href="{repo}/commit/{commit}">{commit[:7]}</a></td>'
                    f'<td>{row["modelled"]:,}</td><td>{row["proven"]:,}</td>' + "".join(
        f"<td>{part:,}/{whole:,} ({percent(part, whole):.1f}%)</td>" for _, part, whole in bars(row)) + "</tr>"
        for date, commit, row in past)
    key = "".join(f'<span><i class="{state}"></i>{STATES[state]} ({n:,})</span>\n' for state, n in counts(s).items())
    docs_links = " · ".join(f'<a href="{repo}/blob/main/{path}">{esc(label)}</a>' for path, label in DOCS)
    note = ('<p class="warn">The emulator has changed since this was measured: registers it has gained handlers '
            'or proofs for are counted, other changes show after the next <code>make test</code>.</p>') if stale else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(PAGE_TITLE)}</title>
<meta name="description" content="{esc(PAGE_DESCRIPTION)}">
<link rel="canonical" href="{esc(url)}">
<meta property="og:type" content="website">
<meta property="og:title" content="{esc(PAGE_TITLE)}">
<meta property="og:description" content="{esc(PAGE_DESCRIPTION)}">
<meta property="og:url" content="{esc(url)}">
<meta property="og:image" content="{esc(image)}">
<meta property="og:image:width" content="1280">
<meta property="og:image:height" content="640">
<meta property="og:image:alt" content="nokia105-emu running Nokia 105 (TA-1423) Series 30+ firmware">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{esc(PAGE_TITLE)}">
<meta name="twitter:description" content="{esc(PAGE_DESCRIPTION)}">
<meta name="twitter:image" content="{esc(image)}">
<script type="application/ld+json">{ld_json}</script>
<style>{CSS}</style></head><body>
<h1>nokia105-emu progress</h1>
<p>Emulation and reverse-engineering progress for the <strong>Nokia 105 (2022, TA-1423)</strong>, a Series 30+ feature phone
on the UNISOC / Spreadtrum <strong>SC6531E</strong> (ARM926EJ-S, MOCOR / ThreadX). <a href="{repo}">Source</a> ·
<a href="progress.json">raw numbers</a> · <a href="{repo}/blob/main/tools/progress.py">how it is counted</a></p>
{note}<div class="tiles">{tiles}</div>
<h2>Features</h2><div class="lists"><ul class="yes">{works}</ul><ul class="no">{missing}</ul></div>
{tracks_section(found, s)}<h2>Registers the firmware touches</h2>
<div class="key">{key}</div>
{"".join(rows)}
<p>Beside each block: how many of its registers are modelled or proven storage. The others need one of the two for 100%.
Proven storage has <a href="{repo}/tree/main/registers">firmware code that shows</a> that reading back what was written is
right; a register not yet looked at reads back the same, but nobody knows whether it should. Modelled does not mean exact.
Shared memory with the DSP (0x30000000) is not counted.</p>
<h2>Interrupt lines the firmware enables</h2><div class="lines">{lines}</div>
<h2>What was run</h2><ul class="runs">{"".join(f"<li><b>{esc(n)}</b>: {esc(about)}</li>" for n, about in data["scenarios"].items())}</ul>
<p>Only what these sessions use is counted, so a new session can lower the percentages by using more of the hardware.</p>
<h2>Documentation</h2>
<p>{docs_links}</p>
<h2>History</h2><div class="scroll"><table><tr><th>Date</th><th>Commit</th><th>Modelled</th><th>Proven</th><th>Registers accounted for</th><th>Accesses</th><th>Interrupts</th></tr>{table}</table></div>
</body></html>
"""


def render(folder):
    data = json.loads(DATA.read_text())
    now = handled_now()
    stale = data["source"] != source_digest()
    if stale:
        print(f"{'::warning::' if os.environ.get('GITHUB_ACTIONS') else ''}"
              "docs/progress.json was measured with a different source: run make test and commit it")
    data["summary"] = summary(data, now)
    folder.mkdir(parents=True, exist_ok=True)
    url = site_url()
    (folder / "index.html").write_text(page(data, now, history(), stale, json.loads(TRACKS.read_text())), encoding="utf-8")
    (folder / "progress.svg").write_text(svg(data["summary"]), encoding="utf-8")
    (folder / "progress.json").write_text(dump_json(data))
    (folder / "robots.txt").write_text(robots_txt(url), encoding="utf-8")
    (folder / "sitemap.xml").write_text(sitemap_xml(url, last_commit_date()), encoding="utf-8")
    (folder / GOOGLE_SITE_VERIFICATION).write_text(f"google-site-verification: {GOOGLE_SITE_VERIFICATION}", encoding="utf-8")
    if SOCIAL_PREVIEW.exists():
        shutil.copy2(SOCIAL_PREVIEW, folder / "social-preview.png")


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--regress", action="store_true",
                   help="check the regression references in the same run (used by make test)")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("measure", help="run the scenarios and write docs/progress.json (default)")
    sub.add_parser("render", help="write the page; needs no dump").add_argument("dir", type=Path)
    args = p.parse_args()
    if args.command == "render":
        render(args.dir)
        return 0
    if args.regress:
        data = check_and_measure()
        if data is None:
            return 1
    else:
        data = measure_all()
    if found := storage_problems(data, handled_now()):
        print("\n".join(found))
        return 1
    text = dump_json(data)
    changed = not DATA.exists() or DATA.read_text() != text
    if changed:
        DATA.write_text(text)
    print("progress: " + ", ".join(f"{label.lower()} {percent(part, whole):.1f}%" for label, part, whole in bars(data["summary"]))
          + (f"; {DATA.relative_to(ROOT)} updated, commit it" if changed else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
