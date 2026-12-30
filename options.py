"""Command-line options shared by emu.py and live.py."""
import argparse
import datetime
import os
import re
import wave
from pathlib import Path

import adi
import callcontrol
import cell
import keypad
import sms
import speech
import uart

ROOT = Path(__file__).resolve().parent
BLOCKS_PER_MS = 4000  # ~20 MIPS at ~5 instructions per block; the chip runs ~208 MHz
DEFAULT_BATTERY_MV = 3900
SWITCHES = ("charger", "computer", "headset")   # --keys names that plug something in
ALL_ADDRS, NO_BLOCKS = (0, 0xffffffff), (0, -1)


def default_dump():
    """$NOKIA_DUMP, else ./dump next to this file, else ../dump."""
    if os.environ.get("NOKIA_DUMP"):
        return Path(os.environ["NOKIA_DUMP"])
    return ROOT / "dump" if (ROOT / "dump").is_dir() else ROOT.parent / "dump"


def number(text):
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None


def number_range(text):
    """LO:HI -> (lo, hi)"""
    lo, sep, hi = text.partition(":")
    if not sep:
        raise argparse.ArgumentTypeError(f"expected LO:HI, got {text!r}")
    return number(lo), number(hi)


def signal_level(text):
    """A level in dBm, as a phone tells them apart."""
    level = number(text)
    if not cell.LEVELS[0] <= level <= cell.LEVELS[1]:
        raise argparse.ArgumentTypeError("a phone hears from {} to {} dBm, got {!r}".format(*cell.LEVELS, text))
    return level


def number_set(text):
    """ADDR,... -> {addr, ...}"""
    return {number(a) for a in text.split(",") if a}


def moments(text):
    """MS,... -> [ms, ...], in order"""
    times = sorted({number(ms) for ms in text.split(",") if ms})
    if not times or times[0] < 0:
        raise argparse.ArgumentTypeError(f"expected times in ms, got {text!r}")
    return times


def parse_force(spec):
    """--force MS:ADDR=VALUE,... -> [(ms, address, value)]"""
    forced = []
    for item in filter(None, spec.split(",")):
        ms, colon, rest = item.partition(":")
        addr, equals, value = rest.partition("=")
        if not colon or not equals:
            raise argparse.ArgumentTypeError(f"expected MS:ADDR=VALUE, got {item!r}")
        forced.append((number(ms), number(addr), number(value)))
        if forced[-1][0] < 0 or not 0 <= forced[-1][2] < 1 << 32:
            raise argparse.ArgumentTypeError(f"out of range: {item!r}")
    return forced


def uart_script(text):
    """MS:N:TEXT -> (ms, UART, bytes)"""
    try:
        return uart.script(text)
    except (ValueError, SyntaxError):
        raise argparse.ArgumentTypeError(f"expected MS:N:TEXT, for UART 0 or 1, got {text!r}") from None


def short_message(text):
    """MS:FROM:TEXT -> (ms, sender, text)"""
    ms, _, rest = text.partition(":")
    sender, colon, words = rest.partition(":")
    if not colon:
        raise argparse.ArgumentTypeError(f"expected MS:FROM:TEXT, got {text!r}")
    try:
        sms.check(sender, words)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None
    return number(ms), sender, words


def call(text):
    """MS or MS:NUMBER -> (ms, number)"""
    ms, colon, caller = text.partition(":")
    if colon and not re.fullmatch(r"\+?[0-9*#]{1,20}", caller):
        raise argparse.ArgumentTypeError(f"expected MS or MS:NUMBER, got {text!r}")
    return number(ms), caller or callcontrol.NUMBER


def voice(text):
    """What somebody says in a call: a WAV file or a tone."""
    try:
        return speech.voice(text)
    except (ValueError, OSError, EOFError, wave.Error) as e:
        raise argparse.ArgumentTypeError(f"no sound to use: {e}") from None


def adc_reading(text):
    """CH=RAW -> (ch, raw)"""
    channel, sep, raw = text.partition("=")
    if not sep:
        raise argparse.ArgumentTypeError(f"expected CH=RAW, got {text!r}")
    return number(channel), number(raw)


def parse_keys(spec):
    """--keys MS:KEY[:HOLD_MS],... -> [(ms, key, hold_ms)]"""
    keys = []
    for item in filter(None, spec.split(",")):
        parts = item.split(":")
        if not 2 <= len(parts) <= 3 or not parts[1]:
            raise argparse.ArgumentTypeError(f"expected MS:KEY[:HOLD], got {item!r}")
        if parts[1] not in {*keypad.KEY_NAMES.values(), keypad.POWER_KEY, *SWITCHES}:
            raise argparse.ArgumentTypeError(f"unknown key {parts[1]!r}")
        keys.append((number(parts[0]), parts[1], number(parts[2]) if len(parts) > 2 else 150))
    return keys


def parse_args(argv=None, parser=None, **defaults):
    """Parse the options; parser may already have options of its own, and
    defaults replaces defaults given here."""
    p = parser or argparse.ArgumentParser(description="Nokia 105 (TA-1423) emulator, headless.")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="print every move between memory regions")
    p.add_argument("--start", choices=["bootrom", "flash"], default="bootrom",
                   help="reset into the boot ROM (default) or straight into flash")
    p.add_argument("--max-blocks", type=int, default=400_000_000,
                   help="stop after this many executed blocks (emulated time = blocks / %d per ms)" % BLOCKS_PER_MS)
    p.add_argument("--poll-limit", type=int, default=200_000,
                   help="stop when one pc reads one register this many times")
    p.add_argument("--trace-limit", type=int, default=None,
                   help="maximum lines in mmio_trace.log (default: 200000 with --trace-after or "
                        "--trace-addrs, else no trace)")
    p.add_argument("--trace-after", type=int, default=0, metavar="BLOCK",
                   help="start mmio_trace.log at this block count")
    p.add_argument("--trace-addrs", type=number_range, default=ALL_ADDRS, metavar="LO:HI",
                   help="only log peripheral addresses in this range")
    p.add_argument("--power-key-ms", type=int, default=3000,
                   help="hold the power key for this long after reset (emulated ms)")
    p.add_argument("--no-battery", action="store_true",
                   help="report no battery on the battery-detect input (EIC 8)")
    p.add_argument("--lcd-id", type=number, default=0x83760f,
                   help="ID the LCD panel reports (default: first entry of the firmware's table)")
    p.add_argument("--battery-mv", type=int, default=None,
                   help=f"battery voltage at power-on (default: as the saved phone left it, "
                        f"else {DEFAULT_BATTERY_MV})")
    p.add_argument("--charger", action="store_true", help="start with the charger plugged in")
    p.add_argument("--computer", action="store_true",
                   help="start with the cable to a simulated computer plugged in, which charges the phone and reads "
                        "what it is over USB (usbhost.py); OUT/usb.log says what it asked (default: none)")
    p.add_argument("--charge-minutes", type=float, default=10,
                   help="time to charge the battery from empty to full (default 10)")
    p.add_argument("--adc", action="append", type=adc_reading, default=[], metavar="CH=RAW",
                   help="raw 12-bit ADC result: CH is a channel (0-31) or a channel register value "
                        "with scale bits (0x20-0x7f)")
    p.add_argument("--automap", action="store_true",
                   help="map unmapped data accesses as RAM instead of stopping")
    p.add_argument("--trace-blocks", type=number_range, default=NO_BLOCKS, metavar="FIRST:LAST",
                   help="print every block in this block-count range")
    p.add_argument("--break", dest="breaks", type=number_set, default=set(), metavar="ADDR,...",
                   help="stop when a block starts at one of these addresses")
    p.add_argument("--break-after", type=int, default=0, metavar="BLOCK",
                   help="only honour --break once this many blocks have run")
    p.add_argument("--rtc-time", type=datetime.datetime.fromisoformat, default=datetime.datetime.now(),
                   metavar="YYYY-MM-DDTHH:MM:SS", help="RTC time at power-on (default: host local time)")
    p.add_argument("--headset", action="store_true", help="start with a headset plugged in")
    p.add_argument("--sim-card", type=Path, nargs="?", const=Path(), default=None, metavar="FILE",
                   help="start with a made-up SIM card in the slot (simcard.py), whose PIN is 1234; FILE keeps what "
                        "the phone writes on it for the next run, else each run has a new one (default: no card)")
    p.add_argument("--cell", type=signal_level, nargs="?", const=-60, default=None, metavar="DBM",
                   help="start a made-up GSM network around the phone, which exists only in the emulator (cell.py, "
                        "network.py) and knows the card of --sim-card; DBM is how loud the nearer of its two cells is, "
                        "-110 to -47 (default: no cell, so no coverage; -60 without DBM); OUT/network.log has what they say")
    p.add_argument("--sms", type=short_message, action="append", default=[], metavar="MS:FROM:TEXT",
                   help="with --cell, send the phone a short message at emulated time MS; FROM is a number or a name of up "
                        "to 11 letters, and a long TEXT goes in parts; give the option again for more; OUT/messages.log "
                        "has what the phone got and sent")
    p.add_argument("--ring", type=call, action="append", default=[], metavar="MS[:NUMBER]",
                   help=f"with --cell, have somebody call the phone at emulated time MS, from NUMBER (default: {callcontrol.NUMBER}); "
                        "give the option again for more")
    p.add_argument("--voice", type=voice, default=speech.Voice(), metavar="SOUND",
                   help="what the other party of a call says: a WAV file of 16 bits, or a tone as 1000hz (default: nothing); "
                        "OUT/audio.wav has it as the phone plays it")
    p.add_argument("--microphone", type=voice, default=speech.Voice(), metavar="SOUND",
                   help="what the phone's microphone hears during a call, in the same way; OUT/heard.wav has it as the other "
                        "party gets it")
    p.add_argument("--memory-card", action="store_true",
                   help="start with an empty made-up memory card in the slot that the firmware looks for "
                        "(sdcard.py), though this phone has none (default: no card)")
    p.add_argument("--serial-ports", action="store_true",
                   help="have the phone open its AT port on UART 0 and its diagnostic port on UART 1, which its "
                        "settings leave closed; a computer on the USB still takes both over")
    p.add_argument("--terminal", type=int, choices=range(len(uart.BASES)), action="append", default=[], metavar="N",
                   help="connect a pseudo-terminal of this computer to UART N, for a terminal program: its path is "
                        "printed at the start; for both, give the option twice")
    p.add_argument("--uart-send", type=uart_script, action="append", default=[], metavar="MS:N:TEXT",
                   help=r"send TEXT to UART N at emulated time MS; TEXT can have the escapes \r, \n and \x7e; "
                        "give the option again for more")
    p.add_argument("--slow", action="store_true",
                   help="per-block Python hook (tracks unique blocks; implied by -v and --trace-blocks)")
    p.add_argument("--calls", type=Path, default=None, metavar="FILE",
                   help="list where computed branches went in FILE: site, target, their modes and how often "
                        "(calls.py; implies --slow)")
    p.add_argument("--keys", type=parse_keys, default=[], metavar="MS:KEY[:HOLD],...",
                   help="press KEY at emulated time MS for HOLD ms (default 150); keys: "
                        "0-9 * # up down left right select lsoft rsoft call end")
    p.add_argument("--tasks", type=moments, default=[], metavar="MS,...",
                   help="list the kernel's tasks, queues, timers and pools (threadx.py) at these emulated "
                        "times; OUT/threadx.txt has them, and what they were at the end")
    p.add_argument("--force", type=parse_force, default=[], metavar="MS:ADDR=VALUE,...",
                   help="at emulated time MS store the word VALUE in the RAM at ADDR, or have the peripheral "
                        "register ADDR read as VALUE from then on: makes the phone fail, to see what "
                        "OUT/fault.txt (faults.py) says about it")
    p.add_argument("--state", type=Path, default=None, metavar="FILE",
                   help="keep the phone's flash (settings, contacts, messages) in FILE: "
                        "boot from it if it exists, save changes to it at the end")
    p.add_argument("--dump", type=Path, default=default_dump(), metavar="DIR",
                   help="directory with flash.bin and bootrom.bin (default: $NOKIA_DUMP, ./dump or ../dump)")
    p.add_argument("--out", type=Path, default=ROOT / "out")
    p.set_defaults(**defaults)
    args = p.parse_args(argv)
    for name in ("flash.bin", "bootrom.bin"):
        if not (args.dump / name).is_file():
            p.error(f"{args.dump / name} not found: dump your phone first (docs/DUMPING.md) or pass --dump DIR")
    if args.max_blocks < 1:
        p.error("--max-blocks must be at least 1")
    if args.sms and args.cell is None:
        p.error("--sms needs the network of --cell")
    if args.ring and args.cell is None:
        p.error("--ring needs the network of --cell")
    if args.charge_minutes <= 0:
        p.error("--charge-minutes must be more than 0")
    args.adc = {adi.ADC_BATTERY_TEMP: adi.BATTERY_TEMP_RAW, **dict(args.adc)}
    if args.trace_limit is None:   # the MMIO trace is on when a filter asks for it
        args.trace_limit = 200_000 if args.trace_after or args.trace_addrs != ALL_ADDRS else 0
    return args
