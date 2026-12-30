#!/usr/bin/env python3
"""Changes the firmware, builds the flash again and starts it in the emulator (docs/PATCHING.md).

usage: .venv/bin/python -I tools/patch.py check [--screens DIR]
                                         all of CHANGES, each alone and all together: what each does on the
                                         screen, that the unchanged phone does none of it, and what the start
                                         makes of a changed image (make patch)
       .venv/bin/python -I tools/patch.py build FILE [CHANGE ...]
                                         the flash of your dump with these changes, or with all, for
                                         ./run.sh --state FILE. FILE has to be where git ignores it

The changes are ours: a text, a picture that is drawn here, and a function in C (tools/patches/, needs a clang
that knows the ARM). To make others, write one like those in CHANGES with text_set(), picture_set()
and function_replace().

It runs a phone with nothing of its owner (nv_items.home). Nothing here talks to a phone, and nothing
writes to the dump. What it builds is the firmware's: keep it to yourself.
"""
import argparse
import colorsys
import concurrent.futures
import contextlib
import datetime
import hashlib
import io
import itertools
import math
import random
import struct
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import boot  # noqa: E402
import dsprom  # noqa: E402
import emu  # noqa: E402
import flashimage  # noqa: E402
import flashmap  # noqa: E402
import lcd  # noqa: E402
import ledger  # noqa: E402
import lzma_pack  # noqa: E402
import nv_items  # noqa: E402
import options  # noqa: E402
import pictures  # noqa: E402
import resources  # noqa: E402
import savedphone  # noqa: E402
import user_records  # noqa: E402
from unicorn import UC_HOOK_MEM_READ  # noqa: E402

SOURCES = ROOT / "tools" / "patches"
USER = 0x08000000
ENGLISH = 0                     # the place of the language in the resources
SECTOR = 0x8000                 # what the phone erases at a time

TITLE, TEXT = resources.number(0, 0x3be), "Our own words"       # the main menu's name for its first item
OLD_TEXT = "Messages"
ICON, ICON_SIZE = resources.number(0, 0x1a), (42, 38)           # the calendar's in the main menu
FUNCTION, SOURCE = "date_text_make", SOURCES / "week_date.c"


# how to change things

def entry(found, table, number):
    """(the list, the place in it) of an entry by the number that the firmware asks for it with."""
    module, index = number >> 16 & 0x3fff, (number & 0xffff) - 1
    entries = getattr(found.modules[module], table) if module < len(found.modules) else []
    if table == "texts":
        entries = entries[ENGLISH] if entries else []
    if not 0 <= index < len(entries):
        raise SystemExit(f"the resources have no {number:#x} among the {table}")
    return entries, index


def text_set(found, number, text):
    """Another text in place of an English one, as long as it likes. Every language has its own."""
    texts, index = entry(found, "texts", number)
    texts[index] = text


def picture_set(found, number, rows):
    """Another picture, from rows of (red, green, blue, strength). It keeps the kind of the old one, and has
    to be as large, as whoever shows it may know the size."""
    entries, index = entry(found, "pictures", number)
    old = entries[index]
    if (len(rows[0]), len(rows)) != (old.picture.width, old.picture.height):
        raise SystemExit(f"the picture {number:#x} has {old.picture.width} by {old.picture.height} dots")
    entries[index] = resources.Picture(old.kind, abm(rows))


def abm(rows):
    """The dots as an ABM in runs with a palette: its colours have 16 bits, and there are 255 at most."""
    dots = [[None if not strength else (red >> 3 << 11 | green >> 2 << 5 | blue >> 3, strength)
             for red, green, blue, strength in row] for row in rows]
    used = {dot for row in dots for dot in row if dot}
    colours = sorted(used, key=lambda dot: (dot[1] < 255, dot))        # the opaque ones come first
    if not 0 < len(colours) < 256:
        raise SystemExit(f"a picture has 1 to 255 colours, not {len(colours)}")
    number = {None: 0, **{dot: i for i, dot in enumerate(colours, 1)}}
    through = [strength for _, strength in colours if strength < 255]
    down = [y for y, row in enumerate(dots) if any(row)]
    across = [x for x, column in enumerate(zip(*dots)) if any(column)]
    margins = down[0], across[0], len(dots) - 1 - down[-1], len(dots[0]) - 1 - across[-1]
    return pictures.Abm("R", len(dots[0]), len(dots), len(colours) - len(through) + 1, margins, [colour for colour, _ in colours],
                        through, [[number[dot] for dot in row[across[0]:across[-1] + 1]] for row in dots[down[0]:down[-1] + 1]])


def jump(at, thumb, to):
    """The code that goes from an address to a function of ours anywhere, with every register as it was. A Thumb
    function changes to ARM first, which it can do at a whole word only."""
    go = struct.pack("<2I", 0xe51ff004, to)         # ldr pc, [pc, #-4]
    if not thumb:
        return go
    return struct.pack("<H", 0x46c0) * (at % 4 // 2) + struct.pack("<2H", 0x4778, 0x46c0) + go        # nop; bx pc; nop


def function_replace(image, name, code):
    """Has a function of user do what ours does: the code goes to pages of its own behind the others, and
    the old function starts with a jump to it. The rest of that is never reached."""
    rows = sorted((int(row.address, 16), row) for row in ledger.load() if ":" not in row.address and row.kind in ("arm", "thumb"))
    n = next((n for n, (_, row) in enumerate(rows) if row.name == name), None)
    if n is None or not USER <= rows[n][0] < USER + len(image.user):
        raise SystemExit(f"{name} is no function of user in the ledger")
    at, page = rows[n][0], image.parts[0]["page"]
    place = USER + -(-len(image.user) // page) * page
    way = jump(at, rows[n][1].kind == "thumb", place)
    if n + 1 < len(rows) and at + len(way) > rows[n + 1][0]:
        raise SystemExit(f"{name} is too short for a jump of {len(way)} bytes")
    user = bytearray(image.user.ljust(place - USER, b"\0"))
    user[at - USER:at - USER + len(way)] = way
    image.user = bytes(user) + flashimage.filled(code)
    return place


# the changes

def wheel(width, height):
    """Our picture: a wheel of colours with a hole and soft edges, which doesn't pack well."""
    rows = []
    for y in range(height):
        rows.append([])
        for x in range(width):
            right, down = x - (width - 1) / 2, y - (height - 1) / 2
            far, turn = math.hypot(right, down), math.atan2(down, right) / math.tau % 1
            strength = max(0, min(1, 16 - far, far - 4))
            red, green, blue = colorsys.hsv_to_rgb(int(turn * 40) / 40, 1 if far > 11 else 0.5, 1 if (x + y) % 2 else 0.8)
            rows[-1].append((*(round(part * 255) for part in (red, green, blue)), round(strength * 2) * 255 // 2))
    return rows


def change_string(image, found):
    text_set(found, TITLE, TEXT)


def change_image(image, found):
    picture_set(found, ICON, wheel(*ICON_SIZE))


def change_function(image, found):
    code = dsprom.compile_arm(SOURCE, ())
    if code is None:
        raise SystemExit("this needs a clang that knows the ARM: ROMCOPY_CC names another one")
    function_replace(image, FUNCTION, code)


CHANGES = {"string": change_string, "image": change_image, "function": change_function}


def changed(flash, names):
    """The flash with some of CHANGES."""
    image = flashimage.Image.decode(flash)
    found = resources.decode(image.rsrc)
    for name in names:
        CHANGES[name](image, found)
    image.rsrc = resources.encode(found)[0]
    try:
        return image.encode(flash)
    except ValueError as e:
        raise SystemExit(f"it doesn't fit: {e}") from None


def filled_up(flash):
    """The flash with all the room taken that there is, by pages of user with bytes that don't pack at all. Nothing
    uses them."""
    image, dice, more = flashimage.Image.decode(flash), random.Random(73), b""
    page, free = image.parts[0]["page"], sizes(flash).free - FOR_ZEROS
    while True:
        data = dice.randbytes(page)
        free -= len(flashimage.filled(lzma_pack.pack(data))) + 4         # and its place in the table
        if free < 0:
            break
        more += data
    image.user = image.user.ljust(-(-len(image.user) // page) * page, b"\0") + more
    return image.encode(flash)


FOR_ZEROS = 64                  # bytes that the zeros behind user's last page take, packed


# what became of the image

class Sizes(NamedTuple):
    streams: dict       # "user", "rsrc" -> the size of each page's stream
    end: int            # of the image
    free: int           # bytes behind it


def sizes(flash):
    found, streams = flashmap.derive(flash), {}
    for part in ("user", "rsrc"):
        start, (at, end) = found[f"{part}_pages_header"][0], found[f"{part}_page_table"]
        places = [*struct.unpack_from(f"<{(end - at) // 4}I", flash, at), at - start]
        streams[part] = [b - a for a, b in itertools.pairwise(places)]
    return Sizes(streams, found["free"][0], found["free"][1] - found["free"][0])


def growth(before, after):
    """What a change did to the image, in words."""
    old, new, said = sizes(before), sizes(after), []
    for part, streams in new.streams.items():
        was = old.streams[part]
        if streams == was:
            continue
        larger = [b - a for a, b in zip(was, streams) if b > a]
        pages = f" and {len(streams) - len(was)} more" if len(streams) > len(was) else ""
        said.append(f"{part} {sum(streams) - sum(was):+,} bytes: {len(larger)} pages grew, the most by {max(larger, default=0)}{pages}")
    sectors = sum(before[at:at + SECTOR] != after[at:at + SECTOR] for at in range(0, len(before), SECTOR))
    return f"{'; '.join(said)}; the image ends {new.end - old.end:+,} bytes further, {new.free:,} left; {sectors} sectors of 32 KB differ"


# what the phone shows

KEYS = "s:2500"                 # the home screen, then the main menu
HOME, MENU = 9_900, 12_400      # ms: when each is looked at
LINE = 20                       # rows that a line of text takes at most


class Shown(NamedTuple):
    home: list          # the dots, 16 bits each
    menu: list
    texts: list
    read: dict          # what of SEALED the CPU read itself -> bytes


# how many bytes of these the CPU reads itself up to the main menu: the signature once, for a copy (0x000013d0),
# and of the streams the mark at the kernel's start (0x00022a38). All else is the LZMA engine's
SEALED = {"image_signature": 0x200, "user_pages": 0, "rsrc_pages": 0, "kern": 4}


def shows(flash, screens=None):
    seen, read = {}, dict.fromkeys(SEALED, 0)

    def prepare(phone):
        for name, ms in (("home", HOME), ("menu", MENU)):
            def look(name=name):
                seen[name] = list(phone.panel.fb)
                if screens:
                    phone.panel.save_png(screens / f"{name}.png")
            phone.at(ms, look)
        found = flashmap.derive(flash)
        for name in SEALED:
            def reads(uc, access, address, size, value, name):
                read[name] += size
            start, end = found[name]
            for window in (0, emu.FLASH_BASE):
                phone.uc.hook_add(UC_HOOK_MEM_READ, phone._guard(reads), name, window + start, window + end - 1)
    if screens:
        screens.mkdir(parents=True, exist_ok=True)
    texts = user_records.drawn(user_records.Show({}, KEYS, ()), flash, None, prepare=prepare)
    return Shown(seen["home"], seen["menu"], texts, read)


def box(one, other):
    """(left, top, right, bottom) around the dots in which two screens differ, or None."""
    places = [divmod(at, lcd.WIDTH) for at, (a, b) in enumerate(zip(one, other, strict=True)) if a != b]
    if not places:
        return None
    ys, xs = zip(*places)
    return min(xs), min(ys), max(xs), max(ys)


def places_of(rows, screen):
    """Where on a screen the opaque dots of a picture are, all of them."""
    dots = [(y * lcd.WIDTH + x, red >> 3 << 11 | green >> 2 << 5 | blue >> 3)
            for y, row in enumerate(rows) for x, (red, green, blue, strength) in enumerate(row) if strength == 255]
    return [(left, top) for top in range(lcd.HEIGHT - len(rows) + 1) for left in range(lcd.WIDTH - len(rows[0]) + 1)
            if all(screen[top * lcd.WIDTH + left + at] == dot for at, dot in dots)]


def week_date(text):
    """What our function writes, for the text of the firmware's: day, month and year."""
    day, month, year = map(int, text.split("."))
    return "{}-W{:02}-{}".format(*datetime.date(year, month, day).isocalendar())


def problems(plain, runs):
    """What isn't as it has to be. plain: the Shown of the unchanged phone; runs: a change, "all" or
    "filled up", which is all changes in a flash without room -> its Shown."""
    found = []

    def need(holds, what):
        if not holds:
            found.append(what)
    date = next((text for text in plain.texts if len(text) == 10 and text.count(".") == 2), None)
    if date is None:
        return ["the unchanged phone shows no date"]
    ours, icon = week_date(date), wheel(*ICON_SIZE)
    need(OLD_TEXT in plain.texts, "unchanged: its own text isn't there")
    need(not {TEXT, ours} & set(plain.texts), "unchanged: one of our texts is there")
    need(not places_of(icon, plain.menu), "unchanged: our picture is there")
    for name in ("string", "image", "function"):
        shown, own = runs[name], {"string": TEXT, "function": ours}
        old = {"string": OLD_TEXT, "function": date}
        for other, text in own.items():
            need((text in shown.texts) == (other == name), f"{name}: the text of {other} {'is not' if other == name else 'is'} there")
            need((old[other] in shown.texts) == (other != name), f"{name}: the old text of {other} is wrong")
        need(len(places_of(icon, shown.menu)) == (name == "image"), f"{name}: our picture is {'not ' * (name == 'image')}there")
        same, other = ("menu", "home") if name == "function" else ("home", "menu")
        need(getattr(shown, same) == getattr(plain, same), f"{name}: the {same} screen isn't the unchanged phone's")
        area = box(getattr(plain, other), getattr(shown, other))
        need(area, f"{name}: the {other} screen is the unchanged phone's")
        if area and name == "image" and places_of(icon, shown.menu):
            left, top = places_of(icon, shown.menu)[0]
            need(left <= area[0] and top <= area[1] and area[2] < left + len(icon[0]) and area[3] < top + len(icon),
                 "image: something beside our picture changed")
        elif area and name != "image":
            need(area[3] - area[1] < LINE, f"{name}: more than a line changed")
    # all together: the home screen of the one, and the main menu of the two others, each where it changed something
    together = [next((dots[i] for dots in (runs["string"].menu, runs["image"].menu) if dots[i] != dot), dot)
                for i, dot in enumerate(plain.menu)]
    need(runs["all"].home == runs["function"].home, "all: the home screen isn't that of the function alone")
    need(runs["all"].menu == together, "all: the main menu isn't what the text and the picture alone give")
    need(runs["filled up"][:2] == runs["all"][:2], "filled up: the screens aren't those of all changes without it")
    need({TEXT, ours} <= set(runs["all"].texts) and not {OLD_TEXT, date} & set(runs["all"].texts), "all: the texts are wrong")
    return found


# what the start makes of it

FIRST_TASK = "the first task"
SIGNATURE_WRONG = "0x00001410"                  # the loop of the first stage, for a wrong signature
ROM_HASH_WRONG = "bootrom:0x00001c36"           # and the boot ROM's, for another first stage
KERNEL_TOO_LONG = "assertion in function " + "iram:0x400001a0".partition(":")[2]


def starts(flash, fuses=None):
    """How far a start gets: FIRST_TASK, the loop it ends in, or what stopped it. fuses: a flash whose first stage's hash is in the
    secure-boot fuses; without one they are clear, as this phone's are."""
    with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
        saved = savedphone.SavedPhone(Path(folder) / "phone", options.default_dump() / "flash.bin", log=lambda _: None)
        saved.save(flash)
        most = boot.MAX_BLOCKS["secure"] if fuses else boot.LOOP_BLOCKS
        machine = boot.BootRun(options.parse_args(["--rtc-time", boot.RTC, "--out", folder, "--state", str(saved.path),
                                                   "--poll-limit", str(boot.POLL_LIMIT), "--max-blocks", str(most)]), "normal", {})
        if fuses:
            machine.fuses(boot.boot_hash(fuses))
        machine.run()
    if machine.failed:
        raise SystemExit(f"the emulator failed: {machine.stop_reason}")
    if not machine.stop_reason.startswith("spinning"):
        return machine.stop_reason.partition(",")[0]
    at = machine.clock.last_addr
    return boot.place(machine.running(at), at)


def own_key(flash):
    """The flash with another public key in its first stage, which whoever signs an image needs."""
    image = flashimage.Image.decode(flash)
    image.key = {**image.key, "modulus": bytes(byte ^ 0x5a for byte in image.key["modulus"])}
    return image.encode(flash)


def longer_kernel(flash):
    """The flash with a kernel of a word more than the firmware takes, which encode() refuses otherwise."""
    image = flashimage.Image.decode(flash)
    image.kernel += bytes(4)
    image.kernel_part = {**image.kernel_part, "unpacked": len(image.kernel)}
    return image.encode(flash)


# the commands

RUNS = {**{name: (name,) for name in CHANGES}, "all": tuple(CHANGES)}


def with_storage(flash, other):
    """The firmware of a flash with the storage of another."""
    start = next(r.start for r in flashmap.load() if r.name == "param_sector")
    return flash[:start] + other[start:]


def kept(before, after):
    """Whether the first stage and the storage are the same in both."""
    ranges = {r.name: r for r in flashmap.load()}
    end, start = ranges["boot1_iram9"].end, ranges["param_sector"].start
    return before[:end] == after[:end] and before[start:] == after[start:]


def digests(folder):
    return [hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in ("flash.bin", "bootrom.bin")]


def check(args):
    dump = options.default_dump()
    before, dumped = digests(dump), (dump / "flash.bin").read_bytes()
    with concurrent.futures.ProcessPoolExecutor(max_workers=nv_items.JOBS) as pool:
        home, jobs = pool.submit(nv_items.home, dumped), {name: pool.submit(changed, dumped, names) for name, names in RUNS.items()}
        flash = home.result()       # only its storage is another one than the dump's
        shown = {"unchanged": pool.submit(shows, flash, args.screens and args.screens / "unchanged")}
        ends = {"unchanged, with secure boot": (pool.submit(starts, flash, flash), FIRST_TASK)}
        made = {name: job.result() for name, job in jobs.items()}
        built = {name: with_storage(it, flash) for name, it in made.items()}
        built["filled up"] = pool.submit(filled_up, built["all"]).result()
        shown |= {name: pool.submit(shows, it, args.screens and args.screens / name) for name, it in built.items()}
        ends = {"changed": (pool.submit(starts, built["all"]), FIRST_TASK), **ends,
                "changed, with secure boot": (pool.submit(starts, built["all"], flash), SIGNATURE_WRONG),
                "changed, with a key of its own and secure boot": (pool.submit(starts, own_key(built["all"]), flash), ROM_HASH_WRONG),
                "with a longer kernel": (pool.submit(starts, longer_kernel(flash)), KERNEL_TOO_LONG)}
        shown = {name: job.result() for name, job in shown.items()}
        ends = {name: (job.result(), wanted) for name, (job, wanted) in ends.items()}
    found = [f"{name}: the CPU read {run.read} of the signature and the streams" for name, run in shown.items() if run.read != SEALED]
    found += problems(shown.pop("unchanged"), shown)
    found += [f"{name}: the start ends at {end}, not at {wanted}" for name, (end, wanted) in ends.items() if end != wanted]
    found += [f"{name}: the first stage or the storage differs" for name, it in made.items() if not kept(dumped, it)]
    if sizes(built["filled up"]).free > 0x1400:       # less than a page more would take
        found.append("filled up: there is room left")
    if digests(dump) != before:
        found.append("the dump isn't as it was")
    ledger.stop_on(found)
    for name, it in built.items():
        print(f"{name}: {growth(flash, it)}")
    print("each change shows where it has to and nowhere else, alone and together, and the unchanged phone has none of them")
    for name, (end, _) in ends.items():
        print(f"start, {name}: {end}")
    print("the CPU read the signature once, and nothing of the compressed streams but the kernel's mark; the dump is as it was")


def build(args):
    if not resources.ignored(args.file.parent):
        raise SystemExit(f"{args.file} is not ignored by git: a built image must not be committed")
    if args.file.exists():
        raise SystemExit(f"{args.file} is there already, maybe with what a phone saved: delete it first")
    dump = options.default_dump() / "flash.bin"
    flash = dump.read_bytes()
    built = changed(flash, args.changes or CHANGES)
    savedphone.SavedPhone(args.file, dump, log=lambda _: None).save(built)
    print(growth(flash, built))
    print(f"written to {args.file}, for ./run.sh --state {args.file}: it is the firmware's and your phone's, so keep it to yourself")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="what", required=True)
    checks, builds = sub.add_parser("check"), sub.add_parser("build")
    checks.add_argument("--screens", type=Path, metavar="DIR")
    builds.add_argument("file", type=Path)
    builds.add_argument("changes", nargs="*", metavar="CHANGE", help=f"some of {', '.join(CHANGES)}")
    args = p.parse_args()
    if args.what == "build" and set(args.changes) - set(CHANGES):
        p.error(f"the changes are {', '.join(CHANGES)}")
    {"check": check, "build": build}[args.what](args)


if __name__ == "__main__":
    main()
