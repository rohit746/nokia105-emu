#!/usr/bin/env python3
"""The resource image of the phone, "sres0001": its pictures, animations,
tones, texts by language, fonts, dictionaries, colours and rectangles
(docs/RESOURCES.md).

usage: .venv/bin/python -I tools/resources.py            parse the image of the
                                          dump, build it again and compare: what
                                          is in it, by kind and by module
       .venv/bin/python -I tools/resources.py table      write docs/resources.csv
       .venv/bin/python -I tools/resources.py extract [--out DIR]
                                          the contents as files, into a folder
                                          that git ignores (default: out/resources)
       --image FILE takes another image than dump/unpacked/rsrc.bin.

decode() turns the image into objects, and encode() builds an image from them
alone: every offset, size, table and filling is worked out again, and every byte
gets a name on the way. What it prints are counts, nothing of the contents.
"""
import argparse
import collections
import csv
import io
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dictionaries  # noqa: E402
import fonts  # noqa: E402
import options  # noqa: E402
import pictures  # noqa: E402
from pictures import need, strict  # noqa: E402

TABLE = ROOT / "docs" / "resources.csv"
FIELDS = ["module", "offset", "size", "pictures", "animations", "sounds", "texts", "fonts", "others", "colours", "rectangles"]

HEAD = struct.Struct("<8s2I")               # name, where the packs are listed, version
PACKS, PARTS, PART = 33, 3, struct.Struct("<4s2I")
PACK_HEAD = struct.Struct("<8s3I64I128s132s")   # name, start of the list, flags, size, modules, version, customer
MODULES = 64
TABLES = "pictures", "animations", "sounds", "texts", "fonts", "others", "colours", "rectangles"    # by type, 0 to 7
MODULE_HEAD = struct.Struct("<" + "3I" * len(TABLES))
WIDE = 0x80                                 # the first byte of a text in 16-bit characters
MARKS = WIDE, 0x81, 0x82                    # what the first character of one in bytes can't be (0x04013224)
FILL = {"pictures": 0xad, "animations": 0xad, "sounds": 0xcd, "others": 0xcd, "fonts": 0xdd, "texts": 0}
OWN = 1 << 30                               # of a number: the phone's own pack, whatever application asks
SOUNDS = {0: "mid", 5: "wav", 6: "mp3", 8: "amr"}   # by kind, as in 0x0400ea06


def number(module, index):
    """The number by which the firmware asks for entry index (from 0 on) of a module."""
    return OWN | module << 16 | index + 1


@dataclass
class Picture:
    """What the table says of a picture beside its size, which the picture has itself: kind is
    one of a few words that nothing was seen to read."""
    kind: int
    picture: object


@dataclass
class Data:
    """A sound or another entry: bytes with a kind."""
    kind: int
    data: bytes


@dataclass
class Module:
    pictures: list = field(default_factory=list)        # Picture
    animations: list = field(default_factory=list)      # Picture
    sounds: list = field(default_factory=list)          # Data
    texts: list = field(default_factory=list)           # one list of str for each language
    fonts: list = field(default_factory=list)           # (number, for each language which of files)
    files: list = field(default_factory=list)           # fonts.Font
    others: list = field(default_factory=list)          # Data
    colours: list = field(default_factory=list)         # (value, whether it is there)
    rectangles: list = field(default_factory=list)      # (four numbers, whether it is there)

    def count(self, table):
        return len(self.texts[0]) if table == "texts" and self.texts else len(getattr(self, table))


@dataclass
class Name:
    """The name that whoever built the image gave an entry."""
    type: int
    module: int
    index: int
    text: str


@dataclass
class Resources:
    version: int
    pack_version: str
    customer: str
    modules: list
    logo: Picture
    languages: list         # their names
    names: list             # Name


class Writer:
    """Bytes with a name for each stretch, and where each entry begins:
    places has (table, module, index), for a text and a font with the
    language's index behind."""

    def __init__(self):
        self.data, self.spans, self.places = bytearray(), [], {}

    def __len__(self):
        return len(self.data)

    def put(self, name, data):
        self.data += data
        if data:
            self.spans.append((name, len(data)))

    def fill(self, value):
        self.put("filling", bytes([value]) * (-len(self.data) % 4))

    def bytes_by_name(self):
        found = collections.Counter()
        for name, size in self.spans:
            found[name] += size
        return found


def string(data):
    """A text of a fixed field: up to the first zero, with nothing behind it."""
    text, _, rest = data.partition(b"\0")
    need(not any(rest), "a name with something behind it")
    return text.decode("ascii")


# texts

def encode_text(text):
    """A text as bytes when its characters allow it, else 16 bits each behind their length."""
    if all(0 < ord(c) < 0x100 for c in text) and ord(text[:1] or " ") not in MARKS:
        return text.encode("latin-1") + b"\0"
    data = text.encode("utf-16-le", "surrogatepass")
    need(len(data) < 1 << 16, "a text is too long")
    return struct.pack("<BxH", WIDE, len(data)) + data


def decode_text(data, at):
    need(at < len(data), "a text is outside")
    if data[at] == WIDE:
        size = struct.unpack_from("<H", data, at + 2)[0]
        need(at + 4 + size <= len(data) and not size & 1, "a text ends early")
        return data[at + 4:at + 4 + size].decode("utf-16-le", "surrogatepass")
    end = data.find(0, at)
    need(end >= 0, "a text ends early")
    need(data[at] not in MARKS, "a text of a kind that the firmware refuses")
    return data[at:end].decode("latin-1")


# building

def listed_size(picture):
    """Width and height as the table has them: for an SGIF the other way round."""
    size = picture.width, picture.height
    return size[::-1] if isinstance(picture, pictures.Gif) else size


def encode_sizes(entries):
    return b"".join(struct.pack("<2H2I", *listed_size(entry.picture), entry.kind, len(data)) for entry, data in entries)


def write_pictures(out, base, which, name, entries):
    coded = [(entry, entry.picture.encode()) for entry in entries]
    start = len(out) - base
    sizes, places = start + 8, start + 8 + 12 * len(coded)
    at, found = places + 4 * len(coded), []
    for _, data in coded:
        found.append(at)
        at += len(data) + -len(data) % 4
    out.put("tables", struct.pack("<2I", sizes, places) + encode_sizes(coded) + struct.pack(f"<{len(found)}I", *found))
    for i, (entry, data) in enumerate(coded):
        out.places[name, which, i] = len(out)
        out.put(f"{name}: {type(entry.picture).__name__}", data)
        out.fill(FILL[name])


def write_data(out, base, which, name, entries):
    at = len(out) - base + 12 * len(entries)
    for entry in entries:
        out.put("tables", struct.pack("<3I", entry.kind, len(entry.data), at))
        at += len(entry.data) + -len(entry.data) % 4
    for i, entry in enumerate(entries):
        out.places[name, which, i] = len(out)
        out.put(name, entry.data)
        out.fill(FILL[name])


def write_texts(out, base, which, languages):
    """Each language has a list of places, and behind all of the lists its
    texts in the order of their numbers, equal ones once."""
    count = len(languages[0])
    lists = len(out) - base + 8 * len(languages)
    at, head, places, bodies = lists + 4 * count * len(languages), [], [], []
    for i, texts in enumerate(languages):
        need(len(texts) == count, "a language has another number of texts")
        seen, body = {}, []
        for n, text in enumerate(texts):
            data = encode_text(text)
            if data not in seen:
                seen[data] = at
                body.append(data)
                at += len(data) + -len(data) % 4
            places.append(seen[data])
            out.places["texts", which, n, i] = base + seen[data]
        head += [lists + 4 * count * i, sum(len(data) + 3 >> 2 for data in body)]
        bodies.append(body)
    out.put("tables", struct.pack(f"<{len(head)}I", *head) + struct.pack(f"<{len(places)}I", *places))
    for body in bodies:
        for data in body:
            out.put("texts", data)
            out.fill(FILL["texts"])


def write_fonts(out, base, which, module):
    start = len(out) - base
    lists = start + 8 * len(module.fonts)
    coded = [font.encode() for font in module.files]
    at, places = lists + sum(8 * len(files) for _, files in module.fonts), []
    for data in coded:
        places.append(at)
        at += len(data) + -len(data) % 4
    for i, (font, files) in enumerate(module.fonts):
        out.put("tables", struct.pack("<2I", font, lists + 8 * len(files) * i))
        out.places.update({("fonts", which, i, language): base + places[file] for language, file in enumerate(files)})
    for _, files in module.fonts:
        for file in files:
            out.put("tables", struct.pack("<2I", len(coded[file]), places[file]))
    for data in coded:
        out.put("fonts", data)
        out.fill(FILL["fonts"])


def write_module(out, which, module):
    base = len(out)
    out.put("heads", bytes(MODULE_HEAD.size))
    numbers = []
    for name in TABLES:
        start, count = len(out), module.count(name)
        if count:
            if name in ("pictures", "animations"):
                write_pictures(out, base, which, name, getattr(module, name))
            elif name in ("sounds", "others"):
                write_data(out, base, which, name, getattr(module, name))
            elif name == "texts":
                write_texts(out, base, which, module.texts)
            elif name == "fonts":
                write_fonts(out, base, which, module)
            elif name == "colours":
                out.put(name, b"".join(struct.pack("<2I", *colour) for colour in module.colours))
            else:
                out.put(name, b"".join(struct.pack("<4HI", *corners, there) for corners, there in module.rectangles))
        numbers += [start - base, count, len(out) - start]
    out.data[base:base + MODULE_HEAD.size] = MODULE_HEAD.pack(*numbers)


def encode(resources):
    """The image as bytes, and the Writer that made it."""
    out = Writer()
    head = HEAD.size + 8 * PACKS + 4 + PARTS * PART.size
    out.put("heads", bytes(head + PACK_HEAD.size))
    places = []
    for i, module in enumerate(resources.modules):
        places.append(len(out) - head)
        write_module(out, i, module)
    size = len(out) - head
    need(len(places) <= MODULES, "a pack has 64 modules at most")
    out.data[head:head + PACK_HEAD.size] = PACK_HEAD.pack(b"tres0001", 16, 0, size, *places, *[0] * (MODULES - len(places)),
                                                          resources.pack_version.encode(), resources.customer.encode())
    parts = []

    def part(tag, name, data):
        parts.append((tag, len(out), len(data)))
        out.put(name, data)

    logo = resources.logo.picture.encode()
    part(b"logo", "logo", logo)
    out.fill(0)
    out.put("logo", encode_sizes([(resources.logo, logo)]))
    part(b"lang", "names of languages", bytes(4) + b"".join(struct.pack("<I20s", i, name.encode("ascii"))
                                                           for i, name in enumerate(resources.languages)))
    names = bytearray(4)
    for name in resources.names:
        text = name.text.encode("ascii") + b"\0"
        names += struct.pack("<2B2x2I", name.type, name.module, name.index, 0) + text + bytes(-len(text) % 4)
    part(b"cscs", "names of entries", names)
    out.data[:head] = (HEAD.pack(b"sres0001", HEAD.size, resources.version) + struct.pack("<2I", head, size)
                       + bytes(8 * PACKS - 8 + 4) + b"".join(PART.pack(*found) for found in parts))
    return bytes(out.data), out


# parsing

class Reader:
    """A module: words and stretches by their offset in it, never outside."""

    def __init__(self, data):
        self.data = data

    def words(self, at, count):
        need(0 <= at and at + 4 * count <= len(self.data), "a table is outside its module")
        return struct.unpack_from(f"<{count}I", self.data, at)

    def rows(self, at, count, width):
        words = self.words(at, count * width)
        return [words[i:i + width] for i in range(0, len(words), width)]

    def bytes(self, at, size):
        need(0 <= at and at + size <= len(self.data), "an entry is outside its module")
        return self.data[at:at + size]


def read_pictures(reader, at, count):
    sizes, places = reader.words(at, 2)
    found = []
    for (area, kind, size), place in zip(reader.rows(sizes, count, 3), reader.words(places, count)):
        picture = pictures.decode(reader.bytes(place, size))
        need((area & 0xffff, area >> 16) == listed_size(picture), "a picture has another size than its table says")
        found.append(Picture(kind, picture))
    return found


def read_module(data, languages):
    reader, module = Reader(data), Module()
    head = MODULE_HEAD.unpack_from(reader.bytes(0, MODULE_HEAD.size))
    for i, name in enumerate(TABLES):
        at, count, _ = head[3 * i:3 * i + 3]
        if not count:
            continue
        if name in ("pictures", "animations"):
            setattr(module, name, read_pictures(reader, at, count))
        elif name in ("sounds", "others"):
            setattr(module, name, [Data(kind, reader.bytes(place, size)) for kind, size, place in reader.rows(at, count, 3)])
        elif name == "texts":
            for places, _ in reader.rows(at, languages, 2):
                module.texts.append([decode_text(data, place) for place in reader.words(places, count)])
        elif name == "fonts":
            files = {}
            for font, places in reader.rows(at, count, 2):
                which = [files.setdefault(row, len(files)) for row in reader.rows(places, languages, 2)]
                module.fonts.append((font, which))
            module.files = [fonts.Font.decode(reader.bytes(place, size)) for size, place in files]
        elif name == "colours":
            module.colours = reader.rows(at, count, 2)
        else:
            module.rectangles = [((a & 0xffff, a >> 16, b & 0xffff, b >> 16), there)
                                 for a, b, there in reader.rows(at, count, 3)]
    return module


@strict
def decode(data):
    need(len(data) >= HEAD.size + 8 * PACKS + 4 + PARTS * PART.size, "the image ends early")
    name, start, version = HEAD.unpack_from(data)
    need(name == b"sres0001" and start == HEAD.size, "no resource image")
    at, size = struct.unpack_from("<2I", data, start)
    parts = {tag: (place, length) for tag, place, length in
             (PART.unpack_from(data, start + 8 * PACKS + 4 + PART.size * i) for i in range(PARTS))}
    need(list(parts) == [b"logo", b"lang", b"cscs"], "the image has other parts")

    def part(tag):
        place, length = parts[tag]
        need(place + length <= len(data), "a part is outside the image")
        return data[place:place + length]

    lang = part(b"lang")
    need(len(lang) % 24 == 4, "the names of the languages have another size")
    languages = [string(lang[i + 4:i + 24]) for i in range(4, len(lang), 24)]
    pack = data[at:at + size]
    need(len(pack) == size and size >= PACK_HEAD.size, "the pack ends early")
    tag, one, flags, length, *places, pack_version, customer = PACK_HEAD.unpack_from(pack)
    # 0x0401228a: with bit 16 of the flags every text is 16-bit characters behind a length; this image hasn't got it
    need((tag, one, flags, length) == (b"tres0001", 16, 0, size), "a pack of another kind")
    used = [place for place in places if place]
    need(places[:len(used)] == used == sorted(used), "a pack's modules aren't in order")
    modules = [read_module(pack[a:b], len(languages)) for a, b in zip(used, [*used[1:], size])]
    coded = part(b"logo")
    kind = struct.unpack_from("<I", data, (parts[b"logo"][0] + len(coded) + 3 & ~3) + 4)[0]
    listed, names, at = part(b"cscs"), [], 4
    while at < len(listed):
        type_, module, index = struct.unpack_from("<2B2xI", listed, at)
        end = listed.index(0, at + 12)
        names.append(Name(type_, module, index, listed[at + 12:end].decode("ascii")))
        at = end + 4 & ~3
    return Resources(version, string(pack_version), string(customer), modules, Picture(kind, pictures.decode(coded)),
                     languages, names)


# what the image holds

def load_image(args):
    path = args.image or args.dump / "unpacked" / "rsrc.bin"
    if not path.is_file():
        raise SystemExit(f"{path} not found: docs/DUMPING.md says how to unpack the firmware")
    return path.read_bytes()


def table(data, resources):
    """A line for each module: where it is in the image and how much of what it has."""
    pack = struct.unpack_from("<I", data, HEAD.size)[0]
    places = struct.unpack_from(f"<{len(resources.modules)}I", data, pack + 20)
    ends = [*places[1:], struct.unpack_from("<I", data, HEAD.size + 4)[0]]
    return [[i, f"0x{pack + a:06x}", b - a, *(module.count(name) for name in TABLES)]
            for i, (module, a, b) in enumerate(zip(resources.modules, places, ends))]


def table_text(rows):
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows([FIELDS, *rows])
    return out.getvalue()


def first_difference(a, b):
    return next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))


CODED = {"Gif": "the GIF", "Jpeg": "the scan of a JPEG"}      # what stays as it is coded


WORDS_FOR = 4           # keys: extract writes the words for as many at most, and check counts them


def check_dictionaries(resources):
    """Takes each dictionary apart, builds it again and says how much is in it."""
    for module in resources.modules:
        for first, count, data in dictionaries.parts(module.others):
            found = dictionaries.Dictionary.decode(data)
            built = found.encode()
            if built != data:
                raise SystemExit(f"the dictionary from entry {first} on, built again, differs from "
                                 f"0x{first_difference(built, data):05x} on ({len(built)} bytes, not {len(data)})")
            name = dictionaries.LANGUAGES.get(found.language, f"language {found.language:#x}")
            words = ", ".join(str(words) for _, words in found.counts(WORDS_FOR))
            print(f"dictionary, entries {first} to {first + count - 1}: {name}, {sum(map(len, found.blocks))} states, "
                  f"{words} words for 1 to {WORDS_FOR} keys; built again, {len(built)} bytes, all the same"
                  + (f"; the firmware refuses its mark {found.mark:#x}" if found.mark != dictionaries.MARK else ""))


def check(args):
    data = load_image(args)
    resources = decode(data)
    built, writer = encode(resources)
    counts = collections.Counter({name: sum(module.count(name) for module in resources.modules) for name in TABLES})
    formats = collections.Counter(type(entry.picture).__name__ for module in resources.modules
                                  for entry in (*module.pictures, *module.animations))
    glyphs = [size for module in resources.modules for font in module.files for size in font.sizes]
    dictionaries = sum(len(entry.data) > 1 for module in resources.modules for entry in module.others)
    print(f"{sum(counts.values())} entries in {len(resources.modules)} modules: "
          + ", ".join(f"{count} {name}" for name, count in counts.items()))
    print("pictures and animations: " + ", ".join(f"{count} {name}" for name, count in formats.most_common()))
    print(f"texts: {counts['texts']} in each of {len(resources.languages)} languages; "
          f"glyphs: {sum(len(size.glyphs) for size in glyphs)} in {len(glyphs)} sizes; "
          f"others: {dictionaries} parts of dictionaries, {counts['others'] - dictionaries} empty")
    print("bytes: " + ", ".join(f"{size} {name}" for name, size in sorted(writer.bytes_by_name().items())))
    if built != data:
        raise SystemExit(f"the image built again differs from 0x{first_difference(built, data):06x} on "
                         f"({len(built)} bytes, not {len(data)})")
    if not args.image and table_text(table(data, resources)) != TABLE.read_text():
        raise SystemExit(f"{TABLE.relative_to(ROOT)} is another: tools/resources.py table writes it")
    named = sum(size for _, size in writer.spans)
    print(f"built again from the entries: {len(built)} bytes, all the same, {named} of them named; kept as they are coded: "
          + ", ".join(f"{what} in {formats[name]} pictures" for name, what in CODED.items()))
    check_dictionaries(resources)


# the contents as files

def ignored(folder):
    """Whether git leaves the folder out: what is extracted must not be committed."""
    folder = folder.resolve()
    try:
        folder.relative_to(ROOT)
    except ValueError:
        return True
    return not subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", str(folder / "file")]).returncode


def save_dots(rows, path):
    image = Image.new("RGBA", (len(rows[0]), len(rows)))
    image.putdata([dot for row in rows for dot in row])
    image.save(path)


def save_picture(picture, path):
    """The file or files of a picture; path has no extension yet."""
    if isinstance(picture, pictures.Movie):
        for i, one in enumerate(picture.pictures):
            save_dots(one.dots(), path.with_name(f"{path.name}-{i}.png"))
    elif isinstance(picture, (pictures.Gif, pictures.Jpeg)):
        path.with_suffix(".gif" if isinstance(picture, pictures.Gif) else ".jpg").write_bytes(picture.file())
    elif isinstance(picture, pictures.Drawn):
        path.with_suffix(".txt").write_text(f"drawn by code: {picture.name}\n")
    else:
        save_dots(picture.dots(), path.with_suffix(".png"))


def save_glyphs(size, path):
    """All glyphs of a size on one sheet, 32 in a row by their number."""
    across, down = 32, max(size.glyphs) // 32 + 1
    width = max((glyph.width for glyph in size.glyphs.values()), default=0) + 2
    height = max((len(glyph.rows) for glyph in size.glyphs.values()), default=0) + 2
    sheet = Image.new("L", (across * width, down * height), 255)
    strengths = fonts.STRENGTHS if size.kind == fonts.GREY else (0, 255)
    for number_, glyph in size.glyphs.items():
        for y, row in enumerate(glyph.rows):
            for x, dot in enumerate(row):
                sheet.putpixel((number_ % across * width + 1 + x, number_ // across * height + 1 + y), 255 - strengths[dot])
    sheet.save(path)


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8", errors="surrogatepass") as f:
        csv.writer(f, lineterminator="\n").writerows(rows)


def write_words(dictionary, path):
    """A line for each row of up to WORDS_FOR keys that has words."""
    rows = [(key,) for key in range(len(dictionary.keys))]
    lines = [["keys", "words"]]
    for _ in range(WORDS_FOR):
        found = [(row, words) for row in rows if (words := dictionary.words(row))]
        lines += [["".join(str((key + 1) % 10) for key in row), *words] for row, words in found]
        rows = [(*row, key) for row, _ in found for key in range(len(dictionary.keys))]
    write_csv(path, lines)


def extract(args):
    if not ignored(args.out):
        raise SystemExit(f"{args.out} is not ignored by git: what the image holds must not be committed")
    resources = decode(load_image(args))
    folders = {name: args.out / name for name in ("pictures", "animations", "sounds", "fonts", "others")}
    for folder in folders.values():
        folder.mkdir(parents=True, exist_ok=True)
    names = {(name.type, name.module, name.index): name.text for name in resources.names}
    texts, values = [["number", *resources.languages]], [["number", "what", "value", "there"]]
    for m, module in enumerate(resources.modules):
        for name in ("pictures", "animations"):
            for i, entry in enumerate(getattr(module, name)):
                save_picture(entry.picture, folders[name] / f"{number(m, i):08x}")
        for i, sound in enumerate(module.sounds):
            (folders["sounds"] / f"{number(m, i):08x}.{SOUNDS.get(sound.kind, 'bin')}").write_bytes(sound.data)
        for i, other in enumerate(module.others):
            if len(other.data) > 1:
                (folders["others"] / f"{number(m, i):08x}.bin").write_bytes(other.data)
        for first, _, data in dictionaries.parts(module.others):
            write_words(dictionaries.Dictionary.decode(data), folders["others"] / f"{number(m, first - 1):08x}.csv")
        texts += [[f"0x{number(m, i):08x}", *row] for i, row in enumerate(zip(*module.texts))]
        values += [[f"0x{number(m, i):08x}", "colour", f"0x{value:04x}", there] for i, (value, there) in enumerate(module.colours)]
        values += [[f"0x{number(m, i):08x}", "rectangle", " ".join(map(str, corners)), there]
                   for i, (corners, there) in enumerate(module.rectangles)]
        for i, font in enumerate(module.files):
            for size in font.sizes:
                save_glyphs(size, folders["fonts"] / f"{i:02}-{font.script}-{size.size}.png")
            write_csv(folders["fonts"] / f"{i:02}-{font.script}.csv",
                      [["character", "glyph"], *((f"0x{c:04x}", glyph) for c, glyph in font.characters.glyphs().items())])
    save_picture(resources.logo.picture, args.out / "logo")
    write_csv(args.out / "texts.csv", texts)
    write_csv(args.out / "values.csv", values)
    write_csv(args.out / "names.csv", [["number", "type", "name"],
                                       *((f"0x{number(m, i):08x}", TABLES[t], text) for (t, m, i), text in names.items())])
    print(f"written to {args.out}: it is the firmware's, so keep it to yourself")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", nargs="?", choices=["check", "table", "extract"], default="check")
    p.add_argument("--dump", type=Path, default=options.default_dump())
    p.add_argument("--image", type=Path)
    p.add_argument("--out", type=Path, default=ROOT / "out" / "resources")
    args = p.parse_args()
    if args.what == "table":
        data = load_image(args)
        TABLE.write_text(table_text(table(data, decode(data))))
    else:
        {"check": check, "extract": extract}[args.what](args)


if __name__ == "__main__":
    main()
