"""The second format of a pack of resources, which the firmware reads from files (docs/FORMATS.md).

    pack = decode(data)                         # Pack
    data = encode(pack)

A pack of an application can be in a file, in one of two formats. No file of this phone holds one
(0x04013828), so a decoder has nothing to be compared with but the firmware's own code:
tools/resource_runs.py packs has that read made-up packs (0x04011812 and what follows it), and the
pictures, animations, sounds and texts that it finds are the ones that went in.

A pack has up to 64 modules, each with tables for its pictures, animations, sounds and texts, in the
forms that the resource image has (tools/resources.py). Texts are by language, for 91 languages at
most. The code reads no other table of a module, and those places stay as they are.
"""
import struct
from dataclasses import dataclass, field

import resources
from pictures import need, strict

HEAD = struct.Struct("<I260sI")                 # where the pack starts, unread, a number below 32
PACK_HEAD = struct.Struct("<4s64I256s")         # unread, where each module starts, unread
MODULE_HEAD = struct.Struct("<44s12I24s")       # unread; place, count and size of four tables; unread
MODULES, LANGUAGES = 64, 91
LANGUAGE = struct.Struct("<I2H")                # where a language's list is, how many words its texts take, unread


@dataclass
class Module:
    pictures: list = field(default_factory=list)        # resources.Picture
    animations: list = field(default_factory=list)      # the same
    sounds: list = field(default_factory=list)          # resources.Data
    texts: dict = field(default_factory=dict)           # which of the 91 languages -> its texts, as many in each
    unknown_0: bytes = bytes(44)
    unknown_5c: bytes = bytes(24)


@dataclass
class Pack:
    modules: list           # Module, or None for a number without one
    count: int = 1
    unknown_4: bytes = bytes(260)
    unknown_pack_0: bytes = bytes(4)
    unknown_pack_104: bytes = bytes(256)


def write_texts(out, base, which, languages):
    """The list of the languages, then for each its places and its texts, equal ones once."""
    table, start = bytearray(LANGUAGE.size * LANGUAGES), len(out) - base
    at, parts = start + len(table), []
    count = len(next(iter(languages.values())))
    for language, texts in sorted(languages.items()):
        need(len(texts) == count and 0 <= language < LANGUAGES, "a language has another number of texts, or no place")
        seen, body, places = {}, bytearray(), []
        for n, text in enumerate(texts):
            data = resources.encode_text(text)
            data += bytes(-len(data) % 4)
            if data not in seen:
                seen[data] = at + 4 * count + len(body)
                body += data
            places.append(seen[data])
            out.places["texts", which, n, language] = base + seen[data]
        need(len(body) < 4 << 16, "a language's texts are too long")
        LANGUAGE.pack_into(table, LANGUAGE.size * language, at, len(body) // 4, 0)
        parts.append(struct.pack(f"<{count}I", *places) + body)
        at += len(parts[-1])
    out.put("texts", bytes(table) + b"".join(parts))


def read_texts(data, at, count):
    need(at + LANGUAGE.size * LANGUAGES <= len(data), "the languages are outside")
    found = {}
    for language, (place, words, _) in enumerate(LANGUAGE.iter_unpack(data[at:at + LANGUAGE.size * LANGUAGES])):
        if words:
            found[language] = [resources.decode_text(data, text) for text in struct.unpack_from(f"<{count}I", data, place)]
    return found


def write_module(out, which, module):
    base = len(out)
    out.put("heads", bytes(MODULE_HEAD.size))
    numbers = []
    for name in ("pictures", "animations", "sounds", "texts"):
        start, entries = len(out), getattr(module, name)
        if entries and name == "texts":
            write_texts(out, base, which, entries)
        elif entries:
            (resources.write_data if name == "sounds" else resources.write_pictures)(out, base, which, name, entries)
        count = len(next(iter(entries.values()))) if name == "texts" and entries else len(entries)
        numbers += [start - base, count, len(out) - start]
    out.data[base:base + MODULE_HEAD.size] = MODULE_HEAD.pack(module.unknown_0, *numbers, module.unknown_5c)


def write(pack):
    """The Writer that makes a pack: it knows where everything went."""
    out = resources.Writer()
    need(any(pack.modules) and len(pack.modules) <= MODULES and pack.count < 32, "a pack has 1 to 64 modules, and a number below 32")
    out.put("heads", HEAD.pack(HEAD.size, pack.unknown_4, pack.count) + bytes(PACK_HEAD.size))
    places = [0] * MODULES
    for i, module in enumerate(pack.modules):
        if module:
            places[i] = len(out) - HEAD.size
            write_module(out, i, module)
    out.data[HEAD.size:HEAD.size + PACK_HEAD.size] = PACK_HEAD.pack(pack.unknown_pack_0, *places, pack.unknown_pack_104)
    return out


def encode(pack):
    return bytes(write(pack).data)


@strict
def decode(data):
    start, unknown, count = HEAD.unpack_from(data)
    need(start == HEAD.size and count < 32, "no pack of the second format")
    first, *places, last = PACK_HEAD.unpack_from(data, start)
    used = [place for place in places if place]
    need(used and used == sorted(used), "a pack without modules, or out of order")
    modules = [None] * (max(i for i, place in enumerate(places) if place) + 1)
    for i, place in enumerate(places):
        if not place:
            continue
        end = next((other for other in used if other > place), len(data) - start)
        part = data[start + place:start + end]
        unknown_0, *numbers, unknown_5c = MODULE_HEAD.unpack_from(part)
        module, reader = Module(unknown_0=unknown_0, unknown_5c=unknown_5c), resources.Reader(part)
        for n, name in enumerate(("pictures", "animations", "sounds", "texts")):
            at, entries, _ = numbers[3 * n:3 * n + 3]
            if not entries:
                continue
            if name == "texts":
                module.texts = read_texts(part, at, entries)
            elif name == "sounds":
                module.sounds = [resources.Data(kind, reader.bytes(where, size)) for kind, size, where in reader.rows(at, entries, 3)]
            else:
                setattr(module, name, resources.read_pictures(reader, at, entries))
        modules[i] = module
    pack = Pack(modules, count, unknown, first, last)
    need(encode(pack) == data, "a pack that isn't made as encode() makes one")
    return pack
