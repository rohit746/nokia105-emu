"""The records in the phone's storage that hold what its owner wrote, received
or chose: messages, contacts, the call log, alarms, profiles and settings.
nvstore.py has the items they are stored in, docs/RECORDS.md says how they look
and docs/records.csv what every field is, with the firmware addresses behind it.

    kind = of(0x547)                            # the Kind that an item is of
    contact = kind.read(data)                   # {field: value}
    contact["name"] = "Asha"
    data = kind.write(contact)                  # the bytes of the item again
    kind.write(kind.make(number=1, storage=1, name="Asha", phone=Phone("5550100")))

read() takes any bytes of the right size, and write() gives them back: what no
value stands for, such as the rest of a longer text behind a shorter one, is
kept beside the values (Values.kept) until the field gets another value.
split() makes the messages of a long text as the phone does, whole() puts them
together again.

A real phone's records are its owner's: never print one. Test with made-up ones.
"""
import functools
import hashlib
import struct
from typing import NamedTuple

import nvstore

UNKNOWN = "unknown"         # what the name of a field starts with that nobody knows the meaning of


class Values(dict):
    """The values of a layout's fields. kept: field -> its bytes, where the
    value alone wouldn't give them."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.kept = {}


def irregular(value):
    """How many fields have bytes of their own beside their value."""
    if isinstance(value, Values):
        return len(value.kept) + sum(map(irregular, value.values()))
    return sum(map(irregular, value)) if isinstance(value, list) else 0


# fields: size bytes, which read() turns into a value and write() into bytes

class Int:
    def __init__(self, code):
        self.code, self.size = "<" + code, struct.calcsize("<" + code)

    def read(self, data):
        return struct.unpack(self.code, data)[0]

    def write(self, value):
        try:
            return struct.pack(self.code, value)
        except struct.error as e:
            raise ValueError(f"{value} doesn't fit: {e}") from None


U8, U16, U32, I16 = Int("B"), Int("H"), Int("I"), Int("h")


class Raw:
    """Bytes as they are."""

    def __init__(self, size):
        self.size = size

    def read(self, data):
        return bytes(data)

    def write(self, value):
        if len(value) != self.size:
            raise ValueError(f"{self.size} bytes are needed, not {len(value)}")
        return bytes(value)


class Many:
    def __init__(self, field, count):
        self.field, self.count, self.size = field, count, field.size * count

    def read(self, data):
        return [self.field.read(data[at:at + self.field.size]) for at in range(0, self.size, self.field.size)]

    def write(self, values):
        if len(values) != self.count:
            raise ValueError(f"{self.count} are needed, not {len(values)}")
        return b"".join(map(self.field.write, values))


def fitted(data, size, what="the text"):
    if len(data) > size:
        raise ValueError(f"{what} takes {len(data)} bytes, and there is room for {size}")
    return data.ljust(size, b"\0")


class Text:
    """Characters of 16 bits, up to a zero or, with an Int, as many as it says,
    in front of the text or, with last, behind it."""

    def __init__(self, room, length=None, last=False):
        self.room, self.length, self.last = 2 * room, length, last
        self.size = self.room + (length.size if length else 0)

    def read(self, data):
        if not self.length:
            text = data.decode("utf-16-le", "surrogatepass")
            return text[:text.index("\0")] if "\0" in text else text
        at = self.room if self.last else 0
        count = self.length.read(data[at:at + self.length.size])
        text = data[:self.room] if self.last else data[self.length.size:]
        return text[:2 * count].decode("utf-16-le", "surrogatepass")

    def write(self, value):
        data = value.encode("utf-16-le", "surrogatepass")
        text = fitted(data, self.room)
        if not self.length:
            return text
        count = self.length.write(len(data) // 2)
        return text + count if self.last else count + text


class Bytes:
    """Characters of 8 bits, up to a zero or, with last, as many as the byte behind them says."""

    def __init__(self, room, last=False):
        self.room, self.last, self.size = room, last, room + last

    def read(self, data):
        text = data[:self.room]
        return (text[:data[self.room]] if self.last else text.split(b"\0")[0]).decode("latin-1")

    def write(self, value):
        data = value.encode("latin-1")
        return fitted(data, self.room) + bytes([len(data)] * self.last)


class Rest:
    """Characters of 8 bits as far as the record goes: for the last field of one that has no size of its own."""
    size, open = 0, True

    def read(self, data):
        return data.decode("latin-1")

    def write(self, value):
        return value.encode("latin-1")


class Layout:
    """Named fields one behind the other. An open one ends with a Rest: size is that of what is in front."""

    def __init__(self, *fields):
        self.fields, self.size, self.open = {}, 0, False
        for name, field in fields:
            if name in self.fields:
                raise ValueError(f"two fields {name}")
            if self.open:
                raise ValueError(f"nothing can follow what takes the rest, as {name} does")
            self.fields[name] = self.size, field
            self.size, self.open = self.size + field.size, getattr(field, "open", False)

    def read(self, data):
        values = Values()
        for name, (at, field) in self.fields.items():
            raw = bytes(data[at:] if getattr(field, "open", False) else data[at:at + field.size])
            values[name] = field.read(raw)
            try:
                same = field.write(values[name]) == raw
            except ValueError:
                same = False
            if not same:
                values.kept[name] = raw
        return values

    def write(self, values):
        if values.keys() != self.fields.keys():
            raise ValueError(f"other fields than these: {', '.join(sorted(values.keys() ^ self.fields.keys()))}")
        out, kept = [], getattr(values, "kept", {})
        for name, (_, field) in self.fields.items():
            raw = kept.get(name)
            out.append(raw if raw is not None and field.read(raw) == values[name] else field.write(values[name]))
        return b"".join(out)

    def make(self, **values):
        """The values of a record of zeros but for these. Of a list the first entries
        are enough, and of those the fields that aren't zero."""
        made = self.read(bytes(self.size))
        if values.keys() - made.keys():
            raise ValueError(f"no field {', '.join(sorted(values.keys() - made.keys()))}")
        made.update({name: filled(self.fields[name][1], value) for name, value in values.items()})
        return self.read(self.write(made))


def filled(field, value):
    if isinstance(field, Layout):
        return field.make(**value)
    if isinstance(field, Many):
        blank = field.field.read(bytes(field.field.size))
        return [filled(field.field, v) for v in value] + [blank] * (field.count - len(value))
    return value


# phone numbers

NUMBER_DIGITS = "0123456789*#PW+?"      # what the phone packs into four bits (0x0400e056); 15 is no digit


class Phone(NamedTuple):
    """digits, and in kind the type (1 is an international number, shown with a
    plus) and the numbering plan (1), four bits each. A type of 5 is a text."""
    digits: str
    kind: int = 0x01

    @classmethod
    def of(cls, text):
        """A number as one writes it, with a plus or without."""
        return cls(text[1:], 0x11) if text.startswith("+") else cls(text)

    def __str__(self):
        return ("+" if self.kind >> 4 & 7 == 1 else "") + self.digits


def packed_digits(digits):
    codes = [NUMBER_DIGITS.index(d) for d in digits] + [15] * (len(digits) & 1)
    return bytes(low | high << 4 for low, high in zip(codes[::2], codes[1::2]))


def digits_of(data):
    digits = "".join(NUMBER_DIGITS[n] for byte in data for n in (byte & 15, byte >> 4))
    return digits[:-1] if data and data[-1] >> 4 == 15 else digits


class Number:
    """A phone number: how many bytes its digits take, its kind unless kind is
    False, and room for the digits."""

    def __init__(self, room=20, kind=True):
        self.room, self.kind, self.size = room, kind, 1 + kind + room

    def read(self, data):
        digits = digits_of(data[1 + self.kind:][:min(data[0], self.room)])
        return Phone(digits, data[1]) if self.kind else digits

    def write(self, value):
        kind = [value.kind] if self.kind else []
        digits = packed_digits(value.digits if self.kind else value)
        return bytes([len(digits), *kind]) + fitted(digits, self.room, "the number")


class Centre:
    """A message centre as the SIM card has it: the length counts the kind too."""
    size = 12

    def read(self, data):
        return Phone(digits_of(data[2:][:min(data[0], 11) - 1]), data[1]) if data[0] else None

    def write(self, value):
        if value is None:
            return bytes(self.size)
        data = bytes([value.kind]) + packed_digits(value.digits)
        return bytes([len(data)]) + fitted(data, 11, "the number")


# the alphabet of short messages (GSM 03.38), as 0x0829a23c and 0x0829a33c have it

GSM = ("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
       "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")
GSM_MORE = {10: "\f", 20: "^", 40: "{", 41: "}", 47: "\\", 60: "[", 61: "~", 62: "]", 64: "|", 101: "€"}
GSM_CODES = {c: (n,) for n, c in enumerate(GSM)} | {c: (0x1b, n) for n, c in GSM_MORE.items()}


def septets_of(text):
    """The codes of a text, two for a character of the second table. ValueError for one in neither."""
    try:
        return [n for c in text for n in GSM_CODES[c]]
    except KeyError as e:
        raise ValueError(f"the alphabet of short messages has no {e}") from None


def text_of(septets):
    """What septets_of() makes them of. A 0x1b that no known code follows stays in the text."""
    out, codes = [], iter(septets)
    for n in codes:
        if n == 0x1b:
            more = next(codes, None)
            out.append(GSM_MORE.get(more) or "\x1b" + (GSM[more] if more is not None else ""))
        else:
            out.append(GSM[n])
    return "".join(out)


def packed(septets, skip=0):
    """Seven bits a code, from the low bits on, behind skip bits."""
    bits = sum(n << 7 * i for i, n in enumerate(septets)) << skip
    return bits.to_bytes((7 * len(septets) + skip + 7) // 8, "little")


def unpacked(data, count, skip=0):
    bits = int.from_bytes(data, "little") >> skip
    return [bits >> 7 * i & 0x7f for i in range(count)]


class CardName:
    """A name as SIM cards have them: the alphabet of short messages, or after
    0x80 characters of 16 bits. The rest is 0xff, or 0 where nothing was."""

    def __init__(self, size):
        self.size = size

    def read(self, data):
        if data[0] == 0x80:
            text = data[1:1 + (self.size - 1 & ~1)].decode("utf-16-be", "surrogatepass")
            return text.split("\uffff")[0].split("\0")[0]
        codes = data.rstrip(b"\0").rstrip(b"\xff")
        return text_of(codes) if all(n < 0x80 for n in codes) else codes

    def write(self, value):
        if isinstance(value, bytes):
            return fitted(value, self.size)
        try:
            return fitted(bytes(septets_of(value)), self.size)
        except ValueError:
            return fitted(b"\x80" + value.encode("utf-16-be", "surrogatepass"), self.size)


# short messages (3GPP 23.040)

SUBMIT, DELIVER, REPORT = "submit", "deliver", "report"
KINDS = {0: DELIVER, 1: SUBMIT, 2: REPORT}
HEADER, VALIDITY = 0x40, 0x18       # of the first byte: the text has a header; how long the validity is
VALIDITY_SIZE = {0x00: 0, 0x08: 7, 0x10: 1, 0x18: 7}
SEPTETS, OCTETS, UNICODE = 0, 1, 2
LINKED, LINKED_16 = 0x00, 0x08      # elements of the header: a part of a long message
PART_SEPTETS, PART_UNICODE = 153, 67
WHOLE_SEPTETS, WHOLE_UNICODE = 160, 70
LANGUAGES = {0x24, 0x25}            # elements that name another alphabet of 7 bits


def alphabet(coding):
    """Which of the three alphabets a coding means, as 0x080754cc reads it."""
    if coding >> 6 < 2:
        return UNICODE if coding & 0x20 else (coding >> 2 & 3) % 3
    if coding >> 4 == 15:
        return coding >> 2 & 1
    return UNICODE if coding >> 4 == 14 else SEPTETS


class Packet(NamedTuple):
    """A message as it goes over the air. text is bytes for a coding that isn't
    text, and the codes as a list where the header names another alphabet."""
    kind: str = SUBMIT
    first: int = 0x11                   # the first byte: the kind in the low two bits, and flags
    reference: int = 0                  # submit and report: the number the network's report has
    address: Phone = Phone("", 0x80)    # who it is for or from
    protocol: int = 0
    coding: int = 0
    validity: bytes = b"\x0b"           # submit: how long the network keeps trying
    times: tuple = ()                   # deliver: when it was sent; report: when sent, when done. 7 bytes each
    status: int = 0                     # report: 0 is delivered
    header: tuple = ()                  # (element, its bytes)
    text: object = ""

    @property
    def part(self):
        """(reference, parts, which) of a part of a long message, else None."""
        for element, data in self.header:
            if element == LINKED and len(data) == 3:
                return tuple(data)
            if element == LINKED_16 and len(data) == 4:
                return data[0] << 8 | data[1], data[2], data[3]
        return None


class Unread(ValueError):
    """Bytes that aren't a message."""


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, size):
        if self.at + size > len(self.data):
            raise Unread("cut off")
        self.at += size
        return self.data[self.at - size:self.at]

    def byte(self):
        return self.take(1)[0]

    def address(self):
        count, kind = self.take(2)
        data = self.take((count + 1) // 2)
        if kind >> 4 & 7 == 5:
            return Phone(text_of(unpacked(data, count * 4 // 7)), kind)
        return Phone("".join(NUMBER_DIGITS[n] for byte in data for n in (byte & 15, byte >> 4))[:count], kind)


def address_bytes(address):
    if address.kind >> 4 & 7 == 5:
        codes = septets_of(address.digits)
        return bytes([(7 * len(codes) + 3) // 4, address.kind]) + packed(codes)
    return bytes([len(address.digits), address.kind]) + packed_digits(address.digits)


def header_of(data):
    elements, reader = [], Reader(data)
    while reader.at < len(data):
        element = reader.byte()
        elements.append((element, reader.take(reader.byte())))
    return tuple(elements)


def packet_of(data):
    """The Packet at the start of data, and how many bytes it takes."""
    r = Reader(data)
    first = r.byte()
    kind = KINDS.get(first & 3)
    if kind is None:
        raise Unread("no kind of message")
    reference = 0 if kind == DELIVER else r.byte()
    address = r.address()
    if kind == REPORT:
        times = r.take(7), r.take(7)
        return Packet(kind, first, reference, address, 0, 0, b"", times, r.byte()), r.at
    protocol, coding = r.take(2)
    validity = r.take(VALIDITY_SIZE[first & VALIDITY]) if kind == SUBMIT else b""
    times = (r.take(7),) if kind == DELIVER else ()
    count, kept = r.byte(), alphabet(coding)
    text = r.take((7 * count + 7) // 8 if kept == SEPTETS else count)
    header, size = (), 0
    if first & HEADER:
        if not text or text[0] >= len(text):
            raise Unread("a header longer than the text")
        size = text[0] + 1
        header = header_of(text[1:size])
    if kept == SEPTETS:
        skip = (8 * size + 6) // 7
        if skip > count:
            raise Unread("a header longer than the text")
        text = unpacked(text, count)[skip:]
        if not any(element in LANGUAGES for element, _ in header):
            text = text_of(text)
    else:
        text = text[size:]
        if kept == UNICODE and len(text) % 2 == 0:
            text = text.decode("utf-16-be", "surrogatepass")
    return Packet(kind, first, reference, address, protocol, coding, validity, times, 0, header, text), r.at


def packet_bytes(p):
    if KINDS.get(p.first & 3) != p.kind or p.kind == SUBMIT and len(p.validity) != VALIDITY_SIZE[p.first & VALIDITY]:
        raise ValueError("the first byte says another kind or validity")
    if p.kind == REPORT:
        return bytes([p.first, p.reference]) + address_bytes(p.address) + b"".join(p.times) + bytes([p.status])
    if bool(p.header) != bool(p.first & HEADER):
        raise ValueError("the first byte doesn't say whether there is a header")
    head = b"".join(bytes([element, len(data)]) + data for element, data in p.header)
    head = bytes([len(head)]) + head if p.header else b""
    if alphabet(p.coding) == SEPTETS:
        codes = septets_of(p.text) if isinstance(p.text, str) else p.text
        skip = (8 * len(head) + 6) // 7
        count, text = skip + len(codes), packed(codes, 7 * skip)
        text = bytes(a | b for a, b in zip(text.ljust(len(head), b"\0"), head.ljust(len(text), b"\0")))
    else:
        text = head + (p.text.encode("utf-16-be", "surrogatepass") if isinstance(p.text, str) else p.text)
        count = len(text)
    return b"".join([bytes([p.first] + [p.reference] * (p.kind == SUBMIT)), address_bytes(p.address),
                     bytes([p.protocol, p.coding]), p.validity, *p.times, bytes([count]), text])


class Tpdu:
    """A Packet in 175 bytes, or the bytes if they aren't one. None: all zeros."""
    size = 175

    def read(self, data):
        if not any(data):
            return None
        try:
            return packet_of(data)[0]
        except (Unread, ValueError):
            return bytes(data)

    def write(self, value):
        data = b"" if value is None else packet_bytes(value) if isinstance(value, Packet) else value
        return fitted(data, self.size, "the message")


def needs_unicode(text):
    return any(c not in GSM_CODES or c == "\x1b" for c in text)


def split(text, reference=1, **fields):
    """The Packets of a text to send, as the phone makes them: one if it fits, or parts that
    share a reference. No character of two codes is torn apart."""
    unicode = needs_unicode(text)
    size = (lambda c: len(c.encode("utf-16-le")) // 2) if unicode else (lambda c: len(GSM_CODES[c]))
    whole, room = (WHOLE_UNICODE, PART_UNICODE) if unicode else (WHOLE_SEPTETS, PART_SEPTETS)
    base = Packet(coding=0x08 if unicode else 0)._replace(**fields)
    if sum(map(size, text)) <= whole:
        return [base._replace(text=text)]
    parts, left = [""], room
    for c in text:
        if size(c) > left:
            parts.append("")
            left = room
        parts[-1] += c
        left -= size(c)
    if len(parts) > 255:
        raise ValueError("more parts than one byte counts")
    return [base._replace(first=base.first | HEADER, text=part,
                          header=((LINKED, bytes([reference, len(parts), n])), *base.header))
            for n, part in enumerate(parts, 1)]


def whole(packets):
    """[(text, the packets)] of messages in the order of their first parts, with the parts of a
    long one together. The text is None while a part is missing."""
    groups = {}
    for p in packets:
        key = (p.kind, p.address, p.part[:2]) if p.part else object()
        groups.setdefault(key, []).append(p)
    out = []
    for parts in groups.values():
        if parts[0].part:
            parts = sorted(parts, key=lambda p: p.part[2])
            complete = [p.part[2] for p in parts] == list(range(1, parts[0].part[1] + 1))
        else:
            complete = True
        complete = complete and all(isinstance(p.text, str) for p in parts)
        out.append(("".join(p.text for p in parts) if complete else None, parts))
    return out


# the records

class Name:
    """A contact's name: whether it has characters of 16 bits, how many bytes it takes, and the bytes."""
    size, room = 24, 22

    def read(self, data):
        text = data[2:2 + min(data[1], self.room)]
        if data[0]:
            return text[:len(text) & ~1].decode("utf-16-le", "surrogatepass")
        return text.decode("latin-1")

    def write(self, value):
        wide = any(c > "\x7f" for c in value)
        data = value.encode("utf-16-le", "surrogatepass") if wide else value.encode("latin-1")
        if len(data) > 20:
            raise ValueError("a contact's name has room for 20 characters, or 10 when one needs 16 bits")
        return bytes([wide, len(data)]) + fitted(data, self.room)


class Hash:
    """The security code as the phone keeps it: the SHA-256 of its digits, up to the first zero
    byte. The value is the hash; code_hash() makes one."""
    size = 34

    def read(self, data):
        return data[:min(data[33], 32)]

    def write(self, value):
        return fitted(value, 33) + bytes([len(value)])


def code_hash(code):
    return hashlib.sha256(code.encode("ascii")).digest().split(b"\0")[0]


TIME = Layout(("hour", U8), ("minute", U8))
CLOCK = ("second", U8), ("minute", U8), ("hour", U8)
DATE = Layout(("year", U16), ("month", U8), ("day", U8))

MESSAGE = Layout(
    ("sim", U32), ("state", U8), ("reference", U8), ("centre", Centre()), ("packet", Tpdu()),
    ("unknown_c1", Raw(30)),
    ("written", Layout(("year", U8), ("month", U8), ("day", U8), ("hour", U8), ("minute", U8), ("second", U8), ("zone", U8))),
    ("unknown_e6", Raw(2)))
FREE, READ, UNREAD, UNSENT, SENT = range(5)     # states of a message

CARD_NUMBER = Layout(
    ("name", CardName(60)), ("digits", Raw(20)), ("type", U32), ("plan", U32), ("unknown_58", U32), ("place", U16),
    ("name_length", U8), ("digits_length", U8))

BROADCAST = Layout(
    ("text", Text(1396, U16, last=True)), ("time", Layout(*CLOCK, (UNKNOWN + "_3", U8))),
    ("date", Layout(("day", U8), ("month", U8), ("year", U16), (UNKNOWN + "_4", U16))),
    ("topic", U16), ("read", U8), ("unknown_af7", U8), ("sim", U32))

TEMPLATES = Layout(("templates", Many(Layout(("given", U8), ("text", Text(41, U8))), 10)))

LISTS = Layout(
    ("count", U8), ("unknown_1", U8),
    ("lists", Many(Layout(("members_count", U8), ("unknown_1", U8), ("name", Text(11)),
                          ("members", Many(Layout(("number", Bytes(22)), ("name", Text(21))), 10))), 6)))

STATION = Layout(("name", Text(13)), ("frequency", U16), ("unknown_1c", U16))

CALL_TIME = Layout(("sim", U32), ("seconds", U32))
CALL_COUNT = Layout(("unknown_0", U32), ("count", U8), ("unknown_5", Raw(3)))
CALL = Layout(
    ("sim", U32), ("has_number", U8), ("number", Number(kind=False)), ("unknown_1a", Raw(2)),
    ("type", U32), ("plan", U32), ("times", Many(U32, 10)), ("durations", Many(U32, 10)),
    ("unknown_74", U32), ("emergency", U8), ("unknown_79", U8), ("times_count", U16), ("log", U32),
    ("place", U16), ("unknown_82", Raw(2)))
CALLS = Layout(("calls", Many(CALL, 10)))
MISSED, DIALLED, RECEIVED, REFUSED = range(4)   # which log a call is in

FAVOURITE = Layout(("used", U32), ("contact", U16), ("storage", U16))
SCREENED = Layout(("count", U16), ("numbers", Many(Text(31, U16), 10)))
GROUP = Layout(("used", U8), ("place", U8), ("unknown_2", U16), ("name", Text(21, U16)))
CONTACT = Layout(
    ("number", U16), ("storage", U16), ("groups", U32), ("unknown_8", U8), ("number_kind", U8), ("phone", Number()),
    ("name", Name()))

ALARM_ENTRY = Layout(
    ("used", U8), ("on", U8), ("unknown_2", U16), ("timer", U32), ("kind", U32), ("snoozes", U8), ("unknown_d", U8),
    ("first", DATE), ("time", TIME), ("next", DATE), ("last", DATE), ("repeat", U32), ("days", U8), ("unknown_21", Raw(3)))
ALARM_TABLE = Layout(("alarms", Many(ALARM_ENTRY, 22)))
RINGS, SWITCHES_ON, SWITCHES_OFF, REMINDS = range(1, 5)     # the kind of an alarm
ALARM = Layout(("text", Text(37, U16)), ("title", U32), ("tone_kind", U32), ("tone", U16), ("unknown_56", U16))

FILE_NAME = Text(256, U16, last=True)
CHOSEN_FILE = Layout(("on", U8), ("unknown_1", Raw(3)), ("kind", U32), ("path", FILE_NAME), ("unknown_20a", U16))
WALLPAPER_FILE = Layout(
    ("path", FILE_NAME), ("date", Layout(("day", U8), ("month", U8), ("year", U16))), ("time", Layout(*CLOCK)),
    ("unknown_209", U8))
OLD_NUMBERS = Layout(("count", U16), ("entries", Many(Layout(("name", Text(20, U16)), ("number", Text(40, U16))), 50)))

TONE = Layout(("from_file", U32), ("tone", U16), ("unknown_6", U16))
PROFILE = Layout(
    ("ringing_volume", U8), ("message_volume", U8), ("call_volume", U8), ("keypad_volume", U8), ("alarm_volume", U8),
    ("kind_5_volume", U8), ("power_volume", U8), ("ringing_way", U8), ("message_way", U8), ("keypad_tone", U8),
    ("kind_5_tone", U8), ("unknown_b", U8), ("unknown_c", U8), ("alarm_way", U8), ("unknown_e", U8), ("unknown_f", U8),
    ("power_tones", U8), ("unknown_11", U8), ("name", Text(26, U16, last=True)),
    ("ringing_tone", TONE), ("message_tone", TONE), ("alarm_tone", TONE), ("unknown_60", Raw(0x200)),
    ("unknown_260", U8), ("keys_silent", U8), ("unknown_262", U8), ("own", U8), ("warning_tones", U8), ("unknown_265", Raw(3)))

SNAKE_SCORES = Layout(("scores", Many(Many(I16, 5), 7)))
GAME = Layout(
    ("used", U8), ("unknown_1", U8), ("unknown_2", U8), ("sound", U8), ("scores", Many(U32, 3)), ("bought", U16),
    ("code", U16), ("trials", U8), ("unknown_15", U8), ("asked_times", U16), ("time_used", U16),
    ("unknown_1a", U8), ("unknown_1b", U8))
TETRIS = Layout(
    ("used", U8), ("sound", U8), ("unknown_2", Raw(2)), ("trials", U32), ("code", U32), ("unlocked_at", U32),
    ("unlocked_at_2", U32), ("asked", U8), ("unlocked", U8),
    ("unknown_16", U16), ("best_score", U32), ("unknown_1c", Raw(8)), ("last_score", U32), ("unknown_28", U32))


# what the factory set, and what the phone and its protocol stack note for themselves

class Digits:
    """Digits as a SIM card has them, four bits each with the first in the low half, as text: an
    IMEI has a digit that says so in front and its 15 behind it."""

    def __init__(self, size):
        self.size = size

    def read(self, data):
        return "".join(f"{byte & 15:x}{byte >> 4:x}" for byte in data)

    def write(self, value):
        if len(value) != 2 * self.size:
            raise ValueError(f"{2 * self.size} digits are needed, not {len(value)}")
        return bytes(int(low, 16) | int(high, 16) << 4 for low, high in zip(value[::2], value[1::2]))


IDENTITY = Layout(("number", Digits(8)))
NETWORK = Layout(("country", U16), ("network", U16), ("digits", U16))
NETWORK_CHOICE = Layout(("by_hand", U8), ("unknown_1", U8), ("chosen", NETWORK))
NETWORK_NAME = Layout(
    ("given", U8), ("length", U8), ("text", Raw(60)), ("unknown_3e", U16), ("coding", U32), ("country_initials", U8),
    ("unknown_45", Raw(3)))

# the sound: a record for each way it can go, with its name in front
SOUND_NAME = Bytes(16)
SOUND_WAY = Layout(
    ("unknown_0", U16), ("equalizer_mode", U16), ("equalizer_gains", Many(U16, 4)), ("unknown_c", Raw(8)), ("steps", U16),
    ("volumes", Many(Layout(("codec", U16), ("digital", U16)), 16)), ("unknown_56", Raw(0x3c)), ("vibration_tone", Many(U16, 9)))
SOUND_CODEC = Layout(
    ("name", SOUND_NAME), ("unknown_10", Raw(4)), ("switches", Many(U16, 8)), ("unknown_24", Raw(4)), ("equalizers", U16),
    ("ways", Many(SOUND_WAY, 2)), ("unknown_172", Raw(4)), ("codec_gains", U16), ("codec_mode", U16), ("unknown_17a", Raw(0x20)),
    ("radio_volumes", Many(U16, 16)), ("unknown_1ba", Raw(0x18)), ("outputs", Many(U16, 4)), ("unknown_1da", Raw(0x18)),
    ("buffer_high", U16), ("unknown_1f4", U16), ("buffer", U16))
SOUND_SPEECH = Layout(
    ("name", SOUND_NAME), ("unknown_10", Raw(4)), ("switches", U16), ("unknown_16", U16), ("microphone_gains", Many(U16, 32)),
    ("speaker_gains", Many(U16, 32)), ("unknown_98", Raw(0x3e)), ("path", U16), ("unknown_d8", Raw(0x2e)))
LEVEL_CONTROL = Layout(("on", U32), ("settings", Many(U16, 8)))
RECEIVING = Layout(
    ("mode", U32), ("silent", U32), ("gain_on", U32), ("gain", I16), ("unknown_e", U16), ("denoise_on", U32),
    ("denoise_least", U32), ("high_pass_on", U32), ("noise_floor", I16), ("high_pass_corner", U16), ("adapt", Many(U16, 14)),
    ("filter_on", U32), ("filter_length", U16), ("unknown_42", U16), ("filter_address", U32), ("second_high_pass_on", U32),
    ("second_corner", U16), ("unknown_4e", U16), ("noise_on", U32), ("noise_level", I16), ("unknown_56", U16),
    ("level", LEVEL_CONTROL))
SENDING = Layout(
    ("mode", U32), ("silent", U32), ("delay_on", U32), ("delay", U16), ("unknown_e", U16), ("gain_on", U32), ("gain", I16),
    ("unknown_16", U16), ("high_pass_on", U32), ("high_pass_corner", U16), ("unknown_1e", U16), ("echo", Many(U16, 38)),
    ("level", LEVEL_CONTROL), ("filter_on", U32), ("filter_length", U16), ("unknown_86", U16), ("filter_address", U32),
    ("compressor_on", U32), ("compressor_points", U16), ("compressor_in", Many(I16, 5)), ("compressor_out", Many(I16, 5)),
    ("compressor_attack", U16), ("compressor_release", U16), ("unknown_aa", U16), ("limit_on", U32), ("limit", I16),
    ("unknown_b2", U16))
SOUND_VOICE = Layout(
    ("name", SOUND_NAME), ("receiving", RECEIVING), ("receiving_filter", Many(I16, 32)), ("sending", SENDING),
    ("sending_filter", Many(I16, 32)), ("receiving_gains", Many(U16, 9)), ("unknown_1c2", Raw(4)), ("filter_more", Many(I16, 4)),
    ("levels", Many(I16, 9)), ("unknown_1e0", Raw(30)), ("filters_on", U16), ("filter_1_gain", U16), ("filter_1", Many(I16, 4)),
    ("unknown_20a", Raw(18)), ("filter_1_end", Many(I16, 2)), ("filter_2_gain", U16), ("filter_2", Many(I16, 6)), ("delay", U16))
BAND = Layout(("frequency", U16), ("width", U16), ("gain", I16), ("unknown_6", I16))
EQUALIZER = Layout(
    ("name", SOUND_NAME), ("flags", U16),
    ("modes", Many(Layout(("gain", U16), ("switches", U16), ("bands", Many(BAND, 8))), 6)), ("unknown_1aa", Raw(0x60)),
    ("filter", Many(I16, 11)))
EQUALIZER_LEVELS = Layout(
    ("name", SOUND_NAME), ("flags", U16), ("frequencies", Many(U16, 8)), ("widths", Many(U16, 8)), ("unknown_32", U16),
    ("modes", Many(Layout(("gain", U16), ("switches", U16), ("given", Many(I16, 8)), ("chosen", Many(I16, 8))), 9)))
AUDIO_MODE = Layout(
    ("name", SOUND_NAME), ("switches", U16), ("unknown_12", U16), ("switches_2", U16), ("unknown_16", Raw(4)), ("voice", U16),
    ("unknown_1c", Raw(0x3e)), ("switches_3", U16), ("unknown_5c", Raw(0x228)), ("voice_switches", U16), ("unknown_286", Raw(0x6e)))

CALIBRATION_BAND = Layout(      # the values are measured in the factory; the numbers are the items of its tool
    ("unknown_0", Raw(0x44)), ("unknown_item_31", Raw(0x12)), ("unknown_item_32", Raw(0x12)), ("unknown_item_33", Raw(12)),
    ("unknown_item_34", Raw(12)), ("unknown_item_35", Raw(8)), ("unknown_88", Raw(0xf2)), ("unknown_item_36", Raw(8)),
    ("unknown_item_37", Raw(10)), ("unknown_item_38", Raw(8)), ("unknown_item_39", Raw(10)), ("unknown_item_3a", U16),
    ("unknown_item_3b", U16), ("unknown_item_17", Raw(0xb6)), ("unknown_item_18", U16), ("unknown_25a", Raw(0x28)),
    ("unknown_item_12", Raw(0x96)), ("unknown_318", Raw(0x280)))
CALIBRATION = Layout(
    ("version", U16), ("unknown_item_48", U16), ("unknown_4", Raw(6)), ("unknown_item_30", Raw(10)), ("unknown_14", U16),
    ("frequency_control", U16), ("unknown_18", Raw(0x68)), ("bands", Many(CALIBRATION_BAND, 4)), ("unknown_16e0", Raw(0x58)),
    ("adc_version", U16), ("unknown_173a", Raw(0x1a)), ("adc", Many(U32, 4)), ("unknown_1764", Raw(0x18)),
    ("flags", U32), ("word", U32))
IQ_CAPTURE = Layout(
    ("format", U32), ("output", U32), ("time", U32), ("frame", U32), ("blocks", U16), ("channel", U16), ("unknown_14", Raw(12)))
SERVICE_NUMBERS = Layout(("numbers", Many(Bytes(16), 16)))
PRODUCTION = Layout(
    ("mode", U32), ("rate_1", U32), ("rate_0", U32), ("byte_12", U8), ("first_uart", U8), ("tool_bytes", Many(U8, 2)),
    ("byte_16", U8), ("byte_17", U8), ("unknown_12", Raw(0x72)), ("alarm", U32), ("word_88", U32), ("drift", Many(U32, 4)),
    ("note", U32), ("serial_modes", Many(U8, 2)), ("unknown_a2", Raw(0x79)), ("byte_11b", U8), ("unknown_11c", Raw(3)),
    ("byte_11f", U8), ("unknown_120", Raw(12)))
# what the phone tells a network that it can do: its class marks (3GPP 24.008, 10.5.1.5 and 10.5.1.6) and
# its bearer capability (10.5.4.5) are made of these bytes
ABILITIES = Layout(
    ("revision", U8), ("early_classmark", U8), ("pseudo_sync", U8), ("service_screening", U8), ("service_version", U8),
    ("messages", U8), ("group_receiving", U8), ("group_calls", U8), ("classmark_3", U8), ("location", U8), ("ucs2", U8),
    ("local_areas", U8), ("service_prompt", U8), ("unknown_d", Raw(10)), ("text_telephone", U8), ("ciphers", Many(U8, 7)),
    ("unknown_1f", Raw(10)), ("bands", Many(U8, 6)), ("unknown_2f", Raw(4)), ("power_classes", Many(U8, 4)), ("unknown_37", Raw(4)),
    ("packet_class", U8), ("unknown_3c", U8), ("packet_2_on", U8), ("unknown_3e", U8), ("packet_2_class", U8), ("unknown_40", Raw(4)),
    ("half_rate", U8), ("half_rate_first", U8), ("speech", Many(U8, 5)), ("data", Many(U8, 3)), ("unknown_4e", Raw(4)),
    ("commands_when_charging", U16), ("unknown_54", Raw(0x26)), ("quiet_start", U8), ("unknown_7b", Raw(0x2d)), ("camp_a8", U8),
    ("unknown_a9", U8), ("camp_aa", U16), ("camp_ac", U16))
# item 0x1c5 has 18 bytes in the fixed NV and 14 where the phone wrote it; the settings are the first 12
AT_SETTINGS = Layout(
    ("ring_twice", U8), ("unknown_1", U8), ("answerer_shown", U8), ("unknown_3", U8), ("serial_mode", U8), ("unknown_5", U8),
    ("echo", U8), ("registration_told", U8), ("unknown_8", U8), ("errors", U8), ("events", U16), ("unknown_c", Raw(6)))
SIMS = Layout(
    ("count", U8), ("unknown_1", Raw(3)), ("places", Many(U8, 4)), ("usim_test", U32), ("unknown_c", Raw(8)), ("flags", U32))
CAMPING = Layout(("on", U8), ("bands", Many(Layout(("below", U8), ("bonus", U8)), 4)))
NEIGHBOURS = Layout(("system_information", Raw(16)))
CAMP_NOTES = Layout(("unknown_0", Raw(4)), ("rest_check", U8), ("unknown_5", U8), ("repeats_check", U8), ("band_indicators", U8))
ASSERTION = Layout(("number", U16), ("text", Rest()))

# the SIM lock. Its record in the parameter sector (nvstore.Parameters) has what the factory set, and the
# items 0x1f1 and 0x1f2 what changes. The locks come as 1 network, 2 network subset, 4 service provider,
# 8 corporate and 16 SIM, as 3GPP 22.022 has them; of each at most 60 are allowed
LOCKS = 5
NETWORK_ENTRY = Layout(("country", U16), ("network", U16), ("digits", U16))
WIDER_ENTRY = Layout(("network", NETWORK_ENTRY), ("more", Many(U8, 2)))


def allowed(entry):
    return Layout(("count", U8), ("unknown_1", U8), ("entries", Many(entry, 60)))


LOCK_SETTINGS = Layout(
    ("sims", U32), ("second_sim", U32), ("code_way", U32), ("locks", U32), ("tries", U32),
    ("networks", allowed(NETWORK_ENTRY)), ("network_subsets", allowed(WIDER_ENTRY)), ("service_providers", allowed(WIDER_ENTRY)),
    ("corporates", allowed(WIDER_ENTRY)),
    ("cards", Layout(("count", U8), ("entries", Many(Layout(("length", U8), ("subscriber", Raw(8))), 60)))),
    ("unknown_941", Raw(0xbab)))
LOCK_RECORD = Layout(
    ("unknown_0", Raw(8)), ("key", Raw(0x208)), ("signature", Raw(0x100)), ("checked", Raw(0x140)), ("checked_2", Raw(0x20)),
    ("written_only", Raw(0x20)), ("settings_size", U32), ("settings", LOCK_SETTINGS), ("identity", Raw(0x96)), ("unknown_1a16", U16))
LOCK_STATE = Layout(
    ("locks", U32), ("tried", Many(Layout(("wrong", U32), ("wait", U32)), LOCKS)), ("number_length", U32), ("number", Bytes(8)),
    ("unknown_38", Raw(0x30)))
LOCK_CODES = Layout(
    ("sims", U32), ("second_sim", U32), ("code_way", U32),
    ("codes", Many(Layout(("length", U8), ("code", Raw(16))), LOCKS)), ("unknown_61", Raw(0x67)))

# GS Pay: its server's numbers and the account, and the last five payments, the newest first. The first word
# is how long the rest should be; the fifth payment lacks its last four bytes, which don't fit
PAY_HELP = Layout(("number", Bytes(16)), ("address", Bytes(41)))
PAY_ACCOUNT = Layout(
    ("sim", U8), ("unknown_1", Raw(3)), ("time", U32), ("time_2", U32), ("subscriber", Bytes(17)), ("unknown_1d", Raw(37)),
    ("address", Bytes(46)), ("status", Bytes(61)), ("pin_set", Bytes(13)), ("pin_kind", Bytes(13)), ("bank", Bytes(41)),
    ("bank_account", Bytes(41)), ("unknown_119", Raw(3)))
PAYMENT_FIELDS = (
    ("time", U32), ("transaction", Bytes(25)), ("reference", Bytes(21)), ("to", Bytes(46)), ("from", Bytes(46)), ("amount", Bytes(9)),
    ("status", Bytes(13)), ("unknown_a4", Raw(13)))
PAYMENT = Layout(*PAYMENT_FIELDS, ("text", Bytes(41)), ("unknown_da", U16))
PAYMENTS = Layout(
    ("size", U32), ("count", U8), ("unknown_5", Raw(3)), ("payments", Many(PAYMENT, 4)), ("oldest", Layout(*PAYMENT_FIELDS, ("text", Bytes(39)))))
PAY_SETTINGS = Layout(
    ("size", U32), ("servers", Many(Bytes(16), 2)), ("help", Many(PAY_HELP, 2)), ("registered", U8), ("sim", U8), ("unknown_98", Raw(32)),
    ("subscriber", Bytes(24)), ("account", PAY_ACCOUNT), ("unknown_1ec", Raw(12)))


# the settings and what goes with them

GO_TO = 28                                      # how many entries the list Go to can have
HOME_SCREEN = Layout(("clock", U8), ("more", Many(U8, 3)), ("unknown_4", Raw(36)))
TIMED = Layout(*CLOCK, ("day", U8), ("month", U8), ("unknown_5", U8), ("year", U16))
SIM_NAME = Layout(("unknown_0", U16), ("name", Text(12, U16)), ("unknown_1c", U32), ("picture", U32), ("picture_2", U32))
TOPICS = Layout(
    ("count", U16), ("topics", Many(Layout(("number", U16), ("name", Text(61)), ("length", U16), ("on", U8), ("unknown_7f", U8)), 35)))
RADIO = Layout(("state", U32), ("frequency", U16), ("station", U16), ("output", U32), ("unknown_c", U8), ("unknown_d", U8), ("unknown_e", Raw(6)))


class Kind(NamedTuple):
    """What the items from first to last hold."""
    first: int
    last: int
    name: str
    layout: Layout

    def read(self, data):
        if len(data) != self.layout.size and not (self.layout.open and len(data) > self.layout.size):
            raise ValueError(f"{self.name} has {self.layout.size} bytes{' or more' if self.layout.open else ''}, not {len(data)}")
        return self.layout.read(data)

    def write(self, values):
        return self.layout.write(values)

    def make(self, **values):
        return self.layout.make(**values)


def one(name, field=U8):
    return Layout((name, field))


ON = one("on")
NUMBER = one("value", U32)
CODE = one("code", Bytes(8, last=True))

KINDS_OF_ITEMS = [Kind(first, last, name, layout) for first, last, name, layout in (
    (0x1, 0x1, "layout_settings", Layout(("version", U16), ("unknown_2", Raw(0x56)), ("gains", Many(U16, 3)), ("unknown_5e", Raw(0x2b6)), ("paging_rounds", U16),
     ("unknown_316", U16), ("uart", U16), ("unknown_31a", Raw(0xa8)), ("receive_path", U16), ("receive_value", U16), ("unknown_3c6", Raw(0x2e)))),
    (0x2, 0x2, "calibration", CALIBRATION),
    (0x3, 0x3, "abilities", ABILITIES),
    (0x5, 0x5, "identity_1", IDENTITY),
    (0x6, 0x6, "audio_mode_count", one("count", U16)),
    (0x7, 0x7, "audio_modes", Layout(("modes", Many(AUDIO_MODE, 9)))),
    (0x9, 0x9, "network_selection_1", NETWORK_CHOICE),
    (0xa, 0xa, "registration", one("flags")),
    (0xc, 0xc, "roaming_allowed", ON),
    (0xd, 0xd, "bands", one("choice")),
    (0x10, 0x10, "clock_base", Layout(("day", U8), ("month", U8), ("year", U16), ("weekday", U8), ("unknown_5", U8))),
    (0x11, 0x11, "neighbours_1", NEIGHBOURS),
    (0x12, 0x12, "software_version", one("version")),
    (0x13, 0x13, "camp_notes", CAMP_NOTES),
    (0x14, 0x14, "stack_messages_on", ON),
    (0x15, 0x15, "log_channels", Layout(("channels", Many(U32, 100)), ("mode", U8), ("unknown_191", Raw(99)))),
    (0x16, 0x16, "production_settings", PRODUCTION),
    (0x1a, 0x1a, "message_place", one("sim_first")),
    (0x1c, 0x1c, "camping_bonus", CAMPING),
    (0x1f, 0x1f, "sleep_limit", one("count")),
    (0x28, 0x28, "sim_abilities", Layout(("length", U16), ("abilities", Raw(256)))),
    (0x2c, 0x2c, "stack_messages_count", one("count")),
    (0x2d, 0xf4, "stack_messages", MESSAGE),
    (0xf5, 0x158, "stack_numbers_1", CARD_NUMBER),
    (0x159, 0x162, "stack_numbers_2", CARD_NUMBER),
    (0x163, 0x16c, "stack_numbers_3", CARD_NUMBER),
    (0x177, 0x177, "fixed_nv_copied", one("number_and_checksum", U32)),
    (0x179, 0x179, "identity_2", IDENTITY),
    (0x17a, 0x17a, "network_selection_2", NETWORK_CHOICE),
    (0x182, 0x183, "stack_numbers_recent", Layout(("numbers", Many(CARD_NUMBER, 4)))),
    (0x186, 0x186, "identity_3", IDENTITY),
    (0x189, 0x189, "neighbours_2", NEIGHBOURS),
    (0x18d, 0x18d, "fixed_nv_backup_2", Layout(("product", Raw(1016)), ("place", U16), ("checksum", U16))),
    (0x18e, 0x18e, "fixed_nv_backup_1", Layout(("checksum", U16), ("number", U16), ("items", Raw(30964)))),
    (0x190, 0x190, "adc_calibration", Layout(("battery_limits", Many(U16, 4)), ("charge_voltages", Many(U16, 7)), ("charge_limits", Many(U16, 3)), ("unknown_1c", Raw(10)),
     ("charge_trim", U16), ("discharging", Many(U16, 13)), ("charging", Many(U16, 13)), ("unknown_5c", Raw(0x6c)),
     ("numbers", Many(U16, 8)), ("light_0", Many(U32, 2)), ("light_2", Many(U32, 2)))),
    (0x195, 0x195, "languages", Layout(("languages", Many(U8, 91)), ("unknown_5b", Raw(21)))),
    (0x19a, 0x19e, "assertion_texts", ASSERTION),
    (0x1a1, 0x1a1, "fm_tuning", Layout(("on", U16), ("unknown_2", U16), ("register_40", U16), ("register_9c", U32), ("unknown_a", Raw(12)), ("register_70", U16), ("register_74", U32),
     ("register_14", U32), ("register_1c", U32), ("register_20", U32), ("register_20_high", U32), ("unknown_2c", Raw(0x34)))),
    (0x1a9, 0x1a9, "sound_table_1_count", one("count", U16)),
    (0x1aa, 0x1aa, "sound_table_1", Layout(("records", Many(SOUND_CODEC, 4)))),
    (0x1ac, 0x1ac, "sound_table_2", Layout(("records", Many(SOUND_VOICE, 5)))),
    (0x1ad, 0x1ad, "sound_table_2_count", one("count", U16)),
    (0x1ae, 0x1ae, "sound_table_3_count", one("count", U16)),
    (0x1b0, 0x1b0, "sound_table_3", Layout(("records", Many(SOUND_SPEECH, 9)))),
    (0x1b7, 0x1b7, "sound_table_counts", one("counts", U32)),
    (0x1b8, 0x1b8, "sound_table_4", Layout(("records", Many(EQUALIZER, 6)))),
    (0x1b9, 0x1b9, "sound_table_5", EQUALIZER_LEVELS),
    (0x1c5, 0x1c5, "at_settings", AT_SETTINGS),
    (0x1d6, 0x1d7, "equal_networks", Layout(("count", U8), ("unknown_1", U8), ("networks", Many(NETWORK, 8)))),
    (0x1d9, 0x1da, "card_message_state", Layout(("reference", U8), ("full", U8))),
    (0x1e4, 0x1e4, "identity_4", IDENTITY),
    (0x1e7, 0x1e7, "sim_settings", SIMS),
    (0x1ec, 0x1ed, "last_network", Layout(("given", U8), ("unknown_1", U8), ("network", NETWORK))),
    (0x1f1, 0x1f1, "sim_lock_2", LOCK_STATE),
    (0x1f2, 0x1f2, "sim_lock_3", LOCK_CODES),
    (0x258, 0x258, "service_codes_allowed", one("on")),
    (0x25b, 0x25b, "digits_compared", one("count")),
    (0x25e, 0x25e, "network_name_first", one("choice")),
    (0x25f, 0x25f, "cphs_on", ON),
    (0x260, 0x260, "broadcasts_on_default", ON),
    (0x26c, 0x26c, "delivery_reports_default", ON),
    (0x26d, 0x26d, "character_support_default", one("value")),
    (0x26f, 0x26f, "network_time_in_messages", ON),
    (0x285, 0x285, "radio_band", one("settings", U16)),
    (0x294, 0x294, "input_setting_default", one("value")),
    (0x295, 0x295, "time_format_default", one("value", U32)),
    (0x296, 0x296, "clock_update_default", one("value")),
    (0x297, 0x297, "product_texts", Layout(("number", Raw(4)), ("text", Bytes(12)), ("unknown_10", Raw(24)))),
    (0x298, 0x298, "sar_window_allowed", one("on")),
    (0x299, 0x299, "service_numbers_1", SERVICE_NUMBERS),
    (0x29a, 0x29a, "service_numbers_2", SERVICE_NUMBERS),
    (0x29e, 0x29e, "language_default", one("value")),
    (0x2a2, 0x2a2, "national_roaming_quiet", ON),
    (0x2a6, 0x2a6, "service_numbers_3", SERVICE_NUMBERS),
    (0x2a8, 0x2a8, "menu_first_order", Layout(("count", U32), ("entries", Many(U32, 50)))),
    (0x2ac, 0x2ac, "sos_key", ON),
    (0x2bc, 0x2bc, "sim_seen", Layout(("length", U8), ("subscriber", Digits(8)))),
    (0x2bd, 0x2bd, "card_seen", one("number", Digits(10))),
    (0x2be, 0x2be, "network_name", NETWORK_NAME),
    (0x2bf, 0x2bf, "arrow_keys", Layout(("opens", Many(U32, 4)))),
    (0x2c1, 0x2c1, "wallpaper_place", Layout(("width", U32), ("height", U32), ("drive", U32), ("dots_of_4_bytes", U32))),
    (0x2c2, 0x2c2, "menu_entries_count", one("count", U16)),
    (0x2c3, 0x2c3, "menu_entries", Layout(("entries", Many(Layout(("menu", U32), ("item", U32)), 50)))),
    (0x2c4, 0x2c4, "typed_text", Layout(("length", U16), ("text", Bytes(100)))),
    (0x2c5, 0x2c5, "sim_unlock_tries", one("count", U32)),
    (0x2c6, 0x2c6, "first_start", ON),
    (0x2c9, 0x2c9, "menu_order", Layout(("entries", Many(U32, 50)))),
    (0x2cb, 0x2cb, "network_names", Layout(("full_length", U8), ("short_length", U8), ("full", Raw(60)), ("short", Raw(60)))),
    (0x2d0, 0x2d0, "input_method_last", one("value", U16)),
    (0x2d1, 0x2d1, "input_method", one("value")),
    (0x2d2, 0x2d2, "keypad_method", one("value", U16)),
    (0x2d4, 0x2d4, "bank_app_1", PAYMENTS),
    (0x2d5, 0x2d5, "bank_app_2", PAY_SETTINGS),
    (0x2d6, 0x2d6, "last_reference", one("reference")),
    (0x2d7, 0x2d7, "delivery_reports", ON),
    (0x2d8, 0x2d8, "reply_by_same_centre", ON),
    (0x2d9, 0x2d9, "sending_sim", one("value")),
    (0x2da, 0x2da, "message_validity", one("seconds", U32)),
    (0x2db, 0x2db, "message_memory", NUMBER),
    (0x2dc, 0x2dc, "message_service", NUMBER),
    (0x2dd, 0x2dd, "templates", TEMPLATES),
    (0x2de, 0x2de, "message_marks", Layout(("marks", Many(U8, 500)))),
    (0x2e0, 0x2e0, "numbers_marked", ON),
    (0x2e1, 0x2e1, "broadcasts_on", one("on", U32)),
    (0x2e3, 0x2e3, "broadcast_topics", TOPICS),
    (0x2e4, 0x2e4, "broadcast_languages", Layout(("languages", Many(U8, 16)))),
    (0x2e5, 0x2e5, "broadcast_counts", Layout(("counts", Many(U16, 2)))),
    (0x2e6, 0x2e6, "broadcast_topic_counts", Layout(("counts", Many(U16, 2)))),
    (0x2e7, 0x2e7, "messages_order", NUMBER),
    (0x2e8, 0x2e8, "message_boxes", Layout(("boxes", Many(U32, 500)))),
    (0x2e9, 0x2e9, "messages_code", CODE),
    (0x2ea, 0x2ea, "character_support", NUMBER),
    (0x2eb, 0x2eb, "messages_waiting", Layout(("any", U8), ("voice", Many(U8, 2)), ("fax", U8), ("email", U8), ("unknown_5", U8))),
    (0x2ec, 0x2ec, "message_counts", Layout(("sent", U32), ("received", U32))),
    (0x2ed, 0x2ed, "distribution_lists", LISTS),
    (0x2ee, 0x4e1, "messages", MESSAGE),
    (0x4e2, 0x4eb, "broadcasts", BROADCAST),
    (0x4ec, 0x4ec, "radio_state", RADIO),
    (0x4ed, 0x514, "radio_stations", STATION),
    (0x515, 0x515, "missed_calls_new", one("count", U32)),
    (0x516, 0x516, "last_call_time", CALL_TIME),
    (0x517, 0x517, "all_calls_time", CALL_TIME),
    (0x518, 0x518, "received_calls_time", CALL_TIME),
    (0x519, 0x519, "dialled_calls_time", CALL_TIME),
    (0x51a, 0x51a, "call_log_head", CALL_COUNT),
    (0x51b, 0x51e, "call_log", CALLS),
    (0x524, 0x524, "contacts_view", NUMBER),
    (0x525, 0x525, "favourite_by_digit", one("on", U32)),
    (0x526, 0x52d, "favourites", FAVOURITE),
    (0x52e, 0x52e, "screened_numbers", SCREENED),
    (0x52f, 0x536, "favourite_pictures", one("picture", U16)),
    (0x537, 0x546, "contact_groups", GROUP),
    (0x547, 0xd16, "contacts", CONTACT),
    (0xd17, 0xd17, "sensor_mode", NUMBER),
    (0xd18, 0xd18, "video_frame_rate", NUMBER),
    (0xd19, 0xd19, "chip_test_at_power_on", one("on", U32)),
    (0xd1a, 0xd1a, "forwarding_asked", ON),
    (0xd1b, 0xd1b, "card_log", ON),
    (0xd1c, 0xd1c, "iq_settings", Layout(("on", U8), ("running", U8), ("at_power_on", U8), ("unknown_3", Raw(5)),
                                          ("captures", Many(IQ_CAPTURE, 5)))),
    (0xd1d, 0xd1d, "usb_log", ON),
    (0xd1e, 0xd1e, "net_capture", ON),
    (0xd1f, 0xd1f, "auto_answer", ON),
    (0xd21, 0xd21, "power_off_date", Layout(("day", U8), ("month", U8), ("year", U16), ("weekday", U8), ("unknown_5", U8))),
    (0xd22, 0xd22, "power_off_time", Layout(*CLOCK)),
    (0xd23, 0xd23, "browser_texts", Layout(("agent", Bytes(512)), ("unknown_200", U8), ("profile", Bytes(512)), ("unknown_401", U8))),
    (0xd24, 0xd24, "browser_agent_on", ON),
    (0xd25, 0xd25, "browser_profile_on", ON),
    (0xd26, 0xd26, "browser_agent_typed", ON),
    (0xd27, 0xd27, "browser_profile_typed", ON),
    (0xd28, 0xd28, "browser_agent", NUMBER),
    (0xd29, 0xd29, "browser_profile", NUMBER),
    (0xd2a, 0xd2a, "call_barring", ON),
    (0xd2d, 0xd2d, "message_stored_first", ON),
    (0xd2e, 0xd2e, "standby_test", Layout(("on", U32), ("day", U32), ("began", U32), ("took", U32))),
    (0xd2f, 0xd2f, "call_until_connected", ON),
    (0xd30, 0xd30, "advanced_code", one("value")),
    (0xd31, 0xd31, "alarm_table", ALARM_TABLE),
    (0xd32, 0xd47, "alarms", ALARM),
    (0xd48, 0xd48, "files_order", NUMBER),
    (0xd49, 0xd49, "wallpaper_file", WALLPAPER_FILE),
    (0xd4b, 0xd4b, "doodle_state", GAME),
    (0xd4c, 0xd4c, "crossy_state", GAME),
    (0xd4d, 0xd4d, "racing_state", GAME),
    (0xd4e, 0xd4e, "tetris_state", TETRIS),
    (0xd4f, 0xd4f, "snake_level", one("level")),
    (0xd50, 0xd50, "snake_kind", one("kind")),
    (0xd51, 0xd51, "snake_scores", SNAKE_SCORES),
    (0xd52, 0xd52, "snake_sound", ON),
    (0xd53, 0xd53, "funbox_state", Layout(("on", U8), ("confirmed", U8), ("unknown_2", U16))),
    (0xd54, 0xd54, "media_volume", one("volume")),
    (0xd55, 0xd55, "main_menu_look", NUMBER),
    (0xd56, 0xd56, "minute_note", one("second")),
    (0xd57, 0xd57, "connection_vibration", ON),
    (0xd58, 0xd58, "message_after_call", one("on", U16)),
    (0xd59, 0xd59, "call_in_call_tone", ON),
    (0xd5a, 0xd5a, "message_in_call_tone", ON),
    (0xd5b, 0xd5b, "beeps_in_call", ON),
    (0xd5c, 0xd5c, "keypad_light", Layout(("milliseconds", U32), ("when", U32))),
    (0xd5d, 0xd5d, "window_slide", NUMBER),
    (0xd5f, 0xd5f, "old_lock_delay", NUMBER),
    (0xd60, 0xd60, "end_key_locks", ON),
    (0xd61, 0xd61, "code_asked_by", Layout(("apps", Many(U8, 7)), ("unknown_7", U8))),
    (0xd63, 0xd63, "profile_before_counts", ON),
    (0xd66, 0xd66, "date_format", NUMBER),
    (0xd68, 0xd68, "code", CODE),
    (0xd69, 0xd69, "home_look", NUMBER),
    (0xd6c, 0xd6c, "flight_mode", ON),
    (0xd6d, 0xd6d, "chosen_file_1", CHOSEN_FILE),
    (0xd6e, 0xd6e, "chosen_file_2", CHOSEN_FILE),
    (0xd6f, 0xd6f, "side_keys", Layout(("opens", Many(U32, 2)))),
    (0xd70, 0xd70, "flight_mode_ask", ON),
    (0xd71, 0xd71, "more_keys", Layout(("opens", Many(U32, 5)))),
    (0xd73, 0xd73, "date_unset", ON),
    (0xd74, 0xd74, "time_unset", ON),
    (0xd78, 0xd78, "blacklist_for_calls", ON),
    (0xd79, 0xd79, "blacklist_for_calls_2", ON),
    (0xd7a, 0xd7a, "blacklist_for_messages", ON),
    (0xd7b, 0xd7b, "blacklist", OLD_NUMBERS),
    (0xd7c, 0xd7c, "whitelist_for_calls", ON),
    (0xd7d, 0xd7d, "whitelist_for_calls_2", ON),
    (0xd7e, 0xd7e, "whitelist_for_messages", ON),
    (0xd7f, 0xd7f, "whitelist", OLD_NUMBERS),
    (0xd80, 0xd80, "idle_picture", NUMBER),
    (0xd84, 0xd84, "settings_version", one("version", U16)),
    (0xd86, 0xd86, "sos_on", ON),
    (0xd87, 0xd87, "sos_message_on", ON),
    (0xd88, 0xd88, "sos_ring_alert", ON),
    (0xd89, 0xd89, "sos_message", one("text", Text(75, U16))),
    (0xd8a, 0xd8a, "sos_numbers", Layout(("numbers", Many(Text(40, U16), 5)))),
    (0xd8b, 0xd8b, "clock_update", NUMBER),
    (0xd8c, 0xd8c, "home_screen_shows", HOME_SCREEN),
    (0xd8e, 0xd8e, "sending_ask", NUMBER),
    (0xd8f, 0xd8f, "sim_name", SIM_NAME),
    (0xd91, 0xd91, "automatic_redial", ON),
    (0xd92, 0xd92, "caller_id", NUMBER),
    (0xd93, 0xd93, "closed_group", Layout(("choice", U32), ("index", Text(5)), ("length", U8), ("unknown_f", U8))),
    (0xd94, 0xd94, "security_code", Layout(("asked", U8), ("hash", Hash()))),
    (0xd96, 0xd96, "wallpaper", Layout(("number", U16), ("unknown_2", U16), ("kind", U32), ("placing", U32))),
    (0xd97, 0xd97, "standby_screen", NUMBER),
    (0xd98, 0xd98, "notifications", ON),
    (0xd99, 0xd99, "brightness", one("value")),
    (0xd9a, 0xd9a, "backlight_time", Layout(("milliseconds", U32), ("unknown_4", U32))),
    (0xd9b, 0xd9b, "profile", one("profile")),
    (0xd9c, 0xd9c, "profile_before", one("profile")),
    (0xd9d, 0xda1, "profiles", PROFILE),
    (0xda2, 0xda2, "headset_seen", ON),
    (0xda3, 0xda3, "headset_profile", NUMBER),
    (0xda4, 0xda4, "headset_answer", ON),
    (0xda5, 0xda5, "profile_after_headset", NUMBER),
    (0xda6, 0xda6, "key_guard_delay", one("milliseconds", U32)),
    (0xda7, 0xda7, "key_guard_code", ON),
    (0xda8, 0xda8, "start_up_tone", ON),
    (0xdaa, 0xdaa, "language", NUMBER),
    (0xdab, 0xdab, "welcome_note", one("text", Text(36, U16))),
    (0xdac, 0xdac, "time_format", NUMBER),
    (0xdad, 0xdad, "divert_delay", one("seconds")),
    (0xdae, 0xdae, "timed_profile", TIMED),
    (0xdaf, 0xdaf, "go_to_options", Layout(("order", Many(U32, GO_TO + 1)))),
    (0xdb0, 0xdb0, "go_to_options_2", Layout(("shown", Many(U8, GO_TO)))),
    (0xdb1, 0xdb1, "input_setting", one("value")))]


@functools.cache
def of(item):
    """The Kind of an item. One of a catalogue row that says only how long it is has one field, unknown_0;
    None when not even that is known."""
    kind = next((k for k in KINDS_OF_ITEMS if k.first <= item <= k.last), None)
    if kind:
        return kind
    row = nvstore.row(item)
    return Kind(row.first, row.last, row.name, one(UNKNOWN + "_0", Raw(int(row.size)))) if row.size else None


def fields(layout, at=0, name=""):
    """(offset, size, name) of every field that holds one value; of a list, those of its first
    entry, with [] in the name."""
    for part, (offset, field) in layout.fields.items():
        part, offset = f"{name}{part}", at + offset
        while isinstance(field, Many):
            part, field = part + "[]", field.field
        if isinstance(field, Layout):
            yield from fields(field, offset, part + ".")
        else:
            yield offset, field.size, part
